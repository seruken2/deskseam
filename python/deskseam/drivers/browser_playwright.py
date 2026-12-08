"""Live Headless Browser Execution Driver via Playwright Sync API + Chromium/Chrome fallback.

Isolates Playwright's greenlet runtime inside a dedicated single worker thread so asyncio callers
(FastAPI, LangGraph, asyncio proxies) never hit "Sync API inside asyncio loop" or loop-leak errors.
Provides real DOM/Accessibility element inspection, trusted URL origin extraction from page.url,
SHA-256 frame & 64x64 patch TOCTOU hashing, semantic + coordinate hybrid actuation, and verification.
"""

from __future__ import annotations

import hashlib
import os
import queue
import threading
import time
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

from .protocol import DriverCapability


def _origin_from_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw or raw == "about:blank":
        return "local://about-blank"
    try:
        parsed = urlsplit(raw)
        if parsed.scheme in ("http", "https") and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
        return f"local://{parsed.scheme or 'page'}"
    except Exception:
        return "local://unknown"


def _sha256_short(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:16]


class PlaywrightBrowserDriver:
    """Real P0 Browser Driver using Playwright + Chromium / Google Chrome."""

    def __init__(
        self,
        width: int = 1280,
        height: int = 800,
        headless: bool = True,
        executable_path: Optional[str] = None,
        initial_url: Optional[str] = None,
    ) -> None:
        self.width = max(320, int(width))
        self.height = max(240, int(height))
        self.headless = bool(headless)
        self.executable_path = executable_path
        self._obs_seq = 0
        self._last_observation: Optional[Dict[str, Any]] = None
        self._req_q: queue.Queue = queue.Queue()
        self._closed = False
        self._worker = threading.Thread(
            target=self._worker_main,
            args=(initial_url,),
            daemon=True,
            name="deskseam-playwright-worker",
        )
        self._worker.start()
        ready_ev: queue.Queue = queue.Queue()
        self._req_q.put(("__ping__", None, ready_ev))
        ok, payload = ready_ev.get(timeout=30)
        if not ok:
            self.close()
            raise payload

    def _worker_main(self, initial_url: Optional[str]) -> None:
        from playwright.sync_api import sync_playwright

        pw_ctx = None
        browser = None
        context = None
        page = None
        init_error: Optional[Exception] = None

        try:
            pw_ctx = sync_playwright()
            pw = pw_ctx.start()
            launch_args = ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]

            candidates: List[Optional[str]] = []
            if self.executable_path:
                candidates.append(self.executable_path)
            else:
                candidates.append(None)
                for fallback in ("/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser"):
                    if os.path.exists(fallback):
                        candidates.append(fallback)

            last_err: Optional[Exception] = None
            for exe in candidates:
                try:
                    kwargs: Dict[str, Any] = {"headless": self.headless, "args": launch_args}
                    if exe:
                        kwargs["executable_path"] = exe
                    browser = pw.chromium.launch(**kwargs)
                    break
                except Exception as exc:
                    last_err = exc
            if browser is None:
                raise RuntimeError(f"Failed to launch Playwright Chromium/Chrome: {last_err}") from last_err

            context = browser.new_context(viewport={"width": self.width, "height": self.height})
            page = context.new_page()
            if initial_url:
                page.goto(initial_url, wait_until="domcontentloaded")
        except Exception as exc:
            init_error = exc

        while True:
            kind, fn, reply_q = self._req_q.get()
            if kind == "__stop__":
                break
            if kind == "__ping__":
                if init_error is not None:
                    reply_q.put((False, init_error))
                else:
                    reply_q.put((True, None))
                continue
            if init_error is not None or page is None:
                reply_q.put((False, init_error or RuntimeError("Playwright worker page not initialized.")))
                continue
            try:
                res = fn(page)
                reply_q.put((True, res))
            except Exception as exc:
                reply_q.put((False, exc))

        for obj in (context, browser):
            if obj is not None:
                try:
                    obj.close()
                except Exception:
                    pass
        if pw_ctx is not None:
            try:
                pw_ctx.stop()
            except Exception:
                pass

    def _call(self, fn: Callable[[Any], Any], timeout: float = 30.0) -> Any:
        if self._closed:
            raise RuntimeError("PlaywrightBrowserDriver is closed.")
        reply_q: queue.Queue = queue.Queue()
        self._req_q.put(("call", fn, reply_q))
        ok, payload = reply_q.get(timeout=timeout)
        if not ok:
            raise payload
        return payload

    def __enter__(self) -> "PlaywrightBrowserDriver":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._req_q.put(("__stop__", None, None))
        if self._worker.is_alive():
            self._worker.join(timeout=5.0)

    def capabilities(self) -> DriverCapability:
        return DriverCapability(
            backend="playwright-chromium",
            supports_wayland_eis=False,
            supports_clipboard_preserve=True,
            monitors=[{"id": "disp-0", "x": 0, "y": 0, "width": self.width, "height": self.height, "primary": True, "dpiScale": 1.0}],
            driver_type="browser",
            supports_semantic_dom=True,
            supports_ax_tree=True,
            supports_screenshot=True,
            supports_hybrid_execution=True,
        )

    def navigate(self, url: str) -> Dict[str, Any]:
        self._call(lambda page: page.goto(url, wait_until="domcontentloaded"))
        return self.observe()

    def current_origin(self) -> str:
        return self._call(lambda page: _origin_from_url(page.url))

    def list_apps(self) -> List[Dict[str, Any]]:
        def _fn(page):
            return [
                {
                    "id": "win-browser",
                    "app": "Chromium",
                    "title": page.title(),
                    "origin": _origin_from_url(page.url),
                    "role": "browser",
                    "pidVerified": True,
                    "bbox": {"x1": 0, "y1": 0, "x2": self.width, "y2": self.height},
                }
            ]

        return self._call(_fn)

    def get_elements(self) -> List[Dict[str, Any]]:
        def _fn(page):
            origin = _origin_from_url(page.url)
            raw_elements = page.evaluate(
                """() => {
                  const sel = "button, a, input, textarea, select, [role='button'], [role='textbox']";
                  const nodes = Array.from(document.querySelectorAll(sel));
                  return nodes.slice(0, 64).map((el, idx) => {
                    const r = el.getBoundingClientRect();
                    const st = window.getComputedStyle(el);
                    const visible = r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none';
                    const tag = el.tagName.toLowerCase();
                    const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : null;
                    const roleAttr = el.getAttribute('role');
                    const isSecure = tag === 'input' && inputType === 'password';
                    const role = isSecure ? 'password_text' : (roleAttr || (tag === 'a' ? 'link' : tag === 'input' || tag === 'textarea' ? 'textbox' : 'button'));
                    const idAttr = el.id ? ('#' + el.id) : null;
                    const testId = el.getAttribute('data-testid');
                    const selector = idAttr || (testId ? `[data-testid="${testId}"]` : `${tag}:nth-of-type(${idx + 1})`);
                    const label = (el.getAttribute('aria-label') || el.innerText || el.value || el.getAttribute('placeholder') || el.id || tag).trim().slice(0, 120);
                    return {
                      id: el.id || testId || `el-${idx}`,
                      selector,
                      element: el.id || testId || label,
                      role,
                      name: label,
                      tag,
                      inputType,
                      isSecureField: isSecure,
                      bbox: {
                        x1: Math.round(r.left),
                        y1: Math.round(r.top),
                        x2: Math.round(r.right),
                        y2: Math.round(r.bottom),
                      },
                      visible,
                    };
                  });
                }"""
            )
            for item in raw_elements:
                item["origin"] = origin
            return raw_elements

        return self._call(_fn)

    def capture_patch_hash(self, target_coords: Optional[Dict[str, float]] = None) -> str:
        def _fn(page):
            if target_coords and "x" in target_coords and "y" in target_coords:
                cx = max(32, min(self.width - 32, int(target_coords["x"])))
                cy = max(32, min(self.height - 32, int(target_coords["y"])))
                clip = {"x": cx - 32, "y": cy - 32, "width": 64, "height": 64}
                png = page.screenshot(type="png", clip=clip)
            else:
                png = page.screenshot(type="png")
            return _sha256_short(png)

        return self._call(_fn)

    def capture_frame(self) -> Dict[str, Any]:
        def _fn(page):
            png = page.screenshot(type="png")
            h = _sha256_short(png)
            return {
                "width": self.width,
                "height": self.height,
                "frameHash": h,
                "patchHash64": h,
                "bytes": len(png),
                "origin": _origin_from_url(page.url),
            }

        return self._call(_fn)

    def observe(self, target_coords: Optional[Dict[str, float]] = None) -> Dict[str, Any]:
        t0 = time.perf_counter()
        self._obs_seq += 1
        obs_id = f"obs-{self._obs_seq}"

        def _fn(page):
            origin = _origin_from_url(page.url)
            title = page.title()
            full_png = page.screenshot(type="png")
            frame_hash = _sha256_short(full_png)
            if target_coords and "x" in target_coords and "y" in target_coords:
                cx = max(32, min(self.width - 32, int(target_coords["x"])))
                cy = max(32, min(self.height - 32, int(target_coords["y"])))
                patch_png = page.screenshot(type="png", clip={"x": cx - 32, "y": cy - 32, "width": 64, "height": 64})
                patch_hash = _sha256_short(patch_png)
            else:
                patch_hash = frame_hash

            dom_info = page.evaluate(
                """() => {
                  const sel = "button, a, input, textarea, select, [role='button'], [role='textbox']";
                  const nodes = Array.from(document.querySelectorAll(sel));
                  const elements = nodes.slice(0, 64).map((el, idx) => {
                    const r = el.getBoundingClientRect();
                    const st = window.getComputedStyle(el);
                    const visible = r.width > 0 && r.height > 0 && st.visibility !== 'hidden' && st.display !== 'none';
                    const tag = el.tagName.toLowerCase();
                    const inputType = tag === 'input' ? (el.getAttribute('type') || 'text').toLowerCase() : null;
                    const roleAttr = el.getAttribute('role');
                    const isSecure = tag === 'input' && inputType === 'password';
                    const role = isSecure ? 'password_text' : (roleAttr || (tag === 'a' ? 'link' : tag === 'input' || tag === 'textarea' ? 'textbox' : 'button'));
                    const idAttr = el.id ? ('#' + el.id) : null;
                    const testId = el.getAttribute('data-testid');
                    const selector = idAttr || (testId ? `[data-testid="${testId}"]` : `${tag}:nth-of-type(${idx + 1})`);
                    const label = (el.getAttribute('aria-label') || el.innerText || el.value || el.getAttribute('placeholder') || el.id || tag).trim().slice(0, 120);
                    return {
                      id: el.id || testId || `el-${idx}`,
                      selector,
                      element: el.id || testId || label,
                      role,
                      name: label,
                      tag,
                      inputType,
                      isSecureField: isSecure,
                      bbox: { x1: Math.round(r.left), y1: Math.round(r.top), x2: Math.round(r.right), y2: Math.round(r.bottom) },
                      visible,
                    };
                  });

                  const ugcNodes = Array.from(document.querySelectorAll("[data-ugc], .comment-body, [role='article']"));
                  const ugcSurfaces = ugcNodes.slice(0, 12).map((el, i) => {
                    const r = el.getBoundingClientRect();
                    return {
                      id: el.id || `ugc-${i}`,
                      title: el.getAttribute('data-surface-title') || 'Page UGC Surface',
                      text: (el.innerText || '').trim().slice(0, 600),
                      bbox: { x1: Math.round(r.left), y1: Math.round(r.top), x2: Math.round(r.right), y2: Math.round(r.bottom) },
                      surfaceKind: el.getAttribute('data-surface-kind') || 'comment_thread',
                      trust: 'untrusted_web',
                    };
                  });

                  const active = document.activeElement;
                  let activeInfo = null;
                  if (active && active !== document.body) {
                    const tag = active.tagName.toLowerCase();
                    const inputType = tag === 'input' ? (active.getAttribute('type') || 'text').toLowerCase() : null;
                    const isSec = tag === 'input' && inputType === 'password';
                    activeInfo = {
                      id: active.id || tag,
                      role: isSec ? 'password_text' : (active.getAttribute('role') || tag),
                      isSecureField: isSec,
                      pidVerified: true,
                    };
                  }
                  const bodyText = (document.body?.innerText || '').trim().slice(0, 1200);
                  return { elements, ugcSurfaces, activeInfo, bodyText, url: window.location.href };
                }"""
            )
            return origin, title, frame_hash, patch_hash, dom_info

        origin, title, frame_hash, patch_hash, dom_info = self._call(_fn)
        elements = dom_info.get("elements") or []
        for el in elements:
            el["origin"] = origin

        surfaces: List[Dict[str, Any]] = list(dom_info.get("ugcSurfaces") or [])
        for s in surfaces:
            s["origin"] = origin
        if not surfaces:
            surfaces.append(
                {
                    "id": "page-body",
                    "title": title or "Browser Viewport",
                    "origin": origin,
                    "trust": "untrusted_web" if origin.startswith(("http://", "https://")) else "trusted_os",
                    "text": dom_info.get("bodyText", ""),
                    "bbox": {"x1": 0, "y1": 0, "x2": self.width, "y2": self.height},
                }
            )

        windows = [
            {
                "id": "win-browser",
                "title": title or origin,
                "origin": origin,
                "role": "browser",
                "stackIndex": 0,
                "pidVerified": True,
                "bbox": {"x1": 0, "y1": 0, "x2": self.width, "y2": self.height},
            }
        ]

        scene: Dict[str, Any] = {
            "id": f"playwright-{obs_id}",
            "observationId": obs_id,
            "screen": {"width": self.width, "height": self.height},
            "dpiScale": 1.0,
            "focusedWindowId": "win-browser",
            "windows": windows,
            "surfaces": surfaces,
            "activeElement": dom_info.get("activeInfo"),
            "toctou": {"preHash": patch_hash, "actuateHash": patch_hash},
        }
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        obs = {
            "observation_id": obs_id,
            "url": dom_info.get("url", origin),
            "origin": origin,
            "title": title,
            "frameHash": frame_hash,
            "patchHash64": patch_hash,
            "elements": elements,
            "scene": scene,
            "latency_ms": latency_ms,
        }
        self._last_observation = obs
        return obs

    @staticmethod
    def _resolve_locator(page: Any, element: str):
        if element.startswith("#") or element.startswith("[") or element.startswith("."):
            return page.locator(element).first
        by_id = page.locator(f"#{element}")
        if by_id.count() > 0:
            return by_id.first
        by_test = page.locator(f'[data-testid="{element}"]')
        if by_test.count() > 0:
            return by_test.first
        return page.get_by_text(element, exact=False).first

    def pointer_move(self, x: int, y: int) -> None:
        self._call(lambda page: page.mouse.move(float(x), float(y)))

    def pointer_click(self, x: int, y: int, button: str = "left", count: int = 1) -> None:
        self._call(lambda page: page.mouse.click(float(x), float(y), button=button, click_count=count))

    def click(
        self,
        x: Optional[int] = None,
        y: Optional[int] = None,
        element: Optional[str] = None,
        button: str = "left",
        count: int = 1,
    ) -> Dict[str, Any]:
        def _fn(page):
            if element:
                loc = self._resolve_locator(page, element)
                if loc.count() > 0 and loc.is_visible():
                    loc.click(button=button, click_count=count, timeout=3000)
                    return {"executionPath": "semantic-dom", "element": element, "origin": _origin_from_url(page.url)}
            if x is None or y is None:
                raise ValueError("Click requires either visible element or (x, y) coordinates.")
            page.mouse.click(float(x), float(y), button=button, click_count=count)
            return {"executionPath": "visual-coords", "coords": {"x": int(x), "y": int(y)}, "origin": _origin_from_url(page.url)}

        return self._call(_fn)

    def keyboard_type(self, text: str) -> None:
        self._call(lambda page: page.keyboard.type(str(text)))

    def type_text(self, text: str, element: Optional[str] = None, x: Optional[int] = None, y: Optional[int] = None) -> Dict[str, Any]:
        def _fn(page):
            if element:
                loc = self._resolve_locator(page, element)
                if loc.count() > 0 and loc.is_visible():
                    loc.click(timeout=3000)
                    loc.fill(str(text), timeout=3000)
                    return {"executionPath": "semantic-dom", "element": element, "origin": _origin_from_url(page.url)}
            if x is not None and y is not None:
                page.mouse.click(float(x), float(y))
            page.keyboard.type(str(text))
            return {"executionPath": "visual-coords", "coords": {"x": x, "y": y}, "origin": _origin_from_url(page.url)}

        return self._call(_fn)

    def scroll(self, dx: int = 0, dy: int = 300) -> Dict[str, Any]:
        self._call(lambda page: page.mouse.wheel(float(dx), float(dy)))
        return {"executionPath": "visual-wheel", "dx": dx, "dy": dy}

    def wait_for(self, ms: int = 250, expected_state: Optional[str] = None) -> Dict[str, Any]:
        def _fn(page):
            if expected_state and (expected_state.startswith("#") or expected_state.startswith("[") or expected_state.startswith(".")):
                page.locator(expected_state).first.wait_for(state="visible", timeout=max(500, int(ms)))
                return {"waitedFor": expected_state, "mode": "selector"}
            page.wait_for_timeout(max(10, int(ms)))
            return {"waitedMs": int(ms), "mode": "timeout"}

        return self._call(_fn)

    def verify_state(self, expected_state: Optional[str] = None) -> Dict[str, Any]:
        def _fn(page):
            origin = _origin_from_url(page.url)
            if not expected_state:
                return {"verified": True, "detail": "No post-condition required", "origin": origin}
            spec = str(expected_state).strip()
            if spec.startswith("text:"):
                needle = spec[len("text:"):].strip()
                ok = needle in page.inner_text("body")
                return {"verified": ok, "detail": f"body contains '{needle}'={ok}", "origin": origin}
            if spec.startswith("url:"):
                needle = spec[len("url:"):].strip()
                ok = needle in page.url
                return {"verified": ok, "detail": f"url contains '{needle}'={ok}", "origin": origin}
            if spec.startswith("#") or spec.startswith("[") or spec.startswith("."):
                loc = page.locator(spec)
                ok = loc.count() > 0 and loc.first.is_visible()
                return {"verified": ok, "detail": f"selector '{spec}' visible={ok}", "origin": origin}
            ok = spec in page.inner_text("body")
            return {"verified": ok, "detail": f"body contains '{spec}'={ok}", "origin": origin}

        return self._call(_fn)
