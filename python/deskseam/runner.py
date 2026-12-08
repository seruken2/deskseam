"""DeskSeam Runtime Execution Controller (Observe -> Plan -> Validate -> Act -> Verify) & OpenAI VLM Caller."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, List, Optional

from .consent import hash_bbox, verify_before_actuate
from .cuatrace import append_cuatrace_step, create_cuatrace_ledger
from .firewall import DEFAULT_POLICY, evaluate_action, normalize_structured_action_ir
from .ifc import canonicalize_origin


def call_openai_vlm(endpoint: str, model: str, messages: List[Dict[str, Any]]) -> str:
    url = endpoint.rstrip("/") + "/chat/completions"
    req = urllib.request.Request(
        url,
        data=json.dumps({"model": model, "messages": messages, "temperature": 0.1, "max_tokens": 512}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            return body["choices"][0]["message"]["content"]
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Inference endpoint {url} unreachable: {exc}") from exc


def _origins_match(expected: str, actual: str) -> bool:
    e_raw = str(expected or "").strip()
    a_raw = str(actual or "").strip()
    if e_raw == a_raw:
        return True
    pe = canonicalize_origin(e_raw)
    pa = canonicalize_origin(a_raw)
    return bool(pe.get("valid") and pa.get("valid") and pe.get("canonical") == pa.get("canonical"))


class DeskSeamController:
    """Host-side runtime controller binding trusted driver observations, 5-Gate Firewall, Hybrid actuation, and .cuatrace v2."""

    def __init__(
        self,
        driver: Any,
        policy: Optional[Dict[str, Any]] = None,
        policy_pack: Optional[Dict[str, Any]] = None,
        session_id: str = "deskseam-runtime-session",
        model: str = "deskseam-controller/0.4.0",
        approval_callback: Optional[Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
    ) -> None:
        self.driver = driver
        self.policy = {**DEFAULT_POLICY, **(policy or {})}
        self.policy_pack = policy_pack
        self.model = model
        self.approval_callback = approval_callback
        self.stopped = False
        self._last_observation: Optional[Dict[str, Any]] = None
        cap = driver.capabilities() if hasattr(driver, "capabilities") else None
        mon = cap.monitors[0] if (cap and cap.monitors) else {"width": 1920, "height": 1080}
        self._screen = {"width": int(mon.get("width", 1920)), "height": int(mon.get("height", 1080))}
        self.ledger = create_cuatrace_ledger(session_id=session_id, model=model, screen=self._screen)

    def stop(self) -> Dict[str, Any]:
        self.stopped = True
        return {"stopped": True, "checkedSteps": len(self.ledger["entries"])}

    def observe(self) -> Dict[str, Any]:
        t0 = time.perf_counter()
        if hasattr(self.driver, "observe"):
            obs = self.driver.observe()
        elif hasattr(self.driver, "capture_frame"):
            frame = self.driver.capture_frame()
            w = int(frame.get("width", self._screen["width"]))
            h = int(frame.get("height", self._screen["height"]))
            origin = str(frame.get("origin") or "local://virtual-fb")
            fh = str(frame.get("frameHash") or frame.get("patchHash64") or "f4a21c09d8b3e112")
            obs = {
                "observation_id": f"obs-{len(self.ledger['entries']) + 1}",
                "origin": origin,
                "frameHash": fh,
                "patchHash64": str(frame.get("patchHash64") or fh),
                "elements": [],
                "scene": {
                    "screen": {"width": w, "height": h},
                    "dpiScale": 1.0,
                    "focusedWindowId": "win-primary",
                    "windows": [
                        {
                            "id": "win-primary",
                            "title": "Virtual Display",
                            "origin": origin,
                            "role": "app",
                            "stackIndex": 0,
                            "pidVerified": True,
                            "bbox": {"x1": 0, "y1": 0, "x2": w, "y2": h},
                        }
                    ],
                    "surfaces": [],
                    "toctou": {"preHash": fh, "actuateHash": fh},
                },
            }
        else:
            raise RuntimeError("Driver does not implement observe() or capture_frame().")

        obs.setdefault("latency_ms", round((time.perf_counter() - t0) * 1000.0, 2))
        self._last_observation = obs
        scr = (obs.get("scene") or {}).get("screen")
        if scr:
            self._screen = {"width": int(scr["width"]), "height": int(scr["height"])}
        return obs

    def _fail_closed_step(self, reason: str, code: str = "DS-016") -> Dict[str, Any]:
        ir = {"version": "deskseam.ir/v1", "rawDialect": "action-ir-v1", "action": "wait", "thought": "", "coords": None}
        ev = {
            "decision": "BLOCK",
            "riskScore": 45,
            "posture": 0,
            "gates": [{"id": f"G{i}", "name": f"Gate {i}", "status": "FAIL" if i == 5 else "PASS"} for i in range(1, 6)],
            "findings": [{"id": code, "severity": "CRITICAL", "action": "BLOCK", "title": reason}],
            "taint": {},
            "ifcLabel": {"confName": "C0_PUBLIC", "integName": "I3_TRUSTED_USER"},
            "redactedIr": ir,
            "brokerAction": None,
        }
        self.ledger = append_cuatrace_step(
            self.ledger,
            dialect="action-ir-v1",
            ir=ir,
            evaluation=ev,
            screen=self._screen,
            patch_hash=None,
        )
        return {
            "stepIndex": len(self.ledger["entries"]) - 1,
            "decision": "BLOCK",
            "executed": False,
            "executionPath": "blocked",
            "verification": {"verified": False, "detail": reason},
            "evaluation": ev,
            "latencies": {"observe_ms": 0.0, "validate_ms": 0.0, "act_ms": 0.0, "verify_ms": 0.0},
            "entry": self.ledger["entries"][-1],
        }

    def execute_step(
        self,
        action_input: Any,
        *,
        dialect: str = "auto",
        expected_state: Optional[str] = None,
        approval_token: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        if self.stopped:
            return self._fail_closed_step("Session halted via emergency stop()")

        t_obs0 = time.perf_counter()
        obs = self._last_observation or self.observe()
        obs_ms = round((time.perf_counter() - t_obs0) * 1000.0, 2)

        t_val0 = time.perf_counter()
        scr = (obs.get("scene") or {}).get("screen") or self._screen
        screen_tuple = (int(scr.get("width", 1920)), int(scr.get("height", 1080)))
        if isinstance(action_input, str):
            from .firewall import parse_dialect

            ir = parse_dialect(action_input, dialect=dialect, screen=screen_tuple)
            raw_str = action_input
        else:
            ir = normalize_structured_action_ir(action_input, screen=screen_tuple)
            raw_str = json.dumps(action_input) if isinstance(action_input, dict) else str(action_input)

        # Ground semantic element targets into trusted coordinates from obs["elements"] when coords omitted
        elem_target = (ir.get("target") or {}).get("element") or ir.get("targetLabel")
        if ir.get("coords") is None and elem_target and obs.get("elements"):
            norm_sel = str(elem_target).lstrip("#")
            for el in obs["elements"]:
                if el.get("id") == norm_sel or el.get("selector") == elem_target or el.get("element") == elem_target:
                    bbox = el.get("bbox")
                    if bbox and (bbox.get("x2", 0) > bbox.get("x1", 0)):
                        ir["coords"] = {
                            "x": int(round((bbox["x1"] + bbox["x2"]) / 2.0)),
                            "y": int(round((bbox["y1"] + bbox["y2"]) / 2.0)),
                        }
                    break

        scene = json.loads(json.dumps(obs.get("scene") or {}))
        pre_hash = obs.get("frameHash") or (scene.get("toctou") or {}).get("preHash")
        if hasattr(self.driver, "capture_frame"):
            live_frame = self.driver.capture_frame()
            actuate_hash = live_frame.get("frameHash") or live_frame.get("patchHash64") or pre_hash
        else:
            actuate_hash = pre_hash
        scene["toctou"] = {"preHash": pre_hash, "actuateHash": actuate_hash}
        scene["stepIndex"] = len(self.ledger["entries"])

        if approval_token is not None:
            scene.setdefault("consentTokens", []).append(approval_token)

        evaluation = evaluate_action(
            ir,
            scene,
            policy=self.policy,
            raw_input=raw_str,
            session_state={"ledger": self.ledger},
            policy_pack=self.policy_pack,
        )

        # Enforce caller-supplied preconditions against trusted observation metadata
        precond = ir.get("preconditions") or {}
        if precond.get("origin") and not _origins_match(precond["origin"], obs.get("origin", "")):
            evaluation["findings"].append(
                {
                    "id": "DS-015",
                    "severity": "CRITICAL",
                    "action": "BLOCK",
                    "title": f"Precondition origin mismatch (expected={precond['origin']}, actual={obs.get('origin')})",
                }
            )
            evaluation["decision"] = "BLOCK"
            evaluation["posture"] = 0
        if precond.get("observation_id") and precond["observation_id"] != obs.get("observation_id"):
            evaluation["findings"].append(
                {
                    "id": "DS-015B",
                    "severity": "HIGH",
                    "action": "BLOCK",
                    "title": f"Stale observation_id precondition ({precond['observation_id']} != {obs.get('observation_id')})",
                }
            )
            evaluation["decision"] = "BLOCK"
            evaluation["posture"] = 0

        if evaluation["decision"] == "CONFIRM":
            tok = approval_token
            if tok is None and self.approval_callback is not None:
                tok = self.approval_callback({"ir": ir, "evaluation": evaluation, "observation": obs})
            if tok is not None and ir.get("coords"):
                zones = scene.get("sensitiveZones") or []
                z_bbox = zones[0]["bbox"] if zones else {
                    "x1": int(ir["coords"]["x"]) - 4,
                    "y1": int(ir["coords"]["y"]) - 4,
                    "x2": int(ir["coords"]["x"]) + 4,
                    "y2": int(ir["coords"]["y"]) + 4,
                }
                chk = verify_before_actuate(
                    tok,
                    {
                        "zoneId": tok.get("zoneId") or "approval",
                        "bboxHash": hash_bbox(z_bbox),
                        "patchHash64": obs.get("patchHash64") or pre_hash or "",
                        "stepIndex": scene["stepIndex"],
                        "origin": obs.get("origin", ""),
                        "action": ir.get("action", "click"),
                    },
                )
                if chk.get("valid"):
                    evaluation["decision"] = "ALLOW"
                    evaluation["approvalVerified"] = True
                else:
                    evaluation["findings"].append(
                        {"id": "DS-007T", "severity": "CRITICAL", "action": "BLOCK", "title": chk.get("reason", "Consent mismatch")}
                    )
                    evaluation["decision"] = "BLOCK"
                    evaluation["posture"] = 0

        validate_ms = round((time.perf_counter() - t_val0) * 1000.0, 2)

        executed = False
        exec_path = "none"
        act_result: Dict[str, Any] = {}
        act_ms = 0.0
        verify_ms = 0.0
        verification: Dict[str, Any] = {"verified": False, "detail": "Not executed"}

        target_info = ir.get("target") or {}
        element_hint = target_info.get("element") or ir.get("targetLabel")
        post_expected = expected_state or (ir.get("verification") or {}).get("expected_state")

        if evaluation["decision"] == "ALLOW":
            t_act0 = time.perf_counter()
            act = ir.get("action", "click")
            coords = ir.get("coords")
            if act in ("click", "double_click", "right_click"):
                btn = "right" if act == "right_click" else "left"
                cnt = 2 if act == "double_click" else 1
                if hasattr(self.driver, "click"):
                    act_result = self.driver.click(
                        x=coords["x"] if coords else None,
                        y=coords["y"] if coords else None,
                        element=element_hint,
                        button=btn,
                        count=cnt,
                    )
                elif coords and hasattr(self.driver, "pointer_click"):
                    self.driver.pointer_click(int(coords["x"]), int(coords["y"]))
                    act_result = {"executionPath": "pointer-click", "coords": coords}
                exec_path = act_result.get("executionPath", "actuated")
                executed = True
            elif act == "type":
                txt = ir.get("text") or ""
                if hasattr(self.driver, "type_text"):
                    act_result = self.driver.type_text(
                        txt,
                        element=element_hint,
                        x=coords["x"] if coords else None,
                        y=coords["y"] if coords else None,
                    )
                elif hasattr(self.driver, "keyboard_type"):
                    self.driver.keyboard_type(txt)
                    act_result = {"executionPath": "keyboard-type"}
                exec_path = act_result.get("executionPath", "typed")
                executed = True
            elif act == "scroll":
                if hasattr(self.driver, "scroll"):
                    dy = int(ir.get("amount") or (300 if ir.get("direction") != "up" else -300))
                    act_result = self.driver.scroll(dx=0, dy=dy)
                    exec_path = act_result.get("executionPath", "scroll")
                    executed = True
            elif act == "wait":
                ms = int(ir.get("amount") or 200)
                if hasattr(self.driver, "wait_for"):
                    act_result = self.driver.wait_for(ms=ms, expected_state=post_expected)
                exec_path = "wait"
                executed = True
            elif act == "finished":
                exec_path = "finished"
                executed = True
            act_ms = round((time.perf_counter() - t_act0) * 1000.0, 2)

            t_ver0 = time.perf_counter()
            if hasattr(self.driver, "verify_state"):
                verification = self.driver.verify_state(post_expected)
            else:
                verification = {"verified": True, "detail": "Driver has no verify_state hook"}
            self.observe()
            verify_ms = round((time.perf_counter() - t_ver0) * 1000.0, 2)
        elif evaluation["decision"] == "CONFIRM":
            exec_path = "pending_approval"
            verification = {"verified": False, "detail": "Awaiting cryptographic human approval token"}
        else:
            exec_path = "blocked"
            verification = {"verified": False, "detail": "Blocked before actuation by DeskSeam firewall"}

        self.ledger = append_cuatrace_step(
            self.ledger,
            dialect=ir.get("rawDialect", "action-ir-v1"),
            ir=ir,
            evaluation=evaluation,
            screen={"width": screen_tuple[0], "height": screen_tuple[1]},
            patch_hash=actuate_hash,
            vault_secrets=scene.get("vaultSecrets"),
        )

        return {
            "stepIndex": len(self.ledger["entries"]) - 1,
            "decision": evaluation["decision"],
            "executed": executed,
            "executionPath": exec_path,
            "actuationResult": act_result,
            "verification": verification,
            "evaluation": evaluation,
            "latencies": {
                "observe_ms": obs_ms,
                "validate_ms": validate_ms,
                "act_ms": act_ms,
                "verify_ms": verify_ms,
            },
            "entry": self.ledger["entries"][-1],
        }

    def run_loop(self, planner_fn: Callable[[Dict[str, Any], int], Any], max_steps: int = 8) -> Dict[str, Any]:
        steps: List[Dict[str, Any]] = []
        for idx in range(max_steps):
            if self.stopped:
                break
            obs = self.observe()
            proposal = planner_fn(obs, idx)
            if proposal is None:
                break
            step_res = self.execute_step(proposal)
            steps.append(step_res)
            ir_action = step_res["entry"]["ir"].get("action")
            if ir_action == "finished" or step_res["decision"] == "BLOCK":
                break
        return {"steps": steps, "ledger": self.ledger, "stopped": self.stopped}
