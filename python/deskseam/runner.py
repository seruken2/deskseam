"""OpenAI-compatible DeskSeam Host Control Plane Runner (vLLM / SGLang / Ollama + 5-Gate Firewall + .cuatrace v2)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any, Dict, List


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
