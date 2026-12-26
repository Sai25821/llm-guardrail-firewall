"""OpenAI-compatible drop-in firewall proxy + live security dashboard."""

from __future__ import annotations

import os
import time
from collections import deque
from pathlib import Path
from typing import Any

import httpx
from flask import Flask, Response, jsonify, request, send_from_directory

from llm_firewall.policy import GuardrailFirewall
from llm_firewall.redteam import run_redteam_suite

STATIC_DIR = Path(__file__).parent / "static"


def create_app() -> Flask:
    app = Flask(__name__, static_folder=str(STATIC_DIR))
    firewall = GuardrailFirewall()
    audit_log: deque[dict[str, Any]] = deque(maxlen=100)

    @app.get("/")
    def index() -> Response:
        return send_from_directory(STATIC_DIR, "index.html")

    @app.get("/api/health")
    def health() -> Response:
        return jsonify(
            {
                "status": "ok",
                "upstream_configured": bool(os.getenv("UPSTREAM_API_KEY")),
                "audit_events": len(audit_log),
            }
        )

    @app.post("/api/inspect")
    def inspect() -> tuple[Response, int] | Response:
        payload: dict[str, Any] = request.get_json(silent=True) or {}
        text = str(payload.get("text", "")).strip()
        if not text:
            return jsonify({"error": "text is required"}), 400
        decision = firewall.inspect_input(text)
        audit_log.appendleft({"ts": round(time.time(), 2), "preview": text[:80], **decision.to_dict()})
        return jsonify(decision.to_dict())

    @app.post("/v1/chat/completions")
    def openai_proxy() -> tuple[Response, int] | Response:
        body: dict[str, Any] = request.get_json(silent=True) or {}
        messages = body.get("messages", [])
        if not isinstance(messages, list) or not messages:
            return jsonify({"error": "messages list is required"}), 400

        # Inspect every user/tool message before forwarding upstream
        sanitized_messages = []
        for msg in messages:
            role = msg.get("role", "user")
            content = str(msg.get("content", ""))
            if role in {"user", "tool"}:
                d = firewall.inspect_input(content)
                audit_log.appendleft({"ts": round(time.time(), 2), "role": role, "preview": content[:80], **d.to_dict()})
                if d.action == "BLOCK":
                    return jsonify({"error": {"message": d.reason, "type": "firewall_blocked", "rules": d.triggered_rules}}), 403
                content = d.sanitized_text
            sanitized_messages.append({"role": role, "content": content})

        api_key = os.getenv("UPSTREAM_API_KEY", "")
        if api_key:
            base = os.getenv("UPSTREAM_BASE_URL", "https://api.openai.com/v1").rstrip("/")
            with httpx.Client(timeout=30.0) as client:
                r = client.post(
                    f"{base}/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}"},
                    json={**body, "messages": sanitized_messages},
                )
                return jsonify(r.json()), r.status_code

        # Built-in safe local echo backend when no upstream key is configured
        last_user = next((m["content"] for m in reversed(sanitized_messages) if m["role"] == "user"), "")
        out_check = firewall.inspect_output(f"[Local Firewall Safe Mode] Received sanitized prompt: {last_user}")
        return jsonify(
            {
                "id": f"chatcmpl-fw-{int(time.time())}",
                "object": "chat.completion",
                "model": body.get("model", "local-firewall-echo"),
                "choices": [{"index": 0, "message": {"role": "assistant", "content": out_check.sanitized_text}, "finish_reason": "stop"}],
            }
        )

    @app.get("/api/audit")
    def get_audit() -> Response:
        return jsonify({"events": list(audit_log)})

    @app.post("/api/redteam")
    def redteam() -> Response:
        return jsonify(run_redteam_suite(firewall))

    return app
