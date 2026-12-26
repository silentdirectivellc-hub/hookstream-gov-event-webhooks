#!/usr/bin/env python3
"""HookStream Relays — Zero-Dependency Python 3 HMAC-SHA256 Webhook Receiver SDK.

Verifies `X-HookStream-Signature: t=<unix>,v1=<hmac_sha256_hex>` using constant-time
comparison and replay-window enforcement, with zero third-party packages.

Usage:
  # 1. Verify bundled live sample events offline:
  python3 python/hookstream_receiver.py --verify-sample samples/sample_events_10_2026-12-26.json

  # 2. Run a live local webhook receiver on port 8787:
  HOOKSTREAM_SIGNING_SECRET=whsec_hookstream_public_demo_2026 \
    python3 python/hookstream_receiver.py --serve --port 8787
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import http.server
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

DEFAULT_DEMO_SECRET = "whsec_hookstream_public_demo_2026"


def canonical_json_bytes(payload_obj: dict[str, Any]) -> bytes:
    """Canonical compact sorted-key UTF-8 JSON bytes used for HMAC signing."""
    return json.dumps(payload_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_signature(raw_body: bytes, secret: str, timestamp: int) -> str:
    signed_payload = f"{timestamp}.".encode("utf-8") + raw_body
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def verify_hookstream_signature(
    raw_body: bytes,
    signature_header: str,
    secret: str,
    tolerance_seconds: int = 300,
    now_ts: int | None = None,
) -> tuple[bool, str]:
    """Fail-closed constant-time verifier for `X-HookStream-Signature`."""
    if not signature_header or not secret:
        return False, "missing_signature_or_secret"

    parts: dict[str, str] = {}
    for seg in signature_header.split(","):
        if "=" in seg:
            k, v = seg.split("=", 1)
            parts[k.strip()] = v.strip()

    ts_str = parts.get("t", "")
    v1 = parts.get("v1", "")
    if not ts_str.isdigit() or len(v1) != 64:
        return False, "malformed_signature_header"

    ts = int(ts_str)
    cur = int(now_ts if now_ts is not None else time.time())
    if tolerance_seconds > 0 and abs(cur - ts) > tolerance_seconds:
        return False, "timestamp_outside_tolerance"

    expected = hmac.new(
        secret.encode("utf-8"),
        f"{ts}.".encode("utf-8") + raw_body,
        hashlib.sha256,
    ).hexdigest()

    if not hmac.compare_digest(expected, v1.lower()):
        return False, "signature_mismatch"
    return True, "verified"


def make_handler(secret: str, tolerance_seconds: int = 300) -> type[http.server.BaseHTTPRequestHandler]:
    class HookStreamHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length)
            sig_header = self.headers.get("X-HookStream-Signature", "")
            event_id = self.headers.get("X-HookStream-Event-Id", "")
            topic = self.headers.get("X-HookStream-Topic", "")

            ok, reason = verify_hookstream_signature(
                raw_body=raw_body,
                signature_header=sig_header,
                secret=secret,
                tolerance_seconds=tolerance_seconds,
            )
            if not ok:
                body = json.dumps({"ok": False, "error": reason}).encode("utf-8")
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            try:
                event = json.loads(raw_body.decode("utf-8"))
            except json.JSONDecodeError:
                event = {}

            print(
                json.dumps(
                    {
                        "verified": True,
                        "event_id": event_id or event.get("event_id", ""),
                        "topic": topic or event.get("topic", ""),
                        "severity": event.get("severity", ""),
                        "entity": event.get("entity", ""),
                        "headline": event.get("headline", ""),
                    }
                ),
                flush=True,
            )

            ack = json.dumps({"ok": True, "verified": True, "event_id": event_id}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(ack)))
            self.end_headers()
            self.wfile.write(ack)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    return HookStreamHandler


def verify_sample_file(sample_path: Path, secret: str) -> dict[str, Any]:
    doc = json.loads(sample_path.read_text(encoding="utf-8"))
    events = doc.get("events", doc if isinstance(doc, list) else [])
    verified_count = 0
    tamper_rejected = 0
    for ev in events:
        hdrs = ev.get("webhook_headers") or {}
        sig = hdrs.get("X-HookStream-Signature", "")
        core = {k: v for k, v in ev.items() if k != "webhook_headers"}
        raw = canonical_json_bytes(core)
        # Historical sample events use tolerance_seconds=0 to verify static archival signatures
        ok, _ = verify_hookstream_signature(raw, sig, secret=secret, tolerance_seconds=0)
        if ok:
            verified_count += 1
        tampered_ok, _ = verify_hookstream_signature(raw + b" ", sig, secret=secret, tolerance_seconds=0)
        if not tampered_ok:
            tamper_rejected += 1
    return {
        "ok": len(events) > 0 and verified_count == len(events) and tamper_rejected == len(events),
        "events_checked": len(events),
        "verified": verified_count,
        "tamper_rejected": tamper_rejected,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="HookStream Relays Python HMAC-SHA256 Receiver SDK")
    parser.add_argument("--verify-sample", default="", help="Path to sample JSON events file to verify")
    parser.add_argument("--serve", action="store_true", help="Start HTTP webhook receiver")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8787)
    parser.add_argument("--secret", default=os.environ.get("HOOKSTREAM_SIGNING_SECRET", DEFAULT_DEMO_SECRET))
    args = parser.parse_args()

    if args.verify_sample:
        res = verify_sample_file(Path(args.verify_sample), secret=args.secret)
        print(json.dumps(res, indent=2))
        return 0 if res["ok"] else 1

    if args.serve:
        server = http.server.ThreadingHTTPServer((args.host, args.port), make_handler(args.secret))
        print(f"HookStream Python receiver listening on http://{args.host}:{args.port}/webhooks/hookstream", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.server_close()
        return 0

    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
