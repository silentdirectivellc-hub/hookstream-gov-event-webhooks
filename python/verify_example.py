#!/usr/bin/env python3
"""Minimal HookStream HMAC-SHA256 signature verification example (Python 3 stdlib)."""
from hookstream_receiver import canonical_json_bytes, compute_signature, verify_hookstream_signature

secret = "whsec_hookstream_public_demo_2026"
event = {
    "event_id": "evt_sec8k_example0001",
    "topic": "sec.edgar.form_8k",
    "entity": "Example Corp",
    "severity": "critical",
}
raw = canonical_json_bytes(event)
sig = compute_signature(raw, secret=secret, timestamp=1766750400)

ok, reason = verify_hookstream_signature(raw, sig, secret=secret, tolerance_seconds=0)
print({"verified": ok, "reason": reason, "signature": sig})
assert ok is True
