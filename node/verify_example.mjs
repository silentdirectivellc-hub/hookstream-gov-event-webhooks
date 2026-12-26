#!/usr/bin/env node
/** Minimal HookStream HMAC-SHA256 verification example (Node.js ESM, zero deps). */
import assert from "node:assert/strict";
import {
  canonicalJsonString,
  computeSignature,
  verifyHookStreamSignature,
} from "./hookstream_receiver.mjs";

const secret = "whsec_hookstream_public_demo_2026";
const event = {
  event_id: "evt_sec8k_example0001",
  topic: "sec.edgar.form_8k",
  entity: "Example Corp",
  severity: "critical",
};
const rawBuf = Buffer.from(canonicalJsonString(event), "utf8");
const sig = computeSignature(rawBuf, secret, 1766750400);

const result = verifyHookStreamSignature(rawBuf, sig, secret, 0);
console.log({ ...result, signature: sig });
assert.equal(result.ok, true);
