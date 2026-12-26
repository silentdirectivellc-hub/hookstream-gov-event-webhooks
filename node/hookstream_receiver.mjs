#!/usr/bin/env node
/**
 * HookStream Relays — Zero-Dependency Node.js ESM HMAC-SHA256 Webhook Receiver SDK.
 *
 * Uses built-in `node:crypto` (`timingSafeEqual`) and `node:http` with zero npm dependencies.
 *
 * Usage:
 *   # 1. Verify bundled live sample events offline:
 *   node node/hookstream_receiver.mjs --verify-sample samples/sample_events_10_2026-12-26.json
 *
 *   # 2. Start HTTP webhook receiver on port 8788:
 *   HOOKSTREAM_SIGNING_SECRET=whsec_hookstream_public_demo_2026 \
 *     node node/hookstream_receiver.mjs --serve --port 8788
 */
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";

export const DEFAULT_DEMO_SECRET = "whsec_hookstream_public_demo_2026";

/**
 * Deterministic recursive key-sorted compact JSON serializer matching Python's
 * `json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
 */
export function canonicalJsonString(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJsonString(item)).join(",") + "]";
  }
  const keys = Object.keys(value).sort();
  return (
    "{" +
    keys.map((k) => JSON.stringify(k) + ":" + canonicalJsonString(value[k])).join(",") +
    "}"
  );
}

export function computeSignature(rawBodyBuf, secret, timestamp) {
  const prefix = Buffer.from(`${timestamp}.`, "utf8");
  const digest = crypto
    .createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(Buffer.concat([prefix, rawBodyBuf]))
    .digest("hex");
  return `t=${timestamp},v1=${digest}`;
}

export function verifyHookStreamSignature(
  rawBodyBuf,
  signatureHeader,
  secret,
  toleranceSeconds = 300,
  nowTs = Math.floor(Date.now() / 1000)
) {
  if (!signatureHeader || !secret) {
    return { ok: false, reason: "missing_signature_or_secret" };
  }
  const parts = {};
  for (const seg of String(signatureHeader).split(",")) {
    const idx = seg.indexOf("=");
    if (idx > 0) {
      parts[seg.slice(0, idx).trim()] = seg.slice(idx + 1).trim();
    }
  }
  const tsStr = parts.t || "";
  const v1 = (parts.v1 || "").toLowerCase();
  if (!/^\d+$/.test(tsStr) || !/^[0-9a-f]{64}$/.test(v1)) {
    return { ok: false, reason: "malformed_signature_header" };
  }
  const ts = Number(tsStr);
  if (toleranceSeconds > 0 && Math.abs(nowTs - ts) > toleranceSeconds) {
    return { ok: false, reason: "timestamp_outside_tolerance" };
  }

  const expectedHex = crypto
    .createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(Buffer.concat([Buffer.from(`${ts}.`, "utf8"), rawBodyBuf]))
    .digest("hex");

  const expectedBuf = Buffer.from(expectedHex, "hex");
  const providedBuf = Buffer.from(v1, "hex");
  if (expectedBuf.length !== providedBuf.length || !crypto.timingSafeEqual(expectedBuf, providedBuf)) {
    return { ok: false, reason: "signature_mismatch" };
  }
  return { ok: true, reason: "verified" };
}

export function createReceiverServer(secret, toleranceSeconds = 300) {
  return http.createServer((req, res) => {
    if (req.method !== "POST") {
      res.writeHead(405, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: false, error: "method_not_allowed" }));
      return;
    }
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks);
      const sigHeader = req.headers["x-hookstream-signature"] || "";
      const eventId = req.headers["x-hookstream-event-id"] || "";
      const topic = req.headers["x-hookstream-topic"] || "";
      const result = verifyHookStreamSignature(rawBody, sigHeader, secret, toleranceSeconds);
      if (!result.ok) {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, error: result.reason }));
        return;
      }
      let parsed = {};
      try {
        parsed = JSON.parse(rawBody.toString("utf8"));
      } catch {
        parsed = {};
      }
      console.log(
        JSON.stringify({
          verified: true,
          event_id: eventId || parsed.event_id || "",
          topic: topic || parsed.topic || "",
          severity: parsed.severity || "",
          entity: parsed.entity || "",
          headline: parsed.headline || "",
        })
      );
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, verified: true, event_id: eventId }));
    });
  });
}

function verifySampleFile(samplePath, secret) {
  const doc = JSON.parse(fs.readFileSync(samplePath, "utf8"));
  const events = Array.isArray(doc) ? doc : doc.events || [];
  let verified = 0;
  let tamperRejected = 0;
  for (const ev of events) {
    const sig = ev?.webhook_headers?.["X-HookStream-Signature"] || "";
    const core = { ...ev };
    delete core.webhook_headers;
    const rawBuf = Buffer.from(canonicalJsonString(core), "utf8");
    const res = verifyHookStreamSignature(rawBuf, sig, secret, 0);
    if (res.ok) verified += 1;
    const tampered = verifyHookStreamSignature(Buffer.concat([rawBuf, Buffer.from(" ")]), sig, secret, 0);
    if (!tampered.ok) tamperRejected += 1;
  }
  return {
    ok: events.length > 0 && verified === events.length && tamperRejected === events.length,
    events_checked: events.length,
    verified,
    tamper_rejected: tamperRejected,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const getArg = (flag, fallback = "") => {
    const idx = args.indexOf(flag);
    return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : fallback;
  };
  const secret = getArg("--secret", process.env.HOOKSTREAM_SIGNING_SECRET || DEFAULT_DEMO_SECRET);
  const samplePath = getArg("--verify-sample", "");

  if (samplePath) {
    const result = verifySampleFile(samplePath, secret);
    console.log(JSON.stringify(result, null, 2));
    process.exit(result.ok ? 0 : 1);
  } else if (args.includes("--serve")) {
    const host = getArg("--host", "127.0.0.1");
    const port = Number(getArg("--port", "8788"));
    const srv = createReceiverServer(secret);
    srv.listen(port, host, () => {
      console.log(`HookStream Node receiver listening on http://${host}:${port}/webhooks/hookstream`);
    });
  } else {
    console.log("Usage: node node/hookstream_receiver.mjs --verify-sample <path> | --serve [--port 8788]");
    process.exit(2);
  }
}
