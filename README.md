# HookStream Relays — SEC EDGAR & openFDA HMAC-SHA256 Webhook Receiver SDK

Zero-dependency **Python 3** and **Node.js ESM** webhook receiver SDKs, live 50-event regulatory dataset, and HMAC-SHA256 signature verification reference for **HookStream Relays**.

- **Live Event Explorer & Browser HMAC Tester:** [https://bm20-hookstream.pages.dev/](https://bm20-hookstream.pages.dev/)
- **Live JSON Feed (2026-12-26):** [`live_events_2026-12-26.json`](https://bm20-hookstream.pages.dev/live_events_2026-12-26.json)
- **Live 50-Row Sample CSV:** [`samples/hookstream_sample_50_2026-12-26.csv`](samples/hookstream_sample_50_2026-12-26.csv)

---

## Snapshot Metrics (2026-12-26)

| Stream Topic | Source Endpoint | Live Events in Feed |
| :--- | :--- | ---: |
| `sec.edgar.form_8k` | SEC EDGAR EFTS Form 8-K | 35 |
| `sec.edgar.form_4_insider` | SEC EDGAR EFTS Form 4 + XML (`P` buys prioritized) | 35 (6 open-market buys) |
| `fda.enforcement.food_recall` | openFDA Food Enforcement Recalls | 25 |
| `fda.enforcement.drug_recall` | openFDA Drug Enforcement Recalls | 25 |
| **Total normalized signed payloads** | **4 live public feeds** | **120** (45 critical) |

---

## Webhook Signing Specification (`X-HookStream-Signature`)

Every push delivery is signed using **HMAC-SHA256** over `"<unix_timestamp>.<canonical_compact_sorted_json>"`:

```http
POST /webhooks/hookstream HTTP/1.1
Content-Type: application/json; charset=utf-8
X-HookStream-Event-Id: evt_sec8k_...
X-HookStream-Topic: sec.edgar.form_8k
X-HookStream-Timestamp: 1766750400
X-HookStream-Signature: t=1766750400,v1=<64-char-hex-hmac-sha256>
X-HookStream-Schema: 2026-12-26
```

Verification rules (fail-closed):
1. Parse `t` (Unix epoch seconds) and `v1` (64-char lowercase hex) from `X-HookStream-Signature`.
2. Reject deliveries outside a `300`-second replay window (`abs(now - t) > 300`).
3. Compute `HMAC_SHA256(secret, f"{t}." + raw_request_body)` and compare with constant-time equality (`hmac.compare_digest` in Python / `crypto.timingSafeEqual` in Node.js).

---

## Quickstart

### Python 3 (stdlib only, zero `pip install`)

```bash
# Verify the 10 live signed sample events offline (includes tamper-rejection test)
python3 python/hookstream_receiver.py --verify-sample samples/sample_events_10_2026-12-26.json

# Start a live verifying HTTP webhook receiver on port 8787
HOOKSTREAM_SIGNING_SECRET=whsec_hookstream_public_demo_2026 \
  python3 python/hookstream_receiver.py --serve --port 8787
```

### Node.js ESM (built-in `node:crypto` + `node:http`, zero `npm install`)

```bash
# Verify the 10 live signed sample events offline (includes tamper-rejection test)
node node/hookstream_receiver.mjs --verify-sample samples/sample_events_10_2026-12-26.json

# Start a live verifying HTTP webhook receiver on port 8788
HOOKSTREAM_SIGNING_SECRET=whsec_hookstream_public_demo_2026 \
  node node/hookstream_receiver.mjs --serve --port 8788
```

---

## Live Sample Preview (8 of 50 rows in `samples/hookstream_sample_50_2026-12-26.csv`)

| Date | Topic | Severity | Entity | Headline |
| :--- | :--- | :--- | :--- | :--- |
| `2026-12-23` | `sec.edgar.form_8k` | `critical` | Bicara Therapeutics Inc. | BCAX — Bicara Therapeutics Inc.: 1.01 Entry into a Material Definitive Agreement |
| `2026-12-23` | `sec.edgar.form_8k` | `critical` | Sinclair, Inc. | SBGI — Sinclair, Inc.: 2.01 Completion of Acquisition or Disposition of Assets |
| `2026-12-23` | `sec.edgar.form_8k` | `critical` | Angel Studios, Inc. | ANGX — Angel Studios, Inc.: 5.02 Departure/Election of Directors or Principal Officers |
| `2026-12-23` | `sec.edgar.form_8k` | `critical` | Sable Offshore Corp. | SOC — Sable Offshore Corp.: 1.01 Entry into a Material Definitive Agreement |
| `2026-12-23` | `sec.edgar.form_8k` | `critical` | Longevity Diversified Holdings, Inc. | LGVT — Longevity Diversified Holdings, Inc.: 5.02 Departure/Election of Directors or Principal Officers |
| `2026-12-23` | `sec.edgar.form_8k` | `critical` | Keel Infrastructure Corp. | KEEL — Keel Infrastructure Corp.: 5.02 Departure/Election of Directors or Principal Officers |
| `2026-12-23` | `sec.edgar.form_8k` | `critical` | Robinhood Markets, Inc. | HOOD — Robinhood Markets, Inc.: 5.02 Departure/Election of Directors or Principal Officers |
| `2026-12-23` | `sec.edgar.form_8k` | `critical` | Trulieve Cannabis Corp. | TRLV — Trulieve Cannabis Corp.: 5.02 Departure/Election of Directors or Principal Officers |

---

## Managed Relay & Metered Pricing

- **Open-Source Receiver SDK & 50-Event Sample:** `$0` (MIT license in this repo)
- **Stripe Managed Push-Webhook Relay (`qc_49` / `ltv_49`):** **`$49/mo`** — Dedicated polling across SEC EDGAR 8-K, Form 4 Insider Buys, and openFDA Food & Drug recalls, exponential retry queue, dead-letter inspection, and dedicated per-endpoint HMAC secrets. Provision at [https://bm20-hookstream.pages.dev/#pricing](https://bm20-hookstream.pages.dev/#pricing).
- **x402 Base USDC Metered Relay:** **`$0.05/event`** (`50000` atomic units on Base `eip155:8453`, USDC contract `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, pay-to `0xb5d71eB58FaD6f6d6Ff0Cbc47689732DEbd549AE`) for autonomous agents and low-volume compliance desks with zero monthly commitment.

---

## Non-Government Entity Disclosure (FTC 16 CFR 461.2)

HookStream Relays is operated by **Silent Directive LLC**, an independent private commercial data and webhook relay provider. It is **not affiliated with, endorsed by, or an official service of** the U.S. Securities and Exchange Commission (SEC), the U.S. Food and Drug Administration (FDA), or any federal or state government agency. Original public filings and enforcement notices remain available free of charge directly at [sec.gov](https://www.sec.gov/) and [open.fda.gov](https://open.fda.gov/).
