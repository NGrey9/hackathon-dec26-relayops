# RelayOps — Voice-Native On-Call Incident Dispatcher & DTMF-Gated Runbook Hotline

> Built for the **Twilio Voice AI Hackathon** (`https://twilio.devpost.com/` · **Track 1: The Voice AI Agent** · `$30,000 USD` cash pool) — real-time **Twilio ConversationRelay** WebSocket server, `X-Twilio-Signature` HMAC-SHA1 verification, instant `AbortController` barge-in cancellation, hardware-keypad **DTMF PIN authorization** before destructive production mutations, and SHA-256 audit receipts.

## Why RelayOps?
When an on-call SRE gets paged at 3:14 AM away from a laptop, typing `kubectl` commands on a phone screen is slow and error-prone — yet letting a pure voice LLM execute production rollbacks without verification risks catastrophic hallucinations or background-noise misfires.

**RelayOps** bridges that gap over a regular PSTN phone call powered by **Twilio ConversationRelay**:
1. **Real-Time ConversationRelay Protocol (`server/relay_protocol.mjs`):** Handles `setup`, partial/final `prompt`, `interrupt`, `dtmf`, and `error` frames, streaming chunked `{ type: "text", token, last }` responses with optional BYOK OpenAI-compatible SSE streaming (`LLM_API_KEY`) or an ultra-low-latency grounded **Local Dispatch Engine** (`$0` keyless).
2. **Instant Mid-Sentence Barge-In (`AbortController`):** Incoming Twilio `interrupt` events immediately abort active LLM/stream generators mid-sentence, cutting wasted TTS latency to milliseconds.
3. **Dual-Channel DTMF Hardware Keypad Safety Gate (`server/incident_store.mjs`):** Voice commands can inspect metrics, diagnose root cause, or **stage** destructive actions (`rollback_checkout`, `drain_us_east`), but execution is strictly gated on a constant-time verified **4-digit phone keypad DTMF PIN** (`dtmf` digits) with automatic 3-strike lockout (`*` cancels anytime).
4. **Live Language Switching & Structured Call Handoff:** Mid-call `en-US` ↔ `vi-VN` switching via Twilio `{ type: "language" }` frames and `{ type: "end", handoffData }` JSON incident resolution payloads.
5. **Production Webhook Security & Outbound PSTN Trigger (`server/twilio_security.mjs`, `server/index.mjs`):** Constant-time `X-Twilio-Signature` HMAC-SHA1 validation on `POST /twiml`, safe XML escaping, hardened static hosting, and `POST /api/calls/outbound` to place real outbound Twilio incident pages directly to a judge's phone.

## Quick Start (Node.js 20+)
```bash
npm install
npm test        # Run full automated security, protocol, DTMF, and live WS test suite
npm start       # Launch http://127.0.0.1:8787 (Mission Control + POST /twiml + WS /ws/relay)
```

## 5-Minute Live Twilio PSTN Setup ($0 via Devpost Hackathon Promo Code)
1. Claim a free Twilio promo code from the **Twilio Voice AI Hackathon** Devpost Resources tab and claim a Twilio Voice phone number.
2. Copy `.env.example` to `.env` and populate `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_PHONE_NUMBER`, and `PUBLIC_BASE_URL` (via `ngrok http 8787` or Render free tier).
3. In the Twilio Console, set your phone number's **A Call Comes In** Voice Webhook (`HTTP POST`) to `https://<your-public-host>/twiml`.
4. Dial your Twilio phone number (or trigger an outbound incident call from Tab **TwiML & Call** in the Mission Control UI!).

## License
Released under the [MIT License](./LICENSE).
