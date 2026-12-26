# Twilio Voice AI Hackathon — Submission Dossier (`RelayOps`)

- **Hackathon:** **Twilio Voice AI Hackathon** (`https://twilio.devpost.com/`)
- **Track:** **Track 1: The Voice AI Agent** (`$7,500` 1st / `$3,000` 2nd / `6 × $1,500` Honorable Mentions — **`$30,000 USD` pure cash pool**)
- **Deadline:** January 25, 2027, 5:00 PM PT
- **Eligibility & Cost Verified:** Open globally to adults (Vietnam 100% eligible); free Twilio hackathon promo code available via Devpost Resources (`$0.00` out-of-pocket); MIT Open-Source License.
- **Repository:** `https://github.com/NGrey9/hackathon-dec26-relayops`
- **Live Browser Simulator Demo:** `https://ngrey9.github.io/nhannt-studio/demos/relayops-voice-ai/`
- **Builder:** Thanh Nhan Nguyen (`NGrey9`, NhanNT Studio, Vietnam, GMT+7)

---

## 1. Devpost Official-Rules Triage Log (Verified Dec 26, 2026)
- `checkpoint-x-lineage.devpost.com` (`$25,563`) — **SKIPPED (Eligibility Disqualified):** Strictly restricted to students aged **13–18** only.
- `csai-research-winter-26.devpost.com` (`$1,000`) — **SKIPPED (Eligibility Disqualified):** Student-only Cal Poly SLO academic research competition.
- **`twilio.devpost.com` (`$30,000 USD` Pure Cash, 10 Cash Winners) — SELECTED:** Adult global eligibility (Vietnam verified eligible), 10 pure-cash prizes (`2 × $7.5k`, `2 × $3k`, `6 × $1.5k`), free promo credits via Devpost, and deep engineering alignment with real-time WebSocket protocols & SRE reliability systems.

---

## 2. Devpost Submission Copy (Ready to Paste)

### Inspiration
When an on-call SRE gets paged at 3:14 AM away from a laptop, squinting at dashboards or typing CLI rollbacks on a smartphone is stressful and error-prone. Conversely, connecting a raw voice LLM directly to production deployments is terrifying—a hallucinated tool call or stray background noise should never trigger a production rollback. **RelayOps** solves both problems by turning any ordinary PSTN phone into a hands-free, hardware-keypad-authenticated incident command bridge powered by **Twilio ConversationRelay**.

### What It Does
- **Instant Voice Incident Brief:** Answers inbound or triggers outbound Twilio PSTN calls via `<Connect><ConversationRelay>`, briefing the engineer immediately on active SEV-1 latency (`2,480ms p99`), error-budget burn (`14.4×`), and root-cause commit telemetry.
- **Mid-Sentence Barge-In Interruption:** Listens for Twilio's `interrupt` WebSocket event and immediately aborts the active LLM/token stream via `AbortController`, logging cutoff latency (`ms`) in the live operator console.
- **Dual-Channel DTMF Hardware Keypad Safety Gate:** Voice commands can query telemetry or *stage* destructive runbooks (`rollback_checkout`, `drain_us_east`), but execution is strictly locked behind a constant-time verified **4-digit phone keypad DTMF PIN** (`dtmf` events) with 3-strike lockout and instant `*` cancellation.
- **Live Bilingual Language Switch & SHA-256 Handoff:** Switches seamlessly mid-call between `en-US` and `vi-VN` via Twilio `{ type: "language" }` frames, seals every call event in a tamper-evident SHA-256 hash chain, and emits structured `handoffData` on `{ type: "end" }`.

### How We Built It
- **Backend (`server/`):** Lightweight Node.js 22+ ESM HTTP + RFC-6455 WebSocket server (`ws`) with spec-exact `X-Twilio-Signature` HMAC-SHA1 verification (`crypto.timingSafeEqual`), XML-escaped `<ConversationRelay>` TwiML generator, outbound Twilio REST call trigger, optional BYOK OpenAI-compatible SSE streaming with `AbortSignal`, and a deterministic grounded Local Dispatch Engine.
- **Mission Control Console (`public/`):** Zero-framework responsive browser console featuring live ConversationRelay JSON wire inspection, SVG p99 latency telemetry, an interactive DTMF phone keypad, SHA-256 audit viewer, and Markdown post-call handoff export.

---

## 3. Ready-to-Record 2.5-Minute Demo Video Script (< 3 min Requirement)
1. **0:00–0:25 — The 3:14 AM On-Call Problem:** Show Mission Control live with `INC-2026-4918 · SEV-1` (`checkout-api` `2,480ms p99`, `14.4×` burn). Trigger an outbound Twilio call to your phone (or dial your Twilio number!).
2. **0:25–0:55 — Live Twilio ConversationRelay Call & Mid-Sentence Barge-In:** Put phone on speaker as RelayOps delivers the welcome brief. **Interrupt mid-sentence**: *"Hold on, what's the root cause?"* Point at the live console showing the `IN interrupt` JSON frame aborting the active TTS token stream in real time!
3. **0:55–1:45 — Dual-Channel DTMF Safety Gate:** Say *"Roll back checkout API to v2.18.3."* RelayOps refuses to execute by voice alone and prompts for the 4-digit keypad PIN. First punch a wrong PIN (`1-1-1-1`) to show live rejection + audit log; then punch `4-8-2-9` on the phone keypad! Watch `checkout-api` roll back to `v2.18.3`, p99 plunge from `2,480ms -> 138ms` on the live SVG chart, and the SHA-256 chain seal!
4. **1:45–2:20 — Bilingual Switch + Clean Handoff:** Say *"Switch to Vietnamese"* (showing Twilio `{ type: "language", ttsLanguage: "vi-VN" }`), then *"Close the bridge"* to emit `{ type: "end", handoffData }` and export the `.md` post-call audit dossier!
