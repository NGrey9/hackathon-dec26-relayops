// Pure Twilio ConversationRelay WebSocket Protocol Session Handler.
// Handles: setup, prompt (partial + final), interrupt (AbortController barge-in), dtmf, error.
// Emits:   text (token streaming with `last`), language, end (with structured handoffData).

import { streamVoiceReply } from "./llm_router.mjs";

export class ConversationRelaySession {
  constructor({
    store,
    sendFrame,
    onEvent = () => {},
    llmConfig = {},
    chunkDelayMs = 18,
    fetchImpl = globalThis.fetch,
  }) {
    this.store = store;
    this.sendFrame = sendFrame;
    this.onEvent = onEvent;
    this.llmConfig = llmConfig;
    this.chunkDelayMs = chunkDelayMs;
    this.fetchImpl = fetchImpl;

    this.sessionId = null;
    this.callSid = null;
    this.from = null;
    this.to = null;
    this.language = "en-US";
    this.partialPrompt = "";
    this.history = [];
    this.activeAbort = null;
    this.activeTurnId = 0;
    this.interruptCount = 0;
    this.turnCount = 0;
    this.lastInterruptSummary = null;
  }

  emitFrame(frame) {
    this.sendFrame(frame);
    this.onEvent({ direction: "outbound", frame, timestamp: new Date().toISOString() });
  }

  abortActiveTurn(reason = "barge_in") {
    if (this.activeAbort && !this.activeAbort.signal.aborted) {
      this.activeAbort.abort(reason);
      return true;
    }
    return false;
  }

  async handleInboundMessage(raw) {
    let msg;
    try {
      msg = typeof raw === "string" ? JSON.parse(raw) : raw;
    } catch {
      this.onEvent({ direction: "error", error: "Malformed JSON frame", timestamp: new Date().toISOString() });
      return { ok: false, error: "Malformed JSON frame" };
    }
    if (!msg || typeof msg.type !== "string") {
      return { ok: false, error: "Missing ConversationRelay message type" };
    }

    this.onEvent({ direction: "inbound", frame: msg, timestamp: new Date().toISOString() });

    switch (msg.type) {
      case "setup": {
        this.sessionId = msg.sessionId || `VX_LOCAL_${Date.now()}`;
        this.callSid = msg.callSid || `CA_LOCAL_${Date.now()}`;
        this.from = msg.from || "unknown";
        this.to = msg.to || "unknown";
        this.store.appendAudit({
          action: "call.connected",
          actor: this.from,
          outcome: "live_relay",
          detail: `ConversationRelay session ${this.sessionId} established (CallSid ${this.callSid})`,
        });
        return { ok: true, handled: "setup", sessionId: this.sessionId, callSid: this.callSid };
      }

      case "prompt": {
        const chunk = String(msg.voicePrompt || "");
        const isLast = msg.last !== false;
        if (!isLast) {
          this.partialPrompt = `${this.partialPrompt} ${chunk}`.trim();
          return { ok: true, handled: "prompt_partial", buffered: this.partialPrompt };
        }
        const fullPrompt = `${this.partialPrompt} ${chunk}`.trim();
        this.partialPrompt = "";
        if (!fullPrompt) {
          return { ok: true, handled: "prompt_empty" };
        }
        return this.processFinalPrompt(fullPrompt);
      }

      case "interrupt": {
        const wasStreaming = this.abortActiveTurn("twilio_interrupt");
        this.interruptCount += 1;
        this.lastInterruptSummary = {
          utteranceUntilInterrupt: String(msg.utteranceUntilInterrupt || ""),
          durationUntilInterruptMs: Number(msg.durationUntilInterruptMs || 0),
          abortedActiveStream: wasStreaming,
          at: new Date().toISOString(),
        };
        this.store.appendAudit({
          action: "call.barge_in_interrupt",
          actor: this.from || "caller",
          outcome: wasStreaming ? "stream_aborted" : "idle_interrupt",
          detail: `Caller barged in after ${this.lastInterruptSummary.durationUntilInterruptMs}ms`,
        });
        return { ok: true, handled: "interrupt", abortedActiveStream: wasStreaming };
      }

      case "dtmf": {
        const digit = String(msg.digit || "");
        // DTMF input interrupts any active outbound TTS stream cleanly
        this.abortActiveTurn("dtmf_input");
        const res = this.store.submitDtmfDigit(digit, this.from || "caller-dtmf");
        if (res.voiceMessage) {
          this.emitFrame({
            type: "text",
            token: res.voiceMessage,
            last: true,
            interruptible: true,
            preemptible: true,
          });
          this.history.push({ role: "assistant", content: res.voiceMessage });
        }
        return { ok: true, handled: "dtmf", digit, result: res };
      }

      case "error": {
        this.abortActiveTurn("twilio_error");
        this.store.appendAudit({
          action: "call.relay_error",
          actor: "twilio-relay",
          outcome: "error",
          detail: String(msg.description || msg.message || "ConversationRelay error"),
        });
        return { ok: true, handled: "error" };
      }

      default:
        return { ok: true, handled: "ignored", type: msg.type };
    }
  }

  async processFinalPrompt(transcript) {
    this.abortActiveTurn("superseded_by_new_prompt");
    const turnId = ++this.activeTurnId;
    const controller = new AbortController();
    this.activeAbort = controller;
    this.turnCount += 1;
    this.history.push({ role: "user", content: transcript });

    const startedAt = Date.now();
    let firstTokenMs = null;

    const reply = await streamVoiceReply({
      transcript,
      store: this.store,
      language: this.language,
      history: this.history,
      llmConfig: this.llmConfig,
      signal: controller.signal,
      chunkDelayMs: this.chunkDelayMs,
      fetchImpl: this.fetchImpl,
      onToken: (token, last) => {
        if (turnId !== this.activeTurnId || controller.signal.aborted) return;
        if (firstTokenMs === null) firstTokenMs = Date.now() - startedAt;
        this.emitFrame({
          type: "text",
          token,
          last: Boolean(last),
          interruptible: true,
          preemptible: true,
        });
      },
    });

    if (reply.languageChange && !reply.aborted) {
      this.language = reply.languageChange;
      this.emitFrame({
        type: "language",
        ttsLanguage: this.language,
        transcriptionLanguage: this.language,
      });
    }

    if (reply.fullText) {
      this.history.push({
        role: "assistant",
        content: reply.aborted ? `${reply.fullText} [interrupted]` : reply.fullText,
      });
    }

    if (reply.shouldEnd && !reply.aborted) {
      const snap = this.store.getSnapshot();
      this.emitFrame({
        type: "end",
        handoffData: JSON.stringify({
          incidentId: snap.incident.incidentId,
          severity: snap.incident.severity,
          activeRelease: snap.incident.activeRelease,
          p99LatencyMs: snap.incident.p99LatencyMs,
          auditEntries: snap.auditLog.length,
          auditChainValid: snap.auditChainValid,
        }),
      });
    }

    if (this.activeAbort === controller) {
      this.activeAbort = null;
    }

    return {
      ok: true,
      handled: "prompt",
      turnId,
      engine: reply.engine,
      intent: reply.intent,
      aborted: reply.aborted,
      firstTokenMs: firstTokenMs ?? Date.now() - startedAt,
      fullText: reply.fullText,
    };
  }
}
