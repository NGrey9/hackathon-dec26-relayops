// Streaming Voice Response Router for RelayOps:
// 1. Live BYOK OpenAI-compatible SSE streaming (when LLM_API_KEY is configured) with AbortSignal barge-in!
// 2. Honest deterministic Local Dispatch Engine fallback when running $0 keyless.

export function classifyVoiceIntent(transcript) {
  const txt = String(transcript || "").toLowerCase();

  if (/\b(vietnamese|tiếng việt|tieng viet|chuyển sang tiếng việt)\b/.test(txt)) {
    return { type: "switch_language", language: "vi-VN" };
  }
  if (/\b(english|tiếng anh|switch back to english)\b/.test(txt)) {
    return { type: "switch_language", language: "en-US" };
  }
  if (/\b(hang up|goodbye|close the bridge|end call|all clear|kết thúc cuộc gọi)\b/.test(txt)) {
    return { type: "end_call" };
  }

  // Negation / hold guard: NEVER stage or run a mutation when caller says "do not roll back", "wait", "hold off", etc.
  const hasNegation = /\b(don'?t|do not|hold off|not yet|stop|avoid|đừng|không)\b/.test(txt);
  const mentionsMutation = /\b(roll\s*back|revert|v2\.18\.3|drain|failover|fail over|pool|pgbouncer|shed|escalate|hoàn tác|chuyển vùng)\b/.test(txt);
  if (/\b(cancel|abort|never mind|hủy)\b/.test(txt)) {
    return { type: "cancel_pending" };
  }
  if (hasNegation && mentionsMutation) {
    return { type: "hold_no_action" };
  }

  // Diagnostic & root-cause questions MUST be checked BEFORE non-destructive runbooks
  // so questions like "What happened to the database?" never trigger mutations!
  if (/\b(root cause|why|what happened|what is wrong|explain|commit|logs|diagnos|nguyên nhân)\b/.test(txt)) {
    return { type: "root_cause" };
  }

  if (/\b(roll\s*back|revert|v2\.18\.3|previous release|hoàn tác)\b/.test(txt)) {
    return { type: "stage_runbook", runbookId: "rollback_checkout" };
  }
  if (/\b(drain|failover|fail over|eu-west|shift traffic|chuyển vùng)\b/.test(txt)) {
    return { type: "stage_runbook", runbookId: "drain_us_east" };
  }
  if (
    /\b(enable|apply|turn on|scale|cap|shed|activate)\b.*\b(pool|pgbouncer|retries|db|database|ledger)\b/.test(txt) ||
    /\b(pgbouncer|shed retries)\b/.test(txt)
  ) {
    return { type: "stage_runbook", runbookId: "scale_db_pool" };
  }
  if (/\b(escalate|page secondary|war room|call backup)\b/.test(txt)) {
    return { type: "stage_runbook", runbookId: "page_secondary" };
  }
  return { type: "status" };
}

/**
 * Split a spoken response into crisp low-latency speech-friendly chunks so Twilio TTS
 * begins speaking within milliseconds while supporting instant mid-utterance barge-in abort.
 */
export function chunkTextForVoiceStream(text, maxWordsPerChunk = 5) {
  const words = String(text || "").trim().split(/\s+/).filter(Boolean);
  if (words.length === 0) return [];
  const chunks = [];
  for (let i = 0; i < words.length; i += maxWordsPerChunk) {
    const slice = words.slice(i, i + maxWordsPerChunk).join(" ");
    chunks.push(i + maxWordsPerChunk < words.length ? `${slice} ` : slice);
  }
  return chunks;
}

/**
 * Stream tokens either from a real OpenAI-compatible SSE endpoint (when LLM_API_KEY is set)
 * OR deterministically from the grounded Local Dispatch Engine.
 * Honors AbortSignal immediately so Twilio `interrupt` halts token generation mid-sentence
 * without ever throwing an unhandled AbortError.
 */
export async function streamVoiceReply({
  transcript,
  store,
  language = "en-US",
  history = [],
  llmConfig = {},
  signal,
  onToken,
  chunkDelayMs = 18,
  fetchImpl = globalThis.fetch,
}) {
  const intent = classifyVoiceIntent(transcript);

  // Deterministic safety & tool-execution intents are ALWAYS grounded in IncidentStore
  // (LLM never bypasses the hardware DTMF PIN gate for destructive mutations!).
  let groundedText = null;
  let meta = { intent: intent.type, engine: "LOCAL_DISPATCH_ENGINE", languageChange: null, shouldEnd: false };

  if (intent.type === "switch_language") {
    meta.languageChange = intent.language;
    groundedText =
      intent.language === "vi-VN"
        ? "Đã chuyển sang tiếng Việt. " + store.getSpokenStatusSummary("vi-VN")
        : "Switched back to English. " + store.getSpokenStatusSummary("en-US");
  } else if (intent.type === "end_call") {
    meta.shouldEnd = true;
    const snap = store.getSnapshot();
    groundedText = `Closing RelayOps voice bridge. Incident ${snap.incident.incidentId} status is ${snap.incident.severity} with ${snap.auditLog.length} sealed SHA-256 audit entries. Stay safe.`;
  } else if (intent.type === "cancel_pending") {
    const res = store.submitDtmfDigit("*", "caller-voice");
    groundedText = res.voiceMessage;
  } else if (intent.type === "hold_no_action") {
    groundedText = "Understood, holding off. No production runbook has been staged or executed. Say status or root cause whenever ready.";
  } else if (intent.type === "stage_runbook") {
    const res = store.stageRunbook(intent.runbookId, "caller-voice");
    groundedText = res.voiceMessage;
  } else if (intent.type === "root_cause") {
    groundedText = String(language).toLowerCase().startsWith("vi")
      ? "Nguyên nhân gốc nằm ở bản phát hành v2.18.4 commit 9c4f21a gây nghẽn kết nối N+1 trên checkout API, đẩy kết nối ledger DB lên 91 phần trăm. Nên hoàn tác về v2.18.3 ngay lập tức."
      : "Root cause points to commit 9c4f21a in checkout API v2.18.4, which introduced an N-plus-one pool lock driving ledger DB connections to 91 percent. Recommend rolling back checkout API to v2.18.3.";
  } else if (llmConfig?.apiKey && llmConfig?.baseUrl) {
    // Live BYOK LLM streaming for open-ended diagnostic questions!
    meta.engine = "LIVE_LLM_STREAM";
    const snap = store.getSnapshot();
    const systemPrompt = [
      "You are RelayOps, an ultra-concise voice on-call SRE dispatcher speaking over a live phone call.",
      "Keep replies under 42 words, plain spoken English (no markdown, no bullet symbols, no URLs).",
      `Live cluster state: ${JSON.stringify(snap.incident)}.`,
      "Never claim a rollback or failover executed unless confirmed via DTMF keypad PIN.",
    ].join(" ");

    let fullText = "";
    try {
      const resp = await fetchImpl(`${String(llmConfig.baseUrl).replace(/\/$/, "")}/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${llmConfig.apiKey}`,
        },
        body: JSON.stringify({
          model: llmConfig.model || "gpt-4o-mini",
          stream: true,
          max_tokens: 120,
          temperature: 0.2,
          messages: [
            { role: "system", content: systemPrompt },
            ...history.slice(-6),
            { role: "user", content: transcript },
          ],
        }),
        signal,
      });

      if (resp.ok && resp.body) {
        const reader = resp.body.getReader();
        const decoder = new TextDecoder();
        let carry = "";
        try {
          while (true) {
            if (signal?.aborted) break;
            const { value, done } = await reader.read();
            if (done) break;
            carry += decoder.decode(value, { stream: true });
            const lines = carry.split("\n");
            carry = lines.pop() || "";
            for (const line of lines) {
              if (!line.startsWith("data:")) continue;
              const raw = line.slice(5).trim();
              if (!raw || raw === "[DONE]") continue;
              try {
                const parsed = JSON.parse(raw);
                const delta = parsed.choices?.[0]?.delta?.content || "";
                if (delta && !signal?.aborted) {
                  fullText += delta;
                  onToken(delta, false);
                }
              } catch {
                // ignore non-JSON keepalive lines
              }
            }
          }
        } finally {
          try {
            reader.releaseLock();
          } catch {
            // ignore already-released reader
          }
        }
        if (!signal?.aborted) {
          onToken("", true);
        }
        return { ...meta, fullText: fullText.trim(), aborted: Boolean(signal?.aborted) };
      }
    } catch (err) {
      if (signal?.aborted || err?.name === "AbortError") {
        return { ...meta, fullText: fullText.trim(), aborted: true };
      }
      // Non-abort network/provider error falls back cleanly below
    }
    meta.engine = "LOCAL_DISPATCH_ENGINE";
    groundedText = store.getSpokenStatusSummary(language);
  } else {
    groundedText = store.getSpokenStatusSummary(language);
  }

  const chunks = chunkTextForVoiceStream(groundedText, 5);
  let emitted = "";
  for (let i = 0; i < chunks.length; i += 1) {
    if (signal?.aborted) {
      return { ...meta, fullText: emitted.trim(), aborted: true };
    }
    const isLast = i === chunks.length - 1;
    emitted += chunks[i];
    onToken(chunks[i], isLast);
    if (!isLast && chunkDelayMs > 0) {
      await new Promise((resolve) => {
        const t = setTimeout(resolve, chunkDelayMs);
        signal?.addEventListener(
          "abort",
          () => {
            clearTimeout(t);
            resolve();
          },
          { once: true },
        );
      });
    }
  }
  return { ...meta, fullText: emitted.trim(), aborted: Boolean(signal?.aborted) };
}
