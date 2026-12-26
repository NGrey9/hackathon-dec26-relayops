// Spec-exact Twilio Request Signature (HMAC-SHA1) verification & safe TwiML generator
// for Twilio <Connect><ConversationRelay ... /></Connect>.

import crypto from "node:crypto";

export function escapeXml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Compute official Twilio X-Twilio-Signature (HMAC-SHA1 over URL + lexicographically sorted POST params).
 * Reference: https://www.twilio.com/docs/usage/webhooks/webhooks-security
 */
export function computeTwilioSignature(authToken, fullUrl, params = {}) {
  const keys = Object.keys(params || {}).sort();
  let payload = String(fullUrl);
  for (const key of keys) {
    payload += key + String(params[key] ?? "");
  }
  return crypto.createHmac("sha1", String(authToken)).update(payload, "utf8").digest("base64");
}

/**
 * Constant-time verification of X-Twilio-Signature header.
 */
export function verifyTwilioSignature({ authToken, signatureHeader, fullUrl, params = {} }) {
  if (!authToken || !signatureHeader || !fullUrl) {
    return false;
  }
  const expected = computeTwilioSignature(authToken, fullUrl, params);
  const expectedBuf = Buffer.from(expected, "utf8");
  const actualBuf = Buffer.from(String(signatureHeader).trim(), "utf8");
  if (expectedBuf.length !== actualBuf.length) {
    return false;
  }
  return crypto.timingSafeEqual(expectedBuf, actualBuf);
}

/**
 * Build valid TwiML XML attaching the call to our ConversationRelay WebSocket endpoint.
 */
export function buildConversationRelayTwiml({
  wsUrl,
  welcomeGreeting = "RelayOps on-call dispatch online. Critical alert on checkout API: p99 latency at 2,480 milliseconds and 14.4x error budget burn after release v2.18.4. Say status, roll back, drain, or interrupt me anytime.",
  ttsProvider = "elevenlabs",
  voice = "UgBBYS2sOqTuMpoF3BR0",
  transcriptionProvider = "deepgram",
  language = "en-US",
  hints = "checkout-api,payments-gateway,auth-edge,ledger-db,rollback,failover,drain,status,SEV-1,Vietnamese",
  customParameters = {},
}) {
  const paramTags = Object.entries(customParameters || {})
    .filter(([k, v]) => k && v !== undefined && v !== null)
    .map(([k, v]) => `      <Parameter name="${escapeXml(k)}" value="${escapeXml(v)}" />`)
    .join("\n");

  const inner = paramTags ? `\n${paramTags}\n    ` : "";
  return [
    `<?xml version="1.0" encoding="UTF-8"?>`,
    `<Response>`,
    `  <Connect>`,
    `    <ConversationRelay`,
    `      url="${escapeXml(wsUrl)}"`,
    `      welcomeGreeting="${escapeXml(welcomeGreeting)}"`,
    `      ttsProvider="${escapeXml(ttsProvider)}"`,
    `      voice="${escapeXml(voice)}"`,
    `      transcriptionProvider="${escapeXml(transcriptionProvider)}"`,
    `      language="${escapeXml(language)}"`,
    `      interruptible="any"`,
    `      dtmfDetection="true"`,
    `      hints="${escapeXml(hints)}"`,
    `    >${inner}</ConversationRelay>`,
    `  </Connect>`,
    `</Response>`,
  ].join("\n");
}

/**
 * Derive wss:// WebSocket URL from PUBLIC_BASE_URL or incoming HTTP Host/X-Forwarded-Proto headers.
 */
export function resolveRelayWsUrl({ publicBaseUrl, hostHeader, forwardedProto, wsPath = "/ws/relay" }) {
  const base = String(publicBaseUrl || "").trim();
  if (base) {
    const parsed = new URL(base);
    const wsProto = parsed.protocol === "http:" ? "ws:" : "wss:";
    return `${wsProto}//${parsed.host}${wsPath}`;
  }
  const safeHost = String(hostHeader || "127.0.0.1:8787").replace(/[^a-zA-Z0-9.:_-]/g, "");
  const proto = String(forwardedProto || "").toLowerCase() === "http" ? "ws:" : "wss:";
  return `${proto}//${safeHost}${wsPath}`;
}
