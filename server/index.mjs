#!/usr/bin/env node
// RelayOps Production HTTP + Twilio ConversationRelay WebSocket Server.
// Endpoints:
//   POST /twiml               - Twilio Voice webhook returning <Connect><ConversationRelay .../></Connect>
//   GET  /api/twiml-preview   - Read-only TwiML preview for the operator console
//   GET  /api/health          - Honest live server/Twilio/LLM capability status
//   GET  /api/state           - Current IncidentStore snapshot & SHA-256 audit chain
//   POST /api/reset           - Reset demo incident & unlock DTMF PIN gate
//   POST /api/calls/outbound  - Trigger a real outbound Twilio PSTN call via Twilio REST API
//   WS   /ws/relay            - Real Twilio ConversationRelay WebSocket endpoint
//   WS   /ws/console          - Live browser Mission Control stream

import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { WebSocketServer } from "ws";

import { IncidentStore } from "./incident_store.mjs";
import { ConversationRelaySession } from "./relay_protocol.mjs";
import {
  buildConversationRelayTwiml,
  resolveRelayWsUrl,
  verifyTwilioSignature,
} from "./twilio_security.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "..", "public");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".xml": "application/xml; charset=utf-8",
};

const MAX_BODY_BYTES = 64 * 1024;
const E164_RE = /^\+[1-9]\d{6,14}$/;

function readRequestBody(req, maxBytes = MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks = [];
    req.on("data", (chunk) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(Object.assign(new Error("Payload Too Large"), { statusCode: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

function parseFormBody(raw) {
  const params = {};
  const sp = new URLSearchParams(raw);
  for (const [k, v] of sp.entries()) {
    params[k] = v;
  }
  return params;
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "X-Content-Type-Options": "nosniff",
    "Cache-Control": "no-store",
  });
  res.end(body);
}

function firstHeaderToken(val) {
  return String(val || "").split(",")[0].trim();
}

function isLoopbackRequest(req) {
  if (req.headers["x-forwarded-for"]) return false;
  const addr = String(req.socket?.remoteAddress || "");
  return addr === "127.0.0.1" || addr === "::1" || addr === "::ffff:127.0.0.1";
}

function constantTimeMatch(expected, actual) {
  if (!expected || !actual) return false;
  const a = Buffer.from(String(expected), "utf8");
  const b = Buffer.from(String(actual), "utf8");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function createRelayOpsServer(options = {}) {
  const config = {
    publicBaseUrl: options.publicBaseUrl ?? process.env.PUBLIC_BASE_URL ?? "",
    twilioAccountSid: options.twilioAccountSid ?? process.env.TWILIO_ACCOUNT_SID ?? "",
    twilioAuthToken: options.twilioAuthToken ?? process.env.TWILIO_AUTH_TOKEN ?? "",
    twilioPhoneNumber: options.twilioPhoneNumber ?? process.env.TWILIO_PHONE_NUMBER ?? "",
    adminToken: options.adminToken ?? process.env.RELAYOPS_ADMIN_TOKEN ?? "",
    ttsProvider: options.ttsProvider ?? process.env.TWILIO_TTS_PROVIDER ?? "elevenlabs",
    voice: options.voice ?? process.env.TWILIO_VOICE ?? "UgBBYS2sOqTuMpoF3BR0",
    sttProvider: options.sttProvider ?? process.env.TWILIO_STT_PROVIDER ?? "deepgram",
    authPin: options.authPin ?? process.env.RELAYOPS_PIN,
    enforceTwilioSignature: options.enforceTwilioSignature ?? true,
    chunkDelayMs: options.chunkDelayMs ?? 18,
    llmConfig: options.llmConfig ?? {
      baseUrl: process.env.LLM_BASE_URL || "https://api.openai.com/v1",
      apiKey: process.env.LLM_API_KEY || "",
      model: process.env.LLM_MODEL || "gpt-4o-mini",
    },
    fetchImpl: options.fetchImpl ?? globalThis.fetch,
  };

  const store = new IncidentStore({ authPin: config.authPin });
  const consoleClients = new Set();
  const activeCalls = new Map();

  function broadcastConsole(event) {
    const payload = JSON.stringify(event);
    for (const ws of consoleClients) {
      if (ws.readyState === 1) {
        try {
          ws.send(payload);
        } catch {
          // ignore closed peer
        }
      }
    }
  }

  function buildTwimlForReq(req) {
    const wsUrl = resolveRelayWsUrl({
      publicBaseUrl: config.publicBaseUrl,
      hostHeader: req.headers.host,
      forwardedProto: firstHeaderToken(req.headers["x-forwarded-proto"]),
      wsPath: "/ws/relay",
    });
    return buildConversationRelayTwiml({
      wsUrl,
      ttsProvider: config.ttsProvider,
      voice: config.voice,
      transcriptionProvider: config.sttProvider,
      customParameters: {
        incidentId: store.incident.incidentId,
        severity: store.incident.severity,
      },
    });
  }

  const server = http.createServer(async (req, res) => {
    const method = req.method || "GET";
    const rawUrl = req.url || "/";

    if (rawUrl.startsWith("//") || /(?:\.\.|%2e%2e|%2f\.\.|\.\.%2f|%5c)/i.test(rawUrl)) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }

    let parsedUrl;
    let reqPath;
    try {
      parsedUrl = new URL(rawUrl, "http://127.0.0.1");
      reqPath = decodeURIComponent(parsedUrl.pathname);
    } catch {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    if (reqPath.includes("\0") || reqPath.includes("\\") || reqPath.includes("..")) {
      res.writeHead(400, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Bad Request");
      return;
    }

    // --- API & Twilio Webhook Routes ---
    if (reqPath === "/api/health" && method === "GET") {
      sendJson(res, 200, {
        ok: true,
        service: "relayops-twilio-voice-ai",
        twilioConfigured: Boolean(config.twilioAccountSid && config.twilioAuthToken && config.twilioPhoneNumber),
        llmConfigured: Boolean(config.llmConfig?.apiKey),
        llmModel: config.llmConfig?.apiKey ? config.llmConfig.model : "LOCAL_DISPATCH_ENGINE",
        activeRelayCalls: activeCalls.size,
        wsRelayPath: "/ws/relay",
      });
      return;
    }

    if (reqPath === "/api/state" && method === "GET") {
      sendJson(res, 200, {
        ok: true,
        activeRelayCalls: activeCalls.size,
        snapshot: store.getSnapshot(),
      });
      return;
    }

    if (reqPath === "/api/twiml-preview" && method === "GET") {
      const xml = buildTwimlForReq(req);
      res.writeHead(200, {
        "Content-Type": "application/xml; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      });
      res.end(xml);
      return;
    }

    if (reqPath === "/api/reset" && method === "POST") {
      if (config.adminToken) {
        const provided = firstHeaderToken(req.headers["x-relayops-admin-token"]);
        if (!constantTimeMatch(config.adminToken, provided)) {
          sendJson(res, 403, { ok: false, error: "Valid x-relayops-admin-token required for /api/reset." });
          return;
        }
      } else if (config.twilioAuthToken && !isLoopbackRequest(req)) {
        sendJson(res, 403, {
          ok: false,
          error: "Production /api/reset restricted to loopback or RELAYOPS_ADMIN_TOKEN.",
        });
        return;
      }
      store.reset();
      broadcastConsole({ type: "state", snapshot: store.getSnapshot(), activeRelayCalls: activeCalls.size });
      sendJson(res, 200, { ok: true, snapshot: store.getSnapshot() });
      return;
    }

    if (reqPath === "/twiml" && (method === "POST" || method === "GET")) {
      let bodyParams = {};
      if (method === "POST") {
        let rawBody = "";
        try {
          rawBody = await readRequestBody(req);
        } catch (err) {
          sendJson(res, err.statusCode || 400, { ok: false, error: err.message });
          return;
        }
        bodyParams = parseFormBody(rawBody);
      }

      if (config.enforceTwilioSignature && config.twilioAuthToken) {
        const proto = firstHeaderToken(req.headers["x-forwarded-proto"]) || (config.publicBaseUrl.startsWith("http:") ? "http" : "https");
        const base = config.publicBaseUrl
          ? config.publicBaseUrl.replace(/\/$/, "")
          : `${proto}://${req.headers.host || "127.0.0.1"}`;
        const fullUrl = `${base}${parsedUrl.pathname}${parsedUrl.search}`;
        const valid = verifyTwilioSignature({
          authToken: config.twilioAuthToken,
          signatureHeader: req.headers["x-twilio-signature"],
          fullUrl,
          params: method === "POST" ? bodyParams : {},
        });
        if (!valid) {
          res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Invalid X-Twilio-Signature");
          return;
        }
      }

      const xml = buildTwimlForReq(req);
      res.writeHead(200, {
        "Content-Type": "text/xml; charset=utf-8",
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store",
      });
      res.end(xml);
      return;
    }

    if (reqPath === "/api/calls/outbound" && method === "POST") {
      if (!config.twilioAccountSid || !config.twilioAuthToken || !config.twilioPhoneNumber) {
        sendJson(res, 503, {
          ok: false,
          code: "TWILIO_NOT_CONFIGURED",
          error:
            "Set TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_PHONE_NUMBER, and PUBLIC_BASE_URL to trigger live PSTN outbound calls.",
        });
        return;
      }
      if (!config.publicBaseUrl || !config.publicBaseUrl.startsWith("https://")) {
        sendJson(res, 400, {
          ok: false,
          code: "PUBLIC_URL_REQUIRED",
          error: "PUBLIC_BASE_URL (https://...) is required so Twilio can fetch /twiml.",
        });
        return;
      }

      let body;
      try {
        body = JSON.parse(await readRequestBody(req));
      } catch (err) {
        sendJson(res, err.statusCode || 400, { ok: false, error: "Invalid JSON body" });
        return;
      }

      const toNumber = String(body?.to || "").trim();
      if (!E164_RE.test(toNumber)) {
        sendJson(res, 400, { ok: false, error: "Destination number must be valid E.164 format (e.g. +14155550199)." });
        return;
      }

      const twimlUrl = `${config.publicBaseUrl.replace(/\/$/, "")}/twiml`;
      const form = new URLSearchParams({
        To: toNumber,
        From: config.twilioPhoneNumber,
        Url: twimlUrl,
      });
      const auth = Buffer.from(`${config.twilioAccountSid}:${config.twilioAuthToken}`).toString("base64");
      try {
        const resp = await config.fetchImpl(
          `https://api.twilio.com/2010-04-01/Accounts/${encodeURIComponent(config.twilioAccountSid)}/Calls.json`,
          {
            method: "POST",
            headers: {
              Authorization: `Basic ${auth}`,
              "Content-Type": "application/x-www-form-urlencoded",
            },
            body: form.toString(),
          },
        );
        const data = await resp.json();
        if (!resp.ok) {
          sendJson(res, resp.status, { ok: false, error: data.message || `Twilio HTTP ${resp.status}` });
          return;
        }
        store.appendAudit({
          action: "call.outbound_placed",
          actor: "operator-console",
          outcome: "queued",
          detail: `Outbound Twilio PSTN page initiated to ${toNumber.slice(0, 4)}***${toNumber.slice(-2)} (CallSid ${data.sid})`,
        });
        broadcastConsole({ type: "state", snapshot: store.getSnapshot(), activeRelayCalls: activeCalls.size });
        sendJson(res, 200, { ok: true, callSid: data.sid, status: data.status });
      } catch (err) {
        sendJson(res, 502, { ok: false, error: String(err?.message || err) });
      }
      return;
    }

    // --- Static Public Assets ---
    if (method !== "GET" && method !== "HEAD") {
      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
      return;
    }

    const normPath = path.posix.normalize(reqPath);
    const lower = normPath.toLowerCase();
    const hasDotSegment = lower.split("/").some((seg) => seg.startsWith(".") && seg.length > 1);
    if (normPath.startsWith("..") || hasDotSegment) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const rel = normPath === "/" ? "index.html" : normPath.replace(/^\/+/, "");
    let full = path.resolve(PUBLIC_DIR, rel);
    if (!full.startsWith(PUBLIC_DIR + path.sep) && full !== PUBLIC_DIR) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }
    if (fs.existsSync(full) && fs.statSync(full).isDirectory()) {
      full = path.join(full, "index.html");
    }
    if (!fs.existsSync(full) || !fs.statSync(full).isFile()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const ext = path.extname(full).toLowerCase();
    res.writeHead(200, {
      "Content-Type": MIME[ext] || "application/octet-stream",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
      "Cache-Control": "no-cache",
    });
    if (method === "HEAD") {
      res.end();
      return;
    }
    const stream = fs.createReadStream(full);
    stream.on("error", () => {
      if (!res.headersSent) res.writeHead(500);
      res.end();
    });
    stream.pipe(res);
  });

  // WebSocket Servers (noServer mode so /ws/relay and /ws/console coexist cleanly)
  const wssRelay = new WebSocketServer({ noServer: true, maxPayload: 64 * 1024 });
  const wssConsole = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024 });

  wssRelay.on("connection", (ws) => {
    const connKey = `relay_${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
    const session = new ConversationRelaySession({
      store,
      llmConfig: config.llmConfig,
      chunkDelayMs: config.chunkDelayMs,
      fetchImpl: config.fetchImpl,
      sendFrame: (frame) => {
        if (ws.readyState === 1) {
          ws.send(JSON.stringify(frame));
        }
      },
      onEvent: (ev) => {
        broadcastConsole({
          type: "wire",
          connKey,
          callSid: session.callSid,
          ...ev,
          snapshot: store.getSnapshot(),
          activeRelayCalls: activeCalls.size,
        });
      },
    });
    activeCalls.set(connKey, session);
    broadcastConsole({ type: "state", snapshot: store.getSnapshot(), activeRelayCalls: activeCalls.size });

    ws.on("message", (data) => {
      session.handleInboundMessage(data.toString("utf8")).catch((err) => {
        store.appendAudit({
          action: "call.internal_error",
          actor: "relay-server",
          outcome: "caught",
          detail: String(err?.message || err),
        });
      });
    });

    ws.on("close", () => {
      session.abortActiveTurn("socket_closed");
      activeCalls.delete(connKey);
      broadcastConsole({ type: "state", snapshot: store.getSnapshot(), activeRelayCalls: activeCalls.size });
    });
  });

  wssConsole.on("connection", (ws) => {
    consoleClients.add(ws);
    ws.send(
      JSON.stringify({
        type: "state",
        snapshot: store.getSnapshot(),
        activeRelayCalls: activeCalls.size,
      }),
    );
    ws.on("close", () => consoleClients.delete(ws));
  });

  server.on("upgrade", (req, socket, head) => {
    const rawUrl = req.url || "/";
    if (rawUrl.startsWith("//")) {
      socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    let parsed;
    try {
      parsed = new URL(rawUrl, "http://127.0.0.1");
    } catch {
      socket.destroy();
      return;
    }
    if (parsed.pathname === "/ws/relay") {
      if (config.enforceTwilioSignature && config.twilioAuthToken) {
        const expectedBaseWs = resolveRelayWsUrl({
          publicBaseUrl: config.publicBaseUrl,
          hostHeader: req.headers.host,
          forwardedProto: firstHeaderToken(req.headers["x-forwarded-proto"]),
          wsPath: parsed.pathname,
        });
        const fullWsUrl = `${expectedBaseWs}${parsed.search}`;
        const valid = verifyTwilioSignature({
          authToken: config.twilioAuthToken,
          signatureHeader: req.headers["x-twilio-signature"],
          fullUrl: fullWsUrl,
          params: {},
        });
        if (!valid) {
          socket.write("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\nInvalid X-Twilio-Signature");
          socket.destroy();
          return;
        }
      }
      wssRelay.handleUpgrade(req, socket, head, (ws) => wssRelay.emit("connection", ws, req));
    } else if (parsed.pathname === "/ws/console") {
      wssConsole.handleUpgrade(req, socket, head, (ws) => wssConsole.emit("connection", ws, req));
    } else {
      socket.destroy();
    }
  });

  return { server, store, wssRelay, wssConsole, config };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 8787);
  const host = process.env.HOST || "127.0.0.1";
  const { server } = createRelayOpsServer();
  server.listen(port, host, () => {
    console.log(`RelayOps listening on http://${host}:${port} (Twilio Webhook: POST /twiml · WS: /ws/relay)`);
  });
}
