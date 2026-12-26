import { describe, it, before, after } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import WebSocket from "ws";

import {
  escapeXml,
  computeTwilioSignature,
  verifyTwilioSignature,
  buildConversationRelayTwiml,
  resolveRelayWsUrl,
} from "../server/twilio_security.mjs";
import { IncidentStore } from "../server/incident_store.mjs";
import { classifyVoiceIntent, streamVoiceReply } from "../server/llm_router.mjs";
import { ConversationRelaySession } from "../server/relay_protocol.mjs";
import { createRelayOpsServer } from "../server/index.mjs";

describe("Twilio Security: X-Twilio-Signature HMAC-SHA1 & Safe TwiML", () => {
  it("validates official Twilio HMAC-SHA1 signature vector in constant time and rejects tampered params", () => {
    // Official Twilio docs test vector
    const authToken = "12345";
    const fullUrl = "https://mycompany.com/myapp.php?foo=1&bar=2";
    const params = {
      CallSid: "CA1234567890ABCDE",
      Caller: "+14158675309",
      Digits: "1234",
      From: "+14158675309",
      To: "+18005551212",
    };
    const expectedSig = "RSOYDt4T1cUTdK1PDd93/VVr8B8=";
    assert.equal(computeTwilioSignature(authToken, fullUrl, params), expectedSig);
    assert.equal(
      verifyTwilioSignature({ authToken, signatureHeader: expectedSig, fullUrl, params }),
      true,
    );
    assert.equal(
      verifyTwilioSignature({
        authToken,
        signatureHeader: expectedSig,
        fullUrl,
        params: { ...params, Digits: "9999" },
      }),
      false,
    );
    assert.equal(
      verifyTwilioSignature({ authToken, signatureHeader: "bad", fullUrl, params }),
      false,
    );
  });

  it("escapes XML special characters cleanly in <ConversationRelay> TwiML", () => {
    const xml = buildConversationRelayTwiml({
      wsUrl: "wss://relay.example.com/ws/relay?a=1&b=2",
      welcomeGreeting: `Hello <SRE> & "Team"`,
      customParameters: { note: `x="1" & y='<2>'` },
    });
    assert.ok(xml.includes("url=\"wss://relay.example.com/ws/relay?a=1&amp;b=2\""));
    assert.ok(xml.includes("Hello &lt;SRE&gt; &amp; &quot;Team&quot;"));
    assert.ok(xml.includes("dtmfDetection=\"true\""));
    assert.ok(xml.includes("interruptible=\"any\""));
    assert.equal(escapeXml(`<&>"'`), "&lt;&amp;&gt;&quot;&apos;");
    assert.equal(
      resolveRelayWsUrl({ publicBaseUrl: "https://voice.example.com/app", wsPath: "/ws/relay" }),
      "wss://voice.example.com/ws/relay",
    );
  });
});

describe("IncidentStore: DTMF Hardware-Keypad PIN Gate & SHA-256 Audit Chain", () => {
  it("blocks destructive rollback until valid 4-digit DTMF PIN is entered, enforces 3-strike lockout, and verifies SHA-256 chain", () => {
    const store = new IncidentStore({ authPin: "4829", maxPinFailures: 3 });
    assert.equal(store.incident.severity, "SEV-1");

    const staged = store.stageRunbook("rollback_checkout", "+14155550199");
    assert.equal(staged.ok, true);
    assert.equal(staged.staged, true);
    assert.equal(store.incident.severity, "SEV-1"); // Must NOT execute before PIN!

    // Wrong PIN attempt #1
    for (const d of ["1", "1", "1"]) {
      assert.equal(store.submitDtmfDigit(d).status, "collecting");
    }
    const fail1 = store.submitDtmfDigit("1");
    assert.equal(fail1.ok, false);
    assert.equal(fail1.status, "invalid_pin");
    assert.equal(fail1.remainingAttempts, 2);

    // Valid PIN -> executes rollback & resolves incident
    for (const d of ["4", "8", "2"]) {
      assert.equal(store.submitDtmfDigit(d).status, "collecting");
    }
    const okExec = store.submitDtmfDigit("9");
    assert.equal(okExec.ok, true);
    assert.equal(okExec.status, "executed");
    assert.equal(store.incident.severity, "RESOLVED");
    assert.equal(store.incident.activeRelease, "v2.18.3");
    assert.equal(store.incident.p99LatencyMs, 138);
    assert.equal(store.verifyAuditChain().valid, true);

    // Tampering with 1 byte breaks SHA-256 verification
    store.auditLog[1].detail += "!";
    assert.equal(store.verifyAuditChain().valid, false);
  });

  it("locks destructive runbooks after 3 invalid PIN attempts and allows * cancel", () => {
    const store = new IncidentStore({ authPin: "4829", maxPinFailures: 3 });
    store.stageRunbook("drain_us_east");
    const cancel = store.submitDtmfDigit("*");
    assert.equal(cancel.status, "cancelled");
    assert.equal(store.pendingAction, null);

    store.stageRunbook("drain_us_east");
    for (let attempt = 0; attempt < 3; attempt += 1) {
      for (const d of ["0", "0", "0", "0"]) store.submitDtmfDigit(d);
    }
    assert.equal(store.pinLocked, true);
    const blocked = store.stageRunbook("rollback_checkout");
    assert.equal(blocked.ok, false);
    assert.equal(blocked.locked, true);

    assert.throws(() => new IncidentStore({ authPin: "12" }), RangeError);
  });
});

describe("Voice Intent Safety & Live LLM Barge-In Abort Resilience", () => {
  it("never triggers mutations on diagnostic questions or negated voice commands", () => {
    assert.equal(classifyVoiceIntent("What happened to the database?").type, "root_cause");
    assert.equal(classifyVoiceIntent("Why is ledger db slow?").type, "root_cause");
    assert.equal(classifyVoiceIntent("Wait, do not roll back yet").type, "hold_no_action");
    assert.equal(classifyVoiceIntent("Don't drain US East right now").type, "hold_no_action");
    assert.equal(classifyVoiceIntent("Enable PgBouncer pooling on ledger db").runbookId, "scale_db_pool");
    assert.equal(classifyVoiceIntent("Roll back checkout API to v2.18.3").runbookId, "rollback_checkout");
  });

  it("handles in-flight live LLM AbortError gracefully without crashing on barge-in interrupt", async () => {
    const store = new IncidentStore({ authPin: "4829" });
    const ctrl = new AbortController();
    const abortingFetch = (_url, { signal }) =>
      new Promise((_resolve, reject) => {
        signal.addEventListener("abort", () => {
          const err = new Error("aborted");
          err.name = "AbortError";
          reject(err);
        });
      });

    const p = streamVoiceReply({
      transcript: "Give me an executive overview",
      store,
      llmConfig: { apiKey: "sk-test", baseUrl: "https://llm.example.test/v1", model: "gpt-4o-mini" },
      signal: ctrl.signal,
      onToken: () => {},
      fetchImpl: abortingFetch,
    });
    setTimeout(() => ctrl.abort("barge_in"), 15);
    const res = await p;
    assert.equal(res.aborted, true);
    assert.equal(res.engine, "LIVE_LLM_STREAM");
  });
});

describe("ConversationRelay Protocol: Partial Prompts, Mid-Stream Barge-In Abort, Language & Handoff", () => {
  it("buffers partial prompts, aborts active TTS stream immediately on Twilio interrupt, switches language, and emits end handoffData", async () => {
    const store = new IncidentStore({ authPin: "4829" });
    const frames = [];
    const session = new ConversationRelaySession({
      store,
      sendFrame: (f) => frames.push(f),
      chunkDelayMs: 40,
    });

    await session.handleInboundMessage({
      type: "setup",
      sessionId: "VX_TEST_1",
      callSid: "CA_TEST_1",
      from: "+14155550199",
      to: "+18005550100",
    });

    // Partial prompt buffered until last: true
    const p1 = await session.handleInboundMessage({ type: "prompt", voicePrompt: "What is the", last: false });
    assert.equal(p1.handled, "prompt_partial");
    assert.equal(frames.length, 0);

    // Start a multi-chunk streaming turn and barge-in interrupt mid-stream!
    const streamingPromise = session.handleInboundMessage({ type: "prompt", voicePrompt: "root cause?", last: true });
    await new Promise((r) => setTimeout(r, 25));
    const intr = await session.handleInboundMessage({
      type: "interrupt",
      utteranceUntilInterrupt: "Root cause points to",
      durationUntilInterruptMs: 25,
    });
    const turnResult = await streamingPromise;
    assert.equal(intr.abortedActiveStream, true);
    assert.equal(turnResult.aborted, true);
    assert.equal(session.interruptCount, 1);

    // Switch language to Vietnamese
    frames.length = 0;
    await session.handleInboundMessage({ type: "prompt", voicePrompt: "Switch to Vietnamese", last: true });
    assert.ok(frames.some((f) => f.type === "language" && f.ttsLanguage === "vi-VN"));

    // End call emits structured handoffData
    frames.length = 0;
    await session.handleInboundMessage({ type: "prompt", voicePrompt: "Close the bridge goodbye", last: true });
    const endFrame = frames.find((f) => f.type === "end");
    assert.ok(endFrame, "Expected outbound ConversationRelay end frame");
    const handoff = JSON.parse(endFrame.handoffData);
    assert.equal(handoff.incidentId, "INC-2026-4918");
    assert.equal(handoff.auditChainValid, true);
  });
});

describe("Live HTTP + RFC-6455 WebSocket Server Security & Integration", () => {
  let srv;
  let baseUrl;
  let wsBase;
  const testAuthToken = "test_secret_token_99";

  before(async () => {
    const built = createRelayOpsServer({
      twilioAuthToken: testAuthToken,
      adminToken: "admin_secret_42",
      publicBaseUrl: "https://relay.example.test",
      authPin: "4829",
      chunkDelayMs: 1,
    });
    srv = built.server;
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const port = srv.address().port;
    baseUrl = `http://127.0.0.1:${port}`;
    wsBase = `ws://127.0.0.1:${port}`;
  });

  after(async () => {
    await new Promise((r) => srv.close(r));
  });

  it("enforces X-Twilio-Signature on POST /twiml, blocks traversal/dotfiles, and rejects invalid outbound calls", async () => {
    // 1. Missing signature on POST /twiml & GET /twiml -> 403
    const badTwiml = await fetch(`${baseUrl}/twiml`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "CallSid=CA111&From=%2B14155550100",
    });
    assert.equal(badTwiml.status, 403);
    const badGetTwiml = await fetch(`${baseUrl}/twiml`);
    assert.equal(badGetTwiml.status, 403);

    // 2. Valid HMAC-SHA1 signature -> 200 TwiML XML
    const params = { CallSid: "CA111", From: "+14155550100" };
    const sig = computeTwilioSignature(testAuthToken, "https://relay.example.test/twiml", params);
    const goodTwiml = await fetch(`${baseUrl}/twiml`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Twilio-Signature": sig,
      },
      body: new URLSearchParams(params).toString(),
    });
    assert.equal(goodTwiml.status, 200);
    const xml = await goodTwiml.text();
    assert.ok(xml.includes("<ConversationRelay"));
    assert.ok(xml.includes("wss://relay.example.test/ws/relay"));

    // 3. Hardened static server rejects traversal, //, and dotfiles
    const rawReq = (rawPath) =>
      new Promise((resolve, reject) => {
        const u = new URL(baseUrl);
        const req = http.request({ hostname: u.hostname, port: u.port, path: rawPath, method: "GET" }, (res) => {
          res.resume();
          resolve(res.statusCode);
        });
        req.on("error", reject);
        req.end();
      });
    assert.equal(await rawReq("/"), 200);
    for (const blocked of ["//etc/passwd", "/.env", "/%2e%2e/package.json", "/index.html%00.js"]) {
      const code = await rawReq(blocked);
      assert.ok(code === 400 || code === 403 || code === 404, `Expected block for ${blocked}, got ${code}`);
    }

    // 4. Outbound call without SID/Phone returns 503 honestly; /api/reset enforces admin token
    const outResp = await fetch(`${baseUrl}/api/calls/outbound`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ to: "+14155550199" }),
    });
    assert.equal(outResp.status, 503);

    const badReset = await fetch(`${baseUrl}/api/reset`, { method: "POST" });
    assert.equal(badReset.status, 403);
    const okReset = await fetch(`${baseUrl}/api/reset`, {
      method: "POST",
      headers: { "x-relayops-admin-token": "admin_secret_42" },
    });
    assert.equal(okReset.status, 200);
  });

  it("rejects unsigned /ws/relay upgrades and completes a signed Twilio ConversationRelay WebSocket rollback", async () => {
    // 1. Unsigned /ws/relay must fail with 403
    const unsignedErr = await new Promise((resolve) => {
      const badWs = new WebSocket(`${wsBase}/ws/relay`);
      badWs.once("unexpected-response", (_req, res) => resolve(res.statusCode));
      badWs.once("open", () => {
        badWs.close();
        resolve(200);
      });
      badWs.once("error", () => {});
    });
    assert.equal(unsignedErr, 403);

    // 2. Signed /ws/relay upgrade succeeds and runs full rollback
    const wsSig = computeTwilioSignature(testAuthToken, "wss://relay.example.test/ws/relay", {});
    const received = [];
    const ws = new WebSocket(`${wsBase}/ws/relay`, {
      headers: { "X-Twilio-Signature": wsSig },
    });
    await new Promise((resolve, reject) => {
      ws.once("open", resolve);
      ws.once("error", reject);
    });
    ws.on("message", (buf) => received.push(JSON.parse(buf.toString("utf8"))));

    ws.send(JSON.stringify({ type: "setup", sessionId: "VX_E2E", callSid: "CA_E2E", from: "+14155550199" }));
    ws.send(JSON.stringify({ type: "prompt", voicePrompt: "Roll back checkout API", last: true }));

    // Wait for staged confirmation token with last:true
    await new Promise((r) => setTimeout(r, 120));
    const stagedText = received.filter((f) => f.type === "text").map((f) => f.token).join("");
    assert.ok(stagedText.toLowerCase().includes("pin"), `Expected PIN prompt, got: ${stagedText}`);

    // Send 4 DTMF digits over live WebSocket
    received.length = 0;
    for (const d of ["4", "8", "2", "9"]) {
      ws.send(JSON.stringify({ type: "dtmf", digit: d }));
    }
    await new Promise((r) => setTimeout(r, 120));
    const execText = received.filter((f) => f.type === "text").map((f) => f.token).join("");
    assert.ok(execText.includes("v2.18.3"), `Expected rollback execution, got: ${execText}`);

    const stateResp = await fetch(`${baseUrl}/api/state`);
    const st = await stateResp.json();
    assert.equal(st.snapshot.incident.severity, "RESOLVED");
    assert.equal(st.snapshot.auditChainValid, true);

    ws.close();
  });
});
