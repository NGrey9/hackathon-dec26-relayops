// Deterministic On-Call Incident Cluster State, Runbook Staging, Hardware-Keypad DTMF PIN Gate,
// and SHA-256 Tamper-Evident Audit Ledger for RelayOps.

import crypto from "node:crypto";

export const DEFAULT_INCIDENT_SCENARIO = Object.freeze({
  incidentId: "INC-2026-4918",
  severity: "SEV-1",
  title: "checkout-api p99 latency spike & 14.4x error-budget burn post-v2.18.4 deploy",
  openedAt: "2026-12-26T03:14:00Z",
  activeRelease: "v2.18.4",
  rollbackTarget: "v2.18.3",
  errorBudgetBurnRate: 14.4,
  errorRatePct: 2.86,
  p99LatencyMs: 2480,
  affectedRegions: ["us-east-1", "ap-southeast-1"],
  services: [
    {
      id: "checkout-api",
      name: "checkout-api",
      status: "critical",
      version: "v2.18.4",
      previousVersion: "v2.18.3",
      p99Ms: 2480,
      errorPct: 2.86,
      trafficRegion: "us-east-1 (primary)",
      note: "N+1 pool lock regression introduced in commit 9c4f21a (v2.18.4)",
    },
    {
      id: "payments-gateway",
      name: "payments-gateway",
      status: "degraded",
      version: "v4.9.1",
      previousVersion: "v4.9.0",
      p99Ms: 910,
      errorPct: 0.74,
      trafficRegion: "us-east-1 + eu-west-1",
      note: "Upstream timeout queue backpressure from checkout-api retries",
    },
    {
      id: "auth-edge",
      name: "auth-edge",
      status: "healthy",
      version: "v3.12.0",
      previousVersion: "v3.11.8",
      p99Ms: 42,
      errorPct: 0.02,
      trafficRegion: "global-anycast",
      note: "Nominal token issuance",
    },
    {
      id: "ledger-db",
      name: "ledger-db",
      status: "degraded",
      version: "pg-16.4",
      previousVersion: "pg-16.4",
      p99Ms: 380,
      errorPct: 0.12,
      trafficRegion: "us-east-1 (primary)",
      note: "Connection saturation at 91% from checkout-api retry storm",
    },
  ],
});

export const RUNBOOK_CATALOG = Object.freeze({
  rollback_checkout: {
    id: "rollback_checkout",
    label: "Rollback checkout-api (v2.18.4 → v2.18.3)",
    destructive: true,
    requiresPin: true,
    targetService: "checkout-api",
    voiceConfirmPrompt:
      "Rollback of checkout API from v2.18.4 to v2.18.3 is staged. For production safety, enter your 4-digit authorization PIN on your phone keypad now, or press star to cancel.",
  },
  drain_us_east: {
    id: "drain_us_east",
    label: "Drain us-east-1 traffic → eu-west-1 active failover",
    destructive: true,
    requiresPin: true,
    targetService: "payments-gateway",
    voiceConfirmPrompt:
      "Regional traffic drain from US East 1 to EU West 1 is staged. Enter your 4-digit authorization PIN on your phone keypad to confirm failover, or press star to abort.",
  },
  scale_db_pool: {
    id: "scale_db_pool",
    label: "Enable PgBouncer transaction pooling & shed retries",
    destructive: false,
    requiresPin: false,
    targetService: "ledger-db",
    voiceConfirmPrompt:
      "Non-destructive retry shedding and connection pooling cap enabled immediately on ledger DB.",
  },
  page_secondary: {
    id: "page_secondary",
    label: "Escalate & page secondary database SRE",
    destructive: false,
    requiresPin: false,
    targetService: "ledger-db",
    voiceConfirmPrompt:
      "Secondary database on-call engineer paged with full call transcript and live telemetry link.",
  },
});

export function hashAuditEntry(entry) {
  const canonical = JSON.stringify({
    seq: entry.seq,
    timestamp: entry.timestamp,
    action: entry.action,
    actor: entry.actor,
    outcome: entry.outcome,
    detail: entry.detail,
    prevHash: entry.prevHash,
  });
  return crypto.createHash("sha256").update(canonical, "utf8").digest("hex");
}

export class IncidentStore {
  constructor({ authPin, maxPinFailures = 3 } = {}) {
    if (authPin === undefined || authPin === null || String(authPin).trim() === "") {
      this.authPin = "4829";
    } else {
      const raw = String(authPin).trim();
      if (!/^\d{4,8}$/.test(raw)) {
        throw new RangeError("RELAYOPS_PIN must be 4 to 8 numeric digits.");
      }
      this.authPin = raw;
    }
    this.maxPinFailures = maxPinFailures;
    this.reset();
  }

  reset() {
    this.incident = structuredClone(DEFAULT_INCIDENT_SCENARIO);
    this.pendingAction = null;
    this.dtmfBuffer = "";
    this.pinFailures = 0;
    this.pinLocked = false;
    this.latencySeries = [190, 210, 205, 420, 1180, 1890, 2340, 2480];
    this.auditLog = [];
    this.appendAudit({
      action: "incident.opened",
      actor: "alertmanager-webhook",
      outcome: "active",
      detail: `${this.incident.incidentId} (${this.incident.severity}) opened: checkout-api p99 2480ms, 14.4x burn`,
    });
  }

  appendAudit({ action, actor = "relayops-voice", outcome = "ok", detail = "" }) {
    const prevHash = this.auditLog.length > 0 ? this.auditLog[this.auditLog.length - 1].sha256 : "0".repeat(64);
    const entry = {
      seq: this.auditLog.length + 1,
      timestamp: new Date().toISOString(),
      action,
      actor,
      outcome,
      detail,
      prevHash,
    };
    entry.sha256 = hashAuditEntry(entry);
    this.auditLog.push(entry);
    return entry;
  }

  verifyAuditChain() {
    let prev = "0".repeat(64);
    for (const entry of this.auditLog) {
      if (entry.prevHash !== prev) return { valid: false, failedSeq: entry.seq };
      const expected = hashAuditEntry(entry);
      if (entry.sha256 !== expected) return { valid: false, failedSeq: entry.seq };
      prev = entry.sha256;
    }
    return { valid: true, count: this.auditLog.length };
  }

  stageRunbook(runbookId, actor = "caller") {
    const rb = RUNBOOK_CATALOG[runbookId];
    if (!rb) {
      return { ok: false, error: `Unknown runbook: ${runbookId}` };
    }
    if (!rb.requiresPin) {
      return this.executeRunbook(runbookId, actor, "no-pin-required");
    }
    if (this.pinLocked) {
      this.appendAudit({
        action: `runbook.blocked.${runbookId}`,
        actor,
        outcome: "locked",
        detail: "DTMF PIN gate locked after maximum invalid attempts; manual console reset required.",
      });
      return {
        ok: false,
        locked: true,
        voiceMessage:
          "Production execution is locked after three invalid keypad PIN attempts. Please reset authorization from the web console or escalate to secondary on-call.",
      };
    }

    this.pendingAction = {
      runbookId: rb.id,
      label: rb.label,
      stagedAt: new Date().toISOString(),
      actor,
    };
    this.dtmfBuffer = "";
    this.appendAudit({
      action: `runbook.staged.${rb.id}`,
      actor,
      outcome: "awaiting_dtmf_pin",
      detail: `${rb.label} staged — awaiting ${this.authPin.length}-digit hardware DTMF keypad PIN`,
    });

    return {
      ok: true,
      staged: true,
      pendingAction: this.pendingAction,
      voiceMessage: rb.voiceConfirmPrompt,
    };
  }

  submitDtmfDigit(digit, actor = "caller-dtmf") {
    const clean = String(digit || "").trim();
    if (!/^[0-9*#]$/.test(clean)) {
      return { ok: false, status: "ignored", voiceMessage: "" };
    }

    if (clean === "*") {
      if (!this.pendingAction) {
        return { ok: true, status: "no_pending", voiceMessage: "No runbook is currently staged." };
      }
      const cancelled = this.pendingAction.label;
      this.pendingAction = null;
      this.dtmfBuffer = "";
      this.appendAudit({
        action: "runbook.cancelled",
        actor,
        outcome: "cancelled",
        detail: `Caller pressed * to cancel staged action: ${cancelled}`,
      });
      return {
        ok: true,
        status: "cancelled",
        voiceMessage: `Cancelled ${cancelled}. No production changes were made.`,
      };
    }

    if (!this.pendingAction) {
      // Quick DTMF shortcuts when no action is staged: 1 = status brief, 0 = escalate
      if (clean === "1") {
        return {
          ok: true,
          status: "shortcut_status",
          voiceMessage: this.getSpokenStatusSummary(),
        };
      }
      if (clean === "0") {
        const esc = this.executeRunbook("page_secondary", actor, "dtmf-0");
        return { ok: true, status: "shortcut_escalate", voiceMessage: esc.voiceMessage };
      }
      return {
        ok: true,
        status: "idle_digit",
        voiceMessage: `Keypad digit ${clean} received. Say roll back, drain, or press 1 for live status.`,
      };
    }

    if (this.pinLocked) {
      return {
        ok: false,
        status: "locked",
        voiceMessage: "DTMF PIN gate is locked after repeated failed attempts.",
      };
    }

    if (clean !== "#") {
      this.dtmfBuffer += clean;
    }

    const readyToCheck = clean === "#" || this.dtmfBuffer.length >= this.authPin.length;
    if (!readyToCheck) {
      return {
        ok: true,
        status: "collecting",
        digitsEntered: this.dtmfBuffer.length,
        digitsRequired: this.authPin.length,
        voiceMessage: "",
      };
    }

    const candidate = this.dtmfBuffer;
    this.dtmfBuffer = "";

    const expectedBuf = Buffer.from(this.authPin, "utf8");
    const actualBuf = Buffer.from(candidate.padEnd(this.authPin.length, " "), "utf8").subarray(0, expectedBuf.length);
    const match = candidate.length === this.authPin.length && crypto.timingSafeEqual(expectedBuf, actualBuf);

    if (!match) {
      this.pinFailures += 1;
      const remaining = Math.max(0, this.maxPinFailures - this.pinFailures);
      if (this.pinFailures >= this.maxPinFailures) {
        this.pinLocked = true;
        this.pendingAction = null;
      }
      this.appendAudit({
        action: "dtmf.pin_rejected",
        actor,
        outcome: this.pinLocked ? "locked" : "rejected",
        detail: `Invalid DTMF PIN attempt (${this.pinFailures}/${this.maxPinFailures}).`,
      });
      return {
        ok: false,
        status: this.pinLocked ? "locked" : "invalid_pin",
        remainingAttempts: remaining,
        voiceMessage: this.pinLocked
          ? "Incorrect PIN. Maximum attempts reached; destructive runbooks are now locked."
          : `Incorrect authorization PIN. ${remaining} attempt${remaining === 1 ? "" : "s"} remaining. Re-enter your 4-digit PIN or press star to cancel.`,
      };
    }

    // PIN verified -> execute staged destructive runbook immediately!
    const stagedId = this.pendingAction.runbookId;
    this.pendingAction = null;
    this.pinFailures = 0;
    return this.executeRunbook(stagedId, actor, "dtmf-pin-verified");
  }

  executeRunbook(runbookId, actor = "caller", authMethod = "verified") {
    const rb = RUNBOOK_CATALOG[runbookId];
    if (!rb) return { ok: false, voiceMessage: "Unknown runbook requested." };

    let voiceMessage = rb.voiceConfirmPrompt;
    if (runbookId === "rollback_checkout") {
      const checkout = this.incident.services.find((s) => s.id === "checkout-api");
      const payments = this.incident.services.find((s) => s.id === "payments-gateway");
      const db = this.incident.services.find((s) => s.id === "ledger-db");
      if (checkout) {
        checkout.version = "v2.18.3";
        checkout.status = "healthy";
        checkout.p99Ms = 138;
        checkout.errorPct = 0.04;
        checkout.note = "Rolled back cleanly to v2.18.3 via DTMF-verified voice dispatch";
      }
      if (payments) {
        payments.status = "healthy";
        payments.p99Ms = 165;
        payments.errorPct = 0.05;
        payments.note = "Retry queue drained; upstream latency nominal";
      }
      if (db) {
        db.status = "healthy";
        db.p99Ms = 46;
        db.errorPct = 0.01;
        db.note = "Pool utilization recovered to 34%";
      }
      this.incident.activeRelease = "v2.18.3";
      this.incident.severity = "RESOLVED";
      this.incident.errorBudgetBurnRate = 0.6;
      this.incident.errorRatePct = 0.04;
      this.incident.p99LatencyMs = 138;
      this.latencySeries = [...this.latencySeries.slice(-5), 920, 310, 138];
      voiceMessage =
        "PIN verified. Executed rollback of checkout API to v2.18.3. Tail p99 latency dropped from 2,480 to 138 milliseconds and burn rate fell to 0.6x. Audit receipt sealed with SHA-256. Anything else before I close the incident bridge?";
    } else if (runbookId === "drain_us_east") {
      const checkout = this.incident.services.find((s) => s.id === "checkout-api");
      const payments = this.incident.services.find((s) => s.id === "payments-gateway");
      if (checkout) {
        checkout.trafficRegion = "eu-west-1 (failover active)";
        checkout.status = "degraded";
        checkout.p99Ms = 410;
        checkout.errorPct = 0.28;
        checkout.note = "Shifted 100% traffic away from us-east-1; v2.18.4 still needs rollback";
      }
      if (payments) {
        payments.status = "healthy";
        payments.p99Ms = 190;
        payments.errorPct = 0.08;
        payments.note = "Serving cleanly from eu-west-1 active cluster";
      }
      this.incident.severity = "MITIGATED";
      this.incident.errorBudgetBurnRate = 2.1;
      this.incident.errorRatePct = 0.28;
      this.incident.p99LatencyMs = 410;
      this.latencySeries = [...this.latencySeries.slice(-6), 780, 410];
      voiceMessage =
        "PIN verified. Drained US East 1 traffic to EU West 1 active failover. Checkout p99 dropped to 410 milliseconds and burn rate slowed to 2.1x. Recommend rolling back checkout API to v2.18.3 next.";
    } else if (runbookId === "scale_db_pool") {
      const db = this.incident.services.find((s) => s.id === "ledger-db");
      if (db) {
        db.status = "healthy";
        db.p99Ms = 95;
        db.note = "PgBouncer transaction pooling active; retry shedding capped at 15%";
      }
      this.incident.p99LatencyMs = Math.min(this.incident.p99LatencyMs, 1620);
      this.latencySeries = [...this.latencySeries.slice(-7), this.incident.p99LatencyMs];
      voiceMessage =
        "Applied PgBouncer transaction pooling cap on ledger DB. Database latency stabilized at 95 milliseconds, though checkout API v2.18.4 still shows elevated latency.";
    } else if (runbookId === "page_secondary") {
      voiceMessage =
        "Escalation sent. Secondary database SRE has been paged with your live incident transcript and audit ledger.";
    }

    const auditEntry = this.appendAudit({
      action: `runbook.executed.${rb.id}`,
      actor,
      outcome: authMethod,
      detail: `${rb.label} -> severity=${this.incident.severity}, p99=${this.incident.p99LatencyMs}ms, burn=${this.incident.errorBudgetBurnRate}x`,
    });

    return {
      ok: true,
      status: "executed",
      runbookId: rb.id,
      auditEntry,
      voiceMessage,
    };
  }

  getSpokenStatusSummary(lang = "en-US") {
    const inc = this.incident;
    if (String(lang).toLowerCase().startsWith("vi")) {
      return `Trạng thái sự cố ${inc.incidentId}: mức độ ${inc.severity}. Checkout API đang chạy bản ${inc.activeRelease}, độ trễ p99 là ${inc.p99LatencyMs} mili giây và tốc độ tiêu thụ ngân sách lỗi là ${inc.errorBudgetBurnRate} lần. Bạn có thể nói hoàn tác hoặc chuyển vùng lưu lượng.`;
    }
    if (inc.severity === "RESOLVED") {
      return `Incident ${inc.incidentId} is resolved. Checkout API is stable on ${inc.activeRelease} at ${inc.p99LatencyMs} milliseconds p99 and ${inc.errorBudgetBurnRate}x burn rate. All four core services are healthy.`;
    }
    return `Incident ${inc.incidentId} is ${inc.severity}. Checkout API on ${inc.activeRelease} is at ${inc.p99LatencyMs} milliseconds p99 with ${inc.errorBudgetBurnRate}x error budget burn and ${inc.errorRatePct} percent errors. Say roll back checkout, drain US East, or shed database retries.`;
  }

  getSnapshot() {
    return {
      incident: structuredClone(this.incident),
      pendingAction: this.pendingAction ? { ...this.pendingAction } : null,
      dtmfDigitsEntered: this.dtmfBuffer.length,
      pinLength: this.authPin.length,
      pinLocked: this.pinLocked,
      pinFailures: this.pinFailures,
      latencySeries: [...this.latencySeries],
      auditLog: this.auditLog.map((e) => ({ ...e })),
      auditChainValid: this.verifyAuditChain().valid,
    };
  }
}
