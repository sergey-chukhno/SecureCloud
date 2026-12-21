import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { createSessionToken, verifySessionToken } from "../src/auth.js";
import { type SocAlert, computeThreatCondition } from "../src/clients/alertmanager.js";
import { buildAuditWhereClause, formatAuditEventsAsCsv } from "../src/clients/clickhouse.js";
import { computeConsensusMatrix } from "../src/clients/prometheus.js";
import { loadConfig } from "../src/config.js";
import { type SocBffClients, createSocBffServer } from "../src/server.js";
import { neutralizeCsvCell } from "../src/validation.js";

const testConfig = loadConfig({
  SOC_ADMIN_USERNAME: "soc-admin",
  SOC_ADMIN_PASSWORD: "test-password-123", // gitleaks:allow
  SOC_SESSION_SECRET: "0123456789abcdef0123456789abcdef", // gitleaks:allow
  SOC_COOKIE_SECURE: "false",
});

function makeMockClients(): SocBffClients {
  return {
    prometheus: {
      fetchOverview: vi.fn().mockResolvedValue({
        generatedAt: "2026-12-21T07:00:00.000Z",
        targets: [
          { job: "securecloud-gateway", service: "gateway", instance: "gateway:9101", health: "up", lastScrape: "", scrapeDurationMs: 1.2 },
          { job: "securecloud-auth", service: "auth", instance: "auth:9102", health: "up", lastScrape: "", scrapeDurationMs: 1.1 },
          { job: "securecloud-messaging", service: "messaging", instance: "messaging:9103", health: "up", lastScrape: "", scrapeDurationMs: 0.9 },
          { job: "securecloud-files", service: "files", instance: "files:9104", health: "up", lastScrape: "", scrapeDurationMs: 1.0 },
          { job: "securecloud-audit", service: "audit", instance: "audit:9105", health: "up", lastScrape: "", scrapeDurationMs: 1.4 },
        ],
        targetsUp: 5,
        targetsTotal: 5,
        goldenSignals: {
          rps: 2.5,
          errorRatio5xxPct: 0,
          p50Ms: 12,
          p95Ms: 45,
          p99Ms: 90,
          inFlight: 1,
          gatewayAuditCircuitState: 0,
          messagingActiveConnections: 3,
          clickhouseAvailable: 1,
        },
        consensus: [],
        series: { rps: [], p95Ms: [] },
      }),
      fetchThreats: vi.fn().mockResolvedValue({
        generatedAt: "2026-12-21T07:00:00.000Z",
        windowMinutes: 15,
        totals: {
          rejections401: 0,
          rejections403: 0,
          rejections429: 0,
          auditSpoofingOrTampering: 0,
          auditEventsLostOrQuarantined: 0,
          auditWriteErrors: 0,
          alertmanagerFailures: 0,
        },
        byRouteGroup: [],
        auditPipeline: {
          clickhouseAvailable: true,
          gatewayCircuitState: 0,
          queueDepth: 0,
          queueCapacity: 10000,
          insertP99Ms: 40,
          ingestedPerSec: 0,
          persistedPerSec: 0,
          outboxBacklogs: { gateway: 0, auth: 0, files: 0, messaging: 0 },
          oldestPendingAgeSec: { gateway: 0, auth: 0, files: 0 },
        },
        series: { rejections: [] },
      }),
      getRules: vi.fn().mockResolvedValue([]),
    },
    alertmanager: {
      getAlerts: vi.fn().mockResolvedValue([]),
      getSilences: vi.fn().mockResolvedValue([]),
      createSilence: vi.fn().mockResolvedValue({ silenceId: "sil-123" }),
      expireSilence: vi.fn().mockResolvedValue(undefined),
    },
    loki: {
      queryLogs: vi.fn().mockResolvedValue([
        {
          ts: "2026-12-21T07:00:00.000Z",
          service: "gateway",
          level: "WARN",
          msg: "HTTP request completed",
          traceId: "4bf92f3577b34da6a3ce929d0e0e4736",
          spanId: "00f067aa0ba902b7",
          requestId: "req-1",
          fields: {},
          raw: "{}",
        },
      ]),
    },
    clickhouse: {
      queryAuditEvents: vi.fn().mockResolvedValue({
        events: [
          {
            event_id: "01930000-0000-7000-8000-000000000001",
            occurred_at: "2026-12-21 07:00:00.000",
            received_at: "2026-12-21 07:00:00.050",
            event_type: "auth.login.failed",
            severity: "WARNING",
            producer_service: "auth",
            producer_instance: "auth-1",
            actor_type: "user",
            actor_id: "alice",
            target_type: "session",
            target_id: "s-1",
            correlation_id: "01930000-0000-7000-8000-000000000099",
            causation_id: "01930000-0000-7000-8000-000000000099",
            event_data: "=CMD|' /C calc'!A0",
          },
        ],
        total: 1,
      }),
      queryAuditStats: vi.fn().mockResolvedValue({
        windowMinutes: 1440,
        total: 1,
        byService: [{ service: "auth", count: 1 }],
        bySeverity: [{ severity: "WARNING", count: 1 }],
      }),
    },
  };
}

let activeServer: ReturnType<typeof createSocBffServer> | null = null;

afterEach(async () => {
  if (activeServer) {
    await new Promise<void>((resolve) => activeServer!.close(() => resolve()));
    activeServer = null;
  }
});

async function startTestServer(clients: SocBffClients): Promise<string> {
  activeServer = createSocBffServer(testConfig, clients);
  await new Promise<void>((resolve) => activeServer!.listen(0, "127.0.0.1", () => resolve()));
  const addr = activeServer.address() as AddressInfo;
  return `http://127.0.0.1:${addr.port}`;
}

async function loginAndGetCookie(baseUrl: string): Promise<string> {
  const res = await fetch(`${baseUrl}/api/auth/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: "soc-admin", password: "test-password-123" }), // gitleaks:allow
  });
  expect(res.status).toBe(200);
  const setCookie = res.headers.get("set-cookie") ?? "";
  expect(setCookie).toContain("HttpOnly");
  expect(setCookie).toContain("SameSite=Strict");
  return setCookie.split(";")[0] ?? "";
}

describe("soc-bff auth & security guardrails", () => {
  it("rejects tampered session tokens", () => {
    const { token } = createSessionToken("soc-admin", testConfig.sessionSecret, 3600);
    expect(verifySessionToken(token, testConfig.sessionSecret)?.sub).toBe("soc-admin");
    expect(verifySessionToken(`${token}x`, testConfig.sessionSecret)).toBeNull();
    expect(verifySessionToken("bad.token", testConfig.sessionSecret)).toBeNull();
  });

  it("enforces authentication gate across protected routes", async () => {
    const baseUrl = await startTestServer(makeMockClients());

    const health = await fetch(`${baseUrl}/api/health`);
    expect(health.status).toBe(200);

    const overview = await fetch(`${baseUrl}/api/metrics/overview`);
    expect(overview.status).toBe(401);

    const badLogin = await fetch(`${baseUrl}/api/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: "soc-admin", password: "wrong" }),
    });
    expect(badLogin.status).toBe(401);

    const cookie = await loginAndGetCookie(baseUrl);
    const authedOverview = await fetch(`${baseUrl}/api/metrics/overview`, { headers: { Cookie: cookie } });
    expect(authedOverview.status).toBe(200);
    const json = (await authedOverview.json()) as { threatCondition: string; targetsUp: number };
    expect(json.threatCondition).toBe("GREEN");
    expect(json.targetsUp).toBe(5);
  });

  it("rejects SQL-injection and malformed filter parameters with 400", async () => {
    const clients = makeMockClients();
    const baseUrl = await startTestServer(clients);
    const cookie = await loginAndGetCookie(baseUrl);

    const sqliService = await fetch(
      `${baseUrl}/api/audit/events?service=${encodeURIComponent("gateway' OR 1=1--")}`,
      { headers: { Cookie: cookie } },
    );
    expect(sqliService.status).toBe(400);

    const badCorr = await fetch(`${baseUrl}/api/audit/events?correlationId=not-a-uuid`, {
      headers: { Cookie: cookie },
    });
    expect(badCorr.status).toBe(400);

    const badEventType = await fetch(
      `${baseUrl}/api/audit/events?eventType=${encodeURIComponent("a; DROP TABLE audit_events")}`,
      { headers: { Cookie: cookie } },
    );
    expect(badEventType.status).toBe(400);

    const badTrace = await fetch(`${baseUrl}/api/logs?traceId=nothex`, { headers: { Cookie: cookie } });
    expect(badTrace.status).toBe(400);

    const badSilence = await fetch(`${baseUrl}/api/silences/bad;id`, {
      method: "DELETE",
      headers: { Cookie: cookie },
    });
    expect(badSilence.status).toBe(400);

    expect(clients.clickhouse.queryAuditEvents).not.toHaveBeenCalled();
  });

  it("builds strictly parameterized ClickHouse WHERE clauses", () => {
    const { whereSql, queryParams } = buildAuditWhereClause({
      service: "gateway",
      severity: "CRITICAL",
      eventType: "auth.failed",
      actorId: "alice",
      correlationId: "01930000-0000-7000-8000-000000000001",
      windowMinutes: 60,
    });
    expect(whereSql).toContain("{service:String}");
    expect(whereSql).toContain("{severity:String}");
    expect(whereSql).toContain("{eventType:String}");
    expect(whereSql).toContain("{actorId:String}");
    expect(whereSql).toContain("{correlationId:String}");
    expect(whereSql).not.toContain("alice");
    expect(queryParams["param_service"]).toBe("gateway");
    expect(queryParams["param_actorId"]).toBe("alice");
  });

  it("neutralizes CSV formula injection during audit export", async () => {
    expect(neutralizeCsvCell("=CMD|' /C calc'!A0")).toBe("'=CMD|' /C calc'!A0");
    expect(neutralizeCsvCell("+SUM(A1:A2)")).toBe("'+SUM(A1:A2)");

    const csv = formatAuditEventsAsCsv([
      {
        event_id: "1",
        occurred_at: "2026-12-21",
        received_at: "2026-12-21",
        event_type: "test",
        severity: "INFO",
        producer_service: "gateway",
        producer_instance: "gw-1",
        actor_type: "user",
        actor_id: "u1",
        target_type: "t",
        target_id: "t1",
        correlation_id: "c1",
        causation_id: "c1",
        event_data: "=HYPERLINK(\"http://evil\")",
      },
    ]);
    expect(csv).toContain(`"'=HYPERLINK(""http://evil"")"`);

    const baseUrl = await startTestServer(makeMockClients());
    const cookie = await loginAndGetCookie(baseUrl);
    const res = await fetch(`${baseUrl}/api/audit/export?format=csv`, { headers: { Cookie: cookie } });
    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toContain("text/csv");
    expect(await res.text()).toContain("'=CMD|' /C calc'!A0");
  });

  it("validates Alertmanager silence lifecycle", async () => {
    const clients = makeMockClients();
    const baseUrl = await startTestServer(clients);
    const cookie = await loginAndGetCookie(baseUrl);

    const invalid = await fetch(`${baseUrl}/api/silences`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({ comment: "missing matcher" }),
    });
    expect(invalid.status).toBe(400);

    const created = await fetch(`${baseUrl}/api/silences`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Cookie: cookie },
      body: JSON.stringify({
        alertname: "GatewayRateLimitFlood",
        service: "gateway",
        durationMinutes: 15,
        comment: "Smoke test silence",
      }),
    });
    expect(created.status).toBe(201);
    expect(await created.json()).toEqual({ silenceId: "sil-123" });

    const expired = await fetch(`${baseUrl}/api/silences/sil-123`, {
      method: "DELETE",
      headers: { Cookie: cookie },
    });
    expect(expired.status).toBe(200);
  });

  it("computes ThreatCondition and 3-plane ConsensusMatrix accurately", () => {
    const baseAlert: SocAlert = {
      fingerprint: "f1",
      alertname: "Test",
      severity: "warning",
      category: "security",
      service: "gateway",
      state: "active",
      startsAt: "",
      endsAt: "",
      summary: "",
      description: "",
      silencedBy: [],
      labels: {},
    };
    expect(computeThreatCondition([])).toBe("GREEN");
    expect(computeThreatCondition([baseAlert])).toBe("AMBER");
    expect(computeThreatCondition([{ ...baseAlert, severity: "critical" }])).toBe("RED");

    const planes = computeConsensusMatrix(
      [
        { job: "securecloud-gateway", service: "gateway", instance: "", health: "up", lastScrape: "", scrapeDurationMs: 1 },
        { job: "securecloud-auth", service: "auth", instance: "", health: "up", lastScrape: "", scrapeDurationMs: 1 },
        { job: "securecloud-messaging", service: "messaging", instance: "", health: "down", lastScrape: "", scrapeDurationMs: 1 },
        { job: "securecloud-files", service: "files", instance: "", health: "up", lastScrape: "", scrapeDurationMs: 1 },
        { job: "securecloud-audit", service: "audit", instance: "", health: "up", lastScrape: "", scrapeDurationMs: 1 },
      ],
      { errorRatio5xxPct: 0, gatewayAuditCircuitState: 2, clickhouseAvailable: 1 },
    );
    expect(planes.find((p) => p.id === "perimeter")?.status).toBe("NOMINAL");
    expect(planes.find((p) => p.id === "cryptoTransport")?.status).toBe("DEGRADED");
    expect(planes.find((p) => p.id === "ledger")?.status).toBe("CRITICAL");
  });
});
