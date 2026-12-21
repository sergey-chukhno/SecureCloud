import http, { type IncomingMessage, type ServerResponse } from "node:http";
import {
  buildClearSessionCookie,
  buildSessionCookie,
  createSessionToken,
  extractSession,
  verifyCredentials,
} from "./auth.js";
import { AlertmanagerClient, computeThreatCondition } from "./clients/alertmanager.js";
import { ClickHouseClient, formatAuditEventsAsCsv } from "./clients/clickhouse.js";
import { LokiClient } from "./clients/loki.js";
import { PrometheusClient } from "./clients/prometheus.js";
import type { SocBffConfig } from "./config.js";
import {
  ValidationError,
  clampInt,
  validateOptionalActorId,
  validateOptionalAlertName,
  validateOptionalAuditSeverity,
  validateOptionalCorrelationId,
  validateOptionalEventType,
  validateOptionalLogLevel,
  validateOptionalLogQuery,
  validateOptionalService,
  validateOptionalTraceId,
  validateSilenceId,
} from "./validation.js";

const MAX_BODY_BYTES = 64 * 1024;

export interface SocBffClients {
  prometheus: Pick<PrometheusClient, "fetchOverview" | "fetchThreats" | "getRules">;
  alertmanager: Pick<AlertmanagerClient, "getAlerts" | "getSilences" | "createSilence" | "expireSilence">;
  loki: Pick<LokiClient, "queryLogs">;
  clickhouse: Pick<ClickHouseClient, "queryAuditEvents" | "queryAuditStats">;
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Referrer-Policy", "no-referrer");
}

function sendJson(res: ServerResponse, status: number, payload: unknown): void {
  setSecurityHeaders(res);
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(payload));
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      throw new ValidationError("Request body exceeds 64KB limit.");
    }
    chunks.push(buf);
  }
  if (total === 0) {
    return {};
  }
  try {
    const parsed = JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new ValidationError("JSON body must be an object.");
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof ValidationError) {
      throw err;
    }
    throw new ValidationError("Malformed JSON request body.");
  }
}

export function createSocBffServer(config: SocBffConfig, injectedClients?: SocBffClients): http.Server {
  const clients: SocBffClients = injectedClients ?? {
    prometheus: new PrometheusClient(config.prometheusUrl),
    alertmanager: new AlertmanagerClient(config.alertmanagerUrl),
    loki: new LokiClient(config.lokiUrl),
    clickhouse: new ClickHouseClient({
      url: config.clickhouseUrl,
      user: config.clickhouseUser,
      password: config.clickhousePassword,
      database: config.clickhouseDatabase,
    }),
  };

  return http.createServer(async (req, res) => {
    const method = (req.method ?? "GET").toUpperCase();
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const path = url.pathname;

    try {
      // --- Public health probe ---
      if (method === "GET" && path === "/api/health") {
        sendJson(res, 200, { status: "ok", service: "soc-bff", version: "1.1.0" });
        return;
      }

      // --- Login ---
      if (method === "POST" && path === "/api/auth/login") {
        const body = await readJsonBody(req);
        const username = typeof body["username"] === "string" ? body["username"] : "";
        const password = typeof body["password"] === "string" ? body["password"] : "";
        if (!username || !password) {
          sendJson(res, 400, { error: "Username and password are required." });
          return;
        }
        if (!verifyCredentials(username, password, config.adminUsername, config.adminPassword)) {
          sendJson(res, 401, { error: "Invalid Super-Admin credentials." });
          return;
        }
        const { token, payload } = createSessionToken(username, config.sessionSecret, config.sessionTtlSeconds);
        res.setHeader("Set-Cookie", buildSessionCookie(token, config.sessionTtlSeconds, config.cookieSecure));
        sendJson(res, 200, {
          user: { username: payload.sub, role: payload.role },
          links: {
            jaegerPublicUrl: config.jaegerPublicUrl,
            grafanaPublicUrl: config.grafanaPublicUrl,
          },
        });
        return;
      }

      // --- Logout ---
      if (method === "POST" && path === "/api/auth/logout") {
        res.setHeader("Set-Cookie", buildClearSessionCookie(config.cookieSecure));
        sendJson(res, 200, { ok: true });
        return;
      }

      // --- Enforce Super-Admin session on all remaining /api/* endpoints ---
      if (!path.startsWith("/api/")) {
        sendJson(res, 404, { error: "Not found." });
        return;
      }

      const session = extractSession(req.headers.cookie, config.sessionSecret);
      if (!session) {
        sendJson(res, 401, { error: "Authentication required." });
        return;
      }

      if (method === "GET" && path === "/api/auth/me") {
        sendJson(res, 200, {
          user: { username: session.sub, role: session.role, expiresAt: new Date(session.exp * 1000).toISOString() },
          links: {
            jaegerPublicUrl: config.jaegerPublicUrl,
            grafanaPublicUrl: config.grafanaPublicUrl,
          },
        });
        return;
      }

      if (method === "GET" && path === "/api/metrics/overview") {
        const [overview, alerts] = await Promise.all([
          clients.prometheus.fetchOverview(),
          clients.alertmanager.getAlerts().catch(() => []),
        ]);
        const threatCondition = computeThreatCondition(alerts);
        const activeCriticalCount = alerts.filter(
          (a) => a.state === "active" && a.severity.toLowerCase() === "critical",
        ).length;
        const activeWarningCount = alerts.filter(
          (a) => a.state === "active" && a.severity.toLowerCase() === "warning",
        ).length;

        sendJson(res, 200, {
          ...overview,
          threatCondition,
          activeCriticalCount,
          activeWarningCount,
          activeAlerts: alerts.filter((a) => a.state === "active").slice(0, 8),
        });
        return;
      }

      if (method === "GET" && path === "/api/metrics/threats") {
        const windowMinutes = clampInt(url.searchParams.get("windowMinutes"), 15, 1, 1440);
        const threats = await clients.prometheus.fetchThreats(windowMinutes);
        sendJson(res, 200, threats);
        return;
      }

      if (method === "GET" && path === "/api/alerts") {
        const [alerts, rules] = await Promise.all([
          clients.alertmanager.getAlerts(),
          clients.prometheus.getRules(),
        ]);
        sendJson(res, 200, {
          threatCondition: computeThreatCondition(alerts),
          alerts,
          rules,
        });
        return;
      }

      if (method === "GET" && path === "/api/silences") {
        const silences = await clients.alertmanager.getSilences();
        sendJson(res, 200, { silences });
        return;
      }

      if (method === "POST" && path === "/api/silences") {
        const body = await readJsonBody(req);
        const rawAlertname = typeof body["alertname"] === "string" ? body["alertname"].trim() : undefined;
        const rawService = typeof body["service"] === "string" ? body["service"].trim() : undefined;
        const comment = typeof body["comment"] === "string" ? body["comment"].trim() : "";
        const rawDuration =
          typeof body["durationMinutes"] === "number"
            ? String(Math.floor(body["durationMinutes"]))
            : typeof body["durationMinutes"] === "string"
              ? body["durationMinutes"]
              : null;

        const alertname = validateOptionalAlertName(rawAlertname || undefined);
        const service = validateOptionalService(rawService || null);
        const durationMinutes = clampInt(rawDuration, 30, 1, 10080);

        if (!alertname && !service) {
          sendJson(res, 400, { error: "Provide at least an alertname or a service matcher." });
          return;
        }
        if (comment.length < 3 || comment.length > 256) {
          sendJson(res, 400, { error: "Silence comment must be between 3 and 256 characters." });
          return;
        }

        const result = await clients.alertmanager.createSilence({
          alertname,
          service,
          durationMinutes,
          comment,
          createdBy: session.sub,
        });
        sendJson(res, 201, result);
        return;
      }

      const silenceDeleteMatch = path.match(/^\/api\/silences\/([^/]+)$/);
      if (method === "DELETE" && silenceDeleteMatch?.[1]) {
        const silenceId = validateSilenceId(decodeURIComponent(silenceDeleteMatch[1]));
        await clients.alertmanager.expireSilence(silenceId);
        sendJson(res, 200, { ok: true, silenceId });
        return;
      }

      if (method === "GET" && path === "/api/audit/events") {
        const service = validateOptionalService(url.searchParams.get("service"));
        const severity = validateOptionalAuditSeverity(url.searchParams.get("severity"));
        const eventType = validateOptionalEventType(url.searchParams.get("eventType"));
        const actorId = validateOptionalActorId(url.searchParams.get("actorId"));
        const correlationId = validateOptionalCorrelationId(url.searchParams.get("correlationId"));
        const windowMinutes = clampInt(url.searchParams.get("windowMinutes"), 1440, 1, 43200);
        const limit = clampInt(url.searchParams.get("limit"), 50, 1, 200);
        const offset = clampInt(url.searchParams.get("offset"), 0, 0, 10000);

        const data = await clients.clickhouse.queryAuditEvents({
          service,
          severity,
          eventType,
          actorId,
          correlationId,
          windowMinutes,
          limit,
          offset,
        });
        sendJson(res, 200, { ...data, limit, offset, windowMinutes });
        return;
      }

      if (method === "GET" && path === "/api/audit/stats") {
        const windowMinutes = clampInt(url.searchParams.get("windowMinutes"), 1440, 1, 43200);
        const stats = await clients.clickhouse.queryAuditStats(windowMinutes);
        sendJson(res, 200, stats);
        return;
      }

      if (method === "GET" && path === "/api/audit/export") {
        const format = (url.searchParams.get("format") ?? "ndjson").toLowerCase();
        if (format !== "csv" && format !== "ndjson") {
          sendJson(res, 400, { error: "Export format must be 'csv' or 'ndjson'." });
          return;
        }
        const service = validateOptionalService(url.searchParams.get("service"));
        const severity = validateOptionalAuditSeverity(url.searchParams.get("severity"));
        const eventType = validateOptionalEventType(url.searchParams.get("eventType"));
        const actorId = validateOptionalActorId(url.searchParams.get("actorId"));
        const correlationId = validateOptionalCorrelationId(url.searchParams.get("correlationId"));
        const windowMinutes = clampInt(url.searchParams.get("windowMinutes"), 1440, 1, 43200);
        const limit = clampInt(url.searchParams.get("limit"), 500, 1, 1000);

        const { events } = await clients.clickhouse.queryAuditEvents({
          service,
          severity,
          eventType,
          actorId,
          correlationId,
          windowMinutes,
          limit,
          offset: 0,
        });

        setSecurityHeaders(res);
        res.statusCode = 200;
        if (format === "csv") {
          res.setHeader("Content-Type", "text/csv; charset=utf-8");
          res.setHeader("Content-Disposition", 'attachment; filename="securecloud-audit-export.csv"');
          res.end(formatAuditEventsAsCsv(events));
        } else {
          res.setHeader("Content-Type", "application/x-ndjson; charset=utf-8");
          res.setHeader("Content-Disposition", 'attachment; filename="securecloud-audit-export.ndjson"');
          res.end(events.map((e) => JSON.stringify(e)).join("\n") + (events.length > 0 ? "\n" : ""));
        }
        return;
      }

      if (method === "GET" && path === "/api/logs") {
        const service = validateOptionalService(url.searchParams.get("service"));
        const level = validateOptionalLogLevel(url.searchParams.get("level"));
        const traceId = validateOptionalTraceId(url.searchParams.get("traceId"));
        const query = validateOptionalLogQuery(url.searchParams.get("query"));
        const windowMinutes = clampInt(url.searchParams.get("windowMinutes"), 60, 1, 1440);
        const limit = clampInt(url.searchParams.get("limit"), 100, 1, 300);

        const logs = await clients.loki.queryLogs({
          service,
          level,
          traceId,
          query,
          windowMinutes,
          limit,
        });
        sendJson(res, 200, { logs, jaegerPublicUrl: config.jaegerPublicUrl });
        return;
      }

      sendJson(res, 404, { error: `Unknown endpoint: ${method} ${path}` });
    } catch (err) {
      if (err instanceof ValidationError) {
        sendJson(res, 400, { error: err.message });
        return;
      }
      const message = err instanceof Error ? err.message : "Internal BFF error";
      sendJson(res, 502, { error: message });
    }
  });
}
