import {
  type AllowedAuditSeverity,
  type AllowedService,
  neutralizeCsvCell,
  validateDatabaseName,
} from "../validation.js";

export interface AuditEventRow {
  event_id: string;
  occurred_at: string;
  received_at: string;
  event_type: string;
  severity: string;
  producer_service: string;
  producer_instance: string;
  actor_type: string;
  actor_id: string;
  target_type: string;
  target_id: string;
  correlation_id: string;
  causation_id: string;
  event_data: string;
}

export interface AuditQueryParams {
  service?: AllowedService;
  severity?: AllowedAuditSeverity;
  eventType?: string;
  actorId?: string;
  correlationId?: string;
  windowMinutes: number;
  limit: number;
  offset: number;
}

export interface AuditStats {
  windowMinutes: number;
  total: number;
  byService: Array<{ service: string; count: number }>;
  bySeverity: Array<{ severity: string; count: number }>;
}

export interface ClickHouseConfig {
  url: string;
  user: string;
  password: string;
  database: string;
}

/**
 * Builds strictly parameterized SELECT clauses (zero user string interpolation).
 */
export function buildAuditWhereClause(params: Omit<AuditQueryParams, "limit" | "offset">): {
  whereSql: string;
  queryParams: Record<string, string>;
} {
  const clauses: string[] = ["audit_events.occurred_at >= now64(3) - toIntervalMinute({windowMinutes:UInt32})"];
  const queryParams: Record<string, string> = {
    param_windowMinutes: String(params.windowMinutes),
  };

  if (params.service) {
    clauses.push("producer_service = {service:String}");
    queryParams["param_service"] = params.service;
  }
  if (params.severity) {
    clauses.push("upper(severity) = {severity:String}");
    queryParams["param_severity"] = params.severity;
  }
  if (params.eventType) {
    clauses.push("positionCaseInsensitive(event_type, {eventType:String}) > 0");
    queryParams["param_eventType"] = params.eventType;
  }
  if (params.actorId) {
    clauses.push("actor_id = {actorId:String}");
    queryParams["param_actorId"] = params.actorId;
  }
  if (params.correlationId) {
    clauses.push("toString(correlation_id) = {correlationId:String}");
    queryParams["param_correlationId"] = params.correlationId;
  }

  return { whereSql: clauses.join(" AND "), queryParams };
}

export function formatAuditEventsAsCsv(events: AuditEventRow[]): string {
  const headers: Array<keyof AuditEventRow> = [
    "event_id",
    "occurred_at",
    "received_at",
    "event_type",
    "severity",
    "producer_service",
    "producer_instance",
    "actor_type",
    "actor_id",
    "target_type",
    "target_id",
    "correlation_id",
    "causation_id",
    "event_data",
  ];
  const lines = [headers.join(",")];
  for (const row of events) {
    lines.push(headers.map((h) => neutralizeCsvCell(row[h])).join(","));
  }
  return lines.join("\n") + "\n";
}

export class ClickHouseClient {
  private readonly db: string;

  constructor(private readonly cfg: ClickHouseConfig) {
    this.db = validateDatabaseName(cfg.database);
  }

  private async runSelectJson<T>(sql: string, queryParams: Record<string, string>): Promise<T[]> {
    const qs = new URLSearchParams({
      database: this.db,
      default_format: "JSONEachRow",
      ...queryParams,
    });

    const res = await fetch(`${this.cfg.url}/?${qs.toString()}`, {
      method: "POST",
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "X-ClickHouse-User": this.cfg.user,
        "X-ClickHouse-Key": this.cfg.password,
      },
      body: sql,
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(`ClickHouse HTTP ${res.status}: ${text.slice(0, 200)}`);
    }

    const raw = (await res.text()).trim();
    if (raw.length === 0) {
      return [];
    }
    return raw
      .split("\n")
      .filter((l) => l.trim().length > 0)
      .map((line) => JSON.parse(line) as T);
  }

  async queryAuditEvents(params: AuditQueryParams): Promise<{ events: AuditEventRow[]; total: number }> {
    const { whereSql, queryParams } = buildAuditWhereClause(params);
    const dataSql = `SELECT
      toString(event_id) AS event_id,
      toString(audit_events.occurred_at) AS occurred_at,
      toString(received_at) AS received_at,
      event_type,
      severity,
      producer_service,
      producer_instance,
      actor_type,
      actor_id,
      target_type,
      target_id,
      toString(correlation_id) AS correlation_id,
      toString(causation_id) AS causation_id,
      event_data
    FROM ${this.db}.audit_events
    WHERE ${whereSql}
    ORDER BY audit_events.occurred_at DESC
    LIMIT {limit:UInt32}
    OFFSET {offset:UInt32}`;

    const countSql = `SELECT toUInt64(count()) AS total FROM ${this.db}.audit_events WHERE ${whereSql}`;

    const [events, countRows] = await Promise.all([
      this.runSelectJson<AuditEventRow>(dataSql, {
        ...queryParams,
        param_limit: String(params.limit),
        param_offset: String(params.offset),
      }),
      this.runSelectJson<{ total: string | number }>(countSql, queryParams),
    ]);

    const total = countRows[0] ? Number(countRows[0].total) : 0;
    return { events, total: Number.isFinite(total) ? total : 0 };
  }

  async queryAuditStats(windowMinutes: number): Promise<AuditStats> {
    const qp = { param_windowMinutes: String(windowMinutes) };
    const [svcRows, sevRows] = await Promise.all([
      this.runSelectJson<{ service: string; cnt: string | number }>(
        `SELECT producer_service AS service, toUInt64(count()) AS cnt
         FROM ${this.db}.audit_events
         WHERE audit_events.occurred_at >= now64(3) - toIntervalMinute({windowMinutes:UInt32})
         GROUP BY producer_service
         ORDER BY cnt DESC`,
        qp,
      ),
      this.runSelectJson<{ severity: string; cnt: string | number }>(
        `SELECT upper(severity) AS severity, toUInt64(count()) AS cnt
         FROM ${this.db}.audit_events
         WHERE audit_events.occurred_at >= now64(3) - toIntervalMinute({windowMinutes:UInt32})
         GROUP BY severity
         ORDER BY cnt DESC`,
        qp,
      ),
    ]);

    const byService = svcRows.map((r) => ({ service: r.service, count: Number(r.cnt) || 0 }));
    const bySeverity = sevRows.map((r) => ({ severity: r.severity, count: Number(r.cnt) || 0 }));
    const total = byService.reduce((acc, r) => acc + r.count, 0);

    return { windowMinutes, total, byService, bySeverity };
  }
}
