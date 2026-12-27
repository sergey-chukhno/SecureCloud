import { ALLOWED_ROUTE_GROUPS } from "../validation.js";

export type PlaneStatus = "NOMINAL" | "DEGRADED" | "CRITICAL";

export interface TargetStatus {
  job: string;
  service: string;
  instance: string;
  health: "up" | "down" | "unknown";
  lastScrape: string;
  scrapeDurationMs: number;
}

export interface AlertRuleSummary {
  group: string;
  name: string;
  state: "inactive" | "pending" | "firing";
  severity: string;
  category: string;
  service: string;
  summary: string;
  query: string;
  activeAlerts: number;
}

export interface ConsensusPlane {
  id: "perimeter" | "cryptoTransport" | "ledger";
  label: string;
  code: string;
  services: string[];
  status: PlaneStatus;
  detail: string;
}

export interface TimeSeriesPoint {
  ts: number;
  value: number;
}

export interface OverviewSnapshot {
  generatedAt: string;
  targets: TargetStatus[];
  targetsUp: number;
  targetsTotal: number;
  goldenSignals: {
    rps: number;
    errorRatio5xxPct: number;
    p50Ms: number;
    p95Ms: number;
    p99Ms: number;
    inFlight: number;
    gatewayAuditCircuitState: number;
    messagingActiveConnections: number;
    clickhouseAvailable: number;
  };
  consensus: ConsensusPlane[];
  series: {
    rps: TimeSeriesPoint[];
    p95Ms: TimeSeriesPoint[];
  };
}

export interface RouteRejectionBreakdown {
  routeGroup: string;
  count401: number;
  count403: number;
  count429: number;
  count5xx: number;
}

export interface ThreatsSnapshot {
  generatedAt: string;
  windowMinutes: number;
  totals: {
    rejections401: number;
    rejections403: number;
    rejections429: number;
    auditSpoofingOrTampering: number;
    auditEventsLostOrQuarantined: number;
    auditWriteErrors: number;
    alertmanagerFailures: number;
  };
  byRouteGroup: RouteRejectionBreakdown[];
  auditPipeline: {
    clickhouseAvailable: boolean;
    gatewayCircuitState: number;
    queueDepth: number;
    queueCapacity: number;
    insertP99Ms: number;
    ingestedPerSec: number;
    persistedPerSec: number;
    outboxBacklogs: {
      gateway: number;
      auth: number;
      files: number;
      messaging: number;
    };
    oldestPendingAgeSec: {
      gateway: number;
      auth: number;
      files: number;
    };
  };
  series: {
    rejections: TimeSeriesPoint[];
  };
}

interface PromVectorResult {
  metric: Record<string, string>;
  value: [number, string];
}

interface PromMatrixResult {
  metric: Record<string, string>;
  values: Array<[number, string]>;
}

function parseFinite(raw: string | undefined): number {
  if (!raw) {
    return 0;
  }
  const n = Number(raw);
  return Number.isFinite(n) ? n : 0;
}

export class PrometheusClient {
  constructor(private readonly baseUrl: string) {}

  private async fetchJson<T>(pathAndQuery: string): Promise<T> {
    const res = await fetch(`${this.baseUrl}${pathAndQuery}`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`Prometheus HTTP ${res.status} for ${pathAndQuery}`);
    }
    return (await res.json()) as T;
  }

  async queryInstant(query: string): Promise<PromVectorResult[]> {
    const qs = new URLSearchParams({ query });
    const body = await this.fetchJson<{ status: string; data?: { result?: PromVectorResult[] } }>(
      `/api/v1/query?${qs.toString()}`,
    );
    return body.data?.result ?? [];
  }

  async queryScalar(query: string): Promise<number> {
    const res = await this.queryInstant(query);
    return res[0] ? parseFinite(res[0].value[1]) : 0;
  }

  async queryRange(query: string, windowMinutes: number, stepSeconds: number): Promise<TimeSeriesPoint[]> {
    const endSec = Math.floor(Date.now() / 1000);
    const startSec = endSec - windowMinutes * 60;
    const qs = new URLSearchParams({
      query,
      start: String(startSec),
      end: String(endSec),
      step: `${stepSeconds}s`,
    });
    const body = await this.fetchJson<{ status: string; data?: { result?: PromMatrixResult[] } }>(
      `/api/v1/query_range?${qs.toString()}`,
    );
    const first = body.data?.result?.[0];
    if (!first) {
      return [];
    }
    return first.values.map(([ts, val]) => ({ ts: ts * 1000, value: parseFinite(val) }));
  }

  async getTargets(): Promise<TargetStatus[]> {
    const body = await this.fetchJson<{
      status: string;
      data?: {
        activeTargets?: Array<{
          labels?: Record<string, string>;
          scrapeUrl?: string;
          health?: string;
          lastScrape?: string;
          lastScrapeDuration?: number;
        }>;
      };
    }>("/api/v1/targets");

    const rawTargets = body.data?.activeTargets ?? [];
    return rawTargets
      .map((t) => ({
        job: t.labels?.["job"] ?? "unknown",
        service: t.labels?.["service"] ?? t.labels?.["job"] ?? "unknown",
        instance: t.labels?.["instance"] ?? t.scrapeUrl ?? "",
        health: (t.health === "up" ? "up" : t.health === "down" ? "down" : "unknown") as
          | "up"
          | "down"
          | "unknown",
        lastScrape: t.lastScrape ?? "",
        scrapeDurationMs: Math.round((t.lastScrapeDuration ?? 0) * 1000 * 100) / 100,
      }))
      .sort((a, b) => a.service.localeCompare(b.service));
  }

  async getRules(): Promise<AlertRuleSummary[]> {
    const body = await this.fetchJson<{
      status: string;
      data?: {
        groups?: Array<{
          name: string;
          rules: Array<{
            type: string;
            name: string;
            query: string;
            state?: string;
            labels?: Record<string, string>;
            annotations?: Record<string, string>;
            alerts?: unknown[];
          }>;
        }>;
      };
    }>("/api/v1/rules");

    const out: AlertRuleSummary[] = [];
    for (const grp of body.data?.groups ?? []) {
      for (const r of grp.rules) {
        if (r.type !== "alerting") {
          continue;
        }
        out.push({
          group: grp.name,
          name: r.name,
          state: r.state === "firing" ? "firing" : r.state === "pending" ? "pending" : "inactive",
          severity: r.labels?.["severity"] ?? "info",
          category: r.labels?.["category"] ?? "general",
          service: r.labels?.["service"] ?? "cluster",
          summary: r.annotations?.["summary"] ?? r.name,
          query: r.query,
          activeAlerts: Array.isArray(r.alerts) ? r.alerts.length : 0,
        });
      }
    }
    return out;
  }

  async fetchOverview(): Promise<OverviewSnapshot> {
    const [
      targets,
      rps,
      errorRatio5xxPct,
      p50Sec,
      p95Sec,
      p99Sec,
      inFlight,
      gatewayAuditCircuitState,
      messagingActiveConnections,
      clickhouseAvailable,
      rpsSeries,
      p95Series,
    ] = await Promise.all([
      this.getTargets(),
      this.queryScalar("sum(rate(securecloud_gateway_http_requests_total[1m])) or vector(0)"),
      this.queryScalar(
        '100 * ((sum(rate(securecloud_gateway_http_requests_total{status_class="5xx"}[2m])) or vector(0)) / clamp_min(sum(rate(securecloud_gateway_http_requests_total[2m])), 0.001))',
      ),
      this.queryScalar(
        "histogram_quantile(0.50, sum by (le) (rate(securecloud_gateway_http_request_duration_seconds_bucket[5m]))) or vector(0)",
      ),
      this.queryScalar(
        "histogram_quantile(0.95, sum by (le) (rate(securecloud_gateway_http_request_duration_seconds_bucket[5m]))) or vector(0)",
      ),
      this.queryScalar(
        "histogram_quantile(0.99, sum by (le) (rate(securecloud_gateway_http_request_duration_seconds_bucket[5m]))) or vector(0)",
      ),
      this.queryScalar("sum(securecloud_gateway_http_in_flight_requests) or vector(0)"),
      this.queryScalar("gateway_audit_circuit_state or vector(0)"),
      this.queryScalar("sum(messaging_active_connections) or vector(0)"),
      this.queryScalar("audit_clickhouse_available or vector(0)"),
      this.queryRange("sum(rate(securecloud_gateway_http_requests_total[1m])) or vector(0)", 15, 30),
      this.queryRange(
        "histogram_quantile(0.95, sum by (le) (rate(securecloud_gateway_http_request_duration_seconds_bucket[5m]))) or vector(0)",
        15,
        30,
      ),
    ]);

    const targetsUp = targets.filter((t) => t.health === "up").length;
    const consensus = computeConsensusMatrix(targets, {
      errorRatio5xxPct,
      gatewayAuditCircuitState,
      clickhouseAvailable,
    });

    return {
      generatedAt: new Date().toISOString(),
      targets,
      targetsUp,
      targetsTotal: targets.length,
      goldenSignals: {
        rps: round2(rps),
        errorRatio5xxPct: round2(errorRatio5xxPct),
        p50Ms: round2(p50Sec * 1000),
        p95Ms: round2(p95Sec * 1000),
        p99Ms: round2(p99Sec * 1000),
        inFlight: Math.round(inFlight),
        gatewayAuditCircuitState: Math.round(gatewayAuditCircuitState),
        messagingActiveConnections: Math.round(messagingActiveConnections),
        clickhouseAvailable: Math.round(clickhouseAvailable),
      },
      consensus,
      series: {
        rps: rpsSeries.map((pt) => ({ ts: pt.ts, value: round2(pt.value) })),
        p95Ms: p95Series.map((pt) => ({ ts: pt.ts, value: round2(pt.value * 1000) })),
      },
    };
  }

  async fetchThreats(windowMinutes: number): Promise<ThreatsSnapshot> {
    const win = `${windowMinutes}m`;
    const [
      authByRoute,
      rlByRoute,
      err5xxByRoute,
      auditSpoofing,
      auditLost,
      auditWriteErrors,
      amFailures,
      clickhouseAvailable,
      gatewayCircuitState,
      queueDepth,
      queueCapacity,
      insertP99Sec,
      ingestedPerSec,
      persistedPerSec,
      gwBacklog,
      authBacklog,
      filesBacklog,
      msgBacklog,
      gwAge,
      authAge,
      filesAge,
      rejectionsSeries,
    ] = await Promise.all([
      this.queryInstant(`sum by (route_group, status) (increase(securecloud_gateway_auth_rejections_total[${win}]))`),
      this.queryInstant(`sum by (route_group) (increase(securecloud_gateway_rate_limit_rejections_total[${win}]))`),
      this.queryInstant(
        `sum by (route_group) (increase(securecloud_gateway_http_requests_total{status_class="5xx"}[${win}]))`,
      ),
      this.queryScalar(
        `(sum(increase(audit_rejected_events_total{reason=~"unauthenticated|producer_mismatch|sensitive_data"}[${win}])) or vector(0)) + (increase(audit_dedup_payload_conflicts_total[${win}]) or vector(0))`,
      ),
      this.queryScalar(
        `(sum(increase(gateway_audit_events_lost_total[${win}])) or vector(0)) + (sum(increase(gateway_audit_events_quarantined_total[${win}])) or vector(0)) + (increase(gateway_audit_spool_torn_records_total[${win}]) or vector(0)) + (sum(increase(auth_outbox_quarantined_total[${win}])) or vector(0)) + (sum(increase(files_outbox_quarantined_total[${win}])) or vector(0)) + (sum(increase(messaging_audit_events_quarantined_total[${win}])) or vector(0))`,
      ),
      this.queryScalar(
        `(sum(increase(audit_clickhouse_insert_operations_total{outcome=~"failure|timeout"}[${win}])) or vector(0)) + (increase(audit_clickhouse_bulkhead_rejections_total[${win}]) or vector(0)) + (increase(audit_persistence_ambiguous_outcomes_total[${win}]) or vector(0))`,
      ),
      this.queryScalar(`sum(increase(alertmanager_notifications_failed_total[${win}])) or vector(0)`),
      this.queryScalar("audit_clickhouse_available or vector(0)"),
      this.queryScalar("gateway_audit_circuit_state or vector(0)"),
      this.queryScalar("audit_queue_depth or vector(0)"),
      this.queryScalar("audit_queue_capacity or vector(10000)"),
      this.queryScalar(
        "histogram_quantile(0.99, sum by (le) (rate(audit_clickhouse_insert_duration_seconds_bucket[5m]))) or vector(0)",
      ),
      this.queryScalar("sum(rate(audit_ingested_events_total[1m])) or vector(0)"),
      this.queryScalar("sum(rate(audit_persisted_events_total[1m])) or vector(0)"),
      this.queryScalar("sum(gateway_audit_pending_events) or vector(0)"),
      this.queryScalar("auth_outbox_pending_events or vector(0)"),
      this.queryScalar("files_outbox_pending_events or vector(0)"),
      this.queryScalar("sum(messaging_audit_outbox_backlog_gauge) or vector(0)"),
      this.queryScalar("gateway_audit_oldest_pending_age_seconds or vector(0)"),
      this.queryScalar("auth_outbox_oldest_pending_age_seconds or vector(0)"),
      this.queryScalar("files_outbox_oldest_pending_age_seconds or vector(0)"),
      this.queryRange(
        "(sum(rate(securecloud_gateway_auth_rejections_total[1m])) or vector(0)) + (sum(rate(securecloud_gateway_rate_limit_rejections_total[1m])) or vector(0))",
        Math.min(windowMinutes, 60),
        30,
      ),
    ]);

    const byRoute = new Map<string, RouteRejectionBreakdown>();
    for (const rg of ALLOWED_ROUTE_GROUPS) {
      byRoute.set(rg, { routeGroup: rg, count401: 0, count403: 0, count429: 0, count5xx: 0 });
    }

    let rejections401 = 0;
    let rejections403 = 0;
    for (const row of authByRoute) {
      const rg = row.metric["route_group"] ?? "other";
      const status = row.metric["status"] ?? "";
      const val = Math.round(parseFinite(row.value[1]));
      const entry = byRoute.get(rg) ?? { routeGroup: rg, count401: 0, count403: 0, count429: 0, count5xx: 0 };
      if (status === "401") {
        entry.count401 += val;
        rejections401 += val;
      } else if (status === "403") {
        entry.count403 += val;
        rejections403 += val;
      }
      byRoute.set(rg, entry);
    }

    let rejections429 = 0;
    for (const row of rlByRoute) {
      const rg = row.metric["route_group"] ?? "other";
      const val = Math.round(parseFinite(row.value[1]));
      const entry = byRoute.get(rg) ?? { routeGroup: rg, count401: 0, count403: 0, count429: 0, count5xx: 0 };
      entry.count429 += val;
      rejections429 += val;
      byRoute.set(rg, entry);
    }

    for (const row of err5xxByRoute) {
      const rg = row.metric["route_group"] ?? "other";
      const val = Math.round(parseFinite(row.value[1]));
      const entry = byRoute.get(rg) ?? { routeGroup: rg, count401: 0, count403: 0, count429: 0, count5xx: 0 };
      entry.count5xx += val;
      byRoute.set(rg, entry);
    }

    return {
      generatedAt: new Date().toISOString(),
      windowMinutes,
      totals: {
        rejections401,
        rejections403,
        rejections429,
        auditSpoofingOrTampering: Math.round(auditSpoofing),
        auditEventsLostOrQuarantined: Math.round(auditLost),
        auditWriteErrors: Math.round(auditWriteErrors),
        alertmanagerFailures: Math.round(amFailures),
      },
      byRouteGroup: Array.from(byRoute.values()),
      auditPipeline: {
        clickhouseAvailable: clickhouseAvailable >= 1,
        gatewayCircuitState: Math.round(gatewayCircuitState),
        queueDepth: Math.round(queueDepth),
        queueCapacity: Math.max(1, Math.round(queueCapacity)),
        insertP99Ms: round2(insertP99Sec * 1000),
        ingestedPerSec: round2(ingestedPerSec),
        persistedPerSec: round2(persistedPerSec),
        outboxBacklogs: {
          gateway: Math.round(gwBacklog),
          auth: Math.round(authBacklog),
          files: Math.round(filesBacklog),
          messaging: Math.round(msgBacklog),
        },
        oldestPendingAgeSec: {
          gateway: Math.round(gwAge),
          auth: Math.round(authAge),
          files: Math.round(filesAge),
        },
      },
      series: {
        rejections: rejectionsSeries.map((pt) => ({ ts: pt.ts, value: round2(pt.value) })),
      },
    };
  }
}

export function computeConsensusMatrix(
  targets: TargetStatus[],
  signals: {
    errorRatio5xxPct: number;
    gatewayAuditCircuitState: number;
    clickhouseAvailable: number;
  },
): ConsensusPlane[] {
  const healthMap = new Map<string, "up" | "down" | "unknown">();
  for (const t of targets) {
    healthMap.set(t.service, t.health);
  }
  const isUp = (svc: string) => healthMap.get(svc) === "up";

  const gwUp = isUp("gateway");
  const authUp = isUp("auth");
  const perimeterStatus: PlaneStatus =
    !gwUp || !authUp ? "CRITICAL" : signals.errorRatio5xxPct > 1 ? "DEGRADED" : "NOMINAL";

  const msgUp = isUp("messaging");
  const filesUp = isUp("files");
  const transportStatus: PlaneStatus =
    !msgUp && !filesUp ? "CRITICAL" : !msgUp || !filesUp ? "DEGRADED" : "NOMINAL";

  const auditUp = isUp("audit");
  const chUp = signals.clickhouseAvailable >= 1;
  const cbOpen = signals.gatewayAuditCircuitState === 2;
  const cbHalfOpen = signals.gatewayAuditCircuitState === 1;
  const ledgerStatus: PlaneStatus =
    !auditUp || !chUp || cbOpen ? "CRITICAL" : cbHalfOpen ? "DEGRADED" : "NOMINAL";

  return [
    {
      id: "perimeter",
      code: "NODE-01",
      label: "PERIMETER",
      services: ["gateway", "auth"],
      status: perimeterStatus,
      detail:
        perimeterStatus === "NOMINAL"
          ? "TLS 1.3 + Auth mTLS nominal"
          : !gwUp || !authUp
            ? "Core ingress/auth node unreachable"
            : `5xx ratio elevated (${round2(signals.errorRatio5xxPct)}%)`,
    },
    {
      id: "cryptoTransport",
      code: "NODE-02",
      label: "CRYPTO-TRANSPORT",
      services: ["messaging", "files"],
      status: transportStatus,
      detail:
        transportStatus === "NOMINAL"
          ? "Relay & encrypted blob planes UP"
          : !msgUp && !filesUp
            ? "Both transport nodes unreachable"
            : `${!msgUp ? "messaging" : "files"} offline`,
    },
    {
      id: "ledger",
      code: "NODE-03",
      label: "LEDGER",
      services: ["audit", "clickhouse"],
      status: ledgerStatus,
      detail:
        ledgerStatus === "NOMINAL"
          ? "Audit CB closed · ClickHouse OK"
          : cbOpen
            ? "Gateway audit circuit OPEN"
            : cbHalfOpen
              ? "Gateway audit circuit HALF-OPEN"
              : !auditUp
                ? "Audit service unreachable"
                : "ClickHouse ledger unavailable",
    },
  ];
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}
