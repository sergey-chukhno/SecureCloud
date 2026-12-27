import type { ConsensusPlane, SparklinePoint, ThreatCondition } from "../design-system";

export interface SocUser {
  username: string;
  role: string;
  expiresAt?: string;
}

export interface SocLinks {
  jaegerPublicUrl: string;
  grafanaPublicUrl: string;
}

export interface TargetStatus {
  job: string;
  service: string;
  instance: string;
  health: "up" | "down" | "unknown";
  lastScrape: string;
  scrapeDurationMs: number;
}

export interface SocAlert {
  fingerprint: string;
  alertname: string;
  severity: string;
  category: string;
  service: string;
  state: string;
  startsAt: string;
  endsAt: string;
  summary: string;
  description: string;
  silencedBy: string[];
  labels: Record<string, string>;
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

export interface SocSilence {
  id: string;
  status: string;
  createdBy: string;
  comment: string;
  startsAt: string;
  endsAt: string;
  matchers: Array<{ name: string; value: string; isRegex: boolean }>;
}

export interface OverviewResponse {
  generatedAt: string;
  threatCondition: ThreatCondition;
  activeCriticalCount: number;
  activeWarningCount: number;
  activeAlerts: SocAlert[];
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
    rps: SparklinePoint[];
    p95Ms: SparklinePoint[];
  };
}

export interface ThreatsResponse {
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
  byRouteGroup: Array<{
    routeGroup: string;
    count401: number;
    count403: number;
    count429: number;
    count5xx: number;
  }>;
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
    rejections: SparklinePoint[];
  };
}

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

export interface AuditStatsResponse {
  windowMinutes: number;
  total: number;
  byService: Array<{ service: string; count: number }>;
  bySeverity: Array<{ severity: string; count: number }>;
}

export interface SocLogEntry {
  ts: string;
  service: string;
  level: string;
  msg: string;
  traceId: string | null;
  spanId: string | null;
  requestId: string | null;
  fields: Record<string, unknown>;
  raw: string;
}

export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    credentials: "same-origin",
    ...init,
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });
  const text = await res.text();
  const data = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!res.ok) {
    throw new ApiError(res.status, typeof data["error"] === "string" ? data["error"] : `HTTP ${res.status}`);
  }
  return data as T;
}

export const socClient = {
  me: () => requestJson<{ user: SocUser; links: SocLinks }>("/api/auth/me"),
  login: (username: string, password: string) =>
    requestJson<{ user: SocUser; links: SocLinks }>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }),
  logout: () => requestJson<{ ok: boolean }>("/api/auth/logout", { method: "POST" }),
  overview: () => requestJson<OverviewResponse>("/api/metrics/overview"),
  threats: (windowMinutes = 15) => requestJson<ThreatsResponse>(`/api/metrics/threats?windowMinutes=${windowMinutes}`),
  alerts: () =>
    requestJson<{ threatCondition: ThreatCondition; alerts: SocAlert[]; rules: AlertRuleSummary[] }>("/api/alerts"),
  silences: () => requestJson<{ silences: SocSilence[] }>("/api/silences"),
  createSilence: (input: { alertname?: string; service?: string; durationMinutes: number; comment: string }) =>
    requestJson<{ silenceId: string }>("/api/silences", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  expireSilence: (id: string) =>
    requestJson<{ ok: boolean }>(`/api/silences/${encodeURIComponent(id)}`, { method: "DELETE" }),
  auditEvents: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && String(v).trim().length > 0) {
        qs.set(k, String(v));
      }
    }
    return requestJson<{ events: AuditEventRow[]; total: number; limit: number; offset: number }>(
      `/api/audit/events?${qs.toString()}`,
    );
  },
  auditStats: (windowMinutes = 1440) =>
    requestJson<AuditStatsResponse>(`/api/audit/stats?windowMinutes=${windowMinutes}`),
  auditExportUrl: (format: "csv" | "ndjson", params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams({ format });
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && String(v).trim().length > 0) {
        qs.set(k, String(v));
      }
    }
    return `/api/audit/export?${qs.toString()}`;
  },
  logs: (params: Record<string, string | number | undefined>) => {
    const qs = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) {
      if (v !== undefined && String(v).trim().length > 0) {
        qs.set(k, String(v));
      }
    }
    return requestJson<{ logs: SocLogEntry[]; jaegerPublicUrl: string }>(`/api/logs?${qs.toString()}`);
  },
};
