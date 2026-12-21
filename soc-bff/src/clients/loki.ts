import { type AllowedLogLevel, type AllowedService, escapeLogQlString } from "../validation.js";

export interface LogQueryParams {
  service?: AllowedService;
  level?: AllowedLogLevel;
  traceId?: string;
  query?: string;
  windowMinutes: number;
  limit: number;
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

export function buildLogQlQuery(params: LogQueryParams): string {
  const selectors: string[] = [];
  if (params.service) {
    selectors.push(`service="${params.service}"`);
  } else {
    selectors.push('service=~"gateway|auth|messaging|files|audit"');
  }
  if (params.level) {
    selectors.push(`level="${params.level}"`);
  }

  let expr = `{${selectors.join(",")}}`;
  if (params.traceId) {
    expr += ` |= "${escapeLogQlString(params.traceId)}"`;
  }
  if (params.query) {
    expr += ` |= "${escapeLogQlString(params.query)}"`;
  }
  return expr;
}

export class LokiClient {
  constructor(private readonly baseUrl: string) {}

  async queryLogs(params: LogQueryParams): Promise<SocLogEntry[]> {
    const query = buildLogQlQuery(params);
    const nowNs = BigInt(Date.now()) * 1_000_000n;
    const startNs = nowNs - BigInt(params.windowMinutes) * 60n * 1_000_000_000n;

    const qs = new URLSearchParams({
      query,
      start: startNs.toString(),
      end: nowNs.toString(),
      limit: String(params.limit),
      direction: "backward",
    });

    const res = await fetch(`${this.baseUrl}/loki/api/v1/query_range?${qs.toString()}`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`Loki HTTP ${res.status} for /loki/api/v1/query_range`);
    }

    const body = (await res.json()) as {
      status?: string;
      data?: {
        result?: Array<{
          stream?: Record<string, string>;
          values?: Array<[string, string]>;
        }>;
      };
    };

    const entries: SocLogEntry[] = [];
    for (const streamItem of body.data?.result ?? []) {
      const streamLabels = streamItem.stream ?? {};
      for (const [tsNs, line] of streamItem.values ?? []) {
        entries.push(parseLogLine(tsNs, line, streamLabels));
      }
    }

    return entries.sort((a, b) => b.ts.localeCompare(a.ts)).slice(0, params.limit);
  }
}

function parseLogLine(tsNs: string, line: string, streamLabels: Record<string, string>): SocLogEntry {
  const fallbackIso = new Date(Number(BigInt(tsNs) / 1_000_000n)).toISOString();
  try {
    const parsed = JSON.parse(line) as Record<string, unknown>;
    const traceId = typeof parsed["trace_id"] === "string" && parsed["trace_id"].length > 0 ? parsed["trace_id"] : null;
    const spanId = typeof parsed["span_id"] === "string" && parsed["span_id"].length > 0 ? parsed["span_id"] : null;
    const requestId =
      typeof parsed["request_id"] === "string" && parsed["request_id"].length > 0 ? parsed["request_id"] : null;

    return {
      ts: typeof parsed["ts"] === "string" ? parsed["ts"] : fallbackIso,
      service: typeof parsed["service"] === "string" ? parsed["service"] : (streamLabels["service"] ?? "unknown"),
      level: typeof parsed["level"] === "string" ? parsed["level"].toUpperCase() : (streamLabels["level"] ?? "INFO"),
      msg: typeof parsed["msg"] === "string" ? parsed["msg"] : line,
      traceId,
      spanId,
      requestId,
      fields: parsed,
      raw: line,
    };
  } catch {
    return {
      ts: fallbackIso,
      service: streamLabels["service"] ?? streamLabels["compose_service"] ?? "unknown",
      level: (streamLabels["level"] ?? "INFO").toUpperCase(),
      msg: line,
      traceId: null,
      spanId: null,
      requestId: null,
      fields: {},
      raw: line,
    };
  }
}
