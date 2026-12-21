import { useEffect, useState } from "react";
import { Download, Search } from "lucide-react";
import { type AuditEventRow, type AuditStatsResponse, socClient } from "../api/socClient";
import { HudFrame, TacticalDataGrid, TelemetryStatCard } from "../design-system";

export interface AuditLedgerPageProps {
  refreshTick: number;
}

export function AuditLedgerPage({ refreshTick }: AuditLedgerPageProps) {
  const [service, setService] = useState("");
  const [severity, setSeverity] = useState("");
  const [eventType, setEventType] = useState("");
  const [correlationId, setCorrelationId] = useState("");
  const [windowMinutes, setWindowMinutes] = useState(1440);
  const [offset, setOffset] = useState(0);
  const limit = 25;

  const [events, setEvents] = useState<AuditEventRow[]>([]);
  const [total, setTotal] = useState(0);
  const [stats, setStats] = useState<AuditStatsResponse | null>(null);
  const [selected, setSelected] = useState<AuditEventRow | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [queryNonce, setQueryNonce] = useState(0);

  const activeParams = {
    service: service || undefined,
    severity: severity || undefined,
    eventType: eventType.trim() || undefined,
    correlationId: correlationId.trim() || undefined,
    windowMinutes,
    limit,
    offset,
  };

  useEffect(() => {
    let active = true;
    Promise.all([socClient.auditEvents(activeParams), socClient.auditStats(windowMinutes)])
      .then(([evRes, stRes]) => {
        if (!active) return;
        setEvents(evRes.events);
        setTotal(evRes.total);
        setStats(stRes);
        setError(null);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to query ClickHouse audit ledger");
      });
    return () => {
      active = false;
    };
  }, [service, severity, windowMinutes, offset, queryNonce, refreshTick]);

  const exportParams = {
    service: service || undefined,
    severity: severity || undefined,
    eventType: eventType.trim() || undefined,
    correlationId: correlationId.trim() || undefined,
    windowMinutes,
    limit: 500,
  };

  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <TelemetryStatCard label="Total Events" value={stats?.total ?? 0} tone="cyan" hint={`Last ${windowMinutes}m`} />
        <TelemetryStatCard
          label="Critical / Security"
          value={
            (stats?.bySeverity
              .filter((s) => s.severity === "CRITICAL" || s.severity === "SECURITY")
              .reduce((acc, s) => acc + s.count, 0)) ?? 0
          }
          tone="crimson"
        />
        <TelemetryStatCard
          label="Producers Active"
          value={stats?.byService.length ?? 0}
          tone="green"
          hint={stats?.byService.map((s) => s.service).join(", ") || "none"}
        />
        <TelemetryStatCard label="Ledger Engine" value="CLICKHOUSE" tone="orange" hint="SELECT-only · 36mo TTL" />
      </div>

      <HudFrame
        code="MOD-04"
        title={`IMMUTABLE AUDIT LEDGER (${total} MATCHED)`}
        tone="cyan"
        rightSlot={
          <div className="flex items-center gap-1.5">
            <a
              href={socClient.auditExportUrl("csv", exportParams)}
              className="inline-flex items-center gap-1 border border-[#38bdf8]/60 bg-[#38bdf8]/10 px-2 py-1 text-[10px] font-bold text-[#38bdf8] hover:bg-[#38bdf8] hover:text-[#050507]"
            >
              <Download className="h-3 w-3" /> CSV
            </a>
            <a
              href={socClient.auditExportUrl("ndjson", exportParams)}
              className="inline-flex items-center gap-1 border border-[#ff6a00]/60 bg-[#ff6a00]/10 px-2 py-1 text-[10px] font-bold text-[#ff6a00] hover:bg-[#ff6a00] hover:text-[#050507]"
            >
              <Download className="h-3 w-3" /> NDJSON
            </a>
          </div>
        }
      >
        <div className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-6">
          <select
            aria-label="Filter by producer service"
            value={service}
            onChange={(e) => {
              setOffset(0);
              setService(e.target.value);
            }}
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
          >
            <option value="">All services</option>
            <option value="gateway">gateway</option>
            <option value="auth">auth</option>
            <option value="messaging">messaging</option>
            <option value="files">files</option>
            <option value="audit">audit</option>
          </select>

          <select
            aria-label="Filter by severity"
            value={severity}
            onChange={(e) => {
              setOffset(0);
              setSeverity(e.target.value);
            }}
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
          >
            <option value="">All severities</option>
            <option value="INFO">INFO</option>
            <option value="WARNING">WARNING</option>
            <option value="SECURITY">SECURITY</option>
            <option value="CRITICAL">CRITICAL</option>
          </select>

          <select
            aria-label="Filter by time window"
            value={windowMinutes}
            onChange={(e) => {
              setOffset(0);
              setWindowMinutes(Number(e.target.value));
            }}
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
          >
            <option value={60}>Last 1h</option>
            <option value={1440}>Last 24h</option>
            <option value={10080}>Last 7d</option>
            <option value={43200}>Last 30d</option>
          </select>

          <input
            aria-label="Filter by event type"
            value={eventType}
            onChange={(e) => setEventType(e.target.value)}
            placeholder="event_type substring"
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
          />

          <input
            aria-label="Filter by correlation UUID"
            value={correlationId}
            onChange={(e) => setCorrelationId(e.target.value)}
            placeholder="correlation_id (UUID)"
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
          />

          <button
            type="button"
            onClick={() => {
              setOffset(0);
              setQueryNonce((n) => n + 1);
            }}
            className="inline-flex cursor-pointer items-center justify-center gap-1.5 border border-[#ff6a00] bg-[#ff6a00]/15 px-3 py-1.5 text-xs font-bold uppercase text-[#ff6a00] hover:bg-[#ff6a00] hover:text-[#050507]"
          >
            <Search className="h-3.5 w-3.5" /> QUERY
          </button>
        </div>

        {error && (
          <div className="mb-3 border border-[#ff1e27]/80 bg-[#ff1e27]/12 px-3 py-2 text-xs text-[#ff1e27]">
            {error}
          </div>
        )}

        <TacticalDataGrid
          rows={events}
          rowKey={(r) => r.event_id}
          selectedKey={selected?.event_id}
          onRowClick={(row) => setSelected(row)}
          emptyMessage="NO AUDIT EVENTS IN SELECTED WINDOW"
          columns={[
            { key: "ts", header: "Occurred (UTC)", render: (r) => <span className="whitespace-nowrap text-[#9aa4b8]">{r.occurred_at}</span> },
            {
              key: "sev",
              header: "Severity",
              render: (r) => (
                <span
                  className={
                    r.severity === "CRITICAL" || r.severity === "SECURITY"
                      ? "font-bold text-[#ff1e27]"
                      : r.severity === "WARNING" || r.severity === "WARN"
                        ? "font-bold text-[#f5c542]"
                        : "text-[#00ff66]"
                  }
                >
                  {r.severity}
                </span>
              ),
            },
            { key: "svc", header: "Producer", render: (r) => <span className="text-[#ff6a00]">{r.producer_service}</span> },
            { key: "type", header: "Event Type", render: (r) => <span className="font-semibold">{r.event_type}</span> },
            { key: "actor", header: "Actor", render: (r) => <span className="text-[#9aa4b8]">{r.actor_id || r.actor_type || "—"}</span> },
          ]}
        />

        <div className="mt-3 flex items-center justify-between text-xs text-[#9aa4b8]">
          <span>
            SHOWING {events.length === 0 ? 0 : offset + 1}–{offset + events.length} OF {total}
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - limit))}
              className="cursor-pointer border border-[#313a4f] px-2.5 py-1 disabled:opacity-40"
            >
              PREV
            </button>
            <button
              type="button"
              disabled={offset + limit >= total}
              onClick={() => setOffset(offset + limit)}
              className="cursor-pointer border border-[#313a4f] px-2.5 py-1 disabled:opacity-40"
            >
              NEXT
            </button>
          </div>
        </div>
      </HudFrame>

      {selected && (
        <HudFrame
          code="INSPECT"
          title={`EVENT ${selected.event_id}`}
          tone="orange"
          rightSlot={
            <button
              type="button"
              onClick={() => setSelected(null)}
              className="cursor-pointer border border-[#313a4f] px-2 py-0.5 text-[10px] text-[#9aa4b8] hover:border-[#ff6a00]"
            >
              CLOSE
            </button>
          }
        >
          <pre className="overflow-x-auto border border-[#1f2533] bg-[#050507] p-3 text-[11px] text-[#e8ecf4]">
            {JSON.stringify(selected, null, 2)}
          </pre>
        </HudFrame>
      )}
    </div>
  );
}
