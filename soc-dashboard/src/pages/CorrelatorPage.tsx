import { useEffect, useState } from "react";
import { ExternalLink, Pause, Play, Search } from "lucide-react";
import { type SocLogEntry, socClient } from "../api/socClient";
import { HudFrame, TacticalDataGrid } from "../design-system";

export interface CorrelatorPageProps {
  refreshTick: number;
  jaegerFallbackUrl: string;
}

export function CorrelatorPage({ refreshTick, jaegerFallbackUrl }: CorrelatorPageProps) {
  const [service, setService] = useState("");
  const [level, setLevel] = useState("");
  const [traceId, setTraceId] = useState("");
  const [query, setQuery] = useState("");
  const [paused, setPaused] = useState(false);
  const [logs, setLogs] = useState<SocLogEntry[]>([]);
  const [jaegerUrl, setJaegerUrl] = useState(jaegerFallbackUrl);
  const [selected, setSelected] = useState<SocLogEntry | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [nonce, setNonce] = useState(0);

  const effectiveTick = paused ? 0 : refreshTick;

  useEffect(() => {
    let active = true;
    socClient
      .logs({
        service: service || undefined,
        level: level || undefined,
        traceId: traceId.trim() || undefined,
        query: query.trim() || undefined,
        windowMinutes: 60,
        limit: 100,
      })
      .then((res) => {
        if (!active) return;
        setLogs(res.logs);
        if (res.jaegerPublicUrl) setJaegerUrl(res.jaegerPublicUrl);
        setError(null);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to query Loki");
      });
    return () => {
      active = false;
    };
  }, [service, level, nonce, effectiveTick]);

  return (
    <div className="space-y-4">
      <HudFrame
        code="MOD-05"
        title={`LOKI LOGS & TRACE CORRELATOR (${logs.length})`}
        tone="cyan"
        rightSlot={
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            className="inline-flex cursor-pointer items-center gap-1 border border-[#38bdf8]/60 bg-[#38bdf8]/10 px-2 py-1 text-[10px] font-bold text-[#38bdf8]"
          >
            {paused ? <Play className="h-3 w-3" /> : <Pause className="h-3 w-3" />}
            {paused ? "RESUME TAIL" : "PAUSE TAIL"}
          </button>
        }
      >
        <div className="mb-3 grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-5">
          <select
            aria-label="Filter logs by service"
            value={service}
            onChange={(e) => setService(e.target.value)}
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#38bdf8]"
          >
            <option value="">All services</option>
            <option value="gateway">gateway</option>
            <option value="auth">auth</option>
            <option value="messaging">messaging</option>
            <option value="files">files</option>
            <option value="audit">audit</option>
          </select>
          <select
            aria-label="Filter logs by level"
            value={level}
            onChange={(e) => setLevel(e.target.value)}
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#38bdf8]"
          >
            <option value="">All levels</option>
            <option value="INFO">INFO</option>
            <option value="WARN">WARN</option>
            <option value="ERROR">ERROR</option>
          </select>
          <input
            aria-label="Filter logs by W3C trace ID"
            value={traceId}
            onChange={(e) => setTraceId(e.target.value)}
            placeholder="trace_id (hex)"
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#38bdf8]"
          />
          <input
            aria-label="Filter logs by substring"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search message text"
            className="border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-xs text-[#e8ecf4] outline-none focus:border-[#38bdf8]"
          />
          <button
            type="button"
            onClick={() => setNonce((n) => n + 1)}
            className="inline-flex cursor-pointer items-center justify-center gap-1.5 border border-[#38bdf8] bg-[#38bdf8]/15 px-3 py-1.5 text-xs font-bold uppercase text-[#38bdf8] hover:bg-[#38bdf8] hover:text-[#050507]"
          >
            <Search className="h-3.5 w-3.5" /> FILTER
          </button>
        </div>

        {error && (
          <div className="mb-3 border border-[#ff1e27]/80 bg-[#ff1e27]/12 px-3 py-2 text-xs text-[#ff1e27]">
            {error}
          </div>
        )}

        <TacticalDataGrid
          rows={logs}
          rowKey={(l) => `${l.ts}-${l.requestId ?? l.spanId ?? l.raw.slice(0, 24)}`}
          selectedKey={selected ? `${selected.ts}-${selected.requestId ?? selected.spanId ?? selected.raw.slice(0, 24)}` : null}
          onRowClick={(row) => setSelected(row)}
          emptyMessage="NO STRUCTURED LOGS IN LAST 60M"
          columns={[
            { key: "ts", header: "Timestamp", render: (l) => <span className="whitespace-nowrap text-[#9aa4b8]">{new Date(l.ts).toLocaleTimeString()}</span> },
            {
              key: "lvl",
              header: "Level",
              render: (l) => (
                <span
                  className={
                    l.level === "ERROR"
                      ? "font-bold text-[#ff1e27]"
                      : l.level === "WARN"
                        ? "font-bold text-[#f5c542]"
                        : "text-[#00ff66]"
                  }
                >
                  {l.level}
                </span>
              ),
            },
            { key: "svc", header: "Service", render: (l) => <span className="text-[#ff6a00]">{l.service}</span> },
            { key: "msg", header: "Message", render: (l) => <span>{l.msg}</span> },
            {
              key: "trace",
              header: "Jaeger Trace",
              render: (l) =>
                l.traceId ? (
                  <a
                    href={`${jaegerUrl}/trace/${encodeURIComponent(l.traceId)}`}
                    target="_blank"
                    rel="noreferrer"
                    onClick={(e) => e.stopPropagation()}
                    className="inline-flex items-center gap-1 border border-[#38bdf8]/60 bg-[#38bdf8]/10 px-2 py-0.5 text-[10px] font-bold text-[#38bdf8] hover:bg-[#38bdf8] hover:text-[#050507]"
                  >
                    {l.traceId.slice(0, 10)}… <ExternalLink className="h-2.5 w-2.5" />
                  </a>
                ) : (
                  <span className="text-[#5f6b82]">—</span>
                ),
            },
          ]}
        />
      </HudFrame>

      {selected && (
        <HudFrame
          code="LOG-JSON"
          title={`STRUCTURED ENTRY · ${selected.service}`}
          tone="cyan"
          rightSlot={
            <button
              type="button"
              onClick={() => setSelected(null)}
              className="cursor-pointer border border-[#313a4f] px-2 py-0.5 text-[10px] text-[#9aa4b8]"
            >
              CLOSE
            </button>
          }
        >
          <pre className="overflow-x-auto border border-[#1f2533] bg-[#050507] p-3 text-[11px] text-[#e8ecf4]">
            {JSON.stringify(selected.fields, null, 2)}
          </pre>
        </HudFrame>
      )}
    </div>
  );
}
