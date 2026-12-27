import { AlertTriangle, ArrowRight, ShieldAlert, ShieldCheck } from "lucide-react";

export interface IncidentItem {
  id: string;
  alertname: string;
  severity: string;
  service: string;
  summary: string;
  startsAt?: string;
}

export interface IncidentFeedPanelProps {
  code?: string;
  title?: string;
  incidents: IncidentItem[];
  onInspect?: (incident: IncidentItem) => void;
  className?: string;
}

function formatElapsed(startsAt?: string): string {
  if (!startsAt) return "LIVE";
  const parsed = Date.parse(startsAt);
  if (!Number.isFinite(parsed)) return "LIVE";
  const diffSec = Math.max(0, Math.floor((Date.now() - parsed) / 1000));
  if (diffSec < 60) return `${diffSec}s`;
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ${diffSec % 60}s`;
  const hours = Math.floor(mins / 60);
  return `${hours}h ${mins % 60}m`;
}

export function IncidentFeedPanel({
  code = "INC-01",
  title = "ACTIVE INCIDENT FEED",
  incidents,
  onInspect,
  className = "",
}: IncidentFeedPanelProps) {
  const criticalCount = incidents.filter((i) => i.severity.toLowerCase() === "critical").length;
  const warningCount = incidents.filter((i) => i.severity.toLowerCase() === "warning").length;
  const hasCritical = criticalCount > 0;
  const hasActive = incidents.length > 0;

  if (!hasActive) {
    return (
      <section
        aria-label={title}
        className={`relative border border-[#1a2922] bg-[#060908] hud-chamfer ${className}`}
      >
        <header className="flex items-center justify-between gap-2 border-b border-[#16231d] bg-[#080d0b] px-4 py-2">
          <div className="flex items-center gap-2 min-w-0">
            <span className="inline-block border border-[#00ff66]/35 bg-black/50 px-1.5 py-0.5 text-[10px] font-bold tracking-widest text-[#00ff66]/80 hud-mono">
              {code}
            </span>
            <h2 className="hud-display truncate text-sm font-bold tracking-widest text-[#9aa4b8]">
              {title}
            </h2>
          </div>
          <span className="border border-[#00ff66]/40 bg-[#00ff66]/10 px-1.5 py-0.5 text-[10px] font-bold tracking-widest text-[#00ff66] hud-mono">
            ALL CLEAR
          </span>
        </header>
        <div className="flex flex-col items-center justify-center gap-2 px-4 py-10 text-center">
          <ShieldCheck className="h-6 w-6 text-[#00ff66]/80" />
          <div className="text-[11px] font-semibold tracking-[0.14em] text-[#00ff66] hud-mono">
            ● ALL CLEAR // ZERO ACTIVE INCIDENTS
          </div>
          <div className="text-[10px] tracking-[0.12em] text-[#5f6b82]">
            PERIMETER, TRANSPORT &amp; LEDGER QUIET
          </div>
        </div>
      </section>
    );
  }

  const shellClass = hasCritical
    ? "border-2 border-[#ff1e27]/85 bg-[#14070a]/95 hud-alert-pulse"
    : "border-2 border-[#f5c542]/80 bg-[#141006]/95";
  const cornerColor = hasCritical ? "border-[#ff1e27]" : "border-[#f5c542]";
  const hazardClass = hasCritical ? "hud-hazard-crimson" : "hud-hazard-amber";
  const accentText = hasCritical ? "text-[#ff1e27]" : "text-[#f5c542]";
  const headerBg = hasCritical
    ? "border-[#ff1e27]/40 bg-[#1b080c]/90"
    : "border-[#f5c542]/40 bg-[#1b1508]/90";
  const Icon = hasCritical ? ShieldAlert : AlertTriangle;

  return (
    <section
      aria-label={title}
      className={`relative flex flex-col hud-chamfer ${shellClass} ${className}`}
    >
      <span className={`pointer-events-none absolute top-0 left-0 h-3 w-3 border-t-2 border-l-2 ${cornerColor}`} />
      <span className={`pointer-events-none absolute top-0 right-0 h-3 w-3 border-t-2 border-r-2 ${cornerColor}`} />
      <span className={`pointer-events-none absolute bottom-0 left-0 h-3 w-3 border-b-2 border-l-2 ${cornerColor}`} />
      <span className={`pointer-events-none absolute bottom-0 right-0 h-3 w-3 border-b-2 border-r-2 ${cornerColor}`} />

      {/* Tactical Hazard-Stripe Ribbon */}
      <div aria-hidden="true" className={`h-2.5 w-full ${hazardClass}`} />

      <header className={`flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2 ${headerBg}`}>
        <div className="flex items-center gap-2 min-w-0">
          <Icon className={`h-4 w-4 shrink-0 ${accentText}`} />
          <span
            className={`inline-block border border-current/50 bg-black/60 px-1.5 py-0.5 text-[10px] font-bold tracking-widest hud-mono ${accentText}`}
          >
            {code}
          </span>
          <h2 className="hud-display truncate text-sm font-extrabold tracking-widest text-[#e8ecf4]">
            {title}
          </h2>
        </div>

        <div className="flex items-center gap-1.5 shrink-0 hud-mono">
          {criticalCount > 0 && (
            <span className="border border-[#ff1e27]/80 bg-[#ff1e27]/20 px-1.5 py-0.5 text-[10px] font-bold tracking-wider text-[#ff1e27]">
              [ {criticalCount} CRITICAL ]
            </span>
          )}
          {warningCount > 0 && (
            <span className="border border-[#f5c542]/80 bg-[#f5c542]/20 px-1.5 py-0.5 text-[10px] font-bold tracking-wider text-[#f5c542]">
              [ {warningCount} WARNING ]
            </span>
          )}
        </div>
      </header>

      <div className="space-y-2.5 p-3.5">
        {incidents.map((incident) => {
          const isCrit = incident.severity.toLowerCase() === "critical";
          const rail = isCrit ? "border-l-[#ff1e27]" : "border-l-[#f5c542]";
          const sevBadge = isCrit
            ? "border-[#ff1e27]/75 bg-[#ff1e27]/20 text-[#ff1e27]"
            : "border-[#f5c542]/75 bg-[#f5c542]/20 text-[#f5c542]";
          const dotColor = isCrit ? "bg-[#ff1e27]" : "bg-[#f5c542]";

          return (
            <button
              key={incident.id}
              type="button"
              onClick={onInspect ? () => onInspect(incident) : undefined}
              className={`group block w-full cursor-pointer border border-[#2a1d22] border-l-4 bg-[#090507]/90 p-3 text-left transition hover:bg-[#190c11] ${rail}`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span className={`h-2 w-2 shrink-0 rounded-full ${dotColor}`} />
                  <span className="truncate text-xs font-extrabold tracking-wide text-[#e8ecf4]">
                    {incident.alertname}
                  </span>
                </div>
                <span className={`shrink-0 border px-1.5 py-0.5 text-[9px] font-bold uppercase tracking-widest hud-mono ${sevBadge}`}>
                  {incident.severity}
                </span>
              </div>

              <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] uppercase tracking-[0.12em] text-[#9aa4b8] hud-mono">
                <span>
                  SVC: <strong className="text-[#ff6a00]">{incident.service}</strong>
                </span>
                <span>
                  ACTIVE <strong className="text-[#e8ecf4]">{formatElapsed(incident.startsAt)}</strong>
                </span>
              </div>

              <p className="mt-1.5 text-[11px] leading-snug text-[#d4dce9]">{incident.summary}</p>

              <div className="mt-2 flex items-center justify-end gap-1 text-[10px] font-bold uppercase tracking-[0.14em] text-[#ff6a00] group-hover:translate-x-0.5 transition">
                <span>TRIAGE / SILENCE</span>
                <ArrowRight className="h-3 w-3" />
              </div>
            </button>
          );
        })}
      </div>
    </section>
  );
}
