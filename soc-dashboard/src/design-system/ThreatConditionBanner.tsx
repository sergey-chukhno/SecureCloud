import { AlertTriangle, ShieldAlert, ShieldCheck } from "lucide-react";

export type ThreatCondition = "GREEN" | "AMBER" | "RED";

export interface ThreatConditionBannerProps {
  condition: ThreatCondition;
  criticalCount: number;
  warningCount: number;
  targetsUp: number;
  targetsTotal: number;
  lastUpdated?: string;
}

const CONDITION_STYLES: Record<
  ThreatCondition,
  { bg: string; border: string; text: string; label: string; desc: string }
> = {
  GREEN: {
    bg: "bg-[#00ff66]/10",
    border: "border-[#00ff66]/60",
    text: "text-[#00ff66]",
    label: "CONDITION GREEN",
    desc: "ALL ZERO-TRUST PLANES NOMINAL",
  },
  AMBER: {
    bg: "bg-[#f5c542]/12",
    border: "border-[#f5c542]/75",
    text: "text-[#f5c542]",
    label: "CONDITION AMBER",
    desc: "ELEVATED ANOMALIES OR WARNINGS ACTIVE",
  },
  RED: {
    bg: "bg-[#ff1e27]/15",
    border: "border-[#ff1e27]/90 hud-alert-pulse",
    text: "text-[#ff1e27]",
    label: "CONDITION RED",
    desc: "CRITICAL INCIDENT / ACTIVE THREAT DETECTED",
  },
};

export function ThreatConditionBanner({
  condition,
  criticalCount,
  warningCount,
  targetsUp,
  targetsTotal,
  lastUpdated,
}: ThreatConditionBannerProps) {
  const style = CONDITION_STYLES[condition];
  const Icon =
    condition === "RED" ? ShieldAlert : condition === "AMBER" ? AlertTriangle : ShieldCheck;

  return (
    <div
      role="status"
      aria-live="polite"
      className={`flex flex-wrap items-center justify-between gap-3 border px-4 py-2.5 hud-chamfer-sm ${style.bg} ${style.border}`}
    >
      <div className="flex items-center gap-3">
        <Icon className={`h-5 w-5 shrink-0 ${style.text}`} />
        <div>
          <div className={`hud-display text-base font-extrabold tracking-[0.14em] ${style.text}`}>
            {style.label}
          </div>
          <div className="text-[10px] tracking-[0.16em] text-[#e8ecf4]/80">{style.desc}</div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-4 text-xs hud-mono">
        <div className="flex items-center gap-1.5">
          <span className="text-[#9aa4b8]">CRIT</span>
          <span className={criticalCount > 0 ? "font-bold text-[#ff1e27]" : "text-[#e8ecf4]"}>
            {criticalCount}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="text-[#9aa4b8]">WARN</span>
          <span className={warningCount > 0 ? "font-bold text-[#f5c542]" : "text-[#e8ecf4]"}>
            {warningCount}
          </span>
        </div>
        <div className="flex items-center gap-1.5">
          <span className="text-[#9aa4b8]">TARGETS</span>
          <span className={targetsUp === targetsTotal && targetsTotal > 0 ? "text-[#00ff66]" : "text-[#f5c542]"}>
            {targetsUp}/{targetsTotal}
          </span>
        </div>
        {lastUpdated && (
          <div className="hidden text-[10px] text-[#5f6b82] sm:block">
            SYNC {new Date(lastUpdated).toLocaleTimeString()}
          </div>
        )}
      </div>
    </div>
  );
}
