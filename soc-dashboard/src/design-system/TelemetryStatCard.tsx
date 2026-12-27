import type { ReactNode } from "react";
import type { HudTone } from "./HudFrame";

export interface TelemetryStatCardProps {
  label: string;
  value: string | number;
  unit?: string;
  hint?: string;
  tone?: HudTone;
  footer?: ReactNode;
}

const VALUE_COLOR: Record<HudTone, string> = {
  default: "text-[#e8ecf4]",
  orange: "text-[#ff6a00]",
  green: "text-[#00ff66]",
  amber: "text-[#f5c542]",
  crimson: "text-[#ff1e27]",
  cyan: "text-[#38bdf8]",
};

export function TelemetryStatCard({
  label,
  value,
  unit,
  hint,
  tone = "default",
  footer,
}: TelemetryStatCardProps) {
  return (
    <div className="border border-[#1f2533] bg-[#07090d] p-3.5 hud-chamfer-sm">
      <div className="text-[10px] uppercase tracking-[0.16em] text-[#9aa4b8]">{label}</div>
      <div className="mt-1.5 flex items-baseline gap-1.5">
        <span className={`hud-display text-3xl font-extrabold leading-none hud-mono ${VALUE_COLOR[tone]}`}>
          {value}
        </span>
        {unit && <span className="text-xs uppercase text-[#5f6b82]">{unit}</span>}
      </div>
      {hint && <div className="mt-1 text-[10px] text-[#5f6b82]">{hint}</div>}
      {footer && <div className="mt-2">{footer}</div>}
    </div>
  );
}
