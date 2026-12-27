import type { ReactNode } from "react";

export type HudTone = "default" | "orange" | "green" | "amber" | "crimson" | "cyan";

export interface HudFrameProps {
  title?: string;
  code?: string;
  tone?: HudTone;
  pulse?: boolean;
  rightSlot?: ReactNode;
  className?: string;
  children: ReactNode;
}

const BORDER_MAP: Record<HudTone, string> = {
  default: "border-[#1f2533]",
  orange: "border-[#ff6a00]/60",
  green: "border-[#00ff66]/50",
  amber: "border-[#f5c542]/60",
  crimson: "border-[#ff1e27]/80",
  cyan: "border-[#38bdf8]/50",
};

const ACCENT_TEXT: Record<HudTone, string> = {
  default: "text-[#ff6a00]",
  orange: "text-[#ff6a00]",
  green: "text-[#00ff66]",
  amber: "text-[#f5c542]",
  crimson: "text-[#ff1e27]",
  cyan: "text-[#38bdf8]",
};

const CORNER_COLOR: Record<HudTone, string> = {
  default: "border-[#ff6a00]",
  orange: "border-[#ff6a00]",
  green: "border-[#00ff66]",
  amber: "border-[#f5c542]",
  crimson: "border-[#ff1e27]",
  cyan: "border-[#38bdf8]",
};

export function HudFrame({
  title,
  code,
  tone = "default",
  pulse = false,
  rightSlot,
  className = "",
  children,
}: HudFrameProps) {
  return (
    <section
      className={`relative border bg-[#0b0d12]/95 hud-chamfer ${BORDER_MAP[tone]} ${pulse ? "hud-alert-pulse" : ""} ${className}`}
    >
      {/* Tactical corner brackets */}
      <span className={`pointer-events-none absolute top-0 left-0 h-2.5 w-2.5 border-t-2 border-l-2 ${CORNER_COLOR[tone]}`} />
      <span className={`pointer-events-none absolute top-0 right-0 h-2.5 w-2.5 border-t-2 border-r-2 ${CORNER_COLOR[tone]}`} />
      <span className={`pointer-events-none absolute bottom-0 left-0 h-2.5 w-2.5 border-b-2 border-l-2 ${CORNER_COLOR[tone]}`} />
      <span className={`pointer-events-none absolute bottom-0 right-0 h-2.5 w-2.5 border-b-2 border-r-2 ${CORNER_COLOR[tone]}`} />

      {(title || code || rightSlot) && (
        <header className="flex items-center justify-between gap-3 border-b border-[#1f2533] bg-[#11151d]/80 px-4 py-2">
          <div className="flex items-center gap-2.5 min-w-0">
            {code && (
              <span
                className={`inline-block border border-current/40 bg-black/50 px-1.5 py-0.5 text-[10px] font-bold tracking-widest hud-mono ${ACCENT_TEXT[tone]}`}
              >
                {code}
              </span>
            )}
            {title && (
              <h2 className="hud-display truncate text-sm font-bold tracking-widest text-[#e8ecf4]">
                {title}
              </h2>
            )}
          </div>
          {rightSlot && <div className="flex items-center gap-2 shrink-0">{rightSlot}</div>}
        </header>
      )}

      <div className="p-4">{children}</div>
    </section>
  );
}
