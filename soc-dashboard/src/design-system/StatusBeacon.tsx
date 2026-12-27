export type BeaconState = "UP" | "DOWN" | "DEGRADED" | "CLOSED" | "HALF_OPEN" | "OPEN" | "UNKNOWN";

export interface StatusBeaconProps {
  label: string;
  state: BeaconState;
  sublabel?: string;
}

const STATE_STYLE: Record<BeaconState, { dot: string; text: string; border: string }> = {
  UP: { dot: "bg-[#00ff66]", text: "text-[#00ff66]", border: "border-[#00ff66]/45" },
  CLOSED: { dot: "bg-[#00ff66]", text: "text-[#00ff66]", border: "border-[#00ff66]/45" },
  DEGRADED: { dot: "bg-[#f5c542]", text: "text-[#f5c542]", border: "border-[#f5c542]/55" },
  HALF_OPEN: { dot: "bg-[#f5c542]", text: "text-[#f5c542]", border: "border-[#f5c542]/55" },
  DOWN: { dot: "bg-[#ff1e27]", text: "text-[#ff1e27]", border: "border-[#ff1e27]/75" },
  OPEN: { dot: "bg-[#ff1e27]", text: "text-[#ff1e27]", border: "border-[#ff1e27]/75" },
  UNKNOWN: { dot: "bg-[#5f6b82]", text: "text-[#9aa4b8]", border: "border-[#313a4f]" },
};

export function StatusBeacon({ label, state, sublabel }: StatusBeaconProps) {
  const st = STATE_STYLE[state];
  return (
    <div className={`flex items-center justify-between gap-2 border bg-[#07090d] px-3 py-2 ${st.border}`}>
      <div className="flex items-center gap-2 min-w-0">
        <span className={`h-2 w-2 shrink-0 ${st.dot}`} />
        <div className="min-w-0">
          <div className="truncate text-xs font-semibold uppercase tracking-[0.12em] text-[#e8ecf4]">
            {label}
          </div>
          {sublabel && <div className="truncate text-[10px] text-[#5f6b82]">{sublabel}</div>}
        </div>
      </div>
      <span className={`text-[10px] font-bold tracking-[0.14em] hud-mono ${st.text}`}>{state}</span>
    </div>
  );
}
