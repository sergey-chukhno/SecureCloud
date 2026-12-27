export interface SegmentedMeterProps {
  label: string;
  value: number;
  max: number;
  segments?: number;
  unit?: string;
  warnRatio?: number;
  critRatio?: number;
  valueText?: string;
}

export function SegmentedMeter({
  label,
  value,
  max,
  segments = 16,
  unit = "",
  warnRatio = 0.6,
  critRatio = 0.85,
  valueText,
}: SegmentedMeterProps) {
  const safeMax = max > 0 ? max : 1;
  const ratio = Math.max(0, Math.min(1, value / safeMax));
  const filled = Math.round(ratio * segments);

  const activeColor =
    ratio >= critRatio
      ? "bg-[#ff1e27]"
      : ratio >= warnRatio
        ? "bg-[#f5c542]"
        : "bg-[#00ff66]";

  const textColor =
    ratio >= critRatio
      ? "text-[#ff1e27]"
      : ratio >= warnRatio
        ? "text-[#f5c542]"
        : "text-[#00ff66]";

  return (
    <div className="space-y-1.5" role="meter" aria-label={label} aria-valuenow={value} aria-valuemin={0} aria-valuemax={safeMax}>
      <div className="flex items-baseline justify-between gap-2 text-xs">
        <span className="uppercase tracking-[0.12em] text-[#9aa4b8]">{label}</span>
        <span className={`font-bold hud-mono ${textColor}`}>
          {valueText ?? `${value}${unit}`}
        </span>
      </div>
      <div className="flex gap-1">
        {Array.from({ length: segments }).map((_, idx) => (
          <span
            key={idx}
            className={`h-2.5 flex-1 border border-[#1f2533] ${idx < filled ? activeColor : "bg-[#11151d]"}`}
          />
        ))}
      </div>
    </div>
  );
}
