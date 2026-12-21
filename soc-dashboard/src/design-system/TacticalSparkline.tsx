export interface SparklinePoint {
  ts: number;
  value: number;
}

export interface TacticalSparklineProps {
  data: SparklinePoint[];
  color?: string;
  height?: number;
  label?: string;
}

export function TacticalSparkline({
  data,
  color = "#ff6a00",
  height = 44,
  label,
}: TacticalSparklineProps) {
  if (data.length < 2) {
    return (
      <div
        className="flex items-center justify-center border border-[#1f2533]/60 bg-[#050507] text-[10px] text-[#5f6b82]"
        style={{ height }}
      >
        {label ? `${label}: AWAITING SAMPLES` : "AWAITING SAMPLES"}
      </div>
    );
  }

  const width = 240;
  const values = data.map((d) => d.value);
  const maxVal = Math.max(...values, 0.001);
  const minVal = Math.min(...values, 0);
  const span = Math.max(maxVal - minVal, 0.001);

  const coords = data.map((pt, i) => {
    const x = (i / (data.length - 1)) * width;
    const y = height - 4 - ((pt.value - minVal) / span) * (height - 8);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });

  const areaPath = `M 0,${height} L ${coords.join(" L ")} L ${width},${height} Z`;
  const linePoints = coords.join(" ");

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      preserveAspectRatio="none"
      className="w-full bg-[#050507]"
      style={{ height }}
      aria-label={label ?? "Telemetry trend sparkline"}
    >
      <path d={areaPath} fill={color} fillOpacity={0.14} />
      <polyline points={linePoints} fill="none" stroke={color} strokeWidth={1.75} />
    </svg>
  );
}
