export type PlaneStatus = "NOMINAL" | "DEGRADED" | "CRITICAL";

export interface ConsensusPlane {
  id: "perimeter" | "cryptoTransport" | "ledger";
  code: string;
  label: string;
  services: string[];
  status: PlaneStatus;
  detail: string;
}

export interface ConsensusMatrixProps {
  planes: ConsensusPlane[];
}

const PLANE_COLOR: Record<PlaneStatus, { border: string; badge: string; bar: string }> = {
  NOMINAL: {
    border: "border-[#00ff66]/55",
    badge: "bg-[#00ff66]/15 text-[#00ff66] border-[#00ff66]/50",
    bar: "bg-[#00ff66]",
  },
  DEGRADED: {
    border: "border-[#f5c542]/70",
    badge: "bg-[#f5c542]/15 text-[#f5c542] border-[#f5c542]/60",
    bar: "bg-[#f5c542]",
  },
  CRITICAL: {
    border: "border-[#ff1e27]/85 hud-alert-pulse",
    badge: "bg-[#ff1e27]/15 text-[#ff1e27] border-[#ff1e27]/70",
    bar: "bg-[#ff1e27]",
  },
};

export function ConsensusMatrix({ planes }: ConsensusMatrixProps) {
  const nominalCount = planes.filter((p) => p.status === "NOMINAL").length;

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between text-[11px] hud-mono text-[#9aa4b8]">
        <span>THREE-PLANE ZERO-TRUST CONSENSUS</span>
        <span className={nominalCount === planes.length ? "text-[#00ff66]" : "text-[#f5c542]"}>
          QUORUM {nominalCount}/{planes.length}
        </span>
      </div>
      <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
        {planes.map((plane) => {
          const style = PLANE_COLOR[plane.status];
          return (
            <div
              key={plane.id}
              className={`border bg-[#07090d] p-3.5 hud-chamfer-sm ${style.border}`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-[10px] tracking-[0.18em] text-[#ff6a00] hud-mono">
                  {plane.code}
                </span>
                <span className={`border px-1.5 py-0.5 text-[10px] font-bold tracking-widest ${style.badge}`}>
                  {plane.status}
                </span>
              </div>
              <div className="hud-display mt-1.5 text-lg font-bold tracking-[0.1em] text-[#e8ecf4]">
                {plane.label}
              </div>
              <div className="mt-1 h-1 w-full bg-[#151821]">
                <div className={`h-full w-full ${style.bar}`} />
              </div>
              <p className="mt-2 text-[11px] text-[#9aa4b8]">{plane.detail}</p>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {plane.services.map((svc) => (
                  <span
                    key={svc}
                    className="border border-[#1f2533] bg-[#0f131b] px-1.5 py-0.5 text-[10px] uppercase text-[#9aa4b8]"
                  >
                    {svc}
                  </span>
                ))}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
