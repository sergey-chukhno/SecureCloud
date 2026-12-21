import {
  ConsensusMatrix,
  HudFrame,
  IncidentFeedPanel,
  SegmentedMeter,
  StatusBeacon,
  TacticalSparkline,
  TelemetryStatCard,
  ThreatConditionBanner,
} from "../design-system";

export interface DesignSystemPageProps {
  scanlinesEnabled: boolean;
  onToggleScanlines: () => void;
}

const TOKENS = [
  { name: "--hud-bg-void", hex: "#050507", usage: "CRT void canvas" },
  { name: "--hud-bg-panel", hex: "#0B0D12", usage: "HUD panel surface" },
  { name: "--hud-orange", hex: "#FF6A00", usage: "Primary tactical accent" },
  { name: "--hud-green", hex: "#00FF66", usage: "Nominal / UP / CLOSED" },
  { name: "--hud-amber", hex: "#F5C542", usage: "Warning / DEGRADED / HALF_OPEN" },
  { name: "--hud-crimson", hex: "#FF1E27", usage: "Critical / ALERT / OPEN" },
  { name: "--hud-cyan", hex: "#38BDF8", usage: "Trace IDs / Jaeger links" },
];

const DEMO_SERIES = [
  { ts: 1, value: 12 },
  { ts: 2, value: 24 },
  { ts: 3, value: 18 },
  { ts: 4, value: 42 },
  { ts: 5, value: 33 },
  { ts: 6, value: 61 },
  { ts: 7, value: 48 },
];

export function DesignSystemPage({ scanlinesEnabled, onToggleScanlines }: DesignSystemPageProps) {
  return (
    <div className="space-y-4">
      <HudFrame
        code="MOD-06"
        title="SECURECLOUD TACTICAL HUD DESIGN SYSTEM"
        tone="orange"
        rightSlot={
          <button
            type="button"
            onClick={onToggleScanlines}
            className="cursor-pointer border border-[#ff6a00] bg-[#ff6a00]/15 px-2.5 py-1 text-[10px] font-bold uppercase text-[#ff6a00]"
          >
            SCANLINES: {scanlinesEnabled ? "ON" : "OFF"}
          </button>
        }
      >
        <p className="mb-4 text-xs text-[#9aa4b8]">
          Industrial CRT-inspired tactical interface language (MIT aesthetic inspired by ff.bio/ui/evangelion).
          Strictly zero anime IP — 100% SecureCloud Zero-Trust SOC terminology.
          Scanlines and pulse animations automatically disable under <code className="text-[#38bdf8]">prefers-reduced-motion: reduce</code>.
        </p>
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-4">
          {TOKENS.map((t) => (
            <div key={t.name} className="flex items-center gap-3 border border-[#1f2533] bg-[#07090d] p-2.5">
              <span className="h-8 w-8 shrink-0 border border-white/15" style={{ backgroundColor: t.hex }} />
              <div className="min-w-0">
                <div className="truncate text-[11px] font-bold text-[#e8ecf4]">{t.hex}</div>
                <div className="truncate text-[10px] text-[#ff6a00]">{t.name}</div>
                <div className="truncate text-[10px] text-[#5f6b82]">{t.usage}</div>
              </div>
            </div>
          ))}
        </div>
      </HudFrame>

      <HudFrame code="PR-01" title="THREAT CONDITION BANNERS" tone="default">
        <div className="space-y-2.5">
          <ThreatConditionBanner condition="GREEN" criticalCount={0} warningCount={0} targetsUp={7} targetsTotal={7} />
          <ThreatConditionBanner condition="AMBER" criticalCount={0} warningCount={2} targetsUp={7} targetsTotal={7} />
          <ThreatConditionBanner condition="RED" criticalCount={1} warningCount={1} targetsUp={6} targetsTotal={7} />
        </div>
      </HudFrame>

      <HudFrame code="PR-02" title="CONSENSUS MATRIX (THREE-PLANE TRIAD)" tone="cyan">
        <ConsensusMatrix
          planes={[
            { id: "perimeter", code: "NODE-01", label: "PERIMETER", services: ["gateway", "auth"], status: "NOMINAL", detail: "TLS 1.3 + Auth mTLS nominal" },
            { id: "cryptoTransport", code: "NODE-02", label: "CRYPTO-TRANSPORT", services: ["messaging", "files"], status: "DEGRADED", detail: "High latency probe active" },
            { id: "ledger", code: "NODE-03", label: "LEDGER", services: ["audit", "clickhouse"], status: "CRITICAL", detail: "Simulated circuit breaker alert" },
          ]}
        />
      </HudFrame>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <HudFrame code="PR-03" title="SEGMENTED METERS & BEACONS" tone="green">
          <div className="space-y-3">
            <SegmentedMeter label="Nominal Load" value={42} max={100} unit="%" />
            <SegmentedMeter label="Elevated Warning" value={70} max={100} unit="%" />
            <SegmentedMeter label="Critical Saturation" value={94} max={100} unit="%" />
            <div className="grid grid-cols-3 gap-2 pt-2">
              <StatusBeacon label="gateway" state="UP" />
              <StatusBeacon label="circuit" state="HALF_OPEN" />
              <StatusBeacon label="ledger" state="OPEN" />
            </div>
          </div>
        </HudFrame>

        <HudFrame code="PR-04" title="TELEMETRY STAT CARDS & SPARKLINES" tone="orange">
          <div className="grid grid-cols-2 gap-3">
            <TelemetryStatCard
              label="RPS"
              value="42.8"
              unit="req/s"
              tone="cyan"
              footer={<TacticalSparkline data={DEMO_SERIES} color="#38bdf8" height={40} />}
            />
            <TelemetryStatCard
              label="Alerts"
              value="0"
              unit="active"
              tone="green"
              footer={<TacticalSparkline data={DEMO_SERIES} color="#00ff66" height={40} />}
            />
          </div>
        </HudFrame>
      </div>
      <HudFrame code="PR-05" title="INCIDENT FEED PANEL (CALM VS FIRING)" tone="crimson">
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <IncidentFeedPanel code="INC-01" title="ACTIVE INCIDENT FEED" incidents={[]} />
          <IncidentFeedPanel
            code="INC-01"
            title="ACTIVE INCIDENT FEED"
            incidents={[
              {
                id: "demo-crit",
                alertname: "SecureCloudServiceDown",
                severity: "critical",
                service: "files",
                summary: "Target files:9104 has been unreachable for >30s.",
                startsAt: new Date(Date.now() - 80_000).toISOString(),
              },
              {
                id: "demo-warn",
                alertname: "GatewayRateLimitFlood",
                severity: "warning",
                service: "gateway",
                summary: "HTTP 429 burst detected on route_group=auth.",
                startsAt: new Date(Date.now() - 35_000).toISOString(),
              },
            ]}
          />
        </div>
      </HudFrame>
    </div>
  );
}
