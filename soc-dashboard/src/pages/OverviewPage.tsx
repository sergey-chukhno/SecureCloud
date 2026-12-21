import type { OverviewResponse } from "../api/socClient";
import {
  type BeaconState,
  ConsensusMatrix,
  HudFrame,
  IncidentFeedPanel,
  StatusBeacon,
  TacticalSparkline,
  TelemetryStatCard,
} from "../design-system";

export interface OverviewPageProps {
  data: OverviewResponse | null;
  error: string | null;
  onNavigateAlerts: () => void;
}

function circuitStateLabel(state: number): BeaconState {
  if (state === 2) return "OPEN";
  if (state === 1) return "HALF_OPEN";
  return "CLOSED";
}

export function OverviewPage({ data, error, onNavigateAlerts }: OverviewPageProps) {
  if (error) {
    return (
      <HudFrame code="MOD-01" title="COMMAND OVERVIEW" tone="crimson">
        <div className="text-xs text-[#ff1e27]">TELEMETRY LINK FAILURE: {error}</div>
      </HudFrame>
    );
  }
  if (!data) {
    return (
      <HudFrame code="MOD-01" title="COMMAND OVERVIEW" tone="orange">
        <div className="text-xs tracking-widest text-[#9aa4b8]">INITIALIZING TELEMETRY STREAM...</div>
      </HudFrame>
    );
  }

  const gs = data.goldenSignals;
  const errorTone = gs.errorRatio5xxPct > 1 ? "crimson" : gs.errorRatio5xxPct > 0.2 ? "amber" : "green";
  const p99Tone = gs.p99Ms > 500 ? "crimson" : gs.p99Ms > 250 ? "amber" : "green";
  const cbState = circuitStateLabel(gs.gatewayAuditCircuitState);

  return (
    <div className="space-y-4">
      <HudFrame
        code="MOD-01"
        title="THREE-PLANE CONSENSUS MATRIX"
        tone={data.threatCondition === "RED" ? "crimson" : data.threatCondition === "AMBER" ? "amber" : "green"}
        pulse={data.threatCondition === "RED"}
      >
        <ConsensusMatrix planes={data.consensus} />
      </HudFrame>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <HudFrame code="SIG-01" title="GATEWAY GOLDEN SIGNALS" tone="orange" className="lg:col-span-2">
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <TelemetryStatCard
              label="Traffic"
              value={gs.rps.toFixed(2)}
              unit="req/s"
              tone="cyan"
              footer={<TacticalSparkline data={data.series.rps} color="#38bdf8" height={36} label="RPS" />}
            />
            <TelemetryStatCard
              label="5xx Error Ratio"
              value={gs.errorRatio5xxPct.toFixed(2)}
              unit="%"
              tone={errorTone}
              hint="Alert > 1.00%"
            />
            <TelemetryStatCard
              label="Latency p95 / p99"
              value={gs.p95Ms.toFixed(0)}
              unit={`ms (p99: ${gs.p99Ms.toFixed(0)})`}
              tone={p99Tone}
              footer={<TacticalSparkline data={data.series.p95Ms} color="#ff6a00" height={36} label="p95 ms" />}
            />
            <TelemetryStatCard
              label="In-Flight"
              value={gs.inFlight}
              unit="req"
              tone={gs.inFlight > 200 ? "crimson" : "green"}
              hint={`WS/Relay: ${gs.messagingActiveConnections}`}
            />
          </div>
        </HudFrame>

        <IncidentFeedPanel
          code="INC-01"
          title="ACTIVE INCIDENT FEED"
          incidents={data.activeAlerts.map((a) => ({
            id: `${a.fingerprint}-${a.alertname}`,
            alertname: a.alertname,
            severity: a.severity,
            service: a.service,
            summary: a.summary,
            startsAt: a.startsAt,
          }))}
          onInspect={onNavigateAlerts}
        />
      </div>

      <HudFrame code="SYS-01" title="SCRAPE TARGETS & CIRCUIT BREAKER BEACONS" tone="default">
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
          {data.targets.map((t) => (
            <StatusBeacon
              key={`${t.job}-${t.instance}`}
              label={t.service}
              state={t.health === "up" ? "UP" : t.health === "down" ? "DOWN" : "UNKNOWN"}
              sublabel={`${t.instance} · ${t.scrapeDurationMs}ms`}
            />
          ))}
          <StatusBeacon
            label="Audit Circuit"
            state={cbState}
            sublabel="gateway -> audit delivery FSM"
          />
          <StatusBeacon
            label="ClickHouse"
            state={gs.clickhouseAvailable >= 1 ? "UP" : "DOWN"}
            sublabel="immutable audit ledger"
          />
        </div>
      </HudFrame>
    </div>
  );
}
