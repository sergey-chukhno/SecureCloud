import { useEffect, useState } from "react";
import { type ThreatsResponse, socClient } from "../api/socClient";
import {
  HudFrame,
  SegmentedMeter,
  StatusBeacon,
  TacticalDataGrid,
  TacticalSparkline,
  TelemetryStatCard,
} from "../design-system";

export interface ThreatRadarPageProps {
  refreshTick: number;
}

export function ThreatRadarPage({ refreshTick }: ThreatRadarPageProps) {
  const [windowMinutes, setWindowMinutes] = useState(15);
  const [data, setData] = useState<ThreatsResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    socClient
      .threats(windowMinutes)
      .then((res) => {
        if (active) {
          setData(res);
          setError(null);
        }
      })
      .catch((err) => {
        if (active) {
          setError(err instanceof Error ? err.message : "Failed to load threat telemetry");
        }
      });
    return () => {
      active = false;
    };
  }, [windowMinutes, refreshTick]);

  const windowControl = (
    <div className="flex items-center gap-1">
      {[5, 15, 60].map((m) => (
        <button
          key={m}
          type="button"
          onClick={() => setWindowMinutes(m)}
          className={`cursor-pointer border px-2 py-0.5 text-[10px] hud-mono ${windowMinutes === m ? "border-[#ff6a00] bg-[#ff6a00]/20 text-[#ff6a00]" : "border-[#1f2533] text-[#9aa4b8] hover:border-[#313a4f]"}`}
        >
          {m}M
        </button>
      ))}
    </div>
  );

  if (error) {
    return (
      <HudFrame code="MOD-02" title="THREAT & ATTACK RADAR" tone="crimson" rightSlot={windowControl}>
        <div className="text-xs text-[#ff1e27]">ERROR: {error}</div>
      </HudFrame>
    );
  }
  if (!data) {
    return (
      <HudFrame code="MOD-02" title="THREAT & ATTACK RADAR" tone="orange" rightSlot={windowControl}>
        <div className="text-xs tracking-widest text-[#9aa4b8]">SCANNING PERIMETER...</div>
      </HudFrame>
    );
  }

  const totalAttack = data.totals.rejections401 + data.totals.rejections403 + data.totals.rejections429;
  const ap = data.auditPipeline;
  const cbState = ap.gatewayCircuitState === 2 ? "OPEN" : ap.gatewayCircuitState === 1 ? "HALF_OPEN" : "CLOSED";

  return (
    <div className="space-y-4">
      <HudFrame
        code="MOD-02"
        title={`ACTIVE ATTACK DETECTION (${data.windowMinutes}M WINDOW)`}
        tone={data.totals.auditSpoofingOrTampering > 0 ? "crimson" : totalAttack >= 10 ? "amber" : "green"}
        pulse={data.totals.auditSpoofingOrTampering > 0}
        rightSlot={windowControl}
      >
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <TelemetryStatCard
            label="HTTP 401 Unauth"
            value={data.totals.rejections401}
            tone={data.totals.rejections401 >= 10 ? "crimson" : data.totals.rejections401 > 0 ? "amber" : "green"}
            hint="Brute-force / token probe"
          />
          <TelemetryStatCard
            label="HTTP 403 Forbidden"
            value={data.totals.rejections403}
            tone={data.totals.rejections403 >= 10 ? "amber" : "green"}
            hint="Privilege probing"
          />
          <TelemetryStatCard
            label="HTTP 429 Rate-Limit"
            value={data.totals.rejections429}
            tone={data.totals.rejections429 >= 5 ? "amber" : "green"}
            hint="Throttled bursts"
          />
          <TelemetryStatCard
            label="Audit Spoofing / Tamper"
            value={data.totals.auditSpoofingOrTampering}
            tone={data.totals.auditSpoofingOrTampering > 0 ? "crimson" : "green"}
            hint={`Lost/Quar: ${data.totals.auditEventsLostOrQuarantined} · AM Fail: ${data.totals.alertmanagerFailures}`}
          />
        </div>

        <div className="mt-4">
          <div className="mb-1 text-[10px] uppercase tracking-[0.14em] text-[#9aa4b8]">
            COMBINED 401 / 403 / 429 REJECTION RATE (REQ/S)
          </div>
          <TacticalSparkline data={data.series.rejections} color="#ff1e27" height={72} label="Rejections/s" />
        </div>
      </HudFrame>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        <HudFrame code="RAD-01" title="REJECTIONS BY ROUTE GROUP" tone="orange">
          <TacticalDataGrid
            rows={data.byRouteGroup}
            rowKey={(r) => r.routeGroup}
            columns={[
              { key: "rg", header: "Route Group", render: (r) => <span className="font-bold uppercase text-[#ff6a00]">{r.routeGroup}</span> },
              { key: "401", header: "401", render: (r) => <span className={r.count401 > 0 ? "text-[#ff1e27]" : "text-[#5f6b82]"}>{r.count401}</span> },
              { key: "403", header: "403", render: (r) => <span className={r.count403 > 0 ? "text-[#f5c542]" : "text-[#5f6b82]"}>{r.count403}</span> },
              { key: "429", header: "429", render: (r) => <span className={r.count429 > 0 ? "text-[#f5c542]" : "text-[#5f6b82]"}>{r.count429}</span> },
              { key: "5xx", header: "5xx", render: (r) => <span className={r.count5xx > 0 ? "text-[#ff1e27]" : "text-[#5f6b82]"}>{r.count5xx}</span> },
            ]}
          />
        </HudFrame>

        <HudFrame code="AUD-01" title="AUDIT PIPELINE INTEGRITY & SATURATION" tone={ap.clickhouseAvailable ? "cyan" : "crimson"}>
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-2.5">
              <StatusBeacon
                label="ClickHouse"
                state={ap.clickhouseAvailable ? "UP" : "DOWN"}
                sublabel={`Insert p99: ${ap.insertP99Ms}ms`}
              />
              <StatusBeacon
                label="Gateway CB"
                state={cbState}
                sublabel={`${ap.ingestedPerSec}/s in · ${ap.persistedPerSec}/s ok`}
              />
            </div>

            <SegmentedMeter
              label="Audit Queue Depth"
              value={ap.queueDepth}
              max={ap.queueCapacity}
              valueText={`${ap.queueDepth} / ${ap.queueCapacity}`}
            />
            <SegmentedMeter
              label="Gateway Outbox Backlog"
              value={ap.outboxBacklogs.gateway}
              max={500}
              valueText={`${ap.outboxBacklogs.gateway} (age ${ap.oldestPendingAgeSec.gateway}s)`}
            />
            <SegmentedMeter
              label="Auth Outbox Backlog"
              value={ap.outboxBacklogs.auth}
              max={500}
              valueText={`${ap.outboxBacklogs.auth} (age ${ap.oldestPendingAgeSec.auth}s)`}
            />
            <SegmentedMeter
              label="Files / Messaging Outboxes"
              value={ap.outboxBacklogs.files + ap.outboxBacklogs.messaging}
              max={500}
              valueText={`files=${ap.outboxBacklogs.files} msg=${ap.outboxBacklogs.messaging}`}
            />
          </div>
        </HudFrame>
      </div>
    </div>
  );
}
