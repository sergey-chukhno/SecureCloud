import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import {
  ConsensusMatrix,
  IncidentFeedPanel,
  SegmentedMeter,
  StatusBeacon,
  ThreatConditionBanner,
} from "../design-system";
import { LoginGatePage } from "../pages/LoginGatePage";
import { OverviewPage } from "../pages/OverviewPage";

describe("SecureCloud Tactical HUD Design System", () => {
  it("renders ThreatConditionBanner across GREEN, AMBER, and RED states", () => {
    const { rerender } = render(
      <ThreatConditionBanner condition="GREEN" criticalCount={0} warningCount={0} targetsUp={7} targetsTotal={7} />,
    );
    expect(screen.getByText("CONDITION GREEN")).toBeInTheDocument();
    expect(screen.getByText("7/7")).toBeInTheDocument();

    rerender(
      <ThreatConditionBanner condition="AMBER" criticalCount={0} warningCount={2} targetsUp={7} targetsTotal={7} />,
    );
    expect(screen.getByText("CONDITION AMBER")).toBeInTheDocument();

    rerender(
      <ThreatConditionBanner condition="RED" criticalCount={1} warningCount={0} targetsUp={6} targetsTotal={7} />,
    );
    expect(screen.getByText("CONDITION RED")).toBeInTheDocument();
  });

  it("renders ConsensusMatrix quorum count accurately", () => {
    render(
      <ConsensusMatrix
        planes={[
          { id: "perimeter", code: "NODE-01", label: "PERIMETER", services: ["gateway", "auth"], status: "NOMINAL", detail: "OK" },
          { id: "cryptoTransport", code: "NODE-02", label: "CRYPTO-TRANSPORT", services: ["messaging", "files"], status: "DEGRADED", detail: "msg down" },
          { id: "ledger", code: "NODE-03", label: "LEDGER", services: ["audit", "clickhouse"], status: "NOMINAL", detail: "OK" },
        ]}
      />,
    );
    expect(screen.getByText("QUORUM 2/3")).toBeInTheDocument();
    expect(screen.getByText("CRYPTO-TRANSPORT")).toBeInTheDocument();
  });

  it("renders SegmentedMeter and StatusBeacon", () => {
    render(
      <div>
        <SegmentedMeter label="Audit Queue" value={250} max={1000} />
        <StatusBeacon label="gateway" state="UP" />
        <StatusBeacon label="circuit" state="OPEN" />
      </div>,
    );
    expect(screen.getByRole("meter", { name: "Audit Queue" })).toHaveAttribute("aria-valuenow", "250");
    expect(screen.getByText("UP")).toBeInTheDocument();
    expect(screen.getByText("OPEN")).toBeInTheDocument();
  });
});

describe("SOC Super-Admin Pages", () => {
  it("submits credentials from LoginGatePage", async () => {
    const onLogin = vi.fn().mockResolvedValue(undefined);
    render(<LoginGatePage onLogin={onLogin} error={null} />);

    fireEvent.change(screen.getByLabelText("Access Passphrase"), { target: { value: "secret-pass" } });
    fireEvent.click(screen.getByRole("button", { name: /ESTABLISH SESSION/i }));

    await waitFor(() => {
      expect(onLogin).toHaveBeenCalledWith("soc-admin", "secret-pass");
    });
  });

  it("renders IncidentFeedPanel in calm and active firing modes", () => {
    const onInspect = vi.fn();
    const { rerender } = render(<IncidentFeedPanel incidents={[]} onInspect={onInspect} />);
    expect(screen.getByText(/ALL CLEAR \/\/ ZERO ACTIVE INCIDENTS/i)).toBeInTheDocument();

    rerender(
      <IncidentFeedPanel
        incidents={[
          {
            id: "inc-1",
            alertname: "SecureCloudServiceDown",
            severity: "critical",
            service: "files",
            summary: "Target files:9104 unreachable",
            startsAt: new Date(Date.now() - 45_000).toISOString(),
          },
        ]}
        onInspect={onInspect}
      />,
    );
    expect(screen.getByText("[ 1 CRITICAL ]")).toBeInTheDocument();
    expect(screen.getByText("TRIAGE / SILENCE")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: /SecureCloudServiceDown/i }));
    expect(onInspect).toHaveBeenCalledTimes(1);
  });

  it("renders OverviewPage Golden Signals and beacons", () => {
    render(
      <OverviewPage
        error={null}
        onNavigateAlerts={() => undefined}
        data={{
          generatedAt: "2026-12-21T07:00:00.000Z",
          threatCondition: "GREEN",
          activeCriticalCount: 0,
          activeWarningCount: 0,
          activeAlerts: [],
          targets: [
            { job: "securecloud-gateway", service: "gateway", instance: "gateway:9101", health: "up", lastScrape: "", scrapeDurationMs: 1.1 },
          ],
          targetsUp: 1,
          targetsTotal: 1,
          goldenSignals: {
            rps: 4.2,
            errorRatio5xxPct: 0,
            p50Ms: 10,
            p95Ms: 42,
            p99Ms: 85,
            inFlight: 2,
            gatewayAuditCircuitState: 0,
            messagingActiveConnections: 5,
            clickhouseAvailable: 1,
          },
          consensus: [
            { id: "perimeter", code: "NODE-01", label: "PERIMETER", services: ["gateway", "auth"], status: "NOMINAL", detail: "OK" },
          ],
          series: { rps: [], p95Ms: [] },
        }}
      />,
    );
    expect(screen.getByText("4.20")).toBeInTheDocument();
    expect(screen.getByText(/ALL CLEAR \/\/ ZERO ACTIVE INCIDENTS/i)).toBeInTheDocument();
    expect(screen.getByText("CLOSED")).toBeInTheDocument();
  });
});
