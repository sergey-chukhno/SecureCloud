import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  Bell,
  Database,
  ExternalLink,
  LogOut,
  Palette,
  RefreshCw,
  ScrollText,
  Shield,
  ShieldAlert,
} from "lucide-react";
import {
  ApiError,
  type OverviewResponse,
  type SocLinks,
  type SocUser,
  socClient,
} from "./api/socClient";
import { ScanlineOverlay, ThreatConditionBanner } from "./design-system";
import { AlertsPage } from "./pages/AlertsPage";
import { AuditLedgerPage } from "./pages/AuditLedgerPage";
import { CorrelatorPage } from "./pages/CorrelatorPage";
import { DesignSystemPage } from "./pages/DesignSystemPage";
import { LoginGatePage } from "./pages/LoginGatePage";
import { OverviewPage } from "./pages/OverviewPage";
import { ThreatRadarPage } from "./pages/ThreatRadarPage";

type ViewId = "overview" | "threats" | "alerts" | "audit" | "logs" | "design";

const NAV_ITEMS: Array<{ id: ViewId; code: string; label: string; icon: typeof Activity }> = [
  { id: "overview", code: "MOD-01", label: "Command Overview", icon: Activity },
  { id: "threats", code: "MOD-02", label: "Threat Radar", icon: ShieldAlert },
  { id: "alerts", code: "MOD-03", label: "Alerts & Silences", icon: Bell },
  { id: "audit", code: "MOD-04", label: "Audit Ledger", icon: Database },
  { id: "logs", code: "MOD-05", label: "Logs & Traces", icon: ScrollText },
  { id: "design", code: "MOD-06", label: "HUD Design System", icon: Palette },
];

export function App() {
  const [authChecked, setAuthChecked] = useState(false);
  const [user, setUser] = useState<SocUser | null>(null);
  const [links, setLinks] = useState<SocLinks>({
    jaegerPublicUrl: "http://127.0.0.1:16686",
    grafanaPublicUrl: "http://127.0.0.1:3000",
  });
  const [loginError, setLoginError] = useState<string | null>(null);

  const [view, setView] = useState<ViewId>("overview");
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [refreshTick, setRefreshTick] = useState(0);
  const [scanlines, setScanlines] = useState(true);

  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [overviewError, setOverviewError] = useState<string | null>(null);

  useEffect(() => {
    socClient
      .me()
      .then((res) => {
        setUser(res.user);
        setLinks(res.links);
      })
      .catch(() => {
        setUser(null);
      })
      .finally(() => setAuthChecked(true));
  }, []);

  const loadOverview = useCallback(() => {
    if (!user) return;
    socClient
      .overview()
      .then((res) => {
        setOverview(res);
        setOverviewError(null);
      })
      .catch((err) => {
        if (err instanceof ApiError && err.status === 401) {
          setUser(null);
          return;
        }
        setOverviewError(err instanceof Error ? err.message : "Failed to load overview");
      });
  }, [user]);

  useEffect(() => {
    if (!user) return;
    loadOverview();
  }, [user, refreshTick, loadOverview]);

  useEffect(() => {
    if (!user || !autoRefresh) return;
    const id = window.setInterval(() => setRefreshTick((t) => t + 1), 5000);
    return () => window.clearInterval(id);
  }, [user, autoRefresh]);

  async function handleLogin(username: string, password: string) {
    setLoginError(null);
    try {
      const res = await socClient.login(username, password);
      setUser(res.user);
      setLinks(res.links);
      setRefreshTick((t) => t + 1);
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : "Authentication failed");
    }
  }

  async function handleLogout() {
    await socClient.logout().catch(() => undefined);
    setUser(null);
    setOverview(null);
  }

  if (!authChecked) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#050507] text-xs tracking-[0.2em] text-[#ff6a00]">
        INITIALIZING SECURECLOUD SOC HUD...
      </div>
    );
  }

  if (!user) {
    return <LoginGatePage onLogin={handleLogin} error={loginError} />;
  }

  return (
    <div className="hud-grid-bg min-h-screen bg-[#050507] text-[#e8ecf4]">
      <ScanlineOverlay enabled={scanlines} />

      <div className="mx-auto flex min-h-screen max-w-[1600px] flex-col md:flex-row">
        {/* Left Tactical Navigation Rail */}
        <aside className="flex w-full shrink-0 flex-col border-b border-[#1f2533] bg-[#080a0f] md:w-64 md:border-r md:border-b-0">
          <div className="border-b border-[#1f2533] px-4 py-4">
            <div className="flex items-center gap-2.5">
              <div className="flex h-8 w-8 items-center justify-center border border-[#ff6a00] bg-[#ff6a00]/10 hud-chamfer-sm">
                <Shield className="h-4 w-4 text-[#ff6a00]" />
              </div>
              <div>
                <div className="hud-display text-lg font-extrabold leading-none tracking-[0.12em]">
                  SECURECLOUD
                </div>
                <div className="mt-0.5 text-[9px] tracking-[0.18em] text-[#ff6a00]">
                  SOC SUPER-ADMIN HUD
                </div>
              </div>
            </div>
          </div>

          <nav aria-label="SOC Modules" className="flex flex-wrap gap-1 p-2 md:flex-1 md:flex-col">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setView(item.id)}
                  className={`flex cursor-pointer items-center gap-2.5 border px-3 py-2 text-left text-xs transition hud-chamfer-sm ${
                    active
                      ? "border-[#ff6a00] bg-[#ff6a00]/15 text-[#ff6a00]"
                      : "border-transparent text-[#9aa4b8] hover:border-[#1f2533] hover:bg-[#11151d] hover:text-[#e8ecf4]"
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <div className="min-w-0">
                    <div className="text-[9px] tracking-[0.16em] opacity-75">{item.code}</div>
                    <div className="hud-display truncate text-xs font-bold tracking-[0.1em]">
                      {item.label}
                    </div>
                  </div>
                </button>
              );
            })}
          </nav>

          <div className="space-y-2 border-t border-[#1f2533] p-3 text-[10px]">
            <div className="flex gap-2">
              <a
                href={links.grafanaPublicUrl}
                target="_blank"
                rel="noreferrer"
                className="flex flex-1 items-center justify-center gap-1 border border-[#1f2533] py-1 text-[#9aa4b8] hover:border-[#ff6a00] hover:text-[#ff6a00]"
              >
                GRAFANA <ExternalLink className="h-2.5 w-2.5" />
              </a>
              <a
                href={links.jaegerPublicUrl}
                target="_blank"
                rel="noreferrer"
                className="flex flex-1 items-center justify-center gap-1 border border-[#1f2533] py-1 text-[#9aa4b8] hover:border-[#38bdf8] hover:text-[#38bdf8]"
              >
                JAEGER <ExternalLink className="h-2.5 w-2.5" />
              </a>
            </div>
            <div className="flex items-center justify-between text-[#5f6b82]">
              <span className="truncate">OP: {user.username}</span>
              <button
                type="button"
                onClick={handleLogout}
                className="inline-flex cursor-pointer items-center gap-1 text-[#ff6a00] hover:underline"
              >
                <LogOut className="h-3 w-3" /> EXIT
              </button>
            </div>
          </div>
        </aside>

        {/* Main Command Surface */}
        <div className="flex min-w-0 flex-1 flex-col gap-4 p-4">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <div className="flex-1">
              <ThreatConditionBanner
                condition={overview?.threatCondition ?? "GREEN"}
                criticalCount={overview?.activeCriticalCount ?? 0}
                warningCount={overview?.activeWarningCount ?? 0}
                targetsUp={overview?.targetsUp ?? 0}
                targetsTotal={overview?.targetsTotal ?? 0}
                lastUpdated={overview?.generatedAt}
              />
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <button
                type="button"
                onClick={() => setAutoRefresh((a) => !a)}
                className={`cursor-pointer border px-2.5 py-2 text-[10px] font-bold uppercase tracking-widest ${
                  autoRefresh
                    ? "border-[#00ff66]/60 bg-[#00ff66]/10 text-[#00ff66]"
                    : "border-[#313a4f] text-[#9aa4b8]"
                }`}
              >
                AUTO 5S: {autoRefresh ? "ON" : "OFF"}
              </button>
              <button
                type="button"
                onClick={() => setRefreshTick((t) => t + 1)}
                aria-label="Manual refresh"
                className="cursor-pointer border border-[#ff6a00]/60 bg-[#ff6a00]/10 p-2 text-[#ff6a00] hover:bg-[#ff6a00] hover:text-[#050507]"
              >
                <RefreshCw className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>

          <main className="flex-1">
            {view === "overview" && (
              <OverviewPage
                data={overview}
                error={overviewError}
                onNavigateAlerts={() => setView("alerts")}
              />
            )}
            {view === "threats" && <ThreatRadarPage refreshTick={refreshTick} />}
            {view === "alerts" && (
              <AlertsPage
                refreshTick={refreshTick}
                onRefresh={() => setRefreshTick((t) => t + 1)}
              />
            )}
            {view === "audit" && <AuditLedgerPage refreshTick={refreshTick} />}
            {view === "logs" && (
              <CorrelatorPage
                refreshTick={refreshTick}
                jaegerFallbackUrl={links.jaegerPublicUrl}
              />
            )}
            {view === "design" && (
              <DesignSystemPage
                scanlinesEnabled={scanlines}
                onToggleScanlines={() => setScanlines((s) => !s)}
              />
            )}
          </main>
        </div>
      </div>
    </div>
  );
}
