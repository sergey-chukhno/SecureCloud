import { useEffect, useState, type FormEvent } from "react";
import { BellOff, Trash2 } from "lucide-react";
import { type AlertRuleSummary, type SocAlert, type SocSilence, socClient } from "../api/socClient";
import { HudFrame, TacticalDataGrid } from "../design-system";

export interface AlertsPageProps {
  refreshTick: number;
  onRefresh: () => void;
}

export function AlertsPage({ refreshTick, onRefresh }: AlertsPageProps) {
  const [alerts, setAlerts] = useState<SocAlert[]>([]);
  const [rules, setRules] = useState<AlertRuleSummary[]>([]);
  const [silences, setSilences] = useState<SocSilence[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [actionMsg, setActionMsg] = useState<string | null>(null);

  const [alertname, setAlertname] = useState("");
  const [service, setService] = useState("");
  const [durationMinutes, setDurationMinutes] = useState(30);
  const [comment, setComment] = useState("");
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    let active = true;
    Promise.all([socClient.alerts(), socClient.silences()])
      .then(([aRes, sRes]) => {
        if (!active) return;
        setAlerts(aRes.alerts);
        setRules(aRes.rules);
        setSilences(sRes.silences);
        setError(null);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : "Failed to load alerts");
      });
    return () => {
      active = false;
    };
  }, [refreshTick]);

  async function handleCreateSilence(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    setActionMsg(null);
    setError(null);
    try {
      const res = await socClient.createSilence({
        alertname: alertname.trim() || undefined,
        service: service.trim() || undefined,
        durationMinutes,
        comment: comment.trim(),
      });
      setActionMsg(`Silence created: ${res.silenceId}`);
      setComment("");
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create silence");
    } finally {
      setSubmitting(false);
    }
  }

  async function handleExpireSilence(id: string) {
    setError(null);
    setActionMsg(null);
    try {
      await socClient.expireSilence(id);
      setActionMsg(`Silence expired: ${id}`);
      onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to expire silence");
    }
  }

  return (
    <div className="space-y-4">
      {error && (
        <div className="border border-[#ff1e27]/80 bg-[#ff1e27]/12 px-3 py-2 text-xs text-[#ff1e27]">
          {error}
        </div>
      )}
      {actionMsg && (
        <div className="border border-[#00ff66]/60 bg-[#00ff66]/10 px-3 py-2 text-xs text-[#00ff66]">
          {actionMsg}
        </div>
      )}

      <HudFrame code="MOD-03" title={`ACTIVE ALERTMANAGER ALERTS (${alerts.length})`} tone={alerts.length > 0 ? "crimson" : "green"}>
        <TacticalDataGrid
          rows={alerts}
          rowKey={(a) => `${a.fingerprint}-${a.startsAt}`}
          emptyMessage="NO ACTIVE ALERTMANAGER ALERTS"
          columns={[
            {
              key: "sev",
              header: "Severity",
              render: (a) => (
                <span
                  className={`border px-1.5 py-0.5 text-[10px] font-bold uppercase ${
                    a.severity === "critical"
                      ? "border-[#ff1e27]/70 bg-[#ff1e27]/15 text-[#ff1e27]"
                      : "border-[#f5c542]/70 bg-[#f5c542]/15 text-[#f5c542]"
                  }`}
                >
                  {a.severity}
                </span>
              ),
            },
            { key: "name", header: "Alert", render: (a) => <span className="font-bold">{a.alertname}</span> },
            { key: "svc", header: "Service", render: (a) => <span className="text-[#ff6a00]">{a.service}</span> },
            { key: "state", header: "State", render: (a) => <span className="uppercase">{a.state}</span> },
            { key: "summary", header: "Summary", render: (a) => <span className="text-[#9aa4b8]">{a.summary}</span> },
          ]}
        />
      </HudFrame>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <HudFrame code="SIL-01" title="CREATE SILENCE" tone="amber">
          <form onSubmit={handleCreateSilence} className="space-y-3 text-xs">
            <div>
              <label htmlFor="sil-alertname" className="mb-1 block text-[10px] uppercase tracking-[0.12em] text-[#9aa4b8]">
                Alert Name (optional)
              </label>
              <input
                id="sil-alertname"
                value={alertname}
                onChange={(e) => setAlertname(e.target.value)}
                placeholder="e.g. GatewayRateLimitFlood"
                className="w-full border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
              />
            </div>
            <div>
              <label htmlFor="sil-service" className="mb-1 block text-[10px] uppercase tracking-[0.12em] text-[#9aa4b8]">
                Service (optional)
              </label>
              <select
                id="sil-service"
                value={service}
                onChange={(e) => setService(e.target.value)}
                className="w-full border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
              >
                <option value="">Any service</option>
                <option value="gateway">gateway</option>
                <option value="auth">auth</option>
                <option value="messaging">messaging</option>
                <option value="files">files</option>
                <option value="audit">audit</option>
              </select>
            </div>
            <div>
              <label htmlFor="sil-duration" className="mb-1 block text-[10px] uppercase tracking-[0.12em] text-[#9aa4b8]">
                Duration (minutes)
              </label>
              <input
                id="sil-duration"
                type="number"
                min={1}
                max={10080}
                value={durationMinutes}
                onChange={(e) => setDurationMinutes(Number(e.target.value) || 30)}
                className="w-full border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
              />
            </div>
            <div>
              <label htmlFor="sil-comment" className="mb-1 block text-[10px] uppercase tracking-[0.12em] text-[#9aa4b8]">
                Reason / Comment
              </label>
              <input
                id="sil-comment"
                required
                minLength={3}
                value={comment}
                onChange={(e) => setComment(e.target.value)}
                placeholder="Maintenance window / drill"
                className="w-full border border-[#313a4f] bg-[#050507] px-2.5 py-1.5 text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
              />
            </div>
            <button
              type="submit"
              disabled={submitting}
              className="flex w-full cursor-pointer items-center justify-center gap-2 border border-[#f5c542] bg-[#f5c542]/15 px-3 py-2 font-bold uppercase tracking-[0.14em] text-[#f5c542] hover:bg-[#f5c542] hover:text-[#050507] disabled:opacity-50"
            >
              <BellOff className="h-3.5 w-3.5" />
              {submitting ? "APPLYING..." : "APPLY SILENCE"}
            </button>
          </form>
        </HudFrame>

        <HudFrame code="SIL-02" title={`SILENCES (${silences.length})`} tone="default" className="lg:col-span-2">
          <TacticalDataGrid
            rows={silences}
            rowKey={(s) => s.id}
            emptyMessage="NO SILENCES RECORDED"
            columns={[
              {
                key: "status",
                header: "Status",
                render: (s) => (
                  <span className={s.status === "active" ? "font-bold text-[#f5c542]" : "text-[#5f6b82]"}>
                    {s.status.toUpperCase()}
                  </span>
                ),
              },
              {
                key: "matchers",
                header: "Matchers",
                render: (s) => s.matchers.map((m) => `${m.name}=${m.value}`).join(", "),
              },
              { key: "comment", header: "Comment", render: (s) => <span className="text-[#9aa4b8]">{s.comment}</span> },
              {
                key: "action",
                header: "Action",
                render: (s) =>
                  s.status === "active" ? (
                    <button
                      type="button"
                      onClick={() => handleExpireSilence(s.id)}
                      className="inline-flex cursor-pointer items-center gap-1 border border-[#ff1e27]/60 px-2 py-0.5 text-[10px] text-[#ff1e27] hover:bg-[#ff1e27] hover:text-[#050507]"
                    >
                      <Trash2 className="h-3 w-3" />
                      EXPIRE
                    </button>
                  ) : (
                    <span className="text-[10px] text-[#5f6b82]">—</span>
                  ),
              },
            ]}
          />
        </HudFrame>
      </div>

      <HudFrame code="RUL-01" title={`PROMETHEUS ALERTING RULES (${rules.length})`} tone="orange">
        <TacticalDataGrid
          rows={rules}
          rowKey={(r) => `${r.group}-${r.name}`}
          columns={[
            {
              key: "state",
              header: "State",
              render: (r) => (
                <span
                  className={
                    r.state === "firing"
                      ? "font-bold text-[#ff1e27]"
                      : r.state === "pending"
                        ? "font-bold text-[#f5c542]"
                        : "text-[#00ff66]"
                  }
                >
                  {r.state.toUpperCase()}
                </span>
              ),
            },
            { key: "name", header: "Rule", render: (r) => <span className="font-bold">{r.name}</span> },
            { key: "group", header: "Group", render: (r) => <span className="text-[#9aa4b8]">{r.group}</span> },
            { key: "sev", header: "Severity", render: (r) => <span className="uppercase">{r.severity}</span> },
            { key: "summary", header: "Summary", render: (r) => <span className="text-[#9aa4b8]">{r.summary}</span> },
          ]}
        />
      </HudFrame>
    </div>
  );
}
