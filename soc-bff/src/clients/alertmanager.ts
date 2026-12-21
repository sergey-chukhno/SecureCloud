export type ThreatCondition = "GREEN" | "AMBER" | "RED";

export interface SocAlert {
  fingerprint: string;
  alertname: string;
  severity: string;
  category: string;
  service: string;
  state: string;
  startsAt: string;
  endsAt: string;
  summary: string;
  description: string;
  silencedBy: string[];
  labels: Record<string, string>;
}

export interface SocSilence {
  id: string;
  status: string;
  createdBy: string;
  comment: string;
  startsAt: string;
  endsAt: string;
  matchers: Array<{ name: string; value: string; isRegex: boolean }>;
}

export interface CreateSilenceInput {
  alertname?: string;
  service?: string;
  durationMinutes: number;
  comment: string;
  createdBy: string;
}

export function computeThreatCondition(alerts: SocAlert[]): ThreatCondition {
  const active = alerts.filter((a) => a.state === "active");
  if (active.some((a) => a.severity.toLowerCase() === "critical")) {
    return "RED";
  }
  if (active.length > 0) {
    return "AMBER";
  }
  return "GREEN";
}

export class AlertmanagerClient {
  constructor(private readonly baseUrl: string) {}

  async getAlerts(): Promise<SocAlert[]> {
    const res = await fetch(`${this.baseUrl}/api/v2/alerts`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`Alertmanager HTTP ${res.status} for /api/v2/alerts`);
    }
    const raw = (await res.json()) as Array<{
      fingerprint?: string;
      labels?: Record<string, string>;
      annotations?: Record<string, string>;
      startsAt?: string;
      endsAt?: string;
      status?: { state?: string; silencedBy?: string[] };
    }>;

    return raw
      .map((a) => {
        const labels = a.labels ?? {};
        return {
          fingerprint: a.fingerprint ?? "",
          alertname: labels["alertname"] ?? "UnknownAlert",
          severity: labels["severity"] ?? "info",
          category: labels["category"] ?? "general",
          service: labels["service"] ?? "cluster",
          state: a.status?.state ?? "active",
          startsAt: a.startsAt ?? "",
          endsAt: a.endsAt ?? "",
          summary: a.annotations?.["summary"] ?? labels["alertname"] ?? "",
          description: a.annotations?.["description"] ?? "",
          silencedBy: a.status?.silencedBy ?? [],
          labels,
        };
      })
      .sort((a, b) => {
        const rank = (s: string) => (s === "critical" ? 0 : s === "warning" ? 1 : 2);
        return rank(a.severity) - rank(b.severity) || b.startsAt.localeCompare(a.startsAt);
      });
  }

  async getSilences(): Promise<SocSilence[]> {
    const res = await fetch(`${this.baseUrl}/api/v2/silences`, {
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`Alertmanager HTTP ${res.status} for /api/v2/silences`);
    }
    const raw = (await res.json()) as Array<{
      id?: string;
      status?: { state?: string };
      createdBy?: string;
      comment?: string;
      startsAt?: string;
      endsAt?: string;
      matchers?: Array<{ name: string; value: string; isRegex: boolean }>;
    }>;

    return raw
      .map((s) => ({
        id: s.id ?? "",
        status: s.status?.state ?? "unknown",
        createdBy: s.createdBy ?? "",
        comment: s.comment ?? "",
        startsAt: s.startsAt ?? "",
        endsAt: s.endsAt ?? "",
        matchers: s.matchers ?? [],
      }))
      .sort((a, b) => b.startsAt.localeCompare(a.startsAt));
  }

  async createSilence(input: CreateSilenceInput): Promise<{ silenceId: string }> {
    const matchers: Array<{ name: string; value: string; isRegex: boolean }> = [];
    if (input.alertname) {
      matchers.push({ name: "alertname", value: input.alertname, isRegex: false });
    }
    if (input.service) {
      matchers.push({ name: "service", value: input.service, isRegex: false });
    }
    if (matchers.length === 0) {
      throw new Error("At least one matcher (alertname or service) is required.");
    }

    const now = Date.now();
    const startsAt = new Date(now).toISOString();
    const endsAt = new Date(now + input.durationMinutes * 60_000).toISOString();

    const res = await fetch(`${this.baseUrl}/api/v2/silences`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        matchers,
        startsAt,
        endsAt,
        createdBy: input.createdBy,
        comment: input.comment,
      }),
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      const text = await res.text().catch(() => "");
      throw new Error(`Alertmanager POST /api/v2/silences failed (HTTP ${res.status}): ${text}`);
    }
    const body = (await res.json()) as { silenceID?: string };
    return { silenceId: body.silenceID ?? "" };
  }

  async expireSilence(silenceId: string): Promise<void> {
    const res = await fetch(`${this.baseUrl}/api/v2/silence/${encodeURIComponent(silenceId)}`, {
      method: "DELETE",
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) {
      throw new Error(`Alertmanager DELETE silence failed (HTTP ${res.status})`);
    }
  }
}
