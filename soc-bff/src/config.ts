import crypto from "node:crypto";

export interface SocBffConfig {
  port: number;
  adminUsername: string;
  adminPassword: string;
  sessionSecret: string;
  cookieSecure: boolean;
  sessionTtlSeconds: number;
  prometheusUrl: string;
  alertmanagerUrl: string;
  lokiUrl: string;
  clickhouseUrl: string;
  clickhouseUser: string;
  clickhousePassword: string;
  clickhouseDatabase: string;
  jaegerPublicUrl: string;
  grafanaPublicUrl: string;
}

function stripTrailingSlash(url: string): string {
  return url.endsWith("/") ? url.slice(0, -1) : url;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): SocBffConfig {
  const parsedPort = Number.parseInt(env["PORT"] ?? "8091", 10);
  const port = Number.isFinite(parsedPort) && parsedPort > 0 && parsedPort < 65536 ? parsedPort : 8091;

  const parsedTtl = Number.parseInt(env["SOC_SESSION_TTL_SECONDS"] ?? "28800", 10);
  const sessionTtlSeconds = Number.isFinite(parsedTtl) && parsedTtl >= 60 ? parsedTtl : 28800;

  return {
    port,
    adminUsername: env["SOC_ADMIN_USERNAME"] ?? "soc-admin",
    adminPassword: env["SOC_ADMIN_PASSWORD"] ?? "securecloud_soc_dev_admin", // gitleaks:allow
    sessionSecret:
      env["SOC_SESSION_SECRET"] && env["SOC_SESSION_SECRET"].length >= 16
        ? env["SOC_SESSION_SECRET"]
        : crypto.randomBytes(32).toString("hex"),
    cookieSecure: (env["SOC_COOKIE_SECURE"] ?? "false").toLowerCase() === "true",
    sessionTtlSeconds,
    prometheusUrl: stripTrailingSlash(env["PROMETHEUS_URL"] ?? "http://prometheus:9090"),
    alertmanagerUrl: stripTrailingSlash(env["ALERTMANAGER_URL"] ?? "http://alertmanager:9093"),
    lokiUrl: stripTrailingSlash(env["LOKI_URL"] ?? "http://loki:3100"),
    clickhouseUrl: stripTrailingSlash(env["CLICKHOUSE_URL"] ?? "http://clickhouse:8123"),
    clickhouseUser: env["CLICKHOUSE_USER"] ?? "audit_user",
    clickhousePassword: env["CLICKHOUSE_PASSWORD"] ?? "audit_dev_db_secret", // gitleaks:allow
    clickhouseDatabase: env["CLICKHOUSE_DATABASE"] ?? "securecloud_audit",
    jaegerPublicUrl: stripTrailingSlash(env["JAEGER_PUBLIC_URL"] ?? "http://127.0.0.1:16686"),
    grafanaPublicUrl: stripTrailingSlash(env["GRAFANA_PUBLIC_URL"] ?? "http://127.0.0.1:3000"),
  };
}
