export const ALLOWED_SERVICES = ["gateway", "auth", "messaging", "files", "audit"] as const;
export type AllowedService = (typeof ALLOWED_SERVICES)[number];

export const ALLOWED_AUDIT_SEVERITIES = ["INFO", "WARN", "WARNING", "ERROR", "SECURITY", "CRITICAL"] as const;
export type AllowedAuditSeverity = (typeof ALLOWED_AUDIT_SEVERITIES)[number];

export const ALLOWED_LOG_LEVELS = ["DEBUG", "INFO", "WARN", "ERROR"] as const;
export type AllowedLogLevel = (typeof ALLOWED_LOG_LEVELS)[number];

export const ALLOWED_ROUTE_GROUPS = ["auth", "users", "messaging", "files", "keys", "health", "other"] as const;

const EVENT_TYPE_RE = /^[a-zA-Z0-9._-]{1,100}$/;
const ACTOR_ID_RE = /^[a-zA-Z0-9._@:-]{1,128}$/;
const UUID_RE = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const TRACE_ID_RE = /^[0-9a-fA-F]{16,32}$/;
const SILENCE_ID_RE = /^[a-zA-Z0-9-]{1,128}$/;
const ALERT_NAME_RE = /^[a-zA-Z0-9_]{1,128}$/;
const DB_NAME_RE = /^[a-zA-Z0-9_]{1,64}$/;

export class ValidationError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ValidationError";
  }
}

export function validateDatabaseName(value: string): string {
  if (!DB_NAME_RE.test(value)) {
    throw new ValidationError("Invalid ClickHouse database name.");
  }
  return value;
}

export function validateOptionalService(value: string | null): AllowedService | undefined {
  if (!value) {
    return undefined;
  }
  if ((ALLOWED_SERVICES as readonly string[]).includes(value)) {
    return value as AllowedService;
  }
  throw new ValidationError(`Invalid service filter '${value}'. Allowed: ${ALLOWED_SERVICES.join(", ")}.`);
}

export function validateOptionalAuditSeverity(value: string | null): AllowedAuditSeverity | undefined {
  if (!value) {
    return undefined;
  }
  const upper = value.toUpperCase();
  if ((ALLOWED_AUDIT_SEVERITIES as readonly string[]).includes(upper)) {
    return upper as AllowedAuditSeverity;
  }
  throw new ValidationError(
    `Invalid severity filter '${value}'. Allowed: ${ALLOWED_AUDIT_SEVERITIES.join(", ")}.`,
  );
}

export function validateOptionalLogLevel(value: string | null): AllowedLogLevel | undefined {
  if (!value) {
    return undefined;
  }
  const upper = value.toUpperCase();
  if ((ALLOWED_LOG_LEVELS as readonly string[]).includes(upper)) {
    return upper as AllowedLogLevel;
  }
  throw new ValidationError(`Invalid level filter '${value}'. Allowed: ${ALLOWED_LOG_LEVELS.join(", ")}.`);
}

export function validateOptionalEventType(value: string | null): string | undefined {
  if (!value) {
    return undefined;
  }
  if (!EVENT_TYPE_RE.test(value)) {
    throw new ValidationError("Invalid eventType filter. Must match ^[a-zA-Z0-9._-]{1,100}$.");
  }
  return value;
}

export function validateOptionalActorId(value: string | null): string | undefined {
  if (!value) {
    return undefined;
  }
  if (!ACTOR_ID_RE.test(value)) {
    throw new ValidationError("Invalid actorId filter. Must match ^[a-zA-Z0-9._@:-]{1,128}$.");
  }
  return value;
}

export function validateOptionalCorrelationId(value: string | null): string | undefined {
  if (!value) {
    return undefined;
  }
  if (!UUID_RE.test(value)) {
    throw new ValidationError("Invalid correlationId filter. Must be a valid UUID.");
  }
  return value.toLowerCase();
}

export function validateOptionalTraceId(value: string | null): string | undefined {
  if (!value) {
    return undefined;
  }
  if (!TRACE_ID_RE.test(value)) {
    throw new ValidationError("Invalid traceId filter. Must be 16-32 hex characters.");
  }
  return value.toLowerCase();
}

export function validateSilenceId(value: string): string {
  if (!SILENCE_ID_RE.test(value)) {
    throw new ValidationError("Invalid silence ID.");
  }
  return value;
}

export function validateOptionalAlertName(value: string | undefined): string | undefined {
  if (!value) {
    return undefined;
  }
  if (!ALERT_NAME_RE.test(value)) {
    throw new ValidationError("Invalid alertname. Must match ^[a-zA-Z0-9_]{1,128}$.");
  }
  return value;
}

export function validateOptionalLogQuery(value: string | null): string | undefined {
  if (!value) {
    return undefined;
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return undefined;
  }
  if (trimmed.length > 120) {
    throw new ValidationError("Log search query must be <= 120 characters.");
  }
  // Reject control chars or LogQL injection characters beyond plain substring match
  if (/[\r\n\0]/.test(trimmed)) {
    throw new ValidationError("Invalid control character in log search query.");
  }
  return trimmed;
}

export function clampInt(value: string | null, fallback: number, min: number, max: number): number {
  if (!value) {
    return fallback;
  }
  if (!/^-?\d+$/.test(value.trim())) {
    throw new ValidationError(`Invalid integer parameter '${value}'.`);
  }
  const n = Number.parseInt(value.trim(), 10);
  if (!Number.isFinite(n)) {
    return fallback;
  }
  return Math.max(min, Math.min(max, n));
}

export function escapeLogQlString(value: string): string {
  return value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

/**
 * Neutralizes spreadsheet formula injection (OWASP) and safely RFC-4180 quotes CSV cells.
 */
export function neutralizeCsvCell(raw: unknown): string {
  const str = typeof raw === "string" ? raw : raw == null ? "" : String(raw);
  const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}
