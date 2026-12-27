import crypto from "node:crypto";

export const SESSION_COOKIE_NAME = "sc_soc_session";

export interface SessionPayload {
  sub: string;
  role: "super_admin";
  iat: number;
  exp: number;
}

function sha256Digest(value: string): Buffer {
  return crypto.createHash("sha256").update(value, "utf8").digest();
}

export function timingSafeStringEqual(a: string, b: string): boolean {
  const digestA = sha256Digest(a);
  const digestB = sha256Digest(b);
  return crypto.timingSafeEqual(digestA, digestB);
}

export function verifyCredentials(
  username: string,
  password: string,
  expectedUsername: string,
  expectedPassword: string,
): boolean {
  const userOk = timingSafeStringEqual(username, expectedUsername);
  const passOk = timingSafeStringEqual(password, expectedPassword);
  return userOk && passOk;
}

function signPayload(payloadB64: string, secret: string): string {
  return crypto.createHmac("sha256", secret).update(payloadB64, "utf8").digest("base64url");
}

export function createSessionToken(
  username: string,
  secret: string,
  ttlSeconds: number,
  nowMs: number = Date.now(),
): { token: string; payload: SessionPayload } {
  const iat = Math.floor(nowMs / 1000);
  const payload: SessionPayload = {
    sub: username,
    role: "super_admin",
    iat,
    exp: iat + ttlSeconds,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sig = signPayload(payloadB64, secret);
  return { token: `${payloadB64}.${sig}`, payload };
}

export function verifySessionToken(
  token: string,
  secret: string,
  nowMs: number = Date.now(),
): SessionPayload | null {
  const dotIdx = token.indexOf(".");
  if (dotIdx <= 0 || dotIdx === token.length - 1 || token.indexOf(".", dotIdx + 1) !== -1) {
    return null;
  }
  const payloadB64 = token.slice(0, dotIdx);
  const providedSig = token.slice(dotIdx + 1);
  const expectedSig = signPayload(payloadB64, secret);

  const a = Buffer.from(providedSig, "utf8");
  const b = Buffer.from(expectedSig, "utf8");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return null;
  }

  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as Partial<SessionPayload>;
    if (
      typeof parsed.sub !== "string" ||
      parsed.role !== "super_admin" ||
      typeof parsed.iat !== "number" ||
      typeof parsed.exp !== "number"
    ) {
      return null;
    }
    const nowSec = Math.floor(nowMs / 1000);
    if (parsed.exp <= nowSec) {
      return null;
    }
    return {
      sub: parsed.sub,
      role: parsed.role,
      iat: parsed.iat,
      exp: parsed.exp,
    };
  } catch {
    return null;
  }
}

export function parseCookieHeader(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) {
    return out;
  }
  for (const part of cookieHeader.split(";")) {
    const eqIdx = part.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = part.slice(0, eqIdx).trim();
    const val = part.slice(eqIdx + 1).trim();
    if (key.length > 0) {
      out[key] = decodeURIComponent(val);
    }
  }
  return out;
}

export function buildSessionCookie(token: string, ttlSeconds: number, secure: boolean): string {
  const parts = [
    `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${ttlSeconds}`,
  ];
  if (secure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

export function buildClearSessionCookie(secure: boolean): string {
  const parts = [`${SESSION_COOKIE_NAME}=`, "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"];
  if (secure) {
    parts.push("Secure");
  }
  return parts.join("; ");
}

export function extractSession(
  cookieHeader: string | undefined,
  secret: string,
  nowMs: number = Date.now(),
): SessionPayload | null {
  const cookies = parseCookieHeader(cookieHeader);
  const token = cookies[SESSION_COOKIE_NAME];
  if (!token) {
    return null;
  }
  return verifySessionToken(token, secret, nowMs);
}
