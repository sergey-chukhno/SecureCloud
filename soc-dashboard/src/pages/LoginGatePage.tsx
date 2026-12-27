import { useState, type FormEvent } from "react";
import { Lock, Shield } from "lucide-react";
import { HudFrame, ScanlineOverlay } from "../design-system";

export interface LoginGatePageProps {
  onLogin: (username: string, password: string) => Promise<void>;
  error: string | null;
}

export function LoginGatePage({ onLogin, error }: LoginGatePageProps) {
  const [username, setUsername] = useState("soc-admin");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setSubmitting(true);
    try {
      await onLogin(username.trim(), password);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <main className="hud-grid-bg relative flex min-h-screen items-center justify-center bg-[#050507] p-6">
      <ScanlineOverlay enabled />
      <div className="w-full max-w-md">
        <div className="mb-6 flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center border border-[#ff6a00] bg-[#ff6a00]/10 hud-chamfer-sm">
            <Shield className="h-6 w-6 text-[#ff6a00]" />
          </div>
          <div>
            <div className="hud-display text-2xl font-extrabold tracking-[0.16em] text-[#e8ecf4]">
              SECURECLOUD
            </div>
            <div className="text-[10px] tracking-[0.2em] text-[#ff6a00]">
              SOC SUPER-ADMIN // ACCESS GATE
            </div>
          </div>
        </div>

        <HudFrame code="AUTH-00" title="OPERATOR AUTHENTICATION" tone="orange">
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="border border-[#1f2533] bg-[#07090d] px-3 py-2 text-[10px] tracking-[0.12em] text-[#9aa4b8]">
              ZERO-KNOWLEDGE BOUNDARY: READ-ONLY TELEMETRY &amp; IMMUTABLE AUDIT LEDGER. NO
              MESSAGE/FILE DECRYPTION CAPABILITY.
            </div>

            <div>
              <label
                htmlFor="soc-username"
                className="mb-1 block text-[10px] uppercase tracking-[0.16em] text-[#9aa4b8]"
              >
                Operator ID
              </label>
              <input
                id="soc-username"
                type="text"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full border border-[#313a4f] bg-[#050507] px-3 py-2 text-sm text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
              />
            </div>

            <div>
              <label
                htmlFor="soc-password"
                className="mb-1 block text-[10px] uppercase tracking-[0.16em] text-[#9aa4b8]"
              >
                Access Passphrase
              </label>
              <input
                id="soc-password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter SOC passphrase"
                className="w-full border border-[#313a4f] bg-[#050507] px-3 py-2 text-sm text-[#e8ecf4] outline-none focus:border-[#ff6a00]"
              />
            </div>

            {error && (
              <div
                role="alert"
                className="border border-[#ff1e27]/80 bg-[#ff1e27]/12 px-3 py-2 text-xs text-[#ff1e27]"
              >
                ACCESS DENIED: {error}
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="flex w-full cursor-pointer items-center justify-center gap-2 border border-[#ff6a00] bg-[#ff6a00]/20 px-4 py-2.5 hud-display text-sm font-bold tracking-[0.18em] text-[#ff6a00] transition hover:bg-[#ff6a00] hover:text-[#050507] disabled:opacity-50"
            >
              <Lock className="h-4 w-4" />
              {submitting ? "VERIFYING..." : "ESTABLISH SESSION"}
            </button>
          </form>
        </HudFrame>

        <p className="mt-4 text-center text-[10px] tracking-[0.12em] text-[#5f6b82]">
          DEV DEFAULT: soc-admin / securecloud_soc_dev_admin (override via env in OBS-007)
        </p>
      </div>
    </main>
  );
}
