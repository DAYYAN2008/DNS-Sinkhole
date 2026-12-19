import { useState, type FormEvent } from "react";
import { KeyRound, Shield } from "lucide-react";
import { api, errorMessage, type AuthMe } from "../services/api";
import { Button, ErrorBanner, Notice } from "./ui";

export function LoginScreen({ onLoggedIn }: { onLoggedIn: (me: AuthMe) => void }) {
  const [token, setToken] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!token.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.login(token.trim());
      setToken("");
      onLoggedIn({ identity: res.identity, auth_method: res.auth_method });
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="flex min-h-full items-center justify-center bg-[radial-gradient(ellipse_at_top,_rgba(16,185,129,0.08),_transparent_60%)] p-6">
      <div className="w-full max-w-sm">
        <div className="mb-6 flex flex-col items-center gap-3 text-center">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-emerald-500/15 ring-1 ring-emerald-500/40">
            <Shield className="h-6 w-6 text-emerald-400" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-widest text-slate-50">SINKMESH</h1>
            <p className="text-sm text-slate-400">Local Admin Login</p>
          </div>
        </div>
        <form onSubmit={submit} className="rounded-lg border border-slate-800 bg-slate-900/70 p-6 shadow-xl">
          <ErrorBanner message={error} />
          <label className="label" htmlFor="token">Administrator token</label>
          <div className="relative">
            <KeyRound className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-500" />
            <input
              id="token"
              type="password"
              autoComplete="current-password"
              autoFocus
              className="input pl-9"
              placeholder="LOCAL_ADMIN_TOKEN"
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
          </div>
          <Button type="submit" variant="primary" className="mt-4 w-full" loading={busy} disabled={!token.trim()}>
            Sign in
          </Button>
          <div className="mt-4">
            <Notice tone="info">
              Admins reaching SINKMESH through <strong>Tailscale Serve</strong> are authenticated automatically
              by their tailnet identity — no token needed.
            </Notice>
          </div>
        </form>
      </div>
    </div>
  );
}
