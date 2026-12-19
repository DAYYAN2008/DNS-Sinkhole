import { useState, type FormEvent } from "react";
import { api, errorMessage, type Client, type CreateExceptionResponse } from "../services/api";
import { Button, ErrorBanner, Notice } from "./ui";
import { fmtUtc } from "../lib/format";

/** Temporary, client-scoped exact-domain allow exception (POST /api/v1/policies/exceptions). */
export function ExceptionForm({ clients, initialClientId = "", initialDomain = "", onCreated, compact }: {
  clients: Client[];
  initialClientId?: string;
  initialDomain?: string;
  onCreated?: (res: CreateExceptionResponse) => void;
  compact?: boolean;
}) {
  const active = clients.filter((c) => c.status === "active");
  const [clientId, setClientId] = useState(initialClientId);
  const [domain, setDomain] = useState(initialDomain);
  const [minutes, setMinutes] = useState(60);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [done, setDone] = useState<CreateExceptionResponse | null>(null);

  const valid = clientId && domain.trim() && reason.trim() && minutes >= 1 && minutes <= 1440;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!valid) return;
    setBusy(true);
    setError(null);
    setDone(null);
    try {
      const res = await api.createException({
        client_id: clientId,
        domain: domain.trim(),
        expires_in_minutes: minutes,
        reason: reason.trim(),
      });
      setDone(res);
      setReason("");
      onCreated?.(res);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-3">
      <ErrorBanner message={error} onClose={() => setError(null)} />
      {done && (
        <Notice tone="success">
          Exception active in policy v{done.version_number} for <span className="font-mono">{done.exception_rule.domain}</span>
          {" "}until {fmtUtc(done.exception_rule.expires_at)}.
        </Notice>
      )}
      <div className={`grid gap-3 ${compact ? "" : "sm:grid-cols-2"}`}>
        <div>
          <label className="label">Active client</label>
          <select className="input" value={clientId} onChange={(e) => setClientId(e.target.value)} required>
            <option value="">Select a client…</option>
            {active.map((c) => (
              <option key={c.id} value={c.id}>{c.name} ({c.profile})</option>
            ))}
          </select>
        </div>
        <div>
          <label className="label">Exact domain</label>
          <input className="input font-mono" placeholder="example.com" value={domain} onChange={(e) => setDomain(e.target.value)} required />
        </div>
        <div>
          <label className="label">Duration (minutes, 1–1440)</label>
          <input className="input" type="number" min={1} max={1440} value={minutes} onChange={(e) => setMinutes(Number(e.target.value))} required />
        </div>
        <div>
          <label className="label">Reason (required)</label>
          <input className="input" placeholder="Why is this exception needed?" value={reason} onChange={(e) => setReason(e.target.value)} required />
        </div>
      </div>
      <p className="text-xs text-slate-500">
        Creates and activates a new immutable policy version cloned from the active one, adding an exact-match
        allow rule for this client only. It expires automatically.
      </p>
      <Button type="submit" variant="primary" loading={busy} disabled={!valid}>Add temporary exception</Button>
    </form>
  );
}
