import { useState } from "react";
import { Bell, Check, Info, X } from "lucide-react";
import { api, errorMessage, type Alert, type AlertIndicators } from "../services/api";
import { usePolling } from "../hooks/usePolling";
import { Badge, Button, Card, Empty, ErrorBanner, Notice, PageHeader, PollControl, ProgressBar, Spinner } from "../components/ui";
import { fmtNum, fmtUtc } from "../lib/format";

interface IndicatorDef {
  key: keyof AlertIndicators;
  label: string;
  raw: (i: AlertIndicators) => string;
}

const num = (v: unknown, d = 2) => (typeof v === "number" ? v.toFixed(d) : "—");

const INDICATORS: IndicatorDef[] = [
  { key: "entropy_score", label: "Label entropy", raw: (i) => `normalized ${num(i.entropy_score, 3)}` },
  { key: "long_label_score", label: "Long labels", raw: (i) => `max label ${fmtNum(i.max_label_length as number | undefined)} chars` },
  { key: "unique_name_ratio", label: "Unique-name ratio", raw: (i) => `${fmtNum(i.unique_qnames as number | undefined)} unique / ${fmtNum(i.event_count as number | undefined)}` },
  { key: "nxdomain_ratio", label: "NXDOMAIN ratio", raw: (i) => `${fmtNum(i.nxdomain_count as number | undefined)} NXDOMAIN` },
  { key: "query_rate_score", label: "Query rate", raw: (i) => `${num(i.queries_per_second)} q/s` },
];

function tone(v: number): "emerald" | "amber" | "rose" {
  return v >= 0.75 ? "rose" : v >= 0.45 ? "amber" : "emerald";
}

function AlertCard({ alert, onUpdate }: { alert: Alert; onUpdate: (status: "acknowledged" | "dismissed") => Promise<void> }) {
  const [busy, setBusy] = useState<string | null>(null);
  const i = alert.indicators;
  const act = async (s: "acknowledged" | "dismissed") => {
    setBusy(s);
    try { await onUpdate(s); } finally { setBusy(null); }
  };
  const scoreTone = alert.severity === "HIGH" ? "text-rose-300" : "text-amber-300";

  return (
    <section className={`rounded-lg border bg-slate-900/60 ${alert.severity === "HIGH" ? "border-rose-500/30" : "border-amber-500/30"}`}>
      <header className="flex flex-wrap items-center gap-3 border-b border-slate-800 px-4 py-3">
        <Badge value={alert.severity} />
        <span className="font-semibold text-slate-100">{alert.client_name ?? alert.client_id}</span>
        <Badge value={alert.status.toUpperCase()} tone={alert.status} />
        <span className="text-xs text-slate-500">{fmtUtc(alert.window_start)} → {fmtUtc(alert.window_end)}</span>
        <div className="ml-auto flex items-baseline gap-1">
          <span className={`text-2xl font-semibold tabular-nums ${scoreTone}`}>{alert.score.toFixed(0)}</span>
          <span className="text-xs text-slate-500">/ 100</span>
        </div>
      </header>
      <div className="grid gap-5 p-4 lg:grid-cols-2">
        <div className="space-y-3">
          <div className="text-xs font-medium uppercase tracking-wide text-slate-400">Indicators (normalized 0–1)</div>
          {INDICATORS.map((d) => {
            const v = typeof i[d.key] === "number" ? (i[d.key] as number) : 0;
            return (
              <div key={String(d.key)}>
                <div className="mb-1 flex justify-between gap-2 text-xs">
                  <span className="text-slate-300">{d.label}</span>
                  <span className="font-mono text-slate-400">{v.toFixed(2)} · {d.raw(i)}</span>
                </div>
                <ProgressBar value={v} tone={tone(v)} />
              </div>
            );
          })}
        </div>
        <div className="space-y-3 text-sm">
          <div>
            <div className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-400">Why this was flagged</div>
            <p className="text-slate-300">{i.explanation ?? "Statistical DNS behaviour deviated from this device's typical pattern."}</p>
          </div>
          <div>
            <div className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-400">Recommended action</div>
            <p className="text-slate-300">{i.recommended_action ?? "Review the device's recent queries and confirm whether the activity is expected."}</p>
          </div>
          {alert.sample_names.length > 0 && (
            <div>
              <div className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-400">Sample QNAMEs</div>
              <ul className="max-h-36 space-y-0.5 overflow-y-auto rounded-md border border-slate-800 bg-slate-950 p-2">
                {alert.sample_names.map((n) => <li key={n} className="break-all font-mono text-xs text-slate-300">{n}</li>)}
              </ul>
            </div>
          )}
          {alert.status === "open" && (
            <div className="flex gap-2 pt-1">
              <Button size="sm" variant="primary" loading={busy === "acknowledged"} disabled={busy !== null} onClick={() => void act("acknowledged")}>
                <Check className="h-3.5 w-3.5" /> Acknowledge
              </Button>
              <Button size="sm" loading={busy === "dismissed"} disabled={busy !== null} onClick={() => void act("dismissed")}>
                <X className="h-3.5 w-3.5" /> Dismiss
              </Button>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

export default function AlertsPage() {
  const [status, setStatus] = useState("open");
  const [severity, setSeverity] = useState("");
  const [clientId, setClientId] = useState("");
  const [actionError, setActionError] = useState<string | null>(null);
  const clients = usePolling(() => api.clients(), 10000);
  const alerts = usePolling(
    () => api.alerts({ status: status || undefined, severity: severity || undefined, client_id: clientId || undefined, limit: 100 }),
    2000,
    [status, severity, clientId],
  );
  const items = alerts.data?.items ?? [];

  return (
    <>
      <PageHeader title="Threat Intelligence" subtitle="Statistical DNS anomaly alerts per device window."
        actions={<PollControl paused={alerts.paused} setPaused={alerts.setPaused} onRefresh={alerts.refresh} error={alerts.error} />} />
      <div className="mb-4">
        <Notice icon={<Info className="mt-0.5 h-4 w-4 shrink-0" />}>
          Alerts describe unusual DNS patterns (e.g. high-entropy or bursty lookups). They are signals for review, not a
          diagnosis — many legitimate apps and CDNs can produce similar traffic.
        </Notice>
      </div>
      <ErrorBanner message={alerts.error} />
      <ErrorBanner message={actionError} onClose={() => setActionError(null)} />

      <Card className="mb-4" title="Filters" icon={<Bell className="h-4 w-4 text-slate-400" />}>
        <div className="grid gap-3 sm:grid-cols-3">
          <div>
            <label className="label">Status</label>
            <select className="input" value={status} onChange={(e) => setStatus(e.target.value)}>
              <option value="">Any status</option><option value="open">open</option><option value="acknowledged">acknowledged</option><option value="dismissed">dismissed</option>
            </select>
          </div>
          <div>
            <label className="label">Severity</label>
            <select className="input" value={severity} onChange={(e) => setSeverity(e.target.value)}>
              <option value="">Any severity</option><option value="HIGH">HIGH</option><option value="MEDIUM">MEDIUM</option>
            </select>
          </div>
          <div>
            <label className="label">Client</label>
            <select className="input" value={clientId} onChange={(e) => setClientId(e.target.value)}>
              <option value="">All clients</option>
              {(clients.data?.items ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
          </div>
        </div>
      </Card>

      {alerts.loading && !alerts.data ? <Spinner /> : items.length === 0 ? (
        <Card><Empty>No alerts match these filters.</Empty></Card>
      ) : (
        <div className="space-y-4">
          {items.map((a) => (
            <AlertCard key={a.id} alert={a} onUpdate={async (s) => {
              setActionError(null);
              try { await api.updateAlert(a.id, s); alerts.refresh(); } catch (e) { setActionError(errorMessage(e)); }
            }} />
          ))}
        </div>
      )}
    </>
  );
}
