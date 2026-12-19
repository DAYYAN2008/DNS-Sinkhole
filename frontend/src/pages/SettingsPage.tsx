import { useEffect, useState, type FormEvent } from "react";
import { AlertOctagon, Lock, Save, SlidersHorizontal, Trash2 } from "lucide-react";
import { api, errorMessage, type ClearEventsResponse, type RuntimeSettings, type SettingsPatch } from "../services/api";
import { Button, Card, ConfirmModal, ErrorBanner, KV, Notice, PageHeader, Spinner } from "../components/ui";
import { fmtNum } from "../lib/format";

interface FormState {
  client_rate_limit_rps: string;
  client_rate_limit_burst: string;
  anomaly_min_events: string;
  event_retention_days: string;
}

const toForm = (s: RuntimeSettings): FormState => ({
  client_rate_limit_rps: String(s.client_rate_limit_rps),
  client_rate_limit_burst: String(s.client_rate_limit_burst),
  anomaly_min_events: String(s.anomaly_min_events),
  event_retention_days: String(s.event_retention_days),
});

const FIELDS: { key: keyof FormState; label: string; hint: string; step: string; min: number; max: number }[] = [
  { key: "client_rate_limit_rps", label: "Client rate limit (req/s)", hint: "> 0 and ≤ 10000", step: "any", min: 0.01, max: 10000 },
  { key: "client_rate_limit_burst", label: "Client rate limit burst", hint: "Integer 1–100000", step: "1", min: 1, max: 100000 },
  { key: "anomaly_min_events", label: "Anomaly min events", hint: "Integer 1–10000", step: "1", min: 1, max: 10000 },
  { key: "event_retention_days", label: "Event retention (days)", hint: "Integer 1–365", step: "1", min: 1, max: 365 },
];

export default function SettingsPage() {
  const [settings, setSettings] = useState<RuntimeSettings | null>(null);
  const [form, setForm] = useState<FormState | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [busy, setBusy] = useState(false);
  const [includeAlerts, setIncludeAlerts] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [cleared, setCleared] = useState<ClearEventsResponse | null>(null);

  useEffect(() => {
    api.settings().then((s) => { setSettings(s); setForm(toForm(s)); }).catch((e) => setError(errorMessage(e)));
  }, []);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!form || !settings) return;
    const patch: SettingsPatch = {};
    const rps = Number(form.client_rate_limit_rps);
    const burst = Number(form.client_rate_limit_burst);
    const minEv = Number(form.anomaly_min_events);
    const ret = Number(form.event_retention_days);
    if (rps !== settings.client_rate_limit_rps) patch.client_rate_limit_rps = rps;
    if (burst !== settings.client_rate_limit_burst) patch.client_rate_limit_burst = burst;
    if (minEv !== settings.anomaly_min_events) patch.anomaly_min_events = minEv;
    if (ret !== settings.event_retention_days) patch.event_retention_days = ret;
    setBusy(true); setError(null); setSaved(false);
    try {
      const s = await api.updateSettings(patch);
      setSettings(s); setForm(toForm(s)); setSaved(true);
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <PageHeader title="Settings" subtitle="Runtime configuration for the SINKMESH resolver." />
      <ErrorBanner message={error} onClose={() => setError(null)} />
      {!settings || !form ? <Spinner /> : (
        <div className="grid gap-6 lg:grid-cols-2">
          <Card title="Read-only configuration" icon={<Lock className="h-4 w-4 text-slate-400" />}>
            <dl>
              <KV k="upstream_doh_url" v={settings.upstream_doh_url} />
              <KV k="host" v={settings.host} />
              <KV k="port" v={settings.port} />
              <KV k="cache_max_entries" v={fmtNum(settings.cache_max_entries)} />
              <KV k="cache_min_ttl_seconds" v={settings.cache_min_ttl_seconds} />
              <KV k="cache_max_ttl_seconds" v={settings.cache_max_ttl_seconds} />
              <KV k="anomaly_window_seconds" v={settings.anomaly_window_seconds} />
            </dl>
            <p className="mt-3 text-xs text-slate-500">These values come from the server environment (.env) and require a restart to change.</p>
          </Card>

          <Card title="Runtime settings" icon={<SlidersHorizontal className="h-4 w-4 text-emerald-400" />}>
            <form onSubmit={submit} className="space-y-4">
              {saved && <Notice tone="success">Settings saved and applied immediately.</Notice>}
              {FIELDS.map((f) => (
                <div key={f.key}>
                  <label className="label">{f.label}</label>
                  <input className="input font-mono" type="number" step={f.step} min={f.min} max={f.max} required
                    value={form[f.key]} onChange={(e) => { setSaved(false); setForm({ ...form, [f.key]: e.target.value }); }} />
                  <p className="mt-1 text-xs text-slate-500">{f.hint}</p>
                </div>
              ))}
              <Button type="submit" variant="primary" loading={busy}><Save className="h-4 w-4" /> Save changes</Button>
            </form>
          </Card>

          <section className="rounded-lg border border-rose-500/40 bg-rose-500/5 lg:col-span-2">
            <header className="flex items-center gap-2 border-b border-rose-500/30 px-4 py-3 text-sm font-semibold text-rose-200">
              <AlertOctagon className="h-4 w-4" /> Danger zone
            </header>
            <div className="flex flex-wrap items-center justify-between gap-4 p-4">
              <div>
                <div className="font-medium text-slate-100">Clear demo events</div>
                <p className="text-sm text-slate-400">Permanently deletes all recorded query events{includeAlerts ? " and anomaly alerts" : ""}. Devices and policies are kept.</p>
                <label className="mt-2 flex items-center gap-2 text-sm text-slate-300">
                  <input type="checkbox" className="accent-rose-500" checked={includeAlerts} onChange={(e) => setIncludeAlerts(e.target.checked)} />
                  Also delete anomaly alerts
                </label>
                {cleared && (
                  <p className="mt-2 text-sm text-emerald-300">Deleted {fmtNum(cleared.deleted_events)} events and {fmtNum(cleared.deleted_alerts)} alerts.</p>
                )}
              </div>
              <Button variant="danger" onClick={() => setConfirmClear(true)}><Trash2 className="h-4 w-4" /> Clear events</Button>
            </div>
          </section>
        </div>
      )}

      <ConfirmModal open={confirmClear} title="Clear all events?" confirmLabel="Delete permanently" onClose={() => setConfirmClear(false)}
        onConfirm={async () => {
          try { setCleared(await api.clearEvents(includeAlerts)); } catch (e) { throw new Error(errorMessage(e)); }
        }}>
        <p>
          This permanently deletes <strong className="text-slate-100">all query events</strong>
          {includeAlerts && <> and <strong className="text-slate-100">all anomaly alerts</strong></>}. Historical replay and analytics
          will start from an empty dataset. This cannot be undone.
        </p>
      </ConfirmModal>
    </>
  );
}
