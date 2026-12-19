import { useEffect, useState } from "react";
import { FlaskConical, History, Info, Play, Radio, Square } from "lucide-react";
import { api, errorMessage, type ImpactCounts, type ReplayResult } from "../services/api";
import { usePolling } from "../hooks/usePolling";
import { Badge, Button, Card, Empty, ErrorBanner, Notice, PageHeader, PollControl, Segmented, Spinner } from "../components/ui";
import { fmtNum, fmtUtc, localInputToIso, toLocalInput } from "../lib/format";

function ImpactBars({ data }: { data: ImpactCounts }) {
  const rows = [
    { label: "Unchanged", value: data.unchanged, cls: "bg-slate-500" },
    { label: "Newly Blocked", value: data.newly_blocked, cls: "bg-rose-500" },
    { label: "Newly Allowed", value: data.newly_allowed, cls: "bg-emerald-500" },
  ];
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <div className="space-y-2" role="img" aria-label="Impact bar chart">
      {rows.map((r) => (
        <div key={r.label} className="grid grid-cols-[7.5rem_1fr_4.5rem] items-center gap-3">
          <span className="text-xs text-slate-400">{r.label}</span>
          <div className="h-4 overflow-hidden rounded bg-slate-800">
            <div className={`h-full rounded ${r.cls} transition-all`} style={{ width: `${(r.value / max) * 100}%`, minWidth: r.value > 0 ? 3 : 0 }} />
          </div>
          <span className="text-right font-mono text-xs tabular-nums text-slate-300">{fmtNum(r.value)}</span>
        </div>
      ))}
    </div>
  );
}

function ImpactView({ data }: { data: ImpactCounts }) {
  const pct = (v: number) => (data.total_events > 0 ? `${((v / data.total_events) * 100).toFixed(1)}%` : "—");
  const stats = [
    { label: "Events evaluated", value: data.total_events, cls: "text-slate-50" },
    { label: "Unchanged", value: data.unchanged, cls: "text-slate-300", sub: pct(data.unchanged) },
    { label: "Newly blocked", value: data.newly_blocked, cls: "text-rose-300", sub: pct(data.newly_blocked) },
    { label: "Newly allowed", value: data.newly_allowed, cls: "text-emerald-300", sub: pct(data.newly_allowed) },
    { label: "Affected clients", value: data.affected_clients, cls: "text-amber-300" },
  ];
  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        {stats.map((s) => (
          <div key={s.label} className="rounded-md border border-slate-800 bg-slate-950/50 p-3">
            <div className="text-[11px] uppercase tracking-wide text-slate-500">{s.label}</div>
            <div className={`mt-1 text-xl font-semibold tabular-nums ${s.cls}`}>{fmtNum(s.value)}</div>
            {s.sub && <div className="text-xs text-slate-500">{s.sub}</div>}
          </div>
        ))}
      </div>
      <ImpactBars data={data} />
      <div className="grid gap-5 lg:grid-cols-2">
        <div>
          <div className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">Per-client impact</div>
          {data.client_impacts.length === 0 ? <Empty>No client activity.</Empty> : (
            <div className="overflow-x-auto rounded-md border border-slate-800">
              <table className="w-full">
                <thead className="bg-slate-900"><tr>
                  <th className="th">Client</th><th className="th text-right">Events</th><th className="th text-right">Unchanged</th>
                  <th className="th text-right">+Blocked</th><th className="th text-right">+Allowed</th>
                </tr></thead>
                <tbody>
                  {data.client_impacts.map((c) => (
                    <tr key={c.client_id} className="border-t border-slate-800">
                      <td className="td text-slate-200">{c.client_name}</td>
                      <td className="td text-right font-mono text-xs">{fmtNum(c.total_events)}</td>
                      <td className="td text-right font-mono text-xs text-slate-400">{fmtNum(c.unchanged)}</td>
                      <td className="td text-right font-mono text-xs text-rose-300">{fmtNum(c.newly_blocked)}</td>
                      <td className="td text-right font-mono text-xs text-emerald-300">{fmtNum(c.newly_allowed)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <div>
          <div className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-400">Top changed domains</div>
          {data.top_changed_domains.length === 0 ? <Empty>No decision changes.</Empty> : (
            <ul className="divide-y divide-slate-800 rounded-md border border-slate-800">
              {data.top_changed_domains.map((d) => (
                <li key={`${d.qname}-${d.change_type}`} className="flex flex-wrap items-center gap-2 px-3 py-2">
                  <Badge value={d.change_type.toUpperCase()} tone={d.change_type.includes("block") ? "BLOCK" : "ALLOW"} />
                  <span className="min-w-0 flex-1 break-all font-mono text-xs text-slate-200">{d.qname}</span>
                  <span className="font-mono text-xs text-slate-500" title={`rule ${d.matched_rule_id ?? "—"}`}>{d.reason_code}</span>
                  <span className="font-mono text-xs tabular-nums text-slate-300">×{fmtNum(d.count)}</span>
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}

export default function PolicyLabPage() {
  const versions = usePolling(() => api.policyVersions(), 4000);
  const clients = usePolling(() => api.clients(), 10000);
  const items = versions.data?.items ?? [];
  const active = items.find((v) => v.is_active);
  const shadow = items.find((v) => v.is_shadow);
  const [candidate, setCandidate] = useState<number | "">("");

  useEffect(() => {
    if (candidate === "" && items.length > 0) {
      const first = items.find((v) => !v.is_active) ?? items[0];
      setCandidate(first.id);
    }
  }, [items, candidate]);

  // ---- shadow
  const [shadowBusy, setShadowBusy] = useState(false);
  const [shadowError, setShadowError] = useState<string | null>(null);
  const shadowSummary = usePolling(
    () => api.shadowSummary(shadow ? { version_id: shadow.id } : {}),
    2000,
    [shadow?.id],
  );
  const shadowAction = async (start: boolean) => {
    setShadowBusy(true);
    setShadowError(null);
    try {
      if (start && candidate !== "") await api.shadowStart(candidate);
      else await api.shadowStop();
      versions.refresh();
      shadowSummary.refresh();
    } catch (e) {
      setShadowError(errorMessage(e));
    } finally {
      setShadowBusy(false);
    }
  };

  // ---- replay
  const [since, setSince] = useState(() => toLocalInput(new Date(Date.now() - 3600_000)));
  const [until, setUntil] = useState(() => toLocalInput(new Date()));
  const [preset, setPreset] = useState<number | 0>(1);
  const [replayClient, setReplayClient] = useState("");
  const [replay, setReplay] = useState<ReplayResult | null>(null);
  const [replayBusy, setReplayBusy] = useState(false);
  const [replayError, setReplayError] = useState<string | null>(null);

  const applyPreset = (h: number) => {
    setPreset(h);
    const now = new Date();
    setUntil(toLocalInput(new Date(now.getTime() + 60_000)));
    setSince(toLocalInput(new Date(now.getTime() - h * 3600_000)));
  };

  const runReplay = async () => {
    const s = localInputToIso(since);
    const u = localInputToIso(until);
    if (!s || !u || candidate === "") return;
    setReplayBusy(true);
    setReplayError(null);
    try {
      setReplay(await api.replay({ since: s, until: u, candidate_policy_version: candidate, client_id: replayClient || null }));
    } catch (e) {
      setReplayError(errorMessage(e));
    } finally {
      setReplayBusy(false);
    }
  };

  const vLabel = (id: number | null) => {
    if (id === null) return "none";
    const v = items.find((x) => x.id === id);
    return v ? `v${v.version_number}` : `#${id}`;
  };

  return (
    <>
      <PageHeader title="Policy Laboratory" subtitle="Preview the impact of candidate policies before activation." />
      <div className="mb-6">
        <Notice tone="info" icon={<Info className="mt-0.5 h-4 w-4 shrink-0" />}>
          <strong>Policy Time Machine</strong> simulates policy decisions against recorded traffic with <strong>zero network
          side effects</strong> — no DNS queries are sent and no client is affected. Candidate rules are{" "}
          <strong>never auto-activated</strong>; activation always requires an explicit confirmation on the Policies page.
        </Notice>
      </div>
      <ErrorBanner message={versions.error} />

      <Card className="mb-6" title="Candidate policy version" icon={<FlaskConical className="h-4 w-4 text-violet-400" />}>
        {versions.loading && !versions.data ? <Spinner /> : (
          <div className="flex flex-wrap items-center gap-3">
            <select className="input max-w-md" value={candidate} onChange={(e) => setCandidate(e.target.value ? Number(e.target.value) : "")}>
              <option value="">Select a version…</option>
              {items.map((v) => (
                <option key={v.id} value={v.id}>
                  v{v.version_number}{v.is_active ? " (active)" : ""}{v.is_shadow ? " (shadow)" : ""} — {v.description || `${v.rules.length} rules`}
                </option>
              ))}
            </select>
            <span className="text-xs text-slate-500">Baseline: active {active ? `v${active.version_number}` : "none"}</span>
          </div>
        )}
      </Card>

      <Card className="mb-6" title="Live Shadow Mode" icon={<Radio className="h-4 w-4 text-violet-400" />}
        actions={<>
          {shadow ? <Badge value={`SHADOW v${shadow.version_number}`} tone="SHADOW" /> : <span className="text-xs text-slate-500">inactive</span>}
          <PollControl paused={shadowSummary.paused} setPaused={shadowSummary.setPaused} error={shadowSummary.error} />
        </>}>
        <ErrorBanner message={shadowError} onClose={() => setShadowError(null)} />
        <p className="mb-4 text-sm text-slate-400">
          Evaluates every live query against the candidate in parallel with the active policy and records what <em>would</em> have
          changed. Enforcement stays on the active version.
        </p>
        <div className="mb-5 flex flex-wrap gap-2">
          <Button variant="primary" loading={shadowBusy} disabled={candidate === ""} onClick={() => void shadowAction(true)}>
            <Play className="h-4 w-4" /> {shadow ? "Switch shadow to candidate" : "Start shadow"}
          </Button>
          <Button variant="danger" disabled={!shadow || shadowBusy} onClick={() => void shadowAction(false)}>
            <Square className="h-4 w-4" /> Stop shadow
          </Button>
        </div>
        <ErrorBanner message={shadowSummary.error} />
        {shadowSummary.data ? (
          <>
            <div className="mb-3 text-xs text-slate-500">Observed shadow version: {vLabel(shadowSummary.data.shadow_policy_version_id)}</div>
            <ImpactView data={shadowSummary.data} />
          </>
        ) : shadowSummary.loading ? <Spinner /> : null}
      </Card>

      <Card title="Historical Replay" icon={<History className="h-4 w-4 text-sky-400" />}>
        <ErrorBanner message={replayError} onClose={() => setReplayError(null)} />
        <div className="mb-3">
          <Segmented value={preset} onChange={applyPreset} options={[{ value: 1, label: "Last 1h" }, { value: 6, label: "Last 6h" }, { value: 24, label: "Last 24h" }, { value: 168, label: "Last 7d" }]} />
        </div>
        <div className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="label">Since (local time)</label>
            <input type="datetime-local" className="input" value={since} onChange={(e) => { setSince(e.target.value); setPreset(0); }} />
          </div>
          <div>
            <label className="label">Until (local time)</label>
            <input type="datetime-local" className="input" value={until} onChange={(e) => { setUntil(e.target.value); setPreset(0); }} />
          </div>
          <div>
            <label className="label">Client (optional)</label>
            <select className="input" value={replayClient} onChange={(e) => setReplayClient(e.target.value)}>
              <option value="">All clients</option>
              {(clients.data?.items ?? []).map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
          </div>
          <div className="flex items-end">
            <Button variant="primary" className="w-full" loading={replayBusy} disabled={candidate === "" || !since || !until} onClick={() => void runReplay()}>
              <History className="h-4 w-4" /> Run replay
            </Button>
          </div>
        </div>
        {replay ? (
          <>
            <div className="mb-4 grid gap-3 sm:grid-cols-2">
              <div className="rounded-md border border-emerald-500/30 bg-emerald-500/5 p-3">
                <div className="text-[11px] uppercase tracking-wide text-slate-500">Baseline (recorded decision)</div>
                <div className="mt-1 font-mono text-lg text-emerald-300">{vLabel(replay.baseline_policy_version)}</div>
              </div>
              <div className="rounded-md border border-violet-500/30 bg-violet-500/5 p-3">
                <div className="text-[11px] uppercase tracking-wide text-slate-500">Candidate</div>
                <div className="mt-1 font-mono text-lg text-violet-300">{vLabel(replay.candidate_policy_version)}</div>
              </div>
            </div>
            <div className="mb-3 text-xs text-slate-500">Generated {fmtUtc(replay.generated_at)}</div>
            <ImpactView data={replay} />
          </>
        ) : (
          <Empty>Choose a window and run a replay to compare decisions.</Empty>
        )}
      </Card>
    </>
  );
}
