import { useState, type ReactNode } from "react";
import { Activity, AlertTriangle, Ban, Bell, Database, Gauge, GitBranch, Globe, HardDrive, Server, Timer, Users } from "lucide-react";
import { api, type HealthResponse, type LatencyStats, type Summary } from "../services/api";
import { usePolling } from "../hooks/usePolling";
import { Badge, Card, Empty, ErrorBanner, PageHeader, PollControl, ProgressBar, Segmented, Spinner } from "../components/ui";
import { fmtMs, fmtNum, fmtPct, fmtUtc } from "../lib/format";
import type { Navigate } from "../router";

const WINDOWS = [
  { value: 1, label: "1h" },
  { value: 24, label: "24h" },
  { value: 168, label: "7d" },
];

function HealthItem({ icon, label, status, detail }: { icon: ReactNode; label: string; status: string; detail?: string }) {
  return (
    <div className="flex items-center gap-3 rounded-md border border-slate-800 bg-slate-950/50 px-3 py-2">
      <div className="text-slate-400">{icon}</div>
      <div className="min-w-0 flex-1">
        <div className="text-xs text-slate-400">{label}</div>
        {detail && <div className="truncate font-mono text-xs text-slate-300" title={detail}>{detail}</div>}
      </div>
      <Badge value={status.toUpperCase()} tone={status === "ok" ? "OK" : "DEGRADED"} />
    </div>
  );
}

function HealthBanner({ health }: { health: HealthResponse }) {
  const ok = health.status === "ok";
  return (
    <div className={`mb-6 rounded-lg border p-4 ${ok ? "border-emerald-500/30 bg-emerald-500/5" : "border-amber-500/40 bg-amber-500/5"}`}>
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <span className={`h-2.5 w-2.5 rounded-full ${ok ? "bg-emerald-400" : "animate-pulse bg-amber-400"}`} />
        <span className="text-sm font-semibold text-slate-100">
          {ok ? "All systems operational" : "Service degraded"}
        </span>
        <span className="text-xs text-slate-500">
          {health.service} v{health.version} · {health.environment}
        </span>
      </div>
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
        <HealthItem icon={<Server className="h-4 w-4" />} label="Resolver" status={health.status} detail="DoH pipeline" />
        <HealthItem
          icon={<Globe className="h-4 w-4" />}
          label="Upstream DoH"
          status={health.upstream.status}
          detail={health.upstream.error ?? (health.upstream.latency_ms !== null ? fmtMs(health.upstream.latency_ms) : undefined)}
        />
        <HealthItem icon={<Database className="h-4 w-4" />} label="SQLite DB" status={health.database.status} />
        <HealthItem
          icon={<HardDrive className="h-4 w-4" />}
          label="Cache"
          status={health.cache.status}
          detail={`${fmtNum(health.cache.entries)}/${fmtNum(health.cache.max_entries)} · ${fmtPct(health.cache.hit_ratio)} hit`}
        />
      </div>
    </div>
  );
}

function Kpi({ icon, label, value, sub, tone = "text-slate-50" }: { icon: ReactNode; label: string; value: string; sub?: ReactNode; tone?: string }) {
  return (
    <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-4">
      <div className="flex items-center gap-2 text-xs font-medium uppercase tracking-wide text-slate-400">
        {icon}
        {label}
      </div>
      <div className={`mt-2 text-2xl font-semibold tabular-nums ${tone}`}>{value}</div>
      {sub && <div className="mt-1 text-xs text-slate-500">{sub}</div>}
    </div>
  );
}

function LatencyRow({ label, stats }: { label: string; stats: LatencyStats }) {
  return (
    <tr className="border-t border-slate-800">
      <td className="td font-medium text-slate-300">{label}</td>
      <td className="td text-right font-mono tabular-nums">{fmtMs(stats.avg)}</td>
      <td className="td text-right font-mono tabular-nums">{fmtMs(stats.median)}</td>
      <td className="td text-right font-mono tabular-nums">{fmtMs(stats.p95)}</td>
    </tr>
  );
}

export default function OverviewPage({ navigate }: { navigate: Navigate }) {
  const [hours, setHours] = useState(24);
  const health = usePolling(() => api.health(), 5000);
  const summary = usePolling<Summary>(() => api.summary(hours), 2000, [hours]);
  const s = summary.data;

  return (
    <>
      <PageHeader
        title="Overview"
        subtitle="Real-time posture of the SINKMESH DoH resolver."
        actions={
          <>
            <Segmented value={hours} options={WINDOWS} onChange={setHours} />
            <PollControl paused={summary.paused} setPaused={summary.setPaused} onRefresh={summary.refresh} error={summary.error} />
          </>
        }
      />
      <ErrorBanner message={health.error} />
      {health.data && <HealthBanner health={health.data} />}
      <ErrorBanner message={summary.error} />
      {!s ? (
        summary.loading && <Spinner />
      ) : (
        <>
          <div className="mb-6 grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <Kpi icon={<Activity className="h-3.5 w-3.5" />} label="Total queries" value={fmtNum(s.total_queries)}
              sub={`${fmtNum(s.allowed_count)} allowed · ${fmtNum(s.error_count)} errors · ${fmtNum(s.rate_limited_count)} rate-limited`} />
            <Kpi icon={<Ban className="h-3.5 w-3.5" />} label="Blocked" value={fmtNum(s.blocked_count)} tone="text-rose-300"
              sub={<span><span className="text-rose-300">{fmtPct(s.blocked_ratio)}</span> of queries</span>} />
            <Kpi icon={<Gauge className="h-3.5 w-3.5" />} label="Cache hit ratio" value={fmtPct(s.cache.event_cache_hit_ratio)} tone="text-sky-300"
              sub={`${fmtNum(s.cache.entries)}/${fmtNum(s.cache.max_entries)} entries · live ${fmtPct(s.cache.hit_ratio)}`} />
            <Kpi icon={<Users className="h-3.5 w-3.5" />} label="Active clients" value={fmtNum(s.active_clients_count)}
              sub={`${fmtNum(s.total_clients_count)} enrolled total`} />
            <Kpi icon={<Bell className="h-3.5 w-3.5" />} label="Open alerts" value={fmtNum(s.open_alerts_count)}
              tone={s.open_alerts_count > 0 ? "text-amber-300" : "text-slate-50"}
              sub={<button className="text-emerald-400 hover:underline" onClick={() => navigate("/alerts")}>Review alerts →</button>} />
            <Kpi icon={<GitBranch className="h-3.5 w-3.5" />} label="Active policy" value={s.active_policy_version ? `v${s.active_policy_version.version_number}` : "none"}
              tone="text-emerald-300" sub={s.active_policy_version ? `id ${s.active_policy_version.id}` : "No active version"} />
            <Kpi icon={<GitBranch className="h-3.5 w-3.5" />} label="Shadow policy" value={s.shadow_policy_version ? `v${s.shadow_policy_version.version_number}` : "off"}
              tone={s.shadow_policy_version ? "text-violet-300" : "text-slate-500"}
              sub={<button className="text-emerald-400 hover:underline" onClick={() => navigate("/lab")}>Policy Laboratory →</button>} />
            <Kpi icon={<Timer className="h-3.5 w-3.5" />} label="p95 latency" value={fmtMs(s.latency_ms.overall.p95)}
              sub={`median ${fmtMs(s.latency_ms.overall.median)}`} />
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            <Card title="Latency breakdown" icon={<Timer className="h-4 w-4 text-slate-400" />}>
              <div className="overflow-x-auto">
                <table className="w-full">
                  <thead>
                    <tr>
                      <th className="th">Path</th>
                      <th className="th text-right">Avg</th>
                      <th className="th text-right">Median</th>
                      <th className="th text-right">p95</th>
                    </tr>
                  </thead>
                  <tbody>
                    <LatencyRow label="Overall" stats={s.latency_ms.overall} />
                    <LatencyRow label="Cached" stats={s.latency_ms.cached} />
                    <LatencyRow label="Upstream" stats={s.latency_ms.upstream} />
                    <LatencyRow label="Blocked" stats={s.latency_ms.blocked} />
                  </tbody>
                </table>
              </div>
            </Card>

            <Card title="Top blocked domains" icon={<Ban className="h-4 w-4 text-rose-400" />}>
              {s.top_blocked_domains.length === 0 ? (
                <Empty>No blocked domains in this window.</Empty>
              ) : (
                <ul className="space-y-2">
                  {s.top_blocked_domains.map((d) => (
                    <li key={d.domain}>
                      <div className="mb-1 flex justify-between gap-2 text-xs">
                        <span className="truncate font-mono text-slate-200" title={d.domain}>{d.domain}</span>
                        <span className="tabular-nums text-slate-400">{fmtNum(d.count)}</span>
                      </div>
                      <ProgressBar value={d.count / s.top_blocked_domains[0].count} tone="rose" />
                    </li>
                  ))}
                </ul>
              )}
            </Card>

            <Card title="Recent alerts" icon={<AlertTriangle className="h-4 w-4 text-amber-400" />} className="lg:col-span-2"
              actions={<button className="text-xs text-emerald-400 hover:underline" onClick={() => navigate("/alerts")}>View all</button>}>
              {s.recent_alerts.length === 0 ? (
                <Empty>No anomaly alerts recorded.</Empty>
              ) : (
                <div className="divide-y divide-slate-800">
                  {s.recent_alerts.map((a) => (
                    <div key={a.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
                      <Badge value={a.severity} />
                      <span className="font-medium text-slate-200">{a.client_name ?? a.client_id}</span>
                      <span className="font-mono text-xs text-slate-400">score {a.score.toFixed(0)}</span>
                      <Badge value={a.status} tone={a.status} />
                      <span className="ml-auto text-xs text-slate-500">{fmtUtc(a.created_at)}</span>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          </div>
        </>
      )}
    </>
  );
}
