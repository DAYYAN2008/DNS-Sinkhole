import { useCallback, useEffect, useRef, useState } from "react";
import { ChevronDown, Filter, ShieldPlus } from "lucide-react";
import { api, errorMessage, type Client, type EventsQuery, type PolicyRule, type PolicyVersion, type QueryEvent } from "../services/api";
import { Badge, Button, Card, Drawer, Empty, ErrorBanner, KV, Modal, PageHeader, PollControl, Spinner } from "../components/ui";
import { ExceptionForm } from "../components/ExceptionForm";
import { fmtMs, fmtTime, fmtUtc } from "../lib/format";

const POLL_MS = 1500;
const PAGE = 100;
const MAX_ROWS = 2000;
const ACTIONS = ["ALLOW", "BLOCK", "ERROR", "RATE_LIMITED"];
const RCODES = ["NOERROR", "NXDOMAIN", "SERVFAIL", "REFUSED", "FORMERR"];

interface Filters {
  client_id: string;
  qname: string;
  action: string;
  rcode: string;
}

function normalizeLabels(domain: string): string[] {
  return domain.trim().toLowerCase().replace(/\.+$/, "").split(".").filter(Boolean);
}

function domainMatches(qLabels: string[], rLabels: string[], matchType: string): boolean {
  if (rLabels.length === 0) return false;
  if (matchType === "exact") {
    return qLabels.length === rLabels.length && qLabels.every((l, i) => l === rLabels[i]);
  }
  if (matchType === "suffix") {
    if (qLabels.length < rLabels.length) return false;
    const offset = qLabels.length - rLabels.length;
    return rLabels.every((l, i) => qLabels[offset + i] === l);
  }
  return false;
}

function evaluateActivePolicy(
  activePolicy: PolicyVersion | null,
  qname: string,
  clientId: string | null,
  profile: string,
): "ALLOW" | "BLOCK" | null {
  if (!activePolicy) return null;
  const qLabels = normalizeLabels(qname);
  const now = Date.now();
  let best: PolicyRule | null = null;
  let bestKey: [number, number, number, number, number] | null = null;

  for (const rule of activePolicy.rules) {
    if (!rule.enabled) continue;
    if (rule.expires_at && new Date(rule.expires_at).getTime() <= now) continue;
    if (rule.client_id !== null && rule.client_id !== clientId) continue;
    const action = rule.action.toLowerCase();
    if (profile === "observe" && action === "block" && rule.client_id === null && rule.category !== "custom") continue;
    if (profile !== "strict" && profile !== "quarantined" && profile !== "observe" && rule.category === "strict") continue;
    if (profile === "observe" && rule.category === "strict") continue;

    const rLabels = normalizeLabels(rule.domain);
    if (!domainMatches(qLabels, rLabels, rule.match_type)) continue;

    const key: [number, number, number, number, number] = [
      rLabels.length,
      rule.match_type === "exact" ? 1 : 0,
      rule.client_id !== null ? 1 : 0,
      rule.priority,
      action === "block" ? 1 : 0,
    ];
    if (
      bestKey === null ||
      key.some((v, idx) => {
        for (let j = 0; j < idx; j++) if (key[j] !== bestKey![j]) return false;
        return v > bestKey![idx];
      })
    ) {
      best = rule;
      bestKey = key;
    }
  }

  if (best) return best.action.toLowerCase() === "block" ? "BLOCK" : "ALLOW";
  if (profile === "quarantined") return "BLOCK";
  return "ALLOW";
}

export default function LiveTrafficPage() {
  const [clients, setClients] = useState<Client[]>([]);
  const [activePolicy, setActivePolicy] = useState<PolicyVersion | null>(null);
  const [filters, setFilters] = useState<Filters>({ client_id: "", qname: "", action: "", rcode: "" });
  const [qnameInput, setQnameInput] = useState("");
  const [events, setEvents] = useState<QueryEvent[]>([]);
  const [olderCursor, setOlderCursor] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [paused, setPaused] = useState(false);
  const [selected, setSelected] = useState<QueryEvent | null>(null);
  const [exceptionFor, setExceptionFor] = useState<QueryEvent | null>(null);
  const [newIds, setNewIds] = useState<Set<number>>(new Set());

  const latestIdRef = useRef<number | null>(null);
  const genRef = useRef(0);

  useEffect(() => {
    const loadMeta = () => {
      api.clients().then((r) => setClients(r.items)).catch(() => undefined);
      api
        .policyVersions()
        .then((r) => setActivePolicy(r.items.find((v) => v.is_active) ?? null))
        .catch(() => undefined);
    };
    loadMeta();
    const id = window.setInterval(loadMeta, 5000);
    return () => window.clearInterval(id);
  }, []);

  // Debounce domain search.
  useEffect(() => {
    const t = window.setTimeout(() => setFilters((f) => (f.qname === qnameInput ? f : { ...f, qname: qnameInput })), 350);
    return () => window.clearTimeout(t);
  }, [qnameInput]);

  const baseQuery = useCallback(
    (): EventsQuery => ({
      client_id: filters.client_id || undefined,
      qname: filters.qname.trim() || undefined,
      action: filters.action || undefined,
      rcode: filters.rcode || undefined,
    }),
    [filters],
  );

  // Initial load whenever filters change.
  useEffect(() => {
    const gen = ++genRef.current;
    setLoading(true);
    setEvents([]);
    setOlderCursor(null);
    latestIdRef.current = null;
    api
      .events({ ...baseQuery(), limit: PAGE })
      .then((page) => {
        if (gen !== genRef.current) return;
        setEvents(page.items);
        latestIdRef.current = page.latest_id;
        setOlderCursor(page.has_more ? page.next_cursor : null);
        setError(null);
      })
      .catch((e) => gen === genRef.current && setError(errorMessage(e)))
      .finally(() => gen === genRef.current && setLoading(false));
  }, [baseQuery]);

  // Incremental cursor polling via after_id.
  useEffect(() => {
    if (paused) return;
    let cancelled = false;
    let timer: number | undefined;
    const tick = async () => {
      const gen = genRef.current;
      try {
        const after = latestIdRef.current;
        const page = await api.events({ ...baseQuery(), limit: after === null ? PAGE : 500, after_id: after ?? undefined });
        if (cancelled || gen !== genRef.current) return;
        if (page.items.length > 0) {
          const ids = new Set(page.items.map((e) => e.id));
          setEvents((prev) => {
            const merged = [...page.items, ...prev.filter((e) => !ids.has(e.id))];
            return merged.slice(0, MAX_ROWS);
          });
          setNewIds(ids);
          if (after === null) setOlderCursor(page.has_more ? page.next_cursor : null);
        }
        if (page.latest_id !== null) latestIdRef.current = page.latest_id;
        setError(null);
      } catch (e) {
        if (!cancelled) setError(errorMessage(e));
      } finally {
        if (!cancelled) timer = window.setTimeout(tick, POLL_MS);
      }
    };
    timer = window.setTimeout(tick, POLL_MS);
    return () => {
      cancelled = true;
      if (timer !== undefined) window.clearTimeout(timer);
    };
  }, [paused, baseQuery]);

  const loadOlder = async () => {
    if (olderCursor === null) return;
    const gen = genRef.current;
    setLoadingOlder(true);
    try {
      const page = await api.events({ ...baseQuery(), limit: PAGE, before_id: olderCursor });
      if (gen !== genRef.current) return;
      setEvents((prev) => {
        const ids = new Set(prev.map((e) => e.id));
        return [...prev, ...page.items.filter((e) => !ids.has(e.id))];
      });
      setOlderCursor(page.has_more ? page.next_cursor : null);
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setLoadingOlder(false);
    }
  };

  const set = (k: keyof Filters) => (v: string) => setFilters((f) => ({ ...f, [k]: v }));
  const clientProfileById = new Map(clients.map((c) => [c.id, c.profile]));

  return (
    <>
      <PageHeader
        title="Live Traffic"
        subtitle="Cursor-polled DNS query stream across all enrolled devices."
        actions={<PollControl paused={paused} setPaused={setPaused} error={error} />}
      />
      <ErrorBanner message={error} />

      <Card className="mb-4" title="Filters" icon={<Filter className="h-4 w-4 text-slate-400" />}>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <label className="label">Client</label>
            <select className="input" value={filters.client_id} onChange={(e) => set("client_id")(e.target.value)}>
              <option value="">All clients</option>
              {clients.map((c) => (
                <option key={c.id} value={c.id}>{c.name}{c.status !== "active" ? ` (${c.status})` : ""}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="label">Domain contains</label>
            <input className="input font-mono" placeholder="e.g. tracker" value={qnameInput} onChange={(e) => setQnameInput(e.target.value)} />
          </div>
          <div>
            <label className="label">Action</label>
            <select className="input" value={filters.action} onChange={(e) => set("action")(e.target.value)}>
              <option value="">Any action</option>
              {ACTIONS.map((a) => <option key={a} value={a}>{a}</option>)}
            </select>
          </div>
          <div>
            <label className="label">Response code</label>
            <select className="input" value={filters.rcode} onChange={(e) => set("rcode")(e.target.value)}>
              <option value="">Any rcode</option>
              {RCODES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </div>
        </div>
      </Card>

      <Card title={`Events (${events.length}${events.length >= MAX_ROWS ? "+" : ""})`}>
        {loading ? (
          <Spinner />
        ) : events.length === 0 ? (
          <Empty>No events match the current filters yet.</Empty>
        ) : (
          <div className="-m-4 overflow-x-auto">
            <table className="w-full min-w-[820px]">
              <thead className="bg-slate-900">
                <tr>
                  <th className="th">Time</th>
                  <th className="th">Client</th>
                  <th className="th">QNAME</th>
                  <th className="th">Type</th>
                  <th className="th">Decision (Logged)</th>
                  <th className="th">Current Policy</th>
                  <th className="th">RCODE</th>
                  <th className="th">Reason</th>
                  <th className="th text-right">Latency</th>
                </tr>
              </thead>
              <tbody>
                {events.map((ev) => {
                  const currentDecision = evaluateActivePolicy(
                    activePolicy,
                    ev.qname,
                    ev.client_id,
                    ev.client_id ? (clientProfileById.get(ev.client_id) ?? "balanced") : "balanced",
                  );
                  return (
                  <tr
                    key={ev.id}
                    onClick={() => setSelected(ev)}
                    className={`cursor-pointer border-t border-slate-800 transition hover:bg-slate-800/50 ${newIds.has(ev.id) ? "bg-emerald-500/5" : ""}`}
                  >
                    <td className="td whitespace-nowrap font-mono text-xs text-slate-400">{fmtTime(ev.received_at)}</td>
                    <td className="td max-w-[10rem] truncate text-slate-300">{ev.client_name ?? "—"}</td>
                    <td className="td max-w-[18rem] truncate font-mono text-xs text-slate-100" title={ev.qname}>{ev.qname}</td>
                    <td className="td font-mono text-xs text-slate-400">{ev.qtype}</td>
                    <td className="td"><Badge value={ev.decision} /></td>
                    <td className="td">{currentDecision ? <Badge value={currentDecision} /> : <span className="text-xs text-slate-500">—</span>}</td>
                    <td className="td font-mono text-xs text-slate-400">{ev.rcode}</td>
                    <td className="td font-mono text-xs text-slate-500">{ev.reason_code}</td>
                    <td className="td whitespace-nowrap text-right font-mono text-xs tabular-nums text-slate-400">
                      {fmtMs(ev.total_latency_ms)}
                      {ev.cache_hit && <span className="ml-1 text-sky-400">●</span>}
                    </td>
                  </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {olderCursor !== null && !loading && (
          <div className="mt-6 flex justify-center">
            <Button onClick={loadOlder} loading={loadingOlder}>
              <ChevronDown className="h-4 w-4" /> Load older
            </Button>
          </div>
        )}
      </Card>

      <Drawer open={selected !== null} title="Event detail" onClose={() => setSelected(null)}>
        {selected && (
          <>
            <div className="mb-4 flex items-center gap-2">
              <Badge value={selected.decision} />
              <span className="break-all font-mono text-sm text-slate-100">{selected.qname}</span>
            </div>
            <dl>
              <KV k="id" v={selected.id} />
              <KV k="received_at" v={fmtUtc(selected.received_at)} />
              <KV k="client" v={selected.client_name ? `${selected.client_name} (${selected.client_id})` : selected.client_id} />
              <KV k="qname" v={selected.qname} />
              <KV k="qtype" v={selected.qtype} />
              <KV k="qclass" v={selected.qclass} />
              <KV k="rcode" v={selected.rcode} />
              <KV k="decision" v={<Badge value={selected.decision} />} />
              <KV k="reason_code" v={selected.reason_code} />
              <KV k="matched_rule_id" v={selected.matched_rule_id ?? "—"} />
              <KV k="policy_version_id" v={selected.policy_version_id ?? "—"} />
              <KV k="shadow_decision" v={selected.shadow_decision ? <Badge value={selected.shadow_decision} /> : "—"} />
              <KV k="shadow_policy_version_id" v={selected.shadow_policy_version_id ?? "—"} />
              <KV k="cache_hit" v={selected.cache_hit ? "true" : "false"} />
              <KV k="upstream_latency_ms" v={fmtMs(selected.upstream_latency_ms)} />
              <KV k="total_latency_ms" v={fmtMs(selected.total_latency_ms)} />
            </dl>
            <Button
              variant="primary"
              className="mt-5 w-full"
              disabled={!selected.client_id}
              onClick={() => {
                setExceptionFor(selected);
                setSelected(null);
              }}
            >
              <ShieldPlus className="h-4 w-4" /> Create temporary exception
            </Button>
          </>
        )}
      </Drawer>

      <Modal open={exceptionFor !== null} title="Temporary client exception" onClose={() => setExceptionFor(null)}>
        {exceptionFor && (
          <ExceptionForm
            compact
            clients={clients}
            initialClientId={exceptionFor.client_id ?? ""}
            initialDomain={exceptionFor.qname.replace(/\.$/, "")}
          />
        )}
      </Modal>
    </>
  );
}
