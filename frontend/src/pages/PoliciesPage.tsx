import { useState } from "react";
import { CheckCircle2, ChevronDown, ChevronRight, Copy, FilePlus2, Plus, ShieldPlus, Trash2 } from "lucide-react";
import { api, errorMessage, type Client, type PolicyRuleInput, type PolicyVersion } from "../services/api";
import { usePolling } from "../hooks/usePolling";
import { Badge, Button, Card, ConfirmModal, Empty, ErrorBanner, Modal, Notice, PageHeader, PollControl, Spinner } from "../components/ui";
import { ExceptionForm } from "../components/ExceptionForm";
import { fmtUtc, localInputToIso, parseDate, toLocalInput } from "../lib/format";

interface DraftRule {
  key: number;
  domain: string;
  match_type: string;
  action: string;
  category: string;
  client_id: string;
  priority: number;
  expires_local: string;
  reason: string;
  enabled: boolean;
}

let ruleKey = 0;
const blankRule = (): DraftRule => ({
  key: ++ruleKey, domain: "", match_type: "suffix", action: "block", category: "custom",
  client_id: "", priority: 0, expires_local: "", reason: "", enabled: true,
});

function RulesTable({ version, clientName }: { version: PolicyVersion; clientName: (id: string | null) => string }) {
  if (version.rules.length === 0) return <Empty>This version has no rules (allow-all baseline).</Empty>;
  return (
    <div className="overflow-x-auto">
      <table className="w-full min-w-[860px]">
        <thead>
          <tr>
            <th className="th">Domain</th><th className="th">Match</th><th className="th">Action</th><th className="th">Category</th>
            <th className="th">Scope</th><th className="th text-right">Priority</th><th className="th">Expires</th><th className="th">Reason</th>
          </tr>
        </thead>
        <tbody>
          {version.rules.map((r) => (
            <tr key={r.id} className={`border-t border-slate-800 ${r.enabled ? "" : "opacity-50"}`}>
              <td className="td font-mono text-xs text-slate-100">{r.domain}</td>
              <td className="td text-xs text-slate-400">{r.match_type}</td>
              <td className="td"><Badge value={r.action.toUpperCase()} /></td>
              <td className="td text-xs text-slate-400">{r.category}</td>
              <td className="td text-xs text-slate-300">{clientName(r.client_id)}</td>
              <td className="td text-right font-mono text-xs">{r.priority}</td>
              <td className="td text-xs text-slate-400">{r.expires_at ? fmtUtc(r.expires_at) : "—"}</td>
              <td className="td max-w-[16rem] truncate text-xs text-slate-400" title={r.reason ?? ""}>{r.reason ?? "—"}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function DraftEditor({ open, onClose, active, clients, onCreated }: {
  open: boolean;
  onClose: () => void;
  active: PolicyVersion | undefined;
  clients: Client[];
  onCreated: () => void;
}) {
  const [description, setDescription] = useState("");
  const [rules, setRules] = useState<DraftRule[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [note, setNote] = useState<string | null>(null);

  const cloneActive = () => {
    if (!active) return;
    const now = Date.now();
    let dropped = 0;
    const cloned: DraftRule[] = [];
    for (const r of active.rules) {
      const exp = parseDate(r.expires_at);
      if (exp && exp.getTime() <= now) { dropped++; continue; }
      cloned.push({
        key: ++ruleKey, domain: r.domain.replace(/\.$/, ""), match_type: r.match_type, action: r.action, category: r.category,
        client_id: r.client_id ?? "", priority: r.priority, expires_local: exp ? toLocalInput(exp) : "",
        reason: r.reason ?? "", enabled: r.enabled,
      });
    }
    setRules(cloned);
    setDescription(`Draft based on v${active.version_number}`);
    setNote(`Cloned ${cloned.length} rule(s) from active v${active.version_number}${dropped ? `; skipped ${dropped} expired rule(s)` : ""}.`);
  };

  const update = (key: number, patch: Partial<DraftRule>) => setRules((rs) => rs.map((r) => (r.key === key ? { ...r, ...patch } : r)));

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const payload: PolicyRuleInput[] = rules.map((r) => ({
        domain: r.domain.trim(), match_type: r.match_type, action: r.action, category: r.category.trim() || "custom",
        client_id: r.client_id || null, priority: Number(r.priority) || 0,
        expires_at: localInputToIso(r.expires_local), reason: r.reason.trim() || null, enabled: r.enabled,
      }));
      await api.createPolicyVersion({ description: description.trim(), rules: payload });
      onCreated();
      setRules([]); setDescription(""); setNote(null);
      onClose();
    } catch (e) {
      setError(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} wide title="Create draft policy version" onClose={onClose}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={submit} disabled={rules.some((r) => !r.domain.trim())}>Create draft (inactive)</Button></>}>
      <ErrorBanner message={error} onClose={() => setError(null)} />
      <div className="mb-4 flex flex-wrap items-end gap-3">
        <div className="min-w-[16rem] flex-1">
          <label className="label">Description</label>
          <input className="input" value={description} onChange={(e) => setDescription(e.target.value)} placeholder="What changes in this version?" />
        </div>
        <Button onClick={cloneActive} disabled={!active}><Copy className="h-4 w-4" /> Clone active rules</Button>
        <Button onClick={() => { setRules([]); setNote("Starting from an empty rule set."); }}><FilePlus2 className="h-4 w-4" /> Start fresh</Button>
      </div>
      {note && <div className="mb-3"><Notice>{note}</Notice></div>}
      <div className="overflow-x-auto">
        <table className="w-full min-w-[1100px]">
          <thead>
            <tr>
              <th className="th">On</th><th className="th">Domain</th><th className="th">Match</th><th className="th">Action</th><th className="th">Category</th>
              <th className="th">Client scope</th><th className="th">Priority</th><th className="th">Expires (local)</th><th className="th">Reason</th><th className="th" />
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.key} className="border-t border-slate-800">
                <td className="td"><input type="checkbox" checked={r.enabled} onChange={(e) => update(r.key, { enabled: e.target.checked })} className="accent-emerald-500" /></td>
                <td className="td"><input className="input py-1 font-mono text-xs" value={r.domain} onChange={(e) => update(r.key, { domain: e.target.value })} placeholder="ads.example.com" /></td>
                <td className="td">
                  <select className="input py-1 text-xs" value={r.match_type} onChange={(e) => update(r.key, { match_type: e.target.value })}>
                    <option value="suffix">suffix</option><option value="exact">exact</option>
                  </select>
                </td>
                <td className="td">
                  <select className="input py-1 text-xs" value={r.action} onChange={(e) => update(r.key, { action: e.target.value })}>
                    <option value="block">block</option><option value="allow">allow</option>
                  </select>
                </td>
                <td className="td"><input className="input w-28 py-1 text-xs" value={r.category} onChange={(e) => update(r.key, { category: e.target.value })} /></td>
                <td className="td">
                  <select className="input py-1 text-xs" value={r.client_id} onChange={(e) => update(r.key, { client_id: e.target.value })}>
                    <option value="">All clients</option>
                    {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                  </select>
                </td>
                <td className="td"><input type="number" className="input w-20 py-1 text-xs" value={r.priority} onChange={(e) => update(r.key, { priority: Number(e.target.value) })} /></td>
                <td className="td"><input type="datetime-local" className="input py-1 text-xs" value={r.expires_local} onChange={(e) => update(r.key, { expires_local: e.target.value })} /></td>
                <td className="td"><input className="input py-1 text-xs" value={r.reason} onChange={(e) => update(r.key, { reason: e.target.value })} placeholder="optional" /></td>
                <td className="td"><Button size="sm" variant="ghost" onClick={() => setRules((rs) => rs.filter((x) => x.key !== r.key))} title="Remove rule"><Trash2 className="h-3.5 w-3.5 text-rose-400" /></Button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {rules.length === 0 && <Empty>No rules. An empty version allows everything.</Empty>}
      <Button className="mt-3" onClick={() => setRules((rs) => [...rs, blankRule()])}><Plus className="h-4 w-4" /> Add rule</Button>
      <p className="mt-3 text-xs text-slate-500">Drafts are immutable once created and are never activated automatically. Validate them in the Policy Laboratory first.</p>
    </Modal>
  );
}

export default function PoliciesPage() {
  const versions = usePolling(() => api.policyVersions(), 2000);
  const clients = usePolling(() => api.clients(), 5000);
  const [expanded, setExpanded] = useState<Set<number>>(new Set());
  const [draftOpen, setDraftOpen] = useState(false);
  const [activateTarget, setActivateTarget] = useState<PolicyVersion | null>(null);

  const items = versions.data?.items ?? [];
  const clientList = clients.data?.items ?? [];
  const active = items.find((v) => v.is_active);
  const clientName = (id: string | null) => (id ? clientList.find((c) => c.id === id)?.name ?? id : "All clients");
  const isOpen = (v: PolicyVersion) => expanded.has(v.id) || (expanded.size === 0 && v.is_active);
  const toggle = (id: number) => setExpanded((s) => {
    const n = new Set(s.size === 0 && active ? [active.id] : s);
    if (n.has(id)) n.delete(id); else n.add(id);
    return n;
  });

  return (
    <>
      <PageHeader title="Policies" subtitle="Immutable, versioned policy rule sets with explicit activation."
        actions={<>
          <PollControl paused={versions.paused} setPaused={versions.setPaused} onRefresh={versions.refresh} error={versions.error} />
          <Button variant="primary" onClick={() => setDraftOpen(true)}><Plus className="h-4 w-4" /> Create draft version</Button>
        </>} />
      <ErrorBanner message={versions.error} />

      <div className="grid gap-6 xl:grid-cols-[1fr_22rem]">
        <div className="space-y-3">
          {versions.loading && !versions.data ? <Spinner /> : items.length === 0 ? <Card><Empty>No policy versions yet.</Empty></Card> : items.map((v) => (
            <section key={v.id} className={`rounded-lg border bg-slate-900/60 ${v.is_active ? "border-emerald-500/40" : v.is_shadow ? "border-violet-500/40" : "border-slate-800"}`}>
              <header className="flex flex-wrap items-center gap-3 px-4 py-3">
                <button onClick={() => toggle(v.id)} className="flex min-w-0 flex-1 items-center gap-2 text-left">
                  {isOpen(v) ? <ChevronDown className="h-4 w-4 text-slate-500" /> : <ChevronRight className="h-4 w-4 text-slate-500" />}
                  <span className="font-mono text-sm font-semibold text-slate-100">v{v.version_number}</span>
                  {v.is_active && <Badge value="ACTIVE" />}
                  {v.is_shadow && <Badge value="SHADOW" />}
                  <span className="truncate text-sm text-slate-400">{v.description || "—"}</span>
                </button>
                <span className="text-xs text-slate-500">{v.rules.length} rules · {v.created_by} · {fmtUtc(v.created_at)}</span>
                {!v.is_active && (
                  <Button size="sm" variant="warning" onClick={() => setActivateTarget(v)}><CheckCircle2 className="h-3.5 w-3.5" /> Activate</Button>
                )}
              </header>
              {isOpen(v) && <div className="border-t border-slate-800 p-4"><RulesTable version={v} clientName={clientName} /></div>}
            </section>
          ))}
        </div>

        <Card title="Add temporary client exception" icon={<ShieldPlus className="h-4 w-4 text-emerald-400" />} className="h-fit">
          <ExceptionForm compact clients={clientList} onCreated={versions.refresh} />
        </Card>
      </div>

      <DraftEditor open={draftOpen} onClose={() => setDraftOpen(false)} active={active} clients={clientList} onCreated={versions.refresh} />

      <ConfirmModal open={activateTarget !== null} title={`Activate policy v${activateTarget?.version_number ?? ""}?`}
        confirmLabel="Activate now" variant="warning" onClose={() => setActivateTarget(null)}
        onConfirm={async () => {
          if (!activateTarget) return;
          try { await api.activatePolicyVersion(activateTarget.id); } catch (e) { throw new Error(errorMessage(e)); }
          versions.refresh();
        }}>
        <p className="mb-2">
          Version <strong className="text-slate-100">v{activateTarget?.version_number}</strong> ({activateTarget?.rules.length} rules) will
          immediately replace {active ? <>active <strong className="text-slate-100">v{active.version_number}</strong></> : "the current policy"} for
          every enrolled device.
        </p>
        <p className="text-slate-400">Tip: run a Historical Replay or Shadow Mode in the Policy Laboratory first to preview the impact.</p>
      </ConfirmModal>
    </>
  );
}
