import { useState, type FormEvent } from "react";
import { AlertTriangle, Plus, Trash2 } from "lucide-react";
import { api, errorMessage, PROFILES, type Client, type EnrolledClient, type Profile } from "../services/api";
import { usePolling } from "../hooks/usePolling";
import { Badge, Button, Card, ConfirmModal, CopyButton, Empty, ErrorBanner, Modal, Notice, PageHeader, PollControl, Spinner } from "../components/ui";
import { fmtNum, fmtRelative, fmtUtc } from "../lib/format";

function UrlField({ label, value, hint }: { label: string; value: string; hint?: string }) {
  return (
    <div>
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="label mb-0">{label}</span>
        <CopyButton value={value} />
      </div>
      <code className="block break-all rounded-md border border-emerald-500/30 bg-slate-950 px-3 py-2 font-mono text-xs text-emerald-200">{value}</code>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </div>
  );
}

function EnrollModal({ open, onClose, onEnrolled }: { open: boolean; onClose: () => void; onEnrolled: () => void }) {
  const [name, setName] = useState("");
  const [profile, setProfile] = useState<Profile>("balanced");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<EnrolledClient | null>(null);

  const close = () => {
    setResult(null); // drop the one-time token from memory
    setName("");
    setProfile("balanced");
    setError(null);
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await api.createClient({ name: name.trim(), profile }));
      onEnrolled();
    } catch (err) {
      setError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal open={open} title={result ? "Device enrolled — one-time credentials" : "Enroll device"} onClose={close}
      footer={result ? <Button variant="primary" onClick={close}>I have saved the URL</Button> : undefined}>
      {result ? (
        <div className="space-y-4">
          <Notice tone="warn" icon={<AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />}>
            <strong>This token is shown only once.</strong> Copy it now into the device's secure DNS settings.
            Do not share it or capture it in screenshots — anyone holding this URL can resolve DNS as this device.
          </Notice>
          <div className="text-sm text-slate-300">
            <span className="font-semibold text-slate-100">{result.name}</span> · profile <Badge value={result.profile} />
          </div>
          <UrlField label="DoH URL (POST · default for Chrome/Chromium)" value={result.doh_url}
            hint="Chrome → Settings → Privacy and security → Use secure DNS → Custom provider." />
          <UrlField label="DoH URL template (GET · optional)" value={result.doh_url_get}
            hint="RFC 8484 URI template for clients that require the {?dns} GET form." />
        </div>
      ) : (
        <form onSubmit={submit} className="space-y-4">
          <ErrorBanner message={error} />
          <div>
            <label className="label">Device name</label>
            <input className="input" autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Alice's laptop" maxLength={255} required />
          </div>
          <div>
            <label className="label">Profile</label>
            <select className="input" value={profile} onChange={(e) => setProfile(e.target.value as Profile)}>
              {PROFILES.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </div>
          <div className="flex justify-end gap-2">
            <Button onClick={close}>Cancel</Button>
            <Button type="submit" variant="primary" loading={busy} disabled={!name.trim()}>Enroll</Button>
          </div>
        </form>
      )}
    </Modal>
  );
}

export default function DevicesPage() {
  const clients = usePolling(() => api.clients(), 2000);
  const [enrollOpen, setEnrollOpen] = useState(false);
  const [revokeTarget, setRevokeTarget] = useState<Client | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<string | null>(null);

  const changeProfile = async (c: Client, profile: Profile) => {
    setSavingId(c.id);
    setActionError(null);
    try {
      await api.updateClient(c.id, { profile });
      clients.refresh();
    } catch (e) {
      setActionError(errorMessage(e));
    } finally {
      setSavingId(null);
    }
  };

  const items = clients.data?.items ?? [];

  return (
    <>
      <PageHeader
        title="Devices"
        subtitle="Enrolled DoH clients, their protection profiles and activity."
        actions={
          <>
            <PollControl paused={clients.paused} setPaused={clients.setPaused} onRefresh={clients.refresh} error={clients.error} />
            <Button variant="primary" onClick={() => setEnrollOpen(true)}><Plus className="h-4 w-4" /> Enroll device</Button>
          </>
        }
      />
      <ErrorBanner message={clients.error} />
      <ErrorBanner message={actionError} onClose={() => setActionError(null)} />

      <Card>
        {clients.loading && !clients.data ? (
          <Spinner />
        ) : items.length === 0 ? (
          <Empty>No devices enrolled yet. Click “Enroll device” to issue a DoH URL.</Empty>
        ) : (
          <div className="-m-4 overflow-x-auto">
            <table className="w-full min-w-[820px]">
              <thead className="bg-slate-900">
                <tr>
                  <th className="th">Name</th>
                  <th className="th">Profile</th>
                  <th className="th">Status</th>
                  <th className="th">Last seen</th>
                  <th className="th text-right">Queries</th>
                  <th className="th text-right">Blocked</th>
                  <th className="th text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((c) => {
                  const revoked = c.status !== "active";
                  return (
                    <tr key={c.id} className="border-t border-slate-800">
                      <td className="td">
                        <div className="font-medium text-slate-100">{c.name}</div>
                        <div className="font-mono text-[11px] text-slate-500">{c.id}</div>
                      </td>
                      <td className="td">
                        <select
                          className="input w-36 py-1"
                          value={c.profile}
                          disabled={revoked || savingId === c.id}
                          onChange={(e) => void changeProfile(c, e.target.value as Profile)}
                        >
                          {PROFILES.map((p) => <option key={p} value={p}>{p}</option>)}
                        </select>
                      </td>
                      <td className="td"><Badge value={c.status.toUpperCase()} tone={c.status} /></td>
                      <td className="td text-xs text-slate-400" title={fmtUtc(c.last_seen_at)}>{fmtRelative(c.last_seen_at)}</td>
                      <td className="td text-right font-mono tabular-nums">{fmtNum(c.request_count)}</td>
                      <td className="td text-right font-mono tabular-nums text-rose-300">{fmtNum(c.blocked_count)}</td>
                      <td className="td text-right">
                        <Button size="sm" variant="danger" disabled={revoked} onClick={() => setRevokeTarget(c)}>
                          <Trash2 className="h-3.5 w-3.5" /> Revoke
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <EnrollModal open={enrollOpen} onClose={() => setEnrollOpen(false)} onEnrolled={clients.refresh} />

      <ConfirmModal
        open={revokeTarget !== null}
        title="Revoke device?"
        confirmLabel="Revoke permanently"
        onClose={() => setRevokeTarget(null)}
        onConfirm={async () => {
          if (!revokeTarget) return;
          try {
            await api.revokeClient(revokeTarget.id);
          } catch (e) {
            throw new Error(errorMessage(e));
          }
          clients.refresh();
        }}
      >
        <p>
          <strong className="text-slate-100">{revokeTarget?.name}</strong> will immediately lose DNS resolution through
          SINKMESH. Its DoH token is invalidated and the device <strong>cannot be reactivated</strong> — you would need to
          enroll it again.
        </p>
      </ConfirmModal>
    </>
  );
}
