import { useEffect, useState } from "react";
import { Eye, Lock, Shield, ShieldAlert, ShieldCheck } from "lucide-react";
import { api, type Client, type Profile } from "../services/api";
import { Badge, Card, PageHeader } from "../components/ui";

interface ProfileDoc {
  id: Profile;
  name: string;
  tone: string;
  icon: typeof Shield;
  tagline: string;
  behavior: string[];
  defaultAction: string;
  useWhen: string;
}

const PROFILE_DOCS: ProfileDoc[] = [
  {
    id: "observe",
    name: "Observe",
    tone: "OPEN",
    icon: Eye,
    tagline: "Audit-only visibility with minimal blocking.",
    behavior: [
      "Logs every DNS query and anomaly score without disrupting normal browsing.",
      "Skips global block rules (unless the rule category is custom) and skips all strict-category rules.",
      "Client-scoped rules and explicit custom block rules still apply.",
    ],
    defaultAction: "ALLOW (unless matched by a client-scoped or custom block rule)",
    useWhen: "Onboarding a new device to observe its traffic before enforcing full filtering.",
  },
  {
    id: "balanced",
    name: "Balanced",
    tone: "ACTIVE",
    icon: Shield,
    tagline: "Recommended default for everyday devices.",
    behavior: [
      "Enforces standard global and client-scoped block/allow rules (ads, trackers, custom domains).",
      "Skips rules marked with the strict category to avoid breaking legitimate productivity apps.",
      "Supports temporary scoped allow exceptions (priority 1000).",
    ],
    defaultAction: "ALLOW (when no block rule matches)",
    useWhen: "Everyday laptops, phones, and workstations.",
  },
  {
    id: "strict",
    name: "Strict",
    tone: "MEDIUM",
    icon: ShieldCheck,
    tagline: "Full rule enforcement including strict-category rules.",
    behavior: [
      "Enforces every enabled rule in the active policy, including aggressive strict-category rules.",
      "Post-upstream CNAME uncloaking still blocks hidden CNAME chains resolving to blocked domains.",
      "Explicit allow rules and temporary exceptions can still override specific domains.",
    ],
    defaultAction: "ALLOW (when no block rule matches)",
    useWhen: "High-security devices, lab environments, or locked-down browsers.",
  },
  {
    id: "quarantined",
    name: "Quarantined",
    tone: "HIGH",
    icon: ShieldAlert,
    tagline: "Default-deny network isolation at the DNS layer.",
    behavior: [
      "Blocks all DNS queries (reason: CLIENT_QUARANTINED) unless an explicit allow rule or temporary exception matches.",
      "Sinkholes blocked A queries to 0.0.0.0 and AAAA queries to ::.",
      "Never triggered automatically by anomaly alerts — requires explicit operator action on the Devices page.",
    ],
    defaultAction: "BLOCK (CLIENT_QUARANTINED) unless explicitly allowlisted",
    useWhen: "Isolating a suspected compromised device while keeping only essential allowlisted domains reachable.",
  },
];

export default function ProfilesPage() {
  const [clients, setClients] = useState<Client[]>([]);

  useEffect(() => {
    api.clients().then((r) => setClients(r.items)).catch(() => undefined);
  }, []);

  const counts = PROFILE_DOCS.reduce<Record<Profile, Client[]>>(
    (acc, p) => ({ ...acc, [p.id]: clients.filter((c) => c.profile === p.id && c.status === "active") }),
    { observe: [], balanced: [], strict: [], quarantined: [] },
  );

  return (
    <>
      <PageHeader
        title="Profiles Guide"
        subtitle="How SINKMESH client profiles (observe, balanced, strict, quarantined) control DNS policy enforcement."
      />

      <div className="mb-6 grid gap-4 md:grid-cols-2">
        {PROFILE_DOCS.map((p) => {
          const Icon = p.icon;
          const assigned = counts[p.id];
          return (
            <Card
              key={p.id}
              title={
                <span className="flex items-center gap-2">
                  <Icon className="h-4 w-4 text-emerald-400" />
                  <span>{p.name}</span>
                </span>
              }
              actions={<Badge value={p.id.toUpperCase()} tone={p.tone} />}
            >
              <p className="mb-3 text-sm font-medium text-slate-200">{p.tagline}</p>
              <ul className="mb-4 list-disc space-y-1.5 pl-4 text-xs text-slate-300">
                {p.behavior.map((line) => (
                  <li key={line}>{line}</li>
                ))}
              </ul>
              <div className="space-y-1.5 border-t border-slate-800 pt-3 text-xs">
                <div>
                  <span className="font-semibold text-slate-400">Default on no rule match: </span>
                  <span className="font-mono text-slate-200">{p.defaultAction}</span>
                </div>
                <div>
                  <span className="font-semibold text-slate-400">Best for: </span>
                  <span className="text-slate-300">{p.useWhen}</span>
                </div>
                <div>
                  <span className="font-semibold text-slate-400">Active devices ({assigned.length}): </span>
                  <span className="text-slate-300">
                    {assigned.length > 0 ? assigned.map((c) => c.name).join(", ") : "None"}
                  </span>
                </div>
              </div>
            </Card>
          );
        })}
      </div>

      <Card
        title="Profile Comparison & Rule Precedence"
        icon={<Lock className="h-4 w-4 text-slate-400" />}
      >
        <div className="-m-4 overflow-x-auto">
          <table className="w-full min-w-[680px]">
            <thead className="bg-slate-900">
              <tr>
                <th className="th">Profile</th>
                <th className="th">Custom Rules</th>
                <th className="th">Global Block Rules</th>
                <th className="th">Strict Category Rules</th>
                <th className="th">Unmatched Domains</th>
              </tr>
            </thead>
            <tbody>
              <tr className="border-t border-slate-800">
                <td className="td font-mono text-xs text-slate-100">observe</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td text-xs text-slate-400">Skipped (unless custom)</td>
                <td className="td text-xs text-slate-400">Skipped</td>
                <td className="td"><Badge value="ALLOW" /></td>
              </tr>
              <tr className="border-t border-slate-800">
                <td className="td font-mono text-xs text-slate-100">balanced</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td text-xs text-slate-400">Skipped</td>
                <td className="td"><Badge value="ALLOW" /></td>
              </tr>
              <tr className="border-t border-slate-800">
                <td className="td font-mono text-xs text-slate-100">strict</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td"><Badge value="ALLOW" /></td>
              </tr>
              <tr className="border-t border-slate-800">
                <td className="td font-mono text-xs text-slate-100">quarantined</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td text-xs text-emerald-300">Enforced</td>
                <td className="td"><Badge value="BLOCK" /></td>
              </tr>
            </tbody>
          </table>
        </div>
        <p className="mt-6 text-xs text-slate-400">
          When multiple rules match a domain, SINKMESH ranks by: longest domain label count → exact over suffix → client-specific over global → higher priority → block over allow. To change a device&apos;s profile, go to the <strong className="text-slate-200">Devices</strong> page.
        </p>
      </Card>
    </>
  );
}
