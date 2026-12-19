import { useEffect, useState, type ButtonHTMLAttributes, type ReactNode } from "react";
import { AlertTriangle, Check, Copy, Loader2, Pause, Play, RefreshCw, X } from "lucide-react";

// ---------------------------------------------------------------- badge
const BADGE_TONES: Record<string, string> = {
  ALLOW: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  BLOCK: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  ERROR: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  RATE_LIMITED: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  HIGH: "bg-rose-500/15 text-rose-300 ring-rose-500/30",
  MEDIUM: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  ACTIVE: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  OK: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  DEGRADED: "bg-amber-500/15 text-amber-300 ring-amber-500/30",
  REVOKED: "bg-slate-500/15 text-slate-400 ring-slate-500/30",
  SHADOW: "bg-violet-500/15 text-violet-300 ring-violet-500/30",
  OPEN: "bg-sky-500/15 text-sky-300 ring-sky-500/30",
  ACKNOWLEDGED: "bg-emerald-500/15 text-emerald-300 ring-emerald-500/30",
  DISMISSED: "bg-slate-500/15 text-slate-400 ring-slate-500/30",
};

export function Badge({ value, tone }: { value: string; tone?: string }) {
  const key = (tone ?? value).toUpperCase();
  const cls = BADGE_TONES[key] ?? "bg-slate-500/15 text-slate-300 ring-slate-500/30";
  return (
    <span className={`inline-flex items-center rounded px-1.5 py-0.5 font-mono text-[11px] font-semibold ring-1 ring-inset ${cls}`}>
      {value}
    </span>
  );
}

// ---------------------------------------------------------------- layout primitives
export function Card({ title, icon, actions, children, className = "" }: {
  title?: ReactNode;
  icon?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <section className={`rounded-lg border border-slate-800 bg-slate-900/60 shadow-sm ${className}`}>
      {(title || actions) && (
        <header className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 px-4 py-3">
          <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-200">
            {icon}
            {title}
          </h2>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className="p-4">{children}</div>
    </section>
  );
}

export function PageHeader({ title, subtitle, actions }: { title: string; subtitle?: string; actions?: ReactNode }) {
  return (
    <div className="mb-6 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold tracking-tight text-slate-50">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

type BtnVariant = "primary" | "secondary" | "danger" | "ghost" | "warning";
const BTN: Record<BtnVariant, string> = {
  primary: "bg-emerald-600 text-white hover:bg-emerald-500",
  secondary: "border border-slate-700 bg-slate-800 text-slate-200 hover:bg-slate-700",
  danger: "bg-rose-600 text-white hover:bg-rose-500",
  warning: "bg-amber-600 text-white hover:bg-amber-500",
  ghost: "text-slate-300 hover:bg-slate-800",
};

export function Button({ variant = "secondary", size = "md", loading, children, className = "", ...rest }: {
  variant?: BtnVariant;
  size?: "sm" | "md";
  loading?: boolean;
} & ButtonHTMLAttributes<HTMLButtonElement>) {
  const sz = size === "sm" ? "px-2 py-1 text-xs" : "px-3 py-2 text-sm";
  return (
    <button
      type="button"
      {...rest}
      disabled={rest.disabled || loading}
      className={`inline-flex items-center justify-center gap-1.5 rounded-md font-medium transition disabled:cursor-not-allowed disabled:opacity-50 ${sz} ${BTN[variant]} ${className}`}
    >
      {loading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
      {children}
    </button>
  );
}

// ---------------------------------------------------------------- feedback
export function ErrorBanner({ message, onClose }: { message: string | null; onClose?: () => void }) {
  if (!message) return null;
  return (
    <div role="alert" className="mb-4 flex items-start gap-2 rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-200">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
      <span className="flex-1 break-words">{message}</span>
      {onClose && (
        <button onClick={onClose} className="text-rose-300 hover:text-rose-100" aria-label="Dismiss">
          <X className="h-4 w-4" />
        </button>
      )}
    </div>
  );
}

export function Notice({ tone = "info", icon, children }: { tone?: "info" | "warn" | "success"; icon?: ReactNode; children: ReactNode }) {
  const cls = {
    info: "border-sky-500/30 bg-sky-500/10 text-sky-200",
    warn: "border-amber-500/40 bg-amber-500/10 text-amber-200",
    success: "border-emerald-500/40 bg-emerald-500/10 text-emerald-200",
  }[tone];
  return <div className={`flex items-start gap-2 rounded-md border px-3 py-2 text-sm ${cls}`}>{icon}<div className="flex-1">{children}</div></div>;
}

export function Spinner({ label = "Loading…" }: { label?: string }) {
  return (
    <div className="flex items-center gap-2 py-6 text-sm text-slate-400">
      <Loader2 className="h-4 w-4 animate-spin" /> {label}
    </div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="py-6 text-center text-sm text-slate-500">{children}</div>;
}

// ---------------------------------------------------------------- polling control
export function PollControl({ paused, setPaused, onRefresh, error }: {
  paused: boolean;
  setPaused: (p: boolean) => void;
  onRefresh?: () => void;
  error?: string | null;
}) {
  return (
    <div className="flex items-center gap-2">
      <span className="flex items-center gap-1.5 text-xs text-slate-400">
        <span className={`h-2 w-2 rounded-full ${error ? "bg-amber-400" : paused ? "bg-slate-500" : "animate-pulse bg-emerald-400"}`} />
        {error ? "Retrying" : paused ? "Paused" : "Live"}
      </span>
      <Button size="sm" onClick={() => setPaused(!paused)} title={paused ? "Resume polling" : "Pause polling"}>
        {paused ? <Play className="h-3.5 w-3.5" /> : <Pause className="h-3.5 w-3.5" />}
        {paused ? "Resume" : "Pause"}
      </Button>
      {onRefresh && (
        <Button size="sm" variant="ghost" onClick={onRefresh} title="Refresh now">
          <RefreshCw className="h-3.5 w-3.5" />
        </Button>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- overlays
export function Modal({ open, title, onClose, children, footer, wide }: {
  open: boolean;
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  wide?: boolean;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-slate-950/80 p-4 backdrop-blur-sm" onMouseDown={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        className={`mt-10 w-full ${wide ? "max-w-5xl" : "max-w-lg"} rounded-lg border border-slate-700 bg-slate-900 shadow-2xl`}
        onMouseDown={(e) => e.stopPropagation()}
      >
        <header className="flex items-center justify-between border-b border-slate-800 px-5 py-3">
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-100" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="max-h-[75vh] overflow-y-auto px-5 py-4">{children}</div>
        {footer && <footer className="flex justify-end gap-2 border-t border-slate-800 px-5 py-3">{footer}</footer>}
      </div>
    </div>
  );
}

export function ConfirmModal({ open, title, children, confirmLabel = "Confirm", variant = "danger", onConfirm, onClose }: {
  open: boolean;
  title: string;
  children: ReactNode;
  confirmLabel?: string;
  variant?: BtnVariant;
  onConfirm: () => Promise<void> | void;
  onClose: () => void;
}) {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    if (open) setErr(null);
  }, [open]);
  return (
    <Modal
      open={open}
      title={title}
      onClose={onClose}
      footer={
        <>
          <Button onClick={onClose} disabled={busy}>Cancel</Button>
          <Button
            variant={variant}
            loading={busy}
            onClick={async () => {
              setBusy(true);
              setErr(null);
              try {
                await onConfirm();
                onClose();
              } catch (e) {
                setErr(e instanceof Error ? e.message : String(e));
              } finally {
                setBusy(false);
              }
            }}
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <ErrorBanner message={err} />
      <div className="text-sm text-slate-300">{children}</div>
    </Modal>
  );
}

export function Drawer({ open, title, onClose, children }: { open: boolean; title: ReactNode; onClose: () => void; children: ReactNode }) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);
  if (!open) return null;
  return (
    <div className="fixed inset-0 z-40 flex justify-end bg-slate-950/60" onMouseDown={onClose}>
      <aside className="h-full w-full max-w-md overflow-y-auto border-l border-slate-700 bg-slate-900 shadow-2xl" onMouseDown={(e) => e.stopPropagation()}>
        <header className="sticky top-0 flex items-center justify-between border-b border-slate-800 bg-slate-900 px-5 py-3">
          <h3 className="text-sm font-semibold text-slate-100">{title}</h3>
          <button onClick={onClose} className="text-slate-400 hover:text-slate-100" aria-label="Close">
            <X className="h-4 w-4" />
          </button>
        </header>
        <div className="p-5">{children}</div>
      </aside>
    </div>
  );
}

// ---------------------------------------------------------------- misc
export function CopyButton({ value, label = "Copy" }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      size="sm"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(value);
        } catch {
          const ta = document.createElement("textarea");
          ta.value = value;
          document.body.appendChild(ta);
          ta.select();
          document.execCommand("copy");
          ta.remove();
        }
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1500);
      }}
    >
      {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}
      {copied ? "Copied" : label}
    </Button>
  );
}

export function ProgressBar({ value, tone = "emerald" }: { value: number; tone?: "emerald" | "rose" | "amber" | "sky" | "violet" }) {
  const pct = Math.max(0, Math.min(1, value)) * 100;
  const color = { emerald: "bg-emerald-500", rose: "bg-rose-500", amber: "bg-amber-500", sky: "bg-sky-500", violet: "bg-violet-500" }[tone];
  return (
    <div className="h-2 w-full overflow-hidden rounded-full bg-slate-800">
      <div className={`h-full rounded-full ${color} transition-all`} style={{ width: `${pct}%` }} />
    </div>
  );
}

export function KV({ k, v, mono = true }: { k: string; v: ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[minmax(0,10rem)_1fr] gap-3 border-b border-slate-800/70 py-1.5 text-sm last:border-0">
      <dt className="text-slate-400">{k}</dt>
      <dd className={`break-all text-slate-100 ${mono ? "font-mono text-xs leading-5" : ""}`}>{v ?? "—"}</dd>
    </div>
  );
}

export function Segmented<T extends string | number>({ value, options, onChange }: {
  value: T;
  options: { value: T; label: string }[];
  onChange: (v: T) => void;
}) {
  return (
    <div className="inline-flex rounded-md border border-slate-700 bg-slate-900 p-0.5">
      {options.map((o) => (
        <button
          key={String(o.value)}
          type="button"
          onClick={() => onChange(o.value)}
          className={`rounded px-2.5 py-1 text-xs font-medium transition ${o.value === value ? "bg-emerald-600 text-white" : "text-slate-400 hover:text-slate-100"}`}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}
