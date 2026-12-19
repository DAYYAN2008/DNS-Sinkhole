import { useState, type ReactNode } from "react";
import { LogOut, Menu, Shield, UserCircle2, X } from "lucide-react";
import type { AuthMe } from "../services/api";
import { ROUTES, type Navigate } from "../router";

const METHOD_LABEL: Record<string, string> = {
  tailscale: "Tailscale Serve",
  cookie: "Local session",
  token: "Admin token",
};

export function Layout({ me, current, navigate, onLogout, children }: {
  me: AuthMe;
  current: string;
  navigate: Navigate;
  onLogout: () => void;
  children: ReactNode;
}) {
  const [mobileOpen, setMobileOpen] = useState(false);

  const nav = (
    <nav className="flex flex-col gap-0.5 p-3">
      {ROUTES.map((r) => {
        const Icon = r.icon;
        const active = r.path === current;
        return (
          <a
            key={r.key}
            href={r.path}
            onClick={(e) => {
              e.preventDefault();
              navigate(r.path);
              setMobileOpen(false);
            }}
            className={`flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition ${
              active ? "bg-emerald-500/10 text-emerald-300 ring-1 ring-inset ring-emerald-500/30" : "text-slate-400 hover:bg-slate-800/70 hover:text-slate-100"
            }`}
          >
            <Icon className="h-4 w-4" />
            {r.label}
          </a>
        );
      })}
    </nav>
  );

  const identity = (
    <div className="border-t border-slate-800 p-3">
      <div className="flex items-center gap-2 rounded-md bg-slate-900 px-3 py-2">
        <UserCircle2 className="h-5 w-5 shrink-0 text-slate-400" />
        <div className="min-w-0 flex-1">
          <div className="truncate text-xs font-medium text-slate-200" title={me.identity}>{me.identity}</div>
          <div className="text-[11px] text-slate-500">{METHOD_LABEL[me.auth_method] ?? me.auth_method}</div>
        </div>
        {me.auth_method === "cookie" && (
          <button onClick={onLogout} title="Log out" className="rounded p-1 text-slate-400 hover:bg-slate-800 hover:text-rose-300">
            <LogOut className="h-4 w-4" />
          </button>
        )}
      </div>
    </div>
  );

  const brand = (
    <div className="flex items-center gap-2 px-5 py-4">
      <div className="flex h-8 w-8 items-center justify-center rounded-md bg-emerald-500/15 ring-1 ring-emerald-500/40">
        <Shield className="h-4 w-4 text-emerald-400" />
      </div>
      <div>
        <div className="text-sm font-bold tracking-widest text-slate-50">SINKMESH</div>
        <div className="text-[10px] uppercase tracking-wider text-slate-500">DNS Security Ops</div>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-full">
      <aside className="sticky top-0 hidden h-screen w-60 shrink-0 flex-col border-r border-slate-800 bg-slate-950 lg:flex">
        {brand}
        <div className="flex-1 overflow-y-auto">{nav}</div>
        {identity}
      </aside>

      {mobileOpen && (
        <div className="fixed inset-0 z-40 bg-slate-950/70 lg:hidden" onClick={() => setMobileOpen(false)}>
          <aside className="flex h-full w-64 flex-col border-r border-slate-800 bg-slate-950" onClick={(e) => e.stopPropagation()}>
            <div className="flex items-center justify-between pr-3">
              {brand}
              <button onClick={() => setMobileOpen(false)} className="text-slate-400"><X className="h-5 w-5" /></button>
            </div>
            <div className="flex-1 overflow-y-auto">{nav}</div>
            {identity}
          </aside>
        </div>
      )}

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center gap-3 border-b border-slate-800 bg-slate-950/90 px-4 py-3 backdrop-blur lg:hidden">
          <button onClick={() => setMobileOpen(true)} className="text-slate-300" aria-label="Open navigation"><Menu className="h-5 w-5" /></button>
          <span className="text-sm font-bold tracking-widest">SINKMESH</span>
        </header>
        <main className="mx-auto w-full max-w-7xl flex-1 p-4 sm:p-6 lg:p-8">{children}</main>
      </div>
    </div>
  );
}
