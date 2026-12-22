import { useCallback, useEffect, useState } from "react";
import { Activity, Bell, BookOpen, FlaskConical, LayoutDashboard, MonitorSmartphone, Settings, ShieldCheck, type LucideIcon } from "lucide-react";

export interface RouteDef {
  key: string;
  path: string;
  label: string;
  icon: LucideIcon;
}

export const ROUTES: RouteDef[] = [
  { key: "overview", path: "/", label: "Overview", icon: LayoutDashboard },
  { key: "traffic", path: "/traffic", label: "Live Traffic", icon: Activity },
  { key: "devices", path: "/devices", label: "Devices", icon: MonitorSmartphone },
  { key: "policies", path: "/policies", label: "Policies", icon: ShieldCheck },
  { key: "profiles", path: "/profiles", label: "Profiles Guide", icon: BookOpen },
  { key: "alerts", path: "/alerts", label: "Threat Intelligence", icon: Bell },
  { key: "lab", path: "/lab", label: "Policy Laboratory", icon: FlaskConical },
  { key: "settings", path: "/settings", label: "Settings", icon: Settings },
];

export type Navigate = (path: string) => void;

/** Minimal History-API router (no dependency); server falls back to index.html. */
export function useRouter(): { path: string; navigate: Navigate } {
  const normalize = (p: string) => (p.length > 1 ? p.replace(/\/+$/, "") : p);
  const [path, setPath] = useState(() => normalize(window.location.pathname));

  useEffect(() => {
    const onPop = () => setPath(normalize(window.location.pathname));
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  const navigate = useCallback<Navigate>((p) => {
    if (p !== window.location.pathname) window.history.pushState(null, "", p);
    setPath(normalize(p));
    window.scrollTo(0, 0);
  }, []);

  return { path, navigate };
}
