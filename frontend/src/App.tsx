import { useCallback, useEffect, useState } from "react";
import { Loader2 } from "lucide-react";
import { ApiError, api, errorMessage, setCsrfToken, type AuthMe } from "./services/api";
import { Layout } from "./components/Layout";
import { LoginScreen } from "./components/LoginScreen";
import { ErrorBanner } from "./components/ui";
import { ROUTES, useRouter } from "./router";
import OverviewPage from "./pages/OverviewPage";
import LiveTrafficPage from "./pages/LiveTrafficPage";
import DevicesPage from "./pages/DevicesPage";
import PoliciesPage from "./pages/PoliciesPage";
import ProfilesPage from "./pages/ProfilesPage";
import AlertsPage from "./pages/AlertsPage";
import PolicyLabPage from "./pages/PolicyLabPage";
import SettingsPage from "./pages/SettingsPage";

type AuthState = { status: "loading" } | { status: "anon" } | { status: "error"; message: string } | { status: "authed"; me: AuthMe };

export default function App() {
  const [auth, setAuth] = useState<AuthState>({ status: "loading" });
  const { path, navigate } = useRouter();

  const checkAuth = useCallback(async () => {
    setAuth({ status: "loading" });
    try {
      const me = await api.me();
      setAuth({ status: "authed", me });
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) setAuth({ status: "anon" });
      else setAuth({ status: "error", message: errorMessage(e) });
    }
  }, []);

  useEffect(() => {
    void checkAuth();
  }, [checkAuth]);

  if (auth.status === "loading") {
    return (
      <div className="flex h-full items-center justify-center gap-2 text-slate-400">
        <Loader2 className="h-5 w-5 animate-spin" /> Connecting to SINKMESH…
      </div>
    );
  }
  if (auth.status === "error") {
    return (
      <div className="mx-auto max-w-lg p-10">
        <ErrorBanner message={auth.message} />
        <button className="text-sm text-emerald-400 underline" onClick={() => void checkAuth()}>Retry</button>
      </div>
    );
  }
  if (auth.status === "anon") {
    return <LoginScreen onLoggedIn={(me) => setAuth({ status: "authed", me })} />;
  }

  const logout = async () => {
    try {
      await api.logout();
    } finally {
      setCsrfToken(null);
      setAuth({ status: "anon" });
    }
  };

  const route = ROUTES.find((r) => r.path === path) ?? ROUTES[0];
  let page;
  switch (route.key) {
    case "traffic": page = <LiveTrafficPage />; break;
    case "devices": page = <DevicesPage />; break;
    case "policies": page = <PoliciesPage />; break;
    case "profiles": page = <ProfilesPage />; break;
    case "alerts": page = <AlertsPage />; break;
    case "lab": page = <PolicyLabPage />; break;
    case "settings": page = <SettingsPage />; break;
    default: page = <OverviewPage navigate={navigate} />;
  }

  return (
    <Layout me={auth.me} current={route.path} navigate={navigate} onLogout={logout}>
      {page}
    </Layout>
  );
}
