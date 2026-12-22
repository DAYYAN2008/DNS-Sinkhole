/**
 * Typed SINKMESH admin API client (matches Phase 6A FastAPI routes exactly).
 *
 * - Session CSRF token lives in module memory only (never localStorage).
 * - Mutating requests (POST/PATCH/DELETE) attach X-CSRF-Token when known; after a
 *   page refresh the token is gone, and the backend falls back to a same-origin
 *   Origin/Referer check, which the browser supplies automatically.
 * - Backend errors `{"error": {"code","message"}}` become ApiError instances.
 */

// ---------------------------------------------------------------- primitives
export type Decision = "ALLOW" | "BLOCK" | "ERROR" | "RATE_LIMITED";
export type Profile = "observe" | "balanced" | "strict" | "quarantined";
export const PROFILES: Profile[] = ["observe", "balanced", "strict", "quarantined"];
export type AuthMethod = "tailscale" | "token" | "cookie";
export type AlertStatus = "open" | "acknowledged" | "dismissed";
export type Severity = "MEDIUM" | "HIGH";
/** ISO-8601 datetime string as serialized by FastAPI. */
export type IsoDate = string;

// ---------------------------------------------------------------- auth
export interface AuthMe {
  identity: string;
  auth_method: AuthMethod;
}
export interface LoginResponse {
  identity: string;
  auth_method: "cookie";
  csrf_token: string;
}

// ---------------------------------------------------------------- health
export interface HealthResponse {
  service: string;
  version: string;
  status: "ok" | "degraded";
  environment: string;
  upstream: { status: "ok" | "degraded"; latency_ms: number | null; error: string | null };
  database: { status: "ok" | "degraded" };
  cache: CacheStats & { status: "ok" };
}
export interface CacheStats {
  entries: number;
  max_entries: number;
  hits: number;
  misses: number;
  evictions: number;
  hit_ratio: number;
}

// ---------------------------------------------------------------- clients
export interface Client {
  id: string;
  name: string;
  profile: Profile;
  status: string;
  tailscale_login: string | null;
  created_at: IsoDate;
  last_seen_at: IsoDate | null;
  revoked_at: IsoDate | null;
  request_count: number;
  blocked_count: number;
}
export interface EnrolledClient extends Client {
  token: string;
  doh_url: string;
  doh_url_get: string;
}
export interface CreateClientPayload {
  name: string;
  profile: Profile;
  tailscale_login?: string | null;
}
export interface UpdateClientPayload {
  name?: string;
  profile?: Profile;
  status?: "active";
}
export interface RevokeClientResponse {
  id: string;
  status: string;
  revoked_at: IsoDate | null;
}

// ---------------------------------------------------------------- policies
export interface PolicyRule {
  id: string;
  domain: string;
  match_type: string;
  action: string;
  category: string;
  client_id: string | null;
  priority: number;
  expires_at: IsoDate | null;
  reason: string | null;
  enabled: boolean;
}
export interface PolicyVersion {
  id: number;
  version_number: number;
  description: string;
  created_at: IsoDate;
  created_by: string;
  is_active: boolean;
  is_shadow: boolean;
  rules: PolicyRule[];
}
export interface PolicyRuleInput {
  domain: string;
  match_type: string;
  action: string;
  category: string;
  client_id: string | null;
  priority: number;
  expires_at: IsoDate | null;
  reason: string | null;
  enabled: boolean;
}
export interface CreatePolicyVersionPayload {
  description: string;
  rules: PolicyRuleInput[];
}
export interface ActivateVersionResponse {
  id: number;
  version_number: number;
  is_active: true;
  rule_count: number;
}
export interface CreateExceptionPayload {
  client_id: string;
  domain: string;
  expires_in_minutes: number;
  reason: string;
}
export interface CreateExceptionResponse {
  version_id: number;
  version_number: number;
  is_active: true;
  exception_rule: PolicyRule;
}
export interface ShadowStartResponse {
  status: "active";
  shadow_policy_version_id: number;
  version_number: number;
}
export interface ShadowStopResponse {
  status: "stopped";
  shadow_policy_version_id: null;
}

// ---------------------------------------------------------------- impact (shadow + replay)
export interface ClientImpact {
  client_id: string;
  client_name: string;
  total_events: number;
  unchanged: number;
  newly_blocked: number;
  newly_allowed: number;
}
export interface ChangedDomainImpact {
  qname: string;
  change_type: string;
  count: number;
  matched_rule_id: string | null;
  reason_code: string;
}
export interface ImpactCounts {
  total_events: number;
  unchanged: number;
  newly_blocked: number;
  newly_allowed: number;
  affected_clients: number;
  client_impacts: ClientImpact[];
  top_changed_domains: ChangedDomainImpact[];
}
export interface ShadowSummary extends ImpactCounts {
  shadow_policy_version_id: number | null;
}
export interface ReplayPayload {
  since: IsoDate;
  until: IsoDate;
  candidate_policy_version: number;
  client_id?: string | null;
}
export interface ReplayResult extends ImpactCounts {
  baseline_policy_version: number | null;
  candidate_policy_version: number;
  generated_at: IsoDate;
}

// ---------------------------------------------------------------- events
export interface QueryEvent {
  id: number;
  received_at: IsoDate;
  client_id: string | null;
  client_name: string | null;
  qname: string;
  qtype: string;
  qclass: string;
  rcode: string;
  decision: Decision;
  reason_code: string;
  matched_rule_id: string | null;
  policy_version_id: number | null;
  shadow_decision: string | null;
  shadow_policy_version_id: number | null;
  cache_hit: boolean;
  upstream_latency_ms: number | null;
  total_latency_ms: number | null;
}
export interface EventsPage {
  items: QueryEvent[];
  next_cursor: number | null;
  latest_id: number | null;
  has_more: boolean;
}
export interface EventsQuery {
  after_id?: number;
  before_id?: number;
  limit?: number;
  client_id?: string;
  action?: string;
  rcode?: string;
  qname?: string;
  since?: IsoDate;
  until?: IsoDate;
}
export interface ClearEventsResponse {
  deleted_events: number;
  deleted_alerts: number;
}

// ---------------------------------------------------------------- analytics
export interface LatencyStats {
  avg: number | null;
  median: number | null;
  p95: number | null;
}
export interface AlertIndicators {
  event_count?: number;
  entropy_score?: number;
  max_label_length?: number;
  long_label_score?: number;
  unique_qnames?: number;
  unique_name_ratio?: number;
  nxdomain_count?: number;
  nxdomain_ratio?: number;
  queries_per_second?: number;
  query_rate_score?: number;
  explanation?: string;
  recommended_action?: string;
  [key: string]: unknown;
}
export interface Alert {
  id: string;
  client_id: string;
  client_name: string | null;
  window_start: IsoDate;
  window_end: IsoDate;
  score: number;
  severity: Severity;
  indicators: AlertIndicators;
  sample_names: string[];
  status: AlertStatus;
  created_at: IsoDate;
}
export interface VersionRef {
  id: number;
  version_number: number;
}
export interface Summary {
  hours: number;
  total_queries: number;
  allowed_count: number;
  blocked_count: number;
  error_count: number;
  rate_limited_count: number;
  blocked_ratio: number;
  cache: CacheStats & { event_cache_hits: number; event_cache_hit_ratio: number };
  latency_ms: {
    overall: LatencyStats;
    cached: LatencyStats;
    upstream: LatencyStats;
    blocked: LatencyStats;
  };
  active_clients_count: number;
  total_clients_count: number;
  open_alerts_count: number;
  active_policy_version: VersionRef | null;
  shadow_policy_version: VersionRef | null;
  recent_alerts: Alert[];
  top_blocked_domains: { domain: string; count: number }[];
}
export interface AlertsQuery {
  status?: string;
  severity?: string;
  client_id?: string;
  limit?: number;
}

// ---------------------------------------------------------------- settings
export interface RuntimeSettings {
  upstream_doh_url: string;
  host: string;
  port: number;
  cache_max_entries: number;
  cache_min_ttl_seconds: number;
  cache_max_ttl_seconds: number;
  client_rate_limit_rps: number;
  client_rate_limit_burst: number;
  anomaly_window_seconds: number;
  anomaly_min_events: number;
  event_retention_days: number;
}
export interface SettingsPatch {
  client_rate_limit_rps?: number;
  client_rate_limit_burst?: number;
  anomaly_min_events?: number;
  event_retention_days?: number;
}

// ---------------------------------------------------------------- transport
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

let csrfToken: string | null = null;
export function setCsrfToken(token: string | null): void {
  csrfToken = token;
}

const MUTATING = new Set(["POST", "PATCH", "DELETE", "PUT"]);
type Query = Record<string, string | number | boolean | null | undefined>;

function buildUrl(path: string, query?: Query): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === "") continue;
    params.set(k, String(v));
  }
  const qs = params.toString();
  return qs ? `${path}?${qs}` : path;
}

async function request<T>(method: string, path: string, opts: { query?: Query; body?: unknown } = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (opts.body !== undefined) headers["Content-Type"] = "application/json";
  if (MUTATING.has(method) && csrfToken) headers["X-CSRF-Token"] = csrfToken;

  let res: Response;
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      credentials: "include",
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
  } catch {
    throw new ApiError(0, "NETWORK_ERROR", "Cannot reach the SINKMESH backend. Is it running on 127.0.0.1:8000?");
  }

  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    const err = (data as { error?: { code?: string; message?: string } } | null)?.error;
    const detail = (data as { detail?: unknown } | null)?.detail;
    const message =
      err?.message ?? (typeof detail === "string" ? detail : `Request failed with HTTP ${res.status}`);
    throw new ApiError(res.status, err?.code ?? `HTTP_${res.status}`, message);
  }
  return data as T;
}

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.code && !err.code.startsWith("HTTP_") ? `${err.message} (${err.code})` : err.message;
  if (err instanceof Error) return err.message;
  return String(err);
}

// ---------------------------------------------------------------- endpoints
export const api = {
  // auth
  me: () => request<AuthMe>("GET", "/api/v1/auth/me"),
  login: async (token: string) => {
    const res = await request<LoginResponse>("POST", "/api/v1/auth/login", { body: { token } });
    setCsrfToken(res.csrf_token);
    return res;
  },
  logout: async () => {
    const res = await request<{ status: string }>("POST", "/api/v1/auth/logout");
    setCsrfToken(null);
    return res;
  },

  // health / analytics
  health: () => request<HealthResponse>("GET", "/api/v1/health"),
  summary: (hours: number) => request<Summary>("GET", "/api/v1/summary", { query: { hours } }),
  alerts: (q: AlertsQuery = {}) => request<{ items: Alert[] }>("GET", "/api/v1/alerts", { query: { ...q } }),
  updateAlert: (id: string, status: "acknowledged" | "dismissed") =>
    request<Alert>("PATCH", `/api/v1/alerts/${encodeURIComponent(id)}`, { body: { status } }),
  settings: () => request<RuntimeSettings>("GET", "/api/v1/settings"),
  updateSettings: (patch: SettingsPatch) => request<RuntimeSettings>("PATCH", "/api/v1/settings", { body: patch }),

  // clients
  clients: () => request<{ items: Client[] }>("GET", "/api/v1/clients"),
  createClient: (p: CreateClientPayload) => request<EnrolledClient>("POST", "/api/v1/clients", { body: p }),
  updateClient: (id: string, p: UpdateClientPayload) =>
    request<Client>("PATCH", `/api/v1/clients/${encodeURIComponent(id)}`, { body: p }),
  revokeClient: (id: string) => request<RevokeClientResponse>("DELETE", `/api/v1/clients/${encodeURIComponent(id)}`),

  // events
  events: (q: EventsQuery = {}) => request<EventsPage>("GET", "/api/v1/events", { query: { ...q } }),
  clearEvents: (includeAlerts: boolean) =>
    request<ClearEventsResponse>("DELETE", "/api/v1/events", { query: { include_alerts: includeAlerts } }),

  // policies
  policyVersions: () => request<{ items: PolicyVersion[] }>("GET", "/api/v1/policies/versions"),
  createPolicyVersion: (p: CreatePolicyVersionPayload) =>
    request<PolicyVersion>("POST", "/api/v1/policies/versions", { body: p }),
  activatePolicyVersion: (id: number) =>
    request<ActivateVersionResponse>("POST", `/api/v1/policies/versions/${id}/activate`),
  updatePolicyRule: (ruleId: string, patch: { action?: "block" | "allow"; enabled?: boolean }) =>
    request<PolicyRule>("PATCH", `/api/v1/policies/rules/${encodeURIComponent(ruleId)}`, { body: patch }),
  deletePolicyRule: (ruleId: string) =>
    request<{ deleted: boolean; id: string }>("DELETE", `/api/v1/policies/rules/${encodeURIComponent(ruleId)}`),
  createException: (p: CreateExceptionPayload) =>
    request<CreateExceptionResponse>("POST", "/api/v1/policies/exceptions", { body: p }),
  shadowStart: (candidate_policy_version: number) =>
    request<ShadowStartResponse>("POST", "/api/v1/policies/shadow/start", { body: { candidate_policy_version } }),
  shadowStop: () => request<ShadowStopResponse>("POST", "/api/v1/policies/shadow/stop"),
  shadowSummary: (q: { version_id?: number; since?: IsoDate } = {}) =>
    request<ShadowSummary>("GET", "/api/v1/policies/shadow/summary", { query: { ...q } }),

  // simulations
  replay: (p: ReplayPayload) => request<ReplayResult>("POST", "/api/v1/simulations/replay", { body: p }),
};
