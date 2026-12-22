export interface Stats {
  total: number
  blocked: number
  cached: number
  forwarded: number
  rewritten: number
  errors: number
  log_count: number
}

export interface QueryLogEntry {
  id: number
  ts: number
  client: string
  name: string
  qtype: string
  action: string
  category: string
  rcode: string
  elapsed_ms: number
  node: string
  // What the domain is (social, shopping, …); '' for entries logged before
  // categories existed. `category` is the block reason.
  content_category: string
  // The upstream that answered a forwarded query, as configured, and the
  // conditional forwarder (suffix) that routed it. Absent for other results
  // and for agents too old to report them.
  upstream?: string
  forwarder?: string
}

// A domain category (see /api/categories): the taxonomy entry, how many domains
// the category database lists for it, and whether it is blocked network-wide.
export interface CategoryInfo {
  id: string
  label: string
  security: boolean
  domains: number
  blocked: boolean
}

export interface CategoryDBStatus {
  domains: number
  updated_at: number // unix secs, 0 = never loaded
  loading: boolean
  error?: string
}

export interface CategoryList {
  categories: CategoryInfo[]
  database: CategoryDBStatus
  enabled: boolean
}

// Where a domain's category came from.
// The control plane's version against the published releases (GET /api/updates).
export type Release = {
  version: string
  name: string
  published_at: string
  url: string
  notes: string
  control_plane_build?: string // the release each image's code comes from (an earlier one = unchanged)
  agent_build?: string
}
export type UpdateStatus = {
  current: string
  latest?: string
  update_available: boolean
  comparable: boolean // false for dev/commit builds
  disabled?: boolean // MAZEDNS_UPDATE_CHECK=off
  checked_at?: number // unix secs
  error?: string
  releases: Release[] // newest first: what an update brings, or the latest few
  agent_latest?: string // the release the latest agent code comes from
}

export type CategorySource = 'override' | 'classifier' | 'database' | 'builtin' | 'model' | 'local' | ''

export interface DomainCategory {
  domain: string
  category: string
  source: CategorySource
  override?: { domain: string; category: string; set_by: string; updated_at: number }
}

// Query volume for one content category.
export interface ContentCount {
  category: string
  count: number
  blocked: number
}

export interface Rule {
  id: number
  action: string
  domain: string
  category: string
  enabled: boolean
  updated_at: number
}

export interface Rewrite {
  id: number
  domain: string
  rrtype: string
  value: string
  enabled: boolean
  updated_at: number
  scope_type?: string
  scope_values?: string[]
  source: string // owning integration slug ("" = manual)
  external_id: string // the integration's opaque key ("" if none)
}

export interface Forwarder {
  id: number
  suffix: string
  upstreams: string[]
  scope_type: string
  scope_values: string[]
  enabled: boolean
  updated_at: number
}

export interface Node {
  id: string // immutable server-generated UUID (identity; read-only)
  name: string // mutable display label
  key_prefix: string
  address: string
  version: string // replicated-CONFIG hash the node last applied (rules sync state)
  expected_version?: string // per-node expected config hash (differs per node once entries are scoped)
  app_version: string // running binary build version ('' = agent predates version reporting)
  last_seen: number
  created_at: number
  key_issued_at: number // when the current node key was issued (rotation display)
  maintenance: boolean
  approved: boolean // admitted to the cluster (false = pending admin approval)
  site: string // site grouping ('' = unassigned)
  role: string // '' | 'primary' | 'secondary' | 'backup' (advisory)
  total: number
  blocked: number
  cached: number
  forwarded: number
  rewritten: number
  errors: number
}

// EnrollKey is a UI-managed cluster enrollment secret. The secret itself is only
// ever returned once, at creation.
export interface EnrollKey {
  id: string
  name: string
  key_prefix: string
  created_at: number
  created_by: string
  expires_at: number // 0 = never
  max_uses: number // 0 = unlimited
  use_count: number
  revoked: boolean
  status: 'active' | 'expired' | 'exhausted' | 'revoked'
}

// APIToken is a bearer credential for integrations. The token value is only ever
// returned once, at creation.
export interface APIToken {
  id: string
  name: string
  token_prefix: string
  role: 'admin' | 'readonly'
  created_by: string
  created_at: number
  last_used_at: number // 0 = never
  expires_at: number // 0 = never
  // What the token can do now: its role capped by the creator's current role,
  // or '' once the creator's account is gone and the token no longer works.
  effective_role: 'admin' | 'readonly' | ''
}

export interface Site {
  name: string
  description: string
  created_at: number
}

// RevokedNode is a tombstone for a node removed with revocation — its agent is
// refused at re-enrollment until un-revoked.
export interface RevokedNode {
  id: string
  name: string
  revoked_at: number
  revoked_by: string
}

export interface SessionUser {
  id: number
  username: string
  role: string
  source?: string // "local" | "oidc"
  avatar_url?: string // the picture to show: an upload, the IdP's, or none
  can_upload_avatar?: boolean // local accounts; SSO ones when allowed
  has_uploaded_avatar?: boolean
  mfa_enabled?: boolean // two-factor sign-in on (local accounts)
  mfa_required?: boolean // the policy requires it for local accounts
}

// A password sign-in that needs its second factor: enter a code ("verify"), or
// set two-factor sign-in up first because the policy requires it ("setup").
export interface MFAChallenge {
  mfa: 'verify' | 'setup'
  challenge: string
  expires_in: number
}
export const isMFAChallenge = (r: SessionUser | MFAChallenge): r is MFAChallenge => 'mfa' in r

export interface MFASetup {
  secret: string
  uri: string // otpauth:// for the QR code
}

export interface AuthInfo {
  auth_enabled: boolean
  oidc_enabled: boolean
  oidc_unavailable?: boolean // SSO switched on, but its provider failed to load
  password_login_disabled: boolean
  oidc_auto_login: boolean
  cluster_enabled: boolean
  classifier_available: boolean
  classifier_enabled: boolean
  setup_required: boolean
}

// ClientGroup / BlockSchedule mirror resolver.ClientGroup / BlockSchedule:
// domains or categories blocked during a weekly time window (GET/PUT /api/schedules).
export interface ClientGroup {
  name: string
  members: string[] // IPs or CIDR ranges
}

export interface BlockSchedule {
  name: string
  enabled: boolean
  domains?: string[]
  categories?: string[]
  days: number[] // 0 = Sunday … 6 = Saturday
  start: string // "HH:MM"
  end: string // at or before start = runs past midnight; equal = all day
  time_zone?: string
  groups?: string[] // empty = everyone
}

export interface Schedules {
  client_groups: ClientGroup[]
  schedules: BlockSchedule[]
}

// TestQuery* mirror the "Test a query" tool (POST /api/tools/resolve).
export interface TestQueryRecord {
  name: string
  type: string
  ttl: number
  data: string
}

export interface TestQueryAnswer {
  rcode: string
  answer: TestQueryRecord[]
  authority?: TestQueryRecord[]
  ad?: boolean
}

export interface TestQueryResult {
  name: string
  type: string
  node?: string
  site?: string
  ran_on: string
  decision: 'authoritative' | 'rewrite' | 'blocked' | 'forward' | 'error'
  zone?: string
  rewrite?: string
  rewrite_scope?: string
  rewrite_scope_values?: string[]
  rewrite_yielded?: string
  category?: string
  category_block?: boolean
  schedule?: string
  client?: string
  allowed?: boolean
  block_paused?: boolean
  forwarder?: string
  upstream?: string
  rtt_ms?: number
  error?: string
  answer: TestQueryAnswer
  upstream_answer?: TestQueryAnswer
}

// OIDCStatus mirrors auth.OIDCStatus: whether SSO is switched on, whether its
// provider actually loaded, and if not, why (admin-only).
export interface OIDCStatus {
  configured: boolean
  available: boolean
  error?: string
  error_at?: number // unix seconds
  retrying?: boolean
}

// CPSettings mirrors store.CPSettings (control-plane runtime settings). The OIDC
// client secret is write-only: never returned; send empty to keep it unchanged.
export interface OIDCSettings {
  enabled: boolean
  issuer: string
  client_id: string
  client_secret: string
  redirect_url: string
  scopes: string[]
  groups_claim: string
  admin_group: string
  admin_email: string
  disable_password_login: boolean
  auto_login: boolean
  allow_avatar_upload: boolean // SSO users may replace the IdP's picture
}

// SetupCompleteRequest is the first-boot wizard payload. method "local" creates a
// local admin (username+password). method "sso" configures OIDC; break_glass keeps
// a local admin (username+password) alongside SSO as a recovery account.
export interface SetupCompleteRequest {
  method: 'local' | 'sso'
  username?: string
  password?: string
  break_glass?: boolean
  oidc?: OIDCSettings
}
export interface CPSettings {
  oidc: OIDCSettings
  require_approval: boolean
  key_max_age_sec: number
  key_grace_sec: number
  advertise_addr: string
  login_rate_attempts: number
  require_mfa?: boolean // two-factor sign-in mandatory for local accounts
  login_rate_window_sec: number
  // Metrics scrape token: hash is never returned (write-only via generate/clear
  // endpoints); prefix is display-safe.
  metrics_scrape_token_hash: string
  metrics_scrape_token_prefix: string
  query_log: boolean
}
export interface AuditEntry {
  ts: number
  user: string
  action: string
  detail: string
}

export interface ScoreFactor {
  label: string
  detail: string
  delta: number // change to legitimacy (negative = risk, 0 = neutral)
}

export interface Classification {
  domain: string
  category: string
  block: boolean
  status: string // suggested|approved|rejected|auto|clean
  confidence: number
  score: number // legitimacy 0-100 (100 = fully legit, low = risky)
  factors?: ScoreFactor[]
  reason: string
  model: string
  trusted: boolean
  threat: boolean
  note: string // operator review note set when allowing/blocking
  updated_at: number
  // What the domain is (its domain category: social, shopping, …). `category`
  // is the verdict's blocking reason, or "other".
  label?: string
  content_category?: string
}

export interface DomainClient {
  client: string
  name: string // enriched display name (static / rewrite / reverse-DNS)
  source: string // "manual" | "rewrite" | "rdns" | ""
  count: number
  blocked: number
  last_seen: number
}

export interface VMExportSettings {
  enabled: boolean
  url: string
  interval_sec: number
  job: string
  instance: string
  username: string
  password: string
}

export interface VLExportSettings {
  enabled: boolean
  url: string
  interval_sec: number
  username: string
  password: string
}

export interface ClientIdentity {
  name: string // static name / rewrite name / reverse-DNS hostname ("" if unknown)
  source: string // "manual" | "rewrite" | "rdns" | ""
  aliases?: string[] // other names from the same source (several rewrites -> one IP)
}

export interface ClassifierSettings {
  enabled: boolean
  ai_enabled: boolean // master switch for the optional LLM layer
  provider: string // 'openai' (OpenAI-compatible) | 'anthropic'
  endpoint: string
  model: string
  api_key: string
  mode: string // off|suggest|auto
  min_gap_ms: number
  timeout_sec: number
  trusted_list_url: string
  trusted_top_n: number
  trusted_disable_default: boolean
  threat_feeds: string[]
  threat_list_url: string
  threat_disable_default: boolean
  whois_enabled: boolean
  nrd_enabled?: boolean // newly-registered-domains lists (hagezi/nrd)
  netrep_enabled?: boolean // Spamhaus DROP / ASN-DROP + Team Cymru
  ct_enabled?: boolean // Certificate Transparency (crt.sh)
  vt_enabled: boolean
  vt_api_key: string
  abuseipdb_enabled: boolean
  abuseipdb_api_key: string
  opentip_enabled: boolean
  opentip_api_key: string
  exclude_domains?: string[] // never classified, with their subdomains
  ns_check_disabled?: boolean // the nameserver check over DoH (Cloudflare/Quad9)
}

export interface LLMUsageDay {
  day: string
  calls: number
  errors: number
  prompt_tokens: number
  completion_tokens: number
  latency_ms_total: number
}

export interface ThreatFeed {
  key: string
  name: string
  desc: string
  url: string
}

export interface ReputationUsageDay {
  day: string
  service: string // "virustotal" | "abuseipdb" | "opentip"
  calls: number
  errors: number
  rate_limited: number
  remaining: number // -1 = unknown
  limit: number // -1 = unknown
}

export interface WhoisInfo {
  domain: string
  registrar: string
  registrant: string
  created: string
  expires: string
  updated: string
  age_days: number
  status: string[]
  nameservers: string[]
}

export interface ClassifierStatus {
  settings: ClassifierSettings
  counts: Record<string, number>
  trusted_count: number
  threat_count: number
  threat_feed_catalog: ThreatFeed[]
  llm_usage: LLMUsageDay[]
  llm_usage_totals: LLMUsageDay
  reputation_usage: ReputationUsageDay[]
  has_api_key: boolean
  has_vt_key: boolean
  has_abuseipdb_key: boolean
  has_opentip_key: boolean
}

export interface SeriesPoint {
  ts: number
  total: number
  blocked: number
  forwarded: number
  cached: number
  avg_latency_ms: number
}

export interface NodeQueries {
  node: string
  total: number
  blocked: number
}

export interface LatencyPoint {
  ts: number
  overall: number
  by_node: Record<string, number>
}

export interface CategoryCount {
  category: string
  count: number
}

export interface ClientStat {
  client: string
  total: number
  blocked: number
}

export interface DomainStat {
  name: string
  count: number
}

export interface ClientRow {
  client: string
  total: number
  blocked: number
  last_seen: number
}

export interface ClientDetail {
  totals: WindowTotals
  unique_domains: number
  first_seen: number
  last_seen: number
  avg_latency_ms: number
  actions: CategoryCount[]
  categories: CategoryCount[]
  // All traffic by what the domains are (social, shopping, …).
  content: CategoryCount[]
  top_domains: DomainStat[]
  top_blocked: DomainStat[]
}

export interface TypeStat {
  qtype: string
  count: number
}

export interface WindowTotals {
  total: number
  blocked: number
  cached: number
  forwarded: number
  rewritten: number
  errors: number
}

// UpstreamStat is the forwarded queries one upstream answered in the window.
export interface UpstreamStat {
  forwarder: string // conditional forwarder suffix ('' = the default upstreams)
  upstream: string // as configured ('' = an agent too old to report it)
  count: number
  avg_latency_ms: number
}

export interface Insights {
  unique_clients: number
  avg_latency_ms: number
  clients: ClientStat[]
  top_queried: DomainStat[]
  top_blocked: DomainStat[]
  qtypes: TypeStat[]
  by_node: NodeQueries[]
  by_upstream?: UpstreamStat[] // absent from an older control plane
  totals: WindowTotals
}

export interface ForwardGroup {
  suffix: string
  upstreams: string[]
}

export interface CacheSettings {
  enabled: boolean
  max_entries: number
  min_ttl_sec: number
  max_ttl_sec: number
}

export interface User {
  id: number
  username: string
  role: string
  source: string
  avatar_url?: string
  updated_at: number
  mfa_enabled?: boolean
}

export interface List {
  id: number
  name: string
  source: string // "file" | "paste" | "url"
  url: string
  category: string
  enabled: boolean
  interval_sec: number
  last_fetch: number
  last_error: string
  rule_count: number
  updated_at: number
}

export interface Protection {
  paused: boolean
  paused_until: number
  seconds_left: number
}

export interface Settings {
  upstreams: string[]
  forwarders: ForwardGroup[]
  block_response: string
  rate_limit_qpm: number
  dnssec: boolean
  cache: CacheSettings
  // How several upstreams are used: "ordered" (strict failover, the default) or
  // "hedged" (the rest are raced in parallel when the first is slow).
  upstream_strategy: UpstreamStrategy
  // Ordered strategy: how long one upstream may take before the next is tried.
  upstream_timeout_ms: number
  // What is kept about each query (after Pi-hole's privacy levels): 0 everything,
  // 1 hides domains, 2 also replaces clients with daily pseudonyms, 3 keeps only
  // counts. Absent on settings saved before it existed (= 0).
  privacy_level?: number
  // Hours a query keeps full detail before the level applies (0 = at once).
  privacy_detail_hours?: number
  // Levels 1 and 2: hide only domains fewer than this many devices queried that
  // day (k-anonymity for domains); 0 hides every domain.
  privacy_domain_k?: number
}

export type UpstreamStrategy = 'ordered' | 'hedged'

// One process-log line from the control plane's or an agent's in-memory ring.
export interface LogEntry {
  seq: number
  ts: number
  level: string
  msg: string
}

// UNAUTHORIZED is dispatched on window whenever an API call answers 401, so the
// app can check whether the session expired mid-use and show the login screen.
export const UNAUTHORIZED = 'mazedns:unauthorized'

// failure turns a non-2xx response into an Error carrying the API's message.
// statusText is empty over HTTP/2, so fall back to the status code.
async function failure(r: Response): Promise<Error> {
  if (r.status === 401 && !r.url.includes('/api/auth/')) window.dispatchEvent(new Event(UNAUTHORIZED))
  const body = await r.json().catch(() => ({}))
  return new Error(body.error || r.statusText || `HTTP ${r.status}`)
}

async function j<T>(r: Response): Promise<T> {
  if (!r.ok) throw await failure(r)
  return r.json() as Promise<T>
}

// ok handles empty-body (204) responses, throwing the API error message on failure.
async function ok(r: Response): Promise<void> {
  if (!r.ok) throw await failure(r)
}

const AUTH_TIMEOUT_MS = 10_000

const jsonHeaders = { 'Content-Type': 'application/json' }

const nodesParam = (nodes?: string[]) =>
  nodes && nodes.length ? `&nodes=${nodes.map(encodeURIComponent).join(',')}` : ''

export const api = {
  // first-boot setup wizard
  setupStatus: () => fetch('/api/setup/status').then(j<{ setup_required: boolean }>),
  setupComplete: (body: SetupCompleteRequest) =>
    fetch('/api/setup/complete', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify(body),
    }).then(j<{ username: string; role: string; authenticated: boolean }>),
  // control-plane runtime settings
  cpSettings: () =>
    fetch('/api/settings/cp').then(
      j<{
        settings: CPSettings
        oidc_has_client_secret: boolean
        has_metrics_scrape_token: boolean
        oidc_status?: OIDCStatus
        // How long a sign-in lasts (MAZEDNS_SESSION_TTL), read-only.
        session_ttl_sec?: number
      }>,
    ),
  saveCPSettings: (s: CPSettings) =>
    fetch('/api/settings/cp', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify(s) }).then(
      j<{
        settings: CPSettings
        oidc_has_client_secret: boolean
        has_metrics_scrape_token: boolean
        oidc_status?: OIDCStatus
      }>,
    ),
  generateMetricsToken: () =>
    fetch('/api/settings/metrics-token', { method: 'POST', headers: jsonHeaders }).then(
      j<{ token: string; prefix: string }>,
    ),
  clearMetricsToken: () =>
    fetch('/api/settings/metrics-token', { method: 'DELETE' }).then((r) => {
      if (!r.ok) throw new Error('failed to clear token')
    }),
  settingsAudit: () => fetch('/api/settings/audit').then(j<AuditEntry[]>),
  apiTokens: () => fetch('/api/tokens').then(j<APIToken[]>),
  createAPIToken: (name: string, role: string, expires_at: number) =>
    fetch('/api/tokens', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ name, role, expires_at }),
    }).then(j<APIToken & { token: string }>),
  deleteAPIToken: (id: string) => fetch(`/api/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }).then(ok),
  // auth
  // authInfo and me decide what the UI shows while it loads: a request that
  // hangs has to fail, or the page would wait for it forever.
  authInfo: () => fetch('/api/auth/info', { signal: AbortSignal.timeout(AUTH_TIMEOUT_MS) }).then(j<AuthInfo>),
  me: async (): Promise<SessionUser | null> => {
    const r = await fetch('/api/auth/me', { signal: AbortSignal.timeout(AUTH_TIMEOUT_MS) })
    if (r.status === 401) return null
    return j<SessionUser>(r)
  },
  login: (username: string, password: string) =>
    fetch('/api/auth/login', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ username, password }) }).then(
      j<SessionUser | MFAChallenge>,
    ),
  // Two-factor sign-in. challenge is set during a password sign-in (from login),
  // left out when a signed-in user manages their own.
  mfaVerify: (challenge: string, code: string) =>
    fetch('/api/auth/mfa/verify', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ challenge, code }) }).then(
      j<SessionUser>,
    ),
  mfaSetup: (challenge?: string) =>
    fetch('/api/auth/mfa/setup', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ challenge }) }).then(
      j<MFASetup>,
    ),
  mfaEnable: (code: string, challenge?: string) =>
    fetch('/api/auth/mfa/enable', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ code, challenge }) }).then(
      j<{ recovery_codes: string[]; user?: SessionUser }>,
    ),
  mfaDisable: (password: string, code: string) =>
    fetch('/api/auth/mfa/disable', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ password, code }) }).then(ok),
  mfaRecoveryCodes: (code: string) =>
    fetch('/api/auth/mfa/recovery-codes', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ code }) }).then(
      j<{ recovery_codes: string[] }>,
    ),
  logout: () => fetch('/api/auth/logout', { method: 'POST' }),
  setAvatar: (image: string) =>
    fetch('/api/auth/avatar', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify({ image }) }).then(j<{ avatar_url: string }>),
  removeAvatar: () => fetch('/api/auth/avatar', { method: 'DELETE' }).then(j<{ avatar_url: string }>),
  changePassword: (current_password: string, new_password: string) =>
    fetch('/api/auth/password', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ current_password, new_password }),
    }).then(ok),

  // user management (admin)
  users: () => fetch('/api/users').then(j<User[]>),
  createUser: (username: string, password: string, role: string) =>
    fetch('/api/users', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ username, password, role }) }).then(
      j<User>,
    ),
  setUserRole: (id: number, role: string) =>
    fetch(`/api/users/${id}/role`, { method: 'PUT', headers: jsonHeaders, body: JSON.stringify({ role }) }).then(ok),
  resetUserPassword: (id: number, password: string) =>
    fetch(`/api/users/${id}/password`, { method: 'PUT', headers: jsonHeaders, body: JSON.stringify({ password }) }).then(ok),
  deleteUser: (id: number) => fetch(`/api/users/${id}`, { method: 'DELETE' }).then(ok),
  resetUserMFA: (id: number) => fetch(`/api/users/${id}/mfa`, { method: 'DELETE' }).then(ok),

  // data: the statistics reads take a signal, because the control plane stops
  // the query of a request that is aborted.
  stats: () => fetch('/api/stats').then(j<Stats>),
  timeseries: (hours = 24, nodes?: string[], signal?: AbortSignal) =>
    fetch(`/api/stats/timeseries?hours=${hours}${nodesParam(nodes)}`, { signal }).then(j<{ step: number; points: SeriesPoint[] }>),
  categories: (hours = 24, nodes?: string[]) =>
    fetch(`/api/stats/categories?hours=${hours}${nodesParam(nodes)}`).then(j<CategoryCount[]>),
  categoryTraffic: (hours = 24, nodes?: string[], signal?: AbortSignal) =>
    fetch(`/api/stats/category-traffic?hours=${hours}${nodesParam(nodes)}`, { signal }).then(j<ContentCount[]>),
  categoryList: () => fetch('/api/categories').then(j<CategoryList>),
  domainCategory: (domain: string) =>
    fetch(`/api/categories/domain?domain=${encodeURIComponent(domain)}`).then(j<DomainCategory>),
  setCategoryOverride: (domain: string, category: string) =>
    fetch('/api/categories/override', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify({ domain, category }) }).then(
      j<DomainCategory>,
    ),
  clearCategoryOverride: (domain: string) =>
    fetch(`/api/categories/override?domain=${encodeURIComponent(domain)}`, { method: 'DELETE' }).then(ok),
  setBlockedCategories: (categories: string[]) =>
    fetch('/api/categories/blocked', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify({ categories }) }).then(
      j<{ categories: string[] }>,
    ),
  insights: (hours = 24, nodes?: string[], signal?: AbortSignal) =>
    fetch(`/api/stats/insights?hours=${hours}${nodesParam(nodes)}`, { signal }).then(j<Insights>),
  topDomains: (hours = 24, nodes?: string[], signal?: AbortSignal) =>
    fetch(`/api/stats/top-domains?hours=${hours}${nodesParam(nodes)}`, { signal }).then(
      j<{ top_queried: DomainStat[]; top_blocked: DomainStat[] }>,
    ),
  clientList: (hours = 24, nodes?: string[], limit = 200, signal?: AbortSignal) =>
    fetch(`/api/clients?hours=${hours}&limit=${limit}${nodesParam(nodes)}`, { signal }).then(j<{ clients: ClientRow[] }>),
  clientDetail: (client: string, hours = 24, nodes?: string[], signal?: AbortSignal) =>
    fetch(`/api/clients/detail?client=${encodeURIComponent(client)}&hours=${hours}${nodesParam(nodes)}`, { signal }).then(
      j<ClientDetail>,
    ),
  setClientName: (client: string, name: string) =>
    fetch('/api/clients/name', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify({ client, name }) }).then(j),
  latency: (hours = 24, nodes?: string[], signal?: AbortSignal) =>
    fetch(`/api/stats/latency?hours=${hours}${nodesParam(nodes)}`, { signal }).then(
      j<{ step: number; nodes: string[]; points: LatencyPoint[] }>,
    ),
  queryLog: (
    opts: {
      limit?: number
      offset?: number
      search?: string
      nodes?: string[]
      action?: string
      qtype?: string
      category?: string
      content?: string
      upstream?: string
      forwarder?: string
      sort?: string
      desc?: boolean
      hours?: number
    } = {},
    signal?: AbortSignal,
  ) => {
    const p = new URLSearchParams({ limit: String(opts.limit ?? 50), offset: String(opts.offset ?? 0) })
    if (opts.hours) p.set('hours', String(opts.hours))
    if (opts.search) p.set('search', opts.search)
    if (opts.action) p.set('action', opts.action)
    if (opts.qtype) p.set('qtype', opts.qtype)
    if (opts.category) p.set('category', opts.category)
    if (opts.content) p.set('content', opts.content)
    if (opts.upstream) p.set('upstream', opts.upstream)
    if (opts.forwarder) p.set('forwarder', opts.forwarder)
    if (opts.sort) p.set('sort', opts.sort)
    if (opts.desc) p.set('desc', 'true')
    if (opts.nodes && opts.nodes.length) p.set('nodes', opts.nodes.join(','))
    return fetch(`/api/querylog?${p.toString()}`, { signal }).then(j<{ entries: QueryLogEntry[]; total: number }>)
  },

  rules: () => fetch('/api/rules').then(j<Rule[]>),
  addRule: (action: string, domain: string, category: string) =>
    fetch('/api/rules', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ action, domain, category }) }).then(j),
  importRules: (text: string, category: string) =>
    fetch('/api/rules/import', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ text, category }) }).then(j<{ imported: number }>),
  deleteRule: (id: number) => fetch(`/api/rules/${id}`, { method: 'DELETE' }).then(ok),

  settings: () => fetch('/api/settings').then(j<Settings>),
  // Ask every resolver to empty its DNS cache (applied on its next sync).
  flushCache: () => fetch('/api/cache/flush', { method: 'POST' }).then(j<{ cache_flush: number }>),
  saveSettings: (s: Settings) =>
    fetch('/api/settings', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify(s) }).then(j<Settings>),

  exportConfig: async (): Promise<Blob> => {
    const r = await fetch('/api/config/export')
    if (!r.ok) {
      const body = await r.json().catch(() => ({}))
      throw new Error(body.error || r.statusText)
    }
    return r.blob()
  },
  importConfig: (bundle: unknown, mode: 'merge' | 'replace') =>
    fetch(`/api/config/import?mode=${mode}`, { method: 'POST', headers: jsonHeaders, body: JSON.stringify(bundle) }).then(
      j<{ mode: string; rules: number; rewrites: number; settings: boolean }>,
    ),

  // managed lists
  lists: () => fetch('/api/lists').then(j<List[]>),
  listRules: (id: number) => fetch(`/api/lists/${id}/rules`).then(j<Rule[]>),
  importList: (name: string, category: string, text: string, source: 'file' | 'paste') =>
    fetch('/api/lists/import', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ name, category, text, source }),
    }).then(j<{ id: number; name: string; imported: number }>),
  addUrlList: (name: string, url: string, category: string, interval_minutes: number) =>
    fetch('/api/lists/url', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ name, url, category, interval_minutes }),
    }).then(j<List>),
  refreshList: (id: number) => fetch(`/api/lists/${id}/refresh`, { method: 'POST' }).then(j<List>),
  updateList: (id: number, patch: { enabled?: boolean; interval_minutes?: number }) =>
    fetch(`/api/lists/${id}`, { method: 'PUT', headers: jsonHeaders, body: JSON.stringify(patch) }).then(j<List>),
  deleteList: (id: number) => fetch(`/api/lists/${id}`, { method: 'DELETE' }).then(ok),

  // protection (global block pause)
  protection: () => fetch('/api/protection').then(j<Protection>),
  disableProtection: (seconds: number) =>
    fetch('/api/protection/disable', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ seconds }) }).then(
      j<Protection>,
    ),
  enableProtection: () => fetch('/api/protection/enable', { method: 'POST' }).then(j<Protection>),

  rewrites: () => fetch('/api/rewrites').then(j<Rewrite[]>),
  addRewrite: (domain: string, rrtype: string, value: string, scopeType = 'all', scopeValues: string[] = []) =>
    fetch('/api/rewrites', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ domain, rrtype, value, scope_type: scopeType, scope_values: scopeValues }),
    }).then(j),
  updateRewrite: (id: number, value: string, enabled: boolean, scopeType: string, scopeValues: string[]) =>
    fetch(`/api/rewrites/${id}`, {
      method: 'PUT',
      headers: jsonHeaders,
      body: JSON.stringify({ value, enabled, scope_type: scopeType, scope_values: scopeValues }),
    }).then(j),
  deleteRewrite: (id: number) => fetch(`/api/rewrites/${id}`, { method: 'DELETE' }).then(ok),
  // Turns a row an integration owns into a manual one.
  detachRewrite: (id: number) => fetch(`/api/rewrites/${id}/detach`, { method: 'POST' }).then(j<Rewrite>),

  // Centrally-managed conditional forwarders (pushed to agents via the snapshot).
  forwarders: () => fetch('/api/forwarders').then(j<Forwarder[]>),
  addForwarder: (suffix: string, upstreams: string[], scopeType = 'all', scopeValues: string[] = []) =>
    fetch('/api/forwarders', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ suffix, upstreams, scope_type: scopeType, scope_values: scopeValues }),
    }).then(j),
  updateForwarder: (id: number, upstreams: string[], enabled: boolean, scopeType: string, scopeValues: string[]) =>
    fetch(`/api/forwarders/${id}`, {
      method: 'PUT',
      headers: jsonHeaders,
      body: JSON.stringify({ upstreams, enabled, scope_type: scopeType, scope_values: scopeValues }),
    }).then(j),
  deleteForwarder: (id: number) => fetch(`/api/forwarders/${id}`, { method: 'DELETE' }).then(ok),

  // LLM classifier
  classifier: () => fetch('/api/classifier').then(j<ClassifierStatus>),
  saveClassifierSettings: (s: ClassifierSettings) =>
    fetch('/api/classifier/settings', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify(s) }).then(j<ClassifierSettings>),
  testClassifier: (s: ClassifierSettings) =>
    fetch('/api/classifier/test', { method: 'POST', headers: jsonHeaders, body: JSON.stringify(s) }).then(
      j<{ ok: boolean; error?: string; domain?: string; category?: string; confidence?: number; reason?: string }>,
    ),
  setClassifierMode: (mode: string) =>
    fetch('/api/classifier/mode', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify({ mode }) }).then(j),
  classifierList: (list: 'trusted' | 'threat', search = '', limit = 200) => {
    const p = new URLSearchParams({ list, limit: String(limit) })
    if (search) p.set('search', search)
    return fetch(`/api/classifier/list?${p.toString()}`).then(j<{ count: number; domains: string[] }>)
  },
  classifications: (status = '', limit = 25, offset = 0, search = '') => {
    const p = new URLSearchParams({ limit: String(limit), offset: String(offset) })
    if (status) p.set('status', status)
    if (search) p.set('search', search)
    return fetch(`/api/classifications?${p.toString()}`).then(j<Classification[]>)
  },
  decideClassification: (
    domain: string,
    decision: 'approve' | 'reject' | 'dismiss',
    category = '',
    note = '',
  ) =>
    fetch('/api/classifications/decision', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ domain, decision, category, note }),
    }).then(j),
  clearClassifications: () => fetch('/api/classifications', { method: 'DELETE' }).then(j<{ deleted: number }>),
  whois: (domain: string) =>
    fetch(`/api/classifier/whois?domain=${encodeURIComponent(domain)}`).then(
      j<{ ok: boolean; off?: boolean; error?: string; domain?: string; whois?: WhoisInfo }>,
    ),
  domainClients: (domain: string) =>
    fetch(`/api/classifier/clients?domain=${encodeURIComponent(domain)}`).then(
      j<{ domain: string; clients: DomainClient[]; since: number }>,
    ),

  // Resolve client IPs to identities (static / rewrite / reverse-DNS), batched.
  resolveClients: (ips: string[]) =>
    fetch(`/api/clients/resolve?ips=${encodeURIComponent(ips.join(','))}`).then(j<Record<string, ClientIdentity>>),

  // VictoriaMetrics metrics export
  metricsExport: () =>
    fetch('/api/metrics/export').then(j<{ settings: VMExportSettings; has_password: boolean }>),
  saveMetricsExport: (s: VMExportSettings) =>
    fetch('/api/metrics/export', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify(s) }).then(
      j<VMExportSettings>,
    ),
  logsExport: () =>
    fetch('/api/logs/export').then(j<{ settings: VLExportSettings; has_password: boolean }>),
  saveLogsExport: (s: VLExportSettings) =>
    fetch('/api/logs/export', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify(s) }).then(
      j<VLExportSettings>,
    ),

  // Per-node internal DNS resolvers (reverse-DNS for internal clients)
  reverseDns: () =>
    fetch('/api/reverse-dns').then(j<{ resolvers: Record<string, string>; nodes: string[] }>),
  saveReverseDns: (resolvers: Record<string, string>) =>
    fetch('/api/reverse-dns', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify({ resolvers }) }).then(
      j<{ resolvers: Record<string, string> }>,
    ),

  // cluster
  clusterNodes: () => fetch('/api/cluster/nodes').then(j<Node[]>),
  updates: (refresh = false) => fetch(`/api/updates${refresh ? '?refresh=1' : ''}`).then(j<UpdateStatus>),
  // Control plane's own release version, the release its agent code comes from
  // (agents older than that are out of date) and the current replicated-config
  // version (the rules hash agents should carry).
  serverVersion: () => fetch('/api/version').then(j<{ version: string; agent_build?: string; config_version: string }>),
  addNode: (name: string) =>
    fetch('/api/cluster/nodes', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ name }) }).then(j<{ id: string; name: string; key: string }>),
  renewNodeKey: (id: string) =>
    fetch(`/api/cluster/nodes/${encodeURIComponent(id)}/key`, { method: 'POST' }).then(j<{ id: string; key: string }>),
  deleteNode: (id: string, revoke = true) =>
    fetch(`/api/cluster/nodes/${encodeURIComponent(id)}?revoke=${revoke}`, { method: 'DELETE' }).then(ok),
  listRevoked: () => fetch('/api/cluster/revoked').then(j<RevokedNode[]>),
  unrevokeNode: (id: string) => fetch(`/api/cluster/revoked/${encodeURIComponent(id)}`, { method: 'DELETE' }).then(ok),
  // Permanently delete a revoked agent's record (audited as a purge, not an
  // un-revoke; the agent is no longer blocked from re-joining, but re-joining
  // still requires a valid enrollment key).
  purgeRevokedNode: (id: string) =>
    fetch(`/api/cluster/revoked/${encodeURIComponent(id)}?forever=true`, { method: 'DELETE' }).then(ok),
  // Process logs: source is 'control-plane' (default) or a node id.
  processLogs: (opts: { source?: string; level?: string; search?: string; limit?: number } = {}) => {
    const p = new URLSearchParams()
    if (opts.source) p.set('source', opts.source)
    if (opts.level) p.set('level', opts.level)
    if (opts.search) p.set('search', opts.search)
    if (opts.limit) p.set('limit', String(opts.limit))
    return fetch(`/api/logs?${p}`).then(j<{ entries: LogEntry[] }>)
  },
  renameNode: (id: string, name: string) =>
    fetch(`/api/cluster/nodes/${encodeURIComponent(id)}/name`, {
      method: 'PUT',
      headers: jsonHeaders,
      body: JSON.stringify({ name }),
    }).then(j),
  setNodeMaintenance: (id: string, on: boolean) =>
    fetch(`/api/cluster/nodes/${encodeURIComponent(id)}/maintenance`, {
      method: 'PUT',
      headers: jsonHeaders,
      body: JSON.stringify({ on }),
    }).then(j),
  approveNode: (id: string, approved: boolean) =>
    fetch(`/api/cluster/nodes/${encodeURIComponent(id)}/approve`, {
      method: 'PUT',
      headers: jsonHeaders,
      body: JSON.stringify({ approved }),
    }).then(j),
  // enrollment keys (UI-managed)
  enrollKeys: () => fetch('/api/cluster/enroll-keys').then(j<EnrollKey[]>),
  createEnrollKey: (name: string, ttl_hours: number, max_uses: number) =>
    fetch('/api/cluster/enroll-keys', {
      method: 'POST',
      headers: jsonHeaders,
      body: JSON.stringify({ name, ttl_hours, max_uses }),
    }).then(j<{ id: string; name: string; key: string; key_prefix: string; expires_at: number; max_uses: number }>),
  revokeEnrollKey: (id: string) => fetch(`/api/cluster/enroll-keys/${encodeURIComponent(id)}`, { method: 'DELETE' }).then(ok),
  // Permanently delete a revoked, expired or exhausted key (active keys are refused).
  deleteEnrollKey: (id: string) =>
    fetch(`/api/cluster/enroll-keys/${encodeURIComponent(id)}?forever=true`, { method: 'DELETE' }).then(ok),
  clusterSites: () => fetch('/api/cluster/sites').then(j<Site[]>),
  schedules: () => fetch('/api/schedules').then(j<Schedules>),
  saveSchedules: (body: Schedules) =>
    fetch('/api/schedules', { method: 'PUT', headers: jsonHeaders, body: JSON.stringify(body) }).then(j<Schedules>),
  testQuery: (q: {
    name: string
    type: string
    node?: string
    site?: string
    client?: string
    dnssec?: boolean
    forward_blocked?: boolean
  }) =>
    fetch('/api/tools/resolve', { method: 'POST', headers: jsonHeaders, body: JSON.stringify(q) }).then(j<TestQueryResult>),
  createSite: (name: string, description = '') =>
    fetch('/api/cluster/sites', { method: 'POST', headers: jsonHeaders, body: JSON.stringify({ name, description }) }).then(j),
  updateSite: (name: string, newName: string, description: string) =>
    fetch(`/api/cluster/sites/${encodeURIComponent(name)}`, {
      method: 'PUT',
      headers: jsonHeaders,
      body: JSON.stringify({ name: newName, description }),
    }).then(j),
  deleteSite: (name: string) => fetch(`/api/cluster/sites/${encodeURIComponent(name)}`, { method: 'DELETE' }).then(j),
  setNodeSite: (id: string, site: string, role: string) =>
    fetch(`/api/cluster/nodes/${encodeURIComponent(id)}/site`, {
      method: 'PUT',
      headers: jsonHeaders,
      body: JSON.stringify({ site, role }),
    }).then(j),
}
