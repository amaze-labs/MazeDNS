// Package api serves the MazeDNS HTTP control plane, web UI, and Prometheus metrics.
package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/IPMaze/MazeDNS/internal/auth"
	"github.com/IPMaze/MazeDNS/internal/categories"
	"github.com/IPMaze/MazeDNS/internal/classifier"
	"github.com/IPMaze/MazeDNS/internal/clientname"
	"github.com/IPMaze/MazeDNS/internal/cluster"
	"github.com/IPMaze/MazeDNS/internal/filter"
	"github.com/IPMaze/MazeDNS/internal/lists"
	"github.com/IPMaze/MazeDNS/internal/metrics"
	"github.com/IPMaze/MazeDNS/internal/privacy"
	"github.com/IPMaze/MazeDNS/internal/resolver"
	"github.com/IPMaze/MazeDNS/internal/ruleimport"
	"github.com/IPMaze/MazeDNS/internal/store"
	"github.com/IPMaze/MazeDNS/internal/updates"
	"github.com/IPMaze/MazeDNS/internal/version"
	"github.com/IPMaze/MazeDNS/web"
)

const (
	roleReadonly    = "readonly"
	roleAdmin       = "admin"
	oidcStateCookie = "mazedns_oidc_state"
)

// Server is the HTTP API server.
type Server struct {
	store               *store.Store
	ingest              queryLogIngest // shipped query logs wait here for one coalesced write (nil = write each batch)
	res                 *resolver.Resolver
	reload              func() error
	refresher           *lists.Refresher
	auth                *auth.Manager
	authEnabled         bool
	clusterEnabled      bool
	http                *http.Server
	statsCache          *ttlCache
	classifierAvailable bool // master only — classifier endpoints/tab are offered
	cls                 classifierStatus
	enqueue             func(store.QueryLogEntry) // feed classifier from ingested agent logs (may be nil)
	enricher            *clientname.Enricher
	categorizer         *classifier.Categorizer // nil = domain categories off
	ingested            atomic.Int64            // query-log entries received from agents
	requireApproval     bool                    // hold self-enrolled agents until an admin approves
	keyMaxAge           time.Duration           // rotate a node's key once it exceeds this age (0 = disabled)
	keyGrace            time.Duration           // overlap window a rotated-out node key stays valid
	joinTokenHash       string                  // hash of the configured deprecated join_token ("" = none); see SetJoinToken
	// Login rate limiting (finding #2). loginRate keys fixed windows by IP and by
	// username; the limits are live-applied from CPSettings via applyCPSettings.
	loginRate *keyedLimiter
	// mfaRate limits TOTP code guesses per account (mfa.go). It is its own
	// limiter: keyedLimiter drops windows older than the caller's window, so
	// sharing loginRate would let a login call (shorter window) reset it.
	mfaRate       *keyedLimiter
	loginLimitMu  sync.RWMutex
	loginAttempts int
	loginWindow   time.Duration
	// First-boot setup mode (see setup.go). setupDone defaults true (no gating); main
	// calls EnableSetupMode to open the wizard on a fresh, admin-less control plane.
	setupDone atomic.Bool
	setupRate setupLimiter
	// rebuildOIDC swaps the running OIDC provider when SSO settings change (nil =
	// unsupported). Set by main, which owns the config→provider construction.
	rebuildOIDC func(store.OIDCSettings) error
	// catDB is the category database (control plane only) the "Test a query"
	// tool checks category blocks against; testQueryLimit rate-limits that tool
	// per user.
	catDB          *categories.Holder
	testQueryLimit userLimiter
	// procLogs holds recent process-log lines: the control plane's own slog ring
	// plus one shipped ring per agent (see logs.go).
	procLogs *procLogStore
	// live fans agents' streamed queries out to the Live view (see live.go).
	live    *liveHub
	priv    *privacy.Anonymizer
	updates *updates.Checker // nil = no update checks (agents)
}

// SetClusterEnrollment configures agent self-enrollment and per-node key rotation.
// requireApproval holds newly-joined agents until an admin approves them; keyMaxAge
// is the age after which the control plane rotates a node's key on its next poll
// (0 disables periodic rotation); keyGrace is how long the previous key stays valid
// after a rotation (the zero-downtime overlap). Enrollment secrets are UI-managed
// keys in the enroll_keys table, not a static config token.
func (s *Server) SetClusterEnrollment(requireApproval bool, keyMaxAge, keyGrace time.Duration) {
	s.requireApproval = requireApproval
	s.keyMaxAge = keyMaxAge
	if keyGrace <= 0 {
		keyGrace = 15 * time.Minute
	}
	s.keyGrace = keyGrace
}

// SetJoinToken records the configured deprecated join_token, which is re-imported
// as an enrollment key on every boot: its row must not be hard-deleted while the
// token is still configured, or the next restart would bring it back as active.
func (s *Server) SetJoinToken(token string) {
	if token = strings.TrimSpace(token); token != "" {
		s.joinTokenHash = hashKey(token)
	}
}

// classifierStatus exposes the classifier worker's runtime state to the API
// (list sizes, list search, WHOIS) without coupling to the concrete worker.
type classifierStatus interface {
	TrustedCount() int
	ThreatCount() int
	TrustedSearch(q string, limit int) []string
	ThreatSearch(q string, limit int) []string
	Whois(ctx context.Context, domain string) (classifier.WhoisInfo, error)
	Excluded(name string) bool // kept private: never looked up
}

// QueryLogIngested is how many query-log entries agents have shipped since start.
func (s *Server) QueryLogIngested() int64 { return s.ingested.Load() }

// SetClassifierStatus wires the running classifier worker into the API.
func (s *Server) SetClassifierStatus(cs classifierStatus) { s.cls = cs }

// SetClassifierEnqueue wires the classifier's enqueue hook so domains arriving in
// agents' shipped query logs are fed to the classifier. On the control plane no
// DNS is served locally, so this ingest path is the classifier's source of newly
// seen domains.
func (s *Server) SetClassifierEnqueue(fn func(e store.QueryLogEntry)) { s.enqueue = fn }

// SetPrivacy wires the query-log privacy level into ingest (a nil Anonymizer
// keeps everything).
func (s *Server) SetPrivacy(a *privacy.Anonymizer) { s.priv = a }

// queryLogIngest takes the query-log batches resolvers ship
// (store.IngestBuffer).
type queryLogIngest interface {
	Add(node string, entries []store.QueryLogEntry) error
}

// SetIngestBuffer makes shipped query logs wait in buf, which writes every
// resolver's batches in one transaction per interval (see store.IngestBuffer).
func (s *Server) SetIngestBuffer(buf *store.IngestBuffer) { s.ingest = buf }

// SetEnricher wires the running client-name enricher into the API.
func (s *Server) SetEnricher(e *clientname.Enricher) { s.enricher = e }

// New constructs the HTTP server. In worker mode only /healthz and /metrics are
// served; in master mode the control-plane API and web UI are mounted, plus the
// cluster endpoints when clusterEnabled. reload rebuilds the resolver policy
// after every mutation.
func New(addr string, st *store.Store, res *resolver.Resolver, m *metrics.Metrics, reload func() error, refresher *lists.Refresher, authMgr *auth.Manager, authEnabled, worker, clusterEnabled bool) *Server {
	s := &Server{store: st, res: res, reload: reload, refresher: refresher, auth: authMgr, authEnabled: authEnabled, clusterEnabled: clusterEnabled, statsCache: newTTLCache(statsTTL), classifierAvailable: !worker, procLogs: newProcLogStore(), live: newLiveHub()}
	s.testQueryLimit = userLimiter{limit: testQueryLimit, window: testQueryWindow}
	s.setupDone.Store(true) // no gating unless main calls EnableSetupMode
	// Login rate limiting seeded to the default; live-updated via applyCPSettings.
	s.loginRate = newKeyedLimiter()
	s.mfaRate = newKeyedLimiter()
	s.loginAttempts = defaultLoginRateAttempts
	s.loginWindow = defaultLoginRateWindow
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", s.health)
	mux.Handle("GET /metrics", s.metricsAuth(m.Handler()))

	if !worker {
		// First-boot setup wizard (guarded; see setup.go).
		mux.HandleFunc("GET /api/setup/status", s.setupStatus)
		mux.HandleFunc("POST /api/setup/complete", s.setupComplete)

		// Auth endpoints (open).
		mux.HandleFunc("GET /api/auth/info", s.authInfo)
		mux.HandleFunc("POST /api/auth/login", s.login)
		mux.HandleFunc("POST /api/auth/logout", s.logout)
		// Second factor of a password sign-in: the challenge from /login stands in
		// for a session until a code is accepted.
		mux.HandleFunc("POST /api/auth/mfa/verify", s.mfaVerify)
		mux.HandleFunc("POST /api/auth/mfa/setup", s.mfaSetup)
		mux.HandleFunc("POST /api/auth/mfa/enable", s.mfaEnable)
		mux.HandleFunc("GET /api/auth/me", s.me)
		mux.HandleFunc("GET /api/auth/oidc/login", s.oidcLogin)
		mux.HandleFunc("GET /api/auth/oidc/callback", s.oidcCallback)

		// Data endpoints (protected: readonly may GET, admin may mutate). Routes
		// wrapped in requireRole also accept an API token of the right role;
		// requireSession routes (users, tokens, auth/SSO settings, credentials,
		// config backup, cluster membership) are console-session only.
		mux.HandleFunc("GET /api/stats", s.requireRole(roleReadonly, s.getStats))
		// The windowed aggregations are cached briefly (see ttlCache) so frequent
		// polling and multiple widgets don't recompute the same query_log slice.
		mux.HandleFunc("GET /api/stats/timeseries", s.requireRole(roleReadonly, s.cached(s.getTimeSeries)))
		mux.HandleFunc("GET /api/stats/categories", s.requireRole(roleReadonly, s.cached(s.getCategories)))
		// Query volume by what the domains are (social, shopping, …).
		mux.HandleFunc("GET /api/stats/category-traffic", s.requireRole(roleReadonly, s.cached(s.getContentTraffic)))
		// Domain categories: the taxonomy and database status, a domain's
		// category, operator overrides, and the categories blocked network-wide.
		mux.HandleFunc("GET /api/categories", s.requireRole(roleReadonly, s.getCategoryList))
		mux.HandleFunc("GET /api/categories/domain", s.requireRole(roleReadonly, s.getDomainCategory))
		mux.HandleFunc("PUT /api/categories/override", s.requireRole(roleAdmin, s.putCategoryOverride))
		mux.HandleFunc("DELETE /api/categories/override", s.requireRole(roleAdmin, s.deleteCategoryOverride))
		mux.HandleFunc("PUT /api/categories/blocked", s.requireRole(roleAdmin, s.putBlockedCategories))
		mux.HandleFunc("GET /api/schedules", s.requireRole(roleReadonly, s.getSchedules))
		mux.HandleFunc("PUT /api/schedules", s.requireRole(roleAdmin, s.putSchedules))
		mux.HandleFunc("GET /api/stats/insights", s.requireRole(roleReadonly, s.cached(s.getInsights)))
		mux.HandleFunc("GET /api/stats/latency", s.requireRole(roleReadonly, s.cached(s.getLatency)))
		mux.HandleFunc("GET /api/stats/top-domains", s.requireRole(roleReadonly, s.cached(s.getTopDomains)))
		mux.HandleFunc("GET /api/querylog", s.requireRole(roleReadonly, s.getQueryLog))
		mux.HandleFunc("GET /api/querylog/stream", s.requireRole(roleReadonly, s.streamQueryLog))
		mux.HandleFunc("GET /api/rules", s.requireRole(roleReadonly, s.listRules))
		mux.HandleFunc("POST /api/rules", s.requireRole(roleAdmin, s.addRule))
		mux.HandleFunc("POST /api/rules/import", s.requireRole(roleAdmin, s.importRules))
		mux.HandleFunc("DELETE /api/rules/{id}", s.requireRole(roleAdmin, s.deleteRule))
		mux.HandleFunc("GET /api/rewrites", s.requireRole(roleReadonly, s.listRewrites))
		// "Test a query": changes nothing, so readonly may use it (rate-limited).
		mux.HandleFunc("POST /api/tools/resolve", s.requireRole(roleReadonly, s.testQuery))
		mux.HandleFunc("POST /api/rewrites", s.requireRole(roleAdmin, s.addRewrite))
		mux.HandleFunc("PUT /api/rewrites/{id}", s.requireRole(roleAdmin, s.updateRewrite))
		mux.HandleFunc("DELETE /api/rewrites/{id}", s.requireRole(roleAdmin, s.deleteRewrite))
		mux.HandleFunc("POST /api/rewrites/{id}/detach", s.requireRole(roleAdmin, s.detachRewrite))
		mux.HandleFunc("GET /api/forwarders", s.requireRole(roleReadonly, s.listForwarders))
		mux.HandleFunc("POST /api/forwarders", s.requireRole(roleAdmin, s.addForwarder))
		mux.HandleFunc("PUT /api/forwarders/{id}", s.requireRole(roleAdmin, s.updateForwarder))
		mux.HandleFunc("DELETE /api/forwarders/{id}", s.requireRole(roleAdmin, s.deleteForwarder))

		// Managed lists + global block-pause ("protection").
		mux.HandleFunc("GET /api/lists", s.requireRole(roleReadonly, s.listLists))
		mux.HandleFunc("POST /api/lists/import", s.requireRole(roleAdmin, s.importList))
		mux.HandleFunc("POST /api/lists/url", s.requireRole(roleAdmin, s.addURLList))
		mux.HandleFunc("GET /api/lists/{id}/rules", s.requireRole(roleReadonly, s.listRulesForList))
		mux.HandleFunc("POST /api/lists/{id}/refresh", s.requireRole(roleAdmin, s.refreshList))
		mux.HandleFunc("PUT /api/lists/{id}", s.requireRole(roleAdmin, s.updateList))
		mux.HandleFunc("DELETE /api/lists/{id}", s.requireRole(roleAdmin, s.deleteList))
		mux.HandleFunc("GET /api/protection", s.requireRole(roleReadonly, s.getProtection))
		mux.HandleFunc("POST /api/protection/disable", s.requireRole(roleAdmin, s.disableProtection))
		mux.HandleFunc("POST /api/protection/enable", s.requireRole(roleAdmin, s.enableProtection))

		// LLM domain classifier.
		mux.HandleFunc("GET /api/classifier", s.requireRole(roleReadonly, s.getClassifier))
		mux.HandleFunc("GET /api/classifier/list", s.requireRole(roleReadonly, s.getList))
		mux.HandleFunc("PUT /api/classifier/settings", s.requireSession(roleAdmin, s.putClassifierSettings))
		mux.HandleFunc("POST /api/classifier/test", s.requireSession(roleAdmin, s.testClassifier))
		mux.HandleFunc("PUT /api/classifier/mode", s.requireRole(roleAdmin, s.setClassifierMode))
		mux.HandleFunc("GET /api/classifications", s.requireRole(roleReadonly, s.listClassifications))
		mux.HandleFunc("DELETE /api/classifications", s.requireRole(roleAdmin, s.clearClassifications))
		mux.HandleFunc("POST /api/classifications/decision", s.requireRole(roleAdmin, s.decideClassification))
		mux.HandleFunc("GET /api/classifier/whois", s.requireRole(roleReadonly, s.getWhois))
		mux.HandleFunc("GET /api/classifier/clients", s.requireRole(roleReadonly, s.getDomainClients))
		mux.HandleFunc("GET /api/clients", s.requireRole(roleReadonly, s.cached(s.getClients)))
		mux.HandleFunc("GET /api/clients/detail", s.requireRole(roleReadonly, s.cached(s.getClientDetail)))
		mux.HandleFunc("PUT /api/clients/name", s.requireRole(roleAdmin, s.putClientName))
		mux.HandleFunc("GET /api/clients/resolve", s.requireRole(roleReadonly, s.resolveClients))
		mux.HandleFunc("GET /api/reverse-dns", s.requireRole(roleReadonly, s.getReverseDNS))
		mux.HandleFunc("PUT /api/reverse-dns", s.requireRole(roleAdmin, s.putReverseDNS))

		mux.HandleFunc("GET /api/settings", s.requireRole(roleReadonly, s.getSettings))
		mux.HandleFunc("PUT /api/settings", s.requireRole(roleAdmin, s.putSettings))
		mux.HandleFunc("POST /api/cache/flush", s.requireRole(roleAdmin, s.flushCache))
		// Control-plane runtime settings (SSO, session TTL, cluster policy, general).
		mux.HandleFunc("GET /api/settings/cp", s.requireSession(roleAdmin, s.getCPSettings))
		mux.HandleFunc("PUT /api/settings/cp", s.requireSession(roleAdmin, s.putCPSettings))
		mux.HandleFunc("GET /api/settings/audit", s.requireRole(roleAdmin, s.getSettingsAudit))
		mux.HandleFunc("POST /api/settings/metrics-token", s.requireSession(roleAdmin, s.generateMetricsToken))
		mux.HandleFunc("DELETE /api/settings/metrics-token", s.requireSession(roleAdmin, s.clearMetricsToken))
		mux.HandleFunc("GET /api/metrics/export", s.requireRole(roleReadonly, s.getMetricsExport))
		mux.HandleFunc("PUT /api/metrics/export", s.requireSession(roleAdmin, s.putMetricsExport))
		mux.HandleFunc("GET /api/logs/export", s.requireRole(roleReadonly, s.getLogsExport))
		mux.HandleFunc("PUT /api/logs/export", s.requireSession(roleAdmin, s.putLogsExport))
		// Process logs (control plane + shipped agent rings). Admin: the lines can
		// contain client IPs and login usernames.
		mux.HandleFunc("GET /api/logs", s.requireRole(roleAdmin, s.getLogs))

		// Config backup / restore (admin): export everything as one JSON bundle.
		mux.HandleFunc("GET /api/config/export", s.requireSession(roleAdmin, s.exportConfig))
		mux.HandleFunc("POST /api/config/import", s.requireSession(roleAdmin, s.importConfig))

		// Account (self) + user management (admin).
		mux.HandleFunc("POST /api/auth/password", s.requireSession(roleReadonly, s.changePassword))
		mux.HandleFunc("POST /api/auth/mfa/disable", s.requireSession(roleReadonly, s.mfaDisable))
		mux.HandleFunc("POST /api/auth/mfa/recovery-codes", s.requireSession(roleReadonly, s.mfaRegenerateCodes))
		mux.HandleFunc("DELETE /api/users/{id}/mfa", s.requireSession(roleAdmin, s.resetUserMFA))
		mux.HandleFunc("PUT /api/auth/avatar", s.requireSession(roleReadonly, s.putAvatar))
		mux.HandleFunc("DELETE /api/auth/avatar", s.requireSession(roleReadonly, s.deleteAvatar))
		mux.HandleFunc("GET /api/users/{id}/avatar", s.requireSession(roleReadonly, s.userAvatar))
		mux.HandleFunc("GET /api/users", s.requireSession(roleAdmin, s.listUsers))
		mux.HandleFunc("POST /api/users", s.requireSession(roleAdmin, s.createUser))
		mux.HandleFunc("PUT /api/users/{id}/role", s.requireSession(roleAdmin, s.setUserRole))
		mux.HandleFunc("PUT /api/users/{id}/password", s.requireSession(roleAdmin, s.resetUserPassword))
		mux.HandleFunc("DELETE /api/users/{id}", s.requireSession(roleAdmin, s.deleteUser))

		// API tokens for integrations (admin, console session only: a token can
		// never mint or revoke tokens).
		mux.HandleFunc("GET /api/tokens", s.requireSession(roleAdmin, s.listAPITokens))
		mux.HandleFunc("POST /api/tokens", s.requireSession(roleAdmin, s.createAPIToken))
		mux.HandleFunc("DELETE /api/tokens/{id}", s.requireSession(roleAdmin, s.deleteAPIToken))

		// Build version: the console shows it under the name, and the cluster
		// view compares each agent's app_version against it.
		mux.HandleFunc("GET /api/version", s.requireRole(roleReadonly, s.serverVersion))
		mux.HandleFunc("GET /api/updates", s.requireRole(roleReadonly, s.updateStatus))

		// Cluster control plane (master only).
		if clusterEnabled {
			mux.HandleFunc("GET /api/cluster/nodes", s.requireRole(roleReadonly, s.clusterNodes))
			mux.HandleFunc("POST /api/cluster/nodes", s.requireSession(roleAdmin, s.addNode))
			mux.HandleFunc("POST /api/cluster/nodes/{id}/key", s.requireSession(roleAdmin, s.renewNodeKey))
			mux.HandleFunc("PUT /api/cluster/nodes/{id}/maintenance", s.requireSession(roleAdmin, s.setNodeMaintenance))
			mux.HandleFunc("PUT /api/cluster/nodes/{id}/approve", s.requireSession(roleAdmin, s.approveNode))
			mux.HandleFunc("PUT /api/cluster/nodes/{id}/site", s.requireSession(roleAdmin, s.setNodeSite))
			mux.HandleFunc("PUT /api/cluster/nodes/{id}/name", s.requireSession(roleAdmin, s.renameNode))
			mux.HandleFunc("GET /api/cluster/sites", s.requireRole(roleReadonly, s.listSites))
			mux.HandleFunc("POST /api/cluster/sites", s.requireSession(roleAdmin, s.createSite))
			mux.HandleFunc("PUT /api/cluster/sites/{name}", s.requireSession(roleAdmin, s.updateSite))
			mux.HandleFunc("DELETE /api/cluster/sites/{name}", s.requireSession(roleAdmin, s.deleteSite))
			mux.HandleFunc("DELETE /api/cluster/nodes/{id}", s.requireSession(roleAdmin, s.deleteNode))
			mux.HandleFunc("GET /api/cluster/revoked", s.requireSession(roleAdmin, s.listRevoked))
			mux.HandleFunc("DELETE /api/cluster/revoked/{id}", s.requireSession(roleAdmin, s.unrevokeNode))
			mux.HandleFunc("GET /api/cluster/enroll-keys", s.requireSession(roleAdmin, s.listEnrollKeys))
			mux.HandleFunc("POST /api/cluster/enroll-keys", s.requireSession(roleAdmin, s.createEnrollKey))
			mux.HandleFunc("DELETE /api/cluster/enroll-keys/{id}", s.requireSession(roleAdmin, s.revokeEnrollKey))
			mux.HandleFunc("POST /api/cluster/enroll", s.clusterEnroll)    // enrollment-key auth
			mux.HandleFunc("GET /api/cluster/snapshot", s.clusterSnapshot) // per-node key auth
			mux.HandleFunc("POST /api/cluster/log", s.clusterLog)          // per-node key auth
			mux.HandleFunc("POST /api/cluster/metrics", s.clusterMetrics)  // per-node key auth
			mux.HandleFunc("POST /api/cluster/proclog", s.clusterProcLog)  // per-node key auth
			mux.HandleFunc("GET /api/cluster/live", s.clusterLiveState)    // per-node key auth
			mux.HandleFunc("POST /api/cluster/live", s.clusterLivePush)    // per-node key auth
		}

		mux.Handle("/", web.Handler()) // SPA + static assets (embedded with -tags embed_dist)
	}

	s.http = &http.Server{
		Addr:              addr,
		Handler:           logRequests(s.setupGate(mux)),
		ReadHeaderTimeout: 5 * time.Second,
	}
	// Shutdown waits for open requests: end the live streams and long polls.
	s.http.RegisterOnShutdown(s.live.close)
	return s
}

// ListenAndServe starts the HTTP server.
func (s *Server) ListenAndServe() error { return s.http.ListenAndServe() }

// Shutdown gracefully stops the HTTP server.
func (s *Server) Shutdown(ctx context.Context) error { return s.http.Shutdown(ctx) }

// requireRole wraps a handler with authentication (a session cookie or an API
// token) and a minimum-role check.
func (s *Server) requireRole(minRole string, h http.HandlerFunc) http.HandlerFunc {
	return s.guard(minRole, true, h)
}

// requireSession is requireRole for routes an API token may never call, whatever
// its role: anything that manages users, tokens, authentication, credentials or
// cluster membership. A token gets 403, so a leaked integration token cannot
// escalate into accounts, secrets or new nodes.
func (s *Server) requireSession(minRole string, h http.HandlerFunc) http.HandlerFunc {
	return s.guard(minRole, false, h)
}

func (s *Server) guard(minRole string, tokensAllowed bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.authEnabled {
			h(w, r)
			return
		}
		u, ok := s.auth.UserFromRequest(r)
		if !ok {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if !tokensAllowed && u.Kind == auth.KindToken {
			writeError(w, http.StatusForbidden, "not available to API tokens: sign in to the console")
			return
		}
		if minRole == roleAdmin && u.Role != roleAdmin {
			writeError(w, http.StatusForbidden, "admin role required")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, u)))
	}
}

// principalKey is the request-context key under which guard stores the
// authenticated principal, so handlers don't resolve it (and, for an API token,
// its creator) a second time.
type principalKey struct{}

// principal returns the authenticated principal for r: the one guard already
// resolved, or a fresh lookup on routes it doesn't wrap. ok is false when auth
// is disabled or nobody is signed in.
func (s *Server) principal(r *http.Request) (*auth.SessionUser, bool) {
	if !s.authEnabled || s.auth == nil {
		return nil, false
	}
	if u, ok := r.Context().Value(principalKey{}).(*auth.SessionUser); ok {
		return u, true
	}
	return s.auth.UserFromRequest(r)
}

// ---- cluster control plane ----

func hashKey(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// validAdvertiseAddr reports whether s is a bare IP or a host:port whose host is an
// IP. The advertised address is displayed and written into generated client config,
// so a node may only report an IP-literal address — never an arbitrary hostname or
// injected string.
func validAdvertiseAddr(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return false
	}
	if _, perr := strconv.Atoi(port); perr != nil {
		return false
	}
	return net.ParseIP(host) != nil
}

// nodeReclaimAfter is how long a node must have been silent before an agent
// presenting the same NAME (with a valid enrollment key but no id — its /data was
// lost) may reclaim that node's identity instead of enrolling as a "<name>-2"
// duplicate. Serving agents poll every few seconds, so two minutes of silence
// means the old container is really gone. Var (not const) so tests can shrink it.
var nodeReclaimAfter = 2 * time.Minute

// clusterEnroll lets an agent self-register using a UI-managed enrollment key. On
// success it issues a fresh per-node API key (returned once, in clear) which the
// agent persists locally alongside the node's immutable id.
//
// Security model: a node's identity is its server-generated UUID, not its name or
// the enrollment key. An enrollment key alone can only CREATE a new node — or
// RECLAIM an OFFLINE node with the exact same name (see the reclaim block below;
// this is what keeps an image update from minting "<name>-2" duplicates). It can
// never displace a live node. To rotate the key of an existing node (recovery
// after a hostname change or a rejected key) the agent must present BOTH that
// node's id AND its current node key as proof of possession.
//
//   - no id, name free           -> new node; CONSUMES one use of a valid enrollment key
//   - no id, name of an OFFLINE node -> reclaim that node (rotate key in place;
//     valid enrollment key required but not consumed)
//   - no id, name of a LIVE node -> 409 name_in_use (agent retries), unless
//     suffix_ok, which creates "<name>-2" (consumes a use)
//   - id + matching current key  -> rotate key in place; enrollment key must be VALID
//     but is not consumed (recovery of an authorized node)
//   - id + missing/wrong key     -> 403 (ownership not proven)
//   - id not found (CP reset)    -> new node (consumes a use)
//
// An expired, revoked, or exhausted enrollment key never creates or rotates any
// node. Enrollment keys authenticate ONLY here — never snapshot/log — because they
// live in their own table and node auth only ever checks node keys.
func (s *Server) clusterEnroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name    string `json:"name"`
		Token   string `json:"token"`    // the enrollment-key secret
		NodeID  string `json:"node_id"`  // '' on first enrollment; the agent's persisted id thereafter
		NodeKey string `json:"node_key"` // the agent's current key — ownership proof for a re-enroll
		// SuffixOK opts in to the "<name>-2" de-duplication when the name is held
		// by a live node. Agents set it only after their name-reclaim retries are
		// exhausted, so an image update no longer mints duplicate nodes.
		SuffixOK bool `json:"suffix_ok"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name required")
		return
	}
	if name == "master" || name == "control-plane" {
		writeError(w, http.StatusBadRequest, "reserved node name")
		return
	}
	tokenHash := hashKey(strings.TrimSpace(in.Token))
	now := time.Now().Unix()
	key, err := auth.NewToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key generation failed")
		return
	}
	prefix := keyPrefix(key)

	// Re-enroll path: the agent claims an existing identity. The enrollment key must
	// be valid (but is NOT consumed — this is recovery of an already-authorized node,
	// not a new join), and the agent must prove it owns the id with its current key.
	if id := strings.TrimSpace(in.NodeID); id != "" {
		// Revocation gate: a node removed with "revoke" leaves a tombstone. Refuse it
		// BEFORE any enrollment-key use is consumed, so a decommissioned/compromised
		// agent can't rejoin (as a new node) by burning key uses each poll. Checked for
		// the presented id only; an unknown, non-tombstoned id still self-heals below.
		if rn, rerr := s.store.RevokedNodeByID(id); rerr != nil {
			writeError(w, http.StatusInternalServerError, rerr.Error())
			return
		} else if rn != nil {
			slog.Warn("cluster enroll rejected: node revoked", "id", id, "name", rn.Name, "remote", clientIP(r))
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "node revoked", "revoked": true})
			return
		}
		existing, err := s.store.NodeByID(id)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if existing != nil {
			valid, ekPrefix, err := s.store.EnrollKeyValid(tokenHash, now)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if !valid {
				slog.Warn("cluster re-enroll rejected: invalid enrollment key", "id", id, "name", existing.Name)
				writeError(w, http.StatusUnauthorized, "invalid, expired, revoked, or exhausted enrollment key")
				return
			}
			if in.NodeKey == "" || subtle.ConstantTimeCompare([]byte(hashKey(in.NodeKey)), []byte(existing.KeyHash)) != 1 {
				// The enrollment key alone must not rotate an existing node's key.
				slog.Warn("cluster re-enroll rejected: ownership not proven", "id", id, "name", existing.Name)
				writeError(w, http.StatusForbidden, "node id in use; the current node key is required to re-enroll")
				return
			}
			if err := s.store.RotateNodeKeyByID(existing.ID, hashKey(key), prefix); err != nil {
				writeError(w, http.StatusInternalServerError, "key rotation failed: "+err.Error())
				return
			}
			slog.Info("cluster node re-enrolled (key rotated)", "id", existing.ID, "name", existing.Name, "enroll_key", ekPrefix)
			writeJSON(w, http.StatusOK, map[string]any{
				"id": existing.ID, "name": existing.Name, "key": key,
				"approved": existing.Approved, "cp_address": s.store.MasterAdvertiseAddr(),
			})
			return
		}
		// id not found (control plane DB was reset, or a stale id): fall through and
		// enroll as a brand-new node (which consumes a use).
	}

	// Name-based identity reclaim: the agent presented no usable id (its /data was
	// lost — image updated without the volume, host rebuilt) but a node with this
	// exact name already exists. Creating a fresh node would leave the operator
	// with a duplicated "<name>-2" entry, so instead:
	//
	//   - existing node OFFLINE      -> reclaim: rotate its key in place and hand
	//     its identity (id, site/role, approval, stats) to the new agent. The
	//     enrollment key must be VALID but is NOT consumed (recovery, not a join).
	//   - existing node looks ALIVE  -> 409 {"name_in_use":true}; the agent waits
	//     and retries — during an image update the old container stops polling
	//     within the reclaim window. Only when the caller opts in via suffix_ok
	//     (its retries exhausted: two live hosts genuinely share the name) does
	//     the old "<name>-2" de-duplication below apply.
	//
	// Deliberate trade-off: a valid enrollment key + a known node name can take
	// over an OFFLINE node's identity. It can never displace a serving node (the
	// freshness check), every reclaim is audited, and a displaced agent that comes
	// back fails auth loudly (its key was rotated away) instead of silently
	// splitting the identity.
	if existing, nerr := s.store.NodeByName(name); nerr != nil {
		writeError(w, http.StatusInternalServerError, nerr.Error())
		return
	} else if existing != nil {
		valid, ekPrefix, verr := s.store.EnrollKeyValid(tokenHash, now)
		if verr != nil {
			writeError(w, http.StatusInternalServerError, verr.Error())
			return
		}
		if !valid {
			writeError(w, http.StatusUnauthorized, "invalid, expired, revoked, or exhausted enrollment key")
			return
		}
		if now-existing.LastSeen >= int64(nodeReclaimAfter/time.Second) {
			if err := s.store.RotateNodeKeyByID(existing.ID, hashKey(key), prefix); err != nil {
				writeError(w, http.StatusInternalServerError, "key rotation failed: "+err.Error())
				return
			}
			slog.Info("cluster node reclaimed by name (resolver lost its identity — e.g. image update without /data)",
				"id", existing.ID, "name", existing.Name, "enroll_key", ekPrefix, "remote", clientIP(r))
			_ = s.store.AppendAudit(store.AuditEntry{User: "node:" + existing.Name, Action: "cluster.node.reclaim",
				Detail: fmt.Sprintf("node %s (%s) identity reclaimed via enrollment key %s from %s", existing.Name, existing.ID, ekPrefix, clientIP(r))})
			writeJSON(w, http.StatusOK, map[string]any{
				"id": existing.ID, "name": existing.Name, "key": key,
				"approved": existing.Approved, "cp_address": s.store.MasterAdvertiseAddr(),
			})
			return
		}
		if !in.SuffixOK {
			slog.Warn("cluster enroll: name held by a live node — told resolver to retry", "name", name, "remote", clientIP(r))
			writeJSON(w, http.StatusConflict, map[string]any{
				"error": "node name in use by a live node", "name_in_use": true,
			})
			return
		}
	}

	// New enrollment: atomically consume one use of a valid enrollment key. This
	// rejects expired/revoked/exhausted keys and makes max_uses race-proof.
	consumed, err := s.store.ConsumeEnrollKey(tokenHash, now)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !consumed {
		writeError(w, http.StatusUnauthorized, "invalid, expired, revoked, or exhausted enrollment key")
		return
	}
	// Allocate a server-side id and de-duplicate the display name so a new host that
	// happens to share a hostname never collides with — or hijacks — an existing node.
	// Retry on the name-uniqueness race (two concurrent enrolls picking the same
	// candidate) so a consumed enrollment-key use isn't wasted on a lost insert.
	id := uuid.NewString()
	var createErr error
	for attempt := 0; attempt < 5; attempt++ {
		var unique string
		unique, err = s.uniqueNodeName(name)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if createErr = s.store.CreateNodeWithID(id, unique, hashKey(key), prefix, !s.requireApproval); createErr == nil {
			name = unique
			break
		}
	}
	if createErr != nil {
		writeError(w, http.StatusInternalServerError, "enroll failed: "+createErr.Error())
		return
	}
	slog.Info("cluster node self-enrolled", "id", id, "name", name, "approved", !s.requireApproval)
	// cp_address (if the control plane has a configured advertise address) lets the
	// agent pin the CP's fixed IP for all later polls — see cmd/dns-resolver.
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": id, "name": name, "key": key, "approved": !s.requireApproval, "cp_address": s.store.MasterAdvertiseAddr(),
	})
}

// sanitizeVersion bounds a self-reported version string for display: printable
// ASCII only, max 64 chars, anything else dropped.
func sanitizeVersion(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 64 {
		v = v[:64]
	}
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 || v[i] > 0x7e {
			return ""
		}
	}
	return v
}

// keyPrefix returns the short display prefix (first 8 chars) of a generated key.
func keyPrefix(key string) string {
	if len(key) > 8 {
		return key[:8]
	}
	return key
}

// listEnrollKeys returns all enrollment keys (secrets never included).
func (s *Server) listEnrollKeys(w http.ResponseWriter, _ *http.Request) {
	keys, err := s.store.ListEnrollKeys()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, keys)
}

// createEnrollKey mints a new enrollment key, returning its secret exactly once.
// ttl_hours (0 = never) sets the expiry; max_uses (0 = unlimited) caps how many
// nodes may join with it.
func (s *Server) createEnrollKey(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name     string `json:"name"`
		TTLHours int64  `json:"ttl_hours"`
		MaxUses  int64  `json:"max_uses"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	secret, err := auth.NewToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key generation failed")
		return
	}
	var expiresAt int64
	if in.TTLHours > 0 {
		expiresAt = time.Now().Add(time.Duration(in.TTLHours) * time.Hour).Unix()
	}
	maxUses := in.MaxUses
	if maxUses < 0 {
		maxUses = 0
	}
	id := uuid.NewString()
	createdBy := ""
	if u, ok := s.currentUser(r); ok {
		createdBy = u
	}
	if err := s.store.CreateEnrollKey(id, strings.TrimSpace(in.Name), hashKey(secret), keyPrefix(secret), createdBy, expiresAt, maxUses); err != nil {
		writeError(w, http.StatusInternalServerError, "create failed: "+err.Error())
		return
	}
	slog.Info("cluster enrollment key created", "id", id, "prefix", keyPrefix(secret), "by", createdBy, "expires_at", expiresAt, "max_uses", maxUses)
	// The secret is shown only here — it is stored hashed.
	writeJSON(w, http.StatusCreated, map[string]any{
		"id": id, "name": strings.TrimSpace(in.Name), "key": secret, "key_prefix": keyPrefix(secret),
		"expires_at": expiresAt, "max_uses": maxUses,
	})
}

// revokeEnrollKey disables an enrollment key immediately. With ?forever=true it
// instead permanently deletes a key that is no longer usable (revoked, expired or
// exhausted; see Store.DeleteEnrollKey) — audit-logged, like a node purge.
func (s *Server) revokeEnrollKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if r.URL.Query().Get("forever") == "true" {
		name, err := s.store.DeleteEnrollKey(id, s.joinTokenHash, time.Now().Unix())
		switch {
		case errors.Is(err, store.ErrEnrollKeyNotFound):
			writeError(w, http.StatusNotFound, err.Error())
			return
		case errors.Is(err, store.ErrEnrollKeyActive), errors.Is(err, store.ErrEnrollKeyConfigured):
			writeError(w, http.StatusConflict, err.Error())
			return
		case err != nil:
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		_ = s.store.AppendAudit(store.AuditEntry{
			User: auditUser(s, r), Action: "cluster.enrollkey.delete",
			Detail: fmt.Sprintf("permanently deleted enrollment key %q (%s)", name, id),
		})
		slog.Info("cluster enrollment key deleted", "id", id, "name", name)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if err := s.store.RevokeEnrollKey(id); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// currentUser returns the authenticated username, if auth is enabled.
func (s *Server) currentUser(r *http.Request) (string, bool) {
	u, ok := s.principal(r)
	if !ok {
		return "", false
	}
	return u.Username, true
}

// uniqueNodeName returns name, or name with a numeric suffix if a different node
// already uses it — so a self-enrolling host can always join without touching the
// existing node that holds the name.
func (s *Server) uniqueNodeName(name string) (string, error) {
	candidate := name
	for i := 2; ; i++ {
		existing, err := s.store.NodeByName(candidate)
		if err != nil {
			return "", err
		}
		if existing == nil {
			return candidate, nil
		}
		candidate = fmt.Sprintf("%s-%d", name, i)
	}
}

// approveNode admits a pending self-enrolled node (or re-holds it).
func (s *Server) approveNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Approved bool `json:"approved"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.store.SetNodeApproved(id, in.Approved); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "approved": in.Approved})
}

// renameNode changes a node's display label. Identity (the id) is unchanged and
// the node's history (tagged by name) follows the rename — see store.RenameNode.
func (s *Server) renameNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "master" || name == "control-plane" {
		writeError(w, http.StatusBadRequest, "reserved node name")
		return
	}
	if err := s.store.RenameNode(id, name); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "name": name})
}

// clusterSnapshot serves the config snapshot to a worker authenticated by its
// per-node API key (Bearer). It also refreshes the node's last-seen state —
// on every poll, including the "304 Not Modified" ones (see
// agentHoldsSnapshotState for when those are sent).
func (s *Server) clusterSnapshot(w http.ResponseWriter, r *http.Request) {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, prefix) {
		writeError(w, http.StatusUnauthorized, "missing node key")
		return
	}
	node, viaCurrent, err := s.store.NodeByAnyKeyHash(hashKey(strings.TrimPrefix(h, prefix)))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if node == nil {
		writeError(w, http.StatusUnauthorized, "invalid node key")
		return
	}
	if !node.Approved {
		writeError(w, http.StatusForbidden, "node pending approval")
		return
	}
	// Server-driven key rotation runs on the authenticated poll (see maybeRotate).
	newNodeKey := s.maybeRotateNodeKey(node, viaCurrent)
	ver := r.Header.Get(cluster.HeaderNodeVersion)
	// clientIP honors X-Forwarded-For / X-Real-IP: behind a reverse proxy the TCP
	// RemoteAddr is the proxy's container IP for EVERY agent (all nodes showing
	// the same 172.18.x.x), while the forwarding header carries each agent's
	// real source address.
	addr := clientIP(r)
	// Prefer the node's self-reported site-reachable address (MAZEDNS_ADVERTISE_ADDR):
	// the TCP RemoteAddr is often a docker-internal IP that doesn't exist on the LAN.
	// It is attacker-controllable (a node key holder sets it) and is displayed and
	// fed into generated client config, so validate it as an IP (or host:port with an
	// IP) and ignore anything malformed rather than trusting it verbatim.
	if adv := strings.TrimSpace(r.Header.Get("X-MazeDNS-Advertise-Addr")); adv != "" {
		if validAdvertiseAddr(adv) {
			addr = adv
		} else {
			slog.Warn("ignoring invalid advertised address", "node", node.ID, "name", node.Name, "value", adv)
		}
	}
	// Audit when a node's advertised (displayed) address changes value — it feeds the
	// generated client config, so a change is security-relevant.
	if node.Address != "" && addr != node.Address {
		_ = s.store.AppendAudit(store.AuditEntry{
			User: "node:" + node.Name, Action: "cluster.node.address",
			Detail: fmt.Sprintf("node %s advertised address changed %s -> %s", node.Name, node.Address, addr),
		})
	}
	var st store.NodeStats
	if raw := r.Header.Get("X-MazeDNS-Stats"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &st)
	}
	// The running binary's build version, self-reported and display-only; bound
	// and sanitized so a rogue node can't inject junk into the UI.
	appVer := sanitizeVersion(r.Header.Get("X-MazeDNS-App-Version"))
	_ = s.store.TouchNode(node.ID, addr, ver, appVer, st)

	pausedUntil, _ := s.store.GetBlockPausedUntil()
	cacheFlush, _ := s.store.GetCacheFlush()
	settings, err := s.replicatedSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	// Unchanged poll: an agent that can handle it gets "304 Not Modified" and no
	// payload when it already holds everything the snapshot would carry. This
	// is the steady state, and it costs a cached-version lookup instead of
	// loading, hashing and serializing the whole rule set. A key rotated on this
	// very poll must reach the agent, so it always gets the full snapshot.
	if newNodeKey == "" && agentHoldsSnapshotState(r, node, ver, pausedUntil, cacheFlush, cluster.SettingsVersion(settings)) {
		cur, err := s.store.CachedConfigVersionForNode(node.Name, node.Site)
		if err == nil && cur == ver {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}

	// Workers receive the effective rule set (active rules + enforced AI verdicts
	// as deny rules) so list enable/disable, refreshes, and AI auto-blocks all
	// propagate without the worker needing the lists/classifications tables. The
	// version is hashed from exactly this content, in the same pass.
	snap, err := s.store.SnapshotForNode(node.Name, node.Site)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rules, rewrites := snap.Rules, snap.Rewrites
	if rules == nil {
		rules = []store.Rule{}
	}
	if rewrites == nil {
		rewrites = []store.Rewrite{}
	}
	// NodeID lets an already-deployed agent that has a key but no stored id (upgraded
	// from a pre-UUID build) learn its id transparently and persist it, without
	// re-enrolling — so it can prove ownership on a future re-enroll. NewNodeKey is
	// set only when the control plane rotated the key on this poll; the agent
	// persists it and authenticates with it from the next request.
	writeJSON(w, http.StatusOK, cluster.Snapshot{NodeID: node.ID, NewNodeKey: newNodeKey, Version: snap.Version, Rules: rules, Rewrites: rewrites, Forwarders: snap.Forwarders, PausedUntil: pausedUntil, Maintenance: node.Maintenance, CacheFlush: cacheFlush, Settings: settings})
}

// replicatedSettings returns the operational settings pushed to every agent:
// the saved settings normalized as GET /api/settings shows them, minus the
// conditional forwarders (this control plane's local entries; cluster-wide
// forwarders travel in the snapshot's own list). nil when none are saved.
func (s *Server) replicatedSettings() (json.RawMessage, error) {
	raw, err := s.store.GetSettings()
	if err != nil || raw == "" {
		return nil, err
	}
	var set resolver.Settings
	if err := json.Unmarshal([]byte(raw), &set); err != nil {
		return nil, err
	}
	set.NormalizeUpstreams()
	set.Forwarders = nil
	set.CategoryDomains = nil
	if s.categorizer != nil {
		// Per-domain corrections for the blocked categories. Part of the
		// settings payload, so its version changes with them and agents re-sync.
		// Schedules can block categories too: their corrections travel as well.
		set.CategoryDomains = s.categorizer.DomainsFor(append(slices.Clone(set.BlockedCategories), resolver.ScheduleCategories(set)...))
	}
	// The VictoriaMetrics export, so every agent's metrics are exported — the
	// query counters live on the agents; the control plane answers no queries.
	// Agents only learn that it's on and how often: they relay their metrics
	// through POST /api/cluster/metrics, and the URL and credentials never
	// leave the control plane.
	out := struct {
		resolver.Settings
		MetricsExport *cluster.MetricsRelay `json:"metrics_export,omitempty"`
	}{Settings: set}
	if vm := s.store.LoadVMExport(store.VMExport{}); vm.Enabled && strings.TrimSpace(vm.URL) != "" {
		out.MetricsExport = &cluster.MetricsRelay{Enabled: true, IntervalSec: vm.IntervalSec}
	}
	return json.Marshal(out)
}

// agentHoldsSnapshotState reports whether the polling agent advertised 304
// support and already has every field of the snapshot except the config
// itself (compared by version afterwards): its node id, the cluster-wide
// block-pause deadline, its maintenance flag, the cache-flush generation and
// the replicated settings.
// Those are not part of the version hash, so a 304 must not be sent while any
// of them differs — the agent would never learn the change.
func agentHoldsSnapshotState(r *http.Request, node *store.Node, ver string, pausedUntil, cacheFlush int64, settingsVer string) bool {
	maint := "0"
	if node.Maintenance {
		maint = "1"
	}
	return r.Header.Get(cluster.HeaderAcceptNotModified) == "1" &&
		ver != "" &&
		r.Header.Get(cluster.HeaderNodeID) == node.ID &&
		r.Header.Get(cluster.HeaderPausedUntil) == strconv.FormatInt(pausedUntil, 10) &&
		r.Header.Get(cluster.HeaderMaintenance) == maint &&
		(r.Header.Get(cluster.HeaderCacheFlush) == "" || r.Header.Get(cluster.HeaderCacheFlush) == strconv.FormatInt(cacheFlush, 10)) &&
		(r.Header.Get(cluster.HeaderSettingsVersion) == "" || r.Header.Get(cluster.HeaderSettingsVersion) == settingsVer)
}

// maybeRotateNodeKey implements server-driven per-node key rotation on an
// authenticated snapshot poll. It returns a fresh key (to hand back to the agent
// once) when a rotation happens, or "" otherwise. The state machine:
//
//   - authed via the CURRENT key, and a grace (previous) key is still lingering ->
//     the agent has adopted the new key, so retire the previous one immediately
//     ("valid until first use of the new key").
//   - authed via the CURRENT key and it has exceeded keyMaxAge -> issue a new key,
//     keep the just-replaced key valid for keyGrace (zero-downtime overlap).
//   - authed via the GRACE key -> the agent never persisted the last issued key
//     (crash/lost response). Re-issue a fresh key while keeping the same overlap
//     window, so the old key keeps working and the agent recovers on any poll.
//
// The node's row already carries the state; we mutate it in place so callers that
// read `node` afterward (TouchNode) see the new id/hash consistently.
func (s *Server) maybeRotateNodeKey(node *store.Node, viaCurrent bool) string {
	now := time.Now()
	if viaCurrent {
		if node.PrevKeyHash != "" {
			// New key confirmed in use — drop the old one now.
			_ = s.store.ConfirmKeyRotation(node.ID)
			node.PrevKeyHash, node.PrevKeyExpiresAt = "", 0
		}
		if s.keyMaxAge <= 0 || now.Unix()-node.KeyIssuedAt < int64(s.keyMaxAge.Seconds()) {
			return "" // rotation disabled or key still fresh
		}
		newKey, err := auth.NewToken()
		if err != nil {
			slog.Warn("cluster key rotation: key generation failed", "id", node.ID, "err", err)
			return ""
		}
		grace := now.Add(s.keyGrace).Unix()
		if err := s.store.RotateNodeKey(node.ID, hashKey(newKey), keyPrefix(newKey), node.KeyHash, grace, now.Unix()); err != nil {
			slog.Warn("cluster key rotation failed", "id", node.ID, "err", err)
			return ""
		}
		slog.Info("cluster node key rotated (age policy)", "id", node.ID, "name", node.Name,
			"old_prefix", node.KeyPrefix, "new_prefix", keyPrefix(newKey), "grace", s.keyGrace)
		return newKey
	}
	// Authed via the grace key: the agent hasn't adopted the issued key yet. Re-issue
	// a fresh one, keeping the original overlap window (do not extend it), so a crash
	// between issue and persist recovers without ever locking the node out.
	newKey, err := auth.NewToken()
	if err != nil {
		slog.Warn("cluster key re-issue: key generation failed", "id", node.ID, "err", err)
		return ""
	}
	if err := s.store.RotateNodeKey(node.ID, hashKey(newKey), keyPrefix(newKey), node.PrevKeyHash, node.PrevKeyExpiresAt, now.Unix()); err != nil {
		slog.Warn("cluster key re-issue failed", "id", node.ID, "err", err)
		return ""
	}
	slog.Info("cluster node key re-issued (resolver had not adopted the rotated key)", "id", node.ID, "name", node.Name,
		"new_prefix", keyPrefix(newKey))
	return newKey
}

// nodeFromKey authenticates a worker by its Bearer node key (current or a
// still-valid grace key during rotation), or returns nil.
func (s *Server) nodeFromKey(r *http.Request) *store.Node {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, prefix) {
		return nil
	}
	node, _, err := s.store.NodeByAnyKeyHash(hashKey(strings.TrimPrefix(h, prefix)))
	if err != nil {
		return nil
	}
	return node
}

// clusterLog ingests a batch of query-log entries shipped by a worker and stores
// them tagged with the worker's node name (node-key auth).
func (s *Server) clusterLog(w http.ResponseWriter, r *http.Request) {
	node := s.nodeFromKey(r)
	if node == nil {
		writeError(w, http.StatusUnauthorized, "invalid node key")
		return
	}
	if !node.Approved {
		writeError(w, http.StatusForbidden, "node pending approval")
		return
	}
	var entries []store.QueryLogEntry
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<20)).Decode(&entries); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	s.labelEntries(entries)
	// Names go to the classifier before the privacy level may hide them.
	var classify []store.QueryLogEntry
	if s.enqueue != nil {
		for _, e := range entries {
			// A name a local record answered is the network's own: it never
			// goes to the classifier (and so to its third-party lookups).
			if e.Action == "rewrite" || e.Action == "authoritative" {
				continue
			}
			classify = append(classify, e)
		}
	}
	s.priv.Ingest(entries, time.Now())
	if s.ingest != nil {
		if err := s.ingest.Add(node.Name, entries); err != nil {
			// The database has been refusing writes: the resolver keeps the
			// batch and ships it again.
			writeError(w, http.StatusServiceUnavailable, err.Error())
			return
		}
	} else if err := s.store.InsertNodeQueryLog(node.Name, entries); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.ingested.Add(int64(len(entries)))
	for _, e := range classify {
		s.enqueue(e) // behaviour signals (client, type, answer) and the name
	}
	writeJSON(w, http.StatusOK, map[string]any{"ingested": len(entries)})
}

// serverVersion reports the control plane's own release version, the release
// whose agent code ships with it (the UI flags agents older than that as out of
// date; empty when unknown) and the current replicated-config version (the rules
// hash agents should have applied).
func (s *Server) serverVersion(w http.ResponseWriter, _ *http.Request) {
	cfgVer, _ := s.store.CachedConfigVersion()
	writeJSON(w, http.StatusOK, map[string]string{
		"version":        version.Short(),
		"agent_build":    version.AgentBuild,
		"config_version": cfgVer,
	})
}

// clusterNodes lists the enrolled DNS agents. The control plane itself is not a
// resolver, so it does not appear here — the cluster view is the data plane only.
// Each node carries its expected (per-node) config version: scoped rewrites and
// forwarders mean there is no single cluster-wide version to compare against.
func (s *Server) clusterNodes(w http.ResponseWriter, _ *http.Request) {
	nodes, err := s.store.ListNodes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	type nodeStatus struct {
		store.Node
		ExpectedVersion string `json:"expected_version"`
	}
	versions, err := s.store.ConfigVersionsForNodes(nodes)
	if err != nil {
		versions = nil // fall back to empty per-node versions, same as today's swallowed error
	}
	out := make([]nodeStatus, 0, len(nodes))
	for _, n := range nodes {
		out = append(out, nodeStatus{Node: n, ExpectedVersion: versions[n.Name]})
	}
	writeJSON(w, http.StatusOK, out)
}

// setNodeMaintenance toggles an agent's drain (maintenance) flag. The agent picks
// it up on its next config poll and starts/stops answering SERVFAIL.
func (s *Server) setNodeMaintenance(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		On bool `json:"on"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.store.SetNodeMaintenance(id, in.On); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "maintenance": in.On})
}

// listSites returns the configured sites (named node groups).
func (s *Server) listSites(w http.ResponseWriter, _ *http.Request) {
	sites, err := s.store.ListSites()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, sites)
}

// createSite adds (or re-describes) a site.
func (s *Server) createSite(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.store.CreateSite(in.Name, in.Description); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": strings.TrimSpace(in.Name)})
}

// updateSite renames a site and/or changes its description.
func (s *Server) updateSite(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if err := s.store.UpdateSite(r.PathValue("name"), in.Name, in.Description); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, store.ErrSiteExists) {
			status = http.StatusConflict
		}
		writeError(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": strings.TrimSpace(in.Name)})
}

// deleteSite removes a site and unassigns its nodes.
func (s *Server) deleteSite(w http.ResponseWriter, r *http.Request) {
	if err := s.store.DeleteSite(r.PathValue("name")); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": r.PathValue("name")})
}

// setNodeSite assigns a node (by id) to a site with a role (primary/secondary/backup).
// Roles are advisory labels — every agent still serves DNS.
func (s *Server) setNodeSite(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Site string `json:"site"`
		Role string `json:"role"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	err := s.store.SetNodeSite(id, in.Site, in.Role)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "site": strings.TrimSpace(in.Site), "role": in.Role})
}

// addNode enrolls a worker, generating its API key (returned once, in clear).
func (s *Server) addNode(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	name := strings.TrimSpace(in.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "name required")
		return
	}
	key, err := auth.NewToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key generation failed")
		return
	}
	id, err := s.store.CreateNode(name, hashKey(key), keyPrefix(key))
	if err != nil {
		writeError(w, http.StatusConflict, "could not create node (name in use?): "+err.Error())
		return
	}
	// The key is shown only here — it is stored hashed.
	writeJSON(w, http.StatusCreated, map[string]string{"id": id, "name": name, "key": key})
}

// deleteNode removes an agent. ?revoke=true (the default) additionally tombstones
// the node id so a still-running agent can't rejoin under its current identity;
// ?revoke=false is a plain removal for intentional agent replacement (the agent may
// re-enroll as a brand-new node). Admin only, audit-logged.
func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	revoke := r.URL.Query().Get("revoke") != "false" // default: revoke
	node, _ := s.store.NodeByID(id)
	name := id
	if node != nil {
		name = node.Name
	}
	if err := s.store.DeleteNode(id, revoke, auditUser(s, r)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.procLogs.forget(id)
	action := "removed"
	if revoke {
		action = "removed and revoked"
	}
	_ = s.store.AppendAudit(store.AuditEntry{
		User: auditUser(s, r), Action: "cluster.node.delete",
		Detail: fmt.Sprintf("%s node %s (%s)", action, name, id),
	})
	slog.Info("cluster node "+action, "id", id, "name", name)
	w.WriteHeader(http.StatusNoContent)
}

// listRevoked returns the revocation tombstones (admin only).
func (s *Server) listRevoked(w http.ResponseWriter, _ *http.Request) {
	revoked, err := s.store.ListRevokedNodes()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, revoked)
}

// unrevokeNode deletes a node's revocation tombstone. Two intents share the
// route: the default un-revoke (the agent may rejoin as a new node on its next
// enrollment attempt), and ?forever=true, which permanently deletes the revoked
// agent's record — same tombstone removal, but audited as a purge and meant as
// "forget this agent", not "let it back in". Either way, re-joining requires a
// valid enrollment key. Admin only, audit-logged.
func (s *Server) unrevokeNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	forever := r.URL.Query().Get("forever") == "true"
	rn, _ := s.store.RevokedNodeByID(id)
	removed, err := s.store.UnrevokeNode(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !removed {
		writeError(w, http.StatusNotFound, "no revocation for that node")
		return
	}
	s.procLogs.forget(id)
	name := id
	if rn != nil {
		name = rn.Name
	}
	if forever {
		_ = s.store.AppendAudit(store.AuditEntry{
			User: auditUser(s, r), Action: "cluster.node.purge",
			Detail: fmt.Sprintf("permanently deleted revoked node %s (%s)", name, id),
		})
		slog.Info("cluster revoked node permanently deleted", "id", id, "name", name)
	} else {
		_ = s.store.AppendAudit(store.AuditEntry{
			User: auditUser(s, r), Action: "cluster.node.unrevoke",
			Detail: fmt.Sprintf("un-revoked node %s (%s)", name, id),
		})
		slog.Info("cluster node un-revoked", "id", id, "name", name)
	}
	w.WriteHeader(http.StatusNoContent)
}

// renewNodeKey manually rotates a worker's API key (by node id), returning the new
// key once. The previous key stays valid for the rotation grace window so a running
// agent isn't locked out: on its next poll it authenticates via the old key and the
// control plane hands it a fresh key automatically (no downtime, no re-enroll). The
// returned key is for the manual MAZEDNS_NODE_KEY path (e.g. a node not yet running).
func (s *Server) renewNodeKey(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeError(w, http.StatusBadRequest, "node id required")
		return
	}
	node, err := s.store.NodeByID(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if node == nil {
		writeError(w, http.StatusNotFound, "node not found")
		return
	}
	key, err := auth.NewToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "key generation failed")
		return
	}
	now := time.Now()
	grace := now.Add(s.keyGrace).Unix()
	if err := s.store.RotateNodeKey(id, hashKey(key), keyPrefix(key), node.KeyHash, grace, now.Unix()); err != nil {
		writeError(w, http.StatusNotFound, err.Error())
		return
	}
	slog.Info("cluster node key rotated (manual)", "id", id, "name", node.Name, "old_prefix", node.KeyPrefix, "new_prefix", keyPrefix(key))
	writeJSON(w, http.StatusOK, map[string]string{"id": id, "key": key})
}

// ---- auth handlers ----

func (s *Server) authInfo(w http.ResponseWriter, _ *http.Request) {
	enabled := false
	if s.classifierAvailable {
		enabled = classifier.LoadSettings(s.store, classifier.Settings{}).Enabled
	}
	oidcOn := s.authEnabled && s.auth.OIDCEnabled()
	// SSO switched on but its provider failed to load: the sign-in page says so
	// instead of silently dropping the button. The reason (issuer URL, network
	// error) stays admin-only, in the access settings.
	oidcUnavailable := false
	if s.authEnabled && !oidcOn {
		oidcUnavailable = s.auth.OIDCStatus().Configured
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_enabled":            s.authEnabled,
		"oidc_enabled":            oidcOn,
		"oidc_unavailable":        oidcUnavailable,
		"password_login_disabled": oidcOn && s.auth.OIDC().DisablePasswordLogin(),
		"oidc_auto_login":         oidcOn && s.auth.OIDC().AutoLogin(),
		"cluster_enabled":         s.clusterEnabled,
		"classifier_available":    s.classifierAvailable,
		"classifier_enabled":      enabled,
		"setup_required":          s.setupActive(),
	})
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	if !s.authEnabled {
		writeJSON(w, http.StatusOK, map[string]string{"status": "auth disabled"})
		return
	}
	// SSO-only: refuse local credential login when configured (and OIDC is up).
	if s.auth.OIDCEnabled() && s.auth.OIDC().DisablePasswordLogin() {
		writeError(w, http.StatusForbidden, "password login is disabled; sign in with SSO")
		return
	}
	var in struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	// Rate limit per source IP and per username (fixed window; limits from the GUI).
	if attempts, window := s.loginLimits(); attempts > 0 {
		ip := clientIP(r)
		uname := strings.ToLower(strings.TrimSpace(in.Username))
		if !s.loginRate.allow("ip:"+ip, attempts, window) || !s.loginRate.allow("user:"+uname, attempts, window) {
			slog.Warn("login rate limited", "remote", ip, "user", in.Username)
			w.Header().Set("Retry-After", strconv.Itoa(int(window.Seconds())))
			writeError(w, http.StatusTooManyRequests, "too many login attempts; try again shortly")
			return
		}
	}
	u, err := s.auth.CheckPassword(in.Username, in.Password)
	if err != nil {
		slog.Warn("login failed", "remote", clientIP(r), "user", in.Username)
		writeError(w, http.StatusUnauthorized, "invalid credentials")
		return
	}
	// A second factor comes first when the account has one, or must set one up
	// (see mfa.go); otherwise the password alone signs in.
	if s.passwordLoginNeedsMFA(w, r, u) {
		return
	}
	s.startSession(w, r, u)
}

func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if s.authEnabled {
		s.auth.Logout(r)
		s.auth.ClearCookie(w, r)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	if !s.authEnabled {
		writeJSON(w, http.StatusOK, map[string]string{"username": "anonymous", "role": roleAdmin})
		return
	}
	u, ok := s.principal(r)
	if !ok {
		writeError(w, http.StatusUnauthorized, "not authenticated")
		return
	}
	// Enrich with source + avatar so the UI can hide password change for SSO
	// accounts and show the profile picture.
	source, avatar, uploaded, canUpload := "local", "", false, false
	if full, _ := s.store.GetUserByID(u.ID); full != nil {
		ssoAllowed := s.ssoAvatarUpload()
		source, avatar = full.Source, effectiveAvatar(full, ssoAllowed)
		canUpload = canUploadAvatar(full, ssoAllowed)
		uploaded = full.AvatarData != "" && canUpload
	}
	if u.Kind == auth.KindToken {
		source, canUpload = "token", false
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id": u.ID, "username": u.Username, "role": u.Role, "kind": u.Kind,
		"source": source, "avatar_url": avatar,
		// Whether this account may upload its own picture, and has one.
		"can_upload_avatar": canUpload, "has_uploaded_avatar": uploaded,
		// Two-factor sign-in (local accounts): on for this account, and whether
		// the policy requires it (then it can't be turned off).
		"mfa_enabled":  source == "local" && s.mfaEnabled(u.ID),
		"mfa_required": source == "local" && s.store.LoadCPSettings(cpSettingsDefaults()).RequireMFA,
	})
}

func (s *Server) oidcLogin(w http.ResponseWriter, r *http.Request) {
	if !s.authEnabled || !s.auth.OIDCEnabled() {
		writeError(w, http.StatusNotFound, "oidc not enabled")
		return
	}
	state, err := auth.NewToken()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "state error")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oidcStateCookie, Value: state, Path: "/", HttpOnly: true,
		Secure: auth.RequestIsHTTPS(r), SameSite: http.SameSiteLaxMode, MaxAge: 300,
	})
	// Log the exact redirect_uri sent — it must match the provider's registration
	// character-for-character (quoting it in the env is a common cause of mismatch).
	slog.Info("oidc login", "redirect_uri", s.auth.OIDC().RedirectURL())
	http.Redirect(w, r, s.auth.OIDC().AuthCodeURL(state), http.StatusFound)
}

func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	if !s.authEnabled || !s.auth.OIDCEnabled() {
		writeError(w, http.StatusNotFound, "oidc not enabled")
		return
	}
	stateCookie, err := r.Cookie(oidcStateCookie)
	if err != nil || stateCookie.Value == "" || stateCookie.Value != r.URL.Query().Get("state") {
		writeError(w, http.StatusBadRequest, "invalid oauth state")
		return
	}
	claims, err := s.auth.OIDC().Exchange(r.Context(), r.URL.Query().Get("code"))
	if err != nil {
		slog.Warn("oidc exchange failed", "err", err)
		writeError(w, http.StatusUnauthorized, "oidc exchange failed")
		return
	}
	user, err := s.store.UpsertOIDCUser(claims.Subject, claims.Username, claims.Role, claims.Picture)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "user provisioning failed")
		return
	}
	token, _, err := s.auth.StartSession(user.ID, user.Username, user.Role)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "session error")
		return
	}
	s.auth.SetCookie(w, r, token)
	http.Redirect(w, r, "/", http.StatusFound)
}

// ---- data handlers ----

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

// getStats returns cluster-wide lifetime counters, summed across every agent from
// the materialized rollups. The control plane doesn't resolve, so these come from
// the ingested query log rather than a local resolver (which would read zero).
func (s *Server) getStats(w http.ResponseWriter, r *http.Request) {
	summary, err := s.store.RollupSummary(r.Context(), 0, nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	logged, _ := s.store.CountQueryLog(r.Context())
	t := summary.Totals
	writeJSON(w, http.StatusOK, map[string]any{
		"total":     t.Total,
		"blocked":   t.Blocked,
		"cached":    t.Cached,
		"forwarded": t.Forwarded,
		"rewritten": t.Rewritten,
		"errors":    t.Errors,
		"log_count": logged,
	})
}

func (s *Server) getTimeSeries(w http.ResponseWriter, r *http.Request) {
	hours := clampHours(r.URL.Query().Get("hours"))
	step := stepFor(hours)
	if step < 60 {
		step = 60
	}
	since := time.Now().Add(-windowDur(hours)).UnixMilli()
	points, err := s.store.RollupTimeSeries(r.Context(), since, step, parseNodes(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if points == nil {
		points = []store.SeriesPoint{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"step": step, "points": points})
}

// getLatency returns mean latency over time, overall and per node, for the
// latency chart (honours the node focus filter).
func (s *Server) getLatency(w http.ResponseWriter, r *http.Request) {
	hours := clampHours(r.URL.Query().Get("hours"))
	step := stepFor(hours)
	if step < 60 {
		step = 60
	}
	since := time.Now().Add(-windowDur(hours)).UnixMilli()
	points, names, err := s.store.RollupLatency(r.Context(), since, step, parseNodes(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if points == nil {
		points = []store.LatencyPoint{}
	}
	if names == nil {
		names = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"step": step, "nodes": names, "points": points})
}

func (s *Server) getCategories(w http.ResponseWriter, r *http.Request) {
	hours := clampHours(r.URL.Query().Get("hours"))
	since := time.Now().Add(-windowDur(hours)).UnixMilli()
	cats, err := s.store.BlockedByCategory(r.Context(), since, parseNodes(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if cats == nil {
		cats = []store.CategoryCount{}
	}
	writeJSON(w, http.StatusOK, cats)
}

// getInsights returns windowed KPIs for the dashboard in one round trip,
// merged cluster-wide: this node's breakdowns plus each worker's latest reported
// insights, plus a per-node query distribution (the master is a resolver too).
func (s *Server) getInsights(w http.ResponseWriter, r *http.Request) {
	hours := clampHours(r.URL.Query().Get("hours"))
	since := time.Now().Add(-windowDur(hours)).UnixMilli()
	nodes := parseNodes(r)

	// Served from the materialized rollups so any window reads small pre-aggregated
	// tables instead of scanning the raw query_log. Top domains are loaded lazily
	// (see getTopDomains) since they need the raw log.
	summary, err := s.store.RollupSummary(r.Context(), since, nodes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	byNode, err := s.store.RollupByNode(r.Context(), since, nodes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if byNode == nil {
		byNode = []store.NodeQueryCount{}
	}
	clients, err := s.store.RollupTopClients(r.Context(), since, 12, nodes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if clients == nil {
		clients = []store.ClientStat{}
	}
	byUpstream, err := s.store.RollupByUpstream(r.Context(), since, nodes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if byUpstream == nil {
		byUpstream = []store.UpstreamStat{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"unique_clients": summary.UniqueClients,
		"avg_latency_ms": summary.AvgLatencyMS,
		"clients":        clients,
		"top_queried":    []store.DomainStat{},
		"top_blocked":    []store.DomainStat{},
		"qtypes":         []store.TypeStat{},
		"by_node":        byNode,
		"by_upstream":    byUpstream,
		"totals":         summary.Totals,
	})
}

// getTopDomains returns the top queried + top blocked domains for the window.
// Loaded lazily (the dashboard's Top-domains section is collapsed by default) and
// read from the raw query_log, since domains are too high-cardinality to roll up.
func (s *Server) getTopDomains(w http.ResponseWriter, r *http.Request) {
	hours := clampHours(r.URL.Query().Get("hours"))
	since := time.Now().Add(-windowDur(hours)).UnixMilli()
	nodes := parseNodes(r)
	queried, err := s.store.TopDomains(r.Context(), since, 12, false, nodes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	blocked, err := s.store.TopDomains(r.Context(), since, 12, true, nodes)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if queried == nil {
		queried = []store.DomainStat{}
	}
	if blocked == nil {
		blocked = []store.DomainStat{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"top_queried": queried, "top_blocked": blocked})
}

// parseNodes reads a ?nodes=master,worker-a filter into store node values
// ("master" maps to "", the master's own entries). Empty = all nodes.
func parseNodes(r *http.Request) []string {
	raw := strings.TrimSpace(r.URL.Query().Get("nodes"))
	if raw == "" {
		return nil
	}
	var out []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if p == "master" {
			p = ""
		}
		out = append(out, p)
	}
	return out
}

// clampHours parses the dashboard window in hours. Fractional values are allowed
// (e.g. 0.5 = 30 minutes) and the window is capped at 15 days (the longest range
// the UI offers; older data lives in VictoriaLogs).
func clampHours(s string) float64 {
	h, _ := strconv.ParseFloat(s, 64)
	if h <= 0 {
		h = 24
	}
	if h > 24*15 {
		h = 24 * 15
	}
	return h
}

// windowDur converts clamped hours to a Duration.
func windowDur(hours float64) time.Duration { return time.Duration(hours * float64(time.Hour)) }

// stepFor picks a time-series bucket size (seconds) so a window has ~48 buckets,
// never below 1s (matters for the 30-minute window).
func stepFor(hours float64) int {
	s := int(hours * 3600 / 48)
	if s < 1 {
		s = 1
	}
	return s
}

// getSettings returns the current operational settings (readonly access).
func (s *Server) getSettings(w http.ResponseWriter, _ *http.Request) {
	raw, err := s.store.GetSettings()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var settings resolver.Settings
	if raw != "" {
		_ = json.Unmarshal([]byte(raw), &settings)
	}
	// Show the effective upstream strategy/timeout even for settings saved
	// before those fields existed (absent = ordered, default timeout).
	settings.NormalizeUpstreams()
	writeJSON(w, http.StatusOK, settings)
}

// putSettings validates, persists, and applies new operational settings live.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	var in resolver.Settings
	if err := json.Unmarshal(body, &in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	// Blocked categories have their own endpoint; a settings save that doesn't
	// mention them (an older UI, a script) keeps them as they are.
	var keys map[string]json.RawMessage
	if json.Unmarshal(body, &keys) == nil {
		cur, curErr := s.loadSettings()
		if _, sent := keys["blocked_categories"]; !sent && curErr == nil {
			in.BlockedCategories = cur.BlockedCategories
		}
		// Schedules and client groups have their own endpoint too.
		if _, sent := keys["schedules"]; !sent && curErr == nil {
			in.Schedules = cur.Schedules
		}
		if _, sent := keys["client_groups"]; !sent && curErr == nil {
			in.ClientGroups = cur.ClientGroups
		}
		// Likewise the privacy level: a save that doesn't mention it must never
		// quietly turn privacy off.
		if _, sent := keys["privacy_level"]; !sent && curErr == nil {
			in.PrivacyLevel = cur.PrivacyLevel
		}
		if _, sent := keys["privacy_detail_hours"]; !sent && curErr == nil {
			in.PrivacyDetailHours = cur.PrivacyDetailHours
		}
		if _, sent := keys["privacy_domain_k"]; !sent && curErr == nil {
			in.PrivacyDomainK = cur.PrivacyDomainK
		}
	}
	if in.BlockedCategories, err = cleanBlockedCategories(in.BlockedCategories); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	in.CategoryDomains = nil // computed when replicating, never stored
	if len(in.Upstreams) == 0 {
		writeError(w, http.StatusBadRequest, "at least one upstream is required")
		return
	}
	if in.BlockResponse != "zeroip" {
		in.BlockResponse = "nxdomain"
	}
	if in.RateLimitQPM < 0 {
		in.RateLimitQPM = 0
	}
	if in.Cache.MaxEntries < 0 {
		in.Cache.MaxEntries = 0
	}
	normalizePrivacy(&in)
	in.NormalizeUpstreams()
	b, err := json.Marshal(in)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := s.store.SaveSettings(string(b)); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.res.ApplySettings(in)
	writeJSON(w, http.StatusOK, in)
}

// getQueryLog returns a filtered, sorted page of the query log. Query params:
// ?search= (name/client substring), ?action=, ?qtype=, ?category=, ?sort= (time|
// name|client|qtype|action|category|rcode|ms|node), ?desc=true, ?nodes=, ?limit/?offset.
func (s *Server) getQueryLog(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	var sinceMs int64
	if h, _ := strconv.ParseFloat(q.Get("hours"), 64); h > 0 {
		sinceMs = time.Now().Add(-windowDur(h)).UnixMilli()
	}
	entries, total, err := s.store.SearchQueryLog(r.Context(), store.QueryLogQuery{
		Search:   strings.TrimSpace(q.Get("search")),
		Action:   strings.TrimSpace(q.Get("action")),
		QType:    strings.TrimSpace(q.Get("qtype")),
		Category: strings.TrimSpace(q.Get("category")),
		Content:  strings.TrimSpace(q.Get("content")),
		// The upstream that answered, and the conditional forwarder that
		// routed it (see store.QueryLogQuery).
		Upstream:  strings.TrimSpace(q.Get("upstream")),
		Forwarder: strings.TrimSpace(q.Get("forwarder")),
		Nodes:     parseNodes(r),
		SinceMs:   sinceMs,
		Sort:      strings.TrimSpace(q.Get("sort")),
		Desc:      q.Get("desc") == "true" || q.Get("desc") == "1",
		Limit:     limit,
		Offset:    offset,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if entries == nil {
		entries = []store.QueryLogEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries, "total": total})
}

// listRules returns manual (non-list) rules; list-owned rules are viewed per
// list via GET /api/lists/{id}/rules.
func (s *Server) listRules(w http.ResponseWriter, _ *http.Request) {
	rules, err := s.store.ManualRules()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if rules == nil {
		rules = []store.Rule{}
	}
	writeJSON(w, http.StatusOK, rules)
}

func (s *Server) addRule(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Action   string `json:"action"`
		Domain   string `json:"domain"`
		Category string `json:"category"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if in.Action != "allow" && in.Action != "deny" {
		writeError(w, http.StatusBadRequest, "action must be allow or deny")
		return
	}
	domain := filter.Normalize(in.Domain)
	if domain == "" {
		writeError(w, http.StatusBadRequest, "domain required")
		return
	}
	category := normalizeCategory(in.Category)
	id, err := s.store.AddRule(in.Action, domain, category)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.afterChange()
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "action": in.Action, "domain": domain, "category": category})
}

func (s *Server) importRules(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Text     string `json:"text"`
		Category string `json:"category"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	parsed := ruleimport.Parse(in.Text)
	if len(parsed) == 0 {
		writeError(w, http.StatusBadRequest, "no valid rules found in input")
		return
	}
	category := normalizeCategory(in.Category)
	rules := make([]store.Rule, 0, len(parsed))
	for _, p := range parsed {
		rules = append(rules, store.Rule{Action: p.Action, Domain: p.Domain, Category: category})
	}
	n, err := s.store.AddRulesBulk(rules)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.afterChange()
	writeJSON(w, http.StatusCreated, map[string]any{"imported": n})
}

func (s *Server) deleteRule(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	if err := s.store.DeleteRule(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.afterChange()
	w.WriteHeader(http.StatusNoContent)
}

// rewriteOut is a rewrite as the API returns it: unlike the snapshot sent to
// agents, every row carries its owner, empty or not.
type rewriteOut struct {
	store.Rewrite
	Source     string `json:"source"`
	ExternalID string `json:"external_id"`
}

func rewriteJSON(rw store.Rewrite) rewriteOut {
	return rewriteOut{Rewrite: rw, Source: rw.Source, ExternalID: rw.ExternalID}
}

// listRewrites returns every rewrite, or with ?source=<slug> only that
// integration's rows (?source= with no value: only the manual ones).
func (s *Server) listRewrites(w http.ResponseWriter, r *http.Request) {
	rws, err := s.store.ListRewrites()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	q := r.URL.Query()
	out := make([]rewriteOut, 0, len(rws))
	for _, rw := range rws {
		if q.Has("source") && rw.Source != q.Get("source") {
			continue
		}
		out = append(out, rewriteJSON(rw))
	}
	writeJSON(w, http.StatusOK, out)
}

// maxExternalIDLen bounds an integration's opaque key for a rewrite.
const maxExternalIDLen = 256

// writeRewriteConflict answers 409 naming the row in the way and its owner
// ("" = manual), so an integration can log the conflict and move on.
func writeRewriteConflict(w http.ResponseWriter, id int64, source, msg string) {
	noteError(w, msg)
	writeJSON(w, http.StatusConflict, map[string]any{"error": msg, "id": id, "source": source})
}

// rewriteOwnerMismatch is the 409 message for an edit or delete of rw that
// names another owner than its own.
func rewriteOwnerMismatch(rw store.Rewrite, named string) string {
	what := rw.Domain + " " + rw.RRType
	if rw.Source == "" {
		return what + " is a manual rewrite, not managed by " + named
	}
	return what + " is managed by " + rw.Source + ": change it there, or detach it first"
}

func (s *Server) addRewrite(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Domain      string   `json:"domain"`
		RRType      string   `json:"rrtype"`
		Value       string   `json:"value"`
		ScopeType   string   `json:"scope_type"`
		ScopeValues []string `json:"scope_values"`
		Source      string   `json:"source"`
		ExternalID  string   `json:"external_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	switch in.RRType {
	case "A", "AAAA", "CNAME":
	default:
		writeError(w, http.StatusBadRequest, "rrtype must be A, AAAA, or CNAME")
		return
	}
	domain := filter.Normalize(in.Domain)
	if domain == "" || in.Value == "" {
		writeError(w, http.StatusBadRequest, "domain and value required")
		return
	}
	// Wildcards are allowed only as a single leading "*." label.
	if strings.Contains(domain, "*") && (!strings.HasPrefix(domain, "*.") || strings.Contains(domain[2:], "*")) {
		writeError(w, http.StatusBadRequest, "wildcards must be a single leading label, e.g. *.example.com")
		return
	}
	if in.Source != "" && !store.ValidRewriteSource(in.Source) {
		writeError(w, http.StatusBadRequest, "source must be 1-32 lowercase letters, digits or dashes")
		return
	}
	if in.ExternalID != "" && in.Source == "" {
		writeError(w, http.StatusBadRequest, "external_id needs a source")
		return
	}
	if len(in.ExternalID) > maxExternalIDLen {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("external_id is limited to %d bytes", maxExternalIDLen))
		return
	}
	scopeType, valsJSON, err := store.CanonicalScope(in.ScopeType, in.ScopeValues)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if conflict, err := s.store.RewriteScopeConflict(domain, in.RRType, scopeType, valsJSON, 0); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if conflict {
		writeError(w, http.StatusConflict, "another rewrite for this domain already targets overlapping "+scopeType)
		return
	}
	id, err := s.store.UpsertRewrite(store.Rewrite{Domain: domain, RRType: in.RRType, Value: in.Value,
		ScopeType: scopeType, ScopeValues: in.ScopeValues, Source: in.Source, ExternalID: in.ExternalID})
	var owned *store.RewriteConflictError
	if errors.As(err, &owned) {
		writeRewriteConflict(w, owned.ID, owned.Source, owned.Error())
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.afterChange()
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "domain": domain, "rrtype": in.RRType, "value": in.Value,
		"scope_type": scopeType, "scope_values": in.ScopeValues, "source": in.Source, "external_id": in.ExternalID})
}

// updateRewrite edits a rewrite's value, enabled flag, and scope in place, so
// re-scoping doesn't require delete-and-recreate. Only the row's owner may
// change its value or scope (body "source", "" = manual); the enabled flag is
// the operator's and can be toggled on any row.
func (s *Server) updateRewrite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	var in struct {
		Value       string   `json:"value"`
		Enabled     bool     `json:"enabled"`
		ScopeType   string   `json:"scope_type"`
		ScopeValues []string `json:"scope_values"`
		Source      string   `json:"source"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON")
		return
	}
	if in.Value == "" {
		writeError(w, http.StatusBadRequest, "value required")
		return
	}
	scopeType, valsJSON, err := store.CanonicalScope(in.ScopeType, in.ScopeValues)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	// The domain+rrtype being edited are needed for the overlap check.
	rws, err := s.store.ListRewrites()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var cur *store.Rewrite
	for i := range rws {
		if rws[i].ID == id {
			cur = &rws[i]
			break
		}
	}
	if cur == nil {
		writeError(w, http.StatusNotFound, "rewrite not found")
		return
	}
	toggleOnly := in.Value == cur.Value && scopeType == cur.ScopeType && valsJSON == scopeValuesJSON(cur.ScopeValues)
	if in.Source != cur.Source && !toggleOnly {
		writeRewriteConflict(w, cur.ID, cur.Source, rewriteOwnerMismatch(*cur, in.Source))
		return
	}
	// RewriteScopeConflict deliberately skips rows whose scope is IDENTICAL to
	// the new one (that's the correct upsert behavior for POST), so re-scoping
	// this row onto another row's exact (domain+rrtype+scope) would sail past it
	// and hit the UNIQUE constraint as a raw 500. Catch that case here.
	for i := range rws {
		if rws[i].ID == id || rws[i].Domain != cur.Domain || rws[i].RRType != cur.RRType {
			continue
		}
		if rws[i].ScopeType == scopeType && scopeValuesJSON(rws[i].ScopeValues) == valsJSON {
			writeError(w, http.StatusConflict, "another rewrite for this domain already has this exact scope")
			return
		}
	}
	if conflict, err := s.store.RewriteScopeConflict(cur.Domain, cur.RRType, scopeType, valsJSON, id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	} else if conflict {
		writeError(w, http.StatusConflict, "another rewrite for this domain already targets overlapping "+scopeType)
		return
	}
	if err := s.store.UpdateRewrite(id, in.Value, in.Enabled, scopeType, in.ScopeValues); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.afterChange()
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "value": in.Value, "enabled": in.Enabled, "scope_type": scopeType,
		"scope_values": in.ScopeValues, "source": cur.Source, "external_id": cur.ExternalID})
}

// deleteRewrite removes a rewrite. An owned row is deleted only by naming its
// owner (?source=<slug>); a manual row only without one.
func (s *Server) deleteRewrite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	cur, ok, err := s.store.GetRewrite(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		w.WriteHeader(http.StatusNoContent) // already gone
		return
	}
	if named := r.URL.Query().Get("source"); named != cur.Source {
		writeRewriteConflict(w, cur.ID, cur.Source, rewriteOwnerMismatch(cur, named))
		return
	}
	if err := s.store.DeleteRewrite(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.afterChange()
	w.WriteHeader(http.StatusNoContent)
}

// detachRewrite hands an owned rewrite over to the operator: it becomes a
// manual row, which its former integration then meets as a conflict. What
// agents serve doesn't change, so there is nothing to reload.
func (s *Server) detachRewrite(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid id")
		return
	}
	rw, ok, err := s.store.GetRewrite(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeError(w, http.StatusNotFound, "rewrite not found")
		return
	}
	if err := s.store.DetachRewrite(id); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rw.Source, rw.ExternalID = "", ""
	writeJSON(w, http.StatusOK, rewriteJSON(rw))
}

// afterChange reloads the local policy after a config mutation. The cluster
// version is a content hash (store.ConfigVersion), so workers detect the change
// on their next poll without an explicit bump. It also rebuilds the client-name
// index derived from rewrites, so a rewrite edit renames clients immediately.
func (s *Server) afterChange() {
	if s.enricher != nil {
		s.enricher.RefreshRewrites()
	}
	if s.reload == nil {
		return
	}
	if err := s.reload(); err != nil {
		slog.Warn("policy reload failed", "err", err)
	}
}

// scopeValuesJSON reproduces the canonical JSON encoding of an already-stored
// (and thus already-canonical) scope values slice, so it can be compared
// byte-for-byte against a freshly canonicalized scope's JSON encoding.
func scopeValuesJSON(vals []string) string {
	if len(vals) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(vals)
	return string(b)
}

func normalizeCategory(c string) string {
	switch c {
	case "ads", "trackers", "malware", "phishing", "not-found", "custom":
		return c
	default:
		return "custom"
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	noteError(w, msg) // surfaced by logRequests' warn line
	writeJSON(w, code, map[string]string{"error": msg})
}
