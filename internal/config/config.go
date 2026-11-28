// Package config loads and validates MazeDNS runtime configuration.
package config

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Duration is a time.Duration that unmarshals from strings like "10s" or "24h".
type Duration time.Duration

// UnmarshalYAML parses a duration string.
func (d *Duration) UnmarshalYAML(value *yaml.Node) error {
	var s string
	if err := value.Decode(&s); err != nil {
		return err
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// Std returns the value as a standard time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Config is the full MazeDNS configuration.
type Config struct {
	Listen     Listen      `yaml:"listen"`
	Upstreams  []string    `yaml:"upstreams"`
	Forwarders []Forwarder `yaml:"forwarders"`

	// UpstreamStrategy is how several upstreams are used: "ordered" (default:
	// strict failover, one at a time) or "hedged" (parallel after a short delay).
	UpstreamStrategy string `yaml:"upstream_strategy"`
	// UpstreamTimeout is the ordered strategy's per-upstream failover timeout
	// (e.g. "1500ms"); 0 = the built-in default.
	UpstreamTimeout Duration `yaml:"upstream_timeout"`

	Zones      []Zone      `yaml:"zones"`
	RateLimit  RateLimit   `yaml:"rate_limit"`
	DNSSEC     DNSSEC      `yaml:"dnssec"`
	DoT        Endpoint    `yaml:"dot"`
	DoH        DoHEndpoint `yaml:"doh"`
	TLS        TLS         `yaml:"tls"`
	Cache      Cache       `yaml:"cache"`
	Filter     Filter      `yaml:"filter"`
	API        API         `yaml:"api"`
	Auth       Auth        `yaml:"auth"`
	Classifier Classifier  `yaml:"classifier"`
	Cluster    Cluster     `yaml:"cluster"`
	Database   Database    `yaml:"database"`
	Log        Log         `yaml:"log"`
	Metrics    Metrics     `yaml:"metrics"`

	// Deprecations holds one-line notices for removed/ignored config keys and env
	// vars encountered during Load. It is not serialized; callers log it after the
	// logger is configured (Load runs before that).
	Deprecations []string `yaml:"-"`
}

// Listen is the DNS listener address.
type Listen struct {
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

// Forwarder routes a domain suffix to specific upstreams (split-horizon).
type Forwarder struct {
	Suffix    string   `yaml:"suffix"`
	Upstreams []string `yaml:"upstreams"`
}

// Zone is an authoritative zone served locally.
type Zone struct {
	Name    string       `yaml:"name"`
	Records []ZoneRecord `yaml:"records"`
}

// ZoneRecord is one record in an authoritative zone.
type ZoneRecord struct {
	Name  string `yaml:"name"` // relative label; "@" or "" = apex
	Type  string `yaml:"type"` // A | AAAA | CNAME | TXT | MX
	Value string `yaml:"value"`
	TTL   uint32 `yaml:"ttl"`
}

// RateLimit configures per-client query-rate limiting.
type RateLimit struct {
	Enabled bool `yaml:"enabled"`
	QPM     int  `yaml:"qpm"` // max queries per minute per client IP
}

// DNSSEC configures DNSSEC-aware forwarding.
type DNSSEC struct {
	Enabled bool `yaml:"enabled"` // force the DO bit upstream + surface AD
}

// Endpoint is a generic enable/address/port listener (used for DoT).
type Endpoint struct {
	Enabled bool   `yaml:"enabled"`
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

// DoHEndpoint is the DNS-over-HTTPS listener.
type DoHEndpoint struct {
	Enabled bool   `yaml:"enabled"`
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
	Path    string `yaml:"path"`
}

// TLS holds the certificate used by the encrypted DNS endpoints.
type TLS struct {
	CertFile string `yaml:"cert_file"`
	KeyFile  string `yaml:"key_file"`
}

// Cache configures the response cache.
type Cache struct {
	Enabled    bool     `yaml:"enabled"`
	MaxEntries int      `yaml:"max_entries"`
	MinTTL     Duration `yaml:"min_ttl"`
	MaxTTL     Duration `yaml:"max_ttl"`
}

// Filter configures blocklist-based filtering.
type Filter struct {
	Enabled        bool     `yaml:"enabled"`
	BlockResponse  string   `yaml:"block_response"` // "nxdomain" | "zeroip"
	BlocklistFiles []string `yaml:"blocklist_files"`
}

// API configures the HTTP control-plane / metrics / UI server.
type API struct {
	Enabled bool   `yaml:"enabled"`
	Address string `yaml:"address"`
	Port    int    `yaml:"port"`
}

// Auth configures authentication for the control plane and UI. Enabled and
// SessionTTL are read on every start; OIDC is seed-only (it populates the DB on
// first boot and is edited in the UI thereafter). The first admin is created by
// the setup wizard, not from config — Admin is retained only so an older file
// that still has an `auth.admin:` block parses without error.
type Auth struct {
	Enabled bool `yaml:"enabled"`
	// SessionTTL is how long a sign-in lasts, counted from the sign-in and never
	// renewed while used, so a stolen cookie still expires. MAZEDNS_SESSION_TTL;
	// DefaultSessionTTL when unset or not positive.
	SessionTTL Duration       `yaml:"session_ttl"`
	Admin      AdminBootstrap `yaml:"admin"` // deprecated/ignored: use the setup wizard or `reset-admin`
	OIDC       OIDC           `yaml:"oidc"`
}

// AdminBootstrap is a deprecated, ignored field (kept so old config files parse).
// The first admin is created by the first-boot setup wizard; recover with the
// `control-plane reset-admin` subcommand.
type AdminBootstrap struct {
	Username string `yaml:"username"`
	Password string `yaml:"password"`
}

// OIDC configures Single Sign-On via an OpenID Connect provider (e.g. Authentik).
// Every field can also be set from the environment (MAZEDNS_OIDC_ISSUER,
// MAZEDNS_OIDC_CLIENT_ID, MAZEDNS_OIDC_CLIENT_SECRET, MAZEDNS_OIDC_REDIRECT_URL,
// MAZEDNS_OIDC_SCOPES, MAZEDNS_OIDC_GROUPS_CLAIM, MAZEDNS_OIDC_ADMIN_GROUP,
// MAZEDNS_OIDC_ENABLED), which is the preferred way to configure SSO in
// containers. Env values override the YAML file.
type OIDC struct {
	Enabled      bool     `yaml:"enabled"`
	Issuer       string   `yaml:"issuer"`
	ClientID     string   `yaml:"client_id"`
	ClientSecret string   `yaml:"client_secret"`
	RedirectURL  string   `yaml:"redirect_url"`
	Scopes       []string `yaml:"scopes"`
	GroupsClaim  string   `yaml:"groups_claim"`
	AdminGroup   string   `yaml:"admin_group"`
	// AdminEmail is the explicit bootstrap admin identity: the email (or subject)
	// granted the admin role on every OIDC login, regardless of group membership.
	AdminEmail string `yaml:"admin_email"`
	// DisablePasswordLogin removes local username/password login when SSO is
	// enabled (SSO becomes the only way in). Ignored if OIDC fails to initialize,
	// so a broken provider can't lock everyone out.
	DisablePasswordLogin bool `yaml:"disable_password_login"`
	// AutoLogin redirects straight to the SSO provider instead of showing the
	// login form (the user can still log out and choose another method).
	AutoLogin bool `yaml:"auto_login"`
}

// Classifier configures optional LLM-based domain classification against a
// local, OpenAI-compatible model endpoint (Ollama, llama.cpp, LM Studio, …).
// Disabled by default; runs only on the master. The enforcement mode is seeded
// from here and then changeable at runtime from the UI.
type Classifier struct {
	Enabled bool `yaml:"enabled"`
	// AIEnabled turns the optional LLM layer on (off by default: nothing is
	// sent to a model unless chosen). AIDisabled is the older opposite switch
	// and still wins.
	AIEnabled  bool   `yaml:"ai_enabled"`
	AIDisabled bool   `yaml:"ai_disabled"`
	Provider   string `yaml:"provider"`    // openai (OpenAI-compatible, default) | anthropic
	Endpoint   string `yaml:"endpoint"`    // OpenAI-compatible base URL, e.g. http://localhost:11434/v1
	Model      string `yaml:"model"`       // model name, e.g. "llama3.2"
	APIKey     string `yaml:"api_key"`     // usually empty for local models
	Mode       string `yaml:"mode"`        // off | suggest | auto (initial enforcement mode)
	MinGapMS   int    `yaml:"min_gap_ms"`  // min spacing between model calls (rate limit)
	TimeoutSec int    `yaml:"timeout_sec"` // per-request timeout (local models warm up slowly)
	// Trusted list (reduces false positives): a built-in public default is used
	// unless TrustedDisableDefault; TrustedListURL adds a custom source.
	TrustedListURL        string `yaml:"trusted_list_url"`
	TrustedTopN           int    `yaml:"trusted_top_n"`
	TrustedDisableDefault bool   `yaml:"trusted_disable_default"`
	// Threat lists (corroborate malicious verdicts): ThreatFeeds enables built-in
	// public feeds (urlhaus, phishing_army, hagezi_tif, phishing_filter, …);
	// ThreatListURL adds custom sources (one per line / comma-separated).
	ThreatFeeds          []string `yaml:"threat_feeds"`
	ThreatListURL        string   `yaml:"threat_list_url"`
	ThreatDisableDefault bool     `yaml:"threat_disable_default"`
	// WhoisEnabled enriches classifications with RDAP/WHOIS registration data
	// (domain age etc.) as a signal for the model.
	WhoisEnabled bool `yaml:"whois_enabled"`
	// Reputation enrichment (optional, key-gated): VirusTotal (domain), AbuseIPDB
	// (resolved IP), and Kaspersky OpenTIP (domain) corroborate verdicts.
	VTEnabled        bool   `yaml:"vt_enabled"`
	VTAPIKey         string `yaml:"vt_api_key"`
	AbuseIPDBEnabled bool   `yaml:"abuseipdb_enabled"`
	AbuseIPDBAPIKey  string `yaml:"abuseipdb_api_key"`
	OpenTIPEnabled   bool   `yaml:"opentip_enabled"`
	OpenTIPAPIKey    string `yaml:"opentip_api_key"`
}

// Cluster configures control-plane<->agent configuration replication.
// Clustering is core to MazeDNS, not an opt-in: the control plane always serves
// cluster endpoints, and an agent joins automatically whenever a control plane is
// configured (cp_url plus a credential). Each agent authenticates with a per-node
// API key, obtained automatically by self-enrolling with an enrollment key
// (JoinToken), or supplied directly via NodeKey.
type Cluster struct {
	// Control-plane side.
	JoinToken       string   `yaml:"join_token"`       // DEPRECATED: enrollment keys are now UI-managed. If set, it is auto-imported once as a never-expiring DB enrollment key on boot (log warns). Prefer creating keys in the UI.
	RequireApproval bool     `yaml:"require_approval"` // hold self-enrolled agents until an admin approves them
	KeyMaxAge       Duration `yaml:"key_max_age"`      // control-plane: rotate a node's key once older than this (default 720h/30d; unset = default)
	KeyGrace        Duration `yaml:"key_grace"`        // control-plane: overlap window a rotated-out node key stays valid (default 15m)

	// Agent side.
	CPURL     string   `yaml:"cp_url"`     // agent: control-plane base URL, e.g. http://control-plane:8080
	MasterURL string   `yaml:"master_url"` // deprecated alias of cp_url
	MasterIP  string   `yaml:"master_ip"`  // agent: pin the control-plane IP (skip DNS); TLS still uses the URL host
	NodeName  string   `yaml:"node_name"`  // agent: INITIAL display label to enroll under (defaults to the hostname). Identity is a server-assigned UUID; this label is editable later in the UI and changing node_name afterwards does not change the node's identity.
	NodeKey   string   `yaml:"node_key"`   // agent: per-node API key (auto-issued when using join_token)
	Interval  Duration `yaml:"interval"`   // agent: snapshot poll interval
	// AdvertiseAddr is the address other hosts use to reach this node's DNS (the
	// site-reachable IP). Set it when the auto-detected address would be wrong —
	// e.g. a docker-internal IP that doesn't exist on the LAN. Used for display and
	// the generated client config, not for serving.
	AdvertiseAddr string `yaml:"advertise_addr"`
}

// Database configures the datastore. The default is embedded SQLite (driver
// "sqlite", file at Path). Set Driver to "postgres" and DSN to a connection
// string to use an external PostgreSQL server instead.
type Database struct {
	Driver string `yaml:"driver"` // "sqlite" (default) | "postgres"
	Path   string `yaml:"path"`   // sqlite: database file
	DSN    string `yaml:"dsn"`    // postgres: e.g. postgres://user:pass@host:5432/mazedns?sslmode=disable
	// CacheMB is each SQLite connection's page cache in MiB (0 = the store's
	// default, see store.DefaultCacheMiB). Up to nine connections hold one
	// each, outside the Go heap. MAZEDNS_DB_CACHE_MB.
	CacheMB int `yaml:"cache_mb"`
}

// Log configures logging.
type Log struct {
	Level    string `yaml:"level"` // debug|info|warn|error
	QueryLog bool   `yaml:"query_log"`
	// FlushInterval is how often the control plane writes the query logs
	// resolvers shipped, all of them in one transaction (each commit rewrites
	// the newest index page of every client, category and action it touches,
	// so fewer commits mean fewer disk writes). Pages reading the stored log
	// trail by up to this much; the Live view does not. At least
	// MinFlushInterval. MAZEDNS_QUERYLOG_FLUSH_INTERVAL.
	FlushInterval Duration `yaml:"flush_interval"`
}

// DefaultSessionTTL is Auth.SessionTTL when nothing sets it.
const DefaultSessionTTL = 24 * time.Hour

// DefaultFlushInterval and MinFlushInterval bound Log.FlushInterval. Below a
// resolver sync (30s) writing more often brings no fresher data.
const (
	DefaultFlushInterval = 5 * time.Minute
	MinFlushInterval     = 30 * time.Second
)

// Metrics groups the metrics/logs export integrations.
type Metrics struct {
	VictoriaMetrics VictoriaMetrics `yaml:"victoria_metrics"`
	VictoriaLogs    VictoriaLogs    `yaml:"victoria_logs"`
}

// VictoriaLogs ships the (cluster-wide) query log from the master to a
// VictoriaLogs instance for long-term retention beyond the local SQLite window.
type VictoriaLogs struct {
	Enabled  bool     `yaml:"enabled"`
	URL      string   `yaml:"url"`      // base URL, e.g. http://victorialogs:9428
	Interval Duration `yaml:"interval"` // ship interval (default 15s)
	Username string   `yaml:"username"`
	Password string   `yaml:"password"`
}

// VictoriaMetrics pushes this node's Prometheus metrics to a VictoriaMetrics
// instance (its Prometheus text import endpoint) on an interval. Each node pushes
// its own metrics labelled with `instance`, so a cluster's metrics aggregate in VM
// without VM having to scrape every node.
type VictoriaMetrics struct {
	Enabled  bool     `yaml:"enabled"`
	URL      string   `yaml:"url"`      // base URL, e.g. http://victoriametrics:8428
	Interval Duration `yaml:"interval"` // push interval (default 15s)
	Job      string   `yaml:"job"`      // job label (default "mazedns")
	Instance string   `yaml:"instance"` // instance label (default: hostname)
	Username string   `yaml:"username"` // optional HTTP basic auth
	Password string   `yaml:"password"`
}

// Default returns a Config populated with sensible defaults.
func Default() Config {
	return Config{
		Listen:    Listen{Address: "0.0.0.0", Port: 53},
		Upstreams: []string{"1.1.1.1:53", "9.9.9.9:53"},
		DoT:       Endpoint{Enabled: false, Address: "0.0.0.0", Port: 853},
		DoH:       DoHEndpoint{Enabled: false, Address: "0.0.0.0", Port: 8443, Path: "/dns-query"},
		Cache: Cache{
			Enabled:    true,
			MaxEntries: 10000,
			MinTTL:     Duration(10 * time.Second),
			MaxTTL:     Duration(24 * time.Hour),
		},
		Filter: Filter{
			Enabled:       true,
			BlockResponse: "nxdomain",
		},
		API: API{Enabled: true, Address: "127.0.0.1", Port: 8080},
		Auth: Auth{
			Enabled:    true,
			SessionTTL: Duration(DefaultSessionTTL),
		},
		Classifier: Classifier{
			Endpoint:   "http://localhost:11434/v1",
			Model:      "llama3.2",
			Mode:       "suggest",
			MinGapMS:   1000,
			TimeoutSec: 60,
			// WHOIS, threat feeds and the AI layer start off: nothing in the
			// classifier contacts a third party unless the operator turns it on.
		},
		Cluster:  Cluster{Interval: Duration(30 * time.Second)},
		Database: Database{Path: "mazedns.db"},
		Log:      Log{Level: "info", QueryLog: false, FlushInterval: Duration(DefaultFlushInterval)},
		Metrics: Metrics{
			VictoriaMetrics: VictoriaMetrics{
				Interval: Duration(15 * time.Second),
				Job:      "mazedns",
			},
			VictoriaLogs: VictoriaLogs{Interval: Duration(15 * time.Second)},
		},
	}
}

// Load reads YAML from path, overlays it onto defaults, resolves relative
// blocklist paths against the config file's directory, applies env overrides,
// and validates the result.
func Load(path string) (Config, error) {
	cfg := Default()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config: %w", err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	// cluster.enabled was removed: clustering is now automatic. yaml.Unmarshal
	// silently drops the unknown key, so probe for it separately to warn.
	var probe struct {
		Cluster struct {
			Enabled *bool `yaml:"enabled"`
		} `yaml:"cluster"`
	}
	if yaml.Unmarshal(data, &probe) == nil && probe.Cluster.Enabled != nil {
		cfg.Deprecations = append(cfg.Deprecations,
			"config: cluster.enabled was removed and is ignored — clustering is automatic (a resolver joins when cp_url and a credential are set)")
	}
	dir := filepath.Dir(path)
	for i, f := range cfg.Filter.BlocklistFiles {
		if !filepath.IsAbs(f) {
			cfg.Filter.BlocklistFiles[i] = filepath.Join(dir, f)
		}
	}
	// Deployment-time env overrides (handy for containers).
	if v := os.Getenv("MAZEDNS_LISTEN_ADDRESS"); v != "" {
		cfg.Listen.Address = v
	}
	// MAZEDNS_LISTEN_PORT overrides the DNS listen port — handy for running on a
	// non-privileged port during local development without editing the config
	// (e.g. MAZEDNS_LISTEN_PORT=5300 on macOS, which reserves <1024 for root).
	if v := os.Getenv("MAZEDNS_LISTEN_PORT"); v != "" {
		if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			cfg.Listen.Port = p
		}
	}
	// MAZEDNS_BLOCKLIST_FILES replaces filter.blocklist_files with a comma/space
	// separated list of paths — handy for pointing a container at a mounted
	// blocklist without editing the baked config. Use absolute paths (env values
	// are not resolved relative to the config file).
	if v := os.Getenv("MAZEDNS_BLOCKLIST_FILES"); v != "" {
		cfg.Filter.BlocklistFiles = splitList(v)
	}
	if v := os.Getenv("MAZEDNS_API_ADDRESS"); v != "" {
		cfg.API.Address = v
	}
	// MAZEDNS_API_PORT moves the HTTP API (/healthz, /metrics, UI on the control
	// plane) — needed under host networking when :8080 is taken on the host, e.g.
	// an agent sharing a host with the control plane.
	if v := os.Getenv("MAZEDNS_API_PORT"); v != "" {
		if p, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
			cfg.API.Port = p
		}
	}
	if v := os.Getenv("MAZEDNS_DB_PATH"); v != "" {
		cfg.Database.Path = v
	}
	if v := os.Getenv("MAZEDNS_DB_DRIVER"); v != "" {
		cfg.Database.Driver = v
	}
	if v := os.Getenv("MAZEDNS_DB_DSN"); v != "" {
		cfg.Database.DSN = v
		// A DSN in the environment implies an external DB unless the driver is
		// also set there: the YAML's driver (the shipped config says "sqlite")
		// must not silently win, or the DSN is ignored and SQLite is opened.
		if os.Getenv("MAZEDNS_DB_DRIVER") == "" {
			cfg.Database.Driver = "postgres"
		}
	}
	if v := os.Getenv("MAZEDNS_DB_CACHE_MB"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			cfg.Database.CacheMB = n
		}
	}
	if v := os.Getenv("MAZEDNS_LOG_LEVEL"); v != "" {
		cfg.Log.Level = v
	}
	// Agent: control-plane URL (MAZEDNS_CP_URL, or the deprecated MAZEDNS_MASTER_URL).
	if v := firstEnv("MAZEDNS_CP_URL", "MAZEDNS_MASTER_URL"); v != "" {
		cfg.Cluster.CPURL = v
	}
	if v := os.Getenv("MAZEDNS_NODE_KEY"); v != "" {
		cfg.Cluster.NodeKey = v
	}
	if v := os.Getenv("MAZEDNS_NODE_NAME"); v != "" {
		cfg.Cluster.NodeName = v
	}
	// Agent: enrollment key for self-enrollment. MAZEDNS_JOIN_TOKEN keeps its name
	// for compatibility; on the control plane its value is now a UI-created
	// enrollment key (auto-imported if set via config — see cmd/control-plane).
	if v := os.Getenv("MAZEDNS_JOIN_TOKEN"); v != "" {
		cfg.Cluster.JoinToken = v
	}
	if v := os.Getenv("MAZEDNS_REQUIRE_APPROVAL"); v == "true" || v == "1" {
		cfg.Cluster.RequireApproval = true
	}
	// Control-plane: per-node key rotation policy.
	if v := os.Getenv("MAZEDNS_KEY_MAX_AGE"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Cluster.KeyMaxAge = Duration(d)
		}
	}
	if v := os.Getenv("MAZEDNS_KEY_GRACE"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Cluster.KeyGrace = Duration(d)
		}
	}
	// Control plane: how long a sign-in lasts.
	if v := os.Getenv("MAZEDNS_SESSION_TTL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Auth.SessionTTL = Duration(d)
		}
	}
	// Control plane: how often shipped query logs are written.
	if v := os.Getenv("MAZEDNS_QUERYLOG_FLUSH_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.Log.FlushInterval = Duration(d)
		}
	}
	if v := firstEnv("MAZEDNS_MASTER_IP", "MAZEDNS_CP_IP"); v != "" {
		cfg.Cluster.MasterIP = v
	}
	if v := os.Getenv("MAZEDNS_ADVERTISE_ADDR"); v != "" {
		cfg.Cluster.AdvertiseAddr = v
	}
	if v := os.Getenv("MAZEDNS_CLUSTER_ENABLED"); v != "" {
		cfg.Deprecations = append(cfg.Deprecations,
			"env: MAZEDNS_CLUSTER_ENABLED was removed and is ignored — clustering is automatic (a resolver joins when MAZEDNS_CP_URL and a credential are set)")
	}
	if v := os.Getenv("MAZEDNS_CLASSIFIER_ENABLED"); v == "true" || v == "1" {
		cfg.Classifier.Enabled = true
	}
	// Naming a model or an endpoint in the environment is choosing the AI layer.
	if v := os.Getenv("MAZEDNS_CLASSIFIER_ENDPOINT"); v != "" {
		cfg.Classifier.Endpoint = v
		cfg.Classifier.AIEnabled = true
	}
	if v := os.Getenv("MAZEDNS_CLASSIFIER_MODEL"); v != "" {
		cfg.Classifier.Model = v
		cfg.Classifier.AIEnabled = true
	}
	if v := os.Getenv("MAZEDNS_CLASSIFIER_MODE"); v != "" {
		cfg.Classifier.Mode = v
	}
	if v := os.Getenv("MAZEDNS_CLASSIFIER_API_KEY"); v != "" {
		cfg.Classifier.APIKey = v
	}
	applyOIDCEnv(&cfg.Auth.OIDC)
	if cfg.Auth.SessionTTL.Std() <= 0 {
		cfg.Auth.SessionTTL = Duration(DefaultSessionTTL)
	}
	switch d := cfg.Log.FlushInterval.Std(); {
	case d <= 0:
		cfg.Log.FlushInterval = Duration(DefaultFlushInterval)
	case d < MinFlushInterval:
		cfg.Log.FlushInterval = Duration(MinFlushInterval)
	}
	if err := cfg.validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// applyOIDCEnv overlays MAZEDNS_OIDC_* environment variables onto the OIDC
// config, so SSO can be configured entirely from the container environment
// (handy for Docker / Compose / Kubernetes) without editing the YAML file.
// Setting MAZEDNS_OIDC_ISSUER (or _ENABLED=true) turns SSO on.
func applyOIDCEnv(o *OIDC) {
	if v := envClean("MAZEDNS_OIDC_ISSUER"); v != "" {
		o.Issuer = v
		o.Enabled = true
	}
	if v := envClean("MAZEDNS_OIDC_CLIENT_ID"); v != "" {
		o.ClientID = v
	}
	if v := envClean("MAZEDNS_OIDC_CLIENT_SECRET"); v != "" {
		o.ClientSecret = v
	}
	if v := envClean("MAZEDNS_OIDC_REDIRECT_URL"); v != "" {
		o.RedirectURL = v
	}
	if v := envClean("MAZEDNS_OIDC_SCOPES"); v != "" {
		o.Scopes = splitList(v)
	}
	if v := envClean("MAZEDNS_OIDC_GROUPS_CLAIM"); v != "" {
		o.GroupsClaim = v
	}
	if v := envClean("MAZEDNS_OIDC_ADMIN_GROUP"); v != "" {
		o.AdminGroup = v
	}
	if v := envClean("MAZEDNS_OIDC_ADMIN_EMAIL"); v != "" {
		o.AdminEmail = v
	}
	switch strings.ToLower(envClean("MAZEDNS_OIDC_DISABLE_PASSWORD_LOGIN")) {
	case "true", "1":
		o.DisablePasswordLogin = true
	case "false", "0":
		o.DisablePasswordLogin = false
	}
	switch strings.ToLower(envClean("MAZEDNS_OIDC_AUTO_LOGIN")) {
	case "true", "1":
		o.AutoLogin = true
	case "false", "0":
		o.AutoLogin = false
	}
	// _ENABLED is applied last so it can explicitly enable or disable.
	switch strings.ToLower(envClean("MAZEDNS_OIDC_ENABLED")) {
	case "true", "1":
		o.Enabled = true
	case "false", "0":
		o.Enabled = false
	}
}

// envClean reads an env var and strips surrounding whitespace and a single pair
// of matching surrounding quotes. This guards against a very common deployment
// mistake — quoting the value in docker-compose's list form or an env_file
// (`- KEY="value"`), where the quotes become part of the value and break exact
// matches like the OIDC redirect_uri.
func envClean(key string) string {
	v := strings.TrimSpace(os.Getenv(key))
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			v = strings.TrimSpace(v[1 : len(v)-1])
		}
	}
	return v
}

// firstEnv returns the first non-empty environment variable among keys (used to
// accept a new variable name while still honoring a deprecated alias).
func firstEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// ControlPlaneURL returns the agent's control-plane base URL, honoring the
// deprecated master_url alias when cp_url is unset.
func (c Cluster) ControlPlaneURL() string {
	if c.CPURL != "" {
		return c.CPURL
	}
	return c.MasterURL
}

// splitList parses a comma- or space-separated list, trimming blanks.
func splitList(s string) []string {
	fields := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (c Config) validate() error {
	if c.Listen.Port <= 0 || c.Listen.Port > 65535 {
		return fmt.Errorf("listen.port out of range: %d", c.Listen.Port)
	}
	if len(c.Upstreams) == 0 {
		return fmt.Errorf("at least one upstream is required")
	}
	switch c.UpstreamStrategy {
	case "", "ordered", "hedged":
	default:
		return fmt.Errorf("upstream_strategy must be ordered or hedged, got %q", c.UpstreamStrategy)
	}
	if c.UpstreamTimeout < 0 {
		return fmt.Errorf("upstream_timeout must not be negative, got %s", c.UpstreamTimeout.Std())
	}
	switch c.Filter.BlockResponse {
	case "", "nxdomain", "zeroip":
	default:
		return fmt.Errorf("filter.block_response must be nxdomain or zeroip, got %q", c.Filter.BlockResponse)
	}
	if c.API.Enabled && (c.API.Port <= 0 || c.API.Port > 65535) {
		return fmt.Errorf("api.port out of range: %d", c.API.Port)
	}
	switch c.Database.Driver {
	case "", "sqlite":
		if c.Database.Path == "" {
			return fmt.Errorf("database.path is required for the sqlite backend")
		}
	case "postgres", "pgx":
		if c.Database.DSN == "" {
			return fmt.Errorf("database.dsn is required for the postgres backend")
		}
	default:
		return fmt.Errorf("database.driver must be sqlite or postgres, got %q", c.Database.Driver)
	}
	if c.Auth.OIDC.Enabled {
		if c.Auth.OIDC.Issuer == "" || c.Auth.OIDC.ClientID == "" || c.Auth.OIDC.RedirectURL == "" {
			return fmt.Errorf("auth.oidc requires issuer, client_id, and redirect_url when enabled")
		}
	}
	if c.DoH.Enabled && c.DoH.Path == "" {
		return fmt.Errorf("doh.path is required when doh is enabled")
	}
	// A pinned control-plane IP must parse — otherwise the agent would silently
	// fail to dial the CP at boot (the whole point of the pin is to skip DNS).
	if c.Cluster.MasterIP != "" && net.ParseIP(c.Cluster.MasterIP) == nil {
		return fmt.Errorf("cluster.master_ip (MAZEDNS_CP_IP) must be a valid IP address, got %q", c.Cluster.MasterIP)
	}
	return nil
}
