package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeConfig writes a minimal valid config file and returns its path.
func writeConfig(t *testing.T, body string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "mazedns.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const minimalConfig = `
listen: { address: "0.0.0.0", port: 53 }
upstreams: ["1.1.1.1:53"]
database: { path: "mazedns.db" }
`

func TestOIDCEnvOverrides(t *testing.T) {
	p := writeConfig(t, minimalConfig)

	t.Setenv("MAZEDNS_OIDC_ISSUER", "https://id.example.com")
	t.Setenv("MAZEDNS_OIDC_CLIENT_ID", "mazedns")
	t.Setenv("MAZEDNS_OIDC_CLIENT_SECRET", "s3cret")
	t.Setenv("MAZEDNS_OIDC_REDIRECT_URL", "https://dns.example.com/callback")
	t.Setenv("MAZEDNS_OIDC_SCOPES", "openid, profile email")
	t.Setenv("MAZEDNS_OIDC_GROUPS_CLAIM", "groups")
	t.Setenv("MAZEDNS_OIDC_ADMIN_GROUP", "admins")

	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	o := cfg.Auth.OIDC
	if !o.Enabled {
		t.Error("setting MAZEDNS_OIDC_ISSUER should enable OIDC")
	}
	if o.Issuer != "https://id.example.com" || o.ClientID != "mazedns" ||
		o.ClientSecret != "s3cret" || o.RedirectURL != "https://dns.example.com/callback" {
		t.Errorf("env overrides not applied: %+v", o)
	}
	if o.GroupsClaim != "groups" || o.AdminGroup != "admins" {
		t.Errorf("group env overrides not applied: %+v", o)
	}
	want := []string{"openid", "profile", "email"}
	if len(o.Scopes) != len(want) {
		t.Fatalf("scopes = %v, want %v", o.Scopes, want)
	}
	for i := range want {
		if o.Scopes[i] != want[i] {
			t.Errorf("scopes[%d] = %q, want %q", i, o.Scopes[i], want[i])
		}
	}
}

func TestDefaultListenPort(t *testing.T) {
	// The default DNS port is 53 so a dns-agent container binds it directly under
	// host networking without a config override.
	if got := Default().Listen.Port; got != 53 {
		t.Errorf("default listen.port = %d, want 53", got)
	}
}

func TestListenPortEnvOverride(t *testing.T) {
	p := writeConfig(t, minimalConfig)
	t.Setenv("MAZEDNS_LISTEN_PORT", "5300")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Listen.Port != 5300 {
		t.Errorf("MAZEDNS_LISTEN_PORT not applied: port = %d, want 5300", cfg.Listen.Port)
	}
}

func TestDBDSNEnvImpliesPostgres(t *testing.T) {
	// The shipped config pins driver: "sqlite"; MAZEDNS_DB_DSN alone must still
	// select Postgres (it used to be ignored, silently opening SQLite).
	p := writeConfig(t, strings.Replace(minimalConfig, `database: { path: "mazedns.db" }`,
		`database: { driver: "sqlite", path: "mazedns.db" }`, 1))
	t.Setenv("MAZEDNS_DB_DSN", "postgres://u:p@db:5432/mazedns?sslmode=disable")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Database.Driver != "postgres" {
		t.Errorf("driver = %q with MAZEDNS_DB_DSN set, want postgres", cfg.Database.Driver)
	}
	// An explicit MAZEDNS_DB_DRIVER still wins.
	t.Setenv("MAZEDNS_DB_DRIVER", "sqlite")
	if cfg, _ = Load(p); cfg.Database.Driver != "sqlite" {
		t.Errorf("driver = %q with MAZEDNS_DB_DRIVER=sqlite, want sqlite", cfg.Database.Driver)
	}
}

func TestMasterIPValidation(t *testing.T) {
	if _, err := Load(writeConfig(t, minimalConfig+"\ncluster: { master_ip: \"not-an-ip\" }\n")); err == nil {
		t.Error("expected an error for a non-IP cluster.master_ip")
	}
	if _, err := Load(writeConfig(t, minimalConfig+"\ncluster: { master_ip: \"10.0.0.5\" }\n")); err != nil {
		t.Errorf("a valid cluster.master_ip should load: %v", err)
	}
}

func TestBlocklistFilesEnvOverride(t *testing.T) {
	// The YAML references a relative file; the env var must replace it entirely.
	p := writeConfig(t, minimalConfig+`
filter:
  enabled: true
  blocklist_files: ["ignored.hosts"]
`)
	t.Setenv("MAZEDNS_BLOCKLIST_FILES", "/etc/mazedns/a.hosts, /etc/mazedns/b.hosts")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	got := cfg.Filter.BlocklistFiles
	want := []string{"/etc/mazedns/a.hosts", "/etc/mazedns/b.hosts"}
	if len(got) != len(want) {
		t.Fatalf("blocklist_files = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("blocklist_files[%d] = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestOIDCLoginFlagsEnv(t *testing.T) {
	p := writeConfig(t, minimalConfig)
	t.Setenv("MAZEDNS_OIDC_ISSUER", "https://id.example.com")
	t.Setenv("MAZEDNS_OIDC_CLIENT_ID", "mazedns")
	t.Setenv("MAZEDNS_OIDC_REDIRECT_URL", "https://dns.example.com/api/auth/oidc/callback")
	t.Setenv("MAZEDNS_OIDC_DISABLE_PASSWORD_LOGIN", "true")
	t.Setenv("MAZEDNS_OIDC_AUTO_LOGIN", "1")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.Auth.OIDC.DisablePasswordLogin {
		t.Error("MAZEDNS_OIDC_DISABLE_PASSWORD_LOGIN should disable password login")
	}
	if !cfg.Auth.OIDC.AutoLogin {
		t.Error("MAZEDNS_OIDC_AUTO_LOGIN should enable auto-login")
	}
}

// Quoted env values (a common docker-compose list-form / env_file mistake) must
// have the surrounding quotes stripped, or the OIDC redirect_uri won't match.
func TestOIDCEnvStripsQuotes(t *testing.T) {
	p := writeConfig(t, minimalConfig)
	t.Setenv("MAZEDNS_OIDC_ISSUER", `"https://id.example.com"`)
	t.Setenv("MAZEDNS_OIDC_CLIENT_ID", "mazedns")
	t.Setenv("MAZEDNS_OIDC_REDIRECT_URL", `"https://dns.example.com/api/auth/oidc/callback"`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Auth.OIDC.RedirectURL != "https://dns.example.com/api/auth/oidc/callback" {
		t.Errorf("redirect_url not unquoted: %q", cfg.Auth.OIDC.RedirectURL)
	}
	if cfg.Auth.OIDC.Issuer != "https://id.example.com" {
		t.Errorf("issuer not unquoted: %q", cfg.Auth.OIDC.Issuer)
	}
}

// MAZEDNS_OIDC_ENABLED=false must win even if the YAML enabled it.
func TestOIDCEnvDisable(t *testing.T) {
	p := writeConfig(t, minimalConfig+`
auth:
  oidc:
    enabled: true
    issuer: "https://id.example.com"
    client_id: "mazedns"
    redirect_url: "https://dns.example.com/callback"
`)
	t.Setenv("MAZEDNS_OIDC_ENABLED", "false")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Auth.OIDC.Enabled {
		t.Error("MAZEDNS_OIDC_ENABLED=false should disable OIDC")
	}
}

// contains reports whether any notice mentions the given substring.
func containsNotice(notices []string, sub string) bool {
	for _, n := range notices {
		if strings.Contains(n, sub) {
			return true
		}
	}
	return false
}

// A legacy cluster.enabled key in YAML is ignored (the field is gone) but recorded
// as a deprecation notice; the config still loads.
func TestLegacyClusterEnabledYAMLIgnored(t *testing.T) {
	p := writeConfig(t, minimalConfig+`
cluster:
  enabled: false
  cp_url: "http://cp:8080"
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load should succeed with legacy cluster.enabled: %v", err)
	}
	if cfg.Cluster.CPURL != "http://cp:8080" {
		t.Errorf("cp_url should still parse: %q", cfg.Cluster.CPURL)
	}
	if !containsNotice(cfg.Deprecations, "cluster.enabled") {
		t.Errorf("expected a cluster.enabled deprecation notice, got %v", cfg.Deprecations)
	}
}

// Config without cluster.enabled produces no deprecation notice for it.
func TestNoLegacyClusterEnabledNoNotice(t *testing.T) {
	p := writeConfig(t, minimalConfig+`
cluster:
  cp_url: "http://cp:8080"
`)
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if containsNotice(cfg.Deprecations, "cluster.enabled") {
		t.Errorf("did not expect a cluster.enabled notice, got %v", cfg.Deprecations)
	}
}

// MAZEDNS_CLUSTER_ENABLED is ignored but recorded as a deprecation notice.
func TestLegacyClusterEnabledEnvIgnored(t *testing.T) {
	p := writeConfig(t, minimalConfig)
	t.Setenv("MAZEDNS_CLUSTER_ENABLED", "true")
	cfg, err := Load(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !containsNotice(cfg.Deprecations, "MAZEDNS_CLUSTER_ENABLED") {
		t.Errorf("expected a MAZEDNS_CLUSTER_ENABLED deprecation notice, got %v", cfg.Deprecations)
	}
}

func TestUpstreamStrategyConfig(t *testing.T) {
	cfg, err := Load(writeConfig(t, minimalConfig+"upstream_strategy: hedged\nupstream_timeout: 800ms\n"))
	if err != nil {
		t.Fatalf("valid upstream strategy should load: %v", err)
	}
	if cfg.UpstreamStrategy != "hedged" || cfg.UpstreamTimeout.Std().Milliseconds() != 800 {
		t.Errorf("got strategy %q timeout %s, want hedged 800ms", cfg.UpstreamStrategy, cfg.UpstreamTimeout.Std())
	}
	if _, err := Load(writeConfig(t, minimalConfig+"upstream_strategy: random\n")); err == nil {
		t.Error("expected an error for an unknown upstream_strategy")
	}
	if _, err := Load(writeConfig(t, minimalConfig+"upstream_timeout: -1s\n")); err == nil {
		t.Error("expected an error for a negative upstream_timeout")
	}
}

// MAZEDNS_DB_CACHE_MB sets the SQLite page cache per connection; unset, zero,
// negative or unparsable leaves it to the store's default (0 here).
func TestDBCacheMB(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want int
	}{
		{"", 0},
		{"32", 32},
		{" 16 ", 16},
		{"0", 0},
		{"-4", 0},
		{"lots", 0},
	} {
		t.Setenv("MAZEDNS_DB_CACHE_MB", tc.env)
		cfg, err := Load(writeConfig(t, minimalConfig))
		if err != nil {
			t.Fatalf("%q: load: %v", tc.env, err)
		}
		if cfg.Database.CacheMB != tc.want {
			t.Errorf("%q: cache = %d MiB, want %d", tc.env, cfg.Database.CacheMB, tc.want)
		}
	}
}

// The control plane writes shipped query logs every 5 minutes unless
// MAZEDNS_QUERYLOG_FLUSH_INTERVAL says otherwise; below 30s (resolvers ship
// once a sync) it is raised to 30s, and an unparsable value keeps the default.
func TestQueryLogFlushInterval(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want time.Duration
	}{
		{"", 5 * time.Minute},
		{"2m", 2 * time.Minute},
		{"90s", 90 * time.Second},
		{"5s", 30 * time.Second},
		{"soon", 5 * time.Minute},
	} {
		t.Setenv("MAZEDNS_QUERYLOG_FLUSH_INTERVAL", tc.env)
		cfg, err := Load(writeConfig(t, minimalConfig))
		if err != nil {
			t.Fatalf("%q: load: %v", tc.env, err)
		}
		if got := cfg.Log.FlushInterval.Std(); got != tc.want {
			t.Errorf("%q: flush interval = %v, want %v", tc.env, got, tc.want)
		}
	}
}

// A sign-in lasts 24 hours unless MAZEDNS_SESSION_TTL says otherwise; an
// unparsable or non-positive value keeps the default.
func TestSessionTTL(t *testing.T) {
	for _, tc := range []struct {
		env  string
		want time.Duration
	}{
		{"", 24 * time.Hour},
		{"720h", 720 * time.Hour},
		{"30m", 30 * time.Minute},
		{"0s", 24 * time.Hour},
		{"-1h", 24 * time.Hour},
		{"a month", 24 * time.Hour},
	} {
		t.Setenv("MAZEDNS_SESSION_TTL", tc.env)
		cfg, err := Load(writeConfig(t, minimalConfig))
		if err != nil {
			t.Fatalf("%q: load: %v", tc.env, err)
		}
		if got := cfg.Auth.SessionTTL.Std(); got != tc.want {
			t.Errorf("%q: session ttl = %v, want %v", tc.env, got, tc.want)
		}
	}
}
