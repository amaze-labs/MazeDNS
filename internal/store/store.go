// Package store is the datastore for MazeDNS config and query logs. The default
// backend is embedded SQLite; an external PostgreSQL server is also supported
// (the queries are written in the SQLite dialect and adapted at runtime — see
// dialect.go).
package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	_ "github.com/jackc/pgx/v5/stdlib" // PostgreSQL driver (registers "pgx")
	_ "modernc.org/sqlite"             // pure-Go SQLite driver (registers "sqlite")
)

// Store wraps the database behind a thin dialect-aware handle (dbh). On SQLite,
// WAL mode lets one writer and many readers run concurrently, so we keep two
// pools: a single-connection writer (db) and a small read pool (read). On
// PostgreSQL both pools are ordinary connection pools (no single-writer limit).
type Store struct {
	db   *dbh // writer (INSERT/UPDATE/DELETE/DDL + transactions)
	read *dbh // concurrent readers (standalone SELECTs)

	// configGen counts writes that may change the replicated config; both
	// handles bump it (see dbh). versions caches per-node config versions
	// keyed to it (configcache.go).
	configGen atomic.Uint64
	versions  versionCache

	// rollupMu serialises folding query_log into the rollups with relabelling
	// rows already folded (RelabelContent), so a row is never counted under
	// one category and labelled with another.
	rollupMu sync.Mutex

	// noQueryLogIndexes leaves query_log without its secondary indexes (see
	// WithoutQueryLogIndexes).
	noQueryLogIndexes bool
	// checkpointPages is the WAL size, in pages, that triggers a checkpoint
	// (0 = SQLite's default, 1000). See WithCheckpointPages.
	checkpointPages int
	// cacheMiB is each connection's page cache (0 = DefaultCacheMiB). See
	// WithCacheMiB.
	cacheMiB int

	// Node heartbeats held in memory between writes (see TouchNode).
	hbMu       sync.Mutex
	heartbeats map[string]*heartbeat
	now        func() time.Time // clock (tests replace it)
}

// Option adjusts how Open / OpenWith set up the store.
type Option func(*Store)

// WithoutQueryLogIndexes is for a resolver agent, whose query_log is only an
// outbox: rows wait there to be shipped to the control plane, read by id and
// deleted once shipped. The secondary indexes serve the dashboard's filters,
// which run on the control plane only, and each one costs a write per logged
// query, so the agent drops them (and an existing database loses them on its
// next open).
func WithoutQueryLogIndexes() Option { return func(s *Store) { s.noQueryLogIndexes = true } }

// WithCheckpointPages makes SQLite checkpoint the WAL into the database only
// once it holds pages pages (SQLite's default is 1000, 4 MB). A checkpoint
// copies every page the WAL holds, once however many times it was written,
// so a page rewritten by every commit (the newest index leaf of a busy
// client) costs one database write per checkpoint: fewer checkpoints, fewer
// writes. The WAL file grows to about pages × 4 KB. SQLite only.
func WithCheckpointPages(pages int) Option { return func(s *Store) { s.checkpointPages = pages } }

// DefaultCacheMiB is each SQLite connection's page cache unless WithCacheMiB
// says otherwise.
//
// The cache is per connection, and there are up to nine (the writer and eight
// readers): a dashboard load runs its statistics in parallel, one reader each,
// and each fills its own cache. The pure-Go driver allocates it outside the Go
// heap, so GOMEMLIMIT neither sees nor bounds it. At 64 MiB a 24-hour
// dashboard on a month of query log reached ~1 GiB of resident memory against
// a 130 MiB heap; at 8 MiB it stays under 400 MiB and answers faster. Reads of the first
// mmap_size bytes come from the OS page cache, which the kernel can reclaim.
const DefaultCacheMiB = 8

// WithCacheMiB sets each connection's page cache, in MiB (0 or less keeps
// DefaultCacheMiB). The total can reach nine times this. SQLite only.
func WithCacheMiB(mib int) Option { return func(s *Store) { s.cacheMiB = mib } }

// Rule is an allow/deny entry for a domain, tagged with a category.
type Rule struct {
	ID        int64  `json:"id"`
	Action    string `json:"action"` // "allow" | "deny"
	Domain    string `json:"domain"`
	Category  string `json:"category"` // "ads" | "trackers" | "malware" | "custom"
	Enabled   bool   `json:"enabled"`
	ListID    int64  `json:"list_id"` // 0 = manual rule; otherwise the owning list
	UpdatedAt int64  `json:"updated_at"`
}

// Rewrite is a local DNS record override. Scope fields exist only on the
// control plane (agents receive pre-filtered, scope-free entries): ScopeType
// is all|nodes|sites and ScopeValues the node/site names it applies to.
// Source and ExternalID are control-plane only too: Source names the
// integration that owns the row ("" = manual) and ExternalID is that
// integration's opaque key for it. Neither is hashed nor sent to agents.
type Rewrite struct {
	ID          int64    `json:"id"`
	Domain      string   `json:"domain"`
	RRType      string   `json:"rrtype"` // "A" | "AAAA" | "CNAME"
	Value       string   `json:"value"`
	Enabled     bool     `json:"enabled"`
	UpdatedAt   int64    `json:"updated_at"`
	ScopeType   string   `json:"scope_type,omitempty"`
	ScopeValues []string `json:"scope_values,omitempty"`
	Source      string   `json:"source,omitempty"`
	ExternalID  string   `json:"external_id,omitempty"`
}

// Open opens (creating if needed) the embedded SQLite database at path (the
// default backend) and runs migrations.
func Open(path string, opts ...Option) (*Store, error) {
	// PRAGMAs are set in the DSN so they apply to *every* connection (including each
	// connection in the read pool). WAL + NORMAL sync are the safe fast pairing;
	// memory-mapped reads + in-memory temp B-trees cut the I/O thrash of the
	// dashboard's GROUP BY/COUNT scans over a large query_log. The page cache is
	// per connection: see DefaultCacheMiB.
	pragmas := []string{
		"_pragma=busy_timeout(5000)",
		"_pragma=journal_mode(WAL)",
		"_pragma=foreign_keys(1)",
		"_pragma=synchronous(NORMAL)",
		"_pragma=mmap_size(268435456)", // 256 MiB memory-mapped I/O
		"_pragma=temp_store(MEMORY)",   // GROUP BY/ORDER BY temporaries in RAM
	}
	var o Store
	for _, opt := range opts {
		opt(&o)
	}
	cacheMiB := o.cacheMiB
	if cacheMiB <= 0 {
		cacheMiB = DefaultCacheMiB
	}
	pragmas = append(pragmas, fmt.Sprintf("_pragma=cache_size(-%d)", cacheMiB*1024)) // negative = KiB
	if o.checkpointPages > 0 {
		pragmas = append(pragmas, fmt.Sprintf("_pragma=wal_autocheckpoint(%d)", o.checkpointPages))
	}
	dsn := path + "?" + strings.Join(pragmas, "&")
	if openOverride != nil {
		return openOverride(path, opts...)
	}
	return OpenWith("sqlite", dsn, opts...)
}

// openOverride, when set (only by the pgtest build tag, see pgtest.go), replaces
// Open so the whole store test suite can run against PostgreSQL.
var openOverride func(path string, opts ...Option) (*Store, error)

// sqlOpen opens a connection pool for the backend: pgx with MazeDNS' type
// adaptations on Postgres (see openPostgres), the plain driver otherwise.
func sqlOpen(pg bool, dsn string) (*sql.DB, error) {
	if pg {
		return openPostgres(dsn)
	}
	return sql.Open("sqlite", dsn)
}

// OpenWith opens the store on a given backend. driver is "sqlite" (default) or
// "pgx"/"postgres" (an external PostgreSQL server, dsn is its connection string).
func OpenWith(driver, dsn string, opts ...Option) (*Store, error) {
	pg := driver == "pgx" || driver == "postgres"

	write, err := sqlOpen(pg, dsn)
	if err != nil {
		return nil, fmt.Errorf("open db: %w", err)
	}
	if !pg {
		write.SetMaxOpenConns(1) // SQLite allows a single writer
	}

	read, err := sqlOpen(pg, dsn)
	if err != nil {
		_ = write.Close()
		return nil, fmt.Errorf("open db (read pool): %w", err)
	}
	n := runtime.GOMAXPROCS(0)
	if n < 4 {
		n = 4
	}
	if n > 8 {
		n = 8
	}
	read.SetMaxOpenConns(n) // WAL / Postgres allow concurrent readers

	s := &Store{heartbeats: map[string]*heartbeat{}, now: time.Now}
	for _, o := range opts {
		o(s)
	}
	s.db = &dbh{DB: write, pg: pg, gen: &s.configGen}
	s.read = &dbh{DB: read, pg: pg, gen: &s.configGen}
	if err := s.migrate(); err != nil {
		_ = write.Close()
		_ = read.Close()
		return nil, err
	}
	return s, nil
}

// Close writes the node heartbeats held in memory and closes both connection
// pools.
func (s *Store) Close() error {
	s.flushHeartbeats()
	_ = s.read.Close()
	return s.db.Close()
}

// sqliteSchema is the canonical schema in the SQLite dialect; toPostgresSchema
// adapts it for PostgreSQL (auto-increment type, float type, WITHOUT ROWID).
const sqliteSchema = `
CREATE TABLE IF NOT EXISTS rules (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	action TEXT NOT NULL,
	domain TEXT NOT NULL,
	category TEXT NOT NULL DEFAULT 'custom',
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_at INTEGER NOT NULL,
	UNIQUE(action, domain)
);
CREATE TABLE IF NOT EXISTS rewrites (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	domain TEXT NOT NULL,
	rrtype TEXT NOT NULL,
	value TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_at INTEGER NOT NULL,
	scope_type TEXT NOT NULL DEFAULT 'all',
	scope_values TEXT NOT NULL DEFAULT '[]',
	source TEXT NOT NULL DEFAULT '',
	external_id TEXT NOT NULL DEFAULT '',
	UNIQUE(domain, rrtype, scope_type, scope_values)
);
CREATE TABLE IF NOT EXISTS query_log (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts BIGINT NOT NULL,                         -- unix millis: BIGINT, Postgres INTEGER is 32-bit
	client TEXT NOT NULL,
	name TEXT NOT NULL,
	qtype TEXT NOT NULL,
	action TEXT NOT NULL,
	category TEXT NOT NULL DEFAULT '',
	rcode TEXT NOT NULL,
	elapsed_ms REAL NOT NULL,                  -- milliseconds with sub-ms precision
	node TEXT NOT NULL DEFAULT ''
);
-- query_log's secondary indexes are created (or, on an agent, dropped) by
-- migrate: see queryLogIndexes.
-- Materialized rollups so dashboard windows read tiny pre-aggregated tables
-- instead of scanning the raw query_log. Maintained incrementally from a cursor.
-- query_rollup: per-minute, per-node, per-action counts + latency sum (charts,
-- totals, by-node). client_rollup: per-hour, per-node, per-client counts (top +
-- unique clients). Both are bounded (minutes/hours x small dimensions / clients).
CREATE TABLE IF NOT EXISTS query_rollup (
	bucket  INTEGER NOT NULL,   -- unix minute = ts/60000
	node    TEXT NOT NULL,
	action  TEXT NOT NULL,
	cnt     INTEGER NOT NULL,
	lat_sum REAL NOT NULL,      -- sum of elapsed_ms (for the mean)
	PRIMARY KEY (bucket, node, action)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS client_rollup (
	hour    INTEGER NOT NULL,   -- unix hour = ts/3600000
	node    TEXT NOT NULL,
	client  TEXT NOT NULL,
	cnt     INTEGER NOT NULL,
	blocked INTEGER NOT NULL,
	PRIMARY KEY (hour, node, client)
) WITHOUT ROWID;
-- category_rollup: per-hour, per-node query counts by content category (what
-- the queried domain is: social, shopping, …), for the dashboard breakdown.
CREATE TABLE IF NOT EXISTS category_rollup (
	hour     INTEGER NOT NULL,   -- unix hour = ts/3600000
	node     TEXT NOT NULL,
	category TEXT NOT NULL,
	cnt      INTEGER NOT NULL,
	blocked  INTEGER NOT NULL,
	PRIMARY KEY (hour, node, category)
) WITHOUT ROWID;
-- upstream_rollup: per-minute, per-node forwarded queries by the upstream that
-- answered (forwarder = the conditional forwarder's suffix, '' for the default
-- upstreams, and upstream '' for an agent too old to report it), with a latency sum.
CREATE TABLE IF NOT EXISTS upstream_rollup (
	bucket    INTEGER NOT NULL,   -- unix minute = ts/60000
	node      TEXT NOT NULL,
	forwarder TEXT NOT NULL,
	upstream  TEXT NOT NULL,
	cnt       INTEGER NOT NULL,
	lat_sum   REAL NOT NULL,
	PRIMARY KEY (bucket, node, forwarder, upstream)
) WITHOUT ROWID;
-- category_overrides: an operator's category for a registered domain, which
-- wins over every automatic source.
CREATE TABLE IF NOT EXISTS category_overrides (
	domain     TEXT PRIMARY KEY,
	category   TEXT NOT NULL,
	set_by     TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS users (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	username TEXT NOT NULL UNIQUE,
	role TEXT NOT NULL DEFAULT 'readonly',
	source TEXT NOT NULL DEFAULT 'local',
	subject TEXT NOT NULL DEFAULT '',
	avatar_url TEXT NOT NULL DEFAULT '',
	avatar_data TEXT NOT NULL DEFAULT '',
	password_hash TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL,
	totp_secret TEXT NOT NULL DEFAULT '',
	totp_pending TEXT NOT NULL DEFAULT '',
	totp_last_step INTEGER NOT NULL DEFAULT 0,
	recovery_codes TEXT NOT NULL DEFAULT ''
);
-- mfa_challenges: a password sign-in waiting for its second factor (kind
-- verify) or for the account to set one up (kind setup). Keyed by the hash of
-- the token like sessions, short-lived and single-use.
CREATE TABLE IF NOT EXISTS mfa_challenges (
	token      TEXT PRIMARY KEY,
	user_id    INTEGER NOT NULL,
	kind       TEXT NOT NULL,
	attempts   INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
	token TEXT PRIMARY KEY,
	user_id INTEGER NOT NULL,
	username TEXT NOT NULL,
	role TEXT NOT NULL,
	expires_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value BIGINT NOT NULL                       -- any int64 (cursors, ids, unix millis): BIGINT on Postgres
);
INSERT INTO meta(key, value) VALUES('config_version', 0) ON CONFLICT(key) DO NOTHING;
INSERT INTO meta(key, value) VALUES('block_paused_until', 0) ON CONFLICT(key) DO NOTHING;
CREATE TABLE IF NOT EXISTS lists (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	name TEXT NOT NULL,
	source TEXT NOT NULL DEFAULT 'file',
	url TEXT NOT NULL DEFAULT '',
	category TEXT NOT NULL DEFAULT 'custom',
	enabled INTEGER NOT NULL DEFAULT 1,
	interval_sec INTEGER NOT NULL DEFAULT 0,
	last_fetch INTEGER NOT NULL DEFAULT 0,
	last_error TEXT NOT NULL DEFAULT '',
	updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS nodes (
	id TEXT PRIMARY KEY,                      -- UUIDv4, server-generated, immutable
	name TEXT NOT NULL DEFAULT '' UNIQUE,     -- mutable display label
	key_hash TEXT NOT NULL DEFAULT '',
	key_prefix TEXT NOT NULL DEFAULT '',
	address TEXT NOT NULL DEFAULT '',
	version TEXT NOT NULL DEFAULT '',             -- config hash the node last reported (hex string)
	last_seen INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL DEFAULT 0,
	q_total INTEGER NOT NULL DEFAULT 0,
	q_blocked INTEGER NOT NULL DEFAULT 0,
	q_cached INTEGER NOT NULL DEFAULT 0,
	q_forwarded INTEGER NOT NULL DEFAULT 0,
	q_rewritten INTEGER NOT NULL DEFAULT 0,
	q_errors INTEGER NOT NULL DEFAULT 0,
	insights TEXT NOT NULL DEFAULT '',
	maintenance INTEGER NOT NULL DEFAULT 0,  -- node is drained (answers SERVFAIL)
	approved INTEGER NOT NULL DEFAULT 1,     -- token-enrolled node is admitted to the cluster
	key_issued_at INTEGER NOT NULL DEFAULT 0,      -- when the current key_hash was issued (for periodic rotation)
	prev_key_hash TEXT NOT NULL DEFAULT '',        -- previous key, still accepted during the rotation grace window
	prev_key_expires_at INTEGER NOT NULL DEFAULT 0, -- grace deadline for prev_key_hash (0 = none)
	app_version TEXT NOT NULL DEFAULT ''           -- running binary build version the node last reported
);
CREATE TABLE IF NOT EXISTS enroll_keys (
	id TEXT PRIMARY KEY,                     -- uuid
	name TEXT NOT NULL DEFAULT '',           -- admin-facing description
	key_hash TEXT NOT NULL,                  -- sha256 of the secret (the secret itself is never stored)
	key_prefix TEXT NOT NULL DEFAULT '',     -- first 8 chars, for display
	created_at INTEGER NOT NULL DEFAULT 0,
	created_by TEXT NOT NULL DEFAULT '',     -- username that created it
	expires_at INTEGER NOT NULL DEFAULT 0,   -- unix secs, 0 = never
	max_uses INTEGER NOT NULL DEFAULT 0,     -- 0 = unlimited
	use_count INTEGER NOT NULL DEFAULT 0,
	revoked INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_enroll_keys_hash ON enroll_keys(key_hash);
CREATE TABLE IF NOT EXISTS api_tokens (
	id TEXT PRIMARY KEY,                     -- uuid
	name TEXT NOT NULL DEFAULT '',           -- what it is for, e.g. "ipam-sync"
	token_hash TEXT NOT NULL,                -- sha256 of the token (the token itself is never stored)
	token_prefix TEXT NOT NULL DEFAULT '',   -- first chars, for display
	role TEXT NOT NULL,
	created_by TEXT NOT NULL DEFAULT '',
	created_by_id INTEGER NOT NULL DEFAULT 0, -- users.id of the creator (ids are never reused)
	-- BIGINT: a user-chosen expiry may lie past 2038 (Postgres INTEGER is 32-bit).
	created_at BIGINT NOT NULL DEFAULT 0,
	last_used_at BIGINT NOT NULL DEFAULT 0,  -- unix secs, 0 = never
	expires_at BIGINT NOT NULL DEFAULT 0     -- unix secs, 0 = never
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_api_tokens_hash ON api_tokens(token_hash);
CREATE TABLE IF NOT EXISTS settings (
	id INTEGER PRIMARY KEY CHECK (id = 1),
	data TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS app_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS classifications (
	domain TEXT PRIMARY KEY,                    -- registered domain (eTLD+1), normalized
	category TEXT NOT NULL DEFAULT 'clean',     -- ads|trackers|malware|phishing|clean|other
	block INTEGER NOT NULL DEFAULT 0,           -- model recommends blocking
	status TEXT NOT NULL DEFAULT 'suggested',   -- suggested|approved|rejected|auto|clean
	confidence REAL NOT NULL DEFAULT 0,
	score INTEGER NOT NULL DEFAULT 100,         -- legitimacy 0-100 (100 = fully legit)
	factors TEXT NOT NULL DEFAULT '[]',         -- score breakdown (JSON array)
	reason TEXT NOT NULL DEFAULT '',
	model TEXT NOT NULL DEFAULT '',
	trusted INTEGER NOT NULL DEFAULT 0,
	threat INTEGER NOT NULL DEFAULT 0,
	note TEXT NOT NULL DEFAULT '',         -- operator review note (why allowed/blocked)
	updated_at BIGINT NOT NULL                  -- unix millis: BIGINT, Postgres INTEGER is 32-bit
);
CREATE INDEX IF NOT EXISTS idx_classifications_status ON classifications(status);
CREATE TABLE IF NOT EXISTS llm_usage (
	day TEXT PRIMARY KEY,                        -- UTC date (YYYY-MM-DD)
	calls INTEGER NOT NULL DEFAULT 0,
	errors INTEGER NOT NULL DEFAULT 0,
	prompt_tokens INTEGER NOT NULL DEFAULT 0,
	completion_tokens INTEGER NOT NULL DEFAULT 0,
	latency_ms_total INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS sites (
	name TEXT PRIMARY KEY,
	description TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS reputation_usage (
	day TEXT NOT NULL,                           -- UTC date (YYYY-MM-DD)
	service TEXT NOT NULL,                        -- 'virustotal' | 'abuseipdb'
	calls INTEGER NOT NULL DEFAULT 0,
	errors INTEGER NOT NULL DEFAULT 0,
	rate_limited INTEGER NOT NULL DEFAULT 0,      -- count of 429 (quota) responses
	remaining INTEGER NOT NULL DEFAULT -1,        -- last API-reported quota remaining (-1 = unknown)
	limit_total INTEGER NOT NULL DEFAULT -1,      -- last API-reported daily limit (-1 = unknown)
	PRIMARY KEY (day, service)
);
CREATE TABLE IF NOT EXISTS forwarders (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	suffix TEXT NOT NULL,
	upstreams TEXT NOT NULL,
	scope_type TEXT NOT NULL DEFAULT 'all',
	scope_values TEXT NOT NULL DEFAULT '[]',
	enabled INTEGER NOT NULL DEFAULT 1,
	updated_at INTEGER NOT NULL,
	UNIQUE(suffix, scope_type, scope_values)
);
-- Tombstones for revoked nodes: an admin "remove and revoke" writes the deleted
-- node's id here so a still-running agent presenting that id at re-enrollment is
-- refused (instead of self-healing into a brand-new node). Un-revoke deletes the row.
CREATE TABLE IF NOT EXISTS revoked_nodes (
	id TEXT PRIMARY KEY,                          -- the revoked node's immutable UUID
	name TEXT NOT NULL DEFAULT '',                -- its display name at revocation (for the UI/log)
	revoked_at INTEGER NOT NULL DEFAULT 0,
	revoked_by TEXT NOT NULL DEFAULT ''           -- admin username that revoked it
);
`

// queryLogIndexes are query_log's secondary indexes, for the dashboard's
// windowed reads on the control plane, so they seek instead of scanning the
// whole (cluster-wide, up to 90-day) log. An agent never reads its log by
// anything but id and goes without them (WithoutQueryLogIndexes).
var queryLogIndexes = []struct{ name, cols string }{
	// Pruning and every time window.
	{"idx_query_log_ts", "ts"},
	// The blocked-only queries (blocked-by-category, top-blocked).
	{"idx_query_log_action_ts", "action, ts"},
	// The per-client breakdown (Clients tab modal).
	{"idx_query_log_client_ts", "client, ts"},
	// The Queries page filters by category, newest first.
	{"idx_query_log_ccat_ts", "content_category, ts"},
}

// widenToBigint moves the given columns of table to BIGINT on Postgres, for tables
// created when they were INTEGER: 32-bit there, too small for unix-millisecond
// timestamps (~1.8e12) or a user-chosen expiry past 2038. SQLite integers are
// 64-bit already, so this is a Postgres-only, idempotent migration.
func (s *Store) widenToBigint(table string, cols ...string) error {
	if !s.db.pg || len(cols) == 0 {
		return nil
	}
	var typ string
	err := s.db.QueryRow(`SELECT data_type FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, table, cols[0]).Scan(&typ)
	if err != nil || typ != "integer" {
		return nil // already widened (or not there: the schema above just made it)
	}
	alters := make([]string, len(cols))
	for i, c := range cols {
		alters[i] = "ALTER COLUMN " + c + " TYPE BIGINT"
	}
	if _, err := s.db.Exec("ALTER TABLE " + table + " " + strings.Join(alters, ", ")); err != nil {
		return fmt.Errorf("migrate %s to BIGINT: %w", table, err)
	}
	return nil
}

// widenAPITokenTimes moves api_tokens' timestamps to BIGINT on Postgres (a
// user-chosen expiry may lie past 2038).
func (s *Store) widenAPITokenTimes() error {
	return s.widenToBigint("api_tokens", "expires_at", "created_at", "last_used_at")
}

// widenMillisTimestamps moves the unix-millisecond columns to BIGINT on Postgres:
// with INTEGER every query_log insert and classification write fails with
// "integer out of range".
func (s *Store) widenMillisTimestamps() error {
	if err := s.widenToBigint("query_log", "ts"); err != nil {
		return err
	}
	// meta holds arbitrary int64s via SetMetaInt, among them the privacy scrub
	// cursor (unix millis): as INTEGER that write overflowed on Postgres.
	if err := s.widenToBigint("meta", "value"); err != nil {
		return err
	}
	return s.widenToBigint("classifications", "updated_at")
}

// fixPostgresColumnTypes corrects columns whose declared type never matched what
// MazeDNS writes into them. SQLite's dynamic typing hid the mismatch; Postgres
// enforces it:
//   - nodes.version holds the config hash a node reports (a hex string): as
//     INTEGER every enrollment (empty default) and every heartbeat failed with
//     "invalid input syntax for type integer".
//   - query_log.elapsed_ms holds sub-millisecond latencies: as INTEGER they were
//     rounded, flattening the latency charts.
//
// Postgres-only and idempotent: a column already of the right type is skipped.
func (s *Store) fixPostgresColumnTypes() error {
	if !s.db.pg {
		return nil
	}
	for _, c := range []struct{ table, col, to, using, dflt string }{
		{"nodes", "version", "TEXT", "version::text", "''"},
		{"query_log", "elapsed_ms", "DOUBLE PRECISION", "elapsed_ms::double precision", ""},
	} {
		var typ string
		err := s.db.QueryRow(`SELECT data_type FROM information_schema.columns
			WHERE table_schema = current_schema() AND table_name = ? AND column_name = ?`, c.table, c.col).Scan(&typ)
		if err != nil || typ != "integer" {
			continue // already converted (or the schema above just created it right)
		}
		alter := "ALTER TABLE " + c.table + " ALTER COLUMN " + c.col + " DROP DEFAULT, ALTER COLUMN " +
			c.col + " TYPE " + c.to + " USING " + c.using
		if c.dflt != "" {
			alter += ", ALTER COLUMN " + c.col + " SET DEFAULT " + c.dflt
		}
		if _, err := s.db.Exec(alter); err != nil {
			return fmt.Errorf("migrate %s.%s to %s: %w", c.table, c.col, c.to, err)
		}
	}
	return nil
}

// collateQueryLogClient gives query_log.client the byte order the log is sorted
// in (see translate), so idx_query_log_client_ts serves that sort as well as the
// per-client filter: a linguistic default collation leaves it to scan the log.
// The other sort columns gain nothing from it: action and content_category have
// so few values that their index doesn't help the sort, the rest have none.
//
// Postgres-only and idempotent. It rewrites no row but rebuilds that index, with
// the table locked: about what creating it takes.
func (s *Store) collateQueryLogClient() error {
	if !s.db.pg {
		return nil
	}
	var coll string
	err := s.db.QueryRow(`SELECT COALESCE(collation_name, '') FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'query_log' AND column_name = 'client'`).Scan(&coll)
	if err != nil {
		return fmt.Errorf("migrate query_log.client collation: %w", err)
	}
	if coll == "C" {
		return nil
	}
	if _, err := s.db.Exec(`ALTER TABLE query_log ALTER COLUMN client TYPE TEXT COLLATE BINARY`); err != nil {
		return fmt.Errorf("migrate query_log.client collation: %w", err)
	}
	return nil
}

func (s *Store) migrate() error {
	// Run the schema one statement at a time (Postgres rejects multi-statement
	// Exec), adapting the DDL dialect when the backend is Postgres.
	schema := sqliteSchema
	if s.db.pg {
		schema = toPostgresSchema(sqliteSchema)
	}
	for _, stmt := range splitStatements(schema) {
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate: %w", err)
		}
	}
	if err := s.migrateRewritesScope(); err != nil {
		return err
	}
	// Additive column migrations for databases created before a column existed.
	for _, alter := range []string{
		`ALTER TABLE rules ADD COLUMN category TEXT NOT NULL DEFAULT 'custom'`,
		`ALTER TABLE rules ADD COLUMN list_id INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE query_log ADD COLUMN category TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE query_log ADD COLUMN node TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN key_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN key_prefix TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN q_total INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN q_blocked INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN q_cached INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN q_forwarded INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN q_rewritten INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN q_errors INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN insights TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN avatar_url TEXT NOT NULL DEFAULT ''`,
		// A picture the user uploaded (base64 JPEG/PNG/WebP), kept apart from
		// avatar_url, which SSO sign-in overwrites from the IdP every time.
		`ALTER TABLE users ADD COLUMN avatar_data TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE classifications ADD COLUMN trusted INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE classifications ADD COLUMN threat INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE classifications ADD COLUMN score INTEGER NOT NULL DEFAULT 100`,
		`ALTER TABLE classifications ADD COLUMN factors TEXT NOT NULL DEFAULT '[]'`,
		`ALTER TABLE classifications ADD COLUMN note TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN maintenance INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN site TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN role TEXT NOT NULL DEFAULT ''`, // '' | 'primary' | 'backup'
		`ALTER TABLE nodes ADD COLUMN approved INTEGER NOT NULL DEFAULT 1`,
		// Immutable UUID identity. Existing rows are backfilled below (fresh DBs get
		// id as the PRIMARY KEY from the canonical schema); name becomes a mutable,
		// unique display label rather than the identifier.
		`ALTER TABLE nodes ADD COLUMN id TEXT NOT NULL DEFAULT ''`,
		// Per-node key rotation: age of the current key + a grace overlap for the
		// previous key so a server-driven rotation is zero-downtime.
		`ALTER TABLE nodes ADD COLUMN key_issued_at INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN prev_key_hash TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE nodes ADD COLUMN prev_key_expires_at INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE nodes ADD COLUMN app_version TEXT NOT NULL DEFAULT ''`,
		// Rewrite ownership: existing rows become manual (source '').
		`ALTER TABLE rewrites ADD COLUMN source TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE rewrites ADD COLUMN external_id TEXT NOT NULL DEFAULT ''`,
		// What the queried domain is (social, shopping, …), labelled on the control
		// plane as entries arrive; '' for entries logged before categories.
		`ALTER TABLE query_log ADD COLUMN content_category TEXT NOT NULL DEFAULT ''`,
		// The language model's content category for a domain the category
		// database doesn't know, and whether it was asked yet.
		`ALTER TABLE classifications ADD COLUMN content_category TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE classifications ADD COLUMN content_checked INTEGER NOT NULL DEFAULT 0`,
		// The upstream that answered a forwarded query, and the conditional
		// forwarder that routed it; '' for entries logged before.
		`ALTER TABLE query_log ADD COLUMN upstream TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE query_log ADD COLUMN forwarder TEXT NOT NULL DEFAULT ''`,
		// TOTP two-factor sign-in for local accounts: the confirmed secret, one
		// being set up, the last accepted time step (replay guard) and the
		// recovery codes' hashes (JSON array). An empty secret means MFA is off.
		`ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN totp_pending TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE users ADD COLUMN recovery_codes TEXT NOT NULL DEFAULT ''`,
	} {
		if _, err := s.db.Exec(alter); err != nil && !isDuplicateColumn(err) {
			return fmt.Errorf("migrate alter: %w", err)
		}
	}
	if err := s.widenAPITokenTimes(); err != nil {
		return err
	}
	if err := s.widenMillisTimestamps(); err != nil {
		return err
	}
	if err := s.fixPostgresColumnTypes(); err != nil {
		return err
	}
	if err := s.collateQueryLogClient(); err != nil {
		return err
	}
	if err := s.moveVerdictContentCategories(); err != nil {
		return fmt.Errorf("migrate verdict categories: %w", err)
	}
	// Indexes on columns added above (they can't be in the schema: on an older
	// database the column doesn't exist yet when the schema runs).
	if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_classifications_content_checked ON classifications(content_checked)`); err != nil {
		return fmt.Errorf("migrate index: %w", err)
	}
	for _, idx := range queryLogIndexes {
		stmt := `CREATE INDEX IF NOT EXISTS ` + idx.name + ` ON query_log(` + idx.cols + `)`
		if s.noQueryLogIndexes {
			stmt = `DROP INDEX IF EXISTS ` + idx.name
		}
		if _, err := s.db.Exec(stmt); err != nil {
			return fmt.Errorf("migrate index %s: %w", idx.name, err)
		}
	}
	if err := s.backfillNodeIDs(); err != nil {
		return fmt.Errorf("migrate node ids: %w", err)
	}
	// Start the key-rotation clock at upgrade time for nodes that already have a key
	// (key_issued_at defaults to 0 = epoch, which would make every existing node
	// rotate-due on its first poll). Idempotent: once set (non-zero) it is skipped.
	if _, err := s.db.Exec(
		`UPDATE nodes SET key_issued_at=? WHERE key_issued_at=0 AND key_hash<>''`, time.Now().Unix()); err != nil {
		return fmt.Errorf("migrate key_issued_at: %w", err)
	}
	// A node's id is its identity; name is now a mutable unique label. On DBs
	// created before the id column existed, name is still the declared PRIMARY KEY —
	// these indexes give id and name the same UNIQUE guarantees the canonical schema
	// declares, so all id-keyed queries behave identically on old and new DBs.
	// Collapse duplicate OIDC accounts sharing a subject — an artifact of the old
	// username-keyed upsert (the same IdP identity could spawn multiple rows) — so
	// the unique subject index below can be created. Keep the newest row per subject
	// (MAX(id)); rows with an empty subject (pathological) are left untouched.
	// Idempotent: with no duplicates it deletes nothing.
	if _, err := s.db.Exec(
		`DELETE FROM users WHERE source='oidc' AND subject <> '' AND id NOT IN (
			SELECT MAX(id) FROM users WHERE source='oidc' AND subject <> '' GROUP BY subject)`); err != nil {
		return fmt.Errorf("migrate dedupe oidc users: %w", err)
	}
	for _, idx := range []string{
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_id ON nodes(id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name)`,
		// SSO identities are keyed on the stable subject, not the mutable username.
		// A partial unique index enforces one account per (non-empty) OIDC subject
		// while leaving local users (source='local', subject='') unconstrained.
		// Portable across SQLite and Postgres.
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_users_oidc_subject ON users(subject) WHERE source='oidc' AND subject <> ''`,
		// An integration addresses its own record for one object by
		// (source, external_id, rrtype); manual rows carry no external_id.
		`CREATE UNIQUE INDEX IF NOT EXISTS idx_rewrites_external ON rewrites(source, external_id, rrtype) WHERE external_id <> ''`,
	} {
		if _, err := s.db.Exec(idx); err != nil {
			return fmt.Errorf("migrate node index: %w", err)
		}
	}
	return nil
}

// backfillNodeIDs assigns a UUIDv4 to any node row that predates the id column
// (id=”), preserving the row's key/stats/site/role/approval. Idempotent: once a
// row has an id the WHERE clause skips it, so re-running across restarts is a
// no-op. UUIDs are generated in Go because SQLite/Postgres have no portable
// built-in.
func (s *Store) backfillNodeIDs() error {
	rows, err := s.read.Query(`SELECT name FROM nodes WHERE id = ''`)
	if err != nil {
		return err
	}
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			rows.Close()
			return err
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()
	for _, name := range names {
		if _, err := s.db.Exec(`UPDATE nodes SET id = ? WHERE name = ? AND id = ''`, uuid.NewString(), name); err != nil {
			return err
		}
	}
	return nil
}

// migrateRewritesScope relaxes the pre-scope UNIQUE(domain, rrtype) key to
// UNIQUE(domain, rrtype, scope_type, scope_values). SQLite can't alter a
// table constraint, so the table is rebuilt in place; Postgres swaps the
// constraint directly. Detected by probing for the scope_type column.
func (s *Store) migrateRewritesScope() error {
	if _, err := s.db.Exec(`SELECT scope_type FROM rewrites LIMIT 1`); err == nil {
		return nil // already migrated (or fresh schema)
	}
	var stmts []string
	if s.db.pg {
		stmts = []string{
			`ALTER TABLE rewrites ADD COLUMN scope_type TEXT NOT NULL DEFAULT 'all'`,
			`ALTER TABLE rewrites ADD COLUMN scope_values TEXT NOT NULL DEFAULT '[]'`,
			`ALTER TABLE rewrites DROP CONSTRAINT IF EXISTS rewrites_domain_rrtype_key`,
			`ALTER TABLE rewrites ADD CONSTRAINT rewrites_domain_rrtype_scope_key UNIQUE (domain, rrtype, scope_type, scope_values)`,
		}
	} else {
		stmts = []string{
			`CREATE TABLE rewrites_new (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				domain TEXT NOT NULL,
				rrtype TEXT NOT NULL,
				value TEXT NOT NULL,
				enabled INTEGER NOT NULL DEFAULT 1,
				updated_at INTEGER NOT NULL,
				scope_type TEXT NOT NULL DEFAULT 'all',
				scope_values TEXT NOT NULL DEFAULT '[]',
				UNIQUE(domain, rrtype, scope_type, scope_values))`,
			`INSERT INTO rewrites_new(id, domain, rrtype, value, enabled, updated_at)
				SELECT id, domain, rrtype, value, enabled, updated_at FROM rewrites`,
			`DROP TABLE rewrites`,
			`ALTER TABLE rewrites_new RENAME TO rewrites`,
		}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fmt.Errorf("migrate rewrites scope: %w", err)
	}
	for _, q := range stmts {
		if _, err := tx.Exec(q); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("migrate rewrites scope: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("migrate rewrites scope: %w", err)
	}
	return nil
}

// ListRules returns all rules ordered by domain.
func (s *Store) ListRules() ([]Rule, error) {
	rows, err := s.read.Query(`SELECT id, action, domain, category, enabled, list_id, updated_at FROM rules ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rule
	for rows.Next() {
		var r Rule
		if err := rows.Scan(&r.ID, &r.Action, &r.Domain, &r.Category, &r.Enabled, &r.ListID, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AddRule inserts or re-enables a rule and returns its id.
func (s *Store) AddRule(action, domain, category string) (int64, error) {
	if category == "" {
		category = "custom"
	}
	now := time.Now().Unix()
	if _, err := s.db.Exec(
		`INSERT INTO rules(action, domain, category, enabled, updated_at) VALUES(?,?,?,1,?)
		 ON CONFLICT(action, domain) DO UPDATE SET category=excluded.category, enabled=1, updated_at=excluded.updated_at`,
		action, domain, category, now,
	); err != nil {
		return 0, err
	}
	var id int64
	err := s.read.QueryRow(`SELECT id FROM rules WHERE action=? AND domain=?`, action, domain).Scan(&id)
	return id, err
}

// AddRulesBulk inserts/updates many rules in one transaction, returning the count applied.
func (s *Store) AddRulesBulk(rules []Rule) (int, error) {
	if len(rules) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	stmt, err := tx.Prepare(
		`INSERT INTO rules(action, domain, category, enabled, updated_at) VALUES(?,?,?,1,?)
		 ON CONFLICT(action, domain) DO UPDATE SET category=excluded.category, enabled=1, updated_at=excluded.updated_at`)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	defer stmt.Close()
	now := time.Now().Unix()
	n := 0
	for _, r := range rules {
		cat := r.Category
		if cat == "" {
			cat = "custom"
		}
		if _, err := stmt.Exec(r.Action, r.Domain, cat, now); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// DeleteRule removes a rule by id.
func (s *Store) DeleteRule(id int64) error {
	_, err := s.db.Exec(`DELETE FROM rules WHERE id=?`, id)
	return err
}

// ClearRules removes every rule (used by a "replace" config import).
func (s *Store) ClearRules() error {
	_, err := s.db.Exec(`DELETE FROM rules`)
	return err
}

const rewriteCols = `id, domain, rrtype, value, enabled, updated_at, scope_type, scope_values, source, external_id`

func scanRewrite(sc interface{ Scan(...any) error }) (Rewrite, error) {
	var r Rewrite
	var valsJSON string
	if err := sc.Scan(&r.ID, &r.Domain, &r.RRType, &r.Value, &r.Enabled, &r.UpdatedAt, &r.ScopeType, &valsJSON, &r.Source, &r.ExternalID); err != nil {
		return r, err
	}
	_ = json.Unmarshal([]byte(valsJSON), &r.ScopeValues)
	return r, nil
}

// ListRewrites returns all rewrites ordered by domain.
func (s *Store) ListRewrites() ([]Rewrite, error) {
	rows, err := s.read.Query(`SELECT ` + rewriteCols + ` FROM rewrites ORDER BY domain`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Rewrite
	for rows.Next() {
		r, err := scanRewrite(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// GetRewrite returns one rewrite by id; ok is false when it doesn't exist.
func (s *Store) GetRewrite(id int64) (r Rewrite, ok bool, err error) {
	r, err = scanRewrite(s.read.QueryRow(`SELECT `+rewriteCols+` FROM rewrites WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Rewrite{}, false, nil
	}
	return r, err == nil, err
}

var rewriteSourceRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// ValidRewriteSource reports whether src is a usable integration slug.
func ValidRewriteSource(src string) bool { return rewriteSourceRe.MatchString(src) }

// RewriteConflictError is a rewrite write refused because another row is in
// the way: one with a different owner, or one of the same integration that
// already holds the external id. ID and Source identify that row ("" =
// manual).
type RewriteConflictError struct {
	ID     int64
	Source string
	msg    string
}

func (e *RewriteConflictError) Error() string { return e.msg }

// rewriteOwner names a row's owner for conflict messages.
func rewriteOwner(source string) string {
	if source == "" {
		return "a manual rewrite"
	}
	return "a rewrite managed by " + source
}

// UpsertRewrite inserts a rewrite, or updates the row with the same domain,
// type and (canonicalized) scope, and returns its id. It only updates a row
// of the same owner (rw.Source, "" = manual): any other owner is a
// *RewriteConflictError, so an integration never takes over a manual row and
// a manual write never takes over an owned one. Re-adding a manual row
// re-enables it as before; an owned row keeps its enabled flag, which is the
// operator's.
func (s *Store) UpsertRewrite(rw Rewrite) (int64, error) {
	st, vals, err := CanonicalScope(rw.ScopeType, rw.ScopeValues)
	if err != nil {
		return 0, err
	}
	if rw.ExternalID != "" {
		var id int64
		var domain string
		err := s.read.QueryRow(
			`SELECT id, domain FROM rewrites WHERE source=? AND external_id=? AND rrtype=?
			 AND NOT (domain=? AND scope_type=? AND scope_values=?)`,
			rw.Source, rw.ExternalID, rw.RRType, rw.Domain, st, vals).Scan(&id, &domain)
		if err == nil {
			return 0, &RewriteConflictError{ID: id, Source: rw.Source,
				msg: fmt.Sprintf("%s already uses external_id %q for %s %s", rw.Source, rw.ExternalID, domain, rw.RRType)}
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	now := time.Now().Unix()
	if _, err := s.db.Exec(
		`INSERT INTO rewrites(domain, rrtype, value, enabled, updated_at, scope_type, scope_values, source, external_id) VALUES(?,?,?,1,?,?,?,?,?)
		 ON CONFLICT(domain, rrtype, scope_type, scope_values) DO UPDATE SET value=excluded.value, external_id=excluded.external_id,
		 enabled=CASE WHEN rewrites.source='' THEN 1 ELSE rewrites.enabled END, updated_at=excluded.updated_at
		 WHERE rewrites.source=excluded.source`,
		rw.Domain, rw.RRType, rw.Value, now, st, vals, rw.Source, rw.ExternalID,
	); err != nil {
		return 0, err
	}
	var id int64
	var owner string
	if err := s.read.QueryRow(`SELECT id, source FROM rewrites WHERE domain=? AND rrtype=? AND scope_type=? AND scope_values=?`,
		rw.Domain, rw.RRType, st, vals).Scan(&id, &owner); err != nil {
		return 0, err
	}
	if owner != rw.Source {
		return 0, &RewriteConflictError{ID: id, Source: owner, msg: rewriteOwner(owner) + " already serves " + rw.Domain + " " + rw.RRType}
	}
	return id, nil
}

// AddRewriteScoped inserts or updates a manual rewrite under a specific scope
// and returns its id. The scope is canonicalized so equal scopes hit the same
// row.
func (s *Store) AddRewriteScoped(domain, rrtype, value, scopeType string, scopeValues []string) (int64, error) {
	return s.UpsertRewrite(Rewrite{Domain: domain, RRType: rrtype, Value: value, ScopeType: scopeType, ScopeValues: scopeValues})
}

// DetachRewrite clears a rewrite's owner, turning it into a manual row.
func (s *Store) DetachRewrite(id int64) error {
	res, err := s.db.Exec(`UPDATE rewrites SET source='', external_id='', updated_at=? WHERE id=?`, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("rewrite not found")
	}
	return nil
}

// AddRewrite inserts or updates a cluster-wide ('all' scope) rewrite.
func (s *Store) AddRewrite(domain, rrtype, value string) (int64, error) {
	return s.AddRewriteScoped(domain, rrtype, value, ScopeAll, nil)
}

// UpdateRewrite edits a rewrite's value, enabled flag, and scope in place.
func (s *Store) UpdateRewrite(id int64, value string, enabled bool, scopeType string, scopeValues []string) error {
	st, vals, err := CanonicalScope(scopeType, scopeValues)
	if err != nil {
		return err
	}
	res, err := s.db.Exec(`UPDATE rewrites SET value=?, enabled=?, scope_type=?, scope_values=?, updated_at=? WHERE id=?`,
		value, boolToInt(enabled), st, vals, time.Now().Unix(), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("rewrite not found")
	}
	return nil
}

// RewriteScopeConflict reports whether another rewrite for the same
// domain+rrtype at the SAME specificity would match an overlapping set of
// nodes — precedence can't break that tie, so writes must reject it.
// valuesJSON must already be canonical (from CanonicalScope). excludeID
// skips the row being edited.
func (s *Store) RewriteScopeConflict(domain, rrtype, scopeType, valuesJSON string, excludeID int64) (bool, error) {
	if scopeType == ScopeAll {
		return false, nil // the UNIQUE key already enforces a single 'all' row
	}
	rows, err := s.read.Query(
		`SELECT id, scope_values FROM rewrites WHERE domain=? AND rrtype=? AND scope_type=?`,
		domain, rrtype, scopeType)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var vals string
		if err := rows.Scan(&id, &vals); err != nil {
			return false, err
		}
		if id != excludeID && vals != valuesJSON && scopeValuesIntersect(vals, valuesJSON) {
			return true, nil
		}
	}
	return false, rows.Err()
}

// AddRewritesBulk inserts/updates many rewrites in one transaction, returning
// the count applied. It restores a config bundle, so the bundle wins: the
// imported row's owner replaces the existing one. An unusable source makes the
// row manual, and an external id another row of the same source already
// holds is dropped rather than failing the whole import.
func (s *Store) AddRewritesBulk(rws []Rewrite) (int, error) {
	if len(rws) == 0 {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	stmt, err := tx.Prepare(
		`INSERT INTO rewrites(domain, rrtype, value, enabled, updated_at, scope_type, scope_values, source, external_id) VALUES(?,?,?,1,?,?,?,?,?)
		 ON CONFLICT(domain, rrtype, scope_type, scope_values) DO UPDATE SET value=excluded.value, enabled=1, updated_at=excluded.updated_at,
		 source=excluded.source, external_id=excluded.external_id`)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	defer stmt.Close()
	now := time.Now().Unix()
	n := 0
	for _, r := range rws {
		st, vals, cerr := CanonicalScope(r.ScopeType, r.ScopeValues)
		if cerr != nil {
			st, vals = ScopeAll, "[]" // tolerate malformed imported scopes: fall back to cluster-wide
		}
		src, ext := r.Source, r.ExternalID
		if !ValidRewriteSource(src) {
			src, ext = "", ""
		}
		if ext != "" {
			var other int64
			err := tx.QueryRow(
				`SELECT id FROM rewrites WHERE source=? AND external_id=? AND rrtype=?
				 AND NOT (domain=? AND scope_type=? AND scope_values=?)`,
				src, ext, r.RRType, r.Domain, st, vals).Scan(&other)
			if err == nil {
				ext = ""
			} else if !errors.Is(err, sql.ErrNoRows) {
				_ = tx.Rollback()
				return 0, err
			}
		}
		if _, err := stmt.Exec(r.Domain, r.RRType, r.Value, now, st, vals, src, ext); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		n++
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

// DeleteRewrite removes a rewrite by id.
func (s *Store) DeleteRewrite(id int64) error {
	_, err := s.db.Exec(`DELETE FROM rewrites WHERE id=?`, id)
	return err
}

// ClearRewrites removes every rewrite (used by a "replace" config import).
func (s *Store) ClearRewrites() error {
	_, err := s.db.Exec(`DELETE FROM rewrites`)
	return err
}
