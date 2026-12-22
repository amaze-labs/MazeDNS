package store

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// User-visible text sorts compare bytes on both backends. A linguistic
// collation (PostgreSQL's en_US.utf8) ignores punctuation and case on a first
// pass, which puts each of these pairs the other way round.
func TestTextSortsAreBytewise(t *testing.T) {
	s := openUpstreamStore(t)
	now := time.Now().UnixMilli()
	entry := func(client, name string) QueryLogEntry {
		return QueryLogEntry{TS: now, Client: client, Name: name, QType: "A", Action: "forward", Rcode: "NOERROR"}
	}
	if err := s.InsertQueryLogBatch([]QueryLogEntry{
		entry("10.20.0.5", "ab.example.com."),
		entry("1.1.1.1", "a-c.example.com."),
		entry("10.20.0.5", "Z.example.com."),
		entry("1.1.1.1", "Z.example.com."),
	}); err != nil {
		t.Fatal(err)
	}
	column := func(sort string, get func(QueryLogEntry) string) []string {
		t.Helper()
		rows, _, err := s.SearchQueryLog(context.Background(), QueryLogQuery{Sort: sort})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, e := range rows {
			out = append(out, get(e))
		}
		return slices.Compact(out)
	}
	if got, want := column("name", func(e QueryLogEntry) string { return e.Name }),
		[]string{"Z.example.com.", "a-c.example.com.", "ab.example.com."}; !slices.Equal(got, want) {
		t.Errorf("sort by name: %q, want %q", got, want)
	}
	if got, want := column("client", func(e QueryLogEntry) string { return e.Client }),
		[]string{"1.1.1.1", "10.20.0.5"}; !slices.Equal(got, want) {
		t.Errorf("sort by client: %q, want %q", got, want)
	}

	for _, name := range []string{"site-b", "Site-c", "sitea"} {
		if err := s.CreateSite(name, ""); err != nil {
			t.Fatal(err)
		}
	}
	sites, err := s.ListSites()
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, si := range sites {
		names = append(names, si.Name)
	}
	if want := []string{"Site-c", "site-b", "sitea"}; !slices.Equal(names, want) {
		t.Errorf("sites: %q, want %q", names, want)
	}
}

// Sorting the log by client is served by idx_query_log_client_ts on PostgreSQL
// too, on a database created before the column had the "C" collation included.
func TestPostgresClientSortUsesIndex(t *testing.T) {
	if openOverride == nil {
		t.Skip("PostgreSQL-specific test (run with -tags pgtest)")
	}
	path := filepath.Join(t.TempDir(), "test.db")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	plan := func(s *Store) string {
		t.Helper()
		tx, err := s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		// The table is too small for the planner to prefer an index by itself.
		if _, err := tx.Exec(`SET LOCAL enable_seqscan = off`); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.Query(`EXPLAIN SELECT id FROM query_log ORDER BY client COLLATE BINARY, id DESC LIMIT 25`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var out strings.Builder
		for rows.Next() {
			var line string
			if err := rows.Scan(&line); err != nil {
				t.Fatal(err)
			}
			out.WriteString(line + "\n")
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	const index = "idx_query_log_client_ts"
	if p := plan(s); !strings.Contains(p, index) {
		t.Errorf("new database: the client sort doesn't use %s:\n%s", index, p)
	}

	// Any other collation will do, whatever the test database's default is: the
	// index serves only its own. "POSIX" exists on every server.
	if _, err := s.db.Exec(`ALTER TABLE query_log ALTER COLUMN client TYPE TEXT COLLATE "POSIX"`); err != nil {
		t.Fatal(err)
	}
	if p := plan(s); strings.Contains(p, index) {
		t.Fatalf("the old column already serves the sort, the test proves nothing:\n%s", p)
	}
	if err := s.InsertQueryLogBatch([]QueryLogEntry{{TS: time.Now().UnixMilli(), Client: "10.20.0.5", Name: "nas.home.lan.", QType: "A", Action: "forward", Rcode: "NOERROR"}}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	s, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if p := plan(s); !strings.Contains(p, index) {
		t.Errorf("migrated database: the client sort doesn't use %s:\n%s", index, p)
	}
	if n, err := s.CountQueryLog(context.Background()); err != nil || n != 1 {
		t.Errorf("rows after the migration: %d, %v; want 1", n, err)
	}
}
