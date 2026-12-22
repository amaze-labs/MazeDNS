package store

import (
	"context"
	"slices"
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
