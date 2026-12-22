package store

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The statistics reads run under the request's context: one that is already
// over reads nothing.
func TestStatisticsReadsHonourContext(t *testing.T) {
	s := openUpstreamStore(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, read := range map[string]func() error{
		"ClientList":        func() error { _, err := s.ClientList(ctx, 0, 10, nil); return err },
		"ClientDetailStats": func() error { _, err := s.ClientDetailStats(ctx, "10.20.0.5", 0, nil); return err },
		"BlockedByCategory": func() error { _, err := s.BlockedByCategory(ctx, 0, nil); return err },
		"TopDomains":        func() error { _, err := s.TopDomains(ctx, 0, 10, false, nil); return err },
		"RollupTimeSeries":  func() error { _, err := s.RollupTimeSeries(ctx, 0, 3600, nil); return err },
		"RollupLatency":     func() error { _, _, err := s.RollupLatency(ctx, 0, 3600, nil); return err },
		"RollupSummary":     func() error { _, err := s.RollupSummary(ctx, 0, nil); return err },
		"RollupByNode":      func() error { _, err := s.RollupByNode(ctx, 0, nil); return err },
		"RollupTopClients":  func() error { _, err := s.RollupTopClients(ctx, 0, 10, nil); return err },
		"RollupByUpstream":  func() error { _, err := s.RollupByUpstream(ctx, 0, nil); return err },
		"RollupByCategory":  func() error { _, err := s.RollupByCategory(ctx, 0, nil); return err },
		"SearchQueryLog":    func() error { _, _, err := s.SearchQueryLog(ctx, QueryLogQuery{}); return err },
		"CountQueryLog":     func() error { _, err := s.CountQueryLog(ctx); return err },
	} {
		if err := read(); !errors.Is(err, context.Canceled) {
			t.Errorf("%s: err = %v, want context.Canceled", name, err)
		}
	}
}

// Cancelling a running query stops it and hands its reader back.
func TestCancelledQueryFreesTheReader(t *testing.T) {
	s := openUpstreamStore(t)
	s.read.SetMaxOpenConns(1)
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	var n int64
	start := time.Now()
	err := s.read.QueryRowContext(ctx,
		`WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x < ?) SELECT COUNT(*) FROM c`,
		1_000_000_000).Scan(&n)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	next, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if _, err := s.CountQueryLog(next); err != nil {
		t.Fatalf("reader not freed: %v", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}
