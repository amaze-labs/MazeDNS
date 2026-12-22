package store

import "context"

// Per-client query-log aggregations powering the Clients tab. The master's
// query_log is already cluster-wide (workers ship their entries via
// InsertNodeQueryLog), so these need no cluster merge — just an optional node
// filter, like the dashboard insights in stats.go.

// ClientRow is one row of the client list: query volume, how much was blocked,
// and when the client was last seen.
type ClientRow struct {
	Client   string `json:"client"`
	Total    int64  `json:"total"`
	Blocked  int64  `json:"blocked"`
	LastSeen int64  `json:"last_seen"` // unix millis
}

// ClientList returns the busiest clients since sinceMs (with the optional node
// filter), up to limit (200 when out of 1..1000). Like the dashboard's top
// clients, the counts come from client_rollup, so the window starts on the
// hour; see clientListQuery.
func (s *Store) ClientList(ctx context.Context, sinceMs int64, limit int, nodes []string) ([]ClientRow, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	q, args := clientListQuery(sinceMs, limit, nodes)
	rows, err := s.read.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []ClientRow{}
	for rows.Next() {
		var c ClientRow
		if err := rows.Scan(&c.Client, &c.Total, &c.Blocked, &c.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// ClientDetail is the per-client breakdown shown in the inspect modal.
type ClientDetail struct {
	Totals        WindowTotals    `json:"totals"`
	UniqueDomains int64           `json:"unique_domains"`
	FirstSeen     int64           `json:"first_seen"` // earliest query in the window (unix millis)
	LastSeen      int64           `json:"last_seen"`
	AvgLatencyMS  float64         `json:"avg_latency_ms"`
	Actions       []CategoryCount `json:"actions"`    // all traffic, grouped by action (for the donut)
	Categories    []CategoryCount `json:"categories"` // blocked traffic, grouped by block category (for the bar)
	// Content is all traffic grouped by what the domains are (social, …);
	// entries logged before categories existed are left out.
	Content    []CategoryCount `json:"content"`
	TopDomains []DomainStat    `json:"top_domains"`
	TopBlocked []DomainStat    `json:"top_blocked"`
}

// ClientDetailStats gathers every per-client breakdown for one client since
// sinceMs (with the optional node filter). Slices are never nil.
func (s *Store) ClientDetailStats(ctx context.Context, client string, sinceMs int64, nodes []string) (ClientDetail, error) {
	d := ClientDetail{Actions: []CategoryCount{}, Categories: []CategoryCount{}, Content: []CategoryCount{}, TopDomains: []DomainStat{}, TopBlocked: []DomainStat{}}
	nf, nargs := nodeFilterSQL(nodes)
	// Base args shared by every query: ts lower-bound, the node filter, the client.
	base := func() []any {
		a := append([]any{sinceMs}, nargs...)
		return append(a, client)
	}
	where := ` FROM query_log WHERE ts >= ?` + nf + ` AND client = ?`

	// Per-action totals + unique domains + avg latency + last seen, in one pass.
	err := s.read.QueryRowContext(ctx,
		`SELECT
		   COUNT(*),
		   COALESCE(SUM(action='blocked'), 0),
		   COALESCE(SUM(action='cache'), 0),
		   COALESCE(SUM(action='forward'), 0),
		   COALESCE(SUM(action='rewrite'), 0),
		   COALESCE(SUM(action='error'), 0),
		   COUNT(DISTINCT name),
		   COALESCE(AVG(elapsed_ms), 0),
		   COALESCE(MIN(ts), 0),
		   COALESCE(MAX(ts), 0)`+where,
		base()...,
	).Scan(&d.Totals.Total, &d.Totals.Blocked, &d.Totals.Cached, &d.Totals.Forwarded,
		&d.Totals.Rewritten, &d.Totals.Errors, &d.UniqueDomains, &d.AvgLatencyMS, &d.FirstSeen, &d.LastSeen)
	if err != nil {
		return d, err
	}

	// Action breakdown (all traffic) for the donut.
	if d.Actions, err = scanCategoryCounts(ctx, s, `SELECT action, COUNT(*)`+where+` GROUP BY action ORDER BY COUNT(*) DESC`, base()); err != nil {
		return d, err
	}
	// Blocked-by-category for the bar (mirrors BlockedByCategory's empty->custom).
	catArgs := base()
	if d.Categories, err = scanCategoryCounts(ctx, s,
		`SELECT CASE WHEN category='' THEN 'custom' ELSE category END AS cat, COUNT(*)`+where+
			` AND action='blocked' GROUP BY cat ORDER BY COUNT(*) DESC`, catArgs); err != nil {
		return d, err
	}
	if d.Content, err = scanCategoryCounts(ctx, s,
		`SELECT content_category, COUNT(*)`+where+` AND content_category <> '' GROUP BY content_category ORDER BY COUNT(*) DESC`, base()); err != nil {
		return d, err
	}
	// Top queried + top blocked domains.
	if d.TopDomains, err = scanDomainStats(ctx, s, `SELECT name, COUNT(*) c`+where+` GROUP BY name ORDER BY c DESC LIMIT 10`, base()); err != nil {
		return d, err
	}
	if d.TopBlocked, err = scanDomainStats(ctx, s, `SELECT name, COUNT(*) c`+where+` AND action='blocked' GROUP BY name ORDER BY c DESC LIMIT 10`, base()); err != nil {
		return d, err
	}
	return d, nil
}

// scanCategoryCounts runs a "label, count" query into []CategoryCount.
func scanCategoryCounts(ctx context.Context, s *Store, query string, args []any) ([]CategoryCount, error) {
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CategoryCount{}
	for rows.Next() {
		var c CategoryCount
		if err := rows.Scan(&c.Category, &c.Count); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// scanDomainStats runs a "name, count" query into []DomainStat.
func scanDomainStats(ctx context.Context, s *Store, query string, args []any) ([]DomainStat, error) {
	rows, err := s.read.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []DomainStat{}
	for rows.Next() {
		var d DomainStat
		if err := rows.Scan(&d.Name, &d.Count); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// clientListQuery builds ClientList's statement. It must not aggregate
// query_log itself: GROUP BY client there makes SQLite walk the whole log in
// idx_query_log_client_ts order, a month of it on every visit (#121). The
// counts come from client_rollup instead, and each listed client's last-seen
// time is one MAX(ts) on (client, ts) bounded to the window's hour, so a
// client counted in the window always has one.
func clientListQuery(sinceMs int64, limit int, nodes []string) (string, []any) {
	nf, nargs := nodeFilterSQL(nodes)
	hour := sinceMs / 3600000
	args := append([]any{hour * 3600000}, nargs...)
	args = append(args, hour)
	args = append(args, nargs...)
	args = append(args, limit)
	return `SELECT r.client, r.total, r.blocked,
		        COALESCE((SELECT MAX(q.ts) FROM query_log q
		                  WHERE q.client = r.client AND q.ts >= ?` + nf + `), 0) AS last_seen
		 FROM (SELECT client, SUM(cnt) AS total, SUM(blocked) AS blocked
		       FROM client_rollup WHERE hour >= ?` + nf + ` GROUP BY client) r
		 ORDER BY r.total DESC, r.client COLLATE BINARY LIMIT ?`, args
}
