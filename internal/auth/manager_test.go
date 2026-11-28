package auth

import (
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/IPMaze/MazeDNS/internal/store"
)

// A session and its cookie last the lifetime the manager was built with
// (MAZEDNS_SESSION_TTL), counted from the sign-in.
func TestSessionLastsTheConfiguredTTL(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ttl := 720 * time.Hour
	m := NewManager(st, nil, ttl)

	before := time.Now()
	token, _, err := m.StartSession(1, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	sess, err := st.GetSession(token)
	if err != nil || sess == nil {
		t.Fatalf("session not stored: %v", err)
	}
	if want := before.Add(ttl).Unix(); sess.ExpiresAt < want || sess.ExpiresAt > want+5 {
		t.Fatalf("session expires at %d, want about %d", sess.ExpiresAt, want)
	}

	rr := httptest.NewRecorder()
	m.SetCookie(rr, httptest.NewRequest("POST", "/api/auth/login", nil), token)
	cookies := rr.Result().Cookies()
	if len(cookies) != 1 || cookies[0].MaxAge != int(ttl.Seconds()) {
		t.Fatalf("cookie = %+v, want MaxAge %d", cookies, int(ttl.Seconds()))
	}
}
