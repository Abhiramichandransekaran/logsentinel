package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"testing"
	"time"
)

type browser struct {
	t  *testing.T
	c  *http.Client
	ts string
}

func newBrowser(t *testing.T, e *env) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{t: t, c: &http.Client{Jar: jar}, ts: e.ts.URL}
}

func (b *browser) do(method, path string, body any, csrf bool) (int, map[string]any) {
	b.t.Helper()
	var rd *strings.Reader = strings.NewReader("")
	if body != nil {
		j, _ := json.Marshal(body)
		rd = strings.NewReader(string(j))
	}
	req, _ := http.NewRequest(method, b.ts+path, rd)
	if csrf {
		req.Header.Set("X-LS-CSRF", "1")
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (b *browser) login(user, pw string) int {
	code, _ := b.do("POST", "/v1/auth/login", map[string]string{"username": user, "password": pw}, true)
	return code
}

func TestSessionLoginRolesAndCSRF(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	suffix := fmt.Sprint(time.Now().UnixNano() % 1e6)
	t.Cleanup(func() { _, _ = e.st.Pool.Exec(context.Background(), `DELETE FROM users WHERE username LIKE 'it-%'`) })
	analyst, admin := "it-analyst-"+suffix, "it-admin-"+suffix
	if _, err := e.st.CreateUser(ctx, analyst, "IT Analyst", "analyst", "correct-horse-1", "test"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateUser(ctx, admin, "IT Admin", "admin", "correct-horse-2", "test"); err != nil {
		t.Fatal(err)
	}

	b := newBrowser(t, e)
	if code, _ := b.do("POST", "/v1/auth/login", map[string]string{"username": analyst, "password": "correct-horse-1"}, false); code != 403 {
		t.Fatalf("login without CSRF header must be 403, got %d", code)
	}
	if b.login(analyst, "wrong-password") != 401 {
		t.Fatal("wrong password must be 401")
	}
	if b.login(analyst, "correct-horse-1") != 200 {
		t.Fatal("login failed")
	}
	if code, me := b.do("GET", "/v1/auth/me", nil, false); code != 200 || me["role"] != "analyst" {
		t.Fatalf("me: %d %v", code, me)
	}
	if code, _ := b.do("GET", "/v1/events?limit=1", nil, false); code != 200 {
		t.Fatalf("analyst should read, got %d", code)
	}
	if code, _ := b.do("GET", "/v1/forensics/verify?stream_id=x", nil, false); code != 403 {
		t.Fatalf("analyst must not audit, got %d", code)
	}
	if code, _ := b.do("POST", "/v1/lab/reset", map[string]any{"stream_id": "demo-x"}, true); code != 403 {
		t.Fatalf("analyst must not use the lab, got %d", code)
	}
	if code, _ := b.do("POST", "/v1/logout", nil, true); code == 200 {
		t.Fatal("unexpected route")
	}
	b.do("POST", "/v1/auth/logout", nil, true)
	if code, _ := b.do("GET", "/v1/events?limit=1", nil, false); code != 401 {
		t.Fatalf("after logout must be 401, got %d", code)
	}

	// Admin: CSRF required on POSTs, can create + disable users; disabling revokes sessions.
	a := newBrowser(t, e)
	if a.login(admin, "correct-horse-2") != 200 {
		t.Fatal("admin login")
	}
	if code, _ := a.do("POST", "/v1/admin/users", map[string]string{"username": "x" + suffix, "role": "analyst", "password": "long-enough-pw"}, false); code != 403 {
		t.Fatalf("POST without CSRF must be 403, got %d", code)
	}
	newUser := "it-new-" + suffix
	if code, _ := a.do("POST", "/v1/admin/users", map[string]string{"username": newUser, "display_name": "New", "role": "auditor", "password": "long-enough-pw"}, true); code != 201 {
		t.Fatalf("create user %d", code)
	}
	n := newBrowser(t, e)
	if n.login(newUser, "long-enough-pw") != 200 {
		t.Fatal("new user login")
	}
	if code, _ := a.do("POST", "/v1/admin/users/"+newUser+"/status", map[string]bool{"disabled": true}, true); code != 200 {
		t.Fatalf("disable %d", code)
	}
	if code, _ := n.do("GET", "/v1/events?limit=1", nil, false); code != 401 {
		t.Fatalf("disabled user's session must be revoked, got %d", code)
	}
	if n.login(newUser, "long-enough-pw") != 401 {
		t.Fatal("disabled user must not sign in")
	}

	// Lockout: 5 failures then 429 even with the right password.
	l := newBrowser(t, e)
	for i := 0; i < 5; i++ {
		l.login(analyst, "nope-nope-nope")
	}
	if code := l.login(analyst, "correct-horse-1"); code != 429 {
		t.Fatalf("expected lockout 429, got %d", code)
	}

	// Every sign-in attempt above was written to the hash-chained ls-workbench stream.
	rep, err := e.st.Verify(ctx, auditStream, 0)
	if err != nil || !rep.Valid || rep.HeadSeq < 10 {
		t.Fatalf("audit stream: %+v %v", rep, err)
	}
}
