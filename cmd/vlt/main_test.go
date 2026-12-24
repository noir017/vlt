package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/noir017/vlt/internal/crypt"
	"github.com/noir017/vlt/internal/secret"
)

func TestSplitRef(t *testing.T) {
	cases := []struct {
		in          string
		name, field string
		ok          bool
	}{
		{"svc/gitea.password", "svc/gitea", "password", true},
		{"svc/gitea", "svc/gitea", "password", true},
		{"api/x.totp", "api/x", "totp", true},
		{"a.b.c", "a.b", "c", true},
		{".password", "", "", false},
		{"name.", "", "", false},
		{"", "", "", false},
	}
	for _, c := range cases {
		name, field, ok := splitRef(c.in)
		if name != c.name || field != c.field || ok != c.ok {
			t.Errorf("splitRef(%q) = (%q,%q,%v), want (%q,%q,%v)", c.in, name, field, ok, c.name, c.field, c.ok)
		}
	}
}

func TestGeneratePassword(t *testing.T) {
	pw, err := generatePassword(32)
	if err != nil {
		t.Fatal(err)
	}
	if len(pw) != 32 {
		t.Fatalf("length = %d", len(pw))
	}
	for _, r := range pw {
		if !strings.ContainsRune("abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", r) {
			t.Fatalf("unexpected character %q in %q", r, pw)
		}
	}
	if _, err := generatePassword(8); err == nil {
		t.Fatal("short length accepted")
	}
}

func TestTrimNewline(t *testing.T) {
	for in, want := range map[string]string{
		"abc\n":   "abc",
		"abc\r\n": "abc",
		"abc":     "abc",
		"abc\n\n": "abc\n",
		"":        "",
	} {
		if got := trimNewline(in); got != want {
			t.Errorf("trimNewline(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCachedTokenSkipsPrelogin(t *testing.T) {
	const password = "master-password"
	const email = "agent@example.com"
	kdf := crypt.KDFParams{Type: crypt.KDFPBKDF2SHA256, Iterations: 1000}

	master, err := crypt.DeriveMaster(password, email, kdf)
	if err != nil {
		t.Fatal(err)
	}
	key := crypt.Stretch(master)
	encUserKey, err := key.Encrypt(key.Bytes())
	if err != nil {
		t.Fatal(err)
	}

	var prelogins, logins, syncs int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/identity/accounts/prelogin":
			atomic.AddInt32(&prelogins, 1)
			_ = json.NewEncoder(w).Encode(map[string]int{"Kdf": kdf.Type, "KdfIterations": kdf.Iterations})
		case "/identity/connect/token":
			atomic.AddInt32(&logins, 1)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok", "expires_in": 3600, "Key": encUserKey})
		case "/api/accounts/revision-date":
			fmt.Fprint(w, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixMilli())
		case "/api/sync":
			atomic.AddInt32(&syncs, 1)
			if r.Header.Get("Authorization") != "Bearer tok" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"profile": map[string]any{"id": "uid", "email": email, "key": encUserKey},
				"folders": []any{},
				"ciphers": []any{},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "vlt.env")
	cfg := fmt.Sprintf("BW_SERVER=%s\nBW_EMAIL=%s\nBW_PASSWORD=%s\n", srv.URL, email, password)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	cachePath := filepath.Join(dir, "session.json")
	t.Setenv("VLT_CACHE", cachePath)

	// First run: no cache, so one prelogin and one login.
	a, err := openApp(context.Background(), cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if !a.freshLogin {
		t.Fatal("first run should log in")
	}
	if got := atomic.LoadInt32(&prelogins); got != 1 {
		t.Fatalf("prelogins = %d after first run, want 1", got)
	}
	if got := atomic.LoadInt32(&logins); got != 1 {
		t.Fatalf("logins = %d after first run, want 1", got)
	}

	// Second run: cache hit, so no identity requests at all.
	a, err = openApp(context.Background(), cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if a.freshLogin {
		t.Fatal("cached run should not log in")
	}
	if got := atomic.LoadInt32(&prelogins); got != 1 {
		t.Fatalf("prelogins = %d after cached run, want 1", got)
	}
	if got := atomic.LoadInt32(&logins); got != 1 {
		t.Fatalf("logins = %d after cached run, want 1", got)
	}
	if got := atomic.LoadInt32(&syncs); got != 1 {
		t.Fatalf("syncs = %d after cached run, want 1", got)
	}

	// A cache written by an older vlt has no KDF: prelogin once, no login.
	if err := secret.SaveCache(cachePath, srv.URL, email, "tok", time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	a, err = openApp(context.Background(), cfgPath, true)
	if err != nil {
		t.Fatal(err)
	}
	if a.freshLogin {
		t.Fatal("old-format cache should still reuse the token")
	}
	if got := atomic.LoadInt32(&prelogins); got != 2 {
		t.Fatalf("prelogins = %d with old cache, want 2", got)
	}
	if got := atomic.LoadInt32(&logins); got != 1 {
		t.Fatalf("logins = %d with old cache, want 1", got)
	}

	// The old entry was upgraded in place, so the next run is quiet again.
	if _, err = openApp(context.Background(), cfgPath, true); err != nil {
		t.Fatal(err)
	}
	if got := atomic.LoadInt32(&prelogins); got != 2 {
		t.Fatalf("prelogins = %d after cache upgrade, want 2", got)
	}
}
