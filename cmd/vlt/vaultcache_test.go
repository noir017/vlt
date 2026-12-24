package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/noir017/vlt/internal/crypt"
	"github.com/noir017/vlt/internal/secret"
)

// fakeVault serves one account holding one item whose password can change.
type fakeVault struct {
	t     *testing.T
	key   *crypt.Key
	enc   string // wrapped account key
	email string

	mu       sync.Mutex
	token    string
	password string
	revision time.Time
	revFails bool
	logins   int
	syncs    int
}

func newFakeVault(t *testing.T) (*fakeVault, string) {
	t.Helper()
	const password = "master-password"
	f := &fakeVault{t: t, email: "agent@example.com", token: "tok-1", password: "old",
		revision: time.Now().Add(-time.Hour)}
	master, err := crypt.DeriveMaster(password, f.email, crypt.KDFParams{Iterations: 1000})
	if err != nil {
		t.Fatal(err)
	}
	f.key = crypt.Stretch(master)
	if f.enc, err = f.key.Encrypt(f.key.Bytes()); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(dir, "vlt.env")
	cfg := fmt.Sprintf("BW_SERVER=%s\nBW_EMAIL=%s\nBW_PASSWORD=%s\n", srv.URL, f.email, password)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("VLT_CACHE", filepath.Join(dir, "session.json"))
	return f, cfgPath
}

func (f *fakeVault) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch r.URL.Path {
	case "/identity/accounts/prelogin":
		fmt.Fprint(w, `{"Kdf":0,"KdfIterations":1000}`)
		return
	case "/identity/connect/token":
		f.logins++
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": f.token, "expires_in": 3600, "Key": f.enc})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.URL.Path {
	case "/api/accounts/revision-date":
		if f.revFails {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, f.revision.UnixMilli())
	case "/api/sync":
		f.syncs++
		_ = json.NewEncoder(w).Encode(map[string]any{
			"profile": map[string]any{"id": "uid", "email": f.email, "key": f.enc},
			"folders": []any{},
			"ciphers": []any{map[string]any{"id": "c1", "type": 1, "name": f.encrypt("svc/x"),
				"login": map[string]any{"password": f.encrypt(f.password)}}},
		})
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeVault) encrypt(s string) string {
	out, err := f.key.Encrypt([]byte(s))
	if err != nil {
		f.t.Error(err)
	}
	return out
}

func (f *fakeVault) set(change func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	change()
}

// check opens the vault and compares the password and the running sync count.
func (f *fakeVault) check(cfgPath, password string, hit bool, syncs int) {
	f.t.Helper()
	a, err := openApp(context.Background(), cfgPath)
	if err != nil {
		f.t.Fatal(err)
	}
	it, err := a.vault.Find("svc/x")
	if err != nil {
		f.t.Fatal(err)
	}
	if it.Password != password || a.vaultHit != hit || f.syncs != syncs {
		f.t.Fatalf("password %q hit %v syncs %d, want %q %v %d", it.Password, a.vaultHit, f.syncs, password, hit, syncs)
	}
}

func TestVaultCacheFollowsRevision(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.check(cfg, "old", false, 1)
	f.check(cfg, "old", true, 1)

	f.set(func() { f.password, f.revision = "new", f.revision.Add(time.Minute) })
	f.check(cfg, "new", false, 2)
	f.check(cfg, "new", true, 2)
}

// Vaultwarden bumps the revision before it writes the row. A sync in between
// returns the old password under the new revision and must not be stored.
func TestVaultCacheSkipsUnsettledRevision(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.set(func() { f.revision = time.Now() })
	f.check(cfg, "old", false, 1)

	f.set(func() { f.password = "new" }) // the row lands, same revision
	f.check(cfg, "new", false, 2)
}

func TestVaultCacheNotUsedWithoutRevision(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.check(cfg, "old", false, 1)

	f.set(func() { f.revFails = true })
	if _, err := openApp(context.Background(), cfg); err == nil {
		t.Fatal("unchecked vault copy was served")
	}
}

func TestVaultCacheSurvivesNewLogin(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.check(cfg, "old", false, 1)

	f.set(func() { f.token = "tok-2" }) // the cached token is now rejected
	f.check(cfg, "old", true, 1)
	if f.logins != 2 {
		t.Fatalf("logins = %d, want 2", f.logins)
	}
}

func TestVaultCacheDamagedFile(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.check(cfg, "old", false, 1)
	if err := os.WriteFile(secret.VaultPath(secret.CachePath()), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	f.check(cfg, "old", false, 2)
	f.check(cfg, "old", true, 2)
}

func TestLockRemovesBothCaches(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.check(cfg, "old", false, 1)
	if code := cmdLock(nil); code != exitOK {
		t.Fatalf("exit = %d", code)
	}
	for _, p := range []string{secret.CachePath(), secret.VaultPath(secret.CachePath())} {
		if _, err := os.Stat(p); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived lock: %v", p, err)
		}
	}
}
