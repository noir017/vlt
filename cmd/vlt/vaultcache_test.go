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
	"github.com/noir017/vlt/internal/store"
)

// fakeVault serves one account holding one item whose password can change.
type fakeVault struct {
	t     *testing.T
	key   *crypt.Key
	enc   string // wrapped account key
	email string

	mu       sync.Mutex
	token    string
	name     string
	password string
	deleted  bool
	revision time.Time
	revFails bool
	logins   int
	revs     int
	syncs    int
}

func newFakeVault(t *testing.T) (*fakeVault, string) {
	t.Helper()
	const password = "master-password"
	f := &fakeVault{t: t, email: "agent@example.com", token: "tok-1", name: "svc/x", password: "old",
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
		f.revs++
		if f.revFails {
			http.Error(w, "boom", http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, f.revision.UnixMilli())
	case "/api/sync":
		f.syncs++
		item := map[string]any{"id": "c1", "type": 1, "name": f.encrypt(f.name),
			"login": map[string]any{"password": f.encrypt(f.password)}}
		if f.deleted {
			item["deletedDate"] = "2026-01-01T00:00:00Z"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"profile": map[string]any{"id": "uid", "email": f.email, "key": f.enc},
			"folders": []any{},
			"ciphers": []any{item},
		})
	case "/api/ciphers/c1/delete":
		f.deleted, f.revision = true, time.Now()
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
	a, err := openApp(context.Background(), cfgPath, true)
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
	if _, err := openApp(context.Background(), cfg, true); err == nil {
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

// read opens the vault the way get does and returns the password.
func (f *fakeVault) read(cfgPath string, fresh bool) (string, *app) {
	f.t.Helper()
	a, err := openApp(context.Background(), cfgPath, fresh)
	if err != nil {
		f.t.Fatal(err)
	}
	it, err := a.vault.Find("svc/x")
	if err != nil {
		f.t.Fatal(err)
	}
	return it.Password, a
}

func TestRecentVaultSkipsServer(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.read(cfg, false)
	f.set(func() { f.password, f.revision = "new", f.revision.Add(time.Minute) })

	pw, a := f.read(cfg, false)
	if pw != "old" || !a.unchecked || f.revs != 1 {
		t.Fatalf("password %q unchecked %v revision requests %d, want old true 1", pw, a.unchecked, f.revs)
	}
	if pw, a = f.read(cfg, true); pw != "new" || a.unchecked || f.revs != 2 {
		t.Fatalf("--fresh: password %q unchecked %v revision requests %d, want new false 2", pw, a.unchecked, f.revs)
	}
}

func TestRecentVaultExpires(t *testing.T) {
	for name, age := range map[string]time.Duration{"old": vaultMaxAge, "from the future": -time.Hour} {
		t.Run(name, func(t *testing.T) {
			f, cfg := newFakeVault(t)
			f.read(cfg, false)
			if err := secret.ConfirmVault(secret.VaultPath(secret.CachePath()), time.Now().Add(-age)); err != nil {
				t.Fatal(err)
			}
			if _, a := f.read(cfg, false); a.unchecked || !a.vaultHit || f.revs != 2 {
				t.Fatalf("unchecked %v hit %v revision requests %d, want false true 2", a.unchecked, a.vaultHit, f.revs)
			}
			// That check counts as a confirmation for the next run.
			if _, a := f.read(cfg, false); !a.unchecked || f.revs != 2 {
				t.Fatalf("unchecked %v revision requests %d, want true 2", a.unchecked, f.revs)
			}
		})
	}
}

func TestLocalWriteIsSeenAtOnce(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.read(cfg, false)
	if code := cmdRemove([]string{"svc/x", "--yes", "--config", cfg}); code != exitOK {
		t.Fatalf("rm exit = %d", code)
	}
	a, err := openApp(context.Background(), cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.vault.Find("svc/x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed item still served: %v", err)
	}
}

func TestMissIsCheckedWithServer(t *testing.T) {
	f, cfg := newFakeVault(t)
	f.read(cfg, false)
	f.set(func() { f.name, f.revision = "svc/created-elsewhere", f.revision.Add(time.Minute) })

	a, err := openApp(context.Background(), cfg, false)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]error{"svc/created-elsewhere": nil, "svc/nowhere": store.ErrNotFound} {
		_, err := a.find(context.Background(), func(v *store.Vault) (*store.Item, error) { return v.Find(name) })
		if !errors.Is(err, want) {
			t.Errorf("find %s = %v, want %v", name, err, want)
		}
	}
	if f.revs != 2 {
		t.Fatalf("revision requests = %d, want 2", f.revs)
	}
}
