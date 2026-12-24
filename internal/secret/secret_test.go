package secret

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func writeConfig(t *testing.T, dir string, mode os.FileMode, body string) string {
	t.Helper()
	path := filepath.Join(dir, "vlt.env")
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, dir, 0o600, "# comment\n\nBW_SERVER=\"https://vault.example.com\"\nBW_EMAIL=user@example.com\nexport BW_PASSWORD='s3cret'\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "https://vault.example.com" || cfg.Email != "user@example.com" || cfg.Password != "s3cret" {
		t.Fatalf("unexpected config %+v", cfg)
	}
}

func TestLoadRejectsGroupReadable(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, 0o644, "BW_SERVER=x\nBW_EMAIL=y\nBW_PASSWORD=z\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "chmod 600") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadRejectsWorldReadableDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, dir, 0o600, "BW_SERVER=x\nBW_EMAIL=y\nBW_PASSWORD=z\n")
	if _, err := Load(path); err == nil || !strings.Contains(err.Error(), "chmod 700") {
		t.Fatalf("err = %v", err)
	}
}

func TestLoadPasswordFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pw := filepath.Join(dir, "master")
	if err := os.WriteFile(pw, []byte("from-file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := writeConfig(t, dir, 0o600, "BW_SERVER=x\nBW_EMAIL=y\nBW_PASSWORD_FILE="+pw+"\n")
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Password != "from-file" {
		t.Fatalf("password = %q", cfg.Password)
	}
}

func TestLoadMissingKey(t *testing.T) {
	dir := t.TempDir()
	path := writeConfig(t, dir, 0o600, "BW_SERVER=x\nBW_EMAIL=y\n")
	if _, err := Load(path); err == nil {
		t.Fatal("missing password accepted")
	}
}

func TestCacheRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "session.json")
	kdf := &KDF{Type: 0, Iterations: 600000}
	if err := SaveCache(path, "https://v", "e@x", "tok", time.Hour, kdf); err != nil {
		t.Fatal(err)
	}
	c, ok := LoadCache(path, "https://v", "e@x")
	if !ok || c.Token != "tok" {
		t.Fatalf("cache miss: %+v %v", c, ok)
	}
	if c.KDF == nil || c.KDF.Iterations != 600000 {
		t.Fatalf("KDF not cached: %+v", c.KDF)
	}
	if _, ok := LoadCache(path, "https://other", "e@x"); ok {
		t.Fatal("cache accepted for another server")
	}
	if err := ClearCache(path); err != nil {
		t.Fatal(err)
	}
	if _, ok := LoadCache(path, "https://v", "e@x"); ok {
		t.Fatal("cache survived clear")
	}
}

func TestCacheWithoutKDF(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if err := SaveCache(path, "https://v", "e@x", "tok", time.Hour, nil); err != nil {
		t.Fatal(err)
	}
	c, ok := LoadCache(path, "https://v", "e@x")
	if !ok || c.Token != "tok" {
		t.Fatalf("cache miss: %+v %v", c, ok)
	}
	if c.KDF != nil {
		t.Fatalf("unexpected KDF: %+v", c.KDF)
	}
}

func TestCacheExpires(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	if err := SaveCache(path, "https://v", "e@x", "tok", -time.Minute, nil); err != nil {
		t.Fatal(err)
	}
	if _, ok := LoadCache(path, "https://v", "e@x"); ok {
		t.Fatal("expired cache accepted")
	}
}

func TestVaultRoundTrip(t *testing.T) {
	path := VaultPath(filepath.Join(t.TempDir(), "sub", "session.json"))
	if filepath.Base(path) != "session.vault.json" {
		t.Fatalf("vault path = %s", path)
	}
	body := json.RawMessage(`{"ciphers":[{"name":"2.a|b|c"}]}`)
	if err := SaveVault(path, "https://v", "e@x", 42, body, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, ok := LoadVault(path, "https://v", "e@x", 42); !ok || string(got) != string(body) {
		t.Fatalf("vault = %s, %v", got, ok)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %04o", fi.Mode().Perm())
		}
	}
	for name, ok := range map[string]bool{
		"revision": second(LoadVault(path, "https://v", "e@x", 43)),
		"server":   second(LoadVault(path, "https://other", "e@x", 42)),
		"email":    second(LoadVault(path, "https://v", "other@x", 42)),
	} {
		if ok {
			t.Errorf("vault accepted for another %s", name)
		}
	}
	if err := os.WriteFile(path, []byte(`{"server":"https://v"`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, ok := LoadVault(path, "https://v", "e@x", 42); ok {
		t.Fatal("truncated vault accepted")
	}
}

// A reader that downloaded the vault before a local write may store its copy
// after it. That copy must not pass for a recent one.
func TestWriteMarkOutlivesLateSave(t *testing.T) {
	path := VaultPath(filepath.Join(t.TempDir(), "session.json"))
	recent := func() bool { return second(LoadRecentVault(path, "https://v", "e@x", time.Minute)) }
	save := func(checked time.Time) {
		t.Helper()
		if err := SaveVault(path, "https://v", "e@x", 42, json.RawMessage(`{}`), checked); err != nil {
			t.Fatal(err)
		}
	}
	before := time.Now().Add(-time.Second)
	save(before)
	if !recent() {
		t.Fatal("recent vault refused")
	}
	if err := MarkVaultWritten(path); err != nil {
		t.Fatal(err)
	}
	save(before)
	if recent() {
		t.Fatal("copy from before the write accepted")
	}
	time.Sleep(20 * time.Millisecond)
	save(time.Now())
	if !recent() {
		t.Fatal("copy from after the write refused")
	}
	if err := ClearVault(path); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(filepath.Dir(path)); len(left) != 0 {
		t.Fatalf("files left after clear: %v", left)
	}
}

func second(_ json.RawMessage, ok bool) bool { return ok }

func TestConcurrentSaves(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		// Different lengths, so a shared temporary file would end up mangled.
		token := strings.Repeat("t", 1+i*4096)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if err := SaveCache(path, "https://v", "e@x", token, time.Hour, nil); err != nil {
					t.Error(err)
					return
				}
				if _, ok := LoadCache(path, "https://v", "e@x"); !ok {
					t.Error("read a damaged cache")
					return
				}
			}
		}()
	}
	wg.Wait()
	left, err := os.ReadDir(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}

func TestRedactor(t *testing.T) {
	r := &Redactor{}
	r.Add("s3cret-value")
	r.Add("ab")
	out := r.Clean("token=s3cret-value and ab")
	if strings.Contains(out, "s3cret-value") {
		t.Fatalf("secret survived: %q", out)
	}
	if !strings.Contains(out, "ab") {
		t.Fatalf("short value should not be redacted: %q", out)
	}
}
