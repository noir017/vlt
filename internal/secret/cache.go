package secret

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// CachePath is where the short-lived access token lives.
func CachePath() string {
	if p := os.Getenv("VLT_CACHE"); p != "" {
		return p
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "vlt", "session.json")
}

// Cache is a bearer token plus the KDF parameters needed to unlock the account
// key, for one server/account pair.
type Cache struct {
	Server    string    `json:"server"`
	Email     string    `json:"email"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
	KDF       *KDF      `json:"kdf,omitempty"`
}

// KDF is the key-derivation configuration returned by prelogin. It is public
// account metadata; caching it lets a live token skip the prelogin call, which
// shares the login rate limit.
type KDF struct {
	Type        int `json:"type"`
	Iterations  int `json:"iterations"`
	Memory      int `json:"memory,omitempty"`
	Parallelism int `json:"parallelism,omitempty"`
}

// LoadCache returns the cached session when it is present, for this account
// and not expired.
func LoadCache(path, server, email string) (*Cache, bool) {
	if path == "" {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var c Cache
	if json.Unmarshal(data, &c) != nil {
		return nil, false
	}
	if c.Server != server || c.Email != email || c.Token == "" || time.Now().After(c.ExpiresAt) {
		return nil, false
	}
	return &c, true
}

// SaveCache writes the token and KDF parameters with 0600 permissions.
func SaveCache(path, server, email, token string, ttl time.Duration, kdf *KDF) error {
	if path == "" {
		return nil
	}
	// Keep a very short window: the token is a bearer credential.
	if ttl > 15*time.Minute {
		ttl = 15 * time.Minute
	}
	c := Cache{Server: server, Email: email, Token: token, ExpiresAt: time.Now().Add(ttl), KDF: kdf}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeAtomic(path, data)
}

// ClearCache removes one cache file; a missing file is not an error.
func ClearCache(path string) error {
	if path == "" {
		return nil
	}
	err := os.Remove(path)
	if os.IsNotExist(err) {
		return nil
	}
	return err
}

// VaultPath is where the last sync response is kept, next to the token cache.
func VaultPath(cachePath string) string {
	if cachePath == "" {
		return ""
	}
	return strings.TrimSuffix(cachePath, ".json") + ".vault.json"
}

// vaultCache is a sync response exactly as the server sent it, so every secret
// in it is still encrypted with the account key.
type vaultCache struct {
	Server   string          `json:"server"`
	Email    string          `json:"email"`
	Revision int64           `json:"revision"`
	Sync     json.RawMessage `json:"sync"`
}

// LoadVault returns the stored sync response if it is for this account and
// exactly this revision.
func LoadVault(path, server, email string, revision int64) (json.RawMessage, bool) {
	if path == "" {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var c vaultCache
	if json.Unmarshal(data, &c) != nil {
		return nil, false
	}
	if c.Server != server || c.Email != email || c.Revision != revision || len(c.Sync) == 0 {
		return nil, false
	}
	return c.Sync, true
}

// SaveVault stores a sync response with 0600 permissions.
func SaveVault(path, server, email string, revision int64, sync json.RawMessage) error {
	if path == "" {
		return nil
	}
	data, err := json.Marshal(vaultCache{Server: server, Email: email, Revision: revision, Sync: sync})
	if err != nil {
		return err
	}
	return writeAtomic(path, data)
}

// writeAtomic replaces path in one step. The temporary name is unique, so
// concurrent runs never see or publish each other's half-written file.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp") // created 0600
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
