package secret

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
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
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ClearCache removes the token file.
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
