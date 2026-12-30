package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

// dariEnv menyetel program dari environment variable (dipakai di Docker/Portainer).
// Akun router dan jaringan yang diizinkan selalu mengikuti environment.
// Akun admin hanya dibuat sekali, saat config.json belum ada.
func (a *App) dariEnv() error {
	pass := os.Getenv("ROUTER_PASS")
	if pass == "" {
		return nil
	}
	isi := func(k, bawaan string) string {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
		return bawaan
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	c := Config{Allow: defaultAllow, Settings: defaultSet}
	if a.cfg != nil {
		c = *a.cfg
	} else {
		acc, err := akunBaru(isi("WEB_USER", "it"), "", "admin", os.Getenv("WEB_PASS"))
		if err != nil {
			return fmt.Errorf("WEB_USER atau WEB_PASS: %w", err)
		}
		c.Accounts = []Account{acc}
	}
	c.RouterURL = isi("ROUTER_URL", "10.10.10.1")
	if !strings.HasPrefix(c.RouterURL, "http") {
		c.RouterURL = "http://" + c.RouterURL
	}
	c.RouterUser, c.RouterPass = isi("ROUTER_USER", "web-hotspot"), pass
	if v := isi("WEB_ALLOW", ""); v != "" {
		c.Allow = nil
		for _, s := range strings.Split(v, ",") {
			s = strings.TrimSpace(s)
			if _, _, err := net.ParseCIDR(s); err != nil {
				return fmt.Errorf("WEB_ALLOW: %q bukan jaringan yang valid, contoh 10.10.10.0/24", s)
			}
			c.Allow = append(c.Allow, s)
		}
	}
	if err := a.simpanConfig(&c); err != nil {
		return err
	}
	a.router = newRouter(c.RouterURL, c.RouterUser, c.RouterPass)
	// Daftar perangkat awal tidak disimpan di kode supaya repo aman dibuka umum.
	// Hanya dipakai selama daftar di folder data belum ada.
	if v := isi("PERANGKAT", ""); v != "" {
		if _, err := os.Stat(filepath.Join(a.dir, "perangkat.json")); os.IsNotExist(err) {
			b, err := base64.StdEncoding.DecodeString(v)
			var d []Device
			if err == nil {
				err = json.Unmarshal(b, &d)
			}
			if err != nil {
				return fmt.Errorf("PERANGKAT tidak terbaca, salin ulang seluruh isinya: %w", err)
			}
			return a.simpanPerangkat(d)
		}
	}
	return nil
}
