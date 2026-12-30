package main

import (
	"encoding/base64"
	"testing"
)

func TestDariEnv(t *testing.T) {
	d := t.TempDir()
	buka := func() *App {
		a, err := openApp(d)
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := buka()
	if a.dariEnv() != nil || a.cfg != nil {
		t.Fatal("tanpa environment tidak boleh menyetel apa pun")
	}
	t.Setenv("ROUTER_PASS", "satu")
	t.Setenv("WEB_PASS", "pendek")
	if a.dariEnv() == nil || a.cfg != nil {
		t.Fatal("password admin pendek harus ditolak")
	}
	t.Setenv("WEB_PASS", "webtes12345")
	t.Setenv("WEB_ALLOW", "10.10.10.0/24, 100.64.0.0/10")
	if err := a.dariEnv(); err != nil {
		t.Fatal(err)
	}
	if a.cfg.RouterURL != "http://10.10.10.1" || a.cfg.RouterUser != "web-hotspot" || len(a.cfg.Allow) != 2 {
		t.Fatalf("%+v", a.cfg)
	}
	hash := a.cfg.Accounts[0].Hash
	// Program mulai ulang: password router ikut environment, akun admin tidak berubah.
	t.Setenv("ROUTER_PASS", "dua")
	t.Setenv("WEB_PASS", "lain12345")
	a = buka()
	if err := a.dariEnv(); err != nil {
		t.Fatal(err)
	}
	if a.router.Pass != "dua" || len(a.cfg.Accounts) != 1 || a.cfg.Accounts[0].Hash != hash {
		t.Fatalf("%+v", a.cfg)
	}
	t.Setenv("WEB_ALLOW", "salah")
	if a.dariEnv() == nil {
		t.Fatal("WEB_ALLOW salah harus ditolak")
	}
}

func TestPerangkatDariEnv(t *testing.T) {
	d := t.TempDir()
	t.Setenv("ROUTER_PASS", "satu")
	t.Setenv("WEB_PASS", "webtes12345")
	jalan := func(isi string) (*App, error) {
		t.Setenv("PERANGKAT", isi)
		a, err := openApp(d)
		if err != nil {
			t.Fatal(err)
		}
		return a, a.dariEnv()
	}
	if _, err := jalan("bukan base64!"); err == nil {
		t.Fatal("isi rusak harus ditolak")
	}
	b := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	if a, err := jalan(b(`[{"id":"a","name":"AP 1","ip":"10.10.10.2"}]`)); err != nil || len(a.devices) != 1 {
		t.Fatal(err)
	}
	// Daftar yang sudah tersimpan tidak ditimpa environment.
	if a, err := jalan(b(`[]`)); err != nil || len(a.devices) != 1 {
		t.Fatal(err)
	}
}
