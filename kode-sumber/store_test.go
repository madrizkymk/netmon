package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDurasi(t *testing.T) {
	if d := parseDur("1d2h3m4s"); d != 26*time.Hour+3*time.Minute+4*time.Second {
		t.Fatal(d)
	}
}

func TestPemakaian(t *testing.T) {
	dir := t.TempDir()
	s, _ := openStore(dir)
	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.Local)
	r := func(id, out, in string) []rec {
		return []rec{{".id": id, "user": "budi", "mac-address": "AA", "bytes-out": out, "bytes-in": in, "uptime": "5m"}}
	}
	s.Catat(now, r("*1", "1000", "100"), nil)
	s.Catat(now, r("*1", "1500", "150"), nil) // +500 +50
	s, _ = openStore(dir)                     // program dimulai ulang: jangan dihitung dobel
	s.Catat(now, r("*1", "1500", "150"), nil)
	s.Catat(now, r("*1", "200", "20"), nil) // sesi baru dengan id sama
	s.Catat(now, r("*2", "300", "30"), nil) // sesi baru
	u := s.Hari("2026-12-30")["budi"]
	if u.Down != 2000 || u.Up != 200 {
		t.Fatalf("%+v", u)
	}
	s.Catat(now.AddDate(0, 0, 1), r("*2", "400", "30"), nil)
	if u := s.Hari("2026-12-31")["budi"]; u.Down != 100 {
		t.Fatalf("lewat tengah malam: %+v", u)
	}
}

func TestSitus(t *testing.T) {
	for in, want := range map[string]string{"r3---sn.googlevideo.com": "youtube.com", "www.detik.com": "detik.com", "a.b.tokopedia.co.id": "tokopedia.co.id", "x.my.id": "x.my.id", "1.0.10.10.in-addr.arpa": "", "wifi.ftu.lan": "", "localhost": ""} {
		if g := namaSitus(in); g != want {
			t.Errorf("%s: %q", in, g)
		}
	}
	for _, l := range []string{"<30>dns query from 10.20.20.5: #123 www.youtube.com. A", "dns,packet query from 10.20.20.5: #9 www.youtube.com. HTTPS"} {
		if ip, h := bacaDNS(l); ip != "10.20.20.5" || h != "www.youtube.com" {
			t.Errorf("%q %q", ip, h)
		}
	}
}

func TestExcel(t *testing.T) {
	r, err := bacaXLSX(tulisXLSX("A & B", [][]any{{"Username", "Password"}, {"budi", "a<b&c1"}, {"x", 1.5}}))
	if err != nil || r[1][1] != "a<b&c1" || r[2][1] != "1.5" {
		t.Fatal(r, err)
	}
	if _, err := bacaXLSX([]byte("bukan")); err == nil {
		t.Fatal("harus gagal")
	}
}

func TestPindahDariVersi1(t *testing.T) {
	d := t.TempDir()
	c := `{"router_url":"http://10.10.10.1","router_user":"x","router_pass":"y","web_user":"it","salt":"s","hash":"` + hashPw("rahasia12", "s") + `","allow":["10.10.10.0/24"]}`
	if err := os.WriteFile(filepath.Join(d, "config.json"), []byte(c), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := openApp(d)
	if err != nil || len(a.cfg.Accounts) != 1 || a.cfg.Accounts[0].Role != "admin" || a.cfg.Accounts[0].Hash != hashPw("rahasia12", "s") || a.set != defaultSet || len(a.devices) != 0 {
		t.Fatal(err, a)
	}
}
