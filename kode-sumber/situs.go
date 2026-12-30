package main

import (
	"bufio"
	"encoding/json"
	"log"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Situs dicatat dari log DNS router (syslog). Yang disimpan hanya nama situs,
// dan hanya milik perangkat yang sudah login, karena merekalah yang sudah
// membaca pemberitahuan di halaman login.
type Visit struct {
	T      time.Time `json:"t"`
	User   string    `json:"u"`
	Device string    `json:"d"`
	Site   string    `json:"s"`
}

type SiteLog struct {
	mu    sync.Mutex
	dir   string
	day   string
	today []Visit
	f     *os.File
	last  map[string]time.Time
	heard time.Time
}

var dnsRe = regexp.MustCompile(`query from (\d+\.\d+\.\d+\.\d+):?\s+(?:#\d+\s+)?([A-Za-z0-9._-]+?)\.?\s+(?:A|AAAA|HTTPS|TYPE65)\b`)

func bacaDNS(line string) (ip, host string) {
	if m := dnsRe.FindStringSubmatch(line); m != nil {
		return m[1], strings.ToLower(m[2])
	}
	return "", ""
}

var alias = map[string]string{"googlevideo.com": "youtube.com", "ytimg.com": "youtube.com", "youtu.be": "youtube.com", "fbcdn.net": "facebook.com", "cdninstagram.com": "instagram.com", "whatsapp.net": "whatsapp.com", "tiktokcdn.com": "tiktok.com", "tiktokv.com": "tiktok.com", "nflxvideo.net": "netflix.com", "githubusercontent.com": "github.com", "githubassets.com": "github.com", "scdn.co": "spotify.com", "twimg.com": "x.com", "twitter.com": "x.com", "t.me": "telegram.org", "office365.com": "office.com"}

var kategori = map[string]string{}

func init() {
	for k, v := range map[string]string{
		"Video & Musik":   "youtube.com netflix.com vidio.com spotify.com twitch.tv viu.com iq.com disneyplus.com joox.com",
		"Media Sosial":    "facebook.com instagram.com tiktok.com x.com threads.net reddit.com pinterest.com snapchat.com linkedin.com",
		"Komunikasi":      "whatsapp.com telegram.org zoom.us slack.com discord.com line.me teams.microsoft.com",
		"Pencarian":       "google.com google.co.id bing.com duckduckgo.com yahoo.com wikipedia.org",
		"Pekerjaan":       "office.com sharepoint.com live.com outlook.com autodesk.com dropbox.com canva.com notion.so trello.com ilovepdf.com",
		"Pengembangan":    "github.com gitlab.com stackoverflow.com npmjs.com docker.com python.org",
		"AI":              "openai.com chatgpt.com claude.ai anthropic.com perplexity.ai",
		"Belanja":         "shopee.co.id tokopedia.com lazada.co.id bukalapak.com blibli.com amazon.com",
		"Berita":          "detik.com kompas.com tribunnews.com cnnindonesia.com liputan6.com kumparan.com",
		"Game":            "steampowered.com roblox.com garena.com mihoyo.com hoyoverse.com epicgames.com mobilelegends.com",
		"Keuangan":        "klikbca.com bca.co.id bankmandiri.co.id bri.co.id bni.co.id dana.id gopay.co.id ovo.id pajak.go.id",
		"Internal Kantor": "ftu.co.id mrsr.my.id",
		"Sistem & Iklan":  "gstatic.com googleapis.com googleusercontent.com googlesyndication.com googleadservices.com google-analytics.com googletagmanager.com doubleclick.net app-measurement.com crashlytics.com msftconnecttest.com msftncsi.com windowsupdate.com microsoft.com windows.com windows.net msedge.net azureedge.net trafficmanager.net akamaized.net akamai.net akamaiedge.net cloudfront.net amazonaws.com apple.com icloud.com mzstatic.com aaplimg.com cdn-apple.com xiaomi.com miui.com samsung.com samsungcloud.com oppomobile.com heytapmobile.com vivo.com vivoglobal.com ntp.org cloudflare.com cloudflare-dns.com digicert.com letsencrypt.org sentry.io appsflyer.com adjust.com unity3d.com facebook.net gvt1.com gvt2.com 1e100.net",
	} {
		for _, d := range strings.Fields(v) {
			kategori[d] = k
		}
	}
}

func kategoriDari(site string) string {
	if k := kategori[site]; k != "" {
		return k
	}
	return "Lainnya"
}

// namaSitus meringkas www.a.contoh.co.id menjadi contoh.co.id.
func namaSitus(host string) string {
	p := strings.Split(strings.Trim(host, "."), ".")
	if len(p) < 2 || net.ParseIP(host) != nil {
		return ""
	}
	switch p[len(p)-1] {
	case "arpa", "lan", "local", "internal", "home":
		return ""
	}
	n := 2
	if len(p) > 2 && len(p[len(p)-1]) == 2 {
		switch p[len(p)-2] {
		case "co", "ac", "or", "go", "sch", "web", "my", "net", "com", "gov", "org", "edu", "biz", "desa", "mil", "ne":
			n = 3
		}
	}
	s := strings.Join(p[len(p)-n:], ".")
	if a := alias[s]; a != "" {
		return a
	}
	return s
}

func openSites(dir string) *SiteLog {
	d := filepath.Join(dir, "situs")
	os.MkdirAll(d, 0o700)
	return &SiteLog{dir: d, last: map[string]time.Time{}}
}

func (l *SiteLog) file(day string) string { return filepath.Join(l.dir, day+".jsonl") }

func (l *SiteLog) muat(day string) []Visit {
	f, err := os.Open(l.file(day))
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []Visit
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var v Visit
		if json.Unmarshal(sc.Bytes(), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

func (l *SiteLog) ganti(day string) {
	if l.day == day {
		return
	}
	if l.f != nil {
		l.f.Close()
	}
	l.day, l.today, l.last = day, l.muat(day), map[string]time.Time{}
	var err error
	if l.f, err = os.OpenFile(l.file(day), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err != nil {
		log.Print("catatan situs tidak bisa dibuka: ", err)
	}
}

// Catat menghitung satu akses per situs per perangkat tiap menit.
func (l *SiteLog) Catat(now time.Time, user, dev, host string) {
	site := namaSitus(host)
	if site == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.ganti(now.Format("2006-01-02"))
	k := user + "|" + dev + "|" + site
	if now.Sub(l.last[k]) < time.Minute {
		return
	}
	l.last[k] = now
	v := Visit{now, user, dev, site}
	l.today = append(l.today, v)
	if l.f != nil {
		b, _ := json.Marshal(v)
		l.f.Write(append(b, '\n'))
	}
}

func (l *SiteLog) Hari(day string) []Visit {
	l.mu.Lock()
	defer l.mu.Unlock()
	if day == time.Now().Format("2006-01-02") {
		l.ganti(day)
		return l.today[:len(l.today):len(l.today)]
	}
	return l.muat(day)
}

func (l *SiteLog) Buang(sebelum string) {
	es, _ := os.ReadDir(l.dir)
	for _, e := range es {
		if d := strings.TrimSuffix(e.Name(), ".jsonl"); d != e.Name() && d < sebelum {
			os.Remove(filepath.Join(l.dir, e.Name()))
		}
	}
}

type siteCount struct {
	Site string    `json:"site"`
	Cat  string    `json:"cat"`
	N    int       `json:"n"`
	Last time.Time `json:"last"`
}

func terpopuler(v []Visit, max int) []siteCount {
	m := map[string]*siteCount{}
	for _, x := range v {
		c := m[x.Site]
		if c == nil {
			c = &siteCount{Site: x.Site, Cat: kategoriDari(x.Site)}
			m[x.Site] = c
		}
		c.N++
		c.Last = x.T
	}
	out := []siteCount{}
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Site < out[j].Site
	})
	if len(out) > max {
		out = out[:max]
	}
	return out
}

func (a *App) dengarSyslog(addr string) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		log.Print("syslog tidak bisa dibuka, situs tidak tercatat: ", err)
		return
	}
	buf := make([]byte, 4096)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			continue
		}
		ip, host := bacaDNS(string(buf[:n]))
		if ip == "" {
			continue
		}
		src := from.(*net.UDPAddr).IP
		a.mu.Lock()
		on := a.set.Sites && a.router != nil && strings.Contains(a.router.URL, "//"+src.String())
		s, ok := a.byIP[ip]
		a.mu.Unlock()
		if !on {
			continue
		}
		a.sites.mu.Lock()
		a.sites.heard = time.Now()
		a.sites.mu.Unlock()
		if ok {
			a.sites.Catat(time.Now(), s.User, s.Name, host)
		}
	}
}
