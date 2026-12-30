// FTU Network Monitor: pemantauan jaringan dan pengelola WiFi hotspot MikroTik.
package main

import (
	"bufio"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web.html
var page []byte

//go:embed logo.png
var logoPNG []byte

//go:embed icon.png
var iconPNG []byte

//go:embed perangkat.json
var perangkatAwal []byte

const versi = "2.0"

type Account struct {
	User string `json:"user"`
	Name string `json:"name"`
	Role string `json:"role"` // admin atau lihat
	Salt string `json:"salt"`
	Hash string `json:"hash"`
}

type Settings struct {
	SiteDays  int  `json:"siteDays"`
	AlertDays int  `json:"alertDays"`
	SesMin    int  `json:"sesMin"`
	Sites     bool `json:"sites"`
}

type Config struct {
	RouterURL  string    `json:"router_url"`
	RouterUser string    `json:"router_user"`
	RouterPass string    `json:"router_pass"`
	Allow      []string  `json:"allow"`
	Accounts   []Account `json:"accounts"`
	Settings   Settings  `json:"settings"`
	// versi 1
	WebUser string `json:"web_user,omitempty"`
	Salt    string `json:"salt,omitempty"`
	Hash    string `json:"hash,omitempty"`
}

type snapshot struct {
	at                              time.Time
	active, users, profiles, leases []rec
}

type fail struct {
	n     int
	until time.Time
}

type login struct {
	user  string
	until time.Time
}

type App struct {
	dir    string
	pollMu sync.Mutex
	store  *Store
	sites  *SiteLog
	logMu  sync.Mutex

	mu        sync.Mutex // menjaga semua di bawah ini
	cfg       *Config
	set       Settings
	router    *Router
	snap      snapshot
	slowAt    time.Time
	viewed    time.Time
	lastErr   string
	downSince time.Time
	cpuSince  time.Time
	info      RouterInfo
	ports     []Port
	portPrev  map[string]byteCount
	linkDown  map[string]time.Time
	wan       rate
	rates     map[string]rate
	sesPrev   map[string]byteCount
	byIP      map[string]Session
	devices   []Device
	dev       map[string]*DevState
	inetUp    bool
	inetKnown bool
	inetMs    int
	inetFail  int
	mem       Mem
	dirty     bool
	tokens    map[string]login
	fails     map[string]*fail
}

var defaultAllow = []string{"10.10.10.0/24"}
var defaultSet = Settings{SiteDays: 30, AlertDays: 90, SesMin: 720}

func hashPw(pw, salt string) string {
	k, err := pbkdf2.Key(sha256.New, pw, []byte(salt), 300000, 32)
	if err != nil {
		panic(err)
	}
	return hex.EncodeToString(k)
}

func acak() string {
	b := make([]byte, 24)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// sandiAcak memakai huruf dan angka yang tidak mirip satu sama lain.
func sandiAcak() string {
	const h = "abcdefghjkmnpqrstuvwxyz23456789"
	b := make([]byte, 8)
	for i := range b {
		for {
			var x [1]byte
			rand.Read(x[:])
			if int(x[0]) < 256/len(h)*len(h) {
				b[i] = h[int(x[0])%len(h)]
				break
			}
		}
	}
	return string(b)
}

func namaPerangkat(leases []rec) map[string]string {
	m := map[string]string{}
	for _, l := range leases {
		if l["host-name"] != "" {
			m[l["mac-address"]] = l["host-name"]
		}
	}
	return m
}

func openApp(dir string) (*App, error) {
	st, err := openStore(dir)
	if err != nil {
		return nil, fmt.Errorf("pemakaian.json tidak terbaca: %w", err)
	}
	a := &App{dir: dir, store: st, sites: openSites(dir), set: defaultSet, tokens: map[string]login{}, fails: map[string]*fail{},
		linkDown: map[string]time.Time{}, dev: map[string]*DevState{}, byIP: map[string]Session{}}
	baca := func(n string, v any) error {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if os.IsNotExist(err) {
			return nil
		}
		if err == nil {
			err = json.Unmarshal(b, v)
		}
		if err != nil {
			return fmt.Errorf("%s rusak: %w", n, err)
		}
		return nil
	}
	if err := baca("monitor.json", &a.mem); err != nil {
		return nil, err
	}
	if a.mem.Best == nil {
		a.mem.Best = map[string]int{}
	}
	if a.mem.WasUp == nil {
		a.mem.WasUp = map[string]bool{}
	}
	if a.mem.Muted == nil {
		a.mem.Muted = map[string]bool{}
	}
	if err := baca("perangkat.json", &a.devices); err != nil {
		return nil, err
	}
	if a.devices == nil {
		if err := json.Unmarshal(perangkatAwal, &a.devices); err != nil {
			return nil, err
		}
	}
	var c Config
	if err := baca("config.json", &c); err != nil {
		return nil, err
	}
	if c.RouterURL != "" {
		if len(c.Accounts) == 0 && c.WebUser != "" {
			c.Accounts = []Account{{User: c.WebUser, Name: c.WebUser, Role: "admin", Salt: c.Salt, Hash: c.Hash}}
			c.WebUser, c.Salt, c.Hash = "", "", ""
		}
		if c.Settings.SiteDays == 0 {
			c.Settings = defaultSet
		}
		a.cfg, a.set, a.router = &c, c.Settings, newRouter(c.RouterURL, c.RouterUser, c.RouterPass)
	}
	return a, nil
}

// simpanConfig dipanggil dengan a.mu terkunci.
func (a *App) simpanConfig(c *Config) error {
	b, _ := json.MarshalIndent(c, "", "  ")
	if err := tulis(filepath.Join(a.dir, "config.json"), b); err != nil {
		log.Print(err)
		return errors.New("Pengaturan tidak bisa disimpan di server")
	}
	a.cfg, a.set = c, c.Settings
	return nil
}

func (a *App) simpanPerangkat(d []Device) error {
	b, _ := json.MarshalIndent(d, "", " ")
	if err := tulis(filepath.Join(a.dir, "perangkat.json"), b); err != nil {
		log.Print(err)
		return errors.New("Daftar perangkat tidak bisa disimpan di server")
	}
	a.devices = d
	return nil
}

type Audit struct {
	T    time.Time `json:"t"`
	User string    `json:"user"`
	What string    `json:"what"`
	IP   string    `json:"ip"`
}

func (a *App) audit(user, ip, f string, v ...any) {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	h, err := os.OpenFile(filepath.Join(a.dir, "aktivitas.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		log.Print(err)
		return
	}
	defer h.Close()
	b, _ := json.Marshal(Audit{time.Now(), user, fmt.Sprintf(f, v...), ip})
	h.Write(append(b, '\n'))
}

func (a *App) bacaAudit(max int) []Audit {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	out := []Audit{}
	f, err := os.Open(filepath.Join(a.dir, "aktivitas.jsonl"))
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var x Audit
		if json.Unmarshal(sc.Bytes(), &x) == nil {
			out = append(out, x)
		}
	}
	if len(out) > max {
		out = out[len(out)-max:]
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// ---- bantuan HTTP ----

func kirim(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func salah(w http.ResponseWriter, code int, msg string) {
	if msg != "" {
		msg = strings.ToUpper(msg[:1]) + msg[1:]
	}
	kirim(w, code, map[string]string{"error": msg})
}

func ipOf(r *http.Request) net.IP {
	h, _, _ := net.SplitHostPort(r.RemoteAddr)
	return net.ParseIP(h)
}

func (a *App) boleh(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	allow := defaultAllow
	a.mu.Lock()
	if a.cfg != nil && len(a.cfg.Allow) > 0 {
		allow = a.cfg.Allow
	}
	a.mu.Unlock()
	for _, s := range allow {
		if _, n, err := net.ParseCIDR(s); err == nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

func (a *App) masuk(r *http.Request) *Account {
	c, err := r.Cookie("wififtu")
	if err != nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	t, ok := a.tokens[c.Value]
	if !ok || time.Now().After(t.until) || a.cfg == nil {
		return nil
	}
	for _, x := range a.cfg.Accounts {
		if x.User == t.user {
			return &x
		}
	}
	return nil
}

func (a *App) beriToken(w http.ResponseWriter, user string) {
	t := acak()
	a.mu.Lock()
	for k, v := range a.tokens {
		if time.Now().After(v.until) {
			delete(a.tokens, k)
		}
	}
	m := a.set.SesMin
	a.tokens[t] = login{user, time.Now().Add(time.Duration(m) * time.Minute)}
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "wififtu", Value: t, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: m * 60})
}

func (a *App) cabutToken(user string) {
	for k, v := range a.tokens {
		if v.user == user {
			delete(a.tokens, k)
		}
	}
}

func baca(r *http.Request, v any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(v)
}

func lokal(r *http.Request) bool {
	h, _, err := net.SplitHostPort(r.Host)
	if err != nil {
		h = r.Host
	}
	ip := ipOf(r)
	return ip != nil && ip.IsLoopback() && (h == "localhost" || h == "127.0.0.1")
}

var (
	namaRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,31}$`)
	idRe   = regexp.MustCompile(`^\*[0-9A-F]+$`)
	macRe  = regexp.MustCompile(`^([0-9A-F]{2}:){5}[0-9A-F]{2}$`)
	pwRe   = regexp.MustCompile(`^[!-~]{6,64}$`)
)

const (
	pwMsg   = "Password 6 sampai 64 karakter, tanpa spasi"
	namaMsg = "Nama 2 sampai 32 karakter: huruf kecil, angka, titik, - atau _"
)

func akunBaru(user, name, role, pw string) (Account, error) {
	if !namaRe.MatchString(user) {
		return Account{}, errors.New(namaMsg)
	}
	if len(pw) < 8 {
		return Account{}, errors.New("Password web minimal 8 karakter")
	}
	if role != "admin" && role != "lihat" {
		return Account{}, errors.New("Pilih hak akses")
	}
	if name = strings.TrimSpace(name); name == "" {
		name = user
	}
	x := Account{User: user, Name: name, Role: role, Salt: acak()}
	x.Hash = hashPw(pw, x.Salt)
	return x, nil
}

func (a *App) setup(w http.ResponseWriter, r *http.Request) {
	if !lokal(r) {
		salah(w, 403, "Penyetelan awal hanya bisa dari server ini, lewat http://localhost:8090")
		return
	}
	var q struct{ Router, RouterUser, RouterPass, WebUser, WebPass string }
	if baca(r, &q) != nil || q.RouterUser == "" {
		salah(w, 400, "Isi semua kolom")
		return
	}
	acc, err := akunBaru(q.WebUser, "", "admin", q.WebPass)
	if err != nil {
		salah(w, 400, err.Error())
		return
	}
	u := strings.TrimSpace(q.Router)
	if !strings.HasPrefix(u, "http") {
		u = "http://" + u
	}
	rt := newRouter(u, q.RouterUser, q.RouterPass)
	if _, err := rt.list("/ip/hotspot/user/profile"); err != nil {
		salah(w, 400, "Gagal masuk ke router: "+err.Error())
		return
	}
	a.mu.Lock()
	if a.cfg != nil {
		err = errors.New("Sudah disetel")
	} else if err = a.simpanConfig(&Config{RouterURL: u, RouterUser: q.RouterUser, RouterPass: q.RouterPass, Allow: defaultAllow, Accounts: []Account{acc}, Settings: defaultSet}); err == nil {
		a.router = rt
	}
	a.mu.Unlock()
	if err != nil {
		salah(w, 400, err.Error())
		return
	}
	a.audit(acc.User, ipOf(r).String(), "Menyetel FTU Network Monitor")
	a.beriToken(w, acc.User)
	kirim(w, 200, map[string]bool{"ok": true})
}

func (a *App) login(w http.ResponseWriter, r *http.Request) {
	ip := ipOf(r).String()
	a.mu.Lock()
	c := a.cfg
	f := a.fails[ip]
	if f == nil {
		f = &fail{}
		a.fails[ip] = f
	}
	locked := time.Now().Before(f.until)
	a.mu.Unlock()
	if c == nil {
		salah(w, 400, "Belum disetel")
		return
	}
	if locked {
		salah(w, 429, "Terlalu banyak percobaan. Coba lagi 1 menit lagi.")
		return
	}
	var q struct{ User, Pass string }
	if baca(r, &q) != nil {
		salah(w, 400, "Permintaan tidak valid")
		return
	}
	acc := Account{Salt: "x"}
	for _, x := range c.Accounts {
		if x.User == q.User {
			acc = x
		}
	}
	ok := subtle.ConstantTimeCompare([]byte(hashPw(q.Pass, acc.Salt)), []byte(acc.Hash)) == 1
	a.mu.Lock()
	if ok {
		delete(a.fails, ip)
	} else if f.n++; f.n >= 5 {
		f.n, f.until = 0, time.Now().Add(time.Minute)
	}
	a.mu.Unlock()
	if !ok {
		salah(w, 401, "Username atau password salah")
		return
	}
	a.audit(acc.User, ip, "Login ke web monitor")
	a.beriToken(w, acc.User)
	kirim(w, 200, map[string]bool{"ok": true})
}

// ---- data untuk halaman ----

type M = map[string]any

func hariIni() string { return time.Now().Format("2006-01-02") }

func (a *App) data(w http.ResponseWriter, me *Account) {
	a.mu.Lock()
	a.viewed = time.Now()
	a.mu.Unlock()
	a.poll(a.tiap(8*time.Second), false)
	today := a.store.Hari(hariIni())
	visits := a.sites.Hari(hariIni())
	a.sites.mu.Lock()
	heard := a.sites.heard
	a.sites.mu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	names := a.names()
	prof := map[string]string{}
	for _, u := range a.snap.users {
		p := u["profile"]
		if p == "" {
			p = "default"
		}
		prof[u["name"]] = p
	}
	type devT struct {
		Name  string    `json:"name"`
		IP    string    `json:"ip"`
		MAC   string    `json:"mac"`
		Since time.Time `json:"since"`
		Bytes int64     `json:"bytes"`
		Down  int64     `json:"down"`
		Up    int64     `json:"up"`
	}
	type onT struct {
		User    string    `json:"user"`
		Group   string    `json:"group"`
		Since   time.Time `json:"since"`
		Today   int64     `json:"today"`
		Down    int64     `json:"down"`
		Up      int64     `json:"up"`
		Devices []devT    `json:"devices"`
	}
	on := map[string]*onT{}
	for _, x := range a.snap.active {
		u := x["user"]
		if on[u] == nil {
			on[u] = &onT{User: u, Group: prof[u], Since: a.snap.at, Today: today[u].Down + today[u].Up}
		}
		o, rt := on[u], a.rates[u+"|"+x["mac-address"]]
		d := devT{names[x["mac-address"]], x["address"], x["mac-address"], a.snap.at.Add(-parseDur(x["uptime"])), num(x["bytes-out"]) + num(x["bytes-in"]), rt.D, rt.U}
		o.Devices = append(o.Devices, d)
		o.Down += rt.D
		o.Up += rt.U
		if d.Since.Before(o.Since) {
			o.Since = d.Since
		}
	}
	ol := []*onT{}
	for _, o := range on {
		sort.Slice(o.Devices, func(i, j int) bool { return o.Devices[i].Since.Before(o.Devices[j].Since) })
		ol = append(ol, o)
	}
	sort.Slice(ol, func(i, j int) bool { return ol[i].User < ol[j].User })
	ul := []M{}
	for _, x := range a.snap.users {
		if x["name"] == "default-trial" {
			continue
		}
		n := 0
		if o := on[x["name"]]; o != nil {
			n = len(o.Devices)
		}
		t := today[x["name"]]
		ul = append(ul, M{"id": x[".id"], "name": x["name"], "group": prof[x["name"]], "off": x["disabled"] == "true", "today": t.Down + t.Up, "online": n})
	}
	sort.Slice(ul, func(i, j int) bool { return ul[i]["name"].(string) < ul[j]["name"].(string) })
	pl := []M{}
	for _, x := range a.snap.profiles {
		if x["name"] != "default" {
			pl = append(pl, M{"name": x["name"], "rate": x["rate-limit"], "shared": x["shared-users"]})
		}
	}
	var down, up int64
	top := []M{}
	for n, u := range today {
		down += u.Down
		up += u.Up
		top = append(top, M{"user": n, "group": prof[n], "bytes": u.Down + u.Up})
	}
	sort.Slice(top, func(i, j int) bool { return top[i]["bytes"].(int64) > top[j]["bytes"].(int64) })
	if len(top) > 5 {
		top = top[:5]
	}
	dl := []M{}
	for _, d := range a.devices {
		s := a.dev[d.ID]
		if s == nil {
			s = &DevState{}
		}
		dl = append(dl, M{"id": d.ID, "name": d.Name, "type": d.Type, "place": d.Place, "ip": d.IP, "mac": d.MAC, "known": s.Known, "up": s.Up, "ms": s.Ms, "seen": s.Seen})
	}
	al, active := []Alert{}, []Alert{}
	for i := len(a.mem.Alerts) - 1; i >= 0; i-- {
		x := a.mem.Alerts[i]
		if x.Done == nil {
			active = append(active, x)
		} else if len(al) < 100 {
			al = append(al, x)
		}
	}
	cut := time.Now().Add(-24 * time.Hour).Unix()
	tr := []Point{}
	for _, p := range a.mem.Traffic {
		if p.T >= cut {
			tr = append(tr, Point{T: p.T, D: p.D, U: p.U})
		}
	}
	nyata := visits[:0:0]
	for _, v := range visits {
		if kategoriDari(v.Site) != "Sistem & Iklan" {
			nyata = append(nyata, v)
		}
	}
	i := a.info
	out := M{"at": a.snap.at, "ready": !a.snap.at.IsZero(), "error": a.lastErr, "router": a.cfg.RouterURL,
		"online": ol, "users": ul, "groups": pl, "down": down, "up": up, "top": top, "devices": dl,
		"alerts": active, "history": al, "traffic": tr, "sites": terpopuler(nyata, 5),
		"wan": M{"down": a.wan.D, "up": a.wan.U}, "ports": a.ports,
		"inet": M{"known": a.inetKnown, "up": a.inetUp, "ms": a.inetMs},
		"info": M{"board": i.Board, "version": i.Version, "cpu": i.CPU, "memUsed": i.MemUsed, "memTotal": i.MemTotal, "temp": i.Temp, "uptime": i.Uptime},
		"set":  a.set, "heard": heard, "me": M{"user": me.User, "name": me.Name, "role": me.Role}, "version": versi}
	if me.Role == "admin" {
		acc := []M{}
		for _, x := range a.cfg.Accounts {
			acc = append(acc, M{"user": x.User, "name": x.Name, "role": x.Role})
		}
		out["accounts"] = acc
	}
	kirim(w, 200, out)
}

func (a *App) detail(w http.ResponseWriter, r *http.Request) {
	n := r.URL.Query().Get("name")
	days := []M{}
	for i := 6; i >= 0; i-- {
		d := time.Now().AddDate(0, 0, -i).Format("2006-01-02")
		u := a.store.Hari(d)[n]
		days = append(days, M{"date": d, "down": u.Down, "up": u.Up})
	}
	var v []Visit
	for _, x := range a.sites.Hari(hariIni()) {
		if x.User == n && kategoriDari(x.Site) != "Sistem & Iklan" {
			v = append(v, x)
		}
	}
	a.mu.Lock()
	ses := []Session{}
	var aktif float64
	mulai, _ := time.ParseInLocation("2006-01-02", hariIni(), time.Local)
	for i := len(a.mem.Sessions) - 1; i >= 0; i-- {
		s := a.mem.Sessions[i]
		if s.User != n {
			continue
		}
		if len(ses) < 100 {
			ses = append(ses, s)
		}
	}
	// durasi hari ini: gabungan waktu, supaya dua perangkat tidak dihitung dobel
	type iv struct{ a, b time.Time }
	var ivs []iv
	for _, s := range ses {
		if s.Last.After(mulai) {
			st := s.In
			if st.Before(mulai) {
				st = mulai
			}
			ivs = append(ivs, iv{st, s.Last})
		}
	}
	a.mu.Unlock()
	sort.Slice(ivs, func(i, j int) bool { return ivs[i].a.Before(ivs[j].a) })
	var end time.Time
	for _, x := range ivs {
		if x.a.Before(end) {
			x.a = end
		}
		if x.b.After(x.a) {
			aktif += x.b.Sub(x.a).Seconds()
			end = x.b
		}
	}
	kirim(w, 200, M{"days": days, "sites": terpopuler(v, 50), "sessions": ses, "active": int64(aktif)})
}

func (a *App) situs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	d := q.Get("date")
	if _, err := time.Parse("2006-01-02", d); err != nil {
		salah(w, 400, "Tanggal tidak valid")
		return
	}
	all := a.sites.Hari(d)
	users, cats := map[string]bool{}, map[string]bool{}
	var f []Visit
	s := strings.ToLower(q.Get("q"))
	for _, v := range all {
		c := kategoriDari(v.Site)
		users[v.User], cats[c] = true, true
		if (c == "Sistem & Iklan" && q.Get("cat") != c) || (q.Get("cat") != "" && c != q.Get("cat")) || (q.Get("user") != "" && v.User != q.Get("user")) || !strings.Contains(v.Site, s) {
			continue
		}
		f = append(f, v)
	}
	const per = 25
	pg, _ := strconv.Atoi(q.Get("page"))
	pages := max(1, (len(f)+per-1)/per)
	pg = min(max(pg, 1), pages)
	rows := []M{}
	for i := len(f) - 1 - (pg-1)*per; i >= 0 && len(rows) < per; i-- {
		v := f[i]
		rows = append(rows, M{"t": v.T, "user": v.User, "device": v.Device, "site": v.Site, "cat": kategoriDari(v.Site)})
	}
	keys := func(m map[string]bool) []string {
		o := []string{}
		for k := range m {
			o = append(o, k)
		}
		sort.Strings(o)
		return o
	}
	kirim(w, 200, M{"rows": rows, "total": len(f), "page": pg, "pages": pages, "top": terpopuler(f, 10), "users": keys(users), "cats": keys(cats)})
}

type pakai struct {
	User  string `json:"user"`
	Group string `json:"group"`
	Down  int64  `json:"down"`
	Up    int64  `json:"up"`
}

func (a *App) rentang(r *http.Request) (days []M, users []pakai, err error) {
	from, e1 := time.Parse("2006-01-02", r.URL.Query().Get("from"))
	to, e2 := time.Parse("2006-01-02", r.URL.Query().Get("to"))
	if e1 != nil || e2 != nil || to.Before(from) || to.Sub(from) > 366*24*time.Hour {
		return nil, nil, errors.New("Rentang tanggal tidak valid")
	}
	m := map[string]*pakai{}
	for d := from; !d.After(to); d = d.AddDate(0, 0, 1) {
		k := d.Format("2006-01-02")
		var x, y int64
		for n, u := range a.store.Hari(k) {
			x += u.Down
			y += u.Up
			if m[n] == nil {
				m[n] = &pakai{User: n}
			}
			m[n].Down += u.Down
			m[n].Up += u.Up
		}
		days = append(days, M{"date": k, "down": x, "up": y})
	}
	a.mu.Lock()
	for _, u := range a.snap.users {
		if p := m[u["name"]]; p != nil {
			p.Group = u["profile"]
		}
	}
	a.mu.Unlock()
	users = []pakai{}
	for _, p := range m {
		users = append(users, *p)
	}
	sort.Slice(users, func(i, j int) bool { return users[i].Down+users[i].Up > users[j].Down+users[j].Up })
	return
}

func unduh(w http.ResponseWriter, name string, b []byte) {
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func (a *App) punyaKelompok(p string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, x := range a.snap.profiles {
		if x["name"] == p && p != "default" {
			return true
		}
	}
	return false
}

func cekUser(name, pw string) error {
	if !namaRe.MatchString(name) {
		return errors.New(namaMsg)
	}
	if !pwRe.MatchString(pw) {
		return errors.New(pwMsg)
	}
	return nil
}

func userByID(rt *Router, id string) (string, error) {
	if !idRe.MatchString(id) {
		return "", errors.New("User tidak valid")
	}
	l, err := rt.list("/ip/hotspot/user")
	if err != nil {
		return "", err
	}
	for _, x := range l {
		if x[".id"] == id {
			return x["name"], nil
		}
	}
	return "", errors.New("User sudah tidak ada, muat ulang halaman")
}

type request struct {
	ID, Name, Password, Profile, User, MAC, IP, Type, Place, Role, Old string
	Disabled                                                           *bool
	Settings                                                           *Settings
}

// impor membaca Excel: nama, password, kelompok.
func (a *App) impor(rt *Router, b []byte) (M, error) {
	rows, err := bacaXLSX(b)
	if err != nil {
		return nil, err
	}
	n, gagal := 0, []M{}
	for i, r := range rows {
		for len(r) < 3 {
			r = append(r, "")
		}
		name, pw, g := strings.ToLower(r[0]), r[1], strings.ToLower(r[2])
		if (name == "" && pw == "") || (i == 0 && (name == "username" || name == "nama")) {
			continue
		}
		if g == "" {
			g = "karyawan"
		}
		err := cekUser(name, pw)
		if err == nil && !a.punyaKelompok(g) {
			err = errors.New("Kelompok " + g + " tidak ada")
		}
		if err == nil {
			err = rt.do("PUT", "/ip/hotspot/user", rec{"name": name, "password": pw, "profile": g}, nil)
		}
		if err != nil {
			gagal = append(gagal, M{"row": i + 1, "name": name, "error": err.Error()})
			continue
		}
		n++
	}
	return M{"ok": true, "added": n, "failed": gagal}, nil
}

func (a *App) aksi(w http.ResponseWriter, r *http.Request, me *Account) {
	a.mu.Lock()
	rt := a.router
	a.mu.Unlock()
	op, ip := strings.TrimPrefix(r.URL.Path, "/api/"), ipOf(r).String()
	catat := func(f string, v ...any) { a.audit(me.User, ip, f, v...) }
	out := M{"ok": true}
	if op == "impor" {
		b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		if err == nil {
			out, err = a.impor(rt, b)
		}
		if err != nil {
			salah(w, 400, err.Error())
			return
		}
		catat("Mengimpor %v user dari Excel", out["added"])
		a.poll(0, true)
		kirim(w, 200, out)
		return
	}
	var q request
	if baca(r, &q) != nil {
		salah(w, 400, "Permintaan tidak valid")
		return
	}
	keluarkan := func(n string) error { return rt.Putuskan(func(u, _ string) bool { return u == n }) }
	segar := true // baca ulang router setelah aksi
	var err error
	switch op {
	case "tambah":
		if err = cekUser(q.Name, q.Password); err == nil && !a.punyaKelompok(q.Profile) {
			err = errors.New("Pilih kelompok")
		}
		if err == nil {
			err = rt.do("PUT", "/ip/hotspot/user", rec{"name": q.Name, "password": q.Password, "profile": q.Profile}, nil)
		}
		if err == nil {
			catat("Menambahkan user %s (%s)", q.Name, q.Profile)
		}
	case "hapus":
		var name string
		if name, err = userByID(rt, q.ID); err != nil {
			break
		}
		if err = rt.do("DELETE", "/ip/hotspot/user/"+q.ID, nil, nil); err == nil {
			catat("Menghapus user %s", name)
			err = keluarkan(name)
		}
	case "ubah":
		var name string
		if name, err = userByID(rt, q.ID); err != nil {
			break
		}
		p, apa := rec{}, []string{}
		if q.Password != "" {
			if !pwRe.MatchString(q.Password) {
				err = errors.New(pwMsg)
				break
			}
			p["password"], apa = q.Password, append(apa, "mengganti password")
		}
		if q.Profile != "" {
			if !a.punyaKelompok(q.Profile) {
				err = errors.New("Kelompok tidak ada")
				break
			}
			p["profile"], apa = q.Profile, append(apa, "memindahkan ke "+q.Profile)
		}
		if q.Disabled != nil {
			p["disabled"] = map[bool]string{true: "true", false: "false"}[*q.Disabled]
			apa = append(apa, map[bool]string{true: "menonaktifkan", false: "mengaktifkan"}[*q.Disabled])
		}
		if len(p) == 0 {
			break
		}
		if err = rt.do("PATCH", "/ip/hotspot/user/"+q.ID, p, nil); err != nil {
			break
		}
		catat("User %s: %s", name, strings.Join(apa, ", "))
		if !(q.Disabled != nil && !*q.Disabled && len(p) == 1) {
			err = keluarkan(name)
		}
	case "sandi-tamu":
		var name string
		if name, err = userByID(rt, q.ID); err != nil {
			break
		}
		pw := sandiAcak()
		if err = rt.do("PATCH", "/ip/hotspot/user/"+q.ID, rec{"password": pw}, nil); err == nil {
			catat("Mengganti password %s", name)
			out["password"], out["name"] = pw, name
			err = keluarkan(name)
		}
	case "putuskan":
		if q.User == "" || (q.MAC != "" && !macRe.MatchString(q.MAC)) {
			err = errors.New("Perangkat tidak valid")
			break
		}
		if err = rt.Putuskan(func(u, m string) bool { return u == q.User && (q.MAC == "" || m == q.MAC) }); err == nil {
			catat("Memutuskan %s %s", q.User, q.MAC)
		}
	case "bebas-tambah": // perangkat tanpa login
		q.MAC = strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(q.MAC), "-", ":"))
		if !macRe.MatchString(q.MAC) {
			err = errors.New("Alamat MAC tidak valid, contoh: AA:BB:CC:DD:EE:FF")
			break
		}
		if err = a.bebaskan(rt, []Device{{Name: q.Name, MAC: q.MAC}}); err == nil {
			catat("Membebaskan %s (%s) dari login", q.Name, q.MAC)
		}
		segar = false
	case "bebas-semua":
		a.mu.Lock()
		d := append([]Device(nil), a.devices...)
		a.mu.Unlock()
		if err = a.bebaskan(rt, d); err == nil {
			catat("Membebaskan semua perangkat kantor dari login")
		}
		segar = false
	case "bebas-hapus":
		if !idRe.MatchString(q.ID) {
			err = errors.New("Data tidak valid")
			break
		}
		if err = rt.do("DELETE", "/ip/hotspot/ip-binding/"+q.ID, nil, nil); err == nil {
			catat("Mewajibkan login lagi untuk %s", q.Name)
		}
		segar = false
	case "alat-simpan":
		q.Name, q.IP, q.MAC = strings.TrimSpace(q.Name), strings.TrimSpace(q.IP), strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(q.MAC), "-", ":"))
		if q.Name == "" || len(q.Name) > 60 || len(q.Place) > 60 || q.Type == "" || len(q.Type) > 30 {
			err = errors.New("Isi nama dan jenis perangkat")
			break
		}
		if x := net.ParseIP(q.IP); x == nil || x.To4() == nil || !x.IsPrivate() {
			err = errors.New("Alamat IP tidak valid, contoh: 10.10.10.147")
			break
		}
		if q.MAC == "" {
			if l, e := rt.list("/ip/arp"); e == nil {
				for _, x := range l {
					if x["address"] == q.IP {
						q.MAC = x["mac-address"]
					}
				}
			}
		}
		if q.MAC != "" && !macRe.MatchString(q.MAC) {
			err = errors.New("Alamat MAC tidak valid, contoh: AA:BB:CC:DD:EE:FF")
			break
		}
		a.mu.Lock()
		n, ada := append([]Device(nil), a.devices...), false
		nd := Device{q.ID, q.Name, q.Type, strings.TrimSpace(q.Place), q.IP, q.MAC}
		for i := range n {
			if n[i].ID == q.ID && q.ID != "" {
				if n[i].IP != q.IP {
					delete(a.dev, q.ID)
				}
				n[i], ada = nd, true
			} else if n[i].IP == q.IP {
				err = errors.New("IP itu sudah dipakai " + n[i].Name)
			}
		}
		if err == nil {
			if !ada {
				nd.ID = acak()[:10]
				n = append(n, nd)
			}
			err = a.simpanPerangkat(n)
		}
		a.mu.Unlock()
		if err == nil {
			catat("Menyimpan perangkat %s (%s)", q.Name, q.IP)
			a.cekPerangkat()
		}
		segar = false
	case "alat-hapus":
		a.mu.Lock()
		var n []Device
		name := ""
		for _, d := range a.devices {
			if d.ID == q.ID {
				name = d.Name
			} else {
				n = append(n, d)
			}
		}
		if n == nil {
			n = []Device{}
		}
		if err = a.simpanPerangkat(n); err == nil {
			delete(a.dev, q.ID)
			a.resolve("dev:" + q.ID)
		}
		a.mu.Unlock()
		if err == nil {
			catat("Menghapus perangkat %s dari pemantauan", name)
		}
		segar = false
	case "selesai":
		a.mu.Lock()
		now, c := time.Now(), 0
		for i := range a.mem.Alerts {
			x := &a.mem.Alerts[i]
			if x.Done != nil || (q.ID != "semua" && x.ID != q.ID) {
				continue
			}
			x.Done, x.By = &now, me.Name
			c++
			switch k, port, _ := strings.Cut(x.Key, ":"); k {
			case "speed": // terima kecepatan sekarang sebagai normal
				for _, p := range a.ports {
					if p.Name == port && p.Speed > 0 {
						a.mem.Best[port] = p.Speed
					}
				}
			case "link":
				a.mem.WasUp[port] = false
			case "reboot":
			default:
				a.mem.Muted[x.Key] = true
			}
		}
		a.dirty = true
		a.mu.Unlock()
		catat("Menandai %d peringatan selesai", c)
	case "pengaturan":
		s := q.Settings
		if s == nil || s.SiteDays < 1 || s.SiteDays > 90 || s.AlertDays < 7 || s.AlertDays > 365 || s.SesMin < 15 || s.SesMin > 1440 {
			err = errors.New("Pengaturan tidak valid")
			break
		}
		a.mu.Lock()
		c, dulu := *a.cfg, a.set.Sites
		c.Settings = *s
		err = a.simpanConfig(&c)
		a.mu.Unlock()
		if err == nil {
			catat("Mengubah pengaturan")
			if dulu != s.Sites {
				catat("%s pencatatan situs", map[bool]string{true: "Menyalakan", false: "Mematikan"}[s.Sites])
			}
		}
		segar = false
	case "akun-tambah":
		var x Account
		if x, err = akunBaru(q.User, q.Name, q.Role, q.Password); err != nil {
			break
		}
		a.mu.Lock()
		c := *a.cfg
		for _, y := range c.Accounts {
			if y.User == x.User {
				err = errors.New("Username itu sudah dipakai")
			}
		}
		if err == nil {
			c.Accounts = append(append([]Account(nil), c.Accounts...), x)
			err = a.simpanConfig(&c)
		}
		a.mu.Unlock()
		if err == nil {
			catat("Menambah akun web %s (%s)", x.User, x.Role)
		}
		segar = false
	case "akun-hapus":
		if q.User == me.User {
			err = errors.New("Akun yang sedang dipakai tidak bisa dihapus")
			break
		}
		a.mu.Lock()
		c := *a.cfg
		c.Accounts = nil
		for _, y := range a.cfg.Accounts {
			if y.User != q.User {
				c.Accounts = append(c.Accounts, y)
			}
		}
		if err = a.simpanConfig(&c); err == nil {
			a.cabutToken(q.User)
		}
		a.mu.Unlock()
		if err == nil {
			catat("Menghapus akun web %s", q.User)
		}
		segar = false
	case "sandi": // password akun sendiri
		if subtle.ConstantTimeCompare([]byte(hashPw(q.Old, me.Salt)), []byte(me.Hash)) != 1 {
			err = errors.New("Password lama salah")
			break
		}
		var x Account
		if x, err = akunBaru(me.User, me.Name, me.Role, q.Password); err != nil {
			break
		}
		a.mu.Lock()
		c := *a.cfg
		c.Accounts = append([]Account(nil), c.Accounts...)
		for i := range c.Accounts {
			if c.Accounts[i].User == me.User {
				c.Accounts[i] = x
			}
		}
		if err = a.simpanConfig(&c); err == nil {
			a.cabutToken(me.User)
		}
		a.mu.Unlock()
		if err == nil {
			catat("Mengganti password akunnya sendiri")
			a.beriToken(w, me.User)
		}
		segar = false
	default:
		salah(w, 404, "Tidak ada")
		return
	}
	if err != nil {
		salah(w, 400, err.Error())
		return
	}
	if segar {
		a.poll(0, true)
	}
	kirim(w, 200, out)
}

func (a *App) bebaskan(rt *Router, ds []Device) error {
	l, err := rt.list("/ip/hotspot/ip-binding")
	if err != nil {
		return err
	}
	ada := map[string]bool{}
	for _, x := range l {
		if x["type"] == "bypassed" {
			ada[strings.ToUpper(x["mac-address"])] = true
		}
	}
	for _, d := range ds {
		if d.MAC == "" || ada[d.MAC] {
			continue
		}
		c := d.Name
		if c == "" {
			c = d.MAC
		}
		if err := rt.do("PUT", "/ip/hotspot/ip-binding", rec{"mac-address": d.MAC, "type": "bypassed", "comment": c}, nil); err != nil {
			return fmt.Errorf("%s: %w", c, err)
		}
	}
	return nil
}

func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
	if !a.boleh(ipOf(r)) {
		http.Error(w, "Hanya bisa dibuka dari jaringan kantor.", 403)
		return
	}
	if r.Method == "GET" {
		switch r.URL.Path {
		case "/":
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Cache-Control", "no-store")
			w.Write(page)
			return
		case "/logo.png", "/icon.png":
			h.Set("Content-Type", "image/png")
			h.Set("Cache-Control", "max-age=86400")
			if r.URL.Path == "/logo.png" {
				w.Write(logoPNG)
			} else {
				w.Write(iconPNG)
			}
			return
		}
	}
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		http.NotFound(w, r)
		return
	}
	if r.Method != "GET" && (r.Method != "POST" || r.Header.Get("X-WiFi-FTU") != "1") {
		salah(w, 403, "Ditolak")
		return
	}
	a.mu.Lock()
	siap := a.cfg != nil
	a.mu.Unlock()
	me := a.masuk(r)
	switch r.Method + r.URL.Path {
	case "GET/api/status":
		kirim(w, 200, M{"setup": !siap, "local": lokal(r), "login": me != nil, "version": versi})
		return
	case "POST/api/setup":
		if siap {
			salah(w, 403, "Sudah disetel")
			return
		}
		a.setup(w, r)
		return
	case "POST/api/login":
		a.login(w, r)
		return
	}
	if me == nil {
		salah(w, 401, "Silakan login")
		return
	}
	admin := me.Role == "admin"
	if !admin && r.Method == "POST" && r.URL.Path != "/api/logout" && r.URL.Path != "/api/sandi" {
		salah(w, 403, "Akun ini hanya bisa melihat")
		return
	}
	switch r.Method + r.URL.Path {
	case "GET/api/data":
		a.data(w, me)
	case "GET/api/user":
		a.detail(w, r)
	case "GET/api/situs":
		a.situs(w, r)
	case "GET/api/pemakaian", "GET/api/pemakaian.xlsx":
		d, u, err := a.rentang(r)
		if err != nil {
			salah(w, 400, err.Error())
			return
		}
		if !strings.HasSuffix(r.URL.Path, "xlsx") {
			kirim(w, 200, M{"days": d, "users": u})
			return
		}
		rows := [][]any{{"Nama", "Kelompok", "Download (GB)", "Upload (GB)", "Total (GB)"}}
		gb := func(n int64) float64 { return float64(n/1e4) / 1e5 }
		for _, x := range u {
			rows = append(rows, []any{x.User, x.Group, gb(x.Down), gb(x.Up), gb(x.Down + x.Up)})
		}
		unduh(w, "pemakaian-"+r.URL.Query().Get("from")+"-sampai-"+r.URL.Query().Get("to")+".xlsx", tulisXLSX("Pemakaian", rows))
	case "GET/api/contoh.xlsx":
		unduh(w, "contoh-user-wifi.xlsx", tulisXLSX("User WiFi", [][]any{{"Username", "Password", "Kelompok"}, {"budi", "ganti-saya", "karyawan"}}))
	case "GET/api/log":
		if !admin {
			salah(w, 403, "Hanya untuk admin")
			return
		}
		kirim(w, 200, a.bacaAudit(300))
	case "GET/api/bebas":
		a.mu.Lock()
		rt := a.router
		a.mu.Unlock()
		l, err := rt.list("/ip/hotspot/ip-binding")
		if err != nil {
			salah(w, 400, err.Error())
			return
		}
		o := []M{}
		for _, x := range l {
			if x["type"] == "bypassed" {
				o = append(o, M{"id": x[".id"], "mac": x["mac-address"], "name": x["comment"]})
			}
		}
		kirim(w, 200, o)
	case "POST/api/logout":
		if ck, err := r.Cookie("wififtu"); err == nil {
			a.mu.Lock()
			delete(a.tokens, ck.Value)
			a.mu.Unlock()
		}
		kirim(w, 200, M{"ok": true})
	default:
		if r.Method == "POST" {
			a.aksi(w, r, me)
			return
		}
		salah(w, 404, "Tidak ada")
	}
}

func main() {
	exe, _ := os.Executable()
	addr := flag.String("addr", ":8090", "alamat dan port web")
	addr2 := flag.String("addr2", "", "port tambahan, misalnya :80 supaya alamat web tanpa :8090")
	sys := flag.String("syslog", ":514", "port UDP penerima log DNS dari router")
	dir := flag.String("dir", filepath.Dir(exe), "folder data")
	layar := flag.Bool("stdout", false, "tampilkan log di layar juga (untuk Docker)")
	flag.Parse()
	if f, err := os.OpenFile(filepath.Join(*dir, "wifi-ftu.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		if *layar {
			log.SetOutput(io.MultiWriter(os.Stdout, f))
		} else {
			log.SetOutput(f)
		}
	}
	a, err := openApp(*dir)
	if err != nil {
		log.Fatal(err)
	}
	if err := a.dariEnv(); err != nil {
		log.Fatal(err)
	}
	go a.jalankan()
	if *sys != "" {
		go a.dengarSyslog(*sys)
	}
	srv := &http.Server{Handler: a, ReadHeaderTimeout: 10 * time.Second}
	if *addr2 != "" {
		if l, err := net.Listen("tcp", *addr2); err != nil {
			log.Print("port tambahan tidak dipakai: ", err)
		} else {
			go srv.Serve(l)
		}
	}
	l, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Print("versi ", versi, " jalan di ", *addr)
	log.Fatal(srv.Serve(l))
}
