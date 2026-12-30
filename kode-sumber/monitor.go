package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Device struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Type  string `json:"type"`
	Place string `json:"place"`
	IP    string `json:"ip"`
	MAC   string `json:"mac"`
}

type DevState struct {
	Known bool      `json:"known"`
	Up    bool      `json:"up"`
	Ms    int       `json:"ms"`
	Seen  time.Time `json:"seen"`
	fails int
}

type Session struct {
	Key  string     `json:"-"`
	User string     `json:"user"`
	Name string     `json:"name"`
	IP   string     `json:"ip"`
	MAC  string     `json:"mac"`
	In   time.Time  `json:"in"`
	Out  *time.Time `json:"out"`
	Last time.Time  `json:"last"`
	Down int64      `json:"down"`
	Up   int64      `json:"up"`
}

type Alert struct {
	ID      string     `json:"id"`
	Key     string     `json:"key"`
	Level   string     `json:"level"` // kritis, cek, info
	Title   string     `json:"title"`
	Subject string     `json:"subject"`
	Explain string     `json:"explain"`
	Advice  string     `json:"advice"`
	Link    string     `json:"link"`
	At      time.Time  `json:"at"`
	Done    *time.Time `json:"done"`
	By      string     `json:"by"`
}

type Point struct {
	T int64 `json:"t"`
	D int64 `json:"d"`
	U int64 `json:"u"`
	N int64 `json:"n,omitempty"`
}

type Port struct {
	Name    string `json:"name"`
	Label   string `json:"label"`
	Up      bool   `json:"up"`
	Off     bool   `json:"off"`
	Speed   int    `json:"speed"`
	Best    int    `json:"best"`
	Down    int64  `json:"down"`
	Upl     int64  `json:"upload"`
	ISP     bool   `json:"isp"`
	Default bool   `json:"default"`
	Warn    string `json:"warn"`
}

type RouterInfo struct {
	Board, Version    string
	CPU               int
	MemUsed, MemTotal int64
	Temp              float64
	Uptime            int64
}

// Mem adalah data yang harus bertahan setelah program dimulai ulang.
type Mem struct {
	Alerts   []Alert         `json:"alerts"`
	Sessions []Session       `json:"sessions"`
	Traffic  []Point         `json:"traffic"`
	Best     map[string]int  `json:"best"`   // kecepatan tertinggi tiap port
	WasUp    map[string]bool `json:"was_up"` // port yang pernah tersambung
	Muted    map[string]bool `json:"muted"`  // sudah ditandai selesai, masalah belum hilang
	Uptime   int64           `json:"uptime"`
}

type byteCount struct {
	at   time.Time
	d, u int64
	r    rate
}
type rate struct{ D, U int64 }

func speedMbps(s string) int {
	if strings.HasSuffix(s, "Gbps") {
		f, _ := strconv.ParseFloat(strings.TrimSuffix(s, "Gbps"), 64)
		return int(f * 1000)
	}
	n, _ := strconv.Atoi(strings.TrimSuffix(s, "Mbps"))
	return n
}

func teksSpeed(m int) string {
	if m >= 1000 {
		return strconv.FormatFloat(float64(m)/1000, 'f', -1, 64) + " Gbps"
	}
	return strconv.Itoa(m) + " Mbps"
}

// ---- ping ----

var msRe = regexp.MustCompile(`[=<]\s?(\d+(?:\.\d+)?)\s?ms`)

func ping(ip string) (bool, int) {
	if p := os.Getenv("FTU_PING_TIRUAN"); p != "" { // hanya untuk tes
		b, _ := os.ReadFile(p)
		m := map[string]int{}
		json.Unmarshal(b, &m)
		ms, ok := m[ip]
		return ok, ms
	}
	args := []string{"-c", "1", "-W", "1", ip}
	if runtime.GOOS == "windows" {
		args = []string{"-n", "1", "-w", "1000", ip}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "ping", args...).CombinedOutput()
	// "TTL=" hanya ada di balasan asli, bukan di pesan "host unreachable".
	if !strings.Contains(strings.ToUpper(string(out)), "TTL=") {
		return false, 0
	}
	if m := msRe.FindSubmatch(out); m != nil {
		f, _ := strconv.ParseFloat(string(m[1]), 64)
		return true, int(math.Max(1, math.Round(f)))
	}
	return true, 1
}

// ---- peringatan (dipanggil dengan a.mu terkunci) ----

func (a *App) raise(key, level, title, subject, explain, advice, link string) {
	if a.mem.Muted[key] {
		return
	}
	for i := range a.mem.Alerts {
		if x := &a.mem.Alerts[i]; x.Key == key && x.Done == nil {
			return
		}
	}
	a.mem.Alerts = append(a.mem.Alerts, Alert{ID: acak()[:12], Key: key, Level: level, Title: title, Subject: subject, Explain: explain, Advice: advice, Link: link, At: time.Now()})
	a.dirty = true
	log.Print("peringatan: ", title)
}

func (a *App) resolve(key string) {
	delete(a.mem.Muted, key)
	for i := range a.mem.Alerts {
		if x := &a.mem.Alerts[i]; x.Key == key && x.Done == nil {
			n := time.Now()
			x.Done, x.By = &n, "otomatis"
			a.dirty = true
		}
	}
}

// ---- pembacaan router ----

func (a *App) names() map[string]string {
	m := namaPerangkat(a.snap.leases)
	for _, d := range a.devices {
		m[d.MAC] = d.Name
	}
	return m
}

func hitungRate(prev map[string]byteCount, key string, now time.Time, d, u int64) (rate, byteCount) {
	p, ok := prev[key]
	sec := now.Sub(p.at).Seconds()
	if !ok || d < p.d || u < p.u {
		return rate{}, byteCount{at: now, d: d, u: u}
	}
	if sec < 1 { // terlalu dekat untuk dihitung, pakai angka sebelumnya
		return p.r, p
	}
	r := rate{int64(float64(d-p.d) * 8 / sec), int64(float64(u-p.u) * 8 / sec)}
	return r, byteCount{now, d, u, r}
}

// poll membaca router kalau data lebih tua dari maxAge. slow memaksa bagian
// yang jarang berubah (user, kabel, suhu) ikut dibaca.
func (a *App) poll(maxAge time.Duration, slow bool) error {
	a.pollMu.Lock()
	defer a.pollMu.Unlock()
	a.mu.Lock()
	r, s, prevSlow := a.router, a.snap, a.slowAt
	a.mu.Unlock()
	if r == nil {
		return fmt.Errorf("belum disetel")
	}
	if time.Since(s.at) < maxAge {
		return nil
	}
	slow = slow || time.Since(prevSlow) > a.tiap(55*time.Second)
	type q struct {
		p string
		d *[]rec
	}
	var ifs, health, routes, speeds []rec
	var res rec
	qs := []q{{"/ip/hotspot/active", &s.active}, {"/interface", &ifs}}
	if slow {
		qs = append(qs, q{"/ip/hotspot/user", &s.users}, q{"/ip/hotspot/user/profile", &s.profiles}, q{"/ip/dhcp-server/lease", &s.leases})
	}
	var err error
	for _, x := range qs {
		if *x.d, err = r.list(x.p); err != nil {
			break
		}
	}
	if err == nil {
		err = r.do("GET", "/system/resource", nil, &res)
	}
	if err != nil {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.lastErr == "" {
			a.downSince = time.Now()
			log.Print(err)
		}
		a.lastErr = err.Error()
		if time.Since(a.downSince) > a.tiap(time.Minute) {
			a.raise("router", "kritis", "Router tidak bisa dihubungi", r.URL, "Server monitoring tidak mendapat jawaban dari router MikroTik ("+err.Error()+").", "Pastikan router menyala dan kabel ke server terpasang. Kalau internet masih jalan, cek akun router yang dipakai web ini.", "router")
		}
		return err
	}
	if slow {
		// Bagian ini boleh gagal: halamannya tetap tampil tanpa data tersebut.
		health, _ = r.list("/system/health")
		routes, _ = r.list("/ip/route?dst-address=0.0.0.0/0")
		var eth []string
		for _, i := range ifs {
			if i["type"] == "ether" {
				eth = append(eth, i["name"])
			}
		}
		speeds, _ = r.post("/interface/ethernet/monitor", rec{"numbers": strings.Join(eth, ","), "once": ""})
	}
	s.at = time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	a.lastErr, a.snap = "", s
	a.resolve("router")
	a.olahPort(s.at, ifs, speeds, routes, slow)
	a.olahRouter(res, health, slow)
	a.olahSesi(s)
	if slow {
		a.slowAt = s.at
	}
	if e := a.store.Catat(s.at, s.active, a.names()); e != nil {
		log.Print("gagal menyimpan pemakaian: ", e)
	}
	return nil
}

func (a *App) olahPort(now time.Time, ifs, speeds, routes []rec, slow bool) {
	sp := map[string]int{}
	for _, x := range speeds {
		sp[x["name"]] = speedMbps(x["rate"])
	}
	def := map[string]bool{}
	for _, x := range routes {
		if x["active"] == "true" && (x["routing-table"] == "" || x["routing-table"] == "main") {
			if _, n, ok := strings.Cut(x["immediate-gw"], "%"); ok {
				def[n] = true
			}
		}
	}
	old := map[string]Port{}
	for _, p := range a.ports {
		old[p.Name] = p
	}
	var ports []Port
	cnt := map[string]byteCount{}
	var wan rate
	for _, x := range ifs {
		if x["type"] != "ether" {
			continue
		}
		n := x["name"]
		p := Port{Name: n, Label: x["comment"], Up: x["running"] == "true", Off: x["disabled"] == "true", ISP: strings.Contains(strings.ToUpper(n+x["comment"]), "ISP")}
		p.Speed, p.Default = old[n].Speed, old[n].Default
		if slow {
			p.Default = def[n]
			if len(speeds) > 0 {
				p.Speed = sp[n]
			}
		}
		if !p.Up {
			p.Speed = 0
		}
		rx, tx := num(x["rx-byte"]), num(x["tx-byte"])
		if !p.ISP { // untuk port LAN, yang dikirim router adalah download
			rx, tx = tx, rx
		}
		var rt rate
		rt, cnt[n] = hitungRate(a.portPrev, n, now, rx, tx)
		p.Down, p.Upl = rt.D, rt.U
		if p.ISP {
			wan.D += rt.D
			wan.U += rt.U
		}
		if p.Speed > a.mem.Best[n] {
			a.mem.Best[n] = p.Speed
		}
		p.Best = a.mem.Best[n]
		kSpeed, kLink := "speed:"+n, "link:"+n
		if p.Up {
			a.mem.WasUp[n] = true
			delete(a.linkDown, n)
			a.resolve(kLink)
			if p.Speed > 0 && p.Speed < p.Best {
				p.Warn = "Turun dari " + teksSpeed(p.Best)
				a.raise(kSpeed, "cek", "Kabel "+n+" turun ke "+teksSpeed(p.Speed), "Port "+n, "Kabel di port ini biasanya berjalan di "+teksSpeed(p.Best)+", sekarang hanya "+teksSpeed(p.Speed)+". Semua perangkat di belakangnya ikut melambat.", "Cabut dan colok ulang kedua ujungnya. Kalau tidak berubah, ganti kabel atau konektornya.", "router")
			} else if p.Speed >= p.Best && p.Speed > 0 {
				a.resolve(kSpeed)
			}
		} else if a.mem.WasUp[n] && !p.Off {
			p.Warn = "Kabel terputus"
			if _, ok := a.linkDown[n]; !ok {
				a.linkDown[n] = now
			}
			if now.Sub(a.linkDown[n]) > a.tiap(50*time.Second) {
				lv := "cek"
				if p.Default || p.ISP {
					lv = "kritis"
				}
				a.raise(kLink, lv, "Kabel "+n+" terputus", "Port "+n, "Port ini sebelumnya tersambung, sekarang tidak ada sambungan.", "Cek kabel di port "+n+" dan pastikan perangkat di ujungnya menyala. Kalau memang sengaja dilepas, tandai selesai.", "router")
			}
		}
		ports = append(ports, p)
	}
	sort.Slice(ports, func(i, j int) bool { return ports[i].Name < ports[j].Name })
	first := len(a.portPrev) == 0
	a.ports, a.portPrev, a.wan = ports, cnt, wan
	if first {
		return
	}
	t := now.Unix() / 300 * 300
	if n := len(a.mem.Traffic); n == 0 || a.mem.Traffic[n-1].T != t {
		a.mem.Traffic = append(a.mem.Traffic, Point{T: t})
	}
	p := &a.mem.Traffic[len(a.mem.Traffic)-1]
	p.D, p.U, p.N = (p.D*p.N+wan.D)/(p.N+1), (p.U*p.N+wan.U)/(p.N+1), p.N+1
	if n := len(a.mem.Traffic); n > 2100 {
		a.mem.Traffic = a.mem.Traffic[n-2100:]
	}
}

func (a *App) olahRouter(res rec, health []rec, slow bool) {
	i := &a.info
	i.Board, i.Version = res["board-name"], res["version"]
	i.CPU = int(num(res["cpu-load"]))
	i.MemTotal = num(res["total-memory"])
	i.MemUsed = i.MemTotal - num(res["free-memory"])
	i.Uptime = int64(parseDur(res["uptime"]).Seconds())
	if slow {
		i.Temp = 0
		for _, h := range health {
			if strings.Contains(h["name"], "temperature") && i.Temp == 0 {
				i.Temp, _ = strconv.ParseFloat(h["value"], 64)
			}
		}
	}
	if a.mem.Uptime > 0 && i.Uptime < a.mem.Uptime {
		at := time.Now().Add(-time.Duration(i.Uptime) * time.Second)
		a.raise("reboot:"+at.Format("01021504"), "info", "Router menyala ulang", i.Board, "Router mulai menyala lagi sekitar jam "+at.Format("15.04")+". Selama proses itu internet terputus.", "Kalau tidak ada yang mematikannya, cek listrik dan adaptor router. UPS mencegah ini terulang.", "router")
	}
	a.mem.Uptime = i.Uptime
	if i.CPU >= 85 {
		if a.cpuSince.IsZero() {
			a.cpuSince = time.Now()
		}
		if time.Since(a.cpuSince) > 5*time.Minute {
			a.raise("cpu", "cek", "Router bekerja terlalu berat", fmt.Sprintf("CPU %d%%", i.CPU), "Beban router di atas 85% selama lebih dari 5 menit, internet bisa terasa lambat.", "Cek siapa yang pemakaiannya paling tinggi di halaman Sedang Online.", "online")
		}
	} else {
		a.cpuSince = time.Time{}
		a.resolve("cpu")
	}
}

func (a *App) olahSesi(s snapshot) {
	names := a.names()
	a.byIP = map[string]Session{}
	rates, cnt, live := map[string]rate{}, map[string]byteCount{}, map[string]bool{}
	open := map[string]int{}
	for i := range a.mem.Sessions {
		if a.mem.Sessions[i].Out == nil {
			x := &a.mem.Sessions[i]
			open[x.User+"|"+x.MAC] = i
		}
	}
	for _, x := range s.active {
		key := x["user"] + "|" + x["mac-address"]
		in := s.at.Add(-parseDur(x["uptime"]))
		d, u := num(x["bytes-out"]), num(x["bytes-in"])
		i, ok := open[key]
		if ok && in.Sub(a.mem.Sessions[i].In) > 2*time.Minute { // login ulang di antara dua pembacaan
			t := a.mem.Sessions[i].Last
			a.mem.Sessions[i].Out = &t
			ok = false
		}
		if !ok {
			a.mem.Sessions = append(a.mem.Sessions, Session{User: x["user"], MAC: x["mac-address"], In: in})
			i = len(a.mem.Sessions) - 1
			a.dirty = true
		}
		e := &a.mem.Sessions[i]
		e.Name, e.IP, e.Last, e.Down, e.Up = names[e.MAC], x["address"], s.at, d, u
		live[key] = true
		a.byIP[e.IP] = *e
		rates[key], cnt[key] = hitungRate(a.sesPrev, key, s.at, d, u)
	}
	for k, i := range open {
		if !live[k] {
			t := a.mem.Sessions[i].Last
			a.mem.Sessions[i].Out = &t
			a.dirty = true
		}
	}
	a.rates, a.sesPrev = rates, cnt
}

// ---- perangkat kantor dan internet ----

func (a *App) cekPerangkat() {
	a.mu.Lock()
	devs := append([]Device(nil), a.devices...)
	r := a.router
	a.mu.Unlock()
	if r == nil {
		return
	}
	// Sebagian alat tidak membalas ping, jadi catatan ARP router ikut dipakai.
	arp := map[string]bool{}
	if l, err := r.list("/ip/arp"); err == nil {
		for _, x := range l {
			if x["dynamic"] == "true" && (x["status"] == "reachable" || x["status"] == "delay") {
				arp[x["address"]] = true
			}
		}
	}
	type hasil struct {
		ok bool
		ms int
	}
	res := make([]hasil, len(devs))
	var wg sync.WaitGroup
	for i, d := range devs {
		wg.Add(1)
		go func() { defer wg.Done(); res[i].ok, res[i].ms = ping(d.IP) }()
	}
	var net1, net2 hasil
	wg.Add(2)
	go func() { defer wg.Done(); net1.ok, net1.ms = ping("1.1.1.1") }()
	go func() { defer wg.Done(); net2.ok, net2.ms = ping("8.8.8.8") }()
	wg.Wait()
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	st := map[string]*DevState{}
	for i, d := range devs {
		s := a.dev[d.ID]
		if s == nil {
			s = &DevState{}
		}
		st[d.ID] = s
		if res[i].ok || arp[d.IP] {
			s.Up, s.Known, s.Ms, s.Seen, s.fails = true, true, res[i].ms, now, 0
			a.resolve("dev:" + d.ID)
			continue
		}
		s.Ms = 0
		if s.fails++; s.fails >= 3 { // tiga kali berturut-turut, supaya tidak salah lapor
			s.Up, s.Known = false, true
			lv, adv := "cek", "Pastikan alatnya menyala dan kabel atau WiFi-nya tersambung."
			switch d.Type {
			case "Access Point":
				lv, adv = "kritis", "Cek kabel PoE dari switch ke AP. Cabut 10 detik, colok lagi, tunggu 3 menit."
			case "Server":
				lv = "kritis"
			case "Printer":
				adv = "Printer mungkin hanya dimatikan. Nyalakan kalau akan dipakai."
			case "Mesin Absen":
				lv, adv = "kritis", "Pastikan mesin menyala dan WiFi-nya tersambung, lalu cek data absen sudah masuk ke aplikasi."
			}
			a.raise("dev:"+d.ID, lv, d.Name+" mati", strings.TrimSpace(d.Type+" "+d.IP), d.Name+" tidak menjawab dari jaringan.", adv, "perangkat")
		}
	}
	for id := range a.dev {
		if st[id] == nil {
			a.resolve("dev:" + id)
		}
	}
	a.dev = st
	if net1.ok || net2.ok {
		a.inetUp, a.inetKnown, a.inetFail = true, true, 0
		a.inetMs = max(net1.ms, net2.ms)
		if net1.ok && net2.ok {
			a.inetMs = min(net1.ms, net2.ms)
		}
		a.resolve("internet")
	} else if a.inetFail++; a.inetFail >= 3 {
		a.inetUp, a.inetKnown, a.inetMs = false, true, 0
		a.raise("internet", "kritis", "Internet terputus", "Koneksi ISP", "Server tidak bisa menjangkau internet, walaupun jaringan kantor mungkin masih jalan.", "Cek lampu modem ISP. Kalau normal, restart modem, lalu hubungi ISP.", "router")
	}
}

func (a *App) simpanMem() {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := time.Now()
	batas := now.AddDate(0, 0, -a.set.AlertDays)
	keep := a.mem.Alerts[:0]
	for _, x := range a.mem.Alerts {
		if x.Done == nil || x.Done.After(batas) {
			keep = append(keep, x)
		}
	}
	a.mem.Alerts = keep
	batas = now.AddDate(0, 0, -90)
	ks := a.mem.Sessions[:0]
	for _, x := range a.mem.Sessions {
		if x.Last.After(batas) {
			ks = append(ks, x)
		}
	}
	a.mem.Sessions = ks
	b, err := json.Marshal(a.mem)
	if err == nil {
		err = tulis(filepath.Join(a.dir, "monitor.json"), b)
	}
	if err != nil {
		log.Print("gagal menyimpan monitor.json: ", err)
	}
	a.dirty = false
}

func (a *App) jalankan() {
	go func() {
		for {
			a.cekPerangkat()
			time.Sleep(a.tiap(30 * time.Second))
		}
	}()
	last := time.Now()
	for {
		a.mu.Lock()
		dilihat := time.Since(a.viewed) < time.Minute
		a.mu.Unlock()
		if dilihat {
			a.poll(a.tiap(8*time.Second), false)
		} else {
			a.poll(a.tiap(28*time.Second), false)
		}
		a.mu.Lock()
		d := a.dirty
		sd := a.set.SiteDays
		a.mu.Unlock()
		if d || time.Since(last) > 5*time.Minute {
			a.simpanMem()
			a.sites.Buang(time.Now().AddDate(0, 0, -sd).Format("2006-01-02"))
			last = time.Now()
		}
		time.Sleep(a.tiap(5 * time.Second))
	}
}

// tiap mempercepat jeda saat tes.
func (a *App) tiap(d time.Duration) time.Duration {
	if os.Getenv("FTU_PING_TIRUAN") != "" {
		return d / 20
	}
	return d
}
