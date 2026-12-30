package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Usage struct {
	Down    int64             `json:"down"`
	Up      int64             `json:"up"`
	First   time.Time         `json:"first"`
	Last    time.Time         `json:"last"`
	Devices map[string]string `json:"devices"` // MAC -> nama perangkat
}

type counter struct {
	Down int64 `json:"d"`
	Up   int64 `json:"u"`
}

// Store menyimpan pemakaian per hari, karena router tidak menyimpannya.
type Store struct {
	mu   sync.Mutex
	path string
	Days map[string]map[string]*Usage `json:"days"`
	Seen map[string]counter           `json:"seen"`
}

func openStore(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "pemakaian.json"), Days: map[string]map[string]*Usage{}, Seen: map[string]counter{}}
	b, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	return s, json.Unmarshal(b, s)
}

const simpanHari = 400

// Catat menambahkan selisih sejak pembacaan terakhir. Angka di router dihitung
// per sesi, jadi angka yang mengecil berarti sesi baru.
func (s *Store) Catat(now time.Time, active []rec, names map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	day := now.Format("2006-01-02")
	seen := map[string]counter{}
	for _, a := range active {
		key := a[".id"] + "|" + a["user"] + "|" + a["mac-address"]
		// bytes-out = dari router ke perangkat = download
		cur := counter{num(a["bytes-out"]), num(a["bytes-in"])}
		seen[key] = cur
		old := s.Seen[key]
		if cur.Down < old.Down || cur.Up < old.Up {
			old = counter{}
		}
		if s.Days[day] == nil {
			s.Days[day] = map[string]*Usage{}
		}
		u := s.Days[day][a["user"]]
		if u == nil {
			u = &Usage{First: now, Devices: map[string]string{}}
			if t := now.Add(-parseDur(a["uptime"])); t.Format("2006-01-02") == day {
				u.First = t
			}
			s.Days[day][a["user"]] = u
		}
		u.Down += cur.Down - old.Down
		u.Up += cur.Up - old.Up
		u.Last = now
		if n := names[a["mac-address"]]; n != "" || u.Devices[a["mac-address"]] == "" {
			u.Devices[a["mac-address"]] = n
		}
	}
	s.Seen = seen
	batas := now.AddDate(0, 0, -simpanHari).Format("2006-01-02")
	for d := range s.Days {
		if d < batas {
			delete(s.Days, d)
		}
	}
	return s.save()
}

func (s *Store) save() error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return tulis(s.path, b)
}

// tulis lewat file sementara supaya data tidak rusak kalau listrik mati.
func tulis(path string, b []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *Store) Tanggal() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var o []string
	for d := range s.Days {
		o = append(o, d)
	}
	return o
}

func (s *Store) Hari(d string) map[string]Usage {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]Usage{}
	for u, v := range s.Days[d] {
		c := *v
		c.Devices = map[string]string{}
		for k, n := range v.Devices {
			c.Devices[k] = n
		}
		out[u] = c
	}
	return out
}
