package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Router bicara dengan MikroTik lewat REST API (service www).
type Router struct {
	URL, User, Pass string
	c               *http.Client
}

type rec = map[string]string

func newRouter(url, user, pass string) *Router {
	return &Router{URL: strings.TrimRight(url, "/"), User: user, Pass: pass,
		c: &http.Client{Timeout: 10 * time.Second}}
}

func (r *Router) do(method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, r.URL+"/rest"+path, rd)
	if err != nil {
		return errors.New("alamat router tidak valid")
	}
	req.SetBasicAuth(r.User, r.Pass)
	req.Header.Set("Content-Type", "application/json")
	res, err := r.c.Do(req)
	if err != nil {
		return errors.New("router tidak bisa dihubungi")
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	if res.StatusCode == 401 {
		return errors.New("username atau password router ditolak")
	}
	if res.StatusCode >= 300 {
		var e struct{ Message, Detail string }
		_ = json.Unmarshal(b, &e)
		if strings.Contains(e.Detail, "already have") {
			return errors.New("Nama itu sudah dipakai")
		}
		if strings.Contains(e.Detail, "not enough permissions") {
			return errors.New("akun router tidak punya izin yang cukup")
		}
		return fmt.Errorf("router menolak: %s", strings.TrimSpace(e.Message+" "+e.Detail))
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return errors.New("jawaban router tidak dikenali")
		}
	}
	return nil
}

func (r *Router) list(path string) ([]rec, error) {
	var out []rec
	err := r.do("GET", path, nil, &out)
	return out, err
}

func (r *Router) post(path string, body any) ([]rec, error) {
	var out []rec
	err := r.do("POST", path, body, &out)
	return out, err
}

// Putuskan mengeluarkan perangkat yang cocok. Cookie dihapus lebih dulu,
// kalau tidak perangkatnya langsung masuk lagi otomatis.
func (r *Router) Putuskan(match func(user, mac string) bool) error {
	for _, p := range []string{"/ip/hotspot/cookie", "/ip/hotspot/active"} {
		l, err := r.list(p)
		if err != nil {
			return err
		}
		for _, x := range l {
			if match(x["user"], x["mac-address"]) {
				if err := r.do("DELETE", p+"/"+x[".id"], nil, nil); err != nil && !strings.Contains(err.Error(), "Not Found") {
					return err
				}
			}
		}
	}
	return nil
}

var durRe = regexp.MustCompile(`(\d+)(w|d|h|m|s)`)

// parseDur membaca format RouterOS seperti 1d2h3m4s.
func parseDur(s string) time.Duration {
	u := map[string]time.Duration{"w": 168 * time.Hour, "d": 24 * time.Hour, "h": time.Hour, "m": time.Minute, "s": time.Second}
	var t time.Duration
	for _, m := range durRe.FindAllStringSubmatch(s, -1) {
		n, _ := strconv.Atoi(m[1])
		t += time.Duration(n) * u[m[2]]
	}
	return t
}

func num(s string) int64 { n, _ := strconv.ParseInt(s, 10, 64); return n }
