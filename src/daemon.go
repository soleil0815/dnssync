// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"dnssync/dnsmessage"
)

const (
	maxEvents   = 300
	approvalTTL = 15 * time.Minute
)

// daemon läuft als eingeschränkter Paket-Benutzer. Er kann selbst nichts am
// DNS ändern, sondern hält Einstellungen und Ergebnisse für die Oberfläche.
type daemon struct {
	mu       sync.Mutex
	cfg      config
	last     *result
	events   []event
	approved map[string]time.Time
	seen     time.Time // letzter Kontakt zum Root-Teil
	rev      int
	runReq   bool
	running  bool
	wake     chan struct{}
	ver      verifier
}

type stored struct {
	Config config  `json:"config"`
	Last   *result `json:"last"`
	Events []event `json:"events"`
}

func (d *daemon) file() string { return filepath.Join(varDir(), "data.json") }

func newDaemon() *daemon {
	d := &daemon{cfg: defaultConfig(), events: []event{}, approved: map[string]time.Time{}, wake: make(chan struct{})}
	if b, err := os.ReadFile(d.file()); err == nil {
		s := stored{Config: defaultConfig()}
		if err := json.Unmarshal(b, &s); err != nil {
			log.Printf("Einstellungen unlesbar, Audit-Modus mit Standardwerten: %v", err)
		} else if m, err := cleanMap(s.Config.Map); err == nil {
			d.cfg, d.last = s.Config, s.Last
			d.events = append(d.events, s.Events...)
			d.cfg.Map = m
		}
	}
	return d
}

// store sichert den Stand; mu muss gehalten werden.
func (d *daemon) store() error {
	b, err := json.Marshal(stored{d.cfg, d.last, d.events})
	if err == nil {
		err = writeFileAtomic(d.file(), b, 0o600)
	}
	if err != nil {
		log.Print(err)
	}
	return err
}

func (d *daemon) log(kind, host, text string) {
	d.events = append(d.events, event{time.Now().Unix(), kind, host, text})
	if n := len(d.events) - maxEvents; n > 0 {
		d.events = d.events[n:]
	}
}

func (d *daemon) requestRun() {
	d.runReq = true
	close(d.wake)
	d.wake = make(chan struct{})
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, e string) {
	reply(w, code, map[string]any{"success": false, "error": e})
}

// ---- Unix-Socket für den Root-Teil ------------------------------------------

type peerKey struct{}

func (d *daemon) workerHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /job", func(w http.ResponseWriter, r *http.Request) {
		wait, _ := strconv.Atoi(r.URL.Query().Get("wait"))
		rev, _ := strconv.Atoi(r.URL.Query().Get("rev"))
		d.mu.Lock()
		d.seen, d.rev = time.Now(), rev
		if wait > 0 && !d.runReq {
			ch := d.wake
			d.mu.Unlock()
			select {
			case <-ch:
			case <-r.Context().Done():
				return
			case <-time.After(time.Duration(min(wait, 25)) * time.Second):
			}
			d.mu.Lock()
			d.seen = time.Now()
		}
		j := job{Config: d.cfg, Approved: []string{}, Run: d.runReq}
		for id, t := range d.approved {
			if time.Since(t) < approvalTTL {
				j.Approved = append(j.Approved, id)
			} else {
				delete(d.approved, id)
			}
		}
		if wait == 0 || d.runReq {
			d.runReq, d.running = false, true
		}
		b, err := json.Marshal(j)
		d.mu.Unlock()
		if err != nil {
			fail(w, 500, "internal")
			return
		}
		w.Write(b)
	})
	mux.HandleFunc("POST /result", func(w http.ResponseWriter, r *http.Request) {
		var res result
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<20)).Decode(&res); err != nil {
			fail(w, 400, "json")
			return
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		d.seen, d.running, d.last = time.Now(), false, &res
		for _, e := range res.Events {
			d.log(e.Kind, e.Host, e.Text)
		}
		if !res.Audit {
			// Freigaben gelten genau einmal
			done, more := false, false
			for _, x := range res.Rows {
				if x.Status == "done" || x.Status == "error" {
					delete(d.approved, x.Plan)
				}
				done = done || x.Status == "done"
				more = more || x.Reason == "limit"
			}
			if done && more { // sehr viele Macs: gleich mit den nächsten weitermachen
				d.requestRun()
			}
		}
		d.store()
		reply(w, 200, map[string]any{"success": true})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if uid, ok := r.Context().Value(peerKey{}).(uint32); !ok || uid != 0 {
			fail(w, 403, "forbidden")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// peerUID fragt den Kernel, welcher Benutzer am anderen Ende sitzt.
func peerUID(ctx context.Context, c net.Conn) context.Context {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return ctx
	}
	rc, err := uc.SyscallConn()
	if err != nil {
		return ctx
	}
	var cred *syscall.Ucred
	rc.Control(func(fd uintptr) {
		cred, err = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	})
	if err != nil || cred == nil {
		return ctx
	}
	return context.WithValue(ctx, peerKey{}, cred.Uid)
}

// ---- Aufrufe der Oberfläche --------------------------------------------------

func readJSON(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

var rePlan = regexp.MustCompile(`^[0-9a-f]{24}$`)

func (d *daemon) uiHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		rev := d.rev
		if rev == 0 && d.last != nil {
			rev = d.last.Rev // direkt nach einem Update hat sich noch niemand gemeldet
		}
		online := !d.seen.IsZero() && time.Since(d.seen) < 90*time.Second
		appr := []string{}
		for id, t := range d.approved {
			if time.Since(t) < approvalTTL {
				appr = append(appr, id)
			}
		}
		reply(w, 200, map[string]any{"success": true, "version": version, "config": d.cfg, "last": d.last,
			"events": d.events, "approved": appr, "busy": online && (d.running || d.runReq), "online": online,
			"everSeen": d.last != nil || !d.seen.IsZero(), "workerOld": rev != 0 && rev != workerRev})
	})
	mux.HandleFunc("POST /run", func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		d.requestRun()
		reply(w, 200, map[string]any{"success": true})
	})
	mux.HandleFunc("POST /config", func(w http.ResponseWriter, r *http.Request) {
		user, _ := r.Context().Value(userKey{}).(string)
		var c config
		if err := readJSON(r, &c); err != nil {
			fail(w, 400, "json")
			return
		}
		m, err := cleanMap(c.Map)
		if err != nil {
			reply(w, 400, map[string]any{"success": false, "error": "map", "detail": err.Error()})
			return
		}
		c.Map = m
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.cfg.Audit && !c.Audit && (d.last == nil || d.last.Aborted) {
			fail(w, 409, "nocheck") // scharf erst nach einer erfolgreichen Prüfung
			return
		}
		old := d.cfg
		d.cfg = c
		if err := d.store(); err != nil {
			d.cfg = old
			fail(w, 500, "store")
			return
		}
		if old.Audit != c.Audit {
			d.approved = map[string]time.Time{}
			d.log("config", "", map[bool]string{true: "audit", false: "live"}[c.Audit]+" "+user)
		} else {
			d.log("config", "", "settings "+user)
		}
		d.store()
		d.requestRun()
		reply(w, 200, map[string]any{"success": true})
	})
	mux.HandleFunc("POST /approve", func(w http.ResponseWriter, r *http.Request) {
		user, _ := r.Context().Value(userKey{}).(string)
		var q struct {
			Plans []string `json:"plans"`
		}
		if err := readJSON(r, &q); err != nil || len(q.Plans) == 0 || len(q.Plans) > 500 {
			fail(w, 400, "json")
			return
		}
		want := map[string]bool{}
		for _, p := range q.Plans {
			if !rePlan.MatchString(p) {
				fail(w, 400, "json")
				return
			}
			want[p] = true
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if d.cfg.Audit {
			fail(w, 409, "audit")
			return
		}
		// Freigegeben wird nur, was der letzte Lauf genau so vorgeschlagen hat.
		n := 0
		if d.last != nil {
			for _, x := range d.last.Rows {
				if x.Status == "conflict" && want[x.Plan] {
					delete(want, x.Plan)
					d.approved[x.Plan] = time.Now()
					d.log("approve", x.Host, x.Host+" "+x.IP+" "+user)
					n++
				}
			}
		}
		if n == 0 {
			fail(w, 404, "plan")
			return
		}
		d.store()
		d.requestRun()
		reply(w, 200, map[string]any{"success": true, "approved": n, "stale": len(want)})
	})
	// Zwei Prüfwerkzeuge; beide brauchen keine Sonderrechte.
	mux.HandleFunc("POST /probe", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			IP string `json:"ip"`
		}
		if err := readJSON(r, &q); err != nil {
			fail(w, 400, "json")
			return
		}
		ip, err := netip.ParseAddr(strings.TrimSpace(q.IP))
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			fail(w, 400, "ip")
			return
		}
		info, err := mdnsLookup(ip.String(), 3*time.Second)
		if err != nil {
			fail(w, 200, "noanswer")
			return
		}
		reply(w, 200, map[string]any{"success": true, "name": info.Name, "model": info.Model})
	})
	mux.HandleFunc("POST /lookup", func(w http.ResponseWriter, r *http.Request) {
		var q struct {
			Name string `json:"name"`
		}
		if err := readJSON(r, &q); err != nil {
			fail(w, 400, "json")
			return
		}
		name, typ := strings.ToLower(strings.TrimSpace(q.Name)), dnsmessage.TypeA
		if ip, err := netip.ParseAddr(name); err == nil && ip.Is4() {
			name, typ = strings.TrimSuffix(reverseName(ip), "."), dnsmessage.TypePTR
		} else {
			d.mu.Lock()
			if !strings.Contains(name, ".") && d.last != nil && d.last.Zone != "" {
				name += "." + d.last.Zone
			}
			d.mu.Unlock()
			if len(name) > 253 || !reFQDN.MatchString(name) {
				fail(w, 400, "name")
				return
			}
		}
		v, err := dnsAsk(name, typ)
		if err != nil {
			fail(w, 200, "dns")
			return
		}
		if v == nil {
			v = []string{}
		}
		reply(w, 200, map[string]any{"success": true, "name": name, "values": v})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, ok := d.ver.check(r.Header.Get("X-DS-Token"))
		if !ok {
			fail(w, 401, "token")
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), userKey{}, id.User)))
	})
}

type userKey struct{}

func runDaemon() error {
	log.SetFlags(log.LstdFlags)
	d := newDaemon()
	os.Remove(socketPath())
	old := syscall.Umask(0o177) // Socket nur für den Paket-Benutzer (und root)
	ul, err := net.Listen("unix", socketPath())
	syscall.Umask(old)
	if err != nil {
		return err
	}
	tl, err := net.Listen("tcp4", daemonAddr)
	if err != nil {
		return err
	}
	ws := &http.Server{Handler: d.workerHandler(), ConnContext: peerUID, ReadHeaderTimeout: 10 * time.Second}
	us := &http.Server{Handler: d.uiHandler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	errc := make(chan error, 2)
	go func() { errc <- ws.Serve(ul) }()
	go func() { errc <- us.Serve(tl) }()
	log.Printf("DNS Sync %s gestartet", version)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case err = <-errc:
	case <-sig:
		err = nil
	}
	ws.Close()
	us.Close()
	os.Remove(socketPath())
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}
