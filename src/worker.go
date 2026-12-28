// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Der Root-Teil. Er liegt als eigene Kopie in einem Ordner, der nur root
// gehört, wird vom Aufgabenplaner gestartet und lauscht nirgends. Aufträge
// holt er sich beim Dienst über dessen Unix-Socket ab; alles, was von dort
// kommt, wird geprüft, und die Schutzregeln stehen hier und nicht im Dienst.

func rootDir() string {
	if d := os.Getenv("DNSSYNC_ROOTDIR"); d != "" {
		return d
	}
	return "/usr/local/dnssync"
}

// workerWindow: Der Aufgabenplaner startet alle 5 Minuten neu. Dazwischen
// bleibt der Abgleich ansprechbar, damit "Jetzt prüfen" sofort wirkt.
func workerWindow() time.Duration {
	if d, err := time.ParseDuration(os.Getenv("DNSSYNC_WINDOW")); err == nil {
		return d
	}
	return 285 * time.Second
}

type job struct {
	Config   config   `json:"config"`
	Approved []string `json:"approved"`
	Run      bool     `json:"run"`
}

func needRoot() error {
	if os.Geteuid() != 0 {
		return errors.New("bitte als root ausführen (sudo)")
	}
	return nil
}

func socketPath() string { return filepath.Join(varDir(), "worker.sock") }

func socketClient() *http.Client {
	return &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath())
		}}}
}

func fetchJob(c *http.Client, wait int) (job, error) {
	j := job{Config: defaultConfig()}
	resp, err := c.Get(fmt.Sprintf("http://dnssync/job?wait=%d&rev=%d", wait, workerRev))
	if err != nil {
		return j, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return j, errors.New("Dienst: " + resp.Status)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&j); err != nil {
		return j, err
	}
	j.Config.Map, err = cleanMap(j.Config.Map)
	return j, err
}

// cleanMap prüft die Zuordnung MAC → Rechnername.
func cleanMap(in map[string]string) (map[string]string, error) {
	if len(in) > 200 {
		return nil, errors.New("zu viele Zuordnungen")
	}
	out := map[string]string{}
	for k, v := range in {
		k = strings.TrimSpace(k)
		if len(k) > len(vpnPrefix) && strings.EqualFold(k[:len(vpnPrefix)], vpnPrefix) {
			user := strings.TrimSpace(k[len(vpnPrefix):])
			host := strings.ToLower(strings.TrimSpace(v))
			if !reVPNUser.MatchString(user) {
				return nil, fmt.Errorf("ungültiger VPN-Benutzer %q", clip(user, 70))
			}
			if !reHost.MatchString(host) {
				return nil, fmt.Errorf("ungültiger Name %q", clip(v, 70))
			}
			out[vpnID(user)] = host
			continue
		}
		mac, err := net.ParseMAC(k)
		host := strings.ToLower(strings.TrimSpace(v))
		if err != nil || len(mac) != 6 {
			return nil, fmt.Errorf("ungültige MAC-Adresse %q", clip(k, 40))
		}
		if !reHost.MatchString(host) {
			return nil, fmt.Errorf("ungültiger Name %q", clip(v, 70))
		}
		out[mac.String()] = host
	}
	return out, nil
}

func runWorker() error {
	if err := needRoot(); err != nil {
		return err
	}
	unlock, err := lockRoot()
	if err != nil {
		return nil // ein anderer Lauf ist noch aktiv
	}
	defer unlock()
	c := socketClient()
	end := time.Now().Add(workerWindow())
	first := true
	self, _ := os.Stat(filepath.Join(rootDir(), "dnssync"))
	for {
		if shouldStop(self) {
			return nil
		}
		wait := 20
		if left := int(time.Until(end).Seconds()); left < wait {
			wait = left
		}
		if first {
			wait = 0
		} else if wait <= 0 {
			return nil
		}
		j, err := fetchJob(c, wait)
		if err != nil {
			return fmt.Errorf("DNS Sync läuft nicht (Paket-Zentrum prüfen): %w", err)
		}
		if !first && !j.Run || shouldStop(self) {
			continue
		}
		first = false
		res := syncOnce(j.Config, j.Approved)
		if err := postResult(c, res); err != nil {
			return err
		}
		if s := summary(res); s != "" {
			fmt.Println(s)
		}
	}
}

func postResult(c *http.Client, res *result) error {
	b, err := json.Marshal(res)
	if err != nil {
		return err
	}
	resp, err := c.Post("http://dnssync/result", "application/json", bytes.NewReader(b))
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return errors.New("Dienst: " + resp.Status)
	}
	return nil
}

func summary(r *result) string {
	var l []string
	for _, e := range r.Events {
		l = append(l, e.Kind+" "+e.Text)
	}
	for _, c := range r.Checks {
		if c.State == "fail" {
			l = append(l, "FEHLER "+c.ID+": "+c.Detail)
		}
	}
	return strings.Join(l, "\n")
}

func lockRoot() (func(), error) {
	f, err := os.OpenFile(filepath.Join(rootDir(), "lock"), os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}

func statePath() string { return filepath.Join(rootDir(), "state.json") }

func loadState() (*state, error) {
	st := &state{}
	b, err := os.ReadFile(statePath())
	if err == nil {
		err = json.Unmarshal(b, st)
	} else if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if st.Owned == nil {
		st.Owned = map[string]ownedRec{}
	}
	if st.Names == nil {
		st.Names = map[string]seenName{}
	}
	if st.Macs == nil {
		st.Macs = map[string][]string{}
	}
	return st, err
}

func writeFileAtomic(p string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(p), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if e := f.Chmod(mode); err == nil {
		err = e
	}
	if e := f.Sync(); err == nil {
		err = e
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), p)
}

func (st *state) save() error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return writeFileAtomic(statePath(), b, 0o600)
}

func localIPs() map[string]bool {
	m := map[string]bool{}
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			m[p.Addr().Unmap().String()] = true
		}
	}
	return m
}

// syncOnce ist ein vollständiger Lauf: prüfen, planen und – nur im
// scharfen Betrieb – ändern.
func syncOnce(cfg config, approved []string) *result {
	now := time.Now()
	res := &result{Rev: workerRev, Time: now.Unix(), Audit: cfg.Audit, Aborted: true,
		Checks: []check{}, Rows: []row{}, Events: []event{}, Reverse: []string{}}
	e := &engine{cfg: cfg, approved: map[string]bool{}, res: res, now: now,
		comps: map[string]*computer{}, localIPs: localIPs()}
	for _, a := range approved {
		e.approved[a] = true
	}
	if h, err := os.Hostname(); err == nil {
		e.ownHost = cleanHost(h)
	}

	s := &samba{}
	var err error
	if s.tool, err = findTool(); err != nil {
		e.check("tool", "fail", err.Error())
		return res
	}
	e.check("tool", "ok", s.tool)
	if s.conf, s.realm, err = findConf(); err != nil {
		e.check("conf", "fail", err.Error())
		return res
	}
	e.check("conf", "ok", s.conf)

	leases, path, err := readLeases(now)
	if err != nil {
		e.check("leases", "fail", err.Error())
		return res
	}
	if len(leases) == 0 {
		e.check("leases", "warn", path)
	} else {
		e.check("leases", "ok", fmt.Sprintf("%d – %s", len(leases), path))
	}

	if e.st, err = loadState(); err != nil {
		e.check("state", "fail", err.Error())
		return res
	}
	e.save = e.st.save
	if err := s.connect(); err != nil {
		e.check("dns", "fail", err.Error())
		return res
	}
	e.dir = s
	if !e.prepare(s.realm) {
		return res
	}
	e.checkServer()
	res.Aborted = false

	probe := leases
	if cfg.VPN {
		if e.vpn, err = readVPN(now); err != nil {
			e.check("vpn", "warn", err.Error())
		} else {
			e.check("vpn", "ok", fmt.Sprintf("%d – %s", len(e.vpn.Clients), e.vpn.Net))
			probe = append(slices.Clone(leases), e.vpn.Clients...)
		}
	}
	live := probeAll(probe)
	if len(live) == 0 && len(leases) > 0 {
		e.check("bonjour", "warn", "0")
	} else {
		e.check("bonjour", "ok", fmt.Sprint(len(live)))
	}
	e.run(leases, live)
	if err := e.save(); err != nil {
		e.check("state", "fail", err.Error())
	}
	return res
}

// checkServer vergleicht, ob der DNS-Server der NAS dieselben Einträge
// ausliefert, die samba-tool verwaltet. Wenn nicht, wären Änderungen wirkungslos.
func (e *engine) checkServer() {
	recs, err := e.dir.Query(e.zone, "@")
	got, err2 := dnsAsk(e.zone, 1)
	if err != nil || err2 != nil {
		e.check("server", "warn", errText(errors.Join(err, err2)))
		return
	}
	var want []string
	for _, r := range recs {
		if r.Type == "A" {
			want = append(want, r.Value)
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if slices.Equal(want, got) {
		e.check("server", "ok", strings.Join(got, ", "))
	} else {
		e.check("server", "warn", strings.Join(want, ", ")+" ≠ "+strings.Join(got, ", "))
	}
}

func probeAll(ls []lease) map[string]mdnsInfo {
	out := map[string]mdnsInfo{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 32)
	for _, l := range ls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if i, err := mdnsLookup(l.IP, 2*time.Second); err == nil {
				mu.Lock()
				out[l.IP] = i
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return out
}

// ---- Einrichten, Entfernen, Konsole ---------------------------------------

func runSetup() error {
	if err := needRoot(); err != nil {
		return err
	}
	dir := rootDir()
	if err := os.Mkdir(dir, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !fi.IsDir() || !ok || st.Uid != 0 {
		return errors.New(dir + " gehört nicht root")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	dst := filepath.Join(dir, "dnssync")
	if self != dst {
		b, err := os.ReadFile(self)
		if err != nil {
			return err
		}
		if err := writeFileAtomic(dst, b, 0o700); err != nil {
			return err
		}
	}
	fmt.Println(`Eingerichtet / installed: ` + dst + ` (` + version + `)

Jetzt in DSM: Systemsteuerung > Aufgabenplaner > Erstellen > Geplante Aufgabe >
Benutzerdefiniertes Skript. Benutzer: root, täglich, 00:00 bis 23:55, alle 5 Minuten. Skript:
In DSM: Control Panel > Task Scheduler > Create > Scheduled Task >
User-defined script. User: root, daily, 00:00 to 23:55, every 5 minutes. Script:

  ` + dst + ` worker
`)
	return nil
}

// runRemove baut den Root-Teil zurück. Mit --records verschwinden vorher auch
// die DNS-Einträge, die DNS Sync selbst angelegt hat – und nur die.
func runRemove(args []string) error {
	if err := needRoot(); err != nil {
		return err
	}
	records := false
	for _, a := range args {
		if a != "--records" {
			return fmt.Errorf("unbekannte Option %q", a)
		}
		records = true
	}
	if _, err := os.Lstat(rootDir()); errors.Is(err, os.ErrNotExist) {
		fmt.Println("Nichts zu entfernen. / Nothing to remove.")
		return nil
	}
	if err := os.WriteFile(stopPath(), nil, 0o600); err != nil {
		return err
	}
	defer os.Remove(stopPath())
	unlock, err := lockRoot()
	if err != nil {
		fmt.Println("Warte auf den laufenden Abgleich … / Waiting for the running sync …")
		for end := time.Now().Add(90 * time.Second); err != nil; unlock, err = lockRoot() {
			if time.Now().After(end) {
				return errors.New("der Abgleich läuft noch; Aufgabe im Aufgabenplaner deaktivieren und erneut versuchen")
			}
			time.Sleep(500 * time.Millisecond)
		}
	}
	defer unlock()
	if records {
		if err := removeRecords(); err != nil {
			return fmt.Errorf("abgebrochen, der Root-Teil bleibt erhalten: %w", err)
		}
	}
	for _, f := range []string{"dnssync", "lock", "state.json", "stop"} {
		if err := os.Remove(filepath.Join(rootDir(), f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if err := os.Remove(rootDir()); err != nil {
		return err
	}
	fmt.Println("Entfernt. Jetzt noch die Aufgabe im Aufgabenplaner löschen und das Paket deinstallieren.\n" +
		"Removed. Now delete the scheduled task and uninstall the package.")
	if !records {
		fmt.Println("DNS-Einträge bleiben bestehen. / DNS records are kept.")
	}
	return nil
}

func removeRecords() error {
	st, err := loadState()
	if err != nil {
		return err
	}
	s := &samba{}
	if s.tool, err = findTool(); err != nil {
		return err
	}
	if s.conf, s.realm, err = findConf(); err != nil {
		return err
	}
	if err = s.connect(); err != nil {
		return err
	}
	return deleteOwned(s, st, st.save)
}

func deleteOwned(d directory, st *state, save func() error) error {
	keys := make([]string, 0, len(st.Owned))
	for k := range st.Owned {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, k := range keys {
		r := st.Owned[k].record
		cur, err := d.Query(r.Zone, r.Node)
		if err != nil {
			return err
		}
		if slices.Contains(cur, r) {
			if err := d.Delete(r); err != nil {
				return err
			}
			fmt.Println("− " + r.Node + "." + r.Zone + " " + r.Type + " " + r.Value)
		}
		delete(st.Owned, k)
		if err := save(); err != nil {
			return err
		}
	}
	return nil
}

func stopPath() string { return filepath.Join(rootDir(), "stop") }

// shouldStop: Rückbau angefordert oder Programm durch "setup" ersetzt?
func shouldStop(self os.FileInfo) bool {
	if _, err := os.Lstat(stopPath()); err == nil {
		return true
	}
	now, err := os.Stat(filepath.Join(rootDir(), "dnssync"))
	return self != nil && (err != nil || !os.SameFile(self, now))
}

// runCheck: Audit-Lauf auf der Konsole; ändert nie einen DNS-Eintrag.
func runCheck() error {
	if err := needRoot(); err != nil {
		return err
	}
	unlock, err := lockRoot()
	if err != nil {
		return errors.New("erst \"setup\" ausführen, oder es läuft gerade ein Abgleich: " + err.Error())
	}
	defer unlock()
	r := syncOnce(defaultConfig(), nil)
	for _, c := range r.Checks {
		fmt.Printf("%-5s %-8s %s\n", c.State, c.ID, c.Detail)
	}
	fmt.Println()
	for _, x := range r.Rows {
		fmt.Printf("%-16s %-18s %-20s %-9s %s %s\n", x.IP, x.MAC, x.Host, x.Status, x.Reason, x.Detail)
		for _, a := range x.Actions {
			fmt.Printf("    %s %s.%s %s %s\n", a.Op, a.Node, a.Zone, a.Type, a.Value)
		}
	}
	if r.Aborted {
		return errors.New("Prüfung abgebrochen")
	}
	return nil
}
