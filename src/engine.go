// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// Schutzregeln (fest eingebaut, nicht abschaltbar):
//  1. Nur Rechner mit Computerkonto in der Domäne, die ein Mac sind.
//  2. Domänencontroller, die NAS selbst und Windows-Rechner werden nie angefasst,
//     weder ihre Namen noch ihre Adressen.
//  3. Gelöscht wird nur, was DNS Sync selbst angelegt hat. Steht etwas Fremdes
//     im Weg, passiert für diesen Mac gar nichts, bis ein Administrator genau
//     diese Änderung freigibt.
//     Dasselbe gilt, wenn sich ein bekannter Mac plötzlich mit einer anderen
//     MAC-Adresse meldet – sonst könnte sich ein fremdes Gerät als er ausgeben.
//  4. Lässt sich der Schutz nicht sicher bestimmen, bricht der Lauf ab.
//  5. Im Audit-Modus wird nichts geschrieben.

const maxHostsPerRun = 25

type config struct {
	Audit bool              `json:"audit"`
	PTR   bool              `json:"ptr"`
	VPN   bool              `json:"vpn"` // OpenVPN-Verbindungen einbeziehen
	Map   map[string]string `json:"map"` // MAC oder "vpn:<Benutzer>" → Rechnername
}

func defaultConfig() config { return config{Audit: true, PTR: true, Map: map[string]string{}} }

// action ist eine einzelne Änderung.
type action struct {
	Op string `json:"op"` // add | del
	record
	Foreign bool `json:"foreign"` // nicht von DNS Sync angelegt
}

type row struct {
	IP      string   `json:"ip"`
	MAC     string   `json:"mac"`
	Host    string   `json:"host"`
	Source  string   `json:"source"` // map | dhcp | bonjour | cache
	OS      string   `json:"os"`
	Model   string   `json:"model"`
	Status  string   `json:"status"` // ok | change | conflict | done | error | skip
	Reason  string   `json:"reason"`
	Detail  string   `json:"detail"`
	Plan    string   `json:"plan"` // Kennung genau dieser Änderung (für die Freigabe)
	Actions []action `json:"actions"`
	gone    bool     // nicht mehr per VPN verbunden
}

type check struct {
	ID     string `json:"id"`
	State  string `json:"state"` // ok | warn | fail
	Detail string `json:"detail"`
}

type event struct {
	Time int64  `json:"time"`
	Kind string `json:"kind"` // add | del | error | config | approve
	Host string `json:"host"`
	Text string `json:"text"`
}

type result struct {
	Rev     int      `json:"rev"`
	Time    int64    `json:"time"`
	Audit   bool     `json:"audit"`
	Zone    string   `json:"zone"`
	Reverse []string `json:"reverse"`
	Aborted bool     `json:"aborted"`
	Checks  []check  `json:"checks"`
	Rows    []row    `json:"rows"`
	Events  []event  `json:"events"`
}

// state merkt sich der Root-Teil dauerhaft.
type state struct {
	Owned map[string]ownedRec `json:"owned"` // von DNS Sync angelegte Einträge
	Names map[string]seenName `json:"names"` // MAC → zuletzt per Bonjour gemeldeter Name
	Macs  map[string][]string `json:"macs"`  // Rechnername → bestätigte MAC-Adressen
}

type ownedRec struct {
	Host string `json:"host"`
	record
}

type seenName struct {
	Name string `json:"name"`
	Seen int64  `json:"seen"`
}

const nameTTL = 30 * 24 * time.Hour

type engine struct {
	dir      directory
	cfg      config
	approved map[string]bool
	st       *state
	save     func() error // Zustand sichern; vor jeder Änderung
	probe    func(ip string) (mdnsInfo, bool)
	localIPs map[string]bool
	vpn      *vpnState
	ownHost  string
	now      time.Time

	zone     string
	reverse  []string
	accounts map[string]bool
	comps    map[string]*computer
	protIPs  map[string]bool
	res      *result
}

func (e *engine) check(id, st, detail string) {
	e.res.Checks = append(e.res.Checks, check{id, st, detail})
}

func (e *engine) event(kind, host, text string) {
	e.res.Events = append(e.res.Events, event{e.now.Unix(), kind, host, text})
}

// prepare lädt Zonen, Konten und die geschützten Adressen. Schlägt etwas
// davon fehl, wird nichts geändert (Regel 4).
func (e *engine) prepare(realm string) bool {
	zones, err := e.dir.Zones()
	if err != nil {
		e.check("dns", "fail", err.Error())
		return false
	}
	for _, z := range zones {
		if z == realm {
			e.zone = z
		}
		if strings.HasSuffix(z, ".in-addr.arpa") {
			e.reverse = append(e.reverse, z)
		}
	}
	if e.zone == "" {
		e.check("dns", "fail", realm)
		return false
	}
	sort.Strings(e.reverse)
	e.res.Zone, e.res.Reverse = e.zone, e.reverse
	e.check("dns", "ok", e.zone)
	if !e.cfg.PTR {
		e.check("reverse", "ok", "–")
	} else if len(e.reverse) == 0 {
		e.check("reverse", "warn", "")
	} else {
		e.check("reverse", "ok", strings.Join(e.reverse, ", "))
	}
	if e.accounts, err = e.dir.Accounts(); err != nil || len(e.accounts) == 0 {
		e.check("ad", "fail", errText(err))
		return false
	}
	e.check("ad", "ok", fmt.Sprint(len(e.accounts)))

	// Am Zonennamen selbst stehen die Adressen aller Domänencontroller.
	apex, err := e.dir.Query(e.zone, "@")
	e.protIPs = map[string]bool{}
	for ip := range e.localIPs {
		e.protIPs[ip] = true
	}
	n := 0
	for _, r := range apex {
		if r.Type == "A" {
			e.protIPs[r.Value] = true
			n++
		}
	}
	if err != nil || n == 0 {
		e.check("protect", "fail", errText(err))
		return false
	}
	var ips []string
	for ip := range e.protIPs {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	e.check("protect", "ok", strings.Join(ips, ", "))
	return true
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// computerFor sucht das Computerkonto zu einem Rechnernamen. Kontonamen
// sind auf 15 Zeichen gekürzt; dann muss der volle DNS-Name passen.
func (e *engine) computerFor(host string) (*computer, error) {
	if c, ok := e.comps[host]; ok {
		return c, nil
	}
	acc := host
	if !e.accounts[acc] {
		if len(host) <= 15 || !e.accounts[host[:15]] {
			return nil, nil
		}
		acc = host[:15]
	}
	c, err := e.dir.Computer(acc)
	if err != nil {
		return nil, err
	}
	if acc != host && cleanHost(c.DNSName) != host {
		return nil, nil
	}
	e.comps[host] = &c
	return &c, nil
}

func isWindows(os string) bool { return strings.Contains(strings.ToLower(os), "windows") }

func isMacOS(os string) bool {
	o := strings.ToLower(os)
	return strings.Contains(o, "macos") || strings.Contains(o, "mac os") || strings.Contains(o, "os x")
}

var reMacModel = regexp.MustCompile(`^(i?Mac|MacBook|Macmini|MacPro|iMacPro)`)

// classify entscheidet, ob ein Gerät überhaupt in Frage kommt (Regeln 1 und 2).
func (e *engine) classify(r *row) {
	skip := func(reason string) { r.Status, r.Reason = "skip", reason }
	if e.protIPs[r.IP] {
		skip("protected")
		return
	}
	if r.Host == "" {
		skip("noname")
		return
	}
	if r.Host == e.ownHost {
		skip("protected")
		return
	}
	c, err := e.computerFor(r.Host)
	if err != nil {
		r.Status, r.Reason, r.Detail = "error", "ad", err.Error()
		return
	}
	if c == nil {
		skip("notdomain")
		return
	}
	r.OS = c.OS
	switch {
	case c.DC:
		skip("protected")
	case isWindows(c.OS):
		skip("windows")
	case isMacOS(c.OS), c.OS == "" && reMacModel.MatchString(r.Model):
	default:
		skip("notmac")
	}
}

// ptrFor liefert Zone und Knoten des Rückwärtseintrags (längste passende Zone).
func (e *engine) ptrFor(ip string) (zone, node string) {
	full := strings.TrimSuffix(reverseName(netip.MustParseAddr(ip)), ".")
	for _, z := range e.reverse {
		if strings.HasSuffix(full, "."+z) && len(z) > len(zone) {
			zone, node = z, strings.TrimSuffix(full, "."+z)
		}
	}
	return
}

// plan vergleicht Soll und Ist für einen Mac und füllt Status und Änderungen.
func (e *engine) plan(r *row) {
	r.Actions, r.Plan, r.Status, r.Reason, r.Detail = nil, "", "", "", ""
	if r.gone {
		e.planGone(r)
		return
	}
	fail := func(err error) { r.Actions, r.Status, r.Reason, r.Detail = nil, "error", "dns", err.Error() }
	var adds, dels []action
	seen := map[string]bool{}
	add := func(op string, rec record) {
		if seen[rec.key()] {
			return
		}
		seen[rec.key()] = true
		_, own := e.st.Owned[rec.key()]
		a := action{Op: op, record: rec, Foreign: op == "del" && !own}
		if op == "add" {
			adds = append(adds, a)
		} else {
			dels = append(dels, a)
		}
	}
	fqdn := r.Host + "." + e.zone

	cur, err := e.dir.Query(e.zone, r.Host)
	if err != nil {
		fail(err)
		return
	}
	want, have := record{e.zone, r.Host, "A", r.IP}, false
	exists := map[string]bool{}
	for _, c := range cur {
		exists[c.key()] = true
		switch {
		case c.Type == "CNAME":
			r.Status, r.Reason, r.Detail = "skip", "cname", c.Value
			return
		case c == want:
			have = true
		case c.Type == "A":
			add("del", c)
		}
	}
	if !have {
		add("add", want)
	}

	if e.cfg.PTR {
		if zone, node := e.ptrFor(r.IP); zone != "" {
			cur, err := e.dir.Query(zone, node)
			if err != nil {
				fail(err)
				return
			}
			want, have := record{zone, node, "PTR", fqdn}, false
			for _, c := range cur {
				exists[c.key()] = true
				switch {
				case c.Type == "CNAME":
					r.Status, r.Reason, r.Detail = "skip", "cname", c.Value
					return
				case c == want:
					have = true
				case c.Type == "PTR":
					// Zeigt der Eintrag auf einen geschützten Rechner, ist Schluss –
					// auch mit Freigabe.
					prot, err := e.protectedName(c.Value)
					if err != nil {
						fail(err)
						return
					}
					if prot {
						r.Status, r.Reason, r.Detail = "skip", "ptrprotected", c.Value
						return
					}
					add("del", c)
				}
			}
			if !have {
				add("add", want)
			}
		}
	}

	// Eigene Reste dieses Macs, z. B. der PTR an seiner früheren Adresse.
	zone, node := e.ptrFor(r.IP)
	for k, o := range e.st.Owned {
		if o.Host != r.Host || exists[k] {
			continue
		}
		if o.record == (record{e.zone, r.Host, "A", r.IP}) || (o.Type == "PTR" && o.Zone == zone && o.Node == node) {
			delete(e.st.Owned, k) // jemand hat ihn von Hand entfernt
			continue
		}
		cur, err := e.dir.Query(o.Zone, o.Node)
		if err != nil {
			fail(err)
			return
		}
		still := false
		for _, c := range cur {
			still = still || c == o.record
		}
		if still {
			add("del", o.record)
		} else {
			delete(e.st.Owned, k)
		}
	}

	sortActions(dels)
	r.Actions = append(adds, dels...)
	if len(r.Actions) == 0 {
		r.Status = "ok"
		if len(e.st.Macs[r.Host]) == 0 {
			e.st.Macs[r.Host] = []string{r.MAC}
		}
		return
	}
	r.Status = "change"
	if r.Source != "map" && len(e.st.Macs[r.Host]) > 0 && !slices.Contains(e.st.Macs[r.Host], r.MAC) {
		r.Status, r.Reason = "conflict", "newmac"
		if isVPN(r.MAC) {
			r.Reason = "newvpn"
		}
	}
	for _, a := range r.Actions {
		if a.Foreign && r.Status != "conflict" {
			r.Status, r.Reason = "conflict", "foreign"
		}
	}
	r.Plan = planID(r)
}

func sortActions(a []action) {
	sort.Slice(a, func(i, j int) bool { return a[i].key() < a[j].key() })
}

// planID kennzeichnet genau diese Änderung; eine Freigabe gilt nur für sie.
func planID(r *row) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s|%s\n", r.Host, r.IP, r.MAC)
	for _, a := range r.Actions {
		fmt.Fprintf(h, "%s|%s|%v\n", a.Op, a.key(), a.Foreign)
	}
	return hex.EncodeToString(h.Sum(nil))[:24]
}

// protectedName: Zeigt ein Eintrag auf die NAS, einen Domänencontroller oder
// einen Windows-Server?
func (e *engine) protectedName(fqdn string) (bool, error) {
	host := cleanHost(fqdn)
	if fqdn == e.zone || host == e.ownHost {
		return true, nil
	}
	if host == "" || !strings.HasSuffix(fqdn, "."+e.zone) {
		return false, nil
	}
	recs, err := e.dir.Query(e.zone, host)
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.Type == "A" && e.protIPs[r.Value] {
			return true, nil
		}
	}
	c, err := e.computerFor(host)
	if err != nil || c == nil {
		return false, err
	}
	return c.DC || isWindows(c.OS) && strings.Contains(strings.ToLower(c.OS), "server"), nil
}

// execute führt die geplanten Änderungen eines Macs aus. Unmittelbar davor
// wird neu geplant: Hat sich etwas geändert, passiert nichts.
func (e *engine) execute(r *row) {
	id := r.Plan
	e.plan(r)
	if r.Plan != id || r.Status == "error" || r.Status == "skip" {
		if r.Status != "error" && r.Status != "skip" && r.Status != "ok" {
			r.Status, r.Reason = "error", "changed"
		}
		return
	}
	if e.cfg.Audit || r.Status == "conflict" && !e.approved[id] {
		return // Regeln 3 und 5
	}
	for _, a := range r.Actions {
		var err error
		if a.Op == "add" {
			// erst merken, dann anlegen: So bleibt kein eigener Eintrag herrenlos
			e.st.Owned[a.key()] = ownedRec{r.Host, a.record}
			if err = e.save(); err == nil {
				err = e.dir.Add(a.record)
			}
			if err != nil {
				delete(e.st.Owned, a.key())
			}
		} else {
			if err = e.dir.Delete(a.record); err == nil {
				delete(e.st.Owned, a.key())
			}
		}
		if e2 := e.save(); err == nil {
			err = e2
		}
		if err != nil {
			r.Status, r.Reason, r.Detail = "error", "write", err.Error()
			e.event("error", r.Host, err.Error())
			return
		}
		e.event(a.Op, r.Host, a.Node+"."+a.Zone+" "+a.Type+" "+a.Value)
	}
	if !r.gone && !slices.Contains(e.st.Macs[r.Host], r.MAC) {
		e.st.Macs[r.Host] = append(e.st.Macs[r.Host], r.MAC)
	}
	r.Status, r.Reason = "done", ""
}

// name bestimmt den Rechnernamen eines Geräts.
func (e *engine) name(l lease, live mdnsInfo, answered bool) (host, source string) {
	if isVPN(l.MAC) {
		// Der Benutzername sagt nicht, welches Gerät es ist. Es zählt, was das
		// Gerät selbst antwortet; die Zuordnung hilft nur, wenn es schweigt.
		if answered {
			return live.Name, "bonjour"
		}
		if n := cleanHost(e.cfg.Map[l.MAC]); n != "" {
			return n, "map"
		}
		return "", ""
	}
	if n := cleanHost(e.cfg.Map[l.MAC]); n != "" {
		return n, "map"
	}
	if l.Name != "" && (e.accounts[l.Name] || len(l.Name) > 15 && e.accounts[l.Name[:15]]) {
		return l.Name, "dhcp"
	}
	if answered {
		return live.Name, "bonjour"
	}
	if s, ok := e.st.Names[l.MAC]; ok && l.Name == "" && e.now.Sub(time.Unix(s.Seen, 0)) < nameTTL {
		return s.Name, "cache"
	}
	if l.Name != "" {
		return l.Name, "dhcp"
	}
	return "", ""
}

func (e *engine) run(leases []lease, live map[string]mdnsInfo) {
	var cand []*row
	if e.vpn != nil {
		leases = append(slices.Clone(leases), e.vpn.Clients...)
	}
	sessions := map[string]int{}
	for _, l := range leases {
		sessions[l.MAC]++
	}
	rows := make([]row, len(leases))
	for i, l := range leases {
		info, ok := live[l.IP]
		if ok && !isVPN(l.MAC) {
			e.st.Names[l.MAC] = seenName{info.Name, e.now.Unix()}
		}
		r := &rows[i]
		r.IP, r.MAC, r.Model = l.IP, l.MAC, info.Model
		r.Host, r.Source = e.name(l, info, ok)
		if isVPN(l.MAC) && r.Source == "map" && sessions[l.MAC] > 1 {
			r.Status, r.Reason = "skip", "vpnmulti" // welches Gerät ist der Mac?
		} else {
			e.classify(r)
		}
		if r.Status == "" {
			cand = append(cand, r)
		}
	}
	for m, s := range e.st.Names {
		if e.now.Sub(time.Unix(s.Seen, 0)) >= nameTTL {
			delete(e.st.Names, m)
		}
	}

	// Ein Mac mit WLAN und Kabel hat zwei Leases: genau eine gewinnt.
	byHost := map[string][]*row{}
	for _, r := range cand {
		byHost[r.Host] = append(byHost[r.Host], r)
	}
	exp := map[string]int64{}
	for _, l := range leases {
		exp[l.IP] = l.Expires
	}
	for host, rs := range byHost {
		if len(rs) < 2 {
			continue
		}
		cur, err := e.dir.Query(e.zone, host)
		best, score := rs[0], int64(-1)
		for _, r := range rs {
			s := exp[r.IP] // zuletzt verlängert; 0 = unbegrenzt
			if inA(cur, r.IP) {
				s += 1 << 50
			}
			// Zu Hause erreichbar schlägt VPN, VPN schlägt eine alte Lease
			if isVPN(r.MAC) {
				s += 1 << 51
			} else if _, ok := live[r.IP]; ok {
				s += 1 << 52
			}
			if s > score {
				best, score = r, s
			}
		}
		for _, r := range rs {
			if err != nil {
				r.Status, r.Reason, r.Detail = "error", "dns", err.Error()
			} else if r != best {
				r.Status, r.Reason, r.Detail = "skip", "duplicate", best.IP
			}
		}
	}

	gone := e.vpnGone(rows)
	for i := range gone {
		cand = append(cand, &gone[i])
	}
	changed := 0
	for _, r := range cand {
		if r.Status != "" && !r.gone {
			continue
		}
		e.plan(r)
		if e.cfg.Audit || r.Status == "ok" || r.Status == "error" || r.Status == "skip" {
			continue
		}
		if r.Status == "conflict" && !e.approved[r.Plan] {
			continue
		}
		if changed++; changed > maxHostsPerRun {
			r.Reason = "limit"
			continue
		}
		e.execute(r)
	}
	rows = append(rows, gone...)
	for i := range rows {
		if rows[i].Actions == nil {
			rows[i].Actions = []action{}
		}
	}
	e.res.Rows = rows
}

func inA(recs []record, ip string) bool {
	for _, r := range recs {
		if r.Type == "A" && r.Value == ip {
			return true
		}
	}
	return false
}
