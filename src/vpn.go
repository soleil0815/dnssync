// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// OpenVPN vergibt seine Adressen selbst, der DHCP-Server kennt sie nicht. Wer
// verbunden ist, schreibt der Server regelmäßig in seine Statusdatei. Gelesen
// wird nur diese Datei; der Verwaltungs-Socket gehört dem VPN Server.

const vpnPrefix = "vpn:"

const vpnMaxAge = 3 * time.Minute

// vpnState ist nil, solange die Verbindungen nicht sicher bekannt sind.
type vpnState struct {
	Net     netip.Prefix
	Clients []lease // MAC = "vpn:<Benutzer>", Expires = verbunden seit
}

var reVPNUser = regexp.MustCompile(`^[^\s=,"'<>][^=,"'<>\x00-\x1f\x7f]{0,63}$`)

func vpnID(user string) string { return vpnPrefix + strings.ToLower(strings.TrimSpace(user)) }

func isVPN(mac string) bool { return strings.HasPrefix(mac, vpnPrefix) }

func vpnConfPath() string {
	if p := os.Getenv("DNSSYNC_VPNCONF"); p != "" {
		return p
	}
	return "/usr/syno/etc/packages/VPNCenter/openvpn/openvpn.conf"
}

func parseVPNConf(r io.Reader) (pool netip.Prefix, status string, err error) {
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		switch f[0] {
		case "server":
			if len(f) < 3 {
				continue
			}
			ip, e := netip.ParseAddr(f[1])
			mask := net.ParseIP(f[2]).To4()
			if e != nil || !ip.Is4() || !ip.IsPrivate() || mask == nil {
				continue
			}
			ones, bits := net.IPMask(mask).Size()
			if bits != 32 || ones < 8 || ones > 30 {
				continue
			}
			pool = netip.PrefixFrom(ip, ones).Masked()
		case "status":
			if len(f) > 1 {
				status = strings.Trim(f[1], `"`)
			}
		}
	}
	if err = sc.Err(); err != nil {
		return
	}
	if !pool.IsValid() || !filepath.IsAbs(status) {
		err = errors.New("OpenVPN: Netz oder Statusdatei nicht gefunden")
	}
	return
}

// parseVPNStatus liest die Formate 2 (Komma) und 3 (Tabulator). Die Spalten
// stehen in der Kopfzeile, weil sie sich je nach OpenVPN-Version unterscheiden.
func parseVPNStatus(b []byte, pool netip.Prefix, now time.Time) ([]lease, error) {
	var out []lease
	col := map[string]int{}
	fresh, end := false, false
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimRight(l, "\r")
		sep := ","
		if strings.Contains(l, "\t") {
			sep = "\t"
		}
		f := strings.Split(l, sep)
		switch {
		case f[0] == "TIME" && len(f) > 2:
			t, err := strconv.ParseInt(f[len(f)-1], 10, 64)
			d := now.Sub(time.Unix(t, 0))
			fresh = err == nil && d < vpnMaxAge && d > -vpnMaxAge
		case f[0] == "HEADER" && len(f) > 2 && f[1] == "CLIENT_LIST":
			for i, n := range f[2:] {
				col[n] = i + 1
			}
		case f[0] == "CLIENT_LIST":
			cn, ok1 := col["Common Name"]
			va, ok2 := col["Virtual Address"]
			si, ok3 := col["Connected Since (time_t)"]
			if !ok1 || !ok2 || !ok3 || len(f) != len(col)+1 {
				continue
			}
			ip, err := netip.ParseAddr(f[va])
			if err != nil || !pool.Contains(ip) || !reVPNUser.MatchString(f[cn]) || f[cn] == "UNDEF" {
				continue
			}
			since, _ := strconv.ParseInt(f[si], 10, 64)
			out = append(out, lease{MAC: vpnID(f[cn]), IP: ip.String(), Expires: max(since, 0)})
		case l == "END":
			end = true
		}
	}
	if !end || len(col) == 0 {
		return nil, errors.New("OpenVPN: Statusdatei unvollständig")
	}
	if !fresh {
		return nil, errors.New("OpenVPN: Statusdatei veraltet, läuft der VPN Server?")
	}
	return out, nil
}

// readRootFile liest eine Datei nur, wenn sie root gehört und sonst niemand sie
// ändern darf. Die Statusdatei liegt in /tmp, wo jeder Dateien anlegen kann.
func readRootFile(p string, limit int64) ([]byte, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || st.Uid != 0 || fi.Mode()&0o022 != 0 || fi.Size() > limit {
		return nil, fmt.Errorf("%s: unerwarteter Besitzer oder unsichere Rechte", p)
	}
	return io.ReadAll(io.LimitReader(f, limit))
}

func readVPN(now time.Time) (*vpnState, error) {
	b, err := os.ReadFile(vpnConfPath())
	if err != nil {
		return nil, err
	}
	pool, status, err := parseVPNConf(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	// OpenVPN schreibt die Datei gerade neu? Dann kurz warten.
	for try := 0; ; try++ {
		var c []lease
		if b, err = readRootFile(status, 4<<20); err == nil {
			if c, err = parseVPNStatus(b, pool, now); err == nil {
				return &vpnState{Net: pool, Clients: c}, nil
			}
		}
		if try == 2 {
			return nil, err
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// recordIP liefert die Adresse, um die es in einem A- oder PTR-Eintrag geht.
func recordIP(r record) netip.Addr {
	if r.Type == "A" {
		ip, _ := netip.ParseAddr(r.Value)
		return ip
	}
	p := strings.Split(strings.TrimSuffix(r.Node+"."+r.Zone, ".in-addr.arpa"), ".")
	if r.Type != "PTR" || len(p) != 4 {
		return netip.Addr{}
	}
	ip, _ := netip.ParseAddr(p[3] + "." + p[2] + "." + p[1] + "." + p[0])
	return ip
}

// vpnGone sucht Macs, deren eigene Einträge noch auf eine VPN-Adresse zeigen,
// obwohl sie dort nicht mehr verbunden sind. OpenVPN vergibt solche Adressen
// schnell neu; der Name würde sonst auf ein fremdes Gerät zeigen.
func (e *engine) vpnGone(rows []row) []row {
	if e.vpn == nil {
		return nil
	}
	known, unsure := map[string]bool{}, map[string]string{}
	for _, r := range rows {
		if r.Status != "skip" || r.Reason == "duplicate" {
			known[r.Host] = true
		} else if r.Reason == "noname" || r.Reason == "vpnmulti" {
			unsure[r.IP] = r.MAC // verbunden, aber gerade nicht erkennbar
		}
	}
	gone := map[string]string{}
	for _, o := range e.st.Owned {
		ip := recordIP(o.record)
		if !e.vpn.Net.Contains(ip) || known[o.Host] {
			continue
		}
		// Schweigt das Gerät an dieser Adresse, bleibt der Eintrag nur, wenn dort
		// noch derselbe Benutzer verbunden ist, über den der Mac bekannt ist.
		if id, ok := unsure[ip.String()]; ok && slices.Contains(e.st.Macs[o.Host], id) {
			continue
		}
		gone[o.Host] = ip.String()
	}
	var out []row
	for host, ip := range gone {
		r := row{IP: ip, Host: host, gone: true}
		e.plan(&r)
		if r.Status != "ok" {
			out = append(out, r)
		}
	}
	return out
}

func (e *engine) planGone(r *row) {
	for k, o := range e.st.Owned {
		if o.Host != r.Host || !e.vpn.Net.Contains(recordIP(o.record)) {
			continue
		}
		cur, err := e.dir.Query(o.Zone, o.Node)
		if err != nil {
			r.Actions, r.Status, r.Reason, r.Detail = nil, "error", "dns", err.Error()
			return
		}
		still := false
		for _, c := range cur {
			still = still || c == o.record
		}
		if still {
			r.Actions = append(r.Actions, action{Op: "del", record: o.record})
		} else {
			delete(e.st.Owned, k)
		}
	}
	r.Status = "ok"
	if len(r.Actions) > 0 {
		sortActions(r.Actions)
		r.Status, r.Reason = "change", "vpngone"
		r.Plan = planID(r)
	}
}
