// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type lease struct {
	MAC, IP, Name string
	Expires       int64 // 0 = unbegrenzt
}

// parseLeases liest das dnsmasq-Format des Synology-DHCP-Servers:
//
//	<Ablauf> <MAC> <IP> <Name|*> <Client-ID|*> [<Schnittstelle>]
//
// Namen stammen von fremden Geräten; ungültige gelten als "kein Name".
func parseLeases(r io.Reader, now time.Time) []lease {
	byIP := map[string]lease{}
	sc := bufio.NewScanner(io.LimitReader(r, 4<<20))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		exp, err := strconv.ParseInt(f[0], 10, 64)
		if err != nil || exp < 0 || (exp != 0 && exp < now.Unix()) {
			continue
		}
		mac, err := net.ParseMAC(f[1])
		if err != nil || len(mac) != 6 {
			continue
		}
		ip, err := netip.ParseAddr(f[2])
		if err != nil || !ip.Is4() || !ip.IsPrivate() {
			continue
		}
		l := lease{MAC: mac.String(), IP: ip.String(), Name: cleanHost(f[3]), Expires: exp}
		if old, ok := byIP[l.IP]; ok && old.Expires > l.Expires && l.Expires != 0 {
			continue
		}
		byIP[l.IP] = l
	}
	out := make([]lease, 0, len(byIP))
	for _, l := range byIP {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool {
		return netip.MustParseAddr(out[i].IP).Less(netip.MustParseAddr(out[j].IP))
	})
	return out
}

var reHost = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// cleanHost liefert den kleingeschriebenen Rechnernamen ohne Domäne
// oder "", wenn er kein gültiger DNS-Name ist.
func cleanHost(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	if !reHost.MatchString(s) {
		return ""
	}
	return s
}

func leaseGlobs() []string {
	if g := os.Getenv("DNSSYNC_LEASES"); g != "" {
		return []string{g}
	}
	return []string{"/etc/dhcpd/dhcpd.conf.leases", "/etc/dhcpd/*.leases"}
}

func readLeases(now time.Time) (ls []lease, path string, err error) {
	err = os.ErrNotExist
	for _, g := range leaseGlobs() {
		m, _ := filepath.Glob(g)
		for _, p := range m {
			f, e := os.Open(p)
			if e != nil {
				err = e
				continue
			}
			ls = parseLeases(f, now)
			f.Close()
			return ls, p, nil
		}
	}
	return nil, "", err
}
