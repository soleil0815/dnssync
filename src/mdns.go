// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"dnssync/dnsmessage"
)

type mdnsInfo struct {
	Name  string `json:"name"`  // Rechnername ohne .local
	Model string `json:"model"` // z. B. Mac17,5
}

func reverseName(ip netip.Addr) string {
	b := ip.As4()
	return net.IPv4(b[3], b[2], b[1], b[0]).String() + ".in-addr.arpa."
}

func buildQuery(name string, typ dnsmessage.Type, recurse bool) (uint16, []byte, error) {
	var idb [2]byte
	if _, err := rand.Read(idb[:]); err != nil {
		return 0, nil, err
	}
	id := binary.BigEndian.Uint16(idb[:])
	n, err := dnsmessage.NewName(name)
	if err != nil {
		return 0, nil, err
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: recurse},
		Questions: []dnsmessage.Question{{Name: n, Type: typ, Class: dnsmessage.ClassINET}}}
	b, err := m.Pack()
	return id, b, err
}

// parseMDNS wertet eine Antwort auf die Rückwärtsanfrage aus.
func parseMDNS(b []byte, id uint16, rev string) (mdnsInfo, bool) {
	var m dnsmessage.Message
	if m.Unpack(b) != nil || !m.Response || (m.ID != id && m.ID != 0) {
		return mdnsInfo{}, false
	}
	var info mdnsInfo
	for _, r := range m.Answers {
		p, ok := r.Body.(*dnsmessage.PTRResource)
		if !ok || !strings.EqualFold(r.Header.Name.String(), rev) {
			continue
		}
		t := strings.ToLower(p.PTR.String())
		if strings.HasSuffix(t, ".local.") && strings.Count(t, ".") == 2 {
			info.Name = cleanHost(t)
		}
	}
	for _, r := range append(m.Additionals, m.Answers...) {
		t, ok := r.Body.(*dnsmessage.TXTResource)
		if !ok || !strings.HasSuffix(strings.ToLower(r.Header.Name.String()), "._device-info._tcp.local.") {
			continue
		}
		for _, s := range t.TXT {
			if v, ok := strings.CutPrefix(s, "model="); ok && len(v) <= 40 {
				info.Model = printable(v)
			}
		}
	}
	return info, info.Name != ""
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r > 126 {
			return -1
		}
		return r
	}, s)
}

// mdnsLookup fragt ein Gerät per Bonjour nach seinem Namen – direkt und über
// die Multicast-Adresse. Es zählt nur eine Antwort von genau dieser Adresse.
func mdnsLookup(ipStr string, wait time.Duration) (mdnsInfo, error) {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil || !ip.Is4() || !ip.IsPrivate() {
		return mdnsInfo{}, errors.New("address")
	}
	rev := reverseName(ip)
	id, q, err := buildQuery(rev, dnsmessage.TypePTR, false)
	if err != nil {
		return mdnsInfo{}, err
	}
	local := localAddrFor(ip)
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: local})
	if err != nil {
		return mdnsInfo{}, err
	}
	defer c.Close()
	if local != nil {
		if rc, err := c.SyscallConn(); err == nil {
			var a [4]byte
			copy(a[:], local.To4())
			rc.Control(func(fd uintptr) {
				syscall.SetsockoptInet4Addr(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, a)
			})
		}
	}
	buf := make([]byte, 9000)
	for try := 0; try < 2; try++ {
		c.WriteToUDPAddrPort(q, netip.AddrPortFrom(ip, 5353))
		c.WriteToUDPAddrPort(q, netip.MustParseAddrPort("224.0.0.251:5353"))
		c.SetReadDeadline(time.Now().Add(wait / 2))
		for {
			n, from, err := c.ReadFromUDPAddrPort(buf)
			if err != nil {
				break
			}
			if from.Addr().Unmap() != ip || from.Port() != 5353 {
				continue
			}
			if info, ok := parseMDNS(buf[:n], id, rev); ok {
				return info, nil
			}
		}
	}
	return mdnsInfo{}, errors.New("noanswer")
}

// localAddrFor: eigene Adresse in dem Netz, in dem das Gerät steht.
func localAddrFor(ip netip.Addr) net.IP {
	c, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 5353)))
	if err != nil {
		return nil
	}
	defer c.Close()
	return c.LocalAddr().(*net.UDPAddr).IP
}

// dnsAsk fragt den DNS-Server der NAS, so wie es jeder Client täte.
func dnsAsk(name string, typ dnsmessage.Type) ([]string, error) {
	id, q, err := buildQuery(strings.TrimSuffix(name, ".")+".", typ, true)
	if err != nil {
		return nil, err
	}
	server := "127.0.0.1:53"
	for try := 0; try < 2; try++ {
		var c net.Conn
		if c, err = net.DialTimeout("udp4", server, 2*time.Second); err != nil {
			return nil, err
		}
		c.SetDeadline(time.Now().Add(2 * time.Second))
		c.Write(q)
		buf := make([]byte, 4096)
		var n int
		n, err = c.Read(buf)
		c.Close()
		if err != nil {
			continue
		}
		var m dnsmessage.Message
		if e := m.Unpack(buf[:n]); e != nil || m.ID != id {
			err = errors.New("dns reply")
			continue
		}
		if m.RCode != dnsmessage.RCodeSuccess && m.RCode != dnsmessage.RCodeNameError {
			return nil, errors.New("dns: " + m.RCode.String())
		}
		var out []string
		for _, r := range m.Answers {
			switch b := r.Body.(type) {
			case *dnsmessage.AResource:
				out = append(out, netip.AddrFrom4(b.A).String())
			case *dnsmessage.PTRResource:
				out = append(out, strings.ToLower(strings.TrimSuffix(b.PTR.String(), ".")))
			}
		}
		return out, nil
	}
	return nil, err
}
