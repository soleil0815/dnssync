// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	tz  = "test.lan"
	trz = "0.168.192.in-addr.arpa"
)

type fakeDir struct {
	recs   map[string]record
	comps  map[string]computer
	writes []string
	failQ  bool
}

func (f *fakeDir) Zones() ([]string, error) { return []string{tz, "_msdcs." + tz, trz}, nil }
func (f *fakeDir) Query(z, n string) ([]record, error) {
	if f.failQ {
		return nil, errors.New("kaputt")
	}
	var o []record
	for _, r := range f.recs {
		if r.Zone == z && r.Node == n {
			o = append(o, r)
		}
	}
	slices.SortFunc(o, func(a, b record) int { return strings.Compare(a.key(), b.key()) })
	return o, nil
}
func (f *fakeDir) Add(r record) error {
	if err := checkRecord(r); err != nil {
		return err
	}
	f.recs[r.key()] = r
	f.writes = append(f.writes, "add "+r.key())
	return nil
}
func (f *fakeDir) Delete(r record) error {
	if err := checkRecord(r); err != nil {
		return err
	}
	delete(f.recs, r.key())
	f.writes = append(f.writes, "del "+r.key())
	return nil
}
func (f *fakeDir) Accounts() (map[string]bool, error) {
	m := map[string]bool{}
	for k := range f.comps {
		m[k] = true
	}
	return m, nil
}
func (f *fakeDir) Computer(a string) (computer, error) {
	c, ok := f.comps[a]
	if !ok {
		return c, errors.New("fehlt")
	}
	return c, nil
}

func (f *fakeDir) put(z, n, t, v string) { r := record{z, n, t, v}; f.recs[r.key()] = r }
func (f *fakeDir) has(z, n, t, v string) bool {
	_, ok := f.recs[record{z, n, t, v}.key()]
	return ok
}

func newFake() *fakeDir {
	f := &fakeDir{recs: map[string]record{}, comps: map[string]computer{
		"nas":             {Account: "nas", OS: "Samba", DC: true},
		"dc2":             {Account: "dc2", OS: "Windows Server 2022", DC: true},
		"srv":             {Account: "srv", OS: "Windows Server 2022"},
		"mac2":            {Account: "mac2", OS: "macOS"},
		"mac3":            {Account: "mac3", OS: "Mac OS X"},
		"leer":            {Account: "leer"},
		"pc1":             {Account: "pc1", OS: "Windows 11 Pro"},
		"linux1":          {Account: "linux1", OS: "Debian"},
		"beispiel-macboo": {Account: "beispiel-macboo", OS: "macOS", DNSName: "beispiel-macbook-pro.test.lan"},
	}}
	f.put(tz, "@", "A", "192.168.0.10")
	f.put(tz, "@", "A", "192.168.0.11")
	f.put(tz, "nas", "A", "192.168.0.10")
	f.put(tz, "dc2", "A", "192.168.0.11")
	f.put(tz, "srv", "A", "192.168.0.20")
	return f
}

type sim struct {
	t    *testing.T
	dir  *fakeDir
	st   *state
	cfg  config
	appr map[string]bool
	vpn  *vpnState
}

func newSim(t *testing.T) *sim {
	c := defaultConfig()
	c.Audit = false
	return &sim{t, newFake(), &state{map[string]ownedRec{}, map[string]seenName{}, map[string][]string{}}, c, map[string]bool{}, nil}
}

func (s *sim) run(live map[string]mdnsInfo, ls ...lease) map[string]row {
	s.t.Helper()
	res := &result{}
	e := &engine{dir: s.dir, cfg: s.cfg, approved: s.appr, st: s.st, save: func() error { return nil }, res: res,
		now: time.Now(), comps: map[string]*computer{}, localIPs: map[string]bool{"192.168.0.10": true}, ownHost: "nas", vpn: s.vpn}
	if !e.prepare(tz) {
		return nil
	}
	e.run(ls, live)
	out := map[string]row{}
	for _, r := range res.Rows {
		out[r.IP] = r
	}
	return out
}

const mA, mB = "02:00:5e:00:00:01", "02:00:5e:00:00:02"

func l(mac, ip, name string) lease { return lease{mac, ip, name, time.Now().Unix() + 3600} }

func bon(ip, name string) map[string]mdnsInfo { return map[string]mdnsInfo{ip: {name, "Mac17,5"}} }

func TestNewMacViaBonjour(t *testing.T) {
	s := newSim(t)
	r := s.run(bon("192.168.0.112", "mac3"), l(mA, "192.168.0.112", ""))["192.168.0.112"]
	if r.Status != "done" || !s.dir.has(tz, "mac3", "A", "192.168.0.112") || !s.dir.has(trz, "112", "PTR", "mac3.test.lan") {
		t.Fatalf("%+v %v", r, s.dir.writes)
	}
	// Zweiter Lauf: nichts mehr zu tun
	n := len(s.dir.writes)
	if r := s.run(nil, l(mA, "192.168.0.112", ""))["192.168.0.112"]; r.Status != "ok" || r.Source != "cache" || len(s.dir.writes) != n {
		t.Fatalf("%+v", r)
	}
	// Neue Adresse: eigene Einträge wandern mit, auch der alte PTR
	if r := s.run(nil, l(mA, "192.168.0.150", ""))["192.168.0.150"]; r.Status != "done" {
		t.Fatalf("%+v", r)
	}
	if s.dir.has(tz, "mac3", "A", "192.168.0.112") || s.dir.has(trz, "112", "PTR", "mac3.test.lan") || !s.dir.has(trz, "150", "PTR", "mac3.test.lan") || len(s.st.Owned) != 2 {
		t.Fatal(s.dir.recs, s.st.Owned)
	}
	// Mac aus: Einträge bleiben stehen
	n = len(s.dir.writes)
	s.run(nil)
	if len(s.dir.writes) != n {
		t.Fatal("ohne Lease geändert")
	}
}

func TestAuditNeverWrites(t *testing.T) {
	s := newSim(t)
	s.cfg = defaultConfig()
	r := s.run(bon("192.168.0.112", "mac3"), l(mA, "192.168.0.112", ""))["192.168.0.112"]
	if r.Status != "change" || len(r.Actions) != 2 || len(s.dir.writes) != 0 {
		t.Fatalf("%+v %v", r, s.dir.writes)
	}
	s.dir.put(tz, "mac3", "A", "192.168.0.99")
	r = s.run(bon("192.168.0.112", "mac3"), l(mA, "192.168.0.112", ""))["192.168.0.112"]
	s.appr[r.Plan] = true
	s.run(bon("192.168.0.112", "mac3"), l(mA, "192.168.0.112", ""))
	if len(s.dir.writes) != 0 {
		t.Fatal("Audit hat trotz Freigabe geschrieben")
	}
}

func TestForeignNeedsApproval(t *testing.T) {
	s := newSim(t)
	s.dir.put(tz, "mac2", "A", "192.168.0.50") // von Hand angelegt
	s.dir.put(trz, "179", "PTR", "altes-geraet.test.lan")
	ls := l(mA, "192.168.0.179", "mac2")
	r := s.run(nil, ls)["192.168.0.179"]
	if r.Status != "conflict" || r.Reason != "foreign" || len(s.dir.writes) != 0 {
		t.Fatalf("%+v %v", r, s.dir.writes)
	}
	s.appr["ffffffffffffffffffffffff"] = true // falsche Freigabe
	if s.run(nil, ls); len(s.dir.writes) != 0 {
		t.Fatal("falsche Freigabe wirkte")
	}
	s.appr[r.Plan] = true
	if r = s.run(nil, ls)["192.168.0.179"]; r.Status != "done" || s.dir.has(tz, "mac2", "A", "192.168.0.50") || s.dir.has(trz, "179", "PTR", "altes-geraet.test.lan") {
		t.Fatalf("%+v", r)
	}
}

func TestProtected(t *testing.T) {
	s := newSim(t)
	before := len(s.dir.recs)
	got := s.run(map[string]mdnsInfo{"192.168.0.31": {"nas", "Mac1,1"}, "192.168.0.32": {"dc2", "Mac1,1"}},
		l("02:00:5e:00:00:11", "192.168.0.31", ""),     // gibt sich als NAS aus
		l("02:00:5e:00:00:12", "192.168.0.32", ""),     // gibt sich als DC aus
		l("02:00:5e:00:00:13", "192.168.0.11", "mac3"), // Mac auf DC-Adresse
		l("02:00:5e:00:00:14", "192.168.0.10", "mac2"), // Mac auf NAS-Adresse
		l("02:00:5e:00:00:15", "192.168.0.33", "pc1"),
		l("02:00:5e:00:00:16", "192.168.0.34", "srv"),
		l("02:00:5e:00:00:17", "192.168.0.35", "linux1"),
		l("02:00:5e:00:00:18", "192.168.0.36", "waschmaschine"),
		l("02:00:5e:00:00:19", "192.168.0.37", ""))
	want := map[string]string{"31": "protected", "32": "protected", "11": "protected", "10": "protected",
		"33": "windows", "34": "windows", "35": "notmac", "36": "notdomain", "37": "noname"}
	for k, w := range want {
		if r := got["192.168.0."+k]; r.Status != "skip" || r.Reason != w {
			t.Errorf(".%s: %s/%s, erwartet %s", k, r.Status, r.Reason, w)
		}
	}
	if len(s.dir.writes) != 0 || len(s.dir.recs) != before {
		t.Fatal(s.dir.writes)
	}
	// PTR eines Servers an der Adresse: auch mit Freigabe tabu
	for _, name := range []string{"nas", "dc2", "srv"} {
		s.dir.put(trz, "40", "PTR", name+".test.lan")
		if r := s.run(nil, l(mA, "192.168.0.40", "mac2"))["192.168.0.40"]; r.Reason != "ptrprotected" {
			t.Errorf("%s: %+v", name, r)
		}
		delete(s.dir.recs, record{trz, "40", "PTR", name + ".test.lan"}.key())
	}
	s.dir.put(tz, "mac2", "CNAME", "nas.test.lan")
	if r := s.run(nil, l(mA, "192.168.0.41", "mac2"))["192.168.0.41"]; r.Reason != "cname" {
		t.Errorf("%+v", r)
	}
	if len(s.dir.writes) != 0 {
		t.Fatal(s.dir.writes)
	}
}

func TestImpostorNeedsApproval(t *testing.T) {
	s := newSim(t)
	s.run(nil, l(mA, "192.168.0.112", "mac3"))
	n := len(s.dir.writes)
	r := s.run(nil, l(mB, "192.168.0.66", "mac3"))["192.168.0.66"]
	if r.Status != "conflict" || r.Reason != "newmac" || len(s.dir.writes) != n {
		t.Fatalf("%+v", r)
	}
	s.appr[r.Plan] = true
	if r = s.run(nil, l(mB, "192.168.0.66", "mac3"))["192.168.0.66"]; r.Status != "done" {
		t.Fatalf("%+v", r)
	}
	s.appr = map[string]bool{}
	if r = s.run(nil, l(mA, "192.168.0.112", "mac3"))["192.168.0.112"]; r.Status != "done" {
		t.Fatalf("beide MACs bestätigt, trotzdem: %+v", r)
	}
}

func TestDuplicateLongMapEmptyOS(t *testing.T) {
	s := newSim(t)
	got := s.run(bon("192.168.0.61", "mac3"), l(mA, "192.168.0.60", "mac3"), l(mB, "192.168.0.61", ""))
	if got["192.168.0.60"].Reason != "duplicate" || got["192.168.0.61"].Status != "done" {
		t.Errorf("%+v", got)
	}
	if r := s.run(nil, l("02:00:5e:00:00:03", "192.168.0.62", "beispiel-macbook-pro"))["192.168.0.62"]; r.Status != "done" {
		t.Errorf("langer Name: %+v", r)
	}
	if r := s.run(nil, l("02:00:5e:00:00:04", "192.168.0.63", "leer"))["192.168.0.63"]; r.Reason != "notmac" {
		t.Errorf("ohne OS und Modell: %+v", r)
	}
	if r := s.run(bon("192.168.0.63", "leer"), l("02:00:5e:00:00:04", "192.168.0.63", ""))["192.168.0.63"]; r.Status != "done" {
		t.Errorf("ohne OS, aber Mac-Modell: %+v", r)
	}
	s.cfg.Map = map[string]string{"02:00:5e:00:00:05": "mac2"}
	if r := s.run(nil, l("02:00:5e:00:00:05", "192.168.0.64", "irgendwas"))["192.168.0.64"]; r.Status != "done" || r.Source != "map" {
		t.Errorf("Zuordnung: %+v", r)
	}
}

func TestAbortsWhenUnsure(t *testing.T) {
	s := newSim(t)
	s.dir.failQ = true
	if s.run(nil, l(mA, "192.168.0.112", "mac3")) != nil {
		t.Error("lief trotz Fehler")
	}
	s = newSim(t)
	for k, r := range s.dir.recs {
		if r.Node == "@" {
			delete(s.dir.recs, k)
		}
	}
	if s.run(nil, l(mA, "192.168.0.112", "mac3")) != nil || len(s.dir.writes) != 0 {
		t.Error("lief ohne bekannte Domänencontroller")
	}
}

func TestLeases(t *testing.T) {
	now := time.Unix(1798100000, 0)
	in := `1798182111 02:00:00:00:01:01 192.168.0.113 repeater 01:02:00:00:00:01:01 ovs_eth0
1798136594 02:00:00:00:01:02 192.168.0.109 * 01:02:00:00:00:01:02 ovs_eth0
1798181086 02:00:00:00:01:03 192.168.0.106 SWITCH1 * ovs_eth0
1798133798 02:00:00:00:01:04 192.168.0.179 mac2 01:02:00:00:00:01:04 ovs_eth0
0 02:00:00:00:01:05 192.168.0.180 --delete *
5 02:00:00:00:01:06 192.168.0.181 abgelaufen *
1798133798 02:00:00:00:01:07 8.8.8.8 boese *
duid 00:01
kaputt`
	ls := parseLeases(strings.NewReader(in), now)
	if len(ls) != 5 || ls[0].IP != "192.168.0.106" || ls[0].Name != "switch1" || ls[1].Name != "" || ls[3].Name != "mac2" || ls[4].Name != "" {
		t.Fatalf("%+v", ls)
	}
}

func TestCheckRecord(t *testing.T) {
	bad := []record{{tz, "@", "A", "192.168.0.1"}, {tz, "*", "A", "192.168.0.1"}, {tz, "_ldap._tcp", "A", "192.168.0.1"},
		{tz, "-P", "A", "192.168.0.1"}, {tz, "mac", "A", "8.8.8.8"}, {tz, "mac", "NS", "x"}, {trz, "@", "PTR", "a.b"},
		{trz, "5", "PTR", "-U"}, {tz, "5", "PTR", "a.b"}}
	for _, r := range bad {
		if checkRecord(r) == nil {
			t.Errorf("erlaubt: %v", r)
		}
	}
}

func TestParseTool(t *testing.T) {
	recs, err := parseQuery("  Name=, Records=2, Children=0\n    A: 192.168.0.1 (flags=f0, serial=2, ttl=900)\n    PTR: Mac2.Test.lan. (flags=f0, serial=2, ttl=900)\n  Name=kind, Records=1, Children=0\n    A: 192.168.0.9 (flags=f0, serial=2, ttl=900)\n", tz, "x")
	if err != nil || len(recs) != 2 || recs[1].Value != "mac2.test.lan" {
		t.Fatal(recs, err)
	}
	if _, err := parseQuery("etwas anderes", tz, "x"); err == nil {
		t.Error("unbekannte Ausgabe akzeptiert")
	}
	if _, err := parseComputer("dn: x\n"); err == nil {
		t.Error("leeres Konto akzeptiert")
	}
}

func TestDeleteOwnedOnly(t *testing.T) {
	s := newSim(t)
	s.dir.put(tz, "mac2", "A", "192.168.0.50") // von Hand
	before := len(s.dir.recs)
	s.run(nil, l(mA, "192.168.0.112", "mac3"))
	delete(s.dir.recs, record{trz, "112", "PTR", "mac3.test.lan"}.key()) // schon von Hand gelöscht
	if err := deleteOwned(s.dir, s.st, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if len(s.dir.recs) != before || len(s.st.Owned) != 0 || s.dir.has(tz, "mac3", "A", "192.168.0.112") {
		t.Fatal(s.dir.recs, s.st.Owned)
	}
}

const vpnConf = `push "route 192.168.0.0 255.255.255.0"
management /var/run/openvpn.sock unix
server 10.8.0.0 255.255.255.0
status /tmp/ovpn_status_2_result 30
status-version 2
`

func vpnStatus(now time.Time, clients ...string) string {
	t := fmt.Sprint(now.Unix())
	s := "TITLE,OpenVPN 2.4.9 x86_64\nTIME,Mon Dec 28 10:00:00 2026," + t + "\n" +
		"HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID\n"
	for _, c := range clients {
		u, ip, _ := strings.Cut(c, "@")
		s += "CLIENT_LIST," + u + ",203.0.113.7:50000," + ip + ",,1,2,Mon Dec 28 09:00:00 2026,1798444800," + u + ",3,0\n"
	}
	return s + "HEADER,ROUTING_TABLE,Virtual Address,Common Name,Real Address,Last Ref,Last Ref (time_t)\nGLOBAL_STATS,Max bcast/mcast queue length,1\nEND\n"
}

func TestVPNParse(t *testing.T) {
	now := time.Unix(1798448400, 0)
	pool, status, err := parseVPNConf(strings.NewReader(vpnConf))
	if err != nil || pool.String() != "10.8.0.0/24" || status != "/tmp/ovpn_status_2_result" {
		t.Fatal(pool, status, err)
	}
	c, err := parseVPNStatus([]byte(vpnStatus(now, "Michael@10.8.0.6", "fremd@192.168.0.10", "UNDEF@10.8.0.7", "leer@")), pool, now)
	if err != nil || len(c) != 1 || c[0].MAC != "vpn:michael" || c[0].IP != "10.8.0.6" {
		t.Fatal(c, err)
	}
	if _, err := parseVPNStatus([]byte(vpnStatus(now.Add(-time.Hour))), pool, now); err == nil {
		t.Error("veraltete Datei akzeptiert")
	}
	if _, err := parseVPNStatus([]byte(strings.TrimSuffix(vpnStatus(now), "END\n")), pool, now); err == nil {
		t.Error("halbe Datei akzeptiert")
	}
	for _, bad := range []string{"server 8.8.8.0 255.255.255.0\nstatus /x", "server 10.8.0.0 255.255.255.0\nstatus x", ""} {
		if _, _, err := parseVPNConf(strings.NewReader(bad)); err == nil {
			t.Errorf("akzeptiert: %q", bad)
		}
	}
}

func TestReadRootFile(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("nur als root")
	}
	d := t.TempDir()
	p := d + "/s"
	os.WriteFile(p, []byte("x"), 0o644)
	if _, err := readRootFile(p, 10); err != nil {
		t.Fatal(err)
	}
	os.Symlink(p, d+"/link")
	if _, err := readRootFile(d+"/link", 10); err == nil {
		t.Error("Symlink gelesen")
	}
	os.Chmod(p, 0o666)
	if _, err := readRootFile(p, 10); err == nil {
		t.Error("für alle schreibbare Datei gelesen")
	}
	os.Chmod(p, 0o644)
	os.Chown(p, 1234, 0)
	if _, err := readRootFile(p, 10); err == nil {
		t.Error("fremde Datei gelesen")
	}
}

func (s *sim) runVPN(live map[string]mdnsInfo, vpn []lease, ls ...lease) map[string]row {
	s.vpn = &vpnState{netip.MustParsePrefix("10.8.0.0/24"), vpn}
	defer func() { s.vpn = nil }()
	return s.run(live, ls...)
}

func TestVPNTrip(t *testing.T) {
	s := newSim(t)
	home := l(mA, "192.168.0.112", "mac3")
	s.run(nil, home)
	vc := []lease{{MAC: "vpn:michael", IP: "10.8.0.6", Expires: 1798444800}}

	// Unterwegs, alte Lease noch gültig: einmalige Freigabe nötig
	got := s.runVPN(bon("10.8.0.6", "mac3"), vc, home)
	r := got["10.8.0.6"]
	if r.Status != "conflict" || r.Reason != "newvpn" || got["192.168.0.112"].Reason != "duplicate" {
		t.Fatalf("%+v", got)
	}
	s.appr[r.Plan] = true
	if r = s.runVPN(bon("10.8.0.6", "mac3"), vc, home)["10.8.0.6"]; r.Status != "done" {
		t.Fatalf("%+v", r)
	}
	if !s.dir.has(tz, "mac3", "A", "10.8.0.6") || s.dir.has(tz, "mac3", "A", "192.168.0.112") || s.dir.has(trz, "112", "PTR", "mac3.test.lan") {
		t.Fatal(s.dir.recs)
	}
	s.appr = map[string]bool{}

	// Mac schläft im Tunnel: nichts anfassen
	n := len(s.dir.writes)
	if r = s.runVPN(nil, vc)["10.8.0.6"]; r.Reason != "noname" || len(s.dir.writes) != n {
		t.Fatalf("%+v %v", r, s.dir.writes[n:])
	}
	// Statusdatei nicht lesbar: nichts anfassen
	if s.run(nil); len(s.dir.writes) != n {
		t.Fatal(s.dir.writes[n:])
	}
	// Das iPhone desselben Benutzers bekommt die Adresse: Der Name muss weg
	if s.runVPN(bon("10.8.0.6", "iphone"), vc); s.dir.has(tz, "mac3", "A", "10.8.0.6") || len(s.st.Owned) != 0 {
		t.Fatal(s.dir.recs, s.st.Owned)
	}
	// Wieder verbunden mit anderer Adresse: jetzt ohne Freigabe
	vc[0].IP = "10.8.0.10"
	if r = s.runVPN(bon("10.8.0.10", "mac3"), vc)["10.8.0.10"]; r.Status != "done" {
		t.Fatalf("%+v", r)
	}
	// Audit-Modus zeigt das Aufräumen nur an
	s.cfg.Audit = true
	n = len(s.dir.writes)
	if r = s.runVPN(nil, nil)["10.8.0.10"]; r.Status != "change" || r.Reason != "vpngone" || len(s.dir.writes) != n {
		t.Fatalf("%+v", r)
	}
	s.cfg.Audit = false
	// Wieder zu Hause, VPN noch an: Heimnetz gewinnt
	got = s.runVPN(map[string]mdnsInfo{"192.168.0.112": {"mac3", ""}, "10.8.0.10": {"mac3", ""}}, vc, home)
	if got["192.168.0.112"].Status != "done" || !s.dir.has(tz, "mac3", "A", "192.168.0.112") || s.dir.has(tz, "mac3", "A", "10.8.0.10") {
		t.Fatalf("%+v", got)
	}
}

func TestVPNMapAndProtection(t *testing.T) {
	s := newSim(t)
	s.cfg.Map = map[string]string{"vpn:michael": "mac3"}
	one := lease{MAC: "vpn:michael", IP: "10.8.0.6"}
	two := lease{MAC: "vpn:michael", IP: "10.8.0.10"}
	got := s.runVPN(nil, []lease{one, two})
	if got["10.8.0.6"].Reason != "vpnmulti" || len(s.dir.writes) != 0 {
		t.Fatalf("%+v", got)
	}
	if r := s.runVPN(bon("10.8.0.6", "iphone"), []lease{one})["10.8.0.6"]; r.Reason != "notdomain" {
		t.Fatalf("Antwort des Geräts muss vor der Zuordnung gelten: %+v", r)
	}
	if r := s.runVPN(nil, []lease{one})["10.8.0.6"]; r.Status != "done" || r.Source != "map" {
		t.Fatalf("%+v", r)
	}
	n := len(s.dir.writes)
	for _, h := range []string{"nas", "dc2", "pc1", "srv"} {
		if r := s.runVPN(bon("10.8.0.9", h), []lease{one, {MAC: "vpn:x", IP: "10.8.0.9"}})["10.8.0.9"]; r.Status != "skip" {
			t.Errorf("%s: %+v", h, r)
		}
	}
	if len(s.dir.writes) != n {
		t.Fatal(s.dir.writes[n:])
	}
	if m, err := cleanMap(map[string]string{"VPN: IHOME\\Michael": "Mac3", "02-00-5E-00-00-01": "mac2"}); err != nil || m["vpn:ihome\\michael"] != "mac3" || m["02:00:5e:00:00:01"] != "mac2" {
		t.Error(m, err)
	}
	if _, err := cleanMap(map[string]string{"vpn:": "mac3"}); err == nil {
		t.Error("leerer Benutzer akzeptiert")
	}
}

// Ein anderer Benutzer bekommt die frei gewordene VPN-Adresse, sein Gerät
// verrät keinen Namen: Der alte Name darf nicht auf ihn zeigen.
func TestVPNAddressReusedByOther(t *testing.T) {
	s := newSim(t)
	s.cfg.Map = map[string]string{"vpn:micha": "mac3"}
	if r := s.runVPN(nil, []lease{{MAC: "vpn:micha", IP: "10.8.0.6"}})["10.8.0.6"]; r.Status != "done" {
		t.Fatalf("%+v", r)
	}
	s.runVPN(nil, []lease{{MAC: "vpn:anna", IP: "10.8.0.6"}})
	if s.dir.has(tz, "mac3", "A", "10.8.0.6") {
		t.Fatal("mac3 zeigt auf das Gerät von anna")
	}
	// micha kommt mit anderer Adresse zurück: ohne Freigabe, ohne Handarbeit
	r := s.runVPN(nil, []lease{{MAC: "vpn:anna", IP: "10.8.0.6"}, {MAC: "vpn:micha", IP: "10.8.0.10"}})["10.8.0.10"]
	if r.Status != "done" || !s.dir.has(tz, "mac3", "A", "10.8.0.10") {
		t.Fatalf("%+v", r)
	}
}
