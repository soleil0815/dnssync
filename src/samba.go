// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// record ist ein DNS-Eintrag. Node ist der Name innerhalb der Zone.
type record struct {
	Zone  string `json:"zone"`
	Node  string `json:"node"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

func (r record) key() string { return r.Zone + "|" + r.Node + "|" + r.Type + "|" + r.Value }

type computer struct {
	Account string
	OS      string
	DNSName string
	DC      bool
}

// directory ist alles, was der Abgleich von AD und DNS braucht.
// In den Tests steht dahinter ein nachgestelltes Verzeichnis.
type directory interface {
	Zones() ([]string, error)
	Query(zone, node string) ([]record, error)
	Add(record) error
	Delete(record) error
	Accounts() (map[string]bool, error)
	Computer(account string) (computer, error)
}

const toolPath = "/usr/bin:/bin:/usr/sbin:/sbin:/usr/syno/bin:/usr/syno/sbin:" +
	"/var/packages/DirectoryServerForWindowsDomain/target/bin:/usr/local/bin"

type samba struct {
	tool, conf, realm, server string
}

func findTool() (string, error) {
	path := toolPath
	if p := os.Getenv("DNSSYNC_TOOLPATH"); p != "" {
		path = p
	}
	for _, d := range strings.Split(path, ":") {
		p := filepath.Join(d, "samba-tool")
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 && fi.Mode()&0o002 == 0 {
			return p, nil
		}
	}
	return "", errors.New("samba-tool nicht gefunden")
}

var (
	reRole  = regexp.MustCompile(`(?mi)^\s*server\s+role\s*=\s*(active directory )?domain controller\s*$`)
	reRole2 = regexp.MustCompile(`(?mi)^\s*server\s+role\s*=\s*dc\s*$`)
	reRealm = regexp.MustCompile(`(?mi)^\s*realm\s*=\s*([a-z0-9][a-z0-9.-]*)\s*$`)
)

// dcConf prüft, ob eine Datei die Konfiguration eines Domänencontrollers ist.
func dcConf(p string) (realm string, ok bool) {
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > 1<<20 || fi.Mode()&0o002 != 0 {
		return "", false
	}
	b, err := os.ReadFile(p)
	if err != nil || !(reRole.Match(b) || reRole2.Match(b)) {
		return "", false
	}
	m := reRealm.FindSubmatch(b)
	if m == nil {
		return "", false
	}
	return strings.ToLower(string(m[1])), true
}

// confFromProcesses sucht den laufenden Samba-Dienst (nur Prozesse von root)
// und dessen Konfigurationsdatei.
func confFromProcesses() []string {
	var out []string
	dirs, _ := filepath.Glob("/proc/[0-9]*/cmdline")
	for _, p := range dirs {
		fi, err := os.Stat(filepath.Dir(p))
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		args := strings.Split(string(b), "\x00")
		if base := filepath.Base(args[0]); base != "samba" && !strings.HasPrefix(base, "samba:") {
			continue
		}
		for i, a := range args {
			if v, ok := strings.CutPrefix(a, "--configfile="); ok {
				out = append(out, v)
			} else if (a == "-s" || a == "--configfile") && i+1 < len(args) {
				out = append(out, args[i+1])
			} else if strings.HasPrefix(a, "-s/") {
				out = append(out, a[2:])
			}
		}
	}
	return out
}

func findConf() (path, realm string, err error) {
	cand := confFromProcesses()
	cand = append(cand,
		"/var/packages/DirectoryServerForWindowsDomain/conf/etc/synoadserver.conf",
		"/var/packages/ActiveDirectoryServer/conf/etc/synoadserver.conf",
		"/etc/samba/smb.conf")
	if c := os.Getenv("DNSSYNC_SMBCONF"); c != "" {
		cand = []string{c}
	}
	for _, c := range cand {
		if !filepath.IsAbs(c) {
			continue
		}
		if r, ok := dcConf(c); ok {
			return c, r, nil
		}
	}
	return "", "", errors.New("keine Domänencontroller-Konfiguration gefunden")
}

type toolError struct{ msg string }

func (e *toolError) Error() string { return e.msg }

// run startet samba-tool ohne Shell, mit fester Umgebung und Zeitgrenze.
func (s *samba) run(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, s.tool, append(args, "--configfile="+s.conf)...)
	cmd.Env = []string{"PATH=" + toolPath, "LANG=C", "LC_ALL=C", "HOME=/root"}
	cmd.Dir = "/"
	cmd.WaitDelay = 5 * time.Second
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if ctx.Err() != nil {
		return "", &toolError{"samba-tool: Zeitüberschreitung"}
	}
	if err != nil {
		return "", &toolError{"samba-tool: " + lastLine(errb.String()+"\n"+out.String(), err)}
	}
	return out.String(), nil
}

func lastLine(s string, err error) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	for _, l := range lines {
		if strings.HasPrefix(l, "ERROR") {
			return clip(l, 300)
		}
	}
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return clip(l, 300)
	}
	return err.Error()
}

func clip(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// connect sucht eine Adresse, unter der der Dienst die Zonen herausgibt.
func (s *samba) connect() error {
	servers := []string{"127.0.0.1"}
	if h, err := os.Hostname(); err == nil && cleanHost(h) != "" {
		servers = append(servers, cleanHost(h)+"."+s.realm)
	}
	var first error
	for _, srv := range servers {
		s.server = srv
		if _, err := s.Zones(); err == nil {
			return nil
		} else if first == nil {
			first = err
		}
	}
	return first
}

var reZone = regexp.MustCompile(`(?m)^\s*pszZoneName\s*:\s*(\S+)\s*$`)

func (s *samba) Zones() ([]string, error) {
	out, err := s.run("dns", "zonelist", s.server, "--primary", "-P")
	if err != nil {
		return nil, err
	}
	var z []string
	for _, m := range reZone.FindAllStringSubmatch(out, -1) {
		z = append(z, strings.ToLower(m[1]))
	}
	if len(z) == 0 {
		return nil, &toolError{"keine DNS-Zonen gefunden"}
	}
	return z, nil
}

var reRec = regexp.MustCompile(`^    (A|AAAA|PTR|CNAME): (\S+) \(flags=`)

// parseQuery liest nur die Einträge des gefragten Namens (Block "Name=,").
func parseQuery(out, zone, node string) ([]record, error) {
	var recs []record
	self, seen := false, false
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "  Name=") {
			self = strings.HasPrefix(l, "  Name=,")
			seen = true
			continue
		}
		if m := reRec.FindStringSubmatch(l); m != nil && self {
			recs = append(recs, record{zone, node, m[1], strings.ToLower(strings.TrimSuffix(m[2], "."))})
		}
	}
	if !seen {
		return nil, &toolError{"unerwartete Ausgabe von samba-tool dns query"}
	}
	return recs, nil
}

// isNoRecord: Der Name hat schlicht keinen Eintrag. Je nach Samba-Version
// kommt der rohe Fehlercode oder ein Satz, der auch die Zone nennt. Gefragt
// wird aber nur in Zonen, die der Server vorher selbst aufgezählt hat.
func isNoRecord(err error) bool {
	m := err.Error()
	return strings.Contains(m, "WERR_DNS_ERROR_NAME_DOES_NOT_EXIST") || strings.Contains(m, "9714") ||
		strings.Contains(strings.ToLower(m), "record or zone does not exist")
}

func (s *samba) Query(zone, node string) ([]record, error) {
	out, err := s.run("dns", "query", s.server, zone, node, "ALL", "-P")
	if err != nil {
		if isNoRecord(err) {
			return nil, nil
		}
		return nil, err
	}
	return parseQuery(out, zone, node)
}

// checkRecord: letzte Schranke vor jeder Änderung. Erlaubt sind ausschließlich
// einzelne A-Einträge normaler Rechnernamen und PTR-Einträge einzelner Adressen.
func checkRecord(r record) error {
	bad := fmt.Errorf("unzulässiger Eintrag %q", r.key())
	switch r.Type {
	case "A":
		ip, err := netip.ParseAddr(r.Value)
		if err != nil || !ip.Is4() || !ip.IsPrivate() || !reHost.MatchString(r.Node) || strings.HasSuffix(r.Zone, ".arpa") {
			return bad
		}
	case "PTR":
		if !strings.HasSuffix(r.Zone, ".in-addr.arpa") || !rePTRNode.MatchString(r.Node) || !reFQDN.MatchString(r.Value) {
			return bad
		}
	default:
		return bad
	}
	if !reFQDN.MatchString(r.Zone) {
		return bad
	}
	return nil
}

var (
	rePTRNode = regexp.MustCompile(`^\d{1,3}(\.\d{1,3}){0,2}$`)
	reFQDN    = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]*[a-z0-9])?(\.[a-z0-9_]([a-z0-9_-]*[a-z0-9])?)*$`)
)

func (s *samba) change(verb string, r record) error {
	if err := checkRecord(r); err != nil {
		return err
	}
	_, err := s.run("dns", verb, s.server, r.Zone, r.Node, r.Type, r.Value, "-P")
	return err
}

func (s *samba) Add(r record) error    { return s.change("add", r) }
func (s *samba) Delete(r record) error { return s.change("delete", r) }

func (s *samba) Accounts() (map[string]bool, error) {
	out, err := s.run("computer", "list")
	if err != nil {
		return nil, err
	}
	m := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		if a, ok := strings.CutSuffix(strings.TrimSpace(l), "$"); ok && a != "" {
			m[strings.ToLower(a)] = true
		}
	}
	return m, nil
}

func parseComputer(out string) (c computer, err error) {
	uac := int64(-1)
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(l, ": ")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.ToLower(k) {
		case "samaccountname":
			c.Account = strings.ToLower(strings.TrimSuffix(v, "$"))
		case "operatingsystem":
			c.OS = printable(v)
		case "dnshostname":
			c.DNSName = strings.ToLower(v)
		case "useraccountcontrol":
			if uac, err = strconv.ParseInt(v, 10, 64); err != nil {
				return c, err
			}
		case "primarygroupid":
			// 516 Domänencontroller, 498/521 schreibgeschützte
			if v == "516" || v == "521" || v == "498" {
				c.DC = true
			}
		}
	}
	if uac < 0 || c.Account == "" {
		return c, &toolError{"unerwartete Ausgabe von samba-tool computer show"}
	}
	if uac&(0x2000|0x4000000) != 0 {
		c.DC = true
	}
	return c, nil
}

func (s *samba) Computer(account string) (computer, error) {
	if !reHost.MatchString(account) {
		return computer{}, errors.New("ungültiger Kontoname")
	}
	out, err := s.run("computer", "show", account,
		"--attributes=sAMAccountName,operatingSystem,dNSHostName,userAccountControl,primaryGroupID")
	if err != nil {
		return computer{}, err
	}
	return parseComputer(out)
}
