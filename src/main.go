// SPDX-License-Identifier: AGPL-3.0-only

// DNS Sync – hält die DNS-Einträge von Macs in einer Synology-Domäne aktuell.
//
// Ein Programm, mehrere Rollen:
//
//	dnssync daemon   Dienst ohne Sonderrechte: Einstellungen, Ergebnisse, Oberfläche
//	dnssync worker   Abgleich mit Root-Rechten (Aufgabenplaner): liest Leases, ändert DNS
//	dnssync setup    richtet den Abgleich ein (einmalig, als root)
//	dnssync remove   entfernt ihn wieder (als root); mit --records auch die
//	                 von DNS Sync angelegten DNS-Einträge
//	dnssync check    einmaliger Audit-Lauf auf der Konsole, ändert nie etwas
//	api.cgi          DSM-CGI: prüft die DSM-Anmeldung und vermittelt zum Dienst
package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// version setzt build.sh ein.
var version = "0.0.0-0000"

const (
	pkgName    = "DNSSync"
	tokenTTL   = 60 * 60 // Sekunden
	adminGroup = "administrators"
	daemonAddr = "127.0.0.1:47392"
	// workerRev steigt nur, wenn sich der Root-Teil ändert. Dann bittet die
	// Oberfläche darum, "setup" noch einmal auszuführen.
	workerRev = 3
)

func main() {
	if strings.HasSuffix(filepath.Base(os.Args[0]), ".cgi") {
		runCGI()
		return
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	var err error
	switch cmd {
	case "daemon":
		err = runDaemon()
	case "worker":
		err = runWorker()
	case "setup":
		err = runSetup()
	case "remove":
		err = runRemove(os.Args[2:])
	case "check":
		err = runCheck()
	case "version":
		fmt.Println(version)
	default:
		fmt.Fprintln(os.Stderr, "dnssync daemon | worker | setup | remove | check | version")
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnssync:", err)
		os.Exit(1)
	}
}

func varDir() string {
	if d := os.Getenv("DNSSYNC_VAR"); d != "" {
		return d
	}
	return "/var/packages/" + pkgName + "/var"
}

func runCGI() {
	out := bufio.NewWriterSize(os.Stdout, 64*1024)
	defer out.Flush()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "dnssync: panic: %v\n", r)
			jsonOut(out, 500, map[string]any{"success": false, "error": "internal"})
		}
	}()
	q, _ := url.ParseQuery(os.Getenv("QUERY_STRING"))
	a := q.Get("a")
	// Paketquelle für das Paket-Zentrum: ohne Anmeldung, auch bei gestopptem Paket
	if a == "source" {
		handleSource(out, sourceParams(q))
		drainBody()
		return
	}
	// Nicht gelesener Anfrage-Inhalt lässt DSM die Verbindung abbrechen.
	defer drainBody()
	if a != "api" {
		drainBody()
	}
	if !packageRunning() {
		jsonOut(out, 503, map[string]any{"success": false, "error": "stopped"})
		return
	}
	switch a {
	case "token":
		handleToken(out)
	case "verify":
		handleVerify(out, q)
	case "api":
		handleRelay(out, q, requestMethod())
	default:
		jsonOut(out, 400, map[string]any{"success": false, "error": "action"})
	}
}

func drainBody() {
	n, err := strconv.ParseInt(os.Getenv("CONTENT_LENGTH"), 10, 64)
	if err != nil || n <= 0 {
		return
	}
	io.Copy(io.Discard, io.LimitReader(os.Stdin, n))
}

// requestMethod: Manche Server reichen REQUEST_METHOD nicht durch.
func requestMethod() string {
	if m := strings.ToUpper(strings.TrimSpace(os.Getenv("REQUEST_METHOD"))); m != "" {
		return m
	}
	if n, err := strconv.ParseInt(os.Getenv("CONTENT_LENGTH"), 10, 64); err == nil && n > 0 {
		return "POST"
	}
	return "GET"
}

// packageRunning prüft, ob das Paket im Paket-Zentrum gestartet ist.
func packageRunning() bool {
	if os.Getenv("DNSSYNC_TEST") == "1" {
		return true
	}
	_, err := os.Stat(varDir() + "/running")
	if err == nil {
		return true
	}
	if errors.Is(err, fs.ErrNotExist) {
		if _, err := os.Stat(varDir()); err == nil {
			return false // Ordner lesbar, Markierung fehlt: Paket ist gestoppt
		}
	}
	_, err = os.Stat("/var/packages/" + pkgName + "/enabled")
	return err == nil
}
