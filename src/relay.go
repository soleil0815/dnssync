// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxBody = 64 << 10

// Erlaubte Dienst-Aufrufe und ihre HTTP-Methoden.
var relayOps = map[string]string{
	"status":  "GET",
	"run":     "POST",
	"config":  "POST",
	"approve": "POST",
	"probe":   "POST",
	"lookup":  "POST",
}

// handleRelay reicht eine Anfrage des DSM-Fensters an den Dienst weiter.
// Das Token wird hier geprüft und zusätzlich vom Dienst selbst.
func handleRelay(w io.Writer, q url.Values, method string) {
	id, err := identityFromQuery(q)
	if err != nil || !id.Admin {
		jsonOut(w, 401, map[string]any{"success": false, "error": "token"})
		return
	}
	op := q.Get("op")
	want, ok := relayOps[op]
	if !ok {
		jsonOut(w, 400, map[string]any{"success": false, "error": "op"})
		return
	}
	if want != method {
		jsonOut(w, 405, map[string]any{"success": false, "error": "method"})
		return
	}
	var body io.Reader
	var clen int64
	if n, err := strconv.ParseInt(os.Getenv("CONTENT_LENGTH"), 10, 64); err == nil && n > 0 {
		if n > maxBody {
			jsonOut(w, 413, map[string]any{"success": false, "error": "size"})
			return
		}
		clen, body = n, io.LimitReader(os.Stdin, n)
	}
	req, err := http.NewRequest(method, "http://"+daemonAddr+"/"+op, body)
	if err != nil {
		jsonOut(w, 400, map[string]any{"success": false, "error": "op"})
		return
	}
	req.ContentLength = clen
	req.Header.Set("X-DS-Token", q.Get("t"))
	c := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := c.Do(req)
	if err != nil {
		jsonOut(w, 502, map[string]any{"success": false, "error": "daemon"})
		return
	}
	defer resp.Body.Close()
	h := http.Header{}
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	writeHead(w, resp.StatusCode, h)
	io.Copy(w, resp.Body)
}

// ---- Token-Prüfung im Dienst ----------------------------------------------
// Läuft das CGI unter demselben Benutzer, prüfen wir direkt mit dessen
// Schlüssel; sonst fragen wir über den DSM-Port bei api.cgi nach (a=verify).

type verifier struct {
	mu    sync.Mutex
	cache map[string]cachedID
}

type cachedID struct {
	id  identity
	exp time.Time
}

func (v *verifier) check(tok string) (identity, bool) {
	exp := tokenExpiry(tok)
	if len(tok) > 512 || exp.IsZero() || time.Now().After(exp) {
		return identity{}, false
	}
	v.mu.Lock()
	c, hit := v.cache[tok]
	v.mu.Unlock()
	if hit {
		return c.id, true
	}
	var id identity
	ok := false
	if key, err := readKeyOnly(); err == nil {
		if got, err := checkToken(key, tok, time.Now()); err == nil {
			id, ok = got, true
		}
	}
	if !ok {
		id, ok = verifyViaDSM(tok)
	}
	if !ok || !id.Admin {
		return identity{}, false
	}
	v.mu.Lock()
	if len(v.cache) > 200 || v.cache == nil {
		v.cache = map[string]cachedID{}
	}
	v.cache[tok] = cachedID{id: id, exp: exp}
	v.mu.Unlock()
	return id, true
}

func tokenExpiry(tok string) time.Time {
	parts := strings.Split(tok, ".")
	if len(parts) != 4 {
		return time.Time{}
	}
	n, err := strconv.ParseInt(parts[2], 10, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(n, 0)
}

// readKeyOnly liest den Schlüssel des CGI, ohne einen neuen anzulegen.
func readKeyOnly() ([]byte, error) {
	dir, err := stateDir()
	if err != nil {
		return nil, err
	}
	k, err := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil || len(k) != 32 {
		return nil, errors.New("no key")
	}
	return k, nil
}

var reSynoPort = regexp.MustCompile(`(?m)^(secure_admin_port|admin_port)\s*=\s*"?(\d+)"?`)

// dsmBaseURLs liefert die lokalen DSM-Adressen aus der Systemkonfiguration –
// ein anderes Programm kann sich so nicht als DSM ausgeben.
func dsmBaseURLs() []string {
	https, http_ := "5001", "5000"
	if b, err := os.ReadFile("/etc/synoinfo.conf"); err == nil {
		for _, m := range reSynoPort.FindAllStringSubmatch(string(b), -1) {
			if m[1] == "secure_admin_port" {
				https = m[2]
			} else {
				http_ = m[2]
			}
		}
	}
	return []string{"https://127.0.0.1:" + https, "http://127.0.0.1:" + http_}
}

func verifyViaDSM(tok string) (identity, bool) {
	c := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			Proxy:           nil,
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, // eigene NAS über 127.0.0.1
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, base := range dsmBaseURLs() {
		resp, err := c.Get(base + "/webman/3rdparty/" + pkgName + "/api.cgi?a=verify&t=" + url.QueryEscape(tok))
		if err != nil {
			continue
		}
		var r struct {
			Success bool   `json:"success"`
			User    string `json:"user"`
			Admin   bool   `json:"admin"`
		}
		err = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&r)
		resp.Body.Close()
		if err == nil && resp.StatusCode == 200 && r.Success && r.User != "" {
			return identity{User: r.User, Admin: r.Admin}, true
		}
	}
	return identity{}, false
}
