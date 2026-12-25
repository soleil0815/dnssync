// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestApproveMany(t *testing.T) {
	t.Setenv("DNSSYNC_VAR", t.TempDir())
	d := newDaemon()
	tok := "u.1." + "99999999999" + ".x"
	d.ver.cache = map[string]cachedID{tok: {identity{User: "admin1", Admin: true}, time.Now().Add(time.Hour)}}
	a, b, c := strings.Repeat("a", 24), strings.Repeat("b", 24), strings.Repeat("c", 24)
	d.last = &result{Rows: []row{{Host: "mac1", Plan: a, Status: "conflict"}, {Host: "mac2", Plan: b, Status: "conflict"}, {Host: "mac3", Plan: c, Status: "change"}}}
	post := func(body string) (int, map[string]any) {
		r := httptest.NewRequest("POST", "/approve", strings.NewReader(body))
		r.Header.Set("X-DS-Token", tok)
		w := httptest.NewRecorder()
		d.uiHandler().ServeHTTP(w, r)
		var j map[string]any
		json.Unmarshal(w.Body.Bytes(), &j)
		return w.Code, j
	}
	if code, _ := post(`{"plans":["` + a + `"]}`); code != 409 || len(d.approved) != 0 {
		t.Fatal("Freigabe im Audit-Modus", code)
	}
	d.cfg.Audit = false
	for _, bad := range []string{`{"plans":[]}`, `{"plans":["x"]}`, `{"plans":["` + a + `","../"]}`, `{}`} {
		if code, _ := post(bad); code != 400 || len(d.approved) != 0 {
			t.Error(bad, code)
		}
	}
	// zwei gültige, eine nicht freizugebende, eine veraltete
	code, j := post(`{"plans":["` + a + `","` + b + `","` + c + `","` + strings.Repeat("d", 24) + `"]}`)
	if code != 200 || j["approved"] != 2.0 || j["stale"] != 2.0 || len(d.approved) != 2 || !d.runReq {
		t.Fatal(code, j, d.approved)
	}
	// Viele Macs: Es geht von selbst weiter, solange etwas vorankommt
	result := func(body string) {
		r := httptest.NewRequest("POST", "/result", strings.NewReader(body))
		w := httptest.NewRecorder()
		d.workerHandler().ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), peerKey{}, uint32(0))))
		if w.Code != http.StatusOK {
			t.Fatal(w.Code)
		}
	}
	d.runReq = false
	result(`{"rows":[{"plan":"` + a + `","status":"done"},{"plan":"` + b + `","status":"conflict","reason":"limit"}]}`)
	if !d.runReq || len(d.approved) != 1 {
		t.Fatal("macht nicht weiter", d.approved)
	}
	d.runReq = false
	result(`{"rows":[{"plan":"` + b + `","status":"conflict","reason":"limit"}]}`)
	if d.runReq {
		t.Fatal("Endlosschleife")
	}
}
