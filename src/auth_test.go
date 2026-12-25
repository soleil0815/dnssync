// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"strings"
	"testing"
	"time"
)

func TestToken(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	now := time.Now()
	tok := makeToken(key, identity{User: "admin1", Admin: true}, now)
	id, err := checkToken(key, tok, now)
	if err != nil || id.User != "admin1" || !id.Admin {
		t.Fatalf("valid token rejected: %v %+v", err, id)
	}
	if _, err := checkToken(key, tok, now.Add(tokenTTL*time.Second+time.Second)); err == nil {
		t.Error("expired token accepted")
	}
	fp := strings.Split(makeToken(key, identity{User: "gast"}, now), ".")
	fp[1] = "1"
	if _, err := checkToken(key, strings.Join(fp, "."), now); err == nil {
		t.Error("forged admin flag accepted")
	}
	if _, err := checkToken([]byte("other-key-other-key-other-key-00"), tok, now); err == nil {
		t.Error("foreign key accepted")
	}
	if exp := tokenExpiry(tok); exp.Before(now) {
		t.Error("expiry parse")
	}
}
