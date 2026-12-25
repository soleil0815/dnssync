// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Samba-Versionen melden einen fehlenden Eintrag unterschiedlich. Alles andere
// muss ein Fehler bleiben, sonst würde bei Störungen geändert.
func TestQueryMissingRecord(t *testing.T) {
	for msg, missing := range map[string]bool{
		"ERROR: Record or zone does not exist.":                                             true, // Synology
		"ERROR(runtime): uncaught exception - (9714, 'WERR_DNS_ERROR_NAME_DOES_NOT_EXIST')": true,
		"ERROR: Connecting to DNS RPC server 127.0.0.1 failed":                              false,
		"ERROR(runtime): uncaught exception - (5, 'WERR_ACCESS_DENIED')":                    false,
	} {
		tool := filepath.Join(t.TempDir(), "samba-tool")
		if err := os.WriteFile(tool, []byte("#!/bin/sh\ncat >&2 <<'X'\n"+msg+"\nX\nexit 255\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		s := &samba{tool: tool, conf: "/dev/null", server: "127.0.0.1"}
		recs, err := s.Query(tz, "mac3")
		if len(recs) != 0 || (err == nil) != missing {
			t.Errorf("%q: %v %v", msg, recs, err)
		}
	}
}
