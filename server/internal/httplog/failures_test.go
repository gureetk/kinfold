// SPDX-License-Identifier: AGPL-3.0-or-later

package httplog_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/gureetk/kinfold/server/internal/httplog"
)

// The same failure is logged once a minute; another, or the same elsewhere, at once.
func TestFailuresAreLoggedOnceAMinute(t *testing.T) {
	var f httplog.Failures
	full := &fs.PathError{Op: "write", Path: "/var/lib/kinfold/kinfold.db", Err: syscall.ENOSPC}
	log := capture(t)
	for range 5 {
		f.Log("GET /v1/inbox", full)
	}
	f.Log("POST /v1/circles/{id}/envelopes", full)
	f.Log("GET /v1/inbox", errors.New("database disk image is malformed"))
	f.Log("GET /v1/inbox", context.Canceled) // the client went away
	out := log.String()
	if n := strings.Count(out, "\n"); n != 3 {
		t.Errorf("%d lines, want 3:\n%s", n, out)
	}
	if !strings.Contains(out, "GET /v1/inbox") || !strings.Contains(out, "no space left on device") {
		t.Errorf("it doesn't say what failed:\n%s", out)
	}
}

// What net's errors quote stays out: addresses, host names, and URLs with what was asked.
func TestReasonsNameNoAddress(t *testing.T) {
	client := &net.TCPAddr{IP: net.ParseIP("192.0.2.7"), Port: 50000}
	reset := &net.OpError{Op: "read", Net: "tcp", Source: client, Addr: client, Err: syscall.ECONNRESET}
	_, dial := net.Dial("tcp", "192.0.2.7") // no port
	_, get := http.Get("http://192.0.2.7:99999/?q=secret")
	for name, err := range map[string]error{
		"a read":            fmt.Errorf("reading: %w", reset),
		"a request":         &url.Error{Op: "Get", URL: "http://192.0.2.7/api?q=secret", Err: reset},
		"a lookup":          &url.Error{Op: "Get", URL: "http://secret.example/", Err: &net.DNSError{Err: "no such host", Name: "secret.example"}},
		"a bad address":     dial,
		"a request refused": get,
	} {
		said := httplog.Reason(err)
		if said == "" || strings.Contains(said, "192.0.2.7") || strings.Contains(said, "secret") {
			t.Errorf("%s: %q, from %q", name, said, err)
		}
	}
	if said := httplog.Reason(fmt.Errorf("reading: %w", reset)); !strings.Contains(said, "connection reset") {
		t.Errorf("what happened is gone too: %q", said)
	}
}
