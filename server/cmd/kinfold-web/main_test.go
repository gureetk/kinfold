// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/tls"
	"log"
	"net/http"
	"slices"
	"testing"
)

func TestAllowedHosts(t *testing.T) {
	for _, c := range []struct {
		listen string
		extra  []string
		want   []string
	}{
		{"127.0.0.1:8090", nil, []string{"127.0.0.1:8090", "[::1]:8090", "localhost:8090"}},
		{"localhost:9000", []string{""}, []string{"127.0.0.1:9000", "[::1]:9000", "localhost:9000"}},
		{"10.8.0.1:8090", []string{"Kinfold.VPN", "box:443", "fd00::1"}, []string{"10.8.0.1:8090", "[fd00::1]:8090", "box:443", "kinfold.vpn:8090"}},
		{"[fd00::1]:8090", nil, []string{"[fd00::1]:8090"}},
	} {
		got, err := allowedHosts(c.listen, c.extra)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s %v: %v %v, want %v", c.listen, c.extra, got, err, c.want)
		}
	}
	for _, bad := range []string{"0.0.0.0:8090", "[::]:8090", ":8090", "8090"} {
		if _, err := allowedHosts(bad, nil); err == nil {
			t.Errorf("%s is allowed", bad)
		}
	}
}

func TestTheMapTakesTLS13Only(t *testing.T) {
	if v := mapServer("127.0.0.1:0", http.NotFoundHandler()).TLSConfig.MinVersion; v != tls.VersionTLS13 {
		t.Errorf("the web map takes TLS %#x and up", v)
	}
}

// The web map's server keeps net/http's own error lines, which name the browser's address,
// out of the log.
func TestTheMapServerIsQuiet(t *testing.T) {
	srv := mapServer("127.0.0.1:0", http.NotFoundHandler())
	if srv.ErrorLog == nil {
		t.Fatal("the web map's server writes its errors to the standard logger")
	}
	var out bytes.Buffer
	old := log.Writer()
	log.SetOutput(&out)
	defer log.SetOutput(old)
	srv.ErrorLog.Print("http: TLS handshake error from 192.0.2.1:50000: EOF")
	if out.Len() != 0 {
		t.Errorf("a failed handshake was logged: %s", out.String())
	}
}
