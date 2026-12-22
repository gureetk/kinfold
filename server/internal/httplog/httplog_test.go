// SPDX-License-Identifier: AGPL-3.0-or-later

package httplog_test

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/httplog"
)

// logged collects what the test's server writes to the standard logger and to slog.
type logged struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *logged) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func capture(t *testing.T) *logged {
	out := &logged{}
	oldSlog, oldWriter, oldFlags := slog.Default(), log.Writer(), log.Flags()
	log.SetOutput(out)
	slog.SetDefault(slog.New(slog.NewTextHandler(out, nil)))
	t.Cleanup(func() {
		slog.SetDefault(oldSlog)
		log.SetOutput(oldWriter)
		log.SetFlags(oldFlags)
	})
	return out
}

// A TLS handshake that fails leaves nothing in the log: net/http's own line for it names the
// client's address. Without the quiet log the same connection does leave that line, which is
// what shows the test would catch it.
func TestAFailedHandshakeLogsNothing(t *testing.T) {
	for _, quiet := range []bool{false, true} {
		out := capture(t)
		srv := httptest.NewUnstartedServer(http.NotFoundHandler())
		if quiet {
			srv.Config.ErrorLog = httplog.Quiet()
		}
		// Plain HTTP to the TLS port, and a client that offers only TLS 1.0 to 1.2 where the
		// server takes 1.3: two handshakes that fail.
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
		srv.StartTLS()
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		c.Write([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"))
		io.Copy(io.Discard, c)
		c.Close()
		if tc, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12}); err == nil {
			tc.Close()
		}
		srv.Close() // waits for the connections' goroutines, so their lines are written by now
		got := out.String()
		if quiet && got != "" {
			t.Errorf("the quiet log wrote:\n%s", got)
		}
		if !quiet && !strings.Contains(got, "TLS handshake error from 127.0.0.1") {
			t.Errorf("without the quiet log, the handshake left no line:\n%s", got)
		}
	}
}

// A handler that panics is still reported, by its stack alone: not the client's address, and
// not the value it panicked with, whose second line the standard logger would put above the
// stack. Over HTTP/2 too, which a server with TLS speaks and whose
// line for it starts with another word.
func TestAPanicKeepsItsStack(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		out := capture(t)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("secret-value\nits second line") }))
		srv.Config.ErrorLog = httplog.Quiet()
		srv.EnableHTTP2 = h2
		if h2 {
			srv.StartTLS()
		} else {
			srv.Start()
		}
		proto := 0
		if res, err := srv.Client().Get(srv.URL); err == nil {
			proto = res.ProtoMajor
			res.Body.Close()
		}
		srv.Close()
		got := out.String()
		// Over HTTP/2 the handler runs in a goroutine of its own, which Close doesn't wait for: the
		// client can see the stream reset before the line is written.
		for end := time.Now().Add(5 * time.Second); got == "" && time.Now().Before(end); got = out.String() {
			time.Sleep(time.Millisecond)
		}
		if h2 && proto != 0 && proto != 2 {
			t.Errorf("the call went over HTTP/%d, not HTTP/2", proto)
		}
		if !strings.Contains(got, "a handler panicked") || !strings.Contains(got, "httplog_test") {
			t.Errorf("HTTP/2 %v: the panic isn't reported with its stack:\n%s", h2, got)
		}
		if strings.Contains(got, "127.0.0.1") || strings.Contains(got, "secret-value") || strings.Contains(got, "second line") {
			t.Errorf("HTTP/2 %v: the report names the address or the value:\n%s", h2, got)
		}
	}
}

// A server that can accept nobody says so: that line names no client.
func TestAFailureToAcceptIsKept(t *testing.T) {
	out := capture(t)
	httplog.Quiet().Printf("http: Accept error: %v; retrying in %v", "accept tcp [::]:443: accept4: too many open files", "5ms")
	httplog.Quiet().Printf("http: TLS handshake error from %s: %v", "192.0.2.7:4711", "EOF")
	got := out.String()
	if !strings.Contains(got, "too many open files") {
		t.Errorf("the failure to accept isn't reported:\n%s", got)
	}
	if strings.Contains(got, "192.0.2.7") {
		t.Errorf("the log names a client:\n%s", got)
	}
}
