// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/datadir"
)

// freeAddress is an address nobody listens on.
func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// running starts a server on a data directory and waits until it answers. stop ends it as
// systemd and Docker do, and answers what serve returned.
func running(t *testing.T, dir string, more ...string) (address string, stop func() error) {
	t.Helper()
	address = freeAddress(t)
	done := make(chan error, 1)
	go func() {
		done <- serve(append([]string{"--url", "https://kinfold.test", "--listen", address, "--data", dir, "--no-clock-check"}, more...))
	}()
	for tries := 0; ; tries++ {
		if err := operate([]string{"limits", "reset", "search_per_minute", "--data", dir}); err == nil {
			break
		} else if tries > 100 {
			t.Fatalf("it doesn't answer: %v", err)
		}
		select {
		case err := <-done:
			t.Fatalf("it didn't start: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	stopped := false
	stop = func() error {
		if stopped {
			return nil
		}
		stopped = true
		syscall.Kill(os.Getpid(), syscall.SIGTERM)
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			return errors.New("it didn't stop in ten seconds")
		}
	}
	t.Cleanup(func() { stop() })
	return address, stop
}

// A second server on the same directory, or a restore into it, stops at once and leaves the first
// one as it is: its admin socket, which every command needs, and its database.
func TestTwoServersOnOneDirectory(t *testing.T) {
	backupFile, _ := backupOf(t)
	dir := t.TempDir()
	printed(t, func() {
		address, stop := running(t, dir)
		before, err := os.Stat(filepath.Join(dir, "kinfold.db"))
		if err != nil {
			t.Fatal(err)
		}
		err = serve([]string{"--url", "https://kinfold.test", "--listen", freeAddress(t), "--data", dir, "--no-clock-check"})
		if !errors.Is(err, datadir.ErrInUse) {
			t.Fatalf("a second server: %v", err)
		}
		if err := restore([]string{backupFile, "--data", dir}); !errors.Is(err, datadir.ErrInUse) {
			t.Fatalf("a restore under a running server: %v", err)
		}
		if after, err := os.Stat(filepath.Join(dir, "kinfold.db")); err != nil || !os.SameFile(before, after) {
			t.Fatalf("the database was replaced: %v", err)
		}
		if err := operate([]string{"status", "--data", dir}); err != nil {
			t.Fatalf("the first server's status: %v", err)
		}
		resp, err := http.Get("http://" + address + "/healthz")
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("the first server: %v %v", resp, err)
		}
		resp.Body.Close()
		if err := stop(); err != nil {
			t.Fatalf("stopping: %v", err)
		}
		if err := restore([]string{backupFile, "--data", dir}); err != nil {
			t.Fatalf("a restore once it has stopped: %v", err)
		}
	})
}

// What a server that was killed during a backup left goes at the next start, and a stop is quick
// though a call waits.
func TestStartAndStop(t *testing.T) {
	dir := t.TempDir()
	left := filepath.Join(dir, "backup-0011223344556677.db")
	if err := os.WriteFile(left, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	printed(t, func() {
		address, stop := running(t, dir)
		if _, err := os.Stat(left); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a copy of the database is still there: %v", err)
		}
		// A browser that waits to be linked is the call that waits longest without a login.
		if err := operate([]string{"settings", "--web-devices", "on", "--data", dir}); err != nil {
			t.Fatal(err)
		}
		link := "AAAAAAAAAAAAAAAAAAAAAA"
		post, _ := http.NewRequest("POST", "http://"+address+"/v1/links", strings.NewReader(`{"link_id":"`+link+`","direction":2,"expires_at":`+
			when0(time.Now().Add(5*time.Minute))+`}`))
		post.Header.Set("Content-Type", "application/json")
		post.Header.Set("Kinfold-Api", "1")
		resp, err := http.DefaultClient.Do(post)
		if err != nil || resp.StatusCode != http.StatusCreated {
			t.Fatalf("a mailbox: %v %v", resp, err)
		}
		waited := make(chan int, 1)
		go func() {
			get, _ := http.NewRequest("GET", "http://"+address+"/v1/links/"+link+"/offer?wait=30", nil)
			get.Header.Set("Kinfold-Api", "1")
			resp, err := http.DefaultClient.Do(get)
			if err != nil {
				waited <- 0
				return
			}
			resp.Body.Close()
			waited <- resp.StatusCode
		}()
		time.Sleep(200 * time.Millisecond)
		began := time.Now()
		if err := stop(); err != nil {
			t.Fatal(err)
		}
		if took := time.Since(began); took > 3*time.Second {
			t.Errorf("stopping took %v", took)
		}
		if code := <-waited; code != http.StatusNoContent {
			t.Errorf("the waiting call: %d", code)
		}
	})
}

// The server serves its own certificate, given as files, over TLS 1.3.
func TestServesItsOwnCertificate(t *testing.T) {
	dir, files := t.TempDir(), t.TempDir()
	certFile, keyFile := filepath.Join(files, "cert.pem"), filepath.Join(files, "key.pem")
	ts := httptest.NewUnstartedServer(nil)
	ts.StartTLS()
	writePair(t, ts.TLS.Certificates[0], certFile, keyFile)
	ts.Close()
	printed(t, func() {
		address, _ := running(t, dir, "--tls-cert", certFile, "--tls-key", keyFile)
		pool := x509.NewCertPool()
		pool.AddCert(ts.Certificate())
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "example.com"}}}
		resp, err := c.Get("https://" + address + "/healthz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if b, _ := io.ReadAll(resp.Body); resp.TLS.Version != tls.VersionTLS13 || !strings.Contains(string(b), "true") {
			t.Fatalf("TLS %#x: %s", resp.TLS.Version, b)
		}
	})
}

// What serve can't use is refused before it starts: a stray word would hide the flags after it.
func TestServeRefusesWhatItWouldIgnore(t *testing.T) {
	for name, args := range map[string][]string{
		"a stray word":              {"--url", "https://kinfold.test", "please", "--no-webpush"},
		"a key and no certificate":  {"--url", "https://kinfold.test", "--tls-key", "key.pem"},
		"a certificate and no key":  {"--url", "https://kinfold.test", "--tls-cert", "cert.pem"},
		"a URL that isn't an https": {"--url", "http://kinfold.test"},
	} {
		dir := t.TempDir()
		if err := serve(append(args[:len(args):len(args)], "--data", dir)); err == nil {
			t.Errorf("%s: served", name)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s: it wrote %d files first", name, len(entries))
		}
	}
}
