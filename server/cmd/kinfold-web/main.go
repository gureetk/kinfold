// SPDX-License-Identifier: AGPL-3.0-or-later

// Command kinfold-web is Kinfold's optional web companion, a program of its own so that a
// server that doesn't want a web interface never runs its code. It does two separate things.
//
// The operator's web console shows the admin socket's tasks as pages in a browser, so that
// routine ones need no shell. It shows what the admin socket shows, never a location, a name or
// a role.
//
//	kinfold-web [--data /var/lib/kinfold] [--listen 127.0.0.1:8090] [--host NAME[:PORT],…]
//	            [--backups /var/backups/kinfold]
//
// It runs on the server's machine as the server's user, since it reaches the server only
// through the admin socket in the server's data directory (DATA/admin.sock). It listens on one
// address, the loopback interface by default: reach it over an SSH tunnel that forwards the same
// port, or over a VPN with --listen on the machine's VPN address. It answers only requests that
// name that address, or one given with --host, such as the machine's name on the VPN. It has no
// password: `kinfold admin login` on the server prints a link that opens a session once.
//
// The family web map is a page that becomes one of a person's devices, and shows their family's
// map, decrypting everything in the browser (package webmap).
//
//	kinfold-web map --server https://kinfold.example.org [--listen 127.0.0.1:8091]
//	            [--host NAME[:PORT],…] [--tls-cert FILE --tls-key FILE]
//
// Whoever serves the page could change it to take the browser's keys, which is why the main
// server never serves it. The safest place for it is the family's own computer, reached at
// localhost; on the server's machine it is convenient, but there a hacked server could alter it.
// Browsers keep their cryptography from pages served over plain HTTP anywhere but localhost, so
// elsewhere it needs HTTPS: its own certificate (--tls-cert, --tls-key), or a reverse proxy in
// front, named with --host. It reaches the server over HTTPS, like a phone.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gureetk/kinfold/server/internal/certs"
	"github.com/gureetk/kinfold/server/internal/console"
	"github.com/gureetk/kinfold/server/internal/httplog"
	"github.com/gureetk/kinfold/server/internal/webmap"
)

// stopTime is how long calls under way get at a stop: less than Docker and systemd allow.
const stopTime = 5 * time.Second

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "kinfold-web:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "map" {
		return runMap(args[1:])
	}
	if len(args) > 0 && args[0] == "console" {
		args = args[1:]
	}
	fs := flag.NewFlagSet("kinfold-web", flag.ExitOnError)
	data := fs.String("data", "/var/lib/kinfold", "the server's data directory, which holds its admin socket")
	listen := fs.String("listen", "127.0.0.1:8090", "the one address to listen on: loopback, or the machine's address on a VPN")
	extra := fs.String("host", "", "other names the browser reaches the console by, comma-separated, such as its name on the VPN")
	backups := fs.String("backups", "/var/backups/kinfold", "the folder the console suggests for backups")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return errors.New("usage: kinfold-web [--data DIR] [--listen ADDRESS:PORT] [--host NAME,…] [--backups DIR]")
	}
	hosts, err := allowedHosts(*listen, strings.Split(*extra, ","))
	if err != nil {
		return err
	}
	sock := filepath.Join(*data, "admin.sock")
	admin := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}
	c := console.New(console.Config{Admin: admin, Hosts: hosts, BackupDir: *backups})
	// Backups and map files are copied while the request waits, so writing may take minutes.
	srv := &http.Server{Addr: *listen, Handler: c.Handler(), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 10 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, ErrorLog: httplog.Quiet()}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	slog.Info("console", "listen", *listen, "hosts", strings.Join(hosts, ","), "admin", sock,
		"open", "run kinfold admin login on the server for a link")
	errs := make(chan error, 1)
	go func() { errs <- srv.Serve(l) }()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err = <-errs:
	case <-stop:
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopTime)
	defer cancel()
	srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// allowedHosts are the values of Host the console answers to: the address it listens on, the
// other names of the loopback interface if it listens there, and the names given, with the
// port it listens on unless they carry one. It refuses to listen on every interface at once.
func allowedHosts(listen string, extra []string) ([]string, error) {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return nil, fmt.Errorf("--listen: %w", err)
	}
	ip, ipErr := netip.ParseAddr(host)
	if host == "" || ipErr == nil && ip.IsUnspecified() {
		return nil, errors.New("--listen takes one address, such as 127.0.0.1:8090 or the machine's address on your VPN, not every interface")
	}
	out := []string{strings.ToLower(net.JoinHostPort(host, port))}
	if host == "localhost" || ipErr == nil && ip.IsLoopback() {
		out = append(out, "localhost:"+port, "127.0.0.1:"+port, "[::1]:"+port)
	}
	for _, h := range extra {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(h); err != nil {
			h = net.JoinHostPort(strings.Trim(h, "[]"), port)
		}
		out = append(out, h)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// runMap serves the family web map.
func runMap(args []string) error {
	fs := flag.NewFlagSet("kinfold-web map", flag.ExitOnError)
	server := fs.String("server", "", "the Kinfold server's URL, as its setup codes give it (https://…), or on the same machine the address it listens on (http://127.0.0.1:8080)")
	listen := fs.String("listen", "127.0.0.1:8091", "the one address to listen on")
	extra := fs.String("host", "", "other names the browser reaches the map by, comma-separated, such as a reverse proxy's")
	plain := fs.Bool("plain-http", false, "allow an http:// --server that isn't on loopback, such as the server's container beside this one")
	cert := fs.String("tls-cert", "", "a certificate to serve the page over HTTPS with, PEM")
	key := fs.String("tls-key", "", "the certificate's private key, PEM")
	fs.Parse(args)
	if fs.NArg() > 0 || *server == "" || (*cert == "") != (*key == "") {
		return errors.New("usage: kinfold-web map --server URL [--plain-http] [--listen ADDRESS:PORT] [--host NAME,…] [--tls-cert FILE --tls-key FILE]")
	}
	u, err := url.Parse(*server)
	if err != nil {
		return fmt.Errorf("--server: %w", err)
	}
	hosts, err := mapHosts(*listen, strings.Split(*extra, ","))
	if err != nil {
		return err
	}
	log := slog.Default()
	m, err := webmap.New(webmap.Config{Server: u, PlainHTTP: *plain, Hosts: hosts, TLS: *cert != "", Log: log})
	if err != nil {
		return err
	}
	srv := mapServer(*listen, m.Handler())
	if *cert != "" {
		pair, err := certs.Load(*cert, *key)
		if err != nil {
			return err
		}
		srv.TLSConfig.GetCertificate = pair.Get
	}
	l, err := net.Listen("tcp", *listen)
	if err != nil {
		return err
	}
	scheme := "http"
	if *cert != "" {
		scheme = "https"
	}
	log.Info("web map", "listen", *listen, "hosts", strings.Join(hosts, ","), "open", scheme+"://"+*listen+"/")
	errs := make(chan error, 1)
	go func() {
		if *cert != "" {
			errs <- srv.ServeTLS(l, "", "")
		} else {
			errs <- srv.Serve(l)
		}
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err = <-errs:
	case <-stop:
	}
	ctx, cancel := context.WithTimeout(context.Background(), stopTime)
	defer cancel()
	srv.Shutdown(ctx)
	if errors.Is(err, http.ErrServerClosed) {
		err = nil
	}
	return err
}

// mapHosts are the values of Host the web map answers to: those of [allowedHosts], and the names
// given as they are, without the port it listens on, as a browser names a reverse proxy on 443.
func mapHosts(listen string, extra []string) ([]string, error) {
	out, err := allowedHosts(listen, extra)
	if err != nil {
		return nil, err
	}
	for _, h := range extra {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// mapServer serves the web map. With a certificate it takes TLS 1.3 only. The stream is
// long-lived; it clears these deadlines when it takes over the connection. Its own error log
// is quiet: a failed TLS handshake would leave the browser's address there.
func mapServer(listen string, h http.Handler) *http.Server {
	return &http.Server{Addr: listen, Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 2 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ErrorLog: httplog.Quiet()}
}
