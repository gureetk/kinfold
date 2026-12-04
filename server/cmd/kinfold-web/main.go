// SPDX-License-Identifier: AGPL-3.0-or-later

// Command kinfold-web is Kinfold's optional web companion, a program of its own so that a
// server that doesn't want a web interface never runs its code. So far it serves the operator's
// web console: the admin socket's tasks as pages in a browser, so that routine ones need no
// shell. It shows what the admin socket shows, never a location, a name or a role.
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
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/gureetk/kinfold/server/internal/console"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "kinfold-web:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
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
		WriteTimeout: 10 * time.Minute, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10}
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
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
