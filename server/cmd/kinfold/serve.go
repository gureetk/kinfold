// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	neturl "net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gureetk/kinfold/server/internal/admin"
	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/certs"
	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/datadir"
	"github.com/gureetk/kinfold/server/internal/httplog"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/sqlstore"
	"github.com/gureetk/kinfold/server/internal/tiles"
)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	url := fs.String("url", "", "the server's base URL, https and no trailing slash (required)")
	listen := fs.String("listen", "127.0.0.1:8080", "address to listen on")
	data := fs.String("data", defaultData, "data directory: server key, database and admin socket")
	certFile := fs.String("tls-cert", "", "TLS certificate; without it, serve plain HTTP behind a TLS proxy")
	keyFile := fs.String("tls-key", "", "TLS private key")
	trustedProxy := fs.String("trusted-proxy", "", "the reverse proxies in front of the server, as addresses or prefixes, comma-separated, "+
		"such as 127.0.0.1,::1; on their connections, a client's address for the per-address limits comes from X-Forwarded-For")
	noClock := fs.Bool("no-clock-check", false, "don't ask the kernel whether the clock is synchronized")
	relay := fs.String("relay", "", "the iOS relay's base URL (API.md §14); without it, iPhones from the App Store get no pushes")
	pushHosts := fs.String("push-hosts", "", "Web Push hosts allowed without the public-address check, comma-separated")
	pushHostsOnly := fs.Bool("push-hosts-only", false, "send Web Push only to the hosts in --push-hosts")
	noWebPush := fs.Bool("no-webpush", false, "take no Web Push (UnifiedPush) registrations; Android phones then rely on their stream")
	search := fs.String("search", "", "the search add-on: a Photon instance's base URL, such as http://127.0.0.1:2322; without it, no search")
	appleTeam := fs.String("apple-team", "", "your Apple developer team ID, to push to an iOS app you build yourself (API.md §12)")
	appleApp := fs.String("apple-app", "", "that app's bundle ID, such as ca.gureet.kinfold")
	appleSandbox := fs.String("apple-sandbox", "", "an Apple push key for builds run from Xcode: the .p8 file, named AuthKey_KEYID.p8 as Apple names it")
	appleProduction := fs.String("apple-production", "", "an Apple push key for TestFlight and App Store builds, named as for --apple-sandbox")
	fs.Parse(args)
	if fs.NArg() > 0 {
		return fmt.Errorf("serve takes flags alone, and %q isn't one", fs.Arg(0))
	}
	if (*certFile == "") != (*keyFile == "") {
		return errors.New("--tls-cert and --tls-key go together")
	}
	privateFiles()
	if !strings.HasPrefix(*url, "https://") || strings.HasSuffix(*url, "/") {
		return errors.New("--url must be an https URL without a trailing slash")
	}
	if *relay != "" && (!strings.HasPrefix(*relay, "https://") || strings.HasSuffix(*relay, "/")) {
		return errors.New("--relay must be an https URL without a trailing slash")
	}
	if u, err := neturl.Parse(*search); *search != "" && (err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		strings.HasSuffix(*search, "/") || u.RawQuery != "" || u.Fragment != "") {
		return errors.New("--search must be an http or https URL without a trailing slash, such as http://127.0.0.1:2322")
	}
	var hosts []string
	for _, h := range strings.Split(*pushHosts, ",") {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	proxies, err := parseProxies(*trustedProxy)
	if err != nil {
		return err
	}
	apple, err := loadApple(*appleTeam, *appleApp, *appleSandbox, *appleProduction)
	if err != nil {
		return err
	}
	if *certFile == "" && len(proxies) == 0 {
		slog.Warn("plain HTTP and no --trusted-proxy: every client behind the proxy counts as one address for the per-address limits")
	}
	if err := os.MkdirAll(*data, 0o700); err != nil {
		return err
	}
	// Before anything in the directory is opened or replaced: another server may be using it.
	release, err := datadir.Lock(*data)
	if err != nil {
		return err
	}
	defer release()
	if err := datadir.Tidy(*data); err != nil {
		slog.Warn("what a backup or a restore that was cut short left behind couldn't be deleted", "err", err)
	}
	key, err := loadKey(filepath.Join(*data, "server.key"))
	if err != nil {
		return err
	}
	var vapid *ecdsa.PrivateKey
	if !*noWebPush {
		if vapid, err = loadVAPID(filepath.Join(*data, "vapid.key")); err != nil {
			return err
		}
	}
	library, err := tiles.Open(filepath.Join(*data, "tiles"))
	if err != nil {
		return err
	}
	st, err := sqlstore.Open(filepath.Join(*data, "kinfold.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	limits, err := savedLimits(st)
	if err != nil {
		return err
	}
	clk := clock.System{CheckSync: !*noClock}
	handler := api.New(api.Config{URL: *url, Key: key, Clock: clk, Store: st, Tiles: library, Search: *search, DataDir: *data, Limits: limits,
		Push: api.PushConfig{Relay: *relay, Hosts: hosts, HostsOnly: *pushHostsOnly, VAPID: vapid, Apple: apple}, TrustedProxies: proxies})

	srv := apiServer(*listen, handler)
	if *certFile != "" {
		pair, err := certs.Load(*certFile, *keyFile)
		if err != nil {
			return err
		}
		srv.TLSConfig.GetCertificate = pair.Get
	}
	adminSrv := &http.Server{Handler: (&admin.Admin{Store: st, Clock: clk, Key: key, URL: *url, Notify: handler.Notice,
		Tiles: library, API: handler, DataDir: *data}).Handler(), ReadHeaderTimeout: 10 * time.Second}

	sock := filepath.Join(*data, datadir.Socket)
	os.Remove(sock) // a server that was killed leaves it there
	al, err := net.Listen("unix", sock)
	if err != nil {
		return err
	}
	if err := os.Chmod(sock, 0o600); err != nil {
		return err
	}
	errs := make(chan error, 2)
	go func() { errs <- adminSrv.Serve(al) }()
	go func() {
		if *certFile != "" {
			errs <- srv.ListenAndServeTLS("", "")
		} else {
			errs <- srv.ListenAndServe()
		}
	}()
	slog.Info("serving", "url", *url, "listen", *listen, "admin", sock)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(stop)
	rounds, endRounds := context.WithCancel(context.Background())
	defer endRounds()
	var working sync.WaitGroup
	working.Go(func() { everyMinute(rounds, handler) })
	select {
	case err = <-errs:
	case <-stop:
	}
	endRounds()
	shutDown(handler, &working, srv, adminSrv)
	return err
}

// How long a stop may take: Docker and systemd end a program that takes longer than they allow
// it, by default 10 seconds for Docker (stop_grace_period in deploy/compose, TimeoutStopSec in
// deploy/kinfold.service).
const (
	finishTime = 5 * time.Second // for the calls under way
	flushTime  = 3 * time.Second // then for the pushes they made
)

// shutDown stops taking calls and lets those under way finish, with the round that working may
// be at, and only then waits for the pushes that are going out, since any of those can make more.
func shutDown(handler *api.Server, working *sync.WaitGroup, servers ...*http.Server) {
	ctx, cancel := context.WithTimeout(context.Background(), finishTime)
	defer cancel()
	var all sync.WaitGroup
	for _, srv := range servers {
		all.Go(func() {
			if srv.Shutdown(ctx) != nil {
				srv.Close()
			}
		})
	}
	all.Go(func() { handler.Stop(finishTime) })
	all.Go(func() {
		done := make(chan struct{})
		go func() { working.Wait(); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
		}
	})
	all.Wait()
	if !handler.FlushPushes(flushTime) {
		slog.Warn("stopped with pushes still going out")
	}
}

// everyMinute sweeps away what has run out (API.md §15), runs the silence check (§8) and
// forgets link mailboxes that have ended (§10): at start, then every minute until ctx ends. It
// logs counts, never what it deleted.
func everyMinute(ctx context.Context, s *api.Server) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if n, err := s.Sweep(); err != nil {
			slog.Error("sweep failed", "err", err)
		} else if n != (store.Swept{}) {
			slog.Info("swept", "envelopes", n.Envelopes, "replay_records", n.Seen, "sessions", n.Sessions,
				"challenges", n.Challenges, "tokens", n.Tokens, "invites", n.Invites, "removals", n.Removals,
				"watches", n.Watches, "shares", n.Shares, "circles", n.Circles, "objects", n.Objects,
				"objects_cleared", n.Cleared, "dropped_for_space", n.Dropped)
		}
		if err := s.CheckSilences(); err != nil {
			slog.Error("silence check failed", "err", err)
		}
		s.SweepLinks()
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// apiServer serves the API. With a certificate it takes TLS 1.3 only. Its own error log is
// quiet: a failed TLS handshake would leave the client's address there.
func apiServer(listen string, h http.Handler) *http.Server {
	return &http.Server{Addr: listen, Handler: h,
		ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ErrorLog: httplog.Quiet()}
}

// parseProxies reads --trusted-proxy: addresses or prefixes, comma-separated. A prefix that
// covers every address is refused, since it would let any client choose its own address.
func parseProxies(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := netip.ParsePrefix(f)
		if err != nil {
			a, err := netip.ParseAddr(f)
			if err != nil || a.Zone() != "" {
				return nil, fmt.Errorf("--trusted-proxy: %q is neither an address nor a prefix such as 10.0.0.0/8", f)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 { // the server reads such addresses as IPv4
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		if p.Bits() == 0 {
			return nil, fmt.Errorf("--trusted-proxy: %s would trust every address", f)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// savedLimits are the rate limits the operator has set (kinfold limits); the rest keep their
// defaults.
func savedLimits(st store.Store) (api.Limits, error) {
	var l api.Limits
	err := st.View(func(tx store.Tx) error {
		s, err := tx.Settings()
		if err != nil || s.Limits == "" {
			return err
		}
		return json.Unmarshal([]byte(s.Limits), &l)
	})
	return l, err
}
