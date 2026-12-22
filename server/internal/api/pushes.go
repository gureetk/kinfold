// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/gureetk/kinfold/server/internal/apns"
	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/push"
	"github.com/gureetk/kinfold/server/internal/store"
)

// Push (API.md §12, PROTOCOL.md §14.2–§14.4): how the server reaches a device that has no
// stream open. What it sends is always the sealed, signed, fixed-size Push.

// PushConfig is how the server reaches push hosts.
type PushConfig struct {
	// Relay is the iOS relay's base URL (API.md §14). Without one, relay registrations are
	// refused.
	Relay string
	// Hosts are Web Push hosts the operator allows without the public-address test, such as
	// a distributor on the home network. HostsOnly refuses every other host.
	Hosts     []string
	HostsOnly bool
	// VAPID is the server's key for Web Push (RFC 8292); without one, Web Push
	// registrations are refused.
	VAPID *ecdsa.PrivateKey
	// Apple holds the server's own Apple push keys, for a family that builds the iOS app
	// itself; without any, apns registrations are refused.
	Apple AppleConfig
	// Client talks to the relay; Resolve looks up push hosts; RootCAs, if set, are the
	// only roots Web Push hosts' certificates may chain to. Tests replace them.
	Client  *http.Client
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	RootCAs *x509.CertPool
	// Tries are the waits before each later try of an alert push that couldn't be delivered;
	// pushTries if nil. Tests replace them.
	Tries []time.Duration
}

// AppleConfig is the server's own Apple push keys (API.md §12).
type AppleConfig struct {
	// BundleID is the app's bundle ID, which Apple calls its topic.
	BundleID string
	// Keys are the keys by environment: "sandbox" for builds run from Xcode, "production"
	// for TestFlight and App Store builds.
	Keys map[string]apns.Key
	// Hosts replace Apple's hosts by environment, and Client the HTTP client that reaches
	// them. Tests set them.
	Hosts  map[string]string
	Client *http.Client
}

// appleHosts are Apple's push hosts by environment.
var appleHosts = map[string]string{"sandbox": apns.Sandbox, "production": apns.Production}

const (
	maxCapability = 1 << 10
	maxAppleToken = apns.MaxDevice
	maxEndpoint   = 1000
	pushTimeout   = 10 * time.Second
	maxSending    = 64 // pushes in flight at once; past that a push is dropped, or an alert waits
	// maxPerAccount is the pushes in flight, or waiting, to the devices of one account: as
	// many as an account may have devices in a circle (PROTOCOL.md §5.3, ADD_DEVICE), so
	// that one upload reaches all of them. Eight accounts fill the pool.
	maxPerAccount = 8
	// maxSilencing is the silence alerts in flight at once. They have slots of their own,
	// and the check makes at most one account's worth (its phones, at most maxPerAccount)
	// for each watching account in a run, so no account holds more than its phones' worth.
	maxSilencing = 64
	// silenceWait is how long a silence alert waits for a slot: one run of the check.
	silenceWait = time.Minute
)

func (c PushConfig) withDefaults() PushConfig {
	if c.Client == nil {
		c.Client = &http.Client{Timeout: pushTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	if c.Resolve == nil {
		c.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if c.Tries == nil {
		c.Tries = pushTries
	}
	return c
}

var deliveryNames = map[uint8]string{push.Alert: "alert", push.Background: "background", push.Location: "location"}

// ---- registration ----

// putPush is PUT /v1/push: the device's push registration, replacing any before it.
func (s *Server) putPush(q *request) error {
	var in struct {
		Kind        string `json:"kind"`
		Notify      b64    `json:"notify"`
		Locate      b64    `json:"locate"`
		Endpoint    string `json:"endpoint"`
		P256dh      b64    `json:"p256dh"`
		Auth        b64    `json:"auth"`
		Environment string `json:"environment"`
	}
	if err := q.json(&in); err != nil {
		return err
	}
	if err := s.cfg.Store.View(func(tx store.Tx) error { return s.session(q, tx, receiving) }); err != nil {
		return err
	}
	reg := store.PushReg{Device: q.dev.ID, Kind: in.Kind}
	switch in.Kind {
	case "relay":
		if s.cfg.Push.Relay == "" {
			return &apiError{status: http.StatusForbidden, code: "forbidden", msg: "this server has no iOS relay"}
		}
		if len(in.Notify) == 0 || len(in.Notify) > maxCapability || len(in.Locate) > maxCapability {
			return badRequest("notify is a capability from the relay, and so is locate if present")
		}
		reg.Notify, reg.Locate = in.Notify, nilIfEmpty(in.Locate)
	case "webpush":
		if s.cfg.Push.VAPID == nil {
			return &apiError{status: http.StatusForbidden, code: "forbidden", msg: "this server has no Web Push key"}
		}
		// The address is looked up, for up to pushTimeout, before it is taken.
		if ok, wait := s.limiter.allow("push/"+string(q.dev.ID), s.limits().PushPerHour, hour, q.now); !ok {
			return rateLimited(wait)
		}
		if err := s.checkPushURL(q.r.Context(), in.Endpoint); err != nil {
			return badRequest(err.Error())
		}
		if _, err := ecdh.P256().NewPublicKey(in.P256dh); err != nil || len(in.Auth) != 16 {
			return badRequest("p256dh is a P-256 public key and auth 16 bytes (RFC 8291)")
		}
		reg.Endpoint, reg.P256dh, reg.Auth = in.Endpoint, in.P256dh, in.Auth
	case "apns":
		if len(s.apple) == 0 {
			return &apiError{status: http.StatusForbidden, code: "forbidden", msg: "this server holds no Apple key"}
		}
		if _, ok := appleHosts[in.Environment]; !ok {
			return badRequest("environment is sandbox or production")
		}
		if s.apple[in.Environment] == nil {
			return &apiError{status: http.StatusForbidden, code: "forbidden", msg: "this server holds no Apple key for " + in.Environment}
		}
		if len(in.Notify) == 0 || len(in.Notify) > maxAppleToken || len(in.Locate) > maxAppleToken {
			return badRequest("notify is an Apple device token of at most 256 bytes, and so is locate if present")
		}
		reg.Notify, reg.Locate, reg.Environment = in.Notify, nilIfEmpty(in.Locate), in.Environment
	default:
		return badRequest("kind is relay, webpush or apns")
	}
	err := s.cfg.Store.Update(func(tx store.Tx) error {
		// Asked again: the device may have been taken off the server while its address was looked
		// up, and a push address stored now would stay behind it.
		if err := s.session(q, tx, receiving); err != nil {
			return err
		}
		return tx.PutPush(reg)
	})
	if err != nil {
		return err
	}
	q.w.WriteHeader(http.StatusNoContent)
	return nil
}

func nilIfEmpty(b []byte) []byte {
	if len(b) == 0 {
		return nil
	}
	return b
}

// deletePush is DELETE /v1/push.
func (s *Server) deletePush(q *request) error {
	if err := s.signedIn(q, receiving); err != nil {
		return err
	}
	err := s.cfg.Store.Update(func(tx store.Tx) error {
		if err := s.session(q, tx, receiving); err != nil {
			return err
		}
		return tx.DeletePush(q.dev.ID)
	})
	if err != nil {
		return err
	}
	q.w.WriteHeader(http.StatusNoContent)
	return nil
}

// ---- push addresses (API.md §12) ----

// checkPushURL checks a Web Push endpoint: https, at most 1,000 bytes, and a host that is
// on the operator's list or resolves to public addresses only.
func (s *Server) checkPushURL(ctx context.Context, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > maxEndpoint || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("the endpoint is an https URL of at most 1,000 bytes")
	}
	_, err = s.pushAddrs(ctx, u.Hostname())
	return err
}

// An addrError is a push address the rules refuse. Its text names no host or address, so it
// may be logged.
type addrError string

func (e addrError) Error() string { return string(e) }

// errNoAddress is a push host that doesn't resolve, which may be the resolver's trouble.
const errNoAddress addrError = "the push host doesn't resolve"

// pushAddrs resolves a push host to the addresses the server may connect to: all of them
// for a host on the operator's list, otherwise only if every one is public.
func (s *Server) pushAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	allowed := slices.ContainsFunc(s.cfg.Push.Hosts, func(h string) bool { return strings.EqualFold(h, host) })
	if !allowed && s.cfg.Push.HostsOnly {
		return nil, addrError("this server sends pushes only to the hosts its operator lists")
	}
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		rctx, cancel := context.WithTimeout(ctx, pushTimeout)
		defer cancel()
		if addrs, err = s.cfg.Push.Resolve(rctx, host); err != nil || len(addrs) == 0 {
			return nil, errNoAddress
		}
	}
	if allowed || !slices.ContainsFunc(addrs, func(a netip.Addr) bool { return !publicAddr(a) }) {
		return addrs, nil
	}
	return nil, addrError("the push host resolves to an address that isn't public")
}

// notPublic are ranges that the netip checks below don't cover and that the server never
// sends to: special-use IPv4 (RFC 6890) and IPv6 ranges, including the IPv4-compatible
// form and Teredo, whose addresses can lead inside a network. The documentation ranges are
// routed nowhere, and the tests use them as public addresses.
var notPublic = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"), // broadcast included
	netip.MustParsePrefix("::/96"),       // IPv4-compatible
	netip.MustParsePrefix("100::/64"),    // discard
	netip.MustParsePrefix("2001::/23"),   // IETF protocol assignments, Teredo among them
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("64:ff9b:1::/48"), // local-use NAT64
}

// Prefixes whose IPv6 addresses carry an IPv4 address that the traffic goes on to.
var (
	nat64     = netip.MustParsePrefix("64:ff9b::/96")
	sixToFour = netip.MustParsePrefix("2002::/16")
)

// publicAddr says whether the server may send to an address: not loopback, private, carrier-
// grade NAT, link-local, unique-local, multicast, unspecified or another special-use range,
// in any form. A NAT64 or 6to4 address is judged by the IPv4 address inside it.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap()
	switch {
	case !a.IsValid(), a.IsUnspecified(), a.IsLoopback(), a.IsPrivate(), a.IsLinkLocalUnicast(), a.IsLinkLocalMulticast(),
		a.IsInterfaceLocalMulticast(), a.IsMulticast():
		return false
	case slices.ContainsFunc(notPublic, func(p netip.Prefix) bool { return p.Contains(a) }):
		return false
	case nat64.Contains(a):
		b := a.As16()
		return publicAddr(netip.AddrFrom4([4]byte(b[12:16])))
	case sixToFour.Contains(a):
		b := a.As16()
		return publicAddr(netip.AddrFrom4([4]byte(b[2:6])))
	}
	return true
}

// ---- sending ----

// pushJob is one push on its way to one device.
type pushJob struct {
	reg      store.PushReg
	account  []byte // the receiving device's account
	ptype    uint8
	sealed   []byte
	sentAt   uint64
	delivery uint8
	// done, if set, is called once with how it went: nil once a push service has taken the
	// push, a *pushLater if it might be taken later, and any other error if it won't be.
	done func(error)
}

// answered reports how the push went.
func (j *pushJob) answered(err error) {
	if j.done != nil {
		j.done(err)
	}
}

// routeOn says whether the server can use a registration: it isn't dead, and the operator hasn't
// switched its route off since.
func (s *Server) routeOn(reg store.PushReg) bool {
	switch reg.Kind {
	case "relay":
		return s.cfg.Push.Relay != ""
	case "webpush":
		return s.cfg.Push.VAPID != nil
	case "apns":
		return s.apple[reg.Environment] != nil
	}
	return false
}

// takesPushes says whether a device can be reached by push.
func (s *Server) takesPushes(device []byte) bool {
	on := false
	s.cfg.Store.View(func(tx store.Tx) error {
		reg, err := tx.Push(device)
		on = err == nil && s.routeOn(reg)
		return nil
	})
	return on
}

// preparePush builds, signs and seals a push for a device without a stream that has a
// registration and a current encryption key; nil otherwise. account is the account the
// caller knows the device by, a circle's log or the server's own list: a registration under
// another account gets nothing, and neither does a device its account has removed. It runs
// inside the transaction that warrants it. A location delivery falls back to fallback where
// the registration can't take one.
func (s *Server) preparePush(tx store.Tx, device, account []byte, ptype uint8, body []byte, delivery, fallback uint8, now uint64) (*pushJob, error) {
	if s.streams.of(device) != nil {
		return nil, nil
	}
	reg, err := tx.Push(device)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	if !s.routeOn(reg) {
		return nil, nil
	}
	dev, err := tx.Device(device)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (dev.Removed || !bytes.Equal(dev.Account, account))) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	b, ok, err := currentBundle(tx, dev, now)
	if err != nil || !ok {
		return nil, err
	}
	if delivery == push.Location && !((reg.Kind == "relay" || reg.Kind == "apns") && reg.Locate != nil) {
		delivery = fallback
	}
	p, err := push.Build(s.cfg.Key, device, ptype, now, body)
	if err != nil {
		return nil, err
	}
	sealed, err := push.Seal(p, device, b)
	if err != nil {
		return nil, err
	}
	return &pushJob{reg: reg, account: dev.Account, ptype: ptype, sealed: sealed, sentAt: now, delivery: delivery}, nil
}

// currentBundle is the device's newest key bundle current at now: the one it registered
// with, or a later one from the log of a circle it is in.
func currentBundle(tx store.Tx, dev store.Device, now uint64) (identity.Bundle, bool, error) {
	var best identity.Bundle
	found := false
	consider := func(b identity.Bundle) {
		if b.Raw != nil && b.CurrentAt(now) && (!found || b.NotBefore > best.NotBefore) {
			best, found = b, true
		}
	}
	if b, ok := identity.ParseBundle(dev.Bundle); ok {
		consider(b)
	}
	circles, err := tx.CirclesOf(dev.Account)
	if err != nil {
		return best, false, err
	}
	for _, c := range circles {
		if d := activeIn(c.State, dev); d != nil {
			consider(d.Bundle)
		}
	}
	return best, found, nil
}

// errNoSlot is a push that found no slot to go out in.
var errNoSlot = &pushLater{err: errors.New("too many pushes in flight")}

// send delivers a push in the background, unless its device has opened a stream since. A Web
// Push address is the receiving member's choice, and one that never answers holds a slot for
// pushTimeout. So each account has at most maxPerAccount pushes in flight or waiting, and its
// own slow addresses can't take the slots other families need. Past that, or with every slot
// taken, a push that only says "fetch" is dropped. An alert (an SOS's wake-up, say) waits up to
// pushTimeout for a slot, and is tried again later if it gets none (wakes.go). A silence alert,
// which only the server's own check makes, takes a slot of its own, so that nothing members
// upload can crowd it out, and waits up to silenceWait for one; one that isn't taken is made
// again by a later check.
func (s *Server) send(j *pushJob) {
	if s.streams.of(j.reg.Device) != nil {
		j.answered(errOnStream)
		return
	}
	if j.ptype == push.Silence {
		s.background(func() { s.silence(j) })
		return
	}
	if !s.pushQuota.take(j.account) {
		slog.Warn("too many pushes in flight to one account; one didn't go out")
		j.answered(errNoSlot)
		return
	}
	run := func() {
		defer s.pushQuota.give(j.account)
		defer func() { <-s.sending }()
		s.deliver(j)
	}
	select {
	case s.sending <- struct{}{}:
		s.background(run)
		return
	default:
	}
	if j.delivery != push.Alert {
		s.pushQuota.give(j.account)
		slog.Warn("too many pushes in flight; one was dropped")
		j.answered(errNoSlot)
		return
	}
	s.background(func() {
		timer := time.NewTimer(pushTimeout)
		defer timer.Stop()
		select {
		case s.sending <- struct{}{}:
			run()
		case <-timer.C:
			s.pushQuota.give(j.account)
			slog.Warn("an alert push found no free slot in time")
			j.answered(errNoSlot)
		}
	})
}

// background runs a push's delivery, counted until it ends.
func (s *Server) background(f func()) {
	s.pending.Add(1)
	go func() {
		defer s.pending.Add(-1)
		f()
	}()
}

// silence delivers a silence alert once one of the slots for them is free.
func (s *Server) silence(j *pushJob) {
	timer := time.NewTimer(silenceWait)
	defer timer.Stop()
	select {
	case s.silencing <- struct{}{}:
	case <-timer.C:
		slog.Warn("a silence alert found no free slot in time")
		j.answered(errNoSlot)
		return
	}
	defer func() { <-s.silencing }()
	s.deliver(j)
}

// accountPushes counts the pushes in flight, or waiting for a slot, to each account.
type accountPushes struct {
	mu sync.Mutex
	n  map[string]int
}

func (a *accountPushes) take(account []byte) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.n == nil {
		a.n = map[string]int{}
	}
	if a.n[string(account)] >= maxPerAccount {
		return false
	}
	a.n[string(account)]++
	return true
}

func (a *accountPushes) give(account []byte) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.n[string(account)] <= 1 {
		delete(a.n, string(account))
		return
	}
	a.n[string(account)]--
}

// FlushPushes waits, up to the timeout, until no push is in flight or waiting for a slot:
// at shutdown, so that the pushes started go out.
func (s *Server) FlushPushes(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for s.pending.Load() > 0 {
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(10 * time.Millisecond)
	}
	return true
}

var (
	errDeadPush = errors.New("the push host says the registration is dead")
	errOnStream = errors.New("the device has opened a stream")
)

func (s *Server) deliver(j *pushJob) {
	ctx, cancel := context.WithTimeout(context.Background(), pushTimeout)
	defer cancel()
	var err error
	switch j.reg.Kind {
	case "relay":
		err = s.sendRelay(ctx, j)
	case "webpush":
		err = s.sendWebPush(ctx, j)
	case "apns":
		err = s.sendApple(ctx, j)
	}
	switch {
	case errors.Is(err, errDeadPush):
		s.dropPush(j)
	case err != nil:
		slog.Warn("a push failed", "kind", j.reg.Kind, "err", err) // no device, address or content
	}
	j.answered(err)
}

// sendRelay hands a push to the iOS relay (API.md §14), signed with the server key.
func (s *Server) sendRelay(ctx context.Context, j *pushJob) error {
	capability := j.reg.Notify
	if j.delivery == push.Location {
		capability = j.reg.Locate
	}
	body, err := json.Marshal(map[string]any{"capability": b64(capability), "sealed": b64(j.sealed), "sent_at": j.sentAt,
		"delivery": deliveryNames[j.delivery], "sig": b64(push.RelaySig(s.cfg.Key, capability, j.sealed, j.sentAt, j.delivery))})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.Push.Relay+"/v1/push", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.cfg.Push.Client.Do(req)
	if err != nil {
		return &pushLater{err: err}
	}
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	resp.Body.Close()
	err = fmt.Errorf("the relay answered %s", resp.Status)
	switch {
	case resp.StatusCode == http.StatusAccepted, resp.StatusCode == http.StatusOK:
		return nil
	case resp.StatusCode == http.StatusGone:
		return errDeadPush
	case busy(resp.StatusCode), resp.StatusCode == http.StatusNotFound:
		// The relay never answers 404: something else answers at its address for now.
		return &pushLater{err: err, after: retryAfter(resp.Header, time.Now())}
	}
	return err
}

// appleClients makes a client for each environment the server holds an Apple key for.
func appleClients(c AppleConfig, clk clock.Clock) map[string]*apns.Client {
	out := map[string]*apns.Client{}
	for env, key := range c.Keys {
		host, ok := c.Hosts[env]
		if !ok {
			host = appleHosts[env]
		}
		if host != "" {
			out[env] = apns.NewClient(host, key, c.Client, func() time.Time { return time.UnixMilli(int64(clk.Now())) })
		}
	}
	return out
}

// sendApple sends a push straight to Apple with the server's own key (API.md §12), as the
// Apple notification the relay would send.
func (s *Server) sendApple(ctx context.Context, j *pushJob) error {
	env := j.reg.Environment
	c := s.apple[env]
	if c == nil {
		return errors.New("no Apple key for the registration's environment")
	}
	device := j.reg.Notify
	if j.delivery == push.Location {
		device = j.reg.Locate
	}
	n, err := push.ForApple(j.delivery, j.sealed, j.sentAt)
	if err != nil {
		return err
	}
	err = c.Send(ctx, apns.Notification{Device: device, Topic: s.cfg.Push.Apple.BundleID + n.TopicSuffix, PushType: n.PushType,
		Priority: n.Priority, Expiration: n.Expiration, Payload: n.Payload})
	s.appleAnswered(env, n.PushType, err)
	var refused *apns.Error
	if err == nil {
		return nil
	}
	if errors.As(err, &refused) && refused.Dead() {
		return errDeadPush
	}
	err = fmt.Errorf("%s %s push: %w", env, n.PushType, err)
	if refused == nil || busy(refused.Status) {
		return &pushLater{err: err}
	}
	return err
}

// appleAnswer is how Apple last answered a push in an environment, for the operator's status.
type appleAnswer struct {
	at     uint64
	answer string
}

// appleAnswered notes Apple's answer: "accepted", or the refusal and the push type.
func (s *Server) appleAnswered(env, pushType string, err error) {
	a := appleAnswer{at: s.cfg.Clock.Now(), answer: "accepted"}
	if err != nil {
		a.answer = pushType + ": " + strings.TrimPrefix(err.Error(), "apns: ")
	}
	s.appleMu.Lock()
	defer s.appleMu.Unlock()
	s.appleLast[env] = a
}

// appleEnvironments are the environments the server holds Apple keys for, in order.
func (s *Server) appleEnvironments() []string {
	envs := slices.Collect(maps.Keys(s.apple))
	slices.Sort(envs)
	return envs
}

// dropPush ends what the push host has called dead. For a location push that is the location
// token alone: Apple ends one by itself, and the phone's notifications still work. Otherwise
// it is the registration, and the device hears of it the next time it opens a stream, or at
// once if it has one open.
func (s *Server) dropPush(j *pushJob) {
	reg := j.reg
	err := s.cfg.Store.Update(func(tx store.Tx) error {
		cur, err := tx.Push(reg.Device)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		} else if err != nil {
			return err
		}
		if cur.Kind != reg.Kind || cur.Environment != reg.Environment {
			return nil // registered again since
		}
		if j.delivery == push.Location {
			if bytes.Equal(cur.Locate, reg.Locate) {
				cur.Locate = nil
				return tx.PutPush(cur)
			}
			return nil
		}
		if !bytes.Equal(cur.Notify, reg.Notify) || cur.Endpoint != reg.Endpoint {
			return nil
		}
		return tx.PutPush(store.PushReg{Device: reg.Device, Kind: "dropped"})
	})
	if err != nil {
		slog.Warn("dropping a dead push registration failed", "err", err)
		return
	}
	s.tellDropped(reg.Device)
}

// tellDropped sends push_dropped to the device's stream, if it has one, and forgets that
// it has to. It looks before it writes, since every stream that opens asks and there is
// hardly ever anything to tell.
func (s *Server) tellDropped(device []byte) {
	st := s.streams.of(device)
	if st == nil {
		return
	}
	dropped := false
	if err := s.cfg.Store.View(func(tx store.Tx) error {
		reg, err := tx.Push(device)
		dropped = err == nil && reg.Kind == "dropped"
		return nil
	}); err != nil || !dropped {
		return
	}
	dropped = false
	err := s.cfg.Store.Update(func(tx store.Tx) error {
		reg, err := tx.Push(device)
		if errors.Is(err, store.ErrNotFound) || (err == nil && reg.Kind != "dropped") {
			return nil
		} else if err != nil {
			return err
		}
		dropped = true
		return tx.DeletePush(device)
	})
	if err == nil && dropped {
		st.event(map[string]any{"type": "push_dropped"}, nil)
	}
}
