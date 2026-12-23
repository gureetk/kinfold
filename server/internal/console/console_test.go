// SPDX-License-Identifier: AGPL-3.0-or-later

package console_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/admin"
	"github.com/gureetk/kinfold/server/internal/api"
	"github.com/gureetk/kinfold/server/internal/clock"
	"github.com/gureetk/kinfold/server/internal/console"
	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/storetest"
	"github.com/gureetk/kinfold/server/internal/tiles"
	"github.com/gureetk/kinfold/server/internal/tiles/tilestest"
	"github.com/gureetk/kinfold/server/internal/wire"
)

const host = "127.0.0.1:8090"

// handlerTransport carries the console's requests straight to the admin socket's handler.
type handlerTransport struct{ h http.Handler }

func (t handlerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	t.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

type failing struct{}

func (failing) RoundTrip(*http.Request) (*http.Response, error) { return nil, errors.New("no socket") }

type rig struct {
	t       *testing.T
	st      store.Store
	key     ed25519.PrivateKey
	admin   http.Handler
	console http.Handler
	now     time.Time
	lib     *tiles.Library
}

func newRig(t *testing.T) *rig {
	seed := sha256.Sum256([]byte("kinfold console test key"))
	r := &rig{t: t, st: storetest.New(t), key: ed25519.NewKeyFromSeed(seed[:]), now: time.UnixMilli(1_793_635_200_000)}
	clk := clock.NewFake(uint64(r.now.UnixMilli()))
	lib, err := tiles.Open(filepath.Join(t.TempDir(), "tiles"))
	if err != nil {
		t.Fatal(err)
	}
	r.lib = lib
	srv := api.New(api.Config{URL: "https://kinfold.example.org", Key: r.key, Clock: clk, Store: r.st, DataDir: t.TempDir()})
	r.admin = (&admin.Admin{Store: r.st, Clock: clk, Key: r.key, URL: "https://kinfold.example.org", API: srv, Tiles: lib}).Handler()
	r.console = console.New(console.Config{Admin: handlerTransport{r.admin}, Hosts: []string{host, "localhost:8090"},
		BackupDir: "/var/backups/kinfold", Now: func() time.Time { return r.now }}).Handler()
	return r
}

// link is a one-time code from the admin socket, as `kinfold admin login` gets it.
func (r *rig) link() string {
	rec := httptest.NewRecorder()
	r.admin.ServeHTTP(rec, httptest.NewRequest("POST", "/console/links", nil))
	var out struct{ Code string }
	json.Unmarshal(rec.Body.Bytes(), &out)
	return out.Code
}

type browser struct {
	r      *rig
	cookie string
}

func (b *browser) do(req *http.Request) *httptest.ResponseRecorder {
	if req.Host == "example.com" {
		req.Host = host
	}
	if b.cookie != "" {
		req.Header.Set("Cookie", "kinfold_console="+b.cookie)
	}
	rec := httptest.NewRecorder()
	b.r.console.ServeHTTP(rec, req)
	return rec
}

func (b *browser) get(path string) *httptest.ResponseRecorder {
	return b.do(httptest.NewRequest("GET", path, nil))
}

// post sends a form from the console's own page, with the anti-forgery token on the page it
// last saw unless the form has one.
func (b *browser) post(path string, form url.Values) *httptest.ResponseRecorder {
	b.r.t.Helper()
	if form.Get("csrf") == "" {
		form.Set("csrf", b.csrf())
	}
	req := httptest.NewRequest("POST", path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "http://"+host)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	return b.do(req)
}

var csrfRE = regexp.MustCompile(`name="csrf" value="([^"]+)"`)

func (b *browser) csrf() string {
	b.r.t.Helper()
	m := csrfRE.FindStringSubmatch(b.get("/").Body.String())
	if m == nil {
		b.r.t.Fatal("no anti-forgery token on the page")
	}
	return m[1]
}

// signIn opens a session with a fresh link.
func (r *rig) signIn() *browser {
	r.t.Helper()
	b := &browser{r: r}
	rec := b.get("/login?code=" + r.link())
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		r.t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == "kinfold_console" {
			b.cookie = c.Value
		}
	}
	return b
}

// page is a page the browser reads, and must get with status want.
func (b *browser) page(path string, want int) string {
	b.r.t.Helper()
	rec := b.get(path)
	if rec.Code != want {
		b.r.t.Fatalf("GET %s: %d, want %d\n%s", path, rec.Code, want, rec.Body)
	}
	return rec.Body.String()
}

// act posts a form and follows where it leads, returning that page.
func (b *browser) act(path string, form url.Values) string {
	b.r.t.Helper()
	rec := b.post(path, form)
	switch rec.Code {
	case http.StatusSeeOther:
		return b.page(rec.Header().Get("Location"), http.StatusOK)
	case http.StatusOK:
		return rec.Body.String()
	}
	b.r.t.Fatalf("POST %s: %d\n%s", path, rec.Code, rec.Body)
	return ""
}

func mustContain(t *testing.T, page string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(page, w) {
			t.Errorf("the page lacks %q:\n%s", w, page)
		}
	}
}

// Every answer carries the headers that keep the page to itself; a request that names another
// host is turned away; a page without a session says how to open one.
func TestGuard(t *testing.T) {
	r := newRig(t)
	b := &browser{r: r}
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "attacker.example:8090" // DNS rebinding: the attacker's name, resolving to 127.0.0.1
	rec := b.do(req)
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("another host: %d", rec.Code)
	}
	rec = b.get("/")
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Body.String(), "kinfold admin login") {
		t.Errorf("no session: %d %s", rec.Code, rec.Body)
	}
	for _, rec := range []*httptest.ResponseRecorder{rec, b.do(req), b.get("/console.css")} {
		h := rec.Header()
		if !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") ||
			!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") || h.Get("X-Frame-Options") != "DENY" ||
			h.Get("Referrer-Policy") != "same-origin" || h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("headers: %v", h)
		}
	}
	if strings.Contains(b.page("/console.css", http.StatusOK), "<") {
		t.Error("the stylesheet isn't one")
	}
	// The other names of the loopback interface it was given work too.
	req = httptest.NewRequest("GET", "/console.css", nil)
	req.Host = "LOCALHOST:8090"
	if rec := b.do(req); rec.Code != http.StatusOK {
		t.Errorf("localhost: %d", rec.Code)
	}
}

// A link opens a session once, with a cookie that scripts and other sites can't use.
func TestLogin(t *testing.T) {
	r := newRig(t)
	b := &browser{r: r}
	if rec := b.get("/login?code=" + wire.EncodeB64u(make([]byte, 32))); rec.Code != http.StatusForbidden {
		t.Errorf("a made-up code: %d", rec.Code)
	}
	if rec := b.get("/login"); rec.Code != http.StatusForbidden {
		t.Errorf("no code: %d", rec.Code)
	}
	code := r.link()
	rec := b.get("/login?code=" + code)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	set := rec.Header().Get("Set-Cookie")
	if !strings.Contains(set, "HttpOnly") || !strings.Contains(set, "SameSite=Strict") || !strings.Contains(set, "Path=/") {
		t.Errorf("cookie: %s", set)
	}
	if rec := b.get("/login?code=" + code); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "used already") {
		t.Errorf("the code again: %d %s", rec.Code, rec.Body)
	}
	b = r.signIn()
	fp := identity.Fingerprint(r.key.Public().(ed25519.PublicKey))
	mustContain(t, b.page("/", http.StatusOK), fp, "Overview", "synchronized", "Free disk", "/var/backups/kinfold/kinfold-2026-11-02-1600.tar")
}

// Actions come only from the console's own pages, with the session's token.
func TestForgery(t *testing.T) {
	r := newRig(t)
	b := r.signIn()
	csrf := b.csrf()
	send := func(origin, site, token string) int {
		req := httptest.NewRequest("POST", "/tokens", strings.NewReader(url.Values{"csrf": {token}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		return b.do(req).Code
	}
	for _, c := range []struct {
		origin, site, token string
	}{
		{"", "", csrf},                                       // no Origin
		{"http://attacker.example", "", csrf},                // another site
		{"http://attacker.example:8090", "cross-site", csrf}, // another site
		{"http://" + host, "same-site", csrf},                // another port on the same machine
		{"null", "", csrf},                                   // a sandboxed frame or a file
		{"http://" + host, "same-origin", ""},                // no token
		{"http://" + host, "same-origin", csrf + "x"},        // a wrong token
	} {
		if got := send(c.origin, c.site, c.token); got != http.StatusForbidden {
			t.Errorf("%+v: %d", c, got)
		}
	}
	var toks []any
	rec := httptest.NewRecorder()
	r.admin.ServeHTTP(rec, httptest.NewRequest("GET", "/tokens", nil))
	json.Unmarshal(rec.Body.Bytes(), &toks)
	if len(toks) != 0 {
		t.Fatalf("a refused action made %d tokens", len(toks))
	}
	if got := send("http://"+host, "same-origin", csrf); got != http.StatusOK {
		t.Errorf("from the console: %d", got)
	}
	// A token from another session doesn't do.
	other := r.signIn()
	if got := send("http://"+host, "", other.csrf()); got != http.StatusForbidden {
		t.Errorf("another session's token: %d", got)
	}
	// After an action, the console goes only to its own pages.
	rec = b.post("/repair/end", url.Values{"back": {"//attacker.example/"}})
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/" {
		t.Errorf("back elsewhere: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	rec = b.post("/repair/end", url.Values{"back": {"/settings"}})
	if rec.Header().Get("Location") != "/settings" {
		t.Errorf("back to settings: %s", rec.Header().Get("Location"))
	}
	// A form too large is refused.
	if rec := b.post("/tokens", url.Values{"x": {strings.Repeat("a", 70<<10)}}); rec.Code != http.StatusBadRequest {
		t.Errorf("a large form: %d", rec.Code)
	}
}

// A session ends after 30 minutes idle, after 4 hours whatever, and when its person signs out.
func TestSessions(t *testing.T) {
	r := newRig(t)
	b := r.signIn()
	r.now = r.now.Add(console.IdleLife - time.Second)
	b.page("/", http.StatusOK)
	r.now = r.now.Add(console.IdleLife)
	b.page("/", http.StatusUnauthorized)

	b = r.signIn()
	for range 15 {
		r.now = r.now.Add(console.MaxLife / 16)
		b.page("/circles", http.StatusOK)
	}
	r.now = r.now.Add(console.MaxLife / 16)
	b.page("/circles", http.StatusUnauthorized)

	b = r.signIn()
	mustContain(t, b.act("/logout", url.Values{}), "signed out")
	b.page("/", http.StatusUnauthorized)
	if rec := b.post("/tokens", url.Values{"csrf": {"x"}}); rec.Code != http.StatusUnauthorized {
		t.Errorf("an action after signing out: %d", rec.Code)
	}
}

// The pages do what the command line does.
func TestPages(t *testing.T) {
	r := newRig(t)
	b := r.signIn()

	// A setup code, as a QR code and as text.
	page := b.act("/setup", url.Values{"hours": {"2"}})
	mustContain(t, page, `<svg class="qr"`, "KFS0", identity.Fingerprint(r.key.Public().(ed25519.PublicKey)), "2026-11-02 18:00 UTC")
	mustContain(t, b.act("/setup", url.Values{"hours": {"721"}}), "hours is a whole number from 1 to 720")

	// A token is shown once, then listed by ID and revoked.
	page = b.act("/tokens", url.Values{"days": {"3"}})
	id := regexp.MustCompile(`to revoke it: <code>([0-9a-f]{16})</code>`).FindStringSubmatch(page)
	if id == nil {
		t.Fatalf("no token ID:\n%s", page)
	}
	mustContain(t, b.page("/tokens", http.StatusOK), id[1], "2026-11-05 16:00 UTC", "waiting")
	mustContain(t, b.act("/tokens/revoke", url.Values{"id": {id[1]}}), "revoked")
	mustContain(t, b.act("/tokens/revoke", url.Values{"id": {id[1]}}), "no such token")

	// Accounts and devices, with nicknames that are only ever text.
	acc, dev := bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{3}, 16)
	r.st.Update(func(tx store.Tx) error {
		tx.PutAccount(store.Account{ID: acc, IK: bytes.Repeat([]byte{2}, 16), CreatedAt: 1_793_000_000_000})
		return tx.PutDevice(store.Device{ID: dev, Account: acc, Kind: 1, DSK: bytes.Repeat([]byte{4}, 16), Cert: []byte("c"),
			Bundle: []byte("b"), CreatedAt: 1_793_000_000_000, LastSeenAt: 1_793_600_000_000})
	})
	page = b.page("/accounts", http.StatusOK)
	mustContain(t, page, wire.EncodeB64u(acc), wire.EncodeB64u(dev), "phone", "2026-11-02", "in 0 circles")
	page = b.act("/devices/nickname", url.Values{"id": {wire.EncodeB64u(dev)}, "nickname": {`<script>alert(1)</script>`}})
	if strings.Contains(page, "<script>") || !strings.Contains(page, "&lt;script&gt;") {
		t.Errorf("a nickname isn't escaped:\n%s", page)
	}
	mustContain(t, b.act("/accounts/nickname", url.Values{"id": {wire.EncodeB64u(acc)}, "nickname": {"Grandma's"}}),
		"Nickname saved", "Grandma&#39;s")
	mustContain(t, b.act("/devices/nickname", url.Values{"id": {wire.EncodeB64u(dev)}, "nickname": {strings.Repeat("x", 65)}}),
		"at most 64 bytes")
	mustContain(t, b.act("/operators", url.Values{"id": {wire.EncodeB64u(acc)}, "on": {"yes"}}), "now an operator", "an operator.")
	mustContain(t, b.act("/operators", url.Values{"id": {wire.EncodeB64u(acc)}, "on": {"no"}}), "no longer an operator")

	// Removing needs the box ticked.
	mustContain(t, b.act("/devices/remove", url.Values{"id": {wire.EncodeB64u(dev)}}), "tick the box")
	r.st.View(func(tx store.Tx) error {
		if _, err := tx.Device(dev); err != nil {
			t.Error("a device went without the box ticked")
		}
		return nil
	})
	mustContain(t, b.act("/devices/remove", url.Values{"id": {wire.EncodeB64u(dev)}, "confirm": {"yes"}}), "Device removed")
	mustContain(t, b.act("/accounts/remove", url.Values{"id": {wire.EncodeB64u(acc)}, "confirm": {"yes"}}), "Account removed")
	mustContain(t, b.page("/accounts", http.StatusOK), "No accounts yet")

	mustContain(t, b.page("/circles", http.StatusOK), "No circles yet")

	// Settings, limits and repair mode.
	page = b.act("/settings", url.Values{"web_devices": {"on"}, "member_tokens": {"off"}, "web_tile_ranges": {"off"}})
	mustContain(t, page, "Settings saved", `name="web_devices" value="on" checked`, `name="member_tokens" value="off" checked`)
	page = b.act("/limits", url.Values{"name": {"search_per_minute"}, "value": {"12"}})
	mustContain(t, page, "search_per_minute is 12", "12 (yours)")
	mustContain(t, b.act("/limits", url.Values{"name": {"search_per_minute"}, "value": {"0"}}), "from 1 to 1,000,000")
	mustContain(t, b.act("/limits", url.Values{"name": {"no_such_limit"}, "value": {"5"}}), "no limit is called")
	mustContain(t, b.act("/limits", url.Values{"name": {"search_per_minute"}, "reset": {"yes"}}), "back to its default")
	page = b.act("/repair/start", url.Values{"hours": {"5"}, "back": {"/settings"}})
	mustContain(t, page, "Repair mode is on until 2026-11-02 21:00 UTC", "End repair mode")
	mustContain(t, b.page("/", http.StatusOK), "on until 2026-11-02 21:00 UTC")
	mustContain(t, b.act("/repair/end", url.Values{"back": {"/settings"}}), "Repair mode ended", "Start repair mode")

	// Maps, from files on the server.
	bc := [4]float64{-139.1, 48.2, -114.0, 60.0}
	file := filepath.Join(t.TempDir(), "bc.pmtiles")
	os.WriteFile(file, tilestest.Archive(0, 15, bc, 4096), 0o600)
	mustContain(t, b.page("/maps", http.StatusOK), "No regions")
	mustContain(t, b.act("/regions", url.Values{"id": {"bc"}, "name": {"British Columbia"}, "file": {file}}),
		"Region bc is on offer", "zoom 0 to 15", "British Columbia")
	mustContain(t, b.act("/coarse", url.Values{"file": {file}}), "zoom") // past zoom 13: refused, with the reason
	if _, ok := r.lib.Coarse(); ok {
		t.Error("a detailed map became the coarse one")
	}
	mustContain(t, b.act("/regions/remove", url.Values{"id": {"bc"}}), "tick the box")
	mustContain(t, b.act("/regions/remove", url.Values{"id": {"bc"}, "confirm": {"yes"}}), "Region removed", "No regions")

	// A backup by a server that can't make one says why.
	mustContain(t, b.act("/backup", url.Values{"file": {filepath.Join(t.TempDir(), "b.tar")}}), "no data directory to back up")
}

// A console whose server doesn't answer says so.
func TestNoServer(t *testing.T) {
	h := console.New(console.Config{Admin: failing{}, Hosts: []string{host}}).Handler()
	req := httptest.NewRequest("GET", "/login?code=x", nil)
	req.Host = host
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "is the server running") {
		t.Errorf("%d %s", rec.Code, rec.Body)
	}
}
