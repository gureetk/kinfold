// SPDX-License-Identifier: AGPL-3.0-or-later

package webmap

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/gureetk/kinfold/server/internal/envelope"
	"github.com/gureetk/kinfold/server/internal/memberlog"
)

// The page runs reference/js/kinfold.mjs exactly as the vectors check it, with its license.
func TestReferenceCopy(t *testing.T) {
	for here, there := range map[string]string{
		"static/kinfold.mjs":             "../../../reference/js/kinfold.mjs",
		"static/kinfold.mjs.LICENSE.txt": "../../../LICENSES/Apache-2.0.txt",
	} {
		a, err := os.ReadFile(here)
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(there)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs from %s: copy it again", here, there)
		}
	}
}

// upstream is a stand-in for the Kinfold server that records what reaches it.
type upstream struct {
	*httptest.Server
	mu   sync.Mutex
	seen []*http.Request
	body [][]byte
	ws   func(w http.ResponseWriter, r *http.Request)
}

func newUpstream(t *testing.T) *upstream {
	u := &upstream{}
	u.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/v1/stream") && u.ws != nil {
			u.ws(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.seen = append(u.seen, r.Clone(context.Background()))
		u.body = append(u.body, b)
		u.mu.Unlock()
		h := w.Header()
		h.Set("Kinfold-Time", "1793635200000")
		h.Set("Set-Cookie", "tracking=1")
		h.Set("Content-Security-Policy", "default-src *")
		h.Set("X-Internal", "secret")
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		io.WriteString(w, `{"ok":true}`)
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *upstream) last() (*http.Request, []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.seen) == 0 {
		return nil, nil
	}
	return u.seen[len(u.seen)-1], u.body[len(u.body)-1]
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.seen)
}

// page is the web map in front of up, at its own address.
func page(t *testing.T, up *upstream) (*httptest.Server, string) {
	srv, host, _ := pageAndMap(t, up)
	return srv, host
}

// pageAndMap is page, with the web map itself.
func pageAndMap(t *testing.T, up *upstream) (*httptest.Server, string, *Map) {
	var m *Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { m.Handler().ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	host := strings.TrimPrefix(srv.URL, "http://")
	server, _ := url.Parse(up.URL + "/base")
	var err error
	m, err = New(Config{Server: server, Transport: up.Client().Transport, Hosts: []string{host}})
	if err != nil {
		t.Fatal(err)
	}
	return srv, host, m
}

func do(t *testing.T, method, u string, body []byte, header map[string]string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest(method, u, bytes.NewReader(body))
	if body == nil {
		req, _ = http.NewRequest(method, u, nil)
	}
	for k, v := range header {
		if k == "Host" {
			req.Host = v
		} else {
			req.Header.Set(k, v)
		}
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { resp.Body.Close() })
	return resp
}

func TestNew(t *testing.T) {
	for _, bad := range []string{"http://kinfold.example", "http://192.0.2.1:8080", "https://", "https://u:p@kinfold.example",
		"https://kinfold.example?x=1", "ftp://x", "ws://127.0.0.1:8080"} {
		u, _ := url.Parse(bad)
		if _, err := New(Config{Server: u}); err == nil {
			t.Errorf("%s is taken", bad)
		}
	}
	// Plain HTTP elsewhere only when asked for, as for a container beside it.
	beside, _ := url.Parse("http://kinfold:8080")
	if _, err := New(Config{Server: beside, PlainHTTP: true}); err != nil {
		t.Errorf("http://kinfold:8080 with PlainHTTP: %v", err)
	}
	// Plain HTTP only to this machine, where the server listens behind its TLS proxy.
	for _, good := range []string{"https://kinfold.example", "https://kinfold.example:8443/k", "http://127.0.0.1:8080", "http://[::1]:8080", "http://localhost:8080"} {
		u, _ := url.Parse(good)
		if _, err := New(Config{Server: u}); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	if _, err := New(Config{}); err == nil {
		t.Error("no server is taken")
	}
}

// On the server's own machine the map may call it over plain HTTP, behind the server's TLS proxy.
func TestPlainLoopback(t *testing.T) {
	var got string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.Path
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `[]`)
	}))
	t.Cleanup(up.Close)
	server, _ := url.Parse(up.URL)
	m, err := New(Config{Server: server, Hosts: []string{"map.example"}})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://map.example/api/v1/devices", nil)
	rec := httptest.NewRecorder()
	m.Handler().ServeHTTP(rec, req)
	if rec.Code != 200 || got != "/v1/devices" {
		t.Fatalf("%d, the server was asked for %q", rec.Code, got)
	}
}

func TestPage(t *testing.T) {
	srv, host := page(t, newUpstream(t))
	resp := do(t, "GET", srv.URL+"/", nil, nil)
	h := resp.Header
	if resp.StatusCode != 200 || !strings.HasPrefix(h.Get("Content-Type"), "text/html") || h.Get("Cache-Control") != "no-store" {
		t.Fatalf("the page: %d %v", resp.StatusCode, h)
	}
	csp := h.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "connect-src 'self' ws://" + host + " wss://" + host, "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "unsafe") {
		t.Errorf("CSP %q allows something unsafe", csp)
	}
	for k, v := range map[string]string{"X-Frame-Options": "DENY", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "same-origin",
		"Cross-Origin-Opener-Policy": "same-origin"} {
		if h.Get(k) != v {
			t.Errorf("%s: %q", k, h.Get(k))
		}
	}
	if h.Get("Strict-Transport-Security") != "" {
		t.Error("HSTS over plain HTTP")
	}
	b, _ := io.ReadAll(resp.Body)
	if !bytes.Contains(b, []byte(`<script type="module" src="/assets/app.js">`)) || bytes.Contains(b, []byte("<script>")) {
		t.Error("the page doesn't load its script as a file, or carries one inline")
	}

	for _, name := range []string{"app.js", "device.mjs", "family.mjs", "familymap.mjs", "blocks.mjs", "store.mjs", "keep.mjs", "rows.mjs", "qr.mjs", "pq.mjs", "kinfold.mjs", "webmap.css",
		"maplibre-gl.mjs", "maplibre-gl-worker.mjs", "maplibre-gl.css", "pmtiles.js", "map-style.json", "map-style-dark.json",
		"mapstyle.js", "glyphs/Noto%20Sans%20Regular/0-255.pbf", "kinfold.mjs.LICENSE.txt", "maplibre-gl.LICENSE.txt"} {
		resp := do(t, "GET", srv.URL+"/assets/"+name, nil, map[string]string{"Accept-Encoding": "gzip"})
		if resp.StatusCode != 200 || resp.Header.Get("ETag") == "" || resp.Header.Get("Cache-Control") != "no-cache" {
			t.Errorf("%s: %d %v", name, resp.StatusCode, resp.Header)
		}
		again := do(t, "GET", srv.URL+"/assets/"+name, nil, map[string]string{"Accept-Encoding": "gzip", "If-None-Match": resp.Header.Get("ETag")})
		if again.StatusCode != http.StatusNotModified {
			t.Errorf("%s again: %d", name, again.StatusCode)
		}
	}
	if do(t, "GET", srv.URL+"/assets/maplibre-gl.mjs", nil, map[string]string{"Accept-Encoding": "gzip"}).Header.Get("Content-Encoding") != "gzip" {
		t.Error("MapLibre isn't gzipped")
	}
	if resp := do(t, "GET", srv.URL+"/assets/../webmap.go", nil, nil); resp.StatusCode == 200 {
		t.Error("a path out of the assets is served")
	}
	for _, p := range []string{"/assets/webmap.go", "/assets/vendor.py", "/assets/share.js", "/assets/index.html.bak", "/assets/family_test.mjs", "/assets/blocks_test.mjs", "/assets/qr_test.mjs", "/assets/device_test.mjs", "/assets/pq_test.mjs",
		"/assets/glyphs/Noto%20Sans%20Bold/0-255.pbf", "/nothing", "/api", "/api/v1/accounts", "/static/app.js"} {
		if resp := do(t, "GET", srv.URL+p, nil, nil); resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}

// A request that names another host is refused: DNS rebinding, or a proxy nobody named.
func TestHosts(t *testing.T) {
	up := newUpstream(t)
	srv, _ := page(t, up)
	for _, p := range []string{"/", "/assets/app.js", "/api/.well-known/kinfold"} {
		resp := do(t, "GET", srv.URL+p, nil, map[string]string{"Host": "evil.example"})
		if resp.StatusCode != http.StatusMisdirectedRequest || resp.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	if up.count() != 0 {
		t.Error("a misdirected call reached the server")
	}
}

func TestForward(t *testing.T) {
	up := newUpstream(t)
	srv, host := page(t, up)
	origin := "http://" + host

	resp := do(t, "GET", srv.URL+"/api/.well-known/kinfold", nil, map[string]string{"Cookie": "a=b", "Authorization": "Bearer t"})
	r, _ := up.last()
	if resp.StatusCode != http.StatusCreated || r == nil || r.URL.Path != "/base/.well-known/kinfold" {
		t.Fatalf("discovery: %d %v", resp.StatusCode, r)
	}
	if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "Bearer t" || !strings.HasPrefix(r.Header.Get("X-Forwarded-For"), "127.0.0.1") {
		t.Errorf("headers sent: %v", r.Header)
	}
	h := resp.Header
	if h.Get("Kinfold-Time") != "1793635200000" || h.Get("Set-Cookie") != "" || h.Get("X-Internal") != "" ||
		!strings.HasPrefix(h.Get("Content-Security-Policy"), "default-src 'none'") || h.Get("Cache-Control") != "no-store" {
		t.Errorf("headers returned: %v", h)
	}

	body := []byte(`{"link_id":"x","direction":2,"expires_at":1}`)
	resp = do(t, "POST", srv.URL+"/api/v1/links", body, map[string]string{"Origin": origin, "Content-Type": "application/json",
		"Kinfold-Api": "1", "X-Forwarded-For": "198.51.100.7"})
	r, got := up.last()
	if resp.StatusCode != http.StatusCreated || r.URL.Path != "/base/v1/links" || !bytes.Equal(got, body) ||
		r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Kinfold-Api") != "1" {
		t.Errorf("a link: %d %v %q", resp.StatusCode, r.URL, got)
	}
	// What the request came with, then the address it came from: the server counts the last one it doesn't trust.
	if xff := r.Header.Get("X-Forwarded-For"); xff != "198.51.100.7, 127.0.0.1" {
		t.Errorf("X-Forwarded-For %q", xff)
	}
	do(t, "GET", srv.URL+"/api/v1/inbox?since=abc%2Fdef&limit=5", nil, nil)
	if r, _ := up.last(); r.URL.Path != "/base/v1/inbox" || r.URL.RawQuery != "since=abc%2Fdef&limit=5" {
		t.Errorf("the inbox: %v", r.URL)
	}

	// Only the page itself may write.
	n := up.count()
	for _, hdr := range []map[string]string{
		{}, {"Origin": "https://evil.example"}, {"Origin": "null"}, {"Origin": origin, "Sec-Fetch-Site": "cross-site"},
	} {
		if resp := do(t, "POST", srv.URL+"/api/v1/links", body, hdr); resp.StatusCode != http.StatusForbidden {
			t.Errorf("%v: %d", hdr, resp.StatusCode)
		}
	}
	// Only the calls a web device makes.
	for _, c := range []struct{ method, path string }{
		{"POST", "/api/v1/accounts"}, {"DELETE", "/api/v1/accounts/me"}, {"POST", "/api/v1/devices"}, {"POST", "/api/v1/circles"},
		{"POST", "/api/v1/invites"}, {"PUT", "/api/v1/circles/c/objects/o"}, {"PUT", "/api/v1/push"}, {"POST", "/api/v1/shares"},
		{"GET", "/api/v1/server/status"}, {"POST", "/api/v1/circles/c/log/repair"}, {"PUT", "/api/v1/circles/c/watches/d"},
		{"GET", "/api/healthz"}, {"GET", "/api/s/abc"},
	} {
		if resp := do(t, c.method, srv.URL+c.path, []byte("x"), map[string]string{"Origin": origin}); resp.StatusCode != http.StatusNotFound &&
			resp.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("%s %s: %d", c.method, c.path, resp.StatusCode)
		}
	}
	if up.count() != n {
		t.Error("a call that isn't forwarded reached the server")
	}
	// Too large a body stops here (TestBodyLimits has the limit of each call).
	if resp := do(t, "POST", srv.URL+"/api/v1/circles/c/envelopes", make([]byte, maxUpload+1), map[string]string{"Origin": origin}); resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Errorf("a large body: %d", resp.StatusCode)
	}
	if up.count() != n {
		t.Error("a large body reached the server")
	}
	// A server that doesn't answer.
	up.Close()
	if resp := do(t, "GET", srv.URL+"/api/v1/circles", nil, nil); resp.StatusCode != http.StatusBadGateway {
		t.Errorf("no server: %d", resp.StatusCode)
	}
}

// Each call is held to the most body it can need, not to the largest of them: a body of exactly
// the limit, and one byte under it, go on to the server; one byte over is refused here, and the
// server never sees it. A call that sends no body takes none.
func TestBodyLimits(t *testing.T) {
	// The numbers are API.md §3's; these are the server's own constants, so that a change there
	// shows here.
	if maxLogEntry != memberlog.MaxEntry || maxUpload != envelope.MaxUpload {
		t.Errorf("limits: log entry %d vs %d, upload %d vs %d", maxLogEntry, memberlog.MaxEntry, maxUpload, envelope.MaxUpload)
	}
	want := map[string]int{
		"POST /v1/links":                      16 << 10,
		"PUT /v1/links/{link}/{slot}":         4 << 10,
		"POST /v1/auth/challenge":             16 << 10,
		"POST /v1/auth/session":               16 << 10,
		"POST /v1/search":                     16 << 10,
		"POST /v1/circles/{circle}/log":       327_680,
		"POST /v1/circles/{circle}/envelopes": 378_342,
		// No body at all.
		"GET /.well-known/kinfold":                  0,
		"GET /v1/links/{link}/{slot}":               0,
		"DELETE /v1/auth/session":                   0,
		"GET /v1/devices":                           0,
		"DELETE /v1/devices/{device}":               0,
		"GET /v1/circles":                           0,
		"GET /v1/circles/{circle}/head":             0,
		"GET /v1/circles/{circle}/log":              0,
		"GET /v1/inbox":                             0,
		"GET /v1/circles/{circle}/objects":          0,
		"GET /v1/circles/{circle}/objects/{object}": 0,
		"GET /v1/tiles":                             0,
		"GET /tiles/{file}":                         0,
	}
	if len(want) != len(forwarded) {
		t.Fatalf("%d limits for %d forwarded calls", len(want), len(forwarded))
	}
	up := newUpstream(t)
	srv, host := page(t, up)
	header := map[string]string{"Origin": "http://" + host}
	holes := regexp.MustCompile(`\{[^}]*\}`)

	for _, f := range forwarded {
		limit, ok := want[f.route]
		if !ok || int64(limit) != f.limit {
			t.Errorf("%s: limit %d, want %d (listed: %v)", f.route, f.limit, limit, ok)
			continue
		}
		method, p, _ := strings.Cut(f.route, " ")
		paths := []string{holes.ReplaceAllString(p, "x")}
		if strings.Contains(p, "{slot}") {
			// Every slot has the one limit, `response` too: only a phone writes that one.
			paths = nil
			for _, slot := range []string{"commit", "request", "response"} {
				paths = append(paths, strings.Replace(holes.ReplaceAllString(p, "x"), "/x/x", "/x/"+slot, 1))
			}
		}
		for _, path := range paths {
			for _, size := range []int{limit - 1, limit} {
				if size < 0 {
					continue
				}
				before := up.count()
				if resp := do(t, method, srv.URL+"/api"+path, make([]byte, size), header); resp.StatusCode != http.StatusCreated || up.count() != before+1 {
					t.Errorf("%s %s with %d bytes (the limit is %d): %d, sent on %d", method, path, size, limit, resp.StatusCode, up.count()-before)
				}
			}
			before := up.count()
			if resp := do(t, method, srv.URL+"/api"+path, make([]byte, limit+1), header); resp.StatusCode != http.StatusRequestEntityTooLarge || up.count() != before {
				t.Errorf("%s %s with %d bytes (the limit is %d): %d, sent on %d", method, path, limit+1, limit, resp.StatusCode, up.count()-before)
			}
		}
	}
}

// The page draws its link code itself: no route takes it (PROTOCOL.md §10.1).
func TestNoQRRoute(t *testing.T) {
	srv, host := page(t, newUpstream(t))
	origin := map[string]string{"Origin": "http://" + host}
	if resp := do(t, "POST", srv.URL+"/qr", []byte("KFL0"+strings.Repeat("AbC-_9", 20)), origin); resp.StatusCode == http.StatusOK {
		t.Errorf("POST /qr: %d", resp.StatusCode)
	}
}

func TestStream(t *testing.T) {
	up := newUpstream(t)
	var mu sync.Mutex
	var heard http.Header
	var query string
	up.ws = func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		heard, query = r.Header.Clone(), r.URL.RawQuery
		mu.Unlock()
		switch r.Header.Get("Authorization") {
		case "Bearer ended":
			w.WriteHeader(http.StatusUnauthorized)
			return
		case "Bearer old":
			w.WriteHeader(http.StatusUpgradeRequired)
			return
		}
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		ctx := r.Context()
		c.Write(ctx, websocket.MessageBinary, []byte{0x06, 0, 0, 1, 2, 3, 4, 5, 6})
		c.Write(ctx, websocket.MessageBinary, []byte{0x02, 'c', 'u', 'r'})
		if r.Header.Get("Authorization") == "Bearer replaced" {
			c.Close(4409, "")
			return
		}
		c.Read(ctx) // until the other end goes
	}
	srv, host := page(t, up)
	ws := "ws" + strings.TrimPrefix(srv.URL, "http") + "/api/v1/stream?since=abc"
	dial := func(origin string) (*websocket.Conn, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		h := http.Header{}
		if origin != "" {
			h.Set("Origin", origin)
		}
		c, _, err := websocket.Dial(ctx, ws, &websocket.DialOptions{HTTPHeader: h})
		return c, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if _, err := dial(""); err == nil {
		t.Error("a stream without an Origin opened")
	}
	if _, err := dial("https://evil.example"); err == nil {
		t.Error("a stream from another page opened")
	}

	open := func(token string) *websocket.Conn {
		c, err := dial("http://" + host)
		if err != nil {
			t.Fatal(err)
		}
		c.Write(ctx, websocket.MessageText, []byte(`{"token":"`+token+`"}`))
		return c
	}
	c := open("good")
	for _, want := range [][]byte{{0x06, 0, 0, 1, 2, 3, 4, 5, 6}, {0x02, 'c', 'u', 'r'}} {
		typ, msg, err := c.Read(ctx)
		if err != nil || typ != websocket.MessageBinary || !bytes.Equal(msg, want) {
			t.Fatalf("read %v %x %v", typ, msg, err)
		}
	}
	mu.Lock()
	if heard.Get("Authorization") != "Bearer good" || heard.Get("Kinfold-Api") != "1" || query != "since=abc" ||
		!strings.HasSuffix(heard.Get("X-Forwarded-For"), "127.0.0.1") || heard.Get("Origin") != "" {
		t.Errorf("the server heard %v %q", heard, query)
	}
	mu.Unlock()
	// The page sends nothing more: a message closes the stream.
	c.Write(ctx, websocket.MessageBinary, []byte{0x10})
	if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Errorf("after a message from the page: %v", err)
	}

	for token, want := range map[string]websocket.StatusCode{"ended": 4401, "old": 4426, "replaced": 4409} {
		c := open(token)
		var err error
		for err == nil {
			_, _, err = c.Read(ctx)
		}
		if websocket.CloseStatus(err) != want {
			t.Errorf("%s: %v", token, err)
		}
	}

	// The session must come first, as text.
	c, err := dial("http://" + host)
	if err != nil {
		t.Fatal(err)
	}
	c.Write(ctx, websocket.MessageBinary, []byte("{}"))
	if _, _, err := c.Read(ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Errorf("without a session: %v", err)
	}
}

// A server that goes without a word, as when its machine loses power, doesn't leave the page "live": a
// ping it doesn't answer closes the stream, and the page connects again. One that answers is left alone.
func TestStreamServerGone(t *testing.T) {
	up := newUpstream(t)
	over := make(chan struct{})
	defer close(over)
	up.ws = func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		c.Write(r.Context(), websocket.MessageBinary, []byte{0x02, 'c'})
		if r.Header.Get("Authorization") == "Bearer alive" {
			c.Read(r.Context()) // which answers pings
			return
		}
		<-over // nobody reads, so nothing is answered
	}
	srv, host, m := pageAndMap(t, up)
	m.ping, m.pong = 50*time.Millisecond, 200*time.Millisecond
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	open := func(token string) *websocket.Conn {
		c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/api/v1/stream",
			&websocket.DialOptions{HTTPHeader: http.Header{"Origin": {"http://" + host}}})
		if err != nil {
			t.Fatal(err)
		}
		c.Write(ctx, websocket.MessageText, []byte(`{"token":"`+token+`"}`))
		if _, _, err := c.Read(ctx); err != nil {
			t.Fatal(err)
		}
		return c
	}
	if _, _, err := open("gone").Read(ctx); websocket.CloseStatus(err) != 4000 {
		t.Errorf("a server that stopped answering: %v", err)
	}
	alive := open("alive")
	defer alive.CloseNow()
	short, done := context.WithTimeout(ctx, time.Second)
	defer done()
	if _, _, err := alive.Read(short); websocket.CloseStatus(err) != -1 || short.Err() == nil {
		t.Errorf("a server that answers its pings: %v", err)
	}
}

// The page's modules pass their own tests, and the page's scripts parse, run by Node when it is installed.
func TestScripts(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node isn't installed")
	}
	tests, _ := filepath.Glob("static/*_test.mjs")
	if len(tests) == 0 {
		t.Fatal("no tests")
	}
	for _, f := range tests {
		cmd := exec.Command(node, filepath.Base(f))
		cmd.Dir = "static"
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", f, err, out)
		}
	}
	// The browser of core's WebMapServerTest, which runs it, and the real-browser test, which CI
	// runs in Chrome (testdata/browser.mjs).
	for _, name := range []string{"peer.mjs", "browser.mjs", "browser_page.mjs"} {
		if out, err := exec.Command(node, "--check", "testdata/"+name).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
	for _, name := range []string{"app.js"} {
		src, err := os.ReadFile("static/" + name)
		if err != nil {
			t.Fatal(err)
		}
		mod := filepath.Join(t.TempDir(), name+".mjs")
		if err := os.WriteFile(mod, src, 0o600); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command(node, "--check", mod).CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
	}
}

// A path that an escaped slash or a dot segment would turn into another call on its way to
// the server isn't forwarded.
func TestAnEscapedPathIsNotForwarded(t *testing.T) {
	up := newUpstream(t)
	srv, _ := page(t, up)
	origin := srv.URL
	for _, c := range []struct{ method, path string }{
		{"PUT", "/api/v1/links/..%2F..%2Fv1/push"},
		{"PUT", "/api/v1/links/..%2f..%2fv1/push"},
		{"GET", "/api/v1/circles/x%2F..%2F..%2Fshares%2Fy/objects"},
		{"DELETE", "/api/v1/devices/..%2Fpush"},
		{"DELETE", "/api/v1/devices/..%5Cpush"},
	} {
		before := up.count()
		resp := do(t, c.method, origin+c.path, nil, map[string]string{"Origin": origin, "Sec-Fetch-Site": "same-origin"})
		if up.count() != before {
			r, _ := up.last()
			t.Errorf("%s %s was forwarded as %s %s", c.method, c.path, r.Method, r.URL.Path)
		}
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s: %d", c.method, c.path, resp.StatusCode)
		}
	}
}
