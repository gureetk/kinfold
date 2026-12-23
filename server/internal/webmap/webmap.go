// SPDX-License-Identifier: AGPL-3.0-or-later

// Package webmap serves the family web map (API.md §1, §13; PROTOCOL.md §10): a page that
// becomes one of a person's devices, of kind web, and shows their family's map. Everything the
// page knows it decrypts itself, with keys it makes and keeps in the browser; this package only
// serves the page's files and forwards what the page asks of the Kinfold server, since the
// server sends no CORS headers and a browser can't set Authorization on a WebSocket.
//
// What is forwarded is a fixed list of the API's calls, the ones a web device makes: linking in
// direction 2, login, the circles' logs, the inbox and the stream, stored objects, its own two
// kinds of envelope, removing itself, the map's tiles and address search. Anything else is not
// found here, whatever the server would answer.
package webmap

import (
	"bytes"
	"context"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/gureetk/kinfold/server/internal/api/viewer"
)

// The page's own files. kinfold.mjs is reference/js/kinfold.mjs as it is, which a test holds
// it to; the map's files come from the share viewer (package viewer).
//
//go:embed static/index.html static/webmap.css static/app.js static/device.mjs static/family.mjs
//go:embed static/familymap.mjs static/blocks.mjs static/store.mjs static/keep.mjs static/rows.mjs static/qr.mjs static/pq.mjs static/kinfold.mjs static/kinfold.mjs.LICENSE.txt
var static embed.FS

// The most body a forwarded call can need, from the limits the server holds each call to (API.md §3).
// A request is read whole here before it is sent on, so each call gets its own limit: one for them
// all would let a call that takes a few hundred bytes hold hundreds of kilobytes for as long as it
// takes to arrive, before the server says no.
const (
	// maxLogEntry is a log entry (spec §16.6).
	maxLogEntry = 327_680
	// maxUpload is an envelope upload: the envelope, 80,502 bytes at most, and 255 wrap bodies of at
	// most 1,168.
	maxUpload = 378_342
	// maxJSON is a JSON body.
	maxJSON = 16 << 10
	// maxLinkSlot is a link slot. The `response` slot may hold 256 KB, but only a phone writes it,
	// with a session of its own, and a phone doesn't call through this program.
	maxLinkSlot = 4 << 10
)

const (
	// streamFirst is how long the page has to send its session once its stream opens.
	streamFirst = 10 * time.Second
	// streamPing is how often the stream's other end hears from this device: the server closes
	// a stream that has heard nothing for 35 minutes (API.md §7), and a page can't send pings.
	streamPing = 5 * time.Minute
	// streamPong is how long the server has to answer such a ping. One that doesn't has gone without
	// a word, as when its machine lost power, and the page would go on saying that it is live.
	streamPong = 30 * time.Second
	// streamMax is the largest message the stream sends: a record holding the largest copy of an
	// envelope.
	streamMax = 1 << 20
)

// Config is what the web map needs.
type Config struct {
	// Server is where the Kinfold server answers: its server_url (https://…), or, on the same
	// machine, the plain HTTP address it listens on behind its TLS proxy (http://127.0.0.1:8080).
	// The page checks the server's key and URL itself, whichever way its calls travel.
	Server *url.URL
	// PlainHTTP allows an http:// Server that isn't on loopback, such as another container on a
	// network of this machine's own. The calls carry sessions, so only where nothing else listens.
	PlainHTTP bool
	// Transport reaches the server; nil for one that requires TLS 1.3 and the system's roots.
	Transport http.RoundTripper
	// Hosts are the values of Host the page answers to, each as host:port.
	Hosts []string
	// TLS says that this program serves the page over HTTPS itself, so that it can tell
	// browsers to keep to HTTPS.
	TLS bool
	// Log takes what is worth an operator's attention; nil for none. It never holds a path,
	// an ID, a token or an address.
	Log *slog.Logger
}

// Map is the web map's handler.
type Map struct {
	cfg       Config
	hosts     map[string]bool
	files     map[string]viewer.File
	proxy     *httputil.ReverseProxy
	transport http.RoundTripper
	mux       *http.ServeMux
	// ping and pong are streamPing and streamPong, but in a test that can't wait for them.
	ping, pong time.Duration
}

// New checks cfg and makes the web map.
func New(cfg Config) (*Map, error) {
	if cfg.Server == nil || cfg.Server.Host == "" || cfg.Server.User != nil || cfg.Server.RawQuery != "" || cfg.Server.Fragment != "" ||
		!(cfg.Server.Scheme == "https" || (cfg.Server.Scheme == "http" && (cfg.PlainHTTP || loopback(cfg.Server.Hostname())))) {
		return nil, errors.New("the server is https://HOST[:PORT][/PATH], as its setup codes give it, or http:// on a loopback address (anywhere with --plain-http)")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	m := &Map{cfg: cfg, hosts: map[string]bool{}, transport: cfg.Transport, ping: streamPing, pong: streamPong}
	for _, h := range cfg.Hosts {
		m.hosts[strings.ToLower(h)] = true
	}
	if m.transport == nil {
		// No proxy from the environment: the page's calls go to the server and nowhere else.
		m.transport = &http.Transport{
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}, DialContext: (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 60 * time.Second, MaxIdleConnsPerHost: 16, IdleConnTimeout: 90 * time.Second,
		}
	}
	files, err := pack()
	if err != nil {
		return nil, err
	}
	m.files = files
	m.proxy = &httputil.ReverseProxy{
		Rewrite:        m.rewrite,
		Transport:      m.transport,
		ModifyResponse: keepResponseHeaders,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, context.Canceled) {
				cfg.Log.Warn("the server didn't answer", "error", errorKind(err))
			}
			writeError(w, http.StatusBadGateway, "unavailable", "the Kinfold server didn't answer")
		},
		ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError),
	}
	m.routes()
	return m, nil
}

// loopback reports whether host is this machine: an address of the loopback interface, or localhost.
func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// pack reads the page's files and the map's.
func pack() (map[string]viewer.File, error) {
	files, err := viewer.Pack(static, "static")
	if err != nil {
		return nil, err
	}
	for _, name := range viewer.MapFiles {
		b, err := viewer.Files.ReadFile(name)
		if err != nil {
			return nil, err
		}
		if _, dup := files[name]; dup {
			return nil, errors.New("webmap: two files named " + name)
		}
		files[name] = viewer.PackOne(b)
	}
	glyphs, err := viewer.Pack(viewer.Files, "glyphs/Noto Sans Regular")
	if err != nil {
		return nil, err
	}
	for name, f := range glyphs {
		files["glyphs/Noto Sans Regular/"+name] = f
	}
	return files, nil
}

// The calls a web device makes (API.md), forwarded by path below /api, and the most body each can
// need: none for a call that sends none.
var forwarded = []struct {
	route string
	limit int64
}{
	{"GET /.well-known/kinfold", 0},
	{"POST /v1/links", maxJSON},
	{"GET /v1/links/{link}/{slot}", 0},
	{"PUT /v1/links/{link}/{slot}", maxLinkSlot},
	{"POST /v1/auth/challenge", maxJSON},
	{"POST /v1/auth/session", maxJSON},
	{"DELETE /v1/auth/session", 0},
	{"GET /v1/devices", 0},
	{"DELETE /v1/devices/{device}", 0},
	{"GET /v1/circles", 0},
	{"GET /v1/circles/{circle}/head", 0},
	{"GET /v1/circles/{circle}/log", 0},
	{"POST /v1/circles/{circle}/log", maxLogEntry},
	{"POST /v1/circles/{circle}/envelopes", maxUpload},
	{"GET /v1/inbox", 0},
	{"GET /v1/circles/{circle}/objects", 0},
	{"GET /v1/circles/{circle}/objects/{object}", 0},
	{"GET /v1/tiles", 0},
	{"POST /v1/search", maxJSON},
	{"GET /tiles/{file}", 0},
}

func (m *Map) routes() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { m.file(w, r, "index.html") })
	mux.HandleFunc("GET /assets/{name...}", func(w http.ResponseWriter, r *http.Request) { m.file(w, r, r.PathValue("name")) })
	for _, call := range forwarded {
		method, p, _ := strings.Cut(call.route, " ")
		mux.Handle(method+" /api"+p, m.forward(call.limit))
	}
	mux.HandleFunc("GET /api/v1/stream", m.stream)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not_found", "no such page")
	})
	m.mux = mux
}

// Handler answers every request: only at the hosts it was given, with the headers that keep
// the page to itself, and only from the page itself for anything but reading.
func (m *Map) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.ToLower(r.Host)
		h := w.Header()
		h.Set("Content-Security-Policy", csp(host))
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		// Not no-referrer: under it, browsers send "Origin: null" with the page's own calls.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "geolocation=(), camera=(), microphone=(), payment=(), usb=()")
		if m.cfg.TLS {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		if !m.hosts[host] {
			// A page that names another host reached this one through DNS rebinding, or a proxy
			// the operator didn't name with --host.
			writeError(w, http.StatusMisdirectedRequest, "misdirected", "this web map answers only at its own address")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead && !sameOrigin(r) {
			writeError(w, http.StatusForbidden, "forbidden", "only the web map's own page may do that")
			return
		}
		m.mux.ServeHTTP(w, r)
	})
}

// csp lets the page load its own files, talk to this host alone, and draw the
// map's controls from blob: and data: images. The QR code is drawn in the page, as SVG.
func csp(host string) string {
	return "default-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'; " +
		"connect-src 'self' ws://" + host + " wss://" + host + "; img-src 'self' data: blob:; " +
		"base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}

// sameOrigin says whether a request comes from the page itself.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	o := strings.ToLower(r.Header.Get("Origin"))
	host := strings.ToLower(r.Host)
	return o == "http://"+host || o == "https://"+host
}

// file serves one of the page's files. The page itself is never kept, so that a new version
// of this program is the one that runs; the files it loads are kept and checked by their ETag.
func (m *Map) file(w http.ResponseWriter, r *http.Request, name string) {
	typ := viewer.Types[path.Ext(name)]
	f, ok := m.files[name]
	if !ok || typ == "" {
		writeError(w, http.StatusNotFound, "not_found", "no such file")
		return
	}
	viewer.Serve(w, r, f, typ, name != "index.html")
}

// ---- forwarding ----

// The request headers a call may carry to the server; the rest, cookies among them, stay here.
var requestHeaders = []string{"Authorization", "Kinfold-Api", "Kinfold-Wake", "Content-Type", "Range", "If-Range", "If-None-Match"}

// The response headers the page gets back; the server's own security headers give way to this
// page's.
var responseHeaders = []string{"Content-Type", "Content-Length", "Content-Range", "Accept-Ranges", "ETag", "Retry-After",
	"Kinfold-Time", "Kinfold-Seq", "Kinfold-Head", "Kinfold-Cursor", "Kinfold-More", "Cache-Control"}

// forward sends a call on to the server. Its body is read here first, so that one over limit
// bytes is refused here (413), and the server gets it with its length.
func (m *Map) forward(limit int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The list above is matched segment by segment; the server is sent the decoded path.
		// So a path whose decoding adds a segment or a dot segment (an escaped slash, say)
		// would pass the list as one call and reach the server as another.
		if p, raw := r.URL.Path, strings.ToLower(r.URL.EscapedPath()); p != path.Clean(p) ||
			strings.Contains(raw, "%2f") || strings.Contains(raw, "%5c") || strings.Contains(p, "\\") {
			writeError(w, http.StatusNotFound, "not_found", "no such call")
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
			if err != nil {
				writeError(w, http.StatusRequestEntityTooLarge, "too_large", "the body is too large")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(b))
			r.ContentLength = int64(len(b))
		}
		m.proxy.ServeHTTP(w, r)
	})
}

// rewrite points a call at the server: the same path without /api, under the server's own
// path, with only the headers a call may carry, and the browser's address in
// X-Forwarded-For, which the server counts its limits by if the operator named this program
// with --trusted-proxy (API.md §3).
func (m *Map) rewrite(pr *httputil.ProxyRequest) {
	in := pr.In
	out := pr.Out
	out.URL = m.target(strings.TrimPrefix(in.URL.Path, "/api"), in.URL.RawQuery, m.cfg.Server.Scheme)
	out.Host = m.cfg.Server.Host
	out.Header = http.Header{}
	for _, k := range requestHeaders {
		if v := in.Header.Values(k); len(v) > 0 {
			out.Header[k] = v
		}
	}
	// What the request came with, then the address it came from.
	if prior := in.Header.Values("X-Forwarded-For"); len(prior) > 0 {
		out.Header["X-Forwarded-For"] = prior
	}
	pr.SetXForwarded()
	out.Header.Del("X-Forwarded-Host")
	out.Header.Del("X-Forwarded-Proto")
}

// target is the server's URL for p and query, with the scheme given.
func (m *Map) target(p, query, scheme string) *url.URL {
	u := *m.cfg.Server
	u.Scheme = scheme
	u.Path = strings.TrimSuffix(u.Path, "/") + p
	u.RawPath = ""
	u.RawQuery = query
	return &u
}

func keepResponseHeaders(resp *http.Response) error {
	kept := http.Header{}
	for _, k := range responseHeaders {
		if v := resp.Header.Values(k); len(v) > 0 {
			kept[k] = v
		}
	}
	if kept.Get("Cache-Control") == "" {
		kept.Set("Cache-Control", "no-store")
	}
	resp.Header = kept
	return nil
}

// ---- the stream ----

// The close codes the stream may end with (API.md §7), passed on to the page as they are.
var streamCodes = map[websocket.StatusCode]bool{4000: true, 4401: true, 4408: true, 4409: true, 4426: true, 4429: true}

// stream is GET /api/v1/stream: the page's WebSocket, joined to one the server opens with the
// session the page sends as its first message. A page can't set Authorization on a WebSocket,
// and the session goes in neither the URL, which proxies log, nor the subprotocol header. From
// then on the server's messages go to the page as they are; the page sends nothing more, and a
// message from it closes the stream (1008), as the server would. The server's refusals come to
// the page as the close codes the stream itself would use.
func (m *Map) stream(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, "forbidden", "only the web map's own page may open the stream")
		return
	}
	query := url.Values{}
	if since := r.URL.Query().Get("since"); since != "" {
		query.Set("since", since)
	}
	page, err := websocket.Accept(w, r, &websocket.AcceptOptions{})
	if err != nil {
		return // Accept has answered
	}
	defer page.CloseNow()
	page.SetReadLimit(4 << 10)

	ctx, cancel := context.WithTimeout(r.Context(), streamFirst)
	typ, first, err := page.Read(ctx)
	cancel()
	var hello struct {
		Token string `json:"token"`
	}
	if err != nil || typ != websocket.MessageText || json.Unmarshal(first, &hello) != nil || hello.Token == "" ||
		strings.ContainsAny(hello.Token, "\r\n") {
		page.Close(websocket.StatusPolicyViolation, "send the session first")
		return
	}

	header := http.Header{}
	header.Set("Authorization", "Bearer "+hello.Token)
	header.Set("Kinfold-Api", "1")
	forwardedFor := r.Header.Values("X-Forwarded-For")
	if ip, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		forwardedFor = append(forwardedFor, ip)
	}
	if len(forwardedFor) > 0 {
		header.Set("X-Forwarded-For", strings.Join(forwardedFor, ", "))
	}
	dctx, dcancel := context.WithTimeout(r.Context(), 30*time.Second)
	ws := "wss"
	if m.cfg.Server.Scheme == "http" {
		ws = "ws"
	}
	server, resp, err := websocket.Dial(dctx, m.target("/v1/stream", query.Encode(), ws).String(), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: m.wsTransport()}, HTTPHeader: header,
	})
	dcancel()
	if err != nil {
		code, reason := websocket.StatusCode(4000), "the server didn't answer; connect again later"
		if resp != nil {
			code, reason = refusal(resp.StatusCode)
		} else {
			m.cfg.Log.Warn("the server's stream didn't open", "error", errorKind(err))
		}
		page.Close(code, reason)
		return
	}
	defer server.CloseNow()
	server.SetReadLimit(streamMax)

	ctx, cancel = context.WithCancel(r.Context())
	defer cancel()
	// The page sends nothing more: a message from it closes both (1008), as does its leaving.
	pageGone := page.CloseRead(ctx)
	var once sync.Once
	// The page's close comes before cancel: cancelling ends CloseRead's reader, which drops the
	// connection, and a page that gets no close frame can't tell a replaced session from a lost one.
	end := func(code websocket.StatusCode, reason string) {
		once.Do(func() {
			page.Close(code, reason)
			cancel()
			server.Close(websocket.StatusNormalClosure, "")
		})
	}
	go func() {
		t := time.NewTicker(m.ping)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pcancel := context.WithTimeout(ctx, m.pong)
				err := server.Ping(pctx)
				pcancel()
				if err != nil {
					if ctx.Err() == nil {
						m.cfg.Log.Warn("the server's stream stopped answering", "error", errorKind(err))
					}
					end(4000, "the server stopped answering; connect again later")
					return
				}
			}
		}
	}()
	go func() {
		<-pageGone.Done()
		end(websocket.StatusNormalClosure, "")
	}()
	for {
		typ, msg, err := server.Read(ctx)
		if err != nil {
			code := websocket.CloseStatus(err)
			if !streamCodes[code] {
				code = 4000
			}
			end(code, "")
			return
		}
		wctx, wcancel := context.WithTimeout(ctx, time.Minute)
		err = page.Write(wctx, typ, msg)
		wcancel()
		if err != nil {
			end(websocket.StatusGoingAway, "")
			return
		}
	}
}

// refusal is the close code and reason for the server's answer to the stream's upgrade.
func refusal(status int) (websocket.StatusCode, string) {
	switch status {
	case http.StatusUnauthorized:
		return 4401, "the session ended; log in again"
	case http.StatusUpgradeRequired:
		return 4426, "this web map is too old for the server"
	case http.StatusTooManyRequests:
		return 4429, "too many connections; wait"
	case http.StatusForbidden, http.StatusNotFound, http.StatusBadRequest:
		return websocket.StatusPolicyViolation, "the server refused the stream"
	default:
		return 4000, "the server isn't ready; connect again later"
	}
}

// wsTransport is the transport for the stream: HTTP/1.1, which a WebSocket upgrade needs.
func (m *Map) wsTransport() http.RoundTripper {
	if t, ok := m.transport.(*http.Transport); ok {
		c := t.Clone()
		c.ForceAttemptHTTP2 = false
		c.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
		return c
	}
	return m.transport
}

// ---- errors ----

// writeError answers as the API does (API.md §2).
func writeError(w http.ResponseWriter, status int, code, msg string) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": code, "message": msg})
}

// errorKind names what went wrong without the URL, which holds IDs.
func errorKind(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	default:
		var oe *net.OpError
		if errors.As(err, &oe) {
			return oe.Op
		}
		return "other"
	}
}
