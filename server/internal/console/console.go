// SPDX-License-Identifier: AGPL-3.0-or-later

// Package console is the web console of kinfold-web: the operator's tasks of the admin socket
// (API.md §16) as pages in a browser, so that routine ones need no shell. It reaches the server
// only through the admin socket, so it shows what the socket shows: IDs, device kinds, counts
// and days, never a location, a name or a role.
//
// A console on localhost is a known target for DNS rebinding and for requests forged by other
// sites, so:
//
//   - every request must name one of the console's own addresses in Host (421 otherwise);
//   - every POST must come from the console's own origin, by Origin and, where the browser
//     sends it, Sec-Fetch-Site, and carry the session's anti-forgery token;
//   - there is no password: a session opens only through a one-time link from
//     `kinfold admin login`, which the admin socket redeems once, within 5 minutes;
//   - sessions live in memory and end after 30 minutes idle or 4 hours; the session cookie is
//     HttpOnly and SameSite=Strict;
//   - pages carry no script, under a Content-Security-Policy that allows none.
package console

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// IdleLife is how long a session lasts without a request.
	IdleLife = 30 * time.Minute
	// MaxLife is how long a session lasts at most.
	MaxLife = 4 * time.Hour

	cookieName = "kinfold_console"
	maxForm    = 64 << 10
	csp        = "default-src 'none'; style-src 'self'; img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

//go:embed console.html console.css
var files embed.FS

// Config is what a console needs.
type Config struct {
	// Admin carries requests to the admin socket.
	Admin http.RoundTripper
	// Hosts are the values of Host the console answers to, as host:port.
	Hosts []string
	// BackupDir is the folder the console suggests for backups; none if empty.
	BackupDir string
	// Now is time.Now if nil.
	Now func() time.Time
	// Random is crypto/rand if nil.
	Random io.Reader
}

// Console serves the web console.
type Console struct {
	cfg    Config
	hosts  map[string]bool
	client *http.Client
	tmpl   *template.Template
	css    []byte

	mu       sync.Mutex
	sessions map[[32]byte]*session
}

type session struct {
	csrf         string
	opened, used time.Time
	note, fault  string // a message for the next page: what an action did, or why it failed
}

// New makes a console.
func New(cfg Config) *Console {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Random == nil {
		cfg.Random = rand.Reader
	}
	c := &Console{cfg: cfg, hosts: map[string]bool{}, client: &http.Client{Transport: cfg.Admin, Timeout: 10 * time.Minute},
		sessions: map[[32]byte]*session{}}
	for _, h := range cfg.Hosts {
		c.hosts[strings.ToLower(h)] = true
	}
	c.tmpl = template.Must(template.New("").Funcs(funcs).ParseFS(files, "console.html"))
	c.css, _ = files.ReadFile("console.css")
	return c
}

// Handler serves the console.
func (c *Console) Handler() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /login", c.login)
	m.HandleFunc("GET /console.css", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Write(c.css)
	})
	m.HandleFunc("GET /{$}", c.page(c.overview))
	m.HandleFunc("GET /tokens", c.page(c.tokens))
	m.HandleFunc("GET /accounts", c.page(c.accounts))
	m.HandleFunc("GET /circles", c.page(c.circles))
	m.HandleFunc("GET /maps", c.page(c.maps))
	m.HandleFunc("GET /settings", c.page(c.settings))
	m.HandleFunc("POST /setup", c.post(c.makeSetup))
	m.HandleFunc("POST /tokens", c.post(c.makeToken))
	m.HandleFunc("POST /tokens/revoke", c.post(c.revokeToken))
	m.HandleFunc("POST /accounts/nickname", c.post(c.nickname("accounts")))
	m.HandleFunc("POST /devices/nickname", c.post(c.nickname("devices")))
	m.HandleFunc("POST /accounts/remove", c.post(c.remove("accounts")))
	m.HandleFunc("POST /devices/remove", c.post(c.remove("devices")))
	m.HandleFunc("POST /operators", c.post(c.operator))
	m.HandleFunc("POST /settings", c.post(c.changeSettings))
	m.HandleFunc("POST /limits", c.post(c.changeLimit))
	m.HandleFunc("POST /repair/start", c.post(c.startRepair))
	m.HandleFunc("POST /repair/end", c.post(c.endRepair))
	m.HandleFunc("POST /backup", c.post(c.backup))
	m.HandleFunc("POST /regions", c.post(c.addRegion))
	m.HandleFunc("POST /regions/remove", c.post(c.removeRegion))
	m.HandleFunc("POST /coarse", c.post(c.setCoarse))
	m.HandleFunc("POST /coarse/remove", c.post(c.removeCoarse))
	m.HandleFunc("POST /logout", c.post(c.logout))
	return c.guard(m)
}

// guard sets the headers of every answer and turns away requests to another host.
func (c *Console) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Frame-Options", "DENY")
		h.Set("X-Content-Type-Options", "nosniff")
		// Not no-referrer: under it, browsers send "Origin: null" with the console's own forms.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if !c.hosts[strings.ToLower(r.Host)] {
			// A page that names another host reached this one through DNS rebinding, or a proxy
			// the operator didn't tell the console about.
			http.Error(w, "This console answers only at its own address.", http.StatusMisdirectedRequest)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// sameOrigin says whether a request comes from one of the console's own pages.
func sameOrigin(r *http.Request) bool {
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		return false
	}
	o := strings.ToLower(r.Header.Get("Origin"))
	host := strings.ToLower(r.Host)
	return o == "http://"+host || o == "https://"+host
}

// ---- sessions ----

func (c *Console) random() string {
	b := make([]byte, 32)
	if _, err := io.ReadFull(c.cfg.Random, b); err != nil {
		panic(err) // crypto/rand doesn't fail
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// session is the request's session, which it keeps alive, or nil.
func (c *Console) session(r *http.Request) *session {
	ck, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	key := sha256.Sum256([]byte(ck.Value))
	now := c.cfg.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.sessions[key]
	if s == nil {
		return nil
	}
	if now.Sub(s.used) >= IdleLife || now.Sub(s.opened) >= MaxLife {
		delete(c.sessions, key)
		return nil
	}
	s.used = now
	return s
}

// tell leaves a message for the session's next page.
func (c *Console) tell(s *session, note, fault string) {
	c.mu.Lock()
	s.note, s.fault = note, fault
	c.mu.Unlock()
}

func (c *Console) login(w http.ResponseWriter, r *http.Request) {
	err := c.call(r.Context(), "POST", "/console/redeem", map[string]string{"code": r.URL.Query().Get("code")}, nil)
	var ae *adminError
	switch {
	case errors.As(err, &ae) && ae.status == http.StatusNotFound:
		c.signin(w, http.StatusForbidden, "This link was used already, or it ran out. Run kinfold admin login on the server for a new one.")
		return
	case err != nil:
		c.signin(w, http.StatusBadGateway, err.Error())
		return
	}
	id, now := c.random(), c.cfg.Now()
	c.mu.Lock()
	for k, s := range c.sessions {
		if now.Sub(s.used) >= IdleLife || now.Sub(s.opened) >= MaxLife {
			delete(c.sessions, k)
		}
	}
	c.sessions[sha256.Sum256([]byte(id))] = &session{csrf: c.random(), opened: now, used: now}
	c.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode,
		Secure: r.TLS != nil})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (c *Console) logout(r *http.Request, s *session) (result, error) {
	c.mu.Lock()
	for k, v := range c.sessions {
		if v == s {
			delete(c.sessions, k)
		}
	}
	c.mu.Unlock()
	return result{signedOut: true}, nil
}

func (c *Console) signin(w http.ResponseWriter, status int, why string) {
	c.render(w, status, view{Page: "signin", Title: "Sign in", Fault: why})
}

// ---- pages and actions ----

// view is what a page is drawn from.
type view struct {
	Page, Title  string
	CSRF         string
	Note, Fault  string
	Data         any
	BackupFolder string
}

// result is what an action leads to: a page shown at once, such as one that shows a new token
// that can't be shown again, or a message and the page to go back to.
type result struct {
	page, title string
	data        any
	note, to    string
	signedOut   bool
}

func (c *Console) render(w http.ResponseWriter, status int, v view) {
	var buf bytes.Buffer
	if err := c.tmpl.ExecuteTemplate(&buf, "layout", v); err != nil {
		slog.Error("console page", "page", v.Page, "err", err)
		http.Error(w, "The console couldn't draw this page.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

// page serves a page that needs a session.
func (c *Console) page(fn func(*http.Request) (result, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s := c.session(r)
		if s == nil {
			c.signin(w, http.StatusUnauthorized, "")
			return
		}
		res, err := fn(r)
		c.mu.Lock()
		v := view{Page: res.page, Title: res.title, CSRF: s.csrf, Note: s.note, Fault: s.fault, Data: res.data,
			BackupFolder: c.cfg.BackupDir}
		s.note, s.fault = "", ""
		c.mu.Unlock()
		status := http.StatusOK
		if err != nil {
			v.Page, v.Title, v.Fault, status = "trouble", "The server didn't answer", err.Error(), http.StatusBadGateway
		}
		c.render(w, status, v)
	}
}

// post serves an action: from the console's own page, with the session's token. An action that
// fails says why on the page it goes back to.
func (c *Console) post(fn func(*http.Request, *session) (result, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !sameOrigin(r) {
			http.Error(w, "This console takes actions only from its own pages.", http.StatusForbidden)
			return
		}
		s := c.session(r)
		if s == nil {
			c.signin(w, http.StatusUnauthorized, "")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxForm)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "The form was too large or unreadable.", http.StatusBadRequest)
			return
		}
		if subtle.ConstantTimeCompare([]byte(r.PostFormValue("csrf")), []byte(s.csrf)) != 1 {
			http.Error(w, "This form is out of date: reload the page and try again.", http.StatusForbidden)
			return
		}
		back := r.PostFormValue("back")
		if !strings.HasPrefix(back, "/") || strings.HasPrefix(back, "//") || strings.ContainsAny(back, "\\?#") {
			back = "/"
		}
		res, err := fn(r, s)
		switch {
		case err != nil:
			c.tell(s, "", err.Error())
			http.Redirect(w, r, back, http.StatusSeeOther)
		case res.signedOut:
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
				SameSite: http.SameSiteStrictMode})
			c.render(w, http.StatusOK, view{Page: "signin", Title: "Signed out", Note: "You're signed out."})
		case res.page != "":
			c.render(w, http.StatusOK, view{Page: res.page, Title: res.title, CSRF: s.csrf, Data: res.data})
		default:
			c.tell(s, res.note, "")
			to := res.to
			if to == "" {
				to = back
			}
			http.Redirect(w, r, to, http.StatusSeeOther)
		}
	}
}

// ---- the admin socket ----

type adminError struct {
	status int
	msg    string
}

func (e *adminError) Error() string { return e.msg }

// call makes a request of the admin socket and reads its answer into out.
func (c *Console) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://admin"+path, body)
	if err != nil {
		return err
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return errors.New("the server's admin socket didn't answer: is the server running, and is kinfold-web its user?")
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = resp.Status
		}
		return &adminError{resp.StatusCode, e.Error}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func esc(id string) string { return url.PathEscape(strings.TrimSpace(id)) }

// ---- overview ----

type status struct {
	Fingerprint    string `json:"fingerprint"`
	UptimeMS       uint64 `json:"uptime_ms"`
	ClockSynced    bool   `json:"clock_synced"`
	FreeDisk       *int64 `json:"free_disk"`
	Streams        int    `json:"streams"`
	PushesInFlight int    `json:"pushes_in_flight"`
	LinkMailboxes  int    `json:"link_mailboxes"`
	Relay          *bool  `json:"relay_reachable"`
	Apple          []struct {
		Environment string `json:"environment"`
		KeyID       string `json:"key_id"`
		LastAt      uint64 `json:"last_at"`
		LastAnswer  string `json:"last_answer"`
	} `json:"apple"`
	RepairUntil  uint64 `json:"repair_until"`
	LastBackupAt uint64 `json:"last_backup_at"`
	BackupFile   string `json:"-"`
}

func (c *Console) overview(r *http.Request) (result, error) {
	var st status
	err := c.call(r.Context(), "GET", "/status", nil, &st)
	if c.cfg.BackupDir != "" {
		st.BackupFile = strings.TrimSuffix(c.cfg.BackupDir, "/") + "/kinfold-" + c.cfg.Now().UTC().Format("2006-01-02-1504") + ".tar"
	}
	return result{page: "overview", title: "Overview", data: st}, err
}

func (c *Console) backup(r *http.Request, _ *session) (result, error) {
	var out struct {
		File string `json:"file"`
		Size int64  `json:"size"`
	}
	if err := c.call(r.Context(), "POST", "/backup", map[string]string{"file": strings.TrimSpace(r.PostFormValue("file"))}, &out); err != nil {
		return result{}, err
	}
	return result{note: fmt.Sprintf("Backed up to %s (%s): the database and the server's keys. Keep it as safe as the keys.",
		out.File, size(out.Size)), to: "/"}, nil
}

// ---- setup codes and tokens ----

type token struct {
	ID        string `json:"token_id"`
	CreatedAt uint64 `json:"created_at"`
	ExpiresAt uint64 `json:"expires_at"`
	Spent     bool   `json:"spent"`
	Invite    bool   `json:"invite"`
}

func (c *Console) tokens(r *http.Request) (result, error) {
	var list []token
	err := c.call(r.Context(), "GET", "/tokens", nil, &list)
	return result{page: "tokens", title: "Setup and tokens", data: list}, err
}

// number reads a whole number from lo to hi from a form, def if it was left empty.
func number(r *http.Request, name string, lo, hi, def int) (int, error) {
	v := strings.TrimSpace(r.PostFormValue(name))
	if v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("%s is a whole number from %d to %d", strings.ReplaceAll(name, "_", " "), lo, hi)
	}
	return n, nil
}

func (c *Console) makeSetup(r *http.Request, _ *session) (result, error) {
	hours, err := number(r, "hours", 1, 720, 24)
	if err != nil {
		return result{}, err
	}
	var out struct {
		Code        string `json:"code"`
		ServerURL   string `json:"server_url"`
		Fingerprint string `json:"fingerprint"`
		ExpiresAt   uint64 `json:"expires_at"`
		QR          template.HTML
	}
	if err := c.call(r.Context(), "POST", "/setup", map[string]any{"expires_in_ms": hours * 3_600_000}, &out); err != nil {
		return result{}, err
	}
	out.QR = qrSVG(out.Code)
	return result{page: "setup", title: "Setup code", data: out}, nil
}

func (c *Console) makeToken(r *http.Request, _ *session) (result, error) {
	days, err := number(r, "days", 1, 30, 7)
	if err != nil {
		return result{}, err
	}
	var out struct {
		Token     string `json:"token"`
		ID        string `json:"token_id"`
		ExpiresAt uint64 `json:"expires_at"`
	}
	if err := c.call(r.Context(), "POST", "/tokens", map[string]any{"expires_in_ms": days * 24 * 3_600_000}, &out); err != nil {
		return result{}, err
	}
	return result{page: "token", title: "Registration token", data: out}, nil
}

func (c *Console) revokeToken(r *http.Request, _ *session) (result, error) {
	id := r.PostFormValue("id")
	if err := c.call(r.Context(), "DELETE", "/tokens/"+esc(id), nil, nil); err != nil {
		return result{}, err
	}
	return result{note: "Token " + id + " revoked: it can't register anything now.", to: "/tokens"}, nil
}

// ---- accounts and devices ----

type account struct {
	ID         string   `json:"account_id"`
	CreatedDay string   `json:"created_day"`
	Operator   bool     `json:"operator"`
	Circles    int      `json:"circles"`
	Nickname   string   `json:"nickname"`
	Devices    []device `json:"devices"`
}

type device struct {
	ID          string `json:"device_id"`
	Kind        int    `json:"kind"`
	CreatedDay  string `json:"created_day"`
	LastSeenDay string `json:"last_seen_day"`
	Nickname    string `json:"nickname"`
}

func (c *Console) accounts(r *http.Request) (result, error) {
	var list []account
	err := c.call(r.Context(), "GET", "/accounts", nil, &list)
	return result{page: "accounts", title: "Accounts and devices", data: list}, err
}

func (c *Console) nickname(what string) func(*http.Request, *session) (result, error) {
	return func(r *http.Request, _ *session) (result, error) {
		err := c.call(r.Context(), "PATCH", "/"+what+"/"+esc(r.PostFormValue("id")),
			map[string]string{"nickname": strings.TrimSpace(r.PostFormValue("nickname"))}, nil)
		return result{note: "Nickname saved.", to: "/accounts"}, err
	}
}

func (c *Console) remove(what string) func(*http.Request, *session) (result, error) {
	return func(r *http.Request, _ *session) (result, error) {
		if r.PostFormValue("confirm") != "yes" {
			return result{}, errors.New("nothing was removed: tick the box to confirm first")
		}
		if err := c.call(r.Context(), "DELETE", "/"+what+"/"+esc(r.PostFormValue("id")), nil, nil); err != nil {
			return result{}, err
		}
		note := "Device removed from the server: its sessions, pushes and stream ended. The family's phones still list it " +
			"until someone removes it in the app."
		if what == "accounts" {
			note = "Account removed, with its devices."
		}
		return result{note: note, to: "/accounts"}, nil
	}
}

func (c *Console) operator(r *http.Request, _ *session) (result, error) {
	method, note := "DELETE", "That account is no longer an operator."
	if r.PostFormValue("on") == "yes" {
		method, note = "PUT", "That account is now an operator: its phones can read the server's status."
	}
	err := c.call(r.Context(), method, "/operators/"+esc(r.PostFormValue("id")), nil, nil)
	return result{note: note, to: "/accounts"}, err
}

// ---- circles ----

type circle struct {
	ID         string `json:"circle_id"`
	Members    int    `json:"members"`
	Devices    int    `json:"devices"`
	Entries    uint64 `json:"entries"`
	Head       string `json:"head"`
	CreatedDay string `json:"created_day"`
	Closed     bool   `json:"closed"`
}

func (c *Console) circles(r *http.Request) (result, error) {
	var list []circle
	err := c.call(r.Context(), "GET", "/circles", nil, &list)
	return result{page: "circles", title: "Circles", data: list}, err
}

// ---- maps ----

type region struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	Bounds    [4]float64 `json:"bbox"`
	MinZoom   int        `json:"minzoom"`
	MaxZoom   int        `json:"maxzoom"`
	Size      int64      `json:"size"`
	SHA256    string     `json:"sha256"`
	UpdatedAt uint64     `json:"updated_at"`
}

func (c *Console) maps(r *http.Request) (result, error) {
	var out struct {
		Regions []region `json:"regions"`
		Coarse  *region  `json:"coarse"`
		None    bool     `json:"-"`
	}
	err := c.call(r.Context(), "GET", "/regions", nil, &out)
	var ae *adminError
	if errors.As(err, &ae) && ae.status == http.StatusServiceUnavailable {
		out.None, err = true, nil
	}
	return result{page: "maps", title: "Maps", data: out}, err
}

func (c *Console) addRegion(r *http.Request, _ *session) (result, error) {
	id := strings.TrimSpace(r.PostFormValue("id"))
	var reg region
	if err := c.call(r.Context(), "PUT", "/regions/"+esc(id), map[string]string{"file": strings.TrimSpace(r.PostFormValue("file")),
		"name": strings.TrimSpace(r.PostFormValue("name"))}, &reg); err != nil {
		return result{}, err
	}
	return result{note: fmt.Sprintf("Region %s is on offer: %s, zoom %d to %d. Phones fetch it when they next look.", reg.ID,
		size(reg.Size), reg.MinZoom, reg.MaxZoom), to: "/maps"}, nil
}

func (c *Console) removeRegion(r *http.Request, _ *session) (result, error) {
	if r.PostFormValue("confirm") != "yes" {
		return result{}, errors.New("nothing was removed: tick the box to confirm first")
	}
	err := c.call(r.Context(), "DELETE", "/regions/"+esc(r.PostFormValue("id")), nil, nil)
	return result{note: "Region removed. Phones keep the copy they have.", to: "/maps"}, err
}

func (c *Console) setCoarse(r *http.Request, _ *session) (result, error) {
	var reg region
	if err := c.call(r.Context(), "PUT", "/coarse", map[string]string{"file": strings.TrimSpace(r.PostFormValue("file"))}, &reg); err != nil {
		return result{}, err
	}
	return result{note: fmt.Sprintf("Coarse map set: %s, zoom %d to %d.", size(reg.Size), reg.MinZoom, reg.MaxZoom), to: "/maps"}, nil
}

func (c *Console) removeCoarse(r *http.Request, _ *session) (result, error) {
	if r.PostFormValue("confirm") != "yes" {
		return result{}, errors.New("nothing was removed: tick the box to confirm first")
	}
	err := c.call(r.Context(), "DELETE", "/coarse", nil, nil)
	return result{note: "Coarse map removed: shared links show positions as text.", to: "/maps"}, err
}

// ---- settings, limits and repair mode ----

type settings struct {
	MemberTokens    bool   `json:"member_tokens"`
	WebDevices      bool   `json:"web_devices"`
	PresenceDevices bool   `json:"presence_devices"`
	WebTileRanges   bool   `json:"web_tile_ranges"`
	RepairUntil     uint64 `json:"repair_until"`
}

type limit struct {
	Name  string
	Value int
	Set   bool
}

func (c *Console) settings(r *http.Request) (result, error) {
	var out struct {
		Settings settings
		Limits   []limit
	}
	if err := c.call(r.Context(), "GET", "/settings", nil, &out.Settings); err != nil {
		return result{page: "settings", title: "Settings"}, err
	}
	var l struct {
		InForce map[string]int `json:"in_force"`
		Set     map[string]int `json:"set"`
	}
	if err := c.call(r.Context(), "GET", "/limits", nil, &l); err != nil {
		return result{page: "settings", title: "Settings"}, err
	}
	for name, v := range l.InForce {
		_, set := l.Set[name]
		out.Limits = append(out.Limits, limit{name, v, set})
	}
	sortLimits(out.Limits)
	return result{page: "settings", title: "Settings", data: out}, nil
}

func sortLimits(l []limit) {
	for i := 1; i < len(l); i++ {
		for j := i; j > 0 && l[j].Name < l[j-1].Name; j-- {
			l[j], l[j-1] = l[j-1], l[j]
		}
	}
}

func (c *Console) changeSettings(r *http.Request, _ *session) (result, error) {
	in := map[string]bool{}
	for _, name := range []string{"member_tokens", "web_devices", "presence_devices", "web_tile_ranges"} {
		switch r.PostFormValue(name) {
		case "on":
			in[name] = true
		case "off":
			in[name] = false
		}
	}
	err := c.call(r.Context(), "PATCH", "/settings", in, nil)
	return result{note: "Settings saved.", to: "/settings"}, err
}

func (c *Console) changeLimit(r *http.Request, _ *session) (result, error) {
	name := r.PostFormValue("name")
	n := 0
	if r.PostFormValue("reset") == "" {
		var err error
		if n, err = number(r, "value", 1, 1_000_000, -1); err != nil || n < 0 {
			return result{}, errors.New("a limit is a whole number from 1 to 1,000,000")
		}
	}
	if err := c.call(r.Context(), "PATCH", "/limits", map[string]int{name: n}, nil); err != nil {
		return result{}, err
	}
	if n == 0 {
		return result{note: name + " is back to its default.", to: "/settings"}, nil
	}
	return result{note: fmt.Sprintf("%s is %d now, and after restarts.", name, n), to: "/settings"}, nil
}

func (c *Console) startRepair(r *http.Request, _ *session) (result, error) {
	hours, err := number(r, "hours", 1, 72, 72)
	if err != nil {
		return result{}, err
	}
	var st settings
	if err := c.call(r.Context(), "POST", "/repair", map[string]int{"hours": hours}, &st); err != nil {
		return result{}, err
	}
	return result{note: "Repair mode is on until " + when(st.RepairUntil) + ". Phones are putting back what the server lost."}, nil
}

func (c *Console) endRepair(r *http.Request, _ *session) (result, error) {
	err := c.call(r.Context(), "DELETE", "/repair", nil, nil)
	return result{note: "Repair mode ended."}, err
}
