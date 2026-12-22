// SPDX-License-Identifier: AGPL-3.0-or-later

package api_test

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gureetk/kinfold/server/internal/api"
	tv "github.com/gureetk/kinfold/server/internal/testvec"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// shareUpdate builds a ShareUpdate the server can check; it can't read the ciphertext.
func shareUpdate(id []byte, seq, expiresAt uint64) []byte {
	return wire.Concat([]byte{0}, id, wire.U64(seq), wire.U64(expiresAt), make([]byte, 12),
		wire.Vec32(bytes.Repeat([]byte{byte(seq)}, 272)))
}

func TestShares(t *testing.T) {
	l := newLive(t, generous, api.StreamTimes{})
	sl := tv.Obj(tv.Load(t)["share_link"])
	id, update := tv.Hex(sl["link_id"]), tv.Hex(tv.Obj(sl["update"])["message"])
	expires := tv.Num(tv.Obj(sl["update"])["expires_at"])
	l.clk.Set(expires - 3_600_000)
	jordan, phone2, alex := byLabel(l.devs, "jordan/phone"), byLabel(l.devs, "jordan/phone2"), byLabel(l.devs, "alex/phone")
	tok := l.login(jordan)
	path := "/v1/shares/" + b64(id)
	create := func(id []byte, expires uint64, tok []byte) *httptest.ResponseRecorder {
		return l.json("POST", "/v1/shares", map[string]any{"link_id": b64(id), "expires_at": expires}, tok)
	}
	post := func(raw, tok []byte) *httptest.ResponseRecorder {
		rec := l.octets("POST", path+"/updates", raw, tok)
		l.clk.Advance(5_000) // one update every 5 seconds
		return rec
	}
	latest := func(after string) *httptest.ResponseRecorder {
		return l.do(call{method: "GET", path: path + "/latest?after=" + after})
	}

	expect(t, create(id, l.clk.Now()+api.ShareMaxLife+1, tok), http.StatusBadRequest, "bad_request")
	expect(t, create(id, expires, tok), http.StatusCreated, "")
	expect(t, create(id, expires, tok), http.StatusCreated, "") // the same again
	expect(t, create(id, expires-1, tok), http.StatusConflict, "slot_taken")
	expect(t, latest("0"), http.StatusNoContent, "")

	// Only the device that made the link posts to it, and only well-formed updates.
	expect(t, post(update, l.login(phone2)), http.StatusForbidden, "forbidden")
	expect(t, post(shareUpdate(id, 1, expires-1), tok), http.StatusUnprocessableEntity, "malformed")
	expect(t, post(shareUpdate(bytes.Repeat([]byte{1}, 16), 1, expires), tok), http.StatusUnprocessableEntity, "malformed")
	expect(t, post(make([]byte, 2049), tok), http.StatusRequestEntityTooLarge, "too_large")
	expect(t, l.octets("POST", path+"/updates", update, tok), http.StatusNoContent, "")
	expect(t, l.octets("POST", path+"/updates", update, tok), http.StatusNoContent, "") // the same again, at once
	expect(t, l.octets("POST", path+"/updates", shareUpdate(id, 9, expires), tok), http.StatusTooManyRequests, "rate_limited")
	l.clk.Advance(5_000)
	expect(t, post(shareUpdate(id, 1, expires), tok), http.StatusConflict, "stale_update")

	// The viewer's call: the newest update above after, or nothing.
	if rec := latest("0"); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), update) {
		t.Fatalf("latest: %d", rec.Code)
	}
	expect(t, latest("1"), http.StatusNoContent, "")
	done := make(chan *httptest.ResponseRecorder)
	go func() { done <- l.do(call{method: "GET", path: path + "/latest?after=1&wait=10"}) }()
	time.Sleep(100 * time.Millisecond)
	second := shareUpdate(id, 2, expires)
	expect(t, post(second, tok), http.StatusNoContent, "")
	select {
	case rec := <-done:
		if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), second) {
			t.Fatalf("waiting viewer: %d", rec.Code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the waiting viewer wasn't woken")
	}

	// Opening the page counts a view, and the sharing phone hears of it.
	cj, _, _ := l.open(jordan, "")
	page := l.do(call{method: "GET", path: "/s/" + b64(id)})
	h := page.Header()
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "/assets/viewer.js") ||
		!strings.Contains(h.Get("Content-Security-Policy"), "connect-src 'self'") ||
		!strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") || h.Get("Referrer-Policy") != "no-referrer" ||
		h.Get("Cache-Control") != "no-store" || h.Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("the viewer page: %d %v", page.Code, h)
	}
	if ev := awaitEvent(t, cj); ev["type"] != "share_view" || ev["link_id"] != b64(id) || ev["views"] != float64(1) {
		t.Fatalf("share_view: %v", ev)
	}
	info := decode(t, l.do(call{method: "GET", path: path, token: tok}))
	if info["views"] != float64(1) || info["last_view_at"] != float64(l.clk.Now()) || info["expires_at"] != float64(expires) {
		t.Errorf("share: %v", info)
	}
	expect(t, l.do(call{method: "GET", path: path, token: l.login(alex)}), http.StatusForbidden, "forbidden")
	if js := l.do(call{method: "GET", path: "/assets/share.js"}); js.Code != http.StatusOK ||
		!strings.HasPrefix(js.Header().Get("Content-Type"), "text/javascript") {
		t.Errorf("the script: %d %s", js.Code, js.Header().Get("Content-Type"))
	}
	expect(t, l.do(call{method: "GET", path: "/assets/share_test.mjs"}), http.StatusNotFound, "not_found")
	// The map's files: MapLibre and its worker, PMTiles, the style and the glyphs, all from here.
	for p, typ := range map[string]string{
		"/assets/maplibre-gl.mjs":                        "text/javascript",
		"/assets/maplibre-gl-worker.mjs":                 "text/javascript",
		"/assets/maplibre-gl.css":                        "text/css",
		"/assets/pmtiles.js":                             "text/javascript",
		"/assets/map.js":                                 "text/javascript",
		"/assets/mapstyle.js":                            "text/javascript",
		"/assets/map-style.json":                         "application/json",
		"/assets/map-style-dark.json":                    "application/json",
		"/assets/glyphs/Noto%20Sans%20Regular/0-255.pbf": "application/x-protobuf",
		"/assets/maplibre-gl.LICENSE.txt":                "text/plain",
		"/assets/pmtiles.LICENSE.txt":                    "text/plain",
	} {
		if r := l.do(call{method: "GET", path: p}); r.Code != http.StatusOK || !strings.HasPrefix(r.Header().Get("Content-Type"), typ) ||
			r.Header().Get("Content-Security-Policy") != page.Header().Get("Content-Security-Policy") || r.Body.Len() == 0 {
			t.Errorf("%s: %d %s", p, r.Code, r.Header().Get("Content-Type"))
		}
	}
	// The files come gzipped to a browser that takes it, and aren't sent again while they're
	// the same; the page is never kept.
	const mjs = "/assets/maplibre-gl.mjs"
	plain := l.do(call{method: "GET", path: mjs})
	gz := l.do(call{method: "GET", path: mjs, header: map[string]string{"Accept-Encoding": "br, gzip"}})
	if gz.Header().Get("Content-Encoding") != "gzip" || gz.Header().Get("Vary") != "Accept-Encoding" ||
		gz.Header().Get("Cache-Control") != "no-cache" || plain.Header().Get("Content-Encoding") != "" ||
		gz.Body.Len() > plain.Body.Len()/2 || gz.Header().Get("ETag") == plain.Header().Get("ETag") {
		t.Errorf("gzip: %v, %d bytes against %d", gz.Header(), gz.Body.Len(), plain.Body.Len())
	}
	if zr, err := gzip.NewReader(gz.Body); err != nil {
		t.Error(err)
	} else if b, err := io.ReadAll(zr); err != nil || !bytes.Equal(b, plain.Body.Bytes()) {
		t.Errorf("gunzipped: %v, %d bytes", err, len(b))
	}
	for _, c := range []struct {
		accept, etag string
		code         int
	}{{"gzip", gz.Header().Get("ETag"), http.StatusNotModified}, {"", plain.Header().Get("ETag"), http.StatusNotModified},
		{"", gz.Header().Get("ETag"), http.StatusOK}, {"gzip", plain.Header().Get("ETag"), http.StatusOK}} {
		r := l.do(call{method: "GET", path: mjs, header: map[string]string{"Accept-Encoding": c.accept, "If-None-Match": c.etag}})
		if r.Code != c.code || (c.code == http.StatusNotModified) != (r.Body.Len() == 0) {
			t.Errorf("%q with %s: %d, %d bytes", c.accept, c.etag, r.Code, r.Body.Len())
		}
	}
	if again := l.do(call{method: "GET", path: "/s/AAAAAAAAAAAAAAAAAAAAAA", header: map[string]string{"Accept-Encoding": "gzip"}}); again.Header().Get("ETag") != "" ||
		again.Header().Get("Content-Encoding") != "" || again.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("the page: %v", again.Header())
	}
	for _, p := range []string{"/assets/mapstyle_test.mjs", "/assets/vendor.py", "/assets/glyphs/Noto%20Sans%20Bold/0-255.pbf",
		"/assets/glyphs/Noto%20Sans%20Regular/9999.pbf", "/assets/glyphs/..%2Fviewer.js/x.pbf"} {
		expect(t, l.do(call{method: "GET", path: p}), http.StatusNotFound, "not_found")
	}
	if csp := page.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "worker-src 'self'") || !strings.Contains(csp, "img-src 'self' data:") {
		t.Errorf("the page's CSP: %s", csp)
	}

	// Deleting ends it at once, for everyone.
	expect(t, l.do(call{method: "DELETE", path: path, token: l.login(alex)}), http.StatusForbidden, "forbidden")
	expect(t, l.do(call{method: "DELETE", path: path, token: tok}), http.StatusNoContent, "")
	expect(t, latest("0"), http.StatusGone, "gone")
	expect(t, post(shareUpdate(id, 3, expires), tok), http.StatusGone, "gone")
	l.do(call{method: "GET", path: "/s/" + b64(id)})
	if info := decode(t, l.do(call{method: "GET", path: path, token: tok})); info["views"] != float64(1) {
		t.Errorf("an ended link counted a view: %v", info)
	}

	// Five open links per device.
	for i := range 5 {
		expect(t, create(bytes.Repeat([]byte{byte(i)}, 16), expires, tok), http.StatusCreated, "")
	}
	expect(t, create(bytes.Repeat([]byte{9}, 16), expires, tok), http.StatusTooManyRequests, "rate_limited")
}

// The viewer's cryptography passes the vectors' share_link group, and its map's style and
// circles and what its page says their checks, run by Node when it is installed.
func TestViewerScript(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node isn't installed")
	}
	vec, err := tv.Path()
	if err != nil {
		t.Fatal(err)
	}
	vec, _ = filepath.Abs(vec)
	for _, args := range [][]string{{"share_test.mjs", vec}, {"mapstyle_test.mjs"}, {"viewer_test.mjs"}} {
		cmd := exec.Command(node, args...)
		cmd.Dir = "viewer"
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v\n%s", args[0], err, out)
		}
	}
	// viewer.js and map.js at least parse as modules.
	for _, name := range []string{"viewer.js", "map.js"} {
		src, err := os.ReadFile("viewer/" + name)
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

// A share link ends with the device that made it: when the device takes itself off the
// server, when the operator removes it, and when its account is deleted (API.md §5, §11).
// Nobody would be left who may end the link, and it would go on serving the last position it
// was given. A viewer who is waiting hears at once.
func TestAShareLinkEndsWithItsDevice(t *testing.T) {
	for _, how := range []string{"the device deregisters itself", "the operator removes it", "its account is deleted"} {
		l := newLive(t, generous, api.StreamTimes{})
		sam := byLabel(l.devs, "sam/phone") // in no circle, so its account can be deleted
		tok := l.login(sam)
		id, expires := bytes.Repeat([]byte{0x51}, 16), l.clk.Now()+3_600_000
		path := "/v1/shares/" + b64(id)
		expect(t, l.json("POST", "/v1/shares", map[string]any{"link_id": b64(id), "expires_at": expires}, tok), http.StatusCreated, "")
		update := shareUpdate(id, 1, expires)
		expect(t, l.octets("POST", path+"/updates", update, tok), http.StatusNoContent, "")
		if rec := l.do(call{method: "GET", path: path + "/latest?after=0"}); rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), update) {
			t.Fatalf("%s: the link serves %d before", how, rec.Code)
		}
		waiting := make(chan *httptest.ResponseRecorder)
		go func() { waiting <- l.do(call{method: "GET", path: path + "/latest?after=1&wait=10"}) }()
		time.Sleep(100 * time.Millisecond)
		switch how {
		case "the device deregisters itself":
			expect(t, l.do(call{method: "DELETE", path: "/v1/devices/" + b64(sam.id), token: tok}), http.StatusNoContent, "")
		case "the operator removes it":
			if err := l.srv.RemoveDevice(sam.id); err != nil {
				t.Fatal(err)
			}
		case "its account is deleted":
			expect(t, l.do(call{method: "DELETE", path: "/v1/accounts/me", token: tok}), http.StatusNoContent, "")
		}
		select {
		case rec := <-waiting:
			expect(t, rec, http.StatusGone, "gone")
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: the waiting viewer wasn't told", how)
		}
		expect(t, l.do(call{method: "GET", path: path + "/latest?after=0"}), http.StatusGone, "gone")
	}
}
