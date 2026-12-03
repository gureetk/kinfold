// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"errors"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gureetk/kinfold/server/internal/identity"
	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/wire"
)

// Share links (API.md §11, PROTOCOL.md §12).

const (
	ShareMaxLife   = 24 * hour
	maxShareUpdate = 2 << 10
	shareAADLen    = 1 + 16 + 8 + 8 // version, link ID, seq, expires_at
)

var errStaleUpdate = &apiError{status: http.StatusConflict, code: "stale_update", msg: "the server has an update with this seq or a higher one"}

// The viewer page: the same static files for every link. The map's files come from
// elsewhere (vendor.py fetches and checks them): MapLibre GL JS, which draws it, PMTiles,
// which reads the coarse archive, and the apps' style and glyphs.
//
//go:embed viewer/index.html viewer/viewer.js viewer/share.js viewer/map.js viewer/mapstyle.js viewer/viewer.css
//go:embed viewer/maplibre-gl.mjs viewer/maplibre-gl-worker.mjs viewer/maplibre-gl.css viewer/pmtiles.js
//go:embed viewer/map-style.json viewer/maplibre-gl.LICENSE.txt viewer/pmtiles.LICENSE.txt
//go:embed viewer/glyphs/OFL.txt "viewer/glyphs/Noto Sans Regular"
var viewerFiles embed.FS

// viewerCSP lets the page load its scripts, styles and map files from this server and talk
// to it, and nothing else (API.md §11). The map's controls draw their icons from data: URLs.
const viewerCSP = "default-src 'none'; script-src 'self'; style-src 'self'; worker-src 'self'; connect-src 'self'; " +
	"img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"

// viewerTypes are the viewer's files by extension; any other name is not found.
var viewerTypes = map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json",
	".pbf": "application/x-protobuf", ".txt": "text/plain; charset=utf-8"}

// createShare is POST /v1/shares: a share link from this device.
func (s *Server) createShare(q *request) error {
	var in struct {
		LinkID    b64    `json:"link_id"`
		ExpiresAt uint64 `json:"expires_at"`
	}
	if err := q.json(&in); err != nil {
		return err
	}
	if len(in.LinkID) != 16 {
		return badRequest("link_id is 16 bytes")
	}
	if in.ExpiresAt <= q.now || in.ExpiresAt-q.now > ShareMaxLife {
		return badRequest("expires_at must be in the future and at most 24 hours away")
	}
	err := s.cfg.Store.Update(func(tx store.Tx) error {
		if err := s.session(q, tx, phone); err != nil {
			return err
		}
		if old, err := tx.Share(in.LinkID); err == nil {
			if bytes.Equal(old.Device, q.dev.ID) && old.ExpiresAt == in.ExpiresAt && !old.Ended {
				return nil // the same link again
			}
			return &apiError{status: http.StatusConflict, code: "slot_taken", msg: "that link ID is in use"}
		} else if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		mine, err := tx.SharesOf(q.dev.ID)
		if err != nil {
			return err
		}
		open, soonest := 0, uint64(0)
		for _, sh := range mine {
			if !sh.Ended && q.now < sh.ExpiresAt {
				open++
				if soonest == 0 || sh.ExpiresAt < soonest {
					soonest = sh.ExpiresAt
				}
			}
		}
		if open >= s.limits().SharesPerDevice {
			return rateLimited(int((soonest - q.now + 999) / 1000))
		}
		return tx.PutShare(store.Share{ID: in.LinkID, Account: q.dev.Account, Device: q.dev.ID, ExpiresAt: in.ExpiresAt})
	})
	if err != nil {
		return err
	}
	writeJSON(q.w, http.StatusCreated, map[string]any{})
	return nil
}

// shareLive finds a share link that hasn't ended.
func shareLive(tx store.Tx, id []byte, now uint64) (store.Share, error) {
	sh, err := tx.Share(id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return sh, errNotFound
	case err != nil:
		return sh, err
	case sh.Ended || now >= sh.ExpiresAt:
		return sh, errGone
	}
	return sh, nil
}

// postShareUpdate is POST /v1/shares/{link_id}/updates, from the device that made the link.
// The server keeps only the newest update.
func (s *Server) postShareUpdate(q *request) error {
	id, err := q.pathID("link_id")
	if err != nil {
		return err
	}
	raw, err := q.body(maxShareUpdate)
	if err != nil {
		return err
	}
	err = s.cfg.Store.Update(func(tx store.Tx) error {
		if err := s.session(q, tx, phone); err != nil {
			return err
		}
		sh, err := shareLive(tx, id, q.now)
		if err != nil {
			return err
		}
		if !bytes.Equal(sh.Device, q.dev.ID) {
			return errForbidden
		}
		if ok, wait := s.limiter.allow("share/"+string(id), 1, 5*second, q.now); !ok {
			return rateLimited(wait)
		}
		seq, ok := shareUpdate(raw, sh)
		switch {
		case !ok:
			return refused("malformed", nil)
		case bytes.Equal(raw, sh.Update):
			return nil // the same update again
		case sh.Update != nil && seq <= sh.Seq:
			return errStaleUpdate
		}
		sh.Update, sh.Seq = raw, seq
		return tx.PutShare(sh)
	})
	if err != nil {
		return err
	}
	s.waits.wake("share/" + string(id))
	q.w.WriteHeader(http.StatusNoContent)
	return nil
}

// shareUpdate reads what the server can see of a ShareUpdate: version 0, the link's ID, a
// seq, the link's own expires_at, a nonce and a ciphertext, nothing after.
func shareUpdate(raw []byte, sh store.Share) (uint64, bool) {
	r := wire.NewReader(raw)
	ver, id, seq, expires := r.U8(), r.Take(16), r.U64(), r.U64()
	r.Take(12)
	ct := r.Vec32()
	return seq, r.Done() && ver == identity.Version && bytes.Equal(id, sh.ID) && expires == sh.ExpiresAt && len(ct) > 0
}

// shareOwn finds a share link of the session's account, ended or not.
func (s *Server) shareOwn(q *request, tx store.Tx, id []byte) (store.Share, error) {
	if err := s.session(q, tx, phone); err != nil {
		return store.Share{}, err
	}
	sh, err := tx.Share(id)
	if errors.Is(err, store.ErrNotFound) {
		return sh, errNotFound
	} else if err != nil {
		return sh, err
	}
	if !bytes.Equal(sh.Account, q.dev.Account) {
		return sh, errForbidden
	}
	return sh, nil
}

// getShare is GET /v1/shares/{link_id}: how often the link was opened.
func (s *Server) getShare(q *request) error {
	id, err := q.pathID("link_id")
	if err != nil {
		return err
	}
	var sh store.Share
	if err := s.cfg.Store.View(func(tx store.Tx) (err error) { sh, err = s.shareOwn(q, tx, id); return }); err != nil {
		return err
	}
	writeJSON(q.w, http.StatusOK, map[string]any{"expires_at": sh.ExpiresAt, "views": sh.Views, "last_view_at": sh.LastView})
	return nil
}

// deleteShare is DELETE /v1/shares/{link_id}: the link ends at once, and its update goes.
func (s *Server) deleteShare(q *request) error {
	id, err := q.pathID("link_id")
	if err != nil {
		return err
	}
	err = s.cfg.Store.Update(func(tx store.Tx) error {
		sh, err := s.shareOwn(q, tx, id)
		if err != nil {
			return err
		}
		sh.Ended, sh.Update = true, nil
		return tx.PutShare(sh)
	})
	if err != nil {
		return err
	}
	s.waits.wake("share/" + string(id)) // waiting viewers learn it has ended
	q.w.WriteHeader(http.StatusNoContent)
	return nil
}

// latestShare is GET /v1/shares/{link_id}/latest?after=&wait=, for the viewer page: the
// newest update if its seq is above after.
func (s *Server) latestShare(q *request) error {
	id, err := q.pathID("link_id")
	if err != nil {
		return err
	}
	var after uint64
	if v := q.r.URL.Query().Get("after"); v != "" {
		if after, err = strconv.ParseUint(v, 10, 64); err != nil {
			return badRequest("bad after")
		}
	}
	wait := 0
	if v := q.r.URL.Query().Get("wait"); v != "" {
		if wait, err = strconv.Atoi(v); err != nil || wait < 0 {
			return badRequest("bad wait")
		}
	}
	deadline := time.Now().Add(time.Duration(min(wait, MaxWaitSeconds)) * time.Second)
	for {
		woken := s.waits.wait("share/" + string(id)) // before reading, so no update is missed
		var sh store.Share
		err := s.cfg.Store.View(func(tx store.Tx) (err error) {
			sh, err = shareLive(tx, id, s.cfg.Clock.Now())
			return err
		})
		if err != nil {
			return err
		}
		if sh.Update != nil && sh.Seq > after {
			s.stampTime(q.w)
			writeBytes(q.w, http.StatusOK, sh.Update)
			return nil
		}
		left := time.Until(deadline)
		if left <= 0 {
			s.stampTime(q.w)
			q.w.WriteHeader(http.StatusNoContent)
			return nil
		}
		timer := time.NewTimer(left)
		select {
		case <-woken:
		case <-timer.C:
		case <-q.r.Context().Done():
			timer.Stop()
			return nil
		}
		timer.Stop()
	}
}

// viewerPage is GET /s/{link_id}: the viewer page, the same for every link. A load of a
// live link counts as a view, and the device that made the link hears of it.
func (s *Server) viewerPage(q *request) error {
	if id, err := wire.DecodeB64u(q.r.PathValue("link_id")); err == nil && len(id) == 16 {
		s.countView(q, id)
	}
	return s.viewerFile(q, "index.html")
}

// countView counts a view of a live link: at most 60 a minute per link, so that loading
// the page in a loop can't flood the sharer's phone.
func (s *Server) countView(q *request, id []byte) {
	if ok, _ := s.limiter.allow("view/"+string(id), 60, minute, q.now); !ok {
		return
	}
	var sh store.Share
	err := s.cfg.Store.Update(func(tx store.Tx) error {
		var err error
		if sh, err = shareLive(tx, id, q.now); err != nil {
			return err
		}
		sh.Views++
		sh.LastView = q.now
		return tx.PutShare(sh)
	})
	if err == nil {
		s.tellDevices([]store.Device{{ID: sh.Device}}, map[string]any{"type": "share_view", "link_id": b64(id), "views": sh.Views})
	}
}

// viewerAsset is GET /assets/{name}: the viewer's scripts, styles and map files.
func (s *Server) viewerAsset(q *request) error {
	return s.viewerFile(q, q.r.PathValue("name"))
}

// viewerGlyphs is GET /assets/glyphs/{font}/{range}: a range of the map's glyphs.
func (s *Server) viewerGlyphs(q *request) error {
	return s.viewerFile(q, "glyphs/"+q.r.PathValue("font")+"/"+q.r.PathValue("range"))
}

// viewerFile answers with one of the viewer's files. The page is never kept; the files
// under /assets/, the same for every link, are kept and checked again by their ETag, and
// sent gzipped to a browser that takes it, since MapLibre alone is 1.7 MB.
func (s *Server) viewerFile(q *request, name string) error {
	typ := viewerTypes[path.Ext(name)]
	if typ == "" || strings.HasSuffix(name, "_test.mjs") || !fs.ValidPath(name) {
		return errNotFound
	}
	f, ok := viewerPacked()[name]
	if !ok {
		return errNotFound
	}
	h := q.w.Header()
	h.Set("Content-Type", typ)
	h.Set("Content-Security-Policy", viewerCSP)
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	b, tag := f.plain, f.etag
	if name != "index.html" {
		h.Set("Cache-Control", "no-cache")
		h.Set("Vary", "Accept-Encoding")
		if f.gz != nil && takesGzip(q.r.Header.Get("Accept-Encoding")) {
			b, tag = f.gz, f.etag+"-gz"
			h.Set("Content-Encoding", "gzip")
		}
		tag = `"` + tag + `"`
		h.Set("ETag", tag)
		if inm := q.r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, tag) {
			q.w.WriteHeader(http.StatusNotModified)
			return nil
		}
	}
	h.Set("Content-Length", strconv.Itoa(len(b)))
	q.w.WriteHeader(http.StatusOK)
	q.w.Write(b)
	return nil
}

// A viewer file as it is served: its bytes, gzipped where that saves something, and its ETag.
type viewerFileServed struct {
	plain, gz []byte
	etag      string
}

// viewerPacked is every viewer file by its name under viewer/, read and gzipped once.
var viewerPacked = sync.OnceValue(func() map[string]viewerFileServed {
	out := map[string]viewerFileServed{}
	err := fs.WalkDir(viewerFiles, "viewer", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := viewerFiles.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		f := viewerFileServed{plain: b, etag: wire.EncodeB64u(sum[:16])}
		var z bytes.Buffer
		w, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
		w.Write(b)
		w.Close()
		if z.Len() < len(b)*9/10 {
			f.gz = z.Bytes()
		}
		out[strings.TrimPrefix(p, "viewer/")] = f
		return nil
	})
	if err != nil {
		panic("the viewer's embedded files: " + err.Error())
	}
	return out
})

// takesGzip says whether an Accept-Encoding header accepts gzip: by name, or else by *, with
// a q above 0. A q that doesn't parse refuses.
func takesGzip(accept string) bool {
	named, star := -1, -1 // 1 accepted, 0 refused, -1 not mentioned
	for _, part := range strings.Split(accept, ",") {
		coding, params, _ := strings.Cut(part, ";")
		ok := 1
		if k, v, _ := strings.Cut(params, "="); strings.EqualFold(strings.TrimSpace(k), "q") {
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err != nil || !(f > 0) {
				ok = 0
			}
		}
		switch strings.ToLower(strings.TrimSpace(coding)) {
		case "gzip", "x-gzip":
			named = ok
		case "*":
			star = ok
		}
	}
	if named >= 0 {
		return named == 1
	}
	return star == 1
}
