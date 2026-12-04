// SPDX-License-Identifier: AGPL-3.0-or-later

// Package viewer holds the share viewer's page (API.md §11) and the map files it draws with,
// which the web map in kinfold-web serves too, and how both serve static files: each read and
// gzipped once, kept by the browser and checked again by its ETag.
package viewer

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"io/fs"
	"net/http"
	"strconv"
	"strings"
)

// Files are the share viewer's page and scripts, and the map's files that come from elsewhere
// (vendor.py fetches and checks them): MapLibre GL JS, which draws the map, PMTiles, which reads
// the coarse archive, and the apps' style and glyphs.
//
//go:embed index.html viewer.js share.js map.js mapstyle.js viewer.css
//go:embed maplibre-gl.mjs maplibre-gl-worker.mjs maplibre-gl.css pmtiles.js
//go:embed map-style.json map-style-dark.json maplibre-gl.LICENSE.txt pmtiles.LICENSE.txt
//go:embed glyphs/OFL.txt "glyphs/Noto Sans Regular"
var Files embed.FS

// MapFiles are the names in [Files] that draw a map, for a page other than the viewer's: the
// web map. Glyph ranges are under glyphs/.
var MapFiles = []string{"maplibre-gl.mjs", "maplibre-gl-worker.mjs", "maplibre-gl.css", "pmtiles.js", "map-style.json",
	"map-style-dark.json", "mapstyle.js", "maplibre-gl.LICENSE.txt", "pmtiles.LICENSE.txt", "glyphs/OFL.txt"}

// Types are the content types of the files served, by extension; any other is not served.
var Types = map[string]string{".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
	".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".json": "application/json",
	".pbf": "application/x-protobuf", ".txt": "text/plain; charset=utf-8", ".svg": "image/svg+xml"}

// A File as it is served: its bytes, gzipped where that saves a tenth or more, and its ETag.
type File struct {
	Plain, Gzip []byte
	ETag        string
}

// Pack reads every file of fsys under root, keyed by its path below root.
func Pack(fsys fs.FS, root string) (map[string]File, error) {
	out := map[string]File{}
	err := fs.WalkDir(fsys, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(fsys, p)
		if err != nil {
			return err
		}
		out[strings.TrimPrefix(strings.TrimPrefix(p, root), "/")] = PackOne(b)
		return nil
	})
	return out, err
}

// PackOne is b as it is served.
func PackOne(b []byte) File {
	sum := sha256.Sum256(b)
	f := File{Plain: b, ETag: base64.RawURLEncoding.EncodeToString(sum[:16])}
	var z bytes.Buffer
	w, _ := gzip.NewWriterLevel(&z, gzip.BestCompression)
	w.Write(b)
	w.Close()
	if z.Len() < len(b)*9/10 {
		f.Gzip = z.Bytes()
	}
	return f
}

// Serve answers with f, of type typ. A page (keep false) is sent as it is and never kept. Any
// other file is kept by the browser and checked again by its ETag, and sent gzipped to a browser
// that takes it, since MapLibre alone is 1.7 MB. The caller sets the security headers.
func Serve(w http.ResponseWriter, r *http.Request, f File, typ string, keep bool) {
	h := w.Header()
	h.Set("Content-Type", typ)
	b := f.Plain
	if keep {
		tag := f.ETag
		h.Set("Cache-Control", "no-cache")
		h.Set("Vary", "Accept-Encoding")
		if f.Gzip != nil && TakesGzip(r.Header.Get("Accept-Encoding")) {
			b, tag = f.Gzip, tag+"-gz"
			h.Set("Content-Encoding", "gzip")
		}
		tag = `"` + tag + `"`
		h.Set("ETag", tag)
		if inm := r.Header.Get("If-None-Match"); inm != "" && strings.Contains(inm, tag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	} else {
		h.Set("Cache-Control", "no-store")
	}
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		w.Write(b)
	}
}

// TakesGzip says whether an Accept-Encoding header accepts gzip: by name, or else by *, with
// a q above 0. A q that doesn't parse refuses.
func TakesGzip(accept string) bool {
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
