// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import "testing"

func TestTakesGzip(t *testing.T) {
	for accept, want := range map[string]bool{
		"": false, "gzip": true, "GZIP": true, "x-gzip": true, "br, gzip, deflate": true, "gzip;q=0.5": true,
		"gzip;q=0": false, "gzip; q=0.000": false, "gzip;q=nonsense": false, "*": true, "*;q=0": false,
		"*, gzip;q=0": false, "gzip;q=0, *": false, "br": false, "deflate, identity": false, "gzipped": false,
	} {
		if got := takesGzip(accept); got != want {
			t.Errorf("%q: %v", accept, got)
		}
	}
}

// Every file the viewer serves is packed, and gzipped only where that saves a tenth or more.
func TestViewerPacked(t *testing.T) {
	files := viewerPacked()
	for _, name := range []string{"index.html", "viewer.js", "maplibre-gl.mjs", "glyphs/Noto Sans Regular/0-255.pbf"} {
		f, ok := files[name]
		if !ok || len(f.plain) == 0 || len(f.etag) != 22 || f.gz != nil && len(f.gz) > len(f.plain)*9/10 {
			t.Errorf("%s: %v %d %q", name, ok, len(f.plain), f.etag)
		}
	}
	if files["maplibre-gl.mjs"].gz == nil {
		t.Error("MapLibre isn't gzipped")
	}
}
