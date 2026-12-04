// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import "testing"

// Every file the viewer serves is packed, and gzipped only where that saves a tenth or more.
func TestViewerPacked(t *testing.T) {
	files := viewerPacked()
	for _, name := range []string{"index.html", "viewer.js", "maplibre-gl.mjs", "glyphs/Noto Sans Regular/0-255.pbf"} {
		f, ok := files[name]
		if !ok || len(f.Plain) == 0 || len(f.ETag) != 22 || f.Gzip != nil && len(f.Gzip) > len(f.Plain)*9/10 {
			t.Errorf("%s: %v %d %q", name, ok, len(f.Plain), f.ETag)
		}
	}
	if files["maplibre-gl.mjs"].Gzip == nil {
		t.Error("MapLibre isn't gzipped")
	}
	if _, ok := files["viewer.go"]; ok {
		t.Error("the package's source is served")
	}
}
