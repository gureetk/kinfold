// SPDX-License-Identifier: AGPL-3.0-or-later

package viewer

import (
	"io/fs"
	"testing"
)

func TestTakesGzip(t *testing.T) {
	for accept, want := range map[string]bool{
		"": false, "gzip": true, "GZIP": true, "x-gzip": true, "br, gzip, deflate": true, "gzip;q=0.5": true,
		"gzip;q=0": false, "gzip; q=0.000": false, "gzip;q=nonsense": false, "*": true, "*;q=0": false,
		"*, gzip;q=0": false, "gzip;q=0, *": false, "br": false, "deflate, identity": false, "gzipped": false,
	} {
		if got := TakesGzip(accept); got != want {
			t.Errorf("%q: %v", accept, got)
		}
	}
}

// Every name in MapFiles is embedded, and so are the glyphs the map's style asks for.
func TestMapFiles(t *testing.T) {
	for _, name := range append(MapFiles, "glyphs/Noto Sans Regular/0-255.pbf") {
		if _, err := fs.Stat(Files, name); err != nil {
			t.Error(err)
		}
	}
}
