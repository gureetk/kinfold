// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/gureetk/kinfold/server/internal/qr"
)

var funcs = template.FuncMap{
	"when":   when,
	"size":   size,
	"uptime": uptime,
	"kind":   kind,
	"short":  short,
	"deref":  func(p *int64) int64 { return *p },
	"yes":    func(p *bool) bool { return p != nil && *p },
}

// when is a time in milliseconds, in UTC to the minute, or "never".
func when(ms uint64) string {
	if ms == 0 {
		return "never"
	}
	return time.UnixMilli(int64(ms)).UTC().Format("2006-01-02 15:04 UTC")
}

// size is a number of bytes for people.
func size(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.0f kB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d bytes", n)
}

// uptime is how long the server has run, in days, hours and minutes.
func uptime(ms uint64) string {
	d := time.Duration(ms) * time.Millisecond
	days, hours, mins := int(d/(24*time.Hour)), int(d%(24*time.Hour)/time.Hour), int(d%time.Hour/time.Minute)
	switch {
	case days > 0:
		return fmt.Sprintf("%d days, %d hours", days, hours)
	case hours > 0:
		return fmt.Sprintf("%d hours, %d minutes", hours, mins)
	}
	return fmt.Sprintf("%d minutes", mins)
}

// kind names a device kind (API.md §5).
func kind(k int) string {
	switch k {
	case 1:
		return "phone"
	case 2:
		return "tablet"
	case 3:
		return "web"
	case 4:
		return "Home Assistant"
	case 5:
		return "recovery kit"
	}
	return fmt.Sprintf("kind %d", k)
}

// short is the start of a long hex or base64url string, enough to tell values apart on a page.
func short(s string) string {
	if len(s) <= 12 {
		return s
	}
	return s[:12] + "…"
}

// qrSVG draws text as a QR code in SVG, with the quiet zone of four modules around it. It is
// built from numbers alone, so it is safe to put in a page as it is.
func qrSVG(text string) template.HTML {
	code, err := qr.Encode([]byte(text), qr.M)
	if err != nil {
		return ""
	}
	n := code.Size + 8
	var b strings.Builder
	fmt.Fprintf(&b, `<svg class="qr" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" aria-label="QR code of the setup code">`, n, n)
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, n, n)
	for y := range code.Size {
		for x := range code.Size {
			if code.Dark(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+4, y+4)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	return template.HTML(b.String())
}
