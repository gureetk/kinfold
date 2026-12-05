// SPDX-License-Identifier: AGPL-3.0-or-later

package console

import (
	"fmt"
	"html/template"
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
	case 5:
		return "recovery kit"
	case 6:
		return "Home Assistant"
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

// qrSVG draws text as a QR code in SVG. It is built from numbers and a fixed label alone, so it
// is safe to put in a page as it is.
func qrSVG(text string) template.HTML {
	code, err := qr.Encode([]byte(text), qr.M)
	if err != nil {
		return ""
	}
	return template.HTML(code.SVG("QR code of the setup code"))
}
