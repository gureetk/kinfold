// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"net/http"
	"testing"
	"time"
)

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"":                              0,
		"0":                             0,
		"120":                           2 * time.Minute,
		"-5":                            0,
		"soon":                          0,
		"99999999999":                   0,
		"Tue, 22 Dec 2026 10:01:30 GMT": 90 * time.Second,
		"Tue, 22 Dec 2026 09:00:00 GMT": 0,
	} {
		if got := retryAfter(http.Header{"Retry-After": {v}}, now); got != want {
			t.Errorf("%q: %v, want %v", v, got, want)
		}
	}
}

// The tries of a silence alert come 1, 2, 4, … minutes after each other, and never more than an
// hour, however long nobody can be told.
func TestSilenceTriesWaitLongerEachTime(t *testing.T) {
	want := []uint64{1, 2, 4, 8, 16, 32, 60, 60}
	for i := 0; i < 100; i++ {
		if got := (&silenceTry{tries: i + 1}).wait(); got != want[min(i, len(want)-1)]*minute {
			t.Errorf("after try %d: %d minutes", i+1, got/minute)
		}
	}
	l := newSilences()
	if !l.claim("a", 0) || l.claim("a", hour) || l.claimNow("a", hour) {
		t.Error("an alert on its way was tried a second time")
	}
	l.answered("a", false)
	if l.claim("a", minute-1) || !l.due("a", minute) || !l.claimNow("a", 1) {
		t.Error("an alert that failed is due a minute later, and at once when the phone comes")
	}
	l.answered("a", true)
	if len(l.by) != 0 {
		t.Error("an alert that was delivered is still remembered")
	}
}
