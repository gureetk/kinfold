// SPDX-License-Identifier: AGPL-3.0-or-later

package httplog

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/url"
	"sync"
	"time"
)

// again is how long the same failure stays out of the log once it is in it.
const again = time.Minute

// Failures logs the errors that a server answers with nothing but "the server failed": a full
// disk, a damaged database, a mistake in the server's own code. Each goes in the log at most
// once a minute, with how often it came since. The zero value is ready.
type Failures struct {
	mu   sync.Mutex
	seen map[failure]*tally
}

type failure struct{ where, why string }

type tally struct {
	logged time.Time
	more   int // since then
}

// Log notes that where, such as a route's pattern, failed with err. It says nothing of the
// request, or of who made it; one whose client went away isn't a failure.
func (f *Failures) Log(where string, err error) {
	if errors.Is(err, context.Canceled) {
		return
	}
	now, what := time.Now(), failure{where, Reason(err)}
	f.mu.Lock()
	defer f.mu.Unlock()
	t := f.seen[what]
	if t != nil && now.Sub(t.logged) < again {
		t.more++
		return
	}
	attrs := []any{"where", where, "err", what.why}
	if t != nil && t.more > 0 {
		attrs = append(attrs, "times_since_last_logged", t.more)
	}
	slog.Error("the server failed", attrs...)
	if f.seen == nil {
		f.seen = map[failure]*tally{}
	}
	for old, t := range f.seen {
		if now.Sub(t.logged) >= again {
			delete(f.seen, old)
		}
	}
	f.seen[what] = &tally{logged: now}
}

// Reason is what err says, without the addresses, host names and URLs that the errors of the
// net packages quote: a client's address, or what someone searched for.
func Reason(err error) string {
	var dns *net.DNSError
	var addr *net.AddrError
	var op *net.OpError
	var u *url.Error
	switch {
	case errors.As(err, &dns):
		return "a name lookup failed"
	case errors.As(err, &addr):
		return "network: " + addr.Err
	case errors.As(err, &op):
		return "network: " + op.Op + ": " + Reason(op.Err)
	case errors.As(err, &u):
		return Reason(u.Err)
	}
	return err.Error()
}
