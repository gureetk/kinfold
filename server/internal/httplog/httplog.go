// SPDX-License-Identifier: AGPL-3.0-or-later

// Package httplog is the error log of the HTTP servers that face the network.
package httplog

import (
	"bytes"
	"log"
	"log/slog"
)

// Quiet returns the error log for an http.Server. net/http writes there what no handler
// answers for: a TLS handshake that failed, a handler that panicked. Each of those lines
// names the client's address, which a Kinfold server never logs (API.md §2), and a port scan
// leaves one per connection. So a line is dropped, except that a panic keeps its stack: what
// went wrong in the server's own code, without the address or the value it panicked with.
func Quiet() *log.Logger { return log.New(quiet{}, "", 0) }

type quiet struct{}

func (quiet) Write(p []byte) (int, error) {
	if first, stack, ok := bytes.Cut(p, []byte("\n")); ok && bytes.HasPrefix(first, []byte("http: panic serving")) {
		slog.Error("a handler panicked", "stack", string(stack))
	}
	return len(p), nil
}
