// SPDX-License-Identifier: AGPL-3.0-or-later

// Package httplog is the error log of the HTTP servers that face the network.
package httplog

import (
	"bytes"
	"log"
	"log/slog"
)

// Quiet returns the error log for an http.Server. net/http writes there what no handler
// answers for: a TLS handshake that failed, a handler that panicked. Most of those lines
// name the client's address, which a Kinfold server never logs (API.md §2), and a port scan
// leaves one per connection. So a line is dropped, with two exceptions. A panic keeps its
// stack: what went wrong in the server's own code, without the address or the value it
// panicked with. And a failure to accept connections is kept whole: it names the server's
// own address and why it takes nobody, such as too many open files.
func Quiet() *log.Logger { return log.New(quiet{}, "", 0) }

type quiet struct{}

// panics are the first words of net/http's line for a handler that panicked, over HTTP/1
// and over HTTP/2. The rest of that line is the client's address and the value.
var panics = [][]byte{[]byte("http: panic serving"), []byte("http2: panic serving")}

func (quiet) Write(p []byte) (int, error) {
	first, _, _ := bytes.Cut(p, []byte("\n"))
	switch {
	case bytes.HasPrefix(first, panics[0]) || bytes.HasPrefix(first, panics[1]):
		// The stack starts at the last line that begins "goroutine ". What stands before
		// it is the value, which may run over several lines.
		var stack []byte
		if i := bytes.LastIndex(p, []byte("\ngoroutine ")); i >= 0 {
			stack = p[i+1:]
		}
		slog.Error("a handler panicked", "stack", string(stack))
	case bytes.HasPrefix(first, []byte("http: Accept error")):
		slog.Error("accepting connections failed", "err", string(first))
	}
	return len(p), nil
}
