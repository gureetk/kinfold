// SPDX-License-Identifier: AGPL-3.0-or-later

// Package certs reads a TLS certificate again when its files change, so that a renewed one is
// used without a restart.
package certs

import (
	"crypto/tls"
	"log/slog"
	"os"
	"sync"
	"time"
)

// lookEvery is how often, at most, a new connection has the files looked at.
const lookEvery = 30 * time.Second

// Pair is a certificate and its key, from two files.
type Pair struct {
	certFile, keyFile string
	now               func() time.Time

	mu     sync.Mutex
	cert   *tls.Certificate
	files  [2]stamp // of the files the certificate came from, or that couldn't be used
	looked time.Time
}

// stamp tells one version of a file from the next.
type stamp struct {
	at   time.Time
	size int64
	file os.FileInfo
}

func (s stamp) same(o stamp) bool {
	return s.at.Equal(o.at) && s.size == o.size && (s.file == nil) == (o.file == nil) && (s.file == nil || os.SameFile(s.file, o.file))
}

// Load reads the certificate, which has to be good at the start.
func Load(certFile, keyFile string) (*Pair, error) {
	p := &Pair{certFile: certFile, keyFile: keyFile, now: time.Now}
	p.files, p.looked = p.stamps(), p.now()
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	p.cert = &cert
	return p, nil
}

func (p *Pair) stamps() (s [2]stamp) {
	for i, name := range []string{p.certFile, p.keyFile} {
		if fi, err := os.Stat(name); err == nil {
			s[i] = stamp{fi.ModTime(), fi.Size(), fi}
		}
	}
	return s
}

// Get is tls.Config.GetCertificate. A renewal writes two files, so for a moment they don't
// belong together: until a new pair is good, the old certificate stays.
func (p *Pair) Get(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if d := now.Sub(p.looked); d >= 0 && d < lookEvery {
		return p.cert, nil
	}
	p.looked = now
	files := p.stamps()
	if files[0].same(p.files[0]) && files[1].same(p.files[1]) {
		return p.cert, nil
	}
	p.files = files
	cert, err := tls.LoadX509KeyPair(p.certFile, p.keyFile)
	if err != nil {
		slog.Warn("the TLS certificate's files changed, but can't be used; the server goes on with the one it has", "err", err)
		return p.cert, nil
	}
	p.cert = &cert
	slog.Info("reading the renewed TLS certificate", "expires", cert.Leaf.NotAfter.UTC().Format(time.DateOnly))
	return p.cert, nil
}
