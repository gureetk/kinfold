// SPDX-License-Identifier: AGPL-3.0-or-later

package certs

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// issue makes a certificate with the given serial number, and its key.
func issue(t *testing.T, serial int64) (cert, key []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "kinfold.test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, c, c, k.Public(), k)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk})
}

// A renewed certificate is used without a restart, once both of its files are there.
func TestARenewedCertificateIsUsed(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	put := func(path string, b []byte) {
		t.Helper()
		if err := os.WriteFile(path+".new", b, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".new", path); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Load(certFile, keyFile); err == nil {
		t.Fatal("no files, and no error")
	}
	oneCert, oneKey := issue(t, 1)
	put(certFile, oneCert)
	put(keyFile, oneKey)
	p, err := Load(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	p.now = func() time.Time { return now }
	uses := func(want int64, when string) {
		t.Helper()
		c, err := p.Get(nil)
		if err != nil || c == nil || c.Leaf.SerialNumber.Int64() != want {
			t.Fatalf("%s: %v %v, want certificate %d", when, c, err, want)
		}
	}
	uses(1, "at first")

	twoCert, twoKey := issue(t, 2)
	put(certFile, twoCert)
	uses(1, "right after the change, before the files are looked at again")
	now = now.Add(lookEvery)
	uses(1, "with only half of the new pair there")
	put(keyFile, twoKey)
	now = now.Add(lookEvery)
	uses(2, "with both")

	os.Remove(keyFile)
	now = now.Add(lookEvery)
	uses(2, "with the key gone")
	threeCert, threeKey := issue(t, 3)
	put(certFile, threeCert)
	put(keyFile, threeKey)
	now = now.Add(-time.Hour) // the clock was set back
	uses(3, "after the clock was set back")
}
