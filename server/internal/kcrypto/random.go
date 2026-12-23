// SPDX-License-Identifier: AGPL-3.0-or-later

package kcrypto

import "crypto/rand"

// Random returns n random bytes from the operating system. It doesn't fail: crypto/rand stops
// the program rather than return an error or fewer bytes.
func Random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b)
	return b
}
