// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package datadir

import "os"

// lock does nothing where there is no flock; the admin socket still tells of a running server.
func lock(*os.File) error { return nil }
