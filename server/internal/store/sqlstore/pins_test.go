// SPDX-License-Identifier: AGPL-3.0-or-later

package sqlstore_test

import (
	"path/filepath"
	"testing"

	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/memstore"
)

// With both limits set, as the server sets them, an account over its share is
// trimmed in a circle that is under the circle's own limit; and what the share trim frees
// counts before the circle trim, so nobody else loses an envelope. The suite's store tests
// set one limit at a time. Fails when only circles over CircleBytes are looked at, and when
// the circle trim ignores what the share trim freed, in either store.
func TestShareAndCircleLimitsTogether(t *testing.T) {
	for name, s := range map[string]store.Store{"sqlstore": open(t, filepath.Join(t.TempDir(), "kinfold.db")), "memstore": memstore.New()} {
		circle, loud, quiet, reader := []byte("circle"), []byte("loud-account"), []byte("quiet-account"), []byte("reader")
		put := func(tx store.Tx, account []byte, n int) {
			if _, err := tx.PutEnvelope(store.Envelope{Circle: circle, Sender: account, Account: account, Recipients: [][]byte{reader},
				ExpiresAt: 1000, Raw: make([]byte, n)}); err != nil {
				t.Fatal(err)
			}
		}
		sweep := func(share, limit uint64) (n store.Swept, quietLeft, loudLeft int) {
			mustDo(t, s.Update(func(tx store.Tx) (err error) {
				n, err = tx.Sweep(50, store.Retention{AccountShare: share, CircleBytes: limit})
				return err
			}))
			mustDo(t, s.View(func(tx store.Tx) error {
				es, _, err := tx.Inbox(reader, [][]byte{circle}, 0, 100, 1<<20, 50)
				for _, e := range es {
					if string(e.Sender) == string(quiet) {
						quietLeft++
					} else {
						loudLeft++
					}
				}
				return err
			}))
			return
		}
		// 100 from the quiet account, the oldest; then 400 from the loud one. The circle holds
		// 500, under its limit of 1,000; the loud account is over its share of 250.
		mustDo(t, s.Update(func(tx store.Tx) error {
			put(tx, quiet, 100)
			for i := 0; i < 4; i++ {
				put(tx, loud, 100)
			}
			return nil
		}))
		if n, q, l := sweep(250, 1000); n.Dropped != 2 || q != 1 || l != 2 {
			t.Errorf("%s: a circle under its limit: dropped %d (want 2), the quiet account keeps %d (want 1), the loud one %d (want 2)", name, n.Dropped, q, l)
		}
		// Four more from the loud account: 700 in the circle, whose limit is now 400. The share
		// trim frees 400, which leaves 300: the circle trim has nothing to do.
		mustDo(t, s.Update(func(tx store.Tx) error {
			for i := 0; i < 4; i++ {
				put(tx, loud, 100)
			}
			return nil
		}))
		if n, q, l := sweep(200, 400); n.Dropped != 4 || q != 1 || l != 2 {
			t.Errorf("%s: a circle over its limit only by one account's excess: dropped %d (want 4), the quiet account keeps %d (want 1), the loud one %d (want 2)", name, n.Dropped, q, l)
		}
	}
}
