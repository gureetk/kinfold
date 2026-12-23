// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"testing"

	"github.com/gureetk/kinfold/server/internal/store"
	"github.com/gureetk/kinfold/server/internal/store/storetest"
)

// The share's count of objects, and the repair path's ceiling for the circle, which the
// API tests reach only through megabytes.
func TestShareCounts(t *testing.T) {
	st := storetest.New(t)
	circle, acc, other, gone := bytes.Repeat([]byte{1}, 16), []byte("acc"), []byte("other"), []byte("gone")
	oid := func(i int) []byte { return []byte{byte(i >> 8), byte(i), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0} }
	if err := st.Update(func(tx store.Tx) error {
		for i := range ShareObjects {
			if _, err := tx.PutObject(store.Object{Circle: circle, ID: oid(i), Rev: 1, Raw: []byte{1}, Author: []byte("author"), Owner: acc}, 0); err != nil {
				return err
			}
		}
		_, err := tx.PutObject(store.Object{Circle: circle, ID: oid(ShareObjects), Rev: 1, Raw: []byte{1, 2}, Author: []byte("author"), Owner: gone}, 0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	held := store.Object{Circle: circle, ID: oid(0), Rev: 1, Raw: []byte{1}, Author: []byte("author"), Owner: acc}
	departed := store.Object{Circle: circle, ID: oid(ShareObjects), Rev: 1, Raw: []byte{1, 2}, Author: []byte("author"), Owner: gone}
	cleared := store.Object{Circle: circle, ID: oid(0), Rev: 1, Owner: acc}
	for _, tc := range []struct {
		name       string
		members    int
		owner      []byte
		held       store.Object
		exists     bool
		stays      bool
		size       int
		repair, ok bool
	}{
		{"a new object past the count", 2, acc, store.Object{}, false, false, 1, false, false},
		{"a revision in place", 2, acc, held, true, true, 1, false, true},
		{"another account's new object", 2, other, store.Object{}, false, false, 1, false, true},
		{"a cleared object written again counts as new", 2, acc, cleared, true, true, 1, false, false},
		{"passing on, no larger", 2, acc, departed, true, false, 2, false, true},
		{"passing on, larger", 2, acc, departed, true, false, 3, false, false},
		{"repair: a new object past the circle's ceiling", 1, other, store.Object{}, false, false, 1, true, false},
		{"repair: in place", 1, acc, held, true, true, 1, true, true},
		{"repair: under the ceiling of two members", 2, other, store.Object{}, false, false, 1, true, true},
	} {
		err := st.View(func(tx store.Tx) error {
			return checkShare(tx, tc.members, circle, tc.owner, tc.held, tc.exists, tc.stays, tc.size, tc.repair)
		})
		if (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
		if ae, isAPI := err.(*apiError); err != nil && (!isAPI || ae.code != "too_many_objects") {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}
