package identity

import (
	"encoding/json"
	"testing"

	bolt "go.etcd.io/bbolt"
)

// plantAccount writes a whatever it holds, so a test can see the store
// refuse to read it. saveAccount writes only what validAccount takes, the
// same check readAccount makes, so a record it refuses is planted around it.
func plantAccount(t *testing.T, s *Store, a durableAccount) {
	t.Helper()
	if s.update(func(tx *bolt.Tx) error { return s.saveAccount(tx, a) }) == nil {
		return
	}
	if validAccount(a) {
		t.Fatal("a record that agrees with itself was not written")
	}
	e := s.update(func(tx *bolt.Tx) error {
		plain, e := json.Marshal(a)
		if e != nil {
			return e
		}
		sealed, e := s.seal(tx, "account", a.ID, a.ID, a.Revision, plain)
		if e != nil {
			return e
		}
		return tx.Bucket(accountBucket).Put([]byte(a.ID), sealed)
	})
	if e != nil {
		t.Fatal("fixture record not planted")
	}
}
