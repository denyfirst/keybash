package identity

import (
	bolt "go.etcd.io/bbolt"
)

// What earlier versions stored for personal keys and passwords, personal
// connections, server access lists and the one shared credential per server
// (ADR 0010), and for Two administrators: the setting and the changes that
// waited (ADR 0019, removed on 9 December 2026). This version erases it on
// opening a database, and never writes it. The credentials namespace itself
// stays, empty: an earlier binary put back without a restore requires it,
// and then finds no personal records.
var (
	connectionBucket = []byte("connections-v1")
	sharedBucket     = []byte("shared-credentials-v1")
	changeBucket     = []byte("admin-changes-v1")
	twoAdminsKey     = []byte("two-admins")
)

// retiredChanges is how many changes an earlier version let wait at once: a
// backup it made may carry them, and a restore reads past them.
const retiredChanges = 32

// retiredLeft reports whether tx still holds anything eraseRetired erases, or
// accounts an earlier version kept that convertAccounts has not converted.
func (s *Store) retiredLeft(tx *bolt.Tx) (bool, error) {
	if b := tx.Bucket(credentialBucket); b != nil {
		if k, _ := b.Cursor().First(); k != nil {
			return true, nil
		}
	}
	if tx.Bucket(connectionBucket) != nil || tx.Bucket(sharedBucket) != nil || tx.Bucket(serverAccountV1Bucket) != nil || tx.Bucket(changeBucket) != nil {
		return true, nil
	}
	if b := tx.Bucket(installationBucket); b != nil && b.Get(twoAdminsKey) != nil {
		return true, nil
	}
	list, e := s.servers(tx)
	if e != nil {
		return false, errRefused
	}
	for _, w := range list {
		if len(w.Access) != 0 {
			return true, nil
		}
	}
	return false, nil
}

// eraseRetired erases, in tx, every personal key, password and connection,
// every shared credential and every access list. The records are not read:
// nothing in them is kept. A server whose record no longer reads refuses the
// whole erase, as it would refuse the service.
func (s *Store) eraseRetired(tx *bolt.Tx) error {
	if b := tx.Bucket(credentialBucket); b != nil {
		var keys [][]byte
		if b.ForEach(func(k, _ []byte) error { keys = append(keys, append([]byte(nil), k...)); return nil }) != nil {
			return errRefused
		}
		for _, k := range keys {
			if b.Delete(k) != nil {
				return errRefused
			}
		}
	}
	for _, name := range [][]byte{connectionBucket, sharedBucket, changeBucket} {
		if tx.Bucket(name) != nil && tx.DeleteBucket(name) != nil {
			return errRefused
		}
	}
	if b := tx.Bucket(installationBucket); b != nil && b.Get(twoAdminsKey) != nil && b.Delete(twoAdminsKey) != nil {
		return errRefused
	}
	list, e := s.servers(tx)
	if e != nil {
		return errRefused
	}
	for _, w := range list {
		if len(w.Access) == 0 {
			continue
		}
		w.Access = nil
		if s.saveServer(tx, w) != nil {
			return errRefused
		}
	}
	return nil
}

// eraseRetiredOnOpen runs eraseRetired, and converts an earlier version's
// accounts (convertAccounts), once, when there is something left; a database
// with nothing left is not written.
func (s *Store) eraseRetiredOnOpen() error {
	left := false
	if e := s.view(func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		var e error
		left, e = s.retiredLeft(tx)
		return e
	}); e != nil {
		return errRefused
	}
	if !left {
		return nil
	}
	return s.update(func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		if e := s.eraseRetired(tx); e != nil {
			return e
		}
		return s.convertAccounts(tx)
	})
}
