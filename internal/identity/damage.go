package identity

import (
	bolt "go.etcd.io/bbolt"
)

// DamagedRecord is a refusal that knows which kind of record did not read. One
// flipped bit on a failing disk refuses a copy, or a start; without its kind
// the person who looks for the reason looks in the wrong place.
type DamagedRecord string

const (
	damagedState   DamagedRecord = "state"
	damagedPerson  DamagedRecord = "person"
	damagedName    DamagedRecord = "name"
	damagedServer  DamagedRecord = "server"
	damagedAccount DamagedRecord = "account"
	damagedRequest DamagedRecord = "request"
	damagedFiles   DamagedRecord = "files"
	damagedSetting DamagedRecord = "setting"
	// Not a record: a page of the file itself, and a disk that takes no write.
	damagedFile DamagedRecord = "file"
	damagedDisk DamagedRecord = "disk"
)

func (d DamagedRecord) Error() string {
	return "identity request refused: damaged record: " + string(d)
}

// Is makes it the refusal every other one is.
func (d DamagedRecord) Is(target error) bool { return target == errRefused }

// Sentence says it to whoever runs the server, in fixed words.
func (d DamagedRecord) Sentence() string {
	switch d {
	case damagedState:
		return "the database does not open with this key: the key is another installation's, or the database's first record is damaged"
	case damagedPerson:
		return "a person's record in the database is damaged"
	case damagedName:
		return "the record of a username in the database is damaged"
	case damagedServer:
		return "a server's record in the database is damaged"
	case damagedAccount:
		return "the record of an account on a server is damaged in the database"
	case damagedRequest:
		return "the record of a request for access is damaged in the database"
	case damagedFiles:
		return "the record of a file operation is damaged in the database"
	case damagedSetting:
		return "the record of a setting is damaged in the database"
	case damagedFile:
		return "the database file is damaged"
	case damagedDisk:
		return "this server's disk does not take a write to the database; check it, and the room left on it, before anything else"
	}
	return "the database could not be read whole"
}

// damage is the kind of record that does not read, or errRefused when all do
// and the reason is another. It reads the whole store: it is asked only once
// something was refused.
func (s *Store) damage() error {
	why := error(errRefused)
	if e := s.view(func(tx *bolt.Tx) error {
		if _, e := s.verifyAll(tx); e != nil {
			why = e
		}
		return nil
	}); e != nil {
		return e
	}
	return why
}

// damagedLooks is every record of a chosen look that does not read, or that is
// not under its own account's name. How somebody's pages look is not worth a
// backup: a copy leaves these out, a restore drops them, and the next choice
// writes a new one.
func (s *Store) damagedLooks(tx *bolt.Tx) [][]byte {
	b := tx.Bucket(preferenceBucket)
	if b == nil {
		return nil
	}
	var bad [][]byte
	_ = b.ForEach(func(k, _ []byte) error {
		if owner := lookOwner(k); owner != "" {
			if _, _, e := s.preference(tx, owner); e == nil {
				return nil
			}
		}
		bad = append(bad, append([]byte(nil), k...))
		return nil
	})
	return bad
}
