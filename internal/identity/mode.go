package identity

import (
	"encoding/json"
	"errors"
	"net/http"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Just me or a team (ADR 0021). The mode is a view the pages take: the
// gateway checks, limits and records the same in both, and no request is
// refused or allowed because of it, except the move back to just me, which
// waits until nobody else has an account here.

// modeKey is the mode's record in the installation namespace.
var modeKey = []byte("mode")

const (
	modeAsk      = "ask"      // set up by this version, and not chosen yet
	modePersonal = "personal" // just me: the team pages stay out of the menu
	modeTeam     = "team"     // what Keybash shows without a mode
)

// errOthersRemain refuses the move back to just me while anyone else has an
// account here, an invite that waits or a blocked person included.
var errOthersRemain = errors.New("other people have accounts here")

// errNotAdmin refuses someone who is no longer an active administrator when
// the change commits.
var errNotAdmin = errors.New("not an active administrator")

type modeRecord struct {
	Mode string `json:"mode"`
}

func validMode(mode string) bool {
	return mode == modeAsk || mode == modePersonal || mode == modeTeam
}

// mode reads the record. No record is a team: an installation from before
// ADR 0021 shows what it showed.
func (s *Store) mode(tx *bolt.Tx) (string, uint64, error) {
	b := tx.Bucket(installationBucket)
	if b == nil {
		return modeTeam, 0, nil
	}
	data := b.Get(modeKey)
	if data == nil {
		return modeTeam, 0, nil
	}
	plain, revision, e := s.unseal("installation", s.instance, s.instance, data)
	if e != nil {
		return "", 0, e
	}
	defer clear(plain)
	var m modeRecord
	if decodeRecord(plain, &m, 64) != nil || !validMode(m.Mode) {
		return "", 0, errRefused
	}
	return m.Mode, revision, nil
}

// currentMode is the mode the pages take now. A record that cannot be read
// is a team: showing more pages is the safe side, and nothing is hidden on
// a guess.
func (s *Store) currentMode() string {
	mode := modeTeam
	if s.view(func(tx *bolt.Tx) error { var e error; mode, _, e = s.mode(tx); return e }) != nil {
		return modeTeam
	}
	return mode
}

// putMode seals the mode at the revision after the one read.
func (s *Store) putMode(tx *bolt.Tx, mode string, revision uint64) error {
	b, e := tx.CreateBucketIfNotExists(installationBucket)
	if e != nil {
		return errRefused
	}
	plain, e := json.Marshal(modeRecord{Mode: mode})
	if e != nil {
		return errRefused
	}
	defer clear(plain)
	sealed, e := s.seal(tx, "installation", s.instance, s.instance, revision+1, plain)
	if e != nil {
		return errRefused
	}
	return b.Put(modeKey, sealed)
}

// othersThan counts the accounts other than the administrator's own: active,
// blocked, invited or of any role.
func othersThan(tx *bolt.Tx, admin string) int {
	b := tx.Bucket(accountBucket)
	if b == nil {
		return 0
	}
	others := b.Stats().KeyN
	if b.Get([]byte(admin)) != nil {
		others--
	}
	return others
}

// peopleBesides is how many others have an account here, for the
// Installation page's card.
func (s *Store) peopleBesides(admin string) int {
	others := 0
	_ = s.view(func(tx *bolt.Tx) error { others = othersThan(tx, admin); return nil })
	return others
}

// setMode makes the first choice (from ask, when choosing is true) or a move
// between the two (when it is false), and records it in the same
// transaction. Just me is refused while anyone else has an account here; the
// check is made again as the change commits, so a person invited meanwhile
// refuses it.
func (s *Store) setMode(actor, to string, choosing bool, note activityEntry) error {
	if to != modePersonal && to != modeTeam {
		return errRefused
	}
	note.Detail = map[string]string{"to": to}
	return s.updateWhyRecorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errNotAdmin
		}
		now, revision, e := s.mode(tx)
		if e != nil {
			// A record that cannot be read is not overwritten on a guess.
			return errRefused
		}
		if choosing != (now == modeAsk) || now == to {
			return errUnchanged
		}
		if to == modePersonal && othersThan(tx, by.ID) > 0 {
			return errOthersRemain
		}
		return s.putMode(tx, to, revision)
	})
}

// teamForNewPerson shows the team pages when a second person gets an
// account: in Personal mode, or before the question is answered, nobody's
// access may be out of the administrator's sight. It is called in the
// transaction that makes the account, and records the move: by actor, from
// source, or with both empty for the server's console.
func (s *Store) teamForNewPerson(tx *bolt.Tx, now time.Time, actor, source string) error {
	mode, revision, e := s.mode(tx)
	if e != nil || mode == modeTeam {
		// A record that cannot be read shows as a team already.
		return nil
	}
	if e = s.putMode(tx, modeTeam, revision); e != nil {
		return e
	}
	return s.appendActivity(tx, now, activityEntry{Time: now.Unix(), Kind: "mode-changed", Actor: actor, Source: source, Detail: map[string]string{"to": modeTeam}})
}

// modeHTTP serves the one question and the moves, to administrators only:
//
//	POST /api/mode/choose  {"mode": "personal"|"team"}  the first answer, once
//	POST /api/mode/change  {"mode": "personal"|"team"}  a move, with a fresh factor
//
// 409 refuses a choice already made, a move to the mode in use, and just me
// while anyone else has an account here; nothing is recorded then. It is
// called with l.mu held and releases it.
func (l *Lab) modeHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	if l.roleLocked(s) != roleAdmin || l.store == nil {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	choosing := r.URL.Path == "/api/mode/choose"
	if r.Method != "POST" || !choosing && r.URL.Path != "/api/mode/change" {
		l.mu.Unlock()
		refuse(w, 404)
		return
	}
	// The first answer comes straight after setting up the phone and changes
	// only what the pages show. A move asks for a factor proved within
	// freshProof, like other changes to the installation.
	if !choosing && !l.freshChangeLocked(w, id, s) {
		return
	}
	kind := "mode-changed"
	if choosing {
		kind = "mode-chosen"
	}
	note, owner, store := l.noteLocked(s, kind), s.owner, l.store
	l.mu.Unlock()
	fields, ok := readFields(w, r, 256, "mode")
	if !ok || fields["mode"] != modePersonal && fields["mode"] != modeTeam {
		refuse(w, 400)
		return
	}
	switch e := store.setMode(owner, fields["mode"], choosing, note); e {
	case nil:
		w.WriteHeader(204)
	case errNotAdmin:
		refuse(w, 403)
	case errUnchanged, errOthersRemain:
		refuse(w, 409)
	default:
		refuse(w, 503)
	}
}
