package identity

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"maps"
	"slices"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Each person's passkeys live in their sealed account record (ADR 0022),
// with the random handle their passkeys carry in place of an account ID.
// There is no separate index: a copy holds at most 256 accounts (verifyAll),
// and reading them finds a handle or a credential ID with nothing to keep in
// step.

var (
	errPasskeysFull = errors.New("ten passkeys already")
	errPasskeyTaken = errors.New("passkey already added")
	// Passkeys only (ADR 0022, part 3): too few passkeys to turn it on or to
	// remove one while it is on, and a change it already made.
	errPasskeysKept = errors.New("passkeys only keeps two passkeys")
	errPasskeysOnly = errors.New("passkeys only is already so")
)

// passkeysOnlyLeast is how many passkeys Passkeys only needs: one lost
// device then still leaves a way in.
const passkeysOnlyLeast = 2

// validPasskeys is readAccount's check of the passkey fields. Passkeys come
// after the phone and go with it, so a record holding passkeys without a
// phone, or on an invite, is refused like any other inconsistent record.
func validPasskeys(a durableAccount) bool {
	if len(a.Handle) != 0 && len(a.Handle) != passkeyHandleSize || len(a.Passkeys) > passkeyMax {
		return false
	}
	if a.PasskeysOnly && len(a.Passkeys) < passkeysOnlyLeast {
		return false
	}
	if len(a.Passkeys) == 0 {
		return true
	}
	if len(a.Handle) == 0 || a.Seed == "" || a.Invited {
		return false
	}
	seen := make(map[string]bool, len(a.Passkeys))
	for _, p := range a.Passkeys {
		if len(p.ID) == 0 || len(p.ID) > passkeyIDMax || seen[string(p.ID)] || len(p.Key) == 0 || len(p.Key) > passkeyKeyMax || !passkeyAlg(p.Alg) || !passkeyName(p.Name) || p.Added <= 0 || p.Used < 0 {
			return false
		}
		seen[string(p.ID)] = true
	}
	return true
}

// clearFactors removes every second factor an account has: its phone, its
// recovery codes and its passkeys, and turns Passkeys only off with them.
// Everything that resets a phone (Reset access, starting over, the console's
// lost-factor recovery and a restore) goes through it, so no passkey
// outlives the phone it came after, and a person who lost every passkey has
// this way back. The handle stays: a passkey added again then replaces the
// old one in a password manager, and an old one finds no passkey to match.
func clearFactors(a *durableAccount) {
	a.Seed, a.Recovery, a.LastCounter, a.Passkeys, a.PasskeysOnly = "", nil, -1, nil, false
}

// passkeyIndex is where credential ID id sits in a's passkeys, or -1.
func passkeyIndex(a durableAccount, id []byte) int {
	return slices.IndexFunc(a.Passkeys, func(p storedPasskey) bool { return bytes.Equal(p.ID, id) })
}

// passkeyTaken reports whether a credential ID is already anyone's,
// including this person's own, or another account holds this handle. Any
// unreadable account refuses the addition: it might hold either.
func (s *Store) passkeyTaken(tx *bolt.Tx, id, handle []byte, owner string) (bool, error) {
	taken := false
	e := tx.Bucket(accountBucket).ForEach(func(k, _ []byte) error {
		a, e := s.readAccount(tx, string(k))
		if e != nil {
			return e
		}
		if passkeyIndex(a, id) >= 0 || a.ID != owner && len(a.Handle) != 0 && bytes.Equal(a.Handle, handle) {
			taken = true
		}
		return nil
	})
	return taken, e
}

// addPasskey stores a checked passkey on account id. handle is the one the
// creation options carried: set with the person's first passkey, and the same
// for every later one. Adding a factor ends no session.
func (s *Store) addPasskey(id string, revision uint64, handle []byte, p storedPasskey, now time.Time, notes ...activityEntry) error {
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Revision != revision || a.Seed == "" || a.Invited || a.Disabled || len(handle) != passkeyHandleSize {
			return errRefused
		}
		if len(a.Handle) != 0 && subtle.ConstantTimeCompare(a.Handle, handle) != 1 {
			return errRefused
		}
		if len(a.Passkeys) >= passkeyMax {
			return errPasskeysFull
		}
		if !passkeyName(p.Name) {
			return errRefused
		}
		if taken, e := s.passkeyTaken(tx, p.ID, handle, a.ID); e != nil {
			return errRefused
		} else if taken {
			return errPasskeyTaken
		}
		p.Added, p.Used = now.Unix(), 0
		a.Handle = bytes.Clone(handle)
		a.Passkeys = append(a.Passkeys, p)
		return s.saveAccount(tx, a)
	})
}

// removePasskey removes one of the person's own passkeys. Removing one is
// how a lost device is shut out, so it ends every session of theirs, as a new
// password does; the caller issues the current one again. Each note is given
// the passkey's name as the record held it.
func (s *Store) removePasskey(id string, revision uint64, credential []byte, notes ...activityEntry) error {
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Revision != revision {
			return errRefused
		}
		i := passkeyIndex(a, credential)
		if i < 0 {
			return errMissing
		}
		if a.PasskeysOnly && len(a.Passkeys) <= passkeysOnlyLeast {
			return errPasskeysKept
		}
		namePasskey(notes, a.Passkeys[i].Name)
		a.Passkeys = slices.Delete(a.Passkeys, i, i+1)
		a.Revision++
		return s.saveAccount(tx, a)
	})
}

// setPasskeysOnly turns Passkeys only on or off for the person's own account.
// On needs two passkeys. It ends every session of theirs, since one may have
// begun with the password it now stops, and spends a password reset code
// waiting for them, which their phone would have confirmed; the caller
// issues the current session again. Off ends nothing: every session the
// person has began with a passkey.
func (s *Store) setPasskeysOnly(id string, revision uint64, on bool, notes ...activityEntry) error {
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Revision != revision || a.Disabled {
			return errRefused
		}
		if a.PasskeysOnly == on {
			return errPasskeysOnly
		}
		if on && len(a.Passkeys) < passkeysOnlyLeast {
			return errPasskeysKept
		}
		a.PasskeysOnly = on
		if on {
			a.PasswordReset, a.PasswordResetEnd = nil, 0
			a.Revision++
		}
		return s.saveAccount(tx, a)
	})
}

// usePasskey records a verified use of passkey p: its new counter, checked
// again here against a use that won meanwhile, and when. The passkey must
// still be stored with the key that verified it, on an account that is not
// blocked. used is written with the use, and back instead when the counter
// went back, each in the same transaction and named after the passkey.
func (s *Store) usePasskey(id string, p storedPasskey, count uint32, now time.Time, used, back activityEntry) error {
	var why error
	e := s.update(func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Disabled {
			return errRefused
		}
		i := passkeyIndex(a, p.ID)
		if i < 0 || !bytes.Equal(a.Passkeys[i].Key, p.Key) || a.Passkeys[i].Alg != p.Alg {
			return errRefused
		}
		note := used
		if !counterForward(a.Passkeys[i].Count, count) {
			why, note = errPasskeyCounter, back
		} else {
			a.Passkeys[i].Count, a.Passkeys[i].Used = count, now.Unix()
			if e := s.saveAccount(tx, a); e != nil {
				return e
			}
		}
		if note.Kind == "" {
			return nil // the store's own tests record nothing
		}
		notes := []activityEntry{note}
		namePasskey(notes, a.Passkeys[i].Name)
		return s.appendActivity(tx, now, notes...)
	})
	if e != nil {
		return errRefused
	}
	return why
}

// namePasskey puts a passkey's name in each note's detail, where its kind
// takes one.
func namePasskey(notes []activityEntry, name string) {
	for i := range notes {
		if contains(activityKinds[notes[i].Kind], "passkey") {
			notes[i].Detail = maps.Clone(notes[i].Detail)
			if notes[i].Detail == nil {
				notes[i].Detail = map[string]string{}
			}
			notes[i].Detail["passkey"] = name
		}
	}
}

// passkeyOwner finds the account whose handle a passkey carried. An
// unreadable account is passed over: nothing in it can match.
func (s *Store) passkeyOwner(handle []byte) (durableAccount, error) {
	var found durableAccount
	if len(handle) != passkeyHandleSize {
		return found, errRefused
	}
	e := s.view(func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		return tx.Bucket(accountBucket).ForEach(func(k, _ []byte) error {
			if a, e := s.readAccount(tx, string(k)); e == nil && len(a.Handle) == passkeyHandleSize && subtle.ConstantTimeCompare(a.Handle, handle) == 1 {
				found = a
			}
			return nil
		})
	})
	if e != nil || found.ID == "" {
		return durableAccount{}, errRefused
	}
	return found, nil
}
