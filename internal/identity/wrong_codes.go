package identity

import (
	"encoding/hex"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Whoever knows a person's password, but has not their phone, can only guess
// at its six digits. After the fifth wrong code in a row each next one waits
// twice as long as the one before, up to a day, and only a day without a wrong
// code takes one off the count (ADR 0033). The count is kept in the account's
// record, so a restart gives nobody new tries.
//
// A browser the person signed in with completely (ADR 0028) has a count of its
// own, so the wait somebody else earned is not theirs. A right recovery code
// waits for nothing: its 128 random bits cannot be guessed.
const (
	freeCodes   = 4  // wrong codes in a row that hold nobody up
	mostWrong   = 16 // where the count stays: the wait is longestWait from here
	firstWait   = time.Minute
	longestWait = 24 * time.Hour
	codeRest    = 24 * time.Hour // without a wrong code, takes one off the count
	// Known browsers with a count in one account's record. One more shares the
	// count of every other browser.
	maxCodeBrowsers = 8
	// Wrong phone or recovery codes beside one password reset code: then that
	// code opens nothing, and the administrator gives another.
	resetCodeTries = 5
)

// wrongCodes counts wrong codes in a row, and when the last one came. Records
// from before ADR 0033 held a minute's count under the same names.
type wrongCodes struct {
	Count int   `json:"FactorCount"`
	Last  int64 `json:"FactorWindow"` // unix seconds
}

// browserCodes is one known browser's count, under the key its attempts have
// (knownBrowser.key).
type browserCodes struct {
	Browser string
	wrongCodes
}

// codeWait is how long the next code waits after this many wrong ones.
func codeWait(count int) time.Duration {
	if count <= freeCodes {
		return 0
	}
	if count >= mostWrong {
		return longestWait
	}
	return firstWait << (count - freeCodes - 1)
}

// left is how many wrong codes still count at now.
func (w wrongCodes) left(now time.Time) int {
	return max(0, w.Count-int(max(0, now.Sub(time.Unix(w.Last, 0)))/codeRest))
}

// held is how much longer the next code waits at now, or 0.
func (w wrongCodes) held(now time.Time) time.Duration {
	return max(0, time.Unix(w.Last, 0).Add(codeWait(w.Count)).Sub(now))
}

func (w *wrongCodes) add(now time.Time) {
	w.Count, w.Last = min(w.left(now)+1, mostWrong), now.Unix()
}

func (w *wrongCodes) giveBack(count int) {
	if w.Count -= count; w.Count <= 0 {
		*w = wrongCodes{}
	}
}

func validWrongCodes(w wrongCodes) bool {
	return w.Count >= 0 && w.Count <= mostWrong && w.Last >= 0
}

const browserKeyStart = "browser:"

func validBrowserKey(key string) bool {
	number, ok := strings.CutPrefix(key, browserKeyStart)
	raw, e := hex.DecodeString(number)
	return ok && e == nil && len(raw) == 16 && hex.EncodeToString(raw) == number
}

func validBrowserCodes(all []browserCodes) bool {
	for i, b := range all {
		if !validBrowserKey(b.Browser) || !validWrongCodes(b.wrongCodes) || b.Count == 0 ||
			slices.ContainsFunc(all[:i], func(o browserCodes) bool { return o.Browser == b.Browser }) {
			return false
		}
	}
	return len(all) <= maxCodeBrowsers
}

// restBrowsers drops the known browsers whose count ran out.
func (a *durableAccount) restBrowsers(now time.Time) {
	a.Browsers = slices.DeleteFunc(a.Browsers, func(b browserCodes) bool { return b.left(now) == 0 })
	if len(a.Browsers) == 0 {
		a.Browsers = nil
	}
}

// codesFrom is the count a code from browser is under: that known browser's
// own, or the one every other browser shares.
func (a *durableAccount) codesFrom(browser string, now time.Time) *wrongCodes {
	if browser == "" {
		return &a.wrongCodes
	}
	a.restBrowsers(now)
	at := slices.IndexFunc(a.Browsers, func(b browserCodes) bool { return b.Browser == browser })
	if at < 0 {
		if len(a.Browsers) >= maxCodeBrowsers {
			return &a.wrongCodes
		}
		at = len(a.Browsers)
		a.Browsers = append(a.Browsers, browserCodes{Browser: browser})
	}
	return &a.Browsers[at].wrongCodes
}

// setPassword gives the account another password. What was guessed beside the
// old one no longer counts, since whoever guessed knew that one, and a code to
// reset it opens nothing more.
func (a *durableAccount) setPassword(p PasswordHash) {
	a.Hash = storedPassword(p)
	a.wrongCodes, a.Browsers = wrongCodes{}, nil
	a.clearReset()
}

func (a *durableAccount) clearReset() {
	a.PasswordReset, a.PasswordResetEnd, a.PasswordResetWrong = nil, 0, 0
}

// waitError refuses a code that came too soon, unread: the next one is read in
// left.
type waitError struct{ left time.Duration }

func (waitError) Error() string { return "identity code held" }

// codeTry is where a sign-in's code comes from.
type codeTry struct {
	browser string // the known browser's key (knownBrowser.key), or empty
	wrong   int    // the wrong codes this sign-in gave before
}

// signInCode checks the second step of a sign-in and spends its code. Too soon
// after wrong ones it returns a waitError, reads no phone code and keeps
// nothing. notes are the entries for a taken code and for a refused one, as
// for consumeFactor, and for a refused one after which the next has to wait.
func (s *Store) signInCode(id string, revision uint64, code string, from codeTry, now time.Time, notes ...activityEntry) error {
	var held time.Duration
	accepted := false
	e := s.update(func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Revision != revision || a.Seed == "" {
			return errRefused
		}
		wrong := a.codesFrom(from.browser, now)
		if accepted = s.spendRecovery(&a, code); !accepted {
			// A clock set back must not make a wait longer than it was: it
			// begins again at the time there is now.
			ahead := wrong.Last > now.Unix()
			if ahead {
				wrong.Last = now.Unix()
			}
			if held = wrong.held(now); held > 0 {
				if !ahead {
					return errRefused
				}
				return s.saveAccount(tx, a)
			}
			accepted = spendPhone(&a, code, now)
		}
		if accepted {
			// What this same sign-in got wrong was the person's own mistake.
			wrong.giveBack(from.wrong)
		} else {
			wrong.add(now)
			if codeWait(wrong.Count) > 0 && len(notes) > 2 {
				notes = notes[1:]
			}
		}
		a.restBrowsers(now)
		// A refused code commits its count; returning the refusal from inside
		// this transaction would roll that back.
		if e := s.saveAccount(tx, a); e != nil {
			return e
		}
		return s.appendActivity(tx, now, factorNotes(notes, accepted, code, a.ID)...)
	})
	switch {
	case held > 0:
		return waitError{held}
	case e != nil || !accepted:
		return errRefused
	}
	return nil
}
