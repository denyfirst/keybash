package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 4226 and 6238 fix HMAC-SHA1 for authenticator apps; HMAC does not rely on SHA-1's collision resistance.
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net/url"
	"time"

	"github.com/denyfirst/keybash/internal/qrcode"
	bolt "go.etcd.io/bbolt"
)

func validSeed(seed string) bool {
	b, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
	return e == nil && len(b) == 20 && base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(b) == seed
}
func newSeed() (string, error) {
	var raw [20]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return "", errRefused
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw[:]), nil
}

// seedURI is the standard authenticator key URI for a seed. SHA1, six digits
// and 30 seconds are the format's defaults and exactly what factorCounter
// checks, so they stay implicit and the code stays small enough to scan.
func seedURI(username, seed string) string {
	return "otpauth://totp/Keybash:" + url.PathEscape(username) + "?secret=" + seed + "&issuer=Keybash"
}

// seedQR draws seedURI as QR modules, one string per row from the top with
// "1" for a dark module; the browser adds the quiet zone. It carries exactly
// the seed the page already shows as text, under the same gate, and only
// values this server made or validated are ever encoded.
func seedQR(username, seed string) ([]string, error) {
	if !usernameInput(username) || !validSeed(seed) {
		return nil, errRefused
	}
	code, e := qrcode.Encode([]byte(seedURI(username, seed)))
	n := len(code)
	if e != nil || n < 21 || n > 57 || (n-17)%4 != 0 {
		return nil, errRefused
	}
	rows := make([]string, n)
	row := make([]byte, n)
	for y, modules := range code {
		if len(modules) != n {
			return nil, errRefused
		}
		for x, dark := range modules {
			row[x] = '0'
			if dark {
				row[x] = '1'
			}
		}
		rows[y] = string(row)
	}
	return rows, nil
}

type recoveryCodes []string

func (recoveryCodes) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[recovery codes redacted]")
}

// Recovery codes are random 128-bit tokens, never user-selected passwords.
// An independent instance-derived MAC key also separates their verifier from
// password hashing and prevents offline guesses without that key.
func (s *Store) recoveryDigest(owner, code string) [32]byte {
	h := hmac.New(sha256.New, s.recoveryKey[:])
	_, _ = h.Write([]byte("keybash/recovery/v1/" + owner + "/" + code))
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return digest
}
func (s *Store) newRecovery(owner string) (recoveryCodes, [][32]byte, error) {
	codes := make(recoveryCodes, 10)
	hashes := make([][32]byte, 10)
	for i := range codes {
		var raw [16]byte
		if _, e := rand.Read(raw[:]); e != nil {
			return nil, nil, errRefused
		}
		codes[i] = base64.RawURLEncoding.EncodeToString(raw[:])
		hashes[i] = s.recoveryDigest(owner, codes[i])
	}
	return codes, hashes, nil
}

// hotp is RFC 4226's HMAC-based one-time password with six digits: HMAC-SHA1
// of the big-endian counter, dynamic truncation to 31 bits, the low six
// decimal digits. It is what every authenticator app computes; the standard
// library is enough, so no OTP dependency is needed.
func hotp(key []byte, counter uint64) string {
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], counter)
	mac := hmac.New(sha1.New, key) // #nosec G401 -- RFC 4226 HMAC-SHA1, as authenticator apps compute it.
	_, _ = mac.Write(message[:])
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:at+4])&0x7fffffff)%1000000)
}

// factorCounter supplies the three bounded RFC 6238 time counters (30-second
// steps, one either side) to hotp, compares in constant time, and returns the
// greatest matching counter above the last consumed one, which the store
// persists so no code is accepted twice.
func factorCounter(seed, code string, now time.Time, last int64) (int64, bool) {
	if !validSeed(seed) || len(code) != 6 || now.Unix() < 30 {
		return 0, false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	key, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
	if e != nil || len(key) != 20 {
		return 0, false
	}
	defer clear(key)
	current := now.Unix() / 30
	matched := int64(-1)
	for _, counter := range []int64{current - 1, current, current + 1} {
		if counter < 0 {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hotp(key, uint64(counter))), []byte(code)) == 1 && counter > last {
			matched = max(matched, counter)
		}
	}
	return matched, matched >= 0
}

// consumeFactor checks a code that confirms a change in a complete sign-in, and
// spends it. It counts nothing: five wrong ones end that sign-in
// (stepUpFailures), and only one with every factor begins another. The code of
// a sign-in goes through signInCode. notes, when given, are the entry for a
// taken code and the entry for a refused one (factorNotes).
func (s *Store) consumeFactor(id string, revision uint64, code string, now time.Time, notes ...activityEntry) error {
	accepted := false
	e := s.update(func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Revision != revision || a.Seed == "" {
			return errRefused
		}
		// A refused code still commits its entry; returning the refusal from
		// inside this transaction would roll that back.
		if accepted = s.spendFactor(&a, code, now); accepted {
			if e := s.saveAccount(tx, a); e != nil {
				return e
			}
		}
		return s.appendActivity(tx, now, factorNotes(notes, accepted, code, a.ID)...)
	})
	if e != nil || !accepted {
		return errRefused
	}
	return nil
}

// spendFactor accepts the current phone code, strictly after the last one
// used, or spends one recovery code, and records either on a. With Passkeys
// only (ADR 0022) it accepts neither: signing in, confirming a change and a
// password reset code then all need a passkey.
func (s *Store) spendFactor(a *durableAccount, code string, now time.Time) bool {
	return spendPhone(a, code, now) || s.spendRecovery(a, code)
}

func spendPhone(a *durableAccount, code string, now time.Time) bool {
	counter, ok := factorCounter(a.Seed, code, now, a.LastCounter)
	if !ok || a.PasskeysOnly {
		return false
	}
	a.LastCounter = counter
	return true
}

// recoveryCodeLength is what tells a recovery code from a phone's.
const recoveryCodeLength = 22

func (s *Store) spendRecovery(a *durableAccount, code string) bool {
	if a.PasskeysOnly || len(code) != recoveryCodeLength {
		return false
	}
	digest := s.recoveryDigest(a.ID, code)
	for i, h := range a.Recovery {
		if subtle.ConstantTimeCompare(h[:], digest[:]) == 1 {
			a.Recovery = append(a.Recovery[:i], a.Recovery[i+1:]...)
			return true
		}
	}
	return false
}

// enroll takes a phone after its first code. Whoever sends the code was shown
// the seed it comes from, so a wrong one is no guess and nothing counts it.
func (s *Store) enroll(id string, revision uint64, seed, code string, now time.Time, replace bool, notes ...activityEntry) (recoveryCodes, error) {
	var codes recoveryCodes
	e := s.updateRecorded(notes, func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Revision != revision || (a.Seed != "") != replace || !validSeed(seed) {
			return errRefused
		}
		counter, ok := factorCounter(seed, code, now, -1)
		if !ok {
			return errRefused
		}
		var hashes [][32]byte
		codes, hashes, e = s.newRecovery(id)
		if e != nil {
			return e
		}
		a.Seed, a.LastCounter, a.Recovery = seed, counter, hashes
		a.Enrollment, a.EnrollmentEnd = nil, 0 // the one-time setup code is spent
		a.Revision++
		return s.saveAccount(tx, a)
	})
	if e != nil {
		return nil, errRefused
	}
	return codes, nil
}
func (s *Store) replacePassword(id string, revision uint64, next PasswordHash, notes ...activityEntry) error {
	return s.updateRecorded(notes, func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Revision != revision || !next.valid() {
			return errRefused
		}
		a.setPassword(next)
		a.Revision++
		return s.saveAccount(tx, a)
	})
}
func (s *Store) regenerateRecovery(id string, revision uint64, notes ...activityEntry) (recoveryCodes, error) {
	var codes recoveryCodes
	e := s.updateRecorded(notes, func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Revision != revision || a.Seed == "" {
			return errRefused
		}
		codes, a.Recovery, e = s.newRecovery(id)
		if e != nil {
			return e
		}
		a.Revision++
		return s.saveAccount(tx, a)
	})
	if e != nil {
		return nil, errRefused
	}
	return codes, nil
}

// factorNotes picks the entry for a code that was taken (notes[0]) or refused
// (notes[1]), for account id, and says whether the phone or a recovery code
// was used: a recovery code is the only one of 22 characters.
func factorNotes(notes []activityEntry, accepted bool, code, id string) []activityEntry {
	at := 1
	if accepted {
		at = 0
	}
	if at >= len(notes) {
		return nil
	}
	n := notes[at]
	n.Actor = id
	if accepted && contains(activityKinds[n.Kind], "factor") {
		factor := "phone"
		if len(code) == recoveryCodeLength {
			factor = "recovery"
		}
		n.Detail = map[string]string{"factor": factor}
	}
	return []activityEntry{n}
}
