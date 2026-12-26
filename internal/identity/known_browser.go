package identity

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"time"

	bolt "go.etcd.io/bbolt"
)

// A browser that signed a person in completely, with the second factor or a
// passkey, is known for that person for 30 days (ADR 0028). Its attempts to
// sign in as them count on their own, so nobody who shares their address, and
// nobody who tries their name, can keep them out of a browser they use.
//
// The mark it carries opens nothing: the password and the factor, or the
// passkey, are asked as always. It names the account and is signed with a key
// of the store's own, so nothing is kept about it here. It also holds a
// keyed digest of the password and the phone it was made under: a new
// password or a new phone makes every earlier mark an unknown browser's.
//
// The mark is a cookie, which other programs on the same host receive too
// (ADR 0032), so its signature also covers the browser's page key: the mark
// without that key is an unknown browser's.
const browserCookie = "__Host-keybash-browser"
const browserLife = 30 * 24 * time.Hour

// A mark is the account's ID, when it ends, a random number of its own, the
// digest of the factors, and the signature over all of it.
const (
	markOwner   = 16
	markEnd     = markOwner + 8
	markNumber  = markEnd + 16
	markFactors = markNumber + sha256.Size
	markSize    = markFactors + sha256.Size
)

// knownBrowser is whom a browser is known for, and what its attempts count
// under; empty for any other browser.
type knownBrowser struct{ owner, name, key string }

func (s *Store) browserMAC(purpose string, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, s.browserKey[:])
	_, _ = h.Write([]byte(purpose + "\x00"))
	for _, part := range parts {
		_, _ = h.Write(part)
	}
	return h.Sum(nil)
}

// factorMark is the keyed digest of what an account signs in with. Every part
// but the last has one length.
func (s *Store) factorMark(owner []byte, a durableAccount) []byte {
	return s.browserMAC("factors", owner, a.Hash.Salt[:], a.Hash.Sum[:], []byte(a.Seed))
}

// newBrowserMark makes the mark of a browser, with this page key, that just
// signed account id in.
func (s *Store) newBrowserMark(id string, page pageKey, now time.Time) (string, error) {
	mark := make([]byte, 0, markSize)
	e := s.view(func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Disabled || a.Invited || a.Seed == "" || page == (pageKey{}) {
			return errRefused
		}
		owner, e := hex.DecodeString(a.ID)
		if e != nil || len(owner) != markOwner {
			return errRefused
		}
		var number [16]byte
		if _, e := rand.Read(number[:]); e != nil {
			return errRefused
		}
		mark = append(mark, owner...)
		mark = binary.BigEndian.AppendUint64(mark, uint64(now.Add(browserLife).Unix())) // #nosec G115 -- a time after 1970; read back only within browserLife of now.
		mark = append(mark, number[:]...)
		mark = append(mark, s.factorMark(owner, a)...)
		mark = append(mark, s.browserMAC("mark", mark, page[:])...)
		return nil
	})
	if e != nil {
		return "", errRefused
	}
	return base64.RawURLEncoding.EncodeToString(mark), nil
}

// knownBrowser reads a mark. The signature is checked before anything is
// looked up, so a made-up mark costs the same and answers the same whatever
// it names.
func (s *Store) knownBrowser(raw string, page pageKey, now time.Time) knownBrowser {
	if len(raw) != base64.RawURLEncoding.EncodedLen(markSize) {
		return knownBrowser{}
	}
	mark, e := base64.RawURLEncoding.Strict().DecodeString(raw)
	if e != nil || len(mark) != markSize {
		return knownBrowser{}
	}
	var known knownBrowser
	e = s.view(func(tx *bolt.Tx) error {
		if !hmac.Equal(mark[markFactors:], s.browserMAC("mark", mark[:markFactors], page[:])) {
			return errRefused
		}
		end := binary.BigEndian.Uint64(mark[markOwner:markEnd])
		if at := now.Unix(); at < 0 || end <= uint64(at) || end > uint64(now.Add(browserLife).Unix()) { // #nosec G115 -- at is not negative here, and neither is a later time.
			return errRefused
		}
		a, e := s.readAccount(tx, hex.EncodeToString(mark[:markOwner]))
		if e != nil || a.Disabled || a.Invited || !hmac.Equal(mark[markNumber:markFactors], s.factorMark(mark[:markOwner], a)) {
			return errRefused
		}
		known = knownBrowser{a.ID, a.Username, "browser:" + hex.EncodeToString(mark[markEnd:markNumber])}
		return nil
	})
	if e != nil {
		return knownBrowser{}
	}
	return known
}

// knownBrowserLocked reads the mark a request carried, if any, with the page
// key it showed.
func (l *Lab) knownBrowserLocked(raw string, page pageKey) knownBrowser {
	if l.store == nil || raw == "" {
		return knownBrowser{}
	}
	return l.store.knownBrowser(raw, page, l.now())
}

// rememberBrowserLocked gives the browser of a session a new mark once it
// signed account id in completely, in place of any it had. A browser that gets
// none only stays unknown.
func (l *Lab) rememberBrowserLocked(w http.ResponseWriter, id string, page pageKey) {
	if l.store == nil {
		return
	}
	mark, e := l.store.newBrowserMark(id, page, l.now())
	if e != nil {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: mark, Path: "/", MaxAge: int(browserLife.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}
