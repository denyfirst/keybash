package identity

import (
	"crypto/subtle"
	"net/http"
	"strings"
)

// A browser sends a host's cookies to every port of it, so another program
// people open at Keybash's name or address receives the session cookie too.
// The cookie alone therefore opens nothing (ADR 0032): Keybash's pages keep a
// key of their own in the storage of Keybash's exact address, port included,
// where no other program's page can read it, and send it with every request.
const pageKeyHeader = "X-Keybash-Page-Key"

// csrfHeader carries the CSRF token of the page's session: every change needs
// it, and a page's questions name their session by it.
const csrfHeader = "X-Keybash-CSRF"

// pageKey is the digest of a page's key, all the server keeps of it. The zero
// value is no key.
type pageKey [32]byte

// requestPageKey reads the page key a request shows: exactly one, 32 bytes in
// the one way to write them.
func requestPageKey(r *http.Request) (pageKey, bool) {
	values := r.Header.Values(pageKeyHeader)
	if len(values) != 1 {
		return pageKey{}, false
	}
	id, ok := tokenID(values[0])
	return pageKey(id), ok
}

// is reports whether a session's page key is this one. No key is nobody's.
func (k pageKey) is(other pageKey) bool {
	return k != pageKey{} && subtle.ConstantTimeCompare(k[:], other[:]) == 1
}

// needsPageKey: everything but a page and its files, which a browser asks for
// without any header, and which hold nothing of a person's. The three web
// sockets are the one exception. A browser cannot add a header to those, so
// their first message brings the CSRF token and the one-use lease, and the
// server gives either only to a request with both secrets.
func needsPageKey(r *http.Request) bool {
	return r.Method != http.MethodGet || strings.HasPrefix(r.URL.Path, "/api/")
}

// askedInAnother: a page asks this in another session than the one its browser
// is in now. Somebody else signed in in another tab, and the first person's
// page would show the answer under the first one's name. Only the question who
// is signed in is answered to any page: it is how a page finds that out.
func askedInAnother(r *http.Request, csrf string) bool {
	asked := r.Header.Get(csrfHeader)
	return r.Method == http.MethodGet && r.URL.Path != "/api/session" && asked != "" && subtle.ConstantTimeCompare([]byte(asked), []byte(csrf)) != 1
}

// signInPath: the requests that start a session, which then belongs to the
// page key they came with.
func signInPath(r *http.Request) bool {
	if r.Method != http.MethodPost {
		return false
	}
	switch r.URL.Path {
	case "/api/session", "/api/bootstrap", "/api/invite", "/api/password-reset", "/api/passkey/sign-in", "/api/passkey/sign-in/options":
		return true
	}
	return false
}

// previousLocked is the session a browser that signs in is still in, which the
// new one replaces. A cookie without its page key names none: whoever holds
// only that ends nobody's session.
func (l *Lab) previousLocked(raw string, page pageKey) ([32]byte, *session) {
	id, ok := tokenID(raw)
	if s := l.sessions[id]; ok && s != nil && s.page.is(page) {
		return id, s
	}
	return [32]byte{}, nil
}
