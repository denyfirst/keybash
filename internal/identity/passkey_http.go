package identity

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"time"
)

// The gateway's passkey requests (ADR 0022). A copy reached by its address
// refuses every one of them: passkeys belong to a name.
//
//	POST /api/passkey/sign-in/options  a challenge for this browser, in a short cookie
//	POST /api/passkey/sign-in          a passkey signs its person in
//	GET  /api/passkeys                 the person's own passkeys
//	POST /api/passkeys/options         what the browser needs to make one (a proof for it alone)
//	POST /api/passkeys                 add one (fresh proof)
//	POST /api/passkeys/remove          remove one (fresh proof)
//	POST /api/reauth/passkey/options   a challenge to confirm with
//	POST /api/reauth/passkey           confirm: the ten minutes start again
//	POST /api/reauth/passkey/once      the same, for one change that needs a proof for it alone
//
// Binary values travel as base64url without padding, as browsers give them.

const (
	passkeyCookie      = "__Host-keybash-passkey"
	passkeySignInLife  = 2 * time.Minute // a sign-in challenge
	passkeySessionLife = 5 * time.Minute // adding one, or confirming, in a session
	maxPasskeySignIns  = 256             // waiting sign-in challenges of known browsers, and as many of all others
	maxSourceSignIns   = 8               // waiting sign-in challenges from one address
	passkeyAttempts    = 20              // additions and removals per person and minute
	passkeyBodyLimit   = 20 * 1024
	// Bytes of a signature as input; each algorithm then takes only its own
	// length, and a 4096-bit RSA signature has 512.
	passkeySignatureMax = 1024
)

// passkeyAlgorithms are the algorithms a new passkey may use, in the order
// the browser is asked to prefer them.
var passkeyAlgorithms = []int{passkeyEdDSA, passkeyES256, passkeyRS256}

// passkeyWaiting is a challenge given out and not yet used.
type passkeyWaiting struct {
	challenge []byte
	handle    []byte  // adding: the handle the new passkey carries
	source    string  // signing in: the address it was given to
	browser   string  // and the known browser, if it is one (knownBrowser.key)
	page      pageKey // and the page's key: its cookie alone uses nothing up (ADR 0032)
	end       time.Time
}

// take gives the challenge once: it is gone after, in time or not. Past its
// time there is none, and the checks refuse a missing challenge.
func (w *passkeyWaiting) take(now time.Time) (challenge, handle []byte) {
	challenge, handle, end := w.challenge, w.handle, w.end
	*w = passkeyWaiting{}
	if len(challenge) != passkeyChallengeLen || !now.Before(end) {
		return nil, nil
	}
	return challenge, handle
}

func newChallenge() ([]byte, error) {
	b := make([]byte, passkeyChallengeLen)
	if _, e := rand.Read(b); e != nil {
		return nil, errRefused
	}
	return b, nil
}

// passkeyBytes reads one base64url value of 1 to most bytes.
func passkeyBytes(value string, most int) ([]byte, bool) {
	b, e := base64.RawURLEncoding.Strict().DecodeString(value)
	return b, e == nil && len(b) >= 1 && len(b) <= most
}

func passkeyText(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// passkeyAssertionInput reads a signature as the browser returned it.
func passkeyAssertionInput(fields map[string]string) (passkeyAssertion, bool) {
	var a passkeyAssertion
	var ok [5]bool
	a.ID, ok[0] = passkeyBytes(fields["id"], passkeyIDMax)
	a.ClientData, ok[1] = passkeyBytes(fields["client"], passkeyClientMax)
	a.AuthData, ok[2] = passkeyBytes(fields["auth"], passkeyAuthMax)
	a.Signature, ok[3] = passkeyBytes(fields["signature"], passkeySignatureMax)
	a.UserHandle, ok[4] = passkeyBytes(fields["handle"], passkeyHandleSize)
	return a, ok == [5]bool{true, true, true, true, true}
}

// passkeyCreationInput reads a new passkey as the browser returned it.
func passkeyCreationInput(fields map[string]string) (passkeyCreation, bool) {
	var c passkeyCreation
	var ok [4]bool
	c.ID, ok[0] = passkeyBytes(fields["id"], passkeyIDMax)
	c.ClientData, ok[1] = passkeyBytes(fields["client"], passkeyClientMax)
	c.AuthData, ok[2] = passkeyBytes(fields["auth"], passkeyAuthMax)
	c.PublicKey, ok[3] = passkeyBytes(fields["key"], passkeyKeyMax)
	alg, e := strconv.Atoi(fields["algorithm"])
	c.Algorithm = alg
	return c, ok == [4]bool{true, true, true, true} && e == nil && passkeyAlg(alg) && strconv.Itoa(alg) == fields["algorithm"]
}

func passkeyIDs(a durableAccount) []string {
	ids := make([]string, len(a.Passkeys))
	for i, p := range a.Passkeys {
		ids[i] = passkeyText(p.ID)
	}
	return ids
}

// passkeySummary is one passkey as its person's list shows it.
type passkeySummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Synced bool   `json:"synced"`
	Added  int64  `json:"added"`
	Used   int64  `json:"used,omitempty"`
}

func passkeyCookieOf(value string, age int) *http.Cookie {
	return &http.Cookie{Name: passkeyCookie, Value: value, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}

// cookieValue is the value of exactly one cookie of that name, or "".
func cookieValue(r *http.Request, name string) string {
	value, count := "", 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == name {
			value = cookie.Value
			count++
		}
	}
	if count != 1 {
		return ""
	}
	return value
}

// sweepPasskeysLocked lets sign-in challenges past their two minutes go.
func (l *Lab) sweepPasskeysLocked(now time.Time) {
	for key, w := range l.passkeySignIns {
		if !now.Before(w.end) {
			delete(l.passkeySignIns, key)
		}
	}
}

// passkeySignInOptionsHTTP gives this browser a challenge to sign in with,
// in a short cookie of its own. Waiting challenges are bounded in all and per
// address; a browser asking again replaces its own.
func (l *Lab) passkeySignInOptionsHTTP(w http.ResponseWriter, r *http.Request) {
	rp, named := passkeyRP(l.origin)
	if !named {
		refuse(w, 404)
		return
	}
	if _, ok := readFields(w, r, 64); !ok {
		refuse(w, 400)
		return
	}
	raw, e := token()
	challenge, e2 := newChallenge()
	if e != nil || e2 != nil {
		refuse(w, 503)
		return
	}
	key, _ := tokenID(raw)
	source := l.source(r)
	page, _ := requestPageKey(r)
	l.mu.Lock()
	now := l.now()
	l.sweepPasskeysLocked(now)
	if old, valid := tokenID(cookieValue(r, passkeyCookie)); valid && l.passkeySignIns[old].page.is(page) {
		delete(l.passkeySignIns, old)
	}
	// A known browser (ADR 0028) has one challenge of its own, whoever else at
	// its address keeps the others waiting.
	own := l.knownBrowserLocked(cookieValue(r, browserCookie), page)
	from, strangers := 0, 0
	for old, waiting := range l.passkeySignIns {
		switch {
		case own.key != "" && waiting.browser == own.key:
			delete(l.passkeySignIns, old)
		case waiting.browser == "":
			strangers++
			if waiting.source == source {
				from++
			}
		}
	}
	full := strangers >= maxPasskeySignIns || from >= maxSourceSignIns
	if own.key != "" {
		full = len(l.passkeySignIns)-strangers >= maxPasskeySignIns
	}
	if l.closed || full {
		l.mu.Unlock()
		identityError(w, errLimited)
		return
	}
	l.passkeySignIns[key] = passkeyWaiting{challenge: challenge, source: source, browser: own.key, page: page, end: now.Add(passkeySignInLife)}
	l.mu.Unlock()
	http.SetCookie(w, passkeyCookieOf(raw, int(passkeySignInLife.Seconds())))
	jsonReply(w, struct {
		Challenge string `json:"challenge"`
		RP        string `json:"rp"`
	}{passkeyText(challenge), rp})
}

// passkeySignInHTTP signs a person in with a passkey: a ready session with a
// fresh proof, as the password and the code together give. The challenge is
// this browser's, used once. The attempt counts with password sign-ins, per
// address and then per person; a blocked person, one not set up, and a
// passkey nobody has are refused alike, as a wrong password is.
func (l *Lab) passkeySignInHTTP(w http.ResponseWriter, r *http.Request) {
	if _, named := passkeyRP(l.origin); !named {
		refuse(w, 404)
		return
	}
	fields, ok := readFields(w, r, passkeyBodyLimit, "id", "client", "auth", "signature", "handle")
	a, valid := passkeyAssertionInput(fields)
	if !ok || !valid {
		refuse(w, 400)
		return
	}
	http.SetCookie(w, passkeyCookieOf("", -1)) // used once, whatever follows
	key, hasKey := tokenID(cookieValue(r, passkeyCookie))
	source := l.source(r)
	page, _ := requestPageKey(r)
	l.mu.Lock()
	waiting, found := l.passkeySignIns[key]
	if found = found && waiting.page.is(page); found {
		delete(l.passkeySignIns, key)
	}
	// Without a challenge in time from this address, nothing is counted or
	// looked up.
	given := waiting.source
	challenge, _ := waiting.take(l.now())
	if !hasKey || !found || challenge == nil || given != source || l.closed {
		l.mu.Unlock()
		refuse(w, 401)
		return
	}
	// The address first, so a refused address makes no count for a person. A
	// known browser counts on its own instead (ADR 0028).
	own := l.knownBrowserLocked(cookieValue(r, browserCookie), page)
	allowed := own.key != "" && l.attemptLocked(own.key, loginAttempts) || own.key == "" && l.tryLocked(addressTries(source))
	if !allowed {
		l.mu.Unlock()
		identityError(w, errLimited)
		return
	}
	l.mu.Unlock()
	owner, e := l.store.passkeyOwner(a.UserHandle)
	l.mu.Lock()
	defer l.mu.Unlock()
	if e != nil {
		l.refusedLocked("", source, "passkey")
		refuse(w, 401)
		return
	}
	name := owner.Username
	// Known for someone else, the browser counts here like any other.
	if own.owner != owner.ID {
		tries := nameTries(source, name)
		if own.key != "" {
			tries = append(tries, addressTries(source)...)
		}
		if !l.tryLocked(tries) {
			identityError(w, errLimited)
			return
		}
	}
	// A record holds passkeys only after the phone and never on an invite
	// (validPasskeys), and usePasskey refuses a blocked person as the use
	// commits. Here the account must still be the one the handle found.
	l.refreshLocked(name)
	account, i := l.accounts[name], passkeyIndex(owner, a.ID)
	if account == nil || account.id != owner.ID || account.revision != owner.Revision || i < 0 || l.closed || r.Context().Err() != nil {
		l.refusedLocked(owner.ID, source, "passkey")
		refuse(w, 401)
		return
	}
	p, now := owner.Passkeys[i], l.now()
	count, e := checkAssertion(l.origin, challenge, owner.Handle, p, a)
	if _, old := l.previousLocked(requestToken(r), page); e == nil && !l.roomLocked(name, old) {
		identityError(w, errPlaces) // nobody signed in, and the record says nothing else
		return
	}
	if e == nil || errors.Is(e, errPasskeyCounter) {
		used := activityEntry{Time: now.Unix(), Kind: "signed-in", Actor: owner.ID, Source: source, Detail: map[string]string{"factor": "passkey"}}
		back := activityEntry{Time: now.Unix(), Kind: "passkey-counter", Actor: owner.ID, Source: source}
		e = l.store.usePasskey(owner.ID, p, count, now, used, back)
	}
	if e != nil {
		// A counter gone back has its own entry.
		if !errors.Is(e, errPasskeyCounter) {
			l.refusedLocked(owner.ID, source, "passkey")
		}
		refuse(w, 401)
		return
	}
	// The passkey proved the person and their device just now.
	raw, e := l.issueLocked(newSession{username: name, source: source, page: page, previous: requestToken(r), complete: true, fresh: now.Add(freshProof)})
	if e != nil {
		identityError(w, e)
		return
	}
	http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
	l.rememberBrowserLocked(w, owner.ID, page)
	w.WriteHeader(204)
}

// passkeysHTTP is a ready person's own passkeys: listing them, confirming a
// change with one, and, with a factor proved within freshProof, adding and
// removing them. Only the person adds their own. Returns with l.mu released.
func (l *Lab) passkeysHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	rp, named := passkeyRP(l.origin)
	if !named {
		l.mu.Unlock()
		refuse(w, 404)
		return
	}
	now := l.now()
	switch {
	case r.URL.Path == "/api/passkeys" && r.Method == "GET":
		d, e := l.store.lookup(s.username)
		l.mu.Unlock()
		if e != nil || d.ID != s.owner {
			refuse(w, 503)
			return
		}
		list := make([]passkeySummary, len(d.Passkeys))
		for i, p := range d.Passkeys {
			list[i] = passkeySummary{passkeyText(p.ID), p.Name, p.Synced, p.Added, p.Used}
		}
		jsonReply(w, struct {
			Passkeys []passkeySummary `json:"passkeys"`
		}{list})
		return
	case r.URL.Path == "/api/reauth/passkey/options" && r.Method == "POST":
		l.confirmOptionsLocked(w, r, s, rp, now)
		return
	case (r.URL.Path == "/api/reauth/passkey" || r.URL.Path == "/api/reauth/passkey/once") && r.Method == "POST":
		l.confirmPasskeyLocked(w, r, id, s, now)
		return
	case r.URL.Path == "/api/passkeys/only" && r.Method == "POST":
		l.passkeysOnlyLocked(w, r, id, s, now)
		return
	}
	// The rest changes the person's own factors.
	if r.Method != "POST" || r.URL.Path != "/api/passkeys/options" && r.URL.Path != "/api/passkeys" && r.URL.Path != "/api/passkeys/remove" {
		l.mu.Unlock()
		refuse(w, 404)
		return
	}
	if l.readyLocked(id, true) != s || r.URL.Path == "/api/passkeys/options" && !s.mayChangeFactors(now) {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	}
	if !l.attemptLocked("passkeys:"+s.username, passkeyAttempts) {
		l.mu.Unlock()
		identityError(w, errLimited)
		return
	}
	s.last = now
	switch r.URL.Path {
	case "/api/passkeys/options":
		l.addOptionsLocked(w, r, s, rp, now)
	case "/api/passkeys":
		l.addPasskeyLocked(w, r, s, now)
	default:
		l.removePasskeyLocked(w, r, s)
	}
}

// addOptionsLocked gives what the browser needs to make a passkey: a
// challenge for this session, the person's handle (a new one with their
// first passkey), and the passkeys they have, which the browser will not
// make again.
func (l *Lab) addOptionsLocked(w http.ResponseWriter, r *http.Request, s *session, rp string, now time.Time) {
	if _, ok := readFields(w, r, 64); !ok {
		l.mu.Unlock()
		refuse(w, 400)
		return
	}
	d, e := l.store.lookup(s.username)
	if e != nil || d.ID != s.owner || d.Revision != s.revision {
		l.mu.Unlock()
		refuse(w, 503)
		return
	}
	if len(d.Passkeys) >= passkeyMax {
		l.mu.Unlock()
		refuse(w, 409)
		return
	}
	handle := d.Handle
	if len(handle) == 0 {
		var e error
		if handle, e = newChallenge(); e != nil {
			l.mu.Unlock()
			refuse(w, 503)
			return
		}
	}
	challenge, e := newChallenge()
	if e != nil {
		l.mu.Unlock()
		refuse(w, 503)
		return
	}
	s.passkeyAdd, s.onceUntil = passkeyWaiting{challenge: challenge, handle: handle, end: now.Add(passkeySessionLife)}, time.Time{}
	name := s.username
	l.mu.Unlock()
	jsonReply(w, struct {
		Challenge  string   `json:"challenge"`
		RP         string   `json:"rp"`
		Handle     string   `json:"handle"`
		Name       string   `json:"name"`
		Exclude    []string `json:"exclude"`
		Algorithms []int    `json:"algorithms"`
	}{passkeyText(challenge), rp, passkeyText(handle), name, passkeyIDs(d), passkeyAlgorithms})
}

// addPasskeyLocked checks and keeps a new passkey made for this session's
// challenge, which it uses up whatever the outcome.
func (l *Lab) addPasskeyLocked(w http.ResponseWriter, r *http.Request, s *session, now time.Time) {
	challenge, handle := s.passkeyAdd.take(now)
	fields, ok := readFields(w, r, passkeyBodyLimit, "name", "id", "client", "auth", "key", "algorithm")
	c, valid := passkeyCreationInput(fields)
	if !ok || !valid || !passkeyName(fields["name"]) {
		l.mu.Unlock()
		refuse(w, 400)
		return
	}
	p, e := checkCreation(l.origin, challenge, c)
	if e != nil {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	p.Name = fields["name"]
	note := l.noteLocked(s, "passkey-added")
	note.Detail = map[string]string{"passkey": p.Name}
	e = l.store.addPasskey(s.owner, s.revision, handle, p, now, note)
	l.mu.Unlock()
	switch {
	case errors.Is(e, errPasskeysFull) || errors.Is(e, errPasskeyTaken):
		refuse(w, 409)
	case e != nil:
		refuse(w, 403)
	default:
		w.WriteHeader(204)
	}
}

// removePasskeyLocked removes one of the person's passkeys. That ends every
// session of theirs, as a lost device must; this one is issued again, with
// the fresh proof it had.
func (l *Lab) removePasskeyLocked(w http.ResponseWriter, r *http.Request, s *session) {
	fields, ok := readFields(w, r, 4096, "id")
	credential, valid := passkeyBytes(fields["id"], passkeyIDMax)
	if !ok || !valid {
		l.mu.Unlock()
		refuse(w, 400)
		return
	}
	e := l.store.removePasskey(s.owner, s.revision, credential, l.noteLocked(s, "passkey-removed"))
	if e != nil {
		l.mu.Unlock()
		switch {
		case errors.Is(e, errMissing):
			refuse(w, 404)
		case errors.Is(e, errPasskeysKept):
			refuse(w, 409) // Passkeys only keeps two
		default:
			refuse(w, 503)
		}
		return
	}
	l.reissueLocked(w, s, s.reauthUntil)
}

// reissueLocked answers a change to s's person's factors with the session that
// goes on in place of s (renewLocked). Returns with l.mu released.
func (l *Lab) reissueLocked(w http.ResponseWriter, s *session, fresh time.Time) {
	raw, e := l.renewLocked(s, fresh)
	if e != nil {
		l.mu.Unlock()
		identityError(w, e)
		return
	}
	http.SetCookie(w, l.sessionCookieLocked(raw))
	l.mu.Unlock()
	w.WriteHeader(204)
}

// confirmOptionsLocked gives a challenge to confirm a change with one of the
// person's passkeys, for this session.
func (l *Lab) confirmOptionsLocked(w http.ResponseWriter, r *http.Request, s *session, rp string, now time.Time) {
	if _, ok := readFields(w, r, 64); !ok {
		l.mu.Unlock()
		refuse(w, 400)
		return
	}
	d, e := l.store.lookup(s.username)
	if e != nil || d.ID != s.owner || d.Revision != s.revision {
		l.mu.Unlock()
		refuse(w, 503)
		return
	}
	if len(d.Passkeys) == 0 {
		l.mu.Unlock()
		refuse(w, 409)
		return
	}
	challenge, e := newChallenge()
	if e != nil {
		l.mu.Unlock()
		refuse(w, 503)
		return
	}
	s.passkeyConfirm = passkeyWaiting{challenge: challenge, end: now.Add(passkeySessionLife)}
	l.mu.Unlock()
	jsonReply(w, struct {
		Challenge string   `json:"challenge"`
		RP        string   `json:"rp"`
		Allow     []string `json:"allow"`
	}{passkeyText(challenge), rp, passkeyIDs(d)})
}

// confirmPasskeyLocked renews a ready session's fresh window with one of the
// person's passkeys, as stepUp does with a code.
func (l *Lab) confirmPasskeyLocked(w http.ResponseWriter, r *http.Request, id [32]byte, s *session, now time.Time) {
	fields, ok := readFields(w, r, passkeyBodyLimit, "id", "client", "auth", "signature", "handle")
	a, valid := passkeyAssertionInput(fields)
	if !ok || !valid {
		l.mu.Unlock()
		refuse(w, 400)
		return
	}
	e := l.passkeyConfirmedLocked(id, s, a, now)
	if e == nil {
		s.proveLocked(now, r.URL.Path == "/api/reauth/passkey/once")
	}
	l.mu.Unlock()
	if e != nil {
		identityError(w, e)
		return
	}
	w.WriteHeader(204)
}

// passkeysOnlyLocked turns Passkeys only on or off (ADR 0022) with a
// signature from one of the person's passkeys in the same request, whatever
// proof the session had before: a code proves nothing to it. Turning it on
// ends every session of the person's, since one may have begun with the
// password it stops; this one is issued again, with the fresh proof the
// signature gave. Returns with l.mu released.
func (l *Lab) passkeysOnlyLocked(w http.ResponseWriter, r *http.Request, id [32]byte, s *session, now time.Time) {
	fields, ok := readFields(w, r, passkeyBodyLimit, "id", "client", "auth", "signature", "handle", "on")
	a, valid := passkeyAssertionInput(fields)
	on := fields["on"] == "on"
	if !ok || !valid || !on && fields["on"] != "off" {
		l.mu.Unlock()
		refuse(w, 400)
		return
	}
	if !l.attemptLocked("passkeys:"+s.username, passkeyAttempts) {
		l.mu.Unlock()
		identityError(w, errLimited)
		return
	}
	if e := l.passkeyConfirmedLocked(id, s, a, now); e != nil {
		l.mu.Unlock()
		identityError(w, e)
		return
	}
	kind := "passkeys-only-off"
	if on {
		kind = "passkeys-only-on"
	}
	e := l.store.setPasskeysOnly(s.owner, s.revision, on, l.noteLocked(s, kind))
	switch {
	case errors.Is(e, errPasskeysKept) || errors.Is(e, errPasskeysOnly):
		l.mu.Unlock()
		refuse(w, 409)
	case e != nil:
		l.mu.Unlock()
		refuse(w, 503)
	case on:
		l.reissueLocked(w, s, s.reauthUntil)
	default:
		l.mu.Unlock()
		w.WriteHeader(204)
	}
}

// passkeyConfirmedLocked checks a signature over the session's confirming
// challenge and renews its fresh window, as stepUp does with a code: the same
// limit per person, and the same count of refusals that ends the session.
func (l *Lab) passkeyConfirmedLocked(id [32]byte, s *session, a passkeyAssertion, now time.Time) error {
	if !l.attemptLocked("reauth:"+s.username, reauthAttempts) {
		return errLimited
	}
	challenge, _ := s.passkeyConfirm.take(now)
	e := errRefused
	d, found := l.store.lookup(s.username)
	if i := passkeyIndex(d, a.ID); found == nil && d.ID == s.owner && d.Revision == s.revision && i >= 0 {
		var count uint32
		count, e = checkAssertion(l.origin, challenge, d.Handle, d.Passkeys[i], a)
		if e == nil || errors.Is(e, errPasskeyCounter) {
			confirmed := l.noteLocked(s, "confirmed")
			confirmed.Detail = map[string]string{"factor": "passkey"}
			e = l.store.usePasskey(s.owner, d.Passkeys[i], count, now, confirmed, l.noteLocked(s, "passkey-counter"))
		}
	}
	if e != nil {
		// A counter gone back has its own entry.
		if !errors.Is(e, errPasskeyCounter) {
			refused := l.noteLocked(s, "confirm-refused")
			refused.Detail = map[string]string{"factor": "passkey"}
			_ = l.store.record(now, refused)
		}
		if s.stepFailures++; s.stepFailures >= stepUpFailures {
			l.forgetLocked(id)
		}
		return errRefused
	}
	s.stepFailures = 0
	s.last = now // the person is present
	s.reauthUntil = now.Add(freshProof)
	return nil
}
