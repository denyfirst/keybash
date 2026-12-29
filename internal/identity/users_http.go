package identity

import (
	"context"
	"net/http"
	"strings"
)

const (
	userAttempts   = 20 // administrator changes per administrator and minute
	inviteAttempts = 5  // invite claims with a wrong code per submitted username and minute
	resetAttempts  = 5  // password resets with a wrong code per submitted username and minute
)

// randomPassword is the hash of a secret nobody keeps, for an account whose
// holder has not chosen a password. It costs one Argon2id derivation; callers
// hold a derive slot.
func randomPassword() (PasswordHash, error) {
	secret, e := token()
	if e != nil {
		return PasswordHash{}, errRefused
	}
	return HashPassword(secret)
}

// usersHTTP is the Users page's API, for a ready administrator only. Listing
// needs the ready session; every change also needs a factor proved within
// freshProof, like revealing a secret, and ends the changed account's
// sessions. An administrator cannot change their own account here. Returns
// with l.mu released.
func (l *Lab) usersHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	if l.roleLocked(s) != roleAdmin {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	if r.URL.Path == "/api/users" && r.Method == "GET" {
		list, e := l.store.listAccounts(l.now())
		self := s.owner
		l.mu.Unlock()
		if e != nil {
			refuse(w, 503)
			return
		}
		jsonReply(w, struct {
			Self     string           `json:"self"`
			Accounts []accountSummary `json:"accounts"`
		}{self, list})
		return
	}
	// "/api/users" invites; "/api/users/{id}" and "/api/users/{id}/{action}"
	// change one account.
	var target, action string
	if rest := strings.TrimPrefix(r.URL.Path, "/api/users"); rest != "" {
		parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
		if !strings.HasPrefix(rest, "/") || len(parts) > 2 || !validID(parts[0]) {
			l.mu.Unlock()
			refuse(w, 404)
			return
		}
		target = parts[0]
		if len(parts) == 2 {
			action = parts[1]
		}
	} else if r.Method != "POST" {
		l.mu.Unlock()
		refuse(w, 404)
		return
	}
	if l.readyLocked(id, true) != s {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	}
	if !l.attemptLocked("users:"+s.username, userAttempts) {
		l.mu.Unlock()
		identityError(w, errLimited)
		return
	}
	actor, now := s.owner, l.now()
	s.last = now
	l.mu.Unlock()
	var e error
	var reply any
	switch {
	case target == "":
		fields, ok := readFields(w, r, 1024, "username", "role")
		role, known := wordRole(fields["role"])
		if !ok || !known || !usernameInput(fields["username"]) {
			refuse(w, 400)
			return
		}
		if !l.slot(r.Context()) {
			identityError(w, errLimited)
			return
		}
		hash, he := randomPassword()
		<-l.derive
		if he != nil {
			refuse(w, 503)
			return
		}
		var made, code string
		note := l.noteLocked(s, "person-invited")
		note.Detail = map[string]string{"role": fields["role"]}
		if made, code, e = l.store.inviteAccount(actor, fields["username"], role, hash, now, note); e == nil {
			reply = struct {
				ID   string `json:"id"`
				Code string `json:"code"`
			}{made, code}
		}
	case action == "role" && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "role")
		role, known := wordRole(fields["role"])
		if !ok || !known {
			refuse(w, 400)
			return
		}
		note := l.personNoteLocked(s, "role-changed", target)
		note.Detail = map[string]string{"role": fields["role"]}
		e = l.store.changeAccount(actor, target, func(a *durableAccount) error { a.Role = role; return nil }, note)
	case (action == "block" || action == "unblock") && r.Method == "POST":
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		blocked := action == "block"
		kind := "person-unblocked"
		if blocked {
			kind = "person-blocked"
		}
		e = l.store.changeAccount(actor, target, func(a *durableAccount) error { a.Disabled = blocked; return nil }, l.personNoteLocked(s, kind, target))
	case action == "reset" && r.Method == "POST":
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		change, code := resetAccess(now)
		if e = l.store.changeAccount(actor, target, change, l.personNoteLocked(s, "phone-reset", target)); e == nil {
			reply = struct {
				Code string `json:"code"`
			}{*code}
		}
	case action == "password" && r.Method == "POST":
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		change, code := passwordReset(now)
		if e = l.store.changeAccount(actor, target, change, l.personNoteLocked(s, "password-reset", target)); e == nil {
			reply = struct {
				Code string `json:"code"`
			}{*code}
		}
	case action == "restart" && r.Method == "POST":
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		if !l.slot(r.Context()) {
			identityError(w, errLimited)
			return
		}
		hash, he := randomPassword()
		<-l.derive
		if he != nil {
			refuse(w, 503)
			return
		}
		var code string
		if code, e = l.store.startOverAccount(actor, target, hash, now, l.personNoteLocked(s, "person-restarted", target)); e == nil {
			reply = struct {
				Code string `json:"code"`
			}{code}
		}
	case action == "" && r.Method == "DELETE":
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		e = l.store.deleteAccount(actor, target, l.personNoteLocked(s, "person-deleted", target))
	default:
		refuse(w, 404)
		return
	}
	// The changed account's open sessions and terminals end now, not at their
	// next request, and who may use each server account is read again: a
	// deleted person, one who starts over and a new auditor are on none.
	l.mu.Lock()
	for _, other := range l.sessions {
		if other.owner == target {
			l.refreshLocked(other.username)
			break
		}
	}
	if l.remote != nil {
		_ = l.reloadServersLocked()
	}
	l.mu.Unlock()
	switch {
	case e == errTaken || e == errLastAdmin || e == errNoPhone || e == errUsesPasskeysOnly:
		refuse(w, 409)
	case e == errLimited:
		identityError(w, errLimited)
	case e == errMissing:
		refuse(w, 404)
	case e != nil:
		refuse(w, 403)
	case reply != nil:
		jsonReply(w, reply)
	default:
		w.WriteHeader(204)
	}
}

// codeSlot takes a derivation slot for one attempt to use an invite or a reset
// code, which valid reads, and counts a wrong one against the address it comes
// from, apart from the sign-ins, and against the name. A right one is counted
// nowhere, so nobody's wrong ones keep a new person from their invite.
func (l *Lab) codeSlot(ctx context.Context, source string, name try, valid func() bool) bool {
	tries := []try{name}
	if source != "" {
		tries = append(tries, try{"codes:" + source, sourceAttempts})
	}
	l.mu.Lock()
	right := valid()
	left := !l.closed && (right || l.leftLocked(tries))
	l.mu.Unlock()
	if !left || right && !l.slot(ctx) || !right && !l.strangerSlot(ctx) {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.closed && (valid() || l.tryLocked(tries)) {
		return true
	}
	<-l.derive
	return false
}

// inviteHTTP lets an invited holder choose their password with the invite
// code, then continues as a first sign-in at phone setup. A password the rules
// refuse is refused first, for everybody alike. Every other attempt costs one
// Argon2id derivation, whatever is wrong with it, so a wrong name and a wrong
// code take the same time. Wrong attempts count per source and per name.
func (l *Lab) inviteHTTP(w http.ResponseWriter, r *http.Request) {
	fields, ok := readFields(w, r, 16*1024, "username", "code", "password")
	if !ok || !usernameInput(fields["username"]) || !newPasswordInput(fields["password"]) {
		refuse(w, 400)
		return
	}
	defer clear(fields)
	source := l.source(r)
	valid := func() bool { return l.store.inviteValid(fields["username"], fields["code"], l.now()) }
	if !l.codeSlot(r.Context(), source, try{"invite:" + fields["username"], inviteAttempts}, valid) {
		identityError(w, errLimited)
		return
	}
	defer func() { <-l.derive }()
	hash, e := HashPassword(fields["password"])
	if e != nil {
		refuse(w, 400)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	page, _ := requestPageKey(r)
	// The code is not used up when no place is left.
	if _, old := l.previousLocked(requestToken(r), page); valid() && !l.roomLocked(fields["username"], old) {
		identityError(w, errPlaces)
		return
	}
	taken := activityEntry{Time: l.now().Unix(), Kind: "invite-taken", Source: l.source(r)}
	if l.closed || r.Context().Err() != nil || l.store.claimInvite(fields["username"], fields["code"], hash, l.now(), taken) != nil {
		refuse(w, 401)
		return
	}
	if !l.refreshLocked(fields["username"]) {
		refuse(w, 503)
		return
	}
	// The invite is the administrator's setup code, just proved.
	raw, e := l.issueLocked(newSession{username: fields["username"], source: source, page: page, previous: requestToken(r), setupProved: true})
	if e != nil {
		identityError(w, e)
		return
	}
	http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
	w.WriteHeader(204)
}

// passwordResetHTTP lets a holder who forgot their password choose a new one
// with their administrator's reset code and their own factor: the current
// phone code or a recovery code. Like a claim, every attempt with a password
// the rules take costs one Argon2id derivation, and one with a wrong code
// counts per source and per name; a wrong factor counts against the right code.
// Success ends every other session of the account and signs this browser in:
// the factor was just proved, as at sign-in.
func (l *Lab) passwordResetHTTP(w http.ResponseWriter, r *http.Request) {
	fields, ok := readFields(w, r, 16*1024, "username", "code", "factor", "password")
	if !ok || !usernameInput(fields["username"]) || !newPasswordInput(fields["password"]) || len(fields["factor"]) > 64 {
		refuse(w, 400)
		return
	}
	defer clear(fields)
	source := l.source(r)
	valid := func() bool { return l.store.resetValid(fields["username"], fields["code"], l.now()) }
	if !l.codeSlot(r.Context(), source, try{"reset:" + fields["username"], resetAttempts}, valid) {
		identityError(w, errLimited)
		return
	}
	defer func() { <-l.derive }()
	hash, e := HashPassword(fields["password"])
	if e != nil {
		refuse(w, 400)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	page, _ := requestPageKey(r)
	// Neither code is used up when no place is left, and the password stays.
	if _, old := l.previousLocked(requestToken(r), page); valid() && !l.roomAfterLocked(fields["username"], old) {
		identityError(w, errPlaces)
		return
	}
	// The reset taken, or the code beside it refused.
	taken := activityEntry{Time: l.now().Unix(), Kind: "reset-taken", Source: l.source(r)}
	refused := activityEntry{Time: l.now().Unix(), Kind: "sign-in-refused", Source: l.source(r), Detail: map[string]string{"count": "1", "step": "reset"}}
	if l.closed || r.Context().Err() != nil || l.store.resetPassword(fields["username"], fields["code"], fields["factor"], hash, l.now(), taken, refused) != nil {
		refuse(w, 401)
		return
	}
	if !l.refreshLocked(fields["username"]) {
		refuse(w, 503)
		return
	}
	raw, e := l.issueLocked(newSession{username: fields["username"], source: source, page: page, previous: requestToken(r), complete: true, fresh: l.now().Add(freshProof)})
	if e != nil {
		identityError(w, e)
		return
	}
	newID, _ := tokenID(raw)
	http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
	l.rememberBrowserLocked(w, l.sessions[newID].owner, page)
	w.WriteHeader(204)
}
