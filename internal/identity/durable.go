package identity

import (
	"context"
	"net/http"
	"time"
)

// Revealing or deleting secrets and connections, and changing the password,
// MFA or recovery codes, need a factor proved within this window: sign-in
// counts until its password check is this old, and a step-up code renews it.
// Adding a record or a connection, trusting a catalog identity and connecting
// need a ready session only.
const freshProof = 10 * time.Minute

// stepUpFailures wrong step-up codes end the session. A stolen session then
// gets this many guesses at a six-digit code, not one every few seconds for
// the session's life; the person signs in again with password and factor.
const stepUpFailures = 5

// NewPersistent keeps the existing HTTPS/Origin/session controls, backed by
// encrypted transactional custody. Password-only sessions are setup/challenge
// sessions; only confirmed MFA reaches servers and their accounts.
func NewPersistent(origin string, store *Store, options ...Option) (*Lab, error) {
	if store == nil {
		return nil, errRefused
	}
	if _, e := store.initialized(); e != nil || store.adoptSoleAdmin() != nil || store.eraseRetiredOnOpen() != nil {
		return nil, store.damage()
	}
	dummy, e := token()
	if e != nil {
		return nil, e
	}
	hash, e := HashPassword(dummy)
	if e != nil {
		return nil, e
	}
	l, e := NewLab(origin, []Account{{Username: "internal-dummy", Password: hash}}, options...)
	if e != nil {
		return nil, e
	}
	// Backups (ADR 0015): what a copy cut short left is swept, and the folder
	// read for the newest copy, before l.mu is taken.
	store.tellTo(l.say)
	store.sweepPartials()
	newest := store.newestCopy(l.now())
	// Files operations a stop cut off get their entries (ADR 0012), before
	// anything new is recorded.
	left, e := store.filesLeft()
	if e != nil {
		_ = l.Close()
		return nil, errRefused
	}
	l.mu.Lock()
	clear(l.accounts)
	l.store, l.filesOwed = store, left
	l.filesOwedLocked()
	l.startReleasesLocked()
	l.startBackupsLocked(newest)
	l.startAlertsLocked()
	l.startCertificateLocked()
	l.record.wholeAt = l.now()
	l.mu.Unlock()
	l.startRecordCheck()
	return l, nil
}

func (l *Lab) refreshLocked(name string) bool {
	if l.store == nil {
		return l.accounts[name] != nil
	}
	d, e := l.store.lookup(name)
	a := l.accounts[name]
	changed := e != nil || a != nil && (a.id != d.ID || a.revision != d.Revision)
	if changed {
		for id, s := range l.sessions {
			if s.username == name {
				l.forgetLocked(id)
			}
		}
	}
	if e != nil {
		delete(l.accounts, name)
		return false
	}
	if a == nil {
		a = &account{}
		l.accounts[name] = a
	}
	a.id, a.password, a.revision, a.mfa = d.ID, d.password(), d.Revision, d.Seed != ""
	a.role, a.disabled, a.invited, a.passkeysOnly = d.Role, d.Disabled, d.Invited, d.PasskeysOnly
	return true
}

// roleLocked is the session account's role as the store holds it now; every
// request refreshes the account first, and a role change ends its sessions.
func (l *Lab) roleLocked(s *session) string {
	if a := l.accounts[s.username]; a != nil {
		return a.role
	}
	return roleAuditor // no account: reach nothing
}

// serversLocked: an auditor reaches no server and holds no key or password.
func (l *Lab) serversLocked(s *session) bool { return l.roleLocked(s) != roleAuditor }
func (l *Lab) readyLocked(id [32]byte, fresh bool) *session {
	s := l.liveLocked(id)
	if s == nil || l.store == nil || s.stage != "ready" || s.owner != l.accounts[s.username].id || s.revision != l.accounts[s.username].revision || fresh && !l.now().Before(s.reauthUntil) {
		return nil
	}
	return s
}

// finishFactorLocked takes the second step of a sign-in, whose wrong codes
// make the next ones wait (ADR 0033).
func (l *Lab) finishFactorLocked(id [32]byte, code string) (string, error) {
	s := l.liveLocked(id)
	if s == nil || s.stage != "challenge" {
		return "", errRefused
	}
	// Before the code is spent: a code works only once.
	if !l.roomLocked(s.username, nil) {
		return "", errPlaces
	}
	refused, waits := l.noteLocked(s, "sign-in-refused"), l.noteLocked(s, "sign-in-refused")
	refused.Detail = map[string]string{"count": "1", "step": "code"}
	waits.Detail = map[string]string{"count": "1", "step": "code-wait"}
	from := codeTry{browser: s.browser, wrong: s.wrongCodes}
	if e := l.store.signInCode(s.owner, s.revision, code, from, l.now(), l.noteLocked(s, "signed-in"), refused, waits); e != nil {
		if e == errRefused {
			s.wrongCodes++
		}
		return "", e
	}
	l.forgetLocked(id)
	last := false
	if d, e := l.store.lookup(s.username); e == nil && len(code) == recoveryCodeLength {
		last = len(d.Recovery) == 0
	}
	// Sign-in just proved both factors: it counts as fresh proof until the
	// password check (the challenge session's creation) is freshProof old.
	return l.issueLocked(newSession{username: s.username, source: s.source, page: s.page, complete: true, fresh: s.created.Add(freshProof), lastCode: last})
}

// renewLocked starts the session that goes on in place of s, after a change to
// its person's factors ended every session of theirs: from the same address
// and page, with fresh as its proof, and still at most eight hours from where
// the sign-in began. A change never makes a sign-in longer (ADR 0033).
func (l *Lab) renewLocked(s *session, fresh time.Time) (string, error) {
	l.refreshLocked(s.username) // ends every session from before the change
	return l.issueLocked(newSession{username: s.username, source: s.source, page: s.page, complete: true, fresh: fresh, began: s.created})
}

// sessionCookieLocked carries raw for as long as its session may last.
func (l *Lab) sessionCookieLocked(raw string) *http.Cookie {
	left := absoluteLife
	id, _ := tokenID(raw)
	if s := l.sessions[id]; s != nil {
		left = s.created.Add(absoluteLife).Sub(l.now())
	}
	return sessionCookie(raw, max(1, int(left.Seconds())))
}

func (l *Lab) confirmEnrollmentLocked(id [32]byte, code string) (string, recoveryCodes, error) {
	s := l.liveLocked(id)
	if s == nil || s.stage != "enroll" || s.pendingSeed == "" || !s.replacing && !s.setupProved || s.replacing && !l.now().Before(s.reauthUntil) {
		return "", nil, errRefused
	}
	// Before anything is saved: the recovery codes are shown only once. A
	// replaced phone goes on in the place it has.
	if !s.replacing && !l.roomLocked(s.username, nil) {
		return "", nil, errPlaces
	}
	// A first phone is also the person's first full sign-in; a replaced one
	// happens inside a sign-in.
	notes := []activityEntry{l.noteLocked(s, "phone-replaced")}
	if !s.replacing {
		signedIn := l.noteLocked(s, "signed-in")
		signedIn.Detail = map[string]string{"factor": "phone"}
		notes = []activityEntry{l.noteLocked(s, "phone-set"), signedIn}
	}
	codes, e := l.store.enroll(s.owner, s.revision, s.pendingSeed, code, l.now(), s.replacing, notes...)
	if e != nil {
		return "", nil, e
	}
	// A first enrollment proved the password when its session was created, and
	// is the sign-in; a replacement goes on with the sign-in it happened in and
	// the fresh window its reauthentication granted.
	next := newSession{username: s.username, source: s.source, page: s.page, complete: true, fresh: s.created.Add(freshProof)}
	if s.replacing {
		next.fresh, next.began = s.reauthUntil, s.created
	}
	l.refreshLocked(s.username) // revokes all old generations, including setup cookies
	raw, e := l.issueLocked(next)
	if e != nil {
		return "", nil, e
	}
	return raw, codes, nil
}

// stepUp renews a ready session's fresh window with the second factor alone:
// a current authenticator code or an unused recovery code. The session already
// proved the password at sign-in; what a stolen or unattended session lacks is
// the phone. At stepUpFailures wrong codes this session ends; they count
// nowhere else, so nobody's sign-in waits for them. With once, the code was
// typed for one change alone, and allows it too (onceUntil).
func (l *Lab) stepUp(ctx context.Context, id [32]byte, code string, once bool) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.readyLocked(id, false)
	if s == nil || ctx.Err() != nil {
		return errRefused
	}
	if !l.attemptLocked("reauth:"+s.username, reauthAttempts) {
		return errLimited
	}
	if l.store.consumeFactor(s.owner, s.revision, code, l.now(), l.noteLocked(s, "confirmed"), l.noteLocked(s, "confirm-refused")) != nil {
		if s.stepFailures++; s.stepFailures >= stepUpFailures {
			l.forgetLocked(id)
		}
		return errRefused
	}
	s.stepFailures = 0
	s.last = l.now() // the person is present
	s.proveLocked(l.now(), once)
	return nil
}

// proveLocked keeps a factor proved now: for freshProof it allows what needs a
// fresh one, and with once one change that needs a proof for it alone.
func (s *session) proveLocked(now time.Time, once bool) {
	s.reauthUntil = now.Add(freshProof)
	if once {
		s.onceUntil = s.reauthUntil
	}
}

// mayChangeFactors reports whether s may give its person another way to sign in:
// new recovery codes, another phone, a passkey. Whoever took a session just
// signed in could otherwise make themselves one, and with it confirm whatever
// they like and stay for good. So it needs a factor proved for it alone. Only
// who signed in with their last recovery code has nothing left to prove it
// with: for them the sign-in counts, while it is fresh.
func (s *session) mayChangeFactors(now time.Time) bool {
	return now.Before(s.onceUntil) || s.lastCode && now.Before(s.reauthUntil)
}
