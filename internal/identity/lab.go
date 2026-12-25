package identity

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/denyfirst/keybash/internal/ingress"
	"github.com/denyfirst/keybash/internal/terminalweb"
)

const cookieName = "__Host-keybash-session"
const idleLife = 15 * time.Minute
const absoluteLife = 8 * time.Hour

// Account is supplied by trusted local setup. There is no public registration,
// default password or existing-product credential import in the memory lab.
type Account struct {
	Username string
	Password PasswordHash
}
type account struct {
	password PasswordHash
	revision uint64
	disabled bool
	id       string
	mfa      bool
	role     string
	invited  bool // no password chosen yet: only the invite opens it
	// Only a passkey signs this person in (ADR 0022): their password is
	// refused at sign-in like a wrong one.
	passkeysOnly bool
}
type window struct {
	start time.Time
	count int
}

func (w *window) allow(now time.Time, limit int) bool {
	if w.start.IsZero() || now.Sub(w.start) >= time.Minute {
		w.start, w.count = now, 0
	}
	if w.count >= limit {
		return false
	}
	w.count++
	return true
}

type session struct {
	username      string
	created, last time.Time
	ctx           context.Context
	cancel        context.CancelCauseFunc // the cause is a terminalweb.Reason the page can show
	owner         string
	revision      uint64
	stage         string
	challengeEnd  time.Time
	pendingSeed   string
	replacing     bool
	setupProved   bool // bootstrap or operator setup code shown for first enrollment
	reauthUntil   time.Time
	stepFailures  int    // wrong step-up codes in this session; see stepUpFailures
	source        string // where the sign-in came from (Lab.source), for the activity record
	// Passkey challenges given to this session (ADR 0022): to add one, and
	// to confirm a change with one.
	passkeyAdd, passkeyConfirm passkeyWaiting
}

// Lab is a single-process, loopback HTTPS identity boundary. NewLab is memory-
// only; NewPersistent enables mandatory MFA and encrypted credential custody.
// Sessions remain memory-only. Neither constructor authorizes a native worker.
type Lab struct {
	origin, host string
	mu           sync.Mutex
	accounts     map[string]*account
	dummy        PasswordHash
	sessions     map[[32]byte]*session
	csrfKey      [32]byte
	attempts     map[string]*window           // purpose:account keys; see attemptLocked
	proofs       map[string]*window           // wrong passwords typed per server account, by its ID; see proofLeftLocked
	asks         map[string]*window           // requests for access sent per person, by their ID; see asksLeftLocked
	refusals     map[refusalKey]*refusalCount // refused sign-ins waiting to be recorded
	commands     map[string]*commandBudget    // command lines each person may still record one by one
	// Passkey sign-in challenges waiting, by their cookie's ID (ADR 0022).
	passkeySignIns map[[32]byte]passkeyWaiting
	// The activity record's chain as last walked, and when (activityHTTP).
	activity        activityCheck
	activityChecked time.Time
	derive          chan struct{}
	now             func() time.Time
	closed          bool
	stop, done      chan struct{}
	store           *Store
	remote          *remoteConfig
	sources         []netip.Prefix // nil: loopback clients only
	// The gate that says who each request is from, and what each of them has
	// open; see BehindGate. The zero address and nil: none.
	gate   netip.Addr
	people *ingress.People
	// Where web servers may be added; see TargetNetworks. nil: nowhere.
	networks, protected []netip.Prefix
	watchEvery          time.Duration // see WatchCertificates; 0: never
	// The update check (ADR 0013); see CheckReleases.
	release releaseCheck
	// Copies on this server (ADR 0015).
	backup backupState
	// Alerts by e-mail and Telegram (ADR 0024); see SendAlerts.
	alert      alertState
	background sync.WaitGroup
	// Where a refused desktop's line goes; see Journal. nil: nowhere.
	journal   io.Writer
	journalMu sync.Mutex
}

func usernameInput(value string) bool {
	if len(value) < 1 || len(value) > 64 {
		return false
	}
	for _, c := range value {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// Option sets how a lab is reached. Without one, it serves loopback clients at
// a loopback origin only.
type Option func(*Lab) error

// FromSources admits clients from these networks only, at a non-loopback
// origin: a numeric global-unicast address or a DNS name the operator's TLS
// certificate covers. Pre-authentication login attempts then also count per
// source. A loopback origin refuses it.
func FromSources(sources []netip.Prefix) Option {
	return func(l *Lab) error {
		if len(sources) == 0 || len(sources) > ingress.MaxSources || l.sources != nil {
			return errRefused
		}
		for _, prefix := range sources {
			if !prefix.IsValid() || prefix.Masked() != prefix || prefix.Bits() == 0 {
				return errRefused
			}
		}
		l.sources = slices.Clone(sources)
		return nil
	}
}

// BehindGate believes the gate at this address, one of FromSources, about who
// each of its requests is from (ADR 0029). A request of its that does not say
// so exactly is refused, and nobody else is ever believed.
func BehindGate(gate netip.Addr) Option {
	return func(l *Lab) error {
		if !gate.IsValid() || gate.Is4In6() || l.gate.IsValid() {
			return errRefused
		}
		l.gate, l.people = gate, ingress.NewPeople()
		return nil
	}
}

// originHost checks an exact https origin and returns the Host a browser
// sends with it: the host and the port, or the host alone on port 443. A
// loopback origin is numeric. An exposed one is a numeric global-unicast
// address or a canonical DNS name that no URL parser would read as an IPv4
// address, never localhost.
func originHost(origin string, exposed bool) (string, bool) {
	host, ok := ingress.OriginHost(origin)
	if !ok {
		return "", false
	}
	if ip, e := netip.ParseAddr(host); e == nil {
		if ip.Zone() != "" || ip.String() != host || ip.Is4In6() || ip.IsLoopback() == exposed || exposed && !ip.IsGlobalUnicast() {
			return "", false
		}
	} else if !exposed || !ingress.Name(host) {
		return "", false
	}
	return strings.TrimPrefix(origin, "https://"), true
}

func NewLab(origin string, accounts []Account, options ...Option) (*Lab, error) {
	l := &Lab{origin: origin, accounts: make(map[string]*account), sessions: make(map[[32]byte]*session), attempts: make(map[string]*window), refusals: make(map[refusalKey]*refusalCount), passkeySignIns: make(map[[32]byte]passkeyWaiting),
		derive: make(chan struct{}, 2), now: time.Now, stop: make(chan struct{}), done: make(chan struct{})}
	for _, option := range options {
		if option == nil || option(l) != nil {
			return nil, errRefused
		}
	}
	host, ok := originHost(origin, l.sources != nil)
	if !ok || l.gate.IsValid() && !ingress.Allowed(l.sources, l.gate) || len(accounts) == 0 || len(accounts) > 256 {
		return nil, errRefused
	}
	l.host = host
	for _, a := range accounts {
		if !usernameInput(a.Username) || !a.Password.valid() || l.accounts[a.Username] != nil {
			return nil, errRefused
		}
		l.accounts[a.Username] = &account{password: a.Password, revision: 1}
	}
	l.dummy = accounts[0].Password // same fixed KDF cost for nonexistent accounts
	if _, err := rand.Read(l.csrfKey[:]); err != nil {
		return nil, errRefused
	}
	go l.expirer()
	return l, nil
}

func (l *Lab) expirer() {
	defer close(l.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-l.stop:
			return
		case <-ticker.C:
			l.mu.Lock()
			if l.store != nil {
				names := make(map[string]bool)
				for _, s := range l.sessions {
					names[s.username] = true
				}
				for name := range names {
					l.refreshLocked(name)
				}
			}
			l.sweepLocked()
			l.flushRefusalsLocked(false)
			l.dailyReleaseLocked()
			// Access that reached its end (ADR 0016): its sessions end now,
			// and its people are taken off the account.
			l.accessEndsLocked()
			// Requests nobody answered in time expire (ADR 0019).
			l.requestsDueLocked()
			l.scheduledBackupLocked()
			// Alerts from what Activity recorded (ADR 0024).
			l.alertsDueLocked()
			l.mu.Unlock()
		}
	}
}

func (l *Lab) Close() error {
	l.mu.Lock()
	if !l.closed {
		l.closed = true
		close(l.stop)
		for id := range l.sessions {
			l.endLocked(id, nil) // the gateway is stopping: no reason to give
		}
		l.flushRefusalsLocked(true)
	}
	l.mu.Unlock()
	<-l.done
	l.background.Wait()
	return nil
}

func (l *Lab) forgetLocked(id [32]byte) { l.endLocked(id, terminalweb.ReasonSignedOut) }

// endLocked ends a sign-in and every remote session in it; cause tells their
// pages why.
func (l *Lab) endLocked(id [32]byte, cause error) {
	if s := l.sessions[id]; s != nil {
		l.endedLocked(s, cause)
		s.cancel(cause)
		delete(l.sessions, id)
	}
	l.sweepRemotesLocked()
}

// ranOut is why a session is over by its own time limits, or nil while it has
// time left.
func (l *Lab) ranOut(s *session, now time.Time) error {
	switch {
	case !now.Before(s.last.Add(idleLife)):
		return terminalweb.ReasonIdle
	case !now.Before(s.created.Add(absoluteLife)):
		return terminalweb.ReasonExpired
	case l.store != nil && s.stage != "ready" && !now.Before(s.challengeEnd):
		return terminalweb.ReasonSignedOut
	}
	return nil
}

func (l *Lab) sweepLocked() {
	now := l.now()
	for id, s := range l.sessions {
		if cause := l.ranOut(s, now); cause != nil {
			l.endLocked(id, cause)
		}
	}
	for key, w := range l.attempts {
		if now.Sub(w.start) >= time.Minute {
			delete(l.attempts, key)
		}
	}
	l.sweepPasskeysLocked(now)
	l.sweepRemotesLocked()
}

func token() (string, error) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", errRefused
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}
func tokenID(raw string) ([32]byte, bool) {
	if len(raw) != 43 {
		return [32]byte{}, false
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(raw)
	if err != nil || len(data) != 32 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(raw)), true
}
func (l *Lab) csrf(id [32]byte) string {
	h := hmac.New(sha256.New, l.csrfKey[:])
	_, _ = h.Write(id[:])
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// Per-minute attempt budgets. Each key is one purpose for one account; there
// is deliberately no window shared across accounts or purposes, so one caller
// exhausting a key cannot lock every user out of login, MFA or their own open
// sessions. Argon2id CPU stays bounded separately by the two derive slots.
const (
	loginAttempts    = 5  // per submitted username, registered or not (on an exposed lab, per source), or per known browser
	factorAttempts   = 5  // per account; the store keeps its own durable budget
	reauthAttempts   = 5  // per account, separate from unauthenticated login
	passwordAttempts = 5  // per account
	remoteAttempts   = 20 // connection opens per account
	setupAttempts    = 5  // the single pre-initialization bootstrap
	// Per submitted username on an exposed lab, across all sources. The name
	// is otherwise counted per source, so one source cannot keep its holder
	// from signing in elsewhere; this ceiling keeps many sources slow too.
	loginNameAttempts = 30
	// Per client source (an IPv4 address or IPv6 /64) on an exposed lab, across
	// every name it tries; loopback labs have one shared source and skip it.
	// Invite and reset codes have a count of their own of this size.
	sourceAttempts = 30
	// Only login and invite claims create attacker-chosen keys, and only after
	// taking a derive slot, so creation is bounded by KDF throughput far below
	// this ceiling. Only complete sign-ins make known browsers.
	maxAttemptKeys = 8192
)

func (l *Lab) attemptLocked(key string, limit int) bool {
	now := l.now()
	w := l.attempts[key]
	if w == nil {
		if len(l.attempts) >= maxAttemptKeys {
			return false // refuse rather than evict another account's counter
		}
		w = &window{}
		l.attempts[key] = w
	}
	return w.allow(now, limit)
}

// slotWait is how long a request waits for one of the two derivation slots.
// Two Argon2id or bcrypt derivations at a time bound memory and CPU; a third
// person signing in or connecting at the same moment waits a fraction of a
// second for one to end instead of being refused.
const slotWait = 5 * time.Second

// slot takes one of the two derivation slots, waiting at most slotWait, and
// never while ctx is done. Callers never hold l.mu.
func (l *Lab) slot(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	select {
	case l.derive <- struct{}{}:
		return true
	default:
	}
	wait := time.NewTimer(slotWait)
	defer wait.Stop()
	select {
	case l.derive <- struct{}{}:
		return true
	case <-ctx.Done():
		return false
	case <-wait.C:
		return false
	}
}

// addressAllowedLocked counts one attempt to sign in against the address it
// comes from. A loopback lab has one address for everybody and counts none.
func (l *Lab) addressAllowedLocked(source string) bool {
	return source == "" || l.attemptLocked("source:"+source, sourceAttempts)
}

// nameAllowedLocked counts one attempt to sign in as name: from this address,
// and then across all of them.
func (l *Lab) nameAllowedLocked(source, name string) bool {
	if source == "" {
		return l.attemptLocked("login:"+name, loginAttempts)
	}
	return l.attemptLocked("login:"+name+"@"+source, loginAttempts) && l.attemptLocked("login:"+name, loginNameAttempts)
}

func (l *Lab) login(ctx context.Context, username, password, previous string) (string, error) {
	return l.loginFrom(ctx, "", "", username, password, previous)
}

// loginFrom checks a password that came from an address (source) and a
// browser (its browserCookie, if any).
func (l *Lab) loginFrom(ctx context.Context, source, browser, username, password, previous string) (string, error) {
	// Take a derive slot before recording the attempt: refused-for-capacity
	// requests then create no per-name state, so attacker-chosen names can
	// only be added at Argon2id speed.
	if !l.slot(ctx) {
		return "", errLimited
	}
	defer func() { <-l.derive }()
	l.mu.Lock()
	// Unknown and registered names share the same policy. Separate unknown-user
	// buckets would expose account existence through different 429 responses.
	// A browser this person signed in with before counts on its own (ADR
	// 0028). Any other counts against its address first, so a refused address
	// creates no per-name counter, and then against the name.
	allowed := !l.closed
	if own := l.knownBrowserLocked(browser); allowed && own.key != "" && own.name == username {
		allowed = l.attemptLocked(own.key, loginAttempts)
	} else if allowed {
		allowed = l.addressAllowedLocked(source) && l.nameAllowedLocked(source, username)
	}
	if !allowed {
		l.mu.Unlock()
		return "", errLimited
	}
	if l.store != nil {
		l.refreshLocked(username)
	}
	a := l.accounts[username]
	hash, revision := l.dummy, uint64(0)
	if a != nil {
		hash, revision = a.password, a.revision
	}
	oldID, oldValid := tokenID(previous)
	oldSession := l.sessions[oldID]
	l.mu.Unlock()
	valid := hash.verify(password)
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.store != nil {
		l.refreshLocked(username)
	}
	// The browser's earlier session ended while the password was checked: by
	// signing out or a change to its account, which this sign-in must not
	// outrun, or by its own time limits, which are no reason to refuse.
	overtaken := oldValid && oldSession != nil && l.sessions[oldID] != oldSession && l.ranOut(oldSession, l.now()) == nil
	if !valid || a == nil || a.disabled || a.invited || a.passkeysOnly || a.revision != revision || l.closed || ctx.Err() != nil || overtaken {
		// A refusal for an account is counted for the activity record; a name
		// that is no account is counted without it, since it may be a password.
		owner, step := "", "password"
		if a != nil && l.store != nil {
			owner = a.id
		}
		// The right password of a person with Passkeys only gets a wrong
		// one's answer, so it confirms nothing to whoever typed it. The
		// record tells administrators it was right: someone knows it.
		if valid && a != nil && a.passkeysOnly && !a.disabled && !a.invited {
			step = "passkeys-only"
		}
		l.refusedLocked(owner, source, step)
		return "", errRefused
	}
	return l.issueLocked(username, source, previous)
}

// noteLocked starts an entry for what s's person did, from where they signed in.
func (l *Lab) noteLocked(s *session, kind string) activityEntry {
	return activityEntry{Time: l.now().Unix(), Kind: kind, Actor: s.owner, Source: s.source}
}

// issueLocked starts a session for username from source (Lab.source), in place
// of the browser's previous one. Every entry about what the session does names
// source.
func (l *Lab) issueLocked(username, source, previous string) (string, error) {
	l.sweepLocked()
	a := l.accounts[username]
	if a == nil || a.disabled || l.closed {
		return "", errRefused
	}
	oldID, oldValid := tokenID(previous)
	count := 0
	for _, s := range l.sessions {
		if s.username == username {
			count++
		}
	}
	total := len(l.sessions)
	if oldValid && l.sessions[oldID] != nil {
		total--
		if l.sessions[oldID].username == username {
			count--
		}
	}
	if total >= 128 || count >= 8 {
		return "", errLimited // no silent eviction of another browser's session
	}
	raw, err := token()
	if err != nil {
		return "", errRefused
	}
	id, _ := tokenID(raw)
	if l.sessions[id] != nil {
		return "", errRefused
	}
	if oldValid {
		l.forgetLocked(oldID)
	}
	c, cancel := context.WithCancelCause(context.Background())
	s := &session{username: username, created: l.now(), last: l.now(), ctx: c, cancel: cancel, owner: a.id, revision: a.revision, source: source}
	if l.store != nil {
		s.stage = "enroll"
		if a.mfa {
			s.stage = "challenge"
		}
		s.challengeEnd = l.now().Add(5 * time.Minute)
	}
	l.sessions[id] = s
	return raw, nil
}

func (l *Lab) change(ctx context.Context, id [32]byte, current, replacement string) error {
	if !passwordInput(replacement) || current == replacement {
		return errRefused
	}
	l.mu.Lock()
	s := l.liveLocked(id, false)
	if s == nil || l.store != nil && l.readyLocked(id, true) != s {
		l.mu.Unlock()
		return errRefused
	}
	a := l.accounts[s.username]
	if !l.attemptLocked("password:"+s.username, passwordAttempts) {
		l.mu.Unlock()
		return errLimited
	}
	hash, revision := a.password, a.revision
	l.mu.Unlock()
	if !l.slot(ctx) {
		return errLimited
	}
	defer func() { <-l.derive }()
	if !hash.verify(current) {
		return errRefused
	}
	next, err := HashPassword(replacement)
	if err != nil {
		return errRefused
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.liveLocked(id, false) != s || a.revision != revision || ctx.Err() != nil || l.store != nil && l.readyLocked(id, true) != s {
		return errRefused
	}
	if l.store != nil {
		if l.store.replacePassword(a.id, revision, next, l.noteLocked(s, "password-changed")) != nil {
			return errRefused
		}
		l.refreshLocked(s.username)
		return nil
	}
	a.password, a.revision = next, a.revision+1
	for key, active := range l.sessions {
		if active.username == s.username {
			l.forgetLocked(key)
		}
	}
	return nil
}

func (l *Lab) liveLocked(id [32]byte, touch bool) *session {
	l.sweepLocked()
	s := l.sessions[id]
	if l.store != nil && s != nil {
		l.refreshLocked(s.username)
		s = l.sessions[id]
	}
	if l.closed || s == nil || l.accounts[s.username].disabled {
		return nil
	}
	if touch {
		s.last = l.now()
	}
	return s
}
