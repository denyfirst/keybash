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
	"strconv"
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

func (w *window) over(now time.Time) bool {
	return w.start.IsZero() || now.Sub(w.start) >= time.Minute
}

func (w *window) allow(now time.Time, limit int) bool {
	if w.over(now) {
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
	onceUntil     time.Time // until when a factor proved for one change alone allows it; see mayChangeFactors
	lastCode      bool      // it began with the person's last recovery code; see mayChangeFactors
	stepFailures  int       // wrong step-up codes in this session; see stepUpFailures
	source        string    // where the sign-in came from (Lab.source), for the activity record
	page          pageKey   // the browser page's own key, needed beside the cookie (ADR 0032)
	browser       string    // the known browser it began in (knownBrowser.key), while a code is owed
	wrongCodes    int       // wrong codes given in this sign-in, while one is owed (ADR 0033)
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
	strangers    map[string]*window           // keys that people who have not signed in choose; see tryLocked
	proofs       map[string]*window           // wrong passwords typed per server account, by its ID; see proofLeftLocked
	asks         map[string]*window           // requests for access sent per person, by their ID; see asksLeftLocked
	refusals     map[refusalKey]*refusalCount // refused sign-ins waiting to be recorded
	refused      refusalPace
	// Files operations whose entry the store did not take yet, and when it is
	// asked again; see filesLog.
	filesOwed  []owedFile
	filesRetry time.Time
	// Passkey sign-in challenges waiting, by their cookie's ID (ADR 0022).
	passkeySignIns map[[32]byte]passkeyWaiting
	record         recordState // whether the activity record's chains hold
	derive         chan struct{}
	queue          chan struct{} // strangers who wait for derive; see strangerSlot
	now            func() time.Time
	closed         bool
	stop, done     chan struct{}
	store          *Store
	remote         *remoteConfig
	sources        []netip.Prefix // nil: loopback clients only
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
	alert alertState
	// Keybash's own certificate (ADR 0037); see WebCertificate.
	certificate webCertificateState
	background  sync.WaitGroup
	// Sessions whose start is recorded and whose end is not yet, and what a
	// stop waits on for the last of them; see Close. running: see Started.
	recorded int
	ended    chan struct{}
	running  bool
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
	l := &Lab{origin: origin, accounts: make(map[string]*account), sessions: make(map[[32]byte]*session), attempts: make(map[string]*window), strangers: make(map[string]*window), refusals: make(map[refusalKey]*refusalCount), passkeySignIns: make(map[[32]byte]passkeyWaiting),
		record: recordState{turn: make(chan struct{}, 1)}, derive: make(chan struct{}, 2), queue: make(chan struct{}, maxStrangersWaiting), now: time.Now, stop: make(chan struct{}), done: make(chan struct{})}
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
			l.everySecondLocked()
			l.mu.Unlock()
		}
	}
}

// everySecondLocked does what time alone brings: sessions that ran out, access
// and requests that reached their end, the daily check, scheduled copies, and
// then the alerts for what all of it recorded.
func (l *Lab) everySecondLocked() {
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
	l.filesOwedLocked()
	l.dailyReleaseLocked()
	// Access that reached its end (ADR 0016): its sessions end now, and its
	// people are taken off the account.
	l.accessEndsLocked()
	// Requests nobody answered in time expire (ADR 0019).
	l.requestsDueLocked()
	l.scheduledBackupLocked()
	l.recordDueLocked()
	// Keybash's own certificate: a new one is taken, an old one told of (ADR 0037).
	l.certificateDueLocked()
	// Alerts from what Activity recorded (ADR 0024).
	l.alertsDueLocked()
	l.lastWordsDueLocked()
}

func (l *Lab) Close() error {
	l.mu.Lock()
	first, wait := !l.closed, (chan struct{})(nil)
	if first {
		l.closed = true
		close(l.stop)
		for id := range l.sessions {
			l.endLocked(id, nil) // the gateway is stopping: no reason to give
		}
		l.flushRefusalsLocked(true)
		if l.recorded > 0 {
			l.ended = make(chan struct{})
			wait = l.ended
		}
	}
	l.mu.Unlock()
	if wait != nil {
		// Every terminal, desktop and Files session writes its own end, before
		// the store closes under it.
		limit := time.NewTimer(endsWithin)
		select {
		case <-wait:
		case <-limit.C:
		}
		limit.Stop()
	}
	<-l.done
	l.background.Wait()
	if first {
		l.stopped()
	}
	return nil
}

// endsWithin is how long a stop waits for the ends of the open sessions; the
// gateway's unit gives a stop ten seconds in all.
const endsWithin = 4 * time.Second

// Started records that Keybash runs from now on, and Close that it stopped.
// The program says it once it is about to serve people.
func (l *Lab) Started() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.store == nil || l.closed || l.running {
		return errRefused
	}
	now := l.now()
	e := l.store.runs(true, activityEntry{Time: now.Unix(), Kind: "keybash-started"}, now)
	l.running = e == nil
	return e
}

func (l *Lab) stopped() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.running {
		return
	}
	l.running = false
	now := l.now()
	note := activityEntry{Time: now.Unix(), Kind: "keybash-stopped"}
	if l.recorded > 0 {
		note.Detail = map[string]string{"sessions": strconv.Itoa(l.recorded)}
	}
	_ = l.store.runs(false, note, now)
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
	for _, counts := range []map[string]*window{l.attempts, l.strangers} {
		for key, w := range counts {
			if w.over(now) {
				delete(counts, key)
			}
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
// exhausting a key cannot lock every user out of login or their own open
// sessions. Argon2id CPU stays bounded separately by the two derive slots. The
// codes of a sign-in have a count of their own, in the store (wrongCodes).
const (
	loginAttempts    = 5  // per submitted username, registered or not (on an exposed lab, per source), or per known browser
	reauthAttempts   = 5  // per account, separate from unauthenticated login
	passwordAttempts = 5  // per account
	remoteAttempts   = 20 // connection opens per account
	// Per submitted username on an exposed lab, across all sources. The name
	// is otherwise counted per source, so one source cannot keep its holder
	// from signing in elsewhere; this ceiling keeps many sources slow too.
	loginNameAttempts = 30
	// Per client source (an IPv4 address or IPv6 /64) on an exposed lab, across
	// every name it tries; loopback labs have one shared source and skip it.
	// Invite and reset codes have a count of their own of this size.
	sourceAttempts = 30
	// Of people who are signed in, a few for each account, and of known browsers,
	// which only complete sign-ins make.
	maxAttemptKeys = 8192
	// Names and addresses, which whoever has not signed in chooses. A key is
	// made only for a request that then derives a password (or comes with a
	// passkey challenge of its own address), so two slots do not fill this in a
	// minute. Were it full, those signed in and known browsers would not notice.
	maxStrangerKeys = 16384
)

// attemptLocked counts one attempt of somebody signed in, or of a known
// browser.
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

// try is one count that a request of somebody who has not signed in goes to.
type try struct {
	key   string
	limit int
}

// leftLocked reports whether each of tries has one left, and room to count it.
func (l *Lab) leftLocked(tries []try) bool {
	now, made := l.now(), 0
	for _, t := range tries {
		if w := l.strangers[t.key]; w == nil {
			made++
		} else if !w.over(now) && w.count >= t.limit {
			return false
		}
	}
	return len(l.strangers)+made <= maxStrangerKeys // refuse rather than evict another's counter
}

// tryLocked counts one attempt under each of tries, or under none: a request
// that is refused leaves nothing behind.
func (l *Lab) tryLocked(tries []try) bool {
	if !l.leftLocked(tries) {
		return false
	}
	for _, t := range tries {
		w := l.strangers[t.key]
		if w == nil {
			w = &window{}
			l.strangers[t.key] = w
		}
		w.allow(l.now(), t.limit)
	}
	return true
}

// addressTries counts attempts to sign in against the address they come from.
// A loopback lab has one address for everybody and counts none.
func addressTries(source string) []try {
	if source == "" {
		return nil
	}
	return []try{{"source:" + source, sourceAttempts}}
}

// nameTries counts attempts to sign in as name: from this address, and across
// all of them.
func nameTries(source, name string) []try {
	if source == "" {
		return []try{{"login:" + name, loginAttempts}}
	}
	return []try{{"login:" + name + "@" + source, loginAttempts}, {"login:" + name, loginNameAttempts}}
}

// slotWait is how long a request waits for one of the two derivation slots.
// Two Argon2id or bcrypt derivations at a time bound memory and CPU; a third
// person signing in or connecting at the same moment waits a fraction of a
// second for one to end instead of being refused.
const slotWait = 5 * time.Second

// maxStrangersWaiting is how many requests of people who have not signed in
// wait for a slot at once; one more is told to come back. A known browser, or
// somebody signed in, then waits behind these at most, about two seconds,
// however many others ask.
const maxStrangersWaiting = 32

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

// strangerSlot is slot for somebody who has not signed in, in a browser nobody
// knows.
func (l *Lab) strangerSlot(ctx context.Context) bool {
	select {
	case l.queue <- struct{}{}:
	default:
		return false
	}
	defer func() { <-l.queue }()
	return l.slot(ctx)
}

// loginFrom checks a password that came from an address (source) and a
// browser: its page key, and its browserCookie, if any.
func (l *Lab) loginFrom(ctx context.Context, source string, page pageKey, browser, username, password, previous string) (string, error) {
	// Unknown and registered names share the same policy. Separate unknown-user
	// buckets would expose account existence through different 429 responses.
	// A browser this person signed in with before counts on its own (ADR
	// 0028). Any other counts against its address and the name.
	tries, known := append(addressTries(source), nameTries(source, username)...), ""
	l.mu.Lock()
	if own := l.knownBrowserLocked(browser, page); own.key != "" && own.name == username {
		known = own.key
	}
	left := known != "" || l.leftLocked(tries)
	l.mu.Unlock()
	// An attempt that would be refused takes no slot, and one that gets no slot
	// is not counted: names somebody makes up are added only at Argon2id speed.
	if !left || known != "" && !l.slot(ctx) || known == "" && !l.strangerSlot(ctx) {
		return "", errLimited
	}
	defer func() { <-l.derive }()
	l.mu.Lock()
	allowed := !l.closed
	if allowed && known != "" {
		allowed = l.attemptLocked(known, loginAttempts)
	} else if allowed {
		allowed = l.tryLocked(tries)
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
	oldID, oldSession := l.previousLocked(previous, page)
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
	overtaken := oldSession != nil && l.sessions[oldID] != oldSession && l.ranOut(oldSession, l.now()) == nil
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
	return l.issueLocked(newSession{username: username, source: source, page: page, previous: previous, browser: known})
}

// noteLocked starts an entry for what s's person did, from where they signed in.
func (l *Lab) noteLocked(s *session, kind string) activityEntry {
	return activityEntry{Time: l.now().Unix(), Kind: kind, Actor: s.owner, Source: s.source}
}

// newSession is what a session starts with.
type newSession struct {
	username string
	source   string  // where they sign in from (Lab.source); every entry about what the session does names it
	page     pageKey // the only page key that ever uses it
	previous string  // the browser's earlier cookie: its session ends
	// complete: every factor was proved. Otherwise it is a sign-in that still
	// owes a code, or a first phone, for five minutes at most.
	complete bool
	fresh    time.Time // until when that proof is fresh
	began    time.Time // when the sign-in it goes on with began; zero: now
	// Of a sign-in that owes a code: the known browser it is in
	// (knownBrowser.key), or whether the setup code was proved.
	browser     string
	setupProved bool
	lastCode    bool // session.lastCode
}

const (
	maxSessions    = 128 // complete ones, of everybody
	maxOwnSessions = 8   // complete ones of one person
	maxOwing       = 8   // of one person, that still owe a code; see makeRoomLocked
)

// owes reports whether s only proved a password, an invite or the bootstrap
// code so far. Replacing a phone happens inside a complete sign-in.
func (l *Lab) owes(s *session) bool { return l.store != nil && s.stage != "ready" && !s.replacing }

// vouched: more than the password speaks for it, a known browser's mark or the
// administrator's setup code.
func (s *session) vouched() bool { return s.browser != "" || s.setupProved }

// roomLocked reports whether username may have one more complete session, with
// old, if any, gone. No other browser's session ends to make room for it.
// Whatever a sign-in changes or uses up on its way waits for this answer.
func (l *Lab) roomLocked(username string, old *session) bool {
	own, all := l.placesLocked(username, old)
	return all < maxSessions && own < maxOwnSessions
}

// roomAfterLocked is roomLocked for a change that ends every session username
// has.
func (l *Lab) roomAfterLocked(username string, old *session) bool {
	own, all := l.placesLocked(username, old)
	return all-own < maxSessions
}

// placesLocked counts the complete sessions of username, and of everybody.
func (l *Lab) placesLocked(username string, old *session) (own, all int) {
	for _, s := range l.sessions {
		if s == old || l.owes(s) {
			continue
		}
		all++
		if s.username == username {
			own++
		}
	}
	return own, all
}

// makeRoomLocked ends the oldest of username's sign-ins that owe a code when
// there are maxOwing already. They take no complete session's place, and one
// more is never refused, or eight of them would keep the person out for as long
// as somebody who knows the password begins new ones (ADR 0033). The vouched
// ones give way only to one another, never to someone who has the password
// alone.
func (l *Lab) makeRoomLocked(username string, vouched bool) {
	for {
		var first *session
		var oldest [32]byte
		waiting := 0
		for id, s := range l.sessions {
			if s.username != username || !l.owes(s) || s.vouched() != vouched {
				continue
			}
			if waiting++; first == nil || s.created.Before(first.created) {
				first, oldest = s, id
			}
		}
		if waiting < maxOwing {
			return
		}
		l.forgetLocked(oldest)
	}
}

// issueLocked starts the session n in place of the browser's previous one.
func (l *Lab) issueLocked(n newSession) (string, error) {
	l.sweepLocked()
	a := l.accounts[n.username]
	if a == nil || a.disabled || l.closed || n.page == (pageKey{}) {
		return "", errRefused
	}
	oldID, old := l.previousLocked(n.previous, n.page)
	if !l.roomLocked(n.username, old) {
		return "", errPlaces // no silent eviction of another browser's session
	}
	raw, err := token()
	if err != nil {
		return "", errRefused
	}
	id, _ := tokenID(raw)
	if l.sessions[id] != nil {
		return "", errRefused
	}
	if old != nil {
		l.forgetLocked(oldID)
	}
	now := l.now()
	c, cancel := context.WithCancelCause(context.Background())
	s := &session{username: n.username, created: now, last: now, ctx: c, cancel: cancel, owner: a.id, revision: a.revision, source: n.source, page: n.page}
	switch {
	case l.store == nil:
	case n.complete:
		s.stage, s.reauthUntil, s.lastCode = "ready", n.fresh, n.lastCode
		if !n.began.IsZero() {
			s.created = n.began
		}
	default:
		s.stage = "enroll"
		if a.mfa {
			s.stage = "challenge"
		}
		s.browser, s.setupProved = n.browser, n.setupProved
		s.challengeEnd = now.Add(5 * time.Minute)
		l.makeRoomLocked(n.username, s.vouched())
	}
	l.sessions[id] = s
	return raw, nil
}

func (l *Lab) change(ctx context.Context, id [32]byte, current, replacement string) error {
	if !passwordInput(replacement) || current == replacement {
		return errRefused
	}
	l.mu.Lock()
	s := l.liveLocked(id)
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
	if l.liveLocked(id) != s || a.revision != revision || ctx.Err() != nil || l.store != nil && l.readyLocked(id, true) != s {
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

func (l *Lab) liveLocked(id [32]byte) *session {
	l.sweepLocked()
	s := l.sessions[id]
	if l.store != nil && s != nil {
		l.refreshLocked(s.username)
		s = l.sessions[id]
	}
	if l.closed || s == nil || l.accounts[s.username].disabled {
		return nil
	}
	return s
}
