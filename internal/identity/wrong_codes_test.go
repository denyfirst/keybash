package identity

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

func testBrowser(n int) string { return fmt.Sprintf("%s%032x", browserKeyStart, n) }

// Four wrong codes hold nobody up; from the fifth each next one waits twice as
// long, a day at most.
func TestEachWrongCodeWaitsTwiceAsLong(t *testing.T) {
	for count, want := range map[int]time.Duration{0: 0, 1: 0, 4: 0, 5: time.Minute, 6: 2 * time.Minute, 10: 32 * time.Minute, 15: 1024 * time.Minute, 16: 24 * time.Hour, 17: 24 * time.Hour, 1000: 24 * time.Hour} {
		if got := codeWait(count); got != want {
			t.Errorf("after %d wrong codes the next waits %s, want %s", count, got, want)
		}
	}
	now := time.Unix(1_800_000_000, 0)
	var w wrongCodes
	for range mostWrong + 10 {
		w.add(now)
	}
	if w.Count != mostWrong || w.held(now) != longestWait || w.held(now.Add(longestWait-time.Second)) != time.Second || w.held(now.Add(longestWait)) != 0 {
		t.Fatalf("the count went past its end or its wait: %+v", w)
	}
	// Only a whole day without a wrong code takes one off.
	for days, want := range []int{16, 15, 14} {
		at := now.Add(time.Duration(days) * codeRest)
		if w.left(at) != want || w.left(at.Add(codeRest-time.Second)) != want {
			t.Errorf("%d days later %d count, want %d", days, w.left(at), want)
		}
	}
	if w.left(now.Add(16*codeRest)) != 0 || w.left(now.Add(400*codeRest)) != 0 || w.left(now.Add(-time.Hour)) != mostWrong {
		t.Error("the count does not run out in its days, or runs out before them")
	}
}

// Whoever has the password and guesses at every moment they may, or rests first
// and then hurries, gets a handful of guesses the first day and about one a day
// after that. A code is right three times in a million.
func TestGuessesStayFew(t *testing.T) {
	start := time.Unix(1_800_000_000, 0)
	guesses := func(rest time.Duration, days int) int {
		var w wrongCodes
		n, now, end := 0, start, start.Add(time.Duration(days)*24*time.Hour)
		for now.Before(end) {
			if held := w.held(now); held > 0 {
				now = now.Add(held)
				continue
			}
			w.add(now)
			n++
			if w.Count == mostWrong {
				now = now.Add(rest)
			}
		}
		return n
	}
	if n := guesses(0, 1); n < freeCodes+1 || n > 16 {
		t.Errorf("%d guesses in the first day", n)
	}
	for rest := range 40 {
		if n := guesses(time.Duration(rest)*24*time.Hour, 365); n > 365+mostWrong {
			t.Errorf("%d guesses in a year, resting %d days", n, rest)
		}
	}
}

// wrong gives a wrong phone code in c's sign-in.
func (c *passkeyClient) wrong(status int) *http.Response {
	c.f.t.Helper()
	return c.expect("POST", "/api/mfa/verify", `{"code":"not-it"}`, status).Result()
}

// owing begins a sign-in as alice with her password, which owes a code.
func (c *passkeyClient) owing() {
	c.f.t.Helper()
	c.expect("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword}), 204)
	c.session("challenge")
}

func (f *passkeyLab) phone() string { return otpCode(f.t, f.seed, f.now.Unix()/30) }

func (f *passkeyLab) account() durableAccount { return mustLookup(f.t, f.s, "alice") }

func verifyBody(code string) string { return inputJSON(map[string]string{"code": code}) }

// After five wrong codes the next one is not read until its wait is over, from
// any browser alice is not known in and whatever sign-in it comes with, and a
// code that came too soon leaves nothing behind.
func TestWrongCodesMakeTheNextOneWait(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	f.advance(time.Minute)
	guesser := f.client("192.168.1.7:5000")
	guesser.owing()
	for range freeCodes + 1 {
		if after := guesser.wrong(401).Header.Get("Retry-After"); after != "" {
			t.Fatalf("a code that was read has Retry-After %q", after)
		}
	}
	before, recorded := f.account(), len(entries(t, f.s, activityFilter{}))
	check := func(what string, c *passkeyClient, code string, seconds int) {
		t.Helper()
		w := c.expect("POST", "/api/mfa/verify", verifyBody(code), 429)
		if got := w.Header().Get("Retry-After"); got != strconv.Itoa(seconds) {
			t.Errorf("%s: Retry-After %q, want %d", what, got, seconds)
		}
		if a := f.account(); a.wrongCodes != before.wrongCodes || a.LastCounter != before.LastCounter || a.Revision != before.Revision || len(entries(t, f.s, activityFilter{})) != recorded {
			t.Errorf("%s left something behind", what)
		}
	}
	start := time.Unix(before.Last, 0)
	*f.now = start.Add(time.Second)
	check("the right code, too soon", guesser, f.phone(), 59)
	check("one more wrong code", guesser, "000000", 59)
	check("a wrong recovery code", guesser, strings.Repeat("A", 22), 59)
	*f.now = start.Add(20*time.Second + 500*time.Millisecond)
	other := f.client("192.168.1.8:5000")
	other.owing()
	check("another sign-in from another address", other, f.phone(), 40)
	// The next one is read after its minute, and makes the one after it wait two.
	*f.now = start.Add(time.Minute)
	guesser.wrong(401)
	before, recorded = f.account(), len(entries(t, f.s, activityFilter{}))
	*f.now = start.Add(2 * time.Minute)
	check("the seventh", guesser, f.phone(), 60)
	*f.now = start.Add(3 * time.Minute)
	other.expect("POST", "/api/mfa/verify", verifyBody(f.phone()), 204)
	other.session("ready")
}

// Everybody's tries at once are still counted one by one.
func TestWrongCodesAtOnceAreAllCounted(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	a, now := f.account(), *f.now
	var read, held atomic.Int32
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			var wait waitError
			switch e := f.s.signInCode(a.ID, a.Revision, "not-it", codeTry{}, now); {
			case e == errRefused:
				read.Add(1)
			case errors.As(e, &wait):
				held.Add(1)
			}
		})
	}
	wg.Wait()
	if read.Load() != freeCodes+1 || held.Load() != 20-freeCodes-1 {
		t.Fatalf("%d codes were read and %d held", read.Load(), held.Load())
	}
}

// Somebody else's wrong codes are not the wait of a browser alice signed in
// with, nor are its own the wait of another.
func TestAKnownBrowserWaitsForItsOwnWrongCodesOnly(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	laptop, desk := f.client(gateAddress), f.client(gateAddress)
	laptop.signIn()
	desk.signIn()
	for _, c := range []*passkeyClient{laptop, desk} {
		delete(c.cookies, cookieName) // signed out; the browser stays known
	}
	f.advance(time.Minute)
	guesser := f.client(gateAddress)
	guesser.owing()
	for range freeCodes + 1 {
		guesser.wrong(401)
	}
	guesser.wrong(429)
	laptop.owing()
	for range freeCodes + 1 {
		laptop.wrong(401)
	}
	laptop.wrong(429)
	if a := f.account(); a.Count != freeCodes+1 || len(a.Browsers) != 1 || a.Browsers[0].Count != freeCodes+1 {
		t.Fatalf("the counts are %+v and %+v", a.wrongCodes, a.Browsers)
	}
	desk.owing()
	desk.expect("POST", "/api/mfa/verify", verifyBody(f.phone()), 204)
	desk.session("ready")
	// Its mark counts only with its page's key, as everywhere (ADR 0032).
	copied := f.client(gateAddress)
	copied.cookies[browserCookie] = desk.cookies[browserCookie]
	f.advance(20 * time.Second)
	copied.owing()
	copied.wrong(429)
}

// A recovery code cannot be guessed, so the right one waits for nothing. It
// takes nobody else's wrong codes off the count.
func TestARecoveryCodeWaitsForNothing(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	f.advance(time.Minute)
	guesser := f.client("192.168.1.7:5000")
	guesser.owing()
	for range freeCodes + 1 {
		guesser.wrong(401)
	}
	own := f.client("192.168.1.8:5000")
	own.owing()
	own.expect("POST", "/api/mfa/verify", verifyBody(f.phone()), 429)
	own.expect("POST", "/api/mfa/verify", verifyBody(f.codes[0]), 204)
	own.session("ready")
	if a := f.account(); a.Count != freeCodes+1 || len(a.Recovery) != len(f.codes)-1 {
		t.Fatalf("%d wrong codes count and %d recovery codes are left", a.Count, len(a.Recovery))
	}
	guesser.wrong(429)
	// The same code again is a wrong one.
	other := f.client("192.168.1.9:5000")
	other.owing()
	other.expect("POST", "/api/mfa/verify", verifyBody(f.codes[0]), 429)
	f.advance(time.Minute)
	other.expect("POST", "/api/mfa/verify", verifyBody(f.codes[0]), 401)
}

// A complete sign-in takes back what it got wrong itself, and nothing that
// came from anywhere else.
func TestASignInTakesBackItsOwnMistakes(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	f.advance(time.Minute)
	guesser := f.client("192.168.1.7:5000")
	guesser.owing()
	guesser.wrong(401)
	guesser.wrong(401)
	own := f.client("192.168.1.8:5000")
	own.owing()
	own.wrong(401)
	own.wrong(401)
	own.expect("POST", "/api/mfa/verify", verifyBody(f.phone()), 204)
	if a := f.account(); a.Count != 2 {
		t.Fatalf("%d wrong codes count, want the other browser's two", a.Count)
	}
	// In a browser she is known in, its own count is gone altogether.
	delete(own.cookies, cookieName)
	f.advance(time.Minute)
	own.owing()
	own.wrong(401)
	if a := f.account(); a.Count != 2 || len(a.Browsers) != 1 {
		t.Fatalf("a known browser's wrong code counts elsewhere: %+v, %+v", a.wrongCodes, a.Browsers)
	}
	own.expect("POST", "/api/mfa/verify", verifyBody(f.phone()), 204)
	if a := f.account(); a.Count != 2 || a.Browsers != nil {
		t.Fatalf("a known browser's count outlived its sign-in: %+v, %+v", a.wrongCodes, a.Browsers)
	}
}

// Confirming a change inside a sign-in counts nowhere else: five wrong codes
// end that sign-in, and nobody's next one waits.
func TestWrongConfirmationsHoldNoSignIn(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client("192.168.1.7:5000")
	own.signIn()
	for range stepUpFailures {
		own.expect("POST", "/api/reauth", verifyBody("000000"), 401)
	}
	own.expect("GET", "/api/session", "", 401)
	if a := f.account(); a.Count != 0 || a.Browsers != nil {
		t.Fatalf("wrong confirmations count at sign-in: %+v, %+v", a.wrongCodes, a.Browsers)
	}
	f.advance(time.Minute)
	f.client("192.168.1.8:5000").signIn()
	// Nor does somebody else's guessing keep an open sign-in from confirming.
	own.signIn()
	guesser := f.client("192.168.1.9:5000")
	guesser.owing()
	for range freeCodes + 1 {
		guesser.wrong(401)
	}
	f.advance(31 * time.Second)
	own.expect("POST", "/api/reauth", verifyBody(f.phone()), 204)
}

// A new password makes what was guessed beside the old one worthless, so every
// way to set one begins the counts again. Nothing else does.
func TestOnlyANewPasswordForgetsWrongCodes(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Now()
	enrollFixture(t, s, "alice", now)
	hash, e := HashPassword(nextPassword)
	if e != nil {
		t.Fatal("no hash")
	}
	counted := func() durableAccount {
		t.Helper()
		a := mustLookup(t, s, "alice")
		a.wrongCodes, a.Browsers = wrongCodes{9, now.Unix()}, []browserCodes{{testBrowser(1), wrongCodes{2, now.Unix()}}}
		if s.update(func(tx *bolt.Tx) error { return s.saveAccount(tx, a) }) != nil {
			t.Fatal("fixture counts refused")
		}
		return a
	}
	kept := func(what string, want bool) {
		t.Helper()
		if a := mustLookup(t, s, "alice"); (a.Count == 9 && len(a.Browsers) == 1) != want || !want && (a.wrongCodes != wrongCodes{} || a.Browsers != nil) {
			t.Errorf("%s: %+v, %+v", what, a.wrongCodes, a.Browsers)
		}
	}
	a := counted()
	if _, e := s.regenerateRecovery(a.ID, a.Revision); e != nil {
		t.Fatal("recovery codes refused")
	}
	kept("new recovery codes", true)
	a = counted()
	seed, _ := newSeed()
	codes, e := s.enroll(a.ID, a.Revision, seed, otpCode(t, seed, now.Unix()/30), now, true)
	if e != nil {
		t.Fatal("a new phone refused")
	}
	kept("a new phone", true)
	a = counted()
	if s.replacePassword(a.ID, a.Revision, hash) != nil {
		t.Fatal("a new password refused")
	}
	kept("a new password", false)
	a = counted()
	give, code := passwordReset(now)
	if give(&a) != nil || s.update(func(tx *bolt.Tx) error { return s.saveAccount(tx, a) }) != nil {
		t.Fatal("no reset code")
	}
	kept("a reset code given", true)
	if s.resetPassword("alice", *code, codes[0], hash, now) != nil {
		t.Fatal("a reset refused")
	}
	kept("a password reset", false)
	counted()
	if _, e := s.RecoverAccount("alice", alicePassword, false, false); e != nil {
		t.Fatal("the console's recovery refused")
	}
	kept("the console's recovery", false)
}

// Counts live in the account's record: for eight known browsers at most, each
// until it runs out, and one more shares the count of every other browser.
func TestKnownBrowsersCountsAreBounded(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Now()
	a, _, _ := enrollFixture(t, s, "alice", now)
	try := func(browser string, at time.Time) {
		t.Helper()
		if e := s.signInCode(a.ID, a.Revision, "not-it", codeTry{browser: browser}, at); e != errRefused {
			t.Fatalf("a wrong code from %q: %v", browser, e)
		}
	}
	for i := range maxCodeBrowsers {
		try(testBrowser(i), now)
	}
	try(testBrowser(0), now)
	try("browser:ninth", now) // shares, so its key is never kept
	got := mustLookup(t, s, "alice")
	if got.Count != 1 || len(got.Browsers) != maxCodeBrowsers || got.Browsers[0].Count != 2 {
		t.Fatalf("%+v, %+v", got.wrongCodes, got.Browsers)
	}
	try(testBrowser(20), now.Add(codeRest))
	if got = mustLookup(t, s, "alice"); len(got.Browsers) != 2 || !slices.ContainsFunc(got.Browsers, func(b browserCodes) bool { return b.Browser == testBrowser(20) }) {
		t.Fatalf("the counts that ran out were kept: %+v", got.Browsers)
	}
	// A made-up key is no browser's and is never written.
	if s.signInCode(a.ID, a.Revision, "not-it", codeTry{browser: "browser:x"}, now.Add(codeRest)) == nil || len(mustLookup(t, s, "alice").Browsers) != 2 {
		t.Fatal("a key that is none was written")
	}
}

// A clock set back does not make a wait longer than it was.
func TestAClockSetBackMakesNoLongerWait(t *testing.T) {
	s, _, _ := bootstrapped(t)
	now := time.Unix(time.Now().Unix(), 0)
	a, seed, _ := enrollFixture(t, s, "alice", now)
	late := now.Add(300 * 24 * time.Hour)
	for range freeCodes + 1 {
		_ = s.signInCode(a.ID, a.Revision, "not-it", codeTry{}, late)
	}
	at := now.Add(time.Minute)
	var held waitError
	if e := s.signInCode(a.ID, a.Revision, otpCode(t, seed, at.Unix()/30), codeTry{}, at); !errors.As(e, &held) || held.left != time.Minute {
		t.Fatalf("after the clock was set back: %v, %s left", e, held.left)
	}
	at = at.Add(time.Minute)
	if e := s.signInCode(a.ID, a.Revision, otpCode(t, seed, at.Unix()/30), codeTry{}, at); e != nil {
		t.Fatalf("the wait never ended: %v", e)
	}
}

// A record from before the rule reads as it is, and one with nothing counted
// keeps the names it had.
func TestEarlierRecordsKeepTheirCounts(t *testing.T) {
	var a durableAccount
	if json.Unmarshal([]byte(`{"ID":"x","FactorWindow":1800000000,"FactorCount":5}`), &a) != nil || a.wrongCodes != (wrongCodes{5, 1800000000}) {
		t.Fatalf("an earlier count reads as %+v", a.wrongCodes)
	}
	plain, e := json.Marshal(durableAccount{})
	if e != nil || !strings.Contains(string(plain), `"FactorCount":0,"FactorWindow":0`) || strings.Contains(string(plain), "Browsers") || strings.Contains(string(plain), "PasswordResetWrong") {
		t.Fatalf("a record with nothing counted is %s", plain)
	}
}

// Whoever has the password alone can begin as many sign-ins as the limits let
// them, from many addresses: none takes the place of a sign-in with every
// factor, nor of one that more than the password speaks for.
func TestSignInsThatOweACodeKeepNobodyOut(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	known := f.client(gateAddress)
	known.signIn()
	delete(known.cookies, cookieName)
	f.advance(time.Minute)
	known.owing()
	flood := func(count int) {
		t.Helper()
		for i := range count {
			// Each from an address of its own, past the limits on guessing.
			f.l.mu.Lock()
			clear(f.l.strangers)
			f.l.mu.Unlock()
			f.client(fmt.Sprintf("192.168.1.%d:5000", 100+i)).owing()
			f.advance(time.Second)
		}
	}
	flood(maxOwing + 4)
	owing := func() (vouched, others int) {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		for _, s := range f.l.sessions {
			switch {
			case !f.l.owes(s):
			case s.vouched():
				vouched++
			default:
				others++
			}
		}
		return
	}
	if vouched, others := owing(); vouched != 1 || others != maxOwing {
		t.Fatalf("%d and %d sign-ins owe a code, want 1 and %d", vouched, others, maxOwing)
	}
	// Her own, in the browser she is known in, is still there.
	known.expect("POST", "/api/mfa/verify", verifyBody(f.phone()), 204)
	known.session("ready")
	// So is one she just began in a new browser: the oldest gave way to it.
	fresh := f.client("192.168.1.9:5000")
	fresh.owing()
	flood(maxOwing - 1)
	f.advance(31 * time.Second)
	fresh.expect("POST", "/api/mfa/verify", verifyBody(f.phone()), 204)
	fresh.session("ready")
	known.session("ready") // no complete sign-in ended for any of them
}

// Sign-ins that owe a code take none of the 128 places either, whoever's they
// are, a known browser's own ones give way to one another, and nobody's to
// somebody else's.
func TestSignInsThatOweACodeTakeNoPlace(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	alice := f.account()
	if _, _, e := f.s.inviteAccount(alice.ID, "bob", roleUser, alice.password(), *f.now); e != nil {
		t.Fatal("invite refused")
	}
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	f.l.refreshLocked("alice")
	f.l.refreshLocked("bob")
	start := func(n newSession) string {
		t.Helper()
		if n.page = testPage; n.username == "" {
			n.username = "alice"
		}
		raw, e := f.l.issueLocked(n)
		if e != nil {
			t.Fatalf("a session was refused: %v", e)
		}
		return raw
	}
	bobs := start(newSession{username: "bob"})
	*f.now = f.now.Add(time.Millisecond)
	first := start(newSession{browser: testBrowser(1)})
	for i := range 3 * maxOwing {
		*f.now = f.now.Add(time.Millisecond)
		start(newSession{browser: testBrowser(i)})
		start(newSession{})
	}
	if id, _ := tokenID(first); f.l.sessions[id] != nil || len(f.l.sessions) != 2*maxOwing+1 {
		t.Fatalf("%d sign-ins owe a code", len(f.l.sessions))
	}
	if id, _ := tokenID(bobs); f.l.sessions[id] == nil {
		t.Fatal("bob's sign-in gave way to alice's")
	}
	setup := start(newSession{setupProved: true})
	for range 2 * maxOwing {
		*f.now = f.now.Add(time.Millisecond)
		start(newSession{})
	}
	if id, _ := tokenID(setup); f.l.sessions[id] == nil {
		t.Fatal("a proved setup code gave way to a password alone")
	}
	for range maxOwnSessions {
		start(newSession{complete: true})
	}
	if _, e := f.l.issueLocked(newSession{username: "alice", page: testPage, complete: true}); e != errPlaces {
		t.Fatalf("a ninth complete session: %v", e)
	}
	if _, e := f.l.issueLocked(newSession{username: "alice", page: testPage}); e != errPlaces {
		t.Fatalf("a sign-in that could not end in a session: %v", e)
	}
}

// With no place left for a complete session, a right code is not used up.
func TestACodeIsNotSpentWithNoPlaceLeft(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.owing()
	f.l.mu.Lock()
	var last string
	for range maxOwnSessions {
		raw, e := f.l.issueLocked(newSession{username: "alice", page: testPage, complete: true})
		if e != nil {
			f.l.mu.Unlock()
			t.Fatal("fixture session refused")
		}
		last = raw
	}
	f.l.mu.Unlock()
	f.advance(31 * time.Second)
	code := f.phone()
	c.expect("POST", "/api/mfa/verify", verifyBody(code), http.StatusConflict)
	f.l.mu.Lock()
	id, _ := tokenID(last)
	f.l.forgetLocked(id)
	f.l.mu.Unlock()
	c.expect("POST", "/api/mfa/verify", verifyBody(code), 204)
	c.session("ready")
}

// New recovery codes, a new phone, a passkey removed and Passkeys only turned
// on each give the browser another cookie. None makes the sign-in longer than
// the eight hours it began with, and the cookie says no more than is left.
func TestAChangeNeverMakesASignInLonger(t *testing.T) {
	const late = 7 * time.Hour
	changes := map[string]func(*passkeyLab, *passkeyClient) *http.Response{
		"new recovery codes": func(f *passkeyLab, c *passkeyClient) *http.Response {
			c.provedOnce()
			response := c.expect("POST", "/api/mfa/recovery", "{}", 200).Result()
			c.session("ready")
			c.expect("POST", "/api/mfa/recovery", "{}", 428) // the next change asks for a code again
			return response
		},
		"a new phone": func(f *passkeyLab, c *passkeyClient) *http.Response {
			c.provedOnce()
			c.expect("POST", "/api/mfa/reset", "{}", 204)
			var seed struct{ Secret string }
			if json.Unmarshal(c.expect("POST", "/api/mfa/enrollment", "{}", 200).Body.Bytes(), &seed) != nil {
				f.t.Fatal("no seed")
			}
			return c.expect("POST", "/api/mfa/confirm", verifyBody(otpCode(f.t, seed.Secret, f.now.Unix()/30)), 200).Result()
		},
		"a passkey removed": func(f *passkeyLab, c *passkeyClient) *http.Response {
			p := newSoftPasskey(f.t, passkeyES256, false)
			c.add(p, "Laptop")
			return c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": passkeyText(p.id)}), 204).Result()
		},
		"Passkeys only": func(f *passkeyLab, c *passkeyClient) *http.Response {
			first, second := newSoftPasskey(f.t, passkeyES256, false), newSoftPasskey(f.t, passkeyES256, false)
			c.add(first, "Laptop")
			c.add(second, "Phone")
			return c.expect("POST", "/api/passkeys/only", onlyJSON(first.next(f.t, c.confirmOptions(), f.account().Handle), "on"), 204).Result()
		},
	}
	for what, change := range changes {
		t.Run(what, func(t *testing.T) {
			f := newPasskeyLab(t, passkeyOrigin)
			c := f.client("192.168.1.7:5000")
			c.signIn()
			began := *f.now
			for f.now.Before(began.Add(late)) {
				f.advance(10 * time.Minute)
				c.expect("POST", "/api/session/use", "{}", 204)
			}
			c.expect("POST", "/api/reauth", verifyBody(f.phone()), 204)
			f.advance(31 * time.Second)
			before := c.cookies[cookieName].Value
			response := change(f, c)
			left := began.Add(absoluteLife).Sub(*f.now)
			renewed := false
			for _, cookie := range response.Cookies() {
				if cookie.Name == cookieName {
					renewed = true
					if cookie.Value == before || cookie.MaxAge != int(left.Seconds()) {
						t.Errorf("another cookie for %d seconds with %s left", cookie.MaxAge, left)
					}
				}
			}
			if !renewed {
				t.Fatal("no new cookie")
			}
			c.session("ready")
			for f.now.Before(began.Add(absoluteLife - 10*time.Minute)) {
				f.advance(9 * time.Minute)
				c.expect("POST", "/api/session/use", "{}", 204)
			}
			f.advance(began.Add(absoluteLife - time.Second).Sub(*f.now))
			c.expect("POST", "/api/session/use", "{}", 204)
			f.advance(time.Second)
			c.expect("GET", "/api/session", "", 401)
		})
	}
}

// Wrong bootstrap codes, however many, never keep the right one waiting, and
// cost no derivation, on a new Keybash or a set up one: nothing counts them, so
// anybody could take both slots from the people who sign in.
func TestWrongBootstrapCodesHoldNobodyUp(t *testing.T) {
	s, _, _, code := custodyFixture(t)
	l, e := NewPersistent(passkeyOrigin, s, FromSources([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}))
	if e != nil {
		t.Fatal("persistent lab refused")
	}
	defer l.Close()
	now := time.Now()
	f := &passkeyLab{t: t, s: s, l: l, now: &now}
	send := func(code string, status int) {
		t.Helper()
		f.client("192.168.1.7:5000").expect("POST", "/api/bootstrap", inputJSON(map[string]string{"code": code, "username": "alice", "password": alicePassword}), status)
	}
	busy := func(does func()) {
		l.derive <- struct{}{}
		l.derive <- struct{}{}
		does()
		<-l.derive
		<-l.derive
	}
	busy(func() {
		for range 60 {
			send(strings.Repeat("A", 43), 401)
		}
	})
	send(code, 204)
	busy(func() { send(code, 401) }) // once
}

// The fifth wrong code in a row and each later one is recorded as such, and
// alerts: whoever gave it has the right password.
func TestTheFifthWrongCodeIsRecordedAndAlerts(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	f.advance(time.Minute)
	guesser := f.client("192.168.1.7:5000")
	guesser.owing()
	for range freeCodes + 1 {
		guesser.wrong(401)
	}
	f.advance(time.Minute)
	guesser.wrong(401)
	guesser.wrong(429)
	steps := map[string]int{}
	for _, e := range entries(t, f.s, activityFilter{}) {
		if e.Kind != "sign-in-refused" {
			continue
		}
		steps[e.Detail["step"]]++
		word, _ := alertOf(e)
		if e.ActorName != "alice" || e.Source != "192.168.1.7" || e.Detail["count"] != "1" || (word == "codes") != (e.Detail["step"] == "code-wait") {
			t.Errorf("recorded as %+v, alert %q", e, word)
		}
	}
	if len(steps) != 2 || steps["code"] != freeCodes || steps["code-wait"] != 2 {
		t.Fatalf("the refused codes are recorded as %v", steps)
	}
}

// Whether a code is the right one is asked before anything is counted, as often
// as anybody likes. A name nobody has takes as much work as one somebody has,
// so how soon the refusal comes says nothing of which names there are.
func TestCheckingACodeSaysNoName(t *testing.T) {
	s, _, _ := bootstrapped(t)
	alice, now := mustLookup(t, s, "alice"), time.Now()
	if _, _, e := s.inviteAccount(alice.ID, "bob", roleUser, alice.password(), now); e != nil {
		t.Fatal("invite refused")
	}
	wrong := strings.Repeat("A", 43)
	for kind, valid := range map[string]func(string, string, time.Time) bool{"invite": s.inviteValid, "reset": s.resetValid} {
		work := func(name string) float64 {
			return testing.AllocsPerRun(20, func() {
				if valid(name, wrong, now) {
					t.Errorf("a wrong %s code is right for %s", kind, name)
				}
			})
		}
		nobody, somebody := work("nobody"), min(work("alice"), work("bob"))
		if nobody < somebody*0.8 {
			t.Errorf("checking a wrong %s code takes %v for a name nobody has, %v for one somebody has", kind, nobody, somebody)
		}
	}
}
