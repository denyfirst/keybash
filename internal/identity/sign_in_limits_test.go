package identity

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"
)

// A password the rules refuse is refused before anything is counted, looked up
// or derived, so made-up names cost whoever makes them up a derivation each.
func TestAPasswordTheRulesRefuseIsCountedNowhere(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	// Nothing could be derived: a request that tried would wait.
	f.l.derive <- struct{}{}
	f.l.derive <- struct{}{}
	c := f.client(gateAddress)
	for i, password := range []string{"fourteen chars", "abcabcabcabcabcabc"} {
		name := fmt.Sprint("nobody-", i)
		c.expect("POST", "/api/invite", inputJSON(map[string]string{"username": name, "code": "x", "password": password}), 400)
		c.expect("POST", "/api/password-reset", inputJSON(map[string]string{"username": name, "code": "x", "factor": "000000", "password": password}), 400)
	}
	if newPasswordInput("fourteen chars") || !newPasswordInput("fifteen chars!!") {
		t.Fatal("the shortest password is another one")
	}
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	if len(f.l.strangers)+len(f.l.attempts) != 0 {
		t.Fatalf("%d counts were made", len(f.l.strangers)+len(f.l.attempts))
	}
	<-f.l.derive
	<-f.l.derive
}

// However many names and addresses strangers bring, whoever is signed in and
// whoever has a browser of theirs goes on.
func TestStrangersFillNobodyElsesCounts(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client(gateAddress)
	own.signIn()
	mark := own.cookies[browserCookie]
	f.advance(time.Minute)
	f.l.mu.Lock()
	clear(f.l.strangers) // what the sign-in counted
	for i := range maxStrangerKeys {
		f.l.strangers[fmt.Sprint("login:nobody-", i)] = &window{start: *f.now, count: 1}
	}
	f.l.mu.Unlock()
	if code := f.client("192.168.1.9:5000").password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("a full table took one more: %d", code)
	}
	own.expect("POST", "/api/reauth", verifyBody("000000"), 401) // read, not refused for being one more
	again := f.client(gateAddress)
	again.page, again.cookies[browserCookie] = own.page, mark
	if code := again.password("alice", alicePassword); code != http.StatusNoContent {
		t.Fatalf("strangers kept alice out of her own browser: %d", code)
	}
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	if len(f.l.strangers) != maxStrangerKeys {
		t.Fatalf("%d counts of strangers", len(f.l.strangers))
	}
}

// An attempt that is refused is counted under none of its keys, and takes no
// derivation slot from others: many addresses at one spent name add nothing.
func TestARefusedAttemptLeavesNothing(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	f.l.mu.Lock()
	for i := range loginNameAttempts {
		if !f.l.tryLocked(nameTries(fmt.Sprintf("192.168.1.%d", 20+i/loginAttempts), "alice")) {
			t.Fatal("her name was spent too early")
		}
	}
	before := len(f.l.strangers)
	f.l.mu.Unlock()
	f.l.derive <- struct{}{}
	f.l.derive <- struct{}{}
	began := time.Now()
	for i := range 40 {
		if code := f.client(fmt.Sprintf("192.168.1.%d:5000", 100+i)).password("alice", alicePassword); code != http.StatusTooManyRequests {
			t.Fatalf("attempt %d at a spent name answered %d", i, code)
		}
	}
	for range resetAttempts {
		f.l.mu.Lock()
		_ = f.l.tryLocked([]try{{"reset:alice", resetAttempts}})
		before = len(f.l.strangers)
		f.l.mu.Unlock()
	}
	f.client(gateAddress).expect("POST", "/api/password-reset", inputJSON(map[string]string{"username": "alice", "code": "x", "factor": "000000", "password": nextPassword}), http.StatusTooManyRequests)
	if time.Since(began) >= slotWait {
		t.Fatal("refused attempts waited for a derivation slot")
	}
	<-f.l.derive
	<-f.l.derive
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	if len(f.l.strangers) != before {
		t.Fatalf("refused attempts left %d counts", len(f.l.strangers)-before)
	}
}

// Attempts that began together are counted one by one as they get their
// derivation slot: those past the limit are refused there, and give it back.
func TestWhoeverIsRefusedInTheQueueGivesTheirSlotBack(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	const more = 3
	for what, limit := range map[string]int{"/api/session": loginAttempts, "/api/invite": inviteAttempts, "/api/password-reset": resetAttempts} {
		fields := map[string]string{"username": "nobody", "password": nextPassword}
		if what != "/api/session" {
			fields["code"] = "x"
		}
		if what == "/api/password-reset" {
			fields["factor"] = "000000"
		}
		body, answers := inputJSON(fields), make(chan int, limit+more)
		f.l.derive <- struct{}{}
		f.l.derive <- struct{}{}
		for range limit + more {
			c := f.client("192.168.1.50:5000")
			go func() { answers <- c.call("POST", what, body).Code }()
		}
		for deadline := time.Now().Add(slotWait / 2); len(f.l.queue) < limit+more; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: only %d wait", what, len(f.l.queue))
			}
		}
		<-f.l.derive
		<-f.l.derive
		got := map[int]int{}
		for range limit + more {
			got[<-answers]++
		}
		if got[http.StatusUnauthorized] != limit || got[http.StatusTooManyRequests] != more {
			t.Fatalf("%s: the answers were %v", what, got)
		}
		if held := len(f.l.derive); held != 0 {
			t.Fatalf("%s: %d derivation slots were kept", what, held)
		}
	}
}

// Whoever has a browser of theirs, or a right code, waits for a derivation
// behind a few strangers at most, and strangers past those are told at once to
// come back.
func TestAKnownBrowserWaitsBehindFewStrangers(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client(gateAddress)
	own.signIn()
	mark := own.cookies[browserCookie]
	var made struct{ Code string }
	if json.Unmarshal(own.expect("POST", "/api/users", inputJSON(map[string]string{"username": "dora", "role": "user"}), 200).Body.Bytes(), &made) != nil {
		t.Fatal("no invite")
	}
	f.advance(time.Minute)
	f.l.derive <- struct{}{}
	f.l.derive <- struct{}{}
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, maxStrangersWaiting+1)
	for i := range maxStrangersWaiting {
		go func() {
			_, e := f.l.loginFrom(ctx, fmt.Sprintf("192.168.1.%d", 100+i), testPage, "", fmt.Sprint("nobody-", i), bobPassword, "")
			ended <- e
		}()
	}
	for deadline := time.Now().Add(slotWait / 2); len(f.l.queue) < maxStrangersWaiting; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("only %d strangers wait", len(f.l.queue))
		}
	}
	began := time.Now()
	stranger := f.client("192.168.1.99:5000")
	if code := stranger.password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("one stranger more: %d", code)
	}
	stranger.expect("POST", "/api/invite", inputJSON(map[string]string{"username": "nobody", "code": "x", "password": nextPassword}), http.StatusTooManyRequests)
	if time.Since(began) >= slotWait/2 {
		t.Fatal("one stranger more waited")
	}
	known := make(chan error, 1)
	go func() {
		page, _ := tokenID(own.page)
		_, e := f.l.loginFrom(context.Background(), "192.168.1.1", pageKey(page), mark.Value, "alice", alicePassword, "")
		known <- e
	}()
	invited, dora := make(chan int, 1), f.client("192.168.1.98:5000")
	go func() {
		invited <- dora.call("POST", "/api/invite", inputJSON(map[string]string{"username": "dora", "code": made.Code, "password": nextPassword})).Code
	}()
	select {
	case e := <-known:
		t.Fatalf("a known browser did not wait with the others: %v", e)
	case code := <-invited:
		t.Fatalf("a right code did not wait with the others: %d", code)
	case <-time.After(50 * time.Millisecond):
	}
	stop() // the strangers go; what is left is the known browser and the code
	for range maxStrangersWaiting {
		if e := <-ended; e != errLimited {
			t.Fatalf("a stranger who went away: %v", e)
		}
	}
	<-f.l.derive
	if e := <-known; e != nil {
		t.Fatalf("strangers kept a known browser waiting: %v", e)
	}
	if code := <-invited; code != 204 {
		t.Fatalf("strangers kept a right code waiting: %d", code)
	}
	<-f.l.derive
	if len(f.l.queue) != 0 || len(f.l.derive) != 0 {
		t.Fatal("a place in the queue, or a slot, was not given back")
	}
}

// Passkey challenges that wait for strangers, from however many addresses,
// leave a known browser its own.
func TestStrangersLeaveAKnownBrowserItsPasskeyChallenge(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client(gateAddress)
	own.signIn()
	for i := range maxPasskeySignIns {
		f.client(fmt.Sprintf("192.168.1.%d:5000", 100+i/maxSourceSignIns)).signInOptions()
	}
	f.client("192.168.1.99:5000").expect("POST", "/api/passkey/sign-in/options", "{}", http.StatusTooManyRequests)
	own.signInOptions()
	// Known browsers fill only their own.
	f.advance(passkeySignInLife)
	f.l.mu.Lock()
	for i := range maxPasskeySignIns {
		var key [32]byte
		key[0], key[1] = byte(i), 1
		f.l.passkeySignIns[key] = passkeyWaiting{browser: testBrowser(i), end: f.now.Add(passkeySignInLife)}
	}
	f.l.mu.Unlock()
	own.expect("POST", "/api/passkey/sign-in/options", "{}", http.StatusTooManyRequests)
	f.client("192.168.1.99:5000").signInOptions()
}

// takePlaces takes every place for a complete sign-in, as somebody else's, and
// returns what gives one back. The gateway ends the sessions of an account that
// is not there once a second, so there is one.
func takePlaces(t *testing.T, l *Lab) (free func()) {
	t.Helper()
	if _, e := l.store.lookup("filler"); e != nil {
		if _, e := l.store.CreateAccount("filler", bobPassword); e != nil {
			t.Fatal("fixture account failed")
		}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now, first := l.now(), [32]byte{0xAB}
	for i := 0; l.roomAfterLocked("", nil); i++ {
		id := [32]byte{0xAB, byte(i)}
		c, cancel := context.WithCancelCause(context.Background())
		l.sessions[id] = &session{username: "filler", stage: "ready", created: now, last: now, ctx: c, cancel: cancel}
	}
	if !l.refreshLocked("filler") || l.roomAfterLocked("", nil) {
		t.Fatal("the places were given back at once")
	}
	return func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.forgetLocked(first)
	}
}

// With no place left nothing is changed, used up or recorded: the same step
// goes through once there is one.
func TestNoSignInStepChangesAnythingWithoutAPlace(t *testing.T) {
	recorded := func(s *Store) int { return len(entries(t, s, activityFilter{})) }
	refused := func(s *Store, what string, call func() int, free func(), status int) {
		t.Helper()
		before := recorded(s)
		if code := call(); code != http.StatusConflict {
			t.Fatalf("%s with no place left: %d", what, code)
		}
		if after := recorded(s); after != before {
			t.Fatalf("%s with no place left: %d new entries", what, after-before)
		}
		free()
		if code := call(); code != status {
			t.Fatalf("%s once a place was free: %d", what, code)
		}
	}
	t.Run("an invite and the first phone", func(t *testing.T) {
		f := adminFixture(t)
		var made struct{ ID, Code string }
		if json.Unmarshal(f.alice.expect("POST", "/api/users", inputJSON(map[string]string{"username": "dora", "role": "user"}), 200).Body.Bytes(), &made) != nil {
			t.Fatal("no invite")
		}
		dora := &custodyClient{t: t, l: f.l}
		claim := inputJSON(map[string]string{"username": "dora", "code": made.Code, "password": nextPassword})
		refused(f.store, "an invite", func() int { return dora.call("POST", "/api/invite", claim).Code }, takePlaces(t, f.l), 204)
		dora.session("enroll")
		var seed struct{ Secret string }
		if json.Unmarshal(dora.expect("POST", "/api/mfa/enrollment", "{}", 200).Body.Bytes(), &seed) != nil {
			t.Fatal("no seed")
		}
		confirm := verifyBody(otpCode(t, seed.Secret, f.now.Unix()/30))
		free := takePlaces(t, f.l)
		if a := mustLookup(t, f.store, "dora"); a.Seed != "" {
			t.Fatal("the phone is there already")
		}
		refused(f.store, "a first phone", func() int { return dora.call("POST", "/api/mfa/confirm", confirm).Code }, free, 200)
	})
	t.Run("a phone replaced inside a sign-in has its place", func(t *testing.T) {
		f := adminFixture(t)
		_ = takePlaces(t, f.l)
		f.alice.provedOnce()
		f.alice.expect("POST", "/api/mfa/reset", "{}", 204)
		_ = takePlaces(t, f.l)
		f.alice.session("enroll")
		var seed struct{ Secret string }
		if json.Unmarshal(f.alice.expect("POST", "/api/mfa/enrollment", "{}", 200).Body.Bytes(), &seed) != nil {
			t.Fatal("no seed")
		}
		f.alice.expect("POST", "/api/mfa/confirm", verifyBody(otpCode(t, seed.Secret, f.now.Unix()/30)), 200)
		f.alice.session("ready")
	})
	t.Run("a new password", func(t *testing.T) {
		f := adminFixture(t)
		f.person("bob", roleUser)
		bob := mustLookup(t, f.store, "bob")
		var made struct{ Code string }
		if json.Unmarshal(f.alice.expect("POST", "/api/users/"+bob.ID+"/password", "{}", 200).Body.Bytes(), &made) != nil {
			t.Fatal("no code")
		}
		f.advance(31 * time.Second)
		// Every session of the person's own ends with the change, so theirs are
		// places it leaves.
		f.l.mu.Lock()
		for id, s := range f.l.sessions {
			if s.username == "bob" {
				f.l.forgetLocked(id)
			}
		}
		f.l.mu.Unlock()
		browser := &custodyClient{t: t, l: f.l}
		body := func(code string) string {
			return inputJSON(map[string]string{"username": "bob", "code": code, "factor": otpCode(t, bob.Seed, f.now.Unix()/30), "password": nextPassword})
		}
		free := takePlaces(t, f.l)
		// Only the right code's holder is told; a wrong one is only wrong.
		if code := browser.call("POST", "/api/password-reset", body("x")).Code; code != 401 {
			t.Fatalf("a wrong code with no place left: %d", code)
		}
		refused(f.store, "a new password", func() int { return browser.call("POST", "/api/password-reset", body(made.Code)).Code }, free, 204)
	})
	t.Run("a new password of someone who has all eight", func(t *testing.T) {
		f := adminFixture(t)
		f.person("bob", roleUser)
		bob := mustLookup(t, f.store, "bob")
		var made struct{ Code string }
		if json.Unmarshal(f.alice.expect("POST", "/api/users/"+bob.ID+"/password", "{}", 200).Body.Bytes(), &made) != nil {
			t.Fatal("no code")
		}
		f.advance(31 * time.Second)
		f.l.mu.Lock()
		f.l.refreshLocked("bob")
		for f.l.roomLocked("bob", nil) {
			if _, e := f.l.issueLocked(newSession{username: "bob", page: testPage, complete: true}); e != nil {
				t.Fatal("fixture session refused")
			}
		}
		f.l.mu.Unlock()
		_ = takePlaces(t, f.l)
		(&custodyClient{t: t, l: f.l}).expect("POST", "/api/password-reset", inputJSON(map[string]string{"username": "bob", "code": made.Code, "factor": otpCode(t, bob.Seed, f.now.Unix()/30), "password": nextPassword}), 204)
	})
	t.Run("a passkey", func(t *testing.T) {
		f := newPasskeyLab(t, passkeyOrigin)
		c := f.client("192.168.1.9:4000")
		c.signIn()
		p, o := newSoftPasskey(t, passkeyES256, false), c.addOptions()
		c.expect("POST", "/api/passkeys", inputJSON(c.made(p, o, "laptop")), 204)
		handle := unText(t, o.Handle)
		delete(c.cookies, cookieName)
		f.l.mu.Lock()
		clear(f.l.sessions)
		f.l.mu.Unlock()
		refused(f.s, "a passkey", func() int { return c.passkeySignIn(p, handle).Code }, takePlaces(t, f.l), 204)
		c.session("ready")
	})
}

// Whoever chose the first name and password with the printed code, and was
// interrupted before their phone was set up, goes on with that code: there is
// no administrator to give them another.
func TestThePrintedCodeOpensTheFirstSetupUntilAPhoneIsThere(t *testing.T) {
	s, _, _, code := custodyFixture(t)
	l, e := NewPersistent("https://127.0.0.1:8443", s)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	now := time.Now()
	l.mu.Lock()
	l.now = func() time.Time { return now }
	l.mu.Unlock()
	first := inputJSON(map[string]string{"code": code, "username": "alice", "password": alicePassword})
	(&custodyClient{t: t, l: l}).expect("POST", "/api/bootstrap", first, 204)
	later := func(d time.Duration) *custodyClient {
		t.Helper()
		advance(l, &now, d)
		c := &custodyClient{t: t, l: l}
		c.expect("POST", "/api/bootstrap", first, 401) // it opens the first setup once
		c.expect("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword}), 204)
		c.session("enroll")
		c.expect("POST", "/api/mfa/enrollment", "{}", 403) // the password alone does not go on
		return c
	}
	setup := func(code string) string { return inputJSON(map[string]string{"setup": code}) }
	other, e := token()
	if e != nil {
		t.Fatal(e)
	}
	c := later(20 * time.Minute) // past the fifteen minutes the first step had
	c.expect("POST", "/api/mfa/enrollment", setup(other), 403)
	c.expect("POST", "/api/mfa/enrollment", setup(code), 200)
	// Shown, not confirmed: it still opens.
	c = later(enrollmentLife - 21*time.Minute)
	var seed struct{ Secret string }
	if json.Unmarshal(c.expect("POST", "/api/mfa/enrollment", setup(code), 200).Body.Bytes(), &seed) != nil {
		t.Fatal("no seed")
	}
	c.expect("POST", "/api/mfa/confirm", verifyBody(otpCode(t, seed.Secret, now.Unix()/30)), 200)
	if a := mustLookup(t, s, "alice"); a.Seed == "" || len(a.Enrollment) != 0 || a.EnrollmentEnd != 0 || s.enrollmentValid(a.ID, code, now) {
		t.Fatal("the printed code outlived the first phone")
	}
}

func TestThePrintedCodeEndsLikeEverySetupCode(t *testing.T) {
	s, _, _, code := custodyFixture(t)
	hash, e := HashPassword(alicePassword)
	now := time.Now()
	if e != nil || s.bootstrap(code, "alice", hash, now) != nil {
		t.Fatal("fixture account failed")
	}
	a := mustLookup(t, s, "alice")
	if !s.enrollmentValid(a.ID, code, now.Add(enrollmentLife-2*time.Second)) || s.enrollmentValid(a.ID, code, now.Add(enrollmentLife)) {
		t.Fatal("the printed code lasts another time than 72 hours")
	}
	// Then the console gives a new one.
	next, e := s.RecoverAccount("alice", nextPassword, false, true)
	if a = mustLookup(t, s, "alice"); e != nil || !s.enrollmentValid(a.ID, next, time.Now()) || s.enrollmentValid(a.ID, code, time.Now()) {
		t.Fatal("recovery on the console did not replace the printed code")
	}
}
