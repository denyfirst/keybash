package identity

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
)

// The one address a gate gives everybody behind it.
const gateAddress = "192.168.1.1:5000"

func (c *passkeyClient) password(name, password string) int {
	c.f.t.Helper()
	return c.call("POST", "/api/session", inputJSON(map[string]string{"username": name, "password": password})).Code
}

// floodSignIns spends the shared address's sign-ins for this minute, five of
// them on alice's name.
func (f *passkeyLab) floodSignIns() {
	f.t.Helper()
	other := f.client(gateAddress)
	for i := range sourceAttempts {
		name := "alice"
		if i >= loginAttempts {
			name = fmt.Sprint("probe-", i)
		}
		if code := other.password(name, bobPassword); code != http.StatusUnauthorized {
			f.t.Fatalf("attempt %d from the shared address answered %d", i, code)
		}
	}
	if code := other.password("probe-new", bobPassword); code != http.StatusTooManyRequests {
		f.t.Fatalf("the shared address passed its limit: %d", code)
	}
}

// spendSignIns leaves this minute as floodSignIns does, without checking
// thirty passwords for it.
func (f *passkeyLab) spendSignIns() {
	f.t.Helper()
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	source, _, _ := strings.Cut(gateAddress, ":")
	for range loginAttempts {
		_ = f.l.tryLocked(nameTries(source, "alice"))
	}
	for range sourceAttempts {
		_ = f.l.tryLocked(addressTries(source))
	}
	if f.l.tryLocked(addressTries(source)) || f.l.tryLocked(nameTries(source, "alice")) {
		f.t.Fatal("the shared address has sign-ins left")
	}
}

// A known browser has a limit of its own: whoever sits at it guesses no faster
// than anybody else, and the right password waits there too.
func TestAKnownBrowserGuessesNoFaster(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client(gateAddress)
	own.signIn()
	delete(own.cookies, cookieName)
	f.advance(time.Minute)
	// Her sign-in itself was counted so; the rest must not be.
	f.l.mu.Lock()
	clear(f.l.strangers)
	f.l.mu.Unlock()
	for i := range loginAttempts {
		if code := own.password("alice", bobPassword); code != http.StatusUnauthorized {
			t.Fatalf("wrong password %d in her own browser answered %d", i+1, code)
		}
	}
	if code := own.password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("a known browser goes on past its limit: %d", code)
	}
	f.l.mu.Lock()
	counted := len(f.l.strangers)
	f.l.mu.Unlock()
	if counted != 0 {
		t.Fatal("her own browser's tries were counted against her name or address")
	}
	f.advance(time.Minute)
	if code := own.password("alice", alicePassword); code != http.StatusNoContent {
		t.Fatalf("a minute later her own browser answered %d", code)
	}
}

// One device behind a gate, or many addresses trying one name, keep nobody out
// of a browser they signed in with before; a browser nobody knows waits.
func TestAKnownBrowserIsNotLockedOutByOthers(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client(gateAddress)
	// The password alone makes no known browser.
	if w := own.expect("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword}), 204); strings.Contains(strings.Join(w.Header()["Set-Cookie"], "\n"), browserCookie) {
		t.Fatal("the password alone made a known browser")
	}
	own.signIn()
	mark := own.cookies[browserCookie]
	if mark == nil || !mark.Secure || !mark.HttpOnly || mark.SameSite != http.SameSiteStrictMode || mark.Path != "/" || mark.Domain != "" || mark.MaxAge != 30*24*60*60 {
		t.Fatalf("the known browser's cookie is %+v", mark)
	}
	p, handle := newSoftPasskey(t, passkeyES256, false), []byte(nil)
	o := own.addOptions()
	handle = unText(t, o.Handle)
	own.expect("POST", "/api/passkeys", inputJSON(own.made(p, o, "Laptop")), 204)
	delete(own.cookies, cookieName) // signed out; the browser stays known
	f.advance(time.Minute)

	f.floodSignIns()
	fresh := f.client(gateAddress)
	if code := fresh.password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("a browser nobody knows passed the address's limit: %d", code)
	}
	if code := own.password("alice", alicePassword); code != http.StatusNoContent {
		t.Fatalf("others at the address kept alice out of her own browser: %d", code)
	}
	// Her name spent from many addresses keeps her out no more.
	f.advance(time.Minute)
	f.l.mu.Lock()
	for i := range loginNameAttempts {
		if !f.l.tryLocked(nameTries(fmt.Sprintf("192.168.1.%d", 20+i/loginAttempts), "alice")) {
			t.Errorf("attempt %d at her name was refused", i)
		}
	}
	f.l.mu.Unlock()
	if code := f.client("192.168.1.99:5000").password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("the name's limit across addresses did not hold: %d", code)
	}
	if code := own.password("alice", alicePassword); code != http.StatusNoContent {
		t.Fatalf("guesses at her name kept alice out of her own browser: %d", code)
	}

	// The same with a passkey: the waiting challenges, and the sign-in.
	f.advance(passkeySignInLife)
	f.spendSignIns()
	for range maxSourceSignIns {
		f.client(gateAddress).signInOptions()
	}
	fresh.expect("POST", "/api/passkey/sign-in/options", "{}", http.StatusTooManyRequests)
	if code := own.passkeySignIn(p, handle).Code; code != http.StatusNoContent {
		t.Fatalf("others at the address kept alice's passkey out: %d", code)
	}
	// It has one challenge at a time, even when it forgets the last one.
	for range 3 {
		delete(own.cookies, passkeyCookie)
		own.signInOptions()
	}
	f.l.mu.Lock()
	waiting := len(f.l.passkeySignIns)
	f.l.mu.Unlock()
	if waiting != maxSourceSignIns+1 {
		t.Fatalf("%d challenges wait, want %d", waiting, maxSourceSignIns+1)
	}
	// Nor does hers take one of the address's eight.
	f.advance(passkeySignInLife)
	own.signInOptions()
	for range maxSourceSignIns {
		f.client(gateAddress).signInOptions()
	}
	f.client(gateAddress).expect("POST", "/api/passkey/sign-in/options", "{}", http.StatusTooManyRequests)
}

// Every way to sign in completely makes a known browser, and nothing short of
// one does.
func TestEveryCompleteSignInMakesAKnownBrowser(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	knownFor := func(what string, c *passkeyClient, name string) {
		t.Helper()
		got := ""
		if mark := c.cookies[browserCookie]; mark != nil {
			got = f.s.knownBrowser(mark.Value, pageOf(c.page), *f.now).name
		}
		if got != name {
			t.Fatalf("%s: the browser is known for %q, want %q", what, got, name)
		}
	}
	alice := f.client("192.168.1.7:5000")
	if code := alice.password("alice", alicePassword); code != http.StatusNoContent {
		t.Fatalf("alice's password answered %d", code)
	}
	knownFor("a password", alice, "")
	alice.session("challenge")
	alice.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": "000000"}), 401)
	knownFor("a wrong code", alice, "")
	alice.signIn()
	knownFor("a password and a code", alice, "alice")

	p, o := newSoftPasskey(t, passkeyES256, false), alice.addOptions()
	alice.expect("POST", "/api/passkeys", inputJSON(alice.made(p, o, "Laptop")), 204)
	other := f.client("192.168.1.8:5000")
	if code := other.passkeySignIn(p, unText(t, o.Handle)).Code; code != http.StatusNoContent {
		t.Fatalf("the passkey answered %d", code)
	}
	knownFor("a passkey", other, "alice")

	setup, e := f.s.CreateAccount("bob", bobPassword)
	if e != nil {
		t.Fatal("fixture account failed")
	}
	// On alice's browser: hers until bob is signed in completely.
	if code := other.password("bob", bobPassword); code != http.StatusNoContent {
		t.Fatalf("bob's password answered %d", code)
	}
	other.session("enroll")
	var seed struct{ Secret string }
	if json.Unmarshal(other.expect("POST", "/api/mfa/enrollment", inputJSON(map[string]string{"setup": setup}), 200).Body.Bytes(), &seed) != nil {
		t.Fatal("no seed for bob's phone")
	}
	knownFor("a phone not confirmed", other, "alice")
	other.expect("POST", "/api/mfa/confirm", inputJSON(map[string]string{"code": otpCode(t, seed.Secret, f.now.Unix()/30)}), 200)
	knownFor("a first phone", other, "bob")

	bob := mustLookup(t, f.s, "bob")
	code := resetCode(t, alice.expect("POST", "/api/users/"+bob.ID+"/password", "{}", 200))
	forgot := f.client("192.168.1.9:5000")
	f.advance(31 * time.Second) // a code not used before
	reset := func(factor string, status int) {
		t.Helper()
		forgot.expect("POST", "/api/password-reset", inputJSON(map[string]string{"username": "bob", "code": code, "factor": factor, "password": nextPassword}), status)
	}
	reset("000000", 401)
	knownFor("a refused reset", forgot, "")
	reset(otpCode(t, seed.Secret, f.now.Unix()/30), 204)
	knownFor("a password reset", forgot, "bob")
	knownFor("the browser from before the reset", other, "")
}

// A known browser has the same five attempts a minute, for the person it is
// known for, and spends nobody else's.
func TestAKnownBrowserCountsOnItsOwn(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	if _, e := f.s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	own := f.client(gateAddress)
	own.signIn()
	p, o := newSoftPasskey(t, passkeyES256, false), own.addOptions()
	handle := unText(t, o.Handle)
	own.expect("POST", "/api/passkeys", inputJSON(own.made(p, o, "Laptop")), 204)
	delete(own.cookies, cookieName)
	f.l.mu.Lock()
	clear(f.l.strangers) // what the first sign-in counted
	f.l.mu.Unlock()
	for i := range loginAttempts {
		if code := own.password("alice", bobPassword); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d from alice's browser answered %d", i, code)
		}
	}
	if code := own.password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("a known browser had more than its five attempts: %d", code)
	}
	if code := own.passkeySignIn(p, handle).Code; code != http.StatusTooManyRequests {
		t.Fatalf("a passkey passed the known browser's limit: %d", code)
	}
	f.l.mu.Lock()
	if len(f.l.strangers) != 0 {
		t.Errorf("a known browser's attempts were counted as a stranger's: %d", len(f.l.strangers))
	}
	f.l.mu.Unlock()
	if code := f.client(gateAddress).password("alice", alicePassword); code != http.StatusNoContent {
		t.Fatalf("the known browser spent the address's or the name's attempts: %d", code)
	}

	// For anybody else it is a browser like any other, with the password and
	// with a passkey.
	f.advance(time.Minute)
	f.spendSignIns()
	if code := own.password("bob", bobPassword); code != http.StatusTooManyRequests {
		t.Fatalf("alice's browser signed bob in past the address's limit: %d", code)
	}
	f.advance(time.Minute)
	bobs := f.client("192.168.1.8:5000")
	if code := bobs.password("bob", bobPassword); code != http.StatusNoContent {
		t.Fatalf("bob's sign-in answered %d", code)
	}
	bob := mustLookup(t, f.s, "bob")
	enrollFixture(t, f.s, "bob", *f.now)
	mark, e := f.s.newBrowserMark(bob.ID, pageOf(bobs.page), *f.now)
	if e != nil {
		t.Fatal("no mark for bob's browser")
	}
	bobs.cookies[browserCookie] = &http.Cookie{Name: browserCookie, Value: mark}
	bobs.from = gateAddress
	f.l.mu.Lock()
	for source, _, _ := strings.Cut(gateAddress, ":"); f.l.tryLocked(addressTries(source)); { // her name is not spent there
	}
	f.l.mu.Unlock()
	if code := bobs.passkeySignIn(p, handle).Code; code != http.StatusTooManyRequests {
		t.Fatalf("bob's browser signed alice's passkey in past the address's limit: %d", code)
	}
}

// A gateway only this computer reaches has one address for everybody and counts
// by name alone: there too, a known browser is not locked out.
func TestAKnownBrowserOnALoopbackGateway(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	mark, e := f.s.newBrowserMark(mustLookup(t, f.s, "alice").ID, testPage, *f.now)
	if e != nil {
		t.Fatal("no mark for a signed-in browser")
	}
	f.l.mu.Lock()
	for range loginAttempts {
		_ = f.l.tryLocked(nameTries("", "alice"))
	}
	f.l.mu.Unlock()
	if _, e := f.l.loginFrom(context.Background(), "", testPage, "", "alice", alicePassword, ""); e != errLimited {
		t.Fatalf("the name's limit did not hold: %v", e)
	}
	if _, e := f.l.loginFrom(context.Background(), "", testPage, mark, "alice", alicePassword, ""); e != nil {
		t.Fatalf("a known browser was locked out: %v", e)
	}
}

// Only the store's own mark, whole, in time, and made under the password and
// phone the account has now, is a known browser's.
func TestABrowserMarkIsExact(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	other := newPasskeyLab(t, passkeyOrigin)
	now := *f.now
	alice := mustLookup(t, f.s, "alice")
	mark, e := f.s.newBrowserMark(alice.ID, testPage, now)
	if e != nil {
		t.Fatal("no mark for a signed-in browser")
	}
	known := f.s.knownBrowser(mark, testPage, now)
	if known.owner != alice.ID || known.name != "alice" || !strings.HasPrefix(known.key, "browser:") {
		t.Fatalf("the mark is known as %+v", known)
	}
	if again, e := f.s.newBrowserMark(alice.ID, testPage, now); e != nil || again == mark || f.s.knownBrowser(again, testPage, now).key == known.key {
		t.Fatal("two browsers share one count")
	}
	unknown := func(what, raw string, at time.Time) {
		t.Helper()
		if got := f.s.knownBrowser(raw, testPage, at); got != (knownBrowser{}) {
			t.Fatalf("%s is a known browser: %+v", what, got)
		}
	}
	raw, _ := base64.RawURLEncoding.DecodeString(mark)
	for i := range raw {
		changed := append([]byte(nil), raw...)
		changed[i] ^= 1
		unknown(fmt.Sprintf("a mark with byte %d changed", i), base64.RawURLEncoding.EncodeToString(changed), now)
	}
	for what, text := range map[string]string{
		"nothing": "", "a mark cut short": mark[:len(mark)-1], "a mark made longer": mark + "A", "a padded mark": mark + "=",
		"a mark a byte shorter": base64.RawURLEncoding.EncodeToString(raw[:len(raw)-1]), "a mark a byte longer": base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), raw...), 0)),
		"standard base64": strings.Repeat("+", len(mark)), "zeros": base64.RawURLEncoding.EncodeToString(make([]byte, markSize)),
	} {
		unknown(what, text, now)
	}
	// The last character has two bits to spare; only one writing is a mark.
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	last := strings.IndexByte(alphabet, mark[len(mark)-1])
	unknown("a mark written another way", mark[:len(mark)-1]+string(alphabet[last^1]), now)

	unknown("a mark past its 30 days", mark, now.Add(browserLife))
	if f.s.knownBrowser(mark, testPage, now.Add(browserLife-time.Second)).key != known.key {
		t.Fatal("a mark ended before its 30 days")
	}
	unknown("a mark from after now", mark, now.Add(-time.Minute))
	// Another Keybash signs with another key, whatever account it names.
	theirs, e := other.s.newBrowserMark(mustLookup(t, other.s, "alice").ID, testPage, now)
	if e != nil {
		t.Fatal("no mark from the other store")
	}
	unknown("another store's mark", theirs, now)

	// What the account signs in with, and the account itself.
	for what, set := range map[string]func(*durableAccount){
		"a new password": func(a *durableAccount) { a.Hash.Salt[0] ^= 1 },
		"another hash":   func(a *durableAccount) { a.Hash.Sum[0] ^= 1 },
		"a new phone":    func(a *durableAccount) { a.Seed, _ = newSeed() },
		"a lost phone":   clearFactors,
		"a block":        func(a *durableAccount) { a.Disabled = true },
	} {
		before := mustLookup(t, f.s, "alice")
		setAccount(t, f.s, "alice", func(a *durableAccount) { set(a); a.Revision++ })
		unknown("a mark from before "+what, mark, now)
		if what == "a block" || what == "a lost phone" {
			if _, e := f.s.newBrowserMark(alice.ID, testPage, now); e == nil {
				t.Fatalf("a mark was made after %s", what)
			}
		}
		setAccount(t, f.s, "alice", func(a *durableAccount) { *a = before; a.Revision += 2 })
	}
	// Other changes keep it: a new role, or new recovery codes.
	setAccount(t, f.s, "alice", func(a *durableAccount) { a.Recovery = a.Recovery[1:]; a.Revision++ })
	if f.s.knownBrowser(mark, testPage, now).key != known.key {
		t.Fatal("a change that is no new password or phone made the browser unknown")
	}
	// An account that is gone, though its name is taken again.
	if _, e := f.s.newBrowserMark(strings.Repeat("0", 32), testPage, now); e == nil {
		t.Fatal("a mark was made for no account")
	}
	if _, e := f.s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	bob, _, _ := enrollFixture(t, f.s, "bob", now)
	bobs, e := f.s.newBrowserMark(bob.ID, testPage, now)
	if e != nil || f.s.knownBrowser(bobs, testPage, now).name != "bob" || f.s.deleteAccount(alice.ID, bob.ID) != nil {
		t.Fatal("fixture deletion failed")
	}
	if _, e := f.s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	unknown("a deleted person's mark", bobs, now)

	// Two of them count as none.
	r := request(f.l, "POST", "/api/session", "{}", "")
	r.AddCookie(&http.Cookie{Name: browserCookie, Value: mark})
	if cookieValue(r, browserCookie) != mark {
		t.Fatal("one mark was not read")
	}
	r.AddCookie(&http.Cookie{Name: browserCookie, Value: mark})
	if cookieValue(r, browserCookie) != "" {
		t.Fatal("two marks were read as one")
	}
	_ = f.s.Close()
	unknown("a mark read by a closed store", mark, now)
}

// A made-up mark is refused before anything is looked up, so it answers the
// same whether or not it names an account.
func TestAMadeUpMarkLooksNothingUp(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	_ = f.l.Close() // its clock would allocate beside the count
	now := *f.now
	alice := mustLookup(t, f.s, "alice").ID
	made := func(id string) string {
		owner, _ := hex.DecodeString(id)
		return base64.RawURLEncoding.EncodeToString(append(owner, make([]byte, markSize-markOwner)...))
	}
	cost := func(raw string) float64 {
		return testing.AllocsPerRun(50, func() { _ = f.s.knownBrowser(raw, testPage, now) })
	}
	hers, nobodys := cost(made(alice)), cost(made(strings.Repeat("0", 32)))
	real, e := f.s.newBrowserMark(alice, testPage, now)
	if e != nil {
		t.Fatal("no mark for a signed-in browser")
	}
	// Reading one account takes about fifty; a few either way are the runtime's.
	if max(hers, nobodys)-min(hers, nobodys) > 5 || cost(real) < hers+20 {
		t.Fatalf("a made-up mark took %v for an account, %v for none; a real one %v", hers, nobodys, cost(real))
	}
}

// A new password forgets every browser but the one that set it; a new phone
// and a reset do the same.
func TestANewPasswordForgetsOtherBrowsers(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	one, two := f.client(gateAddress), f.client(gateAddress)
	two.signIn()
	one.signIn()
	known := func(c *passkeyClient) bool {
		return c.cookies[browserCookie] != nil && f.s.knownBrowser(c.cookies[browserCookie].Value, pageOf(c.page), *f.now).name == "alice"
	}
	if !known(one) || !known(two) {
		t.Fatal("a complete sign-in made no known browser")
	}
	one.expect("POST", "/api/password", inputJSON(map[string]string{"password": bobPassword, "next": nextPassword}), 401)
	if !known(two) {
		t.Fatal("a refused change forgot a browser")
	}
	one.expect("POST", "/api/password", inputJSON(map[string]string{"password": alicePassword, "next": nextPassword}), 204)
	if !known(one) || known(two) {
		t.Fatalf("after a new password: its browser known=%v, another known=%v", known(one), known(two))
	}
	f.advance(time.Minute)
	f.spendSignIns()
	if code := two.password("alice", nextPassword); code != http.StatusTooManyRequests {
		t.Fatalf("a forgotten browser passed the address's limit: %d", code)
	}
	if code := one.password("alice", nextPassword); code != http.StatusNoContent {
		t.Fatalf("the browser that set the password was locked out: %d", code)
	}
}

// Someone guessing passwords at a shared address does not keep a new person
// from their invite, nor the other way round.
func TestCodesCountApartFromSignIns(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	alice := mustLookup(t, f.s, "alice")
	hash, e := HashPassword(nextPassword)
	if e != nil {
		t.Fatal("fixture hash failed")
	}
	_, code, e := f.s.inviteAccount(alice.ID, "dave", roleUser, hash, *f.now)
	if e != nil {
		t.Fatal("fixture invite failed")
	}
	f.spendSignIns()
	claim := func(name, code string) int {
		return f.client(gateAddress).call("POST", "/api/invite", inputJSON(map[string]string{"username": name, "code": code, "password": bobPassword})).Code
	}
	if got := claim("dave", code); got != http.StatusNoContent {
		t.Fatalf("guesses at the address kept a new person from their invite: %d", got)
	}
	// Codes have the same limit, together: invites and resets.
	f.advance(time.Minute)
	wrong := strings.Repeat("B", 43)
	for i := range sourceAttempts {
		got := 0
		if name := fmt.Sprint("probe-", i); i%2 == 0 {
			got = claim(name, wrong)
		} else {
			got = f.client(gateAddress).call("POST", "/api/password-reset", inputJSON(map[string]string{"username": name, "code": wrong, "factor": "123456", "password": bobPassword})).Code
		}
		if got != http.StatusUnauthorized {
			t.Fatalf("code attempt %d answered %d", i, got)
		}
	}
	if got := claim("probe-new", wrong); got != http.StatusTooManyRequests {
		t.Fatalf("an invite passed the address's limit: %d", got)
	}
	if got := f.client(gateAddress).call("POST", "/api/password-reset", inputJSON(map[string]string{"username": "probe-new", "code": wrong, "factor": "123456", "password": bobPassword})).Code; got != http.StatusTooManyRequests {
		t.Fatalf("a reset passed the address's limit: %d", got)
	}
	if got := f.client(gateAddress).password("alice", alicePassword); got != http.StatusNoContent {
		t.Fatalf("wrong codes at the address kept alice from signing in: %d", got)
	}
}

// While a password is checked, the browser's earlier session may reach its
// own end: the right password still signs in. A sign-out meanwhile refuses it.
func TestASignInOutlivesTheSessionItReplaces(t *testing.T) {
	for what, c := range map[string]struct {
		stage string
		over  time.Duration // how far the clock moves meanwhile; 0: a sign-out
		want  error
	}{
		"idle for 15 minutes":        {"ready", idleLife, nil},
		"eight hours old":            {"ready", absoluteLife, nil},
		"without its code in time":   {"challenge", 5 * time.Minute, nil},
		"signed out":                 {"ready", 0, errRefused},
		"signed out before its code": {"challenge", 0, errRefused},
	} {
		t.Run(what, func(t *testing.T) {
			f := newPasskeyLab(t, passkeyOrigin)
			l := f.l
			for range 20 {
				l.mu.Lock()
				clear(l.strangers)
				l.refreshLocked("alice")
				previous, e := l.issueLocked(newSession{username: "alice", page: testPage, complete: c.stage == "ready"})
				if e != nil {
					l.mu.Unlock()
					t.Fatal("fixture session refused")
				}
				id, _ := tokenID(previous)
				if l.sessions[id].stage != c.stage {
					l.mu.Unlock()
					t.Fatal("the fixture session is another kind")
				}
				l.mu.Unlock()
				done := make(chan error, 1)
				go func() {
					_, e := l.login(context.Background(), "alice", alicePassword, previous)
					done <- e
				}()
				// Its attempt is counted under the lock it reads the earlier
				// session under.
				for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(100 * time.Microsecond) {
					l.mu.Lock()
					if l.strangers["login:alice"] != nil {
						break
					}
					l.mu.Unlock()
					if time.Now().After(deadline) {
						t.Fatal("the sign-in never began")
					}
				}
				if c.over == 0 {
					l.forgetLocked(id)
				} else {
					*f.now = f.now.Add(c.over)
					l.sweepLocked()
				}
				gone, late := l.sessions[id] == nil, len(done) != 0
				l.mu.Unlock()
				e = <-done
				if late {
					continue // the password was checked before the session ended
				}
				if !gone || e != c.want {
					t.Fatalf("the earlier session ended=%v; the sign-in: %v, want %v", gone, e, c.want)
				}
				return
			}
			t.Fatal("no session ended while a password was checked")
		})
	}
}
