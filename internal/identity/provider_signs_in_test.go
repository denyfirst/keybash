package identity

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"
)

// Sign in with Name (ADR 0025, part 2c-2b).

// signsInThroughProvider makes name a provider person linked as sub, with
// their phone set up, and returns their authenticator's seed and recovery
// codes.
func signsInThroughProvider(t *testing.T, f *adminLab, name, sub string) (string, recoveryCodes) {
	t.Helper()
	if _, e := f.store.CreateAccount(name, bobPassword); e != nil {
		t.Fatal("fixture account refused")
	}
	_, seed, codes := enrollFixture(t, f.store, name, f.now)
	setAccount(t, f.store, name, func(a *durableAccount) {
		a.Way, a.ProviderAccount, a.Issuer, a.Subject = wayProvider, name+"@example.com", testIssuer, sub
	})
	return seed, codes
}

// signInWith starts Sign in with Name in b.
func (b *browser) signInWith() trip {
	b.t.Helper()
	w := b.send("POST", "/api/signin/provider", "{}")
	var reply struct{ URL string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
		b.t.Fatalf("Sign in with Name got %d", w.Code)
	}
	u, e := url.Parse(reply.URL)
	if e != nil {
		b.t.Fatal("the provider's address does not read")
	}
	return trip{u, u.Query()}
}

// sessionNow is what a browser's session says of itself.
type sessionNow struct {
	Stage, CSRF            string
	PasskeysOnly, Provider bool
}

// session reads b's session, and keeps its CSRF token for the requests that
// follow; ok is false without one.
func (b *browser) session() (sessionNow, bool) {
	b.t.Helper()
	w := b.send("GET", "/api/session", "")
	var s sessionNow
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil {
		return sessionNow{}, false
	}
	b.csrf = s.CSRF
	return s, true
}

// stage is b's session's stage, which must be stage.
func (b *browser) stage(stage string) sessionNow {
	b.t.Helper()
	s, ok := b.session()
	if !ok || s.Stage != stage {
		b.t.Fatalf("session %+v, want %s", s, stage)
	}
	return s
}

// throughProvider signs b in at the provider as sub, and returns the word
// it came back to.
func (f *adminLab) throughProvider(b *browser, helper *fakeHelper, signer *idSigner, sub string) string {
	f.t.Helper()
	tr := b.signInWith()
	exchangesTo(helper, signer.sign(f.idClaims(tr, sub, nil)))
	return b.comeBack(tr.answer("c", nil))
}

// codeNow is the authenticator's code for seed, in a step not used before.
func (f *adminLab) codeNow(seed string) string {
	f.t.Helper()
	f.advance(31 * time.Second)
	return otpCode(f.t, seed, f.now.Unix()/30)
}

// addPasskey adds p to b's person, as Your account does.
func (b *browser) addPasskey(p *softPasskey, name string) {
	b.t.Helper()
	b.stage("ready")
	var o addOptions
	if w := b.send("POST", "/api/passkeys/options", "{}"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &o) != nil {
		b.t.Fatalf("passkey options got %d", w.Code)
	}
	m := p.creation(b.t, p.ceremony("webauthn.create", unText(b.t, o.Challenge)))
	made := map[string]string{"name": name, "id": passkeyText(m.ID), "client": passkeyText(m.ClientData), "auth": passkeyText(m.AuthData),
		"key": passkeyText(m.PublicKey), "algorithm": strconv.Itoa(m.Algorithm)}
	if w := b.send("POST", "/api/passkeys", inputJSON(made)); w.Code != 204 {
		b.t.Fatalf("adding a passkey got %d", w.Code)
	}
}

// passkeySignIn signs in with p in b, as the sign-in page does.
func (b *browser) passkeySignIn(p *softPasskey, handle []byte) *httptest.ResponseRecorder {
	b.t.Helper()
	var o struct{ Challenge string }
	if w := b.send("POST", "/api/passkey/sign-in/options", "{}"); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &o) != nil {
		b.t.Fatalf("sign-in options got %d", w.Code)
	}
	return b.send("POST", "/api/passkey/sign-in", signedJSON(p.next(b.t, unText(b.t, o.Challenge), handle)))
}

// lastOf is the newest entry of kind (kindOf lists the newest first).
func lastOf(t *testing.T, s *Store, kind string) activityEntry {
	t.Helper()
	all := kindOf(t, s, kind)
	if len(all) == 0 {
		t.Fatalf("no %s recorded", kind)
	}
	return all[0]
}

// providerNamed is the provider's name the sign-in page is told.
func providerNamed(t *testing.T, f *adminLab) string {
	t.Helper()
	var s struct{ Provider string }
	w := newBrowser(t, f.l, "127.0.0.9").send("GET", "/api/setup", "")
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &s) != nil {
		t.Fatal("setup did not read")
	}
	return s.Provider
}

func TestAPersonSignsInThroughTheProvider(t *testing.T) {
	f, helper := providerFixture(t)
	if providerNamed(t, f) != "" {
		t.Fatal("a provider was named before one was set up")
	}
	providerOn(t, f)
	if got := providerNamed(t, f); got != "Example & Co." {
		t.Fatalf("the sign-in page is told %q", got)
	}
	signer := newIDSigner(t, helper, "k2")
	seed, _ := signsInThroughProvider(t, f, "bob", "sub-bob")
	before, signedBefore := len(helper.urls()), len(kindOf(t, f.store, "signed-in"))
	b := newBrowser(t, f.l, "127.0.0.5")

	// Starting asks the provider nothing, and asks it for the ID alone.
	tr := b.signInWith()
	cookie := b.cookies[providerCookie]
	if cookie == nil || cookie.SameSite != http.SameSiteLaxMode || !cookie.HttpOnly || cookie.MaxAge != 300 || len(helper.urls()) != before {
		t.Fatalf("the trip's cookie is %+v", cookie)
	}
	want := map[string]string{"response_type": "code", "response_mode": "query", "client_id": testClient, "redirect_uri": testOrigin + providerBackPath,
		"scope": "openid", "code_challenge_method": "S256"}
	for name, value := range want {
		if tr.q.Get(name) != value {
			t.Fatalf("%s is %q", name, tr.q.Get(name))
		}
	}
	if tr.q.Has("prompt") || len(tr.q) != 9 || len(tr.q.Get("state")) != 43 || len(tr.q.Get("nonce")) != 43 || len(tr.q.Get("code_challenge")) != 43 {
		t.Fatalf("sent to %s", tr.at)
	}

	// The provider signs bob in; the second step follows, as after a
	// password, and nothing is recorded until it is done.
	exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-bob", nil)))
	if word := b.comeBack(tr.answer("the-code", nil)); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	if s := b.stage("challenge"); !s.Provider || s.PasskeysOnly {
		t.Fatalf("the session says %+v", s)
	}
	if len(kindOf(t, f.store, "signed-in")) != signedBefore {
		t.Fatal("a sign-in was recorded before the second step")
	}
	if w := b.send("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": f.codeNow(seed)})); w.Code != 204 {
		t.Fatalf("the code got %d", w.Code)
	}
	if s := b.stage("ready"); !s.Provider {
		t.Fatalf("the session says %+v", s)
	}
	last := lastOf(t, f.store, "signed-in")
	if last.Actor != mustLookup(t, f.store, "bob").ID || last.Detail["way"] != wayProvider || last.Detail["factor"] != "phone" || last.Source != "127.0.0.5" {
		t.Fatalf("Activity recorded %+v", last)
	}

	// The same answer again finds no trip.
	if word := b.comeBack(tr.answer("the-code", nil)); word != backStartAgain || len(exchanges(helper)) != 1 {
		t.Fatal("an answer was used twice")
	}
	// A person linked who never set up their phone sets it up, with their
	// setup code: the provider alone sets up nothing.
	signsInThroughProvider(t, f, "carol", "sub-carol")
	setAccount(t, f.store, "carol", func(a *durableAccount) { a.Seed, a.Recovery = "", nil })
	c := newBrowser(t, f.l, "127.0.0.6")
	if word := f.throughProvider(c, helper, signer, "sub-carol"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	c.stage("enroll")
	if w := c.send("POST", "/api/mfa/enrollment", "{}"); w.Code != 403 {
		t.Fatalf("a seed without the setup code got %d", w.Code)
	}
}

// Sign in with Name starts nothing until someone may sign in with it, so
// strangers cannot spend the helper's budget; then it counts per address.
func TestSignInWithNameStartsOnlyForSomeone(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	inviteThroughProvider(t, f, "aysel", "aysel@example.com") // an invite waiting
	asked := len(helper.urls())
	b := newBrowser(t, f.l, "127.0.0.5")
	nobody := func(why string) {
		t.Helper()
		if w := b.send("POST", "/api/signin/provider", "{}"); w.Code != 409 || reasonOf(t, w.Body.Bytes()) != "nobody" || b.cookies[providerCookie] != nil || len(helper.urls()) != asked {
			t.Fatalf("%s: Sign in with Name began a trip", why)
		}
	}
	nobody("only an invite")
	signsInThroughProvider(t, f, "bob", "sub-bob")
	setAccount(t, f.store, "bob", func(a *durableAccount) { a.Disabled = true })
	nobody("only a blocked person")
	setAccount(t, f.store, "bob", func(a *durableAccount) { a.Disabled = false })
	b.signInWith()
	// A body that is not empty is refused.
	if w := b.send("POST", "/api/signin/provider", inputJSON(map[string]string{"username": "bob"})); w.Code != 400 {
		t.Fatalf("a body got %d", w.Code)
	}
	// Starts count per address with password sign-ins: thirty a minute.
	f.advance(time.Minute)
	for i := range sourceAttempts {
		if w := b.send("POST", "/api/signin/provider", "{}"); w.Code != 200 {
			t.Fatalf("start %d got %d", i+1, w.Code)
		}
	}
	if w := b.send("POST", "/api/signin/provider", "{}"); w.Code != 429 {
		t.Fatalf("a start past the limit got %d", w.Code)
	}
	if w := newBrowser(t, f.l, "127.0.0.6").send("POST", "/api/signin/provider", "{}"); w.Code != 200 {
		t.Fatalf("another address got %d", w.Code)
	}
	// Off, or outside a team, there is no such route, and no name to show.
	f.advance(time.Minute)
	proveAgain(t, f)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if w := b.send("POST", "/api/signin/provider", "{}"); w.Code != 404 || providerNamed(t, f) != "" {
		t.Fatalf("with the provider off got %d", w.Code)
	}
	f.advance(15 * time.Second)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	setMode(t, f.store, modePersonal)
	if w := b.send("POST", "/api/signin/provider", "{}"); w.Code != 404 || providerNamed(t, f) != "" {
		t.Fatalf("outside a team got %d", w.Code)
	}
	setMode(t, f.store, modeTeam)
	if w := b.send("POST", "/api/signin/provider", "{}"); w.Code != 200 {
		t.Fatalf("in a team again got %d", w.Code)
	}
}

// What the ADR refuses, with the same answer to the page for every person
// who may not sign in, and each refusal recorded with its one word.
func TestAProviderSignInIsRefusedAsTheADRSays(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	signer := newIDSigner(t, helper, "k2")
	signsInThroughProvider(t, f, "bob", "sub-bob")
	signsInThroughProvider(t, f, "carol", "sub-carol")
	bob := mustLookup(t, f.store, "bob").ID
	from := 10
	try := func(sub string, change map[string]any, answer map[string]string) (*browser, string) {
		t.Helper()
		f.advance(15 * time.Second) // the budget: ten asks a minute
		from++
		b := newBrowser(t, f.l, "127.0.0."+strconv.Itoa(from))
		tr := b.signInWith()
		exchangesTo(helper, signer.sign(f.idClaims(tr, sub, change)))
		return b, b.comeBack(tr.answer("c", answer))
	}
	refused := func(why, word, gotWord, step, actor string, b *browser) {
		t.Helper()
		last := lastOf(t, f.store, "sign-in-refused")
		if gotWord != word || last.Detail["step"] != step || last.Actor != actor || last.Source != b.from || b.cookies[cookieName] != nil {
			t.Fatalf("%s: came back to %q, recorded %+v", why, gotWord, last)
		}
	}
	b, word := try("sub-nobody", nil, nil)
	refused("an ID linked to nobody", backNotAllowed, word, "not-linked", "", b)
	setAccount(t, f.store, "bob", func(a *durableAccount) { a.Issuer = "https://login.example.org/tenant/v2.0" })
	b, word = try("sub-bob", nil, nil)
	refused("bob's ID from another issuer", backNotAllowed, word, "not-linked", "", b)
	setAccount(t, f.store, "bob", func(a *durableAccount) { a.Issuer, a.Disabled = testIssuer, true })
	b, word = try("sub-bob", nil, nil)
	refused("bob blocked", backNotAllowed, word, "not-allowed", bob, b)
	setAccount(t, f.store, "bob", func(a *durableAccount) { a.Disabled = false })
	b, word = try("sub-bob", nil, map[string]string{"error": "access_denied"})
	refused("the provider's no", backProviderNo, word, "provider-no", "", b)
	b, word = try("sub-bob", map[string]any{"nonce": "another"}, nil)
	refused("another nonce", backRefused, word, "token", "", b)

	// Sign-ins count per person as password sign-ins do: five a minute
	// from one address.
	f.advance(time.Minute)
	b = newBrowser(t, f.l, "127.0.0.40")
	for i := range loginAttempts {
		f.advance(time.Second)
		if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backContinue {
			t.Fatalf("sign-in %d came back to %q", i+1, word)
		}
	}
	f.advance(time.Second)
	if word := f.throughProvider(b, helper, signer, "sub-carol"); word != backContinue {
		t.Fatalf("another person came back to %q", word)
	}
	delete(b.cookies, cookieName)
	f.advance(time.Second)
	if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backBusy || b.cookies[cookieName] != nil {
		t.Fatalf("a sign-in past the limit came back to %q", word)
	}
	// Eight sign-ins of one person at once, as with a password: bob's five
	// wait for their second step.
	f.advance(time.Minute)
	b = newBrowser(t, f.l, "127.0.0.41")
	for i := range 3 {
		f.advance(time.Second)
		if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backContinue {
			t.Fatalf("sign-in %d came back to %q", 6+i, word)
		}
	}
	delete(b.cookies, cookieName)
	f.advance(time.Second)
	if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backBusy || b.cookies[cookieName] != nil {
		t.Fatalf("a ninth sign-in came back to %q", word)
	}
}

// The second step after the provider is the person's code, a recovery code
// or a passkey, and with Passkeys only a passkey alone. A passkey finishes
// only the sign-in the provider began in the same browser.
func TestTheSecondStepFollowsTheProvider(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	signer := newIDSigner(t, helper, "k2")
	seed, codes := signsInThroughProvider(t, f, "bob", "sub-bob")
	signsInThroughProvider(t, f, "carol", "sub-carol")
	b := newBrowser(t, f.l, "127.0.0.5")
	if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	b.stage("challenge")
	if w := b.send("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": codes[0]})); w.Code != 204 {
		t.Fatalf("a recovery code got %d", w.Code)
	}
	if last := lastOf(t, f.store, "signed-in"); last.Detail["factor"] != "recovery" || last.Detail["way"] != wayProvider {
		t.Fatalf("Activity recorded %+v", last)
	}
	p := newSoftPasskey(t, passkeyES256, false)
	b.addPasskey(p, "Security key")
	bob := mustLookup(t, f.store, "bob")
	handle := bob.Handle
	b.stage("ready")
	if w := b.send("DELETE", "/api/session", ""); w.Code != 204 {
		t.Fatalf("signing out got %d", w.Code)
	}
	b.csrf = ""
	notAlone := func(why string, b *browser) {
		t.Helper()
		f.advance(time.Second)
		count := mustLookup(t, f.store, "bob").Passkeys[0].Count
		w := b.passkeySignIn(p, handle)
		if w.Code != 409 || reasonOf(t, w.Body.Bytes()) != "provider-first" || mustLookup(t, f.store, "bob").Passkeys[0].Count != count {
			t.Fatalf("%s: a passkey got %d", why, w.Code)
		}
	}
	notAlone("no sign-in at all", b)

	// After the provider, in the same browser, the passkey is the second
	// step.
	f.advance(15 * time.Second)
	if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	waitingFor := b.cookies[cookieName]
	if w := b.passkeySignIn(p, handle); w.Code != 204 {
		t.Fatalf("the passkey after the provider got %d", w.Code)
	}
	if s := b.stage("ready"); !s.Provider {
		t.Fatalf("the session says %+v", s)
	}
	last := lastOf(t, f.store, "signed-in")
	if last.Actor != bob.ID || last.Detail["factor"] != "passkey" || last.Detail["way"] != wayProvider || last.Detail["passkey"] != "Security key" {
		t.Fatalf("Activity recorded %+v", last)
	}
	again := newBrowser(t, f.l, "127.0.0.5")
	again.cookies[cookieName] = waitingFor
	if _, ok := again.session(); ok {
		t.Fatal("the sign-in waiting for its step outlived it")
	}
	// A second passkey, which Passkeys only needs (below).
	b.addPasskey(newSoftPasskey(t, passkeyES256, false), "Phone")
	// Signed in already, a passkey alone is still not a sign-in.
	notAlone("a session that is ready", b)

	// Not in another person's sign-in, nor in one past its five minutes.
	c := newBrowser(t, f.l, "127.0.0.6")
	f.advance(15 * time.Second)
	if word := f.throughProvider(c, helper, signer, "sub-carol"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	notAlone("carol's sign-in", c)
	late := newBrowser(t, f.l, "127.0.0.7")
	f.advance(15 * time.Second)
	if word := f.throughProvider(late, helper, signer, "sub-bob"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	// Nothing swept it meanwhile: only its time refuses it.
	f.advance(5 * time.Minute)
	notAlone("a sign-in past its five minutes", late)

	// With Passkeys only, a passkey alone finishes it: codes are refused
	// unread, so a recovery code refused stays unused.
	setAccount(t, f.store, "bob", func(a *durableAccount) { a.PasskeysOnly = true })
	only := newBrowser(t, f.l, "127.0.0.8")
	f.advance(15 * time.Second)
	if word := f.throughProvider(only, helper, signer, "sub-bob"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	if s := only.stage("challenge"); !s.PasskeysOnly || !s.Provider {
		t.Fatalf("the session says %+v", s)
	}
	for _, code := range []string{f.codeNow(seed), codes[1]} {
		if w := only.send("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": code})); w.Code != 401 {
			t.Fatalf("a code with Passkeys only got %d", w.Code)
		}
	}
	if w := only.passkeySignIn(p, handle); w.Code != 204 {
		t.Fatalf("the passkey with Passkeys only got %d", w.Code)
	}
	only.stage("ready")
	setAccount(t, f.store, "bob", func(a *durableAccount) { a.PasskeysOnly = false })
	unused := newBrowser(t, f.l, "127.0.0.9")
	f.advance(15 * time.Second)
	if word := f.throughProvider(unused, helper, signer, "sub-bob"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	unused.stage("challenge")
	if w := unused.send("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": codes[1]})); w.Code != 204 {
		t.Fatalf("the recovery code refused with Passkeys only was spent: %d", w.Code)
	}
}

// Turning the provider off ends every sign-in it began, at any step and
// however often it was issued again since, and says how many; nobody
// else's.
func TestTurningTheProviderOffEndsItsSignIns(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	signer := newIDSigner(t, helper, "k2")
	seed, _ := signsInThroughProvider(t, f, "bob", "sub-bob")
	signsInThroughProvider(t, f, "carol", "sub-carol")
	// bob: signed in, and his session issued again since, by new recovery
	// codes.
	b := newBrowser(t, f.l, "127.0.0.5")
	if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	b.stage("challenge")
	if w := b.send("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": f.codeNow(seed)})); w.Code != 204 {
		t.Fatalf("the code got %d", w.Code)
	}
	b.stage("ready")
	if w := b.send("POST", "/api/mfa/recovery", "{}"); w.Code != 200 {
		t.Fatalf("new recovery codes got %d", w.Code)
	}
	b.stage("ready")
	// carol: waiting for her second step; dan's browser: at the provider.
	c := newBrowser(t, f.l, "127.0.0.6")
	f.advance(15 * time.Second)
	if word := f.throughProvider(c, helper, signer, "sub-carol"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	d := newBrowser(t, f.l, "127.0.0.7")
	tr := d.signInWith()

	proveAgain(t, f)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if _, ok := b.session(); ok {
		t.Fatal("bob's sign-in outlived the provider")
	}
	if _, ok := c.session(); ok {
		t.Fatal("carol's sign-in outlived the provider")
	}
	f.alice.session("ready")
	off := lastOf(t, f.store, "provider-off")
	if off.Detail["sessions"] != "2" {
		t.Fatalf("Activity recorded %+v", off)
	}
	if out := lastOf(t, f.store, "signed-out"); out.Actor != mustLookup(t, f.store, "bob").ID {
		t.Fatalf("Activity recorded %+v", out)
	}
	if word := d.comeBack(tr.answer("c", nil)); word != backStartAgain {
		t.Fatalf("a trip came back to %q", word)
	}
	// Turned off again, there is nothing to end.
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if len(kindOf(t, f.store, "provider-off")) != 1 {
		t.Fatal("turning off twice was recorded twice")
	}

	// On again with the same issuer and client ID, the links come back.
	f.advance(15 * time.Second)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	f.advance(15 * time.Second)
	if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backContinue {
		t.Fatalf("came back to %q", word)
	}
	// With no sign-in through it, turning off says none ended.
	b.stage("challenge")
	if w := b.send("DELETE", "/api/session", ""); w.Code != 204 {
		t.Fatalf("signing out got %d", w.Code)
	}
	proveAgain(t, f)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if off := lastOf(t, f.store, "provider-off"); off.Detail["sessions"] != "0" {
		t.Fatalf("Activity recorded %+v", off)
	}
}
