package identity

import (
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// passkeyLab is a persistent gateway reached by a name, or by an address,
// from 192.168.1.0/24, with alice signed up and her phone set.
type passkeyLab struct {
	t     *testing.T
	s     *Store
	l     *Lab
	now   *time.Time
	seed  string
	codes recoveryCodes // alice's recovery codes
}

func newPasskeyLab(t *testing.T, origin string, options ...Option) *passkeyLab {
	t.Helper()
	s, _, _, code := custodyFixture(t)
	now := time.Now()
	hash, e := HashPassword(alicePassword)
	if e != nil || s.bootstrap(code, "alice", hash, now) != nil {
		t.Fatal("fixture account failed")
	}
	_, seed, codes := enrollFixture(t, s, "alice", now)
	l, e := NewPersistent(origin, s, append(options, FromSources([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}))...)
	if e != nil {
		t.Fatal("persistent lab refused")
	}
	t.Cleanup(func() { _ = l.Close() })
	l.mu.Lock()
	l.now = func() time.Time { return now }
	l.mu.Unlock()
	return &passkeyLab{t: t, s: s, l: l, now: &now, seed: seed, codes: codes}
}

func (f *passkeyLab) advance(d time.Duration) { advance(f.l, f.now, d) }

// passkeyClient is one browser at one address. It keeps the session cookie
// the passkey sign-in cookie and the known browser's, as a browser does.
type passkeyClient struct {
	f       *passkeyLab
	from    string
	said    []string // the X-Forwarded-For headers it comes with
	cookies map[string]*http.Cookie
	csrf    string
	page    string // its page key, another for every browser
}

func (f *passkeyLab) client(from string) *passkeyClient {
	f.t.Helper()
	page, e := token()
	if e != nil {
		f.t.Fatal("no page key")
	}
	return &passkeyClient{f: f, from: from, cookies: map[string]*http.Cookie{}, page: page}
}

func (c *passkeyClient) call(method, path, body string) *httptest.ResponseRecorder {
	c.f.t.Helper()
	r := httptest.NewRequest(method, c.f.l.origin+path, strings.NewReader(body))
	r.RemoteAddr = c.from
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	r.Header.Set("Origin", c.f.l.origin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Keybash-Request", "1")
	r.Header.Set("X-Keybash-CSRF", c.csrf)
	showPageKey(r, c.page)
	for _, said := range c.said {
		r.Header.Add("X-Forwarded-For", said)
	}
	for _, cookie := range c.cookies {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	c.f.l.ServeHTTP(w, r)
	for _, cookie := range w.Result().Cookies() {
		if cookie.Name != cookieName && cookie.Name != passkeyCookie && cookie.Name != browserCookie {
			continue
		}
		if cookie.MaxAge < 0 {
			delete(c.cookies, cookie.Name)
		} else {
			c.cookies[cookie.Name] = cookie
		}
	}
	return w
}

func (c *passkeyClient) expect(method, path, body string, status int) *httptest.ResponseRecorder {
	c.f.t.Helper()
	w := c.call(method, path, body)
	if w.Code != status {
		c.f.t.Fatalf("%s %s from %s: got %d want %d", method, path, c.from, w.Code, status)
	}
	return w
}

func (c *passkeyClient) session(stage string) {
	c.f.t.Helper()
	w := c.expect("GET", "/api/session", "", 200)
	var data struct{ CSRF, Stage string }
	if json.Unmarshal(w.Body.Bytes(), &data) != nil || data.Stage != stage || data.CSRF == "" {
		c.f.t.Fatalf("session stage %q, want %q", data.Stage, stage)
	}
	c.csrf = data.CSRF
}

// signIn signs alice in with her password and phone: a ready, fresh session.
func (c *passkeyClient) signIn() {
	c.f.t.Helper()
	c.expect("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword}), 204)
	c.session("challenge")
	c.f.advance(31 * time.Second) // a code not used before
	c.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": otpCode(c.f.t, c.f.seed, c.f.now.Unix()/30)}), 204)
	c.session("ready")
}

type addOptions struct {
	Challenge, RP, Handle, Name string
	Exclude                     []string
	Algorithms                  []int
}

func unText(t *testing.T, s string) []byte {
	t.Helper()
	b, e := base64.RawURLEncoding.Strict().DecodeString(s)
	if e != nil {
		t.Fatalf("not base64url: %q", s)
	}
	return b
}

func (c *passkeyClient) addOptions() addOptions {
	c.f.t.Helper()
	c.provedOnce()
	var o addOptions
	if json.Unmarshal(c.expect("POST", "/api/passkeys/options", "{}", 200).Body.Bytes(), &o) != nil {
		c.f.t.Fatal("options did not read")
	}
	return o
}

// made is a new passkey for these options, as the page sends it.
func (c *passkeyClient) made(p *softPasskey, o addOptions, name string) map[string]string {
	c.f.t.Helper()
	m := p.creation(c.f.t, p.ceremony("webauthn.create", unText(c.f.t, o.Challenge)))
	return map[string]string{"name": name, "id": passkeyText(m.ID), "client": passkeyText(m.ClientData), "auth": passkeyText(m.AuthData),
		"key": passkeyText(m.PublicKey), "algorithm": strconv.Itoa(m.Algorithm)}
}

func (c *passkeyClient) add(p *softPasskey, name string) {
	c.f.t.Helper()
	c.expect("POST", "/api/passkeys", inputJSON(c.made(p, c.addOptions(), name)), 204)
}

func signedJSON(a passkeyAssertion) string {
	return inputJSON(map[string]string{"id": passkeyText(a.ID), "client": passkeyText(a.ClientData), "auth": passkeyText(a.AuthData),
		"signature": passkeyText(a.Signature), "handle": passkeyText(a.UserHandle)})
}

// signInOptions asks for a sign-in challenge, as the sign-in page does.
func (c *passkeyClient) signInOptions() []byte {
	c.f.t.Helper()
	var o struct{ Challenge, RP string }
	if json.Unmarshal(c.expect("POST", "/api/passkey/sign-in/options", "{}", 200).Body.Bytes(), &o) != nil || o.RP != passkeyRPID || c.cookies[passkeyCookie] == nil {
		c.f.t.Fatal("sign-in options invalid")
	}
	return unText(c.f.t, o.Challenge)
}

func (c *passkeyClient) passkeySignIn(p *softPasskey, handle []byte) *httptest.ResponseRecorder {
	c.f.t.Helper()
	return c.call("POST", "/api/passkey/sign-in", signedJSON(p.next(c.f.t, c.signInOptions(), handle)))
}

func (c *passkeyClient) confirmOptions() []byte {
	c.f.t.Helper()
	var o struct {
		Challenge, RP string
		Allow         []string
	}
	if json.Unmarshal(c.expect("POST", "/api/reauth/passkey/options", "{}", 200).Body.Bytes(), &o) != nil || o.RP != passkeyRPID || len(o.Allow) == 0 {
		c.f.t.Fatal("confirm options invalid")
	}
	return unText(c.f.t, o.Challenge)
}

// setAccount changes alice's record directly, as another administrator or
// the console would.
func setAccount(t *testing.T, s *Store, name string, set func(*durableAccount)) {
	t.Helper()
	a := mustLookup(t, s, name)
	if s.update(func(tx *bolt.Tx) error {
		b, e := s.readAccount(tx, a.ID)
		if e != nil {
			return e
		}
		set(&b)
		return s.saveAccount(tx, b)
	}) != nil {
		t.Fatal("fixture change refused")
	}
}

func kindOf(t *testing.T, s *Store, kind string) []activityEntry {
	t.Helper()
	return entries(t, s, activityFilter{Kinds: map[string]bool{kind: true}})
}

// freshOnly is a request that needs a factor proved within freshProof and, for
// unknownPasskey, changes nothing: 428 when stale, 404 when fresh.
const freshOnly = "/api/passkeys/remove"

var unknownPasskey = inputJSON(map[string]string{"id": passkeyText(bytes.Repeat([]byte{7}, 16))})

func TestAPasskeyIsAddedAndSignsIn(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.signIn()
	var setup struct{ Passkeys bool }
	if json.Unmarshal(c.expect("GET", "/api/setup", "", 200).Body.Bytes(), &setup) != nil || !setup.Passkeys {
		t.Fatal("a named copy does not offer passkeys")
	}
	// The options: this name, a new handle for the person, nothing to leave
	// out yet, and the three algorithms.
	o := c.addOptions()
	handle := unText(t, o.Handle)
	if o.RP != passkeyRPID || o.Name != "alice" || len(handle) != passkeyHandleSize || len(o.Exclude) != 0 || !slices.Equal(o.Algorithms, []int{passkeyEdDSA, passkeyES256, passkeyRS256}) {
		t.Fatalf("options %+v", o)
	}
	names := map[int]string{passkeyES256: "Security key", passkeyEdDSA: "Phone", passkeyRS256: "Work laptop"}
	keys := map[int]*softPasskey{}
	var ids []string
	for _, alg := range []int{passkeyES256, passkeyEdDSA, passkeyRS256} {
		p := newSoftPasskey(t, alg, alg == passkeyEdDSA) // the phone's is synced
		keys[alg] = p
		if alg != passkeyES256 {
			o = c.addOptions()
		}
		// The handle stays the person's; passkeys they have are left out.
		if !bytes.Equal(unText(t, o.Handle), handle) || !slices.Equal(o.Exclude, ids) {
			t.Fatalf("options for a later passkey %+v", o)
		}
		body := inputJSON(c.made(p, o, names[alg]))
		c.expect("POST", "/api/passkeys", body, 204)
		// The challenge was used: the same passkey again finds none.
		c.expect("POST", "/api/passkeys", body, 403)
		ids = append(ids, passkeyText(p.id))
	}
	var list struct{ Passkeys []passkeySummary }
	if json.Unmarshal(c.expect("GET", "/api/passkeys", "", 200).Body.Bytes(), &list) != nil || len(list.Passkeys) != 3 {
		t.Fatal("the list does not hold three passkeys")
	}
	for i, alg := range []int{passkeyES256, passkeyEdDSA, passkeyRS256} {
		got := list.Passkeys[i]
		if got.ID != ids[i] || got.Name != names[alg] || got.Synced != (alg == passkeyEdDSA) || got.Added != f.now.Unix() || got.Used != 0 {
			t.Fatalf("listed %+v", got)
		}
	}
	added := kindOf(t, f.s, "passkey-added")
	if len(added) != 3 || added[0].Detail["passkey"] != "Work laptop" || added[0].ActorName != "alice" || added[0].Source != "192.168.1.7" {
		t.Fatalf("passkey-added entries %+v", added)
	}
	// People shows how many, and nothing else about them.
	var people struct{ Accounts []map[string]any }
	if json.Unmarshal(c.expect("GET", "/api/users", "", 200).Body.Bytes(), &people) != nil || len(people.Accounts) != 1 || people.Accounts[0]["passkeys"] != float64(3) || len(people.Accounts[0]) != 5 {
		t.Fatalf("People lists %+v", people.Accounts)
	}
	c.expect("DELETE", "/api/session", "", 204)

	// Each passkey signs alice in on a new browser: a ready session with a
	// fresh proof, recorded with the passkey's name.
	for _, alg := range []int{passkeyES256, passkeyEdDSA, passkeyRS256} {
		f.advance(time.Minute)
		d := f.client("192.168.1.8:5000")
		d.expect("GET", "/api/session", "", 401)
		w := d.passkeySignIn(keys[alg], handle)
		if w.Code != 204 || d.cookies[passkeyCookie] != nil || d.cookies[cookieName] == nil {
			t.Fatalf("%s: passkey sign-in got %d", names[alg], w.Code)
		}
		d.session("ready")
		d.expect("POST", freshOnly, unknownPasskey, 404)
		signedIn := kindOf(t, f.s, "signed-in")
		if signedIn[0].Detail["factor"] != "passkey" || signedIn[0].Detail["passkey"] != names[alg] || signedIn[0].Source != "192.168.1.8" {
			t.Fatalf("signed-in entry %+v", signedIn[0])
		}
		d.expect("DELETE", "/api/session", "", 204)
	}
	a := mustLookup(t, f.s, "alice")
	for i, alg := range []int{passkeyES256, passkeyEdDSA, passkeyRS256} {
		if a.Passkeys[i].Count != keys[alg].count || a.Passkeys[i].Used != f.now.Unix()-int64(2-i)*60 {
			t.Fatalf("%s's counter or use not kept: %+v", names[alg], a.Passkeys[i])
		}
	}
	// A sign-in in a browser that still holds a session replaces it.
	e := f.client("192.168.1.9:5000")
	e.signIn()
	old := e.cookies[cookieName]
	if e.passkeySignIn(keys[passkeyES256], handle).Code != 204 || e.cookies[cookieName].Value == old.Value {
		t.Fatal("the passkey sign-in did not replace the session")
	}
	stale := f.client("192.168.1.9:5000")
	stale.cookies[cookieName], stale.page = old, e.page
	stale.expect("GET", "/api/session", "", 401)
}

func TestAPasskeySignInIsRefusedLikeAWrongPassword(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.signIn()
	p := newSoftPasskey(t, passkeyES256, false)
	c.add(p, "Security key")
	handle := mustLookup(t, f.s, "alice").Handle
	c.expect("DELETE", "/api/session", "", 204)
	alice := mustLookup(t, f.s, "alice").ID

	host := 10
	fresh := func() *passkeyClient { host++; return f.client(fmt.Sprintf("192.168.1.%d:5000", host)) }
	refused := func(name string, w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status {
			t.Fatalf("%s: got %d want %d", name, w.Code, status)
		}
	}
	signedWith := func(d *passkeyClient, change func(*passkeyAssertion)) *httptest.ResponseRecorder {
		t.Helper()
		a := p.next(t, d.signInOptions(), handle)
		change(&a)
		return d.call("POST", "/api/passkey/sign-in", signedJSON(a))
	}
	// Each refusal from its own address, which then holds no session.
	for name, change := range map[string]func(*passkeyAssertion){
		"a wrong signature":     func(a *passkeyAssertion) { a.Signature[len(a.Signature)-1] ^= 1 },
		"another passkey's ID":  func(a *passkeyAssertion) { a.ID = bytes.Repeat([]byte{7}, 32) },
		"a challenge not given": func(a *passkeyAssertion) { *a = p.assertion(t, p.ceremony("webauthn.get", randomBytes(t, 32)), handle) },
	} {
		d := fresh()
		refused(name, signedWith(d, change), 401)
		d.expect("GET", "/api/session", "", 401)
	}
	// One entry each, since each came from its own address.
	byAlice := kindOf(t, f.s, "sign-in-refused")
	for _, e := range byAlice {
		if len(byAlice) != 3 || e.Actor != alice || e.Detail["step"] != "passkey" || e.Detail["count"] != "1" {
			t.Fatalf("refusals for alice are recorded as %+v", byAlice)
		}
	}
	// A handle nobody has: refused the same way, and recorded without a name.
	d := fresh()
	refused("a handle nobody has", signedWith(d, func(a *passkeyAssertion) { a.UserHandle = randomBytes(t, 32) }), 401)
	if nobody := kindOf(t, f.s, "sign-in-refused"); len(nobody) != 4 || nobody[0].Actor != "" || nobody[0].Detail["step"] != "passkey" {
		t.Fatalf("a refusal for no account is recorded as %+v", nobody[0])
	}
	// No challenge asked, one past its two minutes, one given to another
	// address, and one used already.
	d = fresh()
	refused("no challenge", d.call("POST", "/api/passkey/sign-in", signedJSON(p.next(t, randomBytes(t, 32), handle))), 401)
	d = fresh()
	challenge := d.signInOptions()
	f.advance(passkeySignInLife)
	refused("a challenge past its time", d.call("POST", "/api/passkey/sign-in", signedJSON(p.next(t, challenge, handle))), 401)
	d, moved := fresh(), fresh()
	challenge = d.signInOptions()
	moved.cookies[passkeyCookie] = d.cookies[passkeyCookie]
	refused("a challenge from another address", moved.call("POST", "/api/passkey/sign-in", signedJSON(p.next(t, challenge, handle))), 401)
	// Without a challenge in time from this address nothing was looked up,
	// so nothing was recorded.
	if n := len(kindOf(t, f.s, "sign-in-refused")); n != 4 {
		t.Fatalf("a sign-in without its challenge was recorded: %d entries", n)
	}
	d = fresh()
	challenge = d.signInOptions()
	held := d.cookies[passkeyCookie]
	body := signedJSON(p.next(t, challenge, handle))
	refused("a right passkey", d.call("POST", "/api/passkey/sign-in", body), 204)
	d.cookies[passkeyCookie] = held
	refused("the same challenge again", d.call("POST", "/api/passkey/sign-in", body), 401)

	// Malformed input is refused as input.
	d = fresh()
	good := p.next(t, d.signInOptions(), handle)
	for name, input := range map[string]string{
		"nothing":            "{}",
		"a field more":       strings.TrimSuffix(signedJSON(good), "}") + `,"name":"x"}`,
		"padded base64":      strings.Replace(signedJSON(good), passkeyText(good.UserHandle), passkeyText(good.UserHandle)+"=", 1),
		"standard base64":    strings.Replace(signedJSON(good), `"id":"`, `"id":"+/`, 1),
		"a signature longer": strings.Replace(signedJSON(good), passkeyText(good.Signature), passkeyText(make([]byte, passkeySignatureMax+1)), 1),
		"a handle longer":    strings.Replace(signedJSON(good), passkeyText(good.UserHandle), passkeyText(make([]byte, 33)), 1),
	} {
		refused(name, d.call("POST", "/api/passkey/sign-in", input), 400)
	}

	// A counter that went back is refused and recorded as a possible copy.
	p.count = 0
	d = fresh()
	refused("a counter gone back", d.passkeySignIn(p, handle), 401)
	if back := kindOf(t, f.s, "passkey-counter"); len(back) != 1 || back[0].Actor != alice || back[0].Detail["passkey"] != "Security key" {
		t.Fatalf("passkey-counter entries %+v", back)
	}
	p.count = 50

	// Blocked, or with the phone reset: the passkey no longer signs in.
	setAccount(t, f.s, "alice", func(a *durableAccount) { a.Disabled = true; a.Revision++ })
	before, signedIn := mustLookup(t, f.s, "alice").Passkeys[0], len(kindOf(t, f.s, "signed-in"))
	refused("blocked", fresh().passkeySignIn(p, handle), 401)
	// Refused as the use commits: no sign-in recorded, the counter not moved.
	if after := mustLookup(t, f.s, "alice").Passkeys[0]; after.Count != before.Count || after.Used != before.Used || len(kindOf(t, f.s, "signed-in")) != signedIn {
		t.Fatal("a blocked person's passkey was used")
	}
	setAccount(t, f.s, "alice", func(a *durableAccount) { a.Disabled = false; a.Revision++ })
	refused("unblocked", fresh().passkeySignIn(p, handle), 204)

	// Passkey sign-ins count with password sign-ins, per address and person.
	f.advance(time.Minute)
	d = fresh()
	for range loginAttempts {
		refused("wrong", signedWith(d, func(a *passkeyAssertion) { a.Signature[len(a.Signature)-1] ^= 1 }), 401)
	}
	refused("a right passkey past the limit", d.passkeySignIn(p, handle), 429)
	refused("the password past the limit", d.call("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword})), 429)
	refused("another address", fresh().passkeySignIn(p, handle), 204)
	// And per address, across every passkey it tries.
	f.advance(time.Minute)
	d = fresh()
	for range sourceAttempts {
		refused("a handle nobody has", signedWith(d, func(a *passkeyAssertion) { a.UserHandle = randomBytes(t, 32) }), 401)
	}
	refused("a right passkey past the address's limit", d.passkeySignIn(p, handle), 429)

	// Waiting challenges: eight from one address; a browser asking again
	// replaces its own; and 256 in all.
	f.advance(passkeySignInLife)
	one := fresh()
	for range 20 {
		one.signInOptions()
	}
	for range maxSourceSignIns - 1 {
		f.client(one.from).signInOptions()
	}
	if f.client(one.from).call("POST", "/api/passkey/sign-in/options", "{}").Code != 429 {
		t.Fatal("a ninth waiting challenge from one address was given")
	}
	f.advance(passkeySignInLife)
	for i := range maxPasskeySignIns / maxSourceSignIns {
		for range maxSourceSignIns {
			f.client(fmt.Sprintf("192.168.1.%d:5000", 100+i)).signInOptions()
		}
	}
	last := f.client("192.168.1.200:5000")
	refused("one past every bound", last.call("POST", "/api/passkey/sign-in/options", "{}"), 429)
	f.advance(passkeySignInLife)
	last.signInOptions()
}

func TestPasskeysNeedANameAndAFreshProof(t *testing.T) {
	// Reached by an address: nothing is offered, and every request refused.
	a := newPasskeyLab(t, "https://192.168.1.10:8443")
	c := a.client("192.168.1.7:5000")
	var setup struct{ Passkeys bool }
	if json.Unmarshal(c.expect("GET", "/api/setup", "", 200).Body.Bytes(), &setup) != nil || setup.Passkeys {
		t.Fatal("a copy reached by its address offers passkeys")
	}
	c.expect("POST", "/api/passkey/sign-in/options", "{}", 404)
	c.expect("POST", "/api/passkey/sign-in", "{}", 404)
	c.signIn()
	var session struct{ Passkeys bool }
	if json.Unmarshal(c.expect("GET", "/api/session", "", 200).Body.Bytes(), &session) != nil || session.Passkeys {
		t.Fatal("the session offers passkeys under an address")
	}
	for _, path := range []string{"/api/passkeys/options", "/api/passkeys", "/api/passkeys/remove", "/api/reauth/passkey/options", "/api/reauth/passkey"} {
		c.expect("POST", path, "{}", 404)
	}
	c.expect("GET", "/api/passkeys", "", 404)

	// Under a name: signed out, nothing; half signed in, nothing.
	f := newPasskeyLab(t, passkeyOrigin)
	c = f.client("192.168.1.7:5000")
	c.expect("GET", "/api/passkeys", "", 401)
	c.expect("POST", "/api/passkeys/options", "{}", 401)
	c.expect("POST", "/api/reauth/passkey/options", "{}", 401)
	c.expect("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword}), 204)
	c.session("challenge")
	for _, path := range []string{"/api/passkeys/options", "/api/reauth/passkey/options"} {
		c.expect("POST", path, "{}", 403)
	}
	c.expect("GET", "/api/passkeys", "", 403)
	c.expect("DELETE", "/api/session", "", 204)

	// Ready: the session says passkeys are offered; listing needs no fresh
	// proof, adding and removing do.
	c.signIn()
	if json.Unmarshal(c.expect("GET", "/api/session", "", 200).Body.Bytes(), &session) != nil || !session.Passkeys {
		t.Fatal("the session does not offer passkeys under a name")
	}
	p := newSoftPasskey(t, passkeyES256, false)
	c.add(p, "Security key")
	o := c.addOptions()
	f.advance(freshProof)
	c.expect("GET", "/api/passkeys", "", 200)
	c.expect("POST", "/api/passkeys/options", "{}", 428)
	c.expect("POST", "/api/passkeys", inputJSON(c.made(newSoftPasskey(t, passkeyES256, false), o, "Late")), 428)
	c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": passkeyText(p.id)}), 428)
	if n := len(mustLookup(t, f.s, "alice").Passkeys); n != 1 {
		t.Fatalf("a stale request changed the passkeys: %d", n)
	}
	// Confirming needs no fresh proof; paths and methods that are not here.
	c.confirmOptions()
	c.expect("GET", "/api/passkeys/options", "", 404)
	c.expect("POST", "/api/passkeys/other", "{}", 404)
	c.expect("DELETE", "/api/passkeys", "", 404)
}

func TestAPasskeyConfirmsAChange(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c, other := f.client("192.168.1.7:5000"), f.client("192.168.1.8:5000")
	c.signIn()
	// No passkey yet: nothing to confirm with.
	c.expect("POST", "/api/reauth/passkey/options", "{}", 409)
	p := newSoftPasskey(t, passkeyRS256, false)
	c.add(p, "Work laptop")
	handle := mustLookup(t, f.s, "alice").Handle
	confirm := func(c *passkeyClient, a passkeyAssertion, status int) {
		t.Helper()
		c.expect("POST", "/api/reauth/passkey", signedJSON(a), status)
	}

	f.advance(freshProof)
	c.expect("POST", freshOnly, unknownPasskey, 428)
	confirm(c, p.next(t, c.confirmOptions(), handle), 204)
	c.expect("POST", freshOnly, unknownPasskey, 404)
	if got := kindOf(t, f.s, "confirmed"); len(got) != 1 || got[0].Detail["factor"] != "passkey" || got[0].Detail["passkey"] != "Work laptop" {
		t.Fatalf("confirmed entries %+v", got)
	}
	// The ten minutes start at the confirmation.
	f.advance(freshProof - time.Second)
	c.expect("POST", freshOnly, unknownPasskey, 404)
	f.advance(time.Second)
	c.expect("POST", freshOnly, unknownPasskey, 428)

	// Malformed input is refused as input and spends nothing.
	for range stepUpFailures + 1 {
		c.expect("POST", "/api/reauth/passkey", "{}", 400)
	}
	// Refusals: the challenge used up, a wrong signature, no challenge, a
	// handle not hers, and one past its five minutes.
	challenge := c.confirmOptions()
	good := p.next(t, challenge, handle)
	confirm(c, good, 204)
	confirm(c, good, 401)
	bad := p.next(t, c.confirmOptions(), handle)
	bad.Signature[0] ^= 1
	confirm(c, bad, 401)
	f.advance(time.Minute) // a new minute for the per-person limit
	confirm(c, p.next(t, randomBytes(t, 32), handle), 401)
	strange := p.next(t, c.confirmOptions(), handle)
	strange.UserHandle = randomBytes(t, 32)
	confirm(c, strange, 401)
	if got := kindOf(t, f.s, "confirm-refused"); len(got) != 4 || got[0].Detail["factor"] != "passkey" {
		t.Fatalf("confirm-refused entries %+v", got)
	}
	c.expect("GET", "/api/session", "", 200)
	// The fifth refusal in a row ends this session, and only this one.
	other.signIn()
	late := c.confirmOptions()
	f.advance(passkeySessionLife)
	confirm(c, p.next(t, late, handle), 401)
	c.expect("GET", "/api/session", "", 401)
	other.expect("GET", "/api/session", "", 200)

	// A right one resets the count; a counter gone back is refused and
	// recorded as a possible copy.
	f.advance(time.Minute)
	confirm(other, bad, 401)
	confirm(other, p.next(t, other.confirmOptions(), handle), 204)
	f.advance(time.Minute) // a new minute for the per-person limit
	for range stepUpFailures - 1 {
		confirm(other, bad, 401)
	}
	other.expect("GET", "/api/session", "", 200)
	f.advance(time.Minute)
	confirm(other, p.next(t, other.confirmOptions(), handle), 204)
	p.count = 1
	confirm(other, p.next(t, other.confirmOptions(), handle), 401)
	if back := kindOf(t, f.s, "passkey-counter"); len(back) != 1 || back[0].Detail["passkey"] != "Work laptop" {
		t.Fatalf("passkey-counter entries %+v", back)
	}
	// The per-person limit answers 429 without trying, so it ends nothing.
	f.advance(time.Minute)
	third := f.client("192.168.1.9:5000")
	third.signIn()
	for range reauthAttempts {
		third.confirmOptions()
		confirm(third, bad, 401)
		if third.call("GET", "/api/session", "").Code != 200 {
			break
		}
	}
	confirm(other, bad, 429)
	other.expect("GET", "/api/session", "", 200)
}

func TestRemovingAPasskeyKeepsOnlyThisSession(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c, other := f.client("192.168.1.7:5000"), f.client("192.168.1.8:5000")
	c.signIn()
	lost, kept := newSoftPasskey(t, passkeyES256, false), newSoftPasskey(t, passkeyEdDSA, true)
	c.add(lost, "Lost phone")
	c.add(kept, "Laptop")
	handle := mustLookup(t, f.s, "alice").Handle
	other.signIn()
	c.expect("POST", "/api/passkeys/remove", "{}", 400)
	c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": "not base64!"}), 400)
	c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": passkeyText(randomBytes(t, 16))}), 404)
	c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": passkeyText(lost.id)}), 204)
	// This session goes on, with the fresh proof it had; every other ends.
	c.session("ready")
	c.expect("POST", freshOnly, unknownPasskey, 404)
	other.expect("GET", "/api/session", "", 401)
	if got := kindOf(t, f.s, "passkey-removed"); len(got) != 1 || got[0].Detail["passkey"] != "Lost phone" || got[0].ActorName != "alice" {
		t.Fatalf("passkey-removed entries %+v", got)
	}
	c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": passkeyText(lost.id)}), 404)
	if f.client("192.168.1.9:5000").passkeySignIn(lost, handle).Code != 401 {
		t.Fatal("a removed passkey signed in")
	}
	if f.client("192.168.1.10:5000").passkeySignIn(kept, handle).Code != 204 {
		t.Fatal("the kept passkey did not sign in")
	}
	// Reset access clears the rest: the handle is still hers, and finds no
	// passkey.
	setAccount(t, f.s, "alice", func(a *durableAccount) { clearFactors(a); a.Revision++ })
	if f.client("192.168.1.11:5000").passkeySignIn(kept, handle).Code != 401 {
		t.Fatal("a passkey signed in after the phone was reset")
	}
}

func TestEachAdditionRefusesWhatItShould(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c, other := f.client("192.168.1.7:5000"), f.client("192.168.1.8:5000")
	c.signIn()
	other.signIn()
	p := newSoftPasskey(t, passkeyES256, false)
	// No challenge asked; one past its five minutes; one given to another
	// session.
	c.expect("POST", "/api/passkeys", inputJSON(c.made(p, addOptions{Challenge: passkeyText(randomBytes(t, 32))}, "Key")), 403)
	o := c.addOptions()
	f.advance(passkeySessionLife)
	c.expect("POST", "/api/passkeys", inputJSON(c.made(p, o, "Key")), 403)
	c.signIn()
	other.signIn()
	o = other.addOptions()
	c.expect("POST", "/api/passkeys", inputJSON(c.made(p, o, "Key")), 403)
	// A ceremony made for another name.
	o = c.addOptions()
	wrong := p.ceremony("webauthn.create", unText(t, o.Challenge))
	wrong.origin = "https://keybash.example.evil:8443"
	m := p.creation(t, wrong)
	c.expect("POST", "/api/passkeys", inputJSON(map[string]string{"name": "Key", "id": passkeyText(m.ID), "client": passkeyText(m.ClientData),
		"auth": passkeyText(m.AuthData), "key": passkeyText(m.PublicKey), "algorithm": "-7"}), 403)
	// Input: the name and the algorithm as words.
	o = c.addOptions()
	for name, change := range map[string]func(map[string]string){
		"no name":             func(b map[string]string) { b["name"] = "" },
		"a name too long":     func(b map[string]string) { b["name"] = strings.Repeat("a", passkeyNameMax+1) },
		"a name with a space": func(b map[string]string) { b["name"] = "Key " },
		"-07":                 func(b map[string]string) { b["algorithm"] = "-07" },
		"+7":                  func(b map[string]string) { b["algorithm"] = "+7" },
		"another algorithm":   func(b map[string]string) { b["algorithm"] = "-35" },
		"no algorithm":        func(b map[string]string) { delete(b, "algorithm") },
		"a field more":        func(b map[string]string) { b["handle"] = o.Handle },
	} {
		body := c.made(p, o, "Key")
		change(body)
		if w := c.call("POST", "/api/passkeys", inputJSON(body)); w.Code != 400 {
			t.Fatalf("%s: got %d", name, w.Code)
		}
	}
	// Each refusal used the challenge.
	c.expect("POST", "/api/passkeys", inputJSON(c.made(p, o, "Key")), 403)
	if len(mustLookup(t, f.s, "alice").Passkeys) != 0 {
		t.Fatal("a refused addition kept a passkey")
	}

	// The same passkey twice, and ten in all.
	c.add(p, "Key")
	c.expect("POST", "/api/passkeys", inputJSON(c.made(p, c.addOptions(), "Key again")), 409)
	for i := range passkeyMax - 1 {
		if i%4 == 0 {
			f.advance(time.Minute) // within the per-person limit
			c.signIn()
		}
		c.add(newSoftPasskey(t, passkeyEdDSA, true), fmt.Sprintf("Key %d", i+2))
	}
	c.provedOnce()
	c.expect("POST", "/api/passkeys/options", "{}", 409)
	if n := len(mustLookup(t, f.s, "alice").Passkeys); n != passkeyMax {
		t.Fatalf("alice has %d passkeys", n)
	}
	// Additions and removals are limited per person.
	f.advance(time.Minute)
	c.signIn()
	for range passkeyAttempts {
		c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": passkeyText(randomBytes(t, 16))}), 404)
	}
	c.provedOnce()
	c.expect("POST", "/api/passkeys/options", "{}", 429)
}
