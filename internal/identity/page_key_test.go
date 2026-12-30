package identity

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// The page key of a test's browser, unless the test gives it another.
const testPageKey = "Synthetic-page-key-of-one-browser-000000000"

var testPage = pageOf(testPageKey)

func pageOf(key string) pageKey {
	id, ok := tokenID(key)
	if !ok {
		panic("the test's page key is not one")
	}
	return pageKey(id)
}

// noPageKey, as a client's page key, sends none.
const noPageKey = "none"

func showPageKey(r *http.Request, key string) {
	switch key {
	case noPageKey:
	case "":
		r.Header.Set(pageKeyHeader, testPageKey)
	default:
		r.Header.Set(pageKeyHeader, key)
	}
}

// login signs in from the test's browser, on this computer.
func (l *Lab) login(ctx context.Context, username, password, previous string) (string, error) {
	return l.loginFrom(ctx, "", testPage, "", username, password, previous)
}

// otherPageKey is well formed, and no session's.
const otherPageKey = "Another-page-key-of-another-browser-0000000"

// apiPaths is every path under /api/ the server's own code names, so a new
// route is held to the page key without this test being told of it. A path
// that goes on, as /api/users/, is asked with an ID.
func apiPaths(t *testing.T) []string {
	t.Helper()
	files, e := filepath.Glob("*.go")
	if e != nil {
		t.Fatal(e)
	}
	named := regexp.MustCompile("[\"`](/api/[a-z/-]+)[\"`]")
	found := map[string]bool{}
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		text, e := os.ReadFile(file)
		if e != nil {
			t.Fatal(e)
		}
		for _, path := range named.FindAllStringSubmatch(string(text), -1) {
			if strings.HasSuffix(path[1], "/") {
				found[path[1]+strings.Repeat("a", 32)] = true
			} else {
				found[path[1]] = true
			}
		}
	}
	if len(found) < 60 || !found["/api/access"] || !found["/api/users/"+strings.Repeat("a", 32)] {
		t.Fatalf("only %d API paths found", len(found))
	}
	return slices.Sorted(maps.Keys(found))
}

// The session's cookie, with no page key, another one, or one that is not
// written as a key, opens nothing: no request is answered, and none changes
// the session, spends a code or counts as use. Even the CSRF token beside it
// does not help.
func TestTheCookieAloneOpensNothing(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client("192.168.1.7:5000")
	own.signIn()
	id, _ := tokenID(own.cookies[cookieName].Value)
	f.advance(time.Minute) // so that use would show
	f.l.mu.Lock()
	clear(f.l.attempts) // what the sign-in counted
	clear(f.l.strangers)
	f.l.mu.Unlock()
	state := func() string {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		s := f.l.sessions[id]
		if s == nil {
			return "gone"
		}
		return fmt.Sprint(s.last, s.reauthUntil, s.stage, s.stepFailures, len(f.l.sessions), len(f.l.attempts)+len(f.l.strangers), len(mustLookup(t, f.s, "alice").Recovery))
	}
	before := state()
	paths := apiPaths(t)
	for what, page := range map[string]string{
		"no page key":           noPageKey,
		"another page key":      otherPageKey,
		"a key cut short":       own.page[:42],
		"a key made longer":     own.page + "A",
		"a padded key":          own.page + "=",
		"the key's digest":      base64.RawURLEncoding.EncodeToString(digestOf(own.page)),
		"the key in lower case": strings.ToLower(own.page),
	} {
		thief := f.client("192.168.1.7:5000")
		thief.cookies[cookieName] = &http.Cookie{Name: cookieName, Value: own.cookies[cookieName].Value}
		thief.csrf, thief.page = own.csrf, page
		for _, path := range paths {
			for _, method := range []string{"GET", "POST", "DELETE"} {
				want := []int{401}
				switch {
				case path == "/api/setup" && method == "GET": // says only whether Keybash is set up
					want = []int{200}
				case strings.HasSuffix(path, "socket") || path == "/api/remote/desktop": // no lease waits
					want = []int{403}
				case signInPath(httptest.NewRequest(method, path, nil)): // no page key, or no input
					want = []int{400}
					if _, keyed := requestPageKey(headerOnly(page)); keyed && path == "/api/passkey/sign-in/options" {
						want = []int{200} // a new browser's own challenge
					}
				}
				if w := thief.call(method, path, "{}"); !slices.Contains(want, w.Code) {
					t.Errorf("%s: %s %s answered %d", what, method, path, w.Code)
				}
			}
		}
		// A right code is refused with the rest, and not used up: hers below.
		if w := thief.call("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]})); w.Code != 401 {
			t.Errorf("%s: a code answered %d", what, w.Code)
		}
		if now := state(); now != before {
			t.Fatalf("%s changed the session: %s, was %s", what, now, before)
		}
	}
	own.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	own.session("ready")
}

func headerOnly(page string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	showPageKey(r, page)
	return r
}

func digestOf(key string) []byte {
	page := pageOf(key)
	return page[:]
}

// Pages and their files open with the cookie alone, since a browser asks for
// them without a header. They say nothing about the person.
func TestAPageSaysNothingAboutThePerson(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client("192.168.1.7:5000")
	own.signIn()
	own.page = noPageKey
	for _, path := range []string{"/account", "/users", "/activity"} {
		w := own.expect("GET", path, "", 200)
		for _, hers := range []string{"alice", own.csrf, mustLookup(t, f.s, "alice").ID} {
			if strings.Contains(fmt.Sprint(w.Header(), w.Body), hers) {
				t.Errorf("%s holds %q", path, hers)
			}
		}
	}
	own.expect("GET", "/remote/ssh/"+strings.Repeat("a", 32), "", 404)
}

// One request shows one page key, written in one way.
func TestAPageKeyIsExact(t *testing.T) {
	r := func(values ...string) *http.Request {
		r := httptest.NewRequest("GET", "/api/session", nil)
		for _, value := range values {
			r.Header.Add(pageKeyHeader, value)
		}
		return r
	}
	if page, ok := requestPageKey(r(testPageKey)); !ok || page != testPage || !page.is(testPage) {
		t.Fatal("a page key was not read")
	}
	for what, values := range map[string][]string{
		"none": {}, "empty": {""}, "two of them": {testPageKey, testPageKey}, "two in one": {testPageKey + ", " + testPageKey},
		"cut short": {testPageKey[:42]}, "too long": {testPageKey + "A"}, "padded": {testPageKey + "="},
		"spaces": {" " + testPageKey}, "a line end": {testPageKey[:42] + "\n"}, "standard base64": {strings.Repeat("+", 43)},
		"another way to write it": {testPageKey[:42] + "1"}, "not ASCII": {strings.Repeat("ş", 43)}, "very long": {strings.Repeat("A", 1<<16)},
	} {
		if page, ok := requestPageKey(r(values...)); ok || page != (pageKey{}) {
			t.Errorf("%s was read as a page key", what)
		}
	}
	// No key matches nothing, a session without one included.
	if (pageKey{}).is(pageKey{}) || (pageKey{}).is(testPage) || testPage.is(pageKey{}) || testPage.is(pageOf(otherPageKey)) {
		t.Fatal("a missing or another page key matched")
	}
}

// A sign-in without a page key starts nothing and costs nothing: no attempt
// is counted, no password checked, no code spent.
func TestASignInNeedsAPageKey(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	setup := f.client("192.168.1.7:5000")
	bodies := map[string]string{
		"/api/session":                 inputJSON(map[string]string{"username": "alice", "password": alicePassword}),
		"/api/bootstrap":               inputJSON(map[string]string{"code": otherPageKey, "username": "alice", "password": alicePassword}),
		"/api/invite":                  inputJSON(map[string]string{"code": otherPageKey, "username": "bob", "password": bobPassword}),
		"/api/password-reset":          inputJSON(map[string]string{"username": "alice", "code": otherPageKey, "factor": "000000", "password": nextPassword}),
		"/api/passkey/sign-in":         "{}",
		"/api/passkey/sign-in/options": "{}",
	}
	for _, page := range []string{noPageKey, setup.page[:42], setup.page + "="} {
		setup.page = page
		for path, body := range bodies {
			if w := setup.expect("POST", path, body, 400); len(w.Result().Cookies()) != 0 {
				t.Errorf("%s set a cookie", path)
			}
		}
	}
	f.l.mu.Lock()
	attempts, sessions, challenges := len(f.l.attempts)+len(f.l.strangers), len(f.l.sessions), len(f.l.passkeySignIns)
	f.l.mu.Unlock()
	if attempts != 0 || sessions != 0 || challenges != 0 {
		t.Fatalf("%d counts, %d sessions and %d challenges", attempts, sessions, challenges)
	}
	// Nor does anything else start one: only the key differs here.
	f.client("192.168.1.7:5000").signIn()
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	if _, e := f.l.issueLocked(newSession{username: "alice", page: testPage}); e != nil {
		t.Fatal("no session started with a page key")
	}
	if _, e := f.l.issueLocked(newSession{username: "alice"}); e == nil {
		t.Fatal("a session started with no page key")
	}
}

// The password-only lab, which keeps nothing, has the same rule.
func TestThePasswordLabNeedsBothSecretsToo(t *testing.T) {
	l := fixture(t)
	now := time.Now()
	l.mu.Lock()
	l.now = func() time.Time { return now }
	l.mu.Unlock()
	later := func(by time.Duration) {
		l.mu.Lock()
		defer l.mu.Unlock()
		now = now.Add(by)
	}
	raw := signIn(t, l, "alice", alicePassword, "")
	ask := func(method, path, body, cookie, page string) int {
		r := request(l, method, path, body, cookie)
		r.Header.Del(pageKeyHeader)
		showPageKey(r, page)
		return respond(l, r).Code
	}
	later(idleLife - time.Minute)
	for _, page := range []string{noPageKey, otherPageKey} {
		for _, one := range [][3]string{
			{"GET", "/api/session", ""}, {"POST", "/api/session/use", ""}, {"DELETE", "/api/session", ""},
			{"POST", "/api/password", jsonBody(map[string]string{"password": alicePassword, "next": nextPassword})},
		} {
			if code := ask(one[0], one[1], one[2], raw, page); code != 401 {
				t.Errorf("%s %s with the page key %q answered %d", one[0], one[1], page, code)
			}
		}
	}
	if code := ask("POST", "/api/session", jsonBody(map[string]string{"username": "alice", "password": alicePassword}), "", noPageKey); code != 400 {
		t.Errorf("a sign-in with no page key answered %d", code)
	}
	if code := ask("GET", "/", "", raw, noPageKey); code != 200 {
		t.Errorf("the page answered %d", code)
	}
	if code := ask("GET", "/api/session", "", raw, ""); code != 200 {
		t.Errorf("both secrets answered %d", code)
	}
	later(time.Minute)
	if code := ask("GET", "/api/session", "", raw, ""); code != 401 {
		t.Errorf("a page load or a refusal kept the session: %d", code)
	}
}

// Whatever gives a browser a new cookie keeps its page key: the new cookie
// answers to that key, and to no other.
func TestANewCookieKeepsItsPageKey(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	last := ""
	renewed := func(what, stage string) {
		t.Helper()
		value := c.cookies[cookieName].Value
		if value == last {
			t.Fatalf("%s gave no new cookie", what)
		}
		last = value
		thief := f.client(c.from)
		thief.cookies[cookieName] = c.cookies[cookieName]
		thief.expect("GET", "/api/session", "", 401)
		thief.page = noPageKey
		thief.expect("GET", "/api/session", "", 401)
		c.session(stage)
	}
	c.expect("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword}), 204)
	renewed("the password", "challenge")
	f.advance(31 * time.Second)
	c.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": otpCode(t, f.seed, f.now.Unix()/30)}), 204)
	renewed("the code", "ready")
	p, o := newSoftPasskey(t, passkeyES256, false), c.addOptions()
	c.expect("POST", "/api/passkeys", inputJSON(c.made(p, o, "Laptop")), 204)
	spare := newSoftPasskey(t, passkeyES256, false)
	c.add(spare, "Spare")
	c.expect("POST", "/api/passkeys/remove", inputJSON(map[string]string{"id": passkeyText(spare.id)}), 204)
	renewed("a removed passkey", "ready")
	if code := c.passkeySignIn(p, unText(t, o.Handle)).Code; code != 204 {
		t.Fatalf("the passkey answered %d", code)
	}
	renewed("a passkey", "ready")
	c.provedOnce()
	c.expect("POST", "/api/mfa/recovery", "{}", 200)
	renewed("new recovery codes", "ready")

	setup, e := f.s.CreateAccount("bob", bobPassword)
	if e != nil {
		t.Fatal("fixture account failed")
	}
	if code := c.password("bob", bobPassword); code != 204 {
		t.Fatalf("bob's password answered %d", code)
	}
	renewed("another person's password", "enroll")
	var seed struct{ Secret string }
	if json.Unmarshal(c.expect("POST", "/api/mfa/enrollment", inputJSON(map[string]string{"setup": setup}), 200).Body.Bytes(), &seed) != nil {
		t.Fatal("no seed for bob's phone")
	}
	c.expect("POST", "/api/mfa/confirm", inputJSON(map[string]string{"code": otpCode(t, seed.Secret, f.now.Unix()/30)}), 200)
	renewed("a first phone", "ready")
}

// Whoever holds only a person's cookies ends nothing of theirs by signing in
// with them: not the session, and not a passkey's waiting challenge.
func TestASignInEndsOnlyItsOwnBrowsersSession(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	if _, e := f.s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal("fixture account failed")
	}
	own := f.client("192.168.1.7:5000")
	own.signIn()
	p, o := newSoftPasskey(t, passkeyES256, false), own.addOptions()
	own.expect("POST", "/api/passkeys", inputJSON(own.made(p, o, "Laptop")), 204)
	own.session("ready")
	challenge := own.signInOptions()
	thief := func() *passkeyClient {
		c := f.client(own.from)
		for name, cookie := range own.cookies {
			c.cookies[name] = cookie
		}
		return c
	}
	if code := thief().password("bob", bobPassword); code != 204 {
		t.Fatalf("bob's sign-in answered %d", code)
	}
	own.session("ready")
	// The challenge is hers: the thief's try finds none and leaves it, and so
	// does asking for another.
	thief().expect("POST", "/api/passkey/sign-in", signedJSON(p.next(t, challenge, unText(t, o.Handle))), 401)
	thief().signInOptions()
	own.expect("POST", "/api/passkey/sign-in", signedJSON(p.next(t, challenge, unText(t, o.Handle))), 204)
	own.session("ready")
}

// The mark of a known browser is known with that browser's page key alone;
// with another it spends nothing of the person's.
func TestAMarkWithoutItsPageKeyIsUnknown(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	own := f.client(gateAddress)
	own.signIn()
	mark := own.cookies[browserCookie]
	delete(own.cookies, cookieName)
	f.advance(time.Minute)
	for _, page := range []pageKey{{}, testPage} {
		if got := f.s.knownBrowser(mark.Value, page, *f.now); got != (knownBrowser{}) {
			t.Fatalf("the mark alone is a known browser: %+v", got)
		}
	}
	if _, e := f.s.newBrowserMark(mustLookup(t, f.s, "alice").ID, pageKey{}, *f.now); e == nil {
		t.Fatal("a mark was made for no page key")
	}
	thief := f.client(gateAddress)
	thief.cookies[browserCookie] = mark
	for i := range loginAttempts {
		if code := thief.password("alice", bobPassword); code != http.StatusUnauthorized {
			t.Fatalf("attempt %d answered %d", i, code)
		}
	}
	if code := thief.password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("the mark alone had attempts of its own: %d", code)
	}
	if code := own.password("alice", alicePassword); code != http.StatusNoContent {
		t.Fatalf("the mark alone spent its browser's attempts: %d", code)
	}
}

// Only the page's own word keeps a session going: a page load, which the
// cookie alone can do, and the pages' regular questions do not.
func TestAPageLoadIsNoUseOfTheSession(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.signIn()
	f.advance(idleLife - time.Minute)
	c.expect("POST", "/api/session/use", "{}", 204)
	csrf := c.csrf
	c.csrf = ""
	c.expect("POST", "/api/session/use", "{}", 403)
	c.csrf = csrf
	f.advance(idleLife - time.Minute)
	c.expect("GET", "/account", "", 200)
	c.expect("GET", "/api/session", "", 200)
	c.expect("GET", "/api/session/use", "", 404)
	f.advance(time.Minute)
	c.expect("GET", "/api/session", "", 401)
	c.expect("POST", "/api/session/use", "{}", 401)
	c.expect("GET", "/account", "", 303)

	// Nor does it stretch the eight hours.
	c.signIn()
	for start := *f.now; f.now.Sub(start) < absoluteLife; f.advance(idleLife - time.Minute) {
		if w := c.call("POST", "/api/session/use", "{}"); w.Code != 204 {
			t.Fatalf("%s after the sign-in it answered %d", f.now.Sub(start), w.Code)
		}
	}
	c.expect("POST", "/api/session/use", "{}", 401)
}

// Somebody else signs in in another tab: a page left open from the session
// before is answered nothing of the new one's. A question that names no
// session, or the browser's own, is answered as ever; and any page may ask who
// is signed in, for that is how it finds out.
func TestAPageOfAnotherSessionIsAnsweredNothing(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.signIn()
	earlier := c.csrf
	f.advance(time.Minute)
	c.signIn()
	own := c.csrf
	if own == earlier {
		t.Fatal("two sessions have one CSRF token")
	}
	asked := 0
	for _, path := range apiPaths(t) {
		if path == "/api/setup" || path == "/api/session" || strings.HasSuffix(path, "socket") || path == "/api/remote/desktop" {
			continue
		}
		asked++
		c.csrf = earlier
		if w := c.call("GET", path, ""); w.Code != 401 || strings.Contains(w.Body.String(), "alice") {
			t.Errorf("GET %s answered %d to a page of an earlier session", path, w.Code)
		}
		for what, csrf := range map[string]string{"no session named": "", "its own session named": own} {
			c.csrf = csrf
			if w := c.call("GET", path, ""); w.Code == 401 {
				t.Errorf("GET %s, %s, answered 401", path, what)
			}
		}
	}
	if asked < 50 {
		t.Fatalf("asked %d paths", asked)
	}
	c.csrf = earlier
	c.session("ready")
	if c.csrf != own {
		t.Fatal("a page is not told that the session changed")
	}
}
