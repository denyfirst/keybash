package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/oidc"
	"github.com/denyfirst/keybash/internal/provider"
)

const (
	testAuthorize = "https://login.example.com/tenant/oauth2/v2.0/authorize"
	testTokenAt   = "https://login.example.com/tenant/oauth2/v2.0/token"
)

// idSigner signs ID tokens as the provider would, with an Ed25519 key the
// fake helper publishes as its only key.
type idSigner struct {
	key ed25519.PrivateKey
	kid string
}

func newIDSigner(t *testing.T, helper *fakeHelper, kid string) *idSigner {
	t.Helper()
	s := otherSigner(t, kid)
	helper.set(func(h *fakeHelper) { h.documents[testKeysAt] = s.keySet() })
	return s
}

// otherSigner is a key the provider does not publish.
func otherSigner(t *testing.T, kid string) *idSigner {
	t.Helper()
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return &idSigner{private, kid}
}

func (s *idSigner) keySet() []byte {
	public := s.key.Public().(ed25519.PublicKey)
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(public), "kid": s.kid, "use": "sig"}}})
	return b
}

func (s *idSigner) sign(claims map[string]any) string {
	header, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": s.kid, "typ": "JWT"})
	payload, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	return signed + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.key, []byte(signed)))
}

// browser is one browser at its own address. It keeps every cookie, and
// comes back from the provider as a top-level navigation from another site
// does: without its SameSite=Strict cookies.
type browser struct {
	t       *testing.T
	l       *Lab
	from    string
	cookies map[string]*http.Cookie
	csrf    string // the session's, once read (session)
}

func newBrowser(t *testing.T, l *Lab, from string) *browser {
	return &browser{t: t, l: l, from: from, cookies: map[string]*http.Cookie{}}
}

func (b *browser) send(method, target, body string) *httptest.ResponseRecorder {
	b.t.Helper()
	r := httptest.NewRequest(method, b.l.origin+target, strings.NewReader(body))
	r.RemoteAddr = b.from + ":5000"
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	crossSite := method == "GET" && strings.HasPrefix(target, providerBackPath)
	if crossSite {
		r.Header.Set("Sec-Fetch-Site", "cross-site")
	} else {
		r.Header.Set("Origin", b.l.origin)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Keybash-Request", "1")
		if b.csrf != "" {
			r.Header.Set("X-Keybash-CSRF", b.csrf)
		}
	}
	for _, c := range b.cookies {
		if !crossSite || c.SameSite != http.SameSiteStrictMode {
			r.AddCookie(c)
		}
	}
	w := httptest.NewRecorder()
	b.l.ServeHTTP(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
	}
	return w
}

// proveAgain renews alice's fresh proof with one of her recovery codes.
func proveAgain(t *testing.T, f *adminLab) {
	t.Helper()
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.codes = f.codes[1:]
}

// trip is the address a browser was sent to at the provider.
type trip struct {
	at *url.URL
	q  url.Values
}

// acceptInvite starts accepting an invite at the provider.
func (b *browser) acceptInvite(name, code string) trip {
	b.t.Helper()
	w := b.send("POST", "/api/invite/provider", inputJSON(map[string]string{"username": name, "code": code}))
	var reply struct{ URL string }
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &reply) != nil {
		b.t.Fatalf("accepting %s's invite got %d", name, w.Code)
	}
	u, e := url.Parse(reply.URL)
	if e != nil {
		b.t.Fatal("the provider's address does not read")
	}
	return trip{u, u.Query()}
}

// comeBack comes back from the provider with query, and returns the word
// the sign-in page is sent with.
func (b *browser) comeBack(query string) string {
	b.t.Helper()
	w := b.send("GET", providerBackPath+"?"+query, "")
	location := w.Header().Get("Location")
	word, found := strings.CutPrefix(location, "/login#provider=")
	if w.Code != http.StatusSeeOther || !found || w.Body.Len() > 0 && strings.Contains(w.Body.String(), "code=") {
		b.t.Fatalf("coming back got %d %q", w.Code, location)
	}
	if b.cookies[providerCookie] != nil {
		b.t.Fatal("the trip's cookie outlived coming back")
	}
	return word
}

// answer is the query a provider sends a browser back with.
func (tr trip) answer(code string, change map[string]string) string {
	v := url.Values{"code": {code}, "state": {tr.q.Get("state")}, "iss": {testIssuer}}
	for name, value := range change {
		if value == "\x00" {
			v.Del(name)
		} else {
			v.Set(name, value)
		}
	}
	return v.Encode()
}

// idClaims are an ID token's claims for tr, at the fixture's time.
func (f *adminLab) idClaims(tr trip, sub string, change map[string]any) map[string]any {
	c := map[string]any{"iss": testIssuer, "sub": sub, "aud": testClient, "exp": f.now.Add(5 * time.Minute).Unix(), "iat": f.now.Unix(), "nonce": tr.q.Get("nonce")}
	for name, value := range change {
		if value == nil {
			delete(c, name)
		} else {
			c[name] = value
		}
	}
	return c
}

// exchangesTo makes the provider's token endpoint answer with token.
func exchangesTo(helper *fakeHelper, token string) {
	helper.set(func(h *fakeHelper) { h.documents[testTokenAt] = []byte(token); delete(h.statuses, testTokenAt) })
}

// inviteThroughProvider invites name through the provider as account, and returns
// the code.
func inviteThroughProvider(t *testing.T, f *adminLab, name, account string) string {
	t.Helper()
	f.advance(5 * time.Second)
	var made struct{ Code string }
	w := f.alice.expect("POST", "/api/users", inputJSON(map[string]string{"username": name, "role": "user", "way": "provider", "account": account}), 200)
	if json.Unmarshal(w.Body.Bytes(), &made) != nil || made.Code == "" {
		t.Fatal("no invite")
	}
	return made.Code
}

// exchanges are the exchanges the helper was asked.
func exchanges(h *fakeHelper) []provider.Request {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []provider.Request
	for _, r := range h.asked {
		if r.Op == provider.Exchange {
			out = append(out, r)
		}
	}
	return out
}

// waiting: name's invite still waits, with no link.
func waiting(t *testing.T, s *Store, name string) bool {
	t.Helper()
	a := mustLookup(t, s, name)
	return a.Invited && a.Issuer == "" && a.Subject == "" && a.Way == wayProvider
}

func TestAnInviteIsAcceptedAtTheProvider(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	signer := newIDSigner(t, helper, "k2")
	code := inviteThroughProvider(t, f, "aysel", "Aysel@Example.com")
	before := len(helper.urls())
	b := newBrowser(t, f.l, "127.0.0.5")

	// Starting asks the provider nothing, and gives this browser a short
	// cookie that comes back on the provider's redirect.
	tr := b.acceptInvite("aysel", code)
	cookie := b.cookies[providerCookie]
	if cookie == nil || cookie.SameSite != http.SameSiteLaxMode || !cookie.HttpOnly || !cookie.Secure || cookie.Path != "/" || cookie.MaxAge != 300 || len(helper.urls()) != before {
		t.Fatalf("the trip's cookie is %+v", cookie)
	}
	want := map[string]string{"response_type": "code", "response_mode": "query", "client_id": testClient, "redirect_uri": testOrigin + providerBackPath,
		"scope": "openid profile email", "prompt": "login", "code_challenge_method": "S256"}
	for name, value := range want {
		if tr.q.Get(name) != value {
			t.Fatalf("%s is %q", name, tr.q.Get(name))
		}
	}
	if tr.at.Scheme+"://"+tr.at.Host+tr.at.Path != testAuthorize || len(tr.q.Get("state")) != 43 || len(tr.q.Get("nonce")) != 43 || tr.q.Get("state") == tr.q.Get("nonce") || len(tr.q.Get("code_challenge")) != 43 || len(tr.q) != 10 {
		t.Fatalf("sent to %s", tr.at)
	}

	// The provider confirms the account the administrator named, in
	// another case; the invite is accepted.
	exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.COM"})))
	if word := b.comeBack(tr.answer("the-code", nil)); word != backLinked {
		t.Fatalf("came back to %q", word)
	}
	// Accepted, the code starts no other trip, though it stays the setup
	// code until the phone is set up.
	if w := newBrowser(t, f.l, "127.0.0.7").send("POST", "/api/invite/provider", inputJSON(map[string]string{"username": "aysel", "code": code})); w.Code != 401 {
		t.Fatalf("an accepted invite began a trip: %d", w.Code)
	}
	x := exchanges(helper)
	challenge := sha256.Sum256([]byte(x[0].Verifier))
	if len(x) != 1 || x[0].URL != testTokenAt || x[0].Code != "the-code" || x[0].ClientID != testClient || x[0].Secret != testClientSecret ||
		x[0].Redirect != testOrigin+providerBackPath || x[0].Auth != provider.Basic || base64.RawURLEncoding.EncodeToString(challenge[:]) != tr.q.Get("code_challenge") {
		t.Fatalf("exchanged %+v", x)
	}
	a := mustLookup(t, f.store, "aysel")
	if a.Invited || a.Issuer != testIssuer || a.Subject != "sub-aysel" || a.Way != wayProvider || a.ProviderAccount != "Aysel@Example.com" || a.Seed != "" {
		t.Fatalf("aysel is %+v", summarize(a, f.now))
	}
	taken := kindOf(t, f.store, "invite-taken")
	if len(taken) != 1 || taken[0].Actor != a.ID || taken[0].Detail["way"] != "provider" || taken[0].Source != "127.0.0.5" {
		t.Fatalf("Activity recorded %+v", taken)
	}

	// They set up their phone, with no password: their first sign-in, through
	// the organisation.
	c := &custodyClient{t: t, l: f.l, cookie: b.cookies[cookieName]}
	c.session("enroll")
	var seed struct{ Secret string }
	if json.Unmarshal(c.expect("POST", "/api/mfa/enrollment", "{}", 200).Body.Bytes(), &seed) != nil {
		t.Fatal("no seed")
	}
	c.expect("POST", "/api/mfa/confirm", inputJSON(map[string]string{"code": otpCode(t, seed.Secret, f.now.Unix()/30)}), 200)
	c.session("ready")
	signedIn := kindOf(t, f.store, "signed-in")
	if signedIn[0].Actor != a.ID || signedIn[0].Detail["way"] != "provider" || signedIn[0].Detail["factor"] != "phone" {
		t.Fatalf("Activity recorded %+v", signedIn[0])
	}
	row := summaryOf(t, f, "aysel")
	if row["linked"] != true || row["state"] != "active" {
		t.Fatalf("People shows %+v", row)
	}

	// The same answer again finds no trip, and the invite is spent.
	if word := b.comeBack(tr.answer("the-code", nil)); word != backStartAgain || len(exchanges(helper)) != 1 {
		t.Fatal("an answer was used twice")
	}
	f.advance(time.Minute)
	if newBrowser(t, f.l, "127.0.0.6").send("POST", "/api/invite/provider", inputJSON(map[string]string{"username": "aysel", "code": code})).Code != 401 {
		t.Fatal("an accepted invite was accepted again")
	}
}

// Coming back is this browser's alone: the trip's cookie, its address, its
// state, in time and under the same settings, each used once. Without them
// nothing is asked, nothing is recorded, and the invite still waits.
func TestTheWayBackIsTheBrowsersOwn(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	signer := newIDSigner(t, helper, "k2")
	code := inviteThroughProvider(t, f, "aysel", "aysel@example.com")
	host := 10
	fresh := func() (*browser, trip) {
		t.Helper()
		host++
		f.advance(15 * time.Second) // invite claims: five a name and minute
		b := newBrowser(t, f.l, "127.0.0."+strconv.Itoa(host))
		tr := b.acceptInvite("aysel", code)
		exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com"})))
		return b, tr
	}
	refusals := len(kindOf(t, f.store, "sign-in-refused"))
	for name, back := range map[string]func(b *browser, tr trip) string{
		"no cookie": func(b *browser, tr trip) string {
			delete(b.cookies, providerCookie)
			return b.comeBack(tr.answer("c", nil))
		},
		"another browser's cookie": func(b *browser, tr trip) string {
			o, _ := fresh()
			b.cookies[providerCookie] = o.cookies[providerCookie]
			return b.comeBack(tr.answer("c", nil))
		},
		"another state": func(b *browser, tr trip) string {
			b.comeBack(tr.answer("c", map[string]string{"state": strings.Repeat("A", 43)}))
			// The trip is gone: its own state no longer works.
			b.cookies[providerCookie] = &http.Cookie{Name: providerCookie, Value: "x"}
			return b.comeBack(tr.answer("c", nil))
		},
		"no state": func(b *browser, tr trip) string {
			return b.comeBack(tr.answer("c", map[string]string{"state": "\x00"}))
		},
		"two states": func(b *browser, tr trip) string {
			return b.comeBack(tr.answer("c", nil) + "&state=" + tr.q.Get("state"))
		},
		"two codes": func(b *browser, tr trip) string { return b.comeBack(tr.answer("c", nil) + "&code=d") },
		"a semicolon": func(b *browser, tr trip) string {
			return b.comeBack(tr.answer("c", nil) + ";x=1")
		},
		"a long answer": func(b *browser, tr trip) string {
			return b.comeBack(tr.answer("c", map[string]string{"session_state": strings.Repeat("s", providerAnswerMax)}))
		},
		"another address": func(b *browser, tr trip) string { b.from = "127.0.0.200"; return b.comeBack(tr.answer("c", nil)) },
		"five minutes on": func(b *browser, tr trip) string {
			f.advance(providerStartLife)
			return b.comeBack(tr.answer("c", nil))
		},
		"new settings": func(b *browser, tr trip) string {
			f.advance(15 * time.Second)
			proveAgain(t, f)
			f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"name": "Renamed"}), 204)
			return b.comeBack(tr.answer("c", nil))
		},
		"the provider off": func(b *browser, tr trip) string {
			f.advance(15 * time.Second)
			proveAgain(t, f)
			f.alice.expect("POST", "/api/provider/off", "{}", 204)
			word := b.comeBack(tr.answer("c", nil))
			f.advance(15 * time.Second)
			f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
			return word
		},
	} {
		b, tr := fresh()
		asked := len(exchanges(helper))
		if word := back(b, tr); word != backStartAgain || len(exchanges(helper)) != asked {
			t.Fatalf("%s: came back to %q, with %d exchanges", name, word, len(exchanges(helper))-asked)
		}
		if !waiting(t, f.store, "aysel") || b.cookies[cookieName] != nil {
			t.Fatalf("%s: the invite was accepted", name)
		}
	}
	if got := len(kindOf(t, f.store, "sign-in-refused")); got != refusals {
		t.Fatalf("%d refusals recorded", got-refusals)
	}
	// A query anywhere else, or on a POST, is refused before anything.
	b, tr := fresh()
	for _, request := range [][2]string{{"GET", "/login?" + tr.answer("c", nil)}, {"POST", providerBackPath + "?" + tr.answer("c", nil)}, {"GET", "/api/setup?x=1"}} {
		if w := b.send(request[0], request[1], "{}"); w.Code != 403 {
			t.Fatalf("%s %s: got %d", request[0], request[1], w.Code)
		}
	}
	// The trip was not spent by them.
	if word := b.comeBack(tr.answer("c", nil)); word != backLinked {
		t.Fatalf("came back to %q", word)
	}
}

// What the provider answers is checked before anything is linked: its name
// for itself, its refusals, the exchange, and the ID token. Each refusal
// ends the trip, keeps the invite waiting, and is recorded with its reason;
// a provider that cannot be reached is not the person's doing.
func TestTheProvidersAnswerIsChecked(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	signer := newIDSigner(t, helper, "k2")
	code := inviteThroughProvider(t, f, "aysel", "aysel@example.com")
	aysel := mustLookup(t, f.store, "aysel").ID
	good := map[string]any{"preferred_username": "aysel@example.com"}
	host := 10
	cases := []struct {
		name, word, step string
		answer           map[string]string
		token            func(tr trip) string
		status           provider.Status
	}{
		{name: "no iss from a provider that sends it", word: backRefused, step: "token", answer: map[string]string{"iss": "\x00"}},
		{name: "another iss", word: backRefused, step: "token", answer: map[string]string{"iss": "https://login.example.org/tenant/v2.0"}},
		{name: "the person stopped there", word: backProviderNo, step: "provider-no", answer: map[string]string{"error": "access_denied", "code": "\x00"}},
		{name: "no code", word: backRefused, step: "token", answer: map[string]string{"code": "\x00"}},
		{name: "a code with a space", word: backRefused, step: "token", answer: map[string]string{"code": "a b"}},
		{name: "the code refused", word: backProviderNo, step: "provider-no", status: provider.GrantRefused},
		{name: "the client refused", word: backProviderNo, step: "provider-no", status: provider.ClientRefused},
		{name: "the provider unreachable", word: backUnreachable, status: provider.Unreachable},
		{name: "the provider busy", word: backUnreachable, status: provider.Busy},
		{name: "another nonce", word: backRefused, step: "token", token: func(tr trip) string {
			return signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com", "nonce": strings.Repeat("n", 43)}))
		}},
		{name: "for another client", word: backRefused, step: "token", token: func(tr trip) string {
			return signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com", "aud": "another"}))
		}},
		{name: "ended", word: backRefused, step: "token", token: func(tr trip) string {
			return signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com", "exp": f.now.Add(-2 * time.Minute).Unix()}))
		}},
		{name: "from another issuer", word: backRefused, step: "token", token: func(tr trip) string {
			return signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com", "iss": "https://login.example.org/tenant/v2.0"}))
		}},
		{name: "signed by a key it does not publish", word: backRefused, step: "token", token: func(tr trip) string {
			return otherSigner(t, "k2").sign(f.idClaims(tr, "sub-aysel", good))
		}},
		{name: "not a token", word: backRefused, step: "token", token: func(trip) string { return "not.a.token" }},
	}
	for _, c := range cases {
		host++
		f.advance(15 * time.Second)
		b := newBrowser(t, f.l, "127.0.0."+strconv.Itoa(host))
		tr := b.acceptInvite("aysel", code)
		exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-aysel", good)))
		if c.token != nil {
			exchangesTo(helper, c.token(tr))
		}
		if c.status != 0 {
			helper.set(func(h *fakeHelper) { h.statuses[testTokenAt] = c.status })
		}
		refused := len(kindOf(t, f.store, "sign-in-refused"))
		if word := b.comeBack(tr.answer("the-code", c.answer)); word != c.word {
			t.Fatalf("%s: came back to %q", c.name, word)
		}
		if !waiting(t, f.store, "aysel") || b.cookies[cookieName] != nil {
			t.Fatalf("%s: the invite was accepted", c.name)
		}
		got := kindOf(t, f.store, "sign-in-refused")
		switch {
		case c.step == "" && len(got) != refused:
			t.Fatalf("%s: a refusal was recorded", c.name)
		case c.step != "" && (len(got) != refused+1 || got[0].Detail["step"] != c.step || got[0].Actor != aysel || got[0].Source != b.from):
			t.Fatalf("%s: recorded %+v", c.name, got)
		}
	}
	// A provider that never said it names itself may answer without iss.
	f.advance(15 * time.Second)
	helper.set(func(h *fakeHelper) {
		h.documents[testDiscovery] = testDocument(func(d map[string]any) { delete(d, "authorization_response_iss_parameter_supported") })
	})
	proveAgain(t, f)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	quiet := newBrowser(t, f.l, "127.0.0.249")
	trip := quiet.acceptInvite("aysel", code)
	exchangesTo(helper, signer.sign(f.idClaims(trip, "sub-aysel", good)))
	if word := quiet.comeBack(trip.answer("the-code", map[string]string{"iss": "\x00"})); word != backLinked {
		t.Fatalf("an answer without iss came back to %q", word)
	}
	setAccount(t, f.store, "aysel", func(a *durableAccount) { a.Issuer, a.Subject, a.Invited = "", "", true })
	// The budget spent: the page says to try again in a minute.
	f.advance(15 * time.Second)
	b := newBrowser(t, f.l, "127.0.0.250")
	tr := b.acceptInvite("aysel", code)
	exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-aysel", good)))
	f.l.mu.Lock()
	for range providerAsksAMinute {
		f.l.provider.started = append(f.l.provider.started, f.now)
	}
	f.l.mu.Unlock()
	if word := b.comeBack(tr.answer("the-code", nil)); word != backBusy || !waiting(t, f.store, "aysel") {
		t.Fatalf("came back to %q", word)
	}
}

// The account that comes back must be the one the administrator named; an
// ID is one person's only.
func TestOnlyTheAccountTheInviteNamesIsLinked(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	signer := newIDSigner(t, helper, "k2")
	code := inviteThroughProvider(t, f, "aysel", "aysel@example.com")
	aysel := mustLookup(t, f.store, "aysel").ID
	host := 10
	try := func(sub string, claims map[string]any) (*browser, string) {
		t.Helper()
		host++
		f.advance(15 * time.Second)
		b := newBrowser(t, f.l, "127.0.0."+strconv.Itoa(host))
		tr := b.acceptInvite("aysel", code)
		exchangesTo(helper, signer.sign(f.idClaims(tr, sub, claims)))
		return b, b.comeBack(tr.answer("the-code", nil))
	}
	for name, claims := range map[string]map[string]any{
		"a colleague":              {"preferred_username": "rauf@example.com", "email": "rauf@example.com", "email_verified": true},
		"no name":                  {},
		"the address not verified": {"email": "aysel@example.com", "email_verified": false},
		"the address unverified":   {"email": "aysel@example.com"},
		"the address as text true": {"email": "aysel@example.com", "email_verified": "yes"},
		"a name that only starts":  {"preferred_username": "aysel@example.com.evil"},
	} {
		if _, word := try("sub-other", claims); word != backOtherAccount || !waiting(t, f.store, "aysel") {
			t.Fatalf("%s: came back to %q", name, word)
		}
		got := kindOf(t, f.store, "sign-in-refused")
		if got[0].Detail["step"] != "other-account" || got[0].Actor != aysel {
			t.Fatalf("%s: recorded %+v", name, got[0])
		}
	}
	// The same ID from another issuer is another person's.
	linkedPerson(t, f, "leyla", "sub-aysel")
	setAccount(t, f.store, "leyla", func(a *durableAccount) { a.Issuer = "https://login.example.org/tenant/v2.0" })
	if _, word := try("sub-aysel", map[string]any{"preferred_username": "aysel@example.com"}); word != backLinked {
		t.Fatalf("an ID from another issuer came back to %q", word)
	}
	setAccount(t, f.store, "aysel", func(a *durableAccount) { a.Issuer, a.Subject, a.Invited = "", "", true })
	// An ID already linked to someone else is refused, and recorded.
	linkedPerson(t, f, "rauf", "sub-rauf")
	if _, word := try("sub-rauf", map[string]any{"preferred_username": "aysel@example.com"}); word != backTaken || !waiting(t, f.store, "aysel") {
		t.Fatalf("an ID linked twice came back to %q", word)
	}
	if got := kindOf(t, f.store, "sign-in-refused"); got[0].Detail["step"] != "taken" || got[0].Actor != aysel {
		t.Fatalf("recorded %+v", got[0])
	}
	// The invite still works: a verified address, in another case, is the
	// account.
	b, word := try("sub-aysel", map[string]any{"preferred_username": "someone-else", "email": "AYSEL@example.com", "email_verified": true})
	if word != backLinked || mustLookup(t, f.store, "aysel").Subject != "sub-aysel" || b.cookies[cookieName] == nil {
		t.Fatalf("came back to %q", word)
	}
}

// Google names the account's Workspace domain, which must be the named
// account's, so a personal account under the same address does not pass.
func TestTheAccountIsComparedAsTheADRSays(t *testing.T) {
	for _, c := range []struct {
		name, typed, issuer string
		claims              oidc.Claims
		same                bool
	}{
		{"the username", "aysel@example.com", testIssuer, oidc.Claims{Username: "Aysel@Example.com"}, true},
		{"a verified address", "aysel@example.com", testIssuer, oidc.Claims{Email: "aysel@EXAMPLE.com", EmailVerified: true}, true},
		{"an address not verified", "aysel@example.com", testIssuer, oidc.Claims{Email: "aysel@example.com"}, false},
		{"another username, a verified address", "aysel@example.com", testIssuer, oidc.Claims{Username: "x", Email: "aysel@example.com", EmailVerified: true}, true},
		{"nothing", "aysel@example.com", testIssuer, oidc.Claims{}, false},
		{"an empty username", "", testIssuer, oidc.Claims{Username: ""}, false},
		{"a longer username", "aysel", testIssuer, oidc.Claims{Username: "aysel2"}, false},
		{"Google, its domain", "aysel@example.com", googleIssuer, oidc.Claims{Email: "aysel@example.com", EmailVerified: true, Domain: "Example.com"}, true},
		{"Google, no domain", "aysel@example.com", googleIssuer, oidc.Claims{Email: "aysel@example.com", EmailVerified: true}, false},
		{"Google, another domain", "aysel@example.com", googleIssuer, oidc.Claims{Email: "aysel@example.com", EmailVerified: true, Domain: "example.org"}, false},
		{"Google, no @", "aysel", googleIssuer, oidc.Claims{Username: "aysel", Domain: "aysel"}, false},
		{"Google, a name ending in @", "aysel@", googleIssuer, oidc.Claims{Username: "aysel@"}, false},
		{"Google, unverified", "aysel@example.com", googleIssuer, oidc.Claims{Email: "aysel@example.com", Domain: "example.com"}, false},
		{"another issuer named like Google", "aysel@example.com", "https://accounts.google.com.example.org", oidc.Claims{Email: "aysel@example.com", EmailVerified: true}, true},
	} {
		if sameAccount(c.typed, c.claims, c.issuer) != c.same {
			t.Fatalf("%s: not %v", c.name, c.same)
		}
	}
}

// The invite is checked when the trip begins, and again when it ends: a
// wrong code, a password invite, a blocked person and an invite past its
// time never leave; a change meanwhile is not overtaken.
func TestTheInviteIsCheckedAtBothEnds(t *testing.T) {
	f, helper := providerFixture(t)
	signer := newIDSigner(t, helper, "k2")
	b := newBrowser(t, f.l, "127.0.0.5")
	send := func(name, code string) int {
		t.Helper()
		f.advance(15 * time.Second)
		return b.send("POST", "/api/invite/provider", inputJSON(map[string]string{"username": name, "code": code})).Code
	}
	// No provider: no such way.
	if send("aysel", strings.Repeat("A", 43)) != 404 {
		t.Fatal("a trip began with no provider")
	}
	providerOn(t, f)
	code := inviteThroughProvider(t, f, "aysel", "aysel@example.com")
	f.advance(5 * time.Second)
	var password struct{ Code string }
	_ = json.Unmarshal(f.alice.expect("POST", "/api/users", inputJSON(map[string]string{"username": "bob", "role": "user"}), 200).Body.Bytes(), &password)
	for name, status := range map[string]int{
		"a wrong code":         send("aysel", strings.Repeat("A", 43)),
		"a short code":         send("aysel", "abc"),
		"another person":       send("bob", code),
		"a password invite":    send("bob", password.Code),
		"nobody":               send("nobody", code),
		"a malformed username": send("a b", code),
	} {
		if status != 401 && !(name == "a malformed username" && status == 400) {
			t.Fatalf("%s: got %d", name, status)
		}
	}
	for _, field := range []string{`{"username":"aysel"}`, `{"username":"aysel","code":"x","password":"y"}`} {
		f.advance(15 * time.Second)
		if w := b.send("POST", "/api/invite/provider", field); w.Code != 400 {
			t.Fatalf("%s: got %d", field, w.Code)
		}
	}
	// Five tries a name and minute, as invites.
	for range inviteAttempts {
		b.send("POST", "/api/invite/provider", inputJSON(map[string]string{"username": "aysel", "code": "x"}))
	}
	if w := b.send("POST", "/api/invite/provider", inputJSON(map[string]string{"username": "aysel", "code": code})); w.Code != 429 {
		t.Fatalf("a sixth try got %d", w.Code)
	}
	// Blocked, or past its time: refused.
	aysel := mustLookup(t, f.store, "aysel").ID
	f.advance(time.Minute)
	f.alice.expect("POST", "/api/users/"+aysel+"/block", "{}", 204)
	if send("aysel", code) != 401 {
		t.Fatal("a blocked person's trip began")
	}
	f.advance(5 * time.Second)
	f.alice.expect("POST", "/api/users/"+aysel+"/unblock", "{}", 204)
	end := mustLookup(t, f.store, "aysel").EnrollmentEnd
	setAccount(t, f.store, "aysel", func(a *durableAccount) { a.EnrollmentEnd = f.now.Unix() + 15 })
	if send("aysel", code) != 401 {
		t.Fatal("a trip began past the invite's time")
	}
	setAccount(t, f.store, "aysel", func(a *durableAccount) { a.EnrollmentEnd = end })
	// A change while the browser is at the provider is not overtaken: the
	// invite is checked again as it is accepted.
	invitedAgain := func() {
		var again struct{ Code string }
		_ = json.Unmarshal(f.alice.expect("POST", "/api/users/"+aysel+"/restart", inputJSON(map[string]string{"way": "provider", "account": "aysel@example.com"}), 200).Body.Bytes(), &again)
		code = again.Code
	}
	for _, c := range []struct {
		name         string
		change, undo func()
	}{
		{"blocked meanwhile", func() { f.alice.expect("POST", "/api/users/"+aysel+"/block", "{}", 204) },
			func() { f.alice.expect("POST", "/api/users/"+aysel+"/unblock", "{}", 204) }},
		{"invited again meanwhile", invitedAgain, func() {}},
		{"another account named meanwhile", func() {
			setAccount(t, f.store, "aysel", func(a *durableAccount) { a.ProviderAccount = "aysel@example.com.x" })
		},
			func() {
				setAccount(t, f.store, "aysel", func(a *durableAccount) { a.ProviderAccount = "aysel@example.com" })
			}},
		{"its time over meanwhile", func() { setAccount(t, f.store, "aysel", func(a *durableAccount) { a.EnrollmentEnd = f.now.Unix() }) },
			func() { setAccount(t, f.store, "aysel", func(a *durableAccount) { a.EnrollmentEnd = end }) }},
	} {
		f.advance(time.Minute)
		tr := b.acceptInvite("aysel", code)
		exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com"})))
		f.advance(5 * time.Second)
		c.change()
		if word := b.comeBack(tr.answer("c", nil)); word != backInviteGone {
			t.Fatalf("%s: came back to %q", c.name, word)
		}
		if a := mustLookup(t, f.store, "aysel"); a.Subject != "" || b.cookies[cookieName] != nil {
			t.Fatalf("%s: linked", c.name)
		}
		f.advance(5 * time.Second)
		c.undo()
	}
	// Off, or outside a team, no trip begins.
	f.advance(time.Minute)
	proveAgain(t, f)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if send("aysel", code) != 404 {
		t.Fatal("a trip began with the provider off")
	}
	f.advance(5 * time.Second)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	setMode(t, f.store, modePersonal)
	if send("aysel", code) != 404 {
		t.Fatal("a trip began outside a team")
	}
	setMode(t, f.store, modeTeam)
	// With nothing changed, the same trip accepts it.
	f.advance(time.Minute)
	tr := b.acceptInvite("aysel", code)
	exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com"})))
	if word := b.comeBack(tr.answer("c", nil)); word != backLinked {
		t.Fatalf("came back to %q", word)
	}
}

// Under an address, not a DNS name, the provider cannot send browsers back,
// and no trip begins.
func TestNoTripBeginsUnderAnAddress(t *testing.T) {
	f := adminFixture(t)
	setMode(t, f.store, modeTeam)
	f.l.mu.Lock()
	f.l.provider.settings = &providerSettings{Name: "Example", Issuer: testIssuer, ClientID: testClient, Way: providerWaySecret, On: true}
	f.l.mu.Unlock()
	if w := newBrowser(t, f.l, "127.0.0.5").send("POST", "/api/invite/provider", inputJSON(map[string]string{"username": "aysel", "code": strings.Repeat("A", 43)})); w.Code != 404 {
		t.Fatalf("got %d", w.Code)
	}
	if w := newBrowser(t, f.l, "127.0.0.5").send("POST", "/api/signin/provider", "{}"); w.Code != 404 {
		t.Fatalf("Sign in with Name got %d", w.Code)
	}
}

// A save ends every trip waiting, and the keys fetched for the settings
// before it are no longer used: the new ones may be another provider's.
func TestASaveEndsTripsAndTheirKeys(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	newIDSigner(t, helper, "k2")
	code := inviteThroughProvider(t, f, "aysel", "aysel@example.com")
	b := newBrowser(t, f.l, "127.0.0.5")
	tr := b.acceptInvite("aysel", code)
	f.l.mu.Lock()
	p, generation := f.l.provider.settings.copy(), f.l.provider.generation
	f.l.mu.Unlock()
	if _, e := f.l.providerKeys(context.Background(), p, generation, false); e != nil {
		t.Fatal("no keys")
	}
	f.advance(15 * time.Second)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"name": "Renamed"}), 204)
	f.l.mu.Lock()
	waiting := len(f.l.provider.starts)
	f.l.mu.Unlock()
	if waiting != 0 {
		t.Fatalf("%d trips outlived a save", waiting)
	}
	if _, e := f.l.providerKeys(context.Background(), p, generation, false); e != errProviderChanged {
		t.Fatal("the keys of the settings before the save were used")
	}
	if word := b.comeBack(tr.answer("c", nil)); word != backStartAgain {
		t.Fatalf("came back to %q", word)
	}
	// Saving the same again is no save: nothing ends.
	tr = b.acceptInvite("aysel", code)
	f.advance(15 * time.Second)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"name": "Renamed"}), 204)
	exchangesTo(helper, newIDSigner(t, helper, "k3").sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com"})))
	if word := b.comeBack(tr.answer("c", nil)); word != backLinked {
		t.Fatalf("an unchanged save ended a trip: %q", word)
	}
}

// Trips waiting are bounded, in all and from one address; a browser that
// starts again replaces its own, and a trip past its time makes room.
func TestTripsWaitingAreBounded(t *testing.T) {
	f, _ := providerFixture(t)
	providerOn(t, f)
	code := inviteThroughProvider(t, f, "aysel", "aysel@example.com")
	start := func(b *browser) int {
		t.Helper()
		f.advance(15 * time.Second) // invite claims: five a name and minute
		return b.send("POST", "/api/invite/provider", inputJSON(map[string]string{"username": "aysel", "code": code})).Code
	}
	again := newBrowser(t, f.l, "127.0.0.5")
	for i := range maxSourceProviderStarts + 1 {
		if got := start(again); got != 200 {
			t.Fatalf("start %d again got %d", i+1, got)
		}
	}
	f.advance(providerStartLife)
	for i := range maxSourceProviderStarts {
		if got := start(newBrowser(t, f.l, "127.0.0.6")); got != 200 {
			t.Fatalf("browser %d got %d", i+1, got)
		}
	}
	if got := start(newBrowser(t, f.l, "127.0.0.6")); got != 429 {
		t.Fatalf("a ninth trip from one address got %d", got)
	}
	f.advance(providerStartLife)
	if got := start(newBrowser(t, f.l, "127.0.0.6")); got != 200 {
		t.Fatalf("a trip after the others ended got %d", got)
	}
	f.l.mu.Lock()
	for i := range maxProviderStarts {
		f.l.provider.starts[[32]byte{byte(i), 1}] = providerStart{source: "198.51.100." + strconv.Itoa(i), end: f.now.Add(time.Minute)}
	}
	f.l.mu.Unlock()
	if got := start(newBrowser(t, f.l, "127.0.0.7")); got != 429 {
		t.Fatalf("a trip past the bound in all got %d", got)
	}
}

// The keys are kept: one fetch for every sign-in that waits on it, again a
// day later, and again for a key they lack at most once a minute.
func TestTheKeysAreFetchedOnceForEveryoneWaiting(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	newIDSigner(t, helper, "k2")
	f.l.mu.Lock()
	p, generation := f.l.provider.settings.copy(), f.l.provider.generation
	f.l.mu.Unlock()
	fetches := func() int {
		n := 0
		for _, u := range helper.urls() {
			if u == testKeysAt {
				n++
			}
		}
		return n
	}
	before := fetches()
	release := make(chan struct{})
	helper.set(func(h *fakeHelper) { h.release = release })
	var wg sync.WaitGroup
	got := make([]int, 5)
	for i := range got {
		wg.Go(func() {
			keys, e := f.l.providerKeys(context.Background(), p, generation, i%2 == 1)
			if e == nil {
				got[i] = keys.Len()
			}
		})
	}
	// Every caller is waiting before the one fetch ends.
	for deadline := time.Now().Add(5 * time.Second); fetches() == before && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	helper.set(func(h *fakeHelper) { h.release = nil })
	close(release)
	wg.Wait()
	if fetches() != before+1 || slices.Contains(got, 0) {
		t.Fatalf("%d fetches, keys %v", fetches()-before, got)
	}
	use := func(again bool) {
		t.Helper()
		if _, e := f.l.providerKeys(context.Background(), p, generation, again); e != nil {
			t.Fatal("no keys")
		}
	}
	use(false)
	use(true) // within the minute of the last fetch: none
	if fetches() != before+1 {
		t.Fatal("the keys were fetched again within the minute")
	}
	f.advance(providerKeysRetry)
	use(true)
	use(true)
	if fetches() != before+2 {
		t.Fatal("a key they lack did not fetch them again once")
	}
	f.advance(providerKeysLife)
	use(false)
	if fetches() != before+3 {
		t.Fatal("day-old keys were not fetched again")
	}
	// Keys of older settings are neither given nor kept: a save counts a
	// new generation (TestTheWayBackIsTheBrowsersOwn).
	f.l.mu.Lock()
	f.l.provider.generation++
	f.l.mu.Unlock()
	if _, e := f.l.providerKeys(context.Background(), p, generation, false); e != errProviderChanged {
		t.Fatal("keys were given for older settings")
	}
	// A fetch that fails fails for everyone waiting on it: none starts
	// another.
	f.l.mu.Lock()
	p, generation = f.l.provider.settings.copy(), f.l.provider.generation
	f.l.mu.Unlock()
	failing := fetches()
	release = make(chan struct{})
	helper.set(func(h *fakeHelper) { h.release, h.statuses[testKeysAt] = release, provider.Unreachable })
	failed := make([]error, 4)
	for i := range failed {
		wg.Go(func() { _, failed[i] = f.l.providerKeys(context.Background(), p, generation, false) })
	}
	for deadline := time.Now().Add(5 * time.Second); fetches() == failing && time.Now().Before(deadline); {
		time.Sleep(time.Millisecond)
	}
	time.Sleep(20 * time.Millisecond)
	helper.set(func(h *fakeHelper) { h.release = nil })
	close(release)
	wg.Wait()
	if fetches() != failing+1 || slices.Contains(failed, nil) {
		t.Fatalf("%d fetches, %v", fetches()-failing, failed)
	}
	helper.set(func(h *fakeHelper) { delete(h.statuses, testKeysAt) })
	f.advance(providerKeysRetry)
	// A failed fetch keeps nothing, and the next sign-in fetches.
	f.l.mu.Lock()
	p, generation = f.l.provider.settings.copy(), f.l.provider.generation
	f.l.mu.Unlock()
	helper.set(func(h *fakeHelper) { h.statuses[testKeysAt] = provider.Unreachable })
	if _, e := f.l.providerKeys(context.Background(), p, generation, false); e == nil {
		t.Fatal("keys were given from a failed fetch")
	}
	helper.set(func(h *fakeHelper) { delete(h.statuses, testKeysAt) })
	use2 := fetches()
	if _, e := f.l.providerKeys(context.Background(), p, generation, false); e != nil || fetches() != use2+1 {
		t.Fatal("a failed fetch was kept")
	}
}

// A provider that made a new key: the token names it, the keys are fetched
// again once, and the invite is accepted.
func TestANewKeyAtTheProviderIsFetched(t *testing.T) {
	f, helper := providerFixture(t)
	providerOn(t, f)
	old := newIDSigner(t, helper, "k2")
	code := inviteThroughProvider(t, f, "aysel", "aysel@example.com")
	f.l.mu.Lock()
	p, generation := f.l.provider.settings.copy(), f.l.provider.generation
	f.l.mu.Unlock()
	if _, e := f.l.providerKeys(context.Background(), p, generation, false); e != nil {
		t.Fatal("no keys")
	}
	_ = old.keySet()
	f.advance(providerKeysRetry)
	signer := newIDSigner(t, helper, "k3")
	b := newBrowser(t, f.l, "127.0.0.5")
	tr := b.acceptInvite("aysel", code)
	exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-aysel", map[string]any{"preferred_username": "aysel@example.com"})))
	if word := b.comeBack(tr.answer("c", nil)); word != backLinked {
		t.Fatalf("came back to %q", word)
	}
}
