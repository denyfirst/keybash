package identity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/oidc"
	"github.com/denyfirst/keybash/internal/provider"
)

// The round trip to the organisation's provider (ADR 0025, part 2c-2):
//
//	POST /api/invite/provider    {"username", "code"}: a provider person's
//	                             invite, checked but not used, sends the
//	                             browser to the provider to confirm the
//	                             account the administrator named
//	POST /api/signin/provider    {}: Sign in with Name, for people linked
//	GET  /signin/provider/back   where the provider sends the browser back
//
// A start keeps a state, a nonce and a PKCE verifier in memory for five
// minutes, under a short cookie of its own: SameSite=Lax, so it comes back
// on the provider's redirect. Coming back needs that cookie, the same
// address, and the matching state, each used once; a link someone else
// sends arrives without the cookie. The code is exchanged through the
// helper, and the gateway checks the ID token itself (internal/oidc).
// Coming back always ends with a redirect to the sign-in page, whose
// fragment names the outcome in one fixed word: nothing the provider sent
// is shown.

const (
	providerCookie = "__Host-keybash-provider"
	// providerStartLife is how long a start waits for the browser to come
	// back.
	providerStartLife = 5 * time.Minute
	// maxProviderStarts and maxSourceProviderStarts bound the starts
	// waiting, in all and from one address, as passkey challenges are.
	maxProviderStarts       = 256
	maxSourceProviderStarts = 8
	// providerKeysLife is how long the provider's keys are kept before they
	// are fetched again; providerKeysRetry how often a token naming an
	// unknown key may fetch them again.
	providerKeysLife  = 24 * time.Hour
	providerKeysRetry = time.Minute
	// providerAnswerMax bounds the query the browser comes back with.
	providerAnswerMax = 12 * 1024
	// googleIssuer names the account's Workspace domain in hd.
	googleIssuer = "https://accounts.google.com"
)

var (
	// errProviderChanged: the settings changed, or the gateway stopped,
	// since the trip began.
	errProviderChanged = errors.New("the provider's settings changed")
	// errNoKeys: the provider's keys could not be had.
	errNoKeys = errors.New("no provider keys")
)

// providerStart is one browser's trip to the provider, kept until it comes
// back.
type providerStart struct {
	state, nonce, verifier string
	source                 string
	end                    time.Time
	// generation is the settings' when it began: a change ends the trip.
	generation uint64
	// name and invite are the person whose invite it accepts.
	name   string
	invite providerInvite
	// signIn: Sign in with Name, which asks the provider for the ID alone.
	signIn bool
}

// providerKeyCache is the provider's keys, kept in memory so that a
// sign-in costs one exchange.
type providerKeyCache struct {
	keys       oidc.Keys
	generation uint64    // the settings they were fetched under
	at         time.Time // when they were fetched
	tried      time.Time // when a fetch last began
	// fetching is closed when the fetch under way ends; fetchingFor is the
	// settings' generation it fetches for.
	fetching    chan struct{}
	fetchingFor uint64
}

// The words a trip back ends with, in the sign-in page's fragment.
const (
	backLinked       = "linked"        // the invite is accepted: set up the phone
	backStartAgain   = "start-again"   // no trip of this browser's, too late, or the settings changed
	backProviderNo   = "provider-no"   // the provider refused, or the person stopped there
	backRefused      = "refused"       // the provider's answer or ID token was refused
	backUnreachable  = "unreachable"   // the provider or the helper could not be asked
	backBusy         = "busy"          // the budget is spent: try again in a minute
	backOtherAccount = "other-account" // another account came back: the invite still waits
	backTaken        = "taken"         // that account is another person's already
	backInviteGone   = "invite-gone"   // the invite changed or ended meanwhile
	backContinue     = "continue"      // signed in at the provider: the second step, or the phone's setup
	backNotAllowed   = "not-allowed"   // signed in at the provider, as nobody this Keybash lets in
)

func providerCookieOf(value string, age int) *http.Cookie {
	return &http.Cookie{Name: providerCookie, Value: value, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}
}

// backTo ends a trip back on the sign-in page, its outcome in one word.
func backTo(w http.ResponseWriter, r *http.Request, word string) {
	http.Redirect(w, r, "/login#provider="+word, http.StatusSeeOther)
}

// providerInviteHTTP sends an invited provider person to the provider, to
// confirm the account the administrator named. The code is checked here and
// used only when the provider confirms that account. Attempts count as
// invite claims do: per address, then per name. Without a provider that is
// on, a team and a DNS name there is no such route (404); a wrong code gets
// 401, as with a password invite.
func (l *Lab) providerInviteHTTP(w http.ResponseWriter, r *http.Request) {
	fields, ok := readFields(w, r, 1024, "username", "code")
	if !ok || !usernameInput(fields["username"]) {
		refuse(w, 400)
		return
	}
	defer clear(fields)
	if _, open := l.providerOpen(); !open {
		refuse(w, 404)
		return
	}
	name, source := fields["username"], l.source(r)
	l.mu.Lock()
	allowed := !l.closed && (source == "" || l.attemptLocked("source:"+source, sourceAttempts)) && l.attemptLocked("invite:"+name, inviteAttempts)
	now := l.now()
	l.mu.Unlock()
	if !allowed {
		identityError(w, errLimited)
		return
	}
	invite, e := l.store.providerInviteFor(name, fields["code"], now)
	if e != nil {
		refuse(w, 401)
		return
	}
	l.startProvider(w, providerStart{source: source, name: name, invite: invite}, r)
}

// providerSignInHTTP sends a browser to the provider to sign in: Sign in
// with Name. Only the ID is asked for. Without a provider that is on, a
// team and a DNS name there is no such route (404). While nobody linked
// may sign in it starts nothing (409 "nobody"), so strangers cannot spend
// the helper's budget. Attempts count per address, as password sign-ins
// do, and per person when the browser comes back.
func (l *Lab) providerSignInHTTP(w http.ResponseWriter, r *http.Request) {
	if _, ok := readFields(w, r, 64); !ok {
		refuse(w, 400)
		return
	}
	if _, open := l.providerOpen(); !open {
		refuse(w, 404)
		return
	}
	source := l.source(r)
	l.mu.Lock()
	allowed := !l.closed && (source == "" || l.attemptLocked("source:"+source, sourceAttempts))
	l.mu.Unlock()
	if !allowed {
		identityError(w, errLimited)
		return
	}
	if !l.store.providerSignsIn() {
		reasonReply(w, 409, "nobody")
		return
	}
	l.startProvider(w, providerStart{source: source, signIn: true}, r)
}

// providerOpen is the provider's name, and whether people may go to it: it
// is on, this is a team, and browsers reach Keybash by a DNS name.
func (l *Lab) providerOpen() (string, bool) {
	l.mu.Lock()
	p := l.provider.settings
	on := p != nil && p.On && !l.closed
	name := ""
	if on {
		name = p.Name
	}
	l.mu.Unlock()
	_, named := l.providerBack()
	if !on || !named || l.store.currentMode() != modeTeam {
		return "", false
	}
	return name, true
}

// startProvider keeps start under a new cookie and answers with the
// provider's address to send the browser to. A browser that starts again
// replaces its own trip.
func (l *Lab) startProvider(w http.ResponseWriter, start providerStart, r *http.Request) {
	raw, e1 := token()
	state, e2 := token()
	nonce, e3 := token()
	verifier, e4 := token()
	back, named := l.providerBack()
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || !named {
		refuse(w, 503)
		return
	}
	start.state, start.nonce, start.verifier = state, nonce, verifier
	key, _ := tokenID(raw)
	l.mu.Lock()
	now := l.now()
	if l.provider.starts == nil {
		l.provider.starts = make(map[[32]byte]providerStart)
	}
	for k, s := range l.provider.starts {
		if !now.Before(s.end) {
			delete(l.provider.starts, k)
		}
	}
	if old, valid := tokenID(cookieValue(r, providerCookie)); valid {
		delete(l.provider.starts, old)
	}
	from := 0
	for _, s := range l.provider.starts {
		if s.source == start.source {
			from++
		}
	}
	p := l.provider.settings.copy()
	if l.closed || p == nil || !p.On || len(l.provider.starts) >= maxProviderStarts || from >= maxSourceProviderStarts {
		l.mu.Unlock()
		identityError(w, errLimited)
		return
	}
	start.end, start.generation = now.Add(providerStartLife), l.provider.generation
	l.provider.starts[key] = start
	l.mu.Unlock()
	http.SetCookie(w, providerCookieOf(raw, int(providerStartLife.Seconds())))
	jsonReply(w, struct {
		URL string `json:"url"`
	}{providerAuthorization(p, back, start)})
}

// providerAuthorization is the provider's address the browser is sent to:
// the authorization code flow with PKCE (S256), the state and the nonce,
// and the answer in the query. A sign-in asks for the ID alone. An invite
// also asks for the account's name, this once, and asks the person to sign
// in again there, so that they see which account they use. Parameters
// already in the endpoint's address are kept.
func providerAuthorization(p *providerSettings, back string, start providerStart) string {
	u, e := url.Parse(p.Found.Authorization)
	if e != nil {
		return ""
	}
	challenge := sha256.Sum256([]byte(start.verifier))
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("response_mode", "query")
	q.Set("client_id", p.ClientID)
	q.Set("redirect_uri", back)
	q.Set("state", start.state)
	q.Set("nonce", start.nonce)
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	if start.signIn {
		q.Set("scope", "openid")
	} else {
		q.Set("scope", "openid profile email")
		q.Set("prompt", "login")
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// providerAnswer reads the query the browser comes back with: code, state,
// iss and error, each at most once. Other names, which providers add, are
// not read.
func providerAnswer(raw string) (map[string]string, bool) {
	if raw == "" || len(raw) > providerAnswerMax {
		return nil, false
	}
	values, e := url.ParseQuery(raw)
	if e != nil {
		return nil, false
	}
	got := map[string]string{}
	for _, name := range []string{"code", "state", "iss", "error"} {
		switch v := values[name]; len(v) {
		case 0:
		case 1:
			got[name] = v[0]
		default:
			return nil, false
		}
	}
	return got, true
}

// providerBackHTTP is where the provider sends the browser back. The trip
// is this browser's, from the same address and under the same settings,
// and its state matches; each is used once, whatever follows. The answer
// must name the issuer when the provider said it would (RFC 9207), the code
// is exchanged through the helper, and the ID token is checked here. Then a
// sign-in goes on in providerSignedIn. For an invite, the account that came
// back must be the one the invite names; then the invite is accepted, and
// the person sets up their phone. Until a sign-in names its person,
// refusals are recorded for nobody.
func (l *Lab) providerBackHTTP(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, providerCookieOf("", -1))
	answer, ok := providerAnswer(r.URL.RawQuery)
	// A cookie that is no token names no trip.
	key, _ := tokenID(cookieValue(r, providerCookie))
	source := l.source(r)
	l.mu.Lock()
	start, found := l.provider.starts[key]
	delete(l.provider.starts, key)
	p, generation := l.provider.settings.copy(), l.provider.generation
	now := l.now()
	// Every save of the settings counts a new generation, and only one that
	// is on begins a trip.
	if !ok || !found || !now.Before(start.end) || start.source != source || start.generation != generation ||
		p == nil || l.closed || subtle.ConstantTimeCompare([]byte(answer["state"]), []byte(start.state)) != 1 {
		l.mu.Unlock()
		backTo(w, r, backStartAgain)
		return
	}
	l.mu.Unlock()
	refused := func(step, word string) {
		l.mu.Lock()
		l.refusedLocked(start.invite.id, source, step)
		l.mu.Unlock()
		backTo(w, r, word)
	}
	iss, named := answer["iss"]
	switch {
	case named && iss != p.Issuer || !named && p.Found.SendsIss:
		refused("token", backRefused)
		return
	case answer["error"] != "":
		refused("provider-no", backProviderNo)
		return
	}
	token, word := l.exchangeProvider(r.Context(), p, generation, start, answer["code"])
	switch word {
	case "":
	case backRefused, backProviderNo:
		step := "token"
		if word == backProviderNo {
			step = "provider-no"
		}
		refused(step, word)
		return
	default:
		backTo(w, r, word)
		return
	}
	claims, word := l.checkProviderToken(r.Context(), p, generation, token, start.nonce)
	switch word {
	case "":
	case backRefused:
		refused("token", word)
		return
	default:
		backTo(w, r, word)
		return
	}
	if start.signIn {
		l.providerSignedIn(w, r, start, p, generation, claims.Subject)
		return
	}
	if !sameAccount(start.invite.account, claims, p.Issuer) {
		refused("other-account", backOtherAccount)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.provider.generation != generation || l.closed || r.Context().Err() != nil {
		backTo(w, r, backStartAgain)
		return
	}
	taken := activityEntry{Time: l.now().Unix(), Kind: "invite-taken", Actor: start.invite.id, Source: source, Detail: map[string]string{"way": wayProvider}}
	switch e := l.store.linkProvider(start.invite, p.Issuer, claims.Subject, l.now(), taken); {
	case errors.Is(e, errLinkedElsewhere):
		l.refusedLocked(start.invite.id, source, "taken")
		backTo(w, r, backTaken)
		return
	case e != nil:
		backTo(w, r, backInviteGone)
		return
	}
	if !l.refreshLocked(start.name) {
		backTo(w, r, backInviteGone)
		return
	}
	raw, e := l.issueLocked(start.name, requestToken(r))
	if e != nil {
		backTo(w, r, backBusy)
		return
	}
	// The invite is the administrator's setup code, proved when the trip
	// began.
	id, _ := tokenID(raw)
	s := l.sessions[id]
	s.setupProved, s.source = true, source
	http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
	backTo(w, r, backLinked)
}

// providerSignedIn signs in the person the provider's ID is linked to, when
// they are not blocked, within the limits of password sign-ins per address
// and per person. The second step follows, as after a password: their
// code, a recovery code or a passkey; with Passkeys only, a passkey alone.
// A person linked who never set up their phone sets it up, with their
// setup code. An ID linked to nobody, and a person who may not sign in,
// get the same answer. Just me is refused while anyone else has an
// account, so a person found is always in a team.
func (l *Lab) providerSignedIn(w http.ResponseWriter, r *http.Request, start providerStart, p *providerSettings, generation uint64, subject string) {
	person, found := l.store.providerPerson(p.Issuer, subject)
	l.mu.Lock()
	defer l.mu.Unlock()
	source := start.source
	if l.provider.generation != generation || l.closed || r.Context().Err() != nil {
		backTo(w, r, backStartAgain)
		return
	}
	if found != nil {
		l.refusedLocked("", source, "not-linked")
		backTo(w, r, backNotAllowed)
		return
	}
	name := person.Username
	allowed := l.attemptLocked("login:"+name, loginAttempts)
	if source != "" {
		allowed = l.attemptLocked("login:"+name+"@"+source, loginAttempts) && l.attemptLocked("login:"+name, loginNameAttempts)
	}
	if !allowed {
		backTo(w, r, backBusy)
		return
	}
	// The person as read, still linked and so a provider person who is no
	// longer invited (validWay), and not blocked.
	l.refreshLocked(name)
	a := l.accounts[name]
	if a == nil || a.id != person.ID || a.revision != person.Revision || a.disabled {
		l.refusedLocked(person.ID, source, "not-allowed")
		backTo(w, r, backNotAllowed)
		return
	}
	raw, e := l.issueLocked(name, requestToken(r))
	if e != nil {
		backTo(w, r, backBusy)
		return
	}
	id, _ := tokenID(raw)
	l.sessions[id].source = source
	http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
	backTo(w, r, backContinue)
}

// exchangeProvider exchanges code through the helper for an ID token,
// proving the client the way these settings, of generation, were saved
// with: the secret, or an assertion signed with the key, for the token
// endpoint alone. A new key waiting beside the key in use is tried first,
// unless the provider refused it within providerNextHold; and when the
// provider refuses the client, the other key is tried, since a provider
// proves the client before it reads the code (RFC 6749 3.2.1, 4.1.3). It
// returns the token, or the word the trip ends with, once what the answer
// says of Keybash's own client is settled.
func (l *Lab) exchangeProvider(ctx context.Context, p *providerSettings, generation uint64, start providerStart, code string) (string, string) {
	back, named := l.providerBack()
	c, e := l.store.providerConfigNow()
	if e != nil || !named || c.settings == nil || !c.settings.On || c.settings.Issuer != p.Issuer || c.settings.ClientID != p.ClientID {
		return "", backStartAgain
	}
	request := provider.Request{Op: provider.Exchange, URL: p.Found.Token, ClientID: p.ClientID, Code: code, Verifier: start.verifier, Redirect: back}
	var answer provider.Answer
	var used *clientKey
	switch c.settings.Way {
	case providerWayKey:
		// Read with the settings, so the keys they were saved with.
		l.mu.Lock()
		now := l.now()
		held := c.next != nil && l.provider.held == c.next.id() && now.Before(l.provider.heldUntil)
		l.mu.Unlock()
		keys := []*clientKey{c.key}
		switch {
		case c.next != nil && held:
			keys = append(keys, c.next)
		case c.next != nil:
			keys = []*clientKey{c.next, c.key}
		}
		for _, key := range keys {
			assertion, e := key.assertion(p.ClientID, p.Found.Token, now)
			if e != nil {
				return "", backUnreachable
			}
			request.Auth, request.Secret, used = provider.Assertion, assertion, key
			if answer, e = l.askChecked(ctx, request); e != nil || answer.Status != provider.ClientRefused {
				if e != nil {
					return "", providerWordOf(e)
				}
				break
			}
			if key == c.next {
				l.mu.Lock()
				l.provider.held, l.provider.heldUntil = key.id(), l.now().Add(providerNextHold)
				l.mu.Unlock()
			}
		}
	default:
		request.Auth, request.Secret = secretWay(p.Found.AuthMethods), c.secret
		if answer, e = l.askChecked(ctx, request); e != nil {
			return "", providerWordOf(e)
		}
	}
	switch answer.Status {
	case provider.OK:
		l.providerSettle(generation, c, used, true)
		return string(answer.Body), ""
	case provider.ClientRefused:
		l.providerSettle(generation, c, used, false)
		return "", backProviderNo
	case provider.GrantRefused:
		return "", backProviderNo
	}
	return "", backUnreachable
}

// errRequestRefused: a request the helper would refuse was not sent.
var errRequestRefused = errors.New("the request would be refused")

// askChecked asks the helper once the request passes its own check.
func (l *Lab) askChecked(ctx context.Context, request provider.Request) (provider.Answer, error) {
	if request.Check() != nil {
		return provider.Answer{}, errRequestRefused
	}
	return l.askProvider(ctx, request)
}

// providerWordOf is the word a trip ends with when its exchange was not
// answered.
func providerWordOf(e error) string {
	switch {
	case errors.Is(e, errRequestRefused):
		return backRefused
	case errors.Is(e, errProviderBusy):
		return backBusy
	}
	return backUnreachable
}

// providerSettle settles what an exchange answered of Keybash's own client
// for the settings of generation, read as c, proving the client with used
// when it was a key. Passed with a new key that waited, that key becomes the
// key in use, and Activity records it; passed otherwise, a refusal's mark
// goes. Refused, it is recorded once, for a Health alert. Nothing is
// settled for settings changed since.
func (l *Lab) providerSettle(generation uint64, c providerConfig, used *clientKey, passed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.provider.generation != generation || l.closed {
		return
	}
	var saved *providerSettings
	var e error
	switch {
	case passed && used != nil && used == c.next:
		saved, e = l.store.takeProviderKey(used.id(), activityEntry{Time: l.now().Unix(), Kind: "provider-key-used"})
	case passed && c.settings.Refused != 0:
		saved, e = l.store.providerPassed()
	case !passed:
		saved, e = l.store.providerRefused(c.settings.Key, l.now().Unix(), activityEntry{Time: l.now().Unix(), Kind: "provider-client-refused"})
	default:
		return
	}
	if e == nil {
		l.provider.settings = saved
	}
}

// checkProviderToken checks an ID token with the provider's keys, fetched
// again once when it names a key they lack. It returns what it says, or the
// word the trip ends with.
func (l *Lab) checkProviderToken(ctx context.Context, p *providerSettings, generation uint64, token, nonce string) (oidc.Claims, string) {
	for again := false; ; again = true {
		keys, e := l.providerKeys(ctx, p, generation, again)
		switch {
		case errors.Is(e, errProviderBusy):
			return oidc.Claims{}, backBusy
		case errors.Is(e, errProviderChanged):
			return oidc.Claims{}, backStartAgain
		case e != nil:
			return oidc.Claims{}, backUnreachable
		}
		l.mu.Lock()
		now := l.now()
		l.mu.Unlock()
		claims, e := oidc.CheckIDToken(token, keys, oidc.Expect{Issuer: p.Issuer, ClientID: p.ClientID, Nonce: nonce, Now: now})
		switch {
		case e == nil:
			return claims, ""
		case errors.Is(e, oidc.ErrUnknownKey) && !again:
			continue
		}
		return oidc.Claims{}, backRefused
	}
}

// providerKeys are the provider's keys for settings of generation: those
// kept, or fetched when there are none, they are a day old, or again is set
// (a token named a key they lack) and no fetch began within the last
// minute. One fetch runs at a time: whoever needs the keys while it runs
// waits for it, and starts no other.
func (l *Lab) providerKeys(ctx context.Context, p *providerSettings, generation uint64, again bool) (oidc.Keys, error) {
	waited := false
	l.mu.Lock()
	for {
		k, now := &l.provider.keys, l.now()
		kept := k.generation == generation && k.keys.Len() > 0
		switch {
		case l.provider.generation != generation || l.closed:
			l.mu.Unlock()
			return oidc.Keys{}, errProviderChanged
		case waited || kept && !again && now.Sub(k.at) < providerKeysLife:
			keys := k.keys
			l.mu.Unlock()
			if !kept {
				return oidc.Keys{}, errNoKeys
			}
			return keys, nil
		case k.fetching != nil && k.fetchingFor == generation:
			fetching := k.fetching
			l.mu.Unlock()
			select {
			case <-fetching:
			case <-ctx.Done():
				return oidc.Keys{}, errNoKeys
			}
			waited = true
			l.mu.Lock()
			continue
		case again && k.fetching == nil && now.Sub(k.tried) < providerKeysRetry:
			// Fetched within the minute: a key they lack stays lacking.
			keys := k.keys
			l.mu.Unlock()
			if !kept {
				return oidc.Keys{}, errNoKeys
			}
			return keys, nil
		}
		fetching := make(chan struct{})
		k.fetching, k.fetchingFor, k.tried = fetching, generation, now
		l.mu.Unlock()
		keys, e := l.fetchKeys(ctx, p)
		l.mu.Lock()
		if e == nil && l.provider.generation == generation {
			k.keys, k.generation, k.at = keys, generation, l.now()
		}
		if k.fetching == fetching {
			k.fetching = nil
		}
		close(fetching)
		l.mu.Unlock()
		return keys, e
	}
}

// fetchKeys fetches and reads the provider's keys through the helper.
func (l *Lab) fetchKeys(ctx context.Context, p *providerSettings) (oidc.Keys, error) {
	body, reason, e := l.fetchProvider(ctx, p.Found.Keys)
	switch {
	case e != nil:
		return oidc.Keys{}, e
	case reason != "":
		return oidc.Keys{}, errNoKeys
	}
	keys, e := oidc.ReadKeys(body, p.Found.Algorithms)
	if e != nil {
		return oidc.Keys{}, errNoKeys
	}
	return keys, nil
}

// sameAccount: the provider confirmed the account the administrator named.
// Its preferred_username, or its e-mail address when the provider verified
// it, equals the name typed, ignoring case; an address not verified is
// never compared. Google also names the account's Workspace domain, which
// must be the name's, so a personal account under the same address does not
// pass.
func sameAccount(typed string, c oidc.Claims, issuer string) bool {
	same := c.Username != "" && strings.EqualFold(c.Username, typed) || c.EmailVerified && c.Email != "" && strings.EqualFold(c.Email, typed)
	if issuer == googleIssuer {
		at := strings.LastIndexByte(typed, '@')
		same = same && at >= 0 && c.Domain != "" && strings.EqualFold(c.Domain, typed[at+1:])
	}
	return same
}
