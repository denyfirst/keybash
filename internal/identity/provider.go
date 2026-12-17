package identity

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/oidc"
	"github.com/denyfirst/keybash/internal/provider"
)

// Signing in through an organisation's provider (ADR 0025), the gateway's
// side of the settings. The gateway never connects to the provider: the
// helper fetches over its socket (internal/provider), and the gateway reads
// what comes back with internal/oidc. Administrators alone set the provider
// up, change it and turn it off; each needs fresh proof and is recorded, and
// the secret, once saved, never comes back to a page.

const (
	// providerAsksAtOnce and providerAsksAMinute are the gateway's budget for
	// the helper, for everyone together: far under the socket's 20 starts a
	// minute, past which systemd would stop it.
	providerAsksAtOnce  = 2
	providerAsksAMinute = 10
	// providerWarnRetry spaces tries to record the end date's warning when
	// the record cannot be written.
	providerWarnRetry = time.Minute
)

var (
	// errProviderBusy: the budget is spent; the page says to try again in a
	// minute.
	errProviderBusy = errors.New("the provider's budget is spent")
	// errNoHelper: this copy has no helper, or is stopping.
	errNoHelper = errors.New("no provider helper")
)

// providerState is what the gateway holds of the provider.
type providerState struct {
	// ask hands one request to the helper; nil when this copy has none.
	ask      func(context.Context, provider.Request) (provider.Answer, error)
	settings *providerSettings // as saved; never the secret
	running  int               // asks under way
	started  []time.Time       // when each ask of the last minute started
	// warnAfter is when the end date's warning may be tried again.
	warnAfter time.Time
	// held is a new key the provider refused, not tried first again until
	// heldUntil.
	held      string
	heldUntil time.Time
	// generation counts the settings saved: a trip to the provider begun
	// under older ones is refused, and their keys are not kept.
	generation uint64
	// starts are the trips to the provider waiting for the browser to come
	// back, by their cookie's ID (part 2c-2).
	starts map[[32]byte]providerStart
	// keys are the provider's, kept in memory.
	keys providerKeyCache
}

// AskProvider lets the gateway ask the provider through the helper's socket
// (provider.Socket on an installed host).
func AskProvider(socket string) Option {
	return func(l *Lab) error {
		if socket == "" || l.provider.ask != nil {
			return errRefused
		}
		l.provider.ask = func(ctx context.Context, r provider.Request) (provider.Answer, error) {
			return provider.Ask(ctx, socket, r)
		}
		return nil
	}
}

// startProviderLocked reads the settings once the store is open. It writes
// nothing.
func (l *Lab) startProviderLocked() {
	if l.store != nil {
		l.provider.settings = l.store.providerSettingsNow()
	}
}

// providerTurnLocked takes one ask from the budget: at most
// providerAsksAtOnce under way and providerAsksAMinute started in the last
// minute. It reports false, and takes nothing, when either is spent.
func (l *Lab) providerTurnLocked() bool {
	now := l.now()
	l.provider.started = slices.DeleteFunc(l.provider.started, func(t time.Time) bool { return now.Sub(t) >= time.Minute })
	if l.provider.running >= providerAsksAtOnce || len(l.provider.started) >= providerAsksAMinute {
		return false
	}
	l.provider.running++
	l.provider.started = append(l.provider.started, now)
	return true
}

// askProvider asks the helper r within the budget: errProviderBusy when it
// is spent, errNoHelper without a helper. It is called without l.mu.
func (l *Lab) askProvider(ctx context.Context, r provider.Request) (provider.Answer, error) {
	l.mu.Lock()
	ask := l.provider.ask
	switch {
	case ask == nil || l.closed:
		l.mu.Unlock()
		return provider.Answer{}, errNoHelper
	case !l.providerTurnLocked():
		l.mu.Unlock()
		return provider.Answer{}, errProviderBusy
	}
	l.mu.Unlock()
	defer func() {
		l.mu.Lock()
		l.provider.running--
		l.mu.Unlock()
	}()
	return ask(ctx, r)
}

// providerReasons are the card's words for each way a fetch failed.
var providerReasons = map[provider.Status]string{
	provider.Invalid: "invalid", provider.NoName: "no-name", provider.NotPublic: "not-public", provider.Unreachable: "unreachable",
	provider.Untrusted: "untrusted", provider.TooLarge: "too-large", provider.Refused: "refused", provider.Busy: "busy",
}

// documentReasons are the card's words for each way a document or the keys
// were refused.
var documentReasons = []struct {
	err  error
	word string
}{
	{oidc.ErrOtherIssuer, "other-issuer"}, {oidc.ErrEndpoint, "endpoint"}, {oidc.ErrNoAlgorithm, "no-algorithm"},
	{oidc.ErrNoClientAuth, "no-client-proof"}, {oidc.ErrNoKey, "no-key"},
}

// documentReason names why oidc refused a document or keys; anything else,
// oidc.ErrUnreadable included, is "unreadable".
func documentReason(e error) string {
	for _, r := range documentReasons {
		if errors.Is(e, r.err) {
			return r.word
		}
	}
	return "unreadable"
}

// fetchProvider fetches one document through the helper: the document, or
// the card's word for how the provider failed. An error is the budget's or
// the helper's own.
func (l *Lab) fetchProvider(ctx context.Context, address string) ([]byte, string, error) {
	answer, e := l.askProvider(ctx, provider.Request{Op: provider.Fetch, URL: address})
	switch {
	case errors.Is(e, provider.ErrInvalid):
		return nil, "invalid", nil
	case e != nil:
		return nil, "", e
	case answer.Status == provider.OK:
		return answer.Body, "", nil
	}
	if word, known := providerReasons[answer.Status]; known {
		return nil, word, nil
	}
	return nil, "refused", nil
}

// checkProvider checks a provider before it is saved: its discovery document
// names exactly the issuer, its endpoints are HTTPS and those Keybash uses
// are addresses the helper reaches, it signs with an algorithm Keybash
// accepts and takes way, and its keys hold a usable signing key. It returns
// what it found, or the card's word for what failed.
func (l *Lab) checkProvider(ctx context.Context, issuer, way string) (providerFound, string, error) {
	document, reason, e := l.fetchProvider(ctx, oidc.DiscoveryURL(issuer))
	if e != nil || reason != "" {
		return providerFound{}, reason, e
	}
	p, e := oidc.ReadDiscovery(document, issuer)
	if e != nil {
		return providerFound{}, documentReason(e), nil
	}
	if !takesWay(p.AuthMethods, way) {
		return providerFound{}, "no-" + way + "-way", nil
	}
	keys, reason, e := l.fetchProvider(ctx, p.Keys)
	if e != nil || reason != "" {
		return providerFound{}, reason, e
	}
	if _, e = oidc.ReadKeys(keys, p.Algorithms); e != nil {
		return providerFound{}, documentReason(e), nil
	}
	return providerFound{Authorization: p.Authorization, Token: p.Token, Keys: p.Keys, Algorithms: p.Algorithms, AuthMethods: p.AuthMethods, SendsIss: p.SendsIss}, "", nil
}

// providerBack is the address the provider sends browsers back to, when
// this copy is reached by a DNS name: providers send them back to one exact
// HTTPS address, and several refuse a bare IP address.
func (l *Lab) providerBack() (string, bool) {
	if _, named := passkeyRP(l.origin); !named {
		return "", false
	}
	return l.origin + providerBackPath, true
}

// providerShown is the provider as the card shows it. A provider that is
// on has its secret saved; the secret itself is never told.
type providerShown struct {
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	Way      string `json:"way"`
	// Key is the ID of the key the provider was given, with the key, and
	// KeyEnds the day its certificate ends.
	Key        string `json:"key"`
	KeyEnds    string `json:"key_ends"`
	On         bool   `json:"on"`
	SecretEnds string `json:"secret_ends"`
	// Ending: the end date in use, the secret's or the key's certificate's,
	// is within thirty days; Ended: it has come.
	Ending bool `json:"ending"`
	Ended  bool `json:"ended"`
	// Refused is when the provider refused Keybash's own client, until an
	// exchange passes; "" otherwise.
	Refused    string   `json:"refused"`
	Moved      bool     `json:"moved"` // the address back changed since saving
	Checked    string   `json:"checked"`
	Algorithms []string `json:"algorithms"`
	Ways       []string `json:"ways"`
	SendsIss   bool     `json:"sends_iss"`
}

// providerView is what the card is told.
type providerView struct {
	Available bool           `json:"available"` // this installation has the helper
	Team      bool           `json:"team"`      // a team: in Just me the card is hidden
	Named     bool           `json:"named"`     // reached by a DNS name, which a provider needs
	Back      string         `json:"back"`      // the address to give the provider; "" without a name
	Provider  *providerShown `json:"provider"`  // null when none was ever set up
	// Key is the client key's public part; null when none was made. Next is
	// a new key's, waiting beside the key in use for the provider to take
	// it; null when none waits.
	Key  *providerKeyShown `json:"key"`
	Next *providerKeyShown `json:"next"`
}

// providerEnding reports whether the end date in use, the secret's or the
// key's certificate's, is within providerSecretWarn of now, and whether it
// has come.
func providerEnding(p *providerSettings, now time.Time) (bool, bool) {
	ends, ok := providerDay(p.endsDay())
	if p.endsDay() == "" || !ok {
		return false, false
	}
	return !now.Before(ends.Add(-providerSecretWarn)), !now.Before(ends)
}

func (l *Lab) providerViewLocked() providerView {
	back, named := l.providerBack()
	v := providerView{Available: l.provider.ask != nil, Named: named, Back: back}
	if p := l.provider.settings; p != nil {
		shown := providerShown{Name: p.Name, Issuer: p.Issuer, ClientID: p.ClientID, Way: p.Way, Key: p.Key, KeyEnds: p.KeyEnds, On: p.On, SecretEnds: p.SecretEnds,
			Moved: p.Back != back, Checked: time.Unix(p.Checked, 0).UTC().Format(time.RFC3339),
			Algorithms: slices.Clone(p.Found.Algorithms), Ways: slices.Clone(p.Found.AuthMethods), SendsIss: p.Found.SendsIss}
		shown.Ending, shown.Ended = providerEnding(p, l.now())
		if p.Refused != 0 {
			shown.Refused = time.Unix(p.Refused, 0).UTC().Format(time.RFC3339)
		}
		v.Provider = &shown
	}
	return v
}

// providerEndsOK accepts an end date for the secret: a day after now's day,
// at most providerEndsYears ahead.
func providerEndsOK(s string, now time.Time) bool {
	ends, ok := providerDay(s)
	now = now.UTC()
	today := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	return ok && ends.After(today) && !ends.After(today.AddDate(providerEndsYears, 0, 0))
}

// saveProviderLocked runs one change of the setting for the administrator
// of session s and answers: 204 when saved or already so, 400 when it would
// not be written, 409 outside a team, 428 without fresh proof, 503 when it
// cannot be saved. Saved off, it ends every sign-in begun through the
// provider, and the record of turning it off says how many. It is called
// with l.mu held and releases it.
func (l *Lab) saveProviderLocked(w http.ResponseWriter, id [32]byte, s *session, note activityEntry, change func(*providerConfig) error) {
	if l.readyLocked(id, true) != s {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	}
	// Swept just now (readyLocked), and l.mu is held until they end.
	var ending [][32]byte
	for other, signedIn := range l.sessions {
		if signedIn.provider {
			ending = append(ending, other)
		}
	}
	if note.Kind == "provider-off" && l.provider.settings != nil {
		note.Detail = map[string]string{"sessions": strconv.Itoa(len(ending)), "way": l.provider.settings.Way}
	}
	saved, e := l.store.setProvider(s.owner, note, change)
	switch {
	case e == nil:
		// Trips begun under the old settings end, and their keys go.
		l.provider.settings = saved
		l.provider.generation++
		clear(l.provider.starts)
		if saved == nil || !saved.On {
			for _, other := range ending {
				l.forgetLocked(other)
			}
		}
	case errors.Is(e, errUnchanged):
	case errors.Is(e, errProviderInvalid), errors.Is(e, errProviderSecret):
		l.mu.Unlock()
		refuse(w, 400)
		return
	case errors.Is(e, errProviderOtherKey):
		l.mu.Unlock()
		reasonReply(w, 409, "other-key")
		return
	case errors.Is(e, errNotTeam):
		l.mu.Unlock()
		refuse(w, 409)
		return
	case errors.Is(e, errNotAdmin):
		l.mu.Unlock()
		refuse(w, 403)
		return
	default:
		l.mu.Unlock()
		refuse(w, 503)
		return
	}
	l.mu.Unlock()
	w.WriteHeader(204)
}

// providerHTTP serves the provider's settings to administrators only:
//
//	GET  /api/provider      the provider, what saving found, and the client key's
//	                        public part; never the secret or the private key
//	POST /api/provider      {"name", "issuer", "client_id", "way", "secret",
//	                        "secret_ends", "key"}: sets the provider up, or changes
//	                        it, and turns it on. With "way": "secret", an empty
//	                        secret keeps the one saved for the same issuer and
//	                        client ID; "secret_ends" is "" or a day ahead; "key" is
//	                        "". With "way": "key", "key" is the ID of the key whose
//	                        certificate the provider was given (409 "other-key"
//	                        when it is not the key saved), and "secret" and
//	                        "secret_ends" are ""
//	POST /api/provider/key  {}: makes a client key and its certificate. While the
//	                        provider is on with the key, the new key waits beside
//	                        it, replacing any key waiting, until the provider takes
//	                        it; otherwise it replaces the key. It answers the new
//	                        key as GET shows it
//	POST /api/provider/off  {}: nobody signs in through it, and the secret and any
//	                        key waiting are forgotten; the key in use stays
//
// Saving first checks the provider through the helper: 422 {"reason"} names
// what failed, and 429 says the budget is spent for a minute. Every change
// needs a factor proved within freshProof (428), counts against the
// administrator's limit, and needs a team (409) and a DNS name (409) to turn
// the provider on or make a key. Without the helper, nothing is saved (503).
// It is called with l.mu held and releases it.
func (l *Lab) providerHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	if l.roleLocked(s) != roleAdmin || l.store == nil {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	switch {
	case r.URL.Path == "/api/provider" && r.Method == "GET":
		view, store := l.providerViewLocked(), l.store
		l.mu.Unlock()
		view.Team = store.currentMode() == modeTeam
		if c, e := store.providerConfigNow(); e == nil && c.key != nil {
			shown := c.key.shown()
			view.Key = &shown
			if c.next != nil {
				next := c.next.shown()
				view.Next = &next
			}
		}
		jsonReply(w, view)
	case r.URL.Path == "/api/provider/key" && r.Method == "POST":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		_, named := l.providerBack()
		note, now := l.noteLocked(s, "provider-key-made"), l.now()
		l.mu.Unlock()
		l.makeProviderKey(w, r, id, s, named, now, note)
	case r.URL.Path == "/api/provider" && r.Method == "POST":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		back, named := l.providerBack()
		note, store := l.noteLocked(s, "provider-set"), l.store
		l.mu.Unlock()
		l.setUpProvider(w, r, id, s, store, back, named, note)
	case r.URL.Path == "/api/provider/off" && r.Method == "POST":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		note := l.noteLocked(s, "provider-off")
		l.mu.Unlock()
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		l.mu.Lock()
		l.saveProviderLocked(w, id, s, note, func(c *providerConfig) error {
			if c.settings == nil || !c.settings.On {
				return errUnchanged
			}
			// The end date and its warning belong to the secret forgotten, or
			// to a key no longer used; a key waiting goes, and so does a
			// refusal.
			c.settings.On, c.settings.SecretEnds, c.settings.Warned, c.settings.Refused, c.secret, c.next = false, "", "", 0, "", nil
			return nil
		})
	default:
		l.mu.Unlock()
		refuse(w, 404)
	}
}

// makeProviderKey makes a client key and its certificate, then saves them:
// beside the key in use while the provider is on with the key, in place of
// the key otherwise. The store checks the team when it saves: a key
// refused there cost only the time to make it, within the administrator's
// changes a minute. It is called without l.mu.
func (l *Lab) makeProviderKey(w http.ResponseWriter, r *http.Request, id [32]byte, s *session, named bool, now time.Time, note activityEntry) {
	if _, ok := readFields(w, r, 1024); !ok {
		refuse(w, 400)
		return
	}
	if !named {
		refuse(w, 409)
		return
	}
	record, e := makeClientKey(now)
	key, ok := readClientKey(record)
	if e != nil || !ok {
		refuse(w, 503)
		return
	}
	note.Detail = map[string]string{"key": key.id(), "ends": key.ends()}
	l.mu.Lock()
	// Making the key took time: the proof must still be fresh when it saves.
	if l.readyLocked(id, true) != s {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	}
	e = l.store.setProviderKey(s.owner, note, record)
	l.mu.Unlock()
	clear(record.Key)
	switch {
	case e == nil:
		jsonReply(w, key.shown())
	case errors.Is(e, errNotTeam):
		refuse(w, 409)
	case errors.Is(e, errNotAdmin):
		refuse(w, 403)
	default:
		refuse(w, 503)
	}
}

// setUpProvider reads the fields, checks the provider through the helper,
// then saves. The fields, the team, and the secret or the key are checked
// before the helper is asked, so a request that cannot be saved spends none
// of the budget; the store checks them again when it saves. The end date is
// checked against note's time, read under l.mu when the request came. It is
// called without l.mu.
func (l *Lab) setUpProvider(w http.ResponseWriter, r *http.Request, id [32]byte, s *session, store *Store, back string, named bool, note activityEntry) {
	fields, ok := readFields(w, r, 4*1024, "name", "issuer", "client_id", "way", "secret", "secret_ends", "key")
	name, issuer, client := strings.TrimSpace(fields["name"]), strings.TrimSpace(fields["issuer"]), strings.TrimSpace(fields["client_id"])
	way, secret, ends, keyID := fields["way"], fields["secret"], strings.TrimSpace(fields["secret_ends"]), fields["key"]
	if !ok || !providerName(name) || !providerIssuer(issuer) || !provider.ValidClientID(client) || secret != "" && !provider.ValidSecret(secret) ||
		ends != "" && !providerEndsOK(ends, time.Unix(note.Time, 0)) {
		refuse(w, 400)
		return
	}
	// A secret and its end date go with a secret, a key's ID with a key.
	switch way {
	case providerWaySecret:
		ok = keyID == ""
	case providerWayKey:
		ok = keyID != "" && secret == "" && ends == ""
	default:
		ok = false
	}
	if !ok {
		refuse(w, 400)
		return
	}
	if !named || store.currentMode() != modeTeam {
		refuse(w, 409)
		return
	}
	// Records that do not read read as none: there is no secret to keep,
	// and no key.
	current, _ := store.providerConfigNow()
	switch {
	case way == providerWayKey && (current.key == nil || current.key.id() != keyID):
		reasonReply(w, 409, "other-key")
		return
	case way == providerWaySecret && secret == "" &&
		(current.settings == nil || current.settings.Issuer != issuer || current.settings.ClientID != client || current.secret == ""):
		refuse(w, 400)
		return
	}
	found, reason, e := l.checkProvider(r.Context(), issuer, way)
	switch {
	case errors.Is(e, errProviderBusy):
		w.Header().Set("Retry-After", "60")
		refuse(w, http.StatusTooManyRequests)
		return
	case e != nil:
		refuse(w, 503)
		return
	case reason != "":
		reasonReply(w, http.StatusUnprocessableEntity, reason)
		return
	}
	note.Detail = map[string]string{"name": name, "issuer": issuer, "client": client, "way": way}
	switch {
	case way == providerWayKey:
		note.Detail["key"] = keyID
	case secret != "":
		note.Detail["secret"] = "new"
	default:
		note.Detail["secret"] = "kept"
	}
	if ends != "" {
		note.Detail["ends"] = ends
	}
	l.mu.Lock()
	next := providerSettings{Name: name, Issuer: issuer, ClientID: client, Way: way, Key: keyID, On: true, SecretEnds: ends, Back: back, Found: found, Checked: l.now().Unix()}
	// The check took time: the proof must still be fresh when it saves.
	l.saveProviderLocked(w, id, s, note, func(c *providerConfig) error {
		if way == providerWayKey {
			// The key whose certificate the provider was given; the secret,
			// if any, is forgotten. A key waiting beside it keeps waiting.
			if c.key == nil || c.key.id() != keyID {
				return errProviderOtherKey
			}
			next.KeyEnds = c.key.ends()
			next.Warned = warnedOf(c.settings, &next)
			if c.settings.sameAs(&next) && c.secret == "" {
				return errUnchanged
			}
			c.settings, c.secret = &next, ""
			return nil
		}
		kept := secret
		if kept == "" {
			if c.settings == nil || c.settings.Issuer != issuer || c.settings.ClientID != client || c.secret == "" {
				return errProviderSecret
			}
			kept = c.secret
		}
		next.Warned = warnedOf(c.settings, &next)
		if c.settings.sameAs(&next) && kept == c.secret {
			return errUnchanged
		}
		// A key waiting beside the key in use goes with it.
		c.settings, c.secret, c.next = &next, kept, nil
		return nil
	})
}

// warnedOf is the warning next keeps from the settings before it: the one
// of the same end date, the way proving the client the same.
func warnedOf(before, next *providerSettings) string {
	if before == nil || before.Way != next.Way || before.endsDay() != next.endsDay() {
		return ""
	}
	return before.Warned
}

// providerDueLocked records, once, that the end date in use, the secret's
// or the key's certificate's, is within thirty days, so a Health alert says
// so (ADR 0024). A record that cannot be written is tried again a minute
// later. Every change of the settings is saved under l.mu, as this runs, so
// the store never holds a newer warning.
func (l *Lab) providerDueLocked() {
	// Off, there is no end date: it went with the secret, or the key is not
	// used.
	p := l.provider.settings
	if p == nil || p.Warned == p.endsDay() || l.now().Before(l.provider.warnAfter) {
		return
	}
	if ending, _ := providerEnding(p, l.now()); !ending {
		return
	}
	note := activityEntry{Time: l.now().Unix(), Kind: "provider-secret-ending", Detail: map[string]string{"ends": p.endsDay()}}
	if p.Way == providerWayKey {
		note.Kind, note.Detail["key"] = "provider-key-ending", p.Key
	}
	saved, e := l.store.warnProvider(p.endsDay(), note)
	if e != nil {
		l.provider.warnAfter = l.now().Add(providerWarnRetry)
		return
	}
	l.provider.settings = saved
}
