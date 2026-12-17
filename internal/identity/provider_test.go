package identity

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/provider"
	bolt "go.etcd.io/bbolt"
)

const (
	testIssuer       = "https://login.example.com/tenant/v2.0"
	testDiscovery    = testIssuer + "/.well-known/openid-configuration"
	testKeysAt       = "https://login.example.com/tenant/discovery/v2.0/keys"
	testClient       = "keybash-client"
	testClientSecret = "a client secret with spaces~"
	testOrigin       = "https://keybash.example.lan:8443"
)

// testDocument is a discovery document for testIssuer; change edits it.
func testDocument(change func(map[string]any)) []byte {
	d := map[string]any{
		"issuer":                                testIssuer,
		"authorization_endpoint":                "https://login.example.com/tenant/oauth2/v2.0/authorize",
		"token_endpoint":                        "https://login.example.com/tenant/oauth2/v2.0/token",
		"jwks_uri":                              testKeysAt,
		"id_token_signing_alg_values_supported": []string{"EdDSA", "RS256", "HS256"},
		"token_endpoint_auth_methods_supported": []string{"client_secret_post", "private_key_jwt", "client_secret_basic"},
		"authorization_response_iss_parameter_supported": true,
	}
	if change != nil {
		change(d)
	}
	b, _ := json.Marshal(d)
	return b
}

// testKeySet is a key set with one Ed25519 signing key.
func testKeySet(t *testing.T, use string) []byte {
	t.Helper()
	public, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := json.Marshal(map[string]any{"keys": []map[string]string{{"kty": "OKP", "crv": "Ed25519", "x": base64.RawURLEncoding.EncodeToString(public), "kid": "k1", "use": use}}})
	return b
}

// fakeHelper stands in for the provider's helper: it checks each request as
// the real one does, keeps it, and answers from what it is told.
type fakeHelper struct {
	mu        sync.Mutex
	documents map[string][]byte
	statuses  map[string]provider.Status
	err       error
	asked     []provider.Request
	release   chan struct{} // when set, an ask waits for it
	// refuses, when set, says which exchanges the provider refuses the
	// client for.
	refuses func(provider.Request) bool
}

func newFakeHelper(t *testing.T) *fakeHelper {
	return &fakeHelper{documents: map[string][]byte{testDiscovery: testDocument(nil), testKeysAt: testKeySet(t, "sig")}, statuses: map[string]provider.Status{}}
}

func (h *fakeHelper) ask(ctx context.Context, r provider.Request) (provider.Answer, error) {
	if r.Check() != nil {
		return provider.Answer{Status: provider.Invalid}, provider.ErrInvalid
	}
	h.mu.Lock()
	h.asked = append(h.asked, r)
	release, err := h.release, h.err
	document, status := h.documents[r.URL], h.statuses[r.URL]
	if h.refuses != nil && r.Op == provider.Exchange && h.refuses(r) {
		status = provider.ClientRefused
	}
	h.mu.Unlock()
	if release != nil {
		select {
		case <-release:
		case <-ctx.Done():
			return provider.Answer{}, provider.ErrUnavailable
		}
	}
	switch {
	case err != nil:
		return provider.Answer{}, err
	case status != 0:
		return provider.Answer{Status: status}, nil
	case document == nil:
		return provider.Answer{Status: provider.Refused}, nil
	}
	return provider.Answer{Status: provider.OK, Body: document}, nil
}

func (h *fakeHelper) urls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	var urls []string
	for _, r := range h.asked {
		urls = append(urls, r.URL)
	}
	return urls
}

func (h *fakeHelper) set(change func(*fakeHelper)) {
	h.mu.Lock()
	change(h)
	h.mu.Unlock()
}

// providerFixture is an administrator's gateway reached by a DNS name, with
// a helper.
func providerFixture(t *testing.T) (*adminLab, *fakeHelper) {
	t.Helper()
	f := adminFixtureAt(t, testOrigin, FromSources([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}))
	setMode(t, f.store, modeTeam)
	helper := newFakeHelper(t)
	f.l.mu.Lock()
	f.l.provider.ask = helper.ask
	f.l.mu.Unlock()
	return f, helper
}

// setMode chooses the mode as the first administrator would.
func setMode(t *testing.T, s *Store, mode string) {
	t.Helper()
	if s.update(func(tx *bolt.Tx) error {
		_, revision, e := s.mode(tx)
		return errors.Join(e, s.putMode(tx, mode, revision))
	}) != nil {
		t.Fatal("fixture mode failed")
	}
}

func providerBody(change map[string]string) string {
	fields := map[string]string{"name": "Example & Co.", "issuer": testIssuer, "client_id": testClient, "way": "secret", "secret": testClientSecret, "secret_ends": "", "key": ""}
	maps.Copy(fields, change)
	for name, value := range fields {
		if value == "\x00" {
			delete(fields, name)
		}
	}
	return inputJSON(fields)
}

func providerOf(t *testing.T, c *custodyClient) providerView {
	t.Helper()
	w := c.expect("GET", "/api/provider", "", 200)
	if strings.Contains(w.Body.String(), testClientSecret) || strings.Contains(w.Body.String(), "secret with") {
		t.Fatal("the card was told the secret")
	}
	var v providerView
	if json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatal("the provider view is not JSON")
	}
	return v
}

func providerConfigOf(t *testing.T, s *Store) providerConfig {
	t.Helper()
	var c providerConfig
	if s.view(func(tx *bolt.Tx) error { var e error; c, _, e = s.providerConfig(tx); return e }) != nil {
		t.Fatal("the provider settings do not read")
	}
	return c
}

func providerEntries(t *testing.T, s *Store) []activityEntry {
	t.Helper()
	return entries(t, s, activityFilter{Kinds: map[string]bool{"provider-set": true, "provider-off": true, "provider-secret-ending": true,
		"provider-key-ending": true, "provider-key-used": true, "provider-client-refused": true}})
}

// Only an administrator sees or changes the provider: an approver, an
// auditor and a user get 403 for every request, and nothing is asked or
// saved.
func TestOnlyAnAdministratorSetsTheProvider(t *testing.T) {
	f, helper := providerFixture(t)
	approver, _ := f.person("carol", roleApprover)
	auditor, _ := f.person("dave", roleAuditor)
	user, _ := f.person("erin", roleUser)
	for _, c := range []*custodyClient{approver, auditor, user} {
		c.expect("GET", "/api/provider", "", 403)
		c.expect("POST", "/api/provider", providerBody(nil), 403)
		c.expect("POST", "/api/provider/off", "{}", 403)
	}
	(&custodyClient{t: t, l: f.l}).expect("GET", "/api/provider", "", 401)
	if len(helper.urls()) != 0 || providerConfigOf(t, f.store).settings != nil {
		t.Fatal("a refused request asked or saved something")
	}
	if v := providerOf(t, f.alice); !v.Available || !v.Team || !v.Named || v.Back != testOrigin+"/signin/provider/back" || v.Provider != nil {
		t.Fatalf("before anything is set up: %+v", v)
	}
	f.alice.expect("PUT", "/api/provider", "{}", 404)
	f.alice.expect("GET", "/api/provider/off", "", 404)
	f.alice.expect("POST", "/api/provider/other", "{}", 404)
}

// Setting a provider up checks it through the helper first, saves what it
// found and the secret, sealed apart, tells the card everything but the
// secret, and records who did it with the name, issuer and client ID.
func TestSettingUpAProviderChecksItFirst(t *testing.T) {
	f, helper := providerFixture(t)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret_ends": f.now.AddDate(1, 0, 0).UTC().Format(time.DateOnly)}), 204)
	if urls := helper.urls(); !slices.Equal(urls, []string{testDiscovery, testKeysAt}) {
		t.Fatalf("asked %v", urls)
	}
	c := providerConfigOf(t, f.store)
	if c.secret != testClientSecret || c.settings == nil || !c.settings.On || c.settings.Found.Token != "https://login.example.com/tenant/oauth2/v2.0/token" {
		t.Fatalf("saved %+v", c.settings)
	}
	v := providerOf(t, f.alice)
	p := v.Provider
	if p == nil || p.Name != "Example & Co." || p.Issuer != testIssuer || p.ClientID != testClient || p.Way != "secret" || !p.On || p.Ending || p.Ended || p.Moved || !p.SendsIss ||
		!slices.Equal(p.Algorithms, []string{"RS256", "EdDSA"}) || !slices.Equal(p.Ways, []string{"private_key_jwt", "client_secret_basic", "client_secret_post"}) ||
		p.Checked != f.now.UTC().Format(time.RFC3339) || p.SecretEnds != f.now.AddDate(1, 0, 0).UTC().Format(time.DateOnly) {
		t.Fatalf("the card: %+v", p)
	}
	found := providerEntries(t, f.store)
	if len(found) != 1 || found[0].Kind != "provider-set" || found[0].Actor != mustLookup(t, f.store, "alice").ID ||
		!maps.Equal(found[0].Detail, map[string]string{"name": "Example & Co.", "issuer": testIssuer, "client": testClient, "way": "secret", "secret": "new", "ends": p.SecretEnds}) {
		t.Fatalf("recorded %+v", found)
	}
	// The secret is sealed in a record of its own, and in no other.
	if f.store.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(installationBucket)
		if strings.Contains(string(b.Get(providerKey)), testClientSecret) || strings.Contains(string(b.Get(providerSecretKey)), testClientSecret) || b.Get(providerSecretKey) == nil {
			return errRefused
		}
		return nil
	}) != nil {
		t.Fatal("the secret is not sealed apart")
	}
	// A restart reads the settings, and nothing else.
	again, e := NewPersistent("https://127.0.0.1:8443", f.store)
	if e != nil {
		t.Fatal(e)
	}
	defer again.Close()
	if !again.provider.settings.sameAs(c.settings) {
		t.Fatalf("a restart read %+v", again.provider.settings)
	}
	// Under that address there is no name, and the card says the address back moved.
	again.mu.Lock()
	moved := again.providerViewLocked()
	again.mu.Unlock()
	if moved.Named || moved.Back != "" || moved.Provider == nil || !moved.Provider.Moved {
		t.Fatalf("under an address: %+v", moved)
	}
}

// Every change needs a factor proved within ten minutes; without it nothing
// is asked, saved or recorded.
func TestProviderChangesNeedFreshProof(t *testing.T) {
	f, helper := providerFixture(t)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	f.advance(freshProof)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"name": "Other"}), 428)
	f.alice.expect("POST", "/api/provider/off", "{}", 428)
	if len(helper.urls()) != 2 || len(providerEntries(t, f.store)) != 1 || providerConfigOf(t, f.store).settings.Name != "Example & Co." {
		t.Fatal("a change without fresh proof asked, saved or recorded")
	}
	f.reprove()
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
}

// A proof that grows stale while the helper is asked saves nothing.
func TestAProofStaleAfterTheCheckSavesNothing(t *testing.T) {
	f, helper := providerFixture(t)
	helper.set(func(h *fakeHelper) { h.release = make(chan struct{}) })
	done := make(chan int)
	go func() { done <- f.alice.call("POST", "/api/provider", providerBody(nil)).Code }()
	for len(helper.urls()) == 0 {
		time.Sleep(time.Millisecond)
	}
	f.advance(freshProof)
	close(helper.release)
	if code := <-done; code != 428 || providerConfigOf(t, f.store).settings != nil || len(providerEntries(t, f.store)) != 0 {
		t.Fatalf("a stale proof: %d", code)
	}
}

// Fields the store would not write are refused before the helper is asked.
func TestProviderFieldsAreCheckedBeforeAnythingIsAsked(t *testing.T) {
	f, helper := providerFixture(t)
	today := f.now.UTC().Format(time.DateOnly)
	for name, change := range map[string]map[string]string{
		"no name":                       {"name": ""},
		"a name of 33":                  {"name": strings.Repeat("a", 33)},
		"a name with a mark":            {"name": "Example!"},
		"a name not in UTF-8":           {"name": "Example \xff"},
		"a name with two spaces":        {"name": "Example  Co"},
		"a name with a line":            {"name": "Example\nCo"},
		"no issuer":                     {"issuer": ""},
		"an issuer over HTTP":           {"issuer": "http://login.example.com"},
		"an issuer with a query":        {"issuer": testIssuer + "?tenant=a"},
		"an issuer at an address":       {"issuer": "https://192.0.2.7/tenant"},
		"an issuer of 256 bytes":        {"issuer": "https://login.example.com/" + strings.Repeat("t", 230)},
		"no client ID":                  {"client_id": ""},
		"a client ID with a line":       {"client_id": "keybash\nclient"},
		"a client ID of 256 bytes":      {"client_id": strings.Repeat("c", 256)},
		"a secret with a line":          {"secret": "a\nsecret"},
		"a secret of 513 bytes":         {"secret": strings.Repeat("s", 513)},
		"a secret beyond ASCII":         {"secret": "sécret"},
		"an end date today":             {"secret_ends": today},
		"an end date past":              {"secret_ends": "2020-01-01"},
		"an end date past ten years":    {"secret_ends": f.now.UTC().AddDate(10, 0, 1).Format(time.DateOnly)},
		"an end date written otherwise": {"secret_ends": "2030-1-5"},
		"no secret, none saved":         {"secret": ""},
		"another field":                 {"other": "x"},
	} {
		// Each counts against the administrator's twenty changes a minute.
		f.advance(5 * time.Second)
		code := f.alice.call("POST", "/api/provider", providerBody(change)).Code
		if code != 400 {
			t.Errorf("%s: %d", name, code)
		}
	}
	f.advance(time.Minute)
	f.reprove()
	f.alice.expect("POST", "/api/provider", "[]", 400)
	f.alice.expect("POST", "/api/provider/off", `{"x":"y"}`, 400)
	if urls := helper.urls(); len(urls) != 0 || providerConfigOf(t, f.store).settings != nil || len(providerEntries(t, f.store)) != 0 {
		t.Fatalf("a refused field asked %v or saved", urls)
	}
	// The bounds themselves pass: an issuer of 255 bytes goes to the helper.
	long := "https://login.example.com/" + strings.Repeat("t", 229)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"issuer": long}), 422)
	if urls := helper.urls(); !slices.Equal(urls, []string{long + "/.well-known/openid-configuration"}) {
		t.Fatalf("asked %v", urls)
	}
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"name": strings.Repeat("é", 32), "secret": strings.Repeat("s", 512),
		"client_id": strings.Repeat("c", 255), "secret_ends": f.now.UTC().AddDate(10, 0, 0).Format(time.DateOnly)}), 204)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"name": "Acme-Corp 2", "secret_ends": f.now.UTC().AddDate(0, 0, 1).Format(time.DateOnly)}), 204)
	// Spaces around what was pasted are dropped, but never from the secret.
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"name": " Example ", "issuer": " " + testIssuer + "\t", "client_id": "\n" + testClient + " ", "secret": " a secret "}), 204)
	if c := providerConfigOf(t, f.store); c.settings.Name != "Example" || c.settings.Issuer != testIssuer || c.settings.ClientID != testClient || c.secret != " a secret " {
		t.Fatalf("saved %+v", c.settings)
	}
}

// What the helper or the provider said is named to the card in fixed
// words, and nothing is saved.
func TestAProviderThatFailsItsCheckIsNotSaved(t *testing.T) {
	f, helper := providerFixture(t)
	documents := maps.Clone(helper.documents)
	for _, c := range []struct {
		name   string
		change func(*fakeHelper)
		code   int
		reason string
	}{
		{"no such name", func(h *fakeHelper) { h.statuses[testDiscovery] = provider.NoName }, 422, "no-name"},
		{"a private address", func(h *fakeHelper) { h.statuses[testDiscovery] = provider.NotPublic }, 422, "not-public"},
		{"a certificate for another name", func(h *fakeHelper) { h.statuses[testDiscovery] = provider.Untrusted }, 422, "untrusted"},
		{"no answer", func(h *fakeHelper) { h.statuses[testDiscovery] = provider.Unreachable }, 422, "unreachable"},
		{"a redirect", func(h *fakeHelper) { h.statuses[testDiscovery] = provider.Refused }, 422, "refused"},
		{"too large", func(h *fakeHelper) { h.statuses[testDiscovery] = provider.TooLarge }, 422, "too-large"},
		{"busy", func(h *fakeHelper) { h.statuses[testDiscovery] = provider.Busy }, 422, "busy"},
		{"the keys busy", func(h *fakeHelper) { h.statuses[testKeysAt] = provider.Busy }, 422, "busy"},
		{"another issuer", func(h *fakeHelper) {
			h.documents[testDiscovery] = testDocument(func(d map[string]any) { d["issuer"] = testIssuer + "/" })
		}, 422, "other-issuer"},
		{"a token endpoint over HTTP", func(h *fakeHelper) {
			h.documents[testDiscovery] = testDocument(func(d map[string]any) { d["token_endpoint"] = "http://login.example.com/token" })
		}, 422, "endpoint"},
		{"HMAC alone", func(h *fakeHelper) {
			h.documents[testDiscovery] = testDocument(func(d map[string]any) { d["id_token_signing_alg_values_supported"] = []string{"HS256"} })
		}, 422, "no-algorithm"},
		{"a key alone", func(h *fakeHelper) {
			h.documents[testDiscovery] = testDocument(func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = []string{"private_key_jwt"} })
		}, 422, "no-secret-way"},
		{"no proof Keybash has", func(h *fakeHelper) {
			h.documents[testDiscovery] = testDocument(func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = []string{"tls_client_auth"} })
		}, 422, "no-client-proof"},
		{"keys at an address", func(h *fakeHelper) {
			h.documents[testDiscovery] = testDocument(func(d map[string]any) { d["jwks_uri"] = "https://192.0.2.7/keys" })
		}, 422, "endpoint"},
		{"a document that does not read", func(h *fakeHelper) { h.documents[testDiscovery] = []byte(`{"issuer":`) }, 422, "unreadable"},
		{"encryption keys alone", func(h *fakeHelper) { h.documents[testKeysAt] = testKeySet(t, "enc") }, 422, "no-key"},
		{"keys that do not read", func(h *fakeHelper) { h.documents[testKeysAt] = []byte(`{"keys":7}`) }, 422, "unreadable"},
		{"the helper gone", func(h *fakeHelper) { h.err = provider.ErrUnavailable }, 503, ""},
		{"a request the helper refuses", func(h *fakeHelper) { h.err = provider.ErrInvalid }, 422, "invalid"},
		{"the helper's own word for one", func(h *fakeHelper) { h.statuses[testDiscovery] = provider.Invalid }, 422, "invalid"},
		{"an answer no fetch gives", func(h *fakeHelper) { h.statuses[testKeysAt] = provider.ClientRefused }, 422, "refused"},
	} {
		helper.set(func(h *fakeHelper) {
			h.documents, h.statuses, h.err = maps.Clone(documents), map[string]provider.Status{}, nil
			c.change(h)
		})
		f.l.mu.Lock()
		f.l.provider.started = nil // the budget is tested on its own
		f.l.mu.Unlock()
		f.advance(5 * time.Second) // within the administrator's twenty changes a minute
		w := f.alice.call("POST", "/api/provider", providerBody(nil))
		var answer map[string]string
		if w.Code != c.code || c.reason != "" && (json.Unmarshal(w.Body.Bytes(), &answer) != nil || !maps.Equal(answer, map[string]string{"reason": c.reason})) {
			t.Errorf("%s: %d %s", c.name, w.Code, w.Body.String())
		}
	}
	if providerConfigOf(t, f.store).settings != nil || len(providerEntries(t, f.store)) != 0 {
		t.Fatal("a provider that failed its check was saved or recorded")
	}
	// Without a helper nothing is asked or saved.
	f.l.mu.Lock()
	f.l.provider.ask = nil
	f.l.mu.Unlock()
	f.alice.expect("POST", "/api/provider", providerBody(nil), 503)
	if v := providerOf(t, f.alice); v.Available {
		t.Fatal("a copy without the helper says it has one")
	}
}

// The helper is asked at most twice at once and ten times a minute, for
// everyone together; past that the page is told to wait a minute.
func TestTheHelperIsAskedWithinTheBudget(t *testing.T) {
	f, helper := providerFixture(t)
	helper.set(func(h *fakeHelper) { h.release = make(chan struct{}) })
	results := make(chan error, 3)
	for range 2 {
		go func() {
			_, e := f.l.askProvider(context.Background(), provider.Request{Op: provider.Fetch, URL: testDiscovery})
			results <- e
		}()
	}
	for len(helper.urls()) < 2 {
		time.Sleep(time.Millisecond)
	}
	if _, e := f.l.askProvider(context.Background(), provider.Request{Op: provider.Fetch, URL: testDiscovery}); !errors.Is(e, errProviderBusy) {
		t.Fatalf("a third at once: %v", e)
	}
	close(helper.release)
	for range 2 {
		if e := <-results; e != nil {
			t.Fatal(e)
		}
	}
	helper.set(func(h *fakeHelper) { h.release = nil })
	for i := 2; i < providerAsksAMinute; i++ {
		if _, e := f.l.askProvider(context.Background(), provider.Request{Op: provider.Fetch, URL: testDiscovery}); e != nil {
			t.Fatalf("ask %d: %v", i+1, e)
		}
	}
	if _, e := f.l.askProvider(context.Background(), provider.Request{Op: provider.Fetch, URL: testDiscovery}); !errors.Is(e, errProviderBusy) {
		t.Fatalf("an eleventh in the minute: %v", e)
	}
	w := f.alice.expect("POST", "/api/provider", providerBody(nil), 429)
	if w.Header().Get("Retry-After") != "60" || len(helper.urls()) != providerAsksAMinute {
		t.Fatal("a spent budget asked the helper, or did not say when to try again")
	}
	f.advance(time.Minute)
	f.reprove()
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
}

// An empty secret keeps the one saved, for the same issuer and client ID
// only; saving the same again writes nothing.
func TestAnEmptySecretKeepsTheSavedOneForTheSameClient(t *testing.T) {
	f, helper := providerFixture(t)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	f.advance(time.Second)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204) // the same, checked later: nothing written
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": "", "name": "Example"}), 204)
	if c := providerConfigOf(t, f.store); c.secret != testClientSecret || c.settings.Name != "Example" {
		t.Fatalf("kept %+v", c.settings)
	}
	asked := len(helper.urls())
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": "", "client_id": "another-client"}), 400)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": "", "issuer": "https://login.example.com/other/v2.0"}), 400)
	if len(helper.urls()) != asked {
		t.Fatal("a secret that cannot be kept was checked at the provider first")
	}
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"client_id": "another-client", "secret": "another secret"}), 204)
	if c := providerConfigOf(t, f.store); c.secret != "another secret" || c.settings.ClientID != "another-client" {
		t.Fatalf("changed %+v", c.settings)
	}
	// The same settings with a new secret are a change.
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"client_id": "another-client", "secret": "a third secret"}), 204)
	if c := providerConfigOf(t, f.store); c.secret != "a third secret" {
		t.Fatal("a new secret alone was not saved")
	}
	found := providerEntries(t, f.store)
	if len(found) != 4 || found[0].Detail["secret"] != "new" || found[1].Detail["secret"] != "new" || found[1].Detail["client"] != "another-client" ||
		found[2].Detail["secret"] != "kept" || found[3].Detail["secret"] != "new" {
		t.Fatalf("recorded %+v", found)
	}
	for _, entry := range found {
		for _, value := range entry.Detail {
			if strings.Contains(value, "secret with") || strings.Contains(value, "another secret") || strings.Contains(value, "third") {
				t.Fatal("Activity holds a secret")
			}
		}
	}
}

// Turning the provider off keeps its settings, off, forgets the secret and
// its end date, and is recorded; off again writes nothing, and turning it
// on needs the secret again.
func TestTurningTheProviderOffForgetsTheSecret(t *testing.T) {
	f, helper := providerFixture(t)
	f.alice.expect("POST", "/api/provider/off", "{}", 204) // nothing to turn off
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret_ends": f.now.AddDate(0, 6, 0).UTC().Format(time.DateOnly)}), 204)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	c := providerConfigOf(t, f.store)
	if c.settings == nil || c.settings.On || c.secret != "" || c.settings.SecretEnds != "" || c.settings.Issuer != testIssuer {
		t.Fatalf("off: %+v", c.settings)
	}
	if f.store.view(func(tx *bolt.Tx) error {
		if tx.Bucket(installationBucket).Get(providerSecretKey) != nil {
			return errRefused
		}
		return nil
	}) != nil {
		t.Fatal("the secret's record stayed")
	}
	if v := providerOf(t, f.alice); v.Provider == nil || v.Provider.On || v.Provider.Name != "Example & Co." {
		t.Fatalf("the card when off: %+v", v.Provider)
	}
	found := providerEntries(t, f.store)
	if len(found) != 2 || found[0].Kind != "provider-off" || found[1].Kind != "provider-set" {
		t.Fatalf("recorded %+v", found)
	}
	asked := len(helper.urls())
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": ""}), 400)
	if len(helper.urls()) != asked {
		t.Fatal("a forgotten secret was checked at the provider first")
	}
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
}

// A provider is for a team reached by a DNS name: in Just me, or under an
// address, it is not set up, and nothing is asked. Turning it off is always
// possible.
func TestAProviderNeedsATeamAndAName(t *testing.T) {
	f, helper := providerFixture(t)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	for _, mode := range []string{modeAsk, modePersonal} {
		setMode(t, f.store, mode)
		f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"name": "Other"}), 409)
	}
	if v := providerOf(t, f.alice); v.Team {
		t.Fatal("Just me shows as a team")
	}
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	// The store refuses it too, whatever the page checked.
	for _, mode := range []string{modeAsk, modePersonal} {
		setMode(t, f.store, mode)
		if _, e := f.store.setProvider(mustLookup(t, f.store, "alice").ID, activityEntry{Time: f.now.Unix(), Kind: "provider-off"}, func(c *providerConfig) error {
			c.settings.On, c.secret = true, testClientSecret
			return nil
		}); !errors.Is(e, errNotTeam) {
			t.Fatalf("the store in mode %s: %v", mode, e)
		}
	}
	if len(helper.urls()) != 2 {
		t.Fatalf("asked %v", helper.urls())
	}
	unnamed := adminFixture(t)
	setMode(t, unnamed.store, modeTeam)
	unnamed.l.mu.Lock()
	unnamed.l.provider.ask = helper.ask
	unnamed.l.mu.Unlock()
	unnamed.alice.expect("POST", "/api/provider", providerBody(nil), 409)
	if v := providerOf(t, unnamed.alice); v.Named || v.Back != "" || len(helper.urls()) != 2 {
		t.Fatalf("under an address: %+v", v)
	}
}

// The store writes only settings this version writes, for an active
// administrator, and reads only records that agree.
func TestTheProviderRecordsAreCheckedBothWays(t *testing.T) {
	f, _ := providerFixture(t)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	good := providerConfigOf(t, f.store)
	carol := func() string { _, a := f.person("carol", roleApprover); return a.ID }()
	note := activityEntry{Time: f.now.Unix(), Kind: "provider-off"}
	if _, e := f.store.setProvider(carol, note, func(c *providerConfig) error { c.settings.On, c.secret = false, ""; return nil }); !errors.Is(e, errNotAdmin) {
		t.Fatalf("an approver: %v", e)
	}
	alice := mustLookup(t, f.store, "alice").ID
	for name, change := range map[string]func(*providerConfig){
		"on without a secret":   func(c *providerConfig) { c.secret = "" },
		"off with a secret":     func(c *providerConfig) { c.settings.On = false },
		"a secret alone":        func(c *providerConfig) { c.settings = nil },
		"a bad name":            func(c *providerConfig) { c.settings.Name = "<b>" },
		"a space before a name": func(c *providerConfig) { c.settings.Name = " Example" },
		"a space after a name":  func(c *providerConfig) { c.settings.Name = "Example " },
		"no algorithms":         func(c *providerConfig) { c.settings.Found.Algorithms = nil },
		"keys over HTTP":        func(c *providerConfig) { c.settings.Found.Keys = "http://login.example.com/keys" },
		"a sign-in over HTTP":   func(c *providerConfig) { c.settings.Found.Authorization = "http://login.example.com/authorize" },
		"a way back over HTTP":  func(c *providerConfig) { c.settings.Back = "http://keybash.example.lan:8443" + providerBackPath },
		"an end date while off": func(c *providerConfig) { c.settings.On, c.secret, c.settings.SecretEnds = false, "", "2030-01-01" },
		"an issuer over HTTP":   func(c *providerConfig) { c.settings.Issuer = "http://login.example.com" },
		"a bad client ID":       func(c *providerConfig) { c.settings.ClientID = "" },
		"a key way":             func(c *providerConfig) { c.settings.Way = "key" },
		"a token over HTTP":     func(c *providerConfig) { c.settings.Found.Token = "http://login.example.com/token" },
		"HMAC kept":             func(c *providerConfig) { c.settings.Found.Algorithms = []string{"HS256"} },
		"algorithms reordered":  func(c *providerConfig) { c.settings.Found.Algorithms = []string{"EdDSA", "RS256"} },
		"no secret way":         func(c *providerConfig) { c.settings.Found.AuthMethods = []string{"private_key_jwt"} },
		"never checked":         func(c *providerConfig) { c.settings.Checked = 0 },
		"another address back":  func(c *providerConfig) { c.settings.Back = testOrigin + "/elsewhere" },
		"a bad end date":        func(c *providerConfig) { c.settings.SecretEnds = "2030-13-01" },
		"warned of another day": func(c *providerConfig) { c.settings.Warned = "2030-01-01" },
		"a secret with a line":  func(c *providerConfig) { c.secret = "a\nb" },
	} {
		if _, e := f.store.setProvider(alice, note, func(c *providerConfig) error { change(c); return nil }); !errors.Is(e, errProviderInvalid) {
			t.Errorf("%s: %v", name, e)
		}
	}
	if !providerConfigOf(t, f.store).settings.sameAs(good.settings) {
		t.Fatal("a refused write changed the settings")
	}
	// Records that do not agree, or are sealed under another name, are refused.
	var settings, secret []byte
	if f.store.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(installationBucket)
		settings, secret = slices.Clone(b.Get(providerKey)), slices.Clone(b.Get(providerSecretKey))
		return nil
	}) != nil {
		t.Fatal("fixture read failed")
	}
	put := func(key, value []byte) {
		if f.store.update(func(tx *bolt.Tx) error {
			if value == nil {
				return tx.Bucket(installationBucket).Delete(key)
			}
			return tx.Bucket(installationBucket).Put(key, value)
		}) != nil {
			t.Fatal("fixture write failed")
		}
	}
	refused := func(name string) {
		t.Helper()
		if e := f.store.view(func(tx *bolt.Tx) error { _, _, e := f.store.providerConfig(tx); return e }); e == nil {
			t.Errorf("%s read", name)
		}
	}
	put(providerSecretKey, nil)
	refused("on without its secret")
	put(providerSecretKey, settings)
	refused("settings in the secret's place")
	put(providerSecretKey, secret)
	put(providerKey, secret)
	refused("the secret in the settings' place")
	put(providerKey, nil)
	refused("a secret alone")
	put(providerKey, settings)
	if e := f.store.view(func(tx *bolt.Tx) error { _, _, e := f.store.providerConfig(tx); return e }); e != nil {
		t.Fatal("the records put back do not read")
	}
	// Off, a secret's record holding nothing is refused too: it is written
	// only while it holds a secret.
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if f.store.update(func(tx *bolt.Tx) error {
		sealed, e := f.store.seal(tx, providerSecretSeal, f.store.instance, f.store.instance, 9, []byte(`{"secret":""}`))
		if e != nil {
			return e
		}
		return tx.Bucket(installationBucket).Put(providerSecretKey, sealed)
	}) != nil {
		t.Fatal("fixture write failed")
	}
	refused("an empty secret")
}

// A secret goes in the header when the provider takes that, in the body
// when it takes only that, and not at all otherwise.
func TestASecretGoesTheWayTheProviderTakes(t *testing.T) {
	for _, c := range []struct {
		methods []string
		want    provider.Auth
	}{
		{[]string{"client_secret_post", "client_secret_basic"}, provider.Basic},
		{[]string{"private_key_jwt", "client_secret_basic"}, provider.Basic},
		{[]string{"private_key_jwt", "client_secret_post"}, provider.Post},
		{[]string{"private_key_jwt"}, 0},
		{nil, 0},
	} {
		if got := secretWay(c.methods); got != c.want {
			t.Errorf("%v: %v", c.methods, got)
		}
	}
}

// The card marks the secret thirty days before its end date, and as ended
// from that day, to the second.
func TestTheSecretsEndIsMarkedToTheSecond(t *testing.T) {
	p := &providerSettings{On: true, SecretEnds: "2030-01-31"}
	for _, c := range []struct {
		at            string
		ending, ended bool
	}{
		{"2029-12-31T23:59:59Z", false, false},
		{"2030-01-01T00:00:00Z", true, false},
		{"2030-01-30T23:59:59Z", true, false},
		{"2030-01-31T00:00:00Z", true, true},
	} {
		at, _ := time.Parse(time.RFC3339, c.at)
		if ending, ended := providerEnding(p, at); ending != c.ending || ended != c.ended {
			t.Errorf("%s: %v %v", c.at, ending, ended)
		}
	}
	if ending, ended := providerEnding(&providerSettings{}, time.Now()); ending || ended {
		t.Fatal("no end date is marked")
	}
}

// The option takes one socket, once; a gateway that is stopping asks
// nothing.
func TestTheHelperIsAskedOnlyWhileRunning(t *testing.T) {
	if _, e := NewLab("https://127.0.0.1:8443", accounts(t), AskProvider("")); e == nil {
		t.Fatal("an empty socket was taken")
	}
	if _, e := NewLab("https://127.0.0.1:8443", accounts(t), AskProvider(provider.Socket), AskProvider(provider.Socket)); e == nil {
		t.Fatal("a second socket was taken")
	}
	l, e := NewLab("https://127.0.0.1:8443", accounts(t), AskProvider(provider.Socket))
	if e != nil || l.provider.ask == nil {
		t.Fatal("the socket was not taken")
	}
	_ = l.Close()
	if _, e := l.askProvider(context.Background(), provider.Request{Op: provider.Fetch, URL: testDiscovery}); !errors.Is(e, errNoHelper) {
		t.Fatalf("a stopped gateway: %v", e)
	}
}

// What changes while the helper is asked is checked again when the
// provider is saved: nothing is saved for someone no longer an
// administrator, a secret gone, a mode changed or records that do not read.
func TestAChangeWhileTheHelperIsAskedIsCheckedAgain(t *testing.T) {
	for _, c := range []struct {
		name   string
		body   map[string]string
		during func(*adminLab)
		code   int
	}{
		{"no longer an administrator", nil, func(f *adminLab) { setRole(f.t, f.store, "alice", roleApprover) }, 403},
		{"another client saved", map[string]string{"secret": "", "name": "Other"}, func(f *adminLab) {
			if _, e := f.store.setProvider(mustLookup(f.t, f.store, "alice").ID, activityEntry{Time: f.now.Unix(), Kind: "provider-off"}, func(c *providerConfig) error {
				c.settings.ClientID, c.secret = "another-client", "another secret"
				return nil
			}); e != nil {
				f.t.Fatal(e)
			}
		}, 400},
		{"another issuer saved", map[string]string{"secret": "", "name": "Other"}, func(f *adminLab) {
			if _, e := f.store.setProvider(mustLookup(f.t, f.store, "alice").ID, activityEntry{Time: f.now.Unix(), Kind: "provider-off"}, func(c *providerConfig) error {
				c.settings.Issuer, c.secret = "https://login.example.com/other/v2.0", "another secret"
				return nil
			}); e != nil {
				f.t.Fatal(e)
			}
		}, 400},
		{"the secret forgotten", map[string]string{"secret": "", "name": "Other"}, func(f *adminLab) {
			if _, e := f.store.setProvider(mustLookup(f.t, f.store, "alice").ID, activityEntry{Time: f.now.Unix(), Kind: "provider-off"}, func(c *providerConfig) error {
				c.settings.On, c.secret = false, ""
				return nil
			}); e != nil {
				f.t.Fatal(e)
			}
		}, 400},
		{"Just me chosen", map[string]string{"name": "Other"}, func(f *adminLab) { setMode(f.t, f.store, modePersonal) }, 409},
		{"records that do not read", nil, func(f *adminLab) {
			if f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Delete(providerSecretKey) }) != nil {
				f.t.Fatal("fixture write failed")
			}
		}, 503},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, helper := providerFixture(t)
			f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
			before := providerConfigOf(t, f.store)
			helper.set(func(h *fakeHelper) { h.release, h.asked = make(chan struct{}), nil })
			done := make(chan int)
			go func() { done <- f.alice.call("POST", "/api/provider", providerBody(c.body)).Code }()
			for len(helper.urls()) == 0 {
				time.Sleep(time.Millisecond)
			}
			c.during(f)
			close(helper.release)
			// A role changed in the store ends the session's fresh proof as
			// soon as the gateway reads it, which may come first.
			if code := <-done; code != c.code && !(c.code == 403 && code == 428) {
				t.Fatalf("got %d", code)
			}
			if c.code != 503 && providerConfigOf(t, f.store).settings.Name != before.settings.Name || len(providerEntries(t, f.store)) > 2 {
				t.Fatal("a change was saved")
			}
		})
	}
}

// Thirty days before the secret's end date, the card says so and Activity
// records it once, for a Health alert; a new end date is warned of again.
func TestTheSecretsEndIsWarnedOfOnce(t *testing.T) {
	f, _ := providerFixture(t)
	ends := f.now.AddDate(0, 0, 40).UTC().Format(time.DateOnly)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret_ends": ends}), 204)
	due := func() {
		f.l.mu.Lock()
		f.l.providerDueLocked()
		f.l.mu.Unlock()
	}
	// Days pass beyond a session's life: the card is read as a page would.
	card := func() *providerShown {
		f.l.mu.Lock()
		defer f.l.mu.Unlock()
		return f.l.providerViewLocked().Provider
	}
	due()
	if p := card(); p.Ending || len(providerEntries(t, f.store)) != 1 {
		t.Fatal("warned forty days ahead")
	}
	f.advance(11 * 24 * time.Hour)
	due()
	// Warned, the gateway does not even ask the store again.
	var before, after uint64
	_ = f.store.view(func(tx *bolt.Tx) error { before = uint64(tx.ID()); return nil })
	due()
	_ = f.store.view(func(tx *bolt.Tx) error { after = uint64(tx.ID()); return nil })
	if before != after {
		t.Fatalf("transactions %d→%d", before, after)
	}
	found := providerEntries(t, f.store)
	if len(found) != 2 || found[0].Kind != "provider-secret-ending" || found[0].Detail["ends"] != ends || found[0].Actor != "" {
		t.Fatalf("recorded %+v", found)
	}
	f.l.mu.Lock()
	warned := f.l.provider.settings.Warned
	f.l.mu.Unlock()
	if warned != ends {
		t.Fatalf("the gateway holds the warning of %q", warned)
	}
	if word, _ := alertOf(found[0]); word != "provider-ending" {
		t.Fatalf("alerts %q", word)
	}
	if p := card(); !p.Ending || p.Ended {
		t.Fatalf("the card: %+v", p)
	}
	f.advance(30 * 24 * time.Hour)
	due()
	if p := card(); !p.Ended || len(providerEntries(t, f.store)) != 2 {
		t.Fatal("the end came and went unmarked, or was warned of again")
	}
	// A new secret with a new end date is warned of in its turn.
	f.alice = &custodyClient{t: t, l: f.l}
	f.alice.login()
	f.alice.session("challenge")
	f.alice.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.session("ready")
	f.codes = f.codes[1:]
	f.reprove()
	later := f.now.AddDate(0, 0, 20).UTC().Format(time.DateOnly)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": "a new secret", "secret_ends": later}), 204)
	due()
	if found := providerEntries(t, f.store); len(found) != 4 || found[0].Kind != "provider-secret-ending" || found[0].Detail["ends"] != later {
		t.Fatalf("the new end date: %+v", found)
	}
	// Changed with the same end date, it is not warned of again, and the
	// same settings once more are no change at all.
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": "", "name": "Example", "secret_ends": later}), 204)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": "", "name": "Example", "secret_ends": later}), 204)
	due()
	if found := providerEntries(t, f.store); len(found) != 5 || found[0].Kind != "provider-set" {
		t.Fatalf("after the same end date: %+v", found)
	}
	// A warning that cannot be written is tried again a minute later.
	next := f.now.AddDate(0, 0, 25).UTC().Format(time.DateOnly)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret_ends": next}), 204)
	var secret []byte
	if f.store.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(installationBucket)
		secret = slices.Clone(b.Get(providerSecretKey))
		return b.Delete(providerSecretKey)
	}) != nil {
		t.Fatal("fixture write failed")
	}
	due()
	f.l.mu.Lock()
	retry := f.l.provider.warnAfter
	f.l.mu.Unlock()
	if !retry.Equal(f.now.Add(providerWarnRetry)) {
		t.Fatalf("tried again at %v", retry)
	}
	if f.store.update(func(tx *bolt.Tx) error { return tx.Bucket(installationBucket).Put(providerSecretKey, secret) }) != nil {
		t.Fatal("fixture write failed")
	}
	f.advance(59 * time.Second)
	due()
	if len(providerEntries(t, f.store)) != 6 {
		t.Fatal("tried again within the minute")
	}
	f.advance(time.Second)
	due()
	if found := providerEntries(t, f.store); len(found) != 7 || found[0].Kind != "provider-secret-ending" || found[0].Detail["ends"] != next {
		t.Fatalf("after the minute: %+v", found)
	}
	// Turned off, nothing is warned of.
	f.reprove()
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret_ends": f.now.AddDate(0, 0, 5).UTC().Format(time.DateOnly)}), 204)
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	due()
	if found := providerEntries(t, f.store); len(found) != 9 || found[0].Kind != "provider-off" {
		t.Fatalf("warned while off: %+v", found)
	}
}

// The store records the warning for the end date it was asked about, once,
// and not for another end date or a provider turned off.
func TestTheStoreWarnsOfTheEndDateItHolds(t *testing.T) {
	f, _ := providerFixture(t)
	ends := f.now.AddDate(0, 0, 10).UTC().Format(time.DateOnly)
	other := f.now.AddDate(0, 0, 11).UTC().Format(time.DateOnly)
	note := func(day string) activityEntry {
		return activityEntry{Time: f.now.Unix(), Kind: "provider-secret-ending", Detail: map[string]string{"ends": day}}
	}
	if _, e := f.store.warnProvider(ends, note(ends)); !errors.Is(e, errUnchanged) {
		t.Fatalf("no provider: %v", e)
	}
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret_ends": ends}), 204)
	if _, e := f.store.warnProvider(other, note(other)); !errors.Is(e, errUnchanged) {
		t.Fatalf("another end date: %v", e)
	}
	if saved, e := f.store.warnProvider(ends, note(ends)); e != nil || saved.Warned != ends {
		t.Fatalf("the end date: %v", e)
	}
	if _, e := f.store.warnProvider(ends, note(ends)); !errors.Is(e, errUnchanged) {
		t.Fatalf("again: %v", e)
	}
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if _, e := f.store.warnProvider(ends, note(ends)); !errors.Is(e, errUnchanged) {
		t.Fatalf("off: %v", e)
	}
	if found := providerEntries(t, f.store); len(found) != 3 || found[1].Kind != "provider-secret-ending" {
		t.Fatalf("recorded %+v", found)
	}
}
