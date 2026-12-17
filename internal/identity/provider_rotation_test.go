package identity

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/provider"
	bolt "go.etcd.io/bbolt"
)

// A new key beside the key in use, the warning before a certificate ends,
// and a refused client (ADR 0025, part 2d-2).

// kidIn is the key an assertion names, or "" when it does not read.
func kidIn(assertion string) string {
	header, _, _ := strings.Cut(assertion, ".")
	raw, e := base64.RawURLEncoding.DecodeString(header)
	var h struct{ Kid string }
	if e != nil || json.Unmarshal(raw, &h) != nil {
		return ""
	}
	return h.Kid
}

// takes makes the provider take only the keys whose IDs are named, and
// refuse the client otherwise.
func takes(helper *fakeHelper, ids ...string) {
	helper.set(func(h *fakeHelper) {
		h.refuses = func(r provider.Request) bool { return !slices.Contains(ids, kidIn(r.Secret)) }
	})
}

// kidsAsked are the keys each exchange named, in order.
func kidsAsked(helper *fakeHelper) []string {
	var kids []string
	for _, r := range exchanges(helper) {
		kids = append(kids, kidIn(r.Secret))
	}
	return kids
}

// sealedAs seals r under seal, as the provider's records are sealed.
func sealedAs(t *testing.T, s *Store, seal string, r any) []byte {
	t.Helper()
	plain, _ := json.Marshal(r)
	var sealed []byte
	if s.update(func(tx *bolt.Tx) error {
		var e error
		sealed, e = s.seal(tx, seal, s.instance, s.instance, 9, plain)
		return e
	}) != nil {
		t.Fatal("fixture seal failed")
	}
	return sealed
}

// cardNow is the card as a page would read it, whatever the session.
func cardNow(f *adminLab) *providerShown {
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	return f.l.providerViewLocked().Provider
}

// signsInAgain signs bob in through the provider from a new address, and
// returns the word the sign-in page is sent with.
func signsInAgain(f *adminLab, helper *fakeHelper, signer *idSigner, from string) string {
	f.t.Helper()
	f.advance(7 * time.Second)
	return f.throughProvider(newBrowser(f.t, f.l, from), helper, signer, "sub-bob")
}

// While the provider signs people in with the key, a new key waits beside
// it: the card shows both, saving still names the key in use, and Activity
// records the key it waits beside. Another new key replaces the one
// waiting; turning off, or changing to a secret, forgets it.
func TestANewKeyWaitsBesideTheKeyInUse(t *testing.T) {
	f, _ := providerFixture(t)
	k1 := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	k2 := keyMade(t, f)
	c := providerConfigOf(t, f.store)
	if c.key.id() != k1.ID || c.next == nil || c.next.id() != k2.ID || c.settings.Key != k1.ID || c.settings.KeyEnds != k1.Ends {
		t.Fatal("the new key does not wait beside the key in use")
	}
	if v := providerOf(t, f.alice); v.Key == nil || v.Key.ID != k1.ID || v.Next == nil || !reflect.DeepEqual(*v.Next, k2) ||
		v.Provider.Key != k1.ID || v.Provider.KeyEnds != k1.Ends || v.Provider.Ending || v.Provider.Refused != "" {
		t.Fatalf("the card: %+v", v)
	}
	made := lastOf(t, f.store, "provider-key-made")
	if !maps.Equal(made.Detail, map[string]string{"key": k2.ID, "ends": k2.Ends, "beside": k1.ID}) {
		t.Fatalf("recorded %+v", made.Detail)
	}
	if word, _ := alertOf(made); word != "provider" {
		t.Fatalf("a key made beside alerts %q", word)
	}
	if installed(t, f.store, providerClientKeyNext, nil, false) == nil || installed(t, f.store, providerSecretKey, nil, false) != nil {
		t.Fatal("the new key is not sealed in a record of its own")
	}
	// Saving names the key in use, never the one waiting; the same again
	// keeps it waiting.
	if w := f.alice.expect("POST", "/api/provider", keyBody(k2.ID, nil), 409); reasonOf(t, w.Body.Bytes()) != "other-key" {
		t.Fatal("the waiting key's ID was taken")
	}
	entries := len(providerEntries(t, f.store))
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	if c := providerConfigOf(t, f.store); c.next == nil || c.next.id() != k2.ID || len(providerEntries(t, f.store)) != entries {
		t.Fatal("the key in use saved again changed something")
	}
	// Another new key replaces the one waiting.
	f.advance(time.Minute) // under the helper's ten asks a minute
	k3 := keyMade(t, f)
	if c := providerConfigOf(t, f.store); c.key.id() != k1.ID || c.next.id() != k3.ID || lastOf(t, f.store, "provider-key-made").Detail["beside"] != k1.ID {
		t.Fatal("another new key did not replace the one waiting")
	}
	// Off, the key in use stays and the one waiting goes.
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if c := providerConfigOf(t, f.store); c.key.id() != k1.ID || c.next != nil || installed(t, f.store, providerClientKeyNext, nil, false) != nil ||
		providerOf(t, f.alice).Next != nil {
		t.Fatal("a key waiting outlived turning off")
	}
	// Off, a key made replaces the key, and waits beside nothing.
	k4 := keyMade(t, f)
	if c := providerConfigOf(t, f.store); c.key.id() != k4.ID || c.next != nil || lastOf(t, f.store, "provider-key-made").Detail["beside"] != "" {
		t.Fatal("off, a key made waits")
	}
	// Changing to a secret forgets a key waiting too.
	f.alice.expect("POST", "/api/provider", keyBody(k4.ID, nil), 204)
	keyMade(t, f)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	if c := providerConfigOf(t, f.store); c.next != nil || c.key.id() != k4.ID || installed(t, f.store, providerClientKeyNext, nil, false) != nil {
		t.Fatal("a key waiting outlived changing to a secret")
	}
}

// Each exchange tries the new key first. Refused, the key in use is tried
// at once, and nobody notices; the new key is not tried first again for
// ten minutes. The first exchange it passes makes it the key in use: the
// key before goes, and Activity records it, with no alert.
func TestTheNewKeyIsTakenWhenItFirstPasses(t *testing.T) {
	f, helper := providerFixture(t)
	k1 := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	signer := newIDSigner(t, helper, "pk")
	signsInThroughProvider(t, f, "bob", "sub-bob")
	k2 := keyMade(t, f)
	takes(helper, k1.ID)
	if word := signsInAgain(f, helper, signer, "127.0.0.5"); word != backContinue || !slices.Equal(kidsAsked(helper), []string{k2.ID, k1.ID}) {
		t.Fatalf("came back to %q, asked with %v", word, kidsAsked(helper))
	}
	if c := providerConfigOf(t, f.store); c.key.id() != k1.ID || c.next.id() != k2.ID || c.settings.Refused != 0 || len(kindOf(t, f.store, "provider-client-refused")) != 0 {
		t.Fatal("a new key refused changed something")
	}
	if word := signsInAgain(f, helper, signer, "127.0.0.6"); word != backContinue || !slices.Equal(kidsAsked(helper)[2:], []string{k1.ID}) {
		t.Fatalf("within ten minutes: %q, %v", word, kidsAsked(helper))
	}
	// Ten minutes on, the provider has the new certificate as well.
	f.advance(providerNextHold - 14*time.Second)
	takes(helper, k1.ID, k2.ID)
	if word := signsInAgain(f, helper, signer, "127.0.0.7"); word != backContinue || !slices.Equal(kidsAsked(helper)[3:], []string{k2.ID}) {
		t.Fatalf("ten minutes on: %q, %v", word, kidsAsked(helper))
	}
	c := providerConfigOf(t, f.store)
	if c.key.id() != k2.ID || c.next != nil || c.settings.Key != k2.ID || c.settings.KeyEnds != k2.Ends || installed(t, f.store, providerClientKeyNext, nil, false) != nil {
		t.Fatal("the new key was not taken")
	}
	used := lastOf(t, f.store, "provider-key-used")
	if used.Actor != "" || !maps.Equal(used.Detail, map[string]string{"key": k2.ID, "ends": k2.Ends, "before": k1.ID}) {
		t.Fatalf("recorded %+v", used)
	}
	if word, _ := alertOf(used); word != "" {
		t.Fatalf("taking the new key alerts %q", word)
	}
	if p := cardNow(f); p.Key != k2.ID || p.KeyEnds != k2.Ends {
		t.Fatalf("the gateway holds %+v", p)
	}
	// The key before is never used again.
	if word := signsInAgain(f, helper, signer, "127.0.0.8"); word != backContinue || !slices.Equal(kidsAsked(helper)[4:], []string{k2.ID}) {
		t.Fatalf("after: %q, %v", word, kidsAsked(helper))
	}
}

// A provider that takes only the new key, as Keycloak does once its one
// certificate is replaced, refuses the key in use: the new key is tried at
// once, even within its ten minutes, and taken. Another new key made is
// not held for the one before.
func TestAProviderGivenOnlyTheNewKeyStillSignsPeopleIn(t *testing.T) {
	f, helper := providerFixture(t)
	k1 := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	signer := newIDSigner(t, helper, "pk")
	signsInThroughProvider(t, f, "bob", "sub-bob")
	k2 := keyMade(t, f)
	takes(helper, k1.ID)
	signsInAgain(f, helper, signer, "127.0.0.5")
	k3 := keyMade(t, f)
	if word := signsInAgain(f, helper, signer, "127.0.0.6"); word != backContinue || !slices.Equal(kidsAsked(helper)[2:], []string{k3.ID, k1.ID}) {
		t.Fatalf("another new key: %q, asked with %v (%s before)", word, kidsAsked(helper), k2.ID)
	}
	takes(helper, k3.ID)
	if word := signsInAgain(f, helper, signer, "127.0.0.7"); word != backContinue || !slices.Equal(kidsAsked(helper)[4:], []string{k1.ID, k3.ID}) {
		t.Fatalf("came back to %q, asked with %v", word, kidsAsked(helper))
	}
	if c := providerConfigOf(t, f.store); c.key.id() != k3.ID || c.next != nil || len(kindOf(t, f.store, "provider-client-refused")) != 0 {
		t.Fatal("the new key was not taken")
	}
}

// The provider refusing Keybash's own client, the way it is saved with, is
// recorded once, for a Health alert, and marks the card until an exchange
// passes, or the provider is saved or turned off. A refusal for settings
// changed since says nothing of them.
func TestARefusedClientIsRecordedOnce(t *testing.T) {
	f, helper := providerFixture(t)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	signer := newIDSigner(t, helper, "pk")
	signsInThroughProvider(t, f, "bob", "sub-bob")
	refusing := func() { helper.set(func(h *fakeHelper) { h.refuses = func(provider.Request) bool { return true } }) }
	refusing()
	if word := signsInAgain(f, helper, signer, "127.0.0.5"); word != backProviderNo {
		t.Fatalf("came back to %q", word)
	}
	at := f.now
	refused := lastOf(t, f.store, "provider-client-refused")
	if refused.Actor != "" || !maps.Equal(refused.Detail, map[string]string{"way": "secret"}) {
		t.Fatalf("recorded %+v", refused)
	}
	if word, _ := alertOf(refused); word != "provider-refused" {
		t.Fatalf("alerts %q", word)
	}
	if p := providerOf(t, f.alice).Provider; p.Refused != at.UTC().Format(time.RFC3339) || providerConfigOf(t, f.store).settings.Refused != at.Unix() {
		t.Fatalf("the card: %+v", p)
	}
	if lastOf(t, f.store, "sign-in-refused").Detail["step"] != "provider-no" {
		t.Fatal("the sign-in was not refused as the provider's no")
	}
	signsInAgain(f, helper, signer, "127.0.0.6")
	if len(kindOf(t, f.store, "provider-client-refused")) != 1 || providerConfigOf(t, f.store).settings.Refused != at.Unix() {
		t.Fatal("a refusal was recorded twice")
	}
	// An exchange passes: the mark goes, and nothing is recorded.
	helper.set(func(h *fakeHelper) { h.refuses = nil })
	entries := len(providerEntries(t, f.store))
	if word := signsInAgain(f, helper, signer, "127.0.0.7"); word != backContinue || cardNow(f).Refused != "" || providerConfigOf(t, f.store).settings.Refused != 0 ||
		len(providerEntries(t, f.store)) != entries {
		t.Fatalf("passing came back to %q", word)
	}
	// Refused again, it is recorded again.
	refusing()
	signsInAgain(f, helper, signer, "127.0.0.8")
	if len(kindOf(t, f.store, "provider-client-refused")) != 2 || cardNow(f).Refused == "" {
		t.Fatal("a new refusal was not recorded")
	}
	// Saving again takes the mark off; so does turning off.
	f.advance(time.Minute)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": ""}), 204)
	if providerConfigOf(t, f.store).settings.Refused != 0 {
		t.Fatal("saving kept the mark")
	}
	signsInAgain(f, helper, signer, "127.0.0.9")
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if providerConfigOf(t, f.store).settings.Refused != 0 || len(kindOf(t, f.store, "provider-client-refused")) != 3 {
		t.Fatal("turning off kept the mark")
	}

	// With the key: both keys refused, the key in use is named.
	f.advance(time.Minute)
	k1 := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	k2 := keyMade(t, f)
	start := len(exchanges(helper))
	if word := signsInAgain(f, helper, signer, "127.0.0.10"); word != backProviderNo || !slices.Equal(kidsAsked(helper)[start:], []string{k2.ID, k1.ID}) {
		t.Fatalf("came back to %q, asked with %v", word, kidsAsked(helper)[start:])
	}
	if d := lastOf(t, f.store, "provider-client-refused").Detail; !maps.Equal(d, map[string]string{"way": "key", "key": k1.ID}) {
		t.Fatalf("recorded %+v", d)
	}
	// The settings saved again while the provider answered: the refusal
	// says nothing of them.
	f.advance(time.Minute)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	b := newBrowser(t, f.l, "127.0.0.11")
	tr := b.signInWith()
	exchangesTo(helper, signer.sign(f.idClaims(tr, "sub-bob", nil)))
	refusing()
	helper.set(func(h *fakeHelper) { h.release = make(chan struct{}) })
	done := make(chan string)
	go func() { done <- b.send("GET", providerBackPath+"?"+tr.answer("c", nil), "").Header().Get("Location") }()
	for len(exchanges(helper)) == start+2 {
		time.Sleep(time.Millisecond)
	}
	f.l.mu.Lock()
	f.l.provider.generation++
	f.l.mu.Unlock()
	close(helper.release)
	if location := <-done; location != "/login#provider="+backProviderNo || len(kindOf(t, f.store, "provider-client-refused")) != 4 ||
		providerConfigOf(t, f.store).settings.Refused != 0 {
		t.Fatalf("came back to %q", location)
	}
}

// Thirty days before the certificate of the key in use ends, the card says
// so and Activity records it once, for a Health alert; not while off, and
// not for a key waiting.
func TestTheKeysEndIsWarnedOfOnce(t *testing.T) {
	f, _ := providerFixture(t)
	k1 := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	ends, _ := providerDay(k1.Ends)
	due := func() {
		f.l.mu.Lock()
		f.l.providerDueLocked()
		f.l.mu.Unlock()
	}
	warnings := func() []activityEntry { return kindOf(t, f.store, "provider-key-ending") }
	f.advance(ends.Sub(f.now) - 31*24*time.Hour)
	due()
	if cardNow(f).Ending || len(warnings()) != 0 {
		t.Fatal("warned thirty-one days ahead")
	}
	f.advance(24 * time.Hour)
	due()
	due()
	found := warnings()
	if len(found) != 1 || found[0].Actor != "" || !maps.Equal(found[0].Detail, map[string]string{"key": k1.ID, "ends": k1.Ends}) {
		t.Fatalf("recorded %+v", found)
	}
	if word, _ := alertOf(found[0]); word != "provider-ending" {
		t.Fatalf("alerts %q", word)
	}
	if p := cardNow(f); !p.Ending || p.Ended || providerConfigOf(t, f.store).settings.Warned != k1.Ends {
		t.Fatalf("the card: %+v", p)
	}
	// Saved again with the same key, it is no change, and not warned of
	// again.
	f.alice = &custodyClient{t: t, l: f.l}
	f.alice.login()
	f.alice.session("challenge")
	f.alice.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.session("ready")
	f.codes = f.codes[1:]
	f.reprove()
	sets := len(kindOf(t, f.store, "provider-set"))
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	due()
	if len(kindOf(t, f.store, "provider-set")) != sets || len(warnings()) != 1 || providerConfigOf(t, f.store).settings.Warned != k1.Ends {
		t.Fatal("the same key saved again lost its warning")
	}
	f.advance(31 * 24 * time.Hour)
	due()
	if p := cardNow(f); !p.Ended || len(warnings()) != 1 {
		t.Fatal("the end came and went unmarked, or was warned of again")
	}
	// Taking a new key drops the warning of the key before.
	k2, e := makeClientKey(f.now)
	if e != nil {
		t.Fatal(e)
	}
	next, _ := readClientKey(k2)
	alice := mustLookup(t, f.store, "alice").ID
	if e := f.store.setProviderKey(alice, activityEntry{Time: f.now.Unix(), Kind: "provider-key-made", Detail: map[string]string{"key": next.id(), "ends": next.ends()}}, k2); e != nil {
		t.Fatal(e)
	}
	due()
	if len(warnings()) != 1 {
		t.Fatal("a key waiting was warned of")
	}
	saved, e := f.store.takeProviderKey(next.id(), activityEntry{Time: f.now.Unix(), Kind: "provider-key-used"})
	if e != nil || saved.Warned != "" || saved.KeyEnds != next.ends() {
		t.Fatalf("taken: %+v %v", saved, e)
	}
	// Off, nothing is warned of.
	if _, e := f.store.setProvider(alice, activityEntry{Time: f.now.Unix(), Kind: "provider-off"}, func(c *providerConfig) error {
		c.settings.On, c.settings.Warned, c.next = false, "", nil
		return nil
	}); e != nil {
		t.Fatal(e)
	}
	f.l.mu.Lock()
	f.l.provider.settings = f.store.providerSettingsNow()
	f.l.mu.Unlock()
	f.advance(2*365*24*time.Hour - 10*24*time.Hour)
	due()
	if len(warnings()) != 1 || cardNow(f).Ending {
		t.Fatal("warned while off")
	}
}

// The store takes a new key only when it is the one waiting, records a
// refusal only for the settings and key it was given, and takes off a mark
// only when there is one.
func TestTheStoreSettlesOnlyWhatItHolds(t *testing.T) {
	f, _ := providerFixture(t)
	note := func(kind string) activityEntry { return activityEntry{Time: f.now.Unix(), Kind: kind} }
	if _, e := f.store.takeProviderKey("k", note("provider-key-used")); !errors.Is(e, errUnchanged) {
		t.Fatalf("no provider: %v", e)
	}
	if _, e := f.store.providerRefused("", f.now.Unix(), note("provider-client-refused")); !errors.Is(e, errUnchanged) {
		t.Fatalf("no provider refused: %v", e)
	}
	if _, e := f.store.providerPassed(); !errors.Is(e, errUnchanged) {
		t.Fatalf("no provider passed: %v", e)
	}
	k1 := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	if _, e := f.store.takeProviderKey(k1.ID, note("provider-key-used")); !errors.Is(e, errUnchanged) {
		t.Fatalf("no key waiting: %v", e)
	}
	k2 := keyMade(t, f)
	if _, e := f.store.takeProviderKey(k1.ID, note("provider-key-used")); !errors.Is(e, errUnchanged) {
		t.Fatalf("the key in use taken: %v", e)
	}
	if _, e := f.store.providerRefused(k2.ID, f.now.Unix(), note("provider-client-refused")); !errors.Is(e, errUnchanged) {
		t.Fatalf("refused with the key waiting: %v", e)
	}
	if _, e := f.store.providerRefused("", f.now.Unix(), note("provider-client-refused")); !errors.Is(e, errUnchanged) {
		t.Fatalf("refused with no key: %v", e)
	}
	if _, e := f.store.providerPassed(); !errors.Is(e, errUnchanged) {
		t.Fatalf("passed with no mark: %v", e)
	}
	saved, e := f.store.providerRefused(k1.ID, f.now.Unix(), note("provider-client-refused"))
	if e != nil || saved.Refused != f.now.Unix() {
		t.Fatalf("refused: %v", e)
	}
	if _, e := f.store.providerRefused(k1.ID, f.now.Unix()+1, note("provider-client-refused")); !errors.Is(e, errUnchanged) {
		t.Fatalf("refused twice: %v", e)
	}
	// Taking the new key takes the mark off as well.
	if saved, e := f.store.takeProviderKey(k2.ID, note("provider-key-used")); e != nil || saved.Key != k2.ID || saved.Refused != 0 {
		t.Fatalf("taken: %v", e)
	}
	if _, e := f.store.providerPassed(); !errors.Is(e, errUnchanged) {
		t.Fatalf("passed after taking: %v", e)
	}
	if _, e := f.store.providerRefused(k2.ID, f.now.Unix(), note("provider-client-refused")); e != nil {
		t.Fatalf("refused again: %v", e)
	}
	if saved, e := f.store.providerPassed(); e != nil || saved.Refused != 0 {
		t.Fatalf("passed: %v", e)
	}
	if found := kindOf(t, f.store, "provider-client-refused"); len(found) != 2 || len(kindOf(t, f.store, "provider-key-used")) != 1 {
		t.Fatalf("recorded %+v", found)
	}
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if _, e := f.store.providerRefused(k2.ID, f.now.Unix(), note("provider-client-refused")); !errors.Is(e, errUnchanged) {
		t.Fatalf("refused while off: %v", e)
	}
}

// The store writes and reads only records that agree: a certificate's end
// with the key alone, and the key's own while on; a warning of the end in
// use; a refusal while on; a new key only beside the key in use, sealed
// under its own name, and a key Keybash makes.
func TestRecordsOfTheNewKeyThatDoNotAgreeAreRefused(t *testing.T) {
	f, _ := providerFixture(t)
	k1 := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	k2 := keyMade(t, f)
	alice := mustLookup(t, f.store, "alice").ID
	note := activityEntry{Time: f.now.Unix(), Kind: "provider-set"}
	other, e := makeClientKey(f.now.Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	otherKey, _ := readClientKey(other)
	for name, change := range map[string]func(*providerConfig){
		"no end of the key":          func(c *providerConfig) { c.settings.KeyEnds = "" },
		"another end of the key":     func(c *providerConfig) { c.settings.KeyEnds = "2030-01-01" },
		"an end that is no day":      func(c *providerConfig) { c.settings.KeyEnds = "2030-02-30" },
		"warned of another day":      func(c *providerConfig) { c.settings.Warned = "2030-01-01" },
		"refused before 1970":        func(c *providerConfig) { c.settings.Refused = -1 },
		"the new key in use as well": func(c *providerConfig) { c.next = c.key },
		"another key in use":         func(c *providerConfig) { c.key = otherKey },
		"a key's end with a secret": func(c *providerConfig) {
			c.settings.Way, c.settings.Key, c.secret, c.next = "secret", "", testClientSecret, nil
		},
		"a new key with a secret": func(c *providerConfig) {
			c.settings.Way, c.settings.Key, c.settings.KeyEnds, c.secret = "secret", "", "", testClientSecret
		},
		"a new key while off": func(c *providerConfig) { c.settings.On = false },
		"off, no end of the key": func(c *providerConfig) {
			c.settings.On, c.next, c.settings.KeyEnds = false, nil, ""
		},
		"warned while off":      func(c *providerConfig) { c.settings.On, c.next, c.settings.Warned = false, nil, k1.Ends },
		"refused while off":     func(c *providerConfig) { c.settings.On, c.next, c.settings.Refused = false, nil, 7 },
		"a new key and no more": func(c *providerConfig) { c.settings = nil },
	} {
		if _, e := f.store.setProvider(alice, note, func(c *providerConfig) error { change(c); return nil }); !errors.Is(e, errProviderInvalid) {
			t.Errorf("%s: %v", name, e)
		}
	}
	for name, change := range map[string]func(*providerConfig){
		"warned of the key's end": func(c *providerConfig) { c.settings.Warned = k1.Ends },
		"refused":                 func(c *providerConfig) { c.settings.Refused = 7 },
	} {
		if _, e := f.store.setProvider(alice, note, func(c *providerConfig) error { change(c); return nil }); e != nil {
			t.Errorf("%s refused: %v", name, e)
		}
	}
	refused := func(name string) {
		t.Helper()
		if e := f.store.view(func(tx *bolt.Tx) error { _, _, e := f.store.providerConfig(tx); return e }); e == nil {
			t.Errorf("%s read", name)
		}
	}
	record := installed(t, f.store, providerClientKeyNext, nil, false)
	installed(t, f.store, providerClientKeyNext, sealedAs(t, f.store, providerClientKeySeal, other), true)
	refused("a new key sealed as the key")
	installed(t, f.store, providerClientKeyNext, sealedAs(t, f.store, providerClientKeyNextSeal, providerKeyRecord{Key: other.Key}), true)
	refused("a new key without its certificate")
	installed(t, f.store, providerClientKeyNext, installed(t, f.store, providerClientKey, nil, false), true)
	refused("the key in use as the new key")
	installed(t, f.store, providerClientKeyNext, record, true)
	if c := providerConfigOf(t, f.store); c.next.id() != k2.ID {
		t.Fatal("the new key put back does not read")
	}
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	installed(t, f.store, providerClientKeyNext, record, true)
	refused("a new key while off")
	if v := providerOf(t, f.alice); v.Key != nil || v.Next != nil {
		t.Fatalf("keys that do not read are shown: %+v", v)
	}
}

// A warning belongs to its way: a secret's end warned of is not the key's,
// even on the same day, so changing to the key warns of the key's end.
func TestAWarningIsOfItsOwnWay(t *testing.T) {
	f, _ := providerFixture(t)
	k1 := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret_ends": k1.Ends}), 204)
	ends, _ := providerDay(k1.Ends)
	f.advance(ends.Sub(f.now) - 20*24*time.Hour)
	f.l.mu.Lock()
	f.l.providerDueLocked()
	f.l.mu.Unlock()
	if len(kindOf(t, f.store, "provider-secret-ending")) != 1 {
		t.Fatal("the secret's end was not warned of")
	}
	f.alice = &custodyClient{t: t, l: f.l}
	f.alice.login()
	f.alice.session("challenge")
	f.alice.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.alice.session("ready")
	f.codes = f.codes[1:]
	f.reprove()
	f.alice.expect("POST", "/api/provider", keyBody(k1.ID, nil), 204)
	if p := providerConfigOf(t, f.store).settings; p.Warned != "" || p.KeyEnds != k1.Ends {
		t.Fatalf("the key took the secret's warning: %+v", p)
	}
	f.l.mu.Lock()
	f.l.providerDueLocked()
	f.l.mu.Unlock()
	if found := kindOf(t, f.store, "provider-key-ending"); len(found) != 1 || found[0].Detail["ends"] != k1.Ends {
		t.Fatalf("the key's end: %+v", found)
	}
}
