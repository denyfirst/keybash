package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"maps"
	"math/big"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/provider"
	bolt "go.etcd.io/bbolt"
)

// The client key (ADR 0025, part 2d).

// keyMade makes the client key as an administrator does, and returns it as
// the card shows it.
func keyMade(t *testing.T, f *adminLab) providerKeyShown {
	t.Helper()
	w := f.alice.expect("POST", "/api/provider/key", "{}", 200)
	var k providerKeyShown
	if json.Unmarshal(w.Body.Bytes(), &k) != nil || k.ID == "" {
		t.Fatal("no key was made")
	}
	return k
}

// keyBody sets the provider up with the key id.
func keyBody(id string, change map[string]string) string {
	fields := map[string]string{"way": "key", "secret": "", "secret_ends": "", "key": id}
	maps.Copy(fields, change)
	return providerBody(fields)
}

// certificateOf reads the certificate the card offers.
func certificateOf(t *testing.T, k providerKeyShown) *x509.Certificate {
	t.Helper()
	block, rest := pem.Decode([]byte(k.Certificate))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		t.Fatalf("the certificate is %q", k.Certificate)
	}
	cert, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		t.Fatal(e)
	}
	return cert
}

// sealedKey seals r as the key's record is sealed.
func sealedKey(t *testing.T, s *Store, r any) []byte {
	t.Helper()
	plain, _ := json.Marshal(r)
	var sealed []byte
	if s.update(func(tx *bolt.Tx) error {
		var e error
		sealed, e = s.seal(tx, providerClientKeySeal, s.instance, s.instance, 9, plain)
		return e
	}) != nil {
		t.Fatal("fixture seal failed")
	}
	return sealed
}

// installed reads or replaces one of the provider's records as it is
// stored; nil deletes it.
func installed(t *testing.T, s *Store, name []byte, value []byte, replace bool) []byte {
	t.Helper()
	var was []byte
	if s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(installationBucket)
		was = slices.Clone(b.Get(name))
		switch {
		case !replace:
			return nil
		case value == nil:
			return b.Delete(name)
		}
		return b.Put(name, value)
	}) != nil {
		t.Fatal("fixture record failed")
	}
	return was
}

// An administrator makes the key: an RSA key of 3072 bits and a
// certificate for two years. The card is told the certificate and the same
// public key as a JWK set, never the private key, which is sealed in a
// record of its own. Nothing is asked of the provider, and Activity records
// the key and its end, a Security alert.
func TestAKeyIsMadeAndOnlyItsPublicPartIsShown(t *testing.T) {
	f, helper := providerFixture(t)
	if v := providerOf(t, f.alice); v.Key != nil {
		t.Fatal("a key before one was made")
	}
	k := keyMade(t, f)
	cert := certificateOf(t, k)
	public, isRSA := cert.PublicKey.(*rsa.PublicKey)
	now := f.now.UTC().Truncate(time.Second)
	if !isRSA || public.N.BitLen() != 3072 || public.E != 65537 || cert.Subject.String() != "CN=Keybash sign-in" || cert.Issuer.String() != cert.Subject.String() ||
		!cert.NotBefore.Equal(now.Add(-time.Hour)) || !cert.NotAfter.Equal(now.AddDate(2, 0, 0)) || cert.SignatureAlgorithm != x509.SHA256WithRSA ||
		cert.KeyUsage != x509.KeyUsageDigitalSignature || len(cert.ExtKeyUsage) != 0 || !cert.BasicConstraintsValid || cert.IsCA ||
		cert.SerialNumber.BitLen() != 127 || cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) != nil {
		t.Fatalf("the certificate: %v %v–%v %v", cert.Subject, cert.NotBefore, cert.NotAfter, cert.SignatureAlgorithm)
	}
	spki, thumb := sha256.Sum256(cert.RawSubjectPublicKeyInfo), sha1.Sum(cert.Raw)
	if k.ID != base64.RawURLEncoding.EncodeToString(spki[:]) || k.Thumbprint != strings.ToUpper(hex.EncodeToString(thumb[:])) ||
		k.Ends != now.AddDate(2, 0, 0).Format(time.DateOnly) {
		t.Fatalf("the key is shown as %+v", k)
	}
	var set struct{ Keys []map[string]string }
	if json.Unmarshal(k.Keys, &set) != nil || len(set.Keys) != 1 || !maps.Equal(set.Keys[0], map[string]string{
		"kty": "RSA", "use": "sig", "alg": "RS256", "kid": k.ID, "n": base64.RawURLEncoding.EncodeToString(public.N.Bytes()), "e": "AQAB"}) {
		t.Fatalf("the JWK set is %s", k.Keys)
	}
	if v := providerOf(t, f.alice); v.Key == nil || !reflect.DeepEqual(*v.Key, k) || v.Provider != nil {
		t.Fatalf("the card: %+v", v)
	}
	// The private key: in its sealed record, in no answer.
	stored := providerConfigOf(t, f.store).key
	if stored == nil || !bytes.Equal(stored.cert.Raw, cert.Raw) {
		t.Fatal("the key saved is not the key shown")
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(stored.private)
	view := f.alice.expect("GET", "/api/provider", "", 200).Body.String()
	for _, part := range [][]byte{stored.private.D.Bytes(), stored.private.Primes[0].Bytes(), stored.private.Primes[1].Bytes(), pkcs8} {
		for _, written := range []string{base64.StdEncoding.EncodeToString(part), base64.RawURLEncoding.EncodeToString(part), hex.EncodeToString(part)} {
			if strings.Contains(view, written[:64]) || strings.Contains(k.Certificate+string(k.Keys), written[:64]) {
				t.Fatal("an answer holds the private key")
			}
		}
	}
	if strings.Contains(view, "PRIVATE") {
		t.Fatal("an answer holds a private key")
	}
	record := installed(t, f.store, providerClientKey, nil, false)
	if record == nil || bytes.Contains(record, pkcs8) || bytes.Contains(record, []byte(base64.StdEncoding.EncodeToString(pkcs8)[:64])) ||
		installed(t, f.store, providerKey, nil, false) != nil || installed(t, f.store, providerSecretKey, nil, false) != nil {
		t.Fatal("the key is not sealed in a record of its own")
	}
	if len(helper.urls()) != 0 {
		t.Fatalf("making a key asked %v", helper.urls())
	}
	made := lastOf(t, f.store, "provider-key-made")
	if made.Actor != mustLookup(t, f.store, "alice").ID || !maps.Equal(made.Detail, map[string]string{"key": k.ID, "ends": k.Ends}) {
		t.Fatalf("recorded %+v", made)
	}
	if word, _ := alertOf(made); word != "provider" {
		t.Fatalf("making a key alerts %q", word)
	}
	// Made again, it replaces the first; its serial number, random, has 127
	// bits again: positive, and never short.
	again := keyMade(t, f)
	if again.ID == k.ID || again.Certificate == k.Certificate || providerConfigOf(t, f.store).key.id() != again.ID || len(kindOf(t, f.store, "provider-key-made")) != 2 ||
		certificateOf(t, again).SerialNumber.BitLen() != 127 || certificateOf(t, again).SerialNumber.Cmp(cert.SerialNumber) == 0 {
		t.Fatal("a key made again did not replace the first")
	}
}

// Only an administrator makes a key, with fresh proof, in a team reached by
// a name, with an empty body; and never while the provider signs people in
// with the key, since the provider has only that key's certificate. Nothing
// refused is made, saved or recorded.
func TestMakingAKeyIsRefusedAsTheADRSays(t *testing.T) {
	f, helper := providerFixture(t)
	approver, _ := f.person("carol", roleApprover)
	auditor, _ := f.person("dave", roleAuditor)
	user, _ := f.person("erin", roleUser)
	for _, c := range []*custodyClient{approver, auditor, user} {
		c.expect("POST", "/api/provider/key", "{}", 403)
	}
	(&custodyClient{t: t, l: f.l}).expect("POST", "/api/provider/key", "{}", 401)
	f.alice.expect("GET", "/api/provider/key", "", 404)
	for _, body := range []string{"", "[]", `{"key":"k"}`, `{} {}`} {
		f.alice.expect("POST", "/api/provider/key", body, 400)
	}
	f.advance(freshProof)
	f.alice.expect("POST", "/api/provider/key", "{}", 428)
	f.reprove()
	for _, mode := range []string{modeAsk, modePersonal} {
		setMode(t, f.store, mode)
		f.alice.expect("POST", "/api/provider/key", "{}", 409)
	}
	setMode(t, f.store, modeTeam)
	unnamed := adminFixture(t)
	setMode(t, unnamed.store, modeTeam)
	unnamed.alice.expect("POST", "/api/provider/key", "{}", 409)
	if providerConfigOf(t, f.store).key != nil || providerConfigOf(t, unnamed.store).key != nil || len(kindOf(t, f.store, "provider-key-made")) != 0 {
		t.Fatal("a refused request made a key")
	}

	// With a secret in use, a key may be made, to change to it.
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	k := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k.ID, nil), 204)
	// In use, it stays: the provider has only its certificate.
	if w := f.alice.expect("POST", "/api/provider/key", "{}", 409); reasonOf(t, w.Body.Bytes()) != "key-in-use" {
		t.Fatal("not refused as in use")
	}
	other, e := makeClientKey(f.now)
	if e != nil {
		t.Fatal(e)
	}
	alice := mustLookup(t, f.store, "alice").ID
	note := activityEntry{Time: f.now.Unix(), Kind: "provider-key-made", Detail: map[string]string{"key": "k", "ends": "2030-01-01"}}
	if e := f.store.setProviderKey(alice, note, other); !errors.Is(e, errProviderKeyInUse) {
		t.Fatalf("the store replaced a key in use: %v", e)
	}
	if providerConfigOf(t, f.store).key.id() != k.ID || len(kindOf(t, f.store, "provider-key-made")) != 1 {
		t.Fatal("a key in use was replaced")
	}
	// Off, it may be made again; the old one's ID then names no key.
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	again := keyMade(t, f)
	if w := f.alice.expect("POST", "/api/provider", keyBody(k.ID, nil), 409); reasonOf(t, w.Body.Bytes()) != "other-key" {
		t.Fatal("the old key's ID was taken")
	}
	f.alice.expect("POST", "/api/provider", keyBody(again.ID, nil), 204)
	// The store refuses, whatever the page checked: a record it would not
	// read, outside a team, and for someone no longer an administrator.
	if e := f.store.setProviderKey(alice, note, providerKeyRecord{Key: other.Key}); !errors.Is(e, errProviderInvalid) {
		t.Fatalf("a record without its certificate: %v", e)
	}
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	setMode(t, f.store, modePersonal)
	if e := f.store.setProviderKey(alice, note, other); !errors.Is(e, errNotTeam) {
		t.Fatalf("outside a team: %v", e)
	}
	setMode(t, f.store, modeTeam)
	setRole(t, f.store, "alice", roleApprover)
	if e := f.store.setProviderKey(alice, note, other); !errors.Is(e, errNotAdmin) {
		t.Fatalf("not an administrator: %v", e)
	}
	if providerConfigOf(t, f.store).key.id() != again.ID || len(kindOf(t, f.store, "provider-key-made")) != 2 || slices.Contains(helper.urls(), testTokenAt) {
		t.Fatal("a refused key was saved")
	}
}

// The provider is set up with the key whose certificate it was given: the
// way and the key's ID are checked before anything is asked, and again when
// it saves. Changing to the key forgets the secret; turning off keeps the
// key; going back to a secret needs one typed.
func TestTheProviderIsSetUpWithTheKey(t *testing.T) {
	f, helper := providerFixture(t)
	if w := f.alice.expect("POST", "/api/provider", keyBody("no-such-key", nil), 409); reasonOf(t, w.Body.Bytes()) != "other-key" {
		t.Fatal("a key's ID was taken with no key made")
	}
	k := keyMade(t, f)
	later := f.now.AddDate(1, 0, 0).UTC().Format(time.DateOnly)
	for name, change := range map[string]map[string]string{
		"a secret with the key":    {"secret": testClientSecret},
		"an end date with the key": {"secret_ends": later},
		"the key with no ID":       {"key": ""},
		"a key's ID with a secret": {"way": "secret", "secret": testClientSecret},
		"another way":              {"way": "password"},
		"a way in capitals":        {"way": "KEY"},
		"no way":                   {"way": "\x00"},
		"no key field":             {"key": "\x00"},
	} {
		if w := f.alice.call("POST", "/api/provider", keyBody(k.ID, change)); w.Code != 400 {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	if w := f.alice.expect("POST", "/api/provider", keyBody(k.ID+"x", nil), 409); reasonOf(t, w.Body.Bytes()) != "other-key" {
		t.Fatal("another key's ID was taken")
	}
	if len(helper.urls()) != 0 || providerConfigOf(t, f.store).settings != nil {
		t.Fatalf("a refused save asked %v", helper.urls())
	}
	f.advance(time.Minute) // under the administrator's twenty changes a minute
	// A provider that takes no key, or no assertion Keybash signs, is named
	// with one word, and its keys are not asked for.
	for _, change := range []func(map[string]any){
		func(d map[string]any) { d["token_endpoint_auth_methods_supported"] = []string{"client_secret_basic"} },
		func(d map[string]any) {
			d["token_endpoint_auth_signing_alg_values_supported"] = []string{"ES256", "PS256"}
		},
	} {
		helper.set(func(h *fakeHelper) { h.documents[testDiscovery], h.asked = testDocument(change), nil })
		if w := f.alice.expect("POST", "/api/provider", keyBody(k.ID, nil), 422); reasonOf(t, w.Body.Bytes()) != "no-key-way" || !slices.Equal(helper.urls(), []string{testDiscovery}) {
			t.Fatalf("a provider without a key way: %s %v", w.Body, helper.urls())
		}
	}
	helper.set(func(h *fakeHelper) {
		h.documents[testDiscovery] = testDocument(func(d map[string]any) {
			d["token_endpoint_auth_signing_alg_values_supported"] = []string{"ES256", "RS256"}
		})
	})

	// From a secret to the key: the secret is forgotten.
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret_ends": later}), 204)
	f.alice.expect("POST", "/api/provider", keyBody(k.ID, nil), 204)
	c := providerConfigOf(t, f.store)
	if c.settings.Way != "key" || c.settings.Key != k.ID || !c.settings.On || c.secret != "" || c.settings.SecretEnds != "" || c.key.id() != k.ID ||
		installed(t, f.store, providerSecretKey, nil, false) != nil {
		t.Fatalf("saved %+v", c.settings)
	}
	if v := providerOf(t, f.alice); v.Provider.Way != "key" || v.Provider.Key != k.ID || v.Key.ID != k.ID || v.Provider.SecretEnds != "" {
		t.Fatalf("the card: %+v", v.Provider)
	}
	set := lastOf(t, f.store, "provider-set")
	if !maps.Equal(set.Detail, map[string]string{"name": "Example & Co.", "issuer": testIssuer, "client": testClient, "way": "key", "key": k.ID}) {
		t.Fatalf("recorded %+v", set.Detail)
	}
	entries := len(providerEntries(t, f.store))
	f.alice.expect("POST", "/api/provider", keyBody(k.ID, nil), 204)
	if len(providerEntries(t, f.store)) != entries {
		t.Fatal("the same settings again were recorded")
	}
	f.advance(time.Minute) // under the helper's ten asks a minute
	// Off, the key stays, and the record says so; on again, with no secret.
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if c := providerConfigOf(t, f.store); c.settings.On || c.settings.Way != "key" || c.key.id() != k.ID ||
		!maps.Equal(lastOf(t, f.store, "provider-off").Detail, map[string]string{"sessions": "0", "way": "key"}) {
		t.Fatalf("off: %+v", c.settings)
	}
	f.alice.expect("POST", "/api/provider", keyBody(k.ID, nil), 204)
	// Back to a secret: none is kept, so one is typed; the key stays.
	f.alice.expect("POST", "/api/provider", providerBody(map[string]string{"secret": ""}), 400)
	f.alice.expect("POST", "/api/provider", providerBody(nil), 204)
	if c := providerConfigOf(t, f.store); c.settings.Way != "secret" || c.settings.Key != "" || c.secret != testClientSecret || c.key.id() != k.ID {
		t.Fatalf("back to a secret: %+v", c.settings)
	}
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if !maps.Equal(lastOf(t, f.store, "provider-off").Detail, map[string]string{"sessions": "0", "way": "secret"}) {
		t.Fatal("turning off a secret is recorded otherwise")
	}
}

// A key made again while the provider is checked is not the key the
// administrator named: the save that follows is refused.
func TestAKeyMadeAgainDuringTheCheckIsNotSaved(t *testing.T) {
	f, helper := providerFixture(t)
	k := keyMade(t, f)
	helper.set(func(h *fakeHelper) { h.release = make(chan struct{}) })
	done := make(chan int)
	go func() { done <- f.alice.call("POST", "/api/provider", keyBody(k.ID, nil)).Code }()
	for len(helper.urls()) == 0 {
		time.Sleep(time.Millisecond)
	}
	record, e := makeClientKey(f.now)
	if e != nil {
		t.Fatal(e)
	}
	if e := f.store.setProviderKey(mustLookup(t, f.store, "alice").ID, activityEntry{Time: f.now.Unix(), Kind: "provider-key-made",
		Detail: map[string]string{"key": "k", "ends": "2030-01-01"}}, record); e != nil {
		t.Fatal(e)
	}
	close(helper.release)
	if code := <-done; code != 409 || providerConfigOf(t, f.store).settings != nil || len(kindOf(t, f.store, "provider-set")) != 0 {
		t.Fatalf("a key made again was saved: %d", code)
	}
}

// Each exchange carries a new assertion signed with the key: RS256, for the
// token endpoint alone, the client ID as issuer and subject, a GUID never
// sent before, and a life of a minute. The header names the key as kid, x5t
// and x5t#S256.
func TestTheKeySignsEachExchange(t *testing.T) {
	f, helper := providerFixture(t)
	k := keyMade(t, f)
	cert := certificateOf(t, k)
	f.alice.expect("POST", "/api/provider", keyBody(k.ID, nil), 204)
	signer := newIDSigner(t, helper, "k2")
	signsInThroughProvider(t, f, "bob", "sub-bob")
	guid := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	sha1Sum, sha256Sum := sha1.Sum(cert.Raw), sha256.Sum256(cert.Raw)
	var ids []string
	for i, from := range []string{"127.0.0.5", "127.0.0.6"} {
		f.advance(7 * time.Second)
		b := newBrowser(t, f.l, from)
		if word := f.throughProvider(b, helper, signer, "sub-bob"); word != backContinue {
			t.Fatalf("came back to %q", word)
		}
		all := exchanges(helper)
		if len(all) != i+1 {
			t.Fatalf("%d exchanges", len(all))
		}
		r := all[i]
		if r.Auth != provider.Assertion || r.ClientID != testClient || r.URL != testTokenAt || r.Code != "c" || r.Redirect != testOrigin+providerBackPath {
			t.Fatalf("the exchange: %+v", r)
		}
		parts := strings.Split(r.Secret, ".")
		if len(parts) != 3 {
			t.Fatalf("the assertion is %q", r.Secret)
		}
		var header map[string]string
		var claims map[string]any
		rawHeader, e1 := base64.RawURLEncoding.DecodeString(parts[0])
		rawClaims, e2 := base64.RawURLEncoding.DecodeString(parts[1])
		signature, e3 := base64.RawURLEncoding.DecodeString(parts[2])
		if e1 != nil || e2 != nil || e3 != nil || json.Unmarshal(rawHeader, &header) != nil || json.Unmarshal(rawClaims, &claims) != nil {
			t.Fatal("the assertion does not read")
		}
		if !maps.Equal(header, map[string]string{"alg": "RS256", "typ": "JWT", "kid": k.ID,
			"x5t": base64.RawURLEncoding.EncodeToString(sha1Sum[:]), "x5t#S256": base64.RawURLEncoding.EncodeToString(sha256Sum[:])}) {
			t.Fatalf("the header: %v", header)
		}
		digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if rsa.VerifyPKCS1v15(cert.PublicKey.(*rsa.PublicKey), crypto.SHA256, digest[:], signature) != nil {
			t.Fatal("the assertion is not signed with the key")
		}
		now := float64(f.now.Unix())
		jti, _ := claims["jti"].(string)
		if len(claims) != 7 || claims["iss"] != testClient || claims["sub"] != testClient || claims["aud"] != testTokenAt ||
			claims["iat"] != now || claims["nbf"] != now || claims["exp"] != now+60 || !guid.MatchString(jti) || slices.Contains(ids, jti) {
			t.Fatalf("the claims: %v", claims)
		}
		ids = append(ids, jti)
	}
}

// The store writes and reads only key records that agree with the
// settings: with the key, no secret and no end date, and while on, the key
// it was given; and only keys Keybash makes.
func TestKeyRecordsThatDoNotAgreeAreRefused(t *testing.T) {
	f, _ := providerFixture(t)
	k := keyMade(t, f)
	f.alice.expect("POST", "/api/provider", keyBody(k.ID, nil), 204)
	alice := mustLookup(t, f.store, "alice").ID
	note := activityEntry{Time: f.now.Unix(), Kind: "provider-set"}
	for name, change := range map[string]func(*providerConfig){
		"a secret with the key":    func(c *providerConfig) { c.secret = testClientSecret },
		"an end date with the key": func(c *providerConfig) { c.settings.SecretEnds = "2030-01-01" },
		"warned with the key":      func(c *providerConfig) { c.settings.Warned = "2030-01-01" },
		"another key's ID":         func(c *providerConfig) { c.settings.Key = "another" },
		"no key's ID":              func(c *providerConfig) { c.settings.Key = "" },
		"no key way found": func(c *providerConfig) {
			c.settings.Found.AuthMethods = []string{"client_secret_basic", "client_secret_post"}
		},
		"a key's ID with a secret": func(c *providerConfig) { c.settings.Way, c.secret = "secret", testClientSecret },
	} {
		if _, e := f.store.setProvider(alice, note, func(c *providerConfig) error { change(c); return nil }); !errors.Is(e, errProviderInvalid) {
			t.Errorf("%s: %v", name, e)
		}
	}
	refused := func(name string) {
		t.Helper()
		if e := f.store.view(func(tx *bolt.Tx) error { _, _, e := f.store.providerConfig(tx); return e }); e == nil {
			t.Errorf("%s read", name)
		}
	}
	other, e := makeClientKey(f.now)
	if e != nil {
		t.Fatal(e)
	}
	record := installed(t, f.store, providerClientKey, nil, true)
	refused("on without its key")
	installed(t, f.store, providerClientKey, sealedKey(t, f.store, other), true)
	refused("on with another key")
	installed(t, f.store, providerClientKey, installed(t, f.store, providerKey, nil, false), true)
	refused("the settings in the key's place")
	installed(t, f.store, providerClientKey, record, true)
	if providerConfigOf(t, f.store).key.id() != k.ID {
		t.Fatal("the key put back does not read")
	}
	// Off, another key reads; settings with the key still name one; a key
	// Keybash would not make never reads.
	f.alice.expect("POST", "/api/provider/off", "{}", 204)
	if _, e := f.store.setProvider(alice, note, func(c *providerConfig) error { c.settings.Key = ""; return nil }); !errors.Is(e, errProviderInvalid) {
		t.Errorf("off with no key's ID: %v", e)
	}
	installed(t, f.store, providerClientKey, sealedKey(t, f.store, other), true)
	if providerConfigOf(t, f.store).key == nil {
		t.Fatal("off, another key does not read")
	}
	small, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	ec, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	certFor := func(public, private any, algorithm x509.SignatureAlgorithm) []byte {
		template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "Keybash sign-in"}, NotBefore: f.now, NotAfter: f.now.AddDate(2, 0, 0),
			SignatureAlgorithm: algorithm}
		der, e := x509.CreateCertificate(rand.Reader, template, template, public, private)
		if e != nil {
			t.Fatal(e)
		}
		return der
	}
	pkcs8 := func(key any) []byte {
		der, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		return der
	}
	mine, _ := readClientKey(other)
	// The same primes with another exponent, a prime near 65537 that does
	// not divide φ(n): a key Keybash never makes.
	odd := &rsa.PrivateKey{PublicKey: rsa.PublicKey{N: mine.private.N}, Primes: mine.private.Primes}
	phi := new(big.Int).Mul(new(big.Int).Sub(odd.Primes[0], big.NewInt(1)), new(big.Int).Sub(odd.Primes[1], big.NewInt(1)))
	for _, exponent := range []int{65539, 65543, 65551} {
		if odd.D = new(big.Int).ModInverse(big.NewInt(int64(exponent)), phi); odd.D != nil {
			odd.E = exponent
			break
		}
	}
	odd.Precompute()
	for name, r := range map[string]any{
		"another exponent":             providerKeyRecord{Key: pkcs8(odd), Cert: certFor(&odd.PublicKey, odd, x509.SHA256WithRSA)},
		"a key of 2048 bits":           providerKeyRecord{Key: pkcs8(small), Cert: certFor(&small.PublicKey, small, x509.SHA256WithRSA)},
		"an EC key":                    providerKeyRecord{Key: pkcs8(ec), Cert: certFor(&ec.PublicKey, ec, x509.ECDSAWithSHA256)},
		"another key's certificate":    providerKeyRecord{Key: other.Key, Cert: certificateOf(t, k).Raw},
		"a certificate signed SHA-384": providerKeyRecord{Key: other.Key, Cert: certFor(&mine.private.PublicKey, mine.private, x509.SHA384WithRSA)},
		"no certificate":               providerKeyRecord{Key: other.Key},
		"no key":                       providerKeyRecord{Cert: other.Cert},
		"a field more":                 map[string]any{"key": other.Key, "cert": other.Cert, "next": other.Key},
		"not an object":                []string{"key"},
	} {
		installed(t, f.store, providerClientKey, sealedKey(t, f.store, r), true)
		refused(name)
	}
	if v := providerOf(t, f.alice); v.Key != nil || v.Provider == nil {
		t.Fatalf("a key that does not read is shown: %+v", v)
	}
}
