package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
)

const (
	passkeyOrigin = "https://keybash.example.lan:8443"
	passkeyRPID   = "keybash.example.lan"
)

// softPasskey is a software authenticator: it makes real passkeys and signs
// as a device does, so every check runs on genuine signatures.
type softPasskey struct {
	alg    int
	signer crypto.Signer
	id     []byte
	synced bool
	count  uint32
}

var fixtureRSA struct {
	once sync.Once
	key  *rsa.PrivateKey
}

func newSoftPasskey(t *testing.T, alg int, synced bool) *softPasskey {
	t.Helper()
	p := &softPasskey{alg: alg, synced: synced, id: randomBytes(t, 32)}
	switch alg {
	case passkeyES256:
		k, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if e != nil {
			t.Fatal("fixture key failed")
		}
		p.signer = k
	case passkeyEdDSA:
		_, k, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			t.Fatal("fixture key failed")
		}
		p.signer = k
	case passkeyRS256:
		fixtureRSA.once.Do(func() { fixtureRSA.key, _ = rsa.GenerateKey(rand.Reader, 2048) })
		if fixtureRSA.key == nil {
			t.Fatal("fixture key failed")
		}
		p.signer = fixtureRSA.key
	default:
		t.Fatal("fixture algorithm unknown")
	}
	return p
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		t.Fatal("fixture entropy failed")
	}
	return b
}

// ceremony is one request as the browser and the authenticator see it; the
// refusal tests change one part at a time, and the result is signed after.
type ceremony struct {
	kind, origin, rp string
	challenge        []byte
	flags            byte
	count            uint32
	client           map[string]any // fields set, or removed when nil
	clientRaw        []byte         // used as the client data when set
	id               []byte         // the ID inside a new passkey's data
	key              []byte         // what follows that ID
}

func (p *softPasskey) ceremony(kind string, challenge []byte) ceremony {
	flags := byte(passkeyPresent | passkeyVerified)
	if p.synced {
		flags |= passkeyEligible | passkeyBackedUp
	}
	return ceremony{kind: kind, origin: passkeyOrigin, rp: passkeyRPID, challenge: challenge, flags: flags, count: p.count, id: p.id, key: []byte{0xa1, 0x01, 0x02}}
}

func (c ceremony) clientData() []byte {
	if c.clientRaw != nil {
		return c.clientRaw
	}
	m := map[string]any{"type": c.kind, "challenge": base64.RawURLEncoding.EncodeToString(c.challenge), "origin": c.origin, "crossOrigin": false,
		"other_keys_can_be_added_here": "browsers add fields of their own"}
	for k, v := range c.client {
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
	}
	data, _ := json.Marshal(m)
	return data
}

func (c ceremony) authData(attested bool) []byte {
	h := sha256.Sum256([]byte(c.rp))
	d := append(append([]byte{}, h[:]...), c.flags)
	d = binary.BigEndian.AppendUint32(d, c.count)
	if attested {
		d = append(d, make([]byte, 16)...) // the AAGUID: none
		d = binary.BigEndian.AppendUint16(d, uint16(len(c.id)))
		d = append(append(d, c.id...), c.key...) // the key in CBOR, which Keybash does not read
	}
	return d
}

func (p *softPasskey) spki(t *testing.T) []byte {
	t.Helper()
	spki, e := x509.MarshalPKIXPublicKey(p.signer.Public())
	if e != nil {
		t.Fatal("fixture SPKI failed")
	}
	return spki
}

func (p *softPasskey) creation(t *testing.T, c ceremony) passkeyCreation {
	t.Helper()
	c.flags |= passkeyAttested
	return passkeyCreation{ID: p.id, ClientData: c.clientData(), AuthData: c.authData(true), PublicKey: p.spki(t), Algorithm: p.alg}
}

func (p *softPasskey) sign(t *testing.T, authData, clientData []byte) []byte {
	t.Helper()
	clientHash := sha256.Sum256(clientData)
	signed := append(append([]byte{}, authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	var sig []byte
	var e error
	switch k := p.signer.(type) {
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, signed)
	case *ecdsa.PrivateKey:
		sig, e = ecdsa.SignASN1(rand.Reader, k, digest[:])
	case *rsa.PrivateKey:
		sig, e = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
	}
	if e != nil || len(sig) == 0 {
		t.Fatal("fixture signature failed")
	}
	return sig
}

func (p *softPasskey) assertion(t *testing.T, c ceremony, handle []byte) passkeyAssertion {
	t.Helper()
	auth, client := c.authData(false), c.clientData()
	return passkeyAssertion{ID: p.id, ClientData: client, AuthData: auth, Signature: p.sign(t, auth, client), UserHandle: handle}
}

// next signs a fresh challenge with the counter moved on, as a device does;
// a synced passkey keeps 0.
func (p *softPasskey) next(t *testing.T, challenge, handle []byte) passkeyAssertion {
	t.Helper()
	if !p.synced {
		p.count++
	}
	return p.assertion(t, p.ceremony("webauthn.get", challenge), handle)
}

func TestPasskeysBelongToTheExactName(t *testing.T) {
	for origin, want := range map[string]string{
		passkeyOrigin:                     passkeyRPID,
		"https://keybash.lan":             "keybash.lan", // port 443, as a browser writes it
		"https://keybash.lan:443":         "",
		"https://192.168.1.10:8443":       "",
		"https://[2001:db8::1]:8443":      "",
		"https://127.0.0.1:8443":          "",
		"https://keybash:8443":            "", // no dot
		"http://keybash.lan:8443":         "",
		"https://192.168.1.10":            "",
		"https://keybash":                 "",
		"https://keybash.lan:8443/":       "",
		"https://user@keybash.lan:8443":   "",
		"https://KEYBASH.lan:8443":        "",
		"https://keybash.localhost:8443":  "",
		"https://keybash.lan:8443?x=1":    "",
		"https://keybash..lan:8443":       "",
		"https://keybash.lan.:8443":       "",
		"https://keybash.lan:8443#a":      "",
		"https://xn--kybash-dva.lan:8443": "xn--kybash-dva.lan",
	} {
		got, ok := passkeyRP(origin)
		if got != want || ok != (want != "") {
			t.Fatalf("%s: relying party %q, %v", origin, got, ok)
		}
	}
}

func TestPasskeysAreAddedAndSignWithEachAlgorithm(t *testing.T) {
	for _, alg := range []int{passkeyES256, passkeyEdDSA, passkeyRS256} {
		for _, synced := range []bool{false, true} {
			p := newSoftPasskey(t, alg, synced)
			if !synced {
				p.count = 7 // a device may start anywhere
			}
			challenge, handle := randomBytes(t, 32), randomBytes(t, 32)
			stored, e := checkCreation(passkeyOrigin, challenge, p.creation(t, p.ceremony("webauthn.create", challenge)))
			if e != nil {
				t.Fatalf("algorithm %d, synced %v: a real passkey was refused", alg, synced)
			}
			if !bytes.Equal(stored.ID, p.id) || !bytes.Equal(stored.Key, p.spki(t)) || stored.Alg != alg || stored.Synced != synced || stored.Count != p.count {
				t.Fatalf("algorithm %d: stored %+v", alg, stored)
			}
			for range 3 {
				challenge = randomBytes(t, 32)
				count, e := checkAssertion(passkeyOrigin, challenge, handle, stored, p.next(t, challenge, handle))
				if e != nil || count != p.count {
					t.Fatalf("algorithm %d, synced %v: a real signature was refused (%v)", alg, synced, e)
				}
				stored.Count = count
			}
		}
	}
}

// bigRSA is an RSA public key of bits, for the size limits: nothing signs
// with it, so N need not be a product of primes.
func bigRSA(t *testing.T, bits int) []byte {
	t.Helper()
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	spki, e := x509.MarshalPKIXPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if e != nil {
		t.Fatal("fixture RSA key failed")
	}
	return spki
}

func TestEachCheckRefusesANewPasskey(t *testing.T) {
	p := newSoftPasskey(t, passkeyES256, false)
	p384, e := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if e != nil {
		t.Fatal("fixture key failed")
	}
	p384SPKI, _ := x509.MarshalPKIXPublicKey(p384.Public())
	challenge := randomBytes(t, 32)
	long := bytes.Repeat([]byte{7}, passkeyIDMax+1)
	for name, change := range map[string]func(c *ceremony, in *passkeyCreation){
		"a sign-in's type":  func(c *ceremony, _ *passkeyCreation) { c.kind = "webauthn.get" },
		"another challenge": func(c *ceremony, _ *passkeyCreation) { c.challenge = randomBytes(t, 32) },
		"a padded challenge": func(c *ceremony, _ *passkeyCreation) {
			c.client = map[string]any{"challenge": base64.URLEncoding.EncodeToString(challenge)}
		},
		"no challenge":           func(c *ceremony, _ *passkeyCreation) { c.client = map[string]any{"challenge": nil} },
		"another port":           func(c *ceremony, _ *passkeyCreation) { c.origin = "https://keybash.example.lan:8444" },
		"another host":           func(c *ceremony, _ *passkeyCreation) { c.origin = "https://evil.example.lan:8443" },
		"plain HTTP":             func(c *ceremony, _ *passkeyCreation) { c.origin = "http://keybash.example.lan:8443" },
		"cross origin":           func(c *ceremony, _ *passkeyCreation) { c.client = map[string]any{"crossOrigin": true} },
		"a cross origin of text": func(c *ceremony, _ *passkeyCreation) { c.client = map[string]any{"crossOrigin": "false"} },
		"a top origin":           func(c *ceremony, _ *passkeyCreation) { c.client = map[string]any{"topOrigin": passkeyOrigin} },
		"client data not JSON":   func(c *ceremony, _ *passkeyCreation) { c.clientRaw = []byte("webauthn.create") },
		"client data null":       func(c *ceremony, _ *passkeyCreation) { c.clientRaw = []byte("null") },
		"client data too long": func(c *ceremony, _ *passkeyCreation) {
			c.client = map[string]any{"pad": strings.Repeat("a", passkeyClientMax)}
		},
		"client data not UTF-8":      func(c *ceremony, _ *passkeyCreation) { c.clientRaw = []byte{'{', 0xff, '}'} },
		"the parent domain's hash":   func(c *ceremony, _ *passkeyCreation) { c.rp = "example.lan" },
		"another name's hash":        func(c *ceremony, _ *passkeyCreation) { c.rp = "evil.example.lan" },
		"nobody present":             func(c *ceremony, _ *passkeyCreation) { c.flags &^= passkeyPresent },
		"not verified":               func(c *ceremony, _ *passkeyCreation) { c.flags &^= passkeyVerified },
		"synced without eligibility": func(c *ceremony, _ *passkeyCreation) { c.flags |= passkeyBackedUp },
		"another ID inside":          func(c *ceremony, _ *passkeyCreation) { c.id = randomBytes(t, 32) },
		"an ID too long":             func(c *ceremony, in *passkeyCreation) { c.id, in.ID = long, long },
		"no key after the ID":        func(c *ceremony, _ *passkeyCreation) { c.key = nil },
		"another algorithm":          func(_ *ceremony, in *passkeyCreation) { in.Algorithm = -35 },
		"Ed25519 named for P-256":    func(_ *ceremony, in *passkeyCreation) { in.Algorithm = passkeyEdDSA },
		"RSA named for P-256":        func(_ *ceremony, in *passkeyCreation) { in.Algorithm = passkeyRS256 },
		"a P-384 key":                func(_ *ceremony, in *passkeyCreation) { in.PublicKey = p384SPKI },
		"a short RSA key":            func(_ *ceremony, in *passkeyCreation) { in.PublicKey, in.Algorithm = bigRSA(t, 1024), passkeyRS256 },
		"an RSA key past 4096 bits":  func(_ *ceremony, in *passkeyCreation) { in.PublicKey, in.Algorithm = bigRSA(t, 4104), passkeyRS256 },
		"no key":                     func(_ *ceremony, in *passkeyCreation) { in.PublicKey = nil },
		"a key that is no key":       func(_ *ceremony, in *passkeyCreation) { in.PublicKey = []byte("not a key") },
		"no ID":                      func(_ *ceremony, in *passkeyCreation) { in.ID = nil },
	} {
		c := p.ceremony("webauthn.create", challenge)
		in := passkeyCreation{ID: p.id, PublicKey: p.spki(t), Algorithm: p.alg}
		change(&c, &in)
		c.flags |= passkeyAttested
		in.ClientData, in.AuthData = c.clientData(), c.authData(true)
		if _, e := checkCreation(passkeyOrigin, challenge, in); e == nil {
			t.Fatalf("%s: a new passkey was accepted", name)
		}
	}
	// Without the AT flag there is no key to take; a cut-short ID is no ID.
	c := p.ceremony("webauthn.create", challenge)
	in := p.creation(t, c)
	in.AuthData[32] &^= passkeyAttested
	if _, e := checkCreation(passkeyOrigin, challenge, in); e == nil {
		t.Fatal("authenticator data without a new passkey was accepted")
	}
	in = p.creation(t, c)
	in.AuthData = in.AuthData[:60]
	if _, e := checkCreation(passkeyOrigin, challenge, in); e == nil {
		t.Fatal("cut-short authenticator data was accepted")
	}
	// Under an address there is no relying party, whatever the client says.
	c.origin = "https://192.168.1.10:8443"
	if _, e := checkCreation(c.origin, challenge, p.creation(t, c)); e == nil {
		t.Fatal("a passkey was made under an address")
	}
	// The challenge must be Keybash's own 32 bytes.
	short := challenge[:16]
	if _, e := checkCreation(passkeyOrigin, short, p.creation(t, p.ceremony("webauthn.create", short))); e == nil {
		t.Fatal("a short challenge was accepted")
	}
}

func TestEachCheckRefusesASignature(t *testing.T) {
	p := newSoftPasskey(t, passkeyES256, false)
	challenge, handle := randomBytes(t, 32), randomBytes(t, 32)
	stored, e := checkCreation(passkeyOrigin, challenge, p.creation(t, p.ceremony("webauthn.create", challenge)))
	if e != nil {
		t.Fatal("fixture passkey refused")
	}
	stored.Count = 5
	signed := func(change func(*ceremony)) passkeyAssertion {
		c := p.ceremony("webauthn.get", challenge)
		c.count = 6
		change(&c)
		return p.assertion(t, c, handle) // signed after the change: only the check can refuse it
	}
	refused := func(name string, a passkeyAssertion, s storedPasskey, origin string) {
		t.Helper()
		if _, e := checkAssertion(origin, challenge, handle, s, a); e == nil || errors.Is(e, errPasskeyCounter) {
			t.Fatalf("%s: a signature was accepted (%v)", name, e)
		}
	}
	for name, change := range map[string]func(c *ceremony){
		"a creation's type":          func(c *ceremony) { c.kind = "webauthn.create" },
		"another challenge":          func(c *ceremony) { c.challenge = randomBytes(t, 32) },
		"another origin":             func(c *ceremony) { c.origin = "https://evil.example.lan:8443" },
		"cross origin":               func(c *ceremony) { c.client = map[string]any{"crossOrigin": true} },
		"a top origin":               func(c *ceremony) { c.client = map[string]any{"topOrigin": passkeyOrigin} },
		"another name's hash":        func(c *ceremony) { c.rp = "example.lan" },
		"nobody present":             func(c *ceremony) { c.flags &^= passkeyPresent },
		"not verified":               func(c *ceremony) { c.flags &^= passkeyVerified },
		"now synced":                 func(c *ceremony) { c.flags |= passkeyEligible },
		"synced without eligibility": func(c *ceremony) { c.flags |= passkeyBackedUp },
	} {
		refused(name, signed(change), stored, passkeyOrigin)
	}
	other := newSoftPasskey(t, passkeyES256, false)
	for name, change := range map[string]func(a *passkeyAssertion){
		"another user handle":     func(a *passkeyAssertion) { a.UserHandle = randomBytes(t, 32) },
		"no user handle":          func(a *passkeyAssertion) { a.UserHandle = nil },
		"another credential":      func(a *passkeyAssertion) { a.ID = other.id },
		"no credential":           func(a *passkeyAssertion) { a.ID = nil },
		"no signature":            func(a *passkeyAssertion) { a.Signature = nil },
		"a signature too long":    func(a *passkeyAssertion) { a.Signature = append(a.Signature, 0) },
		"another key's signature": func(a *passkeyAssertion) { a.Signature = other.sign(t, a.AuthData, a.ClientData) },
		"client data changed after signing": func(a *passkeyAssertion) {
			a.ClientData = bytes.Replace(a.ClientData, []byte("browsers"), []byte("Browsers"), 1)
		},
		"authenticator data changed after signing": func(a *passkeyAssertion) { a.AuthData[36]++ },
		"authenticator data cut short":             func(a *passkeyAssertion) { a.AuthData = a.AuthData[:36] },
	} {
		a := signed(func(*ceremony) {})
		change(&a)
		refused(name, a, stored, passkeyOrigin)
	}
	// A stored key that does not parse, or another algorithm on record.
	for name, change := range map[string]func(s *storedPasskey){
		"a damaged key":        func(s *storedPasskey) { s.Key = []byte("damaged") },
		"Ed25519 on record":    func(s *storedPasskey) { s.Alg = passkeyEdDSA },
		"an unknown algorithm": func(s *storedPasskey) { s.Alg = -35 },
	} {
		s := stored
		change(&s)
		refused(name, signed(func(*ceremony) {}), s, passkeyOrigin)
	}
	// Under an address there is no relying party, whatever the client says.
	address := "https://192.168.1.10:8443"
	refused("under an address", signed(func(c *ceremony) { c.origin = address }), stored, address)
	// The same signature, accepted once the changes are undone.
	if _, e := checkAssertion(passkeyOrigin, challenge, handle, stored, signed(func(*ceremony) {})); e != nil {
		t.Fatalf("the unchanged signature was refused: %v", e)
	}
}

func TestACounterThatGoesBackSuggestsACopy(t *testing.T) {
	for _, c := range []struct {
		stored, got uint32
		forward     bool
	}{{0, 0, true}, {0, 1, true}, {5, 6, true}, {5, 5, false}, {5, 4, false}, {5, 0, false}, {1, 0, false}, {0xfffffffe, 0xffffffff, true}} {
		if counterForward(c.stored, c.got) != c.forward {
			t.Fatalf("stored %d, got %d: forward should be %v", c.stored, c.got, c.forward)
		}
	}
	p := newSoftPasskey(t, passkeyEdDSA, false)
	challenge, handle := randomBytes(t, 32), randomBytes(t, 32)
	stored, e := checkCreation(passkeyOrigin, challenge, p.creation(t, p.ceremony("webauthn.create", challenge)))
	if e != nil {
		t.Fatal("fixture passkey refused")
	}
	stored.Count = 9
	c := p.ceremony("webauthn.get", challenge)
	c.count = 9
	// The signature verifies, so the counter is the only reason; a copy's
	// signature is real.
	if count, e := checkAssertion(passkeyOrigin, challenge, handle, stored, p.assertion(t, c, handle)); !errors.Is(e, errPasskeyCounter) || count != 9 {
		t.Fatalf("a counter that stayed was not called a copy: %v", e)
	}
	// A wrong signature with a counter gone back is a plain refusal.
	a := p.assertion(t, c, handle)
	a.Signature = newSoftPasskey(t, passkeyEdDSA, false).sign(t, a.AuthData, a.ClientData)
	if _, e := checkAssertion(passkeyOrigin, challenge, handle, stored, a); e == nil || errors.Is(e, errPasskeyCounter) {
		t.Fatalf("an unverified signature was judged by its counter: %v", e)
	}
}
