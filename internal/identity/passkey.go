package identity

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/denyfirst/keybash/internal/ingress"
)

// Passkeys (ADR 0022) are checked here with the standard library alone. The
// browser hands a new passkey's public key over in SPKI form
// (getPublicKey()) and its authenticator data on its own
// (getAuthenticatorData()), so Keybash never reads the authenticator's CBOR.
// It asks for no attestation and trusts no claim about the device: a new
// passkey proves only that it was added in that person's session.

const (
	passkeyES256 = -7   // ECDSA on P-256 with SHA-256
	passkeyEdDSA = -8   // Ed25519
	passkeyRS256 = -257 // RSA PKCS#1 v1.5 with SHA-256

	passkeyMax          = 10   // per person
	passkeyIDMax        = 1023 // bytes: WebAuthn's own limit on a credential ID
	passkeyKeyMax       = 1024 // bytes of SPKI: a 4096-bit RSA key needs 550
	passkeyRSAMin       = 2048
	passkeyRSAMax       = 4096 // a larger key only slows each check
	passkeyHandleSize   = 32
	passkeyChallengeLen = 32
	passkeyNameMax      = 40   // characters
	passkeyClientMax    = 4096 // bytes of client data
	passkeyAuthMax      = 4096 // bytes of authenticator data
)

// The authenticator data's flags.
const (
	passkeyPresent  = 0x01 // UP: someone touched the device
	passkeyVerified = 0x04 // UV: their PIN, fingerprint or face unlocked it
	passkeyEligible = 0x08 // BE: the passkey may be synced
	passkeyBackedUp = 0x10 // BS: it is synced now
	passkeyAttested = 0x40 // AT: a new passkey's ID and key follow
)

// errPasskeyCounter: a passkey's signature verified, but its counter went
// back, which suggests a copy. It is refused, and the caller records it.
var errPasskeyCounter = errors.New("passkey counter went back")

// storedPasskey is one passkey in its person's sealed account record: the
// public key only, never a private one.
type storedPasskey struct {
	ID     []byte // the credential ID
	Key    []byte // the public key, in canonical SPKI
	Alg    int
	Name   string
	Synced bool   `json:",omitempty"` // backup eligible: kept by a password manager
	Count  uint32 `json:",omitempty"` // the signature counter; synced passkeys keep 0
	Added  int64
	Used   int64 `json:",omitempty"`
}

// passkeyCreation is what the browser returns for a new passkey.
type passkeyCreation struct {
	ID, ClientData, AuthData []byte
	PublicKey                []byte // SPKI
	Algorithm                int
}

// passkeyAssertion is what the browser returns when a passkey signs.
type passkeyAssertion struct {
	ID, ClientData, AuthData, Signature, UserHandle []byte
}

// passkeyRP is the relying party ID for an origin: its host, when that host
// is a DNS name with a dot. A copy reached by its address gets none, since
// browsers refuse passkeys there; and the exact host is used, never a parent
// domain, so a passkey is useless to any other host under it.
func passkeyRP(origin string) (string, bool) {
	u, e := url.Parse(origin)
	if e != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.String() != origin {
		return "", false
	}
	host, _, e := net.SplitHostPort(u.Host)
	if e != nil {
		return "", false
	}
	if _, e := netip.ParseAddr(host); e == nil || !strings.Contains(host, ".") || !ingress.Name(host) {
		return "", false
	}
	return host, true
}

func passkeyAlg(alg int) bool {
	return alg == passkeyES256 || alg == passkeyEdDSA || alg == passkeyRS256
}

// passkeyName is what the person calls a passkey ("Work laptop").
func passkeyName(name string) bool {
	return serverName(name) && utf8.RuneCountInString(name) <= passkeyNameMax
}

// checkClientData: the browser's own record of the request. Unknown fields
// are allowed, as browsers add some; crossOrigin and topOrigin are not.
func checkClientData(raw []byte, kind string, challenge []byte, origin string) error {
	var c struct {
		Type        string `json:"type"`
		Challenge   string `json:"challenge"`
		Origin      string `json:"origin"`
		CrossOrigin bool   `json:"crossOrigin"`
		TopOrigin   string `json:"topOrigin"`
	}
	if len(raw) == 0 || len(raw) > passkeyClientMax || !utf8.Valid(raw) || json.Unmarshal(raw, &c) != nil {
		return errRefused
	}
	got, e := base64.RawURLEncoding.Strict().DecodeString(c.Challenge)
	if e != nil || c.Type != kind || c.Origin != origin || c.CrossOrigin || c.TopOrigin != "" || len(challenge) != passkeyChallengeLen || subtle.ConstantTimeCompare(got, challenge) != 1 {
		return errRefused
	}
	return nil
}

type authenticatorData struct {
	rpHash     []byte
	flags      byte
	count      uint32
	credential []byte // a new passkey's ID
}

// parseAuthData reads the relying party hash, the flags and the counter, and
// for a new passkey (attested) its credential ID, which a key must follow.
func parseAuthData(raw []byte, attested bool) (authenticatorData, error) {
	var d authenticatorData
	if len(raw) < 37 || len(raw) > passkeyAuthMax {
		return d, errRefused
	}
	d.rpHash, d.flags, d.count = raw[:32], raw[32], binary.BigEndian.Uint32(raw[33:37])
	if !attested {
		return d, nil
	}
	// After the counter: the authenticator's 16-byte AAGUID, the ID's length
	// in two bytes, the ID, then its key.
	if d.flags&passkeyAttested == 0 || len(raw) < 55 {
		return d, errRefused
	}
	n := int(binary.BigEndian.Uint16(raw[53:55]))
	if n == 0 || n > passkeyIDMax || len(raw) <= 55+n {
		return d, errRefused
	}
	d.credential = raw[55 : 55+n]
	return d, nil
}

// check: made for this exact name, and both touched and unlocked by the
// person. A passkey cannot be synced without being eligible for it.
func (d authenticatorData) check(rp string) error {
	want := sha256.Sum256([]byte(rp))
	if subtle.ConstantTimeCompare(d.rpHash, want[:]) != 1 || d.flags&passkeyPresent == 0 || d.flags&passkeyVerified == 0 || d.flags&passkeyBackedUp != 0 && d.flags&passkeyEligible == 0 {
		return errRefused
	}
	return nil
}

// passkeyKey parses an SPKI public key for one of the three algorithms, and
// returns it with its canonical encoding.
func passkeyKey(spki []byte, alg int) (crypto.PublicKey, []byte, error) {
	if len(spki) == 0 || len(spki) > passkeyKeyMax {
		return nil, nil, errRefused
	}
	key, e := x509.ParsePKIXPublicKey(spki)
	if e != nil {
		return nil, nil, errRefused
	}
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		if alg != passkeyES256 || k.Curve != elliptic.P256() {
			return nil, nil, errRefused
		}
	case ed25519.PublicKey:
		if alg != passkeyEdDSA {
			return nil, nil, errRefused
		}
	case *rsa.PublicKey:
		if alg != passkeyRS256 || k.N.BitLen() < passkeyRSAMin || k.N.BitLen() > passkeyRSAMax {
			return nil, nil, errRefused
		}
	default:
		return nil, nil, errRefused
	}
	canonical, e := x509.MarshalPKIXPublicKey(key)
	if e != nil {
		return nil, nil, errRefused
	}
	return key, canonical, nil
}

// verifyPasskey checks a signature over the authenticator data and the hash
// of the client data. Each verifier takes only its own exact length: DER for
// ECDSA, the modulus's size for RSA, 64 bytes for Ed25519.
func verifyPasskey(key crypto.PublicKey, alg int, authData, clientData, signature []byte) bool {
	clientHash := sha256.Sum256(clientData)
	signed := append(append(make([]byte, 0, len(authData)+len(clientHash)), authData...), clientHash[:]...)
	digest := sha256.Sum256(signed)
	switch k := key.(type) {
	case *ecdsa.PublicKey:
		return alg == passkeyES256 && ecdsa.VerifyASN1(k, digest[:], signature)
	case ed25519.PublicKey:
		return alg == passkeyEdDSA && ed25519.Verify(k, signed, signature)
	case *rsa.PublicKey:
		return alg == passkeyRS256 && rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], signature) == nil
	}
	return false
}

// checkCreation checks a new passkey made at origin for challenge. The name,
// and when it was added, are the caller's.
func checkCreation(origin string, challenge []byte, c passkeyCreation) (storedPasskey, error) {
	rp, ok := passkeyRP(origin)
	if !ok || checkClientData(c.ClientData, "webauthn.create", challenge, origin) != nil {
		return storedPasskey{}, errRefused
	}
	d, e := parseAuthData(c.AuthData, true)
	if e != nil || d.check(rp) != nil || len(c.ID) == 0 || len(c.ID) > passkeyIDMax || !bytes.Equal(d.credential, c.ID) {
		return storedPasskey{}, errRefused
	}
	_, key, e := passkeyKey(c.PublicKey, c.Algorithm)
	if e != nil {
		return storedPasskey{}, errRefused
	}
	return storedPasskey{ID: bytes.Clone(c.ID), Key: key, Alg: c.Algorithm, Synced: d.flags&passkeyEligible != 0, Count: d.count}, nil
}

// checkAssertion checks that passkey p, of the person with handle, signed
// challenge at origin, and returns its new counter. A counter that went back
// is errPasskeyCounter, and only after the signature verified.
func checkAssertion(origin string, challenge, handle []byte, p storedPasskey, a passkeyAssertion) (uint32, error) {
	rp, ok := passkeyRP(origin)
	if !ok || len(handle) != passkeyHandleSize || subtle.ConstantTimeCompare(a.UserHandle, handle) != 1 || len(a.ID) == 0 || !bytes.Equal(a.ID, p.ID) || checkClientData(a.ClientData, "webauthn.get", challenge, origin) != nil {
		return 0, errRefused
	}
	d, e := parseAuthData(a.AuthData, false)
	// Whether a passkey may be synced is fixed when it is made.
	if e != nil || d.check(rp) != nil || (d.flags&passkeyEligible != 0) != p.Synced {
		return 0, errRefused
	}
	key, _, e := passkeyKey(p.Key, p.Alg)
	if e != nil || !verifyPasskey(key, p.Alg, a.AuthData, a.ClientData, a.Signature) {
		return 0, errRefused
	}
	if !counterForward(p.Count, d.count) {
		return d.count, errPasskeyCounter
	}
	return d.count, nil
}

// counterForward: a counter must grow, unless both the record and the
// passkey keep 0, as synced passkeys do.
func counterForward(stored, got uint32) bool {
	return stored == 0 && got == 0 || got > stored
}
