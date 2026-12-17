package identity

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- x5t is defined as a SHA-1 thumbprint (RFC 7515 4.1.7): a name for the certificate, never a check.
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/oidc"
)

// The client key (ADR 0025, part 2d): Keybash proves its client to the
// provider with a key of its own (private_key_jwt, RFC 7523) instead of a
// secret. The key is made here and sealed in a record of its own; the
// private key never leaves the store and the gateway, which signs each
// assertion and hands the helper only that. The provider is given the
// certificate, or the same public key as a JWK set.
//
// A key made while the provider signs people in with one waits beside it
// (part 2d-2): each exchange tries the new key first, and the one in use
// when the provider refuses it. The first exchange the new key passes makes
// it the key in use, and the one before goes.

const (
	// providerWayKey proves the client with the key.
	providerWayKey = "key"
	// providerKeyBits is the size of every key Keybash makes and reads.
	providerKeyBits = 3072
	// providerKeyYears is how long a certificate is valid.
	providerKeyYears = 2
	// providerKeyBackdate starts a certificate an hour early, for a provider
	// whose clock is a little behind.
	providerKeyBackdate = time.Hour
	// providerAssertionLife is how long an assertion may be used.
	providerAssertionLife = 60 * time.Second
	// providerKeySubject names the certificate at the provider.
	providerKeySubject = "Keybash sign-in"
	// providerKeyRecordMax bounds the key's record.
	providerKeyRecordMax = 16 * 1024
	// providerNextHold is how long a new key the provider refused is not
	// tried again, so that each sign-in does not ask twice.
	providerNextHold = 10 * time.Minute
)

var (
	// providerClientKey is the key in use, or the only key;
	// providerClientKeyNext a new key waiting beside it.
	providerClientKey         = []byte("provider-key")
	providerClientKeySeal     = "provider-key"
	providerClientKeyNext     = []byte("provider-key-next")
	providerClientKeyNextSeal = "provider-key-next"
	// errProviderOtherKey: the key named is not the key saved, or none is.
	errProviderOtherKey = errors.New("not the provider's key")
)

// providerKeyRecord is the key's record: the private key and its
// certificate.
type providerKeyRecord struct {
	Key  []byte `json:"key"`  // PKCS #8
	Cert []byte `json:"cert"` // DER
}

// clientKey is the key as read.
type clientKey struct {
	private *rsa.PrivateKey
	cert    *x509.Certificate
}

// readClientKey reads a record: an RSA key of providerKeyBits with the
// exponent 65537, and a certificate signed with SHA-256 for its public key.
func readClientKey(r providerKeyRecord) (*clientKey, bool) {
	parsed, e := x509.ParsePKCS8PrivateKey(r.Key)
	private, isRSA := parsed.(*rsa.PrivateKey)
	if e != nil || !isRSA || private.N.BitLen() != providerKeyBits || private.E != 65537 {
		return nil, false
	}
	cert, e := x509.ParseCertificate(r.Cert)
	if e != nil || cert.SignatureAlgorithm != x509.SHA256WithRSA {
		return nil, false
	}
	if public, isRSA := cert.PublicKey.(*rsa.PublicKey); !isRSA || !public.Equal(&private.PublicKey) {
		return nil, false
	}
	return &clientKey{private: private, cert: cert}, true
}

// record is the key's record again, to seal under another name.
func (k *clientKey) record() (providerKeyRecord, error) {
	key, e := x509.MarshalPKCS8PrivateKey(k.private)
	return providerKeyRecord{Key: key, Cert: k.cert.Raw}, e
}

// makeClientKey makes a key and a certificate for it, valid for
// providerKeyYears from now.
func makeClientKey(now time.Time) (providerKeyRecord, error) {
	private, e := rsa.GenerateKey(rand.Reader, providerKeyBits)
	if e != nil {
		return providerKeyRecord{}, e
	}
	serial := make([]byte, 16)
	if _, e = rand.Read(serial); e != nil {
		return providerKeyRecord{}, e
	}
	serial[0] |= 0x40 // never zero, and positive (RFC 5280 4.1.2.2)
	serial[0] &= 0x7f
	now = now.UTC().Truncate(time.Second)
	template := &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial),
		Subject:               pkix.Name{CommonName: providerKeySubject},
		NotBefore:             now.Add(-providerKeyBackdate),
		NotAfter:              now.AddDate(providerKeyYears, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    x509.SHA256WithRSA,
	}
	cert, e := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if e != nil {
		return providerKeyRecord{}, e
	}
	key, e := x509.MarshalPKCS8PrivateKey(private)
	if e != nil {
		return providerKeyRecord{}, e
	}
	return providerKeyRecord{Key: key, Cert: cert}, nil
}

// b64 is base64url with no padding, as JOSE writes it.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// id is the key's ID: SHA-256 over its public key as the certificate holds
// it, which is also the ID Keycloak gives a certificate it is handed.
func (k *clientKey) id() string {
	sum := sha256.Sum256(k.cert.RawSubjectPublicKeyInfo)
	return b64(sum[:])
}

// thumbprint is the certificate's SHA-1 thumbprint in hexadecimal, as Entra
// ID shows a certificate it holds.
func (k *clientKey) thumbprint() string {
	sum := sha1.Sum(k.cert.Raw) // #nosec G401 -- a thumbprint names the certificate; nothing is checked with it.
	return strings.ToUpper(hex.EncodeToString(sum[:]))
}

// ends is the day the certificate ends, written 2006-01-02.
func (k *clientKey) ends() string { return k.cert.NotAfter.UTC().Format(time.DateOnly) }

// assertion signs a client assertion for the token endpoint audience: the
// client ID as issuer and subject, a unique ID, and a life of
// providerAssertionLife from now (RFC 7523 3, OpenID Connect Core 9). The
// header names the key three ways, so that each provider finds it: kid, and
// the certificate's thumbprints x5t and x5t#S256.
func (k *clientKey) assertion(clientID, audience string, now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, e := rand.Read(jti); e != nil {
		return "", e
	}
	// Written as a GUID, the form Entra ID asks for.
	jti[6], jti[8] = jti[6]&0x0f|0x40, jti[8]&0x3f|0x80
	sha1Sum, sha256Sum := sha1.Sum(k.cert.Raw), sha256.Sum256(k.cert.Raw) // #nosec G401 -- x5t, as above.
	header, e := json.Marshal(struct {
		Alg     string `json:"alg"`
		Typ     string `json:"typ"`
		Kid     string `json:"kid"`
		X5t     string `json:"x5t"`
		X5tS256 string `json:"x5t#S256"`
	}{oidc.AssertionAlgorithm, "JWT", k.id(), b64(sha1Sum[:]), b64(sha256Sum[:])})
	if e != nil {
		return "", e
	}
	issued := now.Unix()
	claims, e := json.Marshal(struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
		Aud string `json:"aud"`
		Jti string `json:"jti"`
		Iat int64  `json:"iat"`
		Nbf int64  `json:"nbf"`
		Exp int64  `json:"exp"`
	}{clientID, clientID, audience, fmt.Sprintf("%x-%x-%x-%x-%x", jti[:4], jti[4:6], jti[6:8], jti[8:10], jti[10:]),
		issued, issued, issued + int64(providerAssertionLife/time.Second)})
	if e != nil {
		return "", e
	}
	signing := b64(header) + "." + b64(claims)
	digest := sha256.Sum256([]byte(signing))
	signature, e := rsa.SignPKCS1v15(nil, k.private, crypto.SHA256, digest[:])
	if e != nil {
		return "", e
	}
	return signing + "." + b64(signature), nil
}

// providerKeyShown is the key as the card shows it: only what is public.
type providerKeyShown struct {
	// Certificate is the certificate in PEM, to give the provider.
	Certificate string `json:"certificate"`
	// Keys is the same public key as a JWK set, for a provider that takes
	// one instead.
	Keys json.RawMessage `json:"keys"`
	// ID is the key's ID; Thumbprint the certificate's SHA-1 thumbprint.
	ID         string `json:"id"`
	Thumbprint string `json:"thumbprint"`
	// Ends is the day the certificate ends.
	Ends string `json:"ends"`
}

// shown is what the card is told of the key.
func (k *clientKey) shown() providerKeyShown {
	keys, _ := json.Marshal(map[string][]map[string]string{"keys": {{
		"kty": "RSA", "use": "sig", "alg": oidc.AssertionAlgorithm, "kid": k.id(),
		"n": b64(k.private.N.Bytes()), "e": b64(big.NewInt(int64(k.private.E)).Bytes()),
	}}})
	return providerKeyShown{
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: k.cert.Raw})),
		Keys:        keys, ID: k.id(), Thumbprint: k.thumbprint(), Ends: k.ends(),
	}
}
