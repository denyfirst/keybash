package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"slices"

	"github.com/denyfirst/keybash/internal/provider"
)

// The bounds of a key set and of the keys Keybash uses.
const (
	maxKeys    = 64
	maxKeyID   = 255
	rsaMinBits = 2048
	rsaMaxBits = 4096
)

// Keys are the provider's usable signing keys.
type Keys struct {
	keys []signingKey
}

// Len is how many usable signing keys there are.
func (k Keys) Len() int { return len(k.keys) }

// signingKey is one public key and the algorithms it may verify.
type signingKey struct {
	id         string           // kid, "" when the key names none
	public     crypto.PublicKey // *rsa.PublicKey, *ecdsa.PublicKey (P-256) or ed25519.PublicKey
	algorithms []string         // of Algorithms
}

// jwk is one key of a set, as RFC 7517 and RFC 7518 write it.
type jwk struct {
	Kty, Use, Alg, Kid string
	N, E               string // RSA
	Crv, X, Y          string // EC and OKP
}

// readJWK reads one key of a set by its members' exact names.
func readJWK(raw json.RawMessage) (jwk, bool) {
	m, ok := object(raw)
	var j jwk
	return j, ok && read(m, "kty", &j.Kty) && read(m, "use", &j.Use) && read(m, "alg", &j.Alg) && read(m, "kid", &j.Kid) &&
		read(m, "n", &j.N) && read(m, "e", &j.E) && read(m, "crv", &j.Crv) && read(m, "x", &j.X) && read(m, "y", &j.Y)
}

// ReadKeys reads a provider's key set and keeps the keys usable for one of
// algorithms (a Provider's): signing keys ("use" absent or "sig") of the
// right type, an RSA modulus of 2048 to 4096 bits, P-256 or Ed25519, with no
// "alg" or one that fits. Keys of other kinds, or that do not read, are
// passed over, not refused; ErrNoKey when none is left.
func ReadKeys(set []byte, algorithms []string) (Keys, error) {
	if len(set) > provider.MaxDocument {
		return Keys{}, ErrUnreadable
	}
	members, ok := object(set)
	var entries []json.RawMessage
	if !ok || !read(members, "keys", &entries) || entries == nil || len(entries) > maxKeys {
		return Keys{}, ErrUnreadable
	}
	var out Keys
	for _, raw := range entries {
		j, ok := readJWK(raw)
		if !ok {
			continue
		}
		if k, ok := j.signingKey(algorithms); ok {
			out.keys = append(out.keys, k)
		}
	}
	if len(out.keys) == 0 {
		return Keys{}, ErrNoKey
	}
	return out, nil
}

// signingKey is the key j holds, with the algorithms of want it may verify,
// when it is a usable signing key.
func (j jwk) signingKey(want []string) (signingKey, bool) {
	if j.Use != "" && j.Use != "sig" || len(j.Kid) > maxKeyID {
		return signingKey{}, false
	}
	var public crypto.PublicKey
	var fits []string
	switch {
	case j.Kty == "RSA":
		if k := j.rsa(); k != nil {
			public, fits = k, []string{"RS256", "PS256"}
		}
	case j.Kty == "EC" && j.Crv == "P-256":
		if k := j.p256(); k != nil {
			public, fits = k, []string{"ES256"}
		}
	case j.Kty == "OKP" && j.Crv == "Ed25519":
		if k := j.ed25519(); k != nil {
			public, fits = k, []string{"EdDSA"}
		}
	}
	if public == nil {
		return signingKey{}, false
	}
	k := signingKey{id: j.Kid, public: public}
	for _, alg := range fits {
		if (j.Alg == "" || j.Alg == alg) && slices.Contains(want, alg) && slices.Contains(Algorithms, alg) {
			k.algorithms = append(k.algorithms, alg)
		}
	}
	return k, len(k.algorithms) > 0
}

// unbase64 decodes one value of a key: base64url without padding, strictly.
func unbase64(s string) ([]byte, bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil && len(b) > 0
}

// rsa is the RSA key, or nil: a modulus of 2048 to 4096 bits and an odd
// public exponent of at least 65537 that fits in 31 bits, each with no
// leading zero byte.
func (j jwk) rsa() *rsa.PublicKey {
	n, okN := unbase64(j.N)
	e, okE := unbase64(j.E)
	if !okN || !okE || n[0] == 0 || e[0] == 0 || len(e) > 4 {
		return nil
	}
	modulus := new(big.Int).SetBytes(n)
	if modulus.BitLen() < rsaMinBits || modulus.BitLen() > rsaMaxBits {
		return nil
	}
	x := new(big.Int).SetBytes(e).Int64() // four bytes at most
	if x < 65537 || x > 1<<31-1 || x%2 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: modulus, E: int(x)}
}

// p256 is the P-256 key, or nil: two coordinates of 32 bytes each, a point
// on the curve.
func (j jwk) p256() *ecdsa.PublicKey {
	x, okX := unbase64(j.X)
	y, okY := unbase64(j.Y)
	if !okX || !okY || len(x) != 32 || len(y) != 32 {
		return nil
	}
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, x...), y...))
	if err != nil {
		return nil
	}
	return k
}

// ed25519 is the Ed25519 key, or nil: 32 bytes.
func (j jwk) ed25519() ed25519.PublicKey {
	x, ok := unbase64(j.X)
	if !ok || len(x) != ed25519.PublicKeySize || j.Y != "" {
		return nil
	}
	return ed25519.PublicKey(x)
}
