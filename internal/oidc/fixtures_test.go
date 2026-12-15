package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

// What the tests' provider is, and when they run.
const (
	issuer = "https://login.example.com/tenant/v2.0"
	client = "keybash-client"
	nonce  = "n-0S6_WzA2Mj"
)

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func expect() Expect { return Expect{Issuer: issuer, ClientID: client, Nonce: nonce, Now: now} }

// The tests' keys, made once.
var testKeys = sync.OnceValue(func() (k struct {
	rsa, otherRSA *rsa.PrivateKey
	ec            *ecdsa.PrivateKey
	ed            ed25519.PrivateKey
}) {
	var err error
	if k.rsa, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		panic(err)
	}
	if k.otherRSA, err = rsa.GenerateKey(rand.Reader, 2048); err != nil {
		panic(err)
	}
	if k.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		panic(err)
	}
	if _, k.ed, err = ed25519.GenerateKey(rand.Reader); err != nil {
		panic(err)
	}
	return k
})

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// noncanonical writes s with a padding bit of its last character set: the
// same bytes to a lax decoder, refused by a strict one.
func noncanonical(s string) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	i := strings.IndexByte(alphabet, s[len(s)-1])
	return s[:len(s)-1] + string(alphabet[i^1])
}

// jwkOf writes a public key as a JWK, with kid, alg and use when given.
func jwkOf(public crypto.PublicKey, kid, alg, use string) map[string]any {
	j := map[string]any{}
	switch k := public.(type) {
	case *rsa.PublicKey:
		j["kty"], j["n"], j["e"] = "RSA", b64(k.N.Bytes()), b64(big.NewInt(int64(k.E)).Bytes())
	case *ecdsa.PublicKey:
		raw, err := k.Bytes()
		if err != nil {
			panic(err)
		}
		j["kty"], j["crv"], j["x"], j["y"] = "EC", "P-256", b64(raw[1:33]), b64(raw[33:])
	case ed25519.PublicKey:
		j["kty"], j["crv"], j["x"] = "OKP", "Ed25519", b64(k)
	}
	for name, value := range map[string]string{"kid": kid, "alg": alg, "use": use} {
		if value != "" {
			j[name] = value
		}
	}
	return j
}

// keySet writes keys as a JWK set.
func keySet(keys ...map[string]any) []byte {
	b, err := json.Marshal(map[string]any{"keys": keys})
	if err != nil {
		panic(err)
	}
	return b
}

// standardKeys are one key of each kind, named a (RSA), b (P-256) and c
// (Ed25519), read for every algorithm.
func standardKeys(t *testing.T) Keys {
	t.Helper()
	k := testKeys()
	keys, err := ReadKeys(keySet(jwkOf(&k.rsa.PublicKey, "a", "", "sig"), jwkOf(&k.ec.PublicKey, "b", "ES256", ""), jwkOf(k.ed.Public(), "c", "", "")), Algorithms)
	if err != nil || keys.Len() != 3 {
		t.Fatalf("standard keys: %d %v", keys.Len(), err)
	}
	return keys
}

// claims are a valid token's claims; tests change one at a time.
func claims() map[string]any {
	return map[string]any{
		"iss": issuer, "aud": client, "sub": "248289761001", "nonce": nonce,
		"exp": now.Add(5 * time.Minute).Unix(), "iat": now.Add(-30 * time.Second).Unix(),
		"preferred_username": "ada@example.com", "email": "ada@example.com", "email_verified": true,
	}
}

func marshal(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// signature signs signed with alg and private as RFC 7518 says: RSA PKCS #1
// v1.5 or PSS (salt of the hash's length) with SHA-256, ECDSA P-256 as r and
// s of 32 bytes each, Ed25519.
func signature(alg string, private crypto.Signer, signed []byte) []byte {
	digest := sha256.Sum256(signed)
	var sig []byte
	var err error
	switch k := private.(type) {
	case *rsa.PrivateKey:
		if alg == "PS256" {
			sig, err = rsa.SignPSS(rand.Reader, k, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
		} else {
			sig, err = rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, digest[:])
		}
	case *ecdsa.PrivateKey:
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, k, digest[:])
		if err == nil {
			sig = append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		}
	case ed25519.PrivateKey:
		sig = ed25519.Sign(k, signed)
	}
	if err != nil {
		panic(err)
	}
	return sig
}

// signRaw makes a token of a header and payload as given, signed by private.
func signRaw(alg string, private crypto.Signer, header, payload []byte) string {
	signed := b64(header) + "." + b64(payload)
	return signed + "." + b64(signature(alg, private, []byte(signed)))
}

// sign makes a token with header {"alg", "kid", "typ": "JWT"} plus extra.
func sign(alg, kid string, private crypto.Signer, c map[string]any, extra map[string]any) string {
	h := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		h["kid"] = kid
	}
	for name, value := range extra {
		if value == nil {
			delete(h, name)
		} else {
			h[name] = value
		}
	}
	return signRaw(alg, private, marshal(h), marshal(c))
}
