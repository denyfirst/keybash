package oidc

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/provider"
)

// The fuzz tests feed each reader what a provider, or someone in its place,
// could send. Their seeds run with every go test; `go test -fuzz` searches
// further. Whatever arrives, a reader never panics, answers only with its
// own errors, and takes only what the checks allow.

// FuzzCheckIDToken: a token is taken only when its signed part is one of
// the good tokens the tests signed, and then only for their claims.
func FuzzCheckIDToken(f *testing.F) {
	k := testKeys()
	keys := standardKeys(f)
	good := map[string]bool{}
	for _, token := range []string{
		sign("RS256", "a", k.rsa, claims(), nil),
		sign("PS256", "a", k.rsa, claims(), nil),
		sign("ES256", "b", k.ec, claims(), nil),
		sign("EdDSA", "c", k.ed, claims(), nil),
		sign("EdDSA", "", k.ed, claims(), nil),
	} {
		f.Add(token)
		good[token[:strings.LastIndexByte(token, '.')]] = true
	}
	// Signed by the right key, but wrong: each must be refused.
	for _, change := range []map[string]any{
		{"iss": "https://login.example.com/other/v2.0"}, {"aud": "another-client"}, {"nonce": "n-other"},
		{"exp": now.Add(-2 * time.Minute).Unix()}, {"iat": now.Add(-11 * time.Minute).Unix()},
		{"nbf": now.Add(2 * time.Minute).Unix()}, {"sub": "248289761001\n"},
	} {
		c := claims()
		for name, value := range change {
			c[name] = value
		}
		f.Add(sign("ES256", "b", k.ec, c, nil))
	}
	// Changed after signing, and not signed at all.
	token := sign("RS256", "a", k.rsa, claims(), nil)
	parts := strings.Split(token, ".")
	other := claims()
	other["sub"] = "someone-else"
	f.Add(parts[0] + "." + b64(marshal(other)) + "." + parts[2])
	f.Add(b64([]byte(`{"alg":"none","typ":"JWT"}`)) + "." + parts[1] + ".")
	f.Add(b64([]byte(`{"alg":"HS256","kid":"a"}`)) + "." + parts[1] + "." + parts[2])
	for _, seed := range []string{"", ".", "..", "a.b.c", "e30.e30.", "eyJhbGciOiJub25lIn0.e30.", strings.Repeat(".", 64)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, token string) {
		got, err := CheckIDToken(token, keys, expect())
		if err != nil {
			if !errors.Is(err, ErrToken) && !errors.Is(err, ErrUnknownKey) {
				t.Fatalf("an error that is not the reader's: %v", err)
			}
			return
		}
		if !good[token[:strings.LastIndexByte(token, '.')]] {
			t.Fatalf("took a token that is not one of the good ones: %q", token)
		}
		if got.Subject != "248289761001" || got.Username != "ada@example.com" || got.Email != "ada@example.com" || !got.EmailVerified {
			t.Fatalf("took other claims: %+v", got)
		}
	})
}

// FuzzReadKeys: keys are read only as signing keys of the kinds Keybash
// accepts, within their bounds, for the algorithms asked for.
func FuzzReadKeys(f *testing.F) {
	k := testKeys()
	f.Add(keySet(jwkOf(&k.rsa.PublicKey, "a", "", "sig"), jwkOf(&k.ec.PublicKey, "b", "ES256", ""), jwkOf(k.ed.Public(), "c", "", "")))
	f.Add(keySet(jwkOf(&k.rsa.PublicKey, "a", "PS256", "enc")))
	f.Add(keySet(map[string]any{"kty": "EC", "crv": "P-384", "x": "AA", "y": "AA"}, map[string]any{"kty": "oct", "k": "AAAA"}))
	// Keys that must each be passed over.
	thirtyTwo := b64([]byte(strings.Repeat("\x01", 32)))
	f.Add(keySet(
		map[string]any{"kty": "RSA", "n": modulus(1024), "e": "AQAB"},
		map[string]any{"kty": "RSA", "n": modulus(4097), "e": "AQAB"},
		map[string]any{"kty": "RSA", "n": modulus(2048), "e": "Aw"},
		map[string]any{"kty": "RSA", "n": modulus(2048), "e": "AQAC"},
		map[string]any{"kty": "EC", "crv": "P-256", "x": thirtyTwo, "y": thirtyTwo},
		map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64([]byte(strings.Repeat("\x01", 31)))},
		map[string]any{"kty": "OKP", "crv": "Ed25519", "x": thirtyTwo, "y": thirtyTwo},
		jwkOf(&k.ec.PublicKey, "e", "RS256", ""),
	))
	for _, seed := range []string{"", "{}", `{"keys":[]}`, `{"keys":[{}]}`, `{"keys":7}`, `{"keys":[{"kty":"RSA","n":"","e":"AQAB"}]}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, set []byte) {
		keys, err := ReadKeys(set, Algorithms)
		if err != nil {
			if !errors.Is(err, ErrUnreadable) && !errors.Is(err, ErrNoKey) || keys.Len() != 0 {
				t.Fatalf("an error that is not the reader's, or keys with an error: %v", err)
			}
			return
		}
		if keys.Len() == 0 || keys.Len() > maxKeys {
			t.Fatalf("%d keys", keys.Len())
		}
		for _, key := range keys.keys {
			if len(key.id) > maxKeyID || len(key.algorithms) == 0 {
				t.Fatalf("key %q for %v", key.id, key.algorithms)
			}
			for _, alg := range key.algorithms {
				if !slices.Contains(Algorithms, alg) {
					t.Fatalf("an algorithm not asked for: %s", alg)
				}
			}
			switch public := key.public.(type) {
			case *rsa.PublicKey:
				if bits := public.N.BitLen(); bits < 2048 || bits > 4096 || public.E < 65537 || public.E > 1<<31-1 || public.E%2 == 0 || !onlyFor(key.algorithms, "RS256", "PS256") {
					t.Fatalf("an RSA key of %d bits, exponent %d, for %v", bits, public.E, key.algorithms)
				}
			case *ecdsa.PublicKey:
				if public.Curve != elliptic.P256() || !onlyFor(key.algorithms, "ES256") {
					t.Fatalf("an EC key on %v for %v", public.Curve.Params().Name, key.algorithms)
				}
				if _, err := public.Bytes(); err != nil {
					t.Fatalf("an EC key off its curve: %v", err)
				}
			case ed25519.PublicKey:
				if len(public) != ed25519.PublicKeySize || !onlyFor(key.algorithms, "EdDSA") {
					t.Fatalf("an Ed25519 key of %d bytes for %v", len(public), key.algorithms)
				}
			default:
				t.Fatalf("a key of type %T", key.public)
			}
		}
	})
}

func onlyFor(algorithms []string, allowed ...string) bool {
	for _, alg := range algorithms {
		if !slices.Contains(allowed, alg) {
			return false
		}
	}
	return true
}

// FuzzReadDiscovery: a document is read only for its own issuer, with the
// endpoints Keybash uses reachable by the helper, and only what Keybash
// accepts kept, in its own order.
func FuzzReadDiscovery(f *testing.F) {
	f.Add(marshal(document()))
	full := document()
	full["token_endpoint_auth_methods_supported"] = []string{"client_secret_post", "private_key_jwt", "tls_client_auth"}
	full["id_token_signing_alg_values_supported"] = []string{"HS256", "EdDSA", "RS256", "none"}
	full["authorization_response_iss_parameter_supported"] = true
	f.Add(marshal(full))
	// Documents that must each be refused.
	for name, value := range map[string]string{
		"issuer":                 issuer + "/",
		"jwks_uri":               "http://login.example.com/tenant/discovery/v2.0/keys",
		"token_endpoint":         "https://10.0.0.1/token",
		"authorization_endpoint": "https://127.0.0.1/authorize",
		"userinfo_endpoint":      "http://graph.example.com/oidc/userinfo",
	} {
		bad := document()
		bad[name] = value
		f.Add(marshal(bad))
	}
	for _, seed := range []string{"", "{}", "[]", `{"issuer":"` + issuer + `"}`, `{"issuer":"` + issuer + `","issuer":"` + issuer + `"}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, document []byte) {
		p, err := ReadDiscovery(document, issuer)
		if err != nil {
			for _, own := range []error{ErrUnreadable, ErrOtherIssuer, ErrEndpoint, ErrNoAlgorithm, ErrNoClientAuth} {
				if errors.Is(err, own) {
					return
				}
			}
			t.Fatalf("an error that is not the reader's: %v", err)
		}
		if p.Issuer != issuer {
			t.Fatalf("read for %q", p.Issuer)
		}
		for _, used := range []string{p.Authorization, p.Token, p.Keys} {
			if _, _, ok := provider.Target(used); !ok {
				t.Fatalf("an endpoint the helper does not reach: %q", used)
			}
		}
		if !keptInOrder(p.Algorithms, Algorithms) || !keptInOrder(p.AuthMethods, ClientAuth) {
			t.Fatalf("kept %v and %v", p.Algorithms, p.AuthMethods)
		}
	})
}

// keptInOrder: at least one of known, each once, in known's order.
func keptInOrder(list, known []string) bool {
	last := -1
	for _, item := range list {
		i := slices.Index(known, item)
		if i <= last {
			return false
		}
		last = i
	}
	return len(list) > 0
}
