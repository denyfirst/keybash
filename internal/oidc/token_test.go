package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Each algorithm with its key signs a token that is accepted, and what
// Keybash reads of it comes back.
func TestAnIDTokenIsAcceptedForEachAlgorithm(t *testing.T) {
	k := testKeys()
	keys := standardKeys(t)
	for _, c := range []struct {
		alg, kid string
		private  crypto.Signer
	}{
		{"RS256", "a", k.rsa}, {"PS256", "a", k.rsa}, {"ES256", "b", k.ec}, {"EdDSA", "c", k.ed},
	} {
		got, err := CheckIDToken(sign(c.alg, c.kid, c.private, claims(), nil), keys, expect())
		if err != nil || got != (Claims{Subject: "248289761001", Username: "ada@example.com", Email: "ada@example.com", EmailVerified: true}) {
			t.Errorf("%s: %+v %v", c.alg, got, err)
		}
	}
}

func TestAnIDTokenIsCheckedClaimByClaim(t *testing.T) {
	k := testKeys()
	keys := standardKeys(t)
	at := func(d time.Duration) int64 { return now.Add(d).Unix() }
	check := func(c map[string]any, want Expect) error {
		_, err := CheckIDToken(sign("RS256", "a", k.rsa, c, nil), keys, want)
		return err
	}
	for _, c := range []struct {
		name     string
		change   map[string]any // nil removes the claim
		accepted bool
	}{
		{"another issuer", map[string]any{"iss": "https://login.example.com/other/v2.0"}, false},
		{"the issuer with a slash more", map[string]any{"iss": issuer + "/"}, false},
		{"Google's short issuer elsewhere", map[string]any{"iss": "accounts.google.com"}, false},
		{"no issuer", map[string]any{"iss": nil}, false},
		{"another audience", map[string]any{"aud": "another-client"}, false},
		{"no audience", map[string]any{"aud": nil}, false},
		{"the client in a list of one", map[string]any{"aud": []string{client}}, true},
		{"the client among two, no azp", map[string]any{"aud": []string{client, "another-client"}}, false},
		{"the client among two, azp the client", map[string]any{"aud": []string{client, "another-client"}, "azp": client}, true},
		{"the client among two, azp another", map[string]any{"aud": []string{client, "another-client"}, "azp": "another-client"}, false},
		{"azp another with one audience", map[string]any{"azp": "another-client"}, false},
		{"azp the client with one audience", map[string]any{"azp": client}, true},
		{"an empty list of audiences", map[string]any{"aud": []string{}}, false},
		{"seventeen audiences", map[string]any{"aud": append([]string{client}, strings.Split(strings.Repeat("x,", 15)+"x", ",")...), "azp": client}, false},
		{"an audience not text", map[string]any{"aud": 7}, false},
		{"expired two minutes ago", map[string]any{"exp": at(-2 * time.Minute)}, false},
		{"expired half a minute ago", map[string]any{"exp": at(-30 * time.Second)}, true},
		{"no expiry", map[string]any{"exp": nil}, false},
		{"an expiry as text", map[string]any{"exp": "1797336000"}, false},
		{"a negative expiry", map[string]any{"exp": -1}, false},
		{"an expiry in fractions", map[string]any{"exp": float64(at(5*time.Minute)) + 0.5}, true},
		{"an expiry past the year 5000", map[string]any{"exp": int64(95617584001)}, false},
		{"issued two minutes ahead", map[string]any{"iat": at(2 * time.Minute)}, false},
		{"issued half a minute ahead", map[string]any{"iat": at(30 * time.Second)}, true},
		{"issued eleven minutes ago", map[string]any{"iat": at(-11 * time.Minute)}, false},
		{"issued nine minutes ago", map[string]any{"iat": at(-9 * time.Minute)}, true},
		{"no issue time", map[string]any{"iat": nil}, false},
		{"valid from two minutes ahead", map[string]any{"nbf": at(2 * time.Minute)}, false},
		{"valid from a minute and a second ahead", map[string]any{"nbf": at(time.Minute + time.Second)}, false},
		{"valid from a minute ahead", map[string]any{"nbf": at(time.Minute)}, true},
		{"valid from a minute ago", map[string]any{"nbf": at(-time.Minute)}, true},
		{"valid from as text", map[string]any{"nbf": strconv.FormatInt(at(-time.Minute), 10)}, false},
		{"valid from a negative time", map[string]any{"nbf": -1}, false},
		{"valid from past the year 5000", map[string]any{"nbf": int64(95617584001)}, false},
		{"valid from null", map[string]any{"nbf": json.RawMessage("null")}, false},
		{"another nonce", map[string]any{"nonce": "n-other"}, false},
		{"no nonce", map[string]any{"nonce": nil}, false},
		{"a nonce not text", map[string]any{"nonce": 7}, false},
		{"no subject", map[string]any{"sub": nil}, false},
		{"an empty subject", map[string]any{"sub": ""}, false},
		{"a subject of 256 bytes", map[string]any{"sub": strings.Repeat("s", 256)}, false},
		{"a subject of 255 bytes", map[string]any{"sub": strings.Repeat("s", 255)}, true},
		{"a subject with a line break", map[string]any{"sub": "248289761001\n"}, false},
		{"a subject beyond ASCII", map[string]any{"sub": "248289761001é"}, false},
		{"a subject not text", map[string]any{"sub": 248289761001}, false},
	} {
		next := claims()
		for name, value := range c.change {
			if value == nil {
				delete(next, name)
			} else {
				next[name] = value
			}
		}
		if err := check(next, expect()); (err == nil) != c.accepted {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Google writes its issuer both ways, and is taken both ways.
	google := expect()
	google.Issuer = googleIssuer
	for _, iss := range []string{googleIssuer, "accounts.google.com"} {
		next := claims()
		next["iss"], next["hd"] = iss, "example.com"
		got, err := CheckIDToken(sign("RS256", "a", k.rsa, next, nil), keys, google)
		if err != nil || got.Domain != "example.com" {
			t.Errorf("Google's %s: %+v %v", iss, got, err)
		}
	}
	// Every expectation is needed, even by a token that matches it empty.
	for name, change := range map[string]func(*Expect, map[string]any){
		"no issuer": func(e *Expect, c map[string]any) { e.Issuer, c["iss"] = "", "" },
		"no client": func(e *Expect, c map[string]any) { e.ClientID, c["aud"] = "", "" },
		"no nonce":  func(e *Expect, c map[string]any) { e.Nonce, c["nonce"] = "", "" },
		"no time":   func(e *Expect, c map[string]any) { e.Now, c["exp"], c["iat"] = time.Time{}, 60, 0 },
	} {
		want, next := expect(), claims()
		change(&want, next)
		if check(next, want) == nil {
			t.Errorf("%s: taken", name)
		}
	}
}

// verify takes each key only for its own algorithm, whatever picked it.
func TestEachKeyVerifiesOnlyItsOwnAlgorithm(t *testing.T) {
	k := testKeys()
	signed := []byte("header.payload")
	for _, c := range []struct {
		alg     string
		private crypto.Signer
		public  crypto.PublicKey
	}{
		{"RS256", k.rsa, &k.rsa.PublicKey}, {"PS256", k.rsa, &k.rsa.PublicKey}, {"ES256", k.ec, &k.ec.PublicKey}, {"EdDSA", k.ed, k.ed.Public()},
	} {
		sig := signature(c.alg, c.private, signed)
		for _, alg := range append(Algorithms, "HS256", "none", "") {
			if got := verify(c.public, alg, signed, sig); got != (alg == c.alg) {
				t.Errorf("a %s signature checked as %q: %v", c.alg, alg, got)
			}
		}
	}
}

// The names read for linking are kept only as short lines of text; they
// never refuse a token.
func TestTheNamesForLinkingAreShortLinesOfText(t *testing.T) {
	k := testKeys()
	keys := standardKeys(t)
	for _, c := range []struct {
		name   string
		change map[string]any
		want   Claims
	}{
		{"verified as text", map[string]any{"email_verified": "true"}, Claims{Username: "ada@example.com", Email: "ada@example.com", EmailVerified: true}},
		{"not verified", map[string]any{"email_verified": false}, Claims{Username: "ada@example.com", Email: "ada@example.com"}},
		{"verified as a number", map[string]any{"email_verified": 1}, Claims{Username: "ada@example.com", Email: "ada@example.com"}},
		{"a name too long", map[string]any{"preferred_username": strings.Repeat("a", 256)}, Claims{Email: "ada@example.com", EmailVerified: true}},
		{"a line break in the address", map[string]any{"email": "ada@example.com\nbcc"}, Claims{Username: "ada@example.com", EmailVerified: true}},
		{"a name not text", map[string]any{"preferred_username": []string{"ada"}}, Claims{Email: "ada@example.com", EmailVerified: true}},
		{"no names", map[string]any{"preferred_username": nil, "email": nil, "email_verified": nil}, Claims{}},
	} {
		next := claims()
		for name, value := range c.change {
			if value == nil {
				delete(next, name)
			} else {
				next[name] = value
			}
		}
		c.want.Subject = "248289761001"
		if got, err := CheckIDToken(sign("RS256", "a", k.rsa, next, nil), keys, expect()); err != nil || got != c.want {
			t.Errorf("%s: %+v %v", c.name, got, err)
		}
	}
}

func TestAnIDTokenNeedsItsOwnKeyAndAlgorithm(t *testing.T) {
	k := testKeys()
	keys := standardKeys(t)
	valid := sign("RS256", "a", k.rsa, claims(), nil)
	parts := strings.Split(valid, ".")
	hmacToken := func(secret []byte) string {
		signed := b64(marshal(map[string]any{"alg": "HS256", "kid": "a"})) + "." + parts[1]
		mac := hmac.New(sha256.New, secret)
		mac.Write([]byte(signed))
		return signed + "." + b64(mac.Sum(nil))
	}
	ecDER := func() string {
		signed := b64(marshal(map[string]any{"alg": "ES256", "kid": "b"})) + "." + parts[1]
		digest := sha256.Sum256([]byte(signed))
		der, err := ecdsa.SignASN1(rand.Reader, k.ec, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return signed + "." + b64(der)
	}
	psAnySalt := func() string {
		signed := b64(marshal(map[string]any{"alg": "PS256", "kid": "a"})) + "." + parts[1]
		digest := sha256.Sum256([]byte(signed))
		sig, err := rsa.SignPSS(rand.Reader, k.rsa, crypto.SHA256, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		if err != nil {
			t.Fatal(err)
		}
		return signed + "." + b64(sig)
	}
	es256 := strings.Split(sign("ES256", "b", k.ec, claims(), nil), ".")
	es256Sig, _ := unbase64(es256[2])
	zeroMore := es256[0] + "." + es256[1] + "." + b64(append(append(append([]byte{}, es256Sig[:32]...), 0), es256Sig[32:]...))
	tampered := func() string {
		next := claims()
		next["sub"] = "someone-else"
		return parts[0] + "." + b64(marshal(next)) + "." + parts[2]
	}
	big := claims()
	big["pad"] = strings.Repeat("p", 16<<10)
	oneKey, err := ReadKeys(keySet(jwkOf(&k.rsa.PublicKey, "", "", "")), Algorithms)
	if err != nil {
		t.Fatal(err)
	}
	twoKeys, err := ReadKeys(keySet(jwkOf(&k.rsa.PublicKey, "", "", ""), jwkOf(&k.otherRSA.PublicKey, "", "", "")), Algorithms)
	if err != nil {
		t.Fatal(err)
	}
	psOnly, err := ReadKeys(keySet(jwkOf(&k.rsa.PublicKey, "a", "PS256", "")), Algorithms)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		token string
		keys  Keys
		want  error // nil: accepted
	}{
		{"the valid token", valid, keys, nil},
		{"alg none", b64(marshal(map[string]any{"alg": "none"})) + "." + parts[1] + ".", keys, ErrToken},
		{"HS256 keyed with the RSA key's modulus", hmacToken(k.rsa.N.Bytes()), keys, ErrToken},
		{"HS256 keyed with the key as written", hmacToken([]byte(b64(k.rsa.N.Bytes()))), keys, ErrToken},
		{"RS256 naming the P-256 key", sign("RS256", "b", k.rsa, claims(), nil), keys, ErrToken},
		{"ES256 naming the RSA key", sign("ES256", "a", k.ec, claims(), nil), keys, ErrToken},
		{"EdDSA naming the P-256 key", sign("EdDSA", "b", k.ed, claims(), nil), keys, ErrToken},
		{"a key the set lacks", sign("RS256", "z", k.rsa, claims(), nil), keys, ErrUnknownKey},
		{"alg none naming a key the set lacks", b64(marshal(map[string]any{"alg": "none", "kid": "z"})) + "." + parts[1] + ".", keys, ErrToken},
		{"RS512 naming a key the set lacks", sign("RS256", "z", k.rsa, claims(), map[string]any{"alg": "RS512"}), keys, ErrToken},
		{"signed by another key under its name", sign("RS256", "a", k.otherRSA, claims(), nil), keys, ErrToken},
		{"no kid and one key", sign("RS256", "", k.rsa, claims(), nil), oneKey, nil},
		{"no kid and two keys", sign("RS256", "", k.rsa, claims(), nil), twoKeys, ErrToken},
		{"RS256 by a key for PS256", sign("RS256", "a", k.rsa, claims(), nil), psOnly, ErrToken},
		{"PS256 by a key for PS256", sign("PS256", "a", k.rsa, claims(), nil), psOnly, nil},
		{"a crit header", sign("RS256", "a", k.rsa, claims(), map[string]any{"crit": []string{"exp"}, "exp": 1}), keys, ErrToken},
		{"an access token's typ", sign("RS256", "a", k.rsa, claims(), map[string]any{"typ": "at+jwt"}), keys, ErrToken},
		{"typ in lower case", sign("RS256", "a", k.rsa, claims(), map[string]any{"typ": "jwt"}), keys, nil},
		{"no typ", sign("RS256", "a", k.rsa, claims(), map[string]any{"typ": nil}), keys, nil},
		{"a kid too long", sign("RS256", strings.Repeat("k", 256), k.rsa, claims(), nil), keys, ErrToken},
		{"a header too long", sign("RS256", "a", k.rsa, claims(), map[string]any{"x": strings.Repeat("h", 2048)}), keys, ErrToken},
		{"claims changed after signing", tampered(), keys, ErrToken},
		{"ES256 signed in DER", ecDER(), keys, ErrToken},
		{"ES256 with a zero byte more", zeroMore, keys, ErrToken},
		{"the valid ES256 token", strings.Join(es256, "."), keys, nil},
		{"a signature not canonical", parts[0] + "." + parts[1] + "." + noncanonical(parts[2]), keys, ErrToken},
		{"PS256 with the longest salt", psAnySalt(), keys, ErrToken},
		{"four parts", valid + ".x", keys, ErrToken},
		{"two parts", parts[0] + "." + parts[1], keys, ErrToken},
		{"padded", valid + "=", keys, ErrToken},
		{"no signature", parts[0] + "." + parts[1] + ".", keys, ErrToken},
		{"larger than 16 KiB", sign("RS256", "a", k.rsa, big, nil), keys, ErrToken},
		{"a header not JSON", b64([]byte("{")) + "." + parts[1] + "." + parts[2], keys, ErrToken},
		{"an unknown algorithm", sign("RS256", "a", k.rsa, claims(), map[string]any{"alg": "RS512"}), keys, ErrToken},
		{"claims not JSON", signRaw("RS256", k.rsa, marshal(map[string]any{"alg": "RS256", "kid": "a"}), []byte("{")), keys, ErrToken},
	} {
		_, err := CheckIDToken(c.token, c.keys, expect())
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// A key may be named more than once only when one alone fits.
	twins, err := ReadKeys(keySet(jwkOf(&k.rsa.PublicKey, "a", "", ""), jwkOf(&k.otherRSA.PublicKey, "a", "", "")), Algorithms)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := CheckIDToken(valid, twins, expect()); !errors.Is(err, ErrToken) {
		t.Errorf("two keys of one kid: %v", err)
	}
}
