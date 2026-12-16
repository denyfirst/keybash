package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/denyfirst/keybash/internal/provider"
)

var (
	// ErrToken: the ID token is refused. The reason stays here: a sign-in
	// records only that the token was refused.
	ErrToken = errors.New("oidc: the ID token is refused")
	// ErrUnknownKey: the token names a key the set does not hold. The
	// provider may have made a new one, so the keys may be fetched again.
	ErrUnknownKey = errors.New("oidc: the ID token names a key Keybash does not have")
)

const (
	// clockSkew is the clock difference allowed between Keybash and the
	// provider.
	clockSkew = time.Minute
	// maxAge is how old a token may be when it arrives.
	maxAge = 10 * time.Minute
	// maxHeader bounds a token's header, and maxAudiences its audiences.
	maxHeader    = 2048
	maxAudiences = 16
	// maxSubject is OpenID Connect's own bound on sub; maxName bounds the
	// names read for linking.
	maxSubject = 255
	maxName    = 255
	// googleIssuer writes iss two ways, as Google documents.
	googleIssuer = "https://accounts.google.com"
	// maxDate is 5000-01-01, in seconds since 1970.
	maxDate = 95617584000
)

// Expect is what an ID token must say: who issued it, for which client,
// with the nonce sent, checked at Now.
type Expect struct {
	Issuer   string
	ClientID string
	Nonce    string
	Now      time.Time
}

// Claims are what Keybash reads of an accepted ID token. Only Subject is
// kept; the rest serves to compare the account an invite names, once.
type Claims struct {
	Subject string
	// Username is preferred_username, and Email email; each "" when absent
	// or not a short line of text.
	Username string
	Email    string
	// EmailVerified: the provider says the address is the person's.
	EmailVerified bool
	// Domain is Google's hd: the Workspace domain of the account.
	Domain string
}

// CheckIDToken checks an ID token against keys and want:
//   - a compact JWS of at most 16 KiB, with no "crit" header and a "typ", if
//     any, of JWT;
//   - signed with one of Algorithms by the key its "kid" names, or the only
//     key for that algorithm when it names none, of the type the algorithm
//     needs;
//   - its iss exactly the issuer (Google's also written without https://);
//     its aud holding the client ID, and its azp the client ID whenever azp
//     is present or aud holds more than one;
//   - exp after now, and iat and nbf, if any, not, a minute's clock
//     difference allowed, and iat at most ten minutes old;
//   - its nonce the one sent, and a sub of 1 to 255 printable ASCII bytes.
//
// ErrUnknownKey when it names a key the set lacks; ErrToken otherwise.
func CheckIDToken(token string, keys Keys, want Expect) (Claims, error) {
	if want.Issuer == "" || want.ClientID == "" || want.Nonce == "" || len(token) > provider.MaxIDToken {
		return Claims{}, ErrToken
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, ErrToken
	}
	header, okH := unbase64(parts[0])
	payload, okP := unbase64(parts[1])
	signature, okS := unbase64(parts[2])
	if !okH || !okP || !okS || len(header) > maxHeader {
		return Claims{}, ErrToken
	}
	h, ok := object(header)
	_, crit := h["crit"]
	var alg string
	var kid, typ *string
	if !ok || crit || !read(h, "alg", &alg) || !read(h, "kid", &kid) || !read(h, "typ", &typ) ||
		typ != nil && !strings.EqualFold(*typ, "JWT") || kid != nil && len(*kid) > maxKeyID {
		return Claims{}, ErrToken
	}
	// "none", every HMAC algorithm and any other are refused here, before
	// an unknown kid could ask for the keys again.
	if !slices.Contains(Algorithms, alg) {
		return Claims{}, ErrToken
	}
	key, err := keys.pick(alg, kid)
	if err != nil {
		return Claims{}, err
	}
	if !verify(key.public, alg, []byte(token[:len(parts[0])+1+len(parts[1])]), signature) {
		return Claims{}, ErrToken
	}
	return readClaims(payload, want)
}

// pick is the key a token's header names for alg: the one key with that
// kid, or with no kid the only key for alg. A kid no key has is
// ErrUnknownKey; a key of that kid but another type, or two that fit, is
// ErrToken.
func (k Keys) pick(alg string, kid *string) (signingKey, error) {
	var found []signingKey
	named := false
	for _, key := range k.keys {
		if kid != nil && key.id != *kid {
			continue
		}
		named = true
		if slices.Contains(key.algorithms, alg) {
			found = append(found, key)
		}
	}
	switch {
	case len(found) == 1:
		return found[0], nil
	case kid != nil && !named:
		return signingKey{}, ErrUnknownKey
	}
	return signingKey{}, ErrToken
}

// verify checks a signature over signed: RSA PKCS #1 v1.5 or PSS with SHA-256
// (PSS salt of the hash's length, RFC 7518 3.5), ECDSA P-256 with SHA-256 as
// r and s of 32 bytes each, or Ed25519. Each takes only its own key type.
func verify(public crypto.PublicKey, alg string, signed, signature []byte) bool {
	digest := sha256.Sum256(signed)
	switch k := public.(type) {
	case *rsa.PublicKey:
		switch alg {
		case "RS256":
			return rsa.VerifyPKCS1v15(k, crypto.SHA256, digest[:], signature) == nil
		case "PS256":
			return rsa.VerifyPSS(k, crypto.SHA256, digest[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
	case *ecdsa.PublicKey:
		if alg == "ES256" && len(signature) == 64 {
			return ecdsa.Verify(k, digest[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:]))
		}
	case ed25519.PublicKey:
		return alg == "EdDSA" && ed25519.Verify(k, signed, signature)
	}
	return false
}

// readClaims checks a signed token's claims against want.
func readClaims(payload []byte, want Expect) (Claims, error) {
	c, ok := object(payload)
	var iss string
	var sub, azp, nonce *string
	if !ok || !read(c, "iss", &iss) || !read(c, "sub", &sub) || !read(c, "azp", &azp) || !read(c, "nonce", &nonce) {
		return Claims{}, ErrToken
	}
	if iss != want.Issuer && !(want.Issuer == googleIssuer && iss == "accounts.google.com") {
		return Claims{}, ErrToken
	}
	audiences, ok := audienceList(c["aud"])
	if !ok || !slices.Contains(audiences, want.ClientID) || (azp != nil || len(audiences) > 1) && (azp == nil || *azp != want.ClientID) {
		return Claims{}, ErrToken
	}
	exp, okExp := numericDate(c["exp"])
	iat, okIat := numericDate(c["iat"])
	if !okExp || !okIat || !want.Now.Before(exp.Add(clockSkew)) || iat.Add(-clockSkew).After(want.Now) || want.Now.Sub(iat) > maxAge {
		return Claims{}, ErrToken
	}
	// nbf is optional; when present it is honoured (RFC 7519 4.1.5).
	if raw, ok := c["nbf"]; ok {
		if nbf, okNbf := numericDate(raw); !okNbf || nbf.Add(-clockSkew).After(want.Now) {
			return Claims{}, ErrToken
		}
	}
	if nonce == nil || subtle.ConstantTimeCompare([]byte(*nonce), []byte(want.Nonce)) != 1 {
		return Claims{}, ErrToken
	}
	if sub == nil || len(*sub) == 0 || len(*sub) > maxSubject || strings.IndexFunc(*sub, func(r rune) bool { return r < 0x20 || r > 0x7e }) >= 0 {
		return Claims{}, ErrToken
	}
	return Claims{Subject: *sub, Username: shortText(c["preferred_username"]), Email: shortText(c["email"]),
		EmailVerified: verified(c["email_verified"]), Domain: shortText(c["hd"])}, nil
}

// audienceList reads aud: one string, or a list of 1 to maxAudiences.
func audienceList(raw json.RawMessage) ([]string, bool) {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}, true
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil || len(many) == 0 || len(many) > maxAudiences {
		return nil, false
	}
	return many, true
}

// numericDate reads a JSON number of seconds since 1970 (RFC 7519): never a
// string, whose quotes do not parse, never negative, before the year 5000.
func numericDate(raw json.RawMessage) (time.Time, bool) {
	v, err := strconv.ParseFloat(string(raw), 64)
	if err != nil || v < 0 || v > maxDate {
		return time.Time{}, false
	}
	return time.Unix(int64(v), 0), true
}

// shortText is a claim that is a line of text of at most maxName bytes, or
// "".
func shortText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil || len(s) > maxName || !utf8.ValidString(s) || strings.IndexFunc(s, unicode.IsControl) >= 0 {
		return ""
	}
	return s
}

// verified reads email_verified: true, or the string "true" that some
// providers send.
func verified(raw json.RawMessage) bool {
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return b
	}
	var s string
	return json.Unmarshal(raw, &s) == nil && s == "true"
}
