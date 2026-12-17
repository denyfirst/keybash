// Package oidc reads what an organisation's sign-in provider publishes and
// checks the ID tokens it signs (ADR 0025). It knows nothing of the network:
// the helper fetches (internal/provider), and the gateway decides with what
// this package says. It uses the standard library alone.
//
// Three readings, each refusing what Keybash would not use:
//   - an issuer as an administrator types it (ValidIssuer);
//   - the provider's discovery document (ReadDiscovery);
//   - its keys (ReadKeys), and an ID token signed with one (CheckIDToken).
package oidc

import (
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"strings"

	"github.com/denyfirst/keybash/internal/provider"
)

// Algorithms are the signing algorithms Keybash accepts for an ID token, in
// the order it prefers them. "none" and every HMAC algorithm are refused:
// with HMAC the provider signs with the client's own secret.
var Algorithms = []string{"RS256", "PS256", "ES256", "EdDSA"}

// Why a document or keys are refused, for the card's sentence.
var (
	// ErrUnreadable: not a document or key set of the shape OpenID Connect
	// gives, or larger than Keybash reads.
	ErrUnreadable = errors.New("oidc: not a document Keybash reads")
	// ErrOtherIssuer: the document names an issuer other than the one typed.
	ErrOtherIssuer = errors.New("oidc: the document names another issuer")
	// ErrEndpoint: an endpoint is not HTTPS, or one Keybash uses is not an
	// address the helper reaches.
	ErrEndpoint = errors.New("oidc: an endpoint is not an HTTPS address Keybash reaches")
	// ErrNoAlgorithm: the provider signs with no algorithm Keybash accepts.
	ErrNoAlgorithm = errors.New("oidc: no signing algorithm Keybash accepts")
	// ErrNoClientAuth: the provider takes none of the ways Keybash proves
	// its client.
	ErrNoClientAuth = errors.New("oidc: no way of proving the client Keybash has")
	// ErrNoKey: the keys hold no usable signing key for those algorithms.
	ErrNoKey = errors.New("oidc: no usable signing key")
)

// ClientAuth are the ways Keybash proves its client to the token endpoint,
// in the order it prefers them: a key (private_key_jwt), then a secret in
// the header, then a secret in the body.
var ClientAuth = []string{"private_key_jwt", "client_secret_basic", "client_secret_post"}

// AssertionAlgorithm is the one algorithm Keybash signs a client assertion
// with: every provider that takes a key takes it.
const AssertionAlgorithm = "RS256"

// ValidIssuer reports whether s is an issuer as Keybash takes one: an
// address the helper reaches (HTTPS, a lower-case DNS name, the port it names
// or 443), with no query and no fragment. It is compared exactly, so a
// trailing "/" counts.
func ValidIssuer(s string) bool {
	_, _, ok := provider.Target(s) // which refuses a fragment
	return ok && !strings.Contains(s, "?")
}

// DiscoveryURL is where an issuer publishes its document: the issuer
// without a final "/", then "/.well-known/openid-configuration" (OpenID
// Connect Discovery 1.0, section 4).
func DiscoveryURL(issuer string) string {
	return strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
}

// Provider is what Keybash keeps of a discovery document.
type Provider struct {
	Issuer        string
	Authorization string // authorization_endpoint
	Token         string // token_endpoint
	Keys          string // jwks_uri
	// Algorithms are those the provider says it signs ID tokens with and
	// Keybash accepts, in Keybash's order.
	Algorithms []string
	// AuthMethods are the ways of proving the client that the provider takes
	// and Keybash has, in Keybash's order; client_secret_basic alone when it
	// lists none, as OpenID Connect Discovery says. A key is among them only
	// when the provider takes AssertionAlgorithm, or lists no algorithm for
	// assertions.
	AuthMethods []string
	// SendsIss: the provider says it names itself in the answer it sends the
	// browser back with (RFC 9207), so an answer without it is refused.
	SendsIss bool
}

// maxListed bounds each list a document may hold.
const maxListed = 32

// ReadDiscovery reads a discovery document fetched for issuer, which must
// itself be valid. The document must name exactly that issuer; the three
// endpoints Keybash uses must be addresses the helper reaches, and every
// other endpoint must be HTTPS; the provider must sign with an algorithm
// Keybash accepts, and take a way of proving the client Keybash has.
func ReadDiscovery(document []byte, issuer string) (Provider, error) {
	if !ValidIssuer(issuer) || len(document) > provider.MaxDocument {
		return Provider{}, ErrUnreadable
	}
	fields, ok := object(document)
	var d struct {
		Issuer, Authorization, Token, Keys string
		Algorithms, AuthMethods            []string
		// AssertionAlgorithms is nil when the document lists none.
		AssertionAlgorithms []string
		SendsIss            bool
	}
	if !ok || !read(fields, "issuer", &d.Issuer) || !read(fields, "authorization_endpoint", &d.Authorization) ||
		!read(fields, "token_endpoint", &d.Token) || !read(fields, "jwks_uri", &d.Keys) ||
		!read(fields, "id_token_signing_alg_values_supported", &d.Algorithms) ||
		!read(fields, "token_endpoint_auth_methods_supported", &d.AuthMethods) ||
		!read(fields, "token_endpoint_auth_signing_alg_values_supported", &d.AssertionAlgorithms) ||
		!read(fields, "authorization_response_iss_parameter_supported", &d.SendsIss) ||
		len(d.Algorithms) > maxListed || len(d.AuthMethods) > maxListed || len(d.AssertionAlgorithms) > maxListed {
		return Provider{}, ErrUnreadable
	}
	if d.Issuer != issuer {
		return Provider{}, ErrOtherIssuer
	}
	for _, used := range []string{d.Authorization, d.Token, d.Keys} {
		if _, _, ok := provider.Target(used); !ok {
			return Provider{}, ErrEndpoint
		}
	}
	for name, raw := range fields {
		if !strings.HasSuffix(name, "_endpoint") {
			continue
		}
		var other string
		if json.Unmarshal(raw, &other) != nil {
			return Provider{}, ErrUnreadable
		}
		if u, err := url.Parse(other); err != nil || u.Scheme != "https" || u.Host == "" {
			return Provider{}, ErrEndpoint
		}
	}
	p := Provider{Issuer: d.Issuer, Authorization: d.Authorization, Token: d.Token, Keys: d.Keys, SendsIss: d.SendsIss}
	for _, alg := range Algorithms {
		if slices.Contains(d.Algorithms, alg) {
			p.Algorithms = append(p.Algorithms, alg)
		}
	}
	if len(p.Algorithms) == 0 {
		return Provider{}, ErrNoAlgorithm
	}
	listed := d.AuthMethods
	if listed == nil {
		listed = []string{"client_secret_basic"}
	}
	for _, m := range ClientAuth {
		if m == "private_key_jwt" && d.AssertionAlgorithms != nil && !slices.Contains(d.AssertionAlgorithms, AssertionAlgorithm) {
			// The provider would refuse every assertion Keybash signs.
			continue
		}
		if slices.Contains(listed, m) {
			p.AuthMethods = append(p.AuthMethods, m)
		}
	}
	if len(p.AuthMethods) == 0 {
		return Provider{}, ErrNoClientAuth
	}
	return p, nil
}
