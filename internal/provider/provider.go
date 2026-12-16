// Package provider asks an organisation's sign-in provider (OpenID
// Connect) the few things the gateway needs, from a process of its own
// (ADR 0025).
//
// # Two processes, so the gateway's network lock stays whole
//
// The gateway's unit lets the kernel reach only loopback, the networks it is
// reached from and the networks its servers are in (ADR 0013). A provider is
// elsewhere, and an administrator names it. So the gateway never connects to
// it:
//
//   - The helper (`keybash ask-provider`, started by keybash-provider.socket
//     for each request) takes one request on that socket: fetch one
//     document, or exchange one code. It checks the request again, asks,
//     answers with a status and, when the provider answered, the document or
//     the ID token alone, and exits. It runs as a user of its own made for
//     the run, holds no Keybash data or key, and may reach only public
//     addresses, on the port each address names, and the local resolver. It
//     follows no redirect.
//   - The gateway hands it the request (Ask), and parses and checks what
//     comes back itself: the helper judges nothing but the shape.
//
// A helper taken over holds one request, with at most one client secret,
// and reaches nothing the internet does not. It could answer with a false
// document or token; the gateway's checks and Keybash's own second factor
// stand behind that.
//
// # What leaves the server
//
// Only what the request holds: the address, and for an exchange the code,
// its PKCE verifier, the address the provider sent the browser back to, the
// client ID, and the client secret or the gateway's signed assertion. No
// status repeats what the provider said.
package provider

import (
	"errors"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Op is what one request asks.
type Op byte

const (
	Fetch    Op = 'F' // GET one JSON document: the discovery document or the keys
	Exchange Op = 'X' // POST one authorization code to the token endpoint
)

// Auth is how an exchange proves the client to the provider.
type Auth byte

const (
	Basic     Auth = 'B' // client_secret_basic: the ID and secret in the Authorization header
	Post      Auth = 'P' // client_secret_post: the ID and secret in the body
	Assertion Auth = 'A' // private_key_jwt: the gateway's signed assertion in the body
)

// The bounds of a request. Each is checked by the gateway before it asks
// and by the helper before it connects.
const (
	MaxURL       = 2048
	MaxClientID  = 255
	MaxSecret    = 512
	MaxAssertion = 8 << 10
	MaxCode      = 4096
	// MaxDocument bounds a fetched document, and MaxIDToken the ID token
	// an exchange hands back (ADR 0025).
	MaxDocument = 64 << 10
	MaxIDToken  = 16 << 10
	maxHost     = 253
)

// Request is one question for the provider.
type Request struct {
	Op Op
	// URL is the document's address, or the token endpoint's.
	URL string
	// An exchange's fields; a fetch has none of them.
	Auth     Auth
	ClientID string
	// Secret is the client secret, or with Assertion the signed assertion.
	Secret string
	// Code is the authorization code, Verifier its PKCE verifier, and
	// Redirect the address the provider sent the browser back to.
	Code, Verifier, Redirect string
}

// ErrInvalid refuses a request outside its bounds or its shape. It never
// says which field, so no value is repeated.
var ErrInvalid = errors.New("provider: the request is not one the helper takes")

var (
	// A label of a DNS name, lower case.
	labelForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// A PKCE verifier: 43 to 128 unreserved characters (RFC 7636).
	verifierForm = regexp.MustCompile(`^[A-Za-z0-9._~-]{43,128}$`)
	// A compact JWS: three base64url parts.
	jwsForm = regexp.MustCompile(`^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$`)
)

// Check refuses a request outside its bounds or its shape.
func (r Request) Check() error {
	if _, _, ok := Target(r.URL); !ok {
		return ErrInvalid
	}
	switch r.Op {
	case Fetch:
		if r.Auth != 0 || r.ClientID != "" || r.Secret != "" || r.Code != "" || r.Verifier != "" || r.Redirect != "" {
			return ErrInvalid
		}
	case Exchange:
		if !ValidClientID(r.ClientID) || !visible(r.Code, MaxCode, false) || !verifierForm.MatchString(r.Verifier) {
			return ErrInvalid
		}
		if _, _, ok := Target(r.Redirect); !ok {
			return ErrInvalid
		}
		switch r.Auth {
		case Basic, Post:
			if !ValidSecret(r.Secret) {
				return ErrInvalid
			}
		case Assertion:
			if len(r.Secret) > MaxAssertion || !jwsForm.MatchString(r.Secret) {
				return ErrInvalid
			}
		default:
			return ErrInvalid
		}
	default:
		return ErrInvalid
	}
	return nil
}

// ValidClientID accepts a client ID the helper sends: 1 to MaxClientID
// bytes of printable ASCII, spaces allowed (RFC 6749's VSCHAR).
func ValidClientID(s string) bool { return visible(s, MaxClientID, true) }

// ValidSecret accepts a client secret the helper sends: 1 to MaxSecret
// bytes of printable ASCII, spaces allowed.
func ValidSecret(s string) bool { return visible(s, MaxSecret, true) }

// visible accepts one to limit bytes of printable ASCII: with spaces, the
// characters RFC 6749 allows a client ID or secret (VSCHAR); without, a
// code's.
func visible(s string, limit int, spaces bool) bool {
	if s == "" || len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e || c == ' ' && !spaces {
			return false
		}
	}
	return true
}

// Target returns the host and port of an address the helper may ask: HTTPS,
// a lower-case DNS name of two labels or more (never an address), the port
// it names or 443, and no user, fragment or character outside printable
// ASCII.
func Target(raw string) (string, int, bool) {
	if raw == "" || len(raw) > MaxURL || !visible(raw, MaxURL, false) || strings.Contains(raw, "#") {
		return "", 0, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Host == "" {
		return "", 0, false
	}
	host, port, p := u.Hostname(), 443, u.Port()
	if !hostName(host) || p == "" && u.Host != host || p != "" && u.Host != host+":"+p {
		return "", 0, false
	}
	if p != "" {
		n, err := strconv.Atoi(p)
		if err != nil || strconv.Itoa(n) != p || n < 1 || n > 65535 {
			return "", 0, false
		}
		port = n
	}
	return host, port, true
}

// hostName reports whether s is a DNS name as the helper takes it: lower
// case, two labels or more, not an address. The alert sender takes mail
// servers by the same rule (alerts.HostName).
func hostName(s string) bool {
	if len(s) > maxHost {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !labelForm.MatchString(label) {
			return false
		}
	}
	// The last label of a name is never all digits; an address is not a
	// name.
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}
