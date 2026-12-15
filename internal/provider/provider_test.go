package provider

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

// A request outside its bounds or its shape is refused before anything is
// asked, by the gateway and again by the helper (ADR 0025).
func TestProviderRequestsAreCheckedBeforeAnything(t *testing.T) {
	for _, r := range []Request{fetchRequest(), exchangeFor(Basic), exchangeFor(Post), exchangeFor(Assertion)} {
		if err := r.Check(); err != nil {
			t.Fatalf("%c %c refused: %v", r.Op, r.Auth, err)
		}
	}
	for _, u := range []string{
		"https://login.example.com",
		"https://login.example.com/",
		"https://login.example.com:8443/realms/team/.well-known/openid-configuration",
		"https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0/.well-known/openid-configuration",
		"https://keys.example.com/jwks?tenant=a",
	} {
		if _, _, ok := Target(u); !ok {
			t.Errorf("%s refused", u)
		}
	}
	if host, port, _ := Target("https://login.example.com:8443/x"); host != "login.example.com" || port != 8443 {
		t.Errorf("Target = %s %d", host, port)
	}
	if _, port, _ := Target("https://login.example.com/x"); port != 443 {
		t.Errorf("no port: %d", port)
	}

	for name, u := range map[string]string{
		"plain HTTP":            "http://login.example.com/",
		"another scheme":        "ftp://login.example.com/",
		"no scheme":             "login.example.com/x",
		"an IPv4 address":       "https://203.0.113.5/",
		"an IPv6 address":       "https://[2001:db8::1]/",
		"a single label":        "https://localhost/",
		"upper case":            "https://Login.example.com/",
		"a user":                "https://user@login.example.com/",
		"a user and password":   "https://user:pass@login.example.com/",
		"a fragment":            "https://login.example.com/#x",
		"an empty fragment":     "https://login.example.com/#",
		"port 0":                "https://login.example.com:0/",
		"a port too large":      "https://login.example.com:65536/",
		"a port with a zero":    "https://login.example.com:0443/",
		"an empty port":         "https://login.example.com:/",
		"a space":               "https://login.example.com/a b",
		"a control character":   "https://login.example.com/a\x01",
		"a tab":                 "https://login.example.com/a\tb",
		"non-ASCII":             "https://login.example.com/é",
		"an underscore label":   "https://log_in.example.com/",
		"a trailing dot":        "https://login.example.com./",
		"a dash at the start":   "https://-login.example.com/",
		"nothing":               "",
		"too long":              "https://login.example.com/" + strings.Repeat("a", MaxURL),
		"an opaque address":     "https:login.example.com",
		"a backslash host":      "https://login.example.com\\@evil.example.com/",
		"a percent-coded host":  "https://login%2eexample.com/",
		"an address at the end": "https://login.example.123/",
	} {
		if _, _, ok := Target(u); ok {
			t.Errorf("%s: %q taken", name, u)
		}
		r := fetchRequest()
		r.URL = u
		if r.Check() == nil {
			t.Errorf("%s: a fetch of %q taken", name, u)
		}
		x := exchangeFor(Basic)
		x.Redirect = u
		if x.Check() == nil {
			t.Errorf("%s: an exchange back to %q taken", name, u)
		}
	}

	bad := map[string]Request{}
	add := func(name string, base Request, change func(*Request)) {
		change(&base)
		bad[name] = base
	}
	add("a fetch with a client", fetchRequest(), func(r *Request) { r.ClientID = "keybash" })
	add("a fetch with a secret", fetchRequest(), func(r *Request) { r.Secret = "s" })
	add("a fetch with a code", fetchRequest(), func(r *Request) { r.Code = "c" })
	add("a fetch with a verifier", fetchRequest(), func(r *Request) { r.Verifier = verifier })
	add("a fetch with an address back", fetchRequest(), func(r *Request) { r.Redirect = "https://keybash.example.com/" })
	add("a fetch with a way to prove the client", fetchRequest(), func(r *Request) { r.Auth = Basic })
	add("another operation", fetchRequest(), func(r *Request) { r.Op = 'G' })
	add("no operation", fetchRequest(), func(r *Request) { r.Op = 0 })
	add("no way to prove the client", exchangeFor(Basic), func(r *Request) { r.Auth = 0 })
	add("another way to prove the client", exchangeFor(Basic), func(r *Request) { r.Auth = 'N' })
	add("no client", exchangeFor(Basic), func(r *Request) { r.ClientID = "" })
	add("a client too long", exchangeFor(Basic), func(r *Request) { r.ClientID = strings.Repeat("c", MaxClientID+1) })
	add("a client with a line break", exchangeFor(Basic), func(r *Request) { r.ClientID = "keybash\r\nX-Injected: 1" })
	add("a client in non-ASCII", exchangeFor(Basic), func(r *Request) { r.ClientID = "kéybash" })
	add("no secret", exchangeFor(Post), func(r *Request) { r.Secret = "" })
	add("a secret too long", exchangeFor(Post), func(r *Request) { r.Secret = strings.Repeat("s", MaxSecret+1) })
	add("a secret with a line break", exchangeFor(Basic), func(r *Request) { r.Secret = "s\n" })
	add("a secret with a DEL", exchangeFor(Basic), func(r *Request) { r.Secret = "s\x7f" })
	add("an assertion not in JWS form", exchangeFor(Assertion), func(r *Request) { r.Secret = "not.a jws.at all" })
	add("an assertion of two parts", exchangeFor(Assertion), func(r *Request) { r.Secret = "eyJ.eyJ" })
	add("an assertion too long", exchangeFor(Assertion), func(r *Request) {
		r.Secret = "eyJ." + strings.Repeat("a", MaxAssertion) + ".c2ln"
	})
	add("a secret where an assertion goes", exchangeFor(Assertion), func(r *Request) { r.Secret = "a client secret" })
	add("no code", exchangeFor(Basic), func(r *Request) { r.Code = "" })
	add("a code with a space", exchangeFor(Basic), func(r *Request) { r.Code = "a b" })
	add("a code too long", exchangeFor(Basic), func(r *Request) { r.Code = strings.Repeat("c", MaxCode+1) })
	add("no verifier", exchangeFor(Basic), func(r *Request) { r.Verifier = "" })
	add("a verifier too short", exchangeFor(Basic), func(r *Request) { r.Verifier = verifier[:42] })
	add("a verifier too long", exchangeFor(Basic), func(r *Request) { r.Verifier = strings.Repeat("v", 129) })
	add("a verifier with a plus", exchangeFor(Basic), func(r *Request) { r.Verifier = verifier[:42] + "+" })
	add("no address back", exchangeFor(Basic), func(r *Request) { r.Redirect = "" })
	add("a token endpoint over HTTP", exchangeFor(Basic), func(r *Request) { r.URL = "http://login.example.com/token" })
	for name, r := range bad {
		if !errors.Is(r.Check(), ErrInvalid) {
			t.Errorf("%s: taken", name)
		}
		var b bytes.Buffer
		if WriteRequest(&b, r) == nil || b.Len() != 0 {
			t.Errorf("%s: written", name)
		}
	}
	for _, ok := range []string{verifier, strings.Repeat("v", 128), strings.Repeat("~", 43)} {
		r := exchangeFor(Basic)
		r.Verifier = ok
		if r.Check() != nil {
			t.Errorf("verifier %q refused", ok)
		}
	}
}

// field is one length-prefixed field, as the socket carries it.
func field(s string) string {
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(s)))
	return string(n[:]) + s
}

// A request crosses the socket whole, and only in its one shape.
func TestProviderRequestsAreReadOnlyInTheirShape(t *testing.T) {
	for _, r := range []Request{fetchRequest(), exchangeFor(Basic), exchangeFor(Post), exchangeFor(Assertion)} {
		var b bytes.Buffer
		if err := WriteRequest(&b, r); err != nil {
			t.Fatal(err)
		}
		got, err := ReadRequest(&b)
		if err != nil || got != r {
			t.Fatalf("read back %+v %v, wrote %+v", got, err, r)
		}
	}
	x := exchangeFor(Basic)
	exchange := field(x.URL) + field("B") + field(x.ClientID) + field(x.Secret) + field(x.Code) + field(x.Verifier) + field(x.Redirect)
	if r, err := ReadRequest(strings.NewReader(requestMagic + "X\x07" + exchange)); err != nil || r != x {
		t.Fatalf("a well-formed exchange: %+v %v", r, err)
	}
	f := fetchRequest()
	for name, raw := range map[string]string{
		"nothing":                     "",
		"another first line":          "keybash-provider 2\nF\x01" + field(f.URL),
		"no operation":                requestMagic,
		"a fetch of two fields":       requestMagic + "F\x02" + field(f.URL) + field("x"),
		"a fetch of no field":         requestMagic + "F\x00",
		"an exchange of six fields":   requestMagic + "X\x06" + field(x.URL) + field("B") + field(x.ClientID) + field(x.Secret) + field(x.Code) + field(x.Verifier),
		"an exchange of eight fields": requestMagic + "X\x08" + exchange + field("x"),
		"a way of two bytes":          requestMagic + "X\x07" + field(x.URL) + field("BB") + field(x.ClientID) + field(x.Secret) + field(x.Code) + field(x.Verifier) + field(x.Redirect),
		"an empty field":              requestMagic + "F\x01\x00\x00",
		"a field cut short":           requestMagic + "F\x01\x00\x40" + "https://login.example.com",
		"a length cut short":          requestMagic + "F\x01\x00",
		"a byte after the last field": requestMagic + "F\x01" + field(f.URL) + "x",
		"another operation":           requestMagic + "G\x01" + field(f.URL),
		"too long":                    requestMagic + "F\x01" + field(f.URL) + strings.Repeat("a", maxRequest),
	} {
		if _, err := ReadRequest(strings.NewReader(raw)); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// In shape, but outside the bounds: read, then refused by Check.
	for name, raw := range map[string]string{
		"an address over HTTP": requestMagic + "F\x01" + field("http://login.example.com/"),
		"another way":          requestMagic + "X\x07" + field(x.URL) + field("Z") + field(x.ClientID) + field(x.Secret) + field(x.Code) + field(x.Verifier) + field(x.Redirect),
	} {
		if _, err := ReadRequest(strings.NewReader(raw)); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An answer is a known status, with a body for OK alone, no larger than its
// operation takes.
func TestProviderAnswersAreReadOnlyInTheirShape(t *testing.T) {
	for _, a := range []Answer{{Status: OK, Body: []byte(`{"issuer":"x"}`)}, {Status: Refused}, {Status: Busy}, {Status: OK, Body: bytes.Repeat([]byte("a"), MaxDocument)}} {
		var b bytes.Buffer
		if err := WriteAnswer(&b, a); err != nil {
			t.Fatal(err)
		}
		got, err := ReadAnswer(&b, Fetch)
		if err != nil || got.Status != a.Status || !bytes.Equal(got.Body, a.Body) {
			t.Fatalf("%c: read back %c %d bytes %v", a.Status, got.Status, len(got.Body), err)
		}
	}
	for name, a := range map[string]Answer{
		"an unknown status":     {Status: 'Z'},
		"OK with no body":       {Status: OK},
		"a refusal with a body": {Status: Refused, Body: []byte("{}")},
		"a body too large":      {Status: OK, Body: bytes.Repeat([]byte("a"), MaxDocument+1)},
	} {
		var b bytes.Buffer
		if WriteAnswer(&b, a) == nil || b.Len() != 0 {
			t.Errorf("%s: written", name)
		}
	}
	length := func(n int) string {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(n))
		return string(b[:])
	}
	token := []byte(idToken)
	if a, err := ReadAnswer(strings.NewReader(answerMagic+"O"+length(len(token))+string(token)), Exchange); err != nil || !bytes.Equal(a.Body, token) {
		t.Fatalf("an ID token: %v", err)
	}
	if _, err := ReadAnswer(strings.NewReader(""), Fetch); !errors.Is(err, ErrUnavailable) {
		t.Errorf("silence: %v", err)
	}
	for name, raw := range map[string]string{
		"another first line":        "keybash-provider-answer 2\nR",
		"no status":                 answerMagic,
		"an unknown status":         answerMagic + "Z",
		"a refusal with more":       answerMagic + "Rx",
		"OK with no length":         answerMagic + "O",
		"OK with an empty body":     answerMagic + "O" + length(0),
		"a body shorter than said":  answerMagic + "O" + length(10) + "abc",
		"a body longer than said":   answerMagic + "O" + length(2) + "abc",
		"a document too large":      answerMagic + "O" + length(MaxDocument+1) + strings.Repeat("a", MaxDocument+1),
		"a token larger than taken": answerMagic + "O" + length(MaxIDToken+1) + strings.Repeat("a", MaxIDToken+1),
	} {
		op := Fetch
		if name == "a token larger than taken" {
			op = Exchange
		}
		if _, err := ReadAnswer(strings.NewReader(raw), op); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
