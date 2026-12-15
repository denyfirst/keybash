package provider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"
)

// authority is a certificate authority made for one test, and the pool that
// trusts it.
type authority struct {
	cert  *x509.Certificate
	key   *ecdsa.PrivateKey
	roots *x509.CertPool
}

func newAuthority(t *testing.T) *authority {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "provider test authority"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &authority{cert: cert, key: key, roots: roots}
}

// issue makes a server certificate for the names.
func (a *authority) issue(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]}, DNSNames: names,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, a.cert, &key.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// routed is the test-only seam: a helper whose dial takes host:port to a
// fake on loopback, and records every host:port it was asked for. Anything
// not routed is refused like a private address.
type routed struct {
	mu     sync.Mutex
	asked  []string
	routes map[string]string
}

func (r *routed) helper(roots *x509.CertPool) *helper {
	return &helper{roots: roots, dial: func(ctx context.Context, host string, port int) (net.Conn, error) {
		address := net.JoinHostPort(host, strconv.Itoa(port))
		r.mu.Lock()
		r.asked = append(r.asked, address)
		target, ok := r.routes[address]
		r.mu.Unlock()
		if !ok {
			return nil, errNotPublic
		}
		var d net.Dialer
		return d.DialContext(ctx, "tcp", target)
	}}
}

func (r *routed) dialled() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.asked...)
}

// seen is one request a fake provider received.
type seen struct {
	method, path, query string
	authorization       string
	contentType         string
	form                url.Values
}

// fakeProvider answers like a provider, or as a test says.
type fakeProvider struct {
	server *httptest.Server
	mu     sync.Mutex
	got    []seen
	// answer writes the reply; nil answers a fetch with a small document
	// and an exchange with a token answer.
	answer func(w http.ResponseWriter, r *http.Request)
}

// idToken is a compact JWS in shape; the helper judges nothing else.
const idToken = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJl"

func newFakeProvider(t *testing.T, cert tls.Certificate) *fakeProvider {
	t.Helper()
	f := &fakeProvider{}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		form, _ := url.ParseQuery(string(body))
		f.mu.Lock()
		f.got = append(f.got, seen{
			method: r.Method, path: r.URL.Path, query: r.URL.RawQuery,
			authorization: r.Header.Get("Authorization"), contentType: r.Header.Get("Content-Type"), form: form,
		})
		answer := f.answer
		f.mu.Unlock()
		if answer != nil {
			answer(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			_, _ = io.WriteString(w, `{"access_token":"an-access-token","token_type":"Bearer","expires_in":3600,"refresh_token":"a-refresh-token","id_token":"`+idToken+`"}`)
			return
		}
		_, _ = io.WriteString(w, `{"issuer":"https://login.example.com","jwks_uri":"https://login.example.com/keys"}`)
	}))
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	// A refused handshake is what some tests want; the server need not say so.
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeProvider) seen() []seen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]seen(nil), f.got...)
}

func (f *fakeProvider) set(answer func(w http.ResponseWriter, r *http.Request)) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = answer
}

// fixture is one fake provider at login.example.com:443, its authority and
// the routed helper that reaches it.
type fixture struct {
	ca    *authority
	fake  *fakeProvider
	route *routed
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ca := newAuthority(t)
	fake := newFakeProvider(t, ca.issue(t, "login.example.com"))
	return &fixture{ca: ca, fake: fake, route: &routed{routes: map[string]string{"login.example.com:443": fake.server.Listener.Addr().String()}}}
}

func (f *fixture) ask(r Request) Answer {
	return f.route.helper(f.ca.roots).ask(context.Background(), r)
}

func fetchRequest() Request {
	return Request{Op: Fetch, URL: "https://login.example.com/.well-known/openid-configuration"}
}

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func exchangeFor(auth Auth) Request {
	secret := "a client secret: with ~ & + = and spaces"
	if auth == Assertion {
		secret = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJjbGllbnQifQ.c2lnbmVk"
	}
	return Request{
		Op: Exchange, URL: "https://login.example.com/oauth2/token", Auth: auth,
		ClientID: "keybash client", Secret: secret,
		Code: "SplxlOBeZQQYbYS6WxSbIA.code-from_the~provider", Verifier: verifier,
		Redirect: "https://keybash.example.com:8443/signin/provider/back",
	}
}
