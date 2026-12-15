package provider

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A fetch gets one JSON document over verified TLS, or says how it failed,
// and never follows a redirect (ADR 0025).
func TestAFetchGetsOneDocument(t *testing.T) {
	f := newFixture(t)
	a := f.ask(fetchRequest())
	if a.Status != OK || !strings.Contains(string(a.Body), `"issuer":"https://login.example.com"`) {
		t.Fatalf("a fetch: %c %q", a.Status, a.Body)
	}
	got := f.fake.seen()
	if len(got) != 1 || got[0].method != http.MethodGet || got[0].path != "/.well-known/openid-configuration" || got[0].authorization != "" {
		t.Fatalf("the provider saw %+v", got)
	}

	for name, c := range map[string]struct {
		answer func(w http.ResponseWriter, r *http.Request)
		want   Status
	}{
		"not found":         {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }, Refused},
		"forbidden":         {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, Refused},
		"too many requests": {func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }, Busy},
		"a failure on its side": {func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}, Busy},
		"a page, not JSON": {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "<html>sign in</html>") }, Unreachable},
		"a JSON list":      {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `["issuer"]`) }, Unreachable},
		"JSON cut short":   {func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `{"issuer":`) }, Unreachable},
		"an empty answer":  {func(w http.ResponseWriter, _ *http.Request) {}, Unreachable},
		"a document too large": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"k":"`+strings.Repeat("a", MaxDocument)+`"}`)
		}, TooLarge},
		"a document just in bounds": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"k":"`+strings.Repeat("a", MaxDocument-8)+`"}`)
		}, OK},
		"a redirect elsewhere": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.com/.well-known/openid-configuration", http.StatusFound)
		}, Refused},
	} {
		f.fake.set(c.answer)
		if a := f.ask(fetchRequest()); a.Status != c.want || (a.Status == OK) != (len(a.Body) > 0) {
			t.Errorf("%s: %c, want %c", name, a.Status, c.want)
		}
	}
	for _, host := range f.route.dialled() {
		if host != "login.example.com:443" {
			t.Fatalf("the helper dialled %s", host)
		}
	}
}

// An exchange posts one code with its verifier and the address back, proves
// the client the one way asked, and hands back the ID token alone: the
// access and refresh tokens go nowhere.
func TestAnExchangeReturnsOnlyTheIDToken(t *testing.T) {
	f := newFixture(t)
	for _, auth := range []Auth{Basic, Post, Assertion} {
		r := exchangeFor(auth)
		before := len(f.fake.seen())
		a := f.ask(r)
		if a.Status != OK || string(a.Body) != idToken {
			t.Fatalf("%c: %c %q", auth, a.Status, a.Body)
		}
		got := f.fake.seen()[before:]
		if len(got) != 1 {
			t.Fatalf("%c: the provider was asked %d times", auth, len(got))
		}
		s := got[0]
		if s.method != http.MethodPost || s.path != "/oauth2/token" || s.query != "" || s.contentType != "application/x-www-form-urlencoded" {
			t.Fatalf("%c: %+v", auth, s)
		}
		want := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {r.Code},
			"redirect_uri":  {r.Redirect},
			"code_verifier": {r.Verifier},
		}
		switch auth {
		case Basic:
			pair := url.QueryEscape(r.ClientID) + ":" + url.QueryEscape(r.Secret)
			if s.authorization != "Basic "+base64.StdEncoding.EncodeToString([]byte(pair)) {
				t.Errorf("basic: Authorization %q", s.authorization)
			}
		case Post:
			want.Set("client_id", r.ClientID)
			want.Set("client_secret", r.Secret)
		case Assertion:
			want.Set("client_id", r.ClientID)
			want.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
			want.Set("client_assertion", r.Secret)
		}
		if auth != Basic && s.authorization != "" {
			t.Errorf("%c: an Authorization header too: %q", auth, s.authorization)
		}
		if s.form.Encode() != want.Encode() {
			t.Errorf("%c: the form is %s, want %s", auth, s.form.Encode(), want.Encode())
		}
		if bytes.Contains(a.Body, []byte("access")) || bytes.Contains(a.Body, []byte("refresh")) {
			t.Errorf("%c: more than the ID token came back", auth)
		}
	}

	json := func(code int, body string) func(w http.ResponseWriter, _ *http.Request) {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}
	}
	for name, c := range map[string]struct {
		answer func(w http.ResponseWriter, r *http.Request)
		want   Status
	}{
		"the client refused":         {json(400, `{"error":"invalid_client"}`), ClientRefused},
		"the client not allowed":     {json(400, `{"error":"unauthorized_client"}`), ClientRefused},
		"unauthorized, no word":      {json(401, ``), ClientRefused},
		"unauthorized, another word": {json(401, `{"error":"invalid_request"}`), ClientRefused},
		"the code refused":           {json(400, `{"error":"invalid_grant","error_description":"AADSTS70008: The provided authorization code or refresh token has expired."}`), GrantRefused},
		"another refusal":            {json(400, `{"error":"invalid_request"}`), Refused},
		"a refusal not in JSON":      {json(400, `bad request`), Refused},
		"forbidden":                  {json(403, `{}`), Refused},
		"too many requests":          {json(429, `{}`), Busy},
		"a failure on its side":      {json(502, `{}`), Busy},
		"no ID token":                {json(200, `{"access_token":"a","token_type":"Bearer"}`), Unreachable},
		"an ID token not a JWS":      {json(200, `{"id_token":"not a token"}`), Unreachable},
		"an ID token of two parts":   {json(200, `{"id_token":"eyJ.eyJ"}`), Unreachable},
		"an ID token too large":      {json(200, `{"id_token":"eyJ.`+strings.Repeat("a", MaxIDToken)+`.c2ln"}`), Unreachable},
		"an ID token not a string":   {json(200, `{"id_token":7}`), Unreachable},
		"not JSON":                   {json(200, `id_token=`+idToken), Unreachable},
		"an answer too large":        {json(200, `{"id_token":"`+idToken+`","x":"`+strings.Repeat("a", MaxDocument)+`"}`), TooLarge},
		"a redirect that keeps the body": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.example.com/token", http.StatusTemporaryRedirect)
		}, Refused},
	} {
		f.fake.set(c.answer)
		if a := f.ask(exchangeFor(Post)); a.Status != c.want || (a.Status == OK) != (len(a.Body) > 0) {
			t.Errorf("%s: %c, want %c", name, a.Status, c.want)
		}
	}
	// The secret went to the token endpoint and nowhere else: no redirect
	// was followed.
	for _, host := range f.route.dialled() {
		if host != "login.example.com:443" {
			t.Fatalf("the helper dialled %s", host)
		}
	}
}

// Only a certificate that verifies for the name is spoken to: the code and
// the secret never reach another.
func TestTheHelperGoesOnlyOverVerifiedTLS(t *testing.T) {
	ca := newAuthority(t)
	for name, cert := range map[string]tls.Certificate{
		"another authority": newAuthority(t).issue(t, "login.example.com"),
		"another name":      ca.issue(t, "login.example.com.example.test"),
	} {
		fake := newFakeProvider(t, cert)
		route := &routed{routes: map[string]string{"login.example.com:443": fake.server.Listener.Addr().String()}}
		for _, r := range []Request{fetchRequest(), exchangeFor(Post)} {
			if a := route.helper(ca.roots).ask(context.Background(), r); a.Status != Untrusted {
				t.Errorf("%s: %c", name, a.Status)
			}
		}
		if got := fake.seen(); len(got) != 0 {
			t.Errorf("%s: the provider was reached: %+v", name, got)
		}
	}
	// Nothing listening ends in Unreachable; a name not routed is refused
	// like a private address.
	if a := (&routed{routes: map[string]string{"login.example.com:443": "127.0.0.1:1"}}).helper(ca.roots).ask(context.Background(), fetchRequest()); a.Status != Unreachable {
		t.Errorf("nothing listening: %c", a.Status)
	}
	if a := (&routed{}).helper(ca.roots).ask(context.Background(), fetchRequest()); a.Status != NotPublic {
		t.Errorf("not routed: %c", a.Status)
	}
	// The port the address names is the one dialled.
	route := &routed{}
	r := fetchRequest()
	r.URL = "https://login.example.com:8443/realms/team/.well-known/openid-configuration"
	route.helper(ca.roots).ask(context.Background(), r)
	if got := route.dialled(); len(got) != 1 || got[0] != "login.example.com:8443" {
		t.Errorf("dialled %q", got)
	}
	// The client reaches its one host alone, whatever a request names.
	other := &routed{routes: map[string]string{"login.example.com:443": "127.0.0.1:1", "other.example.com:443": "127.0.0.1:1"}}
	resp, err := other.helper(ca.roots).client("login.example.com", 443).Get("https://other.example.com/")
	if err == nil {
		resp.Body.Close()
	}
	if !errors.Is(err, errNotPublic) || len(other.dialled()) != 0 {
		t.Errorf("another host: %v %q", err, other.dialled())
	}
}

// Production dials only public addresses, on the port asked, whatever the
// name resolves to; the kernel refuses the same ranges to the unit.
func TestTheHelperDialsOnlyPublicAddresses(t *testing.T) {
	if _, err := dialPublic(context.Background(), "127.0.0.1", 443); !errors.Is(err, errNotPublic) {
		t.Errorf("loopback: %v", err)
	}
	for _, port := range []int{0, -1, 65536} {
		if _, err := dialPublic(context.Background(), "login.example.com", port); !errors.Is(err, errNotPublic) {
			t.Errorf("port %d: %v", port, err)
		}
	}
	for address, allowed := range map[string]bool{
		"10.0.0.5:443":           false,
		"172.16.4.4:443":         false,
		"192.168.1.10:443":       false,
		"127.0.0.1:443":          false,
		"169.254.169.254:443":    false,
		"100.64.0.1:443":         false,
		"0.0.0.0:443":            false,
		"[::1]:443":              false,
		"[fd00::1]:443":          false,
		"[fe80::1]:443":          false,
		"[::ffff:10.0.0.5]:443":  false,
		"[64:ff9b::a00:5]:443":   false,
		"203.0.114.5:443":        true,
		"203.0.114.5:444":        false,
		"[2606:4700::6810]:443":  true,
		"[2606:4700::6810]:8443": false,
	} {
		if err := publicOn(443)("tcp", address, nil); (err == nil) != allowed {
			t.Errorf("%s: %v", address, err)
		}
	}
	if publicOn(8443)("tcp", "203.0.114.5:8443", nil) != nil {
		t.Error("a public address on the asked port refused")
	}
	// The production helper takes the production dialer: no test seam.
	if h := (&helper{dial: dialPublic}); h.roots != nil {
		t.Error("production carries its own authorities")
	}
}

// needsHalfClose skips, on Windows only, a test in which the gateway's
// half-close must reach the helper. Windows' AF_UNIX loses one now and then,
// which leaves the reader waiting for its deadline. The helper runs only on
// Linux, where the kernel always delivers it, and CI runs these there.
func needsHalfClose(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows' AF_UNIX loses a half-close now and then; the helper runs on Linux, where CI runs this")
	}
}

// socketDir is short, so the socket's path fits on every system.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "kbp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// serveOnce listens on socket and answers one connection with h, as
// systemd's socket and one helper run do.
func serveOnce(t *testing.T, socket string, h *helper) chan error {
	t.Helper()
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := serve(context.Background(), l, h)
		// Closed before the answer is reported, so the next run can listen.
		l.Close()
		done <- err
	}()
	return done
}

// The gateway and the helper speak over the socket: the request goes whole
// and the answer comes back. A request that fails its checks is answered
// Invalid and never asked.
func TestTheGatewayAndTheHelperSpeakOverTheSocket(t *testing.T) {
	needsHalfClose(t)
	f := newFixture(t)
	socket := filepath.Join(socketDir(t), "s.sock")
	ctx := context.Background()

	for _, r := range []Request{fetchRequest(), exchangeFor(Basic)} {
		done := serveOnce(t, socket, f.route.helper(f.ca.roots))
		a, err := Ask(ctx, socket, r)
		if err != nil || a.Status != OK || len(a.Body) == 0 {
			t.Fatalf("%c: %c %v", r.Op, a.Status, err)
		}
		if err := <-done; err != nil {
			t.Fatalf("serve: %v", err)
		}
	}
	if a, _ := Ask(ctx, filepath.Join(filepath.Dir(socket), "none.sock"), exchangeFor(Basic)); a.Status != 0 {
		t.Fatalf("no helper: %c", a.Status)
	}
	asked := len(f.fake.seen())

	// A request in another shape, as a gateway taken over might send.
	for name, raw := range map[string]string{
		"a cut request":      requestMagic + "F\x01",
		"nothing":            "",
		"plain HTTP":         requestMagic + "F\x01" + field("http://login.example.com/"),
		"a request too long": requestMagic + "F\x01" + strings.Repeat("a", maxRequest),
	} {
		done := serveOnce(t, socket, f.route.helper(f.ca.roots))
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, raw)
		_ = conn.(*net.UnixConn).CloseWrite()
		a, err := ReadAnswer(conn, Fetch)
		conn.Close()
		// The helper stops reading at its bound, so the system may reset a
		// connection it closes with bytes still unread before its answer
		// arrives. What matters is that nothing was asked (below).
		if (a.Status != Invalid || err != nil) && !(len(raw) > maxRequest && errors.Is(err, ErrUnreadable)) {
			t.Errorf("%s: %c %v", name, a.Status, err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: serve: %v", name, err)
		}
	}
	if got := len(f.fake.seen()); got != asked {
		t.Fatalf("a refused request reached the provider: %d asks, want %d", got, asked)
	}

	// A refusal comes back as its status, with no body.
	f.fake.set(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) })
	done := serveOnce(t, socket, f.route.helper(f.ca.roots))
	if a, err := Ask(ctx, socket, exchangeFor(Basic)); a.Status != ClientRefused || a.Body != nil || err != nil {
		t.Fatalf("a refused client: %c %q %v", a.Status, a.Body, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}

	// The gateway checks first, and asks nobody with a bad request.
	bad := exchangeFor(Basic)
	bad.Verifier = "short"
	if a, err := Ask(ctx, filepath.Join(filepath.Dir(socket), "none.sock"), bad); a.Status != Invalid || !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bad request: %c %v", a.Status, err)
	}
}

// A helper that is missing, silent or speaks in another shape gives no
// answer, only an error that says which.
func TestTheGatewayReadsOnlyAnAnswer(t *testing.T) {
	needsHalfClose(t)
	dir := socketDir(t)
	if _, err := Ask(context.Background(), filepath.Join(dir, "none.sock"), fetchRequest()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no helper: %v", err)
	}
	for name, c := range map[string]struct {
		reply string
		want  error
	}{
		"silence":            {"", ErrUnavailable},
		"another shape":      {"HTTP/1.1 200 OK\r\n\r\n{}", ErrUnreadable},
		"an unknown status":  {answerMagic + "Z", ErrUnreadable},
		"a body for a fetch": {answerMagic + "R{}", ErrUnreadable},
	} {
		socket := filepath.Join(dir, "a.sock")
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_, _ = io.ReadAll(conn)
			_, _ = io.WriteString(conn, c.reply)
			conn.Close()
		}()
		if _, err := Ask(context.Background(), socket, fetchRequest()); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
		l.Close()
		_ = os.Remove(socket)
	}
}
