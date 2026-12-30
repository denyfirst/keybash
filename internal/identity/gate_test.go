package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/denyfirst/keybash/internal/ingress"
)

func namedGate(t *testing.T) Option {
	t.Helper()
	address, _, _ := strings.Cut(gateAddress, ":")
	return BehindGate(netip.MustParseAddr(address))
}

// behind is a browser on the device at address, whose requests the gate brings.
func (f *passkeyLab) behind(address string) *passkeyClient {
	c := f.client(gateAddress)
	c.said = []string{address}
	return c
}

// The gate the operator named says who asks, and must say it. Nobody else is
// asked, and without a named gate nobody at all.
func TestOnlyTheNamedGateSaysWhoAsks(t *testing.T) {
	const direct = "192.168.1.7:5000"
	sees := func(l *Lab, from string, said ...string) (int, string) {
		r := request(l, "GET", "/login", "", "")
		r.RemoteAddr = from
		for _, one := range said {
			r.Header.Add("X-Forwarded-For", one)
		}
		return respond(l, r).Code, l.source(r)
	}
	f := newPasskeyLab(t, passkeyOrigin, namedGate(t))
	for name, c := range map[string]struct {
		from, source string
		said         []string
		code         int
	}{
		"the gate":                     {gateAddress, "10.66.0.5", []string{"10.66.0.5"}, 200},
		"the gate, another device":     {gateAddress, "10.66.0.6", []string{"10.66.0.6"}, 200},
		"the gate, a mapped socket":    {"[::ffff:192.168.1.1]:5000", "10.66.0.5", []string{"10.66.0.5"}, 200},
		"the gate, IPv6":               {gateAddress, "fd00:66::", []string{"fd00:66::5"}, 200},
		"the gate says nothing":        {gateAddress, "invalid", nil, 403},
		"the gate passes a list on":    {gateAddress, "invalid", []string{"192.168.1.7, 10.66.0.5"}, 403},
		"the gate passes a second on":  {gateAddress, "invalid", []string{"192.168.1.7", "10.66.0.5"}, 403},
		"the gate says a word":         {gateAddress, "invalid", []string{"unknown"}, 403},
		"directly":                     {direct, "192.168.1.7", nil, 200},
		"directly, claiming another":   {direct, "192.168.1.7", []string{"10.66.0.5"}, 200},
		"directly, claiming the gate":  {direct, "192.168.1.7", []string{"192.168.1.1"}, 200},
		"directly, claiming anything":  {direct, "192.168.1.7", []string{"unknown", ""}, 200},
		"from outside, claiming to be": {"192.168.2.7:5000", "invalid", []string{"192.168.1.7"}, 403},
	} {
		if code, source := sees(f.l, c.from, c.said...); code != c.code || source != c.source {
			t.Fatalf("%s: answered %d and counted as %q, want %d and %q", name, code, source, c.code, c.source)
		}
	}
	// Other headers that say the same are nobody's word.
	r := request(f.l, "GET", "/login", "", "")
	r.RemoteAddr = gateAddress
	for _, name := range []string{"Forwarded", "X-Real-Ip", "X_forwarded_for", "X-Forwarded", "X-Client-Ip"} {
		r.Header.Set(name, "10.66.0.5")
	}
	if code := respond(f.l, r).Code; code != http.StatusForbidden {
		t.Fatalf("another header was believed: %d", code)
	}

	plain, e := NewLab(passkeyOrigin, accounts(t), FromSources([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}))
	if e != nil {
		t.Fatal("valid exposed lab refused")
	}
	defer plain.Close()
	for _, said := range [][]string{nil, {"10.66.0.5"}, {"unknown", ""}} {
		if code, source := sees(plain, gateAddress, said...); code != 200 || source != "192.168.1.1" {
			t.Fatalf("with no gate named, %q was answered %d and counted as %q", said, code, source)
		}
	}
	loopback, e := NewLab("https://127.0.0.1:8443", accounts(t))
	if e != nil {
		t.Fatal("loopback lab refused")
	}
	defer loopback.Close()
	if code, source := sees(loopback, "127.0.0.1:5000", "10.66.0.5"); code != 200 || source != "" {
		t.Fatalf("a loopback lab answered %d and counted as %q", code, source)
	}
}

func TestANamedGateIsOneOfTheNetworks(t *testing.T) {
	lan := FromSources([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00:1::/64")})
	gate := BehindGate(netip.MustParseAddr("192.168.1.1"))
	for name, options := range map[string][]Option{
		"outside":     {lan, BehindGate(netip.MustParseAddr("10.8.0.1"))},
		"no-networks": {gate},
		"none":        {lan, BehindGate(netip.Addr{})},
		"twice":       {lan, gate, gate},
		"mapped":      {lan, BehindGate(netip.MustParseAddr("::ffff:192.168.1.1"))},
		"zoned":       {lan, BehindGate(netip.MustParseAddr("fd00:1::1%eth0"))},
	} {
		if l, e := NewLab(passkeyOrigin, accounts(t), options...); e == nil {
			_ = l.Close()
			t.Fatalf("%s gate accepted", name)
		}
	}
	if l, e := NewLab("https://127.0.0.1:8443", accounts(t), BehindGate(netip.MustParseAddr("127.0.0.1"))); e == nil {
		_ = l.Close()
		t.Fatal("a loopback lab took a gate")
	}
	l, e := NewLab(passkeyOrigin, accounts(t), gate, lan)
	if e != nil {
		t.Fatal("a valid gate was refused")
	}
	_ = l.Close()
}

// One device behind the gate spends its own sign-ins and passkey challenges,
// so a new browser of someone else's there still signs in. The limits across
// addresses hold as they do for people who come directly.
func TestPeopleBehindTheNamedGateCountApart(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin, namedGate(t))
	f.l.mu.Lock()
	for f.l.tryLocked(addressTries("10.66.0.5")) {
	}
	f.l.mu.Unlock()
	if code := f.behind("10.66.0.5").password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("a device behind the gate passed its limit: %d", code)
	}
	if code := f.behind("10.66.0.6").password("alice", alicePassword); code != http.StatusNoContent {
		t.Fatalf("one device behind the gate kept another from signing in: %d", code)
	}
	f.advance(time.Minute)
	for range maxSourceSignIns {
		f.behind("10.66.0.5").signInOptions()
	}
	f.behind("10.66.0.5").expect("POST", "/api/passkey/sign-in/options", "{}", http.StatusTooManyRequests)
	f.behind("10.66.0.6").signInOptions()

	f.advance(time.Minute)
	f.l.mu.Lock()
	for i := range loginNameAttempts {
		if !f.l.tryLocked(nameTries(fmt.Sprintf("10.66.1.%d", i/loginAttempts), "alice")) {
			t.Errorf("attempt %d at her name was refused", i)
		}
	}
	f.l.mu.Unlock()
	if code := f.behind("10.66.0.7").password("alice", alicePassword); code != http.StatusTooManyRequests {
		t.Fatalf("addresses behind the gate passed the name's limit together: %d", code)
	}
}

// slowBody is a request's body that comes only once it is let go.
type slowBody struct {
	reading chan struct{}
	arrive  chan struct{}
}

func (b *slowBody) Read([]byte) (int, error) {
	select {
	case b.reading <- struct{}{}:
	default:
	}
	<-b.arrive
	return 0, io.EOF
}

// The listener sees the gate's connections alone, so each person's requests
// are counted where they are told apart.
func TestOnePersonCannotFillTheNamedGate(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin, namedGate(t))
	body := &slowBody{reading: make(chan struct{}, 1), arrive: make(chan struct{})}
	ended := make(chan int, ingress.PerSource)
	for range ingress.PerSource {
		go func() {
			r := request(f.l, "POST", "/api/session", "", "")
			r.RemoteAddr, r.Body = gateAddress, io.NopCloser(body)
			r.Header.Set("X-Forwarded-For", "10.66.0.5")
			ended <- respond(f.l, r).Code
		}()
		<-body.reading
	}
	see := func(address string) int { return f.behind(address).call("GET", "/login", "").Code }
	if code := see("10.66.0.5"); code != http.StatusServiceUnavailable {
		t.Fatalf("one person's request beyond their limit answered %d", code)
	}
	if code := see("10.66.0.6"); code != http.StatusOK {
		t.Fatalf("one person took another's room behind the gate: %d", code)
	}
	if code := f.client("192.168.1.7:5000").call("GET", "/login", "").Code; code != http.StatusOK {
		t.Fatalf("someone who comes directly was counted with the gate: %d", code)
	}
	close(body.arrive)
	for range ingress.PerSource {
		if code := <-ended; code != http.StatusBadRequest {
			t.Fatalf("an empty sign-in answered %d", code)
		}
	}
	if code := see("10.66.0.5"); code != http.StatusOK {
		t.Fatalf("requests that ended still count: %d", code)
	}
}

// However a session begins, it knows the address it began from: Activity names
// that for everything done in it.
func TestEverySessionKnowsWhereItBegan(t *testing.T) {
	s, _, _, code := custodyFixture(t)
	now := time.Now()
	l, e := NewPersistent(passkeyOrigin, s, FromSources([]netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}), namedGate(t))
	if e != nil {
		t.Fatal("persistent lab refused")
	}
	t.Cleanup(func() { _ = l.Close() })
	l.mu.Lock()
	l.now = func() time.Time { return now }
	l.mu.Unlock()
	f := &passkeyLab{t: t, s: s, l: l, now: &now}
	began := func(what string, c *passkeyClient) {
		t.Helper()
		id, ok := tokenID(c.cookies[cookieName].Value)
		l.mu.Lock()
		defer l.mu.Unlock()
		if !ok || l.sessions[id] == nil || l.sessions[id].source != c.said[0] {
			t.Fatalf("%s: the session began from %+v, want %s", what, l.sessions[id], c.said[0])
		}
	}
	phone := func(c *passkeyClient) string {
		t.Helper()
		c.session("enroll")
		var seed struct{ Secret string }
		if json.Unmarshal(c.expect("POST", "/api/mfa/enrollment", "{}", 200).Body.Bytes(), &seed) != nil {
			t.Fatal("no seed")
		}
		c.expect("POST", "/api/mfa/confirm", inputJSON(map[string]string{"code": otpCode(t, seed.Secret, now.Unix()/30)}), 200)
		c.session("ready")
		return seed.Secret
	}
	alice := f.behind("10.66.0.5")
	alice.expect("POST", "/api/bootstrap", inputJSON(map[string]string{"code": code, "username": "alice", "password": alicePassword}), 204)
	began("the first account", alice)
	f.seed = phone(alice)
	began("a first phone", alice)
	alice.provedOnce()
	alice.expect("POST", "/api/mfa/recovery", "{}", 200)
	began("new recovery codes", alice)
	alice.session("ready")

	f.advance(31 * time.Second) // a code not used before
	again := f.behind("10.66.0.8")
	again.signIn()
	began("a password and a code", again)
	var invite struct{ ID, Code string }
	if json.Unmarshal(again.expect("POST", "/api/users", inputJSON(map[string]string{"username": "dave", "role": "user"}), 200).Body.Bytes(), &invite) != nil {
		t.Fatal("no invite")
	}
	dave := f.behind("10.66.0.6")
	dave.expect("POST", "/api/invite", inputJSON(map[string]string{"username": "dave", "code": invite.Code, "password": bobPassword}), 204)
	began("an invite", dave)
	secret := phone(dave)
	f.advance(31 * time.Second)
	reset := resetCode(t, again.expect("POST", "/api/users/"+invite.ID+"/password", "{}", 200))
	forgot := f.behind("10.66.0.7")
	forgot.expect("POST", "/api/password-reset", inputJSON(map[string]string{"username": "dave", "code": reset, "factor": otpCode(t, secret, now.Unix()/30), "password": nextPassword}), 204)
	began("a password reset", forgot)

	all := entries(t, s, activityFilter{})
	if len(all) < 10 {
		t.Fatalf("%d entries for all of this", len(all))
	}
	for _, entry := range all {
		if !strings.HasPrefix(entry.Source, "10.66.0.") {
			t.Errorf("%s was recorded from %q", entry.Kind, entry.Source)
		}
	}
}

// device is a browser behind an ordinary gate: a client that opens
// https://keybash.test and reaches the gate, whatever it is.
type device struct {
	t      *testing.T
	client *http.Client
	csrf   string
	header http.Header
}

func (d *device) call(method, path, body string) (int, []byte) {
	d.t.Helper()
	r, e := http.NewRequest(method, passkeyOrigin+path, strings.NewReader(body))
	if e != nil {
		d.t.Fatal(e)
	}
	r.Header = d.header.Clone()
	r.Header.Set("Origin", passkeyOrigin)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Keybash-Request", "1")
	r.Header.Set("X-Keybash-CSRF", d.csrf)
	showPageKey(r, "")
	answer, e := d.client.Do(r)
	if e != nil {
		d.t.Fatalf("%s %s did not answer: %v", method, path, e)
	}
	defer answer.Body.Close()
	data, _ := io.ReadAll(answer.Body)
	return answer.StatusCode, data
}

func (d *device) expect(method, path, body string, want int) []byte {
	d.t.Helper()
	code, data := d.call(method, path, body)
	if code != want {
		d.t.Fatalf("%s %s answered %d, want %d", method, path, code, want)
	}
	return data
}

func (d *device) session(stage string) {
	d.t.Helper()
	var data struct{ CSRF, Stage string }
	if json.Unmarshal(d.expect("GET", "/api/session", "", 200), &data) != nil || data.Stage != stage {
		d.t.Fatalf("session stage %q, want %q", data.Stage, stage)
	}
	d.csrf = data.CSRF
}

// ordinaryGate is a reverse proxy as people run them, in front of a started
// gateway: it ends the browser's TLS and says whose request it brings, in place
// of what the device wrote about that, or after it. The device's address is
// what device says, as the gate's own socket would have it.
func ordinaryGate(t *testing.T, gateway *httptest.Server, appends bool, device func(*http.Request) string) *httptest.Server {
	t.Helper()
	target := &url.URL{Scheme: "https", Host: gateway.Listener.Addr().String()}
	transport := &http.Transport{TLSClientConfig: gateway.Client().Transport.(*http.Transport).TLSClientConfig.Clone()}
	t.Cleanup(transport.CloseIdleConnections)
	proxy := &httputil.ReverseProxy{Transport: transport, ErrorLog: log.New(io.Discard, "", 0), Rewrite: func(p *httputil.ProxyRequest) {
		p.SetURL(target)
		p.Out.Host = p.In.Host
		if appends {
			p.Out.Header["X-Forwarded-For"] = p.In.Header["X-Forwarded-For"]
		}
		p.SetXForwarded()
	}}
	front := httptest.NewUnstartedServer(nil)
	startTLS(t, front, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = net.JoinHostPort(device(r), "40000")
		r.Header.Del("Fixture-Device")
		proxy.ServeHTTP(w, r)
	}))
	return front
}

// Keybash behind reverse proxies as people run them, over real connections:
// one that writes the address itself, one that adds it to what the device
// sent, and none at all. A person signs in and opens a terminal from their own
// address, and what a device writes about itself counts for nothing.
func TestKeybashBehindAnOrdinaryGate(t *testing.T) {
	const own, other = "10.66.0.5", "10.66.0.6"
	for name, c := range map[string]struct {
		appends, named bool
		source         string
		forged         int // the answer to a request with an address of the device's own making
	}{
		"writes the address":        {false, true, own, 200},
		"adds the address":          {true, true, own, 403},
		"a gate that is not named":  {false, false, "127.0.0.1", 200},
		"without a gate in between": {false, false, "127.0.0.1", 200},
	} {
		t.Run(name, func(t *testing.T) {
			// Loopback stands in for the network the gate and Keybash share.
			home := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
			options, gate := []Option{FromSources(home)}, netip.Addr{}
			if c.named {
				gate = netip.MustParseAddr("127.0.0.1")
				options = append(options, BehindGate(gate))
			}
			worker := &terminalWorker{closed: make(chan struct{})}
			l, codes, account := signedOutTerminal(t, passkeyOrigin, worker, "", options...)
			gateway := httptest.NewUnstartedServer(nil)
			wrapped, e := ingress.Wrap(gateway.Listener, home, gate, ingress.Limits{Source: ingress.PerSource, Gate: ingress.PerGate, All: ingress.Total})
			if e != nil {
				t.Fatal("valid wrap refused")
			}
			gateway.Listener = wrapped
			startTLS(t, gateway, l)
			open := gateway.Listener.Addr().String()
			trusted := gateway.Client().Transport.(*http.Transport).TLSClientConfig

			from := func(address string) *device { return newDevice(t, open, trusted, address) }
			if name != "without a gate in between" {
				front := ordinaryGate(t, gateway, c.appends, func(r *http.Request) string { return r.Header.Get("Fixture-Device") })
				from = func(address string) *device {
					return newDevice(t, front.Listener.Addr().String(), front.Client().Transport.(*http.Transport).TLSClientConfig, address)
				}
			}

			d := from(own)
			d.header.Set("X-Forwarded-For", "192.0.2.9")
			d.expect("GET", "/login", "", c.forged)
			d.header.Del("X-Forwarded-For")
			d.expect("POST", "/api/session", inputJSON(map[string]string{"username": "alice", "password": alicePassword}), 204)
			d.session("challenge")
			d.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": codes[0]}), 204)
			d.session("ready")
			d.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": codes[1]}), 204)
			var lease struct{ Lease string }
			if json.Unmarshal(d.expect("POST", "/api/remote/open", inputJSON(map[string]string{"account": account}), 200), &lease) != nil {
				t.Fatal("no lease")
			}
			if c.named {
				for i := range ingress.PerSource - 1 { // all the person's room but one
					leave, ok := l.people.Enter(netip.MustParseAddr(own))
					if !ok {
						t.Fatalf("%d requests are open already", i)
					}
					defer leave()
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			header := d.header.Clone()
			header.Set("Origin", passkeyOrigin)
			socket, _, e := websocket.Dial(ctx, strings.Replace(passkeyOrigin, "https:", "wss:", 1)+"/api/remote/socket", &websocket.DialOptions{HTTPClient: d.client, HTTPHeader: header})
			if e != nil {
				t.Fatal("the terminal's socket was refused")
			}
			defer socket.CloseNow()
			if socket.Write(ctx, websocket.MessageText, []byte(inputJSON(map[string]string{"csrf": d.csrf, "lease": lease.Lease}))) != nil {
				t.Fatal("proof write failed")
			}
			echoed := false
			for !echoed {
				kind, data, e := socket.Read(ctx)
				if e != nil {
					t.Fatal("the terminal ended")
				}
				if kind == websocket.MessageText && bytes.Contains(data, []byte(`"ready"`)) {
					_ = socket.Write(ctx, websocket.MessageBinary, []byte("through the gate"))
				}
				echoed = kind == websocket.MessageBinary && bytes.Contains(data, []byte("through the gate"))
			}
			if c.named {
				// The open terminal takes the last of that person's room, and
				// nobody else's.
				d.expect("GET", "/login", "", 503)
				from(other).expect("GET", "/login", "", 200)
			}
			recorded := map[string]string{}
			for _, entry := range entries(t, l.store, activityFilter{}) {
				recorded[entry.Kind] = entry.Source
			}
			for _, kind := range []string{"signed-in", "confirmed", "session-started", "account-key-used"} {
				if source, ok := recorded[kind]; !ok || source != c.source {
					t.Errorf("%s recorded=%v from %q, want %q", kind, ok, source, c.source)
				}
			}
			_ = socket.Close(websocket.StatusNormalClosure, "")
			if c.named {
				for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
					if code, _ := d.call("GET", "/login", ""); code == 200 {
						break
					}
					if time.Now().After(deadline) {
						t.Fatal("a terminal that ended still counts")
					}
				}
			}
		})
	}
}

func newDevice(t *testing.T, address string, trusted *tls.Config, from string) *device {
	t.Helper()
	jar, e := cookiejar.New(nil)
	if e != nil {
		t.Fatal(e)
	}
	config := trusted.Clone()
	config.ServerName = "example.com" // the fixture certificate's
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{TLSClientConfig: config, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", address)
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return &device{t: t, client: &http.Client{Transport: transport, Jar: jar}, header: http.Header{"Fixture-Device": {from}}}
}
