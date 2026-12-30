package alerts

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strconv"
	"strings"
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
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "alerts test authority"},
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

// wordsOf is the text the sender writes for r.
func wordsOf(r Request) string {
	_, text := r.Message.Words(testOrigin)
	return text
}

// routed is the test-only seam: a sender whose dial takes host:port to a
// fake on loopback, and records every host:port it was asked for. Anything
// not routed is refused like a private address.
type routed struct {
	mu     sync.Mutex
	asked  []string
	routes map[string]string
}

func (r *routed) sender(roots *x509.CertPool) *sender {
	return &sender{origin: testOrigin, roots: roots, dial: func(ctx context.Context, host string, port int) (net.Conn, error) {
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

// fakeTelegram answers sendMessage like Telegram, or as a test says.
type fakeTelegram struct {
	server *httptest.Server
	mu     sync.Mutex
	paths  []string
	bodies []map[string]any
	// answer writes the reply; nil is Telegram's for a message sent.
	answer func(w http.ResponseWriter, r *http.Request)
}

func newFakeTelegram(t *testing.T, cert tls.Certificate) *fakeTelegram {
	t.Helper()
	f := &fakeTelegram{}
	f.server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var fields map[string]any
		_ = json.Unmarshal(body, &fields)
		f.mu.Lock()
		f.paths = append(f.paths, r.Method+" "+r.URL.Path+" "+r.Header.Get("Content-Type"))
		f.bodies = append(f.bodies, fields)
		answer := f.answer
		f.mu.Unlock()
		if answer != nil {
			answer(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true,"result":{"message_id":7}}`)
	}))
	f.server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	// A refused handshake is what some tests want; the server need not say so.
	f.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	f.server.StartTLS()
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeTelegram) seen() ([]string, []map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...), append([]map[string]any(nil), f.bodies...)
}

// fakeMail is a mail server for submission, on loopback, that does what a
// test says and records what it was sent.
type fakeMail struct {
	t        *testing.T
	listener net.Listener
	cert     tls.Certificate
	// implicit: TLS from the first byte, as on 465.
	implicit bool
	// noSTARTTLS: STARTTLS is neither offered nor taken, as when something
	// in the middle strips it.
	noSTARTTLS bool
	// mechanisms are offered after AUTH, before TLS too, to tempt a client.
	mechanisms string
	user, pass string
	// Replies a test sets in place of the usual.
	greeting, authReply, senderReply, dataReply string
	recipientReplies                            map[string]string
	// thinks is how long it looks at a message before it says anything.
	thinks time.Duration

	mu          sync.Mutex
	connections int
	log         []string // each command's verb, "AUTH(tls)" or "AUTH(plain)"
	recipients  []string // accepted
	data        string
}

// newFakeMail starts a fake with the settings a test gives. They are made
// before it starts, since the race detector cannot see that a connection
// orders a test's writes before the server's reads.
func newFakeMail(t *testing.T, cert tls.Certificate, implicit bool, settings ...func(*fakeMail)) *fakeMail {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeMail{t: t, listener: l, cert: cert, implicit: implicit, mechanisms: "PLAIN LOGIN", user: "alerts@example.test", pass: "pässword 1", greeting: "220 fake ESMTP"}
	for _, set := range settings {
		set(f)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.connections++
			f.mu.Unlock()
			f.serve(conn)
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-done })
	return f
}

func (f *fakeMail) address() string { return f.listener.Addr().String() }

func (f *fakeMail) record(entry string) {
	f.mu.Lock()
	f.log = append(f.log, entry)
	f.mu.Unlock()
}

func (f *fakeMail) seen() (int, []string, []string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connections, append([]string(nil), f.log...), append([]string(nil), f.recipients...), f.data
}

func (f *fakeMail) serve(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	config := &tls.Config{Certificates: []tls.Certificate{f.cert}, MinVersion: tls.VersionTLS12}
	secure := false
	if f.implicit {
		s := tls.Server(conn, config)
		if s.Handshake() != nil {
			return
		}
		conn, secure = s, true
	}
	text := textproto.NewConn(conn)
	reply := func(lines ...string) bool {
		for _, line := range lines {
			if text.PrintfLine("%s", line) != nil {
				return false
			}
		}
		return true
	}
	if !reply(f.greeting) || !strings.HasPrefix(f.greeting, "220") {
		return
	}
	for {
		line, err := text.ReadLine()
		if err != nil {
			return
		}
		verb, rest, _ := strings.Cut(line, " ")
		verb = strings.ToUpper(verb)
		switch verb {
		case "EHLO":
			f.record("EHLO")
			lines := []string{"250-fake.example.test"}
			if !secure && !f.noSTARTTLS {
				lines = append(lines, "250-STARTTLS")
			}
			if f.mechanisms != "" {
				lines = append(lines, "250-AUTH "+f.mechanisms)
			}
			reply(append(lines, "250 8BITMIME")...)
		case "HELO":
			f.record("HELO")
			reply("250 fake.example.test")
		case "STARTTLS":
			f.record("STARTTLS")
			if secure || f.noSTARTTLS {
				reply("502 not here")
				continue
			}
			reply("220 go ahead")
			s := tls.Server(conn, config)
			if s.Handshake() != nil {
				return
			}
			conn, secure = s, true
			text = textproto.NewConn(conn)
		case "AUTH":
			f.record(map[bool]string{true: "AUTH(tls)", false: "AUTH(plain)"}[secure])
			mechanism, initial, _ := strings.Cut(rest, " ")
			switch {
			case f.authReply != "":
				reply(f.authReply)
			case !strings.EqualFold(mechanism, "PLAIN") || !secure:
				reply("504 not this way")
			default:
				raw, err := base64.StdEncoding.DecodeString(initial)
				if err == nil && string(raw) == "\x00"+f.user+"\x00"+f.pass {
					reply("235 welcome")
				} else {
					reply("535 no")
				}
			}
		case "MAIL":
			f.record("MAIL " + rest)
			if f.senderReply != "" {
				reply(f.senderReply)
			} else {
				reply("250 ok")
			}
		case "RCPT":
			f.record("RCPT")
			to := strings.TrimSuffix(strings.TrimPrefix(rest, "TO:<"), ">")
			if r, ok := f.recipientReplies[to]; ok {
				reply(r)
				continue
			}
			f.mu.Lock()
			f.recipients = append(f.recipients, to)
			f.mu.Unlock()
			reply("250 ok")
		case "DATA":
			f.record("DATA")
			reply("354 go on")
			data, err := text.ReadDotBytes()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.data = string(data)
			f.mu.Unlock()
			time.Sleep(f.thinks)
			if f.dataReply != "" {
				reply(f.dataReply)
			} else {
				reply("250 queued")
			}
		case "RSET", "NOOP":
			f.record(verb)
			reply("250 ok")
		case "QUIT":
			f.record("QUIT")
			reply("221 bye")
			return
		default:
			f.record("?" + verb)
			reply("500 what")
		}
	}
}
