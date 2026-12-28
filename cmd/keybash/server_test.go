package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/webcert"
)

// lockedBuffer is a journal the server's goroutines write to.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// The gateway's server goes on serving while strangers knock without TLS, and
// what it writes about them is bounded; a failure of its own is still written.
func TestTheServersOwnMessagesAreBounded(t *testing.T) {
	source := httptest.NewTLSServer(nil)
	pair, client := source.TLS.Certificates[0], source.Client()
	source.Close()
	// Over a connection used before, a browser asks again when it breaks.
	client.Transport.(*http.Transport).DisableKeepAlives = true
	var journal lockedBuffer
	start := time.Now()
	server := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/panic" {
			panic("a failure of Keybash")
		}
		_, _ = io.WriteString(w, "here")
	}), func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return &pair, nil }, &journal, func() time.Time { return start })
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(tls.NewListener(listener, server.TLSConfig)) }()
	defer func() { _ = server.Close(); <-served }()
	address := listener.Addr().String()
	for range 40 {
		c, e := net.Dial("tcp", address)
		if e != nil {
			t.Fatal(e)
		}
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\n\r\n")
		_, _ = io.Copy(io.Discard, c) // to its end: the server has said what it says
		_ = c.Close()
	}
	reply, e := client.Get("https://" + address + "/")
	if e != nil {
		t.Fatal(e)
	}
	body, _ := io.ReadAll(reply.Body)
	_ = reply.Body.Close()
	if string(body) != "here" {
		t.Fatalf("a visitor got %q", body)
	}
	if reply, e = client.Get("https://" + address + "/panic"); e == nil {
		_ = reply.Body.Close()
		t.Fatal("the failing page answered")
	}
	// The failure is written after its connection closes.
	for deadline := time.Now().Add(5 * time.Second); !strings.Contains(journal.String(), "a failure of Keybash") && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
	}
	said := journal.String()
	if n := strings.Count(said, "TLS handshake error"); n != 10 {
		t.Errorf("forty strangers wrote %d lines", n)
	}
	if n := strings.Count(said, "\n"); n != 11 || strings.Count(said, "http: panic serving") != 1 {
		t.Errorf("the journal holds %d lines: %.300q", n, said)
	}
	// The limits it had stay.
	if server.TLSConfig.MinVersion != tls.VersionTLS13 || server.MaxHeaderBytes != 8192 || server.ReadHeaderTimeout != 5*time.Second || server.ReadTimeout != 10*time.Second || server.WriteTimeout != 10*time.Second || server.IdleTimeout != 10*time.Second {
		t.Error("the server lost a limit")
	}
}

// While the gateway runs, a new certificate is shown to every connection that
// begins after it was taken, even from a browser that was here before; one
// that was open goes on, under the certificate it began with (ADR 0037).
// A connection keeps which certificate it began with, so whoever comes back
// over a new one is known to have taken the new certificate (ADR 0037).
func TestTheServerKnowsWhichCertificateAConnectionWasShown(t *testing.T) {
	now := time.Now()
	pair := func(days time.Duration) (string, string) {
		cert, key := pemFiles(t, certificate(t, nil, []string{"127.0.0.1"}, now.Add(-time.Hour), now.Add(days*24*time.Hour)))
		return cert, key
	}
	cert, key := pair(50)
	keeper, problem := webcert.Open(cert, key, "127.0.0.1", nil, time.Now, io.Discard)
	if problem != webcert.None {
		t.Fatal(problem)
	}
	server := newServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprint(w, keeper.Fresh(r.Context()))
	}), keeper.Show, io.Discard, time.Now)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(tls.NewListener(listener, server.TLSConfig)) }()
	defer func() { _ = server.Close(); <-served }()
	browser := func() *http.Client {
		return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}}} // #nosec G402 -- what is shown, not who is trusted, is tested.
	}
	ask := func(c *http.Client) string {
		t.Helper()
		answer, e := c.Get("https://" + listener.Addr().String())
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = answer.Body.Close() }()
		text, _ := io.ReadAll(answer.Body)
		return string(text)
	}
	open := browser()
	defer open.CloseIdleConnections()
	if ask(open) != "true" {
		t.Fatal("the server does not know what a connection was shown")
	}
	next, nextKey := pair(90)
	read := func(name string) string {
		text, e := os.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		return string(text)
	}
	given, problem := webcert.Read(read(next), read(nextKey), "127.0.0.1", time.Now())
	if _, tried := keeper.Try(given); problem != webcert.None || !tried {
		t.Fatalf("the new pair is not tried: %q", problem)
	}
	fresh := browser()
	defer fresh.CloseIdleConnections()
	if ask(open) != "false" || ask(fresh) != "true" {
		t.Fatal("a connection from before the new certificate passes for one that took it")
	}
}

func TestANewCertificateIsShownWithoutARestart(t *testing.T) {
	now := time.Now()
	pair := func(hours int64) tls.Certificate {
		return certificate(t, nil, []string{"127.0.0.1"}, now.Add(-time.Hour), now.Add(time.Duration(hours)*time.Hour))
	}
	first, second := pair(1000), pair(2000)
	cert, key := pemFiles(t, first)
	keeper, problem := webcert.Open(cert, key, "127.0.0.1", nil, time.Now, io.Discard)
	if problem != webcert.None {
		t.Fatal(problem)
	}
	server := newServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "here") }), keeper.Show, io.Discard, time.Now)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(tls.NewListener(listener, server.TLSConfig)) }()
	defer func() { _ = server.Close(); <-served }()
	trust := x509.NewCertPool()
	for _, c := range []tls.Certificate{first, second} {
		leaf, e := x509.ParseCertificate(c.Certificate[0])
		if e != nil {
			t.Fatal(e)
		}
		trust.AddCert(leaf)
	}
	// One browser: what it remembers of its earlier connections is kept.
	browser := &tls.Config{RootCAs: trust, MinVersion: tls.VersionTLS13, ClientSessionCache: tls.NewLRUClientSessionCache(8)}
	dial := func() *tls.Conn {
		t.Helper()
		c, e := tls.Dial("tcp", listener.Addr().String(), browser)
		if e != nil {
			t.Fatal(e)
		}
		return c
	}
	ask := func(c *tls.Conn) {
		t.Helper()
		if _, e := io.WriteString(c, "GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"); e != nil {
			t.Fatal(e)
		}
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		answer := make([]byte, 4096)
		if n, e := c.Read(answer); e != nil || !strings.HasSuffix(string(answer[:n]), "here") {
			t.Fatalf("the server answered %q, %v", answer[:n], e)
		}
	}
	shown := func(c *tls.Conn) string { return string(c.ConnectionState().PeerCertificates[0].Raw) }
	open := dial()
	defer func() { _ = open.Close() }()
	ask(open)
	again := dial()
	ask(again)
	if again.ConnectionState().DidResume {
		t.Fatal("a session was resumed: a browser would go on by the certificate it began with")
	}
	_ = again.Close()
	next, nextKey := pemFiles(t, second)
	for from, to := range map[string]string{next: cert, nextKey: key} {
		b, e := os.ReadFile(from)
		if e != nil || os.WriteFile(to, b, 0600) != nil {
			t.Fatal("the new pair was not put in place")
		}
	}
	if keeper.Look() != (webcert.Change{Taken: true}) {
		t.Fatal("the new pair was not taken")
	}
	ask(open)
	if shown(open) != string(first.Certificate[0]) {
		t.Fatal("an open connection changed its certificate")
	}
	after := dial()
	defer func() { _ = after.Close() }()
	ask(after)
	if shown(after) != string(second.Certificate[0]) || after.ConnectionState().DidResume {
		t.Fatal("a new connection was shown the old certificate")
	}
}
