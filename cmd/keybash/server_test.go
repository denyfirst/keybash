package main

import (
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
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
	}), pair, &journal, func() time.Time { return start })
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
