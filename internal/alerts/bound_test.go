package alerts

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// counted counts what a delivery read from the connection itself, under any
// TLS.
type counted struct {
	net.Conn
	read *atomic.Int64
}

func (c counted) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.read.Add(int64(n))
	return n, err
}

// countedSender dials address whatever it is asked for, and counts the
// connections and the bytes read.
func countedSender(roots *x509.CertPool, address string) (s *sender, dials, read *atomic.Int64) {
	dials, read = new(atomic.Int64), new(atomic.Int64)
	return &sender{origin: testOrigin, roots: roots, dial: func(ctx context.Context, _ string, _ int) (net.Conn, error) {
		dials.Add(1)
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", address)
		if err != nil {
			return nil, err
		}
		return counted{conn, read}, nil
	}}, dials, read
}

// flooding is a service that does what talk says on each connection, and then
// sends endless over and over until the other side is gone.
func flooding(t *testing.T, talk func(net.Conn) (io.Writer, string)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
			if w, endless := talk(conn); w != nil {
				block := []byte(strings.Repeat(endless, 1+8192/len(endless)))
				for err == nil {
					_, err = w.Write(block)
				}
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-done })
	return l.Addr().String()
}

// A service that never stops sending is cut off after maxFromServer bytes, at
// every step: before TLS, during its handshake and after it, for mail on
// either port and for Telegram. The delivery ends at once, in a status, on
// the one connection.
func TestAServiceThatNeverStopsSendingIsCutOff(t *testing.T) {
	ca := newAuthority(t)
	secure := func(conn net.Conn, protocols ...string) *tls.Conn {
		s := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{ca.issue(t, mailHost, telegramHost)}, MinVersion: tls.VersionTLS12, NextProtos: protocols})
		// When it fails, so does every write after it.
		_ = s.Handshake()
		return s
	}
	// say sends lines and waits for one after each: enough of a conversation
	// to come to the step wanted.
	say := func(conn net.Conn, lines ...string) {
		for _, line := range lines {
			_, _ = io.WriteString(conn, line+"\r\n")
			var b [1]byte
			for b[0] != '\n' {
				if _, err := io.ReadFull(conn, b[:]); err != nil {
					return
				}
			}
		}
	}
	onMail := mailRequest()
	onMail465 := onMail
	onMail465.Port = 465
	for name, c := range map[string]struct {
		request Request
		talk    func(net.Conn) (io.Writer, string)
	}{
		"a greeting without an end":   {onMail, func(conn net.Conn) (io.Writer, string) { return conn, "220 hello " }},
		"a greeting of endless lines": {onMail, func(conn net.Conn) (io.Writer, string) { return conn, "220-\r\n" }},
		"a greeting under TLS":        {onMail465, func(conn net.Conn) (io.Writer, string) { return secure(conn), "220-hello\r\n" }},
		"what it offers":              {onMail, func(conn net.Conn) (io.Writer, string) { say(conn, "220 fake"); return conn, "250-SIZE\r\n" }},
		"the answer to STARTTLS": {onMail, func(conn net.Conn) (io.Writer, string) {
			say(conn, "220 fake", "250-fake\r\n250 STARTTLS")
			return conn, "220-\r\n"
		}},
		"after STARTTLS": {onMail, func(conn net.Conn) (io.Writer, string) {
			say(conn, "220 fake", "250-fake\r\n250 STARTTLS")
			_, _ = io.WriteString(conn, "220 go\r\n")
			return secure(conn), "250-SIZE\r\n"
		}},
		"the answer to the password": {onMail465, func(conn net.Conn) (io.Writer, string) {
			s := secure(conn)
			say(s, "220 fake", "250-fake\r\n250 AUTH PLAIN")
			return s, "235-welcome\r\n"
		}},
		"Telegram, frames without a reply": {telegramRequest(), func(conn net.Conn) (io.Writer, string) {
			s := secure(conn, "h2")
			go func() { _, _ = io.Copy(io.Discard, s) }()
			// Settings, then pings for ever.
			_, _ = s.Write([]byte{0, 0, 0, 4, 0, 0, 0, 0, 0})
			return s, "\x00\x00\x08\x06\x00\x00\x00\x00\x00keybash!"
		}},
	} {
		s, dials, read := countedSender(ca.roots, flooding(t, c.talk))
		began := time.Now()
		got := s.deliver(context.Background(), c.request)
		if got != Unreachable {
			t.Errorf("%s: %c, want %c", name, got, Unreachable)
		}
		if n := read.Load(); n != maxFromServer || dials.Load() != 1 {
			t.Errorf("%s: read %d bytes on %d connections, want %d on one", name, n, dials.Load(), maxFromServer)
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("%s: ended after %v", name, took)
		}
	}
}

// An ordinary delivery reads a small part of the bound, with a mail server
// that says a lot too: a long greeting, and a reply of many lines.
func TestAnOrdinaryDeliveryStaysFarUnderTheBound(t *testing.T) {
	ca := newAuthority(t)
	cert := ca.issue(t, mailHost, telegramHost)
	talkative := func(f *fakeMail) {
		f.greeting = strings.Repeat("220-"+strings.Repeat("welcome ", 60)+"\r\n", 40) + "220 fake ESMTP"
	}
	port465 := mailRequest()
	port465.Port = 465
	for name, c := range map[string]struct {
		address string
		request Request
		most    int64
	}{
		"mail on 587":        {newFakeMail(t, cert, false).address(), mailRequest(), 8 << 10},
		"mail on 465":        {newFakeMail(t, cert, true).address(), port465, 8 << 10},
		"a talkative server": {newFakeMail(t, cert, false, talkative).address(), mailRequest(), 32 << 10},
		"Telegram":           {newFakeTelegram(t, cert).server.Listener.Addr().String(), telegramRequest(), 8 << 10},
	} {
		s, _, read := countedSender(ca.roots, c.address)
		if got := s.deliver(context.Background(), c.request); got != Sent {
			t.Errorf("%s: %c", name, got)
		}
		if n := read.Load(); n < 500 || n > c.most {
			t.Errorf("%s: read %d bytes", name, n)
		}
	}
}

// The bound counts across reads, gives what fits first and then only the
// error, without reading on.
func TestTheBoundIsExact(t *testing.T) {
	near, far := net.Pipe()
	defer near.Close()
	defer far.Close()
	go func() { _, _ = far.Write([]byte("0123456789")) }()
	c := &boundedConn{Conn: near, left: 7}
	first, second := make([]byte, 6), make([]byte, 64)
	n, err := c.Read(first)
	m, err2 := c.Read(second)
	if n != 6 || err != nil || m != 1 || err2 != nil || string(first)+string(second[:m]) != "0123456" {
		t.Fatalf("read %d %v and %d %v", n, err, m, err2)
	}
	if n, err := c.Read(second); n != 0 || !errors.Is(err, errTooMuch) {
		t.Fatalf("past the bound: %d %v", n, err)
	}
}
