package identity

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

// A body in pieces is refused whoever sends it, and the connection ends with
// that answer: what follows it is never read as a request of its own. The
// same request with its length named goes through, and so does the next one.
func TestABodyInPiecesIsRefused(t *testing.T) {
	server, origin := tlsFixture(t)
	l, err := NewLab(origin, accounts(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	startTLS(t, server, l)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	host := strings.TrimPrefix(origin, "https://")
	sent := func(raw string) (statuses []int) {
		t.Helper()
		c, err := tls.Dial("tcp", host, &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err = io.WriteString(c, raw); err != nil {
			t.Fatal(err)
		}
		r := bufio.NewReader(c)
		for {
			answer, err := http.ReadResponse(r, nil)
			if err != nil {
				return statuses
			}
			_, _ = io.Copy(io.Discard, answer.Body)
			_ = answer.Body.Close()
			statuses = append(statuses, answer.StatusCode)
			if answer.Close {
				if _, err := r.ReadByte(); err != io.EOF {
					t.Errorf("the connection goes on after its last answer: %v", err)
				}
				return statuses
			}
		}
	}
	const body = `{"username":"alice","password":"wrong password 1"}`
	head := "POST /api/session HTTP/1.1\r\nHost: " + host + "\r\nOrigin: " + origin + "\r\nX-Keybash-Request: 1\r\nContent-Type: application/json\r\n"
	next := "GET /login HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
	pieces := "32\r\n" + body + "\r\n0\r\n\r\n"
	if len(body) != 0x32 {
		t.Fatalf("the body has %d bytes", len(body))
	}
	if got := sent(head + "Content-Length: 50\r\n\r\n" + body + next); len(got) != 2 || got[0] == http.StatusLengthRequired || got[1] != http.StatusOK {
		t.Fatalf("a body with its length: %v", got)
	}
	for name, raw := range map[string]string{
		"in pieces":               head + "Transfer-Encoding: chunked\r\n\r\n" + pieces,
		"in pieces with a length": head + "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n" + pieces,
		"a page asked for so":     "GET /login HTTP/1.1\r\nHost: " + host + "\r\nTransfer-Encoding: chunked\r\n\r\n" + pieces,
	} {
		if got := sent(raw + next); len(got) != 1 || got[0] != http.StatusLengthRequired {
			t.Errorf("%s: %v", name, got)
		}
	}
}
