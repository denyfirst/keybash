package alerts

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/denyfirst/keybash/internal/updates"
)

// needsHalfClose skips, on Windows only, a test in which the gateway's
// half-close must reach the sender. Windows' AF_UNIX loses one now and then
// (4 in 2000 tries, in plain Go), which leaves the reader waiting for its
// deadline. The sender runs only on Linux, where the kernel always delivers
// it, and CI runs these there.
func needsHalfClose(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("Windows' AF_UNIX loses a half-close now and then; the sender runs on Linux, where CI runs this")
	}
}

// socketDir is short, so the socket's path fits on every system.
func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "kba")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// serveOnce listens on socket and answers one connection with s, as
// systemd's socket and one sender run do.
func serveOnce(t *testing.T, socket string, s *sender) chan error {
	t.Helper()
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		err := serve(context.Background(), l, s)
		// Closed before the answer is reported, so the next run can listen.
		l.Close()
		done <- err
	}()
	return done
}

// The gateway and the sender speak over the socket: the request goes whole
// and the status comes back. A request that fails its checks is answered
// Invalid and never sent.
func TestTheGatewayAndTheSenderSpeakOverTheSocket(t *testing.T) {
	needsHalfClose(t)
	ca := newAuthority(t)
	fake := newFakeTelegram(t, ca.issue(t, telegramHost))
	route := &routed{routes: map[string]string{telegramHost + ":443": fake.server.Listener.Addr().String()}}
	socket := filepath.Join(socketDir(t), "s.sock")
	ctx := context.Background()

	done := serveOnce(t, socket, route.sender(ca.roots))
	if status, err := Send(ctx, updates.NewLine(socket), telegramRequest()); status != Sent || err != nil {
		t.Fatalf("Send = %c %v", status, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if paths, _ := fake.seen(); len(paths) != 1 {
		t.Fatalf("Telegram was asked %d times", len(paths))
	}

	// A request in another shape, as a gateway taken over might send.
	for name, raw := range map[string]string{
		"a cut request":      requestMagic + "T\x03",
		"nothing":            "",
		"a request too long": requestMagic + "T\x03" + strings.Repeat("a", maxRequest),
	} {
		done = serveOnce(t, socket, route.sender(ca.roots))
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(conn, raw)
		_ = conn.(*net.UnixConn).CloseWrite()
		status, err := ReadAnswer(conn)
		conn.Close()
		// The sender stops reading at its bound, so the system may reset a
		// connection it closes with bytes still unread before its answer
		// arrives. What matters is that nothing was sent (below).
		if (status != Invalid || err != nil) && !(len(raw) > maxRequest && errors.Is(err, ErrUnreadable)) {
			t.Errorf("%s: %c %v", name, status, err)
		}
		if err := <-done; err != nil {
			t.Errorf("%s: serve: %v", name, err)
		}
	}
	if len(route.dialled()) != 1 {
		t.Fatalf("a refused request was sent: %q", route.dialled())
	}

	// A refusal comes back as its status, and serve has nothing to say.
	fake.mu.Lock()
	fake.answer = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusUnauthorized) }
	fake.mu.Unlock()
	done = serveOnce(t, socket, route.sender(ca.roots))
	if status, err := Send(ctx, updates.NewLine(socket), telegramRequest()); status != SignInRefused || err != nil {
		t.Fatalf("a refused token: %c %v", status, err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}

	// The gateway checks first, and asks nobody with a bad request.
	bad := telegramRequest()
	bad.Chat = "ops"
	if status, err := Send(ctx, updates.NewLine(filepath.Join(filepath.Dir(socket), "none.sock")), bad); status != Invalid || !errors.Is(err, ErrInvalid) {
		t.Fatalf("a bad request: %c %v", status, err)
	}
}

// A sender that is missing, silent or speaks in another shape gives no
// status, only an error that says which.
func TestTheGatewayReadsOnlyAStatus(t *testing.T) {
	needsHalfClose(t)
	dir := socketDir(t)
	if _, err := Send(context.Background(), updates.NewLine(filepath.Join(dir, "none.sock")), telegramRequest()); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no sender: %v", err)
	}
	for name, c := range map[string]struct {
		answer string
		want   error
	}{
		"silence":           {"", ErrUnavailable},
		"another shape":     {"250 ok\r\n", ErrUnreadable},
		"an unknown byte":   {answerMagic + "?", ErrUnreadable},
		"a status and more": {answerMagic + "S and more", ErrUnreadable},
	} {
		socket := filepath.Join(dir, "s.sock")
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = io.ReadAll(conn)
				_, _ = io.WriteString(conn, c.answer)
				conn.Close()
			}
		}()
		status, err := Send(context.Background(), updates.NewLine(socket), telegramRequest())
		l.Close()
		if status != 0 || !errors.Is(err, c.want) {
			t.Errorf("%s: %c %v", name, status, err)
		}
	}
}

// The token goes to Telegram and nowhere else: not to a log line, not into
// serve's error, not into the answer, whichever way a send ends. Telegram
// takes it in the address, and an error about a request repeats its address.
func TestTheTokenGoesOnlyToTelegram(t *testing.T) {
	needsHalfClose(t)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	ca := newAuthority(t)
	fake := newFakeTelegram(t, ca.issue(t, telegramHost))
	other := newFakeTelegram(t, newAuthority(t).issue(t, telegramHost))
	socket := filepath.Join(socketDir(t), "s.sock")
	for name, route := range map[string]*routed{
		"sent":        {routes: map[string]string{telegramHost + ":443": fake.server.Listener.Addr().String()}},
		"unreachable": {routes: map[string]string{telegramHost + ":443": "127.0.0.1:1"}},
		"untrusted":   {routes: map[string]string{telegramHost + ":443": other.server.Listener.Addr().String()}},
		"not public":  {},
	} {
		done := serveOnce(t, socket, route.sender(ca.roots))
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		if WriteRequest(conn, telegramRequest()) != nil || conn.(*net.UnixConn).CloseWrite() != nil {
			t.Fatal("the request did not go")
		}
		answer, _ := io.ReadAll(conn)
		conn.Close()
		if err := <-done; err != nil {
			t.Errorf("%s: serve said %v", name, err)
		}
		if len(answer) != len(answerMagic)+1 || bytes.Contains(answer, []byte(testToken)) {
			t.Errorf("%s: answered %q", name, answer)
		}
	}
	if strings.Contains(logged.String(), testToken) || strings.Contains(logged.String(), strings.SplitN(testToken, ":", 2)[1]) {
		t.Fatalf("the token was logged: %q", logged.String())
	}
}
