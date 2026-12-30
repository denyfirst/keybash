package targetguard

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func tcpPair(t *testing.T) (near, far *net.TCPConn) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.Dial("tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close() })
	return client.(*net.TCPConn), server.(*net.TCPConn)
}

// Every connection to a server carries the limit, as the worker gets it.
func TestAConnectionToAServerHasALimitForSilence(t *testing.T) {
	near, _ := tcpPair(t)
	to := netip.MustParseAddrPort("10.20.30.40:22")
	p := testPolicy(t, []netip.AddrPort{to}, nil)
	p.dial = func(context.Context, string, string) (net.Conn, error) { return near, nil }
	conn, err := p.DialContext(t.Context(), to)
	if err != nil {
		t.Fatal(err)
	}
	limit := 0
	onSocket(conn, func(fd int) { limit, err = unix.GetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT) })
	if err != nil || limit != 150000 {
		t.Fatalf("the limit is %d ms, %v", limit, err)
	}
}

// A server that takes nothing any more, and answers nothing, is told apart from
// one that closes the connection or breaks it off.
func TestAServerThatStoppedAnsweringIsKnown(t *testing.T) {
	t.Run("stopped", func(t *testing.T) {
		near, _ := tcpPair(t)
		onSocket(near, func(fd int) { _ = unix.SetsockoptInt(fd, unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 1000) })
		_ = near.SetDeadline(time.Now().Add(30 * time.Second))
		var err error
		for err == nil {
			_, err = near.Write(make([]byte, 64*1024))
		}
		if !errors.Is(err, syscall.ETIMEDOUT) || !Unanswered(near, err) {
			t.Fatalf("it ended with %v", err)
		}
	})
	t.Run("closed", func(t *testing.T) {
		near, far := tcpPair(t)
		_ = far.Close()
		if _, err := near.Read(make([]byte, 1)); err != io.EOF || Unanswered(near, err) || Unanswered(near, nil) {
			t.Fatalf("it ended with %v", err)
		}
	})
	t.Run("broken off", func(t *testing.T) {
		near, far := tcpPair(t)
		_ = far.SetLinger(0)
		_ = far.Close()
		if _, err := near.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) || Unanswered(near, err) {
			t.Fatalf("it ended with %v", err)
		}
	})
	// Whoever the kernel does not tell why asks when the last answer came.
	near, far := tcpPair(t)
	time.Sleep(700 * time.Millisecond)
	if quiet := quietFor(near); quiet < 500*time.Millisecond || quiet > 20*time.Second {
		t.Fatalf("quiet for %v", quiet)
	}
	if _, err := far.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := near.Read(make([]byte, 1)); err != nil {
		t.Fatal(err)
	}
	if quiet := quietFor(near); quiet > 400*time.Millisecond {
		t.Fatalf("quiet for %v after an answer", quiet)
	}
	_ = near.Close()
	if quietFor(near) != 0 {
		t.Fatal("a closed connection was asked")
	}
}
