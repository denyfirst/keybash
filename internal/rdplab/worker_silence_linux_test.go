//go:build linux && amd64

package rdplab

import (
	"errors"
	"io"
	"net"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// A proxy that closes its side has its last words sent before the bridge ends.
func TestTheBridgeSendsTheProxysLastWords(t *testing.T) {
	proxy, local := bridgePair(t)
	target, far := bridgePair(t)
	done := make(chan struct{})
	go func() { relayRDP(local, target); close(done) }()
	words := make([]byte, 1<<20)
	go func() { _, _ = proxy.Write(words); _ = proxy.Close() }()
	_ = far.SetDeadline(time.Now().Add(10 * time.Second))
	if n, err := io.Copy(io.Discard, far); n != int64(len(words)) || err != nil {
		t.Fatalf("the server read %d bytes, %v", n, err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the bridge goes on")
	}
}

// It is a reset also when the proxy sent nothing more and nothing of its is
// unread, where a plain close would be a plain end.
func TestTheBridgeTellsSilenceToAQuietProxy(t *testing.T) {
	proxy, local := bridgePair(t)
	target, far := bridgePair(t)
	// The server takes a little and the kernel here holds the rest.
	if far.SetReadBuffer(4096) != nil || target.SetWriteBuffer(1<<20) != nil {
		t.Fatal("no buffers")
	}
	raw, err := target.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	_ = raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 1000) })
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { relayRDP(local, target); close(done) }()
	_ = proxy.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := proxy.Write(make([]byte, 256*1024)); err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.Read(make([]byte, 1)); !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("the proxy reads %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the bridge goes on")
	}
}

func bridgePair(t *testing.T) (near, far *net.TCPConn) {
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

// The bridge passes on that the server stopped answering as a connection
// broken off, and every other end as one that closed.
func TestTheBridgeTellsSilenceFromAnEnd(t *testing.T) {
	for name, server := range map[string]func(c *net.TCPConn){
		"closed":     func(c *net.TCPConn) { _ = c.Close() },
		"broken off": func(c *net.TCPConn) { _ = c.SetLinger(0); _ = c.Close() },
		"silent":     func(*net.TCPConn) {}, // it reads nothing, and its window fills
	} {
		t.Run(name, func(t *testing.T) {
			proxy, local := bridgePair(t)
			target, far := bridgePair(t)
			raw, err := target.SyscallConn()
			if err != nil {
				t.Fatal(err)
			}
			_ = raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, 1000) })
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan struct{})
			go func() { relayRDP(local, target); close(done) }()
			_ = proxy.SetDeadline(time.Now().Add(30 * time.Second))
			// The proxy goes on writing: at the end something is unread.
			wrote := make(chan error, 1)
			go func() {
				for {
					if _, err := proxy.Write(make([]byte, 64*1024)); err != nil {
						wrote <- err
						return
					}
				}
			}()
			if _, err = far.Write([]byte("last words")); err != nil {
				t.Fatal(err)
			}
			said := make([]byte, 10)
			if _, err = io.ReadFull(proxy, said); err != nil || string(said) != "last words" {
				t.Fatalf("the proxy reads %q, %v", said, err)
			}
			server(far)
			_, err = proxy.Read(make([]byte, 1))
			if name == "silent" {
				// The kernel tells a reset once: to the read or to the write.
				if writing := <-wrote; !errors.Is(err, syscall.ECONNRESET) && !errors.Is(writing, syscall.ECONNRESET) {
					t.Fatalf("the proxy reads %v and writes %v", err, writing)
				}
			} else if err != io.EOF {
				t.Fatalf("the proxy reads %v", err)
			} else {
				// Nor does its write hear of a reset: what it still sends is taken.
				select {
				case writing := <-wrote:
					t.Fatalf("the proxy writes %v", writing)
				case <-time.After(200 * time.Millisecond):
				}
			}
			_ = proxy.Close()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the bridge goes on")
			}
		})
	}
}
