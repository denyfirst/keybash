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

// A browser on a slow line takes long for what the server sent last. The proxy
// is still told an end, after all of that, however much it sends meanwhile, and
// wherever the bridge holds the rest: with the proxy's side, or not read yet.
func TestAnEndReachesAProxyThatIsFarBehind(t *testing.T) {
	for name, room := range map[string]int{"passed on": 1 << 20, "not read yet": 4096} {
		t.Run(name, func(t *testing.T) {
			proxy, local := bridgePair(t)
			target, far := bridgePair(t)
			if proxy.SetReadBuffer(4096) != nil || local.SetWriteBuffer(room) != nil || target.SetReadBuffer(1<<20) != nil {
				t.Fatal("no buffers")
			}
			done := make(chan struct{})
			go func() { relayRDP(local, target); close(done) }()
			// The bridge has the first half in hand when the second comes.
			words := make([]byte, 192*1024)
			_ = far.SetWriteDeadline(time.Now().Add(5 * time.Second))
			for _, half := range [][]byte{words[:96*1024], words[96*1024:]} {
				if _, err := far.Write(half); err != nil {
					t.Fatal("no last words", err)
				}
				time.Sleep(200 * time.Millisecond)
			}
			_ = far.Close()
			for start := time.Now(); time.Since(start) < bridgeDrain+time.Second/2; time.Sleep(50 * time.Millisecond) {
				if _, err := proxy.Write([]byte("a key")); err != nil {
					t.Fatalf("the proxy writes: %v", err)
				}
			}
			_ = proxy.SetReadDeadline(time.Now().Add(10 * time.Second))
			if n, err := io.Copy(io.Discard, proxy); n != int64(len(words)) || err != nil {
				t.Fatalf("the proxy reads %d of %d bytes, %v", n, len(words), err)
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

// A proxy that is gone ends the bridge at once, also when the server is quiet.
func TestTheBridgeEndsWithABrokenProxy(t *testing.T) {
	proxy, local := bridgePair(t)
	target, far := bridgePair(t)
	done := make(chan struct{})
	go func() { relayRDP(local, target); close(done) }()
	if _, err := proxy.Write([]byte("a key")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(far, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	_ = proxy.SetLinger(0)
	_ = proxy.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the bridge goes on")
	}
	_ = far.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := far.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("the server reads %d, %v", n, err)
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
