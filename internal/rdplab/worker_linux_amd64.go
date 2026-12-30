//go:build linux && amd64

package rdplab

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/denyfirst/keybash/internal/targetguard"
	"golang.org/x/sys/unix"
)

const rdpWorkerHello = "keybash-rdp-worker/v1\n"
const rdpWorkerReady = "keybash-rdp-ready/v1\n"

type rdpConnection struct {
	ctx     context.Context
	cancel  context.CancelFunc
	in, out *os.File
	done    <-chan struct{}
	once    sync.Once
}

func newRDPConnection(ctx context.Context, cancel context.CancelFunc, in, out *os.File, done <-chan struct{}) *rdpConnection {
	c := &rdpConnection{ctx: ctx, cancel: cancel, in: in, out: out, done: done}
	context.AfterFunc(ctx, func() { _ = in.Close(); _ = out.Close() })
	return c
}
func (c *rdpConnection) Read(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, errNative
	}
	n, e := c.out.Read(p)
	if c.ctx.Err() != nil {
		clear(p[:n])
		return 0, errNative
	}
	return n, e
}
func (c *rdpConnection) Write(p []byte) (int, error) {
	if c.ctx.Err() != nil {
		return 0, errNative
	}
	return c.in.Write(p)
}

// goodbyeWait bounds how long a closed desktop's worker may take to finish by
// itself: the proxy's disconnect to Windows (1 s at most) and the bridge
// passing it on (1 s at most).
const goodbyeWait = 2 * time.Second

// Close ends the desktop. Both pipes close first, so nothing more crosses
// between the browser and the proxy; the proxy reads the end of its input,
// tells Windows the session is over, and exits. Only then, or after
// goodbyeWait, is the lease revoked, which kills whatever is left. A worker
// killed at once left Windows holding the session, and a desktop opened again
// at once got no picture. A lease revoked from outside is killed at once, as
// its context has already ended.
func (c *rdpConnection) Close() error {
	c.once.Do(func() {
		_ = c.in.Close()
		_ = c.out.Close()
		wait := time.NewTimer(goodbyeWait)
		select {
		case <-c.done:
		case <-c.ctx.Done():
		case <-wait.C:
		}
		wait.Stop()
		c.cancel()
	})
	select {
	case <-c.done:
		return nil
	case <-time.After(3 * time.Second):
		return errNative
	}
}
func (c *rdpConnection) LocalAddr() net.Addr  { return &net.UnixAddr{Net: "unix", Name: "private-rdp"} }
func (c *rdpConnection) RemoteAddr() net.Addr { return c.LocalAddr() }
func (c *rdpConnection) SetDeadline(t time.Time) error {
	if c.SetReadDeadline(t) != nil || c.SetWriteDeadline(t) != nil {
		return errNative
	}
	return nil
}
func (c *rdpConnection) SetReadDeadline(t time.Time) error  { return c.out.SetReadDeadline(t) }
func (c *rdpConnection) SetWriteDeadline(t time.Time) error { return c.in.SetWriteDeadline(t) }

func readRDPMarker(r io.Reader, marker string) error {
	p := make([]byte, len(marker))
	_, err := io.ReadFull(r, p)
	if err != nil || string(p) != marker {
		return errNative
	}
	return nil
}
func finishRDPSetup(c *rdpConnection, setup context.Context) error {
	stop := context.AfterFunc(setup, c.cancel)
	defer stop()
	deadline, _ := setup.Deadline()
	if c.SetDeadline(deadline) != nil || readRDPMarker(c, rdpWorkerHello) != nil || readRDPMarker(c, rdpWorkerReady) != nil || setup.Err() != nil || c.ctx.Err() != nil || !stop() || c.SetDeadline(time.Time{}) != nil {
		return errNative
	}
	return nil
}

// RunNativeWorker never accepts a command, path, destination or environment
// from its input. Read-only sealed mounts supply only pinned public trust.
// Credentials pass verbatim through private pipes to Keybash's RDP proxy, the
// one program it starts.
func RunNativeWorker(parentNS string, uid, gid uint32) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if uid < 1 || gid < 1 || uid > 2147483647 || gid > 2147483647 || uid == 65534 || gid == 65534 || os.Getuid() != int(uid) || os.Geteuid() != int(uid) || os.Getgid() != int(gid) || os.Getegid() != int(gid) {
		return errNative
	}
	groups, e := os.Getgroups()
	if e != nil || len(groups) != 0 {
		return errNative
	}
	status, e := os.ReadFile("/proc/self/status")
	if e != nil {
		return errNative
	}
	for _, f := range []string{"CapEff", "CapPrm", "CapBnd", "CapAmb"} {
		if !strings.Contains(string(status), f+":\t0000000000000000") {
			return errNative
		}
	}
	if !strings.Contains(string(status), "NoNewPrivs:\t1") || !strings.Contains(string(status), "Seccomp:\t2") {
		return errNative
	}
	ns, e := os.Readlink("/proc/self/ns/net")
	if e != nil || ns == parentNS || !strings.HasPrefix(parentNS, "net:[") {
		return errNative
	}
	if unix.Unshare(0) != unix.EPERM {
		return errNative
	}
	if unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) != nil {
		return errNative
	}
	// RLIMIT_NPROC counts every task of the one worker UID, desktops and SSH
	// sessions together; the slice's TasksMax bounds them all.
	for _, limit := range []struct {
		kind  int
		value uint64
	}{{unix.RLIMIT_CORE, 0}, {unix.RLIMIT_NOFILE, 128}, {unix.RLIMIT_NPROC, 1024}, {unix.RLIMIT_AS, 2 << 30}} {
		if unix.Setrlimit(limit.kind, &unix.Rlimit{Cur: limit.value, Max: limit.value}) != nil {
			return errNative
		}
	}
	// Only descriptor 3 is an external capability. It must not leak through
	// exec to the proxy.
	unix.CloseOnExec(3)
	for fd := 4; fd <= 7; fd++ {
		// bwrap may already have consumed its filter FD; Go can reuse that
		// number for its poller. Never close a descriptor by number here.
		// Remaining bootstrap capabilities contain only read-only public data.
		unix.CloseOnExec(fd)
	}
	targetFile := os.NewFile(3, "guarded-rdp-target")
	inherited, e := net.FileConn(targetFile)
	_ = targetFile.Close()
	if e != nil {
		return errNative
	}
	defer inherited.Close()
	target, ok := inherited.(*net.TCPConn)
	if !ok {
		return errNative
	}
	if _, e = io.WriteString(os.Stdout, rdpWorkerHello); e != nil {
		return errNative
	}
	if info, e := os.Stat("/run/keybash"); e != nil || info.Mode().Perm()&0022 != 0 {
		return errNative
	}
	for _, name := range []string{"/run/keybash/approved.pem", "/run/keybash/name"} {
		if f, e := os.OpenFile(name, os.O_WRONLY, 0); e == nil { // #nosec G304 -- two fixed read-only public trust mounts; a successful write-open is a security refusal.
			_ = f.Close()
			return errNative
		}
	}
	bridge, e := net.Listen("tcp4", "127.0.0.1:3390")
	if e != nil {
		return errNative
	}
	defer bridge.Close()
	return runProxy(bridge, target)
}

// runProxy starts Keybash's RDP proxy: it reaches the server through the
// loopback bridge, and speaks to the gateway on the worker's own standard
// input and output, which it inherits. It gets no argument and an empty
// environment; the readiness mark is written before the gateway sends it
// anything, so the proxy never writes before it. The private PID namespace and
// the manager's kill own anything it leaves.
func runProxy(bridge net.Listener, target *net.TCPConn) error {
	proxy := exec.Command("/opt/keybash-rdp/bin/keybash-rdp-proxy")
	proxy.Env = []string{}
	proxy.Stdin, proxy.Stdout, proxy.Stderr = os.Stdin, os.Stdout, io.Discard
	proxy.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if proxy.Start() != nil {
		return errNative
	}
	done := make(chan struct{})
	go func() { _ = proxy.Wait(); close(done) }()
	defer func() { _ = proxy.Process.Kill(); <-done }()
	if unix.Prlimit(proxy.Process.Pid, unix.RLIMIT_AS, &unix.Rlimit{Cur: proxyMemory, Max: proxyMemory}, nil) != nil {
		return errNative
	}
	relayed := make(chan struct{})
	go func() {
		defer close(relayed)
		local, e := bridge.Accept()
		_ = bridge.Close()
		if near, ok := local.(*net.TCPConn); e == nil && ok {
			relayRDP(near, target)
		}
	}()
	if _, e := io.WriteString(os.Stdout, rdpWorkerReady); e != nil {
		return errNative
	}
	<-done
	// The proxy's last words to Windows (its disconnect, then TLS's close)
	// may still be in the bridge: they cross before the worker exits. A proxy
	// that never reached the bridge leaves nothing to wait for.
	_ = bridge.Close()
	awaitRelay(relayed, bridgeDrain)
	return nil
}

// proxyMemory bounds one desktop's proxy below what desktops and terminals have
// together (keybash.slice), so a server that sends an endless sign-in answer
// ends its own desktop and not the one the kernel would choose. The proxy's own
// tests pass with an eighth of it.
const proxyMemory = 512 << 20

// bridgeDrain bounds how long a worker waits for its bridge after the proxy
// has exited.
const bridgeDrain = time.Second

// awaitRelay waits for the bridge to finish passing what the proxy wrote, or
// until most has passed.
func awaitRelay(relayed <-chan struct{}, most time.Duration) bool {
	wait := time.NewTimer(most)
	defer wait.Stop()
	select {
	case <-relayed:
		return true
	case <-wait.C:
		return false
	}
}

// A raw RDP byte pipe has no lifetime total: TCP flow control and the bounded
// copy buffer bound memory, and session revocation/lifetime bound duration.
// The former 16 MiB per direction ended ordinary desktops within minutes.
//
// When the server stopped answering, the proxy's side is reset: that is how the
// proxy learns it (rdp-proxy/src/session.rs, `lost`). Every other end of the
// server's, also a reset, reaches the proxy as a close, after all the server
// sent. To close a side with something unread in it would reset it too, and drop
// what a slow browser has not taken yet, so what the proxy still sends then is
// read and dropped until it has gone: the session's own limits bound that.
func relayRDP(local, target *net.TCPConn) {
	defer local.Close()
	defer target.Close()
	pass := func(dst, src net.Conn) <-chan error {
		ended := make(chan error, 1)
		go func() {
			_, err := io.CopyBuffer(dst, src, make([]byte, 32*1024))
			ended <- err
		}()
		return ended
	}
	toServer, toProxy := pass(target, local), pass(local, target)
	var sent, received error
	select {
	case sent = <-toServer:
		if sent == nil || over(local) {
			return // the proxy closed its side: all it wrote has gone, or it has
		}
		// The server's side is over: what it sent before that is passed on, for
		// as long as the proxy takes, and then its end is read there too.
		received = <-toProxy
	case received = <-toProxy:
		_ = target.SetWriteDeadline(time.Now())
		_ = local.SetReadDeadline(time.Now())
		sent = <-toServer
	}
	if targetguard.Unanswered(target, received) || targetguard.Unanswered(target, sent) {
		_ = local.SetLinger(0)
		return
	}
	_ = local.CloseWrite()
	_ = local.SetReadDeadline(time.Time{})
	_, _ = io.Copy(io.Discard, local)
}

// over reports whether the kernel has given up c's connection: the other side
// broke it off, or answers nothing.
func over(c *net.TCPConn) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return true
	}
	closed := true
	err = raw.Control(func(fd uintptr) {
		info, e := unix.GetsockoptTCPInfo(int(fd), unix.IPPROTO_TCP, unix.TCP_INFO)
		closed = e != nil || info.State == unix.BPF_TCP_CLOSE
	})
	return err != nil || closed
}
