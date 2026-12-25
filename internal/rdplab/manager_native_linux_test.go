//go:build linux && amd64 && nativelab

package rdplab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/workerstart"
	"golang.org/x/sys/unix"
)

func nativeManagerFixture(t *testing.T) ManagerConfig {
	t.Helper()
	prefix := nativePrefix(t)
	dir, e := os.MkdirTemp("/tmp", "keybash-managed-")
	if e != nil || os.Chmod(dir, 0755) != nil {
		t.Fatal("managed stage failed")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if os.CopyFS(filepath.Join(dir, "runtime"), os.DirFS(filepath.Join(prefix, "runtime-stage"))) != nil {
		t.Fatal("minimal runtime copy failed")
	}
	worker, e := os.ReadFile(filepath.Join(prefix, "bin/keybash-rdp-worker"))
	if e != nil {
		t.Fatal("worker source build unavailable")
	}
	path := filepath.Join(dir, "worker")
	if os.WriteFile(path, worker, 0755) != nil {
		t.Fatal("worker stage failed")
	} // #nosec G306 -- public static test worker.
	digest, e := RuntimeInventory(filepath.Join(dir, "runtime"))
	if e != nil {
		t.Fatal("native runtime inventory refused")
	}
	c := ManagerConfig{SocketPath: filepath.Join(dir, "control.sock"), WorkerPath: path, Runtime: filepath.Join(dir, "runtime"), WorkerDigest: sha256.Sum256(worker), RuntimeDigest: digest, GatewayUID: 65533, GatewayGID: 65533, WorkerUID: 65531, WorkerGID: 65531, MaxSessions: 2}
	if image, e := openRDPImage(c); e != nil {
		t.Fatal("approved native image refused")
	} else {
		_ = image.Close()
	}
	return c
}

func TestNativeRDPManagerRuntimeAndProvenance(t *testing.T) {
	c := nativeManagerFixture(t)
	if os.Chmod(c.Runtime, 0555) != nil {
		t.Fatal("runtime root mode fixture failed")
	}
	if changed, e := RuntimeInventory(c.Runtime); e != nil || changed == c.RuntimeDigest {
		t.Fatal("runtime root permissions were not bound to inventory")
	}
	if os.Chmod(c.Runtime, 0755) != nil {
		t.Fatal("runtime root mode restoration failed")
	}
	extra := filepath.Join(c.Runtime, "empty-extra")
	if os.Mkdir(extra, 0755) != nil {
		t.Fatal("runtime directory fixture failed")
	}
	withDirectory, e := RuntimeInventory(c.Runtime)
	if e != nil || withDirectory == c.RuntimeDigest {
		t.Fatal("empty runtime directory was not bound to inventory")
	}
	if os.Chmod(extra, 0700) != nil {
		t.Fatal("runtime directory mode fixture failed")
	}
	if changed, e := RuntimeInventory(c.Runtime); e != nil || changed == withDirectory {
		t.Fatal("runtime directory permissions were not bound to inventory")
	}
	if os.Remove(extra) != nil {
		t.Fatal("runtime directory restoration failed")
	}
	if restored, e := RuntimeInventory(c.Runtime); e != nil || restored != c.RuntimeDigest {
		t.Fatal("restored runtime inventory changed")
	}
	for _, bad := range []func(*ManagerConfig){func(c *ManagerConfig) { c.RuntimeDigest[0] ^= 1 }, func(c *ManagerConfig) { c.WorkerDigest[0] ^= 1 }, func(c *ManagerConfig) { c.WorkerUID = c.GatewayUID }} {
		x := c
		bad(&x)
		if f, e := openRDPImage(x); e == nil {
			_ = f.Close()
			t.Fatal("unapproved runtime or image accepted")
		}
	}
	link := filepath.Join(c.Runtime, "unexpected")
	if os.Symlink("/etc/passwd", link) != nil {
		t.Fatal("symlink fixture failed")
	}
	if _, e := RuntimeInventory(c.Runtime); e == nil {
		t.Fatal("runtime symlink accepted")
	}
	_ = os.Remove(link)
	if os.Chmod(c.Runtime, 0775) != nil {
		t.Fatal("mode fixture failed")
	}
	if _, e := RuntimeInventory(c.Runtime); e == nil {
		t.Fatal("writable runtime accepted")
	}
	_ = os.Chmod(c.Runtime, 0755)
	// A place missing for one of the server's own files would leave the proxy
	// without it, or, for setpriv, nothing to drop root with.
	for _, file := range systemFiles {
		place := filepath.Join(c.Runtime, file.place)
		if os.Rename(place, place+".hidden") != nil {
			t.Fatal("runtime mountpoint fixture failed")
		}
		if _, e := RuntimeInventory(c.Runtime); e == nil {
			t.Fatalf("runtime without a place for %s accepted", file.source)
		}
		if os.Rename(place+".hidden", place) != nil {
			t.Fatal("runtime mountpoint restoration failed")
		}
	}
	helper := filepath.Join(c.Runtime, "setpriv")
	if os.Chmod(helper, os.ModeSetuid|0755) != nil {
		t.Fatal("runtime special-mode fixture failed")
	}
	if _, e := RuntimeInventory(c.Runtime); e == nil {
		t.Fatal("runtime setuid executable accepted")
	}
	if os.Chmod(helper, 0755) != nil {
		t.Fatal("runtime special-mode restoration failed")
	}
	proxy := filepath.Join(c.Runtime, rdpProxyPath)
	if os.Rename(proxy, proxy+".hidden") != nil {
		t.Fatal("proxy fixture failed")
	}
	if _, e := RuntimeInventory(c.Runtime); e == nil {
		t.Fatal("runtime without the RDP proxy accepted")
	}
	if os.Rename(proxy+".hidden", proxy) != nil {
		t.Fatal("proxy restoration failed")
	}
	if os.Chmod(proxy, 0644) != nil || runtimeHasProxy(c) {
		t.Fatal("a proxy that cannot run was taken")
	}
	if os.Chmod(proxy, 0755) != nil || !runtimeHasProxy(c) {
		t.Fatal("proxy mode restoration failed")
	}
	file, e := sealedRDPFile([]byte("public trust"))
	if e != nil {
		t.Fatal("sealed trust failed")
	}
	defer file.Close()
	if _, e = file.WriteAt([]byte("changed"), 0); !errors.Is(e, unix.EPERM) {
		t.Fatal("public trust could be changed")
	}
	if _, e := unix.FcntlInt(file.Fd(), unix.F_ADD_SEALS, 0); !errors.Is(e, unix.EPERM) {
		t.Fatal("trust seal policy remained mutable")
	}
}

// As root, a system file is refused for each single way that somebody else
// could change it or that it is not a plain file, and then no desktop starts.
func TestNativeRDPManagerRefusesSystemFilesOthersCanChange(t *testing.T) {
	c := nativeManagerFixture(t)
	dir := filepath.Dir(c.Runtime)
	file := func(place string, directory, mode os.FileMode, uid int) string {
		path := filepath.Join(dir, place, "library.so")
		if os.Mkdir(filepath.Dir(path), 0755) != nil || os.WriteFile(path, []byte("library"), 0600) != nil || // #nosec G301 G306 -- public fixture.
			os.Chown(path, uid, uid) != nil || os.Chmod(path, mode) != nil || os.Chmod(filepath.Dir(path), directory) != nil {
			t.Fatal("system file fixture failed")
		}
		return path
	}
	good := file("good", 0755, 0644, 0)
	if !rootSystemFile(good) {
		t.Fatal("a system file only root can change was refused")
	}
	original := systemFiles
	defer func() { systemFiles = original }()
	for what, path := range map[string]string{
		"a directory others can write": file("open-directory", 0777, 0644, 0),
		"a file its group can write":   file("group", 0755, 0664, 0),
		"a file others can write":      file("others", 0755, 0646, 0),
		"another account's file":       file("owner", 0755, 0644, 65531),
		"a setuid file":                file("setuid", 0755, os.ModeSetuid|0755, 0),
	} {
		link := filepath.Join(dir, "link")
		_ = os.Remove(link)
		if os.Symlink(path, link) != nil {
			t.Fatal("system link fixture failed")
		}
		for _, path := range []string{path, link} {
			systemFiles = append(slices.Clone(original), struct{ source, place string }{path, "/setpriv"})
			if image, e := openRDPImage(c); e == nil {
				_ = image.Close()
				t.Errorf("%s would have carried a desktop", what)
			}
		}
	}
	systemFiles = append(slices.Clone(original), struct{ source, place string }{good, "/setpriv"})
	if image, e := openRDPImage(c); e != nil {
		t.Error("the same fixture with a good file was refused")
	} else {
		_ = image.Close()
	}
}

// managedGateway is the gateway child: this test binary, as the gateway's or
// another UID, opening one desktop through the manager in the given mode.
func managedGateway(ctx context.Context, c ManagerConfig, address string, pin *Identity, mode string, uid uint32) *exec.Cmd {
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestNativeRDPManagerGatewayChild$", "-test.v", "-test.timeout=70s") // #nosec G204 -- this exact compiled fixture and fixed selector.
	cmd.Dir = "/tmp"
	cmd.Env = []string{"PATH=/usr/bin:/bin", "KEYBASH_MANAGED_SOCKET=" + c.SocketPath, "KEYBASH_MANAGED_ADDRESS=" + address, "KEYBASH_MANAGED_PIN=" + base64.StdEncoding.EncodeToString(pin.der), "KEYBASH_MANAGED_NAME=" + pin.name, "KEYBASH_MANAGED_MODE=" + mode}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: c.GatewayGID, Groups: []uint32{c.GatewayGID}}}
	return cmd
}

func runManagedGateway(t *testing.T, c ManagerConfig, address string, pin *Identity, mode string, uid uint32, during ...func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	cmd := managedGateway(ctx, c, address, pin, mode, uid)
	if len(during) > 0 {
		output := &rdpServiceOutput{ready: make(chan struct{})}
		cmd.Stdout, cmd.Stderr = output, output
		in, e := cmd.StdinPipe()
		if e != nil || cmd.Start() != nil {
			t.Fatal("service gateway child start failed")
		}
		done := make(chan struct{})
		var exit error
		go func() { exit = cmd.Wait(); close(done) }()
		defer func() { _ = in.Close(); _ = cmd.Process.Kill(); <-done }()
		select {
		case <-output.ready:
		case <-done:
			t.Fatalf("service child refused: %s", output.snapshot())
		case <-ctx.Done():
			t.Fatal("service child readiness stalled")
		}
		during[0]()
		_, _ = in.Write([]byte{1})
		_ = in.Close()
		select {
		case <-done:
			if exit != nil {
				t.Fatalf("service gateway failed: %s", output.snapshot())
			}
		case <-ctx.Done():
			t.Fatal("service child revocation stalled")
		}
		return
	}
	if data, e := cmd.CombinedOutput(); e != nil {
		t.Fatalf("managed gateway failed: %s", data)
	}
}

// tryManagedGateway is runManagedGateway that hands back the child's failure
// instead of ending the test, so a caller can first look at other evidence.
func tryManagedGateway(c ManagerConfig, address string, pin *Identity, mode string, uid uint32) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	return managedGateway(ctx, c, address, pin, mode, uid).CombinedOutput()
}

// keptFromJournal looks at where a desktop's process writes its standard
// error. The manager reads the sandbox's words for its journal, and nothing of
// a session may be among them, not even the last words of a crash. The
// worker's go to /dev/null; the proxy's go to the worker, which drops them.
func keptFromJournal(manager, pid string) error {
	said, e := os.Stat("/proc/" + pid + "/fd/2")
	if e != nil {
		return e
	}
	if said.Sys().(*syscall.Stat_t).Rdev == unix.Mkdev(1, 3) {
		return nil
	}
	line, e := os.ReadFile("/proc/" + pid + "/cmdline")
	if e != nil || !bytes.HasPrefix(line, []byte("/opt/keybash-rdp/bin/keybash-rdp-proxy")) {
		return errors.New("an RDP worker's standard error does not go to /dev/null")
	}
	held, e := os.ReadDir("/proc/" + manager + "/fd")
	if e != nil || len(held) == 0 {
		return errors.New("the RDP manager's files cannot be read")
	}
	for _, fd := range held {
		if own, e := os.Stat("/proc/" + manager + "/fd/" + fd.Name()); e == nil && os.SameFile(own, said) {
			return errors.New("the RDP manager reads what the proxy writes")
		}
	}
	return nil
}

// journalFixture stands in for the manager's journal.
type journalFixture struct {
	mu   sync.Mutex
	text strings.Builder
}

func (j *journalFixture) Write(b []byte) (int, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.text.Write(b)
}

func (j *journalFixture) String() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.text.String()
}

type rdpServiceOutput struct {
	mu    sync.Mutex
	text  string
	ready chan struct{}
	seen  bool
}

func (o *rdpServiceOutput) Write(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.text) < 4096 {
		o.text += string(p[:min(len(p), 4096-len(o.text))])
	}
	if !o.seen && strings.Contains(o.text, "KB_SERVICE_READY\n") {
		o.seen = true
		close(o.ready)
	}
	return len(p), nil
}
func (o *rdpServiceOutput) snapshot() string { o.mu.Lock(); defer o.mu.Unlock(); return o.text }

// rawIdentity is a pin as the gateway sends it to the manager, without its
// constructors' checks, so a test can show what the proxy itself refuses.
func rawIdentity(t *testing.T, name string, der []byte) *Identity {
	t.Helper()
	if _, e := x509.ParseCertificate(der); e != nil {
		t.Fatal("fixture certificate failed")
	}
	return &Identity{name: name, pin: sha256.Sum256(der), der: bytes.Clone(der)}
}

func TestNativeRDPManagerGatewayChild(t *testing.T) {
	path := os.Getenv("KEYBASH_MANAGED_SOCKET")
	if path == "" {
		t.Skip("fixed unprivileged gateway child")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	p, e := base64.StdEncoding.DecodeString(os.Getenv("KEYBASH_MANAGED_PIN"))
	if e != nil {
		t.Fatal("fixture pin failed")
	}
	pin := rawIdentity(t, os.Getenv("KEYBASH_MANAGED_NAME"), p)
	dialed := false
	dial := func(c context.Context) (net.Conn, error) {
		dialed = true
		return (&net.Dialer{}).DialContext(c, "tcp", os.Getenv("KEYBASH_MANAGED_ADDRESS"))
	}
	if os.Getenv("KEYBASH_MANAGED_MODE") == "preflight" {
		setup, stop := context.WithTimeout(ctx, 10*time.Second)
		defer stop()
		connection, e := connectRDPManager(ctx, setup, path, dial, pin)
		if e != nil {
			t.Fatal("public-only managed preflight refused")
		}
		if connection.Close() != nil {
			t.Fatal("public-only preflight revocation failed")
		}
		return
	}
	if os.Getenv("KEYBASH_MANAGED_MODE") == "check" {
		// The worker and the proxy start in their sandbox and end, twice in one
		// manager; no server is asked for.
		for range 2 {
			if (ManagerWorker{SocketPath: path}).CheckStart(ctx) != nil {
				t.Fatal("a manager that starts desktops failed its check")
			}
		}
		if (ManagerWorker{SocketPath: path + ".none"}).CheckStart(ctx) == nil {
			t.Fatal("a check passed without a manager")
		}
		return
	}
	nativeProxyChild(t, ctx, cancel, path, dial, &dialed, pin, os.Getenv("KEYBASH_MANAGED_MODE"))
}

// This diagnostic gate sends only public trust and an already-connected empty
// TCP capability. Native select/connect and credentials are never sent.
func TestNativeRDPManagerPublicPreflight(t *testing.T) {
	c := nativeManagerFixture(t)
	journal := &journalFixture{}
	c.Journal = journal
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- ServeRDPManager(ctx, c) }()
	defer func() {
		cancel()
		select {
		case e := <-done:
			if e != nil {
				t.Error("public preflight manager shutdown failed")
			}
		case <-time.After(3 * time.Second):
			t.Error("public preflight manager shutdown stalled")
		}
	}()
	ready := false
	for until := time.Now().Add(3 * time.Second); time.Now().Before(until); {
		if st, e := os.Stat(c.SocketPath); e == nil && st.Mode().Perm() == 0660 {
			ready = true
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !ready {
		t.Fatal("public preflight socket unavailable")
	}
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	peerDone := make(chan error, 1)
	go func() {
		p, e := l.Accept()
		if e != nil {
			peerDone <- e
			return
		}
		defer p.Close()
		_ = p.SetReadDeadline(time.Now().Add(15 * time.Second))
		var b [1]byte
		n, e := p.Read(b[:])
		if n != 0 || !errors.Is(e, io.EOF) {
			peerDone <- errors.New("public preflight sent unexpected protocol bytes")
			return
		}
		peerDone <- nil
	}()
	runManagedGateway(t, c, l.Addr().String(), labIdentity(t), "preflight", 65533)
	runManagedGateway(t, c, l.Addr().String(), labIdentity(t), "check", 65533)
	if said := journal.String(); said != "" {
		t.Fatalf("desktops that started and ended left words in the journal: %q", said)
	}
	select {
	case e := <-peerDone:
		if e != nil {
			t.Fatal(e)
		}
	case <-ctx.Done():
		t.Fatal("public preflight transport remained open")
	}
}

// A desktop ended at any moment of its start leaves nothing: not a process, not
// the server's connection, and not a desktop that is open beside it.
func TestNativeRDPManagerEndedWhileStartingLeavesNothing(t *testing.T) {
	c := nativeManagerFixture(t)
	journal := &journalFixture{}
	c.Journal = journal
	image, err := openRDPImage(c)
	if err != nil {
		t.Fatal("worker image refused")
	}
	defer image.Close()
	parent, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal("network namespace unreadable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	if err := workerstart.EndedWhileStarting(func(input, output *os.File) (context.CancelFunc, <-chan struct{}, error) {
		near, closeFar, err := workerstart.Loopback(ctx)
		if err != nil {
			return nil, nil, err
		}
		defer closeFar()
		defer near.Close()
		transport, err := near.(*net.TCPConn).File()
		if err != nil {
			return nil, nil, err
		}
		defer transport.Close()
		var given [3]*os.File // the filter, the certificate and the name
		for i, data := range [][]byte{rdpSeccomp(), []byte("certificate"), []byte("name")} {
			reader, writer, err := os.Pipe()
			if err != nil {
				return nil, nil, err
			}
			defer reader.Close()
			_, err = writer.Write(data)
			if writer.Close() != nil || err != nil {
				return nil, nil, errNative
			}
			given[i] = reader
		}
		_, end, done, err := startRDPProcess(ctx, parent, c, transport, image, given[0], input, output, given[1], given[2])
		return end, done, err
	}); err != nil {
		t.Fatal(err)
	}
	if said := journal.String(); said != "" {
		t.Fatalf("desktops that were ended left words in the journal: %q", said)
	}
}
