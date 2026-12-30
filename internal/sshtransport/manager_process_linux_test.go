//go:build linux && amd64 && sshprocesslab

package sshtransport

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
	"github.com/denyfirst/keybash/internal/workerstart"
	"golang.org/x/crypto/ssh"
)

const gatewayFixtureUID = 65533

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

func startManagerFixture(t *testing.T, capacity ...int) (ManagerConfig, context.CancelFunc, <-chan error) {
	t.Helper()
	w := processFixtureManager(t)
	dir, err := os.MkdirTemp(filepath.Dir(w.Path), "manager-")
	if err != nil || os.Chmod(dir, 0755) != nil {
		t.Fatal("manager directory failed")
	}
	t.Cleanup(func() { _ = os.Remove(dir) })
	config := ManagerConfig{SocketPath: filepath.Join(dir, "control.sock"), Worker: w, GatewayUID: gatewayFixtureUID, GatewayGID: gatewayFixtureUID, Journal: &journalFixture{}}
	if len(capacity) > 0 {
		config.MaxSessions = capacity[0]
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- ServeSSHManager(ctx, config) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error("manager shutdown failed")
			}
		case <-time.After(3 * time.Second):
			t.Error("manager shutdown did not join leases")
		}
	})
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		if info, err := os.Stat(config.SocketPath); err == nil && info.Mode().Perm() == 0660 {
			return config, cancel, done
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("manager did not create protected socket")
	return ManagerConfig{}, cancel, done
}

func runGatewayFixture(t *testing.T, config ManagerConfig, mode string, uid, gid uint32) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSSHManagerGatewayChild$", "-test.timeout=30s", "-test.v") // #nosec G204 -- fixed test executable and test-only environment, no command from IPC.
	cmd.Dir = filepath.Dir(config.Worker.Path)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "KEYBASH_MANAGER_FIXTURE=" + config.SocketPath, "KEYBASH_MANAGER_MODE=" + mode}
	limit, _ := managerCapacity(config.MaxSessions)
	cmd.Env = append(cmd.Env, "KEYBASH_MANAGER_CAPACITY="+strconv.Itoa(limit))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: gid, Groups: []uint32{gatewayFixtureUID}}}
	if data, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("unprivileged gateway fixture failed (%s): %s", mode, data)
	}
}

func TestSSHManagerSessionEndsWithItsServer(t *testing.T) {
	config, _, _ := startManagerFixture(t)
	runGatewayFixture(t, config, "ended", gatewayFixtureUID, gatewayFixtureUID)
	if said := config.Journal.(*journalFixture).String(); said != "" {
		t.Fatalf("sessions their servers ended left words in the journal: %q", said)
	}
}

func TestSSHManagerUnprivilegedGateway(t *testing.T) {
	config, _, _ := startManagerFixture(t)
	if ServeSSHManager(context.Background(), config) == nil {
		t.Fatal("second manager replaced a live socket")
	}
	runGatewayFixture(t, config, "positive", gatewayFixtureUID, gatewayFixtureUID)
	if said := config.Journal.(*journalFixture).String(); said != "" {
		t.Fatalf("sessions that started and ended left words in the journal: %q", said)
	}
}

// A check starts the worker a session would get and ends it: with one place in
// the manager, the next check finds that place free again, and the journal has
// nothing to say.
func TestSSHManagerCheckStartsAWorkerAndEndsIt(t *testing.T) {
	config, _, _ := startManagerFixture(t, 1)
	runGatewayFixture(t, config, "check", gatewayFixtureUID, gatewayFixtureUID)
	if said := config.Journal.(*journalFixture).String(); said != "" {
		t.Fatalf("a check that passed left words in the journal: %q", said)
	}
}

// A Bubblewrap that builds no sandbox is Keybash's own fault: the gateway is
// told that before it sends a credential, a check fails, and the journal has
// what Bubblewrap said. It takes this machine's place in a mount namespace of
// the test's own.
func TestSSHManagerSandboxThatDoesNotStart(t *testing.T) {
	w := processFixtureManager(t)
	const name, says = "^TestSSHManagerSandboxThatDoesNotStart$", "bwrap: lab: no sandbox here"
	if os.Getenv("KEYBASH_LAB_BUBBLEWRAP") == "" {
		dir, err := os.MkdirTemp(filepath.Dir(w.Path), "bubblewrap-")
		if err != nil || os.Chmod(dir, 0755) != nil {
			t.Fatal("Bubblewrap directory failed")
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		path := filepath.Join(dir, "bwrap")
		if os.WriteFile(path, []byte("#!/bin/sh\necho '"+says+"' >&2\nexit 1\n"), 0755) != nil {
			t.Fatal("Bubblewrap fixture failed")
		} // #nosec G306 -- a public synthetic program.
		ctx, stop := context.WithTimeout(context.Background(), time.Minute)
		defer stop()
		cmd := exec.CommandContext(ctx, "/usr/bin/unshare", "--mount", "--", "/bin/sh", "-c", `/usr/bin/mount --bind "$1" /usr/bin/bwrap && exec "$2" -test.run="$3" -test.timeout=50s -test.v`, "sh", path, os.Args[0], name) // #nosec G204 -- fixed tools and synthetic paths.
		cmd.Env = []string{"PATH=/usr/bin:/bin", "KEYBASH_LAB_BUBBLEWRAP=1", "KEYBASH_SSH_WORKER=" + w.Path}
		if raw, err := cmd.CombinedOutput(); err != nil || !bytes.Contains(raw, []byte("--- PASS: TestSSHManagerSandboxThatDoesNotStart")) {
			t.Fatalf("a sandbox that does not start: %v: %s", err, raw)
		}
		return
	}
	config, _, _ := startManagerFixture(t)
	runGatewayFixture(t, config, "broken", gatewayFixtureUID, gatewayFixtureUID)
	line := "SSH session did not start: its sandbox said " + strconv.Quote(says) + "\n"
	if said := config.Journal.(*journalFixture).String(); said != line+line {
		t.Fatalf("the journal says %q, want %q twice", said, line)
	}
}

func TestSSHManagerConfiguredCapacity(t *testing.T) {
	for _, limit := range []int{10, 1} {
		t.Run(strconv.Itoa(limit), func(t *testing.T) {
			config, _, _ := startManagerFixture(t, limit)
			runGatewayFixture(t, config, "capacity", gatewayFixtureUID, gatewayFixtureUID)
		})
	}
}

func TestSSHManagerCLIConfiguredCapacity(t *testing.T) {
	w := processFixtureManager(t)
	dir, err := os.MkdirTemp(filepath.Dir(w.Path), "capacity-")
	if err != nil || os.Chmod(dir, 0755) != nil {
		t.Fatal("configured manager directory failed")
	}
	config := ManagerConfig{SocketPath: filepath.Join(dir, "control.sock"), Worker: w, GatewayUID: gatewayFixtureUID, GatewayGID: gatewayFixtureUID, MaxSessions: 10}
	catalog, _ := json.Marshal(map[string]any{"version": 1, "capacity": map[string]int{"total": 10, "per_owner": 3}, "protected_networks": []string{"10.99.0.0/16"}, "targets": []any{
		map[string]any{"id": strings.Repeat("a", 32), "name": "Synthetic SSH", "protocol": "ssh", "hostname": "ssh.invalid", "port": 22, "addresses": []string{"10.44.0.8"}, "ssh_host_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(syntheticSigner(t).PublicKey())))}}})
	path := filepath.Join(dir, "targets.json")
	if os.WriteFile(path, catalog, 0644) != nil {
		t.Fatal("configured manager catalog failed")
	} // #nosec G306 -- public root-owned synthetic metadata.
	t.Cleanup(func() { _ = os.Remove(path); _ = os.Remove(config.SocketPath); _ = os.Remove(dir) })
	manager := exec.Command(filepath.Join(filepath.Dir(w.Path), "manager"), "-socket", config.SocketPath, "-worker", w.Path, "-worker-sha256", hex.EncodeToString(w.Digest[:]), "-gateway-uid", "65533", "-gateway-gid", "65533", "-config", path) // #nosec G204 -- fixed root-owned CI binary and synthetic operator paths.
	manager.Env = []string{"PATH=/usr/bin:/bin"}
	if manager.Start() != nil {
		t.Fatal("configured manager CLI failed to start")
	}
	defer func() { _ = manager.Process.Kill(); _ = manager.Wait() }()
	ready := false
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		if info, err := os.Stat(config.SocketPath); err == nil && info.Mode().Perm() == 0660 {
			ready = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !ready {
		t.Fatal("configured manager CLI did not become ready")
	}
	runGatewayFixture(t, config, "capacity", gatewayFixtureUID, gatewayFixtureUID)
}

func TestSSHManagerRejectsWrongPeer(t *testing.T) {
	config, _, _ := startManagerFixture(t)
	runGatewayFixture(t, config, "wrong-peer", 65532, gatewayFixtureUID)
	runGatewayFixture(t, config, "wrong-peer", gatewayFixtureUID, 65532)
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: config.SocketPath, Net: "unixpacket"})
	if err != nil {
		t.Fatal("root peer fixture dial failed")
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	if expectManagerPacket(conn, managerHello) == nil {
		t.Fatal("root was accepted as gateway")
	}
}

func TestSSHManagerMalformedReplayAndQuota(t *testing.T) {
	config, _, _ := startManagerFixture(t)
	runGatewayFixture(t, config, "abuse", gatewayFixtureUID, gatewayFixtureUID)
}

func TestSSHManagerShutdownRevokesGateway(t *testing.T) {
	config, cancel, _ := startManagerFixture(t)
	// The child writes a nonsecret readiness marker through stdout only after
	// real SSH authentication. Parent then stops the separate root manager.
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSSHManagerGatewayChild$", "-test.timeout=12s") // #nosec G204 -- fixed synthetic test executable.
	cmd.Dir = filepath.Dir(config.Worker.Path)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "KEYBASH_MANAGER_FIXTURE=" + config.SocketPath, "KEYBASH_MANAGER_MODE=shutdown"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gatewayFixtureUID, Gid: gatewayFixtureUID}}
	output, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		t.Fatal("shutdown gateway start failed")
	}
	marker := make([]byte, len("gateway-ready\n"))
	if _, err := io.ReadFull(output, marker); err != nil || string(marker) != "gateway-ready\n" {
		t.Fatal("gateway did not authenticate before manager shutdown")
	}
	cancel()
	if data, err := io.ReadAll(output); err != nil {
		t.Fatal("shutdown output failed")
	} else if cmd.Wait() != nil {
		t.Fatalf("manager shutdown did not revoke gateway: %s", data)
	}
}

func TestSSHManagerCrashRevokesGateway(t *testing.T) {
	w := processFixtureManager(t)
	dir, err := os.MkdirTemp(filepath.Dir(w.Path), "crash-")
	if err != nil || os.Chmod(dir, 0755) != nil {
		t.Fatal("crash directory failed")
	}
	t.Cleanup(func() { _ = os.Remove(filepath.Join(dir, "control.sock")); _ = os.Remove(dir) })
	config := ManagerConfig{SocketPath: filepath.Join(dir, "control.sock"), Worker: w, GatewayUID: gatewayFixtureUID, GatewayGID: gatewayFixtureUID}
	manager := exec.Command(filepath.Join(filepath.Dir(w.Path), "manager"), "-socket", config.SocketPath, "-worker", w.Path, "-worker-sha256", hex.EncodeToString(w.Digest[:]), "-gateway-uid", "65533", "-gateway-gid", "65533") // #nosec G204 -- fixed root-owned synthetic manager and administrator config, never browser input.
	manager.Env = []string{"PATH=/usr/bin:/bin"}
	if manager.Start() != nil {
		t.Fatal("separate manager did not start")
	}
	defer func() { _ = manager.Process.Kill(); _ = manager.Wait() }()
	ready := false
	for until := time.Now().Add(2 * time.Second); time.Now().Before(until); {
		if info, err := os.Stat(config.SocketPath); err == nil && info.Mode().Perm() == 0660 {
			ready = true
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !ready {
		t.Fatal("separate manager socket missing")
	}
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	gateway := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSSHManagerGatewayChild$", "-test.timeout=12s") // #nosec G204 -- fixed synthetic gateway test executable.
	gateway.Dir = filepath.Dir(w.Path)
	gateway.Env = []string{"PATH=/usr/bin:/bin", "KEYBASH_MANAGER_FIXTURE=" + config.SocketPath, "KEYBASH_MANAGER_MODE=shutdown"}
	gateway.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gatewayFixtureUID, Gid: gatewayFixtureUID}}
	output, err := gateway.StdoutPipe()
	if err != nil || gateway.Start() != nil {
		t.Fatal("crash gateway start failed")
	}
	defer func() { _ = gateway.Process.Kill() }()
	marker := make([]byte, len("gateway-ready\n"))
	if _, err := io.ReadFull(output, marker); err != nil || string(marker) != "gateway-ready\n" {
		t.Fatal("gateway did not authenticate before manager crash")
	}
	if manager.Process.Kill() != nil {
		t.Fatal("manager crash fixture failed")
	}
	data, err := io.ReadAll(output)
	if err != nil {
		t.Fatal("crash output failed")
	}
	if gateway.Wait() != nil {
		t.Fatalf("manager crash did not revoke gateway: %s", data)
	}
}

// testManagerCheck runs as the gateway: checks pass one after another, one of a
// manager that is not there fails, and a server that cannot be reached, or
// takes longer to answer than the manager waits, is never told as Keybash's
// own fault.
func testManagerCheck(t *testing.T, worker ManagerWorker) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	for i := range 3 {
		err := worker.CheckStart(ctx)
		// The place comes back a moment after the check has ended.
		for until := time.Now().Add(time.Second); err != nil && i > 0 && time.Now().Before(until); err = worker.CheckStart(ctx) {
			time.Sleep(5 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("check %d of a manager that starts sessions failed", i+1)
		}
	}
	if (ManagerWorker{SocketPath: worker.SocketPath + ".none"}).CheckStart(ctx) == nil {
		t.Fatal("a check passed without a manager")
	}
	user, _ := processFixtureKey(t)
	near, far := net.Pipe()
	defer far.Close()
	for name, dial := range map[string]func(context.Context) (net.Conn, error){
		"unreachable": func(context.Context) (net.Conn, error) { return nil, ErrProcess },
		"slow": func(context.Context) (net.Conn, error) {
			time.Sleep(5500 * time.Millisecond)
			conn, _, err := workerstart.Loopback(ctx)
			return conn, err
		},
		// A connection the worker cannot be given is our own.
		"not a TCP connection": func(context.Context) (net.Conn, error) { return near, nil },
	} {
		if s, err := worker.open(ctx, "ssh.invalid", dial, syntheticSigner(t).PublicKey().Marshal(), "lab-user", user); err != ErrProcess || s != nil {
			t.Fatalf("a server that is %s was told as %v", name, err)
		}
	}
}

func dialManagerFixture(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	conn, err := net.DialUnix("unixpacket", nil, &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		t.Fatal("manager fixture dial failed")
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	return conn
}

func TestSSHManagerGatewayChild(t *testing.T) {
	path, mode := os.Getenv("KEYBASH_MANAGER_FIXTURE"), os.Getenv("KEYBASH_MANAGER_MODE")
	if path == "" {
		t.Skip("only a dedicated unprivileged subprocess runs this fixture")
	}
	if os.Geteuid() == 0 || !strings.HasPrefix(path, "/tmp/keybash-ssh-process.") {
		t.Fatal("invalid unprivileged fixture")
	}
	if mode == "wrong-peer" {
		conn := dialManagerFixture(t, path)
		if expectManagerPacket(conn, managerHello) == nil {
			t.Fatal("wrong gateway peer accepted")
		}
		return
	}
	if os.Geteuid() != gatewayFixtureUID || os.Getegid() != gatewayFixtureUID {
		t.Fatal("gateway did not drop privileges")
	}
	if mode == "abuse" {
		testManagerAbuse(t, path)
		return
	}
	worker := ManagerWorker{SocketPath: path}
	if mode == "check" {
		testManagerCheck(t, worker)
		return
	}
	if mode == "ended" {
		serverEnds(t, worker.open)
		t.Run("Files", func(t *testing.T) { filesServerEnds(t, worker) })
		return
	}
	user, _ := processFixtureKey(t)
	host := syntheticSigner(t)
	closed := make(chan struct{})
	f := newFixture(t, fixtureOptions{host: host, user: user, shellFixture: func(c ssh.Channel) { defer close(closed); _, _ = io.Copy(c, c) }})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, err := worker.open(ctx, "ssh.invalid", func(context.Context) (net.Conn, error) { return f.client, nil }, host.PublicKey().Marshal(), "lab-user", user)
	if mode == "broken" {
		if err != terminalweb.ReasonNotStarted || s != nil {
			t.Fatalf("a sandbox that does not start was told as %v", err)
		}
		if worker.CheckStart(ctx) == nil {
			t.Fatal("a check passed without a sandbox")
		}
		return
	}
	if err != nil {
		t.Fatal("valid unprivileged gateway refused")
	}
	defer s.Close()
	text := []byte("manager SSH: əöğ\r\n")
	got := make([]byte, len(text))
	if _, err := s.Write(text); err != nil {
		t.Fatal("manager terminal input refused")
	}
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, text) {
		t.Fatal("manager terminal bytes changed")
	}
	if s.Resize(150, 45) != nil || s.Resize(501, 45) == nil {
		t.Fatal("manager resize boundary failed")
	}
	if mode == "shutdown" {
		_, _ = os.Stdout.WriteString("gateway-ready\n")
		select {
		case <-closed:
		case <-time.After(4 * time.Second):
			t.Fatal("manager shutdown retained SSH connection")
		}
		if n, err := s.Read(got); n != 0 || err == nil {
			t.Fatal("manager shutdown retained output")
		}
		return
	}
	limit := managerSlots
	if mode == "capacity" {
		var err error
		limit, err = strconv.Atoi(os.Getenv("KEYBASH_MANAGER_CAPACITY"))
		if err != nil || limit < 1 {
			t.Fatal("capacity fixture missing")
		}
	}
	holders := make([]*net.UnixConn, 0, limit-1)
	for range limit - 1 {
		conn := dialManagerFixture(t, path)
		if expectManagerPacket(conn, managerHello) != nil {
			t.Fatal("configured manager refused within capacity")
		}
		holders = append(holders, conn)
	}
	excess := dialManagerFixture(t, path)
	if expectManagerPacket(excess, managerHello) == nil {
		t.Fatal("configured manager overflowed capacity")
	}
	for _, conn := range holders {
		_ = conn.Close()
	}
	_ = excess.Close()
	cancel()
	if s.Close() != nil {
		t.Fatal("manager cancellation did not reap child")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("manager cancellation retained SSH connection")
	}
	if n, err := s.Read(got); n != 0 || err == nil {
		t.Fatal("revoked manager output remained readable")
	}
	if mode == "capacity" {
		for deadline := time.Now().Add(time.Second); time.Now().Before(deadline); {
			conn := dialManagerFixture(t, path)
			err := expectManagerPacket(conn, managerHello)
			_ = conn.Close()
			if err == nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("configured manager capacity did not return")
	}
	// A second launch uses a different synthetic host/key; the manager must not
	// retain the previous launch's parameters or turn a refusal into readiness.
	f2 := newFixture(t, fixtureOptions{host: host, user: user})
	refusal, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	dialed := false
	s2, err := worker.open(refusal, "ssh.invalid", func(context.Context) (net.Conn, error) { dialed = true; return f2.client, nil }, syntheticSigner(t).PublicKey().Marshal(), "lab-user", user)
	if s2 != nil {
		_ = s2.Close()
	}
	if err == nil || f2.auth.Load() != 0 || !dialed || refusal.Err() != nil {
		t.Fatal("manager changed pin reached authentication")
	}
	if err != terminalweb.ReasonIdentityChanged {
		t.Fatalf("manager changed pin ended with %v", err)
	}
	// A server that ends the connection before any key is not one that
	// changed: it stays a plain failure.
	s3, err := worker.open(refusal, "ssh.invalid", func(context.Context) (net.Conn, error) { return closedTCPConn(t), nil }, host.PublicKey().Marshal(), "lab-user", user)
	if s3 != nil {
		_ = s3.Close()
	}
	if err != ErrProcess || refusal.Err() != nil {
		t.Fatalf("a closed manager connection ended with %v", err)
	}
}

func testManagerAbuse(t *testing.T, path string) {
	t.Helper()
	// Malformed schemas, arbitrary regular files and extra capabilities never
	// receive active. All packets are local synthetic data; no secrets are sent.
	in, inWrite := testManagerPipe(t)
	_, out := testManagerPipe(t)
	for _, bad := range []struct {
		packet string
		files  []*os.File
	}{
		{"start/v2", nil}, {managerStart, nil}, {managerStart, []*os.File{in, in, out}},
		{managerStart, []*os.File{in, in, out, out}},
		{managerStart, []*os.File{in, in, out, out, out}}, {strings.Repeat("x", 65), nil},
	} {
		conn := dialManagerFixture(t, path)
		if expectManagerPacket(conn, managerHello) != nil {
			t.Fatal("valid gateway admission refused")
		}
		if writeManagerPacket(conn, bad.packet, bad.files...) != nil {
			t.Fatal("malformed fixture send failed")
		}
		if expectManagerPacket(conn, managerActive) == nil {
			t.Fatal("unsafe manager launch accepted")
		}
		_ = conn.Close()
	}
	// Hold every pending slot without sending key material or launching a child.
	holders := make([]*net.UnixConn, 0, managerSlots)
	for range managerSlots {
		conn := dialManagerFixture(t, path)
		if expectManagerPacket(conn, managerHello) != nil {
			t.Fatal("manager quota refused within capacity")
		}
		holders = append(holders, conn)
	}
	excess := dialManagerFixture(t, path)
	if expectManagerPacket(excess, managerHello) == nil {
		t.Fatal("manager quota exceeded")
	}
	for _, conn := range holders {
		_ = conn.Close()
	}
	_ = excess.Close()
	// Capacity is returned after an authenticated peer disconnects. Poll until
	// the server observes EOF, bounded well below the five-second setup timeout.
	var conn *net.UnixConn
	for until := time.Now().Add(time.Second); time.Now().Before(until); {
		candidate := dialManagerFixture(t, path)
		if expectManagerPacket(candidate, managerHello) == nil {
			conn = candidate
			break
		}
		_ = candidate.Close()
		time.Sleep(5 * time.Millisecond)
	}
	if conn == nil {
		t.Fatal("manager did not release disconnected lease capacity")
	}
	// A connected TCP plus correctly oriented pipes can launch one child, but
	// a repeated start on its lease must kill it, before any SSH key is sent.
	f := newFixture(t, fixtureOptions{host: syntheticSigner(t), user: syntheticSigner(t)})
	tcp, err := f.client.(*net.TCPConn).File()
	if err != nil {
		t.Fatal("replay TCP fixture failed")
	}
	defer tcp.Close()
	if writeManagerPacket(conn, managerStart, tcp, in, out) != nil || expectManagerPacket(conn, managerActive) != nil {
		t.Fatal("valid descriptor launch refused")
	}
	_ = in.Close()
	_ = out.Close()
	if writeManagerPacket(conn, managerStart) != nil || expectManagerPacket(conn, managerDone) != nil {
		t.Fatal("replayed launch did not terminate lease")
	}
	if _, err := inWrite.Write([]byte("not-a-start")); err == nil {
		t.Fatal("replayed manager lease retained worker input")
	}
	stalled := dialManagerFixture(t, path)
	if expectManagerPacket(stalled, managerHello) != nil {
		t.Fatal("stalled fixture admission refused")
	}
	started := time.Now()
	if expectManagerPacket(stalled, managerActive) == nil || time.Since(started) < 4*time.Second || time.Since(started) > 7*time.Second {
		t.Fatal("stalled manager setup did not expire")
	}
}

// A session ended at any moment of its start leaves nothing: not a process, not
// the server's connection, and not a session that is open beside it.
func TestSSHProcessEndedWhileStartingLeavesNothing(t *testing.T) {
	w := processFixtureManager(t)
	image, err := openWorkerBinary(w)
	if err != nil {
		t.Fatal("worker image refused")
	}
	defer image.Close()
	parentNS, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		t.Fatal("network namespace unreadable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	journal := &journalFixture{}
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
		filter, writer, err := os.Pipe()
		if err != nil {
			return nil, nil, err
		}
		defer filter.Close()
		_, err = writer.Write(sshSeccomp())
		if writer.Close() != nil || err != nil {
			return nil, nil, ErrProcess
		}
		_, end, done, err := startSSHProcess(ctx, parentNS, w, journal, transport, image, filter, input, output)
		return end, done, err
	}); err != nil {
		t.Fatal(err)
	}
	if said := journal.String(); said != "" {
		t.Fatalf("sessions that were ended left words in the journal: %q", said)
	}
}
