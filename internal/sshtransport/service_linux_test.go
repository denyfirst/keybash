//go:build linux && amd64 && sshprocesslab && servicelab

package sshtransport

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
	"github.com/denyfirst/keybash/internal/servicepolicy"
	"github.com/denyfirst/keybash/internal/updates"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

// This gate installs only synthetic source-built fixtures on a disposable CI
// runner. It refuses any existing Keybash paths, units or account names.
func TestKeybashSystemdServiceBoundary(t *testing.T) {
	build := os.Getenv("KEYBASH_SERVICE_BUILD")
	if os.Geteuid() != 0 || !strings.HasPrefix(build, "/tmp/keybash-service-build.") {
		t.Fatal("requires disposable service runner")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := func(name string, args ...string) ([]byte, error) {
		call, stop := context.WithTimeout(context.Background(), 15*time.Second)
		defer stop()
		c := exec.CommandContext(call, name, args...) // #nosec G204 -- fixed test tools and synthetic paths, never runtime/browser input.
		c.Env = []string{"PATH=/usr/bin:/bin"}
		return c.CombinedOutput()
	}
	run := func(name string, args ...string) []byte {
		t.Helper()
		raw, err := command(name, args...)
		if err != nil {
			t.Fatalf("service fixture command failed: %s %v: %s", name, args, raw)
		}
		return raw
	}
	units := []string{"keybash-gateway.service", "keybash-ssh-manager.service", "keybash.slice", "keybash-updates.socket", "keybash-updates.service", "keybash-alerts.socket", "keybash-alerts.service"}
	dirs := []string{"/usr/local/libexec/keybash", "/etc/keybash", "/var/lib/keybash"}
	for _, dir := range dirs {
		if _, err := os.Lstat(dir); !os.IsNotExist(err) {
			t.Fatal("refuse existing service fixture path")
		}
	}
	if _, err := os.Lstat("/run/keybash-manager"); !os.IsNotExist(err) {
		t.Fatal("refuse existing manager runtime directory")
	}
	for _, unit := range units {
		if _, err := os.Lstat("/etc/systemd/system/" + unit); !os.IsNotExist(err) {
			t.Fatal("refuse existing unit")
		}
		for _, inventory := range []string{"list-unit-files", "list-units"} {
			// Query the whole inventory: systemctl versions differ on the exit
			// status of an empty name-filtered result. A failed full query refuses.
			raw, err := command("/usr/bin/systemctl", inventory, "--all", "--no-legend", "--no-pager")
			if err != nil {
				t.Fatalf("refuse existing service unit inventory: %s: %s", inventory, raw)
			}
			for _, field := range strings.Fields(string(raw)) {
				if field == unit {
					t.Fatal("refuse existing loaded or installed unit")
				}
			}
		}
	}
	if _, err := os.Lstat("/run/systemd/system.control/keybash.slice.d"); !os.IsNotExist(err) {
		t.Fatal("refuse existing runtime slice overrides")
	}
	for _, account := range []string{"keybash-gateway", "keybash-worker"} {
		if _, err := command("/usr/bin/getent", "passwd", account); err == nil {
			t.Fatal("refuse existing service account")
		}
		if _, err := command("/usr/bin/getent", "group", account); err == nil {
			t.Fatal("refuse existing service group")
		}
	}
	for _, number := range []string{"65533", "65531"} {
		if _, err := command("/usr/bin/getent", "passwd", number); err == nil {
			t.Fatal("refuse occupied fixture UID")
		}
		if _, err := command("/usr/bin/getent", "group", number); err == nil {
			t.Fatal("refuse occupied fixture GID")
		}
	}
	if err := os.MkdirAll("/usr/local/libexec", 0755); err != nil {
		t.Fatal(err)
	}
	for _, dir := range dirs {
		if err := os.Mkdir(dir, 0755); err != nil {
			t.Fatal(err)
		}
		path := dir
		t.Cleanup(func() { _ = os.RemoveAll(path) })
	}
	t.Cleanup(func() {
		_, _ = command("/usr/bin/systemctl", "stop", "keybash-alerts.socket", "keybash-alerts.service", "keybash-updates.socket", "keybash-updates.service", "keybash-gateway.service", "keybash-ssh-manager.service", "keybash.slice")
		_, _ = command("/usr/bin/systemctl", "reset-failed", "keybash-gateway.service", "keybash-ssh-manager.service", "keybash-updates.service", "keybash-updates.socket", "keybash-alerts.service", "keybash-alerts.socket")
		for _, unit := range units {
			_ = os.Remove("/etc/systemd/system/" + unit)
		}
		_ = os.RemoveAll("/run/systemd/system.control/keybash.slice.d")
		_ = os.RemoveAll("/run/keybash-updates")
		_ = os.RemoveAll("/run/keybash-alerts")
		_, _ = command("/usr/bin/systemctl", "daemon-reload")
		for _, account := range []string{"keybash-gateway", "keybash-worker"} {
			_, _ = command("/usr/sbin/userdel", account)
			_, _ = command("/usr/sbin/groupdel", account)
		}
	})
	for _, bin := range []string{"keybash", "keybash-ssh-manager", "keybash-ssh-worker", "keybash-service-check"} {
		raw, err := os.ReadFile(filepath.Join(build, bin))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile("/usr/local/libexec/keybash/"+bin, raw, 0555); err != nil {
			t.Fatal(err)
		}
	}
	worker, _ := os.ReadFile("/usr/local/libexec/keybash/keybash-ssh-worker")
	digest := sha256.Sum256(worker)
	cfg := servicepolicy.Default()
	cfg.GatewayUID, cfg.GatewayGID, cfg.WorkerUID, cfg.WorkerGID = gatewayFixtureUID, gatewayFixtureUID, 65531, 65531
	cfg.WorkerDigest = hex.EncodeToString(digest[:])
	cfg.TargetNetworks = "10.44.0.0/24"
	files, err := servicepolicy.Render(cfg)
	if err != nil {
		t.Fatal(err)
	}
	plan := filepath.Join(build, "plan")
	// Exercise the actual offline plan CLI, including refusal to overwrite.
	run(filepath.Join(build, "keybash-service-plan"), "--gateway-uid=65533", "--gateway-gid=65533", "--worker-uid=65531", "--worker-gid=65531", "--worker-digest="+cfg.WorkerDigest, "--target-networks="+cfg.TargetNetworks, "--output="+plan)
	t.Cleanup(func() { _ = os.RemoveAll(plan) })
	if _, err := command(filepath.Join(build, "keybash-service-plan"), "--gateway-uid=65533", "--gateway-gid=65533", "--worker-uid=65531", "--worker-gid=65531", "--worker-digest="+cfg.WorkerDigest, "--target-networks="+cfg.TargetNetworks, "--output="+plan); err == nil {
		t.Fatal("plan overwrote existing output")
	}
	for name, expected := range files {
		raw, e := os.ReadFile(filepath.Join(plan, name))
		if e != nil || string(raw) != expected {
			t.Fatal("service CLI plan mismatch")
		}
		if !strings.HasSuffix(name, ".conf") {
			if os.WriteFile("/etc/systemd/system/"+name, raw, 0644) != nil {
				t.Fatal("unit write failed")
			}
		}
	} // #nosec G306 -- public fixed synthetic unit files.
	run("/usr/bin/systemd-sysusers", filepath.Join(plan, "keybash.conf"))
	run("/usr/bin/systemd-analyze", "verify", "/etc/systemd/system/keybash-gateway.service", "/etc/systemd/system/keybash-ssh-manager.service", "/etc/systemd/system/keybash.slice", "/etc/systemd/system/keybash-updates.socket", "/etc/systemd/system/keybash-updates.service", "/etc/systemd/system/keybash-alerts.socket", "/etc/systemd/system/keybash-alerts.service")
	for _, dir := range []string{"/etc/keybash/keys", "/etc/keybash/tls", "/var/lib/keybash"} {
		if dir != "/var/lib/keybash" {
			if os.Mkdir(dir, 0700) != nil {
				t.Fatal("private fixture directory failed")
			}
		}
		if os.Chmod(dir, 0700) != nil || os.Chown(dir, gatewayFixtureUID, gatewayFixtureUID) != nil {
			t.Fatal("fixture directory identity failed")
		}
	}
	init := exec.CommandContext(ctx, "/usr/local/libexec/keybash/keybash", "init", "--data=/var/lib/keybash", "--key-file=/etc/keybash/keys/instance.key")
	init.Env = []string{}
	init.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gatewayFixtureUID, Gid: gatewayFixtureUID}}
	if raw, e := init.Output(); e != nil || len(strings.TrimSpace(string(raw))) != 43 {
		t.Fatal("service private initialization failed")
	} // Never print the bootstrap fixture code.
	// The gateway starts only with a kind of key browsers take (ADR 0037).
	private, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(80), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, cert, cert, private.Public(), private)
	if e != nil {
		t.Fatal(e)
	}
	pkcs8, e := x509.MarshalPKCS8PrivateKey(private)
	if e != nil {
		t.Fatal(e)
	}
	for name, raw := range map[string][]byte{"cert.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), "key.pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})} {
		path := "/etc/keybash/tls/" + name
		if os.WriteFile(path, raw, 0600) != nil || os.Chown(path, gatewayFixtureUID, gatewayFixtureUID) != nil {
			t.Fatal("TLS fixture failed")
		}
	}
	catalog, _ := json.Marshal(map[string]any{"version": 1, "protected_networks": []string{"10.99.0.0/16"}, "targets": []any{map[string]any{"id": strings.Repeat("a", 32), "name": "Synthetic service SSH", "protocol": "ssh", "hostname": "ssh.invalid", "port": 22, "addresses": []string{"10.44.0.8"}, "ssh_host_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(syntheticSigner(t).PublicKey())))}}})
	if os.WriteFile("/etc/keybash/targets.json", catalog, 0644) != nil {
		t.Fatal("public fixture catalog failed")
	} // #nosec G306 -- public root-owned synthetic metadata.
	run("/usr/bin/systemctl", "daemon-reload")
	run("/usr/bin/systemctl", "start", "keybash-gateway.service")
	t.Cleanup(func() {
		if t.Failed() {
			raw, _ := command("/usr/bin/journalctl", "--no-pager", "-n", "50", "-u", "keybash-gateway.service", "-u", "keybash-ssh-manager.service")
			t.Logf("fixed service diagnostics: %s", raw)
		}
	})
	gateway := strings.TrimSpace(string(run("/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "keybash-gateway.service")))
	if adjusted, e := os.ReadFile("/proc/" + gateway + "/oom_score_adj"); e != nil || string(adjusted) != "-500\n" {
		t.Fatalf("the gateway's share when memory runs out: %q, %v", adjusted, e)
	}
	parsed, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(parsed)
	tr := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: time.Second}
	ready := false
	for until := time.Now().Add(8 * time.Second); time.Now().Before(until); {
		resp, e := client.Get("https://127.0.0.1:8443/api/setup")
		if e == nil {
			_ = resp.Body.Close()
			ready = resp.StatusCode == 200
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if !ready {
		t.Fatal("systemd gateway TLS readiness refused")
	}
	for _, unit := range units[:2] {
		run("/usr/bin/systemctl", "is-active", "--quiet", unit)
	}
	// What the running gateway itself has of /run, through its own mounts: a
	// folder for each thing it asks that there is, and one systemd gives every
	// unit with mounts of its own, empty and closed to it. Neither the checker
	// nor the sender was started, and it runs without them.
	seen := func() string {
		t.Helper()
		pid := strings.TrimSpace(string(run("/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "keybash-gateway.service")))
		root := "/proc/" + pid + "/root/run"
		var names []string
		if e := filepath.WalkDir(root, func(path string, d fs.DirEntry, e error) error {
			if e != nil || path == root {
				return e
			}
			names = append(names, strings.TrimPrefix(path, root+"/"))
			if d.IsDir() && strings.HasPrefix(d.Name(), "keybash-") {
				return fs.SkipDir
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		return strings.Join(names, " ")
	}
	if got := seen(); got != "keybash-manager systemd systemd/incoming" {
		t.Fatalf("the gateway has in /run: %s", got)
	}
	// The gateway reaches only two addresses of loopback and its target
	// networks: the kernel refuses every other address to its unit. A probe
	// given the unit's own two lines is refused an address outside them and the
	// host's resolver at once, and still reaches the gateway on loopback; the
	// same probe without them is not refused, so the lines are what refuse it.
	var boundary, sight []string
	for _, line := range strings.Split(files["keybash-gateway.service"], "\n") {
		switch key, _, _ := strings.Cut(line, "="); key {
		case "IPAddressDeny", "IPAddressAllow":
			boundary = append(boundary, "--property="+line)
		case "ProtectSystem", "ProtectHome", "TemporaryFileSystem", "BindReadOnlyPaths":
			sight = append(sight, "--property="+line)
		}
	}
	if shown, e := command("/usr/bin/systemctl", "show", "--property=IPAddressDeny", "--property=IPAddressAllow", "keybash-gateway.service"); len(boundary) != 2 || e != nil || !bytes.Contains(shown, []byte("10.44.0.0/24")) {
		t.Fatalf("the gateway unit's network boundary is not loaded: %s", shown)
	}
	networkProbe := func(expect string, properties ...string) ([]byte, error) {
		args := append([]string{"--quiet", "--wait", "--pipe", "--collect", "--unit=keybash-network-probe", "--property=User=65533", "--property=Group=65533",
			"--setenv=KEYBASH_SERVICE_PROBE=network", "--setenv=KEYBASH_PROBE_EXPECT=" + expect}, properties...)
		return command("/usr/bin/systemd-run", append(args, os.Args[0], "-test.run=^TestKeybashServiceResourceProbeChild$", "-test.timeout=12s")...)
	}
	if raw, e := networkProbe("denied", boundary...); e != nil || !bytes.Contains(raw, []byte("network-denied")) {
		t.Fatalf("kernel network boundary missing: %s", raw)
	}
	if raw, e := networkProbe("open"); e != nil || !bytes.Contains(raw, []byte("network-open")) {
		t.Fatalf("network probe control failed: %s", raw)
	}
	// What each unit asks before it starts, the installed check itself: with
	// the unit's two lines the kernel holds, and without them it does not.
	held := func(properties ...string) bool {
		args := append([]string{"--quiet", "--wait", "--pipe", "--collect", "--unit=keybash-held-probe", "--property=User=65533", "--property=Group=65533"}, properties...)
		raw, e := command("/usr/bin/systemd-run", append(args, "/usr/local/libexec/keybash/keybash-service-check", "--role=network")...)
		if e != nil && !bytes.Contains(raw, []byte("IPAddressDeny= has no effect here")) {
			t.Fatalf("the check of the network boundary: %v: %s", e, raw)
		}
		return e == nil
	}
	if !held(boundary...) || !held("--property=IPAddressDeny=any") || held() || held(boundary[1]) {
		t.Fatal("the check does not tell a kept network boundary from none")
	}
	// With the gateway's lines about files, the same account finds no socket of
	// the host's but the gateway's own; without them it finds the system bus,
	// through which every account may ask the host's services.
	socketProbe := func(properties ...string) string {
		args := append([]string{"--quiet", "--wait", "--pipe", "--collect", "--unit=keybash-socket-probe", "--property=User=65533", "--property=Group=65533",
			"--setenv=KEYBASH_SERVICE_PROBE=sockets"}, properties...)
		raw, e := command("/usr/bin/systemd-run", append(args, os.Args[0], "-test.run=^TestKeybashServiceResourceProbeChild$", "-test.timeout=12s")...)
		if e != nil {
			t.Fatalf("socket probe failed: %s", raw)
		}
		_, found, _ := strings.Cut(string(raw), "sockets: ")
		found, _, _ = strings.Cut(found, "\n")
		return found
	}
	if got := socketProbe(sight...); len(sight) != 4 || got != "/run/keybash-manager/control.sock" {
		t.Fatalf("with the lines %q the gateway's account finds %q", sight, got)
	}
	if got := socketProbe(); !strings.Contains(got, "/run/dbus/system_bus_socket") {
		t.Fatalf("socket probe control failed: %q", got)
	}
	// The update checker (ADR 0013). Its socket admits root and the gateway's
	// group only; a connection starts the checker, which asks GitHub over the
	// runner's network and answers; another account is refused the socket.
	// The kernel refuses the checker every private address but the stub
	// resolver: a probe given its two lines is refused them, and the same
	// probe without them is not.
	run("/usr/bin/systemctl", "start", "keybash-updates.socket")
	if info, e := os.Stat(updates.Socket); e != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0660 ||
		info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Gid != gatewayFixtureUID {
		t.Fatalf("the checker's socket is not root:gateway 0660: %v %v", info, e)
	}
	checkerProbe := func(mode string, uid int, properties ...string) []byte {
		call, stop := context.WithTimeout(context.Background(), 130*time.Second)
		defer stop()
		args := append([]string{"--quiet", "--wait", "--pipe", "--collect", "--unit=keybash-checker-probe", "--property=User=" + strconv.Itoa(uid), "--property=Group=" + strconv.Itoa(uid),
			"--setenv=KEYBASH_SERVICE_PROBE=" + mode}, properties...)
		c := exec.CommandContext(call, "/usr/bin/systemd-run", append(args, os.Args[0], "-test.run=^TestKeybashServiceResourceProbeChild$", "-test.timeout=2m")...) // #nosec G204 -- fixed synthetic test executable.
		c.Env = []string{"PATH=/usr/bin:/bin"}
		raw, _ := c.CombinedOutput()
		return raw
	}
	if raw := checkerProbe("updates", gatewayFixtureUID); !bytes.Contains(raw, []byte("updates-answered")) {
		journal, _ := command("/usr/bin/journalctl", "--no-pager", "-n", "30", "-u", "keybash-updates.service", "-u", "keybash-updates.socket")
		t.Fatalf("the checker did not answer the gateway: %s\n%s", raw, journal)
	} else if again := bytes.Count(raw, []byte("updates-again")); again > 0 {
		t.Logf("GitHub was away: the checker was asked %d times", again+1)
	}
	if raw := checkerProbe("updates-refused", 65531); !bytes.Contains(raw, []byte("updates-refused")) {
		t.Fatalf("another account reached the checker: %s", raw)
	}
	var checkerBoundary []string
	for _, line := range strings.Split(files["keybash-updates.service"], "\n") {
		if strings.HasPrefix(line, "IPAddressDeny=") || strings.HasPrefix(line, "IPAddressAllow=") {
			checkerBoundary = append(checkerBoundary, "--property="+line)
		}
	}
	if len(checkerBoundary) != 2 {
		t.Fatal("the checker unit has no network boundary")
	}
	if !held(checkerBoundary...) {
		t.Fatal("the checker's own check refuses its boundary")
	}
	if raw := checkerProbe("checker-denied", gatewayFixtureUID, checkerBoundary...); !bytes.Contains(raw, []byte("checker-denied")) {
		t.Fatalf("the checker's kernel boundary is missing: %s", raw)
	}
	if raw := checkerProbe("checker-open", gatewayFixtureUID); !bytes.Contains(raw, []byte("checker-open")) {
		t.Fatalf("checker probe control failed: %s", raw)
	}
	// The alert sender (ADR 0024). Its socket admits root and the gateway's
	// group only. A connection starts the sender, which reaches Telegram over
	// the runner's network and the stub resolver, has a made-up token
	// refused, and answers with that status alone; another account is
	// refused the socket. Its two network lines refuse a probe what the
	// checker's refuse it.
	run("/usr/bin/systemctl", "start", "keybash-alerts.socket")
	if info, e := os.Stat(alerts.Socket); e != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0660 ||
		info.Sys().(*syscall.Stat_t).Uid != 0 || info.Sys().(*syscall.Stat_t).Gid != gatewayFixtureUID {
		t.Fatalf("the sender's socket is not root:gateway 0660: %v %v", info, e)
	}
	if raw := checkerProbe("alerts", gatewayFixtureUID); !bytes.Contains(raw, []byte("alerts-answered")) {
		journal, _ := command("/usr/bin/journalctl", "--no-pager", "-n", "30", "-u", "keybash-alerts.service", "-u", "keybash-alerts.socket")
		t.Fatalf("the sender did not answer the gateway: %s\n%s", raw, journal)
	} else if again := bytes.Count(raw, []byte("alerts-again")); again > 0 {
		t.Logf("Telegram was away: the sender was asked %d times", again+1)
	}
	if raw := checkerProbe("alerts-refused", 65531); !bytes.Contains(raw, []byte("alerts-refused")) {
		t.Fatalf("another account reached the sender: %s", raw)
	}
	var senderBoundary []string
	for _, line := range strings.Split(files["keybash-alerts.service"], "\n") {
		if strings.HasPrefix(line, "IPAddressDeny=") || strings.HasPrefix(line, "IPAddressAllow=") {
			senderBoundary = append(senderBoundary, "--property="+line)
		}
	}
	if shown, e := command("/usr/bin/systemctl", "show", "--property=IPAddressDeny", "--property=DynamicUser", "keybash-alerts.service"); len(senderBoundary) != 2 || e != nil ||
		!bytes.Contains(shown, []byte("192.168.0.0/16")) || !bytes.Contains(shown, []byte("DynamicUser=yes")) {
		t.Fatalf("the sender unit's boundary is not loaded: %s", shown)
	}
	if raw := checkerProbe("checker-denied", gatewayFixtureUID, senderBoundary...); !bytes.Contains(raw, []byte("checker-denied")) {
		t.Fatalf("the sender's kernel boundary is missing: %s", raw)
	}
	// The managers' units let a program use openat2, which Bubblewrap opens its
	// mounts with and some systems build it to need. The probe runs under the
	// SSH manager's own settings; with RestrictSUIDSGID, which the managers
	// alone leave out, the same probe is refused.
	var settings []string
	_, service, _ := strings.Cut(files["keybash-ssh-manager.service"], "[Service]\n")
	service, _, _ = strings.Cut(service, "\n[Install]")
	for _, line := range strings.Split(service, "\n") {
		key, _, _ := strings.Cut(line, "=")
		switch key {
		case "NoNewPrivileges", "ProtectSystem", "ProtectHome", "ProtectControlGroups", "PrivateTmp", "ProtectKernelTunables", "ProtectKernelModules", "ProtectKernelLogs",
			"LockPersonality", "PrivateNetwork", "RestrictAddressFamilies", "RestrictSUIDSGID", "RestrictNamespaces", "RestrictRealtime", "MemoryDenyWriteExecute", "SystemCallFilter", "SystemCallArchitectures":
			settings = append(settings, "--property="+line)
		}
	}
	if len(settings) != 11 {
		t.Fatalf("the manager's settings the probe takes: %q", settings)
	}
	openat2Probe := func(properties ...string) []byte {
		args := append([]string{"--quiet", "--wait", "--pipe", "--collect", "--unit=keybash-openat2-probe", "--property=User=65533", "--property=Group=65533",
			"--property=BindReadOnlyPaths=" + build, "--setenv=KEYBASH_SERVICE_PROBE=openat2"}, properties...)
		raw, _ := command("/usr/bin/systemd-run", append(args, os.Args[0], "-test.run=^TestKeybashServiceResourceProbeChild$", "-test.timeout=12s")...)
		return raw
	}
	if raw := openat2Probe(settings...); !bytes.Contains(raw, []byte("openat2-works")) {
		t.Fatalf("the manager's settings refuse openat2: %s", raw)
	}
	if raw := openat2Probe(append(settings, "--property=RestrictSUIDSGID=yes")...); !bytes.Contains(raw, []byte("openat2-refused")) {
		t.Fatalf("openat2 probe control failed: %s", raw)
	}
	// The gateway's account checks that sessions start, as the installer does.
	check := exec.CommandContext(ctx, "/usr/local/libexec/keybash/keybash", "check-sessions", "--ssh-manager=/run/keybash-manager/control.sock")
	check.Env = []string{}
	check.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gatewayFixtureUID, Gid: gatewayFixtureUID}}
	if raw, e := check.CombinedOutput(); e != nil || string(raw) != "SSH sessions start.\n" {
		t.Fatalf("the installed manager starts no session: %v: %s", e, raw)
	}
	// Root is told to ask as the gateway, not that sessions do not start.
	if raw, e := command("/usr/local/libexec/keybash/keybash", "check-sessions", "--ssh-manager=/run/keybash-manager/control.sock"); e == nil || !bytes.HasPrefix(raw, []byte("Not checked: run this as keybash-gateway, not as root.\n")) {
		t.Fatalf("root was told: %v: %s", e, raw)
	}
	serviceSSH := func() {
		t.Helper()
		child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestKeybashServiceSSHChild$", "-test.timeout=15s") // #nosec G204 -- fixed synthetic test executable.
		child.Env = []string{"PATH=/usr/bin:/bin", "KEYBASH_SERVICE_SSH=1"}
		child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: gatewayFixtureUID, Gid: gatewayFixtureUID}}
		out, e := child.StdoutPipe()
		if e != nil || child.Start() != nil {
			t.Fatal("service SSH gateway failed to start")
		}
		defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
		marker := make([]byte, len("gateway-ready\n"))
		if _, e := io.ReadFull(out, marker); e != nil || string(marker) != "gateway-ready\n" {
			rest, _ := io.ReadAll(io.LimitReader(out, 4096))
			t.Fatalf("service SSH worker refused: %s%s", marker, rest)
		}
		procs, e := os.ReadFile("/sys/fs/cgroup/keybash.slice/keybash-ssh-manager.service/cgroup.procs")
		if e != nil {
			t.Fatal("manager cgroup missing")
		}
		found := false
		for _, pid := range strings.Fields(string(procs)) {
			status, _ := os.ReadFile("/proc/" + pid + "/status")
			if bytes.Contains(status, []byte("Uid:\t65531\t65531\t65531\t65531")) {
				membership, _ := os.ReadFile("/proc/" + pid + "/cgroup")
				if string(membership) != "0::/keybash.slice/keybash-ssh-manager.service\n" {
					t.Fatal("worker escaped aggregate cgroup")
				}
				// What a worker writes, even as it crashes, goes nowhere: the
				// journal takes the sandbox's words only.
				if said, e := os.Stat("/proc/" + pid + "/fd/2"); e != nil || said.Sys().(*syscall.Stat_t).Rdev != 1<<8|3 {
					t.Fatalf("the worker's standard error does not go to /dev/null: %v", e)
				}
				// A terminal that prints all day is not cut off for it.
				if limits, e := os.ReadFile("/proc/" + pid + "/limits"); e != nil || !strings.Contains(strings.Join(strings.Fields(string(limits)), " "), " Max cpu time 3600 3600 seconds ") {
					t.Fatalf("the worker's processor time: %s, %v", limits, e)
				}
				// Out of memory, a session ends and not the gateway.
				if adjusted, e := os.ReadFile("/proc/" + pid + "/oom_score_adj"); e != nil || string(adjusted) != "0\n" {
					t.Fatalf("the worker's share when memory runs out: %q, %v", adjusted, e)
				}
				found = true
			}
		}
		if !found {
			t.Fatal("dedicated worker identity lost")
		}
		pid := strings.TrimSpace(string(run("/usr/bin/systemctl", "show", "-p", "MainPID", "--value", "keybash-ssh-manager.service")))
		if _, e := os.Stat("/proc/" + pid + "/root/etc/keybash/keys/instance.key"); e == nil {
			t.Fatal("manager service can see custody key")
		}
		run("/usr/bin/systemctl", "stop", "keybash-ssh-manager.service")
		data, e := io.ReadAll(out)
		if e != nil || child.Wait() != nil {
			t.Fatalf("service stop did not revoke worker: %s", data)
		}
		procs, e = os.ReadFile("/sys/fs/cgroup/keybash.slice/keybash-ssh-manager.service/cgroup.procs")
		if e == nil && len(bytes.TrimSpace(procs)) != 0 {
			t.Fatal("service stop retained descendants")
		}
		if _, e = command("/usr/bin/systemctl", "is-active", "--quiet", "keybash-gateway.service"); e == nil {
			t.Fatal("manager loss retained gateway service")
		}
	}
	serviceSSH()
	// Each changed kernel limit must prevent startup BEFORE a socket/listener.
	for _, setting := range []string{"TasksMax=infinity", "MemoryMax=infinity", "CPUQuota=100%", "MemorySwapMax=1M"} {
		run("/usr/bin/systemctl", "set-property", "--runtime", "keybash.slice", setting)
		if _, e := command("/usr/bin/systemctl", "start", "keybash-ssh-manager.service"); e == nil {
			t.Fatal("unenforced service startup accepted")
		}
		if _, e := os.Stat("/run/keybash-manager/control.sock"); e == nil {
			t.Fatal("refused service exposed manager socket")
		}
		run("/usr/bin/systemctl", "set-property", "--runtime", "keybash.slice", "TasksMax=512", "MemoryMax=1024M", "CPUQuota=200%", "MemorySwapMax=0")
		run("/usr/bin/systemctl", "reset-failed", "keybash-ssh-manager.service")
	}
	// Now that both sockets are there, the gateway has them too, and still
	// nothing else.
	run("/usr/bin/systemctl", "start", "keybash-gateway.service")
	if got := seen(); got != "keybash-alerts keybash-manager keybash-updates systemd systemd/incoming" {
		t.Fatalf("the gateway has in /run: %s", got)
	}
	if got := socketProbe(sight...); got != "/run/keybash-alerts/send.sock /run/keybash-manager/control.sock /run/keybash-updates/check.sock" {
		t.Fatalf("the gateway's account finds %q", got)
	}
	serviceSSH() // Restored policy actually admits SSH and clean restart again.
	// Kernel probes inherit the SAME parent slice. No individual child limits.
	readCounter := func(file, key string) uint64 {
		raw, e := os.ReadFile("/sys/fs/cgroup/keybash.slice/" + file)
		if e != nil {
			t.Fatal(e)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && f[0] == key {
				n, _ := strconv.ParseUint(f[1], 10, 64)
				return n
			}
		}
		t.Fatal("kernel event counter missing")
		return 0
	}
	probe := func(mode string) ([]byte, error) {
		return command("/usr/bin/systemd-run", "--quiet", "--wait", "--pipe", "--collect", "--unit=keybash-resource-probe", "--slice=keybash.slice", "--property=User=65533", "--property=Group=65533", "--setenv=KEYBASH_SERVICE_PROBE="+mode, os.Args[0], "-test.run=^TestKeybashServiceResourceProbeChild$", "-test.timeout=12s")
	}
	run("/usr/bin/systemctl", "set-property", "--runtime", "keybash.slice", "CPUQuota=20%", "TasksMax=128")
	before := readCounter("cpu.stat", "nr_throttled")
	if raw, e := probe("cpu"); e != nil || !bytes.Contains(raw, []byte("cpu-throttled")) || readCounter("cpu.stat", "nr_throttled") <= before {
		t.Fatalf("aggregate CPU enforcement missing: %s", raw)
	}
	before = readCounter("pids.events", "max")
	if raw, e := probe("pids"); e != nil || !bytes.Contains(raw, []byte("pids-refused")) || readCounter("pids.events", "max") <= before {
		t.Fatalf("aggregate pids enforcement missing: %s", raw)
	}
	run("/usr/bin/systemctl", "set-property", "--runtime", "keybash.slice", "CPUQuota=200%", "MemoryMax=64M")
	before = readCounter("memory.events", "oom_kill")
	if raw, e := probe("memory"); e == nil || readCounter("memory.events", "oom_kill") <= before {
		t.Fatalf("aggregate memory OOM enforcement missing: %s", raw)
	}
	t.Log("Actual systemd identity/TLS/SSH/cgroup membership, startup refusal, restart/revocation and kernel CPU/pids/OOM gates passed")
}

var serviceProbeMemory [][]byte

// A separate service-only fixture keeps the older /tmp-only laboratory guard
// intact. The installed socket path and synthetic dial exist in this test only.
func TestKeybashServiceSSHChild(t *testing.T) {
	if os.Getenv("KEYBASH_SERVICE_SSH") != "1" {
		t.Skip("dedicated service SSH fixture")
	}
	if os.Geteuid() != gatewayFixtureUID || os.Getegid() != gatewayFixtureUID {
		t.Fatal("service fixture identity wrong")
	}
	user, _ := processFixtureKey(t)
	host := syntheticSigner(t)
	closed := make(chan struct{})
	f := newFixture(t, fixtureOptions{host: host, user: user, shellFixture: func(c ssh.Channel) { defer close(closed); _, _ = io.Copy(c, c) }})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	w := ManagerWorker{SocketPath: "/run/keybash-manager/control.sock"}
	dialed := false
	s, err := w.open(ctx, "ssh.invalid", func(context.Context) (net.Conn, error) { dialed = true; return f.client, nil }, host.PublicKey().Marshal(), "lab-user", user)
	if err != nil {
		t.Fatalf("service synthetic SSH refused (admitted dial=%t)", dialed)
	}
	defer s.Close()
	text := []byte("service SSH: əöğ\r\n")
	got := make([]byte, len(text))
	if _, err := s.Write(text); err != nil {
		t.Fatal("service SSH input refused")
	}
	if _, err := io.ReadFull(s, got); err != nil || !bytes.Equal(got, text) || s.Resize(150, 45) != nil || s.Resize(501, 45) == nil {
		t.Fatal("service SSH bytes/resize changed")
	}
	_, _ = os.Stdout.WriteString("gateway-ready\n")
	select {
	case <-closed:
	case <-time.After(4 * time.Second):
		t.Fatal("service stop retained SSH")
	}
	if n, err := s.Read(got); n != 0 || err == nil {
		t.Fatal("service stop retained output")
	}
}

func TestKeybashServiceResourceProbeChild(t *testing.T) {
	mode := os.Getenv("KEYBASH_SERVICE_PROBE")
	if mode == "" {
		t.Skip("fixed disposable kernel probe")
	}
	if os.Geteuid() != gatewayFixtureUID && !((mode == "updates-refused" || mode == "alerts-refused") && os.Geteuid() == 65531) {
		t.Fatal("probe must be unprivileged")
	}
	switch mode {
	case "updates", "updates-refused":
		// As the gateway, a check ends in a release's version or, with none
		// published yet, ErrNoRelease. As the worker, the socket is refused.
		ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
		defer cancel()
		line := updates.NewLine(updates.Socket)
		version, err := updates.Ask(ctx, line)
		// GitHub, or a runner's way to it, is away now and then. The gateway
		// says so and asks again the next day; so does this, sooner. Every
		// other answer counts as it is.
		for _, pause := range []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second} {
			if !errors.Is(err, updates.ErrUnreachable) && !errors.Is(err, updates.ErrNoName) {
				break
			}
			fmt.Printf("updates-again %v\n", err)
			time.Sleep(pause)
			version, err = updates.Ask(ctx, line)
		}
		if mode == "updates-refused" {
			if !errors.Is(err, updates.ErrUnavailable) {
				t.Fatalf("the worker reached the checker: %q %v", version, err)
			}
			fmt.Println("updates-refused")
			return
		}
		if err != nil && !errors.Is(err, updates.ErrNoRelease) {
			t.Fatalf("the checker's answer: %v", err)
		}
		fmt.Printf("updates-answered %q %v\n", version, err)
	case "alerts", "alerts-refused":
		// As the gateway, a Telegram message with a token Telegram never
		// issued ends in SignInRefused: the sender started, resolved the
		// name, connected over verified TLS and read the answer. As the
		// worker, the socket is refused.
		ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
		defer cancel()
		request := alerts.Request{Channel: alerts.Telegram,
			Token: "1:" + strings.Repeat("A", 35), Chat: "-1001", Message: alerts.Message{About: alerts.AboutTest, At: time.Now().Unix()}}
		line := updates.NewLine(alerts.Socket)
		status, err := alerts.Send(ctx, line, request)
		// Telegram, or a runner's way to it, is away now and then. The
		// gateway sends such an alert again (ADR 0024); so does this, sooner.
		// Every other answer counts as it is.
		for _, pause := range []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second} {
			if err != nil || (status != alerts.Unreachable && status != alerts.Busy) {
				break
			}
			fmt.Printf("alerts-again %c\n", status)
			time.Sleep(pause)
			status, err = alerts.Send(ctx, line, request)
		}
		if mode == "alerts-refused" {
			if !errors.Is(err, alerts.ErrUnavailable) {
				t.Fatalf("the worker reached the sender: %c %v", status, err)
			}
			fmt.Println("alerts-refused")
			return
		}
		if err != nil || status != alerts.SignInRefused {
			t.Fatalf("the sender's answer: %c %v", status, err)
		}
		fmt.Printf("alerts-answered %c\n", status)
	case "checker-denied", "checker-open":
		// Datagrams to private, loopback, link-local and shared addresses are
		// refused at once with EPERM by the checker's lines; one to the stub
		// resolver is not.
		denied := 0
		targets := []string{"10.44.0.8:9", "172.16.0.1:9", "192.168.0.1:9", "127.0.0.1:9", "169.254.1.1:9", "100.64.0.1:9", "192.0.2.1:9"}
		for _, target := range targets {
			conn, err := net.Dial("udp", target)
			if err == nil {
				_, err = conn.Write([]byte{0})
				_ = conn.Close()
			}
			if errors.Is(err, syscall.EPERM) {
				denied++
			}
		}
		conn, err := net.Dial("udp", "127.0.0.53:53")
		if err == nil {
			_, err = conn.Write([]byte{0})
			_ = conn.Close()
		}
		if errors.Is(err, syscall.EPERM) {
			t.Fatal("the stub resolver is refused")
		}
		switch {
		case mode == "checker-denied" && denied == len(targets):
			fmt.Println("checker-denied")
		case mode == "checker-open" && denied == 0:
			fmt.Println("checker-open")
		default:
			t.Fatalf("%s: %d of %d private addresses refused", mode, denied, len(targets))
		}
	case "openat2":
		fd, err := unix.Openat2(unix.AT_FDCWD, "/usr", &unix.OpenHow{Flags: unix.O_PATH | unix.O_CLOEXEC})
		switch {
		case err == nil:
			_ = unix.Close(fd)
			fmt.Println("openat2-works")
		case errors.Is(err, unix.ENOSYS):
			fmt.Println("openat2-refused")
		default:
			t.Fatalf("openat2: %v", err)
		}
	case "network":
		// 192.0.2.1 is documentation space and never a target. A datagram to
		// it is refused at once with EPERM only by the unit's lines; unrefused,
		// it simply leaves. (A TCP connect ignores that refusal and retries
		// its SYN until it times out, so it cannot tell the two apart.)
		conn, err := net.Dial("udp", "192.0.2.1:9")
		if err == nil {
			_, err = conn.Write([]byte{0})
			_ = conn.Close()
		}
		outside, denied := err, errors.Is(err, syscall.EPERM)
		// The host's resolver, which would carry any name out: 127.0.0.53, and
		// 127.0.0.54, where it asks others itself.
		for _, resolver := range []string{"127.0.0.53:53", "127.0.0.54:53"} {
			conn, err := net.Dial("udp", resolver)
			if err == nil {
				_, err = conn.Write([]byte{0})
				_ = conn.Close()
			}
			if errors.Is(err, syscall.EPERM) != denied {
				t.Fatalf("%s: %v, and an address outside: %v", resolver, err, outside)
			}
		}
		local, err := net.DialTimeout("tcp", "127.0.0.1:8443", 2*time.Second)
		if err != nil {
			t.Fatal("loopback gateway unreachable from the probe")
		}
		_ = local.Close()
		if denied != (os.Getenv("KEYBASH_PROBE_EXPECT") == "denied") {
			t.Fatalf("an address outside the target networks: denied %v (%v)", denied, outside)
		}
		if denied {
			fmt.Println("network-denied")
		} else {
			fmt.Println("network-open")
		}
	case "sockets":
		var found []string
		_ = filepath.WalkDir("/run", func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil // a folder this account may not read
			}
			if d.Type()&fs.ModeSocket != 0 {
				found = append(found, path)
			}
			return nil
		})
		fmt.Println("sockets: " + strings.Join(found, " "))
	case "cpu":
		start := time.Now()
		var count uint64
		for time.Since(start) < 1500*time.Millisecond {
			count++
		}
		var usage syscall.Rusage
		if syscall.Getrusage(syscall.RUSAGE_SELF, &usage) != nil || count == 0 {
			t.Fatal("CPU probe failed")
		}
		used := time.Duration(usage.Utime.Sec+usage.Stime.Sec)*time.Second + time.Duration(usage.Utime.Usec+usage.Stime.Usec)*time.Microsecond
		if used >= time.Since(start)*65/100 {
			t.Fatal("CPU quota did not throttle")
		}
		fmt.Println("cpu-throttled")
	case "pids":
		var children []*exec.Cmd
		defer func() {
			for _, c := range children {
				_ = c.Process.Kill()
				_ = c.Wait()
			}
		}()
		for i := 0; i < 160; i++ {
			c := exec.Command("/usr/bin/sleep", "20")
			if c.Start() != nil {
				if len(children) < 20 {
					t.Fatal("pids probe failed too early")
				}
				fmt.Println("pids-refused")
				return
			}
			children = append(children, c)
		}
		t.Fatal("pids quota did not refuse")
	case "memory":
		for i := 0; i < 256; i++ {
			b := make([]byte, 1024*1024)
			for j := 0; j < len(b); j += 4096 {
				b[j] = byte(i)
			}
			serviceProbeMemory = append(serviceProbeMemory, b)
		}
		t.Fatal("memory quota did not kill")
	default:
		t.Fatal("unknown kernel probe")
	}
}
