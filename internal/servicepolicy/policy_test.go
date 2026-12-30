package servicepolicy

import (
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/denyfirst/keybash/internal/addresses"
)

func fixtureConfig() Config {
	c := Default()
	c.GatewayUID, c.GatewayGID, c.WorkerUID, c.WorkerGID = 65533, 65533, 65531, 65531
	c.WorkerDigest = strings.Repeat("a", 64)
	return c
}

// plannedConfig is a gateway in a local network, behind a gate, with desktops:
// the one plan that has every unit and every line.
func plannedConfig() Config {
	c := fixtureConfig()
	c.RDPWorkerDigest, c.RDPRuntimeDigest = strings.Repeat("b", 64), strings.Repeat("c", 64)
	c.Listen, c.AllowFrom, c.ServerName, c.BrowserPort, c.Gate = "192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "443", "192.168.1.2"
	c.TargetNetworks = "10.20.0.0/16,192.168.50.0/24"
	return c
}

// Every file the installer writes is compared with its text in testdata, line
// by line, so that no line of a boundary goes missing or gets wider unseen.
// Whoever means to change a unit changes the text there by hand as well.
func TestEveryPlannedFileIsAsWritten(t *testing.T) {
	files, e := Render(plannedConfig())
	if e != nil {
		t.Fatal(e)
	}
	kept, e := os.ReadDir("testdata")
	if e != nil {
		t.Fatal(e)
	}
	for _, file := range kept {
		if _, ok := files[file.Name()]; !ok {
			t.Errorf("testdata has %s, which is no longer planned", file.Name())
		}
	}
	for name, text := range files {
		written, e := os.ReadFile(filepath.Join("testdata", name))
		if e != nil {
			t.Errorf("%s has no text in testdata", name)
			continue
		}
		if text == string(written) {
			continue
		}
		have, want := strings.Split(text, "\n"), strings.Split(string(written), "\n")
		for i := range max(len(have), len(want)) {
			h, w := "(nothing)", "(nothing)"
			if i < len(have) {
				h = have[i]
			}
			if i < len(want) {
				w = want[i]
			}
			if h != w {
				t.Errorf("%s, line %d:\n is        %s\n should be %s", name, i+1, h, w)
				break
			}
		}
	}
}

func TestServiceRDPPlanAndSharedKernelBoundary(t *testing.T) {
	c := fixtureConfig()
	c.RDPWorkerDigest = strings.Repeat("b", 64)
	c.RDPRuntimeDigest = strings.Repeat("c", 64)
	files, e := Render(c)
	if e != nil || len(files) != 10 {
		t.Fatal("valid RDP service plan refused")
	}
	for _, required := range []string{"Slice=keybash.slice", "PrivateNetwork=yes", "KillMode=control-group", "--role=rdp-manager", "--runtime-sha256=" + c.RDPRuntimeDigest, "--worker-sha256=" + c.RDPWorkerDigest, "InaccessiblePaths=-/var/lib/keybash -/etc/keybash/keys -/etc/keybash/tls"} {
		if !strings.Contains(files["keybash-rdp-manager.service"], required) {
			t.Fatal("RDP service boundary missing: " + required)
		}
	}
	for _, required := range []string{"BindsTo=keybash-ssh-manager.service keybash-rdp-manager.service", "serve-remote-lab", "--rdp-manager=/run/keybash-rdp-manager/control.sock"} {
		if !strings.Contains(files["keybash-gateway.service"], required) {
			t.Fatal("gateway RDP boundary missing")
		}
	}
	good := map[string]string{"cpu.max": "200000 100000\n", "memory.max": "1073741824\n", "memory.swap.max": "0\n", "pids.max": "512\n"}
	if validateState(c, "rdp-manager", "0::/keybash.slice/keybash-rdp-manager.service\n", good) != nil {
		t.Fatal("valid RDP kernel boundary refused")
	}
	if validateState(fixtureConfig(), "rdp-manager", "0::/keybash.slice/keybash-rdp-manager.service\n", good) == nil || validateState(c, "rdp-manager", "0::/keybash.slice/keybash-ssh-manager.service\n", good) == nil {
		t.Fatal("unconfigured or wrong RDP kernel boundary accepted")
	}
	for _, bad := range []func(*Config){func(c *Config) { c.RDPWorkerDigest = "" }, func(c *Config) { c.RDPRuntimeDigest = "" }, func(c *Config) { c.RDPWorkerDigest += "\nExecStart=/bin/sh" }, func(c *Config) { c.RDPRuntimeDigest = strings.Repeat("0", 64) }} {
		copy := c
		bad(&copy)
		if _, e := Render(copy); e == nil {
			t.Fatal("invalid RDP image profile accepted")
		}
	}
}

// systemd answers openat2 with "not implemented" under RestrictSUIDSGID, and
// Bubblewrap from 0.12 opens every path of a sandbox with it. The managers
// start Bubblewrap and go without; every other unit keeps the setting.
func TestOnlyTheManagersMayUseOpenat2(t *testing.T) {
	c := fixtureConfig()
	c.RDPWorkerDigest, c.RDPRuntimeDigest = strings.Repeat("b", 64), strings.Repeat("c", 64)
	files, e := Render(c)
	if e != nil {
		t.Fatal(e)
	}
	managers, others := 0, 0
	for name, text := range files {
		if !strings.HasSuffix(name, ".service") {
			continue
		}
		set := strings.Contains(text, "\nRestrictSUIDSGID=")
		if strings.HasSuffix(name, "-manager.service") {
			managers++
			if set || strings.Contains(text, "\nSystemCallFilter=") {
				t.Errorf("%s keeps Bubblewrap from opening a path", name)
			}
			continue
		}
		others++
		if !strings.Contains(text, "\nRestrictSUIDSGID=yes\n") {
			t.Errorf("%s lost RestrictSUIDSGID", name)
		}
	}
	if managers != 2 || others != 3 {
		t.Fatalf("looked at %d managers and %d other services", managers, others)
	}
}

func TestServicePlanFiniteIdentityAndInjection(t *testing.T) {
	c := fixtureConfig()
	files, err := Render(c)
	if err != nil || len(files) != 9 || !strings.Contains(files["keybash.slice"], "MemoryMax=1024M\nMemorySwapMax=0\nTasksMax=512") {
		t.Fatal("valid finite service plan refused")
	}
	for _, name := range []string{"keybash-gateway.service", "keybash-ssh-manager.service"} {
		for _, required := range []string{"Slice=keybash.slice", "KillMode=control-group", "NoNewPrivileges=yes", "ProtectControlGroups=yes", "keybash-service-check", "Restart=no"} {
			if !strings.Contains(files[name], required+"\n") && !strings.Contains(files[name], required+" ") {
				t.Fatalf("service boundary missing: %s %s", name, required)
			}
		}
	}
	// When memory runs out a session ends, and not the gateway with them all.
	for name, unit := range files {
		if strings.Contains(unit, "OOMScoreAdjust=-500\n") != (name == "keybash-gateway.service") || strings.Count(unit, "OOMScoreAdjust") > 1 {
			t.Fatalf("%s: OOMScoreAdjust", name)
		}
	}
	if !strings.Contains(files["keybash-ssh-manager.service"], "PrivateNetwork=yes\n") ||
		!strings.Contains(files["keybash-ssh-manager.service"], "RestrictAddressFamilies=AF_UNIX AF_NETLINK\n") {
		t.Fatal("manager private setup address families changed")
	}
	for _, mutate := range []func(*Config){
		func(c *Config) { c.CPUPercent = 0 }, func(c *Config) { c.CPUPercent = 6401 },
		func(c *Config) { c.MemoryMiB = 0 }, func(c *Config) { c.MemoryMiB = 1048577 },
		func(c *Config) { c.Tasks = 0 }, func(c *Config) { c.Tasks = 32769 },
		func(c *Config) { c.WorkerUID = c.GatewayUID }, func(c *Config) { c.WorkerGID = c.GatewayGID },
		func(c *Config) { c.WorkerUID = 0 }, func(c *Config) { c.GatewayUID = 65534 },
		func(c *Config) { c.WorkerGID = 2147483648 }, func(c *Config) { c.WorkerDigest = strings.Repeat("0", 64) },
		func(c *Config) { c.WorkerDigest = strings.Repeat("A", 64) }, func(c *Config) { c.WorkerDigest += "\nExecStart=/bin/sh" },
	} {
		bad := c
		mutate(&bad)
		if got, err := Render(bad); err == nil || got != nil {
			t.Fatal("invalid or injected service plan accepted")
		}
	}
}

func TestServiceKernelSnapshotRefusesUnenforcedAndWrongGroup(t *testing.T) {
	c := fixtureConfig()
	good := map[string]string{"cpu.max": "200000 100000\n", "memory.max": "1073741824\n", "memory.swap.max": "0\n", "pids.max": "512\n"}
	for _, role := range []string{"gateway", "manager"} {
		unit := "keybash-gateway.service"
		if role == "manager" {
			unit = "keybash-ssh-manager.service"
		}
		if validateState(c, role, "0::/keybash.slice/"+unit+"\n", good) != nil {
			t.Fatal("valid kernel boundary refused")
		}
	}
	for _, member := range []string{"", "0::/system.slice/keybash-gateway.service\n", "0::/keybash.slice/other.service\n", "0::/keybash.slice/keybash-gateway.service/sub\n", "0::/keybash.slice/keybash-gateway.service\n1:cpu:/other\n"} {
		if validateState(c, "gateway", member, good) == nil {
			t.Fatal("wrong kernel membership accepted")
		}
	}
	for key := range good {
		for _, raw := range []string{"", "max\n", "max 100000\n", "0\n", "18446744073709551616\n", "18446744073709551615 100000\n", "1 0\n", "10 100000\n", "512\nextra", "00\n"} {
			if key == "memory.swap.max" && raw == "0\n" || key == "pids.max" && raw == "512\n" {
				continue
			}
			bad := make(map[string]string)
			for k, v := range good {
				bad[k] = v
			}
			bad[key] = raw
			if validateState(c, "gateway", "0::/keybash.slice/keybash-gateway.service\n", bad) == nil {
				t.Fatalf("unenforced kernel boundary accepted: %s", key)
			}
		}
	}
	badSwap := map[string]string{"cpu.max": good["cpu.max"], "memory.max": good["memory.max"], "memory.swap.max": "1\n", "pids.max": good["pids.max"]}
	if validateState(c, "gateway", "0::/keybash.slice/keybash-gateway.service\n", badSwap) == nil {
		t.Fatal("swap escape accepted")
	}
}

func TestServiceCheckOutsideInstalledBoundaryRefuses(t *testing.T) {
	if Check(fixtureConfig(), "gateway") == nil || Check(fixtureConfig(), "arbitrary") == nil {
		t.Fatal("uninstalled service boundary accepted")
	}
}

func TestServicePlanListenerFollowsTheGatewayRule(t *testing.T) {
	c := fixtureConfig()
	files, e := Render(c)
	if e != nil || !strings.Contains(files["keybash-gateway.service"], " --listen=127.0.0.1:8443 --tls-cert=") || strings.Contains(files["keybash-gateway.service"], "--allow-from") {
		t.Fatal("default plan is not loopback-only")
	}
	c.Listen, c.AllowFrom, c.ServerName = "192.168.1.10:8443", "192.168.1.0/24,10.8.0.0/16", "keybash.lan"
	files, e = Render(c)
	gateway := files["keybash-gateway.service"]
	if e != nil || !strings.Contains(gateway, " --listen=192.168.1.10:8443 --tls-cert=") ||
		!strings.Contains(gateway, "--ssh-manager=/run/keybash-manager/control.sock --allow-from=192.168.1.0/24,10.8.0.0/16 --server-name=keybash.lan\n") {
		t.Fatal("exposed listener missing from the gateway unit")
	}
	c.RDPWorkerDigest, c.RDPRuntimeDigest = strings.Repeat("b", 64), strings.Repeat("c", 64)
	if files, e = Render(c); e != nil || !strings.Contains(files["keybash-gateway.service"], "--rdp-manager=/run/keybash-rdp-manager/control.sock --allow-from=192.168.1.0/24,10.8.0.0/16 --server-name=keybash.lan\n") {
		t.Fatal("exposed listener lost with RDP")
	}
	c.BrowserPort = "443"
	if files, e = Render(c); e != nil || !strings.Contains(files["keybash-gateway.service"], " --allow-from=192.168.1.0/24,10.8.0.0/16 --server-name=keybash.lan --browser-port=443\n") {
		t.Fatal("the port people open is missing from the gateway unit")
	}
	c.Gate = "10.8.0.1"
	if files, e = Render(c); e != nil || !strings.Contains(files["keybash-gateway.service"], " --server-name=keybash.lan --browser-port=443 --gate=10.8.0.1\n") {
		t.Fatal("the gate that says who asks is missing from the gateway unit")
	}
	for name, bad := range map[string]func(*Config){
		"loopback-port":  func(c *Config) { c.Listen, c.AllowFrom, c.ServerName = "127.0.0.1:8443", "", "" },
		"port-injection": func(c *Config) { c.BrowserPort = "443\nExecStartPre=/bin/sh" },
		"port-argument":  func(c *Config) { c.BrowserPort = "443 --tls-key=/tmp/k" },
		"port-specifier": func(c *Config) { c.BrowserPort = "%n" },
		"port-padded":    func(c *Config) { c.BrowserPort = "0443" },
		"gate-outside":   func(c *Config) { c.Gate = "10.9.0.1" },
		"gate-injection": func(c *Config) { c.Gate = "10.8.0.1\nExecStartPre=/bin/sh" },
		"gate-argument":  func(c *Config) { c.Gate = "10.8.0.1 --tls-key=/tmp/k" },
		"gate-loopback":  func(c *Config) { c.Listen, c.AllowFrom, c.ServerName, c.BrowserPort = "127.0.0.1:8443", "", "", "" },
		"empty":          func(c *Config) { c.Listen, c.AllowFrom, c.ServerName = "", "", "" },
		"all-interfaces": func(c *Config) { c.Listen = "0.0.0.0:8443" },
		"no-networks":    func(c *Config) { c.AllowFrom, c.ServerName = "", "" },
		"loopback-lan":   func(c *Config) { c.Listen = "127.0.0.1:8443" },
		"name-injection": func(c *Config) { c.ServerName = "keybash.lan\nExecStartPre=/bin/sh" },
		"name-argument":  func(c *Config) { c.ServerName = "keybash.lan --tls-key=/tmp/k" },
		"nets-injection": func(c *Config) { c.AllowFrom = "192.168.1.0/24\nUser=root" },
		"listen-inject":  func(c *Config) { c.Listen = "192.168.1.10:8443\nUser=root" },
		"specifier":      func(c *Config) { c.ServerName = "keybash%n" },
	} {
		copy := c
		bad(&copy)
		if _, e := Render(copy); e == nil {
			t.Fatalf("%s listener accepted", name)
		}
	}
}

// Given target networks, the gateway unit denies every address in the kernel
// but loopback, the networks its listener admits and the target networks, and
// passes the same networks to the gateway. Without them the unit is as before.
func TestServicePlanDeniesEveryAddressOutsideTheTargetNetworks(t *testing.T) {
	c := fixtureConfig()
	files, e := Render(c)
	if e != nil || strings.Contains(files["keybash-gateway.service"], "IPAddress") || strings.Contains(files["keybash-gateway.service"], "--target-networks") {
		t.Fatal("a plan without target networks changed the gateway unit")
	}
	c.TargetNetworks = "10.44.0.0/24,fd00:1::/64"
	files, e = Render(c)
	gateway := files["keybash-gateway.service"]
	if e != nil || !strings.Contains(gateway, "SystemCallErrorNumber=EPERM\nIPAddressDeny=0.0.0.0/0 ::/0\nIPAddressAllow=127.0.0.1/32 ::1/128 10.44.0.0/24 fd00:1::/64\n"+networkCheck+"MemoryDenyWriteExecute=yes\n") ||
		!strings.Contains(gateway, "--ssh-manager=/run/keybash-manager/control.sock --target-networks=10.44.0.0/24,fd00:1::/64\n") {
		t.Fatal("loopback gateway unit lacks its network boundary")
	}
	if strings.Contains(files["keybash-ssh-manager.service"], "IPAddress") || !strings.Contains(files["keybash-ssh-manager.service"], "PrivateNetwork=yes\n") {
		t.Fatal("the manager's private network changed")
	}
	c.Listen, c.AllowFrom, c.ServerName = "192.168.1.10:8443", "192.168.1.0/24,10.8.0.0/16", "keybash.lan"
	c.RDPWorkerDigest, c.RDPRuntimeDigest = strings.Repeat("b", 64), strings.Repeat("c", 64)
	files, e = Render(c)
	gateway = files["keybash-gateway.service"]
	if e != nil || !strings.Contains(gateway, "\nIPAddressAllow=127.0.0.1/32 ::1/128 192.168.1.0/24 10.8.0.0/16 10.44.0.0/24 fd00:1::/64\n") ||
		!strings.Contains(gateway, "--rdp-manager=/run/keybash-rdp-manager/control.sock --allow-from=192.168.1.0/24,10.8.0.0/16 --server-name=keybash.lan --target-networks=10.44.0.0/24,fd00:1::/64\n") ||
		strings.Contains(files["keybash-rdp-manager.service"], "IPAddress") {
		t.Fatal("exposed RDP gateway unit lacks its network boundary")
	}
	for _, bad := range []string{
		"0.0.0.0/0", "::/0", "10.44.0.1/24", "169.254.0.0/16", "127.0.0.0/8", "100.64.0.0/10", ",",
		"10.44.0.0/24\nUser=root", "10.44.0.0/24 192.168.2.0/24", "10.44.0.0/24,10.44.0.0/24", "%n", "10.44.0.0/24\nIPAddressAllow=any",
	} {
		copy := c
		copy.TargetNetworks = bad
		if _, e := Render(copy); e == nil {
			t.Fatalf("target networks %q rendered", bad)
		}
	}
}

// The update checker's units (ADR 0013): only the gateway's group may reach
// its socket, and the checker runs as a user of its own, reads no Keybash
// file and reaches no private address.
func TestTheCheckerIsBoundedLikeAStranger(t *testing.T) {
	c := fixtureConfig()
	files, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	socket, service := files["keybash-updates.socket"], files["keybash-updates.service"]
	for _, required := range []string{
		"ListenStream=/run/keybash-updates/check.sock\n", "SocketUser=root\n", "SocketGroup=65533\n", "SocketMode=0660\n",
		"Accept=no\n", "RemoveOnStop=yes\n", "WantedBy=sockets.target\n",
	} {
		if !strings.Contains(socket, required) {
			t.Errorf("socket lacks %q", required)
		}
	}
	for _, required := range []string{
		"ExecStart=/usr/local/libexec/keybash/keybash fetch-release-list\n", "DynamicUser=yes\n", "Slice=keybash.slice\n",
		"NoNewPrivileges=yes\n", "ProtectSystem=strict\n", "ProtectHome=yes\n", "PrivateDevices=yes\n", "PrivateUsers=yes\n",
		"CapabilityBoundingSet=\n", "RestrictAddressFamilies=AF_INET AF_INET6\n", "SystemCallFilter=@system-service\n",
		"IPAddressDeny=" + CheckerDeny + "\n", "IPAddressAllow=" + CheckerAllow + "\n",
		"InaccessiblePaths=-/var/lib/keybash -/etc/keybash -/var/backups/keybash -/run/keybash-manager -/run/keybash-rdp-manager\n",
		"RuntimeMaxSec=30s\n", "MemoryMax=128M\n", "TasksMax=32\n", "Restart=no\n",
	} {
		if !strings.Contains(service, required) {
			t.Errorf("checker service lacks %q", required)
		}
	}
	// No fixed account, nothing writable, nothing passed in, no other start.
	for _, line := range strings.Split(strings.Replace(service, networkCheck, "", 1), "\n") {
		for _, forbidden := range []string{"User=", "Group=", "SupplementaryGroups=", "ReadWritePaths=", "StateDirectory=", "RuntimeDirectory=", "CacheDirectory=", "LogsDirectory=", "Environment", "ExecStartPre=", "ExecStartPost=", "BindPaths=", "BindReadOnlyPaths="} {
			if strings.HasPrefix(line, forbidden) {
				t.Errorf("checker service has %q", line)
			}
		}
	}
}

// The gateway, which the network reaches and which holds the instance key, has
// every line of the helpers' sandbox but the two that Render gives a reason
// for, and may start no program of the host's.
func TestTheGatewayIsSandboxedLikeItsHelpers(t *testing.T) {
	files, err := Render(plannedConfig())
	if err != nil {
		t.Fatal(err)
	}
	gateway, seen := files["keybash-gateway.service"], 0
	for line := range strings.Lines(files["keybash-updates.service"]) {
		key, _, _ := strings.Cut(line, "=")
		if !slices.ContainsFunc([]string{"NoNew", "Protect", "Private", "Proc", "Restrict", "Lock", "MemoryDeny", "SystemCall", "Capability", "Ambient"}, func(p string) bool { return strings.HasPrefix(key, p) }) {
			continue
		}
		seen++
		has := strings.Contains(gateway, "\n"+line)
		switch key {
		case "ProcSubset", "PrivateUsers":
			if strings.Contains(gateway, "\n"+key+"=") {
				t.Errorf("the gateway has %q, against the reason written for it", key)
			}
		case "RestrictAddressFamilies":
			if !strings.Contains(gateway, "\nRestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n") {
				t.Error("the gateway may use other kinds of sockets")
			}
		default:
			if !has {
				t.Errorf("the gateway lacks %q", strings.TrimSpace(line))
			}
		}
	}
	if seen != 26 {
		t.Errorf("looked at %d lines", seen)
	}
	if !strings.Contains(gateway, "\nNoExecPaths=/\nExecPaths=/usr/local/libexec/keybash\n") {
		t.Error("the gateway may start a program of the host's")
	}
}

// Of /run the gateway sees the sockets it asks and nothing else: a manager's,
// the update checker's and the alert sender's. It starts after what makes them,
// and without the last two it still runs.
func TestTheGatewaySeesOnlyItsOwnSockets(t *testing.T) {
	c := fixtureConfig()
	for _, rdp := range []bool{false, true} {
		managers, after := "/run/keybash-manager", "keybash-ssh-manager.service"
		if rdp {
			c.RDPWorkerDigest, c.RDPRuntimeDigest = strings.Repeat("b", 64), strings.Repeat("c", 64)
			managers, after = managers+" /run/keybash-rdp-manager", after+" keybash-rdp-manager.service"
		}
		files, err := Render(c)
		if err != nil {
			t.Fatal(err)
		}
		gateway := files["keybash-gateway.service"]
		for _, required := range []string{
			"\nBindsTo=" + after + "\nAfter=" + after + " keybash-updates.socket keybash-alerts.socket\nPartOf=" + after + "\n",
			"\nProtectSystem=strict\n", "\nTemporaryFileSystem=/run:ro\nBindReadOnlyPaths=" + managers + " -/run/keybash-updates -/run/keybash-alerts\n",
		} {
			if strings.Count(gateway, required) != 1 {
				t.Errorf("with RDP %v the gateway unit lacks %q", rdp, required)
			}
		}
		for key, times := range map[string]int{"\nBindPaths=": 0, "\nBindReadOnlyPaths=": 1, "\nTemporaryFileSystem=": 1, "\nReadWritePaths=": 1} {
			if strings.Count(gateway, key) != times {
				t.Errorf("with RDP %v the gateway unit has %d of %q", rdp, strings.Count(gateway, key), key)
			}
		}
		// Neither manager waits for the two that only the gateway asks.
		for _, unit := range []string{"keybash-ssh-manager.service", "keybash-rdp-manager.service"} {
			if strings.Contains(files[unit], "keybash-updates") || strings.Contains(files[unit], "keybash-alerts") {
				t.Errorf("%s names the checker or the sender", unit)
			}
		}
	}
}

// The alert sender's units (ADR 0024): only the gateway's group may reach its
// socket, and the sender is sandboxed line for line like the update checker,
// with the same kernel boundary, but runs its own command within smaller
// limits.
func TestTheSenderIsBoundedLikeTheChecker(t *testing.T) {
	files, err := Render(fixtureConfig())
	if err != nil {
		t.Fatal(err)
	}
	same := func(unit string, ours, theirs string, differ map[string]string) {
		t.Helper()
		a, b := strings.Split(ours, "\n"), strings.Split(theirs, "\n")
		if len(a) != len(b) {
			t.Fatalf("%s has %d lines, the checker's %d", unit, len(a), len(b))
		}
		used := 0
		for i := range a {
			key, _, _ := strings.Cut(b[i], "=")
			if want, ok := differ[key]; ok {
				used++
				if a[i] != want {
					t.Errorf("%s: %q, want %q", unit, a[i], want)
				}
				continue
			}
			if a[i] != b[i] {
				t.Errorf("%s: %q where the checker has %q", unit, a[i], b[i])
			}
		}
		if used != len(differ) {
			t.Errorf("%s: %d of %d differences found", unit, used, len(differ))
		}
	}
	same("keybash-alerts.socket", files["keybash-alerts.socket"], files["keybash-updates.socket"], map[string]string{
		"Description":       "Description=Keybash alert socket",
		"ListenStream":      "ListenStream=/run/keybash-alerts/send.sock",
		"TriggerLimitBurst": "TriggerLimitBurst=40",
	})
	same("keybash-alerts.service", files["keybash-alerts.service"], files["keybash-updates.service"], map[string]string{
		"Description": "Description=Keybash alert sender: sends one alert by e-mail or Telegram for the gateway",
		"Requires":    "Requires=keybash-alerts.socket",
		"After":       "After=keybash-alerts.socket",
		// As its socket.
		"StartLimitBurst": "StartLimitBurst=40",
		"ExecStart":       "ExecStart=/usr/local/libexec/keybash/keybash send-alert --origin=https://127.0.0.1:8443",
		"TasksMax":        "TasksMax=16",
		"MemoryMax":       "MemoryMax=64M",
		// A mail server may take a minute to say that it took a message.
		"RuntimeMaxSec": "RuntimeMaxSec=100s",
	})
	// A helper that fails takes the connection it was started for with it, and
	// not its socket: no service may stop before its socket does.
	for _, name := range []string{"keybash-updates", "keybash-alerts"} {
		socket, service := files[name+".socket"], files[name+".service"]
		_, limit, _ := strings.Cut(socket, "\nTriggerLimitIntervalSec=60s\nTriggerLimitBurst=")
		limit, _, _ = strings.Cut(limit, "\n")
		if limit == "" || !strings.Contains(service, "\nStartLimitIntervalSec=60s\nStartLimitBurst="+limit+"\n") || !strings.Contains(socket, "\nFlushPending=yes\n") {
			t.Errorf("%s: a start that fails may take the socket down for good", name)
		}
	}
	for _, required := range []string{"SocketUser=root\n", "SocketGroup=65533\n", "SocketMode=0660\n", "Accept=no\n"} {
		if !strings.Contains(files["keybash-alerts.socket"], required) {
			t.Errorf("the sender's socket lacks %q", required)
		}
	}
	for _, required := range []string{"DynamicUser=yes\n", "IPAddressDeny=" + CheckerDeny + "\n", "IPAddressAllow=" + CheckerAllow + "\n", "RuntimeMaxSec=100s\n"} {
		if !strings.Contains(files["keybash-alerts.service"], required) {
			t.Errorf("the sender's service lacks %q", required)
		}
	}
	if strings.Contains(files["keybash-gateway.service"], "keybash-alerts.service") || strings.Contains(files["keybash-updates.service"], "keybash-alerts") {
		t.Error("another unit names the sender")
	}
	// The address in its messages is the one people open, as root set it.
	c := fixtureConfig()
	c.Listen, c.AllowFrom, c.ServerName, c.BrowserPort = "192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "443"
	if files, err = Render(c); err != nil || !strings.Contains(files["keybash-alerts.service"], "\nExecStart=/usr/local/libexec/keybash/keybash send-alert --origin=https://keybash.lan\n") {
		t.Errorf("the sender of an exposed copy has another address: %v", err)
	}
}

// What the kernel lets the checker reach is what its code dials, and besides
// that only the stub resolver and what NAT64 carries, where the code looks at
// the address inside. Asked at both ends of every range, and just outside it.
func TestTheCheckerBoundaryMatchesItsCode(t *testing.T) {
	parse := func(list string) (out []netip.Prefix) {
		for _, field := range strings.Fields(list) {
			p, err := netip.ParsePrefix(field)
			if err != nil || p.Masked() != p || p.String() != field {
				t.Fatalf("%q is not a prefix written whole", field)
			}
			out = append(out, p)
		}
		return out
	}
	deny, allow := parse(CheckerDeny), parse(CheckerAllow)
	in := func(list []netip.Prefix, a netip.Addr) bool {
		return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	if CheckerAllow != "127.0.0.53/32 64:ff9b::/96" {
		t.Fatalf("the checker may also reach %s", CheckerAllow)
	}
	var asked []netip.Addr
	for _, p := range slices.Concat(deny, allow) {
		asked = append(asked, p.Addr(), lastAddress(p), p.Addr().Prev(), lastAddress(p).Next())
	}
	for _, a := range []string{"140.82.121.3", "185.199.108.133", "2606:50c0:8000::154", "168.63.129.16", "192.168.1.10", "169.254.169.254", "fd00:ec2::254", "fd12:3456::1",
		"::169.254.169.254", "::ffff:0:a9fe:a9fe", "64:ff9b:1::1", "2001:db8::1", "2002:c0a8:101::1", "2001:0:4136:e378::1", "fec0::1", "ff02::1", "5f00::1", "100::1"} {
		asked = append(asked, netip.MustParseAddr(a))
	}
	public := 0
	for _, a := range asked {
		if !a.IsValid() || in(allow, a) {
			continue // past either end of all addresses, or let through on purpose
		}
		if addresses.Public(a) == in(deny, a) {
			t.Errorf("%s: public to the code %v, refused by the kernel %v", a, addresses.Public(a), in(deny, a))
		}
		if addresses.Public(a) {
			public++
		}
	}
	if public < 20 {
		t.Fatalf("only %d addresses to let through were asked", public)
	}
	if addresses.Public(netip.MustParseAddr("127.0.0.53")) || addresses.Public(netip.MustParseAddr("64:ff9b::a00:1")) || !addresses.Public(netip.MustParseAddr("64:ff9b::8c52:7903")) {
		t.Error("the code goes by what the kernel lets through")
	}
}

// Every unit with the two address lines first tries whether the kernel keeps to
// them, on an address that both lines leave refused, and no other unit does.
func TestEveryUnitWithABoundaryTriesIt(t *testing.T) {
	c := fixtureConfig()
	c.RDPWorkerDigest, c.RDPRuntimeDigest = strings.Repeat("b", 64), strings.Repeat("c", 64)
	c.Listen, c.AllowFrom, c.TargetNetworks = "192.168.1.10:8443", "192.168.1.0/24", "10.44.0.0/24,fd00:1::/64"
	files, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if networkCheck != "ExecStartPre=/usr/local/libexec/keybash/keybash-service-check --role=network\n" {
		t.Fatalf("a unit may start without its boundary: %q", networkCheck)
	}
	held := netip.MustParseAddrPort(heldAddress).Addr()
	if !held.IsLoopback() {
		t.Fatalf("a try at %s would leave the machine", held)
	}
	with := 0
	for name, unit := range files {
		if _, lines, found := strings.Cut(unit, "\nIPAddressDeny="); found {
			with++
			deny, rest, _ := strings.Cut(lines, "\nIPAddressAllow=")
			allow, _, _ := strings.Cut(rest, "\n")
			covers := func(list string) bool {
				return slices.ContainsFunc(strings.Fields(list), func(p string) bool { return netip.MustParsePrefix(p).Contains(held) })
			}
			if !covers(deny) || covers(allow) || !strings.HasPrefix(rest, allow+"\n"+networkCheck) || strings.Count(unit, networkCheck) != 1 {
				t.Errorf("%s does not try its boundary", name)
			}
		} else if strings.Contains(unit, "--role=network") {
			t.Errorf("%s has no boundary to try", name)
		}
	}
	if with != 3 {
		t.Errorf("%d units with a boundary", with)
	}
	if NetworkHeld() == nil {
		t.Error("outside of a unit the kernel refuses nothing, and it says so")
	}
}

// needrestart leaves the services that hold open sessions alone, and every
// script knows the file.
func TestAnAutomaticUpdateLeavesOpenSessions(t *testing.T) {
	c := fixtureConfig()
	c.RDPWorkerDigest, c.RDPRuntimeDigest = strings.Repeat("b", 64), strings.Repeat("c", 64)
	files, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^\$nrconf\{override_rc\}\{qr\((.*)\)\} = 0;$`).FindAllStringSubmatch(files["needrestart.conf"], -1)
	if len(m) != 1 {
		t.Fatalf("the file: %q", files["needrestart.conf"])
	}
	left := regexp.MustCompile(m[0][1])
	for name, unit := range files {
		if holds := strings.Contains(unit, "\nExecStart=") && !strings.Contains(unit, "\nDynamicUser=yes\n"); left.MatchString(name) != holds {
			t.Errorf("%s: left alone %v", name, !holds)
		}
	}
	for _, name := range []string{"other-keybash-gateway.service", "keybash-gateway.service.d", "keybash-gatewayXservice"} {
		if left.MatchString(name) {
			t.Errorf("%s is left alone", name)
		}
	}
	for name, line := range map[string]string{
		"install.sh":   `install -o root -g root -m 0644 "${work}/plan/needrestart.conf" /etc/needrestart/conf.d/keybash.conf`,
		"upgrade.sh":   `install -o root -g root -m 0644 "${work}/plan/needrestart.conf" "${needrestart}/keybash.conf.new"`,
		"uninstall.sh": `for end in '' .new .old; do rm -f -- "/etc/needrestart/conf.d/keybash.conf${end}"; done`,
	} {
		if script, err := os.ReadFile(filepath.Join("..", "..", "scripts", name)); err != nil || !strings.Contains(string(script), line) {
			t.Errorf("%s does not know the file: %v", name, err)
		}
	}
}

func lastAddress(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := range b {
		bits := p.Bits() - i*8
		switch {
		case bits >= 8:
		case bits <= 0:
			b[i] = 0xff
		default:
			b[i] |= 0xff >> bits
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
