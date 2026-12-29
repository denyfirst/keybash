package servicepolicy

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/denyfirst/keybash/internal/updates"
)

func fixtureConfig() Config {
	c := Default()
	c.GatewayUID, c.GatewayGID, c.WorkerUID, c.WorkerGID = 65533, 65533, 65531, 65531
	c.WorkerDigest = strings.Repeat("a", 64)
	return c
}

func TestServiceRDPPlanAndSharedKernelBoundary(t *testing.T) {
	c := fixtureConfig()
	c.RDPWorkerDigest = strings.Repeat("b", 64)
	c.RDPRuntimeDigest = strings.Repeat("c", 64)
	files, e := Render(c)
	if e != nil || len(files) != 9 {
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
	if err != nil || len(files) != 8 || !strings.Contains(files["keybash.slice"], "MemoryMax=1024M\nMemorySwapMax=0\nTasksMax=512") {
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
	if e != nil || !strings.Contains(gateway, "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\nIPAddressDeny=0.0.0.0/0 ::/0\nIPAddressAllow=127.0.0.1/32 ::1/128 10.44.0.0/24 fd00:1::/64\nMemoryDenyWriteExecute=yes\n") ||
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
		"IPAddressDeny=" + CheckerDeny + "\n", "IPAddressAllow=127.0.0.53/32\n",
		"InaccessiblePaths=-/var/lib/keybash -/etc/keybash -/var/backups/keybash -/run/keybash-manager -/run/keybash-rdp-manager\n",
		"RuntimeMaxSec=30s\n", "MemoryMax=128M\n", "TasksMax=32\n", "Restart=no\n",
	} {
		if !strings.Contains(service, required) {
			t.Errorf("checker service lacks %q", required)
		}
	}
	// No fixed account, nothing writable, nothing passed in, no other start.
	for _, line := range strings.Split(service, "\n") {
		for _, forbidden := range []string{"User=", "Group=", "SupplementaryGroups=", "ReadWritePaths=", "StateDirectory=", "RuntimeDirectory=", "CacheDirectory=", "LogsDirectory=", "Environment", "ExecStartPre=", "ExecStartPost=", "BindPaths=", "BindReadOnlyPaths="} {
			if strings.HasPrefix(line, forbidden) {
				t.Errorf("checker service has %q", line)
			}
		}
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
		"TriggerLimitBurst": "TriggerLimitBurst=20",
	})
	same("keybash-alerts.service", files["keybash-alerts.service"], files["keybash-updates.service"], map[string]string{
		"Description": "Description=Keybash alert sender: sends one alert by e-mail or Telegram for the gateway",
		"Requires":    "Requires=keybash-alerts.socket",
		"After":       "After=keybash-alerts.socket",
		"ExecStart":   "ExecStart=/usr/local/libexec/keybash/keybash send-alert --origin=https://127.0.0.1:8443",
		"TasksMax":    "TasksMax=16",
		"MemoryMax":   "MemoryMax=64M",
	})
	for _, required := range []string{"SocketUser=root\n", "SocketGroup=65533\n", "SocketMode=0660\n", "Accept=no\n"} {
		if !strings.Contains(files["keybash-alerts.socket"], required) {
			t.Errorf("the sender's socket lacks %q", required)
		}
	}
	for _, required := range []string{"DynamicUser=yes\n", "IPAddressDeny=" + CheckerDeny + "\n", "IPAddressAllow=127.0.0.53/32\n", "RuntimeMaxSec=30s\n"} {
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

// Every range the kernel refuses the checker, the checker's code refuses too,
// at both ends; the addresses GitHub answers from pass both.
func TestTheCheckerBoundaryMatchesItsCode(t *testing.T) {
	for _, field := range strings.Fields(CheckerDeny) {
		p, err := netip.ParsePrefix(field)
		if err != nil || p.Masked() != p {
			t.Fatalf("%q is not a masked prefix", field)
		}
		if updates.Public(p.Addr()) || updates.Public(lastAddress(p)) {
			t.Errorf("the code would dial into %s", p)
		}
	}
	// And the other way: every address the code refuses, the kernel refuses
	// too, but the stub resolver.
	for _, private := range []string{"10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.254", "192.168.0.1", "192.168.255.254", "127.0.0.1", "127.255.255.254",
		"169.254.169.254", "100.64.0.1", "100.127.255.254", "0.0.0.1", "192.0.0.8", "192.0.2.1", "198.18.0.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "239.255.255.250",
		"240.0.0.1", "255.255.255.255", "::1", "fc00::1", "fd12:3456::1", "fe80::1", "fec0::1", "ff02::1", "2001:db8::1", "2002:c0a8:5001::1", "2001:0:4136:e378::1", "64:ff9b:1::1", "100::1"} {
		a := netip.MustParseAddr(private)
		if updates.Public(a) {
			t.Fatalf("the code dials %s", a)
		}
		denied := false
		for _, field := range strings.Fields(CheckerDeny) {
			denied = denied || netip.MustParsePrefix(field).Contains(a)
		}
		if !denied {
			t.Errorf("the kernel lets the checker reach %s", a)
		}
	}
	allow := netip.MustParsePrefix(CheckerAllow)
	if allow.Bits() != 32 || allow.Addr() != netip.MustParseAddr("127.0.0.53") {
		t.Fatalf("the checker may reach %s", allow)
	}
	for _, public := range []string{"140.82.121.3", "185.199.108.133", "2606:50c0:8000::154"} {
		a := netip.MustParseAddr(public)
		if !updates.Public(a) {
			t.Errorf("the code refuses %s", a)
		}
		for _, field := range strings.Fields(CheckerDeny) {
			if netip.MustParsePrefix(field).Contains(a) {
				t.Errorf("the kernel refuses %s (%s)", a, field)
			}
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
