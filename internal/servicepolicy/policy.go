// Package servicepolicy renders an offline, source-only systemd SSH lab plan.
// It never installs, enables or starts a unit. Host administration remains trusted.
package servicepolicy

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/denyfirst/keybash/internal/addresses"
	"github.com/denyfirst/keybash/internal/ingress"
	"github.com/denyfirst/keybash/internal/targetguard"
)

var ErrPolicy = errors.New("service policy refused")

type Config struct {
	GatewayUID, GatewayGID            uint32
	WorkerUID, WorkerGID              uint32
	WorkerDigest                      string
	RDPWorkerDigest, RDPRuntimeDigest string
	CPUPercent                        uint64
	MemoryMiB                         uint64
	Tasks                             uint64
	// The gateway's listener: loopback by default, or an exposed LAN/VPN
	// address with the networks it admits, an optional server name, the port
	// people open and the gate that says who asks, held to exactly the rules
	// the gateway itself applies (ingress.Exposure).
	Listen, AllowFrom, ServerName, BrowserPort, Gate string
	// The networks the gateway may reach, as root set them. When given, the
	// gateway unit denies every other address in the kernel, so the gateway's
	// own checks no longer stand alone. Empty keeps an older install's unit
	// as it was.
	TargetNetworks string
}

func Default() Config {
	return Config{CPUPercent: 200, MemoryMiB: 1024, Tasks: 512, Listen: "127.0.0.1:8443"}
}

// exposure is how the gateway is reached, by its own rules.
func (c Config) exposure() (ingress.Exposed, error) {
	return ingress.Exposure(ingress.Settings{Listen: c.Listen, AllowFrom: c.AllowFrom, ServerName: c.ServerName, BrowserPort: c.BrowserPort, Gate: c.Gate})
}

func (c Config) HasRDP() bool { return c.RDPWorkerDigest != "" && c.RDPRuntimeDigest != "" }
func validDigest(s string) bool {
	d, e := hex.DecodeString(s)
	return e == nil && len(d) == 32 && s == strings.ToLower(s) && s != strings.Repeat("0", 64)
}
func (c Config) Valid() bool {
	if (c.RDPWorkerDigest != "" || c.RDPRuntimeDigest != "") && (!validDigest(c.RDPWorkerDigest) || !validDigest(c.RDPRuntimeDigest)) {
		return false
	}
	for _, id := range []uint32{c.GatewayUID, c.GatewayGID, c.WorkerUID, c.WorkerGID} {
		if id < 1 || id > 2147483647 || id == 65534 {
			return false
		}
	}
	if _, err := c.exposure(); err != nil {
		return false
	}
	if c.TargetNetworks != "" {
		if _, err := targetguard.ParseNetworks(c.TargetNetworks, nil); err != nil {
			return false
		}
	}
	digest, err := hex.DecodeString(c.WorkerDigest)
	return c.GatewayUID != c.WorkerUID && c.GatewayGID != c.WorkerGID &&
		err == nil && len(digest) == 32 && c.WorkerDigest == strings.ToLower(c.WorkerDigest) && c.WorkerDigest != strings.Repeat("0", 64) &&
		c.CPUPercent >= 10 && c.CPUPercent <= 6400 && c.MemoryMiB >= 256 && c.MemoryMiB <= 1048576 && c.Tasks >= 128 && c.Tasks <= 32768
}

// Render accepts only integers and a canonical digest. No path, command, unit
// name, environment or directive can be injected into the fixed templates.
func Render(c Config) (map[string]string, error) {
	if !c.Valid() {
		return nil, ErrPolicy
	}
	reached, err := c.exposure()
	if err != nil {
		return nil, ErrPolicy
	}
	args := fmt.Sprintf("--gateway-uid=%d --gateway-gid=%d --worker-uid=%d --worker-gid=%d --worker-digest=%s --cpu-percent=%d --memory-mib=%d --tasks=%d", c.GatewayUID, c.GatewayGID, c.WorkerUID, c.WorkerGID, c.WorkerDigest, c.CPUPercent, c.MemoryMiB, c.Tasks)
	if c.HasRDP() {
		args += " --rdp-worker-digest=" + c.RDPWorkerDigest + " --rdp-runtime-digest=" + c.RDPRuntimeDigest
	}
	exposed := ""
	if c.AllowFrom != "" {
		exposed = " --allow-from=" + c.AllowFrom
	}
	if c.ServerName != "" {
		exposed += " --server-name=" + c.ServerName
	}
	if c.BrowserPort != "" {
		exposed += " --browser-port=" + c.BrowserPort
	}
	if c.Gate != "" {
		exposed += " --gate=" + c.Gate
	}
	// Allowed beside loopback: the networks the listener admits and the
	// networks servers are in. systemd enforces both directions in the kernel.
	// The prefixes are written out rather than as "any" and "localhost", so
	// systemd-run reads the same two lines a test probe is given. Of loopback
	// only the two addresses that programs on this host connect from: with the
	// rest of 127.0.0.0/8 the gateway would reach systemd-resolved, and names
	// looked up there carry data out of the host. It looks up none.
	network := ""
	if c.TargetNetworks != "" {
		exposed += " --target-networks=" + c.TargetNetworks
		allowed := []string{"127.0.0.1/32", "::1/128"}
		if c.AllowFrom != "" {
			allowed = append(allowed, strings.Split(c.AllowFrom, ",")...)
		}
		network = "IPAddressDeny=0.0.0.0/0 ::/0\nIPAddressAllow=" + strings.Join(append(allowed, strings.Split(c.TargetNetworks, ",")...), " ") + "\n" + networkCheck
	}
	// OOMPolicy=continue: when the slice runs out of memory the kernel kills
	// the largest process, which is one desktop's proxy or one SSH worker, and
	// only that session ends. With kill, systemd killed the whole manager with
	// it: every desktop, and the gateway bound to it, stayed down. The gateway
	// needs the size of the database once while it makes a copy, and holds
	// everybody's sessions: OOMScoreAdjust=-500 counts half of the slice's
	// memory less for it, and for nothing else (ADR 0040).
	common := `Slice=keybash.slice
Type=exec
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ProtectControlGroups=yes
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
LockPersonality=yes
LimitCORE=0
LimitNOFILE=4096
KillMode=control-group
TimeoutStopSec=10s
SendSIGKILL=yes
OOMPolicy=continue
Restart=no
StandardInput=null
StandardOutput=null
StandardError=journal
`
	// The gateway sees nothing of /run but the sockets it asks: a manager's, the
	// update checker's and the alert sender's. The others there, such as
	// D-Bus, systemd-resolved and snapd, are open to every account, and would
	// look up names, reach the internet or change this host for it. The
	// folders are taken as the gateway starts, so it starts after what makes
	// them; without the checker or the sender, it runs without that one.
	//
	// It is the program the network reaches and it holds the instance key, so
	// it has the helpers' sandbox (checkerUnits) but for two lines. It keeps
	// /proc/sys, where Go reads how many connections may wait to be taken: 128
	// without it and not 4096, so few are enough to keep people out. And it
	// has no PrivateUsers: a host where user namespaces are turned off would
	// have no Keybash at all, and it has no right on this host that a namespace
	// would take away. It starts no program, so none of the host's is one that
	// it can start (NoExecPaths). ExecPaths mounts Keybash's own folder anew,
	// and so outside ProtectSystem: that the gateway writes nothing there is
	// root's ownership of it. Lines that would mount it read-only as well
	// (ReadOnlyPaths) leave systemd 255 with a folder nothing can run from.
	gateway := fmt.Sprintf(`[Unit]
Description=Keybash SSH laboratory gateway
BindsTo=keybash-ssh-manager.service
After=keybash-ssh-manager.service keybash-updates.socket keybash-alerts.socket
PartOf=keybash-ssh-manager.service

[Service]
User=%d
Group=%d
%sOOMScoreAdjust=-500
CapabilityBoundingSet=
AmbientCapabilities=
PrivateDevices=yes
PrivateIPC=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
%sMemoryDenyWriteExecute=yes
NoExecPaths=/
ExecPaths=/usr/local/libexec/keybash
ReadWritePaths=/var/lib/keybash
InaccessiblePaths=-/etc/keybash/worker-private -/var/backups/keybash
TemporaryFileSystem=/run:ro
BindReadOnlyPaths=/run/keybash-manager -/run/keybash-updates -/run/keybash-alerts
ExecStartPre=/usr/local/libexec/keybash/keybash-service-check --role=gateway %s
ExecStart=/usr/local/libexec/keybash/keybash serve-ssh-lab --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key --listen=%s --tls-cert=/etc/keybash/tls/cert.pem --tls-key=/etc/keybash/tls/key.pem --config=/etc/keybash/targets.json --ssh-manager=/run/keybash-manager/control.sock%s

[Install]
WantedBy=multi-user.target
`, c.GatewayUID, c.GatewayGID, common, network, args, c.Listen, exposed)
	manager := fmt.Sprintf(`[Unit]
Description=Keybash fixed SSH worker manager

[Service]
User=root
Group=root
%sPrivateNetwork=yes
# No RestrictSUIDSGID here, in the managers alone: systemd cannot see what
# openat2 is asked for, so with it every call is answered "not implemented",
# and a Bubblewrap built for that call starts no session at all.
# Bubblewrap uses netlink for private loopback setup and mknod for private /dev.
RestrictAddressFamilies=AF_UNIX AF_NETLINK
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_SYS_CHROOT CAP_SYS_PTRACE CAP_NET_ADMIN CAP_MKNOD CAP_SETUID CAP_SETGID CAP_SETPCAP CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_KILL
AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_SETPCAP
RuntimeDirectory=keybash-manager
RuntimeDirectoryMode=0755
InaccessiblePaths=-/var/lib/keybash -/etc/keybash/keys -/etc/keybash/tls
ExecStartPre=/usr/local/libexec/keybash/keybash-service-check --role=manager %s
ExecStart=/usr/local/libexec/keybash/keybash-ssh-manager --socket=/run/keybash-manager/control.sock --worker=/usr/local/libexec/keybash/keybash-ssh-worker --worker-sha256=%s --gateway-uid=%d --gateway-gid=%d --worker-uid=%d --worker-gid=%d --config=/etc/keybash/targets.json

[Install]
WantedBy=multi-user.target
`, common, args, c.WorkerDigest, c.GatewayUID, c.GatewayGID, c.WorkerUID, c.WorkerGID)
	files := map[string]string{
		"keybash.slice": fmt.Sprintf(`[Unit]
Description=Keybash aggregate resource boundary

[Slice]
CPUAccounting=yes
MemoryAccounting=yes
TasksAccounting=yes
CPUQuota=%d%%
CPUQuotaPeriodSec=100ms
MemoryMax=%dM
MemorySwapMax=0
TasksMax=%d
`, c.CPUPercent, c.MemoryMiB, c.Tasks),
		"keybash-gateway.service":     gateway,
		"keybash-ssh-manager.service": manager,
		"needrestart.conf":            needrestart,
		"keybash.conf":                fmt.Sprintf("g keybash-gateway %d\ng keybash-worker %d\nu keybash-gateway %d:%d \"Keybash gateway\" /nonexistent /usr/sbin/nologin\nu keybash-worker %d:%d \"Keybash SSH worker\" /nonexistent /usr/sbin/nologin\n", c.GatewayGID, c.WorkerGID, c.GatewayUID, c.GatewayGID, c.WorkerUID, c.WorkerGID),
	}
	files["keybash-updates.socket"], files["keybash-updates.service"] = checkerUnits(c.GatewayGID)
	files["keybash-alerts.socket"], files["keybash-alerts.service"] = senderUnits(c.GatewayGID, reached.Origin)
	if c.HasRDP() {
		for _, key := range []string{"BindsTo=", "After=", "PartOf="} {
			gateway = strings.ReplaceAll(gateway, key+"keybash-ssh-manager.service", key+"keybash-ssh-manager.service keybash-rdp-manager.service")
		}
		gateway = strings.ReplaceAll(gateway, "BindReadOnlyPaths=/run/keybash-manager ", "BindReadOnlyPaths=/run/keybash-manager /run/keybash-rdp-manager ")
		gateway = strings.ReplaceAll(gateway, "serve-ssh-lab", "serve-remote-lab")
		gateway = strings.ReplaceAll(gateway, "--ssh-manager=/run/keybash-manager/control.sock", "--ssh-manager=/run/keybash-manager/control.sock --rdp-manager=/run/keybash-rdp-manager/control.sock")
		files["keybash-gateway.service"] = gateway
		rdp := strings.ReplaceAll(manager, "fixed SSH worker manager", "fixed RDP worker manager")
		rdp = strings.ReplaceAll(rdp, "keybash-manager", "keybash-rdp-manager")
		rdp = strings.ReplaceAll(rdp, "--role=manager", "--role=rdp-manager")
		rdp = strings.ReplaceAll(rdp, "RestrictAddressFamilies=AF_UNIX AF_NETLINK", "RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET")
		begin := strings.Index(rdp, "ExecStart=")
		end := strings.Index(rdp[begin:], "\n") + begin
		rdp = rdp[:begin] + fmt.Sprintf("ExecStart=/usr/local/libexec/keybash/keybash-rdp-manager --socket=/run/keybash-rdp-manager/control.sock --worker=/usr/local/libexec/keybash/keybash-rdp-worker --worker-sha256=%s --runtime=/usr/local/lib/keybash/rdp --runtime-sha256=%s --gateway-uid=%d --gateway-gid=%d --worker-uid=%d --worker-gid=%d --config=/etc/keybash/targets.json", c.RDPWorkerDigest, c.RDPRuntimeDigest, c.GatewayUID, c.GatewayGID, c.WorkerUID, c.WorkerGID) + rdp[end:]
		files["keybash-rdp-manager.service"] = rdp
	}
	return files, nil
}

// heldAddress is denied to every unit that has the two address lines.
const heldAddress = "127.0.0.2:9"

// networkCheck comes with every unit that has the two address lines: where the
// kernel does not keep to them, the unit does not start (NetworkHeld).
const networkCheck = "ExecStartPre=/usr/local/libexec/keybash/keybash-service-check --role=network\n"

// CheckerDeny is every address the update checker's kernel boundary refuses:
// all that is not on the internet (addresses.NotPublic). CheckerAllow is what
// it lets through all the same: systemd-resolved's stub resolver, and NAT64,
// where the kernel cannot judge the address inside. The checker's code goes by
// the same list before it dials (addresses.Public), so neither stands alone.
// The alert sender (ADR 0024) has the same two lines and the same rule.
var CheckerDeny, CheckerAllow = checkerBoundary()

func checkerBoundary() (string, string) {
	list, nat64 := addresses.NotPublic()
	words := make([]string, len(list))
	for i, p := range list {
		words[i] = p.String()
	}
	return strings.Join(words, " "), "127.0.0.53/32 " + nat64.String()
}

// needrestart keeps Ubuntu from ending every open session when it updates
// itself. needrestart restarts each service that has a process on a library
// that was replaced, and every session's sandbox, which is in its manager's
// service, is such a process; the gateway stops with the manager. Leaving them
// out leaves nothing old running for long: Keybash's own programs use no
// library of the host, and a session that starts later takes the new ones.
const needrestart = `# Written by Keybash, and again by every upgrade.
# Without this, an automatic update of a library restarts Keybash's managers,
# and that ends every open session. Sessions that start later use the new
# library; one that is open keeps the old one until it ends.
$nrconf{override_rc}{qr(^keybash-(gateway|ssh-manager|rdp-manager)\.service$)} = 0;
`

// checkerUnits are the update checker's socket and service (ADR 0013). The
// gateway's group may connect to the socket; each connection starts the
// checker, which answers it and exits. The checker runs as a user systemd
// makes for the run, reads no Keybash file, reaches only public addresses
// and the stub resolver, and is stopped after 30 seconds.
//
// FlushPending=yes: when it ends, a connection still waiting is closed. With
// systemd's default it would start again for one it never took, and a checker
// that cannot start, as while the slice is out of memory, would do so many
// times a second, until systemd fails its socket: from then on it answers
// nobody before root starts it again. So a start answers for one connection,
// and the gateway asks one thing at a time (internal/updates/line.go). The
// limit of starts is the same in the socket and in the service, whose default
// of five in ten seconds would be the first to fail the socket.
func checkerUnits(gatewayGID uint32) (string, string) {
	socket := fmt.Sprintf(`[Unit]
Description=Keybash update check socket

[Socket]
ListenStream=/run/keybash-updates/check.sock
SocketUser=root
SocketGroup=%d
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=yes
Accept=no
Backlog=4
FlushPending=yes
TriggerLimitIntervalSec=60s
TriggerLimitBurst=20

[Install]
WantedBy=sockets.target
`, gatewayGID)
	service := `[Unit]
Description=Keybash update check: fetches the latest release's signed list for the gateway
Requires=keybash-updates.socket
After=keybash-updates.socket
StartLimitIntervalSec=60s
StartLimitBurst=20

[Service]
Type=exec
ExecStart=/usr/local/libexec/keybash/keybash fetch-release-list
Slice=keybash.slice
DynamicUser=yes
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
PrivateUsers=yes
ProtectControlGroups=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6
IPAddressDeny=` + CheckerDeny + `
IPAddressAllow=` + CheckerAllow + `
` + networkCheck + `InaccessiblePaths=-/var/lib/keybash -/etc/keybash -/var/backups/keybash -/run/keybash-manager -/run/keybash-rdp-manager
LimitCORE=0
LimitNOFILE=64
TasksMax=32
MemoryMax=128M
MemorySwapMax=0
RuntimeMaxSec=30s
TimeoutStopSec=5s
KillMode=control-group
Restart=no
StandardInput=null
StandardOutput=null
StandardError=journal
`
	return socket, service
}

// senderUnits are the alert sender's socket and service (ADR 0024), built
// like the update checker's: the gateway's group may connect; each
// connection starts the sender, which sends one alert, answers and exits.
// It runs as a user systemd makes for the run, reads no Keybash file,
// reaches only public addresses and the stub resolver, and is stopped after
// 100 seconds, within 64 MiB and 16 tasks. Its sandbox is the checker's line
// for line but for those limits (TestTheSenderIsBoundedLikeTheChecker). origin
// is the address a message is named by and links to: it comes from here, as root
// set it, and not from the gateway.
// An alert at most a minute for two channels, a test and a last word at most
// every ten seconds, each asked twice at most, stay well under the socket's 40
// starts a minute.
func senderUnits(gatewayGID uint32, origin string) (string, string) {
	socket := fmt.Sprintf(`[Unit]
Description=Keybash alert socket

[Socket]
ListenStream=/run/keybash-alerts/send.sock
SocketUser=root
SocketGroup=%d
SocketMode=0660
DirectoryMode=0755
RemoveOnStop=yes
Accept=no
Backlog=4
FlushPending=yes
TriggerLimitIntervalSec=60s
TriggerLimitBurst=40

[Install]
WantedBy=sockets.target
`, gatewayGID)
	service := `[Unit]
Description=Keybash alert sender: sends one alert by e-mail or Telegram for the gateway
Requires=keybash-alerts.socket
After=keybash-alerts.socket
StartLimitIntervalSec=60s
StartLimitBurst=40

[Service]
Type=exec
ExecStart=/usr/local/libexec/keybash/keybash send-alert --origin=` + origin + `
Slice=keybash.slice
DynamicUser=yes
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
PrivateIPC=yes
PrivateUsers=yes
ProtectControlGroups=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
CapabilityBoundingSet=
AmbientCapabilities=
RestrictAddressFamilies=AF_INET AF_INET6
IPAddressDeny=` + CheckerDeny + `
IPAddressAllow=` + CheckerAllow + `
` + networkCheck + `InaccessiblePaths=-/var/lib/keybash -/etc/keybash -/var/backups/keybash -/run/keybash-manager -/run/keybash-rdp-manager
LimitCORE=0
LimitNOFILE=64
TasksMax=16
MemoryMax=64M
MemorySwapMax=0
RuntimeMaxSec=100s
TimeoutStopSec=5s
KillMode=control-group
Restart=no
StandardInput=null
StandardOutput=null
StandardError=journal
`
	return socket, service
}

// validateState also runs on synthetic snapshots. Runtime reads only the fixed
// kernel hierarchy, not a caller-supplied proc/sysfs path.
func validateState(c Config, role, membership string, files map[string]string) error {
	unit := map[string]string{"gateway": "keybash-gateway.service", "manager": "keybash-ssh-manager.service", "rdp-manager": "keybash-rdp-manager.service"}[role]
	if !c.Valid() || role == "rdp-manager" && !c.HasRDP() || unit == "" || membership != "0::/keybash.slice/"+unit+"\n" {
		return ErrPolicy
	}
	parse := func(s string) (uint64, bool) {
		n, err := strconv.ParseUint(s, 10, 64)
		return n, err == nil && strconv.FormatUint(n, 10) == s
	}
	cpu := strings.Fields(files["cpu.max"])
	if len(cpu) != 2 {
		return ErrPolicy
	}
	quota, q := parse(cpu[0])
	period, p := parse(cpu[1])
	// Bound before multiplication, including fabricated/overflow snapshots.
	if !q || !p || period < 1000 || period > 1000000 || quota == 0 || quota > 64000000 || quota*100 != period*c.CPUPercent {
		return ErrPolicy
	}
	for file, expected := range map[string]uint64{"memory.max": c.MemoryMiB << 20, "memory.swap.max": 0, "pids.max": c.Tasks} {
		value, ok := parse(strings.TrimSuffix(files[file], "\n"))
		if !ok || value != expected {
			return ErrPolicy
		}
	}
	return nil
}
