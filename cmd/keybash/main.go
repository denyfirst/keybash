// Keybash's operator laboratory entry point. No production remote-access worker
// or public listener is enabled by this command.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/keybash/internal/alerts"
	"github.com/denyfirst/keybash/internal/identity"
	"github.com/denyfirst/keybash/internal/ingress"
	"github.com/denyfirst/keybash/internal/operatorconfig"
	"github.com/denyfirst/keybash/internal/rdplab"
	"github.com/denyfirst/keybash/internal/serverlog"
	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/sshtransport"
	"github.com/denyfirst/keybash/internal/updates"
	"github.com/denyfirst/keybash/internal/version"
	"github.com/denyfirst/keybash/internal/webcert"
)

// errTold is a refusal whose reason the command has already printed.
var errTold = errors.New("told")

// told says which kind of record in the database did not read, if that is why
// e refused, and returns what the command ends with.
func told(messages io.Writer, e, refused error) error {
	var damaged identity.DamagedRecord
	if !errors.As(e, &damaged) {
		return refused
	}
	_, _ = fmt.Fprintf(messages, "keybash: %s. docs/BACKUP-RESTORE.md says how to go back to the newest copy.\n", damaged.Sentence())
	return errTold
}

// passed says what did not read, or does not hold, in a copy that was made or
// restored all the same.
func passed(output io.Writer, summary identity.BackupSummary) error {
	if summary.DamagedBlocks > 0 {
		if _, e := fmt.Fprintf(output, "Blocks of the activity record that do not read, and were copied as they are: %d. Check this server's disk.\n", summary.DamagedBlocks); e != nil {
			return e
		}
	}
	if summary.ActivityTaken > 0 {
		if _, e := fmt.Fprintf(output, "The activity record is not whole from entry %d on: entries were taken out or changed outside Keybash. Whoever administers this server should find out what happened.\n", summary.ActivityFrom); e != nil {
			return e
		}
	}
	if summary.DamagedLooks > 0 {
		if _, e := fmt.Fprintf(output, "People's chosen looks that do not read, and were left out: %d. Check this server's disk.\n", summary.DamagedLooks); e != nil {
			return e
		}
	}
	return nil
}

func main() {
	if e := run(os.Args[1:], os.Stdin, os.Stdout); e != nil {
		if errors.Is(e, errTold) {
			os.Exit(1)
		}
		fmt.Fprintln(os.Stderr, "Keybash refused the operation. Check private Linux paths, exclusive DB ownership, input and TLS configuration.")
		os.Exit(1)
	}
}
func run(args []string, input io.Reader, output io.Writer) error {
	refused := errors.New("operation refused")
	if len(args) == 0 {
		return refused
	}
	command := args[0]
	// What this program is (ADR 0013), so a server's administrator can ask
	// an unpacked release before installing it. It reads nothing.
	if command == "version" {
		if len(args) != 1 {
			return refused
		}
		_, err := fmt.Fprintln(output, describeBuild(version.Running()))
		return err
	}
	// The update checker (ADR 0013), started by keybash-updates.socket only:
	// it fetches the latest release's list and signature for the gateway,
	// which checks the signature itself. It takes no options and reads no
	// Keybash file.
	if command == "fetch-release-list" {
		if len(args) != 1 {
			return refused
		}
		listener, e := updates.Activated()
		if e != nil {
			return refused
		}
		defer listener.Close()
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return updates.Answer(ctx, listener, &updates.Fetcher{})
	}
	// The alert sender (ADR 0024), started by keybash-alerts.socket only:
	// it sends one alert the gateway hands it, answers how that ended, and
	// exits. Its one option is the address root gave this copy, which a
	// message is named by and links to; it reads no Keybash file. Two processors
	// and a memory goal keep it inside its unit's 16 tasks and 64 MiB on any
	// machine.
	if command == "send-alert" {
		if len(args) != 2 {
			return refused
		}
		origin, ok := strings.CutPrefix(args[1], "--origin=")
		if !ok || !alerts.Origin(origin) {
			return refused
		}
		listener, e := alerts.Activated()
		if e != nil {
			return refused
		}
		defer listener.Close()
		runtime.GOMAXPROCS(2)
		debug.SetMemoryLimit(48 << 20)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		return alerts.Serve(ctx, listener, origin)
	}
	switch command {
	case "init", "bootstrap-renew", "account-add", "account-recover", "serve-lab", "check-targets", "serve-ssh-lab", "serve-remote-lab", "backup", "restore", "key-export", "key-import", "check-tls", "check-sessions":
	default:
		return refused
	}
	flags := flag.NewFlagSet("keybash", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	data := flags.String("data", "", "existing owned 0700 data directory")
	key := flags.String("key-file", "", "separate owned 0600 instance key path")
	var reached ingress.Settings
	flags.StringVar(&reached.Listen, "listen", "127.0.0.1:8443", "numeric TLS listener address; loopback unless --allow-from is given")
	flags.StringVar(&reached.AllowFrom, "allow-from", "", "networks an exposed listener admits, e.g. 192.168.1.0/24")
	flags.StringVar(&reached.ServerName, "server-name", "", "DNS name browsers use for an exposed listener; its TLS certificate must cover it")
	flags.StringVar(&reached.BrowserPort, "browser-port", "", "port people open for an exposed listener, when a gate in front of it takes another than --listen")
	flags.StringVar(&reached.Gate, "gate", "", "address of a gate in front of an exposed listener that says in X-Forwarded-For who each request is from")
	cert := flags.String("tls-cert", "", "operator TLS certificate path")
	tlsKey := flags.String("tls-key", "", "operator TLS private key path")
	alsoEnded := flags.Bool("also-ended", false, "check-tls: also take a certificate that has ended, as the gateway does when it starts")
	pageCertificate := flags.String("page-certificate", "", "check-tls: the certificate an administrator gave on the page, which the gateway can start with when the two files are not right")
	lost := flags.Bool("lost-mfa", false, "offline recovery also clears a lost factor")
	admin := flags.Bool("admin", false, "account-recover: also make the account an unblocked administrator")
	catalog := flags.String("config", "", "root-owned operator target catalog")
	rdpManager := flags.String("rdp-manager", "", "fixed root RDP manager socket")
	manager := flags.String("ssh-manager", "", "fixed root SSH manager socket")
	out := flags.String("out", "", "new backup file, never beside the instance key")
	in := flags.String("in", "", "backup file to restore")
	sshOnlyCatalog := flags.Bool("ssh-only", false, "check-targets: also refuse any target that is not SSH")
	targetNetworks := flags.String("target-networks", "", "networks the gateway may reach; every catalog server must lie inside them")
	printNetworks := flags.Bool("print-host-networks", false, "check-targets: print one host network per catalog server address")
	if flags.Parse(args[1:]) != nil || flags.NArg() != 0 || (*lost || *admin) && command != "account-recover" || (*out != "") != (command == "backup") || (*in != "") != (command == "restore") ||
		(reached.AllowFrom != "" || reached.ServerName != "" || reached.BrowserPort != "" || reached.Gate != "") && !strings.HasPrefix(command, "serve-") && command != "check-tls" || *sshOnlyCatalog && command != "check-targets" ||
		*targetNetworks != "" && command != "check-targets" && command != "serve-ssh-lab" && command != "serve-remote-lab" ||
		*printNetworks && (command != "check-targets" || *targetNetworks != "") || *alsoEnded && command != "check-tls" {
		return refused
	}
	var targets []identity.RemoteTarget
	var webServers identity.Option // where administrators may add servers from the web
	limits := sessionlimits.Default()
	if command == "check-targets" {
		validFlags := true
		flags.Visit(func(f *flag.Flag) {
			validFlags = validFlags && (f.Name == "config" || f.Name == "ssh-only" || f.Name == "target-networks" || f.Name == "print-host-networks")
		})
		if !validFlags || *catalog == "" {
			return refused
		}
		var e error
		var snapshot operatorconfig.Catalog
		snapshot, e = operatorconfig.LoadCatalog(*catalog)
		targets = snapshot.Targets
		if e != nil || *sshOnlyCatalog && !sshOnly(targets) {
			return refused
		}
		// An install that names no networks reaches exactly its servers.
		if *printNetworks {
			_, e = fmt.Fprintln(output, snapshot.HostNetworks())
			return e
		}
		if *targetNetworks != "" {
			if _, e = snapshot.Networks(*targetNetworks); e != nil {
				return refused
			}
		}
		_, e = fmt.Fprintf(output, "Target configuration valid (%d servers; capacity %d total, %d per owner).\n", len(targets), snapshot.Capacity.Total, snapshot.Capacity.PerOwner)
		return reportUnavailable(output, e, targets, time.Now())
	}
	if command == "check-tls" {
		// Read-only, before anything is installed: the pair loads as the
		// gateway loads it and covers the origin browsers will use, now.
		validFlags := true
		flags.Visit(func(f *flag.Flag) {
			validFlags = validFlags && (f.Name == "tls-cert" || f.Name == "tls-key" || f.Name == "listen" || f.Name == "allow-from" || f.Name == "server-name" || f.Name == "browser-port" || f.Name == "gate" || f.Name == "also-ended" || f.Name == "page-certificate")
		})
		exposed, e := ingress.Exposure(reached)
		if !validFlags || e != nil || *cert == "" || *tlsKey == "" {
			return refused
		}
		host, _ := ingress.OriginHost(exposed.Origin)
		right := func(problem webcert.Problem) bool { return problem == webcert.None || *alsoEnded && problem.Serves() }
		if problem := webcert.Check(*cert, *tlsKey, host, time.Now()); !right(problem) && (*pageCertificate == "" || !right(webcert.CheckPage(*pageCertificate, host, time.Now()))) {
			_, _ = fmt.Fprintf(os.Stderr, "keybash: the certificate was refused: %s.\n", problem.Sentence())
			return errTold
		}
		_, e = fmt.Fprintf(output, "TLS certificate valid for %s.\n", exposed.Origin)
		return e
	}
	if command == "check-sessions" {
		// Read-only, as the gateway's account: whether a session's worker
		// starts on this server now, asked of the running managers as the
		// gateway asks them. No server is contacted.
		validFlags := true
		flags.Visit(func(f *flag.Flag) { validFlags = validFlags && (f.Name == "ssh-manager" || f.Name == "rdp-manager") })
		if !validFlags || *manager == "" {
			return refused
		}
		// The managers admit the gateway's account alone, so root's answer
		// would only look like a fault.
		if os.Geteuid() == 0 {
			_, _ = fmt.Fprintln(output, "Not checked: run this as keybash-gateway, not as root.")
			return errTold
		}
		return checkSessions(output, *manager, *rdpManager, 10*time.Second)
	}
	if *data == "" || *key == "" || command != "serve-ssh-lab" && command != "serve-remote-lab" && (*catalog != "" || *manager != "" || *rdpManager != "") || command != "serve-remote-lab" && *rdpManager != "" {
		return refused
	}
	if command == "serve-ssh-lab" || command == "serve-remote-lab" {
		if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" || os.Geteuid() <= 0 || os.Geteuid() == 65534 || os.Getegid() <= 0 ||
			*catalog == "" || !filepath.IsAbs(*manager) || filepath.Clean(*manager) != *manager || len(*manager) > 100 {
			return refused
		}
		var e error
		var snapshot operatorconfig.Catalog
		snapshot, e = operatorconfig.LoadCatalog(*catalog)
		targets, limits = snapshot.Targets, snapshot.Capacity
		// The unit's kernel boundary uses the same networks; a server outside
		// them could never be reached, so the gateway does not start. They are
		// also where administrators may add servers on the Servers page. A
		// unit that names none reaches exactly the file's servers.
		list := *targetNetworks
		if list == "" {
			list = snapshot.HostNetworks()
		}
		if e == nil && list != "" {
			var networks []netip.Prefix
			if networks, e = snapshot.Networks(list); e == nil {
				webServers = identity.TargetNetworks(networks, snapshot.Protected)
			}
		}
		if e != nil || command == "serve-ssh-lab" && !sshOnly(targets) || command == "serve-remote-lab" && (!filepath.IsAbs(*rdpManager) || filepath.Clean(*rdpManager) != *rdpManager || len(*rdpManager) > 100 || *rdpManager == *manager) {
			return refused
		}
	}
	switch command {
	case "init":
		store, code, e := identity.InitializeFiles(*data, *key)
		if e != nil {
			return refused
		}
		defer store.Close()
		_, e = fmt.Fprintln(output, code)
		return e
	case "restore":
		codes, summary, e := identity.RestoreFiles(*data, *key, *in, time.Now())
		if e != nil {
			return refused
		}
		// Every factor was reset: hand each user their code, as with account-add.
		_, e = fmt.Fprintf(output, "Restored instance %s from a backup made %s by %s: %d accounts, %d servers, %d server accounts.\nMFA was reset for every account. Give each user their one-time setup code:\n",
			summary.Instance, summary.Created.Format(time.RFC3339), summary.Program, summary.Accounts, summary.Servers, summary.ServerAccounts)
		for _, c := range codes {
			if e == nil {
				_, e = fmt.Fprintf(output, "%s\t%s\n", c.Username, c.Code)
			}
		}
		if e != nil {
			return e
		}
		return passed(output, summary)
	case "key-export":
		code, e := identity.ExportKeyFiles(*data, *key)
		if e != nil {
			return told(os.Stderr, e, refused)
		}
		_, e = fmt.Fprintln(output, code)
		return e
	case "key-import":
		// The recovery code arrives on stdin, never in arguments or environment.
		raw, e := typed(input, os.Stderr, 256, question{ask: "Recovery code (KB1-...). It is not shown as you type or paste it: ", hidden: true})
		if e != nil {
			return refused
		}
		defer clear(raw)
		if identity.ImportKeyFiles(*data, *key, string(raw)) != nil {
			return refused
		}
		return nil
	}
	store, e := identity.OpenFiles(*data, *key)
	if e != nil {
		return told(os.Stderr, e, refused)
	}
	defer store.Close()
	switch command {
	case "backup":
		summary, e := identity.WriteBackup(store, *out, *key, time.Now())
		if e != nil {
			return told(os.Stderr, e, refused)
		}
		_, e = fmt.Fprintf(output, "Backup of instance %s written %s: %d accounts, %d servers, %d server accounts. It opens only with the instance key; keep the key's recovery code apart from it.\n",
			summary.Instance, summary.Created.Format(time.RFC3339), summary.Accounts, summary.Servers, summary.ServerAccounts)
		if e == nil {
			e = passed(output, summary)
		}
		return e
	case "bootstrap-renew":
		code, e := store.RenewBootstrap()
		if e != nil {
			return refused
		}
		_, e = fmt.Fprintln(output, code)
		return e
	case "account-add", "account-recover":
		// Fixed two-line stdin protocol: exact username then exact password. No
		// command-line/environment secrets and no duplicate/unknown JSON fields.
		// On a terminal each is asked for, and the password is not shown.
		raw, e := typed(input, os.Stderr, 2048, question{ask: "Username: "}, question{ask: "New password. It is not shown as you type it: ", hidden: true, again: true})
		if errors.Is(e, errNotTheSame) {
			_, _ = fmt.Fprintln(os.Stderr, "The two passwords are not the same. Nothing was changed.")
			return errTold
		}
		if e != nil {
			return refused
		}
		defer clear(raw)
		text := strings.TrimSuffix(string(raw), "\n")
		parts := strings.Split(text, "\n")
		if len(parts) != 2 {
			return refused
		}
		// The one-time setup code goes to the operator's terminal like the
		// bootstrap code: hand it over separately from the password. Recovery
		// that keeps an enrolled factor prints nothing.
		var setup string
		if command == "account-add" {
			setup, e = store.CreateAccount(parts[0], parts[1])
		} else {
			setup, e = store.RecoverAccount(parts[0], parts[1], *lost, *admin)
		}
		if e != nil {
			return refused
		}
		if setup != "" {
			_, e = fmt.Fprintln(output, setup)
		}
		return e
	case "serve-lab", "serve-ssh-lab", "serve-remote-lab":
		exposed, e := ingress.Exposure(reached)
		if e != nil || *cert == "" || *tlsKey == "" {
			return refused
		}
		// The certificate must cover the address people open: the files', or
		// one an administrator gave on the page later. While Keybash runs it
		// takes a new one from the same files (ADR 0037).
		host, _ := ingress.OriginHost(exposed.Origin)
		certificate, problem := webcert.Open(*cert, *tlsKey, host, store.WebCertificate(), time.Now, os.Stderr)
		if problem != webcert.None {
			_, _ = fmt.Fprintf(os.Stderr, "keybash: the certificate was refused: %s.\n", problem.Sentence())
			return errTold
		}
		// Administrators may ask the update checker install.sh set up, and
		// alerts go out through the sender it set up (ADR 0024); on a host
		// without them, a check or a test says so and nothing else changes.
		options := []identity.Option{identity.CheckReleases(updates.Socket), identity.SendAlerts(alerts.Socket), identity.WebCertificate(certificate)}
		if exposed.Sources != nil {
			options = append(options, identity.FromSources(exposed.Sources))
		}
		if exposed.Gate.IsValid() {
			options = append(options, identity.BehindGate(exposed.Gate))
		}
		if webServers != nil {
			options = append(options, webServers)
		}
		var lab *identity.Lab
		if command == "serve-ssh-lab" || command == "serve-remote-lab" {
			var worker identity.RDPWorker
			if command == "serve-remote-lab" {
				worker = rdplab.ManagerWorker{SocketPath: *rdpManager}
				// A refused desktop's reason, in fixed words, goes to the
				// journal through standard error (identity.Journal).
				options = append(options, identity.WatchCertificates(time.Hour), identity.Journal(os.Stderr))
			}
			lab, e = identity.NewRemoteLabWithLimits(exposed.Origin, store, targets, sshtransport.ManagerWorker{SocketPath: *manager}, worker, limits, options...)
		} else {
			lab, e = identity.NewPersistent(exposed.Origin, store, options...)
		}
		if e != nil {
			return told(os.Stderr, e, refused)
		}
		defer lab.Close()
		listener, e := listen(reached.Listen, exposed, os.Stderr)
		if e != nil {
			return refused
		}
		// A disk that takes no entry keeps nobody out here: signing in, and
		// every change, is refused then on its own.
		if lab.Started() != nil {
			_, _ = fmt.Fprintln(os.Stderr, "keybash: the activity record could not take that Keybash started")
		}
		server := newServer(lab, certificate.Show, os.Stderr, time.Now)
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		done := make(chan struct{})
		go func() {
			select {
			case <-ctx.Done():
				shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_ = lab.Close()
				_ = server.Shutdown(shutdown)
			case <-done:
			}
		}()
		e = server.Serve(tls.NewListener(listener, server.TLSConfig))
		close(done)
		if errors.Is(e, http.ErrServerClosed) {
			return nil
		}
		return refused
	}
	return refused
}

// newServer is the gateway's HTTPS server: TLS 1.3, bounded reads, writes and
// headers, and its own messages bounded on their way to messages, which systemd
// keeps in the journal (ADR 0036). certificate names the pair for each new
// connection, and each keeps which it was shown. No session is resumed: a
// browser that resumed one would go by the certificate it began with, after a
// new one took its place (ADR 0037).
func newServer(handler http.Handler, certificate func(*tls.ClientHelloInfo) (*tls.Certificate, error), messages io.Writer, now func() time.Time) *http.Server {
	return &http.Server{
		Handler:           handler,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: certificate, SessionTicketsDisabled: true},
		ConnContext:       webcert.Conn,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second,
		WriteTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second,
		MaxHeaderBytes: 8192,
		ErrorLog:       log.New(serverlog.New(messages, now), "", 0),
	}
}

// checkSessions starts and ends one worker of each kind a manager is named for,
// and says which do not start; both are tried, so one answer names every fault.
// It gives each manager that long to open its socket.
func checkSessions(output io.Writer, ssh, rdp string, wait time.Duration) error {
	ctx, stop := context.WithTimeout(context.Background(), 40*time.Second)
	defer stop()
	failed := false
	say := func(what string, check func(context.Context) error, socket string) error {
		word := "start"
		if !managerListens(ctx, socket, wait) || check(ctx) != nil {
			word, failed = "do not start", true
		}
		_, e := fmt.Fprintf(output, "%s %s.\n", what, word)
		return e
	}
	e := say("SSH sessions", sshtransport.ManagerWorker{SocketPath: ssh}.CheckStart, ssh)
	if e == nil && rdp != "" {
		e = say("Remote desktops", rdplab.ManagerWorker{SocketPath: rdp}.CheckStart, rdp)
	}
	if e == nil && failed {
		e = errTold
	}
	return e
}

// managerListens waits for a manager that systemd has only just started: it
// checks its programs first, and opens its socket to the gateway's group last.
func managerListens(ctx context.Context, socket string, wait time.Duration) bool {
	until := time.Now().Add(wait)
	for {
		info, e := os.Lstat(socket)
		if e == nil && info.Mode()&os.ModeSocket != 0 && info.Mode().Perm() == 0o660 {
			return true
		}
		if ctx.Err() != nil || time.Now().After(until) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// sshOnly reports whether no server needs the RDP runtime. A file with no
// server is valid: servers are added on the Servers page.
func sshOnly(targets []identity.RemoteTarget) bool {
	for _, target := range targets {
		if target.Protocol != "ssh" {
			return false
		}
	}
	return true
}

// reportUnavailable names each valid target that cannot be used now, which
// for RDP means Windows has usually renewed the certificate approved for it.
func reportUnavailable(output io.Writer, e error, targets []identity.RemoteTarget, now time.Time) error {
	for _, target := range targets {
		if e == nil && !target.UsableAt(now) {
			_, e = fmt.Fprintf(output, "Unavailable until its approved certificate is replaced: %q (%s).\n", target.Name, target.ID)
		}
	}
	return e
}

// listen opens the TCP listener; an exposed one admits only its networks,
// within the connection limits for a source, for the gate and for all. One on
// loopback admits this machine alone, whose connections all come from one
// address, so they share the limit for all: a program here cannot take every
// file the gateway may open. After a
// power cut the machine may be up before its network is, and nothing would
// start the gateway again, so it does not wait for its address.
func listen(address string, exposed ingress.Exposed, messages io.Writer) (net.Listener, error) {
	listener, e := net.Listen("tcp", address)
	if errors.Is(e, syscall.EADDRNOTAVAIL) {
		early := net.ListenConfig{Control: freebind}
		if listener, e = early.Listen(context.Background(), "tcp", address); e == nil {
			host, _, _ := net.SplitHostPort(address)
			_, _ = fmt.Fprintf(messages, "this machine has no address %s now; Keybash answers there once it does\n", host)
		}
	}
	if e != nil {
		return nil, e
	}
	sources, limits := exposed.Sources, ingress.Limits{Source: ingress.PerSource, Gate: ingress.PerGate, All: ingress.Total}
	if sources == nil {
		sources, limits = thisMachine, ingress.Limits{Source: ingress.Total, Gate: ingress.Total, All: ingress.Total}
	}
	wrapped, e := ingress.Wrap(listener, sources, exposed.Gate, limits)
	if e != nil {
		_ = listener.Close()
		return nil, e
	}
	return wrapped, nil
}

var thisMachine = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// describeBuild is the line `keybash version` prints: a release's name with
// its commit and date, a dry run named as one, or a build from source with
// the commit Go recorded, if any.
func describeBuild(b version.Build) string {
	day := ""
	if !b.Time.IsZero() {
		day = ", " + b.Time.Format("2006-01-02")
	}
	switch {
	case b.Release():
		return fmt.Sprintf("keybash %s (commit %s%s)", b.Name, b.Commit, day)
	case b.Name != "":
		return fmt.Sprintf("keybash %s, a dry run and not a release (commit %s%s)", b.Name, b.Commit, day)
	case b.Commit != "" && b.Modified:
		return fmt.Sprintf("keybash built from source (commit %s%s, with local changes)", b.Commit, day)
	case b.Commit != "":
		return fmt.Sprintf("keybash built from source (commit %s%s)", b.Commit, day)
	}
	return "keybash built from source (no commit recorded)"
}
