package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/identity"
	"github.com/denyfirst/keybash/internal/version"
)

func TestOperatorCommandRejectsAmbiguousArguments(t *testing.T) {
	for _, args := range [][]string{nil, {"serve"}, {"init"}, {"serve-lab", "--data", "x"}, {"account-add", "--data", "x", "--key-file", "y", "--password", "secret"}, {"init", "--data", "x", "--key-file", "y", "--lost-mfa"}, {"account-add", "--data", "x", "--key-file", "y", "--admin"}, {"init", "--data", "x", "--key-file", "y", "extra"}} {
		var output bytes.Buffer
		if run(args, bytes.NewReader(nil), &output) == nil || output.Len() != 0 {
			t.Fatal("invalid operator command succeeded or emitted data")
		}
	}
}

// A database with a damaged record is told of in words that say which kind it
// is and where the way back is; any other refusal keeps its own. A copy that
// was made around damage says how much there was, and one without says nothing.
func TestTheCommandSaysWhatIsDamaged(t *testing.T) {
	refused := errors.New("refused")
	var messages bytes.Buffer
	if e := told(&messages, fmt.Errorf("open: %w", identity.DamagedRecord("server")), refused); !errors.Is(e, errTold) {
		t.Fatal("a damaged record was not told of")
	}
	if got, want := messages.String(), "keybash: a server's record in the database is damaged. docs/BACKUP-RESTORE.md says how to go back to the newest copy.\n"; got != want {
		t.Fatalf("told %q", got)
	}
	messages.Reset()
	if e := told(&messages, errors.New("another reason"), refused); e != refused || messages.Len() != 0 {
		t.Fatalf("another refusal became %v with %q", e, messages.String())
	}
	for _, c := range []struct {
		summary identity.BackupSummary
		want    string
	}{
		{identity.BackupSummary{}, ""},
		{identity.BackupSummary{DamagedBlocks: 2}, "Blocks of the activity record that do not read, and were copied as they are: 2. Check this server's disk.\n"},
		{identity.BackupSummary{DamagedBlocks: 1, ActivityBroken: true, ActivityFrom: 9}, "Blocks of the activity record that do not read, and were copied as they are: 1. Check this server's disk.\n"},
		{identity.BackupSummary{ActivityBroken: true, ActivityFrom: 41, ActivityTaken: 1}, "The activity record is not whole from entry 41 on: entries were taken out or changed outside Keybash. Whoever administers this server should find out what happened.\n"},
		{identity.BackupSummary{DamagedLooks: 1}, "People's chosen looks that do not read, and were left out: 1. Check this server's disk.\n"},
	} {
		messages.Reset()
		if e := passed(&messages, c.summary); e != nil || messages.String() != c.want {
			t.Errorf("%+v was told as %q, %v", c.summary, messages.String(), e)
		}
	}
}

func TestOperatorRemoteFlagsAndProtocolGate(t *testing.T) {
	for _, args := range [][]string{
		{"check-targets"}, {"check-targets", "--config", "missing", "--data", "x"},
		{"serve-ssh-lab", "--data", "x", "--key-file", "y"},
		{"serve-ssh-lab", "--data", "x", "--key-file", "y", "--config", "z", "--ssh-manager", "relative"},
		{"serve-lab", "--data", "x", "--key-file", "y", "--config", "z"},
		{"init", "--data", "x", "--key-file", "y", "--ssh-manager", "z"},
		// The target networks belong to the gateway and its catalog check only.
		{"init", "--data", "x", "--key-file", "y", "--target-networks", "10.44.0.0/24"},
		{"check-tls", "--tls-cert", "x", "--tls-key", "y", "--target-networks", "10.44.0.0/24"},
		{"serve-lab", "--data", "x", "--key-file", "y", "--target-networks", "10.44.0.0/24"},
		{"backup", "--data", "x", "--key-file", "y", "--out", "z", "--print-host-networks"},
		{"check-targets", "--config", "z", "--print-host-networks", "--target-networks", "10.44.0.0/24"},
		// A check of sessions names the managers and nothing else.
		{"check-sessions"}, {"check-sessions", "--rdp-manager", "/run/x.sock"},
		{"check-sessions", "--ssh-manager", "/run/x.sock", "--data", "x"},
		{"check-sessions", "--ssh-manager", "/run/x.sock", "--config", "x"},
		{"check-sessions", "--ssh-manager", "/run/x.sock", "extra"},
	} {
		var output bytes.Buffer
		if run(args, bytes.NewReader(nil), &output) == nil || output.Len() != 0 {
			t.Fatal("invalid remote CLI flags accepted or emitted data")
		}
	}
	if sshOnly([]identity.RemoteTarget{{Protocol: "rdp"}}) ||
		sshOnly([]identity.RemoteTarget{{Protocol: "ssh"}, {Protocol: "rdp"}}) {
		t.Fatal("unsupported launcher catalog accepted")
	}
	// A file with no server is valid: servers are added on the Servers page.
	if !sshOnly([]identity.RemoteTarget{{Protocol: "ssh"}}) || !sshOnly(nil) {
		t.Fatal("valid SSH-only catalog refused")
	}
}

// A check with no manager to ask says so of every kind it was asked about, and
// fails.
func TestACheckOfSessionsNamesEachKindThatDoesNotStart(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "control.sock")
	if os.WriteFile(socket, nil, 0o600) != nil {
		t.Fatal("fixture failed")
	}
	for rdp, want := range map[string]string{
		"":     "SSH sessions do not start.\n",
		socket: "SSH sessions do not start.\nRemote desktops do not start.\n",
	} {
		var output bytes.Buffer
		if checkSessions(&output, socket, rdp, 0) != errTold || output.String() != want {
			t.Errorf("the check said %q, want %q and a failure", output.String(), want)
		}
	}
}

// `keybash version` says what the program is and takes nothing else (ADR 0013).
// The update checker answers only on the socket systemd started it with: run
// by hand, with options, or with another process's socket, it refuses before
// it reaches the network. So does the alert sender (ADR 0024), which takes no
// setting on its command line either: they come on its socket.
func TestTheCheckerRunsOnlyFromItsSocket(t *testing.T) {
	var output bytes.Buffer
	for name, c := range map[string]struct {
		args     []string
		pid, fds string
	}{
		"by hand":           {[]string{"fetch-release-list"}, "", ""},
		"with an option":    {[]string{"fetch-release-list", "--data=/var/lib/keybash"}, "", ""},
		"another process's": {[]string{"fetch-release-list"}, "1", "1"},
		"two sockets":       {[]string{"fetch-release-list"}, strconv.Itoa(os.Getpid()), "2"},
		"no socket":         {[]string{"fetch-release-list"}, strconv.Itoa(os.Getpid()), "0"},
		// The alert sender (ADR 0024) the same way.
		"the sender by hand":            {[]string{"send-alert", "--origin=https://keybash.lan"}, "", ""},
		"the sender with an option":     {[]string{"send-alert", "--data=/var/lib/keybash"}, "", ""},
		"the sender with a setting":     {[]string{"send-alert", "smtp.example.com"}, strconv.Itoa(os.Getpid()), "1"},
		"the sender with no address":    {[]string{"send-alert"}, strconv.Itoa(os.Getpid()), "1"},
		"the sender with two":           {[]string{"send-alert", "--origin=https://keybash.lan", "--origin=https://keybash.lan"}, strconv.Itoa(os.Getpid()), "1"},
		"another process's sender":      {[]string{"send-alert", "--origin=https://keybash.lan"}, "1", "1"},
		"the sender with two sockets":   {[]string{"send-alert", "--origin=https://keybash.lan"}, strconv.Itoa(os.Getpid()), "2"},
		"the sender with no socket":     {[]string{"send-alert", "--origin=https://keybash.lan"}, strconv.Itoa(os.Getpid()), "0"},
		"the sender under another name": {[]string{"send-alerts", "--origin=https://keybash.lan"}, strconv.Itoa(os.Getpid()), "1"},
	} {
		t.Setenv("LISTEN_PID", c.pid)
		t.Setenv("LISTEN_FDS", c.fds)
		if run(c.args, bytes.NewReader(nil), &output) == nil || output.Len() != 0 {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestVersionSaysWhatTheProgramIs(t *testing.T) {
	var output bytes.Buffer
	if run([]string{"version"}, bytes.NewReader(nil), &output) != nil || !strings.HasPrefix(output.String(), "keybash built from source") || !strings.HasSuffix(output.String(), ")\n") {
		t.Fatalf("version printed %q", output.String())
	}
	for _, args := range [][]string{{"version", "extra"}, {"version", "--data", "x"}} {
		output.Reset()
		if run(args, bytes.NewReader(nil), &output) == nil || output.Len() != 0 {
			t.Fatalf("%v was accepted", args)
		}
	}
	when := time.Date(2026, 11, 29, 10, 0, 0, 0, time.UTC)
	commit := strings.Repeat("ab", 20)
	for _, c := range []struct {
		build version.Build
		want  string
	}{
		{version.Build{Name: "v0.1.0", Commit: commit, Time: when}, "keybash v0.1.0 (commit " + commit + ", 2026-11-29)"},
		{version.Build{Name: "v0.1.0-rc1", Commit: commit, Time: when}, "keybash v0.1.0-rc1, a dry run and not a release (commit " + commit + ", 2026-11-29)"},
		{version.Build{Commit: commit, Time: when, Modified: true}, "keybash built from source (commit " + commit + ", 2026-11-29, with local changes)"},
		{version.Build{Commit: commit}, "keybash built from source (commit " + commit + ")"},
		{version.Build{}, "keybash built from source (no commit recorded)"},
	} {
		if got := describeBuild(c.build); got != c.want {
			t.Errorf("describeBuild(%+v) = %q", c.build, got)
		}
	}
}
