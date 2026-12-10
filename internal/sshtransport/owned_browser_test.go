//go:build linux && browserlab

package sshtransport

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/identity"
	"github.com/denyfirst/keybash/internal/remotefixture"
	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/targetguard"
	"github.com/denyfirst/keybash/internal/terminalweb"
	"golang.org/x/crypto/ssh"
)

// ownedSSHFixture is a real SSH server that takes the one password the
// browser gave the server account (ADR 0010). The browser opens the terminal
// twice: an administrator ends the first (ADR 0014), so logout is checked
// against the newest.
type ownedSSHFixture struct {
	t        *testing.T
	host     ssh.Signer
	password string
	mu       sync.Mutex
	closed   chan struct{} // closed once the newest session's SSH is let go
}

func (f *ownedSSHFixture) newest() chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.closed
}

func (f *ownedSSHFixture) OpenSSH(ctx context.Context, target *targetguard.NamedTarget, pin []byte, user string, auth sshkey.Credential) (terminalweb.Stream, error) {
	password, ok := auth.(*sshkey.Password)
	if !ok {
		return nil, ErrInvalidConfig
	}
	value, e := password.Bytes()
	if e != nil {
		return nil, ErrInvalidConfig
	}
	fixture := newFixture(f.t, fixtureOptions{host: f.host, password: f.password, unwatched: true, shellFixture: func(c ssh.Channel) { _, _ = io.Copy(c, c) }})
	// The ONLY loopback substitution is in this test. Production Worker uses
	// Connect -> NamedTarget -> policy/literal dial with no override flag.
	terminal, e := connect(ctx, target.Hostname(), func(context.Context) (net.Conn, error) { return fixture.client, nil }, Config{User: user, HostKey: pin, Password: value, Columns: 100, Rows: 30})
	if e == nil {
		done := make(chan struct{})
		f.mu.Lock()
		f.closed = done
		f.mu.Unlock()
		go func() { <-ctx.Done(); _ = terminal.Close(); close(done) }()
	}
	return terminal, e
}
func TestBrowserOwnedSSHConnectionAndLogout(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()
	const password = "Synthetic owned SSH password 2026!"
	host := syntheticSigner(t)
	ip := netip.MustParseAddr("10.44.0.2")
	policy, e := targetguard.New([]netip.AddrPort{netip.AddrPortFrom(ip, 22)}, nil)
	if e != nil {
		t.Fatal("fixture policy failed")
	}
	target, e := targetguard.NewNamedTarget(policy, "ssh.invalid", 22, []netip.Addr{ip})
	if e != nil {
		t.Fatal("fixture target failed")
	}
	worker := &ownedSSHFixture{t: t, host: host, password: password}
	remotefixture.Run(t, ctx, identity.RemoteTarget{ID: strings.Repeat("a", 32), Name: "Owned remote", Protocol: "ssh", Target: target, Identity: host.PublicKey().Marshal()}, worker, nil, password, "node", nil)
	// A run that opened no session leaves nil here, which never closes.
	select {
	case <-worker.newest():
	case <-time.After(time.Second):
		t.Fatal("account logout failed to cancel SSH")
	}
}
