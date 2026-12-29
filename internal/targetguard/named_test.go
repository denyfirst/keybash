package targetguard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func namedFixture(t *testing.T, port uint16) (*NamedTarget, *Policy) {
	t.Helper()
	p := testPolicy(t, []netip.AddrPort{
		netip.AddrPortFrom(netip.MustParseAddr("10.20.30.40"), port),
		netip.AddrPortFrom(netip.MustParseAddr("10.20.30.41"), port),
		netip.AddrPortFrom(netip.MustParseAddr("fd42::5"), port),
	}, []netip.Prefix{netip.MustParsePrefix("10.99.0.0/16")})
	target, err := NewNamedTarget(p, "Server.Example.", port, []netip.Addr{netip.MustParseAddr("10.20.30.40"), netip.MustParseAddr("fd42::5")})
	if err != nil {
		t.Fatal(err)
	}
	// No fixture may fall through to a real TCP dial.
	p.dial = func(context.Context, string, string) (net.Conn, error) {
		t.Error("unexpected TCP dial")
		return nil, errors.New("synthetic failure")
	}
	return target, p
}

// A server without a DNS name is approved by address alone: only the approved
// literal is dialed, through the policy.
func TestAddressTargetDialsTheApprovedLiteral(t *testing.T) {
	for _, given := range []string{"10.20.30.40", "::ffff:10.20.30.40", "fd42::5"} {
		_, p := namedFixture(t, 22)
		target, err := NewAddressTarget(p, netip.MustParseAddr(given), 22)
		if err != nil {
			t.Fatal("approved literal refused")
		}
		want := netip.MustParseAddr(given).Unmap()
		if !target.Literal() || target.Hostname() != want.String() {
			t.Fatal("address target lost its canonical literal")
		}
		if snap := target.Snapshot(); snap.Hostname != want.String() || snap.Port != 22 || len(snap.Addresses) != 1 || snap.Addresses[0] != want.String() {
			t.Fatal("address target snapshot differs from its approval")
		}
		client, server := net.Pipe()
		dials := 0
		p.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dials++
			if network != "tcp" || addr != netip.AddrPortFrom(want, 22).String() {
				t.Fatal("address target dialed something other than its literal")
			}
			return client, nil
		}
		conn, err := target.DialContext(context.Background())
		if err != nil || conn != client || dials != 1 {
			t.Fatal("approved literal was not dialed exactly once")
		}
		_ = server.Close()
		_ = conn.Close()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		if _, err := target.DialContext(ctx); err == nil || dials != 1 {
			t.Fatal("a canceled request dialed")
		}
	}
	_, p := namedFixture(t, 22)
	for _, bad := range []struct {
		addr string
		port uint16
	}{{"10.99.0.5", 22}, {"10.20.30.40", 23}, {"10.20.30.40", 0}, {"127.0.0.1", 22}, {"169.254.169.254", 22}, {"fe80::1%eth0", 22}} {
		if target, err := NewAddressTarget(p, netip.MustParseAddr(bad.addr), bad.port); err == nil || target != nil {
			t.Fatalf("%s port %d was approved as an address target", bad.addr, bad.port)
		}
	}
	if target, err := NewAddressTarget(nil, netip.MustParseAddr("10.20.30.40"), 22); err == nil || target != nil {
		t.Fatal("an address target was approved without a policy")
	}
	if named, _ := namedFixture(t, 22); named.Literal() {
		t.Fatal("a named target reported itself as a bare address")
	}
}

// The first of a named target's own addresses that answers is the one a
// session uses, in the order they were approved, each dialed as a literal: the
// name goes to no name server, and to nothing else on the host.
func TestNamedTargetDialsItsPinnedLiteralsInOrder(t *testing.T) {
	for _, port := range []uint16{22, 3389} {
		target, p := namedFixture(t, port)
		first, second := netip.AddrPortFrom(netip.MustParseAddr("10.20.30.40"), port).String(), netip.AddrPortFrom(netip.MustParseAddr("fd42::5"), port).String()
		var dialed []string
		away := map[string]bool{}
		client, server := net.Pipe()
		p.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > dialTime || network != "tcp" || ctx.Err() != nil {
				t.Fatal("a dial has no bounded deadline")
			}
			if away[addr] {
				return nil, errors.New("server.example synthetic private diagnostic")
			}
			return client, nil
		}
		if conn, err := target.DialContext(context.Background()); conn != client || err != nil || !slices.Equal(dialed, []string{first}) {
			t.Fatalf("the first address: %v %v", dialed, err)
		}
		dialed, away[first] = nil, true
		if conn, err := target.DialContext(context.Background()); conn != client || err != nil || !slices.Equal(dialed, []string{first, second}) {
			t.Fatalf("the first is away: %v %v", dialed, err)
		}
		dialed, away[second] = nil, true
		if conn, err := target.DialContext(context.Background()); conn != nil || err != ErrUnavailable || !slices.Equal(dialed, []string{first, second}) {
			t.Fatalf("both are away: %v %v", dialed, err)
		}
		_ = client.Close()
		_ = server.Close()
	}
}

// Only a target's own addresses are dialed: another the installation approved
// for another server, or one the policy came to refuse, is not, and a refusal
// is not passed over as a server that is away.
func TestNamedTargetLeavesItsAddressesForNoOther(t *testing.T) {
	target, p := namedFixture(t, 22)
	delete(p.approved, netip.MustParseAddrPort("10.20.30.40:22"))
	if conn, err := target.DialContext(context.Background()); conn != nil || !errors.Is(err, ErrDenied) {
		t.Fatalf("an address no longer approved: %v", err)
	}
	target, p = namedFixture(t, 22)
	p.protected = append(p.protected, netip.MustParsePrefix("fd42::/16"))
	dials := 0
	p.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		if dials++; address != "10.20.30.40:22" {
			t.Fatalf("dialed %s", address)
		}
		return nil, errors.New("synthetic failure")
	}
	if conn, err := target.DialContext(context.Background()); conn != nil || !errors.Is(err, ErrDenied) || dials != 1 {
		t.Fatalf("a second address now protected: %v after %d dials", err, dials)
	}
}

// One address that swallows everything does not take the time of the next: each
// has its part of what is left, and all of them end within dialTime.
func TestNamedTargetLeavesTimeForEveryAddress(t *testing.T) {
	target, p := namedFixture(t, 22)
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	p.dial = func(ctx context.Context, _, address string) (net.Conn, error) {
		if address == "10.20.30.40:22" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if deadline, _ := ctx.Deadline(); time.Until(deadline) < 50*time.Millisecond {
			t.Error("the second address was left no time")
		}
		return client, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	start := time.Now()
	if conn, err := target.DialContext(ctx); conn != client || err != nil || time.Since(start) < 150*time.Millisecond {
		t.Fatalf("the second address was not reached: %v after %s", err, time.Since(start))
	}
	// Both silent: the caller's time is all there is.
	p.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel = context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if conn, err := target.DialContext(ctx); conn != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("both silent: %v", err)
	}
}

func TestNamedTargetConfigurationFailsClosed(t *testing.T) {
	_, p := namedFixture(t, 22)
	good := []netip.Addr{netip.MustParseAddr("10.20.30.40")}
	longest := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	for _, host := range []string{"", ".", "server..example", "-server", "server-", "https://server.example", "server:22", "server/example", "server@example", " server", "server\x00", "sərver", "_ssh.example", "10.20.30.40", "10.20.30.40.", "fd42::5", strings.Repeat("a", 64) + ".example", strings.Repeat("a", 255), longest + "x"} {
		if got, err := NewNamedTarget(p, host, 22, good); got != nil || !errors.Is(err, ErrInvalidPolicy) {
			t.Fatalf("malformed hostname accepted: %q", host)
		}
	}
	for _, host := range []string{"server", "Server.Example.", "xn--server-9za.example", longest, longest + "."} {
		if got, err := NewNamedTarget(p, host, 22, good); got == nil || err != nil {
			t.Fatal("valid hostname rejected")
		}
	}
	for _, pins := range [][]netip.Addr{nil, {{}}, {netip.MustParseAddr("127.0.0.1")}, {netip.MustParseAddr("10.99.0.1")}, {netip.MustParseAddr("10.20.30.42")}, {netip.MustParseAddr("fd42::5%eth0")}, make([]netip.Addr, maxTargetAddresses+1)} {
		if got, err := NewNamedTarget(p, "server.example", 22, pins); got != nil || !errors.Is(err, ErrInvalidPolicy) {
			t.Fatal("unapproved or malformed pins accepted")
		}
	}
	for _, policy := range []*Policy{nil, {}, p} {
		port := uint16(22)
		if policy == p {
			port = 0
		}
		if got, err := NewNamedTarget(policy, "server.example", port, good); got != nil || !errors.Is(err, ErrInvalidPolicy) {
			t.Fatal("unconfigured policy or zero port accepted")
		}
	}
	if got, err := NewNamedTarget(p, "server.example", 3389, good); got != nil || !errors.Is(err, ErrInvalidPolicy) {
		t.Fatal("approval was reused for another port")
	}
	for _, target := range []*NamedTarget{nil, {}} {
		if target.Hostname() != "" {
			t.Fatal("unconfigured target exposes an identity")
		}
		if conn, err := target.DialContext(context.Background()); conn != nil || !errors.Is(err, ErrDenied) {
			t.Fatal("unconfigured target did not fail closed")
		}
	}
}

func TestNamedTargetCancellationPerformsNoTCP(t *testing.T) {
	target, p := namedFixture(t, 22)
	//lint:ignore SA1012 deliberately test malformed caller context.
	if _, err := target.DialContext(nil); !errors.Is(err, ErrDenied) {
		t.Fatal("nil context accepted")
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := target.DialContext(ctx); !errors.Is(err, context.Canceled) {
		t.Fatal("canceled request reached TCP")
	}
	// Canceled while the first is dialed: the second is not.
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	dials := 0
	p.dial = func(context.Context, string, string) (net.Conn, error) {
		dials++
		cancel()
		return nil, errors.New("synthetic failure")
	}
	if _, err := target.DialContext(ctx); !errors.Is(err, context.Canceled) || dials != 1 {
		t.Fatalf("cancellation during a dial was ignored: %v after %d dials", err, dials)
	}
}

func TestNamedTargetCopiesPinsAndSupportsConcurrentReads(t *testing.T) {
	_, p := namedFixture(t, 22)
	pins := []netip.Addr{netip.MustParseAddr("::ffff:10.20.30.40"), netip.MustParseAddr("10.20.30.40")}
	target, err := NewNamedTarget(p, "server.example", 22, pins)
	if err != nil {
		t.Fatal(err)
	}
	pins[0] = netip.MustParseAddr("10.20.30.41")
	var dials atomic.Int32
	p.dial = func(_ context.Context, _, address string) (net.Conn, error) {
		if dials.Add(1); address != "10.20.30.40:22" {
			t.Errorf("dialed %s", address)
		}
		return nil, errors.New("synthetic failure")
	}
	var group sync.WaitGroup
	for i := 0; i < 32; i++ {
		group.Go(func() {
			if _, err := target.DialContext(context.Background()); !errors.Is(err, ErrUnavailable) {
				t.Error("caller mutation changed pinned address approval")
			}
		})
	}
	group.Wait()
	if dials.Load() != 32 {
		t.Errorf("%d dials for 32 attempts at one address given twice", dials.Load())
	}
}

func FuzzCanonicalHostname(f *testing.F) {
	for _, seed := range []string{"Server.Example.", "", "server..example", "sərver", "10.20.30.40", "server\x00", strings.Repeat("a", 254)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		host, ok := canonicalHostname(raw)
		if !ok {
			return
		}
		if len(host) == 0 || len(host) > 253 || strings.HasSuffix(host, ".") || strings.ToLower(host) != host {
			t.Fatal("invalid canonical hostname")
		}
		if again, valid := canonicalHostname(host); !valid || again != host {
			t.Fatal("canonical hostname is not stable")
		}
		if rooted, valid := canonicalHostname(host + "."); !valid || rooted != host {
			t.Fatal("root dot normalization is not stable")
		}
		for _, c := range host {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '.') {
				t.Fatal("non-DNS character survived normalization")
			}
		}
	})
}

func TestCanonicalHostnameIsTheStoredForm(t *testing.T) {
	for _, host := range []string{"server.example", "a-b.c1", "x"} {
		if !CanonicalHostname(host) {
			t.Fatalf("%q refused", host)
		}
	}
	for _, host := range []string{"", "Server.example", "server.example.", "10.0.0.1", "::1", "-a.example", "a_b.example", "a..b", strings.Repeat("a", 64) + ".example"} {
		if CanonicalHostname(host) {
			t.Fatalf("%q accepted", host)
		}
	}
}
