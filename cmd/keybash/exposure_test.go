package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/ingress"
	"github.com/denyfirst/keybash/internal/webcert"
)

func certificate(t *testing.T, names []string, ips []string, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), DNSNames: names, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	for _, ip := range ips {
		template.IPAddresses = append(template.IPAddresses, net.ParseIP(ip))
	}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// Browsers check the certificate against the address people open, so the
// gateway starts with no other; one that has ended starts it all the same.
func TestTheGatewayStartsOnlyWithACertificateForItsAddress(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		pair tls.Certificate
		host string
		want webcert.Problem
	}{
		"name":       {certificate(t, []string{"keybash.lan"}, nil, now.Add(-time.Hour), now.Add(time.Hour)), "keybash.lan", webcert.None},
		"address":    {certificate(t, nil, []string{"192.168.1.10"}, now.Add(-time.Hour), now.Add(time.Hour)), "192.168.1.10", webcert.None},
		"ended":      {certificate(t, []string{"keybash.lan"}, nil, now.Add(-2*time.Hour), now.Add(-time.Hour)), "keybash.lan", webcert.None},
		"other name": {certificate(t, []string{"keybash.lan"}, nil, now.Add(-time.Hour), now.Add(time.Hour)), "vault.lan", webcert.OtherName},
		"other ip":   {certificate(t, nil, []string{"192.168.1.10"}, now.Add(-time.Hour), now.Add(time.Hour)), "192.168.1.11", webcert.OtherName},
		"too deep":   {certificate(t, []string{"*.lan"}, nil, now.Add(-time.Hour), now.Add(time.Hour)), "a.keybash.lan", webcert.OtherName},
	} {
		cert, key := pemFiles(t, c.pair)
		if _, problem := webcert.Open(cert, key, c.host, nil, time.Now, io.Discard); problem != c.want {
			t.Errorf("%s: %q, want %q", name, problem, c.want)
		}
	}
}

func TestExposedListenerAdmitsOnlyItsNetworks(t *testing.T) {
	exposed, e := listen("127.0.0.1:0", ingress.Exposed{Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}}, io.Discard)
	if e != nil {
		t.Fatal("listener refused")
	}
	defer exposed.Close()
	accepted := make(chan struct{}, 1)
	go func() {
		if c, e := exposed.Accept(); e == nil {
			_ = c.Close()
			accepted <- struct{}{}
		}
	}()
	c, e := net.DialTimeout("tcp", exposed.Addr().String(), time.Second)
	if e != nil {
		t.Fatal("fixture dial failed")
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, e := c.Read(make([]byte, 1)); n != 0 || e == nil {
		t.Fatal("an unlisted source stayed connected")
	}
	select {
	case <-accepted:
		t.Fatal("an unlisted source reached the server")
	case <-time.After(100 * time.Millisecond):
	}
	// A gate that is not one of the networks opens no listener at all.
	if l, e := listen("127.0.0.1:0", ingress.Exposed{Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, Gate: netip.MustParseAddr("10.8.0.1")}, io.Discard); e == nil {
		_ = l.Close()
		t.Fatal("a gate outside the networks was accepted")
	}
}

// visitors is the network under a listener: connections from any address a
// test names, in place of the ones that come in.
type visitors struct {
	net.Listener
	come chan net.Conn
}

func (v *visitors) Accept() (net.Conn, error) {
	c, ok := <-v.come
	if !ok {
		return nil, net.ErrClosed
	}
	return c, nil
}

type visitor struct {
	net.Conn
	from   net.Addr
	closed chan struct{}
}

func (v *visitor) RemoteAddr() net.Addr { return v.from }
func (v *visitor) Close() error         { close(v.closed); return nil }

// The listener the gateway opens keeps its limits (ADR 0029), 64 connections
// for one address, 768 for the gate and 1,024 in all, so that nobody takes
// every place. The numbers stand here and not by their names.
func TestTheGatewaysListenerKeepsItsLimits(t *testing.T) {
	enter, fill := visiting(t, ingress.Exposed{
		Sources: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("10.8.0.0/24")},
		Gate:    netip.MustParseAddr("10.8.0.1"),
	})
	fill("192.168.1.20", 64)
	if enter("192.168.1.20") != nil {
		t.Fatal("one address holds more than 64 connections")
	}
	fill("10.8.0.1", 768)
	if enter("10.8.0.1") != nil {
		t.Fatal("the gate holds more than 768 connections")
	}
	fill("192.168.1.21", 64)
	fill("192.168.1.22", 64)
	last := fill("192.168.1.23", 64)
	if enter("192.168.1.24") != nil {
		t.Fatal("the gateway holds more than 1,024 connections")
	}
	_ = last.Close()
	if enter("192.168.1.24") == nil {
		t.Fatal("a place given back is not taken again")
	}
	if enter("172.16.0.9") != nil {
		t.Fatal("an address outside the networks was let in")
	}
}

// On loopback every connection comes from this machine, perhaps through a
// tunnel for several people: they share the 1,024 places, and nobody else has
// one.
func TestAListenerOnLoopbackIsBoundedToo(t *testing.T) {
	enter, fill := visiting(t, ingress.Exposed{})
	if enter("192.168.1.20") != nil {
		t.Fatal("another machine reached a gateway on loopback")
	}
	fill("127.0.0.1", 1000)
	fill("::1", 24)
	if enter("127.0.0.2") != nil {
		t.Fatal("the gateway holds more than 1,024 connections")
	}
}

// visiting opens the gateway's own listener for exposed. enter comes from an
// address and is nil when it was turned away; fill comes places times.
func visiting(t *testing.T, exposed ingress.Exposed) (enter func(from string) net.Conn, fill func(from string, places int) net.Conn) {
	t.Helper()
	opened, e := listen("127.0.0.1:0", exposed, io.Discard)
	if e != nil {
		t.Fatal(e)
	}
	l, wrapped := opened.(*ingress.Listener)
	if !wrapped {
		t.Fatalf("the gateway's listener is a %T, with no limits", opened)
	}
	network := &visitors{Listener: l.Listener, come: make(chan net.Conn)}
	l.Listener = network
	t.Cleanup(func() { close(network.come); _ = opened.Close() })
	in := make(chan net.Conn)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			in <- c
		}
	}()
	enter = func(from string) net.Conn {
		v := &visitor{from: net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(from), 50000)), closed: make(chan struct{})}
		network.come <- v
		select {
		case c := <-in:
			return c
		case <-v.closed:
			return nil
		}
	}
	fill = func(from string, places int) (last net.Conn) {
		t.Helper()
		for i := range places {
			if last = enter(from); last == nil {
				t.Fatalf("%s holds %d connections, not %d", from, i, places)
			}
		}
		return last
	}
	return enter, fill
}

// pemFiles writes a pair as check-tls and the gateway read it.
func pemFiles(t *testing.T, pair tls.Certificate) (string, string) {
	t.Helper()
	dir := t.TempDir()
	der, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if e != nil {
		t.Fatal(e)
	}
	cert, key := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}), 0600) != nil ||
		os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0600) != nil {
		t.Fatal("fixture TLS files failed")
	}
	return cert, key
}

func TestCheckTLSBeforeInstalling(t *testing.T) {
	now := time.Now()
	valid := certificate(t, []string{"keybash.lan"}, []string{"127.0.0.1", "192.168.1.10"}, now.Add(-time.Hour), now.Add(time.Hour))
	cert, key := pemFiles(t, valid)
	check := func(extra ...string) (string, error) {
		var out bytes.Buffer
		e := run(append([]string{"check-tls", "--tls-cert", cert, "--tls-key", key}, extra...), nil, &out)
		return out.String(), e
	}
	// scripts/install.sh prints the address this line names.
	for _, valid := range []struct {
		origin string
		args   []string
	}{
		{"https://127.0.0.1:8443", nil},
		{"https://127.0.0.1", []string{"--listen", "127.0.0.1:443"}},
		{"https://192.168.1.10:8443", []string{"--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24"}},
		{"https://keybash.lan:8443", []string{"--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--server-name", "keybash.lan"}},
		{"https://keybash.lan", []string{"--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--server-name", "keybash.lan", "--browser-port", "443"}},
		{"https://192.168.1.10", []string{"--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--browser-port", "443"}},
		{"https://keybash.lan", []string{"--listen", "192.168.1.10:8443", "--allow-from", "10.8.0.1/32", "--server-name", "keybash.lan", "--browser-port", "443", "--gate", "10.8.0.1"}},
	} {
		if out, e := check(valid.args...); e != nil || out != "TLS certificate valid for "+valid.origin+".\n" {
			t.Fatalf("valid TLS refused or misnamed with %v: %q", valid.args, out)
		}
	}
	for name, args := range map[string][]string{
		"other-name":      {"--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--server-name", "vault.lan"},
		"other-address":   {"--listen", "192.168.1.11:8443", "--allow-from", "192.168.1.0/24"},
		"lan-no-networks": {"--listen", "192.168.1.10:8443"},
		"port-other-name": {"--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--server-name", "vault.lan", "--browser-port", "443"},
		"port-loopback":   {"--browser-port", "443"},
		"port-not-one":    {"--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--browser-port", "0443"},
		"gate-outside":    {"--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--gate", "10.8.0.1"},
		"gate-loopback":   {"--gate", "127.0.0.1"},
		"other-flag":      {"--data", t.TempDir()},
	} {
		if out, e := check(args...); e == nil || out != "" {
			t.Fatalf("%s TLS check passed", name)
		}
	}
	expired, expiredKey := pemFiles(t, certificate(t, nil, []string{"127.0.0.1"}, now.Add(-2*time.Hour), now.Add(-time.Hour)))
	other, otherKey := pemFiles(t, certificate(t, nil, []string{"127.0.0.1"}, now.Add(-time.Hour), now.Add(time.Hour)))
	for name, pair := range map[string][2]string{"expired": {expired, expiredKey}, "mismatched": {cert, otherKey}, "missing-key": {other, ""}} {
		if run([]string{"check-tls", "--tls-cert", pair[0], "--tls-key", pair[1]}, nil, &bytes.Buffer{}) == nil {
			t.Fatalf("%s TLS pair passed", name)
		}
	}
	// An upgrade takes the pair a running gateway has, ended or not; nothing
	// else about it is let through.
	ended := func(args ...string) error {
		return run(append([]string{"check-tls", "--also-ended"}, args...), nil, &bytes.Buffer{})
	}
	if e := ended("--tls-cert", expired, "--tls-key", expiredKey); e != nil {
		t.Fatal("an upgrade refused a certificate that has ended")
	}
	if ended("--tls-cert", cert, "--tls-key", otherKey) == nil || ended("--tls-cert", cert, "--tls-key", key, "--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--server-name", "vault.lan") == nil {
		t.Fatal("an upgrade took a pair the gateway would not start with")
	}
	// Files that are wrong or gone do not stop it where the gateway can start
	// with the certificate an administrator gave on the page (ADR 0037).
	missing := filepath.Join(t.TempDir(), "missing.pem")
	if ended("--tls-cert", missing, "--tls-key", missing) == nil {
		t.Fatal("an upgrade took files that are gone")
	}
	for name, page := range map[string]string{"right": cert, "ended": expired} {
		for _, files := range [][2]string{{missing, missing}, {cert, otherKey}} {
			if ended("--page-certificate", page, "--tls-cert", files[0], "--tls-key", files[1]) != nil {
				t.Errorf("an upgrade refused a Keybash whose page's certificate is %s", name)
			}
		}
	}
	if ended("--page-certificate", missing, "--tls-cert", missing, "--tls-key", missing) == nil ||
		ended("--page-certificate", key, "--tls-cert", missing, "--tls-key", missing) == nil ||
		ended("--page-certificate", cert, "--tls-cert", missing, "--tls-key", missing, "--listen", "192.168.1.10:8443", "--allow-from", "192.168.1.0/24", "--server-name", "vault.lan") == nil {
		t.Fatal("an upgrade took a page's certificate the gateway would not start with")
	}
	if ended("--page-certificate", missing, "--tls-cert", cert, "--tls-key", key) != nil {
		t.Fatal("an upgrade with right files looked for the page's certificate")
	}
	// The catalog-only flag belongs to check-targets alone.
	if run([]string{"check-tls", "--tls-cert", cert, "--tls-key", key, "--ssh-only"}, nil, &bytes.Buffer{}) == nil {
		t.Fatal("check-tls accepted a catalog flag")
	}
}
