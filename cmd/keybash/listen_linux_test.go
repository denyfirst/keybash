package main

import (
	"bytes"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/ingress"
)

// After a power cut the machine may be up before its network. The gateway
// takes its address all the same, and says so.
func TestTheGatewayListensBeforeItsAddressIsThere(t *testing.T) {
	for host, exposed := range map[string]ingress.Exposed{
		"192.0.2.10":   {Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
		"2001:db8::10": {Sources: []netip.Prefix{netip.MustParsePrefix("2001:db8::/64")}},
		"192.0.2.11":   {},
	} {
		if strings.Contains(host, ":") {
			probe, e := net.Listen("tcp6", "[::1]:0")
			if e != nil {
				t.Logf("%s left out: %v", host, e)
				continue
			}
			_ = probe.Close()
		}
		address := net.JoinHostPort(host, "0")
		if early, e := net.Listen("tcp", address); e == nil {
			_ = early.Close()
			t.Fatalf("this machine has the documentation address %s", host)
		}
		var said bytes.Buffer
		listener, e := listen(address, exposed, &said)
		if e != nil {
			t.Fatalf("%s: %v", host, e)
		}
		if got := listener.Addr().(*net.TCPAddr); got.IP.String() != host || got.Port == 0 {
			t.Errorf("%s: listens on %v", host, got)
		}
		if want := "this machine has no address " + host + " now; Keybash answers there once it does\n"; said.String() != want {
			t.Errorf("%s: said %q", host, said.String())
		}
		_ = listener.Close()
	}
	// An address that is there is taken as before, without a word, and a port
	// somebody else has is still refused.
	var said bytes.Buffer
	first, e := listen("127.0.0.1:0", ingress.Exposed{}, &said)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = first.Close() }()
	if second, e := listen(first.Addr().String(), ingress.Exposed{}, &said); e == nil {
		_ = second.Close()
		t.Error("a port already taken was taken again")
	}
	if said.Len() != 0 {
		t.Errorf("said %q", said.String())
	}
}

// The address comes: connections to it arrive. Only root can give one.
func TestTheGatewayAnswersOnceItsAddressIsThere(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	const host = "192.0.2.12"
	listener, e := listen(host+":0", ingress.Exposed{Sources: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}, &bytes.Buffer{})
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = listener.Close() }()
	if out, e := exec.Command("ip", "address", "add", host+"/32", "dev", "lo").CombinedOutput(); e != nil {
		t.Fatalf("%v: %s", e, out)
	}
	defer func() { _ = exec.Command("ip", "address", "del", host+"/32", "dev", "lo").Run() }()
	taken := make(chan error, 1)
	go func() {
		c, e := listener.Accept()
		if e == nil {
			_ = c.Close()
		}
		taken <- e
	}()
	c, e := net.DialTimeout("tcp", listener.Addr().String(), 5*time.Second)
	if e != nil {
		t.Fatal(e)
	}
	_ = c.Close()
	select {
	case e := <-taken:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the connection did not arrive")
	}
}
