package addresses

import (
	"net/netip"
	"slices"
	"testing"
)

// last is the highest address of p.
func last(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// Every written form of an address gets the same answer, at both ends of each
// range, and the addresses just outside get theirs.
func TestWhichAddressesMayBeServersAndWhichArePublic(t *testing.T) {
	for _, c := range []struct {
		addresses      []string
		server, public bool
	}{
		// On the internet.
		{[]string{"140.82.121.3", "185.199.108.133", "1.0.0.0", "9.255.255.255", "11.0.0.0", "100.63.255.255", "100.128.0.0", "126.255.255.255", "128.0.0.0",
			"168.63.129.15", "168.63.129.17", "169.253.255.255", "169.255.0.0", "172.15.255.255", "172.32.0.0", "191.255.255.255", "192.0.1.0", "192.0.3.0",
			"192.88.98.255", "192.88.100.0", "192.167.255.255", "192.169.0.0", "198.17.255.255", "198.20.0.0", "198.51.99.255", "198.51.101.0", "203.0.112.255",
			"203.0.114.0", "223.255.255.255", "::ffff:140.82.121.3", "2000::", "2001:200::", "2001:db7:ffff::1", "2001:db9::", "2003::", "2606:50c0:8000::154",
			"3ffe:ffff::1", "3fff:1000::"}, true, true},
		// Private: a server somebody adds, and nothing to dial on the internet.
		{[]string{"10.0.0.0", "10.255.255.255", "100.64.0.0", "100.100.100.199", "100.100.100.201", "100.127.255.255", "172.16.0.0", "172.31.255.255",
			"192.168.0.0", "192.168.255.255", "::ffff:192.168.1.10", "fc00::1", "fd00:42::41", "fd00:42::43", "fd00:c1::a9fe:a9fd", "fd00:a9fe:a9fe::2",
			"fd00:ec1::254", "fd00:ec3::1", "fd12:3456::1", "fd20:ce::253", "fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"}, true, false},
		// Kept for documents and tests, which a lab may use for its own.
		{[]string{"192.0.2.0", "192.0.2.255", "192.88.99.1", "198.18.0.0", "198.19.255.255", "198.51.100.1", "203.0.113.255", "2001:db8::", "2001:db8:ffff::1",
			"2001:2::1", "2001:1ff:ffff::1", "3fff::1", "3fff:fff:ffff::1", "4000::1", "5f00::1", "100::1", "100:0:0:1::1", "fec0::1"}, true, false},
		// A cloud's own services, this machine, link-local, multicast.
		{[]string{"100.100.100.200", "168.63.129.16", "::ffff:168.63.129.16", "169.254.169.254", "169.254.42.42", "::ffff:169.254.169.254", "fd00:ec2::254", "fd00:ec2::253",
			"fd00:ec2::23", "fd20:ce::254", "fd00:c1::a9fe:a9fe", "fd00:a9fe:a9fe::1", "fd00:42::42", "0.0.0.0", "0.255.255.255", "127.0.0.1", "127.0.0.53",
			"127.255.255.255", "::ffff:127.0.0.1", "169.254.0.0", "169.254.255.255", "192.0.0.0", "192.0.0.192", "192.0.0.255", "224.0.0.0", "239.255.255.250",
			"240.0.0.1", "255.255.255.255", "::", "::1", "fe80::1", "fe80::a9fe:a9fe", "febf:ffff::1", "ff02::1"}, false, false},
		// An IPv4 address carried in IPv6: 169.254.169.254, 10.0.0.1, 192.168.1.1.
		{[]string{"::169.254.169.254", "::10.0.0.1", "::ffff:0:a9fe:a9fe", "::ffff:0:a00:1", "64:ff9b::a9fe:a9fe", "64:ff9b::a00:1", "64:ff9b:1::a9fe:a9fe",
			"64:ff9b:1:ffff::1", "2001::1", "2001:0:4136:e378::1", "2002:a9fe:a9fe::1", "2002:c0a8:101::1"}, false, false},
		// NAT64 of a public one: dialled where the network has IPv6 alone.
		{[]string{"64:ff9b::8c52:7903"}, false, true},
		// One link's address belongs to nobody else's network.
		{[]string{"fe80::1%eth0", "2606:50c0:8000::154%eth0", "fd12:3456::1%eth0", "64:ff9b::8c52:7903%eth0", "::ffff:140.82.121.3%eth0"}, false, false},
	} {
		for _, text := range c.addresses {
			a := netip.MustParseAddr(text)
			if Server(a) != c.server || Public(a) != c.public {
				t.Errorf("%s: server %v, public %v", text, Server(a), Public(a))
			}
		}
	}
	if Server(netip.Addr{}) || Public(netip.Addr{}) || ServerNetwork(netip.Prefix{}) {
		t.Error("no address at all was accepted")
	}
}

// A network the kernel opens has no hole, so one refused address refuses it.
func TestAServerNetworkHoldsNoRefusedAddress(t *testing.T) {
	for network, want := range map[string]bool{
		"192.168.1.0/24": true, "10.0.0.0/8": true, "fd12:3456::/32": true, "fd00:42::/121": false, "fd00:42::80/121": true, "fd00::/8": false, "fd00:ec2:1::/48": false,
		"100.64.0.0/10": false, "100.100.100.0/25": true, "0.0.0.0/0": false, "::/0": false, "::ffff:0:a9fe:0/112": false, "::ffff:10.0.0.0/104": false,
		"168.63.129.0/24": false, "192.0.0.192/32": false, "2606:50c0::/32": true, "169.254.169.254/32": false,
	} {
		if ServerNetwork(netip.MustParsePrefix(network)) != want {
			t.Errorf("%s: %v", network, !want)
		}
	}
	for _, p := range notServers {
		if Server(p.Addr()) || Server(last(p)) || ServerNetwork(p) || ServerNetwork(netip.PrefixFrom(last(p), last(p).BitLen())) {
			t.Errorf("%s is refused in part only", p)
		}
	}
}

// What the kernel is told to refuse is what the code refuses, and each range
// is written once and whole.
func TestTheKernelIsToldTheSame(t *testing.T) {
	list, through := NotPublic()
	if through.String() != "64:ff9b::/96" {
		t.Fatalf("the kernel lets %s through", through)
	}
	for i, p := range list {
		if p != p.Masked() || p.Addr().Is4In6() || slices.ContainsFunc(list[:i], p.Overlaps) {
			t.Errorf("%s is not written once and whole", p)
		}
		if Public(p.Addr()) || Public(last(p)) {
			t.Errorf("the code dials into %s", p)
		}
	}
	for _, p := range notPublic {
		if !in(list, p.Addr()) || !in(list, last(p)) {
			t.Errorf("the kernel is not told of %s", p)
		}
	}
}
