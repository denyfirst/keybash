// Package addresses knows which addresses are nobody's server and which are
// not on the internet. The servers people add (internal/targetguard), the
// update checker, the alert sender, and the kernel's boundary of those two
// (internal/servicepolicy) all go by it.
package addresses

import (
	"net/netip"
	"slices"
)

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, p := range list {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

// platform are the services a cloud gives each of its own machines: who has
// their answer may have the machine's rights in that cloud. Most are on
// link-local addresses, refused with all of those. The others have addresses
// that look like anybody's, so each is named.
var platform = prefixes(
	"100.100.100.200/32",     // Alibaba Cloud metadata
	"168.63.129.16/32",       // Azure platform (WireServer)
	"fd00:ec2::/32",          // AWS: metadata, DNS, time
	"fd20:ce::254/128",       // Google Compute Engine metadata, IPv6-only VMs
	"fd00:c1::a9fe:a9fe/128", // Oracle Cloud metadata
	"fd00:a9fe:a9fe::1/128",  // Akamai (Linode) metadata
	"fd00:42::42/128",        // Scaleway metadata
)

// notServers are never a server somebody adds; a private address may be one.
// An IPv6 address that carries an IPv4 one, for a translator or a tunnel to
// take out, could hide a refused one, so those are refused outright.
var notServers = slices.Concat(platform, prefixes(
	"0.0.0.0/8",       // this network
	"127.0.0.0/8",     // this machine
	"169.254.0.0/16",  // link-local
	"192.0.0.0/24",    // protocol assignments
	"224.0.0.0/3",     // multicast, reserved, and broadcast
	"::/96",           // this machine, and IPv4-compatible
	"::ffff:0:0:0/96", // IPv4-translated
	"64:ff9b::/96",    // NAT64
	"64:ff9b:1::/48",  // NAT64 of a site's own
	"2001::/32",       // Teredo
	"2002::/16",       // 6to4
	"fe80::/10",       // link-local
	"ff00::/8",        // multicast
))

// notPublic is everything that is not on the internet, by IANA's registries
// of special-purpose addresses as of December 2026. Of IPv6 only 2000::/3 is
// given out at all.
var notPublic = slices.Concat(platform, prefixes(
	"0.0.0.0/8",       // this network
	"10.0.0.0/8",      // private
	"100.64.0.0/10",   // shared by a provider's customers
	"127.0.0.0/8",     // this machine
	"169.254.0.0/16",  // link-local
	"172.16.0.0/12",   // private
	"192.0.0.0/24",    // protocol assignments
	"192.0.2.0/24",    // documentation
	"192.88.99.0/24",  // 6to4 relays, withdrawn
	"192.168.0.0/16",  // private
	"198.18.0.0/15",   // benchmarking
	"198.51.100.0/24", // documentation
	"203.0.113.0/24",  // documentation
	"224.0.0.0/3",     // multicast, reserved, and broadcast
	"::/3",            // this machine, IPv4 carried in IPv6, discard
	"2001::/23",       // protocol assignments, Teredo among them
	"2001:db8::/32",   // documentation
	"2002::/16",       // 6to4
	"3fff::/20",       // documentation
	"4000::/2",        // not given out
	"8000::/1",        // private, link-local, multicast, and not given out
))

// nat64 carries an IPv4 address through a network that has IPv6 alone.
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

func in(list []netip.Prefix, a netip.Addr) bool {
	return slices.ContainsFunc(list, func(p netip.Prefix) bool { return p.Contains(a) })
}

// Server reports whether a may be a server somebody adds.
func Server(a netip.Addr) bool {
	return a.IsValid() && a.Zone() == "" && !in(notServers, a.Unmap())
}

// ServerNetwork reports whether every address of p may be one: the kernel lets
// the gateway reach whole networks, with no hole for a refused address.
func ServerNetwork(p netip.Prefix) bool {
	return p.IsValid() && !p.Addr().Is4In6() && !slices.ContainsFunc(notServers, p.Overlaps)
}

// Public reports whether a is on the internet. One that NAT64 carries is
// judged by the IPv4 address in it, so a machine with IPv6 alone still reaches
// GitHub, and nothing private.
func Public(a netip.Addr) bool {
	if !a.IsValid() || a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if nat64.Contains(a) {
		b := a.As16()
		a = netip.AddrFrom4([4]byte(b[12:]))
	}
	return !in(notPublic, a)
}

// NotPublic lists what Public refuses, each range once, for the kernel to
// refuse too. The second value is the one range in it that the kernel must let
// through, as it cannot judge the address inside: NAT64's.
func NotPublic() ([]netip.Prefix, netip.Prefix) {
	var list []netip.Prefix
	for _, p := range notPublic {
		if !slices.ContainsFunc(notPublic, func(q netip.Prefix) bool { return q.Bits() < p.Bits() && q.Contains(p.Addr()) }) {
			list = append(list, p)
		}
	}
	return list, nat64
}
