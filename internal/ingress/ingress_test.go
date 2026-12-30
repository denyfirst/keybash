package ingress

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseSourcesIsExactAndBounded(t *testing.T) {
	sources, e := ParseSources("192.168.1.0/24,10.8.0.0/16,fd00:1::/64")
	if e != nil || len(sources) != 3 || sources[2] != netip.MustParsePrefix("fd00:1::/64") {
		t.Fatal("valid networks refused")
	}
	if _, e := ParseSources("0.0.0.0/1,128.0.0.0/1"); e == nil {
		t.Fatal("everybody, in two halves")
	}
	if _, e := ParseSources("128.0.0.0/1,126.0.0.0/8"); e != nil {
		t.Fatal("networks beside loopback refused")
	}
	var many []string
	for i := range MaxSources {
		many = append(many, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i), 0, 0}), 16).String())
	}
	if _, e := ParseSources(strings.Join(many, ",")); e != nil {
		t.Fatal("the maximum number of networks refused")
	}
	for name, list := range map[string]string{
		"empty":       "",
		"empty-item":  "192.168.1.0/24,",
		"host-bits":   "192.168.1.1/24",
		"no-length":   "192.168.1.0",
		"everything":  "0.0.0.0/0",
		"everything6": "::/0",
		"loopback":    "127.0.0.0/8",
		"loopback6":   "::1/128",
		"around it":   "192.168.1.0/24,64.0.0.0/2",
		"and nearer":  "126.0.0.0/7",
		"inside it":   "127.0.0.53/32",
		"around ::1":  "::/64",
		"unspecified": "0.0.0.0/8",
		"mapped":      "::ffff:192.168.1.0/120",
		"zone":        "fe80::%eth0/64",
		"duplicate":   "192.168.1.0/24,192.168.1.0/24",
		"space":       "192.168.1.0/24, 10.0.0.0/8",
		"uppercase":   "FD00:1::/64",
		"too-many":    strings.Join(many, ",") + ",172.16.0.0/12",
	} {
		if _, e := ParseSources(list); e == nil {
			t.Fatalf("%s network list accepted", name)
		}
	}
}

func TestAllowedAndSourceUnits(t *testing.T) {
	sources := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24"), netip.MustParsePrefix("fd00:1::/64")}
	for addr, want := range map[string]bool{
		"192.168.1.7":        true,
		"::ffff:192.168.1.7": true,
		"192.168.2.7":        false,
		"fd00:1::9":          true,
		"fd00:2::9":          false,
		"127.0.0.1":          false,
	} {
		if Allowed(sources, netip.MustParseAddr(addr)) != want {
			t.Fatalf("%s allowed=%v", addr, !want)
		}
	}
	if Allowed(sources, netip.Addr{}) || Allowed(sources, netip.MustParseAddr("fd00:1::9%eth0")) {
		t.Fatal("an invalid or zoned address was allowed")
	}
	if Source(netip.MustParseAddr("fd00:1::1:2:3:4")) != Source(netip.MustParseAddr("fd00:1::ffff")) ||
		Source(netip.MustParseAddr("fd00:1::1")) == Source(netip.MustParseAddr("fd00:1:0:1::1")) {
		t.Fatal("IPv6 sources are not counted per /64")
	}
	if Source(netip.MustParseAddr("::ffff:192.168.1.7")) != netip.MustParseAddr("192.168.1.7") || Source(netip.MustParseAddr("192.168.1.7")) == Source(netip.MustParseAddr("192.168.1.8")) {
		t.Fatal("IPv4 sources are not counted per address")
	}
}

// accepted runs the wrapped listener and reports each admitted connection.
func accepted(t *testing.T, l net.Listener) <-chan net.Conn {
	t.Helper()
	out := make(chan net.Conn, 16)
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				close(out)
				return
			}
			out <- c
		}
	}()
	return out
}

func dial(t *testing.T, address string) net.Conn {
	t.Helper()
	c, e := net.DialTimeout("tcp", address, time.Second)
	if e != nil {
		t.Fatal("fixture dial failed")
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// closedByServer reports whether the server side closed c without sending.
func closedByServer(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, e := c.Read(make([]byte, 1))
	return n == 0 && e != nil && !isTimeout(e)
}

func isTimeout(e error) bool {
	ne, ok := e.(net.Error)
	return ok && ne.Timeout()
}

func TestListenerAdmitsOnlyListedSourcesWithinLimits(t *testing.T) {
	inner, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	// Loopback stands in for a LAN here; operators cannot list it.
	l, e := Wrap(inner, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, netip.Addr{}, Limits{2, 2, 3})
	if e != nil {
		t.Fatal("valid wrap refused")
	}
	defer l.Close()
	conns := accepted(t, l)
	take := func() net.Conn {
		select {
		case c := <-conns:
			return c
		case <-time.After(2 * time.Second):
			t.Fatal("an admitted connection was not accepted")
			return nil
		}
	}
	first, second := dial(t, l.Addr().String()), dial(t, l.Addr().String())
	a, b := take(), take()
	third := dial(t, l.Addr().String())
	if !closedByServer(third) {
		t.Fatal("a source beyond its limit was admitted")
	}
	select {
	case <-conns:
		t.Fatal("a refused connection reached the server")
	default:
	}
	_ = a.Close()
	_ = a.Close() // a second close releases nothing more
	fourth := dial(t, l.Addr().String())
	c := take()
	if closedByServer(fourth) {
		t.Fatal("a released slot was not reused")
	}
	if fifth := dial(t, l.Addr().String()); !closedByServer(fifth) {
		t.Fatal("a double close freed two slots")
	}
	if _, e := first.Write([]byte("x")); e != nil {
		t.Fatal("an admitted connection was closed")
	}
	_ = second
	_, _ = b, c

	// An unlisted network is closed before anything is read.
	inner3, _ := net.Listen("tcp", "127.0.0.1:0")
	elsewhere, _ := Wrap(inner3, []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}, netip.Addr{}, Limits{2, 2, 3})
	defer elsewhere.Close()
	conns = accepted(t, elsewhere)
	if outside := dial(t, elsewhere.Addr().String()); !closedByServer(outside) {
		t.Fatal("an unlisted source was admitted")
	}
	select {
	case <-conns:
		t.Fatal("an unlisted source reached the server")
	case <-time.After(100 * time.Millisecond):
	}

	// The total bounds every source together: a second source, still under
	// its own limit, is refused once the listener is full.
	inner2, _ := net.Listen("tcp", "127.0.0.1:0")
	total, _ := Wrap(inner2, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}, netip.Addr{}, Limits{2, 2, 3})
	defer total.Close()
	conns = accepted(t, total)
	dial(t, total.Addr().String())
	dial(t, total.Addr().String())
	from := func(source string) net.Conn {
		d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(source)}}
		c, e := d.Dial("tcp", total.Addr().String())
		if e != nil {
			t.Skip("this host cannot dial from a second loopback address")
		}
		t.Cleanup(func() { _ = c.Close() })
		return c
	}
	from("127.0.0.2")
	take()
	take()
	take()
	if over := from("127.0.0.2"); !closedByServer(over) {
		t.Fatal("the total limit was exceeded")
	}
}

// The gate an operator names holds more connections than any other source, and
// neither spends the other's.
func TestTheNamedGateHoldsMoreConnections(t *testing.T) {
	inner, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	l, e := Wrap(inner, []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("fd00:1::/64")}, netip.MustParseAddr("127.0.0.1"), Limits{Source: 2, Gate: 4, All: 6})
	if e != nil {
		t.Fatal("valid wrap refused")
	}
	defer l.Close()
	admit := func(l *Listener, addr string) (unit, bool) {
		return l.admit(&net.TCPAddr{IP: net.ParseIP(addr), Port: 50000})
	}
	for i := range 4 {
		if _, ok := admit(l, "127.0.0.1"); !ok {
			t.Fatalf("the gate's connection %d was refused", i)
		}
	}
	if _, ok := admit(l, "127.0.0.1"); ok {
		t.Fatal("the gate passed its limit")
	}
	var last unit
	for i := range 2 {
		who, ok := admit(l, "127.0.0.2")
		if last = who; !ok {
			t.Fatalf("the gate left no room for another source's connection %d", i)
		}
	}
	if _, ok := admit(l, "127.0.0.3"); ok {
		t.Fatal("the total limit was exceeded")
	}
	l.room.leave(last)
	if _, ok := admit(l, "127.0.0.2"); !ok {
		t.Fatal("a released slot was not reused")
	}
	// Without a gate, the same address is a source like any other.
	plain, e := Wrap(inner, l.sources, netip.Addr{}, l.limits)
	if e != nil {
		t.Fatal("valid wrap refused")
	}
	for i := range 3 {
		if _, ok := admit(plain, "127.0.0.1"); ok != (i < 2) {
			t.Fatalf("connection %d from an address no one named: admitted=%v", i, ok)
		}
	}
	// A gate with an IPv6 address is told from its neighbours in the /64.
	six, e := Wrap(inner, l.sources, netip.MustParseAddr("fd00:1::1"), l.limits)
	if e != nil {
		t.Fatal("valid wrap refused")
	}
	for range 4 {
		admit(six, "fd00:1::1")
	}
	for i := range 3 {
		if _, ok := admit(six, "fd00:1::2"); ok != (i < 2) {
			t.Fatalf("connection %d from the gate's neighbour: admitted=%v", i, ok)
		}
	}
	if PerGate < 4*PerSource || Total-PerGate < 4*PerSource {
		t.Fatalf("%d for a gate, %d for one source and %d in all leave too little to somebody", PerGate, PerSource, Total)
	}
}

// A gate says who asks in one way only. What a device could have written
// itself, beside it or before it, is not believed.
func TestForwardedIsExactlyOneAddress(t *testing.T) {
	for said, want := range map[string]string{
		"10.66.0.5": "10.66.0.5", "203.0.113.7": "203.0.113.7", "fd00:66::5": "fd00:66::5", "FD00:66:0::5": "fd00:66::5",
		"::ffff:10.66.0.5": "10.66.0.5", // how a gate that listens on both writes IPv4
	} {
		if addr, ok := Forwarded([]string{said}); !ok || addr.String() != want {
			t.Fatalf("%q was read as %v, %v", said, addr, ok)
		}
	}
	for name, said := range map[string][]string{
		"nothing": nil, "empty": {""}, "blank": {" "}, "list": {"10.1.1.1, 10.66.0.5"}, "tight-list": {"10.1.1.1,10.66.0.5"}, "same-twice": {"10.66.0.5, 10.66.0.5"},
		"two-headers": {"10.1.1.1", "10.66.0.5"}, "empty-beside": {"", "10.66.0.5"}, "trailing-comma": {"10.66.0.5,"},
		"port": {"10.66.0.5:50000"}, "brackets": {"[fd00:66::5]"}, "port6": {"[fd00:66::5]:50000"}, "zone": {"fe80::1%eth0"}, "zoned-ordinary": {"fd00:66::5%eth0"},
		"spaced": {" 10.66.0.5"}, "newline": {"10.66.0.5\n"}, "network": {"10.66.0.0/24"}, "word": {"unknown"}, "hidden": {"_hidden"}, "name": {"laptop.lan"},
		"short": {"10.66.5"}, "padded": {"010.066.000.005"}, "number": {"172097541"}, "forwarded": {"for=10.66.0.5"},
		"loopback": {"127.0.0.1"}, "loopback6": {"::1"}, "mapped-loopback": {"::ffff:127.0.0.1"}, "unspecified": {"0.0.0.0"}, "unspecified6": {"::"},
		"multicast": {"224.0.0.1"}, "broadcast": {"255.255.255.255"}, "link-local": {"169.254.1.1"}, "link-local6": {"fe80::1"},
	} {
		if addr, ok := Forwarded(said); ok {
			t.Fatalf("%s: %q was believed as %v", name, said, addr)
		}
	}
}

// Behind a gate each person has the room a connection of their own would have.
func TestPeopleBehindAGateHaveTheirOwnRoom(t *testing.T) {
	p := NewPeople()
	one, other := netip.MustParseAddr("fd00:66::5"), netip.MustParseAddr("fd00:66:0:1::5")
	var leave []func()
	for i := range PerSource {
		from := one
		if i%2 == 1 {
			from = netip.MustParseAddr("fd00:66::6") // one /64, one person
		}
		done, ok := p.Enter(from)
		if !ok {
			t.Fatalf("request %d was refused", i)
		}
		leave = append(leave, done)
	}
	if _, ok := p.Enter(one); ok {
		t.Fatal("one person passed their limit")
	}
	done, ok := p.Enter(other)
	if !ok {
		t.Fatal("one person took another's room")
	}
	done()
	leave[0]()
	if done, ok = p.Enter(one); !ok {
		t.Fatal("a request that ended still counts")
	}
	done()
	for _, done := range leave[1:] {
		done()
	}
	if p.room.count != 0 || len(p.room.open) != 0 {
		t.Fatalf("%d requests of %d people are left over", p.room.count, len(p.room.open))
	}
}

func TestWrapRefusesBadLimits(t *testing.T) {
	inner, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer inner.Close()
	one := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	none := netip.Addr{}
	for name, wrap := range map[string]func() (*Listener, error){
		"nil":          func() (*Listener, error) { return Wrap(nil, one, none, Limits{1, 1, 1}) },
		"no-sources":   func() (*Listener, error) { return Wrap(inner, nil, none, Limits{1, 1, 1}) },
		"zero":         func() (*Listener, error) { return Wrap(inner, one, none, Limits{0, 1, 1}) },
		"total":        func() (*Listener, error) { return Wrap(inner, one, none, Limits{2, 2, 1}) },
		"small-gate":   func() (*Listener, error) { return Wrap(inner, one, none, Limits{2, 1, 3}) },
		"gate-outside": func() (*Listener, error) { return Wrap(inner, one, netip.MustParseAddr("10.8.0.1"), Limits{1, 2, 3}) },
	} {
		if _, e := wrap(); e == nil {
			t.Fatalf("%s wrap accepted", name)
		}
	}
}

func TestExposureNeedsNetworksAndASpecificAddress(t *testing.T) {
	for _, valid := range []struct{ listen, allow, name, port, origin string }{
		{"127.0.0.1:8443", "", "", "", "https://127.0.0.1:8443"},
		{"192.168.1.10:8443", "192.168.1.0/24", "", "", "https://192.168.1.10:8443"},
		{"192.168.1.10:8443", "192.168.1.0/24,10.8.0.0/16", "keybash.lan", "", "https://keybash.lan:8443"},
		{"[fd00:1::10]:8443", "fd00:1::/64", "", "", "https://[fd00:1::10]:8443"},
		{"192.168.1.10:65535", "192.168.1.0/24", "keybash", "", "https://keybash:65535"},
		// A browser leaves port 443 out, so the origin does too.
		{"127.0.0.1:443", "", "", "", "https://127.0.0.1"},
		{"[::1]:443", "", "", "", "https://[::1]"},
		{"192.168.1.10:443", "192.168.1.0/24", "", "", "https://192.168.1.10"},
		{"[fd00:1::10]:443", "fd00:1::/64", "", "", "https://[fd00:1::10]"},
		{"192.168.1.10:443", "192.168.1.0/24", "keybash.lan", "", "https://keybash.lan"},
		// A gate in front takes the port people open.
		{"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "443", "https://keybash.lan"},
		{"192.168.1.10:8443", "192.168.1.0/24", "", "443", "https://192.168.1.10"},
		{"[fd00:1::10]:8443", "fd00:1::/64", "", "443", "https://[fd00:1::10]"},
		{"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "9443", "https://keybash.lan:9443"},
		{"192.168.1.10:443", "192.168.1.0/24", "keybash.lan", "8443", "https://keybash.lan:8443"},
		{"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "8443", "https://keybash.lan:8443"},
	} {
		exposed, e := Exposure(Settings{Listen: valid.listen, AllowFrom: valid.allow, ServerName: valid.name, BrowserPort: valid.port})
		if e != nil || exposed.Origin != valid.origin || (exposed.Sources == nil) != (valid.allow == "") || exposed.Gate.IsValid() {
			t.Fatalf("%s with %q, %q and port %q refused or misread: %+v", valid.listen, valid.allow, valid.name, valid.port, exposed)
		}
		// What the gateway is given to check is what browsers will send.
		if host, ok := OriginHost(exposed.Origin); !ok || host == "" {
			t.Fatalf("the origin %q is not one a browser writes", exposed.Origin)
		}
	}
	for name, invalid := range map[string][4]string{
		"loopback-networks": {"127.0.0.1:8443", "192.168.1.0/24", ""},
		"loopback-name":     {"127.0.0.1:8443", "", "keybash.lan"},
		"lan-no-networks":   {"192.168.1.10:8443", "", ""},
		"lan-name-only":     {"192.168.1.10:8443", "", "keybash.lan"},
		"all-interfaces":    {"0.0.0.0:8443", "192.168.1.0/24", ""},
		"all-interfaces6":   {"[::]:8443", "fd00:1::/64", ""},
		"link-local":        {"169.254.1.1:8443", "169.254.0.0/16", ""},
		"zero-port":         {"192.168.1.10:0", "192.168.1.0/24", ""},
		"empty-port":        {"192.168.1.10:", "192.168.1.0/24", ""},
		"big-port":          {"192.168.1.10:65536", "192.168.1.0/24", ""},
		"padded-port":       {"192.168.1.10:08443", "192.168.1.0/24", ""},
		"signed-port":       {"192.168.1.10:+8443", "192.168.1.0/24", ""},
		"hostname-listen":   {"keybash.lan:8443", "192.168.1.0/24", ""},
		"bad-networks":      {"192.168.1.10:8443", "192.168.1.7/24", ""},
		"everything":        {"192.168.1.10:8443", "0.0.0.0/0", ""},
		"mapped":            {"[::ffff:192.168.1.10]:8443", "192.168.1.0/24", ""},
		"no-port":           {"192.168.1.10", "192.168.1.0/24", ""},
		"uppercase-name":    {"192.168.1.10:8443", "192.168.1.0/24", "Keybash.lan"},
		"spaced-name":       {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan --listen=0.0.0.0:1"},
		"localhost-name":    {"192.168.1.10:8443", "192.168.1.0/24", "localhost"},
		"numeric-name":      {"192.168.1.10:8443", "192.168.1.0/24", "10.1"},
		"loopback-opened":   {"127.0.0.1:8443", "", "", "443"},
		"opened-only":       {"192.168.1.10:8443", "", "", "443"},
		"opened-no-nets":    {"192.168.1.10:8443", "", "keybash.lan", "443"},
		"opened-zero":       {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "0"},
		"opened-big":        {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "65536"},
		"opened-padded":     {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "0443"},
		"opened-signed":     {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "+443"},
		"opened-spaced":     {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "443 "},
		"opened-word":       {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "https"},
		"opened-path":       {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "443/login"},
		"opened-two":        {"192.168.1.10:8443", "192.168.1.0/24", "keybash.lan", "443,8443"},
	} {
		if _, e := Exposure(Settings{Listen: invalid[0], AllowFrom: invalid[1], ServerName: invalid[2], BrowserPort: invalid[3]}); e == nil {
			t.Fatalf("%s exposure accepted", name)
		}
	}
}

// The gate that says who asks is one exact address, among those admitted.
func TestTheNamedGateIsOneAdmittedAddress(t *testing.T) {
	const lan, vpn = "192.168.1.10:8443", "10.8.0.1/32"
	for _, valid := range []struct{ listen, allow, gate string }{
		{lan, vpn, "10.8.0.1"},
		{lan, "192.168.1.0/24," + vpn, "10.8.0.1"},
		{lan, "192.168.1.0/24", "192.168.1.5"},
		{lan, "192.168.1.10/32", "192.168.1.10"}, // on this host
		{"[fd00:1::10]:8443", "fd00:1::/64", "fd00:1::1"},
	} {
		exposed, e := Exposure(Settings{Listen: valid.listen, AllowFrom: valid.allow, Gate: valid.gate})
		if e != nil || exposed.Gate.String() != valid.gate {
			t.Fatalf("%+v refused or misread: %v", valid, exposed.Gate)
		}
	}
	for name, invalid := range map[string]Settings{
		"not-admitted":  {Listen: lan, AllowFrom: vpn, Gate: "10.8.0.2"},
		"no-networks":   {Listen: lan, Gate: "10.8.0.1"},
		"on-loopback":   {Listen: "127.0.0.1:8443", Gate: "127.0.0.1"},
		"loopback-gate": {Listen: "127.0.0.1:8443", Gate: "10.8.0.1"},
		"network":       {Listen: lan, AllowFrom: vpn, Gate: "10.8.0.1/32"},
		"two":           {Listen: lan, AllowFrom: "10.8.0.0/24", Gate: "10.8.0.1,10.8.0.2"},
		"port":          {Listen: lan, AllowFrom: vpn, Gate: "10.8.0.1:443"},
		"name":          {Listen: lan, AllowFrom: vpn, Gate: "gate.lan"},
		"spaced":        {Listen: lan, AllowFrom: vpn, Gate: " 10.8.0.1"},
		"padded":        {Listen: lan, AllowFrom: vpn, Gate: "10.8.0.01"},
		"mapped":        {Listen: lan, AllowFrom: vpn, Gate: "::ffff:10.8.0.1"},
		"another-text":  {Listen: "[fd00:1::10]:8443", AllowFrom: "fd00:1::/64", Gate: "FD00:1::1"},
		"zone":          {Listen: "[fd00:1::10]:8443", AllowFrom: "fd00:1::/64", Gate: "fd00:1::1%eth0"},
		"all":           {Listen: lan, AllowFrom: vpn, Gate: "0.0.0.0"},
	} {
		if exposed, e := Exposure(invalid); e == nil {
			t.Fatalf("%s gate accepted: %v", name, exposed.Gate)
		}
	}
}

// One address has one text, the one browsers send, so comparing it whole is
// enough everywhere it is checked.
func TestAnOriginHasOneText(t *testing.T) {
	for origin, want := range map[string]string{
		"https://keybash.lan":        "keybash.lan",
		"https://keybash.lan:8443":   "keybash.lan",
		"https://keybash.lan:80":     "keybash.lan",
		"https://192.168.1.10":       "192.168.1.10",
		"https://[fd00:1::10]":       "fd00:1::10",
		"https://[fd00:1::10]:65535": "fd00:1::10",
	} {
		if host, ok := OriginHost(origin); !ok || host != want {
			t.Fatalf("%s: host %q, %v", origin, host, ok)
		}
	}
	for _, origin := range []string{
		"", "https://", "https://:8443", "https://:443", "keybash.lan", "//keybash.lan", "null",
		"https://keybash.lan:443", "https://192.168.1.10:443", "https://[fd00:1::10]:443", "https://keybash.lan:",
		"https://keybash.lan:0", "https://keybash.lan:0443", "https://keybash.lan:08443", "https://keybash.lan:65536", "https://keybash.lan:+443", "https://keybash.lan:https",
		"http://keybash.lan", "http://keybash.lan:443", "HTTPS://keybash.lan", "wss://keybash.lan",
		"https://keybash.lan/", "https://keybash.lan?", "https://keybash.lan?x=1", "https://keybash.lan#", "https://keybash.lan#a", "https://keybash.lan:8443/",
		"https://user@keybash.lan", "https://@keybash.lan", "https://user:@keybash.lan:8443",
		"https://fd00:1::10", "https://[fe80::1%25eth0]", "https://[fe80::1%25eth0]:8443",
		" https://keybash.lan", "https://keybash.lan ", "https://keybash.lan\n", "https://key%62ash.lan",
	} {
		if host, ok := OriginHost(origin); ok {
			t.Fatalf("%q accepted with host %q", origin, host)
		}
	}
}

func TestNameIsCanonicalAndNeverAnAddress(t *testing.T) {
	for _, valid := range []string{"keybash", "keybash.lan", "xn--bcher-kva.lan", "a-1.b2", strings.Repeat("a", 63) + ".lan"} {
		if !Name(valid) {
			t.Fatalf("%q refused", valid)
		}
	}
	for _, invalid := range []string{"", "Keybash.lan", "localhost", "vault.localhost", "10.1", "1.2.3.4.5", "keybash.lan.", ".lan", "-keybash.lan", "keybash-.lan", "keybash_lan", "key bash", "keybash.lan%", strings.Repeat("a", 64) + ".lan", strings.Repeat("a.", 127) + "lan"} {
		if Name(invalid) {
			t.Fatalf("%q accepted", invalid)
		}
	}
}
