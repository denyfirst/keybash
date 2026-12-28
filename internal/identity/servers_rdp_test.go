package identity

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/denyfirst/keybash/internal/rdpcert"
	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/targetguard"
	"github.com/denyfirst/keybash/internal/terminalweb"
	bolt "go.etcd.io/bbolt"
)

var (
	windowsKey     *rsa.PrivateKey
	windowsKeyOnce sync.Once
)

// windowsLeaf is what Windows Server 2025 makes for itself: self-signed, its
// computer name as the common name, no alternative names, and key encipherment
// without digital signature, valid for six months.
func windowsLeaf(t *testing.T, change func(*x509.Certificate)) *x509.Certificate {
	t.Helper()
	windowsKeyOnce.Do(func() { windowsKey, _ = rsa.GenerateKey(rand.Reader, 2048) })
	if windowsKey == nil {
		t.Fatal("fixture key failed")
	}
	serial, e := rand.Int(rand.Reader, big.NewInt(1<<62))
	if e != nil {
		t.Fatal("fixture serial failed")
	}
	template := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "SYNTHETIC-HOST"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(180 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if change != nil {
		change(template)
	}
	der, e := x509.CreateCertificate(rand.Reader, template, template, &windowsKey.PublicKey, windowsKey)
	if e != nil {
		t.Fatal("fixture certificate failed")
	}
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal("fixture certificate unreadable")
	}
	return cert
}

// fixtureCertificates answers certificate reads from a table: what each
// endpoint shows now, or why it cannot be read.
type fixtureCertificates struct {
	mu     sync.Mutex
	certs  map[netip.AddrPort]*x509.Certificate
	errs   map[netip.AddrPort]error
	calls  int
	onRead func()
}

func newFixtureCertificates() *fixtureCertificates {
	return &fixtureCertificates{certs: map[netip.AddrPort]*x509.Certificate{}, errs: map[netip.AddrPort]error{}}
}
func (f *fixtureCertificates) set(endpoint string, cert *x509.Certificate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	at := netip.MustParseAddrPort(endpoint)
	f.certs[at] = cert
	delete(f.errs, at)
}
func (f *fixtureCertificates) fail(endpoint string, e error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.errs[netip.MustParseAddrPort(endpoint)] = e
}
func (f *fixtureCertificates) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}
func (f *fixtureCertificates) scan(_ context.Context, target *targetguard.NamedTarget) (*x509.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.onRead != nil {
		f.onRead()
	}
	snapshot := target.Snapshot()
	at := netip.AddrPortFrom(netip.MustParseAddr(snapshot.Addresses[0]), snapshot.Port)
	if e := f.errs[at]; e != nil {
		return nil, e
	}
	if cert := f.certs[at]; cert != nil {
		return cert, nil
	}
	return nil, errors.New("synthetic: nothing answers")
}

// desktopWorker stands in for the RDP proxy: an echo desktop
// (fixtureMessages), counting who asked it to connect.
type desktopWorker struct {
	calls   atomic.Int32
	mu      sync.Mutex
	literal bool
	pinned  []byte
	last    *fixtureMessages
	// The account and password it was last asked to sign in with.
	username, password string
	// start is how long the proxy's sandbox takes to start.
	start time.Duration
	// refuse makes the proxy fail to start.
	refuse atomic.Bool
}

func (d *desktopWorker) OpenBrowserRDP(ctx context.Context, r RDPRequest) (terminalweb.MessageStream, error) {
	d.calls.Add(1)
	time.Sleep(d.start)
	if d.refuse.Load() {
		return nil, errRefused
	}
	m := newFixtureMessages()
	d.mu.Lock()
	d.literal, d.pinned, d.last = r.Target.Literal(), r.Certificate, m
	d.username, d.password = r.Username, r.Password
	d.mu.Unlock()
	go func() { <-ctx.Done(); _ = m.Close() }()
	return m, nil
}

// desktopFixture is a lab with an SSH and an RDP worker and target networks,
// watching certificates at an interval no test reaches, whose administrator
// alice is ready and freshly proved. Reads are answered by the returned table.
func desktopFixture(t *testing.T) (*adminLab, *fixtureCertificates, *desktopWorker) {
	t.Helper()
	return desktopFixtureAt(t, "https://127.0.0.1:8443")
}

func desktopFixtureAt(t *testing.T, origin string) (*adminLab, *fixtureCertificates, *desktopWorker) {
	t.Helper()
	store, _, _ := bootstrapped(t)
	f := &adminLab{t: t, store: store, now: time.Now(), target: catalogSSHFixture(t)}
	_, _, codes := enrollFixture(t, store, "alice", f.now)
	worker := &desktopWorker{}
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{f.target}, echoSSHWorker{}, worker, sessionlimits.Default(), TargetNetworks(serverNetworks, serverProtected), WatchCertificates(24*time.Hour))
	if e != nil {
		t.Fatal("remote constructor refused")
	}
	t.Cleanup(func() { _ = l.Close() })
	reads := newFixtureCertificates()
	f.l = l
	l.mu.Lock()
	l.now = func() time.Time { return f.now }
	l.remote.scanRDP = reads.scan
	// The lab's clock stands still here: desktops do not wait for each
	// other except in the test of that wait.
	l.remote.desktopSettle = 0
	l.mu.Unlock()
	f.alice = &custodyClient{t: t, l: l}
	f.alice.login()
	f.alice.session("challenge")
	f.alice.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": codes[0]}), 204)
	f.alice.session("ready")
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": codes[1]}), 204)
	f.codes = codes[2:]
	return f, reads, worker
}

func rdpFields(name, address, port, fingerprint string) string {
	fields := map[string]string{"protocol": "rdp", "address": address, "port": port}
	if name != "" {
		fields["name"], fields["fingerprint"], fields["folder"] = name, fingerprint, ""
	}
	return inputJSON(fields)
}

// addDesktop adds an RDP server as an administrator would: read it, bring the
// fingerprint from its console, add it.
func addDesktop(t *testing.T, f *adminLab, reads *fixtureCertificates, name, endpoint string) (string, *x509.Certificate) {
	t.Helper()
	cert := windowsLeaf(t, nil)
	reads.set(endpoint, cert)
	at := netip.MustParseAddrPort(endpoint)
	address, port := at.Addr().String(), strings.TrimPrefix(endpoint, at.Addr().String()+":")
	f.alice.expect("POST", "/api/servers/scan", rdpFields("", address, port, ""), 200)
	var made struct{ ID string }
	if json.Unmarshal(f.alice.expect("POST", "/api/servers", rdpFields(name, address, port, certificatePrint(cert)), 200).Body.Bytes(), &made) != nil || !validID(made.ID) {
		t.Fatal("RDP server was not added")
	}
	return made.ID, cert
}

// desktopConnection gives a desktop an account with a password, with owner on
// it, as an administrator would, and returns the account's ID.
func desktopConnection(t *testing.T, f *adminLab, _ *custodyClient, owner durableAccount, server string) string {
	t.Helper()
	return accountFixture(t, f.l, server, "synthetic-user", "Synthetic remote password", owner.ID)
}

// accessOf is the one card on c's own page.
func accessOf(t *testing.T, c *custodyClient) accessRow {
	t.Helper()
	var rows []accessRow
	if json.Unmarshal(c.expect("GET", "/api/access", "", 200).Body.Bytes(), &rows) != nil || len(rows) != 1 {
		t.Fatal("access unreadable")
	}
	return rows[0]
}

func connectionTrust(t *testing.T, c *custodyClient) string {
	t.Helper()
	return accessOf(t, c).Trust
}

// A fingerprint is never handed out for RDP: an administrator can add a server
// only with the one they bring from its console, read again at that moment.
func TestRDPServersAreAddedOnlyWithTheConsoleFingerprint(t *testing.T) {
	f, reads, _ := desktopFixture(t)
	cert := windowsLeaf(t, nil)
	print := certificatePrint(cert)
	reads.set("10.20.0.8:3389", cert)
	// Reading says only that it can be used, and until when.
	shown := f.alice.expect("POST", "/api/servers/scan", rdpFields("", "10.20.0.8", "3389", ""), 200).Body.String()
	if strings.Contains(shown, strings.TrimPrefix(print, "SHA256:")) || strings.Contains(shown, "fingerprint") {
		t.Fatalf("a read handed out the fingerprint: %s", shown)
	}
	var read struct{ Expires int64 }
	if json.Unmarshal([]byte(shown), &read) != nil || read.Expires != cert.NotAfter.Unix() {
		t.Fatalf("a read did not say when the certificate ends: %s", shown)
	}
	add := func(fingerprint string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/servers", rdpFields("Desk", "10.20.0.8", "3389", fingerprint), status)
	}
	// Not what the server shows, in any form: nothing is stored.
	add(certificatePrint(windowsLeaf(t, nil)), 409)
	add("SHA256:"+strings.Repeat("0", 64), 409)
	add("SHA256:"+strings.Repeat("A", 43), 409)
	add(strings.ToUpper(print), 400)
	add(strings.TrimPrefix(print, "SHA256:"), 400)
	if list, _ := f.store.listServers(); len(list) != 1 {
		t.Fatal("a server whose fingerprint did not match was stored")
	}
	before := reads.count()
	add(print, 200)
	if reads.count() != before+1 {
		t.Fatal("adding did not read the certificate again")
	}
	// A server that changed between the console and the click is refused.
	reads.set("10.20.0.9:3389", windowsLeaf(t, nil))
	f.alice.expect("POST", "/api/servers", rdpFields("Other", "10.20.0.9", "3389", print), 409)
	add(print, 409) // already listed
	view := listServersView(t, f.alice)
	if !view.RDP || !view.SSH || !view.Adding {
		t.Fatalf("servers view %+v", view)
	}
	var row serverView
	for _, candidate := range view.Servers {
		if candidate.Name == "Desk" {
			row = candidate
		}
	}
	if row.Protocol != "rdp" || row.Hostname != "10.20.0.8" || row.Port != 3389 || row.Fingerprint != print || row.Certificate != "current" || row.Expires != cert.NotAfter.Unix() || !row.Available || len(row.Accounts) != 0 {
		t.Fatalf("added server row %+v", row)
	}
	// It has no account, so nobody reaches it, not even the administrator who
	// added it.
	if strings.Contains(f.alice.expect("GET", "/api/access", "", 200).Body.String(), row.ID) {
		t.Fatal("a new desktop was reachable")
	}
	// The stored record is exactly the certificate the server showed.
	list, e := f.store.listServers()
	if e != nil {
		t.Fatal("servers unreadable")
	}
	for _, w := range list {
		if w.ID == row.ID && (w.Address != "10.20.0.8" || w.Hostname != "" || string(w.Certificate) != string(cert.Raw) || len(w.HostKey) != 0) {
			t.Fatalf("stored server differs: %+v", w)
		}
	}
}

func TestRDPServersAreRefusedWhatCannotBeUsed(t *testing.T) {
	f, reads, _ := desktopFixture(t)
	scan := func(address string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/servers/scan", rdpFields("", address, "3389", ""), status)
	}
	// Outside the networks, or where a server already answers: never dialled.
	for _, outside := range []string{"10.21.0.7", "10.99.0.7", "127.0.0.1", "169.254.169.254"} {
		scan(outside, 403)
	}
	if reads.count() != 0 {
		t.Fatal("a refused address was read")
	}
	scan("10.20.0.8", 502) // nothing answers
	reads.fail("10.20.0.8:3389", rdpcert.ErrNegotiation)
	scan("10.20.0.8", 422) // it does not require NLA
	reads.fail("10.20.0.8:3389", rdpcert.ErrIdentity)
	scan("10.20.0.8", 422) // its handshake failed
	reads.fail("10.20.0.8:3389", rdpcert.ErrUnavailable)
	f.advance(time.Minute)
	scan("10.20.0.8", 502)
	for name, cert := range map[string]*x509.Certificate{
		"expired":   windowsLeaf(t, func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }),
		"not yet":   windowsLeaf(t, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) }),
		"a CA":      windowsLeaf(t, func(c *x509.Certificate) { c.IsCA, c.BasicConstraintsValid = true, true }),
		"no server": windowsLeaf(t, func(c *x509.Certificate) { c.ExtKeyUsage = nil }),
	} {
		reads.set("10.20.0.8:3389", cert)
		f.advance(time.Minute)
		scan("10.20.0.8", 422)
		f.alice.expect("POST", "/api/servers", rdpFields("Desk", "10.20.0.8", "3389", certificatePrint(cert)), 422)
		if list, _ := f.store.listServers(); len(list) != 1 {
			t.Fatalf("a certificate that is %s was stored", name)
		}
	}
	// An installation without RDP adds none, and says so.
	g, greads := serversFixture(t)
	view := listServersView(t, g.alice)
	if view.RDP || !view.SSH || !view.Adding {
		t.Fatalf("an SSH-only view %+v", view)
	}
	g.alice.expect("POST", "/api/servers/scan", rdpFields("", "10.20.0.8", "3389", ""), 409)
	if greads.calls != 0 {
		t.Fatal("an SSH-only installation read a server")
	}
	// Only a fresh administrator reads or adds.
	bob, _ := f.person("bob", roleUser)
	dave, _ := f.person("dave", roleAuditor)
	for _, c := range []*custodyClient{bob, dave} {
		c.expect("POST", "/api/servers/scan", rdpFields("", "10.20.0.8", "3389", ""), 403)
	}
	f.advance(freshProof + time.Minute)
	before := reads.count()
	f.alice.expect("POST", "/api/servers/scan", rdpFields("", "10.20.0.8", "3389", ""), 428)
	if reads.count() != before {
		t.Fatal("a read without fresh proof went out")
	}
}

// The six-month renewal: nothing is sent to a server showing another
// certificate, and an administrator accepts the new one only with the
// fingerprint from the console. That decision is everyone's: people never
// held the server's identity themselves.
func TestRDPRenewalNeedsTheConsoleFingerprint(t *testing.T) {
	f, reads, worker := desktopFixture(t)
	id, old := addDesktop(t, f, reads, "Desk", "10.20.0.8:3389")
	bob, b := f.person("bob", roleUser)
	record := desktopConnection(t, f, bob, b, id)
	if connectionTrust(t, bob) != "verified" {
		t.Fatal("a new account is not ready")
	}
	// The server still shows what is pinned: nothing to do.
	var same struct {
		Same    bool
		Expires int64
	}
	if json.Unmarshal(f.alice.expect("POST", "/api/servers/"+id+"/scan", "{}", 200).Body.Bytes(), &same) != nil || !same.Same || same.Expires != old.NotAfter.Unix() {
		t.Fatal("the same certificate was not reported as the same")
	}
	// Windows renews: a read says it differs and does not say what it is.
	next := windowsLeaf(t, nil)
	reads.set("10.20.0.8:3389", next)
	shown := f.alice.expect("POST", "/api/servers/"+id+"/scan", "{}", 200).Body.String()
	if strings.Contains(shown, strings.TrimPrefix(certificatePrint(next), "SHA256:")) || strings.Contains(shown, "fingerprint") {
		t.Fatalf("a read handed out the new fingerprint: %s", shown)
	}
	if json.Unmarshal([]byte(shown), &same) != nil || same.Same {
		t.Fatal("a different certificate was reported as the same")
	}
	row, _ := serverRow(listServersView(t, f.alice), id)
	if row.Certificate != "changed" || row.Fingerprint != certificatePrint(old) {
		t.Fatalf("a renewed server row %+v", row)
	}
	if connectionTrust(t, bob) != "stopped" {
		t.Fatal("a person's card does not say the server changed")
	}
	// Anything but the console's fingerprint leaves the pin as it was.
	key := func(fingerprint string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": fingerprint}), status)
	}
	key(certificatePrint(old), 409)
	key(certificatePrint(windowsLeaf(t, nil)), 409)
	key("not a fingerprint", 400)
	if row, _ = serverRow(listServersView(t, f.alice), id); row.Fingerprint != certificatePrint(old) {
		t.Fatal("a wrong fingerprint changed the pin")
	}
	// Someone else is refused whatever they bring.
	bob.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": certificatePrint(next)}), 403)
	// A certificate that cannot be used is never pinned, even when it matches.
	unfit := windowsLeaf(t, func(c *x509.Certificate) { c.ExtKeyUsage = nil })
	reads.set("10.20.0.8:3389", unfit)
	key(certificatePrint(unfit), 422)
	reads.set("10.20.0.8:3389", next)
	key(certificatePrint(next), 204)
	row, _ = serverRow(listServersView(t, f.alice), id)
	if row.Fingerprint != certificatePrint(next) || row.Certificate != "current" || row.Expires != next.NotAfter.Unix() {
		t.Fatalf("a re-pinned server row %+v", row)
	}
	// The new pin is ready for everyone on its accounts at once.
	if connectionTrust(t, bob) != "verified" {
		t.Fatal("a re-pinned server is not ready")
	}
	_ = grantFixture(t, bob, record)
	if worker.calls.Load() != 0 {
		t.Fatal("something opened a desktop while checking identities")
	}
	// A server with no RDP certificate takes no certificate as its identity.
	alice := mustLookup(t, f.store, "alice")
	ssh, e := f.store.addServer(alice.ID, "Terminal", "10.20.0.30", 22, hostKeyFixture(t).Marshal(), f.now)
	if e != nil {
		t.Fatal("fixture server failed")
	}
	if f.store.repinCertificate(alice.ID, ssh, next.Raw, false) == nil || f.store.repinCertificate(alice.ID, ssh, next.Raw, true) == nil || f.store.repinCertificate(alice.ID, id, []byte("not a certificate"), false) == nil || f.store.repinServer(alice.ID, id, hostKeyFixture(t).Marshal()) == nil {
		t.Fatal("a server took another kind's identity")
	}
}

// What the gateway reads tells people and administrators; it writes nothing and
// grants nothing, and it follows the server back as well as away.
func TestCertificateWatchChangesNoServer(t *testing.T) {
	f, reads, _ := desktopFixture(t)
	id, old := addDesktop(t, f, reads, "Desk", "10.20.0.8:3389")
	bob, b := f.person("bob", roleUser)
	_ = desktopConnection(t, f, bob, b, id)
	state := func() string {
		t.Helper()
		row, ok := serverRow(listServersView(t, f.alice), id)
		if !ok {
			t.Fatal("server not listed")
		}
		return row.Certificate
	}
	stored := func() []byte {
		t.Helper()
		list, e := f.store.listServers()
		if e != nil {
			t.Fatal("servers unreadable")
		}
		for _, w := range list {
			if w.ID == id {
				return w.Certificate
			}
		}
		t.Fatal("server not stored")
		return nil
	}
	read := func() { t.Helper(); f.l.readCertificates(context.Background()) }
	read()
	if state() != "current" || connectionTrust(t, bob) != "verified" {
		t.Fatal("an unchanged server does not read as current")
	}
	// Windows renewed: the administrator is told, and so is the person.
	reads.set("10.20.0.8:3389", windowsLeaf(t, nil))
	read()
	if state() != "changed" || connectionTrust(t, bob) != "stopped" {
		t.Fatal("a changed certificate was not noticed")
	}
	if string(stored()) != string(old.Raw) {
		t.Fatal("a read changed the pin")
	}
	// Not answering says nothing new: only a certificate changes what is known.
	reads.fail("10.20.0.8:3389", errors.New("synthetic: unreachable"))
	read()
	if state() != "changed" {
		t.Fatal("a server that did not answer lost what was last seen")
	}
	// A bad actor who stops, or a router that comes back, clears it by itself.
	reads.set("10.20.0.8:3389", old)
	read()
	if state() != "current" || connectionTrust(t, bob) != "verified" {
		t.Fatal("the pinned certificate did not read as current again")
	}
	// The date: two weeks before the end it says so; after it nobody connects.
	ending := windowsLeaf(t, func(c *x509.Certificate) { c.NotAfter = f.now.Add(certificateSoon - time.Hour) })
	reads.set("10.20.0.8:3389", ending)
	f.alice.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": certificatePrint(ending)}), 204)
	if state() != "soon" {
		t.Fatalf("a certificate ending soon reads %q", state())
	}
	short := windowsLeaf(t, func(c *x509.Certificate) { c.NotAfter = f.now.Add(time.Minute) })
	reads.set("10.20.0.8:3389", short)
	f.alice.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": certificatePrint(short)}), 204)
	f.advance(2 * time.Minute)
	if row, _ := serverRow(listServersView(t, f.alice), id); row.Certificate != "expired" || row.Available {
		t.Fatalf("an expired pin reads %+v", row)
	}
	// Past its end, a certificate the server still shows is still not pinned.
	f.alice.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": certificatePrint(short)}), 422)
	// Removing the server forgets it.
	reads.set("10.20.0.8:3389", windowsLeaf(t, nil))
	read()
	f.alice.expect("DELETE", "/api/servers/"+id, "{}", 204)
	f.l.mu.Lock()
	_, kept := f.l.remote.seen[id]
	f.l.mu.Unlock()
	if kept {
		t.Fatal("a removed server was remembered")
	}
	// A read never says "changed" about a server nobody has read yet, and an
	// SSH server has no certificate to speak of.
	f.l.mu.Lock()
	state1, _ := f.l.certificateStateLocked(webServer{ID: id, Protocol: "rdp", Certificate: old.Raw})
	state2, ends := f.l.certificateStateLocked(webServer{ID: id, Protocol: "ssh"})
	f.l.mu.Unlock()
	if state1 == "changed" || state2 != "" || ends != 0 {
		t.Fatalf("certificate states %q %q %d", state1, state2, ends)
	}
}

// toldOf is what Activity was told of desktops' certificates, oldest first.
func toldOf(t *testing.T, f *adminLab) string {
	t.Helper()
	var said []string
	for _, e := range entries(t, f.store, activityFilter{Kinds: map[string]bool{"server-certificate-changed": true, "server-certificate-ended": true}}) {
		said = append(said, strings.TrimPrefix(e.Kind, "server-certificate-"))
	}
	slices.Reverse(said)
	return strings.Join(said, ", ")
}

// A certificate Windows renewed is told once: in Activity, which an alert
// comes from, naming the server there and never the fingerprint read, which
// an administrator brings from the server's own screen.
func TestARenewedCertificateIsToldOnce(t *testing.T) {
	f, reads, _ := desktopFixture(t)
	sender := &fakeSender{}
	withSender(f, sender)
	f.alice.expect("POST", "/api/alerts/telegram", telegramBody(testChat, testToken), 204)
	const at = "10.20.0.8:3389"
	id, old := addDesktop(t, f, reads, "Desk", at)
	addDesktop(t, f, reads, "Other", "10.20.0.9:3389")
	shows := func(cert *x509.Certificate, want string) {
		t.Helper()
		reads.set(at, cert)
		f.l.readCertificates(context.Background())
		if told := toldOf(t, f); told != want {
			t.Fatalf("told %q, want %q", told, want)
		}
	}
	accept := func(cert *x509.Certificate) {
		t.Helper()
		reads.set(at, cert)
		f.alice.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": certificatePrint(cert)}), 204)
	}
	shows(old, "")
	renewed := windowsLeaf(t, nil)
	// While the record does not take it, it waits for the next read.
	seals := func(n uint64) {
		t.Helper()
		if f.store.db.Update(func(tx *bolt.Tx) error {
			m, e := f.store.meta(tx)
			if e != nil {
				return e
			}
			m.Seals = n
			return f.store.putMeta(tx, m)
		}) != nil {
			t.Fatal("fixture budget failed")
		}
	}
	seals(1 << 31)
	shows(renewed, "")
	seals(0)
	shows(renewed, "changed")
	all := entries(t, f.store, activityFilter{Kinds: map[string]bool{"server-certificate-changed": true}})
	if e := all[0]; e.Server != id || e.ServerName != "Desk" || e.Actor != "" || e.Person != "" || e.Time != f.now.Unix() || len(e.Detail) != 0 {
		t.Fatalf("the entry: %+v", e)
	}
	// The alert says what to do and where, and names nothing.
	f.deliver(alertGather)
	want := "Keybash (127.0.0.1): a server shows a different certificate: nobody can connect to its desktop until an administrator checks it. At " + clock(f.now.Add(-alertGather), f.now) + ".\nOpen: " + origin + "/servers"
	if sent := texts(sender, 0); len(sent) != 1 || sent[0] != want {
		t.Fatalf("sent %q, want %q", sent, want)
	}
	// Told for this pin: neither the next read, nor yet another certificate,
	// nor a server that does not answer says it again.
	shows(renewed, "changed")
	shows(windowsLeaf(t, nil), "changed")
	reads.fail(at, errors.New("synthetic: unreachable"))
	f.l.readCertificates(context.Background())
	shows(renewed, "changed")
	// Accepted, it is over; the next one is told at once.
	accept(renewed)
	shows(renewed, "changed")
	next := windowsLeaf(t, nil)
	shows(next, "changed, changed")
	// A read that began before a pin was accepted says nothing of the new one.
	f.l.mu.Lock()
	before := f.l.remote.targets[id]
	f.l.mu.Unlock()
	accept(next)
	f.l.certificateRead(before, renewed)
	if row, _ := serverRow(listServersView(t, f.alice), id); row.Certificate != "current" {
		t.Fatalf("a read from before the new pin made it %q", row.Certificate)
	}
	shows(next, "changed, changed")
	// One that goes back and forth is told once a day.
	shows(renewed, "changed, changed, changed")
	shows(next, "changed, changed, changed")
	shows(renewed, "changed, changed, changed")
	f.advance(certificateToldAgain - time.Second)
	shows(renewed, "changed, changed, changed")
	f.advance(time.Second)
	shows(renewed, "changed, changed, changed, changed")
	shows(renewed, "changed, changed, changed, changed")
	f.advance(2 * certificateToldAgain)
	shows(renewed, "changed, changed, changed, changed")
	// A server taken out of the list is forgotten, and a gateway that is
	// closing writes nothing more.
	if f.store.deleteServer(mustLookup(t, f.store, "alice").ID, id) != nil {
		t.Fatal("the server was not removed")
	}
	f.l.mu.Lock()
	target := f.l.remote.targets[id]
	_ = f.l.reloadServersLocked()
	_, kept := f.l.remote.told[id]
	f.l.mu.Unlock()
	if kept {
		t.Fatal("a removed server is still remembered")
	}
	f.l.certificateRead(target, windowsLeaf(t, nil))
	reads.set("10.20.0.9:3389", renewed)
	if f.l.Close() != nil {
		t.Fatal("close failed")
	}
	f.l.readCertificates(context.Background())
	if told := toldOf(t, f); told != "changed, changed, changed, changed" {
		t.Fatalf("after the server and the gateway were gone: %q", told)
	}
}

// A pin that ended while the server still shows it is told as that, and the
// certificate Windows makes next as a changed one: each once.
func TestAnEndedCertificateIsToldOnce(t *testing.T) {
	f, reads, _ := desktopFixture(t)
	const at = "10.20.0.8:3389"
	id, _ := addDesktop(t, f, reads, "Desk", at)
	short := windowsLeaf(t, func(c *x509.Certificate) { c.NotAfter = f.now.Add(time.Minute) })
	reads.set(at, short)
	f.alice.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": certificatePrint(short)}), 204)
	next := windowsLeaf(t, nil)
	for i, step := range []struct {
		after time.Duration
		cert  *x509.Certificate // nil: it does not answer
		want  string
	}{
		{short.NotAfter.Sub(f.now) - time.Second, short, ""},
		{time.Second, nil, ""}, // nobody can check a server that is off
		{0, short, "ended"},
		{time.Hour, short, "ended"},
		{time.Hour, next, "ended, changed"},
		{time.Hour, short, "ended, changed"},
		{48 * time.Hour, next, "ended, changed"},
	} {
		f.advance(step.after)
		if reads.set(at, step.cert); step.cert == nil {
			reads.fail(at, errors.New("synthetic: off"))
		}
		f.l.readCertificates(context.Background())
		if told := toldOf(t, f); told != step.want {
			t.Fatalf("step %d: told %q, want %q", i, told, step.want)
		}
	}
	ended := entries(t, f.store, activityFilter{Kinds: map[string]bool{"server-certificate-ended": true}})
	if e := ended[0]; e.Server != id || e.Actor != "" || len(e.Detail) != 1 || e.Detail["until"] != strconv.FormatInt(short.NotAfter.Unix(), 10) {
		t.Fatalf("the entry: %+v", e)
	}
}

func TestWatchCertificatesStartsWithRDPAndStopsWithTheLab(t *testing.T) {
	store, _, _ := bootstrapped(t)
	for _, options := range [][]Option{
		{WatchCertificates(0)},
		{WatchCertificates(-time.Second)},
		{WatchCertificates(time.Hour), WatchCertificates(time.Hour)},
	} {
		if l, e := NewRemoteLabWithLimits("https://127.0.0.1:8443", store, nil, echoSSHWorker{}, &desktopWorker{}, sessionlimits.Default(), options...); e == nil {
			_ = l.Close()
			t.Fatal("a bad watch option was accepted")
		}
	}
	// Without an RDP worker there is nothing to watch.
	l, e := NewRemoteLabWithLimits("https://127.0.0.1:8443", store, nil, echoSSHWorker{}, nil, sessionlimits.Default(), WatchCertificates(time.Millisecond))
	if e != nil {
		t.Fatal("watching without RDP refused the lab")
	}
	l.mu.Lock()
	watching := l.remote.watching
	l.mu.Unlock()
	_ = l.Close()
	if watching {
		t.Fatal("an installation without RDP watches certificates")
	}
	// With one it reads at its interval, and Close waits for it to end.
	f, reads, _ := desktopFixture(t)
	addDesktop(t, f, reads, "Desk", "10.20.0.8:3389")
	done := make(chan struct{})
	f.l.background.Add(1)
	go func() { f.l.certificateWatch(time.Millisecond); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	base := reads.count()
	for reads.count() < base+3 {
		if time.Now().After(deadline) {
			t.Fatal("the watch did not read at its interval")
		}
		time.Sleep(time.Millisecond)
	}
	if f.l.Close() != nil {
		t.Fatal("close failed")
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the watch outlived the lab")
	}
	after := reads.count()
	time.Sleep(20 * time.Millisecond)
	if reads.count() != after {
		t.Fatal("the watch read after the lab closed")
	}
}

// As a desktop opens the gateway reads once more, while the proxy's sandbox
// starts. A different certificate stops it before the proxy gets the
// browser's request, so the proxy never reaches the server and no password
// goes there, and the page is told with its own close. Everything else is
// left to the proxy, which checks its own handshake.
func TestADesktopStopsBeforeTheServerWhenItsCertificateChanged(t *testing.T) {
	server, origin := tlsFixture(t)
	f, reads, worker := desktopFixtureAt(t, origin)
	startTLS(t, server, f.l)
	id, old := addDesktop(t, f, reads, "Desk", "10.20.0.8:3389")
	bob, b := f.person("bob", roleUser)
	record := desktopConnection(t, f, bob, b, id)
	// An open desktop passes messages both ways; a stopped one closes with
	// its word.
	connect := func() string {
		t.Helper()
		raw := grantFixture(t, bob, record)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		socket, e := dialDesktop(ctx, server, origin, http.Header{"Origin": []string{origin}, "Cookie": []string{bob.cookie.String()}})
		if e != nil {
			t.Fatal("valid socket refused")
		}
		// One person has two sessions at a time, and one that ends holds its
		// place until the gateway has finished with it.
		defer desktopsFinish(t, f.l)
		defer socket.CloseNow()
		if socket.Write(ctx, websocket.MessageBinary, desktopRequest(t, bob.csrf+"."+raw)) != nil {
			t.Fatal("request write failed")
		}
		_ = socket.Write(ctx, websocket.MessageBinary, []byte("synthetic rdp"))
		_, data, e := socket.Read(ctx)
		var closed websocket.CloseError
		switch {
		case e == nil && string(data) == "synthetic rdp":
			return "open"
		case errors.As(e, &closed) && closed.Code == terminalweb.CloseIdentityChanged:
			return closed.Reason
		}
		t.Fatal("the socket closed without saying why")
		return ""
	}
	if connect() != "open" || worker.calls.Load() != 1 {
		t.Fatal("the pinned server did not open")
	}
	worker.mu.Lock()
	literal, pinned := worker.literal, worker.pinned
	worker.mu.Unlock()
	if !literal || string(pinned) != string(old.Raw) {
		t.Fatal("the proxy was not given the literal target and its pin")
	}
	// Renewed since the last read: the proxy's sandbox started alongside the
	// read, but it never got the browser's request, so it never dialled.
	reads.set("10.20.0.8:3389", windowsLeaf(t, nil))
	if got := connect(); got != "identity-changed" {
		t.Fatalf("the socket said %s", got)
	}
	worker.mu.Lock()
	stopped := worker.last
	worker.mu.Unlock()
	if worker.calls.Load() != 2 || stopped.count.Load() != 0 {
		t.Fatal("the request reached a proxy for a server that changed")
	}
	select {
	case <-stopped.done:
	case <-time.After(5 * time.Second):
		t.Fatal("the proxy for a server that changed was left running")
	}
	// The read itself told the administrator.
	if row, _ := serverRow(listServersView(t, f.alice), id); row.Certificate != "changed" {
		t.Fatal("a stopped desktop did not tell the administrator")
	}
	// A proxy that fails to start does not hide why: the page still hears
	// that the server changed.
	worker.refuse.Store(true)
	if got := connect(); got != "identity-changed" || worker.calls.Load() != 3 {
		t.Fatalf("with the proxy refusing, the socket said %s", got)
	}
	worker.refuse.Store(false)
	if told := toldOf(t, f); told != "changed" {
		t.Fatalf("two desktops that met another certificate told %q", told)
	}
	// The read cannot grant anything: when it fails the proxy decides, holding
	// the pin, and when it is lost the proxy still gets only the pin.
	reads.set("10.20.0.8:3389", old)
	reads.fail("10.20.0.8:3389", errors.New("synthetic: no answer"))
	if connect() != "open" || worker.calls.Load() != 4 {
		t.Fatal("a failed read decided instead of the proxy")
	}
	// Without the watch nothing is read before a desktop.
	f.l.mu.Lock()
	f.l.remote.watching = false
	f.l.mu.Unlock()
	before := reads.count()
	reads.set("10.20.0.8:3389", windowsLeaf(t, nil))
	if connect() != "open" || reads.count() != before {
		t.Fatal("a desktop read the server without the watch")
	}
}

// desktopsFinish waits until the gateway has finished with every desktop.
func desktopsFinish(t *testing.T, l *Lab) {
	t.Helper()
	for until := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		l.mu.Lock()
		finished := len(l.remote.sockets) == 0
		l.mu.Unlock()
		if finished {
			return
		}
		if time.Now().After(until) {
			t.Fatal("a desktop did not finish")
		}
	}
}

// Windows needs a moment after a desktop to one account ends before it starts
// the next one's picture, so a desktop opened at once waits out the rest of
// the settle, before anything reaches the server; one opened after it does
// not wait.
func TestADesktopOpenedAtOnceWaitsForTheLastOneToSettle(t *testing.T) {
	const settle = 600 * time.Millisecond
	server, origin := tlsFixture(t)
	f, reads, worker := desktopFixtureAt(t, origin)
	startTLS(t, server, f.l)
	f.l.mu.Lock()
	f.l.remote.desktopSettle = settle
	f.l.mu.Unlock()
	id, _ := addDesktop(t, f, reads, "Desk", "10.20.0.8:3389")
	bob, b := f.person("bob", roleUser)
	record := desktopConnection(t, f, bob, b, id)
	// open returns how long a desktop took from its request to its echo, and
	// waits until the gateway has finished with it.
	open := func() time.Duration {
		t.Helper()
		raw := grantFixture(t, bob, record)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		socket, e := dialDesktop(ctx, server, origin, http.Header{"Origin": []string{origin}, "Cookie": []string{bob.cookie.String()}})
		if e != nil {
			t.Fatal("valid socket refused")
		}
		began := time.Now()
		if socket.Write(ctx, websocket.MessageBinary, desktopRequest(t, bob.csrf+"."+raw)) != nil || socket.Write(ctx, websocket.MessageBinary, []byte("synthetic rdp")) != nil {
			t.Fatal("request write failed")
		}
		if _, data, e := socket.Read(ctx); e != nil || string(data) != "synthetic rdp" {
			t.Fatalf("the desktop did not open: %v", e)
		}
		took := time.Since(began)
		_ = socket.Close(websocket.StatusNormalClosure, "")
		desktopsFinish(t, f.l)
		return took
	}
	if took := open(); took >= settle {
		t.Fatalf("the first desktop waited %v", took)
	}
	calls := worker.calls.Load()
	if took := open(); took < settle-100*time.Millisecond {
		t.Fatalf("a desktop opened at once waited only %v", took)
	}
	if worker.calls.Load() != calls+1 {
		t.Fatal("the waiting desktop did not reach the proxy once")
	}
	f.l.mu.Lock()
	f.now = f.now.Add(settle)
	f.l.mu.Unlock()
	if took := open(); took >= settle/2 {
		t.Fatalf("a desktop opened after the settle waited %v", took)
	}
}

// The certificate read and the proxy's start run together: a desktop opens
// after the slower of the two, not after both one by one.
func TestADesktopReadsTheCertificateWhileTheProxyStarts(t *testing.T) {
	const each = 500 * time.Millisecond
	server, origin := tlsFixture(t)
	f, reads, worker := desktopFixtureAt(t, origin)
	startTLS(t, server, f.l)
	id, _ := addDesktop(t, f, reads, "Desk", "10.20.0.8:3389")
	bob, b := f.person("bob", roleUser)
	record := desktopConnection(t, f, bob, b, id)
	raw := grantFixture(t, bob, record)
	reads.mu.Lock()
	reads.onRead = func() { time.Sleep(each) }
	reads.mu.Unlock()
	worker.start = each
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	socket, e := dialDesktop(ctx, server, origin, http.Header{"Origin": []string{origin}, "Cookie": []string{bob.cookie.String()}})
	if e != nil {
		t.Fatal("valid socket refused")
	}
	defer socket.CloseNow()
	began := time.Now()
	if socket.Write(ctx, websocket.MessageBinary, desktopRequest(t, bob.csrf+"."+raw)) != nil || socket.Write(ctx, websocket.MessageBinary, []byte("synthetic rdp")) != nil {
		t.Fatal("request write failed")
	}
	if _, data, e := socket.Read(ctx); e != nil || string(data) != "synthetic rdp" {
		t.Fatalf("the desktop did not open: %v", e)
	}
	if took := time.Since(began); took < each || took >= 2*each-100*time.Millisecond {
		t.Fatalf("the desktop opened after %v: the read and the proxy's start did not overlap", took)
	}
}

// A read through the guard stops at the guard, and an endless server is cut off.
func TestScanCertificateIsGuardedAndBounded(t *testing.T) {
	endpoint := netip.MustParseAddrPort("10.20.0.8:3389")
	policy, e := targetguard.New([]netip.AddrPort{netip.MustParseAddrPort("10.20.0.9:3389")}, serverProtected)
	if e != nil {
		t.Fatal("fixture policy failed")
	}
	if _, ok := guardedTarget(endpoint, serverNetworks, serverProtected); !ok {
		t.Fatal("fixture target refused")
	}
	if _, e := targetguard.NewAddressTarget(policy, endpoint.Addr(), endpoint.Port()); e == nil {
		t.Fatal("a target outside the policy was made")
	}
	var empty targetguard.NamedTarget
	if cert, e := scanCertificate(context.Background(), &empty); cert != nil || e == nil {
		t.Fatal("a read went through an empty target")
	}
	client, server := net.Pipe()
	written := make(chan int, 1)
	go func() {
		defer server.Close()
		var request [19]byte
		_, _ = io.ReadFull(server, request[:])
		confirmation := []byte{3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 1, 0, 2, 0, 8, 0, 2, 0, 0, 0}
		_, _ = server.Write(confirmation)
		go func() { _, _ = io.Copy(io.Discard, server) }()
		chunk := make([]byte, 4096)
		total := 0
		for {
			n, e := server.Write(chunk)
			total += n
			if e != nil {
				break
			}
		}
		written <- total
	}()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	if cert, e := rdpcert.Read(context.Background(), &cappedConn{Conn: client, left: 64 << 10}); cert != nil || e == nil {
		t.Fatal("an endless server was accepted")
	}
	_ = client.Close()
	if total := <-written; total > 64<<10 {
		t.Fatalf("read %d bytes from a server, over the bound", total)
	}
}

func TestBackupCarriesRDPServers(t *testing.T) {
	s, key, _ := bootstrapped(t)
	now := time.Now()
	alice := mustLookup(t, s, "alice")
	cert := windowsLeaf(t, nil)
	id, e := s.addRDPServer(alice.ID, "Backup canary desk", "10.20.0.8", 3389, cert.Raw, false, now)
	if e != nil {
		t.Fatal("fixture server failed")
	}
	unchecked, e := s.addRDPServer(alice.ID, "Backup canary unchecked", "10.20.0.10", 3389, windowsLeaf(t, nil).Raw, true, now)
	if e != nil {
		t.Fatal("fixture unchecked server failed")
	}
	if _, e = s.addRDPServer(alice.ID, "Same place", "10.20.0.8", 3389, windowsLeaf(t, nil).Raw, false, now); e != errDuplicate {
		t.Fatal("a second server at the same address and port was stored")
	}
	bob, e := s.CreateAccount("bob", bobPassword)
	if e != nil {
		t.Fatal("fixture account failed")
	}
	_ = bob
	if _, e = s.addRDPServer(mustLookup(t, s, "bob").ID, "Bob's", "10.20.0.9", 3389, cert.Raw, false, now); e == nil {
		t.Fatal("a user added a server")
	}
	for _, bad := range [][]byte{nil, []byte("not a certificate"), windowsLeaf(t, func(c *x509.Certificate) { c.KeyUsage = 0 }).Raw} {
		for _, without := range []bool{false, true} {
			if _, e = s.addRDPServer(alice.ID, "Bad", "10.20.0.9", 3389, bad, without, now); e == nil {
				t.Fatal("an unfit certificate was stored")
			}
		}
	}
	restored, _, summary, e := restoreStore(emptyDataDir(t), key, backupOf(t, s, now), now)
	if e != nil || summary.Servers != 2 {
		t.Fatalf("backup with RDP servers not restored: %+v", summary)
	}
	defer restored.Close()
	list, e := restored.listServers()
	if e != nil || len(list) != 2 {
		t.Fatal("restored RDP servers differ")
	}
	for _, w := range list {
		if w.Protocol != "rdp" || w.ID == id && (string(w.Certificate) != string(cert.Raw) || w.Unchecked) || w.ID == unchecked && !w.Unchecked || w.ID != id && w.ID != unchecked {
			t.Fatal("restored RDP server differs")
		}
	}
}

// An administrator may choose not to compare a desktop on its own screen. It
// is then pinned as it answers, marked unchecked for the administrators and the
// people who use it, until someone compares it; and the choice exists for
// nothing else.
func TestRDPServersCanBeAddedUncheckedAndCheckedLater(t *testing.T) {
	f, reads, worker := desktopFixture(t)
	cert := windowsLeaf(t, nil)
	reads.set("10.20.0.8:3389", cert)
	add := func(protocol, address, fingerprint string, status int) *httptest.ResponseRecorder {
		t.Helper()
		return f.alice.expect("POST", "/api/servers", inputJSON(map[string]string{"protocol": protocol, "name": "Desk", "address": address, "port": "3389", "fingerprint": fingerprint, "folder": ""}), status)
	}
	// Not for an SSH server, not in another spelling, and never a shortcut past
	// the rules: outside the networks, unanswered or unfit is refused as before.
	add("ssh", "10.20.0.7", uncheckedPrint, 400)
	add("rdp", "10.20.0.8", "Unchecked", 400)
	add("rdp", "10.20.0.8", "", 400)
	before := reads.count()
	add("rdp", "10.21.0.8", uncheckedPrint, 403)
	if reads.count() != before {
		t.Fatal("an address outside the networks was read")
	}
	add("rdp", "10.20.0.9", uncheckedPrint, 502)
	unfit := windowsLeaf(t, func(c *x509.Certificate) { c.ExtKeyUsage = nil })
	reads.set("10.20.0.9:3389", unfit)
	add("rdp", "10.20.0.9", uncheckedPrint, 422)
	if list, _ := f.store.listServers(); len(list) != 1 {
		t.Fatal("a refused server was stored")
	}
	// Added as it answers now, and the answer still holds no fingerprint.
	reply := add("rdp", "10.20.0.8", uncheckedPrint, 200).Body.String()
	if strings.Contains(reply, strings.TrimPrefix(certificatePrint(cert), "SHA256:")) {
		t.Fatal("adding handed out the fingerprint")
	}
	var made struct{ ID string }
	if json.Unmarshal([]byte(reply), &made) != nil || !validID(made.ID) {
		t.Fatal("unchecked server was not added")
	}
	id := made.ID
	row, _ := serverRow(listServersView(t, f.alice), id)
	if !row.Unchecked || row.Fingerprint != certificatePrint(cert) || row.Certificate != "current" || !row.Available {
		t.Fatalf("an unchecked server row %+v", row)
	}
	// A person sees it too, and connects as to any server.
	bob, b := f.person("bob", roleUser)
	record := desktopConnection(t, f, bob, b, id)
	if card := accessOf(t, bob); !card.Unchecked || card.Trust != "verified" {
		t.Fatal("a person is not told the server is unchecked, or cannot use it")
	}
	key := func(fingerprint string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": fingerprint}), status)
	}
	unchecked := func() bool {
		t.Helper()
		row, ok := serverRow(listServersView(t, f.alice), id)
		if !ok {
			t.Fatal("server not listed")
		}
		return row.Unchecked
	}
	// Checking it later: only the console's line marks it checked, and the
	// same certificate asks nobody to accept anything again.
	key(certificatePrint(windowsLeaf(t, nil)), 409)
	key("Unchecked", 400)
	if !unchecked() {
		t.Fatal("a wrong line marked the server checked")
	}
	// Accepting the same certificate unchecked again leaves it unchecked.
	key(uncheckedPrint, 204)
	if !unchecked() {
		t.Fatal("accepting unchecked marked the server checked")
	}
	key(certificatePrint(cert), 204)
	if unchecked() || connectionTrust(t, bob) != "verified" {
		t.Fatal("checking the same certificate did not mark it checked, or asked people again")
	}
	if accessOf(t, bob).Unchecked {
		t.Fatal("a checked server is still unchecked for a person")
	}
	// The same certificate accepted unchecked does not undo a check.
	key(uncheckedPrint, 204)
	if unchecked() {
		t.Fatal("accepting the same certificate unchecked undid the check")
	}
	// A renewal accepted without the check is pinned unchecked, and every
	// person is told so.
	next := windowsLeaf(t, nil)
	reads.set("10.20.0.8:3389", next)
	key(uncheckedPrint, 204)
	if row, _ = serverRow(listServersView(t, f.alice), id); !row.Unchecked || row.Fingerprint != certificatePrint(next) {
		t.Fatalf("a renewal accepted unchecked %+v", row)
	}
	if card := accessOf(t, bob); !card.Unchecked || card.Trust != "verified" {
		t.Fatal("a renewal accepted unchecked did not tell people")
	}
	_ = grantFixture(t, bob, record)
	// Even unchecked, an unfit certificate is never pinned, and nobody else can
	// choose it.
	reads.set("10.20.0.8:3389", unfit)
	key(uncheckedPrint, 422)
	bob.expect("POST", "/api/servers/"+id+"/key", inputJSON(map[string]string{"fingerprint": uncheckedPrint}), 403)
	if row, _ = serverRow(listServersView(t, f.alice), id); row.Fingerprint != certificatePrint(next) {
		t.Fatal("an unfit certificate was pinned unchecked")
	}
	// An SSH server never takes the choice.
	alice := mustLookup(t, f.store, "alice")
	ssh, e := f.store.addServer(alice.ID, "Terminal", "10.20.0.30", 22, hostKeyFixture(t).Marshal(), f.now)
	if e != nil {
		t.Fatal("fixture server failed")
	}
	f.l.mu.Lock()
	_ = f.l.reloadServersLocked()
	f.l.mu.Unlock()
	f.alice.expect("POST", "/api/servers/"+ssh+"/key", inputJSON(map[string]string{"fingerprint": uncheckedPrint}), 400)
	if worker.calls.Load() != 0 {
		t.Fatal("something opened a desktop while checking identities")
	}
	// The mark is the administrator's alone: never from the file, never with a
	// name, never on SSH. Each record is valid without it.
	named := windowsLeaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"desk.invalid"} })
	for name, w := range map[string]webServer{
		"ssh":       {ID: strings.Repeat("e", 32), Name: "X", Protocol: "ssh", Address: "10.20.0.31", Port: 22, HostKey: hostKeyFixture(t).Marshal(), AddedBy: alice.ID, Added: 1},
		"from file": {ID: strings.Repeat("e", 32), Name: "X", Protocol: "rdp", Address: "10.20.0.31", Port: 3389, Certificate: cert.Raw, FromFile: true, Added: 1},
		"named":     {ID: strings.Repeat("e", 32), Name: "X", Protocol: "rdp", Hostname: "desk.invalid", Pins: []string{"10.20.0.31"}, Port: 3389, Certificate: named.Raw, AddedBy: alice.ID, Added: 1},
	} {
		if !w.valid() {
			t.Fatalf("the %s fixture is not valid", name)
		}
		w.Unchecked = true
		if w.valid() {
			t.Fatalf("an unchecked %s server is valid", name)
		}
	}
	if w := (webServer{ID: strings.Repeat("e", 32), Name: "X", Protocol: "rdp", Address: "10.20.0.31", Port: 3389, Certificate: cert.Raw, AddedBy: alice.ID, Added: 1, Unchecked: true}); !w.valid() {
		t.Fatal("an administrator's unchecked desktop is not valid")
	}
}

// A desktop that moved keeps its certificate if the same one answers at the
// new address, checked or not (ADR 0005). A different one is taken only with
// the console's line, or unchecked if the administrator chooses that, and
// never unchecked for a server from the file. A read never says the
// fingerprint.
func TestRDPServersMoveOnlyWithTheirCertificate(t *testing.T) {
	f, reads, _ := desktopFixture(t)
	id, old := addDesktop(t, f, reads, "Desk", "10.20.0.8:3389")
	look := func(server, address string, status int) (string, bool) {
		t.Helper()
		body := f.alice.expect("POST", "/api/servers/"+server+"/address-scan", inputJSON(map[string]string{"address": address, "port": "3389"}), status).Body.String()
		var read struct {
			Same    bool
			Expires int64
		}
		if status == 200 && (json.Unmarshal([]byte(body), &read) != nil || read.Expires == 0) {
			t.Fatal("a read of the new address did not parse")
		}
		return body, read.Same
	}
	move := func(server, address, fingerprint string, status int) {
		t.Helper()
		f.alice.expect("POST", "/api/servers/"+server+"/address", inputJSON(map[string]string{"address": address, "port": "3389", "fingerprint": fingerprint}), status)
	}
	row := func(server string) serverView {
		t.Helper()
		r, ok := serverRow(listServersView(t, f.alice), server)
		if !ok {
			t.Fatal("server not listed")
		}
		return r
	}
	// The same certificate at the new address: the same, and it moves.
	reads.set("10.20.0.12:3389", old)
	if body, same := look(id, "10.20.0.12", 200); !same || strings.Contains(body, "fingerprint") {
		t.Fatalf("the same certificate at the new address read %s", body)
	}
	move(id, "10.20.0.12", certificatePrint(old), 204)
	if r := row(id); r.Hostname != "10.20.0.12" || r.Fingerprint != certificatePrint(old) || r.Unchecked || r.Certificate != "current" {
		t.Fatalf("a moved desktop %+v", r)
	}
	// The watch saw another certificate there: a move to where the server
	// shows a new one, as compared, leaves nothing to warn about.
	other := windowsLeaf(t, nil)
	reads.set("10.20.0.12:3389", other)
	f.l.readCertificates(context.Background())
	if r := row(id); r.Certificate != "changed" {
		t.Fatalf("the watch did not see the change: %+v", r)
	}
	next := windowsLeaf(t, nil)
	reads.set("10.20.0.13:3389", next)
	body, same := look(id, "10.20.0.13", 200)
	if same || strings.Contains(body, strings.TrimPrefix(certificatePrint(next), "SHA256:")) || strings.Contains(body, "fingerprint") {
		t.Fatalf("a different certificate at the new address read %s", body)
	}
	move(id, "10.20.0.13", certificatePrint(old), 409)
	move(id, "10.20.0.13", certificatePrint(windowsLeaf(t, nil)), 409)
	move(id, "10.20.0.13", "Unchecked", 400)
	unfit := windowsLeaf(t, func(c *x509.Certificate) { c.ExtKeyUsage = nil })
	reads.set("10.20.0.14:3389", unfit)
	look(id, "10.20.0.14", 422)
	move(id, "10.20.0.14", certificatePrint(unfit), 422)
	if r := row(id); r.Hostname != "10.20.0.12" || r.Fingerprint != certificatePrint(old) {
		t.Fatalf("a refused move changed the desktop: %+v", r)
	}
	move(id, "10.20.0.13", certificatePrint(next), 204)
	if r := row(id); r.Hostname != "10.20.0.13" || r.Fingerprint != certificatePrint(next) || r.Unchecked || r.Certificate != "current" {
		t.Fatalf("a desktop moved with a new certificate %+v", r)
	}
	f.advance(time.Minute) // past the limit on reads a minute
	// Unchecked as the administrator chose: the server says so, and a later
	// move with the same certificate does not check it.
	later := windowsLeaf(t, nil)
	reads.set("10.20.0.8:3389", later)
	move(id, "10.20.0.8", uncheckedPrint, 204)
	if r := row(id); r.Hostname != "10.20.0.8" || r.Fingerprint != certificatePrint(later) || !r.Unchecked {
		t.Fatalf("a desktop moved unchecked %+v", r)
	}
	reads.set("10.20.0.15:3389", later)
	move(id, "10.20.0.15", certificatePrint(later), 204)
	if r := row(id); r.Hostname != "10.20.0.15" || !r.Unchecked {
		t.Fatalf("moving checked an unchecked desktop: %+v", r)
	}
	// A desktop from the file moves only as compared; one at a DNS name moves
	// in the file.
	alice := mustLookup(t, f.store, "alice")
	file := webServer{ID: strings.Repeat("e", 32), Name: "File desk", Protocol: "rdp", Address: "10.20.0.31", Port: 3389, Certificate: old.Raw, FromFile: true, Added: 1}
	named := windowsLeaf(t, func(c *x509.Certificate) { c.DNSNames = []string{"desk.invalid"} })
	dns := webServer{ID: strings.Repeat("d", 32), Name: "Named desk", Protocol: "rdp", Hostname: "desk.invalid", Pins: []string{"10.20.0.32"}, Port: 3389, Certificate: named.Raw, FromFile: true, Added: 1}
	if f.store.update(func(tx *bolt.Tx) error { return errors.Join(f.store.saveServer(tx, file), f.store.saveServer(tx, dns)) }) != nil {
		t.Fatal("fixture servers failed")
	}
	f.l.mu.Lock()
	_ = f.l.reloadServersLocked()
	f.l.mu.Unlock()
	f.advance(time.Minute)
	moved := windowsLeaf(t, nil)
	reads.set("10.20.0.33:3389", moved)
	move(file.ID, "10.20.0.33", uncheckedPrint, 400)
	look(dns.ID, "10.20.0.33", 400)
	move(dns.ID, "10.20.0.33", certificatePrint(moved), 400)
	if f.store.moveServer(alice.ID, file.ID, file.Certificate, "10.20.0.33", 3389, moved.Raw, true) != errRefused {
		t.Fatal("the store moved a desktop from the file unchecked")
	}
	if f.store.moveServer(alice.ID, dns.ID, dns.Certificate, "10.20.0.33", 3389, dns.Certificate, false) != errRefused {
		t.Fatal("the store moved a server at a DNS name")
	}
	move(file.ID, "10.20.0.33", certificatePrint(moved), 204)
	if r := row(file.ID); r.Hostname != "10.20.0.33" || r.Fingerprint != certificatePrint(moved) || r.Unchecked {
		t.Fatalf("a desktop from the file moved %+v", r)
	}
}
