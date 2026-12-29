package webcert

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// A request names what people open and nothing else, signed by the key that
// was made with it.
func TestARequestIsForWhatPeopleOpen(t *testing.T) {
	long := strings.Repeat("a", 60) + ".example.com"
	for _, c := range []struct {
		kind, host, common string
	}{{RSA, "keybash.lan", "keybash.lan"}, {ECDSA, "192.168.1.10", "192.168.1.10"}, {ECDSA, "2001:db8::7", "2001:db8::7"}, {ECDSA, long, ""}} {
		text, key, e := NewRequest(c.kind, c.host)
		if e != nil {
			t.Fatal(e)
		}
		block, rest := pem.Decode([]byte(text))
		if block == nil || block.Type != "CERTIFICATE REQUEST" || len(rest) != 0 {
			t.Fatalf("%s: the request is %q", c.host, text)
		}
		r, e := x509.ParseCertificateRequest(block.Bytes)
		if e != nil || r.CheckSignature() != nil {
			t.Fatalf("%s: the request does not verify", c.host)
		}
		if r.Subject.String() != (pkix.Name{CommonName: c.common}).String() || len(r.DNSNames)+len(r.IPAddresses) != 1 ||
			len(r.DNSNames) == 1 && r.DNSNames[0] != c.host || len(r.IPAddresses) == 1 && r.IPAddresses[0].String() != c.host || (len(r.IPAddresses) == 1) != (net.ParseIP(c.host) != nil) {
			t.Errorf("%s: it names %q, %v, %v", c.host, r.Subject, r.DNSNames, r.IPAddresses)
		}
		private := privateKey([]byte(key))
		if private == nil || !private.Public().(interface{ Equal(crypto.PublicKey) bool }).Equal(r.PublicKey) {
			t.Fatalf("%s: the key is not the request's", c.host)
		}
		switch public := r.PublicKey.(type) {
		case *rsa.PublicKey:
			if c.kind != RSA || public.N.BitLen() != 3072 {
				t.Errorf("%s: an RSA key of %d bits", c.kind, public.N.BitLen())
			}
		case *ecdsa.PublicKey:
			if c.kind != ECDSA || public.Curve != elliptic.P256() {
				t.Errorf("%s: a key on %s", c.kind, public.Curve.Params().Name)
			}
		}
	}
	if request, key, e := NewRequest("dsa", "keybash.lan"); e == nil || request != "" || key != "" {
		t.Fatal("a kind of key nobody offers was made")
	}
}

// authority is one that signs with a certificate of its own under a root.
type authority struct {
	root, between, stranger string
	parent                  *x509.Certificate
	key                     crypto.Signer
}

func newAuthority(t testing.TB) authority {
	t.Helper()
	sign := func(name string, parent *x509.Certificate, parentKey crypto.Signer) (string, *x509.Certificate, crypto.Signer) {
		key := p256(t)
		c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name}, NotBefore: noon.Add(-day), NotAfter: noon.Add(3650 * day), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		if parent == nil {
			parent, parentKey = c, key
		}
		der, e := x509.CreateCertificate(rand.Reader, c, parent, key.Public(), parentKey)
		if e != nil {
			t.Fatal(e)
		}
		c, e = x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		return certText(c), c, key
	}
	var a authority
	root, rootCert, rootKey := sign("Example Root", nil, nil)
	a.root = root
	a.between, a.parent, a.key = sign("Example Issuing CA", rootCert, rootKey)
	a.stranger, _, _ = sign("Another CA", nil, nil)
	return a
}

func certText(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// answer is what the authority returns for a public key.
func (a authority) answer(t testing.TB, public crypto.PublicKey, until time.Time) string {
	t.Helper()
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "keybash.lan"}, DNSNames: []string{"keybash.lan"}, NotBefore: noon.Add(-time.Hour), NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, c, a.parent, public, a.key)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestWhatAPersonGivesBecomesAPair(t *testing.T) {
	a, namesake := newAuthority(t), newAuthority(t)
	_, key, e := NewRequest(ECDSA, "keybash.lan")
	if e != nil {
		t.Fatal(e)
	}
	public := privateKey([]byte(key)).Public()
	leaf, older := a.answer(t, public, noon.Add(90*day)), a.answer(t, public, noon.Add(10*day))
	_, other, _ := NewRequest(ECDSA, "keybash.lan")
	self, selfKey := issue(t, p256(t), nil)
	ec := func() string {
		der, e := x509.MarshalECPrivateKey(privateKey([]byte(key)).(*ecdsa.PrivateKey))
		if e != nil {
			t.Fatal(e)
		}
		return "-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n" + string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	}()
	block, _ := pem.Decode([]byte(key))
	locked := string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: block.Bytes}))
	foreign, foreignKey := issue(t, p256(t), func(c *x509.Certificate) { c.DNSNames = []string{"vault.lan"} })
	for name, c := range map[string]struct {
		given, key string
		want       string
		problem    Problem
	}{
		"alone":                          {leaf, key, leaf, None},
		"with the one between":           {leaf + a.between, key, leaf + a.between, None},
		"in another order, and the root": {a.root + a.between + leaf, key, leaf + a.between, None},
		"with a stranger's":              {a.stranger + leaf + a.between, key, leaf + a.between, None},
		"with one of the same name":      {leaf + namesake.between + a.between, key, leaf + a.between, None},
		"with words around it":           {"subject=CN = keybash.lan\n" + leaf + "\nissuer=Example\r\n" + a.between, key, leaf + a.between, None},
		"renewed with its key":           {older + leaf, key, leaf, None},
		"an older kind of key text":      {leaf, ec, leaf, None},
		"everything in one text":         {key + leaf + a.between, key + leaf, leaf + a.between, None},
		"no authority's":                 {self, selfKey, self, None},
		"another's key":                  {leaf + a.between, other, "", Mismatch},
		"a locked key":                   {leaf, locked, "", Locked},
		"no key":                         {leaf, "", "", Garbled},
		"no certificate":                 {"", key, "", Garbled},
		"a request, not a certificate":   {strings.ReplaceAll(leaf, "CERTIFICATE", "CERTIFICATE REQUEST"), key, "", Garbled},
		"one that does not read":         {leaf + "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", key, "", Garbled},
		"more than anybody has":          {strings.Repeat(leaf, maxGiven+1), key, "", Garbled},
		"another address":                {foreign, foreignKey, "", OtherName},
		"too long":                       {leaf + strings.Repeat("\n", maxFile), key, "", Garbled},
		"a key too long":                 {leaf, key + strings.Repeat("\n", maxFile), "", Garbled},
	} {
		pair, problem := Read(c.given, c.key, "keybash.lan", noon)
		if problem != c.problem || pair.Certificate != c.want || (pair.Key != "") != (problem == None) {
			t.Errorf("%s: %q, and %d certificates", name, problem, strings.Count(pair.Certificate, "BEGIN"))
		}
		if problem == None && (loadPair(pair).problem != None || !pair.Bounded()) {
			t.Errorf("%s: the pair does not load", name)
		}
	}
	if _, problem := Read(leaf, key, "keybash.lan", noon.Add(91*day)); problem != Ended {
		t.Errorf("one that has ended: %q", problem)
	}
	if _, problem := Read(leaf, key, "keybash.lan", noon.Add(-day)); problem != NotYet {
		t.Errorf("one not valid yet: %q", problem)
	}
}

func newPair(t testing.TB, until time.Time) Pair {
	t.Helper()
	cert, key := issue(t, p256(t), func(c *x509.Certificate) { c.NotAfter = until })
	pair, problem := Read(cert, key, "keybash.lan", noon)
	if problem != None {
		t.Fatal(problem)
	}
	return pair
}

// A pair from a page is shown at once and stays only once it is kept; until
// then the files wait and the one from before comes back.
func TestATriedPairIsKeptOrUndone(t *testing.T) {
	cert, key := issue(t, p256(t), nil)
	next, nextKey := issue(t, p256(t), func(c *x509.Certificate) { c.NotAfter = noon.Add(300 * day) })
	f, c, journal := put(t, cert, key), &clock{noon}, &bytes.Buffer{}
	k := open(t, f, c, journal)
	first, second := newPair(t, noon.Add(100*day)), newPair(t, noon.Add(200*day))
	page := func() bool { s, _ := k.State(); return s.Page }

	state, ok := k.Try(first)
	if !ok || shownBy(t, k) != first.Certificate || !state.NotAfter.Equal(noon.Add(100*day)) || !page() {
		t.Fatal("the pair is not shown while it is tried")
	}
	if _, ok := k.Try(second); ok || shownBy(t, k) != first.Certificate {
		t.Fatal("a second pair was tried beside the first")
	}
	f.write(f.cert, next)
	f.write(f.key, nextKey)
	if k.Look() != (Change{}) || shownBy(t, k) != first.Certificate {
		t.Fatal("the files were looked at in the middle of a trial")
	}
	k.Undo()
	if shownBy(t, k) != cert || page() {
		t.Fatal("the pair from before did not come back")
	}
	k.Undo()
	k.Keep("")
	if shownBy(t, k) != cert || strings.Count(journal.String(), "\n") != 1 || !strings.Contains(journal.String(), "went back to the certificate from before") {
		t.Fatalf("a trial that was over ended again: %q", journal)
	}

	// Kept beside the files of now: they are the older from here on.
	files := k.Files()
	if _, ok := k.Try(second); !ok {
		t.Fatal("a second try was refused")
	}
	k.Keep(files)
	if k.Look() != (Change{}) || shownBy(t, k) != second.Certificate || !page() {
		t.Fatal("files older than the pair took its place")
	}
	if !strings.Contains(journal.String(), "took the new certificate an administrator gave on the page; it ends on 2027-09-17 12:00 UTC") {
		t.Fatalf("the journal says %q", journal)
	}
	// Nobody needs the files now, so nobody is told that they are gone.
	if os.Remove(f.key) != nil || k.Look() != (Change{}) || k.Look() != (Change{}) {
		t.Fatal("missing files were told of")
	}
	if _, refused := k.State(); refused != None {
		t.Fatalf("the page would say %q", refused)
	}
	// Files that are wrong are told of, and newer ones that are right taken.
	f.write(f.key, key)
	if k.Look() != (Change{}) || k.Look() != (Change{Refused: Mismatch}) || shownBy(t, k) != second.Certificate {
		t.Fatal("wrong files were not told of")
	}
	f.write(f.cert, cert)
	if k.Look() != (Change{Taken: true}) || shownBy(t, k) != cert || page() {
		t.Fatal("files put there later were not taken")
	}

	wrong, wrongKey := issue(t, p256(t), func(c *x509.Certificate) { c.DNSNames = []string{"vault.lan"} })
	for name, p := range map[string]Pair{"another name": {wrong, wrongKey}, "no pair": {}, "another's key": {first.Certificate, second.Key}} {
		if _, ok := k.Try(p); ok || shownBy(t, k) != cert {
			t.Errorf("%s was tried", name)
		}
	}
}

// The way back from a pair that only the browser of whoever gave it takes: the
// server's own files, right all along, are written again as they are.
func TestTheServersOwnFilesWrittenAgainAreNewer(t *testing.T) {
	cert, key := issue(t, p256(t), nil)
	other, otherKey := issue(t, p256(t), func(c *x509.Certificate) { c.DNSNames = []string{"vault.lan"} })
	for name, way := range map[string]func(f files){
		"both copied over themselves": func(f files) { f.again(noon.Add(time.Hour)) },
		"one of them touched": func(f files) {
			if os.Chtimes(f.cert, noon, noon) != nil {
				t.Fatal("not touched")
			}
		},
		"the other one touched": func(f files) {
			if os.Chtimes(f.key, noon, noon) != nil {
				t.Fatal("not touched")
			}
		},
		"an older time than before": func(f files) { f.again(noon.Add(-1000 * day)) },
	} {
		f, c, journal := put(t, cert, key), &clock{noon}, &bytes.Buffer{}
		f.again(noon.Add(-time.Hour))
		k := open(t, f, c, journal)
		page := newPair(t, noon.Add(100*day))
		kept := &Kept{Pair: page, Files: k.Files()}
		if _, ok := k.Try(page); !ok {
			t.Fatal("not tried")
		}
		k.Keep(kept.Files)
		for range 3 {
			if k.Look() != (Change{}) || shownBy(t, k) != page.Certificate {
				t.Fatalf("%s: files nobody wrote took the pair's place", name)
			}
		}
		// The same at a start, before and after.
		start := func(want string) {
			t.Helper()
			again, problem := Open(f.cert, f.key, "keybash.lan", kept, c.read, journal)
			if problem != None {
				t.Fatal(problem)
			}
			if again.Look() != (Change{}) || shownBy(t, again) != want {
				t.Fatalf("%s: a start shows another one", name)
			}
		}
		start(page.Certificate)
		way(f)
		start(cert)
		if k.Look() != (Change{Taken: true}) || shownBy(t, k) != cert {
			t.Fatalf("%s: they were not taken", name)
		}
		if state, _ := k.State(); state.Page || k.Look() != (Change{}) {
			t.Fatalf("%s: the pair from the page is not over", name)
		}
	}

	// Wrong files written again are told of once each time, and not taken.
	f, c := put(t, cert, key), &clock{noon}
	k := open(t, f, c, &bytes.Buffer{})
	f.write(f.cert, other)
	f.write(f.key, otherKey)
	f.again(noon)
	page := newPair(t, noon.Add(100*day))
	files := k.Files()
	if _, ok := k.Try(page); !ok {
		t.Fatal("not tried")
	}
	k.Keep(files)
	for range 2 {
		if k.Look() != (Change{}) {
			t.Fatal("files from before the pair were told of")
		}
	}
	f.again(noon.Add(time.Hour))
	if k.Look() != (Change{}) || k.Look() != (Change{Refused: OtherName}) || k.Look() != (Change{}) || shownBy(t, k) != page.Certificate {
		t.Fatal("wrong files written again were not told of once, or taken")
	}
	// Files that hold something else are newer whatever their time says, and
	// one that cannot be read is not the same as one that was not there.
	f.write(f.cert, cert)
	f.write(f.key, key)
	f.again(noon)
	if k.Look() != (Change{Taken: true}) || shownBy(t, k) != cert {
		t.Fatal("other files of the same time were not taken")
	}
	if os.Remove(f.key) != nil {
		t.Fatal("not removed")
	}
	files = k.Files()
	if _, ok := k.Try(page); !ok {
		t.Fatal("not tried")
	}
	k.Keep(files)
	f.write(f.cert, strings.Repeat("a", maxFile+1))
	if k.Look() != (Change{}) || k.Look() != (Change{Refused: Garbled}) || shownBy(t, k) != page.Certificate {
		t.Fatal("a file that came later and does not read was not told of")
	}
}

// Once a pair from a page has ended, right files beside it are what browsers
// take, whenever they were put there. Before that they wait.
func TestAnEndedPairFromAPageGivesWayToTheFiles(t *testing.T) {
	cert, key := issue(t, p256(t), func(c *x509.Certificate) { c.NotAfter = noon.Add(60 * day) })
	f, c := put(t, cert, key), &clock{noon}
	k := open(t, f, c, &bytes.Buffer{})
	page := newPair(t, noon.Add(30*day))
	files := k.Files()
	if _, ok := k.Try(page); !ok {
		t.Fatal("not tried")
	}
	k.Keep(files)
	c.now = noon.Add(30*day - time.Second)
	if k.Look() != (Change{}) || shownBy(t, k) != page.Certificate {
		t.Fatal("the files took its place before its end")
	}
	c.now = noon.Add(30 * day)
	if k.Look() != (Change{Taken: true}) || shownBy(t, k) != cert {
		t.Fatal("the files did not take its place at its end")
	}

	// Files that have ended too, or are gone, are no way out.
	page = newPair(t, noon.Add(40*day))
	files = k.Files()
	if _, ok := k.Try(page); !ok {
		t.Fatal("not tried")
	}
	k.Keep(files)
	c.now = noon.Add(61 * day)
	quiet := func(what string) {
		t.Helper()
		for range 2 {
			if k.Look() != (Change{}) || shownBy(t, k) != page.Certificate {
				t.Fatal(what + " took its place, or were told of")
			}
		}
	}
	quiet("files that have ended")
	if os.Remove(f.key) != nil {
		t.Fatal("not removed")
	}
	quiet("missing files")
}

// Of the files and a pair kept from a page, the one put there last is shown,
// unless it is not right and the other is.
func TestWhatKeybashStartsWithBesideAKeptPair(t *testing.T) {
	pair := func(change func(*x509.Certificate)) [2]string {
		c, k := issue(t, p256(t), change)
		return [2]string{c, k}
	}
	good := pair(nil)
	ended := pair(func(c *x509.Certificate) { c.NotBefore, c.NotAfter = noon.Add(-day), noon.Add(-time.Hour) })
	foreign := pair(func(c *x509.Certificate) { c.DNSNames = []string{"vault.lan"} })
	page, pageEnded := pair(nil), pair(func(c *x509.Certificate) { c.NotBefore, c.NotAfter = noon.Add(-day), noon.Add(-time.Hour) })
	for name, c := range map[string]struct {
		files, kept [2]string
		older       bool // the files are the ones the pair was put in place over
		want        [2]string
		refused     Problem
		told        Problem // of the files, at the second look
	}{
		"over these files":              {good, page, true, page, None, None},
		"newer files":                   {good, page, false, good, None, None},
		"newer files that are wrong":    {foreign, page, false, page, None, OtherName},
		"newer files that have ended":   {ended, page, false, page, None, Ended},
		"files that are gone":           {[2]string{}, page, false, page, None, None},
		"it has ended, the files not":   {good, pageEnded, true, good, None, None},
		"both have ended":               {ended, pageEnded, true, pageEnded, None, None},
		"both have ended, files newer":  {ended, pageEnded, false, ended, None, None},
		"ended, and the files wrong":    {foreign, pageEnded, false, pageEnded, None, OtherName},
		"for another address":           {good, foreign, true, good, None, None},
		"neither is for this address":   {foreign, foreign, true, [2]string{}, OtherName, None},
		"a pair that does not read":     {good, [2]string{"?", "?"}, true, good, None, None},
		"nothing at all that is a pair": {[2]string{}, [2]string{"?", "?"}, true, [2]string{}, Missing, None},
	} {
		f := put(t, c.files[0], c.files[1])
		if c.files[0] == "" && (os.Remove(f.cert) != nil || os.Remove(f.key) != nil) {
			t.Fatal("the files stayed")
		}
		kept := &Kept{Pair: Pair{c.kept[0], c.kept[1]}, Files: strings.Repeat("ab", 32)}
		if c.older {
			kept.Files = (&Keeper{certFile: f.cert, keyFile: f.key}).Files()
		}
		k, problem := Open(f.cert, f.key, "keybash.lan", kept, (&clock{noon}).read, &bytes.Buffer{})
		if problem != c.refused || (k == nil) != (c.refused != None) {
			t.Errorf("%s: %q", name, problem)
			continue
		}
		if k == nil {
			continue
		}
		state, _ := k.State()
		if shownBy(t, k) != c.want[0] || state.Page != (c.want == c.kept && c.kept != c.files) {
			t.Errorf("%s: another one is shown, from a page %t", name, state.Page)
		}
		k.Look()
		k.Look()
		if _, told := k.State(); told != c.told || shownBy(t, k) != c.want[0] {
			t.Errorf("%s: of the files it says %q", name, told)
		}
	}
}

// Fresh tells a connection that was shown the pair of now from one that began
// before it, or was never seen.
func TestWhichPairAConnectionWasShown(t *testing.T) {
	cert, key := issue(t, p256(t), nil)
	k := open(t, put(t, cert, key), &clock{noon}, &bytes.Buffer{})
	connect := func() context.Context {
		t.Helper()
		ctx := Conn(context.Background(), nil)
		here, there := net.Pipe()
		defer func() { _, _ = here.Close(), there.Close() }()
		server := tls.Server(here, &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: k.Show, SessionTicketsDisabled: true})
		done := make(chan error, 1)
		go func() { done <- server.HandshakeContext(ctx) }()
		if e := tls.Client(there, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}).Handshake(); e != nil { // #nosec G402 -- what is shown, not who is trusted, is tested.
			t.Fatal(e)
		}
		if e := <-done; e != nil {
			t.Fatal(e)
		}
		return ctx
	}
	before := connect()
	if !k.Fresh(before) || k.Fresh(Conn(context.Background(), nil)) || k.Fresh(context.Background()) {
		t.Fatal("which pair a connection was shown is not known")
	}
	if _, ok := k.Try(newPair(t, noon.Add(100*day))); !ok {
		t.Fatal("not tried")
	}
	if during := connect(); k.Fresh(before) || !k.Fresh(during) {
		t.Fatal("a connection from before passes for one that took the new certificate")
	}
	k.Undo()
	if !k.Fresh(before) {
		t.Fatal("the pair from before is another one now")
	}
}

func FuzzWhatIsGivenIsWholeOrRefused(f *testing.F) {
	a := newAuthority(f)
	key := p256(f)
	keyPEM, e := keyText(key)
	if e != nil {
		f.Fatal(e)
	}
	leaf := a.answer(f, key.Public(), noon.Add(90*day))
	f.Add(leaf+a.between+a.root, keyPEM)
	f.Add(a.root+leaf, keyPEM+leaf)
	f.Add(keyPEM, leaf)
	f.Add("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n", "-----BEGIN PRIVATE KEY-----\n\n-----END PRIVATE KEY-----\n")
	f.Fuzz(func(t *testing.T, certificates, key string) {
		pair, problem := Read(certificates, key, "keybash.lan", noon)
		if (problem == None) != pair.Bounded() || problem != None && pair != (Pair{}) {
			t.Fatalf("a pair and %q", problem)
		}
		if problem != None {
			return
		}
		// What Keybash keeps loads as the files would, and reads as itself.
		if h := loadPair(pair); h.problem != None || check(h.leaf, "keybash.lan", noon) != None {
			t.Fatal("what was kept is not a pair")
		}
		if again, problem := Read(pair.Certificate, pair.Key, "keybash.lan", noon); problem != None || again != pair {
			t.Fatalf("what was kept reads as another: %q", problem)
		}
	})
}
