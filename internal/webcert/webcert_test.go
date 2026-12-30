package webcert

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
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
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

var noon = time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

const day = 24 * time.Hour

func p256(t testing.TB) crypto.Signer {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	return key
}

// issue is a certificate for keybash.lan from noon-1h to noon+90d, as change
// leaves it, and its key, both as PEM.
func issue(t testing.TB, key crypto.Signer, change func(*x509.Certificate)) (string, string) {
	t.Helper()
	leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Keybash gateway"}, DNSNames: []string{"keybash.lan"}, NotBefore: noon.Add(-time.Hour), NotAfter: noon.Add(90 * day),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	parent, parentKey := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example CA"}, NotBefore: noon.Add(-day), NotAfter: noon.Add(3650 * day), IsCA: true, BasicConstraintsValid: true}, p256(t)
	if change != nil {
		change(leaf)
	}
	der, e := x509.CreateCertificate(rand.Reader, leaf, parent, key.Public(), parentKey)
	if e != nil {
		t.Fatal(e)
	}
	pkcs8, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))
}

type files struct {
	t         testing.TB
	cert, key string
}

func put(t testing.TB, cert, key string) files {
	t.Helper()
	dir := t.TempDir()
	f := files{t, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")}
	f.write(f.cert, cert)
	f.write(f.key, key)
	return f
}

func (f files) write(name, text string) {
	f.t.Helper()
	if e := os.WriteFile(name, []byte(text), 0o600); e != nil {
		f.t.Fatal(e)
	}
}

// again writes both files as they are, as a copy over them does. The time is
// set, so that no test waits for the file system's clock.
func (f files) again(at time.Time) {
	f.t.Helper()
	if os.Chtimes(f.cert, at, at) != nil || os.Chtimes(f.key, at, at) != nil {
		f.t.Fatal("the files' time was not set")
	}
}

func TestEveryProblemIsNamed(t *testing.T) {
	good := p256(t)
	cert, key := issue(t, good, nil)
	_, other := issue(t, p256(t), nil)
	small, e := rsa.GenerateKey(rand.Reader, 2048)
	if e != nil {
		t.Fatal(e)
	}
	p521, e := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	_, edwards, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	with := func(key crypto.Signer, change func(*x509.Certificate)) [2]string {
		c, k := issue(t, key, change)
		return [2]string{c, k}
	}
	block, _ := pem.Decode([]byte(key))
	oldLocked := string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED", "DEK-Info": "AES-128-CBC,00"}, Bytes: block.Bytes}))
	newLocked := string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: block.Bytes}))
	for name, c := range map[string]struct {
		pair [2]string
		want Problem
	}{
		"right":                 {[2]string{cert, key}, None},
		"right, RSA":            {with(small, nil), None},
		"right, with its chain": {[2]string{cert + cert, key}, None},
		"right, for any use":    {with(good, func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }), None},
		"right, no use named":   {with(good, func(c *x509.Certificate) { c.ExtKeyUsage, c.KeyUsage = nil, 0 }), None},
		"right, a wildcard": {with(good, func(c *x509.Certificate) {
			c.DNSNames = []string{"*.lan"}
		}), None},
		"empty":                 {[2]string{"", ""}, Garbled},
		"words":                 {[2]string{"not a certificate", "nor a key"}, Garbled},
		"no key":                {[2]string{cert, "nothing"}, Garbled},
		"the two swapped":       {[2]string{key, cert}, Garbled},
		"a key locked, old way": {[2]string{cert, oldLocked}, Locked},
		"a key locked, new way": {[2]string{cert, newLocked}, Locked},
		"another's key":         {[2]string{cert, other}, Mismatch},
		"P-521":                 {with(p521, nil), Key},
		"Ed25519":               {with(edwards, nil), Key},
		"for clients": {with(good, func(c *x509.Certificate) {
			c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}), Purpose},
		"cannot sign":     {with(good, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }), Purpose},
		"another name":    {with(good, func(c *x509.Certificate) { c.DNSNames = []string{"vault.lan"} }), OtherName},
		"a deeper name":   {with(good, func(c *x509.Certificate) { c.DNSNames = []string{"*.keybash.lan"} }), OtherName},
		"an address":      {with(good, func(c *x509.Certificate) { c.DNSNames, c.IPAddresses = nil, []net.IP{net.ParseIP("192.168.1.10")} }), OtherName},
		"only its common": {with(good, func(c *x509.Certificate) { c.DNSNames, c.Subject.CommonName = nil, "keybash.lan" }), OtherName},
		"not yet":         {with(good, func(c *x509.Certificate) { c.NotBefore = noon.Add(time.Second) }), NotYet},
		"ended": {with(good, func(c *x509.Certificate) {
			c.NotBefore, c.NotAfter = noon.Add(-day), noon
		}), Ended},
		"its last second": {with(good, func(c *x509.Certificate) { c.NotAfter = noon.Add(time.Second) }), None},
	} {
		f := put(t, c.pair[0], c.pair[1])
		if got := Check(f.cert, f.key, "keybash.lan", noon); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	f := put(t, cert, key)
	for name, c := range map[string]struct {
		cert, key string
		want      Problem
	}{
		"no certificate file": {f.cert + ".gone", f.key, Missing},
		"no key file":         {f.cert, f.key + ".gone", Missing},
	} {
		if got := Check(c.cert, c.key, "keybash.lan", noon); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// A file past the bound is not read to its end, whatever it holds.
	f.write(f.cert, cert+strings.Repeat("#", maxFile))
	if got := Check(f.cert, f.key, "keybash.lan", noon); got != Garbled {
		t.Errorf("a file of more than %d bytes: %q", maxFile, got)
	}
	for _, p := range Problems {
		if p.Sentence() == "" || strings.HasSuffix(p.Sentence(), ".") {
			t.Errorf("%q has the sentence %q", p, p.Sentence())
		}
	}
	if len(sentences) != len(Problems) {
		t.Errorf("%d sentences for %d problems", len(sentences), len(Problems))
	}
}

// The two ends of an RSA key, by the numbers alone: making one of 8192 bits
// takes minutes.
func TestTheEndsOfAnRSAKey(t *testing.T) {
	for bits, want := range map[int]bool{1024: false, 2047: false, 2048: true, 4096: true, 8192: true, 8193: false} {
		leaf := &x509.Certificate{PublicKey: &rsa.PublicKey{N: new(big.Int).SetBit(new(big.Int), bits-1, 1), E: 65537}}
		if usableKey(leaf) != want {
			t.Errorf("an RSA key of %d bits: %t", bits, !want)
		}
	}
}

func TestAFileKeybashMayNotRead(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("file modes do not stop this account")
	}
	f := put(t, "", "")
	if e := os.Chmod(f.key, 0); e != nil {
		t.Fatal(e)
	}
	if got := Check(f.cert, f.key, "keybash.lan", noon); got != Closed {
		t.Fatalf("a closed file: %q", got)
	}
}

type clock struct{ now time.Time }

func (c *clock) read() time.Time { return c.now }

func open(t *testing.T, f files, c *clock, journal *bytes.Buffer) *Keeper {
	t.Helper()
	k, problem := Open(f.cert, f.key, "keybash.lan", nil, c.read, journal)
	if problem != None {
		t.Fatalf("refused to start: %s", problem)
	}
	return k
}

func shownBy(t *testing.T, k *Keeper) string {
	t.Helper()
	pair, e := k.Show(&tls.ClientHelloInfo{})
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
}

// Files are copied one after the other. Whatever a look finds between the two
// is no refusal; the pair is taken at the first look that finds it whole.
func TestANewPairIsTakenOnceBothFilesAreThere(t *testing.T) {
	cert, key := issue(t, p256(t), nil)
	next, nextKey := issue(t, p256(t), func(c *x509.Certificate) { c.NotAfter = noon.Add(200 * day) })
	f, c, journal := put(t, cert, key), &clock{noon}, &bytes.Buffer{}
	k := open(t, f, c, journal)
	if k.Look() != (Change{}) || journal.Len() != 0 {
		t.Fatalf("files that did not change brought something: %q", journal)
	}
	f.write(f.cert, next)
	if k.Look() != (Change{}) || shownBy(t, k) != cert || journal.Len() != 0 {
		t.Fatal("half a copy was taken, or told of")
	}
	f.write(f.key, nextKey)
	if k.Look() != (Change{Taken: true}) || shownBy(t, k) != next {
		t.Fatal("the new pair was not taken")
	}
	if state, refused := k.State(); refused != None || !state.NotAfter.Equal(noon.Add(200*day)) {
		t.Fatalf("its end reads %s, refused %q", state.NotAfter, refused)
	}
	if got, want := journal.String(), "keybash: took the new certificate; it ends on 2027-09-17 12:00 UTC. Open sessions stay.\n"; got != want {
		t.Fatalf("the journal says %q", got)
	}
	if k.Look() != (Change{}) {
		t.Fatal("the same pair was taken twice")
	}
	// A tool that copies the pair in use every night brings no news.
	f.again(noon)
	if k.Look() != (Change{}) {
		t.Fatal("the pair in use was taken as new when it was copied again")
	}
}

func TestARefusalIsToldOnceAndTheOldPairStays(t *testing.T) {
	cert, key := issue(t, p256(t), nil)
	wrong, wrongKey := issue(t, p256(t), func(c *x509.Certificate) { c.DNSNames = []string{"vault.lan"} })
	again, againKey := issue(t, p256(t), func(c *x509.Certificate) { c.DNSNames = []string{"vault.lan"} })
	f, c, journal := put(t, cert, key), &clock{noon}, &bytes.Buffer{}
	k := open(t, f, c, journal)
	refused := func(want Problem) {
		t.Helper()
		if _, got := k.State(); got != want {
			t.Fatalf("the page would say %q, want %q", got, want)
		}
		if shownBy(t, k) != cert {
			t.Fatal("the pair in use went")
		}
	}
	f.write(f.cert, wrong)
	f.write(f.key, wrongKey)
	if k.Look() != (Change{}) {
		t.Fatal("refused at the first look")
	}
	refused(None)
	if k.Look() != (Change{Refused: OtherName}) {
		t.Fatal("not refused at the second look")
	}
	refused(OtherName)
	for range 3 {
		if k.Look() != (Change{}) {
			t.Fatal("the same refusal was told again")
		}
	}
	// Another try that is wrong in the same way is told of too.
	f.write(f.cert, again)
	f.write(f.key, againKey)
	if k.Look() != (Change{}) || k.Look() != (Change{Refused: OtherName}) || k.Look() != (Change{}) {
		t.Fatal("a second try was not told of once")
	}
	// The certificate in use beside another one's key is as wrong a pair.
	_, stray := issue(t, p256(t), nil)
	f.write(f.cert, cert)
	f.write(f.key, stray)
	if k.Look() != (Change{}) || k.Look() != (Change{Refused: Mismatch}) {
		t.Fatal("a key that is another certificate's was not told of")
	}
	refused(Mismatch)
	if e := os.Remove(f.key); e != nil {
		t.Fatal(e)
	}
	if k.Look() != (Change{}) || k.Look() != (Change{Refused: Missing}) {
		t.Fatal("a missing file was not told of")
	}
	refused(Missing)
	if n := strings.Count(journal.String(), "\n"); n != 4 || strings.Count(journal.String(), "keybash: did not take the new certificate: ") != 4 {
		t.Fatalf("the journal holds %q", journal)
	}
	// The files it uses put back: nothing is wrong any more, and nothing new.
	f.write(f.cert, cert)
	f.write(f.key, key)
	if k.Look() != (Change{}) {
		t.Fatal("the pair in use was taken as new")
	}
	refused(None)
}

// A certificate put there before its first day waits, and is taken that day.
func TestACertificateNotValidYetIsTakenWhenItIs(t *testing.T) {
	cert, key := issue(t, p256(t), nil)
	next, nextKey := issue(t, p256(t), func(c *x509.Certificate) { c.NotBefore = noon.Add(day) })
	f, c := put(t, cert, key), &clock{noon}
	k := open(t, f, c, &bytes.Buffer{})
	f.write(f.cert, next)
	f.write(f.key, nextKey)
	if k.Look() != (Change{}) || k.Look() != (Change{Refused: NotYet}) || k.Look() != (Change{}) || shownBy(t, k) != cert {
		t.Fatal("not told of once, or taken")
	}
	c.now = noon.Add(day)
	if k.Look() != (Change{Taken: true}) || shownBy(t, k) != next {
		t.Fatal("not taken on its first day")
	}
}

// Keybash starts with a certificate that time alone makes wrong, and says so;
// with any other that browsers would refuse, it does not.
func TestWhatKeybashStartsWith(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*x509.Certificate)
		want   Problem
		says   string
	}{
		"right":        {nil, None, ""},
		"ended":        {func(c *x509.Certificate) { c.NotBefore, c.NotAfter = noon.Add(-day), noon.Add(-time.Hour) }, None, "it has ended"},
		"not yet":      {func(c *x509.Certificate) { c.NotBefore = noon.Add(time.Hour) }, None, "it is not valid yet"},
		"another name": {func(c *x509.Certificate) { c.DNSNames = []string{"vault.lan"} }, OtherName, ""},
	} {
		cert, key := issue(t, p256(t), c.change)
		f, journal := put(t, cert, key), &bytes.Buffer{}
		k, problem := Open(f.cert, f.key, "keybash.lan", nil, (&clock{noon}).read, journal)
		if problem != c.want || (k == nil) != (c.want != None) {
			t.Errorf("%s: %q", name, problem)
		}
		if (journal.Len() == 0) != (c.says == "") || !strings.Contains(journal.String(), c.says) || strings.Count(journal.String(), "\n") > 1 {
			t.Errorf("%s: the journal says %q", name, journal)
		}
	}
	for _, p := range Problems {
		if p.Serves() != (p == Ended || p == NotYet) {
			t.Errorf("starts with %q: %t", p, p.Serves())
		}
	}
}

func TestHowNearItsEndIs(t *testing.T) {
	for _, c := range []struct {
		life, left time.Duration
		want       Nearness
	}{
		{397 * day, 31 * day, Far}, {397 * day, 30 * day, Soon}, {397 * day, 7*day + 1, Soon}, {397 * day, 7 * day, Week}, {397 * day, day, Day}, {397 * day, 1, Day}, {397 * day, 0, Ending}, {397 * day, -day, Ending},
		// Of a life of 47 days, one renewed with a third left never comes near.
		{47 * day, 47 * day / 3, Far}, {47 * day, 47 * day / 4, Soon}, {47 * day, 7 * day, Week},
		// Of six days, only the last day and a half counts.
		{6 * day, 2 * day, Far}, {6 * day, 36 * time.Hour, Week}, {6 * day, day, Day},
		// Of two days, the last half day.
		{2 * day, 13 * time.Hour, Far}, {2 * day, 12 * time.Hour, Day}, {2 * day, 0, Ending},
	} {
		s := State{NotBefore: noon.Add(c.left - c.life), NotAfter: noon.Add(c.left)}
		if got := s.Near(noon); got != c.want {
			t.Errorf("a life of %s with %s left: %d, want %d", c.life, c.left, got, c.want)
		}
	}
}

func TestWhatPeopleAreToldOfIt(t *testing.T) {
	cert, key := issue(t, p256(t), nil)
	f := put(t, cert, key)
	state, _ := open(t, f, &clock{noon}, &bytes.Buffer{}).State()
	if state.Host != "keybash.lan" || state.Issuer != "Example CA" || state.Self || !state.Alone || !strings.HasPrefix(state.Print, "SHA256:") || len(state.Print) != 71 {
		t.Fatalf("told %+v", state)
	}
	// With the one that signed it beside it, it is not alone.
	above, _ := issue(t, p256(t), nil)
	if state, _ := open(t, put(t, cert+above, key), &clock{noon}, &bytes.Buffer{}).State(); state.Alone {
		t.Fatal("a certificate with another beside it is told as alone")
	}
	// A name is another's text: one line, within a bound, and only what prints.
	for text, want := range map[string]string{
		"Example CA": "Example CA", "  two \n lines\t": "two lines", "a\x00b\u202ec": "a b c", "": "",
		strings.Repeat("ə", 200): strings.Repeat("ə", 119) + "…",
	} {
		if got := issuer(&x509.Certificate{Issuer: pkix.Name{CommonName: text}}); got != want {
			t.Errorf("%q reads %q", text, got)
		}
	}
	if got := issuer(&x509.Certificate{Issuer: pkix.Name{Organization: []string{"Example Ltd", "Other"}}}); got != "Example Ltd" {
		t.Errorf("an organization reads %q", got)
	}
	// Signed by itself: the issuer is its own subject.
	signer := p256(t)
	own := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: "keybash.lan"}, DNSNames: []string{"keybash.lan"}, NotBefore: noon.Add(-day), NotAfter: noon.Add(day)}
	der, e := x509.CreateCertificate(rand.Reader, own, own, signer.Public(), signer)
	if e != nil {
		t.Fatal(e)
	}
	leaf, e := x509.ParseCertificate(der)
	if e != nil {
		t.Fatal(e)
	}
	if told := show(held{pair: &tls.Certificate{Certificate: [][]byte{der}}, leaf: leaf}, "keybash.lan").state; !told.Self || told.Alone {
		t.Fatalf("a certificate signed by itself is told as %+v", told)
	}
}

// Whatever the files hold, reading them ends with a whole pair and no problem,
// or with a problem and no pair.
func FuzzAPairIsWholeOrRefused(f *testing.F) {
	cert, key := issue(f, p256(f), nil)
	f.Add([]byte(cert), []byte(key))
	f.Add([]byte(cert+cert), []byte(key))
	f.Add([]byte(key), []byte(cert))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\n\n-----END CERTIFICATE-----\n"), []byte("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n-----END RSA PRIVATE KEY-----\n"))
	f.Fuzz(func(t *testing.T, cert, key []byte) {
		pair, leaf, problem := parsePair(cert, key)
		if (pair != nil) != (problem == None) || (leaf != nil) != (problem == None) {
			t.Fatalf("a pair %t, a certificate %t, a problem %q", pair != nil, leaf != nil, problem)
		}
		if problem != None && problem.Sentence() == "" {
			t.Fatalf("no words for %q", problem)
		}
		if leaf != nil {
			_ = check(leaf, "keybash.lan", noon)
			if strings.ContainsAny(issuer(leaf), "\n\r\x00") || len([]rune(issuer(leaf))) > maxIssuer {
				t.Fatalf("the issuer reads %q", issuer(leaf))
			}
		}
	})
}
