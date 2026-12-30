package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/webcert"
	"github.com/denyfirst/keybash/web"
)

// certificateFiles are the two files on the server a test puts pairs into.
type certificateFiles struct {
	t         *testing.T
	cert, key string
}

func newCertificateFiles(t *testing.T) certificateFiles {
	dir := t.TempDir()
	return certificateFiles{t, filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")}
}

// put writes a pair for host, an address or a name, valid from one moment to
// another.
func (f certificateFiles) put(host string, from, until time.Time) {
	f.t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		f.t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Keybash gateway"}, NotBefore: from, NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if ip := net.ParseIP(host); ip != nil {
		leaf.IPAddresses = []net.IP{ip}
	} else {
		leaf.DNSNames = []string{host}
	}
	parent := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example CA"}}
	der, e := x509.CreateCertificate(rand.Reader, leaf, parent, key.Public(), key)
	if e != nil {
		f.t.Fatal(e)
	}
	pkcs8, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		f.t.Fatal(e)
	}
	if os.WriteFile(f.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600) != nil ||
		os.WriteFile(f.key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600) != nil {
		f.t.Fatal("the pair was not written")
	}
}

// certificateLab is an administrator's lab whose own certificate comes from
// files.
type certificateLab struct {
	*adminLab
	files certificateFiles
	// The keeper reads the clock with none of the lab's locks held.
	clock atomic.Int64
}

func certificateFixture(t *testing.T, life, left time.Duration) *certificateLab {
	t.Helper()
	f := &certificateLab{adminLab: adminFixture(t), files: newCertificateFiles(t)}
	f.clock.Store(f.now.UnixNano())
	f.files.put("127.0.0.1", f.now.Add(left-life), f.now.Add(left))
	keeper, problem := webcert.Open(f.files.cert, f.files.key, "127.0.0.1", nil, func() time.Time { return time.Unix(0, f.clock.Load()) }, io.Discard)
	if problem != webcert.None {
		t.Fatalf("the fixture's pair was refused: %s", problem)
	}
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	if WebCertificate(keeper)(f.l) != nil || WebCertificate(keeper)(f.l) == nil || WebCertificate(nil)(&Lab{}) == nil {
		t.Fatal("WebCertificate is not set exactly once")
	}
	return f
}

// after moves the clock on by d and waits for the look that is due then.
func (f *certificateLab) after(d time.Duration) {
	f.t.Helper()
	f.advance(d)
	f.clock.Add(int64(d))
	f.l.mu.Lock()
	f.l.everySecondLocked()
	f.l.mu.Unlock()
	for until := time.Now().Add(5 * time.Second); time.Now().Before(until); time.Sleep(2 * time.Millisecond) {
		f.l.mu.Lock()
		looking := f.l.certificate.looking
		f.l.mu.Unlock()
		if !looking {
			return
		}
	}
	f.t.Fatal("the look did not end")
}

// said is what Activity holds of the certificate, oldest first, each entry as
// its kind and its one detail.
func (f *certificateLab) said() string {
	f.t.Helper()
	kinds := map[string]bool{}
	for _, kind := range activityGroups["certificate"] {
		kinds[kind] = true
	}
	var out []string
	for _, e := range entries(f.t, f.store, activityFilter{Kinds: kinds}) {
		words := []string{strings.TrimPrefix(e.Kind, "web-certificate-")}
		if until, e := strconv.ParseInt(e.Detail["until"], 10, 64); e == nil {
			words = append(words, strconv.FormatInt(int64(time.Unix(until, 0).Sub(f.now.Truncate(time.Second)).Round(time.Hour)/time.Hour), 10)+"h")
		}
		for _, name := range []string{"why", "key", "way"} {
			if e.Detail[name] != "" {
				words = append(words, e.Detail[name])
			}
		}
		if e.ActorName != "" {
			words = append(words, "by "+e.ActorName)
		}
		out = append([]string{strings.Join(words, " ")}, out...)
	}
	return strings.Join(out, ", ")
}

func (f *certificateLab) notice() string {
	f.l.mu.Lock()
	defer f.l.mu.Unlock()
	if n := f.l.certificateNoticeLocked(); n != nil {
		return n.State
	}
	return ""
}

const aDay = 24 * time.Hour

// New files are taken while Keybash runs: the session that was open stays, and
// Activity says until when the new one is valid.
func TestANewCertificateIsTakenWhileKeybashRuns(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0) // the start itself, when they were read just now
	f.after(time.Minute)
	if got := f.said(); got != "" || f.notice() != "" {
		t.Fatalf("nothing happened, and Activity says %q", got)
	}
	f.files.put("127.0.0.1", f.now.Add(-time.Hour), f.now.Add(200*aDay+time.Minute))
	f.after(30 * time.Second)
	if got := f.said(); got != "" {
		t.Fatalf("looked before a minute was over: %q", got)
	}
	f.after(30 * time.Second)
	if got := f.said(); got != "taken 4800h" {
		t.Fatalf("Activity says %q", got)
	}
	f.alice.session("ready")
	var v webCertificateView
	if json.Unmarshal(f.alice.expect("GET", "/api/certificate", "", 200).Body.Bytes(), &v) != nil || !v.Available || v.State != "current" || v.Refused != "" ||
		v.Host != "127.0.0.1" || v.Issuer != "Example CA" || v.Self || !v.Alone || v.Until-v.Now != int64((200*aDay).Seconds()) || !strings.HasPrefix(v.Print, "SHA256:") {
		t.Fatalf("the page is told %+v", v)
	}
}

// Files that are not right are told of, once, and the page says why.
func TestARefusedCertificateIsToldOf(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	f.files.put("vault.lan", f.now.Add(-time.Hour), f.now.Add(200*aDay))
	f.after(time.Minute)
	if got := f.said(); got != "" {
		t.Fatalf("told at the first look, when the files may be half copied: %q", got)
	}
	for range 3 {
		f.after(time.Minute)
	}
	if got := f.said(); got != "refused other-name" || f.notice() != "refused" {
		t.Fatalf("Activity says %q, the pages %q", got, f.notice())
	}
	var v webCertificateView
	if json.Unmarshal(f.alice.expect("GET", "/api/certificate", "", 200).Body.Bytes(), &v) != nil || v.State != "current" || v.Refused != "other-name" {
		t.Fatalf("the page is told %+v", v)
	}
	f.files.put("127.0.0.1", f.now.Add(-time.Hour), f.now.Add(200*aDay+time.Minute))
	f.after(time.Minute)
	if got := f.said(); got != "refused other-name, taken 4800h" || f.notice() != "" {
		t.Fatalf("after the right files Activity says %q, the pages %q", got, f.notice())
	}
}

// The end is told of a month, a week and a day ahead, and when it comes: each
// once, however often the gateway looks. A new certificate begins anew.
func TestTheEndIsToldOfInGoodTime(t *testing.T) {
	f := certificateFixture(t, 397*aDay, 31*aDay)
	step := func(d time.Duration, said, notice string) {
		t.Helper()
		f.after(d)
		f.after(time.Minute)
		f.after(time.Minute)
		if got := f.said(); got != said || f.notice() != notice {
			t.Fatalf("Activity says %q, want %q; the pages %q, want %q", got, said, f.notice(), notice)
		}
	}
	step(0, "", "")
	step(aDay, "ends 720h", "soon")
	step(22*aDay, "ends 192h", "soon")
	step(aDay, "ends 168h, ends 168h", "soon")
	step(6*aDay, "ends 24h, ends 24h, ends 24h", "soon")
	step(aDay, "ends 0h, ends 0h, ends 0h, ended 0h", "ended")
	step(3*aDay, "ends -72h, ends -72h, ends -72h, ended -72h", "ended")
	// Replaced on its server, it is as good as new.
	f.files.put("127.0.0.1", f.now.Add(-aDay), f.now.Add(30*aDay))
	step(time.Minute, "ends -72h, ends -72h, ends -72h, ended -72h, taken 720h", "")
	// And its own end is told of when it comes near.
	step(24*aDay, "ends -648h, ends -648h, ends -648h, ended -648h, taken 144h, ends 144h", "soon")
}

// A start with a certificate that has ended, or ends soon, says so once.
func TestAStartNearTheEndSaysSo(t *testing.T) {
	for left, want := range map[time.Duration]string{-aDay: "ended -24h", 3 * aDay: "ends 72h", 40 * aDay: ""} {
		f := certificateFixture(t, 397*aDay, left)
		f.after(0)
		f.after(time.Minute)
		f.after(time.Minute)
		if got := f.said(); got != want {
			t.Errorf("with %s left Activity says %q, want %q", left, got, want)
		}
	}
}

// A certificate that browsers refuse already is said before new files that
// were not taken, whether its time is over or has not come.
func TestWhatBrowsersRefuseIsSaidFirst(t *testing.T) {
	for state, c := range map[string]struct{ life, left time.Duration }{
		"ended":   {90 * aDay, -aDay},
		"not-yet": {90 * aDay, 95 * aDay},
	} {
		f := certificateFixture(t, c.life, c.left)
		f.after(0)
		f.files.put("vault.lan", f.now.Add(-time.Hour), f.now.Add(200*aDay))
		f.after(time.Minute)
		f.after(time.Minute)
		if got := f.said(); !strings.HasSuffix(got, "refused other-name") || f.notice() != state {
			t.Errorf("%s: Activity says %q, the pages %q", state, got, f.notice())
		}
	}
}

// What the store would not take is written at the next look.
func TestWhatCouldNotBeRecordedWaits(t *testing.T) {
	f := certificateFixture(t, 397*aDay, 3*aDay)
	f.after(0)
	f.l.mu.Lock()
	f.l.certificateSeenLocked(webcert.Change{Refused: webcert.Mismatch})
	owed := len(f.l.certificate.owed)
	f.l.mu.Unlock()
	if owed != 2 || f.said() != "" {
		t.Fatalf("%d entries wait; Activity says %q", owed, f.said())
	}
	f.after(time.Minute)
	if got := f.said(); got != "refused mismatch, ends 72h" {
		t.Fatalf("Activity says %q", got)
	}
	f.after(time.Minute)
	if got := f.said(); got != "refused mismatch, ends 72h" {
		t.Fatalf("written twice: %q", got)
	}
}

// Administrators alone are told of the certificate, on its page and above
// every other.
func TestTheCertificateIsForAdministrators(t *testing.T) {
	f := certificateFixture(t, 397*aDay, 20*aDay)
	told := func(c *custodyClient) bool {
		t.Helper()
		return strings.Contains(c.expect("GET", "/api/session", "", 200).Body.String(), `"certificate":{"state":"soon","until":`)
	}
	if !told(f.alice) {
		t.Fatal("an administrator is not told that the certificate ends soon")
	}
	for name, role := range map[string]string{"bob": "", "carol": roleApprover, "dave": roleAuditor} {
		c, _ := f.person(name, role)
		c.expect("GET", "/api/certificate", "", 403)
		if strings.Contains(c.expect("GET", "/api/session", "", 200).Body.String(), "certificate") {
			t.Errorf("%s (%q) is told of the certificate", name, role)
		}
	}
	f.alice.expect("GET", "/api/certificate/other", "", 404)
	f.alice.expect("POST", "/api/certificate", "{}", 404)
	(&custodyClient{t: t, l: f.l}).expect("GET", "/api/certificate", "", 401)
	// A copy with no files of its own, as a lab, has nothing to show.
	plain := adminFixture(t)
	var v webCertificateView
	if json.Unmarshal(plain.alice.expect("GET", "/api/certificate", "", 200).Body.Bytes(), &v) != nil || v != (webCertificateView{}) {
		t.Fatalf("a copy without a certificate says %+v", v)
	}
	if strings.Contains(plain.alice.expect("GET", "/api/session", "", 200).Body.String(), "certificate") {
		t.Fatal("a copy without a certificate tells of one")
	}
}

// The page has words for every reason a certificate is refused for, and for no
// other: it takes no answer with a word it does not know.
func TestThePageKnowsEveryReasonACertificateIsRefused(t *testing.T) {
	module, e := web.Assets.ReadFile("custody.mjs")
	if e != nil {
		t.Fatal(e)
	}
	_, rest, found := strings.Cut(string(module), "const certificateWhy = {")
	words, _, ended := strings.Cut(rest, "\n};")
	if !found || !ended {
		t.Fatal("the page's reasons are not where this test looks")
	}
	for _, p := range webcert.Problems {
		if !strings.Contains(words, " "+string(p)+": '") && !strings.Contains(words, "'"+string(p)+"': '") {
			t.Errorf("the page has no words for %q", p)
		}
	}
	if n := strings.Count(words, ": '"); n != len(webcert.Problems) {
		t.Errorf("the page has %d reasons, want %d", n, len(webcert.Problems))
	}
}
