package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/webcert"
	bolt "go.etcd.io/bbolt"
)

// signedFor is the organization's authority: a certificate for a public key,
// for 127.0.0.1 unless names says otherwise, valid until then.
func signedFor(t *testing.T, public crypto.PublicKey, from, until time.Time, names ...string) string {
	t.Helper()
	authority, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Keybash"}, NotBefore: from, NotAfter: until, DNSNames: names, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if len(names) == 0 {
		leaf.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, e := x509.CreateCertificate(rand.Reader, leaf, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example CA"}}, public, authority)
	if e != nil {
		t.Fatal(e)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// ownPair is a pair an administrator has already: its certificate and its key.
func ownPair(t *testing.T, from, until time.Time, names ...string) (string, string) {
	t.Helper()
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	return signedFor(t, key.Public(), from, until, names...), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func pairBody(certificate, key string) string {
	return inputJSON(map[string]string{"certificate": certificate, "key": key})
}

// connect is a connection that begins now: its handshake is a browser's that
// takes whatever it is shown.
func (f *certificateLab) connect() (context.Context, string) {
	f.t.Helper()
	ctx := webcert.Conn(context.Background(), nil)
	here, there := net.Pipe()
	defer func() { _, _ = here.Close(), there.Close() }()
	server := tls.Server(here, &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: f.l.certificate.keeper.Show, SessionTicketsDisabled: true})
	done := make(chan error, 1)
	go func() { done <- server.HandshakeContext(ctx) }()
	client := tls.Client(there, &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}) // #nosec G402 -- what is shown, not who is trusted, is tested.
	if e := client.Handshake(); e != nil {
		f.t.Fatal(e)
	}
	if e := <-done; e != nil {
		f.t.Fatal(e)
	}
	return ctx, certificateText(client.ConnectionState().PeerCertificates[0])
}

func certificateText(c *x509.Certificate) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
}

// shown is the certificate a browser that comes now is shown.
func (f *certificateLab) shown() string { _, text := f.connect(); return text }

// card is what the Installation page is told, which never holds a key.
func cardOf(t *testing.T, w *httptest.ResponseRecorder) webCertificateView {
	t.Helper()
	var v webCertificateView
	if strings.Contains(w.Body.String(), "PRIVATE KEY") || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("the card reads %.200q", w.Body.String())
	}
	return v
}

func (f *certificateLab) card() webCertificateView {
	f.t.Helper()
	return cardOf(f.t, f.alice.expect("GET", "/api/certificate", "", 200))
}

// give puts a pair in place as alice and reports why it is not tried.
func (f *certificateLab) give(certificate, key string) certificateAnswer {
	f.t.Helper()
	w := f.alice.expect("POST", "/api/certificate/replace", pairBody(certificate, key), 200)
	var a certificateAnswer
	if strings.Contains(w.Body.String(), "PRIVATE KEY") || json.Unmarshal(w.Body.Bytes(), &a) != nil || (a.Problem == "") != (a.Print != "" && a.Seconds == 60) {
		f.t.Fatalf("the answer reads %.200q", w.Body.String())
	}
	return a
}

// keep asks as alice's page does, over a connection.
func (f *certificateLab) keep(ctx context.Context, status int) *httptest.ResponseRecorder {
	f.t.Helper()
	f.alice.over = ctx
	defer func() { f.alice.over = nil }()
	return f.alice.expect("POST", "/api/certificate/keep", "{}", status)
}

func (f *certificateLab) record() webCertificateRecord {
	f.t.Helper()
	r, e := f.store.webCertificateNow()
	if e != nil {
		f.t.Fatal("the record does not read")
	}
	return r
}

// beside is the certificate that stands beside the database, "" for none.
func (f *certificateLab) beside() string {
	f.t.Helper()
	text, e := os.ReadFile(filepath.Join(f.store.root.Name(), webCertificateFile))
	if e != nil && !os.IsNotExist(e) {
		f.t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(f.store.root.Name(), webCertificateFile+".new")); !os.IsNotExist(e) {
		f.t.Fatal("a file half written is left")
	}
	return string(text)
}

// restarted is the gateway started again over the same store and files.
func (f *certificateLab) restarted() *certificateLab {
	f.t.Helper()
	_ = f.l.Close()
	next := &certificateLab{adminLab: &adminLab{t: f.t, store: f.store, now: f.now}, files: f.files}
	next.clock.Store(f.clock.Load())
	keeper, problem := webcert.Open(f.files.cert, f.files.key, "127.0.0.1", f.store.WebCertificate(), func() time.Time { return time.Unix(0, next.clock.Load()) }, io.Discard)
	if problem != webcert.None {
		f.t.Fatalf("the gateway does not start: %s", problem)
	}
	l, e := NewPersistent("https://127.0.0.1:8443", f.store, WebCertificate(keeper))
	if e != nil {
		f.t.Fatal("the gateway does not start")
	}
	f.t.Cleanup(func() { _ = l.Close() })
	l.mu.Lock()
	l.now = func() time.Time { return next.now }
	l.mu.Unlock()
	next.l = l
	return next
}

// The way most take: a key made here, the authority's answer to its request,
// and the certificate in use once the administrator's own browser took it.
func TestACertificateIsAskedForAndPutInPlace(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	before := f.shown()
	v := cardOf(t, f.alice.expect("POST", "/api/certificate/request", `{"key":"rsa"}`, 200))
	if v.Request == nil || v.Request.Kind != "rsa" || v.Request.Made != f.now.Unix() || v.Page || v.Trying != 0 {
		t.Fatalf("the card says %+v", v)
	}
	block, _ := pem.Decode([]byte(v.Request.Text))
	if block == nil {
		t.Fatal("no request")
	}
	request, e := x509.ParseCertificateRequest(block.Bytes)
	if e != nil || request.CheckSignature() != nil || len(request.IPAddresses) != 1 || request.IPAddresses[0].String() != "127.0.0.1" {
		t.Fatalf("the request is not for this address: %v", e)
	}
	if again := f.card(); again.Request == nil || *again.Request != *v.Request {
		t.Fatal("the request does not wait on the card")
	}
	f.alice.expect("POST", "/api/certificate/request", `{"key":"ecdsa"}`, 409)
	if kept := f.record().Request; kept == nil || kept.Text != v.Request.Text || f.shown() != before {
		t.Fatal("a second request took the first one's place")
	}

	answer := signedFor(t, request.PublicKey, f.now.Add(-time.Hour), f.now.Add(300*aDay))
	old, _ := f.connect()
	if a := f.give(answer, ""); a.Problem != "" {
		t.Fatalf("not tried: %s", a.Problem)
	}
	if f.shown() != answer {
		t.Fatal("browsers are not shown it")
	}
	if r := f.record(); r.Trial == nil || r.Pair != nil || r.Request == nil {
		t.Fatal("what is only tried is kept as in use")
	}
	if v := f.card(); v.Trying != f.now.Add(time.Minute).Unix() || !v.Page {
		t.Fatalf("while it is tried the card says %+v", v)
	}
	// A connection from before it proves nothing, and is not used again.
	for _, ctx := range []context.Context{old, nil} {
		if w := f.keep(ctx, 409); w.Header().Get("Connection") != "close" {
			t.Fatal("the browser is not asked for a new connection")
		}
	}
	f.after(59 * time.Second)
	if f.shown() != answer {
		t.Fatal("the trial ended early")
	}
	now, _ := f.connect()
	if v := cardOf(t, f.keep(now, 200)); !v.Page || v.Trying != 0 || v.Request != nil || v.Until != f.now.Add(300*aDay-59*time.Second).Unix() {
		t.Fatalf("once it is kept the card says %+v", v)
	}
	f.keep(now, 410)
	if r := f.record(); r.Trial != nil || r.Request != nil || r.Pair == nil || r.Pair.Pair.Certificate != answer {
		t.Fatal("the pair is not kept, or what it came from is")
	}
	if f.beside() != "" {
		t.Fatal("a certificate stood beside the database while it was only tried")
	}
	f.after(0)
	if f.beside() != answer {
		t.Fatal("an upgrade would not see that Keybash has a certificate")
	}
	f.after(2 * time.Minute)
	if got := f.said(); f.shown() != answer || got != "asked rsa by alice, replaced 7200h request by alice" {
		t.Fatalf("Activity says %q", got)
	}
	// The files on the server are older: a restart does not bring them back.
	if next := f.restarted(); next.shown() != answer || next.record().Pair == nil {
		t.Fatal("a restart went back to the server's files")
	}
}

// Nobody is locked out by a certificate the administrator's browser does not
// take: within the minute the one from before is back.
func TestACertificateNoBrowserTakesIsUndone(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	before := f.shown()
	first, firstKey := ownPair(t, f.now.Add(-time.Hour), f.now.Add(200*aDay))
	second, secondKey := ownPair(t, f.now.Add(-time.Hour), f.now.Add(100*aDay))
	f.give(first, firstKey)
	f.alice.expect("POST", "/api/certificate/replace", pairBody(second, secondKey), 409)
	f.after(59 * time.Second)
	if f.shown() != first {
		t.Fatal("the trial ended early")
	}
	f.after(time.Second)
	if f.shown() != before {
		t.Fatal("the certificate from before did not come back")
	}
	if r := f.record(); r != (webCertificateRecord{}) {
		t.Fatal("a pair nobody took is kept")
	}
	if f.store.view(func(tx *bolt.Tx) error {
		if tx.Bucket(installationBucket).Get(webCertificateKey) != nil {
			return errRefused
		}
		return nil
	}) != nil {
		t.Fatal("a record with nothing in it stays")
	}
	now, _ := f.connect()
	f.keep(now, 410)
	if v := f.card(); v.Page || v.Trying != 0 {
		t.Fatalf("the card says %+v", v)
	}
	if got := f.said(); got != "replaced 4800h own by alice, undone" {
		t.Fatalf("Activity says %q", got)
	}

	// A gateway stopped in the middle goes back too, and says so.
	f.give(second, secondKey)
	next := f.restarted()
	if next.shown() != before {
		t.Fatal("a restart kept a pair no browser had taken")
	}
	next.after(0)
	if r := next.record(); r != (webCertificateRecord{}) {
		t.Fatal("a pair nobody took is kept after a restart")
	}
	if got := next.said(); got != "replaced 4800h own by alice, undone, replaced 2400h own by alice, undone" {
		t.Fatalf("Activity says %q", got)
	}
}

// Whoever replaces it is an administrator who proved a factor just now, and it
// is their sign-in whose browser has to take it.
func TestWhoMayReplaceTheCertificate(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	certificate, key := ownPair(t, f.now.Add(-time.Hour), f.now.Add(200*aDay))
	changes := map[string]string{"request": `{"key":"ecdsa"}`, "forget": "{}", "replace": pairBody(certificate, key), "keep": "{}"}
	for name, role := range map[string]string{"bob": "", "carol": roleApprover, "dave": roleAuditor} {
		c, _ := f.person(name, role)
		for path, body := range changes {
			c.expect("POST", "/api/certificate/"+path, body, 403)
		}
	}
	nobody := &custodyClient{t: t, l: f.l}
	for path, body := range changes {
		nobody.expect("POST", "/api/certificate/"+path, body, 401)
		f.alice.expect("GET", "/api/certificate/"+path, "", 404)
	}
	erin, _ := f.person("erin", roleAdmin)
	f.advance(11 * time.Minute)
	for path, body := range changes {
		if path != "keep" {
			f.alice.expect("POST", "/api/certificate/"+path, body, 428)
		}
	}
	if f.record() != (webCertificateRecord{}) || f.said() != "" {
		t.Fatalf("something changed: %q", f.said())
	}
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.give(certificate, key)
	now, _ := f.connect()
	erin.over = now
	erin.expect("POST", "/api/certificate/keep", "{}", 403)
	if f.record().Trial == nil {
		t.Fatal("another administrator's browser spoke for the one who gave it")
	}
	f.keep(now, 200)

	// Somebody whose role was taken away meanwhile changes nothing either.
	_, bob := f.person("frank", roleUser)
	if _, e := f.store.setWebCertificate(bob.ID, nil, func(record *webCertificateRecord) error { record.Pair = nil; return nil }); e != errNotAdmin || f.record().Pair == nil {
		t.Fatalf("a change by somebody who is no administrator: %v", e)
	}
	// They count against the limit of an administrator's changes.
	for range userAttempts {
		f.alice.call("POST", "/api/certificate/forget", "{}")
	}
	for path, body := range changes {
		if path != "keep" {
			f.alice.expect("POST", "/api/certificate/"+path, body, 429)
		}
	}

	// A copy with no certificate of its own, as a lab, has none to replace.
	plain := adminFixture(t)
	for path, body := range changes {
		plain.alice.expect("POST", "/api/certificate/"+path, body, 404)
	}
}

// What would lock people out is refused at once, in a word the page knows, and
// what is no input at all as such; nothing is shown, kept or recorded.
func TestWhyAPairFromThePageIsNotTried(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	before := f.shown()
	from, until := f.now.Add(-time.Hour), f.now.Add(200*aDay)
	certificate, key := ownPair(t, from, until)
	other, otherKey := ownPair(t, from, until)
	foreign, foreignKey := ownPair(t, from, until, "vault.lan")
	ended, endedKey := ownPair(t, f.now.Add(-9*aDay), f.now.Add(-aDay))
	later, laterKey := ownPair(t, f.now.Add(aDay), until)
	for name, c := range map[string]struct {
		certificate, key string
		want             webcert.Problem
	}{
		"another's key":   {certificate, otherKey, webcert.Mismatch},
		"another address": {foreign, foreignKey, webcert.OtherName},
		"ended":           {ended, endedKey, webcert.Ended},
		"not yet":         {later, laterKey, webcert.NotYet},
		"no certificate":  {"hello", key, webcert.Garbled},
		"no key":          {certificate, "hello", webcert.Garbled},
	} {
		if got := f.give(c.certificate, c.key).Problem; got != string(c.want) {
			t.Errorf("%s: %q", name, got)
		}
	}
	for name, body := range map[string]string{
		"not JSON": "certificate", "a field missing": inputJSON(map[string]string{"certificate": certificate}), "one too many": `{"certificate":"","key":"","name":""}`,
		"too long": pairBody(certificate+strings.Repeat("\n", 200*1024), key),
	} {
		if f.alice.call("POST", "/api/certificate/replace", body).Code != 400 {
			t.Errorf("%s was taken", name)
		}
	}
	// With no key, it is for the request; with no request, for nothing.
	f.alice.expect("POST", "/api/certificate/replace", pairBody(certificate, ""), 409)
	for _, body := range []string{`{"key":"dsa"}`, `{"key":""}`, "{}", ""} {
		f.alice.expect("POST", "/api/certificate/request", body, 400)
	}
	f.alice.expect("POST", "/api/certificate/request", `{"key":"ecdsa"}`, 200)
	if got := f.give(other, "").Problem; got != string(webcert.Mismatch) {
		t.Errorf("a certificate that does not answer the request: %q", got)
	}
	if f.shown() != before || f.record().Trial != nil || f.said() != "asked ecdsa by alice" {
		t.Fatalf("something changed: %q", f.said())
	}
}

// Files put on the server after a pair from a page take its place, and its key
// is forgotten.
func TestNewerFilesTakeThePagesPlace(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	certificate, key := ownPair(t, f.now.Add(-time.Hour), f.now.Add(200*aDay))
	f.give(certificate, key)
	now, _ := f.connect()
	f.keep(now, 200)
	f.files.put("127.0.0.1", f.now.Add(-time.Hour), f.now.Add(300*aDay))
	f.after(time.Minute)
	if f.shown() == certificate || f.card().Page || f.record() != (webCertificateRecord{}) || f.beside() != "" {
		t.Fatal("the newer files were not taken, or the page's pair was kept")
	}
	if got := f.said(); got != "replaced 4800h own by alice, taken 7200h" {
		t.Fatalf("Activity says %q", got)
	}
	// Files that are gone are no news while a pair from a page is in use, and
	// wrong ones do not stop a restart.
	f.give(certificate, key)
	now, _ = f.connect()
	f.keep(now, 200)
	if os.WriteFile(f.files.cert, []byte("?"), 0o600) != nil {
		t.Fatal("fixture write failed")
	}
	next := f.restarted()
	if next.after(0); next.shown() != certificate || next.record().Pair == nil || next.beside() != certificate {
		t.Fatal("a wrong file stopped the start, or took the page's pair with it")
	}
	// Right ones put there while Keybash was stopped are newer too.
	next.files.put("127.0.0.1", f.now.Add(-time.Hour), f.now.Add(100*aDay))
	last := next.restarted()
	if last.after(0); last.shown() == certificate || last.record() != (webCertificateRecord{}) || last.beside() != "" {
		t.Fatal("files put there before the start did not take the page's place")
	}
	if got := last.said(); got != "replaced 4800h own by alice, taken 7200h, replaced 4800h own by alice, taken 2400h" {
		t.Fatalf("Activity says %q", got)
	}
}

// An administrator locked everybody else out with a certificate that only
// their own browser takes. Root writes the server's files again, as they are.
func TestTheServersOwnFilesAreTheWayBack(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	own := f.shown()
	certificate, key := ownPair(t, f.now.Add(-time.Hour), f.now.Add(200*aDay))
	f.give(certificate, key)
	now, _ := f.connect()
	f.keep(now, 200)
	if f.after(time.Minute); f.shown() != certificate || f.record().Pair == nil {
		t.Fatal("the pair from the page did not stay")
	}
	touched := time.Now().Add(-aDay)
	if os.Chtimes(f.files.cert, touched, touched) != nil {
		t.Fatal("not touched")
	}
	if f.after(time.Minute); f.shown() != own || f.card().Page || f.record() != (webCertificateRecord{}) || f.beside() != "" {
		t.Fatal("the server's own files were not taken")
	}
	if got := f.said(); got != "replaced 4800h own by alice, taken 1440h" {
		t.Fatalf("Activity says %q", got)
	}
}

// What waited to be written of an older pair takes no newer one with it.
func TestAnOlderPairsEndTakesNoNewerOne(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	for i, days := range []time.Duration{200, 100} {
		certificate, key := ownPair(t, f.now.Add(-time.Hour), f.now.Add(days*aDay))
		f.give(certificate, key)
		now, _ := f.connect()
		f.keep(now, 200)
		if i == 0 {
			f.l.mu.Lock()
			f.l.filesTakenLocked(f.now.Add(60 * aDay).Unix())
			f.l.undoCertificateLocked("an older one's")
			f.l.mu.Unlock()
		} else if f.after(time.Minute); f.record().Pair == nil || f.beside() != certificate {
			t.Fatal("the newer pair went with the older one's end")
		}
	}
	// The same of one that was tried when the store would not take its end.
	certificate, key := ownPair(t, f.now.Add(-time.Hour), f.now.Add(50*aDay))
	f.give(certificate, key)
	f.l.mu.Lock()
	f.l.undoCertificateLocked("an older one's")
	owed := f.l.certificate.owed
	f.l.mu.Unlock()
	if len(owed) != 1 || owed[0].write(f.store) != nil || f.record().Trial == nil {
		t.Fatal("the trial's record went with an older one's end")
	}
}

// A request is deleted with its key, and only when nothing leans on it.
func TestARequestIsDeletedWithItsKey(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	f.alice.expect("POST", "/api/certificate/forget", "{}", 409)
	f.alice.expect("POST", "/api/certificate/request", `{"key":"ecdsa"}`, 200)
	certificate, key := ownPair(t, f.now.Add(-time.Hour), f.now.Add(200*aDay))
	f.give(certificate, key)
	f.alice.expect("POST", "/api/certificate/forget", "{}", 409)
	now, _ := f.connect()
	// A pair that did not come from the request leaves it waiting.
	if v := cardOf(t, f.keep(now, 200)); v.Request == nil || !v.Page {
		t.Fatalf("the card says %+v", v)
	}
	sealed := storedIn(t, f.store, installationBucket)
	if v := cardOf(t, f.alice.expect("POST", "/api/certificate/forget", "{}", 200)); v.Request != nil || f.record().Request != nil || f.record().Pair == nil {
		t.Fatal("the request stayed, or the pair in use went")
	}
	for _, v := range sealed {
		if !holds(storedIn(t, f.store, installationBucket), v) && bytes.Contains(databaseFile(t, f.store.root.Name()), v) {
			t.Fatal("the key that was deleted is still in the file")
		}
	}
	if got := f.said(); got != "asked ecdsa by alice, replaced 4800h own by alice, dropped by alice" {
		t.Fatalf("Activity says %q", got)
	}
	f.alice.expect("POST", "/api/certificate/request", `{"key":"ecdsa"}`, 200)
}

// Making a key takes a moment, and the sign-in that asked can end in it.
func TestARequestOfASignInThatEndedIsNotKept(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	for try := 0; ; try++ {
		answered := make(chan int, 1)
		go func() { answered <- f.alice.call("POST", "/api/certificate/request", `{"key":"rsa"}`).Code }()
		status := 0
		for caught := false; status == 0; {
			select {
			case status = <-answered:
				if caught {
					if status != 428 || f.record() != (webCertificateRecord{}) || f.said() != "" {
						t.Fatalf("answered %d; Activity says %q", status, f.said())
					}
					return
				}
			default:
				f.l.mu.Lock()
				if f.l.certificate.making && !caught {
					caught = true
					f.now = f.now.Add(freshProof)
				}
				f.l.mu.Unlock()
			}
		}
		if status != 200 || try == 10 {
			t.Fatalf("the moment was not caught: %d", status)
		}
		f.alice.expect("POST", "/api/certificate/forget", "{}", 200)
	}
}

// Whatever is written reads back: a record at its longest, and no longer one.
func TestTheLongestCertificateRecordReadsBack(t *testing.T) {
	s, _, _ := bootstrapped(t)
	line := func(n int) string { return strings.Repeat(strings.Repeat("A", 64)+"\n", n/65+1)[:n] }
	kept := webcert.Kept{Pair: webcert.Pair{Certificate: line(24 << 10), Key: line(8 << 10)}, Files: strings.Repeat("f", 64)}
	longest := webCertificateRecord{Request: &webCertificateRequest{Kind: webcert.RSA, Text: line(8 << 10), Key: line(8 << 10), Made: time.Now().Unix()}, Pair: &kept, Trial: &kept}
	set := func(r webCertificateRecord) error {
		_, e := s.setWebCertificate("", nil, func(record *webCertificateRecord) error { *record = r; return nil })
		return e
	}
	if e := set(longest); e != nil {
		t.Fatal("a record at its longest is refused")
	}
	if r, e := s.webCertificateNow(); e != nil || r.Request == nil || *r.Request != *longest.Request || r.Pair == nil || *r.Pair != kept || r.Trial == nil || *r.Trial != kept {
		t.Fatal("a record at its longest does not read back")
	}
	over := []webCertificateRecord{longest, longest, longest, longest}
	over[0].Pair = &webcert.Kept{Pair: webcert.Pair{Certificate: line(24<<10 + 1), Key: "k"}}
	over[1].Trial = &webcert.Kept{Pair: webcert.Pair{Certificate: "c", Key: line(8<<10 + 1)}}
	over[2].Request = &webCertificateRequest{Kind: webcert.RSA, Text: line(8<<10 + 1), Key: "k", Made: 1}
	over[3].Pair = &webcert.Kept{Pair: webcert.Pair{Certificate: line(24 << 10), Key: line(8 << 10)}, Files: line(10 << 10)}
	for i, r := range over {
		if set(r) == nil {
			t.Errorf("a record too long was written (%d)", i)
		}
	}
	if r, e := s.webCertificateNow(); e != nil || r.Pair == nil || *r.Pair != kept {
		t.Fatal("a refused write changed the record")
	}
}

// The record is checked like every record, and one that does not read leaves
// Keybash with the server's files and with everything it has to say.
func TestTheCertificatesRecordIsCheckedLikeEveryRecord(t *testing.T) {
	f := certificateFixture(t, 90*aDay, 60*aDay)
	f.after(0)
	before := f.shown()
	verify := func() error {
		return f.store.view(func(tx *bolt.Tx) error { _, e := f.store.verifyAll(tx); return e })
	}
	f.alice.expect("POST", "/api/certificate/request", `{"key":"ecdsa"}`, 200)
	certificate, key := ownPair(t, f.now.Add(-time.Hour), f.now.Add(200*aDay))
	f.give(certificate, key)
	now, _ := f.connect()
	f.keep(now, 200)
	if e := verify(); e != nil {
		t.Fatalf("a store with the record does not verify: %v", e)
	}
	if f.store.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(installationBucket)
		sealed := slices.Clone(b.Get(webCertificateKey))
		sealed[len(sealed)/2] ^= 1
		return b.Put(webCertificateKey, sealed)
	}) != nil {
		t.Fatal("fixture write failed")
	}
	if verify() == nil || f.store.WebCertificate() != nil {
		t.Fatal("a tampered record reads")
	}
	f.alice.expect("POST", "/api/certificate/forget", "{}", 503)
	f.alice.expect("POST", "/api/certificate/replace", pairBody(ownPair(t, f.now.Add(-time.Hour), f.now.Add(200*aDay))), 503)
	if f.shown() != certificate {
		t.Fatal("the pair in use went with its record, or one that was not recorded is shown")
	}
	next := f.restarted()
	if next.shown() != before {
		t.Fatal("the server's files are not in use")
	}
	next.after(0)
	next.files.put("127.0.0.1", next.now.Add(-time.Hour), next.now.Add(300*aDay))
	next.after(time.Minute)
	next.l.mu.Lock()
	owed := len(next.l.certificate.owed)
	next.l.mu.Unlock()
	if got := next.said(); owed != 0 || !strings.HasSuffix(got, ", taken 7200h") {
		t.Fatalf("%d entries wait; Activity says %q", owed, got)
	}
	if http.StatusConflict != certificateRefusal(errUnchanged) || certificateRefusal(errNotAdmin) != 403 || certificateRefusal(errRefused) != 503 {
		t.Fatal("a refusal is told as another")
	}
}
