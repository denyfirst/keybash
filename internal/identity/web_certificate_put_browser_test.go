//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/webcert"
)

// browserAuthority signs as an organization's does: by a certificate between
// its root and Keybash's. The browser of the test knows that one alone, so it
// takes a certificate given together with it, and none given without.
type browserAuthority struct {
	t      *testing.T
	key    *ecdsa.PrivateKey
	cert   *x509.Certificate
	serial atomic.Int64
}

func newBrowserAuthority(t *testing.T, from, until time.Time) *browserAuthority {
	t.Helper()
	a := &browserAuthority{t: t}
	root, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e == nil {
		a.key, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if e != nil {
		t.Fatal(e)
	}
	der, e := x509.CreateCertificate(rand.Reader,
		&x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "Example Issuing CA"}, NotBefore: from, NotAfter: until, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign},
		&x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Example Root CA"}}, a.key.Public(), root)
	if e == nil {
		a.cert, e = x509.ParseCertificate(der)
	}
	if e != nil {
		t.Fatal(e)
	}
	return a
}

func (a *browserAuthority) sign(public crypto.PublicKey, from, until time.Time) (string, error) {
	der, e := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(100 + a.serial.Add(1)), Subject: pkix.Name{CommonName: "127.0.0.1"}, NotBefore: from, NotAfter: until,
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, a.cert, public, a.key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), e
}

func publicKeyPrint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

// TestBrowserReplaceCertificate drives an administrator who replaces Keybash's
// own certificate on Installation (ADR 0037, part 2), over a server that shows
// it: a request and its answer, one the browser does not take, and a pair with
// its own key. The driver has the authority sign, and moves the gateway's
// clock on, by controls that exist only in this file.
func TestBrowserReplaceCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = listener.Close() }()
	origin := "https://" + listener.Addr().String()
	control, e := token()
	if e != nil {
		t.Fatal("fixture entropy failed")
	}
	start := time.Now().Truncate(time.Second)
	var now atomic.Int64
	now.Store(start.Unix())
	clock := func() time.Time { return time.Unix(now.Load(), 0) }
	files := newCertificateFiles(t)
	files.put("127.0.0.1", start.Add(-80*aDay), start.Add(10*aDay))
	keeper, problem := webcert.Open(files.cert, files.key, "127.0.0.1", store.WebCertificate(), clock, io.Discard)
	if problem != webcert.None {
		t.Fatalf("the gateway would not start: %s", problem)
	}
	authority := newBrowserAuthority(t, start.Add(-900*aDay), start.Add(900*aDay))
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{catalogSSHFixture(t)}, echoSSHWorker{}, nil, sessionlimits.Default(), TargetNetworks(serverNetworks, serverProtected))
	if e != nil {
		t.Fatal("certificate browser fixture refused")
	}
	defer l.Close()
	l.mu.Lock()
	l.now = clock
	e = WebCertificate(keeper)(l)
	l.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	first, e := tls.LoadX509KeyPair(files.cert, files.key)
	if e != nil {
		t.Fatal(e)
	}
	known := x509.NewCertPool()
	known.AddCert(first.Leaf)
	known.AddCert(authority.cert)
	controls := map[string]func([]byte) (any, error){
		// The authority answers a request, or signs for a key made elsewhere.
		"sign": func(request []byte) (any, error) {
			block, _ := pem.Decode(request)
			if block == nil {
				return nil, errRefused
			}
			asked, e := x509.ParseCertificateRequest(block.Bytes)
			if e != nil || asked.CheckSignature() != nil {
				return nil, errRefused
			}
			return authority.sign(asked.PublicKey, start.Add(-aDay), start.Add(365*aDay))
		},
		"pair": func([]byte) (any, error) {
			key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if e != nil {
				return nil, e
			}
			der, e := x509.MarshalPKCS8PrivateKey(key)
			if e != nil {
				return nil, e
			}
			certificate, e := authority.sign(key.Public(), start.Add(-aDay), start.Add(200*aDay))
			return []string{certificate, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))}, e
		},
		// What a newcomer who knows what the browser knows is shown.
		"served": func([]byte) (any, error) {
			connection, e := (&tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: known}}).DialContext(ctx, "tcp", listener.Addr().String())
			if e != nil {
				return nil, e
			}
			defer func() { _ = connection.Close() }()
			return fmt.Sprintf("SHA256:%x", sha256.Sum256(connection.(*tls.Conn).ConnectionState().PeerCertificates[0].Raw)), nil
		},
		"minute": func([]byte) (any, error) {
			now.Add(61)
			return nil, nil
		},
	}
	server := &http.Server{ // #nosec G112 -- a loopback fixture that lives as long as the test.
		TLSConfig:   &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: keeper.Show, SessionTicketsDisabled: true},
		ConnContext: webcert.Conn,
		ErrorLog:    log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			action, ok := strings.CutPrefix(r.URL.Path, "/__fixture/")
			if !ok {
				l.ServeHTTP(w, r)
				return
			}
			do := controls[action]
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control || do == nil {
				w.WriteHeader(403)
				return
			}
			body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
			answer, e := do(body)
			if e != nil {
				w.WriteHeader(400)
				return
			}
			_ = json.NewEncoder(w).Encode(answer)
		}),
	}
	served := make(chan error, 1)
	go func() { served <- server.Serve(tls.NewListener(listener, server.TLSConfig)) }()
	defer func() { _ = server.Close(); <-served }()
	config, _ := json.Marshal(struct {
		Origin, Code, Password, Control, Screenshots string
		Between                                      string   // the certificate between, as its bytes
		Known                                        []string // the public keys the browser takes
		Unix                                         int64
	}{origin, code, alicePassword, control, os.Getenv("KEYBASH_CERTIFICATE_SCREENSHOTS"),
		base64.StdEncoding.EncodeToString(authority.cert.Raw), []string{publicKeyPrint(first.Leaf), publicKeyPrint(authority.cert)}, start.Unix()})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "certificate-replace-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(config)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("certificate replacement browser checks failed")
	}
	record, e := store.webCertificateNow()
	if e != nil || record.Pair == nil || record.Trial != nil || record.Request != nil {
		t.Fatal("the pair the browser took last is not kept alone")
	}
}
