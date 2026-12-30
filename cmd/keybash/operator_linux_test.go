//go:build linux && amd64

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" // #nosec G505 -- RFC 6238 HMAC-SHA1 test fixture.
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Runs the actual CLI with a separate UID. There is no fixture dial override or
// remote credential: this measures provisioning -> MFA -> configured metadata,
// TLS/Host/ownership boundaries and SIGTERM, not an actual target connection.
func TestOperatorCatalogCLIUnprivilegedTLS(t *testing.T) {
	binary := os.Getenv("KEYBASH_OPERATOR_BINARY")
	if os.Geteuid() != 0 || binary == "" {
		t.Skip("required root/compiled-CLI execution is in operator-config-lab.sh")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	base := t.TempDir()
	for _, path := range []string{base, filepath.Dir(base)} {
		if os.Chmod(path, 0755) != nil {
			t.Fatal("fixture parent failed")
		}
	}
	data, keyDir := filepath.Join(base, "data"), filepath.Join(base, "keys")
	for _, path := range []string{data, keyDir} {
		if os.Mkdir(path, 0700) != nil || os.Chown(path, 65533, 65533) != nil {
			t.Fatal("fixture private path failed")
		}
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ssh.NewPublicKey(pub)
	catalog, _ := json.Marshal(map[string]any{"version": 1, "capacity": map[string]int{"total": 16, "per_owner": 4}, "protected_networks": []string{"10.99.0.0/16"}, "targets": []any{
		map[string]any{"id": strings.Repeat("a", 32), "name": "Operator fixture", "protocol": "ssh", "hostname": "ssh.invalid", "port": 22,
			"addresses": []string{"10.44.0.8"}, "ssh_host_key": strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))}}})
	config := filepath.Join(base, "targets.json")
	if os.WriteFile(config, catalog, 0644) != nil { // #nosec G306 -- public root-owned fixture catalog, not credentials.
		t.Fatal("fixture catalog failed")
	}
	var check bytes.Buffer
	if run([]string{"check-targets", "--config", config}, nil, &check) != nil || check.String() != "Target configuration valid (1 servers; capacity 16 total, 4 per owner).\n" {
		t.Fatal("valid offline CLI catalog refused")
	}
	// Target networks are read against the catalog, and an install that names
	// none gets one host network per server address.
	var printed bytes.Buffer
	if run([]string{"check-targets", "--config", config, "--print-host-networks"}, nil, &printed) != nil || printed.String() != "10.44.0.8/32\n" {
		t.Fatal("host networks not printed")
	}
	for networks, want := range map[string]bool{"10.44.0.0/24": true, "10.44.0.8/32,192.168.1.0/24": true, "192.168.1.0/24": false, "10.99.0.0/24": false, "10.0.0.0/8": false, "10.44.0.1/24": false} {
		if (run([]string{"check-targets", "--config", config, "--target-networks", networks}, nil, &bytes.Buffer{}) == nil) != want {
			t.Fatalf("target networks %q: accepted is not %v", networks, want)
		}
	}
	// A file with no server is valid: servers are added on the Servers page,
	// inside networks root names, so it offers no host network of its own.
	empty := filepath.Join(base, "empty.json")
	if os.WriteFile(empty, []byte(`{"version":1,"protected_networks":[],"targets":[]}`), 0644) != nil { // #nosec G306 -- public root-owned fixture catalog, not credentials.
		t.Fatal("fixture empty catalog failed")
	}
	check.Reset()
	if run([]string{"check-targets", "--config", empty, "--ssh-only"}, nil, &check) != nil || !strings.HasPrefix(check.String(), "Target configuration valid (0 servers;") {
		t.Fatal("a server file with no server refused")
	}
	printed.Reset()
	if run([]string{"check-targets", "--config", empty, "--print-host-networks"}, nil, &printed) != nil || printed.String() != "\n" {
		t.Fatal("a server file with no server offered host networks")
	}
	if run([]string{"check-targets", "--config", empty, "--target-networks", "192.168.1.0/24"}, nil, &bytes.Buffer{}) != nil {
		t.Fatal("named networks refused for a server file with no server")
	}
	keyFile := filepath.Join(keyDir, "instance.key")
	common := []string{"--data", data, "--key-file", keyFile}
	command := func(args ...string) *exec.Cmd {
		t.Helper()
		c := exec.CommandContext(ctx, binary, args...) // #nosec G204 -- fixed compiled test CLI supplied only by the root CI script.
		c.Env = []string{}
		c.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: 65533, Gid: 65533}}
		return c
	}
	initArgs := append([]string{"init"}, common...)
	raw, err := command(initArgs...).Output()
	if err != nil || len(strings.TrimSpace(string(raw))) != 43 {
		t.Fatal("unprivileged CLI initialization failed")
	}
	code := strings.TrimSpace(string(raw))
	cert := &x509.Certificate{SerialNumber: big.NewInt(19), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	// The gateway starts only with a kind of key browsers take (ADR 0037).
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, private.Public(), private)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(private)
	if err != nil {
		t.Fatal(err)
	}
	certPath, tlsKey := filepath.Join(base, "tls.pem"), filepath.Join(base, "tls-key.pem")
	if os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0644) != nil || // #nosec G306 -- public fixture certificate.
		os.WriteFile(tlsKey, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0600) != nil || os.Chown(tlsKey, 65533, 65533) != nil {
		t.Fatal("fixture TLS files failed")
	}
	reservation, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.Addr().String()
	_ = reservation.Close()
	args := append([]string{"serve-ssh-lab"}, common...)
	args = append(args, "--config", config, "--ssh-manager", filepath.Join(base, "manager.sock"), "--listen", address, "--tls-cert", certPath, "--tls-key", tlsKey)
	check.Reset()
	if run(args, nil, &check) == nil || check.Len() != 0 {
		t.Fatal("root remote gateway accepted")
	}
	child := command(args...)
	diagnostics := &lockedBuffer{}
	child.Stdout, child.Stderr = diagnostics, diagnostics
	if child.Start() != nil {
		t.Fatal("fixture CLI start failed")
	}
	wait := make(chan error, 1)
	go func() { wait <- child.Wait() }()
	defer func() { _ = child.Process.Kill() }()
	certParsed, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(certParsed)
	// One connection at a time, so that one alone is from before the certificate.
	transport := &http.Transport{MaxConnsPerHost: 1, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
	defer transport.CloseIdleConnections()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Transport: transport, Jar: jar, Timeout: 5 * time.Second}
	origin := "https://" + address
	ready := false
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); {
		response, err := client.Get(origin + "/api/setup")
		if err == nil {
			_ = response.Body.Close()
			ready = response.StatusCode == 200
			break
		}
		select {
		case <-wait:
			t.Fatal("unprivileged configured CLI exited before readiness")
		case <-time.After(25 * time.Millisecond):
		}
	}
	if !ready {
		t.Fatal("unprivileged configured CLI failed readiness")
	}
	csrf := ""
	call := func(method, path string, body any, status int) []byte {
		t.Helper()
		raw, _ := json.Marshal(body)
		request, err := http.NewRequestWithContext(ctx, method, origin+path, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Origin", origin)
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("X-Keybash-Request", "1")
		request.Header.Set("X-Keybash-CSRF", csrf)
		request.Header.Set("X-Keybash-Page-Key", pageKey)
		response, err := client.Do(request)
		if err != nil {
			t.Fatal("configured CLI HTTP failed")
		}
		defer response.Body.Close()
		raw, err = io.ReadAll(io.LimitReader(response.Body, 16385))
		if err != nil || len(raw) > 16384 || response.StatusCode != status {
			t.Fatalf("configured CLI %s %s got %d, want %d", method, path, response.StatusCode, status)
		}
		return raw
	}
	call("GET", "/api/access", nil, 401)
	call("GET", "/api/remote/capacity", nil, 401)
	call("POST", "/api/bootstrap", map[string]string{"code": code, "username": "alice", "password": "Synthetic operator integration password 86!"}, 204)
	var session struct{ CSRF string }
	if json.Unmarshal(call("GET", "/api/session", nil, 200), &session) != nil || session.CSRF == "" {
		t.Fatal("configured CLI session proof missing")
	}
	csrf = session.CSRF
	call("GET", "/api/access", nil, 403)
	call("GET", "/api/remote/capacity", nil, 403)
	var seed struct{ Secret string }
	if json.Unmarshal(call("POST", "/api/mfa/enrollment", map[string]string{}, 200), &seed) != nil {
		t.Fatal("fixture factor failed")
	}
	otp, err := currentCode(seed.Secret, time.Now())
	if err != nil {
		t.Fatal("fixture factor generation failed")
	}
	call("POST", "/api/mfa/confirm", map[string]string{"code": otp}, 200)
	// The factor began a new session. What still names the old one is answered
	// nothing, so a page asks first who is signed in.
	call("GET", "/api/remote/capacity", nil, 401)
	if json.Unmarshal(call("GET", "/api/session", nil, 200), &session) != nil || session.CSRF == csrf {
		t.Fatal("the factor began no new session")
	}
	csrf = session.CSRF
	var capacity struct {
		Total    int
		PerOwner int `json:"per_owner"`
	}
	if json.Unmarshal(call("GET", "/api/remote/capacity", nil, 200), &capacity) != nil || capacity.Total != 16 || capacity.PerOwner != 4 {
		t.Fatal("configured CLI capacity ignored")
	}
	// The file's server moved into the server list with no account on it:
	// nobody reaches it until the administrator adds an account with people on
	// it, as on the server's page (ADR 0010).
	server := strings.Repeat("a", 32)
	var rows []struct{ Account, Server, Protocol, Username string }
	if json.Unmarshal(call("GET", "/api/access", nil, 200), &rows) != nil || len(rows) != 0 {
		t.Fatal("a server from the file was open before it had an account")
	}
	var users struct{ Self string }
	if json.Unmarshal(call("GET", "/api/users", nil, 200), &users) != nil {
		t.Fatal("configured CLI account unreadable")
	}
	call("POST", "/api/servers/"+server+"/accounts", map[string]string{"kind": "ssh-key", "username": "deploy", "secret": "", "people": users.Self}, 200)
	if json.Unmarshal(call("GET", "/api/access", nil, 200), &rows) != nil || len(rows) != 1 || rows[0].Server != server || rows[0].Protocol != "ssh" || rows[0].Username != "deploy" {
		t.Fatal("configured CLI catalog missing after MFA")
	}
	var list struct {
		Servers []struct {
			ID        string
			Hostname  string
			Port      int
			Addresses []string
		}
	}
	if json.Unmarshal(call("GET", "/api/servers", nil, 200), &list) != nil || len(list.Servers) != 1 {
		t.Fatal("configured CLI server list unreadable")
	}
	if detail := list.Servers[0]; detail.ID != server || detail.Hostname != "ssh.invalid" || detail.Port != 22 || len(detail.Addresses) != 1 || detail.Addresses[0] != "10.44.0.8" {
		t.Fatal("configured CLI network binding changed")
	}
	// The administrator puts a new certificate in place on the page (ADR 0037):
	// the key is made here, an authority answers, and it stays once somebody
	// who takes it came back over a new connection.
	if diagnostics.String() != "" {
		t.Fatal("configured CLI logged sensitive state")
	}
	authority := certifyReplacement(t, roots, func(path string, body map[string]string, status int) []byte {
		return call("POST", "/api/certificate/"+path, body, status)
	})
	beside := filepath.Join(data, "certificate.pem")
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		if info, err := os.Lstat(beside); err == nil && info.Mode() == 0600 {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the certificate does not stand beside the database for an upgrade to see")
		}
	}
	stop := func(child *exec.Cmd, wait chan error, said string) {
		t.Helper()
		if child.Process.Signal(syscall.SIGTERM) != nil {
			t.Fatal("fixture shutdown signal failed")
		}
		select {
		case err := <-wait:
			if err != nil {
				t.Fatal("configured CLI SIGTERM failed")
			}
		case <-time.After(8 * time.Second):
			t.Fatal("configured CLI SIGTERM did not exit")
		}
		if got := diagnostics.String(); strings.Count(got, "\n") != strings.Count(said, "\n") || !strings.Contains(got, strings.TrimSuffix(said, "\n")) {
			t.Fatal("configured CLI logged something else than what became of its certificate")
		}
	}
	stop(child, wait, "took the new certificate an administrator gave on the page\n")

	// Files that are wrong, or gone, stop neither an upgrade nor a start now.
	ownCertificate, certificateRead := os.ReadFile(certPath)
	ownKey, keyRead := os.ReadFile(tlsKey)
	if certificateRead != nil || keyRead != nil {
		t.Fatal("fixture TLS files unreadable")
	}
	if os.WriteFile(certPath, []byte("?"), 0644) != nil || os.Remove(tlsKey) != nil { // #nosec G306 -- public fixture certificate.
		t.Fatal("fixture TLS files failed")
	}
	upgrade := []string{"check-tls", "--also-ended", "--listen", address, "--tls-cert", certPath, "--tls-key", tlsKey}
	if command(upgrade...).Run() == nil || command(append(upgrade, "--page-certificate", beside)...).Run() != nil {
		t.Fatal("an upgrade does not go by the certificate from the page")
	}
	diagnostics = &lockedBuffer{}
	again := command(args...)
	again.Stdout, again.Stderr = diagnostics, diagnostics
	if again.Start() != nil {
		t.Fatal("fixture CLI start failed")
	}
	waitAgain := make(chan error, 1)
	go func() { waitAgain <- again.Wait() }()
	defer func() { _ = again.Process.Kill() }()
	for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		dialer := &tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: authority}}
		connection, err := dialer.DialContext(ctx, "tcp", address)
		if err == nil {
			_ = connection.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("a restart does not show the certificate from the page")
		}
	}
	stop(again, waitAgain, "")

	// The server's own files written again are the way back from it (INSTALL.md).
	if os.WriteFile(certPath, ownCertificate, 0644) != nil || os.WriteFile(tlsKey, ownKey, 0600) != nil || os.Chown(tlsKey, 65533, 65533) != nil { // #nosec G306 -- public fixture certificate.
		t.Fatal("fixture TLS files failed")
	}
	diagnostics = &lockedBuffer{}
	back := command(args...)
	back.Stdout, back.Stderr = diagnostics, diagnostics
	if back.Start() != nil {
		t.Fatal("fixture CLI start failed")
	}
	waitBack := make(chan error, 1)
	go func() { waitBack <- back.Wait() }()
	defer func() { _ = back.Process.Kill() }()
	for deadline := time.Now().Add(8 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		dialer := &tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}}
		if connection, err := dialer.DialContext(ctx, "tcp", address); err == nil {
			_ = connection.Close()
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the server's own files did not come back")
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(25 * time.Millisecond) {
		if _, err := os.Lstat(beside); os.IsNotExist(err) {
			break
		} else if time.Now().After(deadline) {
			t.Fatal("the certificate from the page still stands beside the database")
		}
	}
	stop(back, waitBack, "")
}

// certifyReplacement asks for a certificate on the page, answers as an
// authority would, and comes back over it. It returns that authority alone.
func certifyReplacement(t *testing.T, known *x509.CertPool, call func(string, map[string]string, int) []byte) *x509.CertPool {
	t.Helper()
	var card struct {
		Page    bool
		Request *struct{ Text string }
	}
	if json.Unmarshal(call("request", map[string]string{"key": "ecdsa"}, 200), &card) != nil || card.Request == nil {
		t.Fatal("no certificate request")
	}
	block, _ := pem.Decode([]byte(card.Request.Text))
	if block == nil {
		t.Fatal("the certificate request is not PEM text")
	}
	asked, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	from, until := time.Now().Add(-time.Hour), time.Now().Add(30*24*time.Hour)
	root := &x509.Certificate{SerialNumber: big.NewInt(20), Subject: pkix.Name{CommonName: "Example Root CA"}, NotBefore: from, NotAfter: until, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if root, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(21), NotBefore: from, NotAfter: until, IPAddresses: asked.IPAddresses, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if der, err = x509.CreateCertificate(rand.Reader, leaf, root, asked.PublicKey, key); err != nil {
		t.Fatal(err)
	}
	authority := x509.NewCertPool()
	authority.AddCert(root)
	known.AddCert(root)
	call("replace", map[string]string{"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "key": ""}, 200)
	// The first comes over the connection from before, which closes then.
	call("keep", map[string]string{}, 409)
	card.Request = nil
	if json.Unmarshal(call("keep", map[string]string{}, 200), &card) != nil || !card.Page || card.Request != nil {
		t.Fatal("the certificate did not stay")
	}
	return authority
}

// currentCode is the six-digit RFC 6238 code an authenticator app shows now
// for a base32 seed (HMAC-SHA1, 30-second steps), as the gateway checks it.
func currentCode(seed string, now time.Time) (string, error) {
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
	if err != nil {
		return "", err
	}
	var message [8]byte
	binary.BigEndian.PutUint64(message[:], uint64(now.Unix()/30)) // #nosec G115 -- a positive Unix time.
	mac := hmac.New(sha1.New, key)                                // #nosec G401 -- RFC 6238 HMAC-SHA1 test fixture.
	_, _ = mac.Write(message[:])
	sum := mac.Sum(nil)
	at := sum[len(sum)-1] & 0x0f
	return fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[at:at+4])&0x7fffffff)%1000000), nil
}
