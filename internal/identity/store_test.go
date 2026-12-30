package identity

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/targetguard"
	"github.com/denyfirst/keybash/internal/terminalweb"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"
)

// Portable fixtures bypass only production OS permission admission, using
// synthetic keys/files. Exported custody initialization remains Linux-only.
func custodyFixture(t *testing.T) (*Store, []byte, string, string) {
	t.Helper()
	key := make([]byte, 32)
	if _, e := rand.Read(key); e != nil {
		t.Fatal("fixture entropy failed")
	}
	// testing.TempDir's numbered child follows the process umask on Linux;
	// create the actual fixture data root with the required private mode.
	dir := filepath.Join(t.TempDir(), "data")
	if os.Mkdir(dir, 0700) != nil {
		t.Fatal("private fixture directory creation failed")
	}
	s, code, e := createStore(dir, key)
	if e != nil {
		t.Fatal("valid custody initialization refused")
	}
	// A gateway started on a fixture plans no copy (ADR 0015); the backups
	// tests plan their own.
	s.backupQuiet = true
	t.Cleanup(func() { _ = s.Close() })
	return s, key, dir, code
}
func bootstrapped(t *testing.T) (*Store, []byte, string) {
	t.Helper()
	s, key, dir, code := custodyFixture(t)
	if s.bootstrap(code, "alice", accounts(t)[0].Password, time.Now()) != nil {
		t.Fatal("valid bootstrap refused")
	}
	return s, key, dir
}
func otpCode(t *testing.T, seed string, counter int64) string {
	t.Helper()
	key, e := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(seed)
	if e != nil || counter < 0 {
		t.Fatal("fixture OTP failed")
	}
	return hotp(key, uint64(counter))
}
func enrollFixture(t *testing.T, s *Store, name string, now time.Time) (durableAccount, string, recoveryCodes) {
	t.Helper()
	a, e := s.lookup(name)
	if e != nil {
		t.Fatal("fixture account absent")
	}
	seed, e := newSeed()
	if e != nil {
		t.Fatal("fixture MFA entropy failed")
	}
	codes, e := s.enroll(a.ID, a.Revision, seed, otpCode(t, seed, now.Unix()/30-1), now, false)
	if e != nil {
		t.Fatal("valid MFA enrollment refused")
	}
	a, e = s.lookup(name)
	if e != nil {
		t.Fatal("enrolled account absent")
	}
	return a, seed, codes
}
func TestCustodyBootstrapSingleUseExpiryAndExclusiveOpen(t *testing.T) {
	s, key, dir, code := custodyFixture(t)
	if s.bootstrapValid(strings.Repeat("a", 43), time.Now()) || s.bootstrapValid(code, time.Now().Add(16*time.Minute)) {
		t.Fatal("wrong or expired bootstrap accepted")
	}
	if !s.bootstrapValid(code, time.Now()) {
		t.Fatal("valid bootstrap denied")
	}
	var success atomic.Int32
	var wg sync.WaitGroup
	for _, name := range []string{"alice", "bob"} {
		wg.Go(func() {
			if s.bootstrap(code, name, accounts(t)[0].Password, time.Now()) == nil {
				success.Add(1)
			}
		})
	}
	wg.Wait()
	if success.Load() != 1 || s.bootstrapValid(code, time.Now()) {
		t.Fatal("bootstrap was not consumed atomically once")
	}
	if duplicate, e := openStore(dir, key); e == nil {
		_ = duplicate.Close()
		t.Fatal("second database writer admitted")
	}
	if replacement, _, e := createStore(dir, key); e == nil {
		_ = replacement.Close()
		t.Fatal("existing custody store replaced")
	}
	_ = s.Close()
	wrong := append([]byte(nil), key...)
	wrong[0] ^= 1
	before, e := os.ReadFile(filepath.Join(dir, "custody.db"))
	if e != nil {
		t.Fatal("fixture DB read failed")
	}
	if other, e := openStore(dir, wrong); e == nil {
		_ = other.Close()
		t.Fatal("wrong instance key opened custody")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "custody.db"))
	if !bytes.Equal(before, after) {
		t.Fatal("failed key check changed database")
	}
	reopened, e := openStore(dir, key)
	if e != nil {
		t.Fatal("correct key could not reopen custody")
	}
	defer reopened.Close()
	ready, e := reopened.initialized()
	if e != nil || !ready {
		t.Fatal("bootstrap state did not persist")
	}
}
func TestCustodyMFAReplayRecoveryAndRestart(t *testing.T) {
	s, key, dir := bootstrapped(t)
	now := time.Now()
	a, seed, codes := enrollFixture(t, s, "alice", now)
	if s.consumeFactor(a.ID, a.Revision, otpCode(t, seed, now.Unix()/30-1), now) == nil {
		t.Fatal("enrollment OTP replay accepted")
	}
	code := otpCode(t, seed, now.Unix()/30)
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if s.consumeFactor(a.ID, a.Revision, code, now) == nil {
				accepted.Add(1)
			}
		})
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatal("concurrent TOTP was not single-use")
	}
	// Consume a fresh code before reopening. Replaying that SAME still-timely
	// code after restart isolates persistence from clock-skew refusal.
	code = otpCode(t, seed, now.Add(time.Minute).Unix()/30)
	if s.consumeFactor(a.ID, a.Revision, code, now.Add(time.Minute)) != nil {
		t.Fatal("fresh pre-restart OTP refused")
	}
	_ = s.Close()
	s, e := openStore(dir, key)
	if e != nil {
		t.Fatal("MFA store restart failed")
	}
	defer s.Close()
	if s.consumeFactor(a.ID, a.Revision, code, now.Add(time.Minute)) == nil {
		t.Fatal("old TOTP accepted after restart")
	}
	if s.consumeFactor(a.ID, a.Revision, codes[0], now.Add(2*time.Minute)) != nil {
		t.Fatal("valid recovery code refused")
	}
	if s.consumeFactor(a.ID, a.Revision, codes[0], now.Add(3*time.Minute)) == nil {
		t.Fatal("recovery code replay accepted")
	}
	if s.consumeFactor(a.ID, a.Revision, otpCode(t, seed, now.Add(4*time.Minute).Unix()/30), now.Add(4*time.Minute)) != nil {
		t.Fatal("later valid TOTP refused")
	}
}
func TestCustodyFactorFailuresPersistAndReplacementKeepsOldMFA(t *testing.T) {
	s, key, dir := bootstrapped(t)
	now := time.Now()
	a, seed, _ := enrollFixture(t, s, "alice", now)
	for range freeCodes + 1 {
		if s.signInCode(a.ID, a.Revision, "invalid", codeTry{}, now) != errRefused {
			t.Fatal("invalid MFA accepted")
		}
	}
	_ = s.Close()
	s, e := openStore(dir, key)
	if e != nil {
		t.Fatal("factor budget restart failed")
	}
	defer s.Close()
	var held waitError
	if !errors.As(s.signInCode(a.ID, a.Revision, otpCode(t, seed, now.Add(30*time.Second).Unix()/30), codeTry{}, now.Add(30*time.Second)), &held) {
		t.Fatal("the count of wrong codes began again on process restart")
	}
	newSeed, e := newSeed()
	if e != nil {
		t.Fatal("fixture seed failed")
	}
	if s.enrollAcceptsWrongMode(t, a, newSeed, now) {
		t.Fatal("active MFA replaced without replacement authority")
	}
	if _, e = s.enroll(a.ID, a.Revision, newSeed, otpCode(t, newSeed, now.Add(time.Minute).Unix()/30), now.Add(time.Minute), true); e != nil {
		t.Fatal("authorized MFA replacement refused")
	}
	updated, e := s.lookup("alice")
	if e != nil || updated.ID != a.ID || updated.Revision <= a.Revision || updated.Seed != newSeed {
		t.Fatal("MFA replacement lost stable identity or revision")
	}
	if s.consumeFactor(a.ID, a.Revision, otpCode(t, seed, now.Add(2*time.Minute).Unix()/30), now.Add(2*time.Minute)) == nil {
		t.Fatal("old MFA generation remained usable")
	}
}
func (s *Store) enrollAcceptsWrongMode(t *testing.T, a durableAccount, seed string, now time.Time) bool {
	t.Helper()
	_, e := s.enroll(a.ID, a.Revision, seed, otpCode(t, seed, now.Unix()/30), now, false)
	return e == nil
}

func TestCustodyCiphertextOwnerBindingTamperAndPlaintextAbsence(t *testing.T) {
	s, key, dir := bootstrapped(t)
	if _, e := s.CreateAccount("bob", bobPassword); e != nil {
		t.Fatal("offline account creation refused")
	}
	now := time.Now()
	alice, seed, codes := enrollFixture(t, s, "alice", now)
	bob, e := s.lookup("bob")
	if e != nil {
		t.Fatal("second account absent")
	}
	canary := "CUSTODY-SYNTHETIC-SECRET-CANARY-91d"
	name := "private-account-canary-84c"
	server, e := s.addServer(alice.ID, "Web", "10.20.0.7", 22, hostKeyFixture(t).Marshal(), now)
	if e != nil {
		t.Fatal("fixture server refused")
	}
	other, e := s.addServer(alice.ID, "Db", "10.20.0.8", 22, hostKeyFixture(t).Marshal(), now)
	if e != nil {
		t.Fatal("fixture server refused")
	}
	id, e := s.addServerAccount(alice.ID, []string{server}, "password", name, canary, []string{bob.ID}, now)
	if e != nil {
		t.Fatal("valid account refused")
	}
	got, e := s.readServerAccount(server, id)
	if e != nil || got.Current.Secret != canary || got.Current.Username != name {
		t.Fatal("account content changed")
	}
	if _, e = s.readServerAccount(other, id); e != errMissing {
		t.Fatal("an account read under another server")
	}
	if s.removeServerAccount(bob.ID, id) == nil {
		t.Fatal("someone who is not an administrator removed an account")
	}
	meta, _ := json.Marshal(got.view())
	if bytes.Contains(meta, []byte(canary)) || bytes.Contains(meta, []byte("secret")) {
		t.Fatal("the account's view leaked its secret")
	}
	data, e := os.ReadFile(filepath.Join(dir, "custody.db"))
	if e != nil {
		t.Fatal("fixture DB read failed")
	}
	for _, secret := range []string{canary, name, seed, codes[0], alicePassword, string(key)} {
		if bytes.Contains(data, []byte(secret)) {
			t.Fatal("plaintext secret entered database")
		}
	}
	var original []byte
	if e = s.update(func(tx *bolt.Tx) error {
		b := tx.Bucket(serverAccountBucket)
		original = append([]byte(nil), b.Get([]byte(id))...)
		return b.Put([]byte(other), original)
	}); e != nil {
		t.Fatal("tamper fixture failed")
	}
	if _, e = s.readServerAccount("", other); e == nil {
		t.Fatal("ciphertext rebind to another ID accepted")
	}
	if e = s.update(func(tx *bolt.Tx) error { return tx.Bucket(serverAccountBucket).Delete([]byte(other)) }); e != nil {
		t.Fatal("tamper fixture failed")
	}
	if e = s.update(func(tx *bolt.Tx) error {
		var record sealedRecord
		if json.Unmarshal(original, &record) != nil {
			return errRefused
		}
		record.Data[len(record.Data)-1] ^= 1
		b, _ := json.Marshal(record)
		return tx.Bucket(serverAccountBucket).Put([]byte(id), b)
	}); e != nil {
		t.Fatal("tamper fixture failed")
	}
	if _, e = s.readServerAccount(server, id); e == nil {
		t.Fatal("modified ciphertext accepted")
	}
	for _, shown := range []string{fmt.Sprintf("%+v", got), fmt.Sprintf("%v", got.Current), fmt.Sprintf("%+v", alice)} {
		if strings.Contains(shown, canary) || strings.Contains(shown, seed) {
			t.Fatal("secret formatting was not redacted")
		}
	}
}
func TestCustodySSHImportBoundsAndPasswordBlocklist(t *testing.T) {
	_, private, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal("fixture key generation failed")
	}
	// An account's key is kept as made, without a passphrase; one locked with
	// a passphrase is not a key Keybash keeps.
	block, e := ssh.MarshalPrivateKey(private, "synthetic")
	if e != nil {
		t.Fatal("fixture key encoding failed")
	}
	c := Credential{Kind: "ssh-key", Username: "deploy", Secret: string(pem.EncodeToMemory(block))}
	if validateCredential(&c) != nil || !strings.HasPrefix(c.Fingerprint, "SHA256:") {
		t.Fatal("a valid Ed25519 key was refused")
	}
	locked, e := ssh.MarshalPrivateKeyWithPassphrase(private, "synthetic", []byte("Synthetic private passphrase"))
	if e != nil {
		t.Fatal("fixture key encoding failed")
	}
	for _, c := range []Credential{{Kind: "ssh-key", Username: "deploy", Secret: "not a private key"}, {Kind: "ssh-key", Username: "deploy", Secret: string(pem.EncodeToMemory(locked))},
		{Kind: "password", Username: "deploy\u0085", Secret: "ok"}, {Kind: "password", Username: "", Secret: "ok"}, {Kind: "password", Username: "deploy", Secret: "o\x00k"},
		{Kind: "password", Username: "deploy", Secret: ""}, {Kind: "other", Username: "deploy", Secret: "ok"}} {
		if validateCredential(&c) == nil {
			t.Fatal("invalid credential accepted")
		}
	}
	for _, kind := range []string{"password", "ssh-key"} {
		secret := map[string]string{"password": "ok"}[kind]
		if _, e := newAccountSecret(kind, "deploy", secret); e != nil {
			t.Fatalf("a new %s was refused", kind)
		}
		if _, e := newAccountSecret(kind, "deploy\u202e", secret); e == nil {
			t.Fatalf("a new %s was made for a name with a hidden character", kind)
		}
	}
	for _, password := range []string{"passwordpassword", "correcthorsebatterystaple", strings.Repeat("ş", 15)} {
		if _, e := HashPassword(password); e == nil {
			t.Fatal("blocked password accepted")
		}
	}
	data, e := os.ReadFile("password-blocklist.txt")
	if e != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != "68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce" {
		t.Fatal("password blocklist inventory changed")
	}
}

// Ed25519, ECDSA and RSA keys open as themselves. A weak RSA key, or one whose
// stored public half is another key's, refuses.
func TestCustodySSHImportKeyTypes(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, private := range map[string]any{"ed25519": ed, "ecdsa-p256": p256, "rsa-2048": rsa2048} {
		block, err := ssh.MarshalPrivateKey(private, "synthetic")
		if err != nil {
			t.Fatal(err)
		}
		c := Credential{Kind: "ssh-key", Username: "deploy", Secret: string(pem.EncodeToMemory(block))}
		signer, _ := ssh.NewSignerFromKey(private)
		if validateCredential(&c) != nil || c.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) {
			t.Fatalf("%s key refused or fingerprinted wrongly", name)
		}
		key, err := checkCredential(&c)
		if err != nil || !bytes.Equal(key.PublicKey().Marshal(), signer.PublicKey().Marshal()) {
			t.Fatalf("%s key did not open as itself", name)
		}
		key.Close()
	}
	weak, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(weak, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	if c := (Credential{Kind: "ssh-key", Username: "deploy", Secret: string(pem.EncodeToMemory(block))}); validateCredential(&c) == nil {
		t.Fatal("a 1024-bit RSA key was imported")
	}
	// The outer public half of one key paired with another key's private half.
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	mine, _ := ssh.MarshalPrivateKey(p256, "synthetic")
	theirs, _ := ssh.MarshalPrivateKey(other, "synthetic")
	const magic = "openssh-key-v1\x00"
	var a, b struct {
		Cipher, KDF, Options string
		Count                uint32
		Public, Private      []byte
	}
	if ssh.Unmarshal(mine.Bytes[len(magic):], &a) != nil || ssh.Unmarshal(theirs.Bytes[len(magic):], &b) != nil {
		t.Fatal("fixture parse failed")
	}
	a.Public = b.Public
	mixed := pem.EncodeToMemory(&pem.Block{Type: mine.Type, Bytes: append([]byte(magic), ssh.Marshal(a)...)})
	if c := (Credential{Kind: "ssh-key", Username: "deploy", Secret: string(mixed)}); validateCredential(&c) == nil {
		t.Fatal("a key whose stored public half is another key's was imported")
	}
}

type recordingSSHWorker struct{ got sshkey.Credential }

func (r *recordingSSHWorker) OpenSSH(_ context.Context, _ *targetguard.NamedTarget, _ []byte, _ string, auth sshkey.Credential) (terminalweb.Stream, error) {
	r.got = auth
	return nil, errRefused
}

// An SSH connection opens with whichever kind its stored credential is: a key
// becomes a session key, a password a session password. Nothing else is tried.
func TestOwnedSSHCredentialKinds(t *testing.T) {
	s, _, _ := bootstrapped(t)
	_, hostKey, _ := ed25519.GenerateKey(rand.Reader)
	hostSigner, _ := ssh.NewSignerFromKey(hostKey)
	ip := netip.MustParseAddr("10.34.0.9")
	policy, err := targetguard.New([]netip.AddrPort{netip.AddrPortFrom(ip, 22)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	named, err := targetguard.NewNamedTarget(policy, "ssh.invalid", 22, []netip.Addr{ip})
	if err != nil {
		t.Fatal(err)
	}
	target := RemoteTarget{strings.Repeat("c", 32), "Synthetic SSH", "ssh", named, hostSigner.PublicKey().Marshal()}
	worker := &recordingSSHWorker{}
	l, err := NewRemoteLab("https://127.0.0.1:8443", s, []RemoteTarget{target}, worker, nil)
	if err != nil {
		t.Fatal("remote lab refused")
	}
	defer l.Close()
	_, userKey, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(userKey, "synthetic")
	for _, c := range []Credential{
		{Kind: "ssh-key", Username: "deploy", Secret: string(pem.EncodeToMemory(block))},
		{Kind: "password", Username: "deploy", Secret: "Synthetic remote şifrə 1!"},
	} {
		if !compatible(target, c) {
			t.Fatalf("%s credential is not compatible with SSH", c.Kind)
		}
		worker.got = nil
		_, _ = l.openTerminal(context.Background(), target, c)
		switch got := worker.got.(type) {
		case *sshkey.Key:
			if c.Kind != "ssh-key" {
				t.Fatal("a password became a key")
			}
		case *sshkey.Password:
			value, err := got.Bytes()
			if c.Kind != "password" || err == nil || value != nil {
				t.Fatal("a session password was not closed after the attempt, or a key became a password")
			}
		default:
			t.Fatalf("%s credential reached the worker as %T", c.Kind, got)
		}
	}
	if compatible(target, Credential{Kind: "password"}) || compatible(target, Credential{Kind: "other", Username: "deploy"}) {
		t.Fatal("an SSH credential without a user or of another kind is compatible")
	}
	// RDP takes only a password; an SSH key never reaches a desktop worker.
	rdp := RemoteTarget{Protocol: "rdp"}
	if !compatible(rdp, Credential{Kind: "password", Username: "deploy"}) || compatible(rdp, Credential{Kind: "ssh-key", Username: "deploy"}) || compatible(RemoteTarget{Protocol: "vnc"}, Credential{Kind: "password", Username: "deploy"}) {
		t.Fatal("a credential kind crossed protocols")
	}
}

func TestPersistentPasswordSessionsReachNoServer(t *testing.T) {
	s, _, _ := bootstrapped(t)
	l, e := NewPersistent("https://127.0.0.1:9443", s)
	if e != nil {
		t.Fatal("persistent identity refused")
	}
	defer l.Close()
	raw := signIn(t, l, "alice", alicePassword, "")
	if respond(l, request(l, "GET", "/api/access", "", raw)).Code != 403 {
		t.Fatal("a password-only session listed servers")
	}
	l.mu.Lock()
	id, _ := tokenID(raw)
	active := l.sessions[id]
	l.mu.Unlock()
	if active.stage != "enroll" {
		t.Fatal("MFA enrollment not required")
	}
	_ = l.Close()
	ctx := context.Background()
	if _, e = l.login(ctx, "alice", alicePassword, ""); e == nil {
		t.Fatal("closed persistent service accepted login")
	}
}
