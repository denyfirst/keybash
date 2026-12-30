package identity

import (
	"encoding/json"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// provedOnce is a factor proved just now for one change alone, for a test in
// which the proof itself is not the point: no code is used up.
func (c *custodyClient) provedOnce() { provedOnce(c.t, c.l, c.cookie.Value) }
func (c *passkeyClient) provedOnce() { provedOnce(c.f.t, c.f.l, c.cookies[cookieName].Value) }

func provedOnce(t *testing.T, l *Lab, cookie string) {
	t.Helper()
	id, _ := tokenID(cookie)
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.sessions[id]
	if s == nil {
		t.Fatal("no such session")
	}
	s.onceUntil = l.now().Add(freshProof)
}

// Whoever takes a session just signed in cannot make themselves a way to sign
// in, and with it confirm what the session alone may not: new recovery codes,
// another phone and a passkey each need a factor proved for them alone.
func TestANewFactorNeedsAProofOfItsOwn(t *testing.T) {
	f := newPasskeyLab(t, passkeyOrigin)
	c := f.client("192.168.1.7:5000")
	c.signIn()
	ways := []string{"/api/mfa/recovery", "/api/passkeys/options", "/api/mfa/reset"}
	refused := func(when string) {
		t.Helper()
		for _, way := range ways {
			if code := c.call("POST", way, "{}").Code; code != 428 {
				t.Errorf("%s, %s answers %d", when, way, code)
			}
		}
	}
	refused("just signed in")
	next := 0
	prove := func(path string) {
		t.Helper()
		c.expect("POST", path, verifyBody(f.codes[next]), 204)
		next++
	}
	prove("/api/reauth")
	refused("with a proof for something else")

	// A proof given for it allows one, and no other after it.
	prove("/api/reauth/once")
	var o addOptions
	if json.Unmarshal(c.expect("POST", "/api/passkeys/options", "{}", 200).Body.Bytes(), &o) != nil {
		t.Fatal("options did not read")
	}
	refused("after a passkey's options")
	p := newSoftPasskey(t, passkeyES256, false)
	c.expect("POST", "/api/passkeys", inputJSON(c.made(p, o, "Laptop")), 204)
	refused("after the passkey")
	c.expect("POST", "/api/reauth/passkey/once", signedJSON(p.next(t, c.confirmOptions(), unText(t, o.Handle))), 204)
	c.expect("POST", "/api/mfa/recovery", "{}", 200)
	c.session("ready")
	refused("after new recovery codes")
	phone := func() string {
		f.advance(31 * time.Second) // a phone code works once
		return verifyBody(otpCode(t, f.seed, f.now.Unix()/30))
	}
	c.expect("POST", "/api/reauth/once", phone(), 204)
	f.advance(freshProof)
	refused("ten minutes after a proof")
	c.expect("POST", "/api/reauth/once", phone(), 204)
	c.expect("POST", "/api/mfa/reset", "{}", 204)
}

// Who signs in with their last recovery code has nothing left to prove a
// change with. While that sign-in is fresh they can still replace the lost
// phone or make new codes, and nothing that asks for a proof of its own else.
func TestTheLastRecoveryCodeStillReplacesThePhone(t *testing.T) {
	signedIn := func(t *testing.T, left int) *adminLab {
		f := adminFixture(t)
		withSender(f, &fakeSender{})
		f.setAlert("/api/alerts/telegram", telegramBody(testChat, testToken))
		a := mustLookup(t, f.store, "alice")
		a.Recovery = a.Recovery[len(a.Recovery)-left:]
		if f.store.update(func(tx *bolt.Tx) error { return f.store.saveAccount(tx, a) }) != nil {
			t.Fatal("the fixture did not take it")
		}
		f.codes = f.codes[len(f.codes)-left:]
		c := &custodyClient{t: t, l: f.l}
		c.login()
		c.session("challenge")
		c.expect("POST", "/api/mfa/verify", verifyBody(f.codes[0]), 204)
		c.session("ready")
		f.alice, f.codes = c, f.codes[1:]
		return f
	}
	off := inputJSON(map[string]string{"channel": "telegram"})
	t.Run("the last", func(t *testing.T) {
		f := signedIn(t, 1)
		f.alice.expect("POST", "/api/alerts/off", off, 428)
		f.alice.expect("POST", "/api/mfa/reset", "{}", 204)
		f.alice.session("enroll")
	})
	t.Run("the last, and codes once", func(t *testing.T) {
		f := signedIn(t, 1)
		f.alice.expect("POST", "/api/mfa/recovery", "{}", 200)
		f.alice.session("ready")
		f.alice.expect("POST", "/api/mfa/recovery", "{}", 428)
	})
	t.Run("the last, ten minutes ago", func(t *testing.T) {
		f := signedIn(t, 1)
		f.advance(freshProof)
		f.alice.expect("POST", "/api/mfa/reset", "{}", 428)
	})
	t.Run("one is left", func(t *testing.T) {
		f := signedIn(t, 2)
		f.alice.expect("POST", "/api/mfa/reset", "{}", 428)
		f.alice.expect("POST", "/api/reauth/once", verifyBody(f.codes[0]), 204)
		f.alice.expect("POST", "/api/mfa/reset", "{}", 204)
	})
}

// The alerts, by the same way round: a session alone turns nothing off, also
// not with codes it would make itself.
func TestASessionAloneCannotSilenceTheAlerts(t *testing.T) {
	f := adminFixture(t)
	withSender(f, &fakeSender{})
	f.alice.expect("POST", "/api/alerts/telegram", telegramBody(testChat, testToken), 204)
	off := inputJSON(map[string]string{"channel": "telegram"})
	f.alice.expect("POST", "/api/alerts/off", off, 428)
	f.alice.expect("POST", "/api/mfa/recovery", "{}", 428)
	// One proof is for one change, whichever comes first.
	f.alice.expect("POST", "/api/reauth/once", verifyBody(f.codes[0]), 204)
	f.alice.expect("POST", "/api/alerts/off", off, 204)
	f.alice.expect("POST", "/api/mfa/recovery", "{}", 428)
}
