//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"
)

// TestBrowserPasskeys drives passkeys on the pages (ADR 0022 part 2) with
// Chromium's virtual authenticator, on a copy reached by a name: the browser
// maps keybash.test to this test's own loopback server and nothing else.
func TestBrowserPasskeys(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	server := httptest.NewUnstartedServer(nil)
	_, port, e := net.SplitHostPort(server.Listener.Addr().String())
	if e != nil {
		t.Fatal("fixture listener has no port")
	}
	origin := "https://keybash.test:" + port
	// Reached by a name, as an exposed copy is; the browser comes from loopback.
	l, e := NewPersistent(origin, store, FromSources([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}))
	if e != nil {
		t.Fatal("passkey browser fixture refused")
	}
	defer l.Close()
	control, e := token()
	if e != nil {
		t.Fatal("fixture entropy failed")
	}
	var now atomic.Int64
	now.Store(time.Now().Unix())
	l.mu.Lock()
	l.now = func() time.Time { return time.Unix(now.Load(), 0) }
	l.mu.Unlock()
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A synthetic clock control that exists only in this test file: it
		// moves the gateway's time forward by the given seconds.
		if r.URL.Path == "/__fixture/advance" {
			seconds, e := strconv.Atoi(r.URL.Query().Get("seconds"))
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control || e != nil || seconds < 1 || seconds > 3600 {
				w.WriteHeader(403)
				return
			}
			now.Add(int64(seconds))
			w.WriteHeader(204)
			return
		}
		// carol, who uses Passkeys only, written straight into the store:
		// what is tested is her administrator's pages, and her passkeys
		// never sign anything.
		if r.URL.Path == "/__fixture/passkeys-only-person" {
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control || seedPasskeysOnly(store, "carol", time.Unix(now.Load(), 0)) != nil {
				w.WriteHeader(403)
				return
			}
			w.WriteHeader(204)
			return
		}
		l.ServeHTTP(w, r)
	})
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	config, _ := json.Marshal(struct {
		Origin, Address, Code, Password, Control string
		Unix                                     int64
	}{origin, server.Listener.Addr().String(), code, alicePassword, control, now.Load()})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "passkey-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(config)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("passkey browser checks failed")
	}
	// The pages' passkeys are the store's: the laptop's stays, the phone's
	// went and the tablet's came, Passkeys only went on and off, and
	// Activity names each, with each use and the refusals.
	alice := mustLookup(t, store, "alice")
	if len(alice.Passkeys) != 2 || alice.Passkeys[0].Name != "Work laptop" || alice.Passkeys[0].Synced || alice.Passkeys[0].Used == 0 ||
		alice.Passkeys[1].Name != "Tablet" || !alice.Passkeys[1].Synced || alice.Passkeys[1].Used == 0 || alice.PasskeysOnly {
		t.Fatalf("alice holds %d passkeys, Passkeys only %v", len(alice.Passkeys), alice.PasskeysOnly)
	}
	// Reset access → Their authenticator took carol's passkeys and Passkeys
	// only with them.
	if carol := mustLookup(t, store, "carol"); carol.PasskeysOnly || len(carol.Passkeys) != 0 || carol.Seed != "" {
		t.Fatal("Reset access left carol's Passkeys only")
	}
	count := func(kind, key, value string) int {
		n := 0
		for _, entry := range entries(t, store, activityFilter{Kinds: map[string]bool{kind: true}}) {
			if entry.Detail[key] == value {
				n++
			}
		}
		return n
	}
	for _, want := range []struct {
		kind, key, value string
		n                int
	}{
		{"passkey-added", "passkey", "Work laptop", 1}, {"passkey-added", "passkey", "Phone", 1}, {"passkey-removed", "passkey", "Phone", 1},
		{"signed-in", "passkey", "Work laptop", 2}, {"confirmed", "passkey", "Work laptop", 6}, {"sign-in-refused", "step", "passkey", 1},
		{"passkey-added", "passkey", "Tablet", 1}, {"signed-in", "passkey", "Tablet", 1}, {"sign-in-refused", "step", "passkeys-only", 1},
		{"passkeys-only-on", "", "", 1}, {"passkeys-only-off", "", "", 1}, {"phone-reset", "", "", 1},
	} {
		if got := count(want.kind, want.key, want.value); got != want.n {
			t.Errorf("%s with %s %q: %d entries, not %d", want.kind, want.key, want.value, got, want.n)
		}
	}
}

// seedPasskeysOnly adds a person with a phone, two passkeys and Passkeys
// only, straight into the store. Their passkeys hold no real key: only the
// pages that show them are tested.
func seedPasskeysOnly(s *Store, name string, now time.Time) error {
	if _, e := s.CreateAccount(name, bobPassword); e != nil {
		return e
	}
	seed, e := newSeed()
	if e != nil {
		return e
	}
	handle, e := newChallenge()
	if e != nil {
		return e
	}
	d, e := s.lookup(name)
	if e != nil {
		return e
	}
	return s.update(func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, d.ID)
		if e != nil {
			return e
		}
		a.Seed, a.LastCounter, a.Enrollment, a.EnrollmentEnd, a.Handle = seed, -1, nil, 0, handle
		for i, device := range []string{"Laptop", "Security key"} {
			a.Passkeys = append(a.Passkeys, storedPasskey{ID: []byte{byte(i + 1), 'c', 'a', 'r', 'o', 'l'}, Key: []byte{1}, Alg: passkeyES256, Name: device, Added: now.Unix()})
		}
		a.PasskeysOnly = true
		a.Revision++
		return s.saveAccount(tx, a)
	})
}
