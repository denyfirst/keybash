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
	// went, and Activity names each, with each use and the refusal.
	alice := mustLookup(t, store, "alice")
	if len(alice.Passkeys) != 1 || alice.Passkeys[0].Name != "Work laptop" || alice.Passkeys[0].Synced || alice.Passkeys[0].Used == 0 {
		t.Fatalf("alice holds %d passkeys", len(alice.Passkeys))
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
		{"signed-in", "passkey", "Work laptop", 2}, {"confirmed", "passkey", "Work laptop", 2}, {"sign-in-refused", "step", "passkey", 1},
	} {
		if got := count(want.kind, want.key, want.value); got != want.n {
			t.Errorf("%s with %s %q: %d entries, not %d", want.kind, want.key, want.value, got, want.n)
		}
	}
}
