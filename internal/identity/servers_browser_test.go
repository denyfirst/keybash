//go:build browserlab

package identity

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/targetguard"
	"github.com/denyfirst/keybash/internal/terminalweb"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"
)

// refusingSSHWorker is the echo terminal, except that while refuse is set a
// key is turned down, as the SSH worker reports a server that does not hold it.
type refusingSSHWorker struct{ refuse atomic.Bool }

func (w *refusingSSHWorker) OpenSSH(ctx context.Context, target *targetguard.NamedTarget, pin []byte, user string, c sshkey.Credential) (terminalweb.Stream, error) {
	if _, key := c.(*sshkey.Key); key && w.refuse.Load() {
		return nil, terminalweb.ReasonKey
	}
	return echoSSHWorker{}.OpenSSH(ctx, target, pin, user, c)
}

// TestBrowserServersPage drives the Servers page as an administrator: add a
// server after comparing its fingerprint, choose who may use it, see it in
// the connection form, and remove it. Then a desktop: add it with the line from
// its console, see Windows renew its certificate, and accept the new one the
// same way. Last, a desktop added without the check, and checked later. Reads
// are answered by tables, as in the store tests; nothing is dialled.
func TestBrowserServersPage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	catalog := catalogSSHFixture(t)
	desk := &desktopWorker{}
	terminals := &refusingSSHWorker{}
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{catalog}, terminals, desk, sessionlimits.Default(), TargetNetworks(serverNetworks, serverProtected), WatchCertificates(24*time.Hour))
	if e != nil {
		t.Fatal("servers browser fixture refused")
	}
	defer l.Close()
	scans := &fixtureScans{keys: map[netip.AddrPort]ssh.PublicKey{}}
	key := hostKeyFixture(t)
	scans.set("10.20.0.7:22", key)
	// Where Build box may move: its own key answers at .17, another at .27.
	moved := hostKeyFixture(t)
	scans.set("10.20.0.17:22", key)
	scans.set("10.20.0.27:22", moved)
	reads := newFixtureCertificates()
	first, renewed, side, elsewhere := windowsLeaf(t, nil), windowsLeaf(t, nil), windowsLeaf(t, nil), windowsLeaf(t, nil)
	reads.set("10.20.0.8:3389", first)
	reads.set("10.20.0.10:3389", side)
	// Where Desk may move: another certificate answers at .28.
	reads.set("10.20.0.28:3389", elsewhere)
	l.mu.Lock()
	l.remote.scan = scans.scan
	l.remote.scanRDP = reads.scan
	l.mu.Unlock()
	control, e := token()
	if e != nil {
		t.Fatal("fixture control failed")
	}
	// The desktop shared with a password: whether its proxy was asked to sign
	// in, as whom, and whether with the password set last. Only this test can
	// ask, and the password itself is never in the answer.
	sharedPassword := "Synthetic-desk-password-41c9"
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The driver turns the servers' refusal of keys on and off.
		if r.URL.Path == "/__fixture/refuse-keys" {
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control {
				w.WriteHeader(403)
				return
			}
			terminals.refuse.Store(r.URL.Query().Get("on") == "1")
			w.WriteHeader(204)
			return
		}
		// A server moves on another day than it was added: once the driver
		// has edited it, the limits of that minute start over, so they do not
		// reach the desktops added next.
		if r.URL.Path == "/__fixture/next-minute" {
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control {
				w.WriteHeader(403)
				return
			}
			l.mu.Lock()
			delete(l.attempts, "scan:alice")
			delete(l.attempts, "servers:alice")
			l.mu.Unlock()
			w.WriteHeader(204)
			return
		}
		// Someone put on an account beside its May ask, as a store from
		// before ADR 0019's rule could hold: the page shows it by the rule.
		if r.URL.Path == "/__fixture/standing" {
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control {
				w.WriteHeader(403)
				return
			}
			person, e := l.store.lookup(r.URL.Query().Get("person"))
			account := r.URL.Query().Get("account")
			if e != nil || !validID(account) || l.store.update(func(tx *bolt.Tx) error {
				a, revision, e := l.store.serverAccount(tx, account)
				if e != nil {
					return e
				}
				at, _ := slices.BinarySearch(a.People, person.ID)
				a.People = slices.Insert(a.People, at, person.ID)
				return l.store.putServerAccount(tx, a, revision)
			}) != nil {
				w.WriteHeader(400)
				return
			}
			l.mu.Lock()
			reloaded := l.reloadServersLocked()
			l.mu.Unlock()
			if reloaded != nil {
				w.WriteHeader(500)
				return
			}
			w.WriteHeader(204)
			return
		}
		if r.URL.Path == "/__fixture/desktop" {
			if r.Method != "GET" || r.Header.Get("X-Fixture-Control") != control {
				w.WriteHeader(403)
				return
			}
			desk.mu.Lock()
			answer := struct {
				Calls    int32  `json:"calls"`
				Username string `json:"username"`
				Password bool   `json:"password"`
			}{desk.calls.Load(), desk.username, desk.password == sharedPassword+"-2"}
			desk.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
		l.ServeHTTP(w, r)
	})
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	config, _ := json.Marshal(struct{ Origin, Code, Password, Catalog, Fingerprint, Moved, Desktop, Renewed, Side, Elsewhere, Control, SharedPassword string }{origin, code, alicePassword, catalog.ID, ssh.FingerprintSHA256(key), ssh.FingerprintSHA256(moved), certificatePrint(first), certificatePrint(renewed), certificatePrint(side), certificatePrint(elsewhere), control, sharedPassword})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "servers-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(config)
	command.Stderr = os.Stderr
	output, e := command.StdoutPipe()
	if e != nil || command.Start() != nil {
		t.Fatal("servers page browser checks did not start")
	}
	// The driver says when it wants Windows to have renewed its certificate;
	// the gateway then finds out by itself, as it does on its schedule.
	lines := bufio.NewScanner(output)
	for lines.Scan() {
		if lines.Text() == "KB_RENEW" {
			// Windows renews months after the adding, not within the same
			// minute of reads and changes, so their limits do not reach the
			// check.
			l.mu.Lock()
			delete(l.attempts, "scan:alice")
			delete(l.attempts, "servers:alice")
			l.mu.Unlock()
			reads.set("10.20.0.8:3389", renewed)
			l.readCertificates(ctx)
			continue
		}
		fmt.Println(lines.Text())
	}
	if command.Wait() != nil {
		t.Fatal("servers page browser checks failed")
	}
	scans.mu.Lock()
	defer scans.mu.Unlock()
	if scans.calls < 2 {
		t.Fatal("the page did not read the server's identity before adding it")
	}
}
