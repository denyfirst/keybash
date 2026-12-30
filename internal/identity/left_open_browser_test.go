//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sessionlimits"
	"golang.org/x/crypto/ssh"
)

// What a page left open does later: a sheet when the browser goes back, the
// answer to a question the person has changed since, a rule another
// administrator changed meanwhile, and the pages of somebody who signed out
// when the next person signs in. Reads are answered by a table; nothing is
// dialled.
func TestBrowserPagesLeftOpen(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 160*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	now := time.Now()
	hash, e := HashPassword(alicePassword)
	if e != nil || store.bootstrap(code, "alice", hash, now) != nil {
		t.Fatal("fixture account failed")
	}
	alice, _, codes := enrollFixture(t, store, "alice", now)
	if _, e := store.CreateAccount("bob", bobPassword); e != nil { // which makes it a team
		t.Fatal("fixture account refused")
	}
	bob, _, bobs := enrollFixture(t, store, "bob", now)
	server, origin := tlsFixture(t)
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{catalogSSHFixture(t)}, echoSSHWorker{}, nil, sessionlimits.Default(), TargetNetworks(serverNetworks, serverProtected))
	if e != nil {
		t.Fatal("browser fixture refused")
	}
	defer l.Close()
	scans := &fixtureScans{keys: map[netip.AddrPort]ssh.PublicKey{}}
	prints := map[string]string{}
	for _, address := range []string{"10.20.0.40", "10.20.0.41", "10.20.0.50", "10.20.0.51"} {
		key := hostKeyFixture(t)
		scans.set(address+":22", key)
		prints[address] = ssh.FingerprintSHA256(key)
	}
	l.mu.Lock()
	l.remote.scan = scans.scan
	l.mu.Unlock()
	servers := map[string]string{}
	for name, address := range map[string]string{"Alpha": "10.20.0.7", "Bravo": "10.20.0.8"} {
		if servers[name], e = store.addServer(alice.ID, name, address, 22, hostKeyFixture(t).Marshal(), now); e != nil {
			t.Fatal("fixture server refused")
		}
	}
	accounts := map[string]string{
		"deploy": accountFixture(t, l, servers["Alpha"], "deploy", "", alice.ID, bob.ID),
		"backup": accountFixture(t, l, servers["Bravo"], "backup", "", bob.ID),
	}
	startTLS(t, server, l)
	data, _ := json.Marshal(struct {
		Origin, Password, BobPassword string
		Codes, BobCodes               []string
		Alice, Bob                    string
		Servers, Accounts, Prints     map[string]string
	}{server.URL, alicePassword, bobPassword, codes[:3], bobs[:2], alice.ID, bob.ID, servers, accounts, prints})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "left-open-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(data)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("browser left-open page checks failed")
	}
}
