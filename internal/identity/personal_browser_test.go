//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sessionlimits"
)

// TestBrowserPersonalMode drives the one question after setup and Personal
// mode (ADR 0021): the question alone on the page, Just me's short menu, a
// new account that is its administrator's, Use with a team, the way back
// refused while an invite waits, and allowed once nobody else remains.
func TestBrowserPersonalMode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	server := httptest.NewUnstartedServer(nil)
	origin := "https://" + server.Listener.Addr().String()
	catalog := catalogSSHFixture(t)
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{catalog}, echoSSHWorker{}, nil, sessionlimits.Default(), TargetNetworks(serverNetworks, serverProtected))
	if e != nil {
		t.Fatal("personal mode browser fixture refused")
	}
	defer l.Close()
	server.Config.Handler = l
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	config, _ := json.Marshal(struct{ Origin, Code, Password, Server string }{origin, code, alicePassword, catalog.ID})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "personal-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(config)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("personal mode browser checks failed")
	}
	// The page's answers are the store's.
	if got := store.currentMode(); got != modePersonal {
		t.Fatalf("the copy ends in %q", got)
	}
	found := entries(t, store, activityFilter{Kinds: map[string]bool{"mode-chosen": true, "mode-changed": true}})
	if len(found) != 3 || found[2].Kind != "mode-chosen" || found[2].Detail["to"] != modePersonal || found[1].Detail["to"] != modeTeam || found[0].Detail["to"] != modePersonal {
		t.Fatalf("recorded %+v", found)
	}
}
