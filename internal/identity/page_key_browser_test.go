//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// A real browser, Keybash, and another program at the same address on another
// port: the browser sends that program Keybash's cookies, and they open
// nothing (ADR 0032).
func TestBrowserPageKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	now := time.Now()
	hash, e := HashPassword(alicePassword)
	if e != nil || store.bootstrap(code, "alice", hash, now) != nil {
		t.Fatal("fixture account failed")
	}
	alice, _, codes := enrollFixture(t, store, "alice", now)
	if store.setMode(alice.ID, modeTeam, true, activityEntry{Time: now.Unix(), Kind: "mode-chosen", Actor: alice.ID}) != nil {
		t.Fatal("fixture mode refused")
	}
	server, origin := tlsFixture(t)
	l, e := NewPersistent(origin, store)
	if e != nil {
		t.Fatal("persistent browser fixture refused")
	}
	defer l.Close()
	startTLS(t, server, l)
	neighbour := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/seen" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, "<!doctype html><title>Another program</title>")
			return
		}
		cookies := []string{}
		for _, cookie := range r.Cookies() {
			cookies = append(cookies, cookie.Name+"="+cookie.Value)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string][]string{"cookies": cookies})
	}))
	startTLS(t, neighbour, neighbour.Config.Handler)
	data, _ := json.Marshal(struct {
		Origin, Neighbour, Username, Password string
		Codes                                 []string
	}{server.URL, neighbour.URL, "alice", alicePassword, codes[:3]})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "page-key-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(data)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("browser page key checks failed")
	}
}
