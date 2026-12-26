//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/targetguard"
	"github.com/denyfirst/keybash/internal/terminalweb"
)

// network stands between the browser and the gateway. Held, it carries
// nothing and tells neither side, as a VPN that went down does; cut, it closes
// what is open, as a gateway that stopped would.
type network struct {
	front net.Listener
	mu    sync.Mutex
	free  *sync.Cond
	held  bool
	open  map[net.Conn]bool
}

func newNetwork(t *testing.T, gateway string) *network {
	t.Helper()
	front, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal("fixture network failed")
	}
	n := &network{front: front, open: map[net.Conn]bool{}}
	n.free = sync.NewCond(&n.mu)
	go func() {
		for {
			near, e := front.Accept()
			if e != nil {
				return
			}
			far, e := net.Dial("tcp", gateway)
			if e != nil {
				_ = near.Close()
				continue
			}
			n.mu.Lock()
			n.open[near], n.open[far] = true, true
			n.mu.Unlock()
			go n.carry(far, near)
			go n.carry(near, far)
		}
	}()
	t.Cleanup(func() { _ = front.Close(); n.hold(false); n.cut() })
	return n
}

func (n *network) carry(to, from net.Conn) {
	buffer := make([]byte, 32*1024)
	for {
		read, e := from.Read(buffer)
		n.mu.Lock()
		for n.held {
			n.free.Wait()
		}
		n.mu.Unlock()
		if read > 0 {
			if _, failed := to.Write(buffer[:read]); failed != nil {
				e = failed
			}
		}
		if e != nil {
			_ = to.Close()
			_ = from.Close()
			n.mu.Lock()
			delete(n.open, to)
			delete(n.open, from)
			n.mu.Unlock()
			return
		}
	}
}

func (n *network) hold(on bool) { n.mu.Lock(); n.held = on; n.mu.Unlock(); n.free.Broadcast() }

func (n *network) cut() {
	n.mu.Lock()
	defer n.mu.Unlock()
	for conn := range n.open {
		_ = conn.Close()
	}
}

// endingFolder is the Files fixture whose terminal ends at Ctrl+D, as a shell
// does.
type endingFolder struct{ *memoryFolder }

func (endingFolder) OpenSSH(ctx context.Context, _ *targetguard.NamedTarget, _ []byte, _ string, _ sshkey.Credential) (terminalweb.Stream, error) {
	left, right := net.Pipe()
	go func() {
		defer right.Close()
		buffer := make([]byte, 1024)
		for {
			n, e := right.Read(buffer)
			if e != nil || bytes.IndexByte(buffer[:n], 4) >= 0 {
				return
			}
			if _, e = right.Write(buffer[:n]); e != nil {
				return
			}
		}
	}()
	go func() { <-ctx.Done(); _ = left.Close() }()
	return fixtureRemoteStream{left}, nil
}

// answeringProxy opens every desktop: it answers the first message with one
// byte, which the driver's stand-in for IronRDP takes as "connected".
type answeringProxy struct{}

type answeringStream struct {
	answer chan []byte
	done   chan struct{}
	once   sync.Once
	first  sync.Once
}

func (answeringProxy) OpenBrowserRDP(ctx context.Context, _ RDPRequest) (terminalweb.MessageStream, error) {
	s := &answeringStream{answer: make(chan []byte, 1), done: make(chan struct{})}
	go func() { <-ctx.Done(); _ = s.Close() }()
	return s, nil
}
func (s *answeringStream) WriteMessage([]byte) error {
	s.first.Do(func() { s.answer <- []byte{1} })
	return nil
}
func (s *answeringStream) ReadMessage() ([]byte, error) {
	select {
	case m := <-s.answer:
		return m, nil
	case <-s.done:
		return nil, io.EOF
	}
}
func (s *answeringStream) Reason() terminalweb.Reason { return "" }
func (s *answeringStream) Close() error               { s.once.Do(func() { close(s.done) }); return nil }

// A connection that is lost without a word, in a real browser, for a
// terminal, a desktop and Files: each page says that no answer comes, goes on
// when the connection comes back, and ends in its own words and drawing when
// it does not. The gateway ends its side by itself within its minute, in real
// time, and Activity says why. An ending the gateway knows of is never called
// a lost connection.
func TestBrowserLostConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 170*time.Second)
	defer cancel()
	server, _ := tlsFixture(t)
	gateway := server.Listener.Addr().String()
	net := newNetwork(t, gateway)
	origin := "https://" + net.front.Addr().String()
	store, _, _ := bootstrapped(t)
	f := &adminLab{t: t, store: store, now: time.Now(), target: catalogSSHFixture(t)}
	alice, _, codes := enrollFixture(t, store, "alice", f.now)
	if store.setMode(alice.ID, modeTeam, true, activityEntry{Time: f.now.Unix(), Kind: "mode-chosen", Actor: alice.ID}) != nil {
		t.Fatal("fixture mode refused")
	}
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{f.target}, endingFolder{newMemoryFolder()}, answeringProxy{}, sessionlimits.Limits{Total: 8, PerOwner: 8}, TargetNetworks(serverNetworks, serverProtected), WatchCertificates(24*time.Hour))
	if e != nil {
		t.Fatal("remote constructor refused")
	}
	t.Cleanup(func() { _ = l.Close() })
	reads := newFixtureCertificates()
	f.l = l
	l.mu.Lock()
	l.remote.scanRDP = reads.scan
	l.mu.Unlock()
	f.alice = &custodyClient{t: t, l: l}
	f.alice.login()
	f.alice.session("challenge")
	f.alice.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": codes[0]}), 204)
	f.alice.session("ready")
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": codes[1]}), 204)
	id, _ := addDesktop(t, f, reads, "Desk", "10.20.0.8:3389")
	desk := desktopConnection(t, f, f.alice, mustLookup(t, store, "alice"), id)
	shell := accountFixture(t, l, f.target.ID, "deploy", "", alice.ID)
	if store.setServerFiles(alice.ID, f.target.ID, "both") != nil {
		t.Fatal("fixture files refused")
	}
	l.mu.Lock()
	_ = l.reloadServersLocked()
	l.mu.Unlock()
	control, e := token()
	if e != nil {
		t.Fatal("fixture control failed")
	}
	// How each session so far ended, in the record's words.
	endings := func() []string {
		all := []string{}
		for _, entry := range entries(t, store, activityFilter{}) {
			if entry.Kind == "session-ended" {
				all = append(all, entry.Detail["why"])
			}
		}
		return all
	}
	startTLS(t, server, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The driver's own way to the gateway does not go through the network.
		if action, ok := strings.CutPrefix(r.URL.Path, "/__fixture/"); ok {
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control {
				w.WriteHeader(403)
				return
			}
			switch action {
			case "hold":
				net.hold(true)
			case "release":
				net.hold(false)
			case "cut":
				net.cut()
			case "endings":
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(endings())
				return
			default:
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(204)
			return
		}
		l.ServeHTTP(w, r)
	}))
	config, _ := json.Marshal(struct{ Origin, Gateway, Desk, Shell, Cookie, Value, PageKey, Control string }{origin, "https://" + gateway, desk, shell, f.alice.cookie.Name, f.alice.cookie.Value, testPageKey, control})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "lost-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(config)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("the lost connection's browser checks failed")
	}
}
