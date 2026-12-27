//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/webcert"
)

// TestBrowserOwnCertificate drives what administrators see of Keybash's own
// certificate (ADR 0037): one that has ended, files that are not taken, one
// that ends soon and one that is fine, each put on the server while the page
// is open. The driver asks for a pair and for the gateway's look by controls
// that exist only in this file.
func TestBrowserOwnCertificate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	server := httptest.NewUnstartedServer(nil)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	origin := "https://" + server.Listener.Addr().String()
	control, e := token()
	if e != nil {
		t.Fatal("fixture entropy failed")
	}
	start := time.Now().Truncate(time.Second)
	var now atomic.Int64
	now.Store(start.Unix())
	clock := func() time.Time { return time.Unix(now.Load(), 0) }
	files := newCertificateFiles(t)
	files.put("127.0.0.1", start.Add(-90*aDay), start.Add(-2*aDay))
	keeper, problem := webcert.Open(files.cert, files.key, "127.0.0.1", nil, clock, io.Discard)
	if problem != webcert.None {
		t.Fatalf("the gateway would not start: %s", problem)
	}
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{catalogSSHFixture(t)}, echoSSHWorker{}, nil, sessionlimits.Default(), TargetNetworks(serverNetworks, serverProtected))
	if e != nil {
		t.Fatal("certificate browser fixture refused")
	}
	defer l.Close()
	l.mu.Lock()
	l.now = clock
	e = WebCertificate(keeper)(l)
	l.mu.Unlock()
	if e != nil {
		t.Fatal(e)
	}
	f := &certificateLab{adminLab: &adminLab{t: t, l: l, store: store, now: start}, files: files}
	look := func() {
		now.Add(61)
		l.mu.Lock()
		l.certificateDueLocked()
		l.mu.Unlock()
		for {
			l.mu.Lock()
			looking := l.certificate.looking
			l.mu.Unlock()
			if !looking {
				return
			}
			time.Sleep(2 * time.Millisecond)
		}
	}
	look()
	pairs := map[string]func(){
		"other-name": func() { files.put("vault.lan", start.Add(-aDay), start.Add(200*aDay)) },
		"soon":       func() { files.put("127.0.0.1", start.Add(-70*aDay), start.Add(20*aDay)) },
		"good":       func() { files.put("127.0.0.1", start.Add(-30*aDay), start.Add(60*aDay)) },
	}
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		action, ok := strings.CutPrefix(r.URL.Path, "/__fixture/")
		if !ok {
			l.ServeHTTP(w, r)
			return
		}
		put := pairs[action]
		if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control || put == nil {
			w.WriteHeader(403)
			return
		}
		put()
		look()
		look()
		w.WriteHeader(204)
	})
	server.StartTLS()
	defer server.Close()
	config, _ := json.Marshal(struct {
		Origin, Code, Password, Control, Screenshots string
		Unix                                         int64
	}{origin, code, alicePassword, control, os.Getenv("KEYBASH_CERTIFICATE_SCREENSHOTS"), start.Unix()})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "certificate-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(config)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("certificate browser checks failed")
	}
	if got := f.said(); got != "ended -48h, refused other-name, taken 480h, ends 480h, taken 1440h, taken 480h, ends 480h" {
		t.Fatalf("Activity says %q", got)
	}
}
