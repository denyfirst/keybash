package identity

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"
	"time"
)

// The Installation page's facts need a ready session and say only the build
// and what this copy serves: no path, address, key or account.
func TestInstallationFactsNeedAReadySession(t *testing.T) {
	_, store, c, _, _ := remoteFixture(t, "https://127.0.0.1:8443")
	w := c.expect("GET", "/api/installation", "", 200)
	var view map[string]any
	if json.Unmarshal(w.Body.Bytes(), &view) != nil {
		t.Fatal("installation facts are not JSON")
	}
	keys := make([]string, 0, len(view))
	for key := range view {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if strings.Join(keys, " ") != "built mode modified others rdp revision servers ssh version" {
		t.Fatalf("installation facts carry %v", keys)
	}
	c.l.mu.Lock()
	ssh, rdp := c.l.remote.ssh != nil, c.l.remote.rdp != nil
	c.l.mu.Unlock()
	if view["ssh"] != ssh || view["rdp"] != rdp || !ssh && !rdp || view["servers"] != float64(1) {
		t.Fatalf("installation facts misdescribe the fixture: %v", view)
	}
	// Who it is for (ADR 0021), and nobody besides the reader: a count, never
	// a name.
	if mode, _ := view["mode"].(string); !validMode(mode) || view["others"] != float64(0) {
		t.Fatalf("installation facts misdescribe who uses it: %v", view)
	}
	for _, leak := range []string{"/etc/", "/var/", "127.0.0.1", "alice", "BEGIN", "keybash-gateway"} {
		if strings.Contains(w.Body.String(), leak) {
			t.Fatalf("installation facts name %q", leak)
		}
	}
	c.expect("POST", "/api/installation", "{}", 404)
	// Without a session, and with one before the second factor, nothing.
	(&custodyClient{t: t, l: c.l}).expect("GET", "/api/installation", "", 401)
	(&custodyClient{t: t, l: c.l}).expect("GET", "/installation", "", 303)
	if _, e := store.CreateAccount("bob", alicePassword); e != nil {
		t.Fatal("second account failed")
	}
	enrollFixture(t, store, "bob", time.Now())
	bob := &custodyClient{t: t, l: c.l}
	bob.expect("POST", "/api/session", inputJSON(map[string]string{"username": "bob", "password": alicePassword}), 204)
	bob.session("challenge")
	bob.expect("GET", "/api/installation", "", 403)
	// The page itself is the workspace document, which shows the part named.
	page := c.expect("GET", "/installation", "", 200)
	if !strings.Contains(page.Body.String(), `data-page="installation"`) || !strings.Contains(page.Body.String(), `id="installation-panel"`) {
		t.Fatal("the workspace has no Installation page")
	}
}

// A test build is a build from source: no release name. What it says about
// itself is internal/version's (TestTheStampIsBelievedOnlyWhole).
func TestATestBuildNamesNoRelease(t *testing.T) {
	_, _, c, _, _ := remoteFixture(t, "https://127.0.0.1:8443")
	var view struct{ Version string }
	if json.Unmarshal(c.expect("GET", "/api/installation", "", 200).Body.Bytes(), &view) != nil || view.Version != "" {
		t.Fatalf("a test build names a release: %q", view.Version)
	}
}
