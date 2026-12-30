package identity

import (
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// What every answer carries, whatever it is, written out so that a line that
// goes missing is seen: no other site frames, reads or opens a page of
// Keybash, no page sends its address anywhere, and none loads or reaches
// anything but Keybash.
func TestEveryAnswerCarriesItsHeaders(t *testing.T) {
	common := map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"Referrer-Policy":              "no-referrer",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Strict-Transport-Security":    "max-age=31536000",
		"Cache-Control":                "no-store",
		"Permissions-Policy":           "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=(self)",
		"Content-Security-Policy":      "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'; require-trusted-types-for 'script'; trusted-types 'none'",
	}
	with := func(changes ...string) map[string]string {
		all := maps.Clone(common)
		for i := 0; i < len(changes); i += 2 {
			all[changes[i]] = changes[i+1]
		}
		return all
	}
	check := func(c *custodyClient, method, path string, status int, want map[string]string) {
		t.Helper()
		w := c.expect(method, path, "", status)
		for name, value := range want {
			if got := w.Header().Values(name); len(got) != 1 || got[0] != value {
				t.Errorf("%s %s: %s is %q, want %q", method, path, name, got, value)
			}
		}
		for _, name := range []string{"Access-Control-Allow-Origin", "Access-Control-Allow-Credentials", "Server"} {
			if got := w.Header().Values(name); len(got) != 0 {
				t.Errorf("%s %s: %s is %q", method, path, name, got)
			}
		}
	}
	// The policy of a session's page: script is what else its scripts may do,
	// and style what else its styles may.
	session := func(origin, script, style string) string {
		return "default-src 'none'; script-src 'self'" + script + "; style-src 'self'" + style + "; font-src 'self'; connect-src " + origin + " " + strings.Replace(origin, "https:", "wss:", 1) +
			"; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; img-src blob:; require-trusted-types-for 'script'; trusted-types 'none'"
	}
	const kept, clipboard = "private, no-cache", "camera=(), microphone=(), geolocation=(), clipboard-read=(self), clipboard-write=(self)"

	f := filesFixture(t)
	f.setFiles("both")
	nobody := &custodyClient{t: t, l: f.l}
	check(nobody, "GET", "/login", 200, common)
	check(nobody, "GET", "/", http.StatusSeeOther, common)
	check(nobody, "GET", "/api/session", 401, common)
	check(nobody, "GET", "/custody.mjs", 200, with("Cache-Control", kept))
	check(f.alice, "GET", "/api/users", 200, common)
	check(f.alice, "GET", "/api/nothing", 404, common)
	for _, path := range []string{"/", "/files", "/account", "/installation", "/users", "/servers", "/accounts", "/sessions", "/activity", "/backups", "/alerts", "/requests", "/servers/" + f.server} {
		check(f.alice, "GET", path, 200, common)
	}
	// Only a terminal's and a desktop's page read the clipboard, and only a
	// desktop's compiles WebAssembly.
	check(f.bob, "GET", "/remote/ssh/"+f.account, 200, with("Content-Security-Policy", session(f.origin, "", " 'unsafe-inline'"), "Permissions-Policy", clipboard))
	check(f.bob, "GET", "/remote/files/"+f.account, 200, with("Content-Security-Policy", session(f.origin, "", "")))
	check(f.bob, "GET", "/files.mjs", 200, with("Content-Security-Policy", session(f.origin, "", ""), "Cache-Control", kept))
	check(f.bob, "GET", "/remote/ssh/"+anyID, 404, common)

	d, reads, _ := desktopFixture(t)
	bob, b := d.person("bob", roleUser)
	server, _ := addDesktop(t, d, reads, "Desk", "10.20.0.8:3389")
	desk := desktopConnection(t, d, bob, b, server)
	check(bob, "GET", "/remote/rdp/"+desk, 200, with("Content-Security-Policy", session(d.l.origin, " 'wasm-unsafe-eval'", ""), "Permissions-Policy", clipboard))

	// What does not come from Keybash's own address gets them as well, and
	// may write nothing to the clipboard either.
	r, w := request(d.l, "GET", "/login", "", ""), httptest.NewRecorder()
	r.Host = "attacker.invalid"
	d.l.ServeHTTP(w, r)
	for name, value := range with("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=()") {
		if got := w.Header().Get(name); w.Code != 403 || got != value {
			t.Errorf("another host: %d with %s %q, want %q", w.Code, name, got, value)
		}
	}
}
