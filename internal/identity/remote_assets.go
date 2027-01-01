package identity

import (
	"bytes"
	"html"
	"net/http"
	"strings"

	"github.com/denyfirst/keybash/web"
)

// sessionPage reports whether path names a session page by its shape alone:
// /remote/{ssh|rdp|files}/{account} (ADR 0010, 0011). Whether it opens is
// decided later.
func sessionPage(path string) bool {
	parts := strings.Split(strings.TrimPrefix(path, "/remote/"), "/")
	return strings.HasPrefix(path, "/remote/") && len(parts) == 2 && validID(parts[1]) && (parts[0] == "ssh" || parts[0] == "rdp" || parts[0] == "files")
}

// closedPage answers a session page this person may not open with one page,
// whatever the reason: not on the account, an account or server that is gone,
// the other protocol, or none at all. It names nothing and leads back to the
// servers they can open. It is drawn in the person's chosen scheme.
func closedPage(w http.ResponseWriter, theme string) {
	serveLookPage(w, "remote-closed.html", theme, 404)
}

func (l *Lab) remoteAsset(w http.ResponseWriter, r *http.Request, s *session) bool {
	assets := map[string]string{"/app.mjs": "app.mjs", "/desktop-workspace.mjs": "desktop-workspace.mjs", "/remote.mjs": "remote.mjs", "/paste.mjs": "paste.mjs", "/style.css": "style.css", "/desktop.css": "desktop.css", "/vendor/xterm.js": "vendor/xterm.js", "/vendor/xterm-addon-webgl.js": "vendor/xterm-addon-webgl.js", "/vendor/xterm.css": "vendor/xterm.css",
		// The desktop page on IronRDP (BROWSER-RDP-PAGE.md, 3d), and IronRDP's
		// browser client exactly as vendored and checked against CI's build
		// (scripts/vendor-ironrdp-web.py).
		"/remote-desktop.mjs": "remote-desktop.mjs", "/remote-desktop-input.mjs": "remote-desktop-input.mjs", "/remote-desktop-gfx.mjs": "remote-desktop-gfx.mjs",
		"/vendor/ironrdp/ironrdp_web.js": "vendor/ironrdp/ironrdp_web.js", "/vendor/ironrdp/ironrdp_web_bg.wasm": "vendor/ironrdp/ironrdp_web_bg.wasm",
		// The Files page (ADR 0011).
		"/files.mjs": "files.mjs", "/files-socket.mjs": "files-socket.mjs", "/files.css": "files.css",
		// When access to an open session's account ends (ADR 0016).
		"/session-ends.mjs": "session-ends.mjs",
		// Whether the gateway is still there.
		"/connection.mjs": "connection.mjs",
		// What a session's tab shows until its session is there.
		"/opening.mjs": "opening.mjs",
		// A session under a finger: the keys a phone's keyboard does not have, and a
		// desktop whose screen is a touchpad.
		"/phone.mjs": "phone.mjs", "/remote-desktop-touch.mjs": "remote-desktop-touch.mjs"}
	file := assets[r.URL.Path]
	protocol := ""
	account := ""
	// A session opens on its own page, by the account's ID (ADR 0010):
	// /remote/{ssh|rdp}/{account}.
	if strings.HasPrefix(r.URL.Path, "/remote/") {
		if !sessionPage(r.URL.Path) {
			return false
		}
		parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/remote/"), "/")
		protocol, account = parts[0], parts[1]
		l.mu.Lock()
		// The same checks as opening it: on the account, the server usable,
		// and of the protocol in the path.
		allowed := !l.closed && s.ctx.Err() == nil && l.remote != nil
		if allowed {
			target, _, ok := l.accountLocked(s, account)
			if protocol == "files" {
				// Files is an SSH server's, and only while the server allows it.
				allowed = ok && target.Protocol == "ssh" && l.filesModeLocked(account) != ""
			} else {
				allowed = ok && target.Protocol == protocol
			}
		}
		l.mu.Unlock()
		if !allowed {
			closedPage(w, l.store.preferencesOf(s.owner).Theme)
			return true
		}
		file = "index.html"
		if protocol == "rdp" {
			file = "remote-desktop.html"
		}
		if protocol == "files" {
			file = "files.html"
		}
	}
	if file == "" {
		return false
	}
	scripts := "'self'"
	if protocol == "rdp" {
		// The desktop page runs IronRDP's WebAssembly, which needs this to
		// compile; it does not let the page evaluate JavaScript. No other page
		// has it.
		scripts = "'self' 'wasm-unsafe-eval'"
	}
	// xterm.js writes a terminal's colours and sizes into style elements of its
	// own. No other page does.
	styles := "'self'"
	if protocol == "ssh" {
		styles = "'self' 'unsafe-inline'"
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src "+scripts+"; style-src "+styles+"; font-src 'self'; connect-src "+l.origin+" "+strings.Replace(l.origin, "https:", "wss:", 1)+"; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'; img-src blob:; "+noMarkup)
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(self), clipboard-write=(self)")
	if protocol != "ssh" && protocol != "rdp" {
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=(self)")
	}
	if protocol == "" {
		sendAsset(w, r, file)
		return true
	}
	data, e := web.Assets.ReadFile(file)
	if e != nil {
		refuse(w, 503)
		return true
	}
	// Mark the body tag whatever else it carries. A page that cannot be
	// marked would fall back to the lab login, so it is refused instead.
	mark := `<body data-owned-remote="` + html.EscapeString(protocol) + `" data-account="` + html.EscapeString(account) + `"`
	// A desktop opens with the account's chosen picture, one fixed word, and
	// its zoom, a terminal with its chosen text size, each one of the fixed
	// steps, and every session page in the account's chosen scheme.
	look := l.store.preferencesOf(s.owner)
	if picture := look.Picture; protocol == "rdp" && (picture == "smooth" || picture == "sharp") {
		mark += ` data-picture="` + picture + `"`
	}
	if zoom, ok := stepInput(look.Zoom, desktopZooms); protocol == "rdp" && ok && zoom != "" {
		mark += ` data-zoom="` + zoom + `"`
	}
	if text, ok := stepInput(look.Text, textSizes); protocol == "ssh" && ok && text != "" {
		mark += ` data-text="` + text + `"`
	}
	marked := bytes.Replace(data, []byte("<body"), []byte(mark), 1)
	themed, ok := withLook(marked, look.Theme)
	if bytes.Equal(marked, data) || !ok {
		refuse(w, 503)
		return true
	}
	sendPage(w, themed, http.StatusOK)
	return true
}
