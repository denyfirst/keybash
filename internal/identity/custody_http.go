package identity

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/keybash/web"
)

// workspaceBody is the workspace document's body tag, which names the
// session's stage when the page is served; workspaceRoot is its root tag,
// which carries how the account chose its pages to look.
const (
	workspaceBody = `<body class="workspace" data-screen="account">`
	workspaceRoot = `<html lang="en">`
)

// workspacePage reports whether path is one of the workspace's pages: Your
// servers, Files, Your account, Installation, People, Servers, Accounts,
// Requests, Sessions, Activity, Backups and Alerts, and one person's, one
// server's or one server account's own page by its ID.
func workspacePage(path string) bool {
	switch path {
	case "/", "/files", "/account", "/installation", "/users", "/servers", "/accounts", "/sessions", "/activity", "/backups", "/alerts", "/requests":
		return true
	}
	for _, prefix := range []string{"/users/", "/servers/", "/accounts/"} {
		if id, ok := strings.CutPrefix(path, prefix); ok {
			return validID(id)
		}
	}
	return false
}

// workspaceAssets are the files of the sign-in page and the workspace, which
// anybody may read. session-ends.mjs is here for how a date is written.
var workspaceAssets = map[string]string{"/custody.mjs": "custody.mjs", "/systems.mjs": "systems.mjs", "/clock.mjs": "clock.mjs", "/away.mjs": "away.mjs", "/certificate.mjs": "certificate.mjs",
	"/session-ends.mjs": "session-ends.mjs", "/page-key.mjs": "page-key.mjs", "/unseen.mjs": "unseen.mjs", "/auth.css": "auth.css", "/custody.css": "custody.css", "/keybash.css": "keybash.css", web.FontPath: "schibsted-grotesk.woff2"}

// serveWorkspace sends the workspace already in the layout of the session's
// stage, so moving between pages never shows the second-factor layout for a
// moment, and in the account's chosen look, so it never flashes the other
// scheme. The stage only picks a layout: every API call checks it again.
// "choose" is a ready administrator's while the question of ADR 0021 waits.
// The look is written only from its few fixed words.
func serveWorkspace(w http.ResponseWriter, stage string, look preferences) {
	data, err := web.Assets.ReadFile("custody-workspace.html")
	if err != nil || bytes.Count(data, []byte(workspaceBody)) != 1 || bytes.Count(data, []byte(workspaceRoot)) != 1 || stage != "enroll" && stage != "challenge" && stage != "ready" && stage != "choose" || !look.valid() {
		refuse(w, http.StatusInternalServerError)
		return
	}
	tag := strings.TrimSuffix(workspaceBody, ">") + ` data-stage="` + stage + `">`
	root := strings.TrimSuffix(workspaceRoot, ">")
	if look.Theme != "" {
		root += ` data-theme="` + look.Theme + `"`
	}
	if look.Menu != "" {
		root += ` data-menu="` + look.Menu + `"`
	}
	if look.Servers != "" {
		root += ` data-servers="` + look.Servers + `"`
	}
	data = bytes.Replace(data, []byte(workspaceBody), []byte(tag), 1)
	sendPage(w, bytes.Replace(data, []byte(workspaceRoot), []byte(root+">"), 1), http.StatusOK)
}

// sendPage sends a page, which no browser keeps.
func sendPage(w http.ResponseWriter, page []byte, status int) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	allowTime(w, len(page))
	w.WriteHeader(status)
	_, _ = w.Write(page)
}

// lookCookie carries the scheme an account chose to the pages drawn before
// anyone signs in, so the sign-in page looks like the workspace it opens. The
// account keeps the choice; the browser holds only a copy of one fixed word,
// "light" or "dark", which this server writes when it draws a workspace page
// or the choice changes. Following the system holds nothing.
const lookCookie = "keybash-look"

func lookCookieOf(theme string) *http.Cookie {
	cookie := &http.Cookie{Name: lookCookie, Path: "/", MaxAge: -1, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
	if theme == "light" || theme == "dark" {
		cookie.Value, cookie.MaxAge = theme, 400*24*60*60
	}
	return cookie
}

// requestLook reads that copy: exactly one such cookie, holding one of the
// two words. Anything else is the system's look.
func requestLook(r *http.Request) string {
	value, count := "", 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == lookCookie {
			value = cookie.Value
			count++
		}
	}
	// The words returned are this program's own, never the cookie's bytes.
	if count == 1 {
		switch value {
		case "light":
			return "light"
		case "dark":
			return "dark"
		}
	}
	return ""
}

// withLook writes a scheme on a page's root tag, so the page is drawn in it
// from its first paint. Only the two words are written; a page without
// exactly one root tag is refused rather than drawn in the other scheme.
func withLook(data []byte, theme string) ([]byte, bool) {
	if bytes.Count(data, []byte(workspaceRoot)) != 1 {
		return nil, false
	}
	var root string
	switch theme {
	case "light":
		root = `<html lang="en" data-theme="light">`
	case "dark":
		root = `<html lang="en" data-theme="dark">`
	default:
		return data, true
	}
	return bytes.Replace(data, []byte(workspaceRoot), []byte(root), 1), true
}

// serveLookPage sends one of the pages drawn outside the workspace, the
// sign-in page or the closed session page, in the given scheme.
func serveLookPage(w http.ResponseWriter, name, theme string, status int) {
	data, err := web.Assets.ReadFile(name)
	if err != nil {
		refuse(w, http.StatusInternalServerError)
		return
	}
	page, ok := withLook(data, theme)
	if !ok {
		refuse(w, http.StatusInternalServerError)
		return
	}
	sendPage(w, page, status)
}

func readFields(w http.ResponseWriter, r *http.Request, limit int, names ...string) (map[string]string, bool) {
	if r.Header.Get("Content-Type") != "application/json" {
		return nil, false
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
	if e != nil {
		return nil, false
	}
	defer clear(data)
	return parseFields(data, limit, names...)
}

// readFieldsOr is readFields that also takes the request with every field in
// more as well: each set exactly as readFields sets them, nothing else.
func readFieldsOr(w http.ResponseWriter, r *http.Request, limit int, names, more []string) (map[string]string, bool) {
	if r.Header.Get("Content-Type") != "application/json" {
		return nil, false
	}
	data, e := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(limit)))
	if e != nil {
		return nil, false
	}
	defer clear(data)
	if fields, ok := parseFields(data, limit, slices.Concat(names, more)...); ok {
		return fields, true
	}
	return parseFields(data, limit, names...)
}
func parseFields(data []byte, limit int, names ...string) (map[string]string, bool) {
	if len(data) == 0 || len(data) > limit || !scalarJSON(data) {
		return nil, false
	}
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		allowed[name] = true
	}
	d := json.NewDecoder(bytes.NewReader(data))
	first, e := d.Token()
	if e != nil || first != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]string, len(names))
	for d.More() {
		key, e := d.Token()
		name, ok := key.(string)
		if e != nil || !ok || !allowed[name] {
			return nil, false
		}
		if _, duplicate := fields[name]; duplicate {
			return nil, false
		}
		var raw json.RawMessage
		if d.Decode(&raw) != nil || len(raw) == 0 || raw[0] != '"' {
			return nil, false
		}
		var value string
		if json.Unmarshal(raw, &value) != nil || len(value) > 64*1024 {
			return nil, false
		}
		fields[name] = value
	}
	last, e := d.Token()
	if e != nil || last != json.Delim('}') || len(fields) != len(names) || d.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return fields, true
}
func jsonReply(w http.ResponseWriter, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(value)
}

func (l *Lab) bootstrapHTTP(w http.ResponseWriter, r *http.Request) {
	fields, ok := readFields(w, r, 16*1024, "code", "username", "password")
	if !ok || !usernameInput(fields["username"]) || !passwordInput(fields["password"]) {
		refuse(w, 400)
		return
	}
	defer clear(fields)
	l.mu.Lock()
	closed, now := l.closed, l.now()
	l.mu.Unlock()
	// The code has 256 random bits and is read before anything is derived, so a
	// wrong one is neither a guess nor work, and is counted nowhere: nobody's
	// wrong codes keep the right one waiting (ADR 0033).
	if closed || !l.store.bootstrapValid(fields["code"], now) {
		refuse(w, 401)
		return
	}
	if !l.slot(r.Context()) {
		identityError(w, errLimited)
		return
	}
	defer func() { <-l.derive }()
	hash, e := HashPassword(fields["password"])
	if e != nil {
		refuse(w, 400)
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	first := activityEntry{Time: l.now().Unix(), Kind: "first-admin", Source: l.source(r)}
	if l.closed || r.Context().Err() != nil || l.store.bootstrap(fields["code"], fields["username"], hash, l.now(), first) != nil {
		refuse(w, 401)
		return
	}
	if !l.refreshLocked(fields["username"]) {
		refuse(w, 503)
		return
	}
	page, _ := requestPageKey(r)
	// The bootstrap code already proved operator authority for this account.
	raw, e := l.issueLocked(newSession{username: fields["username"], source: l.source(r), page: page, setupProved: true})
	if e != nil {
		identityError(w, e)
		return
	}
	http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
	w.WriteHeader(204)
}
func (l *Lab) serveDurable(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=(self)")
	if r.URL.Path == "/api/remote/socket" {
		l.remoteSocket(w, r)
		return
	}
	if r.URL.Path == "/api/remote/desktop" {
		l.remoteDesktop(w, r)
		return
	}
	if r.URL.Path == "/api/remote/files-socket" {
		l.remoteFilesSocket(w, r)
		return
	}
	// Read bounded bodies before taking the account/session mutex. A slow
	// client must not hold logout, expiry or another user's authentication.
	if r.Method != "GET" {
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(5 * time.Second))
		original := r.Body
		body, e := io.ReadAll(http.MaxBytesReader(w, original, 96*1024))
		_ = original.Close()
		_ = controller.SetReadDeadline(time.Time{})
		if e != nil {
			refuse(w, 400)
			return
		}
		defer clear(body)
		r.Body = io.NopCloser(bytes.NewReader(body))
	}
	if r.Method == "GET" {
		if name := workspaceAssets[r.URL.Path]; name != "" {
			sendAsset(w, r, name)
			return
		}
		switch r.URL.Path {
		case "/login":
			serveLookPage(w, "custody-login.html", requestLook(r), http.StatusOK)
			return
		case "/api/setup":
			ready, e := l.store.initialized()
			if e != nil {
				refuse(w, 503)
				return
			}
			// Passkeys are offered only under a name (ADR 0022).
			_, passkeys := passkeyRP(l.origin)
			jsonReply(w, struct {
				Initialized bool `json:"initialized"`
				Passkeys    bool `json:"passkeys"`
			}{ready, passkeys})
			return
		}
	}
	// A sign-in without a page key would start a session nobody could use. It
	// is refused before any attempt is counted or a password checked.
	key, keyed := requestPageKey(r)
	if signInPath(r) && !keyed {
		refuse(w, 400)
		return
	}
	if r.URL.Path == "/api/bootstrap" && r.Method == "POST" {
		l.bootstrapHTTP(w, r)
		return
	}
	if r.URL.Path == "/api/invite" && r.Method == "POST" {
		l.inviteHTTP(w, r)
		return
	}
	if r.URL.Path == "/api/password-reset" && r.Method == "POST" {
		l.passwordResetHTTP(w, r)
		return
	}
	if (r.URL.Path == "/api/passkey/sign-in/options" || r.URL.Path == "/api/passkey/sign-in") && r.Method == "POST" {
		if r.URL.Path == "/api/passkey/sign-in" {
			l.passkeySignInHTTP(w, r)
		} else {
			l.passkeySignInOptionsHTTP(w, r)
		}
		return
	}
	if r.URL.Path == "/api/session" && r.Method == "POST" {
		fields, ok := readInput(w, r, "username", "password")
		if !ok || !usernameInput(fields["username"]) || !passwordInput(fields["password"]) {
			refuse(w, 400)
			return
		}
		raw, e := l.loginFrom(r.Context(), l.source(r), key, cookieValue(r, browserCookie), fields["username"], fields["password"], requestToken(r))
		clear(fields)
		if e != nil {
			identityError(w, e)
			return
		}
		http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
		w.WriteHeader(204)
		return
	}
	// The workspace is one document with a page per path; the script shows
	// the part the path names. Loading a page is no activity, since the cookie
	// alone does it: the page says so itself (/api/session/use).
	page := r.Method == "GET" && workspacePage(r.URL.Path)
	id, valid := tokenID(requestToken(r))
	l.mu.Lock()
	s := l.liveLocked(id)
	if !valid || s == nil || needsPageKey(r) && !s.page.is(key) || askedInAnother(r, l.csrf(id)) {
		l.mu.Unlock()
		// A session page opened signed out, as from a bookmark, signs in first
		// like any page; nothing about the account is looked at.
		if page || r.Method == "GET" && sessionPage(r.URL.Path) {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		} else {
			refuse(w, 401)
		}
		return
	}
	if r.Method != "GET" && subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(l.csrf(id))) != 1 {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	if r.URL.Path == "/api/session" && r.Method == "DELETE" {
		l.forgetLocked(id)
		l.mu.Unlock()
		http.SetCookie(w, sessionCookie("", -1))
		w.WriteHeader(204)
		return
	}
	if r.URL.Path == "/api/session/use" && r.Method == "POST" {
		// The person opened a page: the fifteen minutes start again.
		s.last = l.now()
		l.mu.Unlock()
		w.WriteHeader(204)
		return
	}
	if page {
		stage, owner, admin := s.stage, s.owner, s.stage == "ready" && l.roleLocked(s) == roleAdmin
		l.mu.Unlock()
		// The question waits alone, so the menu never shows for a moment
		// before it.
		if admin && l.store.currentMode() == modeAsk {
			stage = "choose"
		}
		look := l.store.preferencesOf(owner)
		// The browser's copy of the scheme follows the account's choice.
		if look.valid() && requestLook(r) != look.Theme {
			http.SetCookie(w, lookCookieOf(look.Theme))
		}
		serveWorkspace(w, stage, look)
		return
	}
	if r.URL.Path == "/api/session" && r.Method == "GET" {
		data := struct {
			Username string `json:"username"`
			CSRF     string `json:"csrf"`
			Stage    string `json:"stage"`
			Remote   bool   `json:"remote"`
			Setup    bool   `json:"setup"` // first enrollment still needs the operator's setup code
			Role     string `json:"role"`  // which pages to show; the server checks every request
			// A newer release than this copy, told to administrators only.
			Update string `json:"update,omitempty"`
			// The last backup failed (ADR 0015), told to administrators only.
			BackupFailed bool `json:"backup_failed,omitempty"`
			// A channel's last alert was not delivered (ADR 0024), told to
			// administrators only.
			AlertsFailed bool `json:"alerts_failed,omitempty"`
			// Keybash's own certificate needs someone (ADR 0037), told to
			// administrators only.
			Certificate *certificateNotice `json:"certificate,omitempty"`
			// Who this Keybash is for (ADR 0021), told to administrators
			// only: "ask", "personal" or "team". It changes what the pages
			// show, never what the server allows.
			Mode string `json:"mode,omitempty"`
			// Passkeys are offered: browsers reach this copy by a name.
			Passkeys bool `json:"passkeys"`
			// The person signs in with passkeys only (ADR 0022), so the
			// pages ask them for no code.
			PasskeysOnly bool `json:"passkeysOnly"`
		}{s.username, l.csrf(id), s.stage, l.remote != nil, s.stage == "enroll" && !s.replacing && !s.setupProved, roleWord(l.roleLocked(s)), "", false, false, nil, "", false, false}
		_, data.Passkeys = passkeyRP(l.origin)
		data.PasskeysOnly = data.Passkeys && l.accounts[s.username] != nil && l.accounts[s.username].passkeysOnly
		admin := s.stage == "ready" && l.roleLocked(s) == roleAdmin
		if admin {
			data.Update = l.newerLocked()
			data.BackupFailed = l.backupFailedLocked()
			data.AlertsFailed = l.alertsFailedLocked()
			data.Certificate = l.certificateNoticeLocked()
		}
		store := l.store
		l.mu.Unlock()
		if admin && store != nil {
			data.Mode = store.currentMode()
		}
		jsonReply(w, data)
		return
	}
	if r.URL.Path == "/api/mfa/enrollment" && r.Method == "POST" {
		// A first enrollment reveals a seed only after the operator's one-time
		// setup code (or the bootstrap code) is proved; the password alone is
		// not enough. A replacement relies on its fresh reauthentication.
		needSetup := s.stage == "enroll" && !s.replacing && !s.setupProved
		var fields map[string]string
		var ok bool
		if needSetup {
			fields, ok = readFields(w, r, 1024, "setup")
		} else {
			fields, ok = readFields(w, r, 1024)
		}
		if !ok || s.stage != "enroll" || s.replacing && !l.now().Before(s.reauthUntil) {
			l.mu.Unlock()
			refuse(w, 403)
			return
		}
		if needSetup {
			// 256 random bits: a wrong one is no guess, and is counted nowhere.
			valid := l.store.enrollmentValid(s.owner, fields["setup"], l.now())
			clear(fields)
			if !valid {
				l.mu.Unlock()
				refuse(w, 403)
				return
			}
			s.setupProved = true
		}
		if s.pendingSeed == "" {
			var e error
			s.pendingSeed, e = newSeed()
			if e != nil {
				l.mu.Unlock()
				refuse(w, 503)
				return
			}
		}
		seed, username := s.pendingSeed, s.username
		l.mu.Unlock()
		modules, e := seedQR(username, seed)
		if e != nil {
			refuse(w, 503)
			return
		}
		jsonReply(w, struct {
			Secret string   `json:"secret"`
			QR     []string `json:"qr"` // the same seed, for a phone to scan
		}{seed, modules})
		return
	}
	if r.URL.Path == "/api/mfa/confirm" && r.Method == "POST" {
		fields, ok := readFields(w, r, 1024, "code")
		if !ok {
			l.mu.Unlock()
			refuse(w, 400)
			return
		}
		raw, codes, e := l.confirmEnrollmentLocked(id, fields["code"])
		clear(fields)
		if e == nil {
			http.SetCookie(w, l.sessionCookieLocked(raw))
			l.rememberBrowserLocked(w, s.owner, s.page)
		}
		l.mu.Unlock()
		if e != nil {
			identityError(w, e)
			return
		}
		jsonReply(w, struct {
			Codes recoveryCodes `json:"codes"`
		}{codes})
		return
	}
	if r.URL.Path == "/api/mfa/verify" && r.Method == "POST" {
		fields, ok := readFields(w, r, 1024, "code")
		if !ok {
			l.mu.Unlock()
			refuse(w, 400)
			return
		}
		raw, e := l.finishFactorLocked(id, fields["code"])
		clear(fields)
		if e == nil {
			http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
			l.rememberBrowserLocked(w, s.owner, s.page)
		}
		l.mu.Unlock()
		if e != nil {
			identityError(w, e)
			return
		}
		w.WriteHeader(204)
		return
	}
	if l.readyLocked(id, false) != s {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	if r.Method == "GET" {
		l.mu.Unlock()
		if l.remoteAsset(w, r, s) {
			return
		}
		l.mu.Lock()
		s = l.readyLocked(id, false)
		if s == nil {
			l.mu.Unlock()
			refuse(w, 401)
			return
		}
	}
	// A person's own passkeys (ADR 0022), and confirming with one.
	if r.URL.Path == "/api/passkeys" || strings.HasPrefix(r.URL.Path, "/api/passkeys/") || strings.HasPrefix(r.URL.Path, "/api/reauth/passkey") {
		l.passkeysHTTP(w, r, id, s)
		return
	}
	if strings.HasPrefix(r.URL.Path, "/api/preferences") && r.Method == "POST" && !l.attemptLocked("look:"+s.username, lookAttempts) {
		l.mu.Unlock()
		identityError(w, errLimited)
		return
	}
	if r.URL.Path == "/api/preferences" && r.Method == "POST" {
		// How this account's pages look, for every role: it reaches no server
		// and changes no security, so a ready session is enough, as for a
		// card's mark. Both choices come together, as exact words.
		owner := s.owner
		l.mu.Unlock()
		fields, ok := readFields(w, r, 256, "theme", "menu")
		p, valid := preferenceInput(fields["theme"], fields["menu"])
		if !ok || !valid {
			refuse(w, 400)
			return
		}
		// The desktop picture and zoom and the terminal's text size are chosen
		// on their own pages and kept.
		if l.store.changePreferences(owner, func(old *preferences) { old.Theme, old.Menu = p.Theme, p.Menu }) != nil {
			refuse(w, 503)
			return
		}
		http.SetCookie(w, lookCookieOf(p.Theme))
		w.WriteHeader(204)
		return
	}
	if r.URL.Path == "/api/preferences/picture" && r.Method == "POST" {
		// How this account's desktops open on a scaled screen. Like the look,
		// it reaches no server and changes no security: it only picks one of
		// the sizes the desktop bounds already allow.
		owner := s.owner
		l.mu.Unlock()
		fields, ok := readFields(w, r, 64, "picture")
		picture, valid := pictureInput(fields["picture"])
		if !ok || !valid {
			refuse(w, 400)
			return
		}
		if l.store.changePreferences(owner, func(old *preferences) { old.Picture = picture }) != nil {
			refuse(w, 503)
			return
		}
		w.WriteHeader(204)
		return
	}
	if r.URL.Path == "/api/preferences/servers" && r.Method == "POST" {
		// How the Servers page lays out its servers: a card each, or a line
		// each for many. Like the look, it reaches no server and changes no
		// security: both show the same servers, and every request is checked
		// whatever the page shows.
		owner := s.owner
		l.mu.Unlock()
		fields, ok := readFields(w, r, 64, "view")
		view, valid := serversViewInput(fields["view"])
		if !ok || !valid {
			refuse(w, 400)
			return
		}
		if l.store.changePreferences(owner, func(old *preferences) { old.Servers = view }) != nil {
			refuse(w, 503)
			return
		}
		w.WriteHeader(204)
		return
	}
	if (r.URL.Path == "/api/preferences/text" || r.URL.Path == "/api/preferences/zoom") && r.Method == "POST" {
		// How large this account's terminals draw their text, and how far its
		// desktops zoom. Like the look, neither reaches a server or changes
		// security: the terminal page sends the columns and rows its size
		// leaves, and the desktop page a desktop size, each within its bounds.
		owner, name, steps := s.owner, "text", textSizes
		if r.URL.Path == "/api/preferences/zoom" {
			name, steps = "zoom", desktopZooms
		}
		l.mu.Unlock()
		fields, ok := readFields(w, r, 64, name)
		word, valid := stepInput(fields[name], steps)
		if !ok || !valid {
			refuse(w, 400)
			return
		}
		if l.store.changePreferences(owner, func(old *preferences) {
			if name == "zoom" {
				old.Zoom = word
			} else {
				old.Text = word
			}
		}) != nil {
			refuse(w, 503)
			return
		}
		w.WriteHeader(204)
		return
	}
	if r.URL.Path == "/api/users" || strings.HasPrefix(r.URL.Path, "/api/users/") {
		l.usersHTTP(w, r, id, s)
		return
	}
	// Servers, and accounts across servers (ADR 0018): the same administrators
	// with a fresh factor, and the same limits.
	if r.URL.Path == "/api/servers" || strings.HasPrefix(r.URL.Path, "/api/servers/") || r.URL.Path == "/api/accounts" || strings.HasPrefix(r.URL.Path, "/api/accounts/") {
		l.serversHTTP(w, r, id, s)
		return
	}
	// Requests for access (ADR 0019): people ask, and approvers and
	// administrators answer.
	if r.URL.Path == "/api/requests" || strings.HasPrefix(r.URL.Path, "/api/requests/") {
		l.requestsHTTP(w, r, id, s)
		return
	}
	// An auditor reaches no server; only an administrator sees how this copy
	// is installed.
	servers := r.URL.Path == "/api/access" || strings.HasPrefix(r.URL.Path, "/api/remote/")
	if servers && !l.serversLocked(s) || r.URL.Path == "/api/installation" && l.roleLocked(s) != roleAdmin {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	// The activity record: administrators and auditors read it (ADR 0012).
	if r.URL.Path == "/api/activity" {
		l.activityHTTP(w, r, s)
		return
	}
	// Live sessions (ADR 0014): administrators and auditors see them, and an
	// administrator ends one.
	if r.URL.Path == "/api/sessions" || strings.HasPrefix(r.URL.Path, "/api/sessions/") {
		l.sessionsHTTP(w, r, id, s)
		return
	}
	// The update check (ADR 0013): administrators only.
	if r.URL.Path == "/api/updates" || strings.HasPrefix(r.URL.Path, "/api/updates/") {
		l.updatesHTTP(w, r, id, s)
		return
	}
	// Keybash's own certificate (ADR 0037): administrators only.
	if r.URL.Path == "/api/certificate" || strings.HasPrefix(r.URL.Path, "/api/certificate/") {
		l.webCertificateHTTP(w, r, id, s)
		return
	}
	// Copies on this server (ADR 0015): administrators only.
	if r.URL.Path == "/api/backups" || strings.HasPrefix(r.URL.Path, "/api/backups/") {
		l.backupsHTTP(w, r, id, s)
		return
	}
	// Alerts by e-mail and Telegram (ADR 0024): administrators only.
	if r.URL.Path == "/api/alerts" || strings.HasPrefix(r.URL.Path, "/api/alerts/") {
		l.alertsHTTP(w, r, id, s)
		return
	}
	// Just me or a team (ADR 0021): administrators only.
	if strings.HasPrefix(r.URL.Path, "/api/mode/") {
		l.modeHTTP(w, r, id, s)
		return
	}
	if r.URL.Path == "/api/installation" && r.Method == "GET" {
		data, owner, store := l.installationLocked(), s.owner, l.store
		l.mu.Unlock()
		if store != nil {
			data.Mode, data.Others = store.currentMode(), store.peopleBesides(owner)
		}
		jsonReply(w, data)
		return
	}
	if r.URL.Path == "/api/access" || r.URL.Path == "/api/remote/open" || r.URL.Path == "/api/remote/files" || r.URL.Path == "/api/remote/capacity" {
		l.remoteHTTP(w, r, id, s)
		return
	}
	if (r.URL.Path == "/api/reauth" || r.URL.Path == "/api/reauth/once") && r.Method == "POST" {
		l.mu.Unlock()
		fields, ok := readFields(w, r, 1024, "code")
		if !ok {
			refuse(w, 400)
			return
		}
		e := l.stepUp(r.Context(), id, fields["code"], r.URL.Path == "/api/reauth/once")
		clear(fields)
		if e != nil {
			identityError(w, e)
			return
		}
		w.WriteHeader(204)
		return
	}
	// What is left changes account security and asks for a factor proved
	// within freshProof, and a new factor for one proved for it alone; 428
	// tells the page to ask for a code. Anything else is not here at all.
	if r.Method != "POST" || r.URL.Path != "/api/password" && r.URL.Path != "/api/mfa/reset" && r.URL.Path != "/api/mfa/recovery" {
		l.mu.Unlock()
		refuse(w, 404)
		return
	}
	if l.readyLocked(id, true) != s || r.URL.Path != "/api/password" && !s.mayChangeFactors(l.now()) {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return
	}
	s.last = l.now()
	switch {
	case r.URL.Path == "/api/password" && r.Method == "POST":
		l.mu.Unlock()
		fields, ok := readInput(w, r, "password", "next")
		if !ok {
			refuse(w, 400)
			return
		}
		e := l.change(r.Context(), id, fields["password"], fields["next"])
		clear(fields)
		if e != nil {
			identityError(w, e)
			return
		}
		http.SetCookie(w, sessionCookie("", -1))
		// Every browser this person used is unknown now, but for the one that
		// just showed the old password and, within ten minutes, a factor.
		l.mu.Lock()
		l.rememberBrowserLocked(w, s.owner, s.page)
		l.mu.Unlock()
		w.WriteHeader(204)
	case r.URL.Path == "/api/mfa/reset" && r.Method == "POST":
		if _, ok := readFields(w, r, 1024); !ok {
			l.mu.Unlock()
			refuse(w, 400)
			return
		}
		s.stage = "enroll"
		s.replacing = true
		s.onceUntil = time.Time{}
		s.pendingSeed = ""
		s.challengeEnd = l.now().Add(5 * time.Minute)
		l.sweepRemotesLocked()
		l.mu.Unlock()
		w.WriteHeader(204)
	case r.URL.Path == "/api/mfa/recovery" && r.Method == "POST":
		if _, ok := readFields(w, r, 1024); !ok {
			l.mu.Unlock()
			refuse(w, 400)
			return
		}
		codes, e := l.store.regenerateRecovery(s.owner, s.revision, l.noteLocked(s, "recovery-renewed"))
		if e != nil {
			l.mu.Unlock()
			refuse(w, 503)
			return
		}
		raw, e := l.renewLocked(s, time.Time{}) // the next change asks for a code again
		if e != nil {
			l.mu.Unlock()
			identityError(w, e)
			return
		}
		http.SetCookie(w, l.sessionCookieLocked(raw))
		l.mu.Unlock()
		jsonReply(w, struct {
			Codes recoveryCodes `json:"codes"`
		}{codes})
	default:
		l.mu.Unlock()
		refuse(w, 404)
	}
}
