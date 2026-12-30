package identity

import (
	"bytes"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/denyfirst/keybash/internal/ingress"
	"github.com/denyfirst/keybash/web"
)

// noMarkup ends every page's policy: no script of Keybash's writes HTML, so a
// browser that knows Trusted Types refuses any text that would become markup or
// a script's address, whatever put it there.
const noMarkup = "require-trusted-types-for 'script'; trusted-types 'none'"

func (l *Lab) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), clipboard-read=(), clipboard-write=()")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; object-src 'none'; "+noMarkup)
	// Browsers ignore HSTS for an address origin; a named one stays HTTPS-only.
	w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	if l == nil || !l.admitted(r) || r.Host != l.host || r.TLS == nil || r.TLS.Version < tls.VersionTLS13 || r.URL.RawQuery != "" || r.URL.Path != r.URL.EscapedPath() {
		refuse(w, http.StatusForbidden)
		return
	}
	// A browser says how long a body is. One in pieces instead is read here to
	// where its pieces end, and by a gate in front perhaps to a length named
	// beside them; the rest would be the next request, of somebody else. So
	// none is taken, and nothing after it on that connection.
	if len(r.TransferEncoding) > 0 {
		w.Header().Set("Connection", "close")
		refuse(w, http.StatusLengthRequired)
		return
	}
	leave, ok := l.enter(r)
	if !ok {
		refuse(w, http.StatusServiceUnavailable)
		return
	}
	defer leave()
	if r.Method != http.MethodGet {
		if r.Header.Get("Origin") != l.origin || r.Header.Get("X-Keybash-Request") != "1" || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			refuse(w, http.StatusForbidden)
			return
		}
	}
	if l.store != nil {
		l.serveDurable(w, r)
		return
	}
	key, keyed := requestPageKey(r)
	if r.URL.Path == "/api/session" && r.Method == http.MethodPost {
		if !keyed {
			refuse(w, http.StatusBadRequest)
			return
		}
		fields, ok := readInput(w, r, "username", "password")
		if !ok || !usernameInput(fields["username"]) || !passwordInput(fields["password"]) {
			refuse(w, http.StatusBadRequest)
			return
		}
		previous := requestToken(r)
		raw, err := l.loginFrom(r.Context(), l.source(r), key, "", fields["username"], fields["password"], previous)
		clear(fields)
		if err != nil {
			identityError(w, err)
			return
		}
		http.SetCookie(w, sessionCookie(raw, int(absoluteLife.Seconds())))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method == http.MethodGet {
		if r.URL.Path == "/login" {
			servePage(w, "auth-login.html")
			return
		}
		assets := map[string]string{"/auth.mjs": "auth.mjs", "/page-key.mjs": "page-key.mjs", "/away.mjs": "away.mjs", "/auth.css": "auth.css", "/keybash.css": "keybash.css", web.FontPath: "schibsted-grotesk.woff2"}
		if name := assets[r.URL.Path]; name != "" {
			sendAsset(w, r, name)
			return
		}
	}
	id, valid := tokenID(requestToken(r))
	l.mu.Lock()
	s := l.liveLocked(id)
	if !valid || s == nil || needsPageKey(r) && !s.page.is(key) {
		l.mu.Unlock()
		if r.URL.Path == "/" && r.Method == http.MethodGet {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
		} else {
			refuse(w, http.StatusUnauthorized)
		}
		return
	}
	username, csrf := s.username, l.csrf(id)
	if r.Method != http.MethodGet && subtle.ConstantTimeCompare([]byte(r.Header.Get(csrfHeader)), []byte(csrf)) != 1 {
		l.mu.Unlock()
		refuse(w, http.StatusForbidden)
		return
	}
	if r.URL.Path == "/api/session" && r.Method == http.MethodDelete {
		l.forgetLocked(id)
		l.mu.Unlock()
		http.SetCookie(w, sessionCookie("", -1))
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path == "/api/session/use" && r.Method == http.MethodPost {
		s.last = l.now()
		l.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
		return
	}
	l.mu.Unlock()
	switch {
	case r.URL.Path == "/" && r.Method == http.MethodGet:
		servePage(w, "auth-workspace.html")
	case r.URL.Path == "/api/session" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(struct {
			Username string `json:"username"`
			CSRF     string `json:"csrf"`
		}{username, csrf})
	case r.URL.Path == "/api/password" && r.Method == http.MethodPost:
		fields, ok := readInput(w, r, "password", "next")
		if !ok || !passwordInput(fields["password"]) || !passwordInput(fields["next"]) || utf8.RuneCountInString(fields["next"]) < 15 {
			refuse(w, http.StatusBadRequest)
			return
		}
		err := l.change(r.Context(), id, fields["password"], fields["next"])
		clear(fields)
		if err != nil {
			identityError(w, err)
			return
		}
		http.SetCookie(w, sessionCookie("", -1))
		w.WriteHeader(http.StatusNoContent)
	default:
		refuse(w, http.StatusNotFound)
	}
}

func refuse(w http.ResponseWriter, status int) { http.Error(w, "request refused", status) }
func identityError(w http.ResponseWriter, err error) {
	var held waitError
	if errors.As(err, &held) {
		// To the next whole second: a page that waits this long finds it over.
		w.Header().Set("Retry-After", strconv.FormatInt(int64((held.left+time.Second-1)/time.Second), 10))
		refuse(w, http.StatusTooManyRequests)
		return
	}
	if err == errPlaces {
		refuse(w, http.StatusConflict)
		return
	}
	if err == errLimited {
		w.Header().Set("Retry-After", "60")
		refuse(w, http.StatusTooManyRequests)
		return
	}
	refuse(w, http.StatusUnauthorized)
}
func sessionCookie(value string, age int) *http.Cookie {
	return &http.Cookie{Name: cookieName, Value: value, Path: "/", MaxAge: age,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode}
}
func requestToken(r *http.Request) string {
	var raw string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == cookieName {
			raw = cookie.Value
			count++
		}
	}
	if count != 1 {
		return ""
	}
	return raw
}
func servePage(w http.ResponseWriter, name string) {
	data, err := web.Assets.ReadFile(name)
	if err != nil {
		refuse(w, http.StatusInternalServerError)
		return
	}
	sendPage(w, data, http.StatusOK)
}

// Reject invalid UTF-8 and lone JSON surrogate escapes before encoding/json can
// replace them. This preserves password bytes instead of silently repairing them.
func scalarJSON(data []byte) bool {
	if !utf8.Valid(data) {
		return false
	}
	for i := 0; i < len(data); i++ {
		if data[i] != '\\' {
			continue
		}
		if i+1 >= len(data) {
			return false
		}
		if data[i+1] != 'u' {
			i++
			continue
		}
		if i+6 > len(data) {
			return false
		}
		n, err := strconv.ParseUint(string(data[i+2:i+6]), 16, 16)
		if err != nil || n >= 0xdc00 && n <= 0xdfff {
			return false
		}
		if n >= 0xd800 && n <= 0xdbff {
			if i+12 > len(data) || data[i+6] != '\\' || data[i+7] != 'u' {
				return false
			}
			low, err := strconv.ParseUint(string(data[i+8:i+12]), 16, 16)
			if err != nil || low < 0xdc00 || low > 0xdfff {
				return false
			}
			i += 6
		}
		i += 5
	}
	return true
}

func readInput(w http.ResponseWriter, r *http.Request, first, second string) (map[string]string, bool) {
	if r.Header.Get("Content-Type") != "application/json" {
		return nil, false
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024))
	if err != nil {
		return nil, false
	}
	defer clear(data)
	return parseInput(data, first, second)
}
func parseInput(data []byte, first, second string) (map[string]string, bool) {
	if len(data) == 0 || len(data) > 16*1024 || !scalarJSON(data) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(data))
	opening, err := d.Token()
	if err != nil || opening != json.Delim('{') {
		return nil, false
	}
	fields := make(map[string]string, 2)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || name != first && name != second {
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
		if json.Unmarshal(raw, &value) != nil || len(value) > 1024 {
			return nil, false
		}
		fields[name] = value
	}
	closing, err := d.Token()
	if err != nil || closing != json.Delim('}') || len(fields) != 2 || d.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return fields, true
}

// from returns the address of the client a request is from, and whether it is
// one the lab serves: loopback clients on a loopback lab, and clients from the
// configured networks on an exposed one; the listener has already applied the
// same networks. The gate the operator named is not the client itself: it says
// who is (ingress.Forwarded). From anyone else that header is not read.
func (l *Lab) from(r *http.Request) (netip.Addr, bool) {
	peer, _, err := net.SplitHostPort(r.RemoteAddr)
	ip, ipErr := netip.ParseAddr(peer)
	if err != nil || ipErr != nil || ip.Zone() != "" {
		return netip.Addr{}, false
	}
	ip = ip.Unmap()
	switch {
	case l.sources == nil:
		return ip, ip.IsLoopback()
	case !ingress.Allowed(l.sources, ip):
		return netip.Addr{}, false
	case ip == l.gate:
		return ingress.Forwarded(r.Header.Values("X-Forwarded-For"))
	}
	return ip, true
}

func (l *Lab) admitted(r *http.Request) bool {
	_, ok := l.from(r)
	return ok
}

// source names the client's limit unit on an exposed lab, "" on a loopback one.
func (l *Lab) source(r *http.Request) string {
	if l.sources == nil {
		return ""
	}
	ip, ok := l.from(r)
	if !ok {
		return "invalid"
	}
	return ingress.Source(ip).String()
}

// enter counts what one person behind the gate has open at once: the listener
// sees only the gate's own connections. The caller calls leave at the end.
func (l *Lab) enter(r *http.Request) (leave func(), ok bool) {
	if l.people == nil {
		return func() {}, true
	}
	ip, ok := l.from(r)
	if !ok {
		return nil, false
	}
	return l.people.Enter(ip)
}
