package identity

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"path"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/web"
)

// timed is an answer that keeps the time it was given.
type timed struct {
	*httptest.ResponseRecorder
	until time.Time
}

func (w *timed) SetWriteDeadline(t time.Time) error { w.until = t; return nil }

// fetchFile asks as a browser does, with its own headers.
func fetchFile(l *Lab, cookie *http.Cookie, path string, headers map[string]string) *timed {
	r := httptest.NewRequest("GET", l.origin+path, nil)
	r.RemoteAddr = "127.0.0.1:9876"
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	for name, value := range headers {
		r.Header.Set(name, value)
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := &timed{ResponseRecorder: httptest.NewRecorder()}
	l.ServeHTTP(w, r)
	return w
}

// Keybash's own files are the same for everybody. A browser may keep them, and
// asks each time whether they are still the same: then nothing is sent again.
// Compressed or not, what arrives is the file.
func TestOwnFilesAreSentOnceAndWhole(t *testing.T) {
	l, _, c, _, _ := remoteFixture(t, "https://127.0.0.1:8443")
	files := map[string]string{"/vendor/ironrdp/ironrdp_web_bg.wasm": "vendor/ironrdp/ironrdp_web_bg.wasm", "/remote-desktop.mjs": "remote-desktop.mjs", "/desktop.css": "desktop.css"}
	for path, name := range workspaceAssets {
		files[path] = name
	}
	types := map[string]string{"css": "text/css; charset=utf-8", "mjs": "text/javascript; charset=utf-8", "wasm": "application/wasm", "woff2": "font/woff2"}
	tags := map[string]string{}
	for path, name := range files {
		want, e := web.Assets.ReadFile(name)
		if e != nil {
			t.Fatal(e)
		}
		plain := fetchFile(l, c.cookie, path, nil)
		tag := plain.Header().Get("ETag")
		if plain.Code != 200 || plain.Header().Get("Content-Encoding") != "" || !bytes.Equal(plain.Body.Bytes(), want) || plain.Header().Get("Content-Length") != strconv.Itoa(len(want)) ||
			plain.Header().Get("Cache-Control") != "private, no-cache" || plain.Header().Get("Vary") != "Accept-Encoding" || !strings.HasPrefix(tag, `W/"`) || tags[tag] != "" ||
			plain.Header().Get("Content-Type") != types[name[strings.LastIndex(name, ".")+1:]] {
			t.Fatalf("%s: %d, %v", path, plain.Code, plain.Header())
		}
		tags[tag] = path
		packed := fetchFile(l, c.cookie, path, map[string]string{"Accept-Encoding": "deflate, gzip, br"})
		if font := name == "schibsted-grotesk.woff2"; packed.Header().Get("Content-Encoding") != map[bool]string{false: "gzip"}[font] || packed.Header().Get("ETag") != tag ||
			packed.Header().Get("Content-Type") != plain.Header().Get("Content-Type") || packed.Header().Get("Content-Length") != strconv.Itoa(packed.Body.Len()) {
			t.Fatalf("%s compressed: %v", path, packed.Header())
		} else if !font {
			r, e := gzip.NewReader(packed.Body)
			if e != nil {
				t.Fatal(e)
			}
			if got, e := io.ReadAll(r); e != nil || !bytes.Equal(got, want) || packed.Result().ContentLength > int64(len(want)*9/10) {
				t.Fatalf("%s compressed is another file: %v", path, e)
			}
		}
		for _, refused := range []string{"br", "gzip;q=0", "x-gzip"} {
			if fetchFile(l, c.cookie, path, map[string]string{"Accept-Encoding": refused}).Header().Get("Content-Encoding") != "" {
				t.Fatalf("%s was compressed for %q", path, refused)
			}
		}
		for given, status := range map[string]int{tag: 304, `W/"other", ` + tag: 304, `W/"other"`: 200, strings.TrimPrefix(tag, "W/"): 200, "": 200} {
			again := fetchFile(l, c.cookie, path, map[string]string{"If-None-Match": given, "Accept-Encoding": "gzip"})
			if again.Code != status || again.Header().Get("ETag") != tag || status == 304 && again.Body.Len() != 0 {
				t.Fatalf("%s asked for again with %q: %d, %d bytes", path, given, again.Code, again.Body.Len())
			}
		}
	}
	// A session's files are a signed-in person's still, kept or not.
	for tag, path := range tags {
		if workspaceAssets[path] == "" {
			if w := fetchFile(l, nil, path, map[string]string{"If-None-Match": tag}); w.Code != 401 || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("ETag") != "" {
				t.Fatalf("%s without a session: %d, %v", path, w.Code, w.Header())
			}
		}
	}
}

// A page runs only if every file it loads is served: its scripts and styles,
// each module those import, and each file a style names. The sign-in page
// gets its files before anybody is signed in.
func TestEveryFileAPageLoadsIsServed(t *testing.T) {
	l, _, c, _, _ := remoteFixture(t, "https://127.0.0.1:8443")
	loads := map[string]*regexp.Regexp{
		".html": regexp.MustCompile(`\b(?:src|href)="(/[^"/][^"]*\.[a-z0-9]+)"`),
		".mjs":  regexp.MustCompile(`(?m)(?:^\s*(?:import|export)\b[^'"]*\bfrom\s*|^\s*import\s*|\bimport\s*\(\s*)['"]\.?(/[^'"]+)['"]`),
		".css":  regexp.MustCompile(`url\(\s*['"]?(/[^'")]+)['"]?\s*\)`),
	}
	pages, e := fs.Glob(web.Assets, "*.html")
	if e != nil {
		t.Fatal(e)
	}
	for _, page := range pages {
		at, cookie := l, c.cookie
		switch page {
		case "custody-login.html":
			cookie = nil
		case "auth-login.html", "auth-workspace.html": // the password lab's
			at, cookie = fixture(t), nil
		}
		data, e := web.Assets.ReadFile(page)
		if e != nil {
			t.Fatal(e)
		}
		seen, queue := map[string]bool{}, [][2]string{{page, string(data)}}
		for len(queue) > 0 {
			from, text := queue[0][0], queue[0][1]
			queue = queue[1:]
			pattern := loads[path.Ext(from)]
			if pattern == nil {
				continue
			}
			for _, match := range pattern.FindAllStringSubmatch(text, -1) {
				if seen[match[1]] {
					continue
				}
				seen[match[1]] = true
				w := fetchFile(at, cookie, match[1], nil)
				if w.Code != 200 {
					t.Errorf("%s: %s loads %s, which answers %d", page, from, match[1], w.Code)
					continue
				}
				queue = append(queue, [2]string{match[1], w.Body.String()})
			}
		}
		if len(seen) < 3 {
			t.Errorf("%s: only %d files found", page, len(seen))
		}
	}
	if len(pages) < 8 {
		t.Errorf("only %d pages found", len(pages))
	}
}

// Pages and answers carry what is a person's own, so no browser keeps them.
func TestNoBrowserKeepsAPageOrAnAnswer(t *testing.T) {
	l, _, c, record, _ := remoteFixture(t, "https://127.0.0.1:8443")
	pages := map[string]int{"/": 200, "/login": 200, "/account": 200, "/remote/rdp/" + record: 200, "/remote/ssh/" + record: 404}
	answers := map[string]int{"/api/setup": 200, "/api/session": 401, "/nothing": 404}
	for path, status := range pages {
		// It has the time its size takes; an answer has the server's own.
		w := fetchFile(l, c.cookie, path, nil)
		if w.Header().Get("Content-Type") != "text/html; charset=utf-8" || time.Until(w.until) < sendTime(w.Body.Len())-10*time.Second {
			t.Fatalf("%s: %d bytes of %s until %v", path, w.Body.Len(), w.Header().Get("Content-Type"), w.until)
		}
		answers[path] = status
	}
	for path, status := range answers {
		w := fetchFile(l, c.cookie, path, map[string]string{"Accept-Encoding": "gzip"})
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("ETag") != "" || w.Header().Get("Content-Encoding") != "" {
			t.Fatalf("%s: %d, %v", path, w.Code, w.Header())
		}
	}
}

// slowLink reads its connection at so many bytes a second.
type slowLink struct {
	net.Conn
	rate  int
	begun time.Time
	read  int
}

func (c *slowLink) Read(p []byte) (int, error) {
	if c.begun.IsZero() {
		c.begun = time.Now()
	}
	n, e := c.Conn.Read(p[:min(len(p), 16<<10)])
	c.read += n
	if wait := time.Duration(float64(c.read)/float64(c.rate)*float64(time.Second)) - time.Since(c.begun); wait > 0 {
		time.Sleep(wait)
	}
	return n, e
}

// The desktop's engine is by far the largest file. The server's time for an
// answer is ten seconds, and here 200 ms: on a link that takes longer it still
// arrives whole.
func TestTheDesktopsEngineArrivesOverASlowLink(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	l, _, c, record, _ := remoteFixture(t, "https://"+server.Listener.Addr().String())
	server.Config.Handler = l
	server.Config.WriteTimeout = 200 * time.Millisecond
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	client := &http.Client{Transport: &http.Transport{
		TLSClientConfig: server.Client().Transport.(*http.Transport).TLSClientConfig,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			raw, e := (&net.Dialer{}).DialContext(ctx, network, address)
			if e != nil {
				return nil, e
			}
			_ = raw.(*net.TCPConn).SetReadBuffer(64 << 10)
			return &slowLink{Conn: raw, rate: 6 << 20}, nil
		},
	}}
	defer client.CloseIdleConnections()
	get := func(path string) []byte {
		t.Helper()
		r, e := http.NewRequest("GET", server.URL+path, nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Accept-Encoding", "identity")
		r.AddCookie(c.cookie)
		begun := time.Now()
		answer, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer answer.Body.Close()
		got, e := io.ReadAll(answer.Body)
		if e != nil || answer.StatusCode != 200 {
			t.Fatalf("%s: %d, cut at %d bytes after %v: %v", path, answer.StatusCode, len(got), time.Since(begun), e)
		}
		return got
	}
	want, e := web.Assets.ReadFile("vendor/ironrdp/ironrdp_web_bg.wasm")
	if got := get("/vendor/ironrdp/ironrdp_web_bg.wasm"); e != nil || !bytes.Equal(got, want) {
		t.Fatalf("the engine arrived as %d of %d bytes", len(got), len(want))
	}
	// The next answer has the server's own time again, and comes.
	if !bytes.Contains(get("/remote/rdp/"+record), []byte("data-owned-remote")) {
		t.Fatal("the page after it is not the desktop's")
	}
}

func TestAnAnswersTimeIsSizedToIt(t *testing.T) {
	engine, e := assetOf("vendor/ironrdp/ironrdp_web_bg.wasm")
	if e != nil {
		t.Fatal(e)
	}
	// Compressed, on a line of 160 kilobits a second.
	if slow := time.Duration(len(engine.packed)) * 8 * time.Second / 160_000; engine.packed == nil || sendTime(len(engine.packed)) < slow {
		t.Fatalf("%d bytes have %v and take %v", len(engine.packed), sendTime(len(engine.packed)), slow)
	}
	for size, want := range map[int]time.Duration{0: 20 * time.Second, 16<<10 - 1: 20 * time.Second, 16 << 10: 21 * time.Second, 1 << 20: 84 * time.Second, 1 << 30: 5 * time.Minute} {
		if got := sendTime(size); got != want {
			t.Fatalf("%d bytes have %v, not %v", size, got, want)
		}
	}
	if _, e := assetOf("vendor/ironrdp/not-there"); e == nil {
		t.Fatal("a file that is not there was read")
	}
}
