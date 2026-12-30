package terminalweb

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/denyfirst/keybash/web"
)

type fakeStream struct {
	reader  *io.PipeReader
	writer  *io.PipeWriter
	done    chan struct{}
	once    sync.Once
	input   chan []byte
	resizes chan [2]uint32
}

func newStream() *fakeStream {
	r, w := io.Pipe()
	return &fakeStream{reader: r, writer: w, done: make(chan struct{}), input: make(chan []byte, 16), resizes: make(chan [2]uint32, 8)}
}
func (s *fakeStream) Read(b []byte) (int, error)     { return s.reader.Read(b) }
func (s *fakeStream) ReadStderr([]byte) (int, error) { <-s.done; return 0, io.EOF }
func (s *fakeStream) Write(b []byte) (int, error) {
	select {
	case s.input <- append([]byte(nil), b...):
		return len(b), nil
	case <-s.done:
		return 0, io.ErrClosedPipe
	}
}
func (s *fakeStream) Resize(c, r uint32) error {
	select {
	case s.resizes <- [2]uint32{c, r}:
		return nil
	case <-s.done:
		return io.ErrClosedPipe
	}
}
func (s *fakeStream) Close() error {
	s.once.Do(func() { close(s.done); _ = s.reader.Close(); _ = s.writer.Close() })
	return nil
}

type fixture struct {
	server *httptest.Server
	lab    *Lab
	code   string
	cookie *http.Cookie
	stream *fakeStream
	calls  atomic.Int32
}

func newLab(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{stream: newStream()}
	f.server = httptest.NewUnstartedServer(nil)
	f.server.Config.ReadHeaderTimeout = 5 * time.Second
	f.server.Config.MaxHeaderBytes = 8192
	f.server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	origin := "https://" + f.server.Listener.Addr().String()
	var err error
	f.lab, f.code, err = New(origin, func(context.Context) (Stream, error) { f.calls.Add(1); return f.stream, nil })
	if err != nil {
		t.Fatal(err)
	}
	f.server.Config.Handler = f.lab
	f.server.StartTLS()
	t.Cleanup(func() { _ = f.stream.Close(); f.server.Close() })
	return f
}

func (f *fixture) post(t *testing.T, path, origin, code string, authorized bool) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, f.server.URL+path, strings.NewReader(code))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Origin", origin)
	req.Header.Set("X-Keybash-Lab", "1")
	req.Header.Set("Content-Type", "text/plain")
	if authorized {
		req.AddCookie(f.cookie)
	}
	response, err := f.server.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = response.Body.Close() })
	return response
}
func (f *fixture) grant(t *testing.T) {
	t.Helper()
	response := f.post(t, "/lab/grant", f.server.URL, f.code, false)
	if response.StatusCode != http.StatusNoContent || len(response.Cookies()) != 1 {
		t.Fatal("lab grant refused")
	}
	f.cookie = response.Cookies()[0]
	if !f.cookie.HttpOnly || !f.cookie.Secure || f.cookie.SameSite != http.SameSiteStrictMode || f.cookie.Path != "/" || f.cookie.Domain != "" {
		t.Fatal("session cookie is not restricted")
	}
}
func (f *fixture) dial(t *testing.T, origin string, cookie *http.Cookie) (*websocket.Conn, *http.Response, error) {
	t.Helper()
	headers := http.Header{"Origin": {origin}}
	if cookie != nil {
		headers.Set("Cookie", cookie.String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return websocket.Dial(ctx, strings.Replace(f.server.URL, "https:", "wss:", 1)+"/lab/socket", &websocket.DialOptions{HTTPClient: f.server.Client(), HTTPHeader: headers})
}

// The lab's page runs only if every file it loads is served: the page's
// scripts and styles, each module those modules import, and each file its
// styles name. One left out (remote.mjs's session-ends.mjs, once) stops the
// page's script, and the code form then submits as a plain form.
func TestLabServesEverythingItsPageLoads(t *testing.T) {
	loads := map[string]*regexp.Regexp{
		".html": regexp.MustCompile(`\b(?:src|href)="([^"]+)"`),
		".mjs":  regexp.MustCompile(`(?m)(?:^\s*import\b[^'"]*|\bimport\s*\(\s*)['"]([^'"]+)['"]`),
		".css":  regexp.MustCompile(`url\(\s*['"]?([^'")]+)['"]?\s*\)`),
	}
	seen, queue := map[string]bool{"/": true}, []string{"/"}
	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]
		name, ok := labAssets[path]
		if !ok {
			t.Errorf("the page loads %s, which the lab does not serve", path)
			continue
		}
		data, err := web.Assets.ReadFile(name)
		if err != nil {
			t.Errorf("the lab serves %s from %s, which is not embedded: %v", path, name, err)
			continue
		}
		pattern := loads[name[strings.LastIndex(name, "."):]]
		if pattern == nil {
			continue
		}
		for _, match := range pattern.FindAllStringSubmatch(string(data), -1) {
			load := match[1]
			if strings.HasPrefix(load, "data:") {
				continue
			}
			if strings.HasPrefix(load, "./") {
				load = load[1:]
			}
			if !strings.HasPrefix(load, "/") || strings.HasPrefix(load, "//") {
				t.Errorf("%s loads %q, which is not a path on the lab", name, match[1])
				continue
			}
			if !seen[load] {
				seen[load] = true
				queue = append(queue, load)
			}
		}
	}
	for _, path := range []string{"/app.mjs", "/remote.mjs", "/session-ends.mjs", "/opening.mjs", "/paste.mjs", "/unseen.mjs", "/vendor/xterm.js"} {
		if !seen[path] {
			t.Errorf("the walk never reached %s, so it no longer reads what the page loads", path)
		}
	}
}

func TestLabHTTPSHostOriginAndOneUseGrant(t *testing.T) {
	f := newLab(t)
	for _, test := range []struct{ origin, code string }{{"https://evil.example", f.code}, {"", f.code}, {f.server.URL, strings.Repeat("x", 43)}, {f.server.URL, strings.Repeat("x", 65)}} {
		if response := f.post(t, "/lab/grant", test.origin, test.code, false); response.StatusCode != http.StatusForbidden {
			t.Fatal("unsafe grant accepted")
		}
	}
	f.grant(t)
	if f.post(t, "/lab/grant", f.server.URL, f.code, false).StatusCode != http.StatusForbidden {
		t.Fatal("bootstrap replay accepted")
	}
	for _, path := range []string{"/?secret=x", "/../go.mod", "/vendor/manifest.json"} {
		response, err := f.server.Client().Get(f.server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		if response.StatusCode == http.StatusOK {
			t.Fatal("unexpected asset/query was served")
		}
	}
	request := httptest.NewRequest(http.MethodGet, f.server.URL, nil)
	request.TLS = nil
	w := httptest.NewRecorder()
	f.lab.ServeHTTP(w, request)
	if w.Code != http.StatusForbidden {
		t.Fatal("plaintext request accepted")
	}
	request = httptest.NewRequest(http.MethodGet, f.server.URL, nil)
	request.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	request.RemoteAddr = "127.0.0.1:12345"
	request.Host = "attacker.example"
	w = httptest.NewRecorder()
	f.lab.ServeHTTP(w, request)
	if w.Code != http.StatusForbidden {
		t.Fatal("DNS-rebound host accepted")
	}
	request.Host = f.lab.host
	request.RemoteAddr = "192.0.2.1:12345"
	w = httptest.NewRecorder()
	f.lab.ServeHTTP(w, request)
	if w.Code != http.StatusForbidden {
		t.Fatal("non-loopback peer accepted")
	}
	response, err := f.server.Client().Get(f.server.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(response.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatal("asset security headers missing")
	}
}

func TestLabSocketRequiresExactOriginOwnerAndSingleSession(t *testing.T) {
	f := newLab(t)
	for _, origin := range []string{f.server.URL, "https://evil.example", ""} {
		conn, response, err := f.dial(t, origin, nil)
		if conn != nil {
			_ = conn.CloseNow()
		}
		if err == nil || response == nil || response.StatusCode != http.StatusForbidden {
			t.Fatal("unowned socket accepted")
		}
	}
	f.grant(t)
	for _, origin := range []string{"", "https://evil.example", strings.Replace(f.server.URL, "https:", "http:", 1)} {
		conn, _, err := f.dial(t, origin, f.cookie)
		if conn != nil {
			_ = conn.CloseNow()
		}
		if err == nil {
			t.Fatal("wrong-origin owner socket accepted")
		}
	}
	conn, _, err := f.dial(t, f.server.URL, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	other, _, err := f.dial(t, f.server.URL, f.cookie)
	if other != nil {
		_ = other.CloseNow()
	}
	if err == nil {
		t.Fatal("second socket accepted")
	}
	if f.calls.Load() != 1 {
		t.Fatal("refused socket reached terminal factory")
	}
}

func TestLabInputResizeOutputCreditAndLogoutRevocation(t *testing.T) {
	f := newLab(t)
	f.grant(t)
	conn, _, err := f.dial(t, f.server.URL, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	input := []byte("Azərbaycan\x03\x1b[A")
	if err := conn.Write(ctx, websocket.MessageBinary, input); err != nil {
		t.Fatal(err)
	}
	if got := <-f.stream.input; !bytes.Equal(got, input) {
		t.Fatal("input changed in transit")
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"resize","columns":120,"rows":40}`)); err != nil {
		t.Fatal(err)
	}
	if got := <-f.stream.resizes; got != [2]uint32{120, 40} {
		t.Fatal("resize changed")
	}
	writeDone := make(chan struct{})
	go func() { _, _ = f.stream.writer.Write(bytes.Repeat([]byte("a"), 16384)); close(writeDone) }()
	for sequence := uint32(1); sequence <= 2; sequence++ {
		kind, frame, err := conn.Read(ctx)
		if err != nil || kind != websocket.MessageBinary || len(frame) != 8196 || binary.BigEndian.Uint32(frame) != sequence {
			t.Fatal("invalid ordered output")
		}
		if sequence == 1 {
			f.lab.mu.Lock()
			pending := f.lab.active
			f.lab.mu.Unlock()
			if !pending {
				t.Fatal("output session disappeared")
			}
		}
		ack, _ := json.Marshal(control{Type: "ack", Sequence: sequence})
		if err := conn.Write(ctx, websocket.MessageText, ack); err != nil {
			t.Fatal(err)
		}
	}
	<-writeDone
	if f.post(t, "/lab/logout", f.server.URL, "", true).StatusCode != http.StatusNoContent {
		t.Fatal("logout refused")
	}
	select {
	case <-f.stream.done:
	case <-ctx.Done():
		t.Fatal("logout did not revoke active stream")
	}
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatal("revoked socket still read")
	}
	if next, _, err := f.dial(t, f.server.URL, f.cookie); err == nil {
		_ = next.CloseNow()
		t.Fatal("revoked cookie accepted")
	}
}

func TestLabMalformedOversizedAndUnexpectedAckCloseStream(t *testing.T) {
	for _, data := range [][]byte{[]byte(`{"type":"ack","sequence":1}`), []byte(`{"type":"resize","columns":501,"rows":5}`), []byte(`{"type":"resize","columns":20,"rows":5,"target":"other"}`), []byte(`{} {}`), bytes.Repeat([]byte("x"), 32769)} {
		f := newLab(t)
		f.grant(t)
		conn, _, err := f.dial(t, f.server.URL, f.cookie)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = conn.Write(ctx, websocket.MessageText, data)
		_, _, err = conn.Read(ctx)
		if err == nil {
			t.Fatal("unsafe input accepted")
		}
		select {
		case <-f.stream.done:
		case <-ctx.Done():
			t.Fatal("unsafe input leaked stream")
		}
		cancel()
		_ = conn.CloseNow()
	}
}

// While one input waits for the server, as an Enter does for its echo (up to a
// second), what comes after it is kept in order; past two seconds of the most a
// browser may send, in frames or in bytes, the terminal closes.
func TestLabKeepsKeysWhileInputWaits(t *testing.T) {
	const keys, piece = inputFramesPerSecond - 1, 8192
	open := func(t *testing.T) (*fixture, func(data []byte) error) {
		t.Parallel()
		f := newLab(t)
		f.grant(t)
		conn, _, err := f.dial(t, f.server.URL, f.cookie)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		t.Cleanup(func() { cancel(); _ = conn.CloseNow() })
		return f, func(data []byte) error { return conn.Write(ctx, websocket.MessageBinary, data) }
	}
	t.Run("in order", func(t *testing.T) {
		f, send := open(t)
		for i := range keys {
			if send([]byte{byte('0' + i%10)}) != nil {
				t.Fatal("a key was not taken")
			}
		}
		for i := range keys {
			select {
			case got := <-f.stream.input:
				if string(got) != string(rune('0'+i%10)) {
					t.Fatalf("key %d came as %q", i, got)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("key %d was lost", i)
			}
		}
	})
	// More than the queue holds goes through while the server takes it.
	t.Run("taken", func(t *testing.T) {
		f, send := open(t)
		const each = inputBytesPerSecond/piece - 1
		for range 3 {
			for range each {
				if send(make([]byte, piece)) != nil {
					t.Fatal("input was not taken")
				}
				select {
				case <-f.stream.input:
				case <-time.After(10 * time.Second):
					t.Fatal("input was lost")
				}
			}
			time.Sleep(1100 * time.Millisecond)
		}
	})
	// Each second less than a browser may send in one, and nothing takes it.
	for name, each := range map[string]struct {
		frames int
		data   []byte
	}{"frames": {keys, []byte("x")}, "bytes": {inputBytesPerSecond/piece - 1, make([]byte, piece)}} {
		t.Run(name, func(t *testing.T) {
			f, send := open(t)
			for second := 0; ; second++ {
				for range each.frames {
					_ = send(each.data)
				}
				select {
				case <-f.stream.done:
					if second < 2 {
						t.Fatalf("closed in second %d", second+1)
					}
					return
				case <-time.After(1100 * time.Millisecond):
				}
				if second > 4 {
					t.Fatal("the queue holds without end")
				}
			}
		})
	}
}

func TestLabInvalidConfigurationAndControlBounds(t *testing.T) {
	for _, size := range []string{`20,"rows":5`, `500,"rows":200`} {
		if _, ok := parseControl([]byte(`{"type":"resize","columns":` + size + `}`)); !ok {
			t.Errorf("a size the page may choose was refused: %s", size)
		}
	}
	for _, origin := range []string{"http://127.0.0.1:1234", "https://evil.example:1234", "https://127.0.0.1:0", "https://127.0.0.1:1234/", "https://user@127.0.0.1:1234", "https://127.0.0.1:1234?x=y"} {
		if lab, _, err := New(origin, func(context.Context) (Stream, error) { return nil, errors.New("synthetic") }); lab != nil || err != ErrInvalidLab {
			t.Fatal("unsafe lab origin accepted")
		}
	}
	for _, data := range []string{"", `null`, `{"type":"input"}`, `{"type":"ack","sequence":0}`, `{"type":"ack","sequence":1,"sequence":2}`, `{"type":"ack","sequence":1,"rows":2}`, `{"type":"resize","columns":-1,"rows":5}`, `{"type":"resize","columns":19,"rows":5}`, `{"type":"resize","columns":20,"rows":4}`, `{"type":"resize","columns":20,"rows":201}`, strings.Repeat(" ", 1025)} {
		if _, ok := parseControl([]byte(data)); ok {
			t.Fatal("invalid control accepted")
		}
	}
	window := flow{credit: make(chan struct{}, 1), sent: 2}
	if window.acknowledge(2) || window.acknowledge(0) || !window.acknowledge(1) || window.acknowledge(1) || window.acknowledge(3) || !window.acknowledge(2) || window.acknowledge(3) {
		t.Fatal("output credit accepted duplicate/out-of-order/unsent acknowledgment")
	}
	full := flow{credit: make(chan struct{}, 1)}
	for want := uint32(1); want <= outputWindow; want++ {
		if sequence, ok := full.reserve(); !ok || sequence != want {
			t.Fatal("window refused room it had")
		}
	}
	if _, ok := full.reserve(); ok {
		t.Fatal("window exceeded its unacknowledged bound")
	}
	if sequence, ok := full.reserve(); ok || sequence != 0 || !full.acknowledge(1) {
		t.Fatal("full window changed state")
	}
	if sequence, ok := full.reserve(); !ok || sequence != outputWindow+1 {
		t.Fatal("credit did not reopen the window")
	}
}

func TestLabExpiryAndRateCloseOwnedStream(t *testing.T) {
	f := newLab(t)
	f.grant(t)
	f.lab.mu.Lock()
	f.lab.expires = time.Now().Add(500 * time.Millisecond)
	f.lab.mu.Unlock()
	conn, _, err := f.dial(t, f.server.URL, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	select {
	case <-f.stream.done:
	case <-time.After(2 * time.Second):
		t.Fatal("absolute expiry did not close active stream")
	}
	if next, _, err := f.dial(t, f.server.URL, f.cookie); err == nil {
		_ = next.CloseNow()
		t.Fatal("expired cookie accepted")
	}
	f = newLab(t)
	f.grant(t)
	conn, _, err = f.dial(t, f.server.URL, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	var arrived atomic.Int32
	go func() {
		for {
			select {
			case <-f.stream.input:
				arrived.Add(1)
			case <-f.stream.done:
				return
			}
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	// In bursts the stream takes before the next, so only the rate can end it.
	start := time.Now()
	for sent := 0; sent <= inputFramesPerSecond; {
		for i := 0; i < 16 && sent <= inputFramesPerSecond; i++ {
			if conn.Write(ctx, websocket.MessageBinary, []byte("x")) != nil {
				break
			}
			sent++
		}
		for int(arrived.Load()) < min(sent, inputFramesPerSecond) && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
	}
	if time.Since(start) >= time.Second {
		t.Skip("this machine could not send a second's input within a second")
	}
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatal("input rate limit was ignored")
	}
	if int(arrived.Load()) != inputFramesPerSecond {
		t.Fatalf("%d frames arrived; the session should end at the %dth", arrived.Load(), inputFramesPerSecond+1)
	}
	select {
	case <-f.stream.done:
	case <-ctx.Done():
		t.Fatal("rate refusal leaked stream")
	}
}

// A desktop being dragged sends a mouse move per display frame and a sync reply
// per drawn frame, hundreds a second, spread over that second rather than at
// once: up to the bound, it all arrives and the session stays open. Frames go in
// small bursts that the stream takes before the next, as a browser's would.
// The need is fixed here, not taken from the bound, so lowering the bound fails.
const dragFramesPerSecond = 400 // a move per frame at 144 Hz, a sync per drawn frame, and room

func TestLabInputRateTakesADrag(t *testing.T) {
	f := newLab(t)
	f.grant(t)
	conn, _, err := f.dial(t, f.server.URL, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var arrived atomic.Int32
	go func() {
		for {
			select {
			case <-f.stream.input:
				arrived.Add(1)
			case <-f.stream.done:
				return
			case <-ctx.Done():
				return
			}
		}
	}()
	start := time.Now()
	for sent := 0; sent < dragFramesPerSecond; {
		for i := 0; i < 16; i++ {
			if conn.Write(ctx, websocket.MessageBinary, []byte("x")) != nil {
				t.Fatal("the session closed during a drag's worth of input")
			}
			sent++
		}
		for int(arrived.Load()) < sent {
			select {
			case <-f.stream.done:
				t.Fatalf("%d of %d input frames arrived before the session ended", arrived.Load(), sent)
			case <-ctx.Done():
				t.Fatal("input stopped arriving")
			case <-time.After(time.Millisecond):
			}
		}
	}
	if time.Since(start) >= time.Second {
		t.Skip("this machine could not send a second's input within a second")
	}
	select {
	case <-f.stream.done:
		t.Fatal("a drag's worth of input ended the session")
	default:
	}
}

func TestLabOutputWaitsForMatchingCredit(t *testing.T) {
	f := newLab(t)
	f.grant(t)
	conn, _, err := f.dial(t, f.server.URL, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	// One frame per round trip made bulk output unusable over a real link.
	// Changing the window is a deliberate decision, not a silent regression.
	if outputWindow != 32 {
		t.Fatal("output window changed without updating this boundary")
	}
	go func() { _, _ = f.stream.writer.Write(bytes.Repeat([]byte("x"), (outputWindow+2)*8192)) }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	frames := make(chan uint32, outputWindow+2)
	go func() {
		defer close(frames)
		for {
			_, frame, err := conn.Read(ctx)
			if err != nil {
				return
			}
			frames <- binary.BigEndian.Uint32(frame)
		}
	}()
	for want := uint32(1); want <= outputWindow; want++ {
		if <-frames != want {
			t.Fatal("windowed output was not ordered")
		}
	}
	// A full window cannot emit another frame without in-order credit.
	select {
	case <-frames:
		t.Fatal("output exceeded the unacknowledged window")
	case <-time.After(200 * time.Millisecond):
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"ack","sequence":1}`)); err != nil {
		t.Fatal(err)
	}
	if <-frames != outputWindow+1 {
		t.Fatal("in-order credit did not release one frame")
	}
	// Out-of-order credit closes the stream instead of granting capacity.
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"ack","sequence":3}`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-f.stream.done:
	case <-ctx.Done():
		t.Fatal("out-of-order credit kept the stream")
	}
}

func TestLabStalledCreditReleasesStream(t *testing.T) {
	f := newLab(t)
	f.lab.creditWait = 100 * time.Millisecond
	f.grant(t)
	conn, _, err := f.dial(t, f.server.URL, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	go func() { _, _ = f.stream.writer.Write(bytes.Repeat([]byte("x"), (outputWindow+1)*8192)) }()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	go func() {
		for {
			if _, _, err := conn.Read(ctx); err != nil {
				return
			}
		}
	}()
	select {
	case <-f.stream.done:
	case <-ctx.Done():
		t.Fatal("a browser that never acknowledges held its stream")
	}
}

func TestLabOutputQuotaClosesBeforeExtraData(t *testing.T) {
	f := newLab(t)
	f.lab.outputLimit = 8192
	f.grant(t)
	conn, _, err := f.dial(t, f.server.URL, f.cookie)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	go func() { _, _ = f.stream.writer.Write(bytes.Repeat([]byte("x"), 8193)) }()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, frame, err := conn.Read(ctx)
	if err != nil || len(frame) != 8196 {
		t.Fatal("allowed output boundary was refused")
	}
	if err := conn.Write(ctx, websocket.MessageText, []byte(`{"type":"ack","sequence":1}`)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.Read(ctx); err == nil {
		t.Fatal("extra output exceeded the quota")
	}
	select {
	case <-f.stream.done:
	case <-ctx.Done():
		t.Fatal("output quota leaked its stream")
	}
}

func FuzzTerminalControl(f *testing.F) {
	for _, seed := range []string{`{"type":"ack","sequence":1}`, `{"type":"resize","columns":100,"rows":30}`, `null`, `{} {}`} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		command, ok := parseControl(data)
		if !ok {
			return
		}
		if command.Type == "ack" {
			if command.Sequence == 0 || command.Columns != 0 || command.Rows != 0 {
				t.Fatal("invalid ack")
			}
		} else if command.Type != "resize" || command.Sequence != 0 || command.Columns < 20 || command.Columns > 500 || command.Rows < 5 || command.Rows > 200 {
			t.Fatal("invalid resize")
		}
	})
}
