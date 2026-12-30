package terminalweb

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// Short enough to wait for, long enough for a busy test machine.
const (
	testBeat = 40 * time.Millisecond
	testLost = 800 * time.Millisecond
)

// watched is one relay under test: its stream's end, and why it returned.
type watched struct {
	conn    *websocket.Conn
	stopped func() bool // the server's side was closed
	why     chan Reason
	link    *link
}

// link carries bytes between the browser and the gateway until it is held,
// as a network that is gone does: neither side is told anything.
type link struct {
	mu   sync.Mutex
	open *sync.Cond
	held bool
}

func (l *link) hold(on bool) { l.mu.Lock(); l.held = on; l.mu.Unlock(); l.open.Broadcast() }

func (l *link) carry(to, from net.Conn) {
	buffer := make([]byte, 32*1024)
	for {
		n, err := from.Read(buffer)
		l.mu.Lock()
		for l.held {
			l.open.Wait()
		}
		l.mu.Unlock()
		if n > 0 {
			if _, failed := to.Write(buffer[:n]); failed != nil {
				return
			}
		}
		if err != nil {
			_ = to.Close()
			return
		}
	}
}

func dialThrough(t *testing.T, server *httptest.Server) (*websocket.Conn, *link) {
	t.Helper()
	l := &link{}
	l.open = sync.NewCond(&l.mu)
	front, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close() })
	go func() {
		near, err := front.Accept()
		if err != nil {
			return
		}
		far, err := net.Dial("tcp", server.Listener.Addr().String())
		if err != nil {
			_ = near.Close()
			return
		}
		t.Cleanup(func() { l.hold(false); _ = near.Close(); _ = far.Close() })
		go l.carry(far, near)
		l.carry(near, far)
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws://"+front.Addr().String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(1 << 20)
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn, l
}

// relays starts each of the three on a socket of its own.
var relays = map[string]func(t *testing.T) watched{
	"terminal": func(t *testing.T) watched {
		stream := newBulkStream(0)
		return startWatched(t, func() bool { return isDone(stream.done) }, func(ctx context.Context, conn *websocket.Conn) Reason {
			return relay(ctx, conn, stream, testBeat, testLost)
		})
	},
	"desktop": func(t *testing.T) watched {
		stream := newMessageStream()
		return startWatched(t, func() bool { return isDone(stream.done) }, func(ctx context.Context, conn *websocket.Conn) Reason {
			why, _ := relayMessages(ctx, conn, stream, admitAll, testBeat, testLost)
			return why
		})
	},
	"files": func(t *testing.T) watched {
		stream := newFakeFiles()
		closed := func() bool { stream.mu.Lock(); defer stream.mu.Unlock(); return stream.closed }
		return startWatched(t, closed, func(ctx context.Context, conn *websocket.Conn) Reason {
			return filesRelay(ctx, conn, stream, FilesBoth, live, nil, testBeat, testLost)
		})
	},
}

func isDone(done chan struct{}) bool {
	select {
	case <-done:
		return true
	default:
		return false
	}
}

func startWatched(t *testing.T, stopped func() bool, run func(context.Context, *websocket.Conn) Reason) watched {
	t.Helper()
	why := make(chan Reason, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		why <- run(r.Context(), conn)
	}))
	t.Cleanup(server.Close)
	conn, l := dialThrough(t, server)
	return watched{conn: conn, stopped: stopped, why: why, link: l}
}

// listen reads as a browser does, which also answers pings, and counts the
// gateway's word that it is there. It ends with the socket.
func (w watched) listen() *atomic.Int32 {
	var beats atomic.Int32
	go func() {
		for {
			kind, data, err := w.conn.Read(context.Background())
			if err != nil {
				return
			}
			if kind == websocket.MessageText && bytes.Equal(data, aliveMessage) {
				beats.Add(1)
			}
		}
	}()
	return &beats
}

func (w watched) open(t *testing.T, after string) {
	t.Helper()
	select {
	case why := <-w.why:
		t.Fatalf("%s ended the session: %q", after, why)
	default:
	}
}

func (w watched) lost(t *testing.T, since time.Time) {
	t.Helper()
	select {
	case why := <-w.why:
		if took := time.Since(since); why != ReasonLost || took < testLost/2 || !w.stopped() {
			t.Fatalf("ended as %q after %v, server's side closed: %v", why, took, w.stopped())
		}
	case <-time.After(5 * testLost):
		t.Fatal("a browser that is gone still holds the session")
	}
}

// A browser that is gone without a word ends every kind of session, and the
// server's side with it.
func TestALostBrowserEndsEverySession(t *testing.T) {
	t.Parallel()
	for name, start := range relays {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := start(t)
			w.listen()
			time.Sleep(testLost / 2)
			w.open(t, "an open connection")
			since := time.Now()
			w.link.hold(true)
			w.lost(t, since)
		})
	}
}

// A page in the background sends nothing of its own for hours. The browser's
// answer to a ping is enough, and the page hears that the gateway is there.
func TestAQuietPageKeepsItsSession(t *testing.T) {
	t.Parallel()
	for name, start := range relays {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := start(t)
			beats := w.listen()
			time.Sleep(3 * testLost)
			w.open(t, "a quiet page")
			if n := beats.Load(); n < 10 {
				t.Fatalf("the page heard the gateway %d times", n)
			}
		})
	}
}

// A connection that comes back in time goes on: nothing was lost.
func TestASessionOutlivesAShortBreak(t *testing.T) {
	t.Parallel()
	for name, start := range relays {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := start(t)
			beats := w.listen()
			for range 3 {
				w.link.hold(true)
				time.Sleep(testLost / 2)
				w.link.hold(false)
				time.Sleep(testLost / 2)
				w.open(t, "a short break")
			}
			before := beats.Load()
			time.Sleep(testLost / 4)
			if beats.Load() == before {
				t.Fatal("the gateway went quiet after a break")
			}
		})
	}
}

// What a page sends shows that it is there, also while no ping is answered.
func TestWhatAPageSendsCountsAsAnAnswer(t *testing.T) {
	t.Parallel()
	w := relays["terminal"](t) // never read: this client answers no ping
	for until := time.Now().Add(3 * testLost); time.Now().Before(until); time.Sleep(testLost / 8) {
		if w.conn.Write(context.Background(), websocket.MessageBinary, []byte("k")) != nil {
			t.Fatal("a page that types was cut off")
		}
	}
	w.open(t, "typing")
	w.lost(t, time.Now())
}

// heldDesktop is a proxy that takes a message only when it is let go.
type heldDesktop struct {
	*messageStream
	free chan struct{}
}

func (s heldDesktop) WriteMessage(p []byte) error {
	select {
	case <-s.free:
		return s.messageStream.WriteMessage(p)
	case <-s.done:
		return io.EOF
	}
}

// heldFiles is a worker whose disk takes an upload only when it is let go.
type heldFiles struct {
	*fakeFiles
	free chan struct{}
}

func (f heldFiles) Upload(data []byte) error { <-f.free; return f.fakeFiles.Upload(data) }

// A relay held up by the server's side reads nothing from the browser, not
// even its answers. That says nothing about the browser.
func TestASlowServerIsNotALostBrowser(t *testing.T) {
	t.Parallel()
	t.Run("desktop", func(t *testing.T) {
		t.Parallel()
		stream := heldDesktop{newMessageStream(), make(chan struct{})}
		w := startWatched(t, func() bool { return isDone(stream.done) }, func(ctx context.Context, conn *websocket.Conn) Reason {
			why, _ := relayMessages(ctx, conn, stream, admitAll, testBeat, testLost)
			return why
		})
		w.listen()
		if w.conn.Write(context.Background(), websocket.MessageBinary, []byte{4, 1}) != nil {
			t.Fatal("write")
		}
		time.Sleep(2 * testLost)
		w.open(t, "a slow proxy")
		close(stream.free)
		time.Sleep(testLost / 2)
		w.open(t, "a proxy that goes on")
	})
	t.Run("files", func(t *testing.T) {
		t.Parallel()
		stream := heldFiles{newFakeFiles(), make(chan struct{})}
		w := startWatched(t, func() bool { return true }, func(ctx context.Context, conn *websocket.Conn) Reason {
			return filesRelay(ctx, conn, stream, FilesBoth, live, nil, testBeat, testLost)
		})
		sendJSON(t, w.conn, `{"type":"put","id":1,"path":"/srv/kb/a","size":4}`)
		for {
			kind, data, err := w.conn.Read(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if kind == websocket.MessageText && strings.Contains(string(data), `"accept"`) {
				break
			}
		}
		if w.conn.Write(context.Background(), websocket.MessageBinary, []byte("four")) != nil {
			t.Fatal("write")
		}
		w.listen()
		time.Sleep(2 * testLost)
		w.open(t, "a slow disk")
		close(stream.free)
		time.Sleep(testLost / 2)
		w.open(t, "a disk that goes on")
		if string(stream.received()) != "four" {
			t.Fatal("the upload did not arrive")
		}
	})
}

// Pictures on their way when the network stalls wait as long as a connection
// may come back, and then arrive whole.
func TestADesktopInUseOutlivesAStall(t *testing.T) {
	t.Parallel()
	stream := newMessageStream()
	w := startWatched(t, func() bool { return isDone(stream.done) }, func(ctx context.Context, conn *websocket.Conn) Reason {
		why, _ := relayMessages(ctx, conn, stream, admitAll, testBeat, 5*testLost)
		return why
	})
	w.link.hold(true)
	const pictures = 400 // 25 MB: far more than the system keeps for a socket
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for i := range pictures {
			select {
			case stream.out <- append([]byte{byte(i)}, make([]byte, MaxMessage-1)...):
			case <-stream.done:
				return
			}
		}
	}()
	time.Sleep(2 * testLost)
	select {
	case <-sent:
		t.Fatal("nothing waited: the test does not stall the desktop")
	default:
	}
	w.open(t, "a stall")
	w.link.hold(false)
	for i := 0; i < pictures; {
		kind, data, err := w.conn.Read(context.Background())
		if err != nil {
			t.Fatalf("cut off after %d pictures: %v", i, err)
		}
		if kind == websocket.MessageText {
			continue
		}
		if len(data) != MaxMessage || data[0] != byte(i) {
			t.Fatalf("picture %d arrived as %d, %d bytes", i, data[0], len(data))
		}
		i++
	}
}

// Neither the gateway's beat nor the browser's answers are use of a session,
// so they never keep a sign-in alive.
func TestTheBeatIsNotUse(t *testing.T) {
	t.Parallel()
	var used atomic.Int32
	stream := newMessageStream()
	desktop := startWatched(t, func() bool { return true }, func(ctx context.Context, conn *websocket.Conn) Reason {
		why, _ := relayMessages(ctx, conn, stream, func([]byte) bool { used.Add(1); return true }, testBeat, testLost)
		return why
	})
	folder := newFakeFiles()
	files := startWatched(t, func() bool { return true }, func(ctx context.Context, conn *websocket.Conn) Reason {
		return filesRelay(ctx, conn, folder, FilesBoth, func() error { used.Add(1); return nil }, nil, testBeat, testLost)
	})
	shell := newBulkStream(0)
	terminal := startWatched(t, func() bool { return true }, func(ctx context.Context, conn *websocket.Conn) Reason {
		return relay(ctx, conn, shell, testBeat, testLost)
	})
	for _, w := range []watched{desktop, files, terminal} {
		w.listen()
	}
	time.Sleep(2 * testLost)
	for _, w := range []watched{desktop, files, terminal} {
		w.open(t, "the beat")
	}
	shell.mu.Lock()
	defer shell.mu.Unlock()
	if used.Load() != 0 || shell.input != 0 || len(stream.in) != 0 || len(folder.requests()) != 0 {
		t.Fatal("the beat reached a session as use")
	}
}

// A server's side that has its own word for the end, as one has once it was
// closed, does not hide that the browser was lost.
type sayingDesktop struct{ MessageStream }
type sayingShell struct{ Stream }

func (sayingDesktop) Reason() Reason { return ReasonRemoteEnded }
func (sayingShell) Reason() Reason   { return ReasonRemoteEnded }

func TestALostBrowserIsNamedOverTheServersWord(t *testing.T) {
	t.Parallel()
	for name, start := range map[string]func(*testing.T) watched{
		"desktop": func(t *testing.T) watched {
			stream := newMessageStream()
			return startWatched(t, func() bool { return isDone(stream.done) }, func(ctx context.Context, conn *websocket.Conn) Reason {
				why, _ := relayMessages(ctx, conn, sayingDesktop{stream}, admitAll, testBeat, testLost)
				return why
			})
		},
		"terminal": func(t *testing.T) watched {
			stream := newBulkStream(0)
			return startWatched(t, func() bool { return isDone(stream.done) }, func(ctx context.Context, conn *websocket.Conn) Reason {
				return relay(ctx, conn, sayingShell{stream}, testBeat, testLost)
			})
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := start(t)
			w.listen()
			w.link.hold(true)
			w.lost(t, time.Now())
		})
	}
}

// The beat is the gateway's alone: a page that sends it is refused, as with
// anything else no page sends.
func TestAPageCannotSendTheBeat(t *testing.T) {
	t.Parallel()
	for name, start := range relays {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := start(t)
			w.listen()
			if w.conn.Write(context.Background(), websocket.MessageText, aliveMessage) != nil {
				t.Fatal("write")
			}
			select {
			case why := <-w.why:
				if why == ReasonLost {
					t.Fatal("refused as a lost connection")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("the page's beat was taken")
			}
		})
	}
}

// A page tells a session that ended from a connection that was cut off by the
// gateway's word, so every ending has one.
func TestEveryEndingIsSaid(t *testing.T) {
	stream := newMessageStream()
	conn, finished := desktopClient(t, context.Background(), stream, admitAll)
	stream.endItself("")
	if code, text := closeOf(t, conn); code != closeCodes[ReasonClosed] || text != string(ReasonClosed) {
		t.Fatalf("a desktop that ended by itself closed with %d %q", code, text)
	}
	waitFinished(t, finished, stream)
	folder := newFakeFiles()
	close(folder.replies)
	files := filesClient(t, folder, FilesBoth, live)
	if got := ended(t, files); got != string(ReasonClosed) {
		t.Fatalf("Files that ended by itself said %q", got)
	}
}

// A page that sends and never reads is not lost, and holds up everything the
// server says: it is let go as soon as a lost one, with nothing left running.
func TestADesktopThatIsNeverReadEnds(t *testing.T) {
	stream := newMessageStream()
	w := startWatched(t, func() bool { return isDone(stream.done) }, func(ctx context.Context, conn *websocket.Conn) Reason {
		why, _ := relayMessages(ctx, conn, stream, admitAll, testBeat, testLost)
		return why
	})
	go func() { // Windows draws without end
		for picture := make([]byte, MaxMessage); ; {
			select {
			case stream.out <- picture:
			case <-stream.done:
				return
			}
		}
	}()
	go func() { // and somebody moves the mouse
		for {
			select {
			case <-stream.in:
			case <-stream.done:
				return
			}
		}
	}()
	deadline := time.After(20 * testLost)
	move := time.NewTicker(testBeat)
	defer move.Stop()
	for {
		select {
		case why := <-w.why:
			if why != ReasonClosed || !w.stopped() {
				t.Fatalf("a desktop nobody reads ended as %q, its server's side closed: %v", why, w.stopped())
			}
			return
		case <-move.C:
			_ = w.conn.Write(context.Background(), websocket.MessageBinary, []byte{1})
		case <-deadline:
			t.Fatal("a desktop nobody reads goes on")
		}
	}
}

// The page counts the same silence, from the gateway's beats: it says that no
// answer comes only after more than one is missing, and gives up with the
// gateway, not before it.
func TestThePageCountsTheSameSilence(t *testing.T) {
	page, err := os.ReadFile(filepath.Join("..", "..", "web", "connection.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	number := func(name string) time.Duration {
		found := regexp.MustCompile(`(?m)^export const ` + name + ` = ([0-9]+);`).FindSubmatch(page)
		if found == nil {
			t.Fatalf("the page has no %s", name)
		}
		ms, err := strconv.Atoi(string(found[1]))
		if err != nil {
			t.Fatal(err)
		}
		return time.Duration(ms) * time.Millisecond
	}
	if quiet := number("quietAfter"); quiet <= 2*beatEvery || quiet >= lostAfter/2 {
		t.Fatalf("the page says no answer after %v with a beat every %v", quiet, beatEvery)
	}
	if lost := number("lostAfter"); lost != lostAfter {
		t.Fatalf("the page gives up after %v and the gateway after %v", lost, lostAfter)
	}
	if !strings.Contains(string(page), `'`+string(aliveMessage)+`'`) {
		t.Fatal("the page does not know the gateway's word")
	}
}

// A relay started without what it needs ends at once.
func TestARelayWithoutAStreamEnds(t *testing.T) {
	if Relay(context.Background(), nil, nil) != ReasonClosed || FilesRelay(context.Background(), nil, nil, FilesBoth, live, nil) != ReasonClosed {
		t.Fatal("a relay ran without a socket")
	}
	if why, _ := RelayMessages(context.Background(), nil, nil, nil); why != ReasonClosed {
		t.Fatal("a desktop ran without a socket")
	}
}
