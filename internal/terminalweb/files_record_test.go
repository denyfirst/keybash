package terminalweb

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// notebook is a record of file operations: what was written, in order, and
// between it what reached the server.
type notebook struct {
	mu     sync.Mutex
	lines  []string
	refuse func(line string) error
	during func(FileRequest) // runs while an operation is being written down
}

func (n *notebook) add(line string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.refuse != nil {
		if err := n.refuse(line); err != nil {
			return err
		}
	}
	n.lines = append(n.lines, line)
	return nil
}
func (n *notebook) Asked(r FileRequest) error {
	if n.during != nil {
		n.during(r)
	}
	return n.add(fmt.Sprintf("asked %s %s", r.Op, r.Path))
}
func (n *notebook) Ended(r FileRequest, how FileFailure, size uint64) error {
	word := string(how)
	if how == "" {
		word = "done"
	}
	return n.add(fmt.Sprintf("%s %s %s %d", r.Op, r.Path, word, size))
}
func (n *notebook) read() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.lines)
}

// handFiles is a Files worker whose answers the test gives by hand. Nothing
// waits between it and the relay, so an answer nobody reads holds it up, and
// like the real one it may say more once its link is closed.
type handFiles struct {
	notes    *notebook
	replies  chan FileReply
	reached  chan FileRequest
	got      chan int               // each upload piece's size
	cancels  chan uint32            // each cancel
	refuse   error                  // what Send answers
	closed   atomic.Bool            // its link is closed: nothing reaches it
	leftover func(chan<- FileReply) // what it says after its link closed
	once     sync.Once
}

func newHandFiles(n *notebook) *handFiles {
	return &handFiles{notes: n, replies: make(chan FileReply), reached: make(chan FileRequest, 4), got: make(chan int, 64), cancels: make(chan uint32, 4)}
}
func (h *handFiles) Send(r FileRequest) error {
	if h.refuse != nil {
		return h.refuse
	}
	if h.closed.Load() {
		return errors.New("closed")
	}
	_ = h.notes.add(fmt.Sprintf("sent %s %s", r.Op, r.Path))
	h.reached <- r
	return nil
}
func (h *handFiles) Upload(data []byte) error  { h.got <- len(data); return nil }
func (h *handFiles) Cancel(id uint32) error    { h.cancels <- id; return nil }
func (h *handFiles) Replies() <-chan FileReply { return h.replies }
func (h *handFiles) Close() error {
	h.once.Do(func() {
		h.closed.Store(true)
		said := make(chan struct{})
		go func() {
			defer close(said)
			if h.leftover != nil {
				h.leftover(h.replies)
			}
			close(h.replies)
		}()
		select {
		case <-said:
		case <-time.After(3 * time.Second): // nobody reads on
		}
	})
	return nil
}

// recordedFiles opens a Files page's link to stream with notes as its record,
// and says why the session ended.
func recordedFiles(t *testing.T, stream FilesStream, mode FilesMode, notes FileObserver) (*websocket.Conn, <-chan Reason) {
	t.Helper()
	over := make(chan Reason, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		over <- FilesRelay(context.Background(), conn, stream, mode, live, notes)
	}))
	t.Cleanup(server.Close)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(1 << 20)
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn, over
}

func within[T any](t *testing.T, what string, from <-chan T) T {
	t.Helper()
	select {
	case v := <-from:
		return v
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not come", what)
		panic("unreachable")
	}
}

// An operation is written down before the server is asked, and how it came out
// after it: also when the page is gone before the answer, for whatever reason,
// and then as far as it is known.
func TestAFileOperationIsRecordedWhateverThePageDoes(t *testing.T) {
	const size = 3 * FileChunk
	piece := bytes.Repeat([]byte("k"), FileChunk)
	done := func(id uint32, size uint64) func(chan<- FileReply) {
		return func(out chan<- FileReply) { out <- FileReply{Kind: ReplyDone, ID: id, Size: size} }
	}
	// upload sends n bytes of an accepted upload, and waits until they left.
	upload := func(n int) func(*testing.T, *websocket.Conn, *handFiles) {
		return func(t *testing.T, conn *websocket.Conn, h *handFiles) {
			h.replies <- FileReply{Kind: ReplyAccept, ID: 1}
			if m, _ := next(t, conn); m.Type != "accept" {
				t.Fatalf("accept = %+v", m)
			}
			if conn.Write(context.Background(), websocket.MessageBinary, bytes.Repeat([]byte("u"), n)) != nil {
				t.Fatal("piece not sent")
			}
			if got := within(t, "the piece", h.got); got != n {
				t.Fatalf("%d bytes arrived", got)
			}
		}
	}
	// download lets n pieces out to the page.
	download := func(n int) func(*testing.T, *websocket.Conn, *handFiles) {
		return func(t *testing.T, conn *websocket.Conn, h *handFiles) {
			h.replies <- FileReply{Kind: ReplyAccept, ID: 1, Size: size}
			if m, _ := next(t, conn); m.Type != "file" || m.Size != size {
				t.Fatalf("file = %+v", m)
			}
			for sequence := range n {
				h.replies <- FileReply{Kind: ReplyData, Data: piece}
				if _, data := next(t, conn); len(data) != 4+FileChunk || binary.BigEndian.Uint32(data) != uint32(sequence+1) {
					t.Fatalf("piece %d came as %d bytes", sequence+1, len(data))
				}
			}
		}
	}
	// rest is what a worker still sends of a download nobody takes any more.
	rest := func(out chan<- FileReply) {
		out <- FileReply{Kind: ReplyData, Data: piece}
		out <- FileReply{Kind: ReplyDone, ID: 1, Size: size}
	}
	for _, c := range []struct {
		name, request string
		during        func(*testing.T, *websocket.Conn, *handFiles)
		leftover      func(chan<- FileReply)
		op, how       string
	}{
		{"a delete done after the page left", `{"type":"remove","id":1,"path":"/srv/a"}`, nil, done(1, 0), "remove /srv/a", "done 0"},
		{"a delete refused after the page left", `{"type":"remove","id":1,"path":"/srv/a"}`, nil, func(out chan<- FileReply) { out <- FileReply{Kind: ReplyFailed, ID: 1, Failure: FailDenied} }, "remove /srv/a", "denied 0"},
		{"a delete nobody answers", `{"type":"remove","id":1,"path":"/srv/a"}`, nil, nil, "remove /srv/a", "unknown 0"},
		{"an answer to something else", `{"type":"remove","id":1,"path":"/srv/a"}`, nil, done(7, 0), "remove /srv/a", "unknown 0"},
		{"a failure in no known word", `{"type":"remove","id":1,"path":"/srv/a"}`, nil, func(out chan<- FileReply) { out <- FileReply{Kind: ReplyFailed, ID: 1, Failure: "all fine"} }, "remove /srv/a", "unknown 0"},
		{"a rename nobody answers", `{"type":"rename","id":1,"path":"/srv/a","to":"/srv/b"}`, nil, nil, "rename /srv/a", "unknown 0"},
		{"a folder nobody answers", `{"type":"mkdir","id":1,"path":"/srv/new"}`, nil, nil, "mkdir /srv/new", "unknown 0"},
		{"a folder's delete done after the page left", `{"type":"rmdir","id":1,"path":"/srv/old"}`, nil, done(1, 0), "rmdir /srv/old", "done 0"},
		{"an upload whole, done after the page left", `{"type":"put","id":1,"path":"/srv/a","size":9}`, upload(9), done(1, 9), "put /srv/a", "done 9"},
		{"a replace whole, nobody answers", `{"type":"replace","id":1,"path":"/srv/a","size":9}`, upload(9), nil, "replace /srv/a", "unknown 9"},
		{"a replace cut short", `{"type":"replace","id":1,"path":"/srv/a","size":9}`, upload(8), nil, "replace /srv/a", "unfinished 0"},
		{"an upload before its go-ahead", `{"type":"put","id":1,"path":"/srv/a","size":9}`, nil, nil, "put /srv/a", "unfinished 0"},
		{"an empty file nobody answers", `{"type":"put","id":1,"path":"/srv/a","size":0}`, nil, nil, "put /srv/a", "unknown 0"},
		{"a download before its first byte", `{"type":"get","id":1,"path":"/srv/a"}`, nil, nil, "get /srv/a", "unfinished 0"},
		{"a download but for its last piece", `{"type":"get","id":1,"path":"/srv/a"}`, download(2), nil, "get /srv/a", fmt.Sprintf("unfinished %d", 2*FileChunk)},
		{"a download the server finished alone", `{"type":"get","id":1,"path":"/srv/a"}`, download(2), rest, "get /srv/a", fmt.Sprintf("unfinished %d", 2*FileChunk)},
		{"a download that left whole", `{"type":"get","id":1,"path":"/srv/a"}`, download(3), done(1, size), "get /srv/a", fmt.Sprintf("done %d", size)},
		{"a download cancelled", `{"type":"get","id":1,"path":"/srv/a"}`, func(t *testing.T, conn *websocket.Conn, h *handFiles) {
			download(2)(t, conn, h)
			sendJSON(t, conn, `{"type":"cancel","id":1}`)
			within(t, "the cancel", h.cancels)
			h.replies <- FileReply{Kind: ReplyFailed, ID: 1, Failure: FailCancelled}
			if m, _ := next(t, conn); m.Type != "failed" || m.Reason != "cancelled" {
				t.Fatalf("cancelled = %+v", m)
			}
		}, nil, "get /srv/a", fmt.Sprintf("cancelled %d", 2*FileChunk)},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			notes := &notebook{}
			stream := newHandFiles(notes)
			stream.leftover = c.leftover
			conn, over := recordedFiles(t, stream, FilesBoth, notes)
			sendJSON(t, conn, c.request)
			within(t, "the request", stream.reached)
			if c.during != nil {
				c.during(t, conn, stream)
			}
			_ = conn.CloseNow()
			if why := within(t, "the end", over); why != ReasonClosed {
				t.Errorf("ended as %q", why)
			}
			if got, want := notes.read(), []string{"asked " + c.op, "sent " + c.op, c.op + " " + c.how}; !slices.Equal(got, want) {
				t.Errorf("recorded %q, want %q", got, want)
			}
		})
	}
}

// Several operations in one session each have their two lines, in order, and
// opening a folder has none.
func TestEachFileOperationIsRecordedOnce(t *testing.T) {
	notes := &notebook{}
	stream := newHandFiles(notes)
	conn, over := recordedFiles(t, stream, FilesBoth, notes)
	for id, request := range []string{`{"type":"list","id":1,"path":""}`, `{"type":"remove","id":2,"path":"/srv/a"}`, `{"type":"mkdir","id":3,"path":"/srv/b"}`} {
		sendJSON(t, conn, request)
		r := within(t, "the request", stream.reached)
		reply := FileReply{Kind: ReplyDone, ID: uint32(id + 1)}
		if r.Op == OpList {
			reply.Path = "/srv"
		}
		stream.replies <- reply
		if m, _ := next(t, conn); m.Type != "done" {
			t.Fatalf("done = %+v", m)
		}
	}
	_ = conn.CloseNow()
	within(t, "the end", over)
	want := []string{"sent list ", "asked remove /srv/a", "sent remove /srv/a", "remove /srv/a done 0", "asked mkdir /srv/b", "sent mkdir /srv/b", "mkdir /srv/b done 0"}
	if got := notes.read(); !slices.Equal(got, want) {
		t.Fatalf("recorded %q, want %q", got, want)
	}
}

// How much moved is what the gateway counted, not what the worker says of it.
func TestAFileOperationsSizeIsTheGatewaysCount(t *testing.T) {
	notes := &notebook{}
	stream := newHandFiles(notes)
	conn, over := recordedFiles(t, stream, FilesBoth, notes)
	sendJSON(t, conn, `{"type":"get","id":1,"path":"/srv/a"}`)
	within(t, "the request", stream.reached)
	stream.replies <- FileReply{Kind: ReplyAccept, ID: 1, Size: 3}
	stream.replies <- FileReply{Kind: ReplyData, Data: []byte("abc")}
	stream.replies <- FileReply{Kind: ReplyDone, ID: 1, Size: 999}
	for m := (pageMessage{}); m.Type != "done"; m, _ = next(t, conn) {
	}
	_ = conn.CloseNow()
	within(t, "the end", over)
	if got, want := notes.read(), []string{"asked get /srv/a", "sent get /srv/a", "get /srv/a done 3"}; !slices.Equal(got, want) {
		t.Fatalf("recorded %q, want %q", got, want)
	}
}

// What cannot be written down is never asked of the server, and ends the
// session with its own word; so does an outcome that cannot be written.
func TestAFileOperationThatCannotBeRecordedIsNotDone(t *testing.T) {
	for _, c := range []struct {
		refused string
		want    []string
	}{
		{"asked", nil},
		{"remove /srv/a done", []string{"asked remove /srv/a", "sent remove /srv/a"}},
	} {
		notes := &notebook{refuse: func(line string) error {
			if strings.HasPrefix(line, c.refused) {
				return errors.New("no room")
			}
			return nil
		}}
		stream := newHandFiles(notes)
		conn, over := recordedFiles(t, stream, FilesBoth, notes)
		sendJSON(t, conn, `{"type":"remove","id":1,"path":"/srv/a"}`)
		if c.want != nil {
			within(t, "the request", stream.reached)
			stream.replies <- FileReply{Kind: ReplyDone, ID: 1}
		}
		if word := ended(t, conn); word != string(ReasonUnrecorded) {
			t.Errorf("without %q the page was told %q", c.refused, word)
		}
		if why := within(t, "the end", over); why != ReasonUnrecorded {
			t.Errorf("without %q it ended as %q", c.refused, why)
		}
		if got := notes.read(); !slices.Equal(got, c.want) {
			t.Errorf("without %q: %q, want %q", c.refused, got, c.want)
		}
	}
}

// A request that did not reach the worker whole did nothing, and says so.
func TestAFileOperationThatWasNotSentIsNotUnknown(t *testing.T) {
	notes := &notebook{}
	stream := newHandFiles(notes)
	stream.refuse = errors.New("the pipe is gone")
	conn, over := recordedFiles(t, stream, FilesBoth, notes)
	sendJSON(t, conn, `{"type":"remove","id":1,"path":"/srv/a"}`)
	within(t, "the end", over)
	if got, want := notes.read(), []string{"asked remove /srv/a", "remove /srv/a unfinished 0"}; !slices.Equal(got, want) {
		t.Fatalf("recorded %q, want %q", got, want)
	}
}

// A change refused here, where the server allows downloads only, was never
// asked of it and has its one line.
func TestARefusedChangeHasItsOneLine(t *testing.T) {
	notes := &notebook{}
	stream := newHandFiles(notes)
	conn, over := recordedFiles(t, stream, FilesDownload, notes)
	sendJSON(t, conn, `{"type":"remove","id":1,"path":"/srv/a"}`)
	if m, _ := next(t, conn); m.Type != "failed" || m.Reason != string(FailNotAllowed) {
		t.Fatalf("failed = %+v", m)
	}
	_ = conn.CloseNow()
	within(t, "the end", over)
	if got, want := notes.read(), []string{"remove /srv/a not-allowed 0"}; !slices.Equal(got, want) {
		t.Fatalf("recorded %q, want %q", got, want)
	}
}

// What the worker said before it was stopped is read, also when it was stopped
// first: a stream cut off by its limit closes nothing.
func TestTheLastWordIsReadAfterTheWorkerIsGone(t *testing.T) {
	gone := make(chan struct{})
	close(gone)
	for range 50 {
		replies := make(chan FileReply, 3)
		replies <- FileReply{Kind: ReplyData, Data: []byte("x")}
		replies <- FileReply{Kind: ReplyDone, ID: 7}
		replies <- FileReply{Kind: ReplyData, Data: []byte("y")}
		if last := lastWord(replies, gone); last.Kind != ReplyDone || last.ID != 7 {
			t.Fatalf("the last word reads %+v", last)
		}
	}
}

// A worker that answers before it was asked is out of place: what it says
// ends no operation, which would then be done without its entry.
func TestNothingAnswersAnOperationBeforeItIsAsked(t *testing.T) {
	notes := &notebook{}
	stream := newHandFiles(notes)
	notes.during = func(r FileRequest) {
		stream.replies <- FileReply{Kind: ReplyDone, ID: r.ID}
		time.Sleep(100 * time.Millisecond) // the relay has read it by now
	}
	conn, over := recordedFiles(t, stream, FilesBoth, notes)
	sendJSON(t, conn, `{"type":"remove","id":1,"path":"/srv/a"}`)
	if word := ended(t, conn); word != string(ReasonRefused) {
		t.Errorf("the page was told %q", word)
	}
	if why := within(t, "the end", over); why != ReasonRefused {
		t.Errorf("ended as %q", why)
	}
	if got := notes.read(); slices.Contains(got, "remove /srv/a done 0") {
		t.Errorf("an early answer was believed: %q", got)
	}
}
