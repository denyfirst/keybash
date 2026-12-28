package sshtransport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/terminalweb"
	"golang.org/x/crypto/ssh"
)

// pipedFiles is a Files stream over plain pipes, which take no write deadline
// everywhere this test runs. Everything else is the stream's own.
type pipedFiles struct{ *processStream }

func (s pipedFiles) put(kind byte, data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	return writeWorkerFrame(s.in, kind, data)
}
func (s pipedFiles) Send(r terminalweb.FileRequest) error {
	data, ok := encodeFileRequest(r)
	if !ok {
		return ErrInvalidInput
	}
	return s.put(frameFileRequest, data)
}
func (s pipedFiles) Upload(data []byte) error { return s.put(frameFileData, data) }
func (s pipedFiles) Cancel(id uint32) error   { return s.put(frameFileCancel, encodeID(id)) }

// fileNotes is a record of file operations, as Activity keeps them.
type fileNotes struct {
	mu    sync.Mutex
	lines []string
}

func (n *fileNotes) Asked(r terminalweb.FileRequest) error { return nil }
func (n *fileNotes) Ended(r terminalweb.FileRequest, how terminalweb.FileFailure, size uint64) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.lines = append(n.lines, fmt.Sprintf("%s %s %q %d", r.Op, r.Path, string(how), size))
	return nil
}

// filesSession is a page's Files session to server: a real socket, the
// gateway's relay and stream, and the worker's own code over real SSH.
func filesSession(t *testing.T, server *memorySFTP, notes *fileNotes) (*websocket.Conn, <-chan terminalweb.Reason) {
	t.Helper()
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	user, _ := ssh.NewSignerFromKey(private)
	host := syntheticSigner(t)
	fixture := newFixture(t, fixtureOptions{host: host, user: user, sftpFixture: server.serve})
	inR, inW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = serveSSHWorker(ctx, inR, outW, fixture.client)
		_ = outW.Close()
	}()
	key, err := sshkey.New(private)
	if err != nil {
		t.Fatal(err)
	}
	material, err := key.Material()
	if err != nil {
		t.Fatal(err)
	}
	if writeWorkerFrame(inW, frameStart, ssh.Marshal(&workerStart{Version: workerVersion, Kind: kindFiles, Mode: "both", Host: "ssh.invalid", User: "lab-user", Pin: host.PublicKey().Marshal(), Method: methodKey, Secret: material})) != nil {
		t.Fatal("start not sent")
	}
	if kind, _, err := readWorkerFrame(outR); err != nil || kind != frameReady {
		t.Fatalf("not ready: %d %v", kind, err)
	}
	s := pipedFiles{&processStream{ctx: ctx, cancel: cancel, in: inW, out: outR, done: done, replies: make(chan terminalweb.FileReply, 2), drained: make(chan struct{})}}
	context.AfterFunc(ctx, func() { _ = inW.Close(); _ = outR.Close() }) // as the real one
	go s.filesDemux()
	over := make(chan terminalweb.Reason, 1)
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		over <- terminalweb.FilesRelay(context.Background(), conn, s, terminalweb.FilesBoth, func() error { return nil }, notes)
	}))
	t.Cleanup(page.Close)
	conn, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(page.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	conn.SetReadLimit(1 << 20)
	t.Cleanup(func() { _ = conn.CloseNow() })
	return conn, over
}

// What the server did after the page left is in the record as it came out, and
// what did not come to an end says so: the page is gone a moment after asking,
// while a slow server has only begun.
func TestWhatTheServerDidAfterThePageLeftIsRecorded(t *testing.T) {
	const size = 4 << 20
	read := func(t *testing.T, conn *websocket.Conn) (websocket.MessageType, []byte) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		kind, data, err := conn.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return kind, data
	}
	upload := func(n int) func(*testing.T, *websocket.Conn) {
		return func(t *testing.T, conn *websocket.Conn) {
			if _, data := read(t, conn); !bytes.Contains(data, []byte("accept")) {
				t.Fatalf("%s", data)
			}
			if conn.Write(context.Background(), websocket.MessageBinary, []byte("REPLACED")[:n]) != nil {
				t.Fatal("piece not sent")
			}
		}
	}
	for _, c := range []struct {
		name, request string
		slow          byte // the SFTP request the server takes its time over
		during        func(*testing.T, *websocket.Conn)
		record, left  string
	}{
		{"a delete", `{"type":"remove","id":1,"path":"/srv/a"}`, sftpRemove, nil, `remove /srv/a "" 0`, `/srv/b 0600 "B"`},
		{"a rename", `{"type":"rename","id":1,"path":"/srv/a","to":"/srv/z"}`, sftpRename, nil, `rename /srv/a "" 0`, `/srv/b 0600 "B"; /srv/z 0644 "A"`},
		{"a rename refused", `{"type":"rename","id":1,"path":"/srv/a","to":"/srv/b"}`, sftpLstat, nil, `rename /srv/a "exists" 0`, `/srv/a 0644 "A"; /srv/b 0600 "B"`},
		{"a replace", `{"type":"replace","id":1,"path":"/srv/a","size":8}`, sftpRename, upload(8), `replace /srv/a "" 8`, `/srv/a 0644 "REPLACED"; /srv/b 0600 "B"`},
		{"a replace cut short", `{"type":"replace","id":1,"path":"/srv/a","size":8}`, sftpRemove, upload(5), `replace /srv/a "unfinished" 0`, `/srv/a 0644 "A"; /srv/b 0600 "B"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			server := &memorySFTP{files: map[string]*memoryFile{"/srv/a": {data: []byte("A"), mode: 0644}, "/srv/b": {data: []byte("B"), mode: 0600}}}
			server.before = func(kind byte) {
				if kind == c.slow {
					time.Sleep(300 * time.Millisecond)
				}
			}
			notes := &fileNotes{}
			conn, over := filesSession(t, server, notes)
			if conn.Write(context.Background(), websocket.MessageText, []byte(c.request)) != nil {
				t.Fatal("request not sent")
			}
			if c.during != nil {
				c.during(t, conn)
			}
			// A proper goodbye, so what the page sent before it is read first.
			_ = conn.Close(websocket.StatusNormalClosure, "")
			select {
			case <-over:
			case <-time.After(10 * time.Second):
				t.Fatal("the session did not end")
			}
			if !slices.Equal(notes.lines, []string{c.record}) {
				t.Errorf("recorded %q, want %q", notes.lines, c.record)
			}
			if got := server.list(); got != c.left {
				t.Errorf("the server has %s, want %s", got, c.left)
			}
		})
	}
	// A download that stops one piece short: the record says how much left, and
	// the worker, held up by a page that takes nothing more, ends at once.
	t.Run("a download", func(t *testing.T) {
		t.Parallel()
		server := &memorySFTP{files: map[string]*memoryFile{"/srv/customers.sql": {data: bytes.Repeat([]byte("k"), size), mode: 0600}}}
		notes := &fileNotes{}
		conn, over := filesSession(t, server, notes)
		say := func(text string) {
			if conn.Write(context.Background(), websocket.MessageText, []byte(text)) != nil {
				t.Fatal("not sent")
			}
		}
		say(`{"type":"get","id":1,"path":"/srv/customers.sql"}`)
		got := 0
		for got < size-terminalweb.FileChunk {
			kind, data := read(t, conn)
			if kind == websocket.MessageText {
				continue
			}
			got += len(data) - 4
			if sequence := binary.BigEndian.Uint32(data); got <= size-33*terminalweb.FileChunk {
				say(fmt.Sprintf(`{"type":"ack","sequence":%d}`, sequence))
			}
		}
		time.Sleep(200 * time.Millisecond)
		start := time.Now()
		_ = conn.CloseNow()
		<-over
		if took := time.Since(start); took > filesGrace/2 {
			t.Errorf("the worker ended %v after the page left", took)
		}
		var how string
		var left int
		if len(notes.lines) != 1 {
			t.Fatalf("recorded %q", notes.lines)
		}
		if _, err := fmt.Sscanf(notes.lines[0], "get /srv/customers.sql %q %d", &how, &left); err != nil || how != "unfinished" || left != got {
			t.Errorf("the page has %d of %d bytes, recorded %q", got, size, notes.lines)
		}
	})
}

// A worker that ends by itself leaves its last word in the pipe. Closing the
// stream reads it before the stream stops, however the two meet.
func TestAWorkersLastWordIsReadBeforeItsStreamStops(t *testing.T) {
	for i := range 300 {
		ctx, cancel := context.WithCancel(context.Background())
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		s := &processStream{ctx: ctx, cancel: cancel, in: inW, out: outR, done: done, replies: make(chan terminalweb.FileReply, 2), drained: make(chan struct{})}
		context.AfterFunc(ctx, func() { _ = inW.Close(); _ = outR.Close() })
		go func() { // the worker: told its link ended, it says how its operation came out
			_, _, _ = readWorkerFrame(inR)
			_ = inR.Close()
			data, _ := encodeDone(7, 0, "")
			_ = writeWorkerFrame(outW, frameFileDone, data)
			_ = outW.Close()
			close(done)
		}()
		go s.filesDemux()
		closed := make(chan struct{})
		go func() { defer close(closed); _ = s.Close() }()
		var last terminalweb.FileReply
		for reply := range s.Replies() {
			last = reply
		}
		<-closed
		if last.Kind != terminalweb.ReplyDone || last.ID != 7 {
			t.Fatalf("round %d: its last word was %+v", i, last)
		}
	}
}
