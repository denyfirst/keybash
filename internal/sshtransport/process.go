package sshtransport

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/terminalweb"
)

// ProcessWorker is the SSH worker image the root SSH manager starts for each
// terminal (ServeSSHManager): its path and digest, from trusted operator
// configuration, and the UID and GID it runs as. Other systems, missing
// sandbox tools and a changed image refuse.
type ProcessWorker struct {
	Path   string
	Digest [sha256.Size]byte
	// Root-selected host identity; a zero pair retains the legacy lab identity.
	UID, GID uint32
}

func workerIdentity(uid, gid uint32) (uint32, uint32, bool) {
	if uid == 0 && gid == 0 {
		return 65534, 65534, true
	}
	return uid, gid, uid > 0 && gid > 0 && uid <= 2147483647 && gid <= 2147483647
}

// open starts this worker image in its sandbox directly, without the manager,
// over the connection dial returns. Only the process lab's tests use it, to
// meet the real worker with synthetic SSH peers; the service always goes
// through the manager (ServeSSHManager).
func (w ProcessWorker) open(ctx context.Context, host string, dial func(context.Context) (net.Conn, error), pin []byte, user string, auth sshkey.Credential) (terminalweb.Stream, error) {
	if ctx == nil || ctx.Err() != nil || dial == nil {
		return nil, ErrProcess
	}
	pin, method, secret, err := sessionHandoff(auth, user, pin)
	if err != nil {
		return nil, ErrProcess
	}
	defer clear(secret)
	setup, stop := context.WithTimeout(ctx, terminalweb.StartLimit)
	defer stop()
	stream, err := launchSSHProcess(ctx, setup, w, host, dial, pin, user, method, secret, workerKind{})
	if err != nil || stream == nil {
		if stream != nil {
			_ = stream.Close()
		}
		if errors.Is(err, ErrRefused) {
			return nil, refusedReason(method)
		}
		if errors.Is(err, ErrHostKey) {
			return nil, terminalweb.ReasonIdentityChanged
		}
		return nil, ErrProcess
	}
	return stream, nil
}

type processStream struct {
	ctx            context.Context
	cancel         context.CancelFunc
	in, out        *os.File
	done           <-chan struct{}
	writeMu        sync.Mutex
	stdout, stderr processOutput
	// A Files session's replies, in order; closed when the worker ends.
	replies chan terminalweb.FileReply
	// Closed with it, once the worker's last word was read and passed on; nil
	// where nothing reads one: in a terminal, and until a Files session runs.
	drained chan struct{}
	// Closing in tells the worker the link ended (Close).
	closeIn sync.Once
	silent  atomic.Bool // the worker said that the server stopped answering
}

// Reason says that the server stopped answering, when the worker did; any other
// end has no word of the worker's.
func (s *processStream) Reason() terminalweb.Reason {
	if s.silent.Load() {
		return terminalweb.ReasonNotResponding
	}
	return ""
}

type processOutput struct {
	mu    sync.Mutex
	queue chan []byte
	rest  []byte
	ctx   context.Context
}

func (s *processStream) Read(p []byte) (int, error)       { return s.stdout.read(p) }
func (s *processStream) ReadStderr(p []byte) (int, error) { return s.stderr.read(p) }
func (o *processOutput) read(p []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(p) == 0 {
		return 0, nil
	}
	if o.ctx.Err() != nil {
		o.rest = nil
		return 0, io.EOF
	}
	if len(o.rest) == 0 {
		select {
		case <-o.ctx.Done():
			return 0, io.EOF
		case data, ok := <-o.queue:
			if !ok || o.ctx.Err() != nil {
				return 0, io.EOF
			}
			o.rest = data
		}
	}
	n := copy(p, o.rest)
	o.rest = o.rest[n:]
	return n, nil
}
func (s *processStream) send(kind byte, data []byte) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	if s.ctx.Err() != nil || s.in.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil {
		return ErrProcess
	}
	if err := writeWorkerFrame(s.in, kind, data); err != nil {
		s.cancel()
		return ErrProcess
	}
	return nil
}
func (s *processStream) Write(p []byte) (int, error) {
	if len(p) > MaxInputBytes {
		return 0, ErrInvalidInput
	}
	if s.send(frameInput, p) != nil {
		return 0, ErrProcess
	}
	return len(p), nil
}
func (s *processStream) Resize(columns, rows uint32) error {
	if !validSize(columns, rows) {
		return ErrInvalidInput
	}
	var data [8]byte
	binary.BigEndian.PutUint32(data[:], columns)
	binary.BigEndian.PutUint32(data[4:], rows)
	return s.send(frameResize, data[:])
}

// filesGrace is how long a worker may run once its input is closed: enough for
// a Files worker to finish the operation in hand and say how it came out, or to
// remove the hidden part of an upload cut short.
var filesGrace = 5 * time.Second

func (s *processStream) Close() error {
	if s == nil {
		return nil
	}
	// The worker learns that the link ended from its input closing. A
	// terminal's, and one whose session never began, exits then. A Files worker
	// may first finish what it has in hand, and its last word is still in the
	// pipe when it exits; stopping the stream would drop it, and the record
	// needs to know what was done. filesGrace bounds all of it, and a worker
	// whose session was revoked or ended is stopped at once.
	if s.ctx.Err() == nil {
		s.closeIn.Do(func() { _ = s.in.Close() })
		grace := time.NewTimer(filesGrace)
		defer grace.Stop()
		waits := []<-chan struct{}{s.done}
		if s.drained != nil {
			waits = append(waits, s.drained)
		}
		for _, over := range waits {
			select {
			case <-over:
				continue
			case <-s.ctx.Done():
			case <-grace.C:
			}
			break
		}
	}
	s.cancel()
	select {
	case <-s.done:
		return nil
	case <-time.After(2 * time.Second):
		return ErrProcess
	}
}
func (s *processStream) demux() {
	defer close(s.stdout.queue)
	defer close(s.stderr.queue)
	for {
		kind, data, err := readWorkerFrame(s.out)
		if errors.Is(err, io.EOF) {
			_ = s.in.Close()
			_ = s.out.Close()
			return // clean EOF drains output; explicit revocation drops queues.
		}
		if err == nil && kind == frameSilent {
			s.silent.Store(true)
			continue
		}
		if err != nil || len(data) == 0 {
			s.cancel()
			return
		}
		queue := s.stdout.queue
		if kind == frameErrorOutput {
			queue = s.stderr.queue
		} else if kind != frameOutput {
			s.cancel()
			return
		}
		select {
		case queue <- data:
		case <-s.ctx.Done():
			return
		}
	}
}

// Send asks a Files worker for one operation.
func (s *processStream) Send(r terminalweb.FileRequest) error {
	data, ok := encodeFileRequest(r)
	if !ok {
		return ErrInvalidInput
	}
	return s.send(frameFileRequest, data)
}

// Upload passes the current upload's next bytes.
func (s *processStream) Upload(data []byte) error {
	if len(data) == 0 || len(data) > terminalweb.FileChunk {
		return ErrInvalidInput
	}
	return s.send(frameFileData, data)
}

func (s *processStream) Cancel(id uint32) error {
	if id == 0 {
		return ErrInvalidInput
	}
	return s.send(frameFileCancel, encodeID(id))
}

func (s *processStream) Replies() <-chan terminalweb.FileReply { return s.replies }

// filesDemux reads a Files worker's frames. Each is decoded and checked
// here; a frame that does not decode, or that a Files worker never sends,
// ends the session.
func (s *processStream) filesDemux() {
	defer close(s.drained)
	defer close(s.replies)
	for {
		kind, data, err := readWorkerFrame(s.out)
		if errors.Is(err, io.EOF) {
			_ = s.in.Close()
			_ = s.out.Close()
			return
		}
		if err == nil && kind == frameSilent {
			s.silent.Store(true)
			continue
		}
		if err != nil {
			s.cancel()
			return
		}
		var reply terminalweb.FileReply
		ok := false
		switch kind {
		case frameFileEntries:
			reply.Kind = terminalweb.ReplyEntries
			reply.ID, reply.Entries, ok = decodeEntries(data)
		case frameFileData:
			reply.Kind, reply.Data, ok = terminalweb.ReplyData, data, len(data) > 0
		case frameFileAccept:
			reply.Kind = terminalweb.ReplyAccept
			reply.ID, reply.Size, ok = decodeAccept(data)
		case frameFileDone:
			reply.Kind = terminalweb.ReplyDone
			reply.ID, reply.Size, reply.Path, ok = decodeDone(data)
		case frameFileFailed:
			reply.Kind = terminalweb.ReplyFailed
			reply.ID, reply.Failure, ok = decodeFailed(data)
		}
		if !ok {
			s.cancel()
			return
		}
		select {
		case s.replies <- reply:
		case <-s.ctx.Done():
			return
		}
	}
}
