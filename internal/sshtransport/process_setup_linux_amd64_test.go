//go:build linux && amd64

package sshtransport

import (
	"context"
	"io"
	"os"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
)

// The gateway's side of the worker pipe tells a refused credential and a
// changed server identity apart from every other end of setup, and only by
// their own empty frames. A worker that never says its sandbox stands is told
// apart too, before it was given anything.
func TestProcessSetupTellsRefusalApart(t *testing.T) {
	for name, answer := range map[string][]byte{
		"refused":         {frameRefused, 0, 0, 0, 0},
		"changed":         {frameChanged, 0, 0, 0, 0},
		"failed":          {frameFailed, 0, 0, 0, 0},
		"refused, padded": {frameRefused, 0, 0, 0, 1, 42},
		"changed, padded": {frameChanged, 0, 0, 0, 1, 42},
		"closed":          nil,
		"no worker":       nil,
		"another hello":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			out, workerOut, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			workerIn, in, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer workerIn.Close()
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			s := newProcessStream(ctx, cancel, in, out, done)
			go func() {
				defer close(done)
				defer workerOut.Close()
				hello := workerHello
				switch name {
				case "no worker":
					return
				case "another hello":
					hello += "?"
				}
				if writeWorkerFrame(workerOut, frameHello, []byte(hello)) != nil {
					return
				}
				kind, _, err := readWorkerFrame(workerIn)
				if err == nil && hello != workerHello {
					t.Error("a worker that did not say its sandbox stands was given a session")
				}
				if err != nil || kind != frameStart {
					return
				}
				_, _ = workerOut.Write(answer)
			}()
			setup, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			err = finishProcessSetup(s, setup, "ssh.invalid", syntheticSigner(t).PublicKey().Marshal(), "lab-user", methodPassword, []byte(syntheticRemotePassword), workerKind{})
			want := ErrProcess
			switch name {
			case "refused":
				want = ErrRefused
			case "changed":
				want = ErrHostKey
			case "no worker", "another hello":
				want = ErrWorker
			}
			if err != want {
				t.Fatalf("got %v, want %v", err, want)
			}
			// Its worker is gone, so there is nothing to wait for: the page
			// is told why at once.
			if start := time.Now(); s.Close() != nil || time.Since(start) > time.Second {
				t.Fatalf("closing took %v", time.Since(start))
			}
		})
	}
}

// A session that began is over as soon as its worker is: a terminal's exits
// when its input closes, and a Files worker's last word is read before.
func TestAClosedSessionIsOverWithItsWorker(t *testing.T) {
	for name, session := range map[string]workerKind{"terminal": {}, "files": {files: true, mode: terminalweb.FilesBoth}} {
		t.Run(name, func(t *testing.T) {
			out, workerOut, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			workerIn, in, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			done := make(chan struct{})
			s := newProcessStream(ctx, cancel, in, out, done)
			go func() {
				defer close(done)
				defer workerOut.Close()
				defer workerIn.Close()
				if writeWorkerFrame(workerOut, frameHello, []byte(workerHello)) != nil {
					return
				}
				if kind, _, err := readWorkerFrame(workerIn); err != nil || kind != frameStart {
					return
				}
				_ = writeWorkerFrame(workerOut, frameReady, nil)
				_, _ = io.Copy(io.Discard, workerIn)
				if session.files {
					word, _ := encodeDone(7, 9, "/a")
					_ = writeWorkerFrame(workerOut, frameFileDone, word)
				}
			}()
			setup, stop := context.WithTimeout(context.Background(), 5*time.Second)
			defer stop()
			if err = finishProcessSetup(s, setup, "ssh.invalid", syntheticSigner(t).PublicKey().Marshal(), "lab-user", methodPassword, []byte(syntheticRemotePassword), session); err != nil {
				t.Fatal(err)
			}
			if start := time.Now(); s.Close() != nil || time.Since(start) > time.Second {
				t.Fatalf("closing took %v", time.Since(start))
			}
			if !session.files {
				return
			}
			if last := <-s.Replies(); last.Kind != terminalweb.ReplyDone || last.ID != 7 || last.Size != 9 {
				t.Fatalf("the worker's last word is %+v", last)
			}
		})
	}
}
