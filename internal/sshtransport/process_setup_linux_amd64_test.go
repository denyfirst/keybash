//go:build linux && amd64

package sshtransport

import (
	"context"
	"os"
	"testing"
	"time"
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
			s := newProcessStream(ctx, cancel, in, out, make(chan struct{}))
			go func() {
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
			_ = s.Close()
		})
	}
}
