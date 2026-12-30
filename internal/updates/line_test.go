package updates

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// helper listens as systemd does for one, and hands each connection to answer.
func helper(t *testing.T, answer func(n int32, c net.Conn)) (*Line, *atomic.Int32) {
	t.Helper()
	// A socket's path has little room, too little for a test's own folder.
	folder, err := os.MkdirTemp("", "kb")
	if err != nil {
		t.Fatal(err)
	}
	socket, asked := filepath.Join(folder, "s"), new(atomic.Int32)
	l, err := net.Listen("unix", socket)
	t.Cleanup(func() {
		if l != nil {
			_ = l.Close()
		}
		_ = os.RemoveAll(folder)
	})
	if err != nil && runtime.GOOS != "linux" {
		t.Skipf("no unix sockets here: %v", err)
	} else if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			n := asked.Add(1)
			go func() { defer conn.Close(); answer(n, conn) }()
		}
	}()
	line := NewLine(socket)
	line.pause = 10 * time.Millisecond
	return line, asked
}

// heard reads one answer, as the checker's and the sender's are read.
func heard(into *string) func(net.Conn) error {
	return func(c net.Conn) error {
		b, _ := io.ReadAll(c)
		if len(b) == 0 {
			return ErrUnavailable
		}
		if string(b) != "yes" {
			return ErrUnreadable
		}
		*into = string(b)
		return nil
	}
}

// A connection that ended at once without a word is made once more, and no
// other: not one a helper answered, in whatever shape, nor one it held, and
// not where there is no socket.
func TestALineAsksOnceMoreWhereNobodyTookIt(t *testing.T) {
	yes := func(c net.Conn) { _, _ = io.WriteString(c, "yes") }
	for name, c := range map[string]struct {
		answer func(n int32, c net.Conn)
		want   error
		asked  int32
	}{
		"answered": {func(_ int32, c net.Conn) { yes(c) }, nil, 1},
		"dropped once": {func(n int32, c net.Conn) {
			if n > 1 {
				yes(c)
			}
		}, nil, 2},
		"dropped each time": {func(int32, net.Conn) {}, ErrUnavailable, 2},
		"another shape":     {func(_ int32, c net.Conn) { _, _ = io.WriteString(c, "no") }, ErrUnreadable, 1},
		"held, then ended":  {func(int32, net.Conn) { time.Sleep(300 * time.Millisecond) }, ErrUnavailable, 1},
	} {
		t.Run(name, func(t *testing.T) {
			line, asked := helper(t, c.answer)
			if name == "held, then ended" {
				line.early = 100 * time.Millisecond
			}
			var got string
			if err := line.Exchange(context.Background(), 5*time.Second, heard(&got)); !errors.Is(err, c.want) || (err == nil) != (got == "yes") {
				t.Fatalf("Exchange = %v, %q", err, got)
			}
			if n := asked.Load(); n != c.asked {
				t.Fatalf("asked %d times", n)
			}
		})
	}
	none := NewLine(filepath.Join(t.TempDir(), "none.sock"))
	none.pause = time.Hour
	var got string
	began := time.Now()
	if err := none.Exchange(context.Background(), 5*time.Second, heard(&got)); !errors.Is(err, ErrUnavailable) || time.Since(began) > 4*time.Second {
		t.Fatalf("no socket: %v after %v", err, time.Since(began))
	}
}

// All who share a line ask one after the other: a second connection would wait
// behind the first and be closed with it. One that is told to stop waits for
// nobody's end.
func TestALineAsksOneThingAtATime(t *testing.T) {
	var now, most atomic.Int32
	line, asked := helper(t, func(_ int32, c net.Conn) {
		most.Store(max(most.Load(), now.Add(1)))
		time.Sleep(20 * time.Millisecond)
		now.Add(-1)
		_, _ = io.WriteString(c, "yes")
	})
	var all sync.WaitGroup
	for range 5 {
		all.Go(func() {
			var got string
			if err := line.Exchange(context.Background(), 5*time.Second, heard(&got)); err != nil {
				t.Errorf("Exchange = %v", err)
			}
		})
	}
	all.Wait()
	if most.Load() != 1 || asked.Load() != 5 {
		t.Fatalf("%d at once, %d asked", most.Load(), asked.Load())
	}

	held, _ := helper(t, func(_ int32, c net.Conn) { _, _ = io.ReadAll(c) })
	ctx, stop := context.WithCancel(context.Background())
	first := make(chan error, 1)
	var got string
	go func() { first <- held.Exchange(ctx, time.Minute, heard(&got)) }()
	for len(held.turn) == 0 {
		time.Sleep(time.Millisecond)
	}
	behind, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if err := held.Exchange(behind, time.Minute, heard(new(string))); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("one that waits: %v", err)
	}
	stop()
	select {
	case err := <-first:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("one that was stopped: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a stop is not heard")
	}
}
