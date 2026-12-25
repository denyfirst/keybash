package workerstart

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The journal gets one line, however much a sandbox says and whatever bytes it
// says it with, and none for one that said nothing.
func TestTheJournalGetsOneQuotedLine(t *testing.T) {
	for name, c := range map[string]struct{ said, line string }{
		"Bubblewrap's words": {"bwrap: Can't open source /usr: Function not implemented\n",
			"SSH session did not start: its sandbox said \"bwrap: Can't open source /usr: Function not implemented\"\n"},
		"a second line":  {"one\ntwo\x1b[31m\u202e\xff", "SSH session did not start: its sandbox said \"one\\ntwo\\x1b[31m\\u202e\\xff\"\n"},
		"nothing":        {"", ""},
		"only new lines": {"\n\n", ""},
	} {
		var words Words
		var journal bytes.Buffer
		for _, b := range []byte(c.said) {
			if n, err := words.Write([]byte{b}); n != 1 || err != nil {
				t.Fatalf("%s: a byte was refused", name)
			}
		}
		words.Tell(&journal, "SSH session")
		if journal.String() != c.line {
			t.Errorf("%s: the journal got %q, want %q", name, journal.String(), c.line)
		}
	}
	var words Words
	for range 100 {
		if n, err := words.Write(bytes.Repeat([]byte("z"), 100)); n != 100 || err != nil {
			t.Fatal("a sandbox that says much was stopped")
		}
	}
	var journal bytes.Buffer
	words.Tell(&journal, "remote desktop")
	if got := strings.Count(journal.String(), "z"); got != maxWords {
		t.Errorf("%d bytes of the sandbox's words were kept, want %d", got, maxWords)
	}
	words.Tell(nil, "remote desktop") // a manager without a journal says nothing
}

// Both ends of a checked start's connection are this program's own.
func TestLoopbackIsItsOwnConnection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	near, closeFar, err := Loopback(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer near.Close()
	if host := near.RemoteAddr().String(); !strings.HasPrefix(host, "127.0.0.1:") {
		t.Fatalf("the connection goes to %s", host)
	}
	closeFar()
	_ = near.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := near.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("something was sent on it: %d bytes, %v", n, err)
	}
	ended, stop := context.WithCancel(context.Background())
	stop()
	if conn, _, err := Loopback(ended); err == nil {
		_ = conn.Close()
		t.Fatal("a check that is over still connected")
	}
}

// A start that fails after a server took nearly as long as the manager waits is
// not Keybash's own fault.
func TestAServerThatTookLongIsNamedLate(t *testing.T) {
	now := time.Now()
	if Late(now) || Late(now.Add(-ManagerWait/2)) {
		t.Error("a quick server is called late")
	}
	if !Late(now.Add(-ManagerWait)) {
		t.Error("a server that took all of the manager's wait is not")
	}
}

// Once a worker is quiet nothing it writes, not even a crash, leaves it.
func TestAQuietWorkerSaysNothing(t *testing.T) {
	if mode := os.Getenv("KEYBASH_QUIET_CHILD"); mode != "" {
		_, _ = os.Stderr.WriteString("before\n")
		if mode == "quiet" && Quiet() != nil {
			os.Exit(3)
		}
		_, _ = os.Stderr.WriteString("after\n")
		panic("the last words of a crash")
	}
	if runtime.GOOS != "linux" {
		if Quiet() == nil {
			t.Fatal("a worker of another system was made quiet")
		}
		return
	}
	for mode, more := range map[string]bool{"quiet": false, "loud": true} {
		child := exec.Command(os.Args[0], "-test.run=^TestAQuietWorkerSaysNothing$") // #nosec G204 -- this test's own program.
		child.Env = append(os.Environ(), "KEYBASH_QUIET_CHILD="+mode)
		var said bytes.Buffer
		child.Stderr = &said
		if child.Run() == nil {
			t.Fatalf("%s: the child did not crash", mode)
		}
		if got := strings.Contains(said.String(), "after") || strings.Contains(said.String(), "last words"); !strings.HasPrefix(said.String(), "before\n") || got != more {
			t.Errorf("%s: the child's standard error was %q", mode, said.String())
		}
	}
}
