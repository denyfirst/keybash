package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// console is a terminal a test types on: what it shows, prompts included, and
// whether it shows what is typed.
type console struct {
	t         *testing.T
	person    *os.File // the side a person sits at
	program   *os.File
	mu        sync.Mutex
	seen      bytes.Buffer
	something chan struct{}
}

func newConsole(t *testing.T) *console {
	t.Helper()
	person, program, e := pty.Open()
	if e != nil {
		t.Fatal(e)
	}
	c := &console{t: t, person: person, program: program, something: make(chan struct{}, 1)}
	t.Cleanup(func() { _ = person.Close(); _ = program.Close() })
	go func() { _, _ = io.Copy(c, person) }()
	return c
}

func (c *console) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen.Write(p)
	select {
	case c.something <- struct{}{}:
	default:
	}
	return len(p), nil
}

func (c *console) shown() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seen.String()
}

// answer types line once the terminal has shown ask for the nth time.
func (c *console) answer(ask string, nth int, line string) {
	c.t.Helper()
	limit := time.After(10 * time.Second)
	for strings.Count(c.shown(), ask) < nth {
		select {
		case <-c.something:
		case <-limit:
			c.t.Fatalf("%q was not asked; the terminal shows %q", ask, c.shown())
		}
	}
	if _, e := io.WriteString(c.person, line); e != nil {
		c.t.Fatal(e)
	}
}

func (c *console) echoes() bool {
	c.t.Helper()
	state, e := unix.IoctlGetTermios(int(c.program.Fd()), unix.TCGETS)
	if e != nil {
		c.t.Fatal(e)
	}
	return state.Lflag&unix.ECHO != 0
}

const (
	typedSecret  = "Synthetic typed password 41!"
	askedSecret  = "The secret: "
	askedAgain   = "The same again: "
	askedName    = "The name: "
	typedAsChild = "KEYBASH_TEST_TYPED_CHILD"
)

// On a terminal a command asks for what it needs, and a password or a recovery
// code is not shown; afterwards the terminal shows what is typed, as before.
func TestATerminalIsAskedAndSecretsAreNotShown(t *testing.T) {
	name, secret := question{ask: askedName}, question{ask: askedSecret, hidden: true, again: true}
	for _, c := range []struct {
		name  string
		types func(c *console)
		want  string
		error error
	}{
		{"typed twice the same", func(c *console) {
			c.answer(askedName, 1, "alice\r")
			c.answer(askedSecret, 1, typedSecret+"\r")
			c.answer(askedAgain, 1, typedSecret+"\r")
		}, "alice\n" + typedSecret + "\n", nil},
		{"another one the second time", func(c *console) {
			c.answer(askedName, 1, "alice\r")
			c.answer(askedSecret, 1, typedSecret+"\r")
			c.answer(askedAgain, 1, typedSecret+"?\r")
		}, "", errNotTheSame},
		{"a mistake taken back", func(c *console) {
			c.answer(askedName, 1, "alicf\x7fe\r")
			c.answer(askedSecret, 1, typedSecret+"?\x7f\r")
			c.answer(askedAgain, 1, typedSecret+"\r")
		}, "alice\n" + typedSecret + "\n", nil},
		{"the end of the input", func(c *console) {
			c.answer(askedName, 1, "alice\r")
			c.answer(askedSecret, 1, "\x04")
		}, "", io.EOF},
		{"too long", func(c *console) {
			c.answer(askedName, 1, "alice\r")
			c.answer(askedSecret, 1, strings.Repeat("Synthetic ", 7)+"\r")
		}, "", errTooLong},
	} {
		t.Run(c.name, func(t *testing.T) {
			terminal := newConsole(t)
			if !isTerminal(terminal.program) || !terminal.echoes() {
				t.Fatal("no terminal to test on")
			}
			type result struct {
				raw []byte
				e   error
			}
			done := make(chan result, 1)
			go func() {
				raw, e := typed(terminal.program, terminal.program, 64, name, secret)
				done <- result{raw, e}
			}()
			c.types(terminal)
			select {
			case r := <-done:
				if string(r.raw) != c.want || !errors.Is(r.e, c.error) {
					t.Fatalf("it read %q, %v; want %q, %v", r.raw, r.e, c.want, c.error)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("it waits for more; the terminal shows %q", terminal.shown())
			}
			if !terminal.echoes() {
				t.Error("the terminal shows nothing of what is typed next")
			}
			if shown := terminal.shown(); strings.Contains(shown, "Synthetic") || !strings.Contains(shown, "alic") {
				t.Errorf("the terminal shows %q", shown)
			}
		})
	}
}

// Ctrl+C in the middle of a password ends the program, and the terminal shows
// again what is typed.
func TestAStoppedQuestionLeavesTheTerminalAsItWas(t *testing.T) {
	if os.Getenv(typedAsChild) != "" {
		_, e := typed(os.Stdin, os.Stdout, 64, question{ask: askedSecret, hidden: true})
		t.Fatalf("it went on: %v", e)
	}
	terminal := newConsole(t)
	child := exec.Command(os.Args[0], "-test.run=^TestAStoppedQuestionLeavesTheTerminalAsItWas$") // #nosec G204 -- this test's own program
	child.Env = append(os.Environ(), typedAsChild+"=1")
	child.Stdin, child.Stdout = terminal.program, terminal.program
	child.SysProcAttr = &unix.SysProcAttr{Setsid: true, Setctty: true}
	if e := child.Start(); e != nil {
		t.Fatal(e)
	}
	terminal.answer(askedSecret, 1, "Synthetic")
	if terminal.echoes() {
		t.Error("the terminal shows what is typed")
	}
	if _, e := io.WriteString(terminal.person, "\x03"); e != nil {
		t.Fatal(e)
	}
	ended := make(chan error, 1)
	go func() { ended <- child.Wait() }()
	select {
	case e := <-ended:
		var exit *exec.ExitError
		if !errors.As(e, &exit) {
			t.Errorf("it ended with %v", e)
		}
	case <-time.After(10 * time.Second):
		_ = child.Process.Kill()
		t.Fatal("Ctrl+C did not end it")
	}
	if !terminal.echoes() {
		t.Error("the terminal shows nothing of what is typed next")
	}
	if shown := terminal.shown(); strings.Contains(shown, "Synthetic") {
		t.Errorf("the terminal shows %q", shown)
	}
}
