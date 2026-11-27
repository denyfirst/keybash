package terminalweb

import (
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeShell is a line editor behind a slow link: it shows a prompt, echoes
// what it gets after a delay (or not, at a password prompt), and runs a line
// on Enter.
type fakeShell struct {
	mu        sync.Mutex
	delay     time.Duration
	hidden    bool   // the next line is not echoed
	line      []byte // what the editor holds
	ran       []string
	written   []byte
	inPaste   bool
	queue     chan sent
	out       chan []byte
	done      chan struct{}
	closeOnce sync.Once
	after     map[string]string // output a line prints when it runs
}

// sent is output on the link, due delay after it was sent.
type sent struct {
	at   time.Time
	data []byte
}

func newFakeShell(delay time.Duration, prompt string) *fakeShell {
	s := &fakeShell{delay: delay, queue: make(chan sent, 4096), out: make(chan []byte, 4096), done: make(chan struct{}), after: map[string]string{}}
	go func() { // the link: in order, each delay after it was sent
		for item := range s.queue {
			select {
			case <-time.After(time.Until(item.at)):
			case <-s.done:
				return
			}
			select {
			case s.out <- item.data:
			case <-s.done:
				return
			}
		}
	}()
	s.say(prompt)
	return s
}

func (s *fakeShell) Read(p []byte) (int, error) {
	select {
	case data := <-s.out:
		return copy(p, data), nil
	case <-s.done:
		return 0, io.EOF
	}
}

func (s *fakeShell) ReadStderr([]byte) (int, error) { <-s.done; return 0, io.EOF }
func (s *fakeShell) Resize(uint32, uint32) error    { return nil }
func (s *fakeShell) Close() error {
	s.closeOnce.Do(func() { close(s.done) })
	return nil
}

func (s *fakeShell) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.written = append(s.written, p...)
	var echo []byte
	for i := 0; i < len(p); i++ {
		b := p[i]
		switch rest := string(p[i:]); {
		case strings.HasPrefix(rest, pasteStart), strings.HasPrefix(rest, pasteEnd):
			s.inPaste = strings.HasPrefix(rest, pasteStart)
			i += len(pasteStart) - 1
		case b == '\r' && s.inPaste: // readline keeps a pasted line break as text
			s.line = append(s.line, '\n')
			echo = append(echo, "\r\n"...)
		case b == '\r':
			s.ran = append(s.ran, string(s.line))
			echo = append(echo, "\r\n"...)
			if prompt, asks := s.after[string(s.line)]; asks {
				echo = append(echo, prompt...)
			} else {
				echo = append(echo, "$ "...)
			}
			s.line, s.hidden = nil, false
		case b == 0x7f:
			if len(s.line) > 0 {
				s.line = s.line[:len(s.line)-1]
				echo = append(echo, "\b \b"...)
			}
		default:
			s.line = append(s.line, b)
			if !s.hidden {
				echo = append(echo, b)
			}
		}
	}
	if len(echo) > 0 {
		s.queue <- sent{time.Now().Add(s.delay), echo}
	}
	return len(p), nil
}

func (s *fakeShell) say(output string) { s.queue <- sent{time.Now().Add(s.delay), []byte(output)} }

func (s *fakeShell) sent() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return string(s.written)
}

func (s *fakeShell) lines() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.ran...)
}

// commandLab runs a CommandStream over a fake shell, with its output read as
// the relay reads it, and keeps what it recorded.
type commandLab struct {
	t      *testing.T
	shell  *fakeShell
	stream *CommandStream
	mu     sync.Mutex
	notes  []CommandNote
	fail   error
	ranAt  []int // how many lines the shell had run when each note came
}

func newCommandLab(t *testing.T, delay time.Duration, prompt string) *commandLab {
	lab := &commandLab{t: t, shell: newFakeShell(delay, prompt)}
	lab.stream = RecordCommands(lab.shell, 100, 30, func(n CommandNote) error {
		lab.mu.Lock()
		defer lab.mu.Unlock()
		lab.ranAt = append(lab.ranAt, len(lab.shell.lines()))
		if lab.fail != nil {
			return lab.fail
		}
		lab.notes = append(lab.notes, n)
		return nil
	})
	go func() {
		buffer := make([]byte, 8192)
		for {
			if _, err := lab.stream.Read(buffer); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = lab.stream.Close() })
	lab.wait()
	return lab
}

// wait lets the link deliver what is on its way.
func (lab *commandLab) wait() { time.Sleep(lab.shell.delay + 60*time.Millisecond) }

// typ sends input one key at a time, as a person types.
func (lab *commandLab) typ(keys string) {
	for i := range len(keys) {
		if _, err := lab.stream.Write([]byte{keys[i]}); err != nil {
			lab.t.Fatalf("typing %q: %v", keys, err)
		}
	}
}

func (lab *commandLab) recorded() []CommandNote {
	lab.mu.Lock()
	defer lab.mu.Unlock()
	return append([]CommandNote(nil), lab.notes...)
}

func (lab *commandLab) lines() []string {
	var lines []string
	for _, n := range lab.recorded() {
		if n.FullScreen == 0 {
			lines = append(lines, n.Line)
		}
	}
	return lines
}

// Each line is recorded as the screen showed it, before its Enter reaches the
// server, also when the echo is slower than the typing.
func TestCommandsAreRecordedBeforeTheyRun(t *testing.T) {
	for _, delay := range []time.Duration{0, 40 * time.Millisecond, 150 * time.Millisecond} {
		lab := newCommandLab(t, delay, "$ ")
		lab.typ("ls -la\r")
		lab.wait()
		lab.typ("cd /srv\x7f\x7f\x7fetc\r")
		lab.wait()
		if got := lab.lines(); strings.Join(got, "|") != "$ ls -la|$ cd /etc" {
			t.Errorf("delay %v: recorded %q", delay, got)
		}
		if got := lab.shell.lines(); strings.Join(got, "|") != "ls -la|cd /etc" {
			t.Errorf("delay %v: the shell ran %q", delay, got)
		}
		lab.mu.Lock()
		if len(lab.ranAt) != 2 || lab.ranAt[0] != 0 || lab.ranAt[1] != 1 {
			t.Errorf("delay %v: a line ran before it was recorded: %v", delay, lab.ranAt)
		}
		lab.mu.Unlock()
	}
}

// What the screen did not show is never recorded: a password at a prompt
// leaves only the prompt.
func TestCommandsNeverHoldHiddenInput(t *testing.T) {
	lab := newCommandLab(t, 10*time.Millisecond, "$ ")
	lab.shell.after["sudo true"] = "[sudo] password for rash: "
	lab.typ("sudo true\r")
	lab.wait()
	lab.shell.mu.Lock()
	lab.shell.hidden = true
	lab.shell.mu.Unlock()
	lab.typ("hunter2-secret\r")
	lab.wait()
	got := lab.lines()
	if strings.Join(got, "|") != "$ sudo true|[sudo] password for rash:" {
		t.Fatalf("recorded %q", got)
	}
	for _, n := range lab.recorded() {
		if strings.Contains(n.Line, "hunter2") {
			t.Fatal("hidden input reached the record")
		}
	}
	if !strings.Contains(lab.shell.sent(), "hunter2-secret\r") {
		t.Fatal("the password never reached the server")
	}
}

// When the record cannot be written, the Enter is never sent and the stream
// says why it ended.
func TestCommandsUnrecordedNeverRun(t *testing.T) {
	lab := newCommandLab(t, 0, "$ ")
	lab.mu.Lock()
	lab.fail = errors.New("the store refused")
	lab.mu.Unlock()
	for _, b := range []byte("rm -rf /srv/data") {
		if _, err := lab.stream.Write([]byte{b}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := lab.stream.Write([]byte("\rwhoami\r")); err == nil || n != 0 {
		t.Fatalf("an unrecorded Enter answered %d, %v", n, err)
	}
	if strings.Contains(lab.shell.sent(), "\r") || len(lab.shell.lines()) != 0 {
		t.Fatalf("an unrecorded line reached the server: %q", lab.shell.sent())
	}
	if lab.stream.Reason() != ReasonUnrecorded {
		t.Fatalf("the stream ended as %q", lab.stream.Reason())
	}
	if _, err := lab.stream.Write([]byte("x")); err == nil {
		t.Fatal("input went on after a line was not recorded")
	}
}

// Enters with nothing typed record nothing; several lines sent at once are
// recorded one by one.
func TestCommandsSkipBareEntersAndSplitTypedAhead(t *testing.T) {
	lab := newCommandLab(t, 20*time.Millisecond, "$ ")
	lab.typ("\r\r")
	lab.wait()
	if _, err := lab.stream.Write([]byte("echo a\recho b\r")); err != nil {
		t.Fatal(err)
	}
	lab.wait()
	if got := lab.lines(); strings.Join(got, "|") != "$ echo a|$ echo b" {
		t.Fatalf("recorded %q", got)
	}
}

// A bracketed paste is recorded with its lines when its Enter comes; its
// markers count only when the program asked for them.
func TestCommandsRecordBracketedPastes(t *testing.T) {
	lab := newCommandLab(t, 5*time.Millisecond, "\x1b[?2004h$ ")
	if _, err := lab.stream.Write([]byte("\x1b[200~echo one\recho two\x1b[201~")); err != nil {
		t.Fatal(err)
	}
	lab.wait()
	if len(lab.recorded()) != 0 || strings.Count(lab.shell.sent(), "\r") != 1 {
		t.Fatal("a pasted line counted as an Enter")
	}
	// The fake shell shows the pasted Enter as a new line, as readline does.
	lab.typ("\r")
	lab.wait()
	if got := lab.lines(); len(got) != 1 || got[0] != "$ echo one\necho two" {
		t.Fatalf("the paste was recorded as %q", got)
	}

	plain := newCommandLab(t, 5*time.Millisecond, "$ ")
	if _, err := plain.stream.Write([]byte("\x1b[200~echo one\r")); err != nil {
		t.Fatal(err)
	}
	plain.wait()
	if got := plain.lines(); len(got) != 1 || !strings.HasSuffix(got[0], "echo one") {
		t.Fatalf("markers the program did not ask for hid an Enter: %q", got)
	}

	// The program changing its mind in the middle of a paste: an Enter is
	// paste text only if it asked for bracketed paste both when the paste
	// began and now; otherwise it is recorded.
	for _, c := range []struct{ name, before, during string }{
		{"turned off", "\x1b[?2004h", "\x1b[?2004l"},
		{"turned on", "", "\x1b[?2004h"},
	} {
		lab := newCommandLab(t, 5*time.Millisecond, c.before+"$ ")
		if _, err := lab.stream.Write([]byte("\x1b[200~echo three")); err != nil {
			t.Fatal(err)
		}
		lab.wait()
		lab.shell.say(c.during)
		lab.wait()
		if _, err := lab.stream.Write([]byte("\r")); err != nil {
			t.Fatal(err)
		}
		lab.wait()
		if got := lab.lines(); len(got) != 1 || !strings.HasSuffix(got[0], "echo three") {
			t.Errorf("bracketed paste %s mid-paste: recorded %q", c.name, got)
		}
	}
}

// Lines typed in a full-screen program are counted, never read.
func TestCommandsCountFullScreenPrograms(t *testing.T) {
	lab := newCommandLab(t, 5*time.Millisecond, "$ ")
	lab.typ("vim notes\r")
	lab.wait()
	lab.shell.say("\x1b[?1049h\x1b[H\x1b[2J")
	lab.wait()
	lab.typ("ipassword=hunter2\r\r")
	lab.wait()
	lab.shell.say("\x1b[?1049l")
	lab.wait()
	lab.typ("ls\r")
	lab.wait()
	notes := lab.recorded()
	if len(notes) != 3 || notes[0].Line != "$ vim notes" || notes[1].FullScreen != 2 || notes[1].Line != "" || !strings.HasSuffix(notes[2].Line, "ls") {
		t.Fatalf("recorded %+v", notes)
	}
	lab.typ("vim again\r")
	lab.wait()
	lab.shell.say("\x1b[?1049h")
	lab.wait()
	lab.typ("x\r")
	lab.wait()
	if lab.stream.FullScreen() != 1 || lab.stream.FullScreen() != 0 {
		t.Fatal("the count left at the end was not handed over once")
	}
	for _, n := range lab.recorded() {
		if strings.Contains(n.Line, "hunter2") {
			t.Fatal("a full-screen program's line reached the record")
		}
	}
}

// A line longer than the record keeps is cut on a whole character and says
// so.
func TestCommandsCutLongLines(t *testing.T) {
	line, cut := cutLine(strings.Repeat("é", MaxCommandBytes))
	if !cut || len(line) > MaxCommandBytes || !strings.HasSuffix(line, "é") {
		t.Fatalf("cut to %d bytes, %v", len(line), cut)
	}
	if line, cut := cutLine("short"); cut || line != "short" {
		t.Fatal("a short line was cut")
	}
}

// Closing the stream ends an Enter still waiting for its echo.
func TestCommandsStopWaitingWhenClosed(t *testing.T) {
	lab := newCommandLab(t, 0, "$ ")
	lab.stream.longest = 10 * time.Second
	lab.shell.mu.Lock()
	lab.shell.hidden = true
	lab.shell.mu.Unlock()
	lab.typ("x")
	done := make(chan error, 1)
	go func() { _, err := lab.stream.Write([]byte("\r")); done <- err }()
	time.Sleep(50 * time.Millisecond)
	_ = lab.stream.Close()
	select {
	case err := <-done:
		if err == nil || strings.Contains(lab.shell.sent(), "\r") {
			t.Fatal("a closed stream sent the Enter")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the Enter kept waiting after the stream closed")
	}
}
