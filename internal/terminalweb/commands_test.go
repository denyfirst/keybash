package terminalweb

import (
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"
)

// fakeShell is a line editor behind a slow link: it shows a prompt, echoes
// what it gets after a delay (or not, at a password prompt), and runs a line
// on Enter.
type fakeShell struct {
	mu        sync.Mutex
	delay     time.Duration
	hidden    bool   // the next line is not echoed
	quiet     bool   // keys are echoed as they are, and what a line does is said by the test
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
		for {
			var item sent
			select {
			case item = <-s.queue:
			case <-s.done:
				return
			}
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
		case s.quiet:
			if b >= ' ' && b < 0x7f && !strings.HasPrefix(string(p), "\x1b") {
				echo = append(echo, b)
			} else if b == '\n' {
				echo = append(echo, "\r\n"...)
			}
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
// the relay reads it, and keeps what it recorded. It runs on a clock of its own
// (testing/synctest), which moves only once everything waits: a busy machine
// changes nothing a test sees.
type commandLab struct {
	t      *testing.T
	shell  *fakeShell
	stream *CommandStream
	mu     sync.Mutex
	notes  []CommandNote
	fail   error
	ranAt  []int      // how many lines the shell had run when each note came
	ended  chan error // why reading the output ended
}

func newCommandLab(t *testing.T, delay time.Duration, prompt string) *commandLab {
	lab := &commandLab{t: t, shell: newFakeShell(delay, prompt), ended: make(chan error, 1)}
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
				lab.ended <- err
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
	synctest.Test(t, func(t *testing.T) {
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
	})
}

// What the screen did not show is never recorded: a password at a prompt
// leaves only the prompt.
func TestCommandsNeverHoldHiddenInput(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 10*time.Millisecond, "$ ")
		lab.shell.after["sudo true"] = "[sudo] password for rash: "
		lab.typ("sudo true\r")
		lab.wait()
		lab.shell.mu.Lock()
		lab.shell.hidden = true
		lab.shell.mu.Unlock()
		lab.typ("hunter2-secret\r")
		lab.wait()
		if got := lab.recorded(); !slices.Equal(got, []CommandNote{{Line: "$ sudo true"}, {Line: "[sudo] password for rash:"}}) {
			t.Fatalf("recorded %+v", got)
		}
		if !strings.Contains(lab.shell.sent(), "hunter2-secret\r") {
			t.Fatal("the password never reached the server")
		}
	})
}

// When the record cannot be written, the Enter is never sent and the stream
// says why it ended.
func TestCommandsUnrecordedNeverRun(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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
	})
}

// Enters with nothing typed record nothing; several lines sent at once are
// recorded one by one.
func TestCommandsSkipBareEntersAndSplitTypedAhead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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
	})
}

// A bracketed paste is recorded with its lines when its Enter comes; its
// markers count only when the program asked for them.
func TestCommandsRecordBracketedPastes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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

		// A paste that does not come whole is no paste, whatever the program asks
		// for in the middle of it: its Enter is recorded.
		for _, c := range []struct{ name, before, during string }{
			{"left on", "\x1b[?2004h", ""},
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
	})
}

// Lines typed in a full-screen program are counted, never read.
func TestCommandsCountFullScreenPrograms(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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
		if len(notes) != 2 || notes[0].Line != "$ vim notes" || notes[0].FullScreen != 0 || notes[1].FullScreen != 2 || notes[1].Line != "$ ls" {
			t.Fatalf("recorded %+v", notes)
		}
		lab.typ("vim again\r")
		lab.wait()
		lab.shell.say("\x1b[?1049h")
		lab.wait()
		lab.typ("x\r")
		lab.wait()
		if n := lab.stream.Rest(); n != (CommandNote{FullScreen: 1}) || lab.stream.Rest() != (CommandNote{}) {
			t.Fatal("the count left at the end was not handed over once")
		}
		for _, n := range lab.recorded() {
			if strings.Contains(n.Line, "hunter2") {
				t.Fatal("a full-screen program's line reached the record")
			}
		}
	})
}

// A person types slower than one packet: each key's echo comes back alone,
// and the last ones are still on their way when Enter is pressed. The Enter
// waits as long as this link's echo takes.
func TestCommandsWaitForASlowEcho(t *testing.T) {
	for _, c := range []struct{ delay, between time.Duration }{
		{60 * time.Millisecond, 40 * time.Millisecond}, {120 * time.Millisecond, 50 * time.Millisecond}, {400 * time.Millisecond, 90 * time.Millisecond},
	} {
		t.Run(c.delay.String(), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lab := newCommandLab(t, c.delay, "$ ")
				for range 2 {
					for _, key := range "rm /srv/data-2025\r" {
						lab.typ(string(key))
						time.Sleep(c.between)
					}
					lab.wait()
				}
				for _, n := range lab.recorded() {
					if n != (CommandNote{Line: "$ rm /srv/data-2025"}) {
						t.Errorf("recorded %+v", n)
					}
				}
				if got := lab.shell.lines(); len(got) != 2 || len(lab.recorded()) != 2 {
					t.Errorf("%d recorded of %q", len(lab.recorded()), got)
				}
			})
		})
	}
}

// Behind a link slower than an Enter may wait, the record says the line may
// not be whole; and the keys typed meanwhile are not lost.
func TestCommandsSayWhenTheScreenIsBehind(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "$ ")
		lab.typ("first\r")
		lab.wait()
		lab.shell.mu.Lock()
		lab.shell.delay = 1500 * time.Millisecond
		lab.shell.mu.Unlock()
		lab.typ("se")
		time.Sleep(1600 * time.Millisecond)
		start := time.Now()
		lab.typ("cond\r")
		if held := time.Since(start); held > commandSlowest+300*time.Millisecond {
			t.Errorf("an Enter was held for %v", held)
		}
		lab.wait()
		if got := lab.recorded(); len(got) != 2 || got[1] != (CommandNote{Line: "$ se", Unsure: true}) || strings.Join(lab.shell.lines(), "|") != "first|second" {
			t.Fatalf("recorded %+v, ran %q", got, lab.shell.lines())
		}
	})
}

// Every carriage return and line feed the server gets is an Enter, but for
// those of a bracketed paste the program takes as one: a whole one, asked
// for, whose mark no ^V or ^Q before it makes a character.
func TestCommandsCountEveryEnter(t *testing.T) {
	const on, begins, ends = "\x1b[?2004h", pasteStart, pasteEnd
	for _, c := range []struct {
		name, asked string
		input       []string
		want        int // how many Enters are recorded or counted
	}{
		{"a whole paste", on, []string{begins + "a\rb" + ends}, 0},
		{"and its Enter", on, []string{begins + "a\rb" + ends + "\r"}, 1},
		{"not asked for", "", []string{begins + "a\rb" + ends}, 1},
		{"without its end", on, []string{begins + "a\rb"}, 1},
		{"in two parts", on, []string{begins + "a", "\rb" + ends}, 1},
		{"after ^V", on, []string{"\x16" + begins + "a\rb" + ends}, 1},
		{"after ^Q", on, []string{"\x11", begins + "a\rb" + ends}, 1},
		{"after ^V and its character", on, []string{"\x16x" + begins + "a\rb" + ends}, 0},
		{"its end typed first", on, []string{"x" + ends + "\r"}, 1},
		{"a paste in a paste", on, []string{begins + "a" + begins + "b\rc" + ends + "d\re"}, 1},
		{"a line feed", on, []string{"x\n"}, 1},
		{"^O", on, []string{"x\x0f"}, 1},
		{"the terminal's answers are no keys", on, []string{"\x1b[12;40R", "\x1b[?1;2c\x1b[I\x1b]11;rgb:0/0/0\x07", "\r"}, 0},
		{"an answer after ^V is", on, []string{"\x16\x1b[12;40R\r"}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lab := newCommandLab(t, 0, c.asked+"$ ")
				for _, input := range c.input {
					if _, err := lab.stream.Write([]byte(input)); err != nil {
						t.Fatal(err)
					}
				}
				lab.wait()
				if got := lab.recorded(); len(got) != c.want {
					t.Errorf("%d of %d: %+v", len(got), c.want, got)
				}
				if lab.shell.sent() != strings.Join(c.input, "") {
					t.Errorf("the server got %q", lab.shell.sent())
				}
			})
		})
	}
}

// A shell says when it takes a line. The line on the screen then is compared
// with what its Enter recorded: one that ran as something else, or without an
// Enter, is recorded then, once.
func TestCommandsAreHeldToWhatTheShellTook(t *testing.T) {
	const prompt, took = "\x1b[?2004h$ ", "\r\n\x1b[?2004l\r"
	for _, c := range []struct {
		name  string
		steps []string // typed, but for those that begin with "<": what the server sends, or ">": sent as one
		want  []CommandNote
	}{
		{"as recorded", []string{"ls\r", "<" + took + "out\r\n" + prompt, "id\r", "<" + took + prompt}, []CommandNote{{Line: "$ ls"}, {Line: "$ id"}}},
		{"another line than recorded", []string{"\x12s\r", "<\r\x1b[K$ rm -r /srv" + took + prompt}, []CommandNote{{Line: "$ s"}, {Line: "$ rm -r /srv", Late: true}}},
		{"without an Enter", []string{"rm x\x07", "<" + took + prompt, "ls\r", "<" + took + prompt}, []CommandNote{{Line: "$ rm x", Late: true}, {Line: "$ ls"}}},
		{"given up", []string{"rm x\x03", "<^C" + took + prompt, "\r", "<" + took + prompt}, nil},
		{"another line taken with no key since", []string{"ls\r", "<" + took + prompt + "y" + took + prompt}, []CommandNote{{Line: "$ ls"}}},
		{"a bare Enter", []string{"\r", "<" + took + prompt, "\r", "<" + took + prompt}, nil},
		{"a suggestion after the cursor", []string{"ls", "< -la /etc\x1b[9D", "\r", "<\x1b[K" + took + prompt}, []CommandNote{{Line: "$ ls"}}},
		{"the same line with a shorter prompt", []string{"ls\r", "<\r\x1b[K> ls" + took + prompt}, []CommandNote{{Line: "$ ls"}}},
		{"drawn again after a list", []string{"ls /s", "<\r\nsbin srv\r\n$ ls /s", "rv\r", "<" + took + prompt}, []CommandNote{{Line: "$ ls /srv"}}},
		{"taken back, then run by another key", []string{"x\x7f", "<\b \b", "\x07", "<" + took + prompt}, nil},
		{"another key after ^C", []string{"\x03", "rm x\x07", "<" + took + prompt}, []CommandNote{{Line: "$ rm x", Late: true}}},
		{"changed after an Enter that did not run it", []string{"ls\r", "\x01sly;", "<\r$ sly;ls", "\x07", "<" + took + prompt}, []CommandNote{{Line: "$ ls"}, {Line: "$ sly;ls", Late: true}}},
		{"an Enter that began another line", []string{"a\r", "<\r\n", "b\r", "<" + took + prompt}, []CommandNote{{Line: "$ a"}, {Line: "$ a\nb"}}},
		{"typed ahead, under a prompt of two lines", []string{"a\r", "<\r\n", "b", "<\r\n\x1b[?2004l\rout\r\n\x1b[?2004h~/w\r\n$ b", "\r", "<" + took + prompt}, []CommandNote{{Line: "$ a"}, {Line: "$ b"}}},
		{"two lines typed ahead of it", []string{"a\r", "<\r\n\x1b[?2004l\r", "b\r", "<\r\n", "c\r", "<\r\n\x1b[?2004h~/w\r\n$ b" + took + "\x1b[?2004h~/w\r\n$ c" + took + prompt}, []CommandNote{{Line: "$ a"}, {Line: "b"}, {Line: "c"}}},
		{"back on a line above", []string{">" + pasteStart + "a\rb" + pasteEnd, "<a\r\nb", "\x03", "<\x1b[?2004l\r\x1b[?2004h\x1b[A\r$ a\r\nb", "c", "\r", "<" + took + prompt}, []CommandNote{{Line: "$ a\nbc"}}},
		{"back on a line above, at the key", []string{">" + pasteStart + "a\rb" + pasteEnd, "<a\r\nb", "\x03", "<\x1b[?2004l\r\x1b[?2004h", "c", "<\x1b[A\r$ a\r\nbc", "\r", "<" + took + prompt}, []CommandNote{{Line: "$ a\nbc"}}},
		{"back on a line above, its line end thrown away", []string{"<" + took + "out\r\n\r\n" + prompt, ">" + pasteStart + "a\rbb" + pasteEnd, "<a\rbb", "\x03", "<\x1b[?2004l\r\x1b[?2004h\x1b[A\x1b[C\x1b[Ca\r\n\rbb", "c", "\r", "<" + took + prompt}, []CommandNote{{Line: "  a\nbbc"}}},
		{"and typed on before the shell answers", []string{"<" + took + "out\r\n\r\n" + prompt, ">" + pasteStart + "a\rbb" + pasteEnd, "<a\rbb", "\x03c", "<\x1b[?2004l\r\x1b[?2004h\x1b[A\x1b[C\x1b[Ca\r\n\rbbc", "\r", "<" + took + prompt}, []CommandNote{{Line: "bbc", Late: true}, {Line: "  a\nbbc"}}},
		{"written between, in a line not wholly known", []string{"ls \t", "<\r\nBroadcast\r\n", "-a", "\r", "<" + took + prompt}, []CommandNote{{Line: "$ ls\n-a", Unsure: true}}},
		{"a bare Enter under a time at the right, after what a program read", []string{"cat\r", "<" + took, "x\r", "<\r\n\x1b[?2004h$ \x1b7\x1b[30C12:30\x1b8", "\r", "<" + took + prompt}, []CommandNote{{Line: "$ cat"}, {Line: "x"}}},
		{"more lines than recorded", []string{"\x16", "\n", "b\x07", "<" + took + prompt}, []CommandNote{{Line: "$"}, {Line: "$\nb", Late: true}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lab := newCommandLab(t, 0, prompt)
				lab.shell.mu.Lock()
				lab.shell.quiet = true
				lab.shell.mu.Unlock()
				for _, step := range c.steps {
					if output, says := strings.CutPrefix(step, "<"); says {
						lab.shell.say(output)
					} else if whole, one := strings.CutPrefix(step, ">"); one {
						if _, err := lab.stream.Write([]byte(whole)); err != nil {
							t.Fatal(err)
						}
					} else {
						lab.typ(step)
					}
					lab.wait()
				}
				if got := lab.recorded(); !slices.Equal(got, c.want) {
					t.Errorf("recorded %+v\nwant     %+v", got, c.want)
				}
			})
		})
	}
}

// The Enter right after ^O runs the line the shell is yet to fetch.
func TestCommandsWaitForAFetchedLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "\x1b[?2004h$ ")
		lab.shell.mu.Lock()
		lab.shell.quiet = true
		lab.shell.mu.Unlock()
		lab.typ("a\x0f")
		lab.shell.say("\r\n\x1b[?2004l\r")
		lab.wait()
		lab.shell.delay = 150 * time.Millisecond
		lab.shell.say("\x1b[?2004h$ b")
		lab.typ("\r")
		if got := lab.recorded(); !slices.Equal(got, []CommandNote{{Line: "$ a"}, {Line: "$ b"}}) {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// So does the Enter after an arrow: what was typed since is looked for.
func TestCommandsWaitForWhatFollowsAnArrow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "$ ")
		lab.shell.mu.Lock()
		lab.shell.quiet = true
		lab.shell.mu.Unlock()
		for _, keys := range []string{"a", "\x1b[F", "b two"} {
			if _, err := lab.stream.Write([]byte(keys)); err != nil {
				t.Fatal(err)
			}
		}
		lab.shell.say("\r\x1b[K$ ab tw")
		lab.wait()
		lab.shell.delay = 150 * time.Millisecond
		lab.shell.say("o")
		lab.typ("\r")
		if got := lab.recorded(); !slices.Equal(got, []CommandNote{{Line: "$ ab two"}}) {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// After ^V an Enter is a character of the line, which goes on below it, also
// in a shell that never asked for bracketed paste.
func TestCommandsGoOnAfterAQuotedEnter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "$ ")
		lab.shell.mu.Lock()
		lab.shell.quiet = true
		lab.shell.mu.Unlock()
		for _, keys := range []string{"a\x16", "\n", "b", "\r"} {
			lab.typ(keys)
			lab.wait()
		}
		if got := lab.recorded(); !slices.Equal(got, []CommandNote{{Line: "$ a"}, {Line: "$ a\nb"}}) {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// Keys typed right after one that ran the line are of the next line, whose
// Enter waits for them.
func TestCommandsWaitAfterALineRunByAnotherKey(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "\x1b[?2004h$ ")
		lab.shell.mu.Lock()
		lab.shell.quiet = true
		lab.shell.mu.Unlock()
		lab.typ("a\x07b two")
		lab.wait()
		lab.shell.say("\r\x1b[K$ a\r\n\x1b[?2004l\r\x1b[?2004h$ b tw")
		lab.wait()
		lab.shell.delay = 150 * time.Millisecond
		lab.shell.say("o")
		lab.typ("\r")
		if got := lab.recorded(); !slices.Equal(got, []CommandNote{{Line: "$ a", Late: true}, {Line: "$ b two"}}) {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// A line Keybash cannot know from its beginning waits as long as the echo
// takes, and no longer: a slow command before it changes nothing.
func TestCommandsHoldAnEnterNoLongerThanTheEcho(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "$ ")
		lab.shell.mu.Lock()
		lab.shell.quiet = true
		lab.shell.mu.Unlock()
		held := func() time.Duration {
			if _, err := lab.stream.Write([]byte("s\x1b[D")); err != nil {
				t.Fatal(err)
			}
			time.Sleep(commandLongest)
			lab.typ("l")
			start := time.Now()
			lab.typ("\r")
			return time.Since(start)
		}
		lab.typ("x")
		for range 3 {
			lab.typ("\r")
			time.Sleep(commandLongest)
			lab.shell.say("\r\n$ ")
			lab.wait()
		}
		if d := held(); d > 200*time.Millisecond {
			t.Fatalf("held for %v", d)
		}
	})
}

// An Enter pressed before the prompt is quiet, with nothing typed, is no line.
func TestCommandsSkipABareEnterAtAnUnknownPrompt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "\x1b[?2004h$ ")
		lab.stream.settle = time.Minute
		lab.typ("\r")
		lab.shell.say("\x1b[?2004l\r\x1b[?2004h$ ")
		lab.wait()
		if got := lab.recorded(); len(got) != 0 {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// A line that is late and cannot be recorded ends the terminal like any other.
func TestCommandsUnrecordedLateEndsTheTerminal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "\x1b[?2004h$ ")
		lab.mu.Lock()
		lab.fail = errors.New("the store refused")
		lab.mu.Unlock()
		lab.typ("rm x\x07")
		lab.wait()
		lab.shell.say("\r\n\x1b[?2004l\r")
		select {
		case err := <-lab.ended:
			if !errors.Is(err, ReasonUnrecorded) {
				t.Fatalf("the output ended with %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("the output goes on")
		}
		if _, err := lab.stream.Write([]byte("x")); err == nil || lab.stream.Reason() != ReasonUnrecorded {
			t.Fatalf("the terminal went on: %v, %q", err, lab.stream.Reason())
		}
	})
}

// A server that goes on taking lines nobody typed fills no record with them.
func TestCommandsTakenWithoutKeysAreFew(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "\x1b[?2004h$ ")
		lab.typ("x")
		lab.shell.say(strings.Repeat("\x1b[?2004l\r\n\x1b[?2004h$ y", 1000))
		lab.wait()
		if got := lab.recorded(); len(got) != maxEnters {
			t.Fatalf("%d lines for one key", len(got))
		}
	})
}

// A line longer than the record keeps is known to be whole all the same.
func TestCommandsKnowALongLine(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "$ ")
		if _, err := lab.stream.Write([]byte("echo " + strings.Repeat("x", MaxCommandBytes*3/2) + "; rm y\r")); err != nil {
			t.Fatal(err)
		}
		got := lab.recorded()
		if len(got) != 1 || !got[0].Cut || got[0].Unsure || got[0].Hidden != 0 || !strings.HasPrefix(got[0].Line, "$ echo x") || !strings.HasSuffix(got[0].Line, "x; rm y") {
			t.Fatalf("recorded %.60q, cut %v, unsure %v", got[0].Line, got[0].Cut, got[0].Unsure)
		}
	})
}

// Lines of a paste the screen never showed are counted; so are those no Enter
// followed, when the terminal ends.
func TestCommandsCountWhatAPasteHid(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "\x1b[?2004h$ ")
		lab.shell.mu.Lock()
		lab.shell.quiet = true
		lab.shell.mu.Unlock()
		if _, err := lab.stream.Write([]byte(pasteStart + "a\r\r  \rb\rc\rd" + pasteEnd)); err != nil {
			t.Fatal(err)
		}
		lab.shell.say("a\r\nb")
		lab.wait()
		lab.typ("\r")
		if got := lab.recorded(); len(got) != 1 || got[0].Line != "$ a\nb" || got[0].Hidden != 2 {
			t.Fatalf("recorded %+v", got)
		}
		if _, err := lab.stream.Write([]byte(pasteStart + "a\rb\r" + pasteEnd)); err != nil {
			t.Fatal(err)
		}
		if n := lab.stream.Rest(); n != (CommandNote{Pasted: 2}) || lab.stream.Rest() != (CommandNote{}) {
			t.Fatalf("at the end: %+v", n)
		}
	})
}

// An Enter where the screen shows nothing at all is counted, and its count
// goes with the next line.
func TestCommandsCountWhereTheScreenIsBlank(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, 0, "$ ")
		lab.shell.say("\x1b[H\x1b[2J")
		lab.wait()
		lab.shell.mu.Lock()
		lab.shell.hidden = true
		lab.shell.mu.Unlock()
		lab.typ("secret\r")
		lab.wait()
		lab.typ("ls\r")
		if got := lab.recorded(); len(got) != 2 || got[0] != (CommandNote{Blank: 1}) || got[1] != (CommandNote{Line: "$ ls"}) {
			t.Fatalf("recorded %+v", got)
		}
	})
}

// A line longer than the record keeps is cut in its middle, on whole
// characters, and says so: its end may be what matters.
func TestCommandsCutLongLines(t *testing.T) {
	for _, pad := range []string{"", "a", "ab", "abc"} {
		line, cut := cutLine("curl " + pad + strings.Repeat("é", MaxCommandBytes) + "; rm x")
		if !cut || len(line) > MaxCommandBytes || len(line) < MaxCommandBytes-8 || !utf8.ValidString(line) || !strings.HasPrefix(line, "curl ") || !strings.HasSuffix(line, "é; rm x") || strings.Count(line, " … ") != 1 {
			t.Fatalf("cut to %d bytes, %v: %.40q … %q", len(line), cut, line, line[max(0, len(line)-20):])
		}
	}
	if line, cut := cutLine(strings.Repeat("x", MaxCommandBytes)); cut || len(line) != MaxCommandBytes {
		t.Fatal("a line that fits was cut")
	}
	if line, cut := cutLine("short"); cut || line != "short" {
		t.Fatal("a short line was cut")
	}
}

// A key that interrupts ends the Enter that waits: the rest of a paste is
// neither sent nor recorded.
func TestCommandsGiveUpWhatAnInterruptFinds(t *testing.T) {
	const delay = 100 * time.Millisecond
	synctest.Test(t, func(t *testing.T) {
		lab := newCommandLab(t, delay, "$ ")
		paste, given := []byte(strings.Repeat("echo one\r", 50)), make(chan struct{})
		type end struct {
			n   int
			err error
		}
		done := make(chan end, 1)
		go func() { n, err := lab.stream.WriteUntil(paste, given); done <- end{n, err} }()
		time.Sleep(time.Second)
		if ran := len(lab.shell.lines()); ran < 3 || ran > 20 {
			t.Fatalf("%d lines ran in a second", ran)
		}
		close(given)
		synctest.Wait()
		select {
		case got := <-done:
			if !errors.Is(got.err, ErrGivenUp) || got.n >= len(paste) {
				t.Fatalf("it ended with %d bytes and %v", got.n, got.err)
			}
		default:
			t.Fatal("the paste goes on after an interrupt")
		}
		ran := lab.shell.lines()
		lab.wait()
		if again := lab.shell.lines(); len(again) != len(ran) || len(lab.lines()) != len(ran) {
			t.Fatalf("%d lines ran, then %d; %d recorded", len(ran), len(again), len(lab.lines()))
		}
		// The key itself goes through, and so does the next line.
		if n, err := lab.stream.WriteUntil([]byte{3}, make(chan struct{})); n != 1 || err != nil || !strings.HasSuffix(lab.shell.sent(), "\x03") {
			t.Fatalf("the interrupt was not sent: %d %v", n, err)
		}
	})
	// Without an Enter that waits nothing is given up, in a full-screen
	// program neither.
	for name, screen := range map[string]string{"a line": "", "a full-screen program": "\x1b[?1049h"} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				lab := newCommandLab(t, delay, "$ ")
				keys := "one two"
				if screen != "" {
					lab.shell.say(screen)
					lab.wait()
					keys = "one\rtwo\rthree"
				}
				given := make(chan struct{})
				close(given)
				if n, err := lab.stream.WriteUntil([]byte(keys), given); n != len(keys) || err != nil || lab.shell.sent() != keys {
					t.Fatalf("sent %q: %d %v", lab.shell.sent(), n, err)
				}
			})
		})
	}
}

// Closing the stream ends an Enter still waiting for its echo.
func TestCommandsStopWaitingWhenClosed(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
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
	})
}
