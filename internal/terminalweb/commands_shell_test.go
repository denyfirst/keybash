//go:build linux

package terminalweb

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/creack/pty"
)

// ptyStream is a real program on a real pseudo-terminal, as sshd starts it,
// whose output comes delay later.
type ptyStream struct {
	terminal *os.File
	delay    time.Duration
	queue    chan sent
	out      chan []byte
	done     chan struct{}
	once     sync.Once
}

func (s *ptyStream) Read(p []byte) (int, error) {
	select {
	case data := <-s.out:
		return copy(p, data), nil
	case <-s.done:
		return 0, os.ErrClosed
	}
}
func (s *ptyStream) ReadStderr([]byte) (int, error) { <-s.done; return 0, os.ErrClosed }
func (s *ptyStream) Write(p []byte) (int, error)    { return s.terminal.Write(p) }
func (s *ptyStream) Resize(columns, rows uint32) error {
	return pty.Setsize(s.terminal, &pty.Winsize{Cols: uint16(columns), Rows: uint16(rows)}) // #nosec G115 -- a test's own sizes.
}
func (s *ptyStream) Close() error {
	s.once.Do(func() { close(s.done); _ = s.terminal.Close() })
	return nil
}

// shellLab is a CommandStream over a real shell that itself writes down each
// command it runs.
type shellLab struct {
	t      *testing.T
	stream *CommandStream
	delay  time.Duration
	log    string
	mu     sync.Mutex
	notes  []CommandNote
	seen   strings.Builder
	marks  bool // bash asks for bracketed paste, so its prompts can be told
	ahead  bool // keys do not wait for the prompt
	mute   bool // bash may show nothing more, and then runs nothing
}

type shellCase struct {
	columns, rows uint32
	delay         time.Duration
	setup         string // bash reads it before its first prompt
}

func newShellLab(t *testing.T, c shellCase) *shellLab {
	const bash = "/bin/bash"
	if _, err := os.Stat(bash); err != nil {
		t.Skip(err)
	}
	if c.columns == 0 {
		c.columns, c.rows = 80, 24
	}
	dir := t.TempDir()
	lab := &shellLab{t: t, delay: c.delay, log: filepath.Join(dir, "ran")}
	setup := filepath.Join(dir, "setup")
	text := "PS1='$ '\nHISTFILE=\n" + c.setup + "\ntrap 'printf \"%s\\n\" \"$BASH_COMMAND\" >> " + lab.log + "' DEBUG\n"
	command := exec.Command(bash, "--noprofile", "--rcfile", setup, "-i") // #nosec G204 -- a fixed program, and the test's own file.
	if err := os.WriteFile(setup, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	command.Dir = dir
	command.Env = []string{"PATH=/usr/bin:/bin", "TERM=xterm-256color", "LC_ALL=C.UTF-8", "HOME=" + dir, "INPUTRC=/dev/null"}
	terminal, err := pty.StartWithSize(command, &pty.Winsize{Cols: uint16(c.columns), Rows: uint16(c.rows)}) // #nosec G115 -- a test's own sizes.
	if err != nil {
		t.Fatal(err)
	}
	stream := &ptyStream{terminal: terminal, delay: c.delay, queue: make(chan sent, 4096), out: make(chan []byte, 4096), done: make(chan struct{})}
	t.Cleanup(func() { _ = stream.Close(); _ = command.Process.Kill(); _ = command.Wait() })
	go func() {
		defer close(stream.queue)
		for {
			buffer := make([]byte, 8192)
			n, err := terminal.Read(buffer)
			if err != nil {
				return
			}
			stream.queue <- sent{time.Now().Add(stream.delay), buffer[:n]}
		}
	}()
	go func() {
		for item := range stream.queue {
			time.Sleep(time.Until(item.at))
			lab.mu.Lock()
			lab.seen.Write(item.data)
			lab.mu.Unlock()
			select {
			case stream.out <- item.data:
			case <-stream.done:
			}
		}
	}()
	lab.stream = RecordCommands(stream, c.columns, c.rows, func(n CommandNote) error {
		lab.mu.Lock()
		defer lab.mu.Unlock()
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
	lab.until("$ ")
	lab.settle()
	return lab
}

// until waits for the screen to have been sent text.
func (lab *shellLab) until(text string) {
	lab.t.Helper()
	for limit := time.Now().Add(20 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		lab.mu.Lock()
		found := strings.Contains(lab.seen.String(), text)
		lab.mu.Unlock()
		if found {
			return
		}
		if time.Now().After(limit) {
			lab.t.Fatalf("%q never came: %q", text, lab.seen.String())
		}
	}
}

func (lab *shellLab) settle() { time.Sleep(250*time.Millisecond + 2*lab.delay) }

// prompted waits, after a key that ran a line, for the prompt after the ones
// seen before: a key typed while the line runs is echoed by the terminal, not by
// bash, and stands before the prompt.
func (lab *shellLab) prompted(before int) {
	lab.t.Helper()
	if !lab.marks {
		lab.settle()
		return
	}
	for limit := time.Now().Add(10 * time.Second); lab.prompts() <= before; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(limit) {
			if lab.mute {
				return
			}
			lab.t.Fatalf("no prompt came: %q", lab.seen.String())
		}
	}
}

func (lab *shellLab) prompts() int {
	lab.mu.Lock()
	defer lab.mu.Unlock()
	return strings.Count(lab.seen.String(), "\x1b[?2004h")
}

// keys sends one key after another, at a person's pace. What stands between
// two NULs goes as one, as the page sends a paste or an arrow; nothing between
// them is a pause.
func (lab *shellLab) keys(text string) {
	lab.t.Helper()
	for i, part := range strings.Split(text, "\x00") {
		if i%2 == 1 {
			if part == "" {
				lab.settle()
			} else {
				lab.send(part)
			}
			continue
		}
		for j, r := range part {
			before := lab.prompts()
			lab.send(string(r))
			// The Enter right after ^O is held until the line is fetched.
			if !lab.ahead && (r == '\r' || r == 0x07 || r == 0x0f && !strings.HasPrefix(part[j+1:], "\r")) {
				lab.prompted(before)
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
	lab.settle()
}

func (lab *shellLab) send(text string) {
	lab.t.Helper()
	if _, err := lab.stream.Write([]byte(text)); err != nil {
		lab.t.Fatalf("sending %q: %v", text, err)
	}
}

func (lab *shellLab) recorded() string {
	lab.mu.Lock()
	defer lab.mu.Unlock()
	var out []string
	for _, n := range lab.notes {
		line := n.Line
		for _, mark := range []struct {
			on   bool
			word string
		}{{n.Unsure, "unsure"}, {n.Late, "late"}, {n.Cut, "cut"}, {n.Hidden > 0, strconv.Itoa(n.Hidden) + " hidden"}, {n.Blank > 0, "blank"}} {
			if mark.on {
				line += " [" + mark.word + "]"
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, " | ")
}

func (lab *shellLab) ran() []string {
	raw, _ := os.ReadFile(lab.log) // #nosec G304 -- the test's own file.
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

// Every command a real bash runs is in the record as the screen showed it,
// whichever keys had it run: also with the keys and settings that once kept it
// out. A line that ran without an Enter, or as something else than was
// recorded, is recorded when bash takes it.
func TestCommandsOfARealShell(t *testing.T) {
	const paste, pasted = "\x00\x1b[200~", "\x1b[201~\x00"
	const up, left, pause = "\x00\x1b[A\x00", "\x00\x1b[D\x00", "\x00\x00"
	for _, c := range []struct {
		name, keys, want string
		shell            shellCase
		part             bool // want is in the record, among other things
		all              bool // whatever bash says it ran is checked, not only our own commands
	}{
		{name: "typed", keys: ": one\r: two\x7f\x7f\x7f2\r", want: "$ : one | $ : 2"},
		{name: "a paste marker after Ctrl+V", keys: ": one\r\x16\x00\x1b[200~\x00\x7f\x7f\x7f\x7f\x7f\x7f: two\r: three\r", want: "$ : one | $ : two | $ : three"},
		{name: "run by Ctrl+O", keys: ": one\x0f: two\r", want: "$ : one | $ : two"},
		{name: "fetched by Ctrl+O and run by a bare Enter", keys: ": one\r: two\r" + up + up + pause + "\x0f\r", want: "$ : one | $ : two | $ : one | $ : two"},
		{name: "a paste run from its first line", keys: paste + ": one\r: two" + pasted + "\x01" + pause + "\r", want: "$ : one\n: two"},
		{name: "a paste that ends with a line break", keys: paste + ": one\r: two\r" + pasted + "\r", want: "$ : one\n: two"},
		// bash may keep a line that Ctrl+C gives up, and goes on with it. The end
		// of a paste it still reads it may miss; then it shows and runs nothing.
		{name: "given up by Ctrl+C", keys: ": one\x03" + pause + ": two\r", part: true, all: true, want: ": two"},
		{name: "a paste never run", keys: paste + ": one\r: two" + pasted + pause + "\x03" + pause + ": three\r", part: true, all: true, want: ": three"},
		{name: "a paste given up while bash reads it", keys: paste + ": one\r: two" + pasted + "\x03" + pause + ": three\r", part: true, all: true, want: "$ "},
		{name: "a line break typed after Ctrl+V", keys: ": a\x16\n: b\x01: first;\x05" + pause + "\r", want: "$ : a | $ : first;: a\n: b"},
		{name: "the same without bracketed paste", shell: shellCase{setup: "bind 'set enable-bracketed-paste off'"},
			keys: ": a\x16\n: b\x01: first;\x05" + pause + "\r: c\r", want: "$ : a | $ : first;: a\n: b | $ : c"},
		{name: "a title cut short in the prompt", shell: shellCase{setup: `PS1='$ \[\e]0;x\e[m\]'`}, keys: ": one\r: two\r", want: "$ : one | $ : two"},
		{name: "a prompt of two lines", shell: shellCase{setup: `PS1='~/work\n$ '`}, keys: ": one\r: two\r", want: "$ : one | $ : two"},
		{name: "a key bound to run the line", shell: shellCase{setup: `bind '"\C-g": accept-line'`}, keys: ": one\x07: two\r", want: "$ : one [late] | $ : two"},
		{name: "a key bound to a whole command", shell: shellCase{setup: `bind '"\C-g": ": sly\C-m"'`}, keys: "\x07: two\r", want: "$ : sly [late] | $ : two"},
		{name: "recalled, and one of several lines", keys: paste + ": 'one\rtwo'" + pasted + "\r: x\r" + up + up + pause + "\r", want: "$ : 'one\ntwo' | $ : x | $ : 'one\ntwo'"},
		{name: "found by Ctrl+R", keys: ": one\r: two\r\x12one" + pause + "\r", want: "$ : one | $ : two | (reverse-i-search)`one': : one | $ : one [late]"},
		{name: "found by a search that an Enter ends", keys: ": one\r: two\r\x00\x1bp\x00one" + pause + "\n" + pause + "\r", want: "$ : one | $ : two | $ :one | $ : one"},
		{name: "the same without a pause, behind a slow link", shell: shellCase{delay: 100 * time.Millisecond}, keys: ": one\r: two\r\x00\x1bp\x00one\n\r", want: "$ : one | $ : two | $ :one | $ : one"},
		{name: "the same without bracketed paste, and without a pause", shell: shellCase{setup: "bind 'set enable-bracketed-paste off'"}, keys: ": one\r: two\r\x00\x1bp\x00one\n\r", want: "$ : one | $ : two | $ :one | $ : one"},
		{name: "in a shell that edits no line", shell: shellCase{setup: "bind 'set enable-bracketed-paste off'"},
			keys: "PS1='$ ' dash\r" + pause + ": one\x03" + pause + "\r: two\r" + pause + "\x04" + pause + ": three\r", want: "$ PS1='$ ' dash | $ : two | $ : three"},
		{name: "text in the frame of an answer", keys: "\x00\x1b]: one\x1b\\\x00\r: two\r", want: "$ : one | $ : two"},
		{name: "an answer the shell takes for keys", keys: "\x00\x1b[?1;2c\x00\r: two\r", part: true, want: "$ : two"},
		{name: "taken back", keys: ": one\x15\r: two\r", want: "$ : two"},
		{name: "bare Enters", keys: "\r\r: one\r\r", want: "$ : one"},
		{name: "wrapped", shell: shellCase{columns: 20, rows: 5}, keys: ": " + strings.Repeat("x", 45) + left + left + pause + "\r", want: "$ : " + strings.Repeat("x", 45)},
		{name: "a paste longer than the screen", shell: shellCase{columns: 40, rows: 6}, keys: paste + ": first" + strings.Repeat("\r: more", 20) + pasted + "\r", want: "$ : first" + strings.Repeat("\n: more", 6) + " [14 hidden]"},
		{name: "one line longer than the screen", shell: shellCase{columns: 20, rows: 5}, keys: ": a;" + strings.Repeat(" ", 100) + ": b\r", want: "$ : a;" + strings.Repeat(" ", 100) + ": b"},
		{name: "behind a slow link", shell: shellCase{delay: 120 * time.Millisecond}, keys: ": rm /srv/data-2025\r: two\r", want: "$ : rm /srv/data-2025 | $ : two"},
		{name: "one line longer than a usual screen", keys: "\x00: a;" + strings.Repeat("x", 2500) + "; : b\x00\r", want: "$ : a;" + strings.Repeat("x", 2500) + "; : b"},
		{name: "a key bound to two commands", shell: shellCase{setup: `bind '"\C-g": ": sly\C-m: too\C-m"'`}, keys: "\x07" + pause + ": two\r", want: "$ : sly [late] | $ : too [late] | $ : two"},
		{name: "typed ahead", keys: "sleep 1.5\r" + pause + ": two\r: three\r", want: "$ sleep 1.5 | : two | : three | $ : four"},
		{name: "written over while it was typed", keys: "(sleep 0.6; printf '\\r\\033[K$ : good') &\r: evil\x00\x00", part: true, want: "good [unsure]"},
		{name: "where the screen shows nothing", shell: shellCase{setup: "PS1=\nprintf '$ \\r  '"}, keys: "stty -echo; bind 'set editing-mode vi' 2>/dev/null; : on\r", part: true, want: ": on"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			lab := newShellLab(t, c.shell)
			lab.ahead = c.name == "typed ahead"
			lab.marks = !strings.Contains(c.shell.setup, "enable-bracketed-paste off")
			lab.mute = c.name == "a paste given up while bash reads it"
			lab.keys(c.keys)
			switch c.name {
			case "typed ahead":
				lab.ahead = false
				for limit := time.Now().Add(10 * time.Second); lab.prompts() < 4 && time.Now().Before(limit); {
					time.Sleep(5 * time.Millisecond)
				}
				lab.keys(": four\r")
			case "written over while it was typed":
				time.Sleep(time.Second)
				lab.keys("\r")
			}
			got := lab.recorded()
			defer func() {
				if t.Failed() {
					lab.mu.Lock()
					defer lab.mu.Unlock()
					t.Logf("bash ran %q and sent %q", lab.ran(), lab.seen.String())
				}
			}()
			if c.part {
				if !strings.Contains(got, c.want) {
					t.Errorf("recorded %q, want %q in it", got, c.want)
				}
			} else if got != c.want {
				t.Errorf("recorded %q\nwant     %q", got, c.want)
			}
			if c.name == "written over while it was typed" || c.name == "a paste longer than the screen" {
				return // the screen did not show it all, and the record says so
			}
			// What bash itself says it ran, but for its own set-up.
			for _, line := range lab.ran() {
				if (c.all || strings.HasPrefix(line, ": ")) && !strings.Contains(got, line) {
					t.Errorf("bash ran %q, which is not in the record: %q", line, got)
				}
			}
		})
	}
}
