package terminalweb

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func screenAfter(cols, rows int, output ...string) *screen {
	s := newScreen(cols, rows)
	for _, o := range output {
		s.write([]byte(o))
	}
	return s
}

func lineOf(s *screen) string {
	return s.text(s.logical(s.main.y))
}

// What shells and line editors send to show and edit a line reads back as
// the line the person sees.
func TestScreenReadsTheLineUnderTheCursor(t *testing.T) {
	prompt := "\x1b]0;rash@build: ~\x07\x1b[01;32mrash@build\x1b[00m:\x1b[01;34m~\x1b[00m$ "
	for _, c := range []struct {
		name   string
		cols   int
		output []string
		want   string
	}{
		{"typed", 80, []string{prompt, "l", "s", " -la"}, "rash@build:~$ ls -la"},
		{"rubbed out", 80, []string{prompt, "lss", "\b \b", "\b\x1b[K", "s /srv"}, "rash@build:~$ ls /srv"},
		{"edited in the middle", 80, []string{"$ ech hi", "\x1b[3D", "\x1b[1@o"}, "$ echo hi"},
		{"deleted in the middle", 80, []string{"$ echoo hi", "\x1b[4D", "\x1b[P"}, "$ echo hi"},
		{"recalled from history", 80, []string{"$ ls", "\r\x1b[K$ systemctl status ssh"}, "$ systemctl status ssh"},
		{"recalled over a longer line", 80, []string{"$ a long earlier line", "\r$ who\x1b[K"}, "$ who"},
		{"after output", 80, []string{"$ ls\r\n", "a\r\nb\r\n", "$ ", "cat a"}, "$ cat a"},
		{"wrapped", 20, []string{"$ ", strings.Repeat("x", 25)}, "$ " + strings.Repeat("x", 25)},
		{"wrapped as readline does", 10, []string{"$ abcdefgh", " \r", "ij"}, "$ abcdefghij"},
		{"exactly full, then a new line", 10, []string{"0123456789\r\n", "$ ls"}, "$ ls"},
		{"wide characters", 80, []string{"$ echo 你好 ✓"}, "$ echo 你好 ✓"},
		{"a wide character at the edge", 5, []string{"$ ab你"}, "$ ab 你"},
		{"marks and direction controls take no cell", 80, []string{"$ cat inv\u202eoice\u0301.txt"}, "$ cat invoice.txt"},
		{"scrolled", 20, []string{strings.Repeat("line\r\n", 50), "$ uptime"}, "$ uptime"},
		{"C1 controls", 80, []string{"$ junk", "\u009b2K\r", "$ ok"}, "$ ok"},
		{"ConPTY repaint", 40, []string{"\x1b[?25l\x1b[2J\x1b[m\x1b[H", "PS C:\\Users\\kbtest> ", "\x1b[?25h", "\x1b[1;21HGet-Item", "\x1b[1;29H"}, "PS C:\\Users\\kbtest> Get-Item"},
		{"insert mode", 80, []string{"$ ac", "\x1b[D\x1b[4hb\x1b[4l"}, "$ abc"},
		{"erased characters", 80, []string{"$ secret", "\x1b[6D\x1b[6X"}, "$"},
		{"repeated", 80, []string{"$ echo -", "\x1b[3b"}, "$ echo ----"},
		{"saved and restored cursor", 80, []string{"$ ls", "\x1b7\x1b[10;1Hstatus\x1b8", " -l"}, "$ ls -l"},
		{"cleared screen", 80, []string{"junk\r\n$ old", "\x1b[H\x1b[2J$ new"}, "$ new"},
		{"device strings skipped", 80, []string{"\x1bP1$r0m\x1b\\", "$ ok"}, "$ ok"},
		{"split character", 80, []string{"$ é"[:3], "$ é"[3:], "!"}, "$ é!"},
		{"invalid bytes take no cell", 80, []string{"$ a\xffb"}, "$ ab"},
		{"unknown and malformed controls", 80, []string{"$ a", "\x1b[999999999999;5;5;5;5;5;5;5;5;5;5;5;5;5;5;5;5;5;5y", "\x1b[?5;5 q", "\x1b(0", "b"}, "$ ab"},
	} {
		if got := lineOf(screenAfter(c.cols, 24, c.output...)); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A full-screen program has its own buffer; the line the shell left is there
// again when it ends.
func TestScreenKeepsTheShellApartFromFullScreenPrograms(t *testing.T) {
	s := screenAfter(80, 24, "$ vim notes", "\x1b[?1049h\x1b[H\x1b[2Jpassword=hunter2\r\n~\r\n")
	if !s.fullScreen() {
		t.Fatal("a full-screen program went unnoticed")
	}
	s.write([]byte("\x1b[?1049l"))
	if s.fullScreen() || lineOf(s) != "$ vim notes" {
		t.Fatalf("after the program: full screen %v, line %q", s.fullScreen(), lineOf(s))
	}
	s.write([]byte("\r\n$ "))
	for _, mode := range []string{"\x1b[?47h", "\x1b[?1047h"} {
		s.write([]byte(mode))
		if !s.fullScreen() {
			t.Errorf("%q went unnoticed", mode)
		}
		s.write([]byte(strings.Replace(mode, "h", "l", 1)))
	}
	if s.fullScreen() {
		t.Fatal("the shell's buffer did not come back")
	}
}

// The rows of the line being typed are read from where it began, wherever the
// cursor stands and also after they left the screen; the ones no longer kept
// are counted.
func TestScreenReadsEveryLineTyped(t *testing.T) {
	typed := func(cols, rows int, prompt string, output ...string) (*screen, string, int, bool) {
		s := screenAfter(cols, rows, prompt)
		s.in.start(s.main.y)
		for _, o := range output {
			s.write([]byte(o))
		}
		line, hidden, apart := s.typed(true, s.main.y)
		return s, line, hidden, apart
	}
	if _, line, hidden, _ := typed(20, 5, "out\r\n$ ", "echo one\r\necho two\r\necho three"); line != "$ echo one\necho two\necho three" || hidden != 0 {
		t.Fatalf("lines read %q, %d hidden", line, hidden)
	}
	if _, line, _, _ := typed(20, 5, "out\r\n$ ", "a\r\nb\r\nc", "\x1b[2A\r"); line != "$ a\nb\nc" {
		t.Fatalf("with the cursor on the first line: %q", line)
	}
	if _, line, hidden, _ := typed(20, 3, "$ ", "a\r\nb\r\nc\r\nd\r\ne"); line != "$ a\nb\nc\nd\ne" || hidden != 0 {
		t.Fatalf("lines past the top read %q, %d hidden", line, hidden)
	}
	if _, line, hidden, _ := typed(20, 3, "$ ", strings.Repeat("x\r\n", 300)+"end"); hidden != 300+1-3-historyRows || strings.Count(line, "x") != historyRows+2 || !strings.HasSuffix(line, "\nend") {
		t.Fatalf("lines past what is kept: %d hidden, %d bytes", hidden, len(line))
	}
	// The screen cleared and drawn again: the line is where it is drawn.
	if _, line, _, _ := typed(20, 5, "a\r\nb\r\n$ ", "ls", "\x1b[H\x1b[2J$ ls", "\r\nmore"); line != "$ ls\nmore" {
		t.Fatalf("after a clear: %q", line)
	}
	// Output in between: where the line began, and where it goes on.
	s, _, _, _ := typed(40, 9, "$ ", "rm x; ", "\r\njob done\r\n", "ls")
	if line, _, apart := s.typed(false, s.main.y); line != "$ rm x;\nls" || !apart {
		t.Fatalf("with output between: %q, apart %v", line, apart)
	}
	// A new prompt on a row of the last line, or right below it: the editor may
	// go back above it, and what it writes there is of the line again.
	s, _, _, _ = typed(20, 9, "out\r\n$ ", "a\r\nb")
	s.in.start(s.main.y)
	s.write([]byte("\x1b[A\r$ a\r\nb c"))
	if line, _, _ := s.typed(true, s.main.y); line != "$ a\nb c" {
		t.Fatalf("drawn again above: %q", line)
	}
	// Below output it does not reach that far: a clock at the top is none of it.
	s, _, _, _ = typed(20, 9, "$ ", "a")
	s.in.set = false
	s.write([]byte("\r\nout\r\n$ "))
	s.in.start(s.main.y)
	s.write([]byte("b\x1b7\x1b[H12:30\x1b8"))
	if line, _, _ := s.typed(true, s.main.y); line != "$ b" {
		t.Fatalf("with a clock above: %q", line)
	}
	// The same line drawn again below a list of what a word may become.
	s, _, _, _ = typed(40, 9, "$ ", "ls /sr", "\r\nsrv sru\r\n$ ls /srv")
	if line, _, apart := s.typed(false, s.main.y); line != "$ ls /srv" || apart {
		t.Fatalf("after a list: %q, apart %v", line, apart)
	}
}

// What was typed is known to be on the screen only where it began, or right
// before the cursor, and whole.
func TestScreenSaysWhetherTheTextIsShown(t *testing.T) {
	for _, c := range []struct {
		name         string
		cols         int
		output, text string
		from, at     bool // from where it began, and before the cursor
	}{
		{"whole", 20, "ls -la", "ls -la", true, true},
		{"not yet", 20, "ls -", "ls -la", false, false},
		{"its end only", 20, "xx -la", " -la", false, true},
		{"more than it", 20, "ls -la", "ls -l", false, false},
		{"wrapped", 10, "abcdefghijklmnopqrstu", "abcdefghijklmnopqrstu", true, true},
		{"to the last column", 10, "abcdefgh", "abcdefgh", true, true},
		{"wide characters that do not fit", 5, "a你好呀b", "a你好呀b", true, true},
		{"spaces the cursor moved over", 20, "a\x1b[3Cb", "a   b", true, true},
		{"nothing", 20, "", "", true, true},
		{"written over", 20, "evil\r$ ls  \b\b", "evil", false, false},
	} {
		s := screenAfter(c.cols, 6, "$ ")
		s.in.start(s.main.y)
		s.write([]byte(c.output))
		if from, at := s.follows(2, []rune(c.text)), s.follows(-1, []rune(c.text)); from != c.from || at != c.at {
			t.Errorf("%s: from where it began %v, before the cursor %v", c.name, from, at)
		}
	}
}

// A character that takes a cell and shows nothing in it is written as one that
// says so.
func TestScreenMarksCharactersThatShowNothing(t *testing.T) {
	if s := screenAfter(20, 5, "$ a\u2066b\u2028c"); s.text(s.main.y, s.main.y) != "$ a\ufffdb\ufffdc" {
		t.Fatalf("%q", s.text(s.main.y, s.main.y))
	}
}

// A resize keeps the cursor's line, and a scroll region keeps rows outside
// it.
func TestScreenResizesAndScrollsRegions(t *testing.T) {
	s := screenAfter(80, 24, strings.Repeat("x\r\n", 23), "$ make test")
	s.resize(40, 10)
	if lineOf(s) != "$ make test" {
		t.Fatalf("after shrinking: %q", lineOf(s))
	}
	s.resize(120, 40)
	if lineOf(s) != "$ make test" {
		t.Fatalf("after growing: %q", lineOf(s))
	}
	s = screenAfter(20, 6, "\x1b[2;5r", "\x1b[6;1H$ keep", "\x1b[5;1H", "\n\n\n", "\x1b[6;7H")
	if lineOf(s) != "$ keep" {
		t.Fatalf("a scroll region moved the row below it: %q", lineOf(s))
	}
}

// A few bytes that fill, wipe or repeat a whole screen cost the gateway little
// more than as many letters do: a server could keep a processor busy with them.
func TestScreenControlsCostLittle(t *testing.T) {
	// Each is written for so long that a clock in steps of 15 ms, as Windows
	// has, sees it: 64 KiB of letters are written within one step.
	const long = 100 * time.Millisecond
	cost := func(before, control string) time.Duration {
		output, best := []byte(strings.Repeat(control, 64<<10/len(control))), time.Hour
		for range 3 {
			s := newScreen(500, 60)
			s.write([]byte(before))
			start, writes := time.Now(), time.Duration(0)
			for writes == 0 || time.Since(start) < long {
				s.write(output)
				writes++
			}
			best = min(best, time.Since(start)/writes)
		}
		return best
	}
	letters := cost("", "x")
	for control, most := range map[string]time.Duration{"\x1b#8": 40, "\x1bc": 40, "\x1b[2J": 40, "\x1b[?2J": 40, "x\x1b[65535b": 200} {
		took := cost(strings.Repeat("\x1b[1\"qkept\x1b[0\"q\r\n", 59), control)
		t.Logf("%q costs %.1f times as much as letters", control, float64(took)/float64(letters))
		if took > most*letters {
			t.Errorf("64 KiB of %q took %v, and of letters %v", control, took, letters)
		}
	}
}

// Whatever it is sent, the model stays within its cells and its cursor on
// the screen, and reads back as text.
func FuzzScreen(f *testing.F) {
	for _, seed := range []string{"$ ls\r\n", "\x1b[?1049h\x1b[5;5Hx\x1b[?1049l", "\x1b[2;3r\x1b[L\x1b[M\x1b[3S\x1b[2T", "你好\x1b[@\x1b[P\x1b[X", "\x9b5A\x1b]0;t\x07\x1bP\x1b\\", "\x1b[999;999H\x1b[1b"} {
		f.Add([]byte(seed), uint8(80), uint8(24))
	}
	f.Fuzz(func(t *testing.T, data []byte, cols, rows uint8) {
		s := newScreen(int(cols%120)+1, int(rows%60)+1)
		half := len(data) / 2
		s.write(data[:half/2])
		s.in.start(s.main.y)
		s.write(data[half/2 : half])
		s.resize(int(rows%50)+1, int(cols%40)+1)
		s.write(data[half:])
		for _, g := range []*grid{s.main, s.alt} {
			if g == nil {
				continue
			}
			if g.x < 0 || g.x > s.cols+1 || g.y < 0 || g.y >= s.rows || g.top < 0 || g.bot >= s.rows || g.top > g.bot {
				t.Fatalf("cursor %d,%d region %d-%d on %dx%d", g.x, g.y, g.top, g.bot, s.cols, s.rows)
			}
			if g.hist < 0 || g.hist > historyRows || g.base < 0 || g.base > scrollback || len(g.rows) != g.hist+s.rows {
				t.Fatalf("%d rows, %d of them above, %d counted above", len(g.rows), g.hist, g.base)
			}
			seen := map[*row]bool{}
			for _, r := range g.rows {
				if len(r.cells) != s.cols || r.used < 0 || r.used > s.cols || seen[r] {
					t.Fatalf("a row of %d cells, %d used, twice there %v", len(r.cells), r.used, seen[r])
				}
				seen[r] = true
			}
		}
		for _, several := range []bool{true, false} {
			line, hidden, _ := s.typed(several, s.main.y)
			if !utf8.ValidString(line) || hidden < 0 || len(line) > (s.cols+1)*(s.rows+historyRows)*utf8.UTFMax {
				t.Fatalf("the line read back as %d bytes, %d hidden", len(line), hidden)
			}
		}
		s.follows(-1, []rune(s.before()))
	})
}
