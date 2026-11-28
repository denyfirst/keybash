package terminalweb

import (
	"strings"
	"testing"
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
	line, _ := s.commandLine(0)
	return line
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
		{"invalid bytes", 80, []string{"$ a\xffb"}, "$ a\ufffdb"},
		{"unknown and malformed controls", 80, []string{"$ a", "\x1b[999999999999;5;5;5;5;5;5;5;5;5;5;5;5;5;5;5;5;5;5Z", "\x1b[?5;5 q", "\x1b(0", "b"}, "$ ab"},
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

// A bracketed paste's lines above the cursor come with it, and the ones no
// longer on the screen are counted.
func TestScreenReadsPastedLinesAbove(t *testing.T) {
	s := screenAfter(20, 5, "$ echo one\r\necho two\r\necho three")
	if line, hidden := s.commandLine(2); line != "$ echo one\necho two\necho three" || hidden != 0 {
		t.Fatalf("pasted lines read %q, %d hidden", line, hidden)
	}
	s = screenAfter(20, 3, "$ a\r\nb\r\nc\r\nd\r\ne")
	if line, hidden := s.commandLine(4); line != "c\nd\ne" || hidden != 2 {
		t.Fatalf("lines past the top read %q, %d hidden", line, hidden)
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

// Whatever it is sent, the model stays within its cells and its cursor on
// the screen, and reads back as text.
func FuzzScreen(f *testing.F) {
	for _, seed := range []string{"$ ls\r\n", "\x1b[?1049h\x1b[5;5Hx\x1b[?1049l", "\x1b[2;3r\x1b[L\x1b[M\x1b[3S\x1b[2T", "你好\x1b[@\x1b[P\x1b[X", "\x9b5A\x1b]0;t\x07\x1bP\x1b\\", "\x1b[999;999H\x1b[1b"} {
		f.Add([]byte(seed), uint8(80), uint8(24))
	}
	f.Fuzz(func(t *testing.T, data []byte, cols, rows uint8) {
		s := newScreen(int(cols%120)+1, int(rows%60)+1)
		half := len(data) / 2
		s.write(data[:half])
		s.resize(int(rows%50)+1, int(cols%40)+1)
		s.write(data[half:])
		if s.x < 0 || s.x >= s.cols || s.y < 0 || s.y >= s.rows || s.top < 0 || s.bot >= s.rows || s.top > s.bot {
			t.Fatalf("cursor %d,%d region %d-%d on %dx%d", s.x, s.y, s.top, s.bot, s.cols, s.rows)
		}
		for _, g := range []*grid{s.main, s.alt} {
			if g == nil {
				continue
			}
			if len(g.cells) != s.rows || len(g.cont) != s.rows {
				t.Fatal("rows changed size")
			}
			for _, row := range g.cells {
				if len(row) != s.cols {
					t.Fatal("a row changed size")
				}
			}
		}
		line, hidden := s.commandLine(s.rows + 5)
		if !utf8.ValidString(line) || hidden < 0 || len(line) > (s.cols+1)*s.rows*utf8.UTFMax {
			t.Fatalf("the line read back as %d bytes, %d hidden", len(line), hidden)
		}
	})
}
