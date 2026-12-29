package terminalweb

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

// A step is output, one character a byte, or a resize as [columns, rows].
type pageStep struct {
	output []byte
	size   []int
}

func (p *pageStep) UnmarshalJSON(raw []byte) error {
	if raw[0] == '[' {
		return json.Unmarshal(raw, &p.size)
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		return err
	}
	for _, r := range text {
		if r > 0xff {
			return fmt.Errorf("%q is no byte", r)
		}
		p.output = append(p.output, byte(r))
	}
	return nil
}

type pageCase struct {
	Name  string     `json:"name"`
	Cols  int        `json:"cols"`
	Rows  int        `json:"rows"`
	Steps []pageStep `json:"steps"`
	Shows struct {
		X     int     `json:"x"`
		Y     int     `json:"y"`
		Above int     `json:"above"`
		Full  bool    `json:"full"`
		Paste bool    `json:"paste"`
		Rows  [][]any `json:"rows"`
	} `json:"shows"`
}

// rowShown is a row as the file writes it: up to its last character, a blank
// cell as a NUL, the widths left out when every one is 1.
func rowShown(r *row) string {
	var text, widths strings.Builder
	end, wide := 0, 0
	for x := range r.cells {
		c := r.at(x)
		text.WriteRune(c.char())
		fmt.Fprint(&widths, c.width())
		if c.char() != 0 || c.width() != 1 {
			end = x + 1
		}
		if c.width() != 1 {
			wide = x + 1
		}
	}
	out := fmt.Sprintf("%q", string([]rune(text.String())[:end]))
	if wide > 0 {
		out += " " + widths.String()[:end]
	}
	if r.cont {
		out += " continued"
	}
	return out
}

func rowWanted(row []any) string {
	out := fmt.Sprintf("%q", row[0])
	if len(row) > 1 && row[1] != "" {
		out += fmt.Sprintf(" %v", row[1])
	}
	if len(row) > 2 {
		out += " continued"
	}
	return out
}

// The model shows what the page's own terminal shows: the cases and the
// answers of web/vendor/xterm.js are in testdata/screens.jsonl, which
// web/terminal-screens.mjs writes and terminal-screens.test.mjs checks.
// KEYBASH_SCREENS names another such file, for a wider look by hand.
func TestScreenShowsWhatThePageShows(t *testing.T) {
	name := "testdata/screens.jsonl"
	if other := os.Getenv("KEYBASH_SCREENS"); other != "" {
		name = other
	}
	file, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	lines, wrong := bufio.NewScanner(file), 0
	lines.Buffer(nil, 1<<20)
	n := 0
	for ; lines.Scan(); n++ {
		var c pageCase
		if err := json.Unmarshal(lines.Bytes(), &c); err != nil {
			t.Fatalf("line %d: %v", n+1, err)
		}
		if differs := c.differs(); differs != "" {
			t.Errorf("%s (%d×%d): %s\n%.2000s", c.Name, c.Cols, c.Rows, differs, lines.Text())
			if wrong++; wrong == 10 {
				t.Fatal("and maybe more")
			}
		}
	}
	if err := lines.Err(); err != nil || n < 400 {
		t.Fatalf("%d cases read: %v", n, err)
	}
}

func (c *pageCase) differs() string {
	s := newScreen(c.Cols, c.Rows)
	for _, step := range c.Steps {
		if step.size != nil {
			s.resize(step.size[0], step.size[1])
			continue
		}
		s.write(step.output)
	}
	want, g := &c.Shows, s.g
	if s.fullScreen() != want.Full || s.paste != want.Paste {
		return fmt.Sprintf("full screen %v, bracketed paste %v; the page %v, %v", s.fullScreen(), s.paste, want.Full, want.Paste)
	}
	if g.x != want.X || g.y != want.Y {
		return fmt.Sprintf("cursor %d,%d; the page %d,%d", g.x, g.y, want.X, want.Y)
	}
	if !want.Full && min(3, g.base) != want.Above {
		return fmt.Sprintf("%d rows above; the page %d", g.base, want.Above)
	}
	for i, row := range want.Rows {
		y := i - want.Above
		if y < -g.hist {
			continue // the page showed this row again, and the model had let it go
		}
		if got, page := rowShown(g.line(y)), rowWanted(row); got != page {
			return fmt.Sprintf("row %d: %s; the page %s", y, got, page)
		}
	}
	return ""
}
