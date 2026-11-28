package terminalweb

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// screen is a model of what a terminal shows, built from the server's output
// alone, so that the line under the cursor can be read when the person
// presses Enter (ADR 0012). It follows the xterm controls that shells,
// readline, PowerShell through ConPTY and full-screen programs use to place
// text and move the cursor. Colours, titles, the clipboard and every other
// control are read and dropped. It holds at most rows × columns cells per
// buffer, and nothing it is sent can make it hold more.
//
// Characters that take no cell of their own (combining marks, joiners, and
// format characters such as direction overrides) are dropped: the record shows
// the cells the screen showed.
type screen struct {
	cols, rows int
	main, alt  *grid // alt exists only while a full-screen program uses it
	g          *grid // the buffer on show

	x, y     int
	wrapNext bool // the last column was written; the next character wraps
	top, bot int  // the scroll region, inclusive

	autowrap, origin, insert, newline bool
	paste                             bool // the program asked for bracketed paste (?2004)

	saved, savedMain cursor // ESC 7 / CSI s, and the main buffer's for ?1049

	last rune // the last character shown, for REP

	state   int
	params  []int
	private rune // '?', '>', '<' or '=' before a CSI's parameters
	inter   rune // an intermediate byte, which makes a CSI one this model ignores
	tooLong bool // a CSI with more parameters than kept: ignored
	pending []byte
}

type cursor struct {
	x, y             int
	wrapNext, origin bool
	set              bool
}

// grid is one buffer: its rows of cells, and for each row whether it
// continues the row above (the text reached the last column and wrapped).
type grid struct {
	cells [][]rune
	cont  []bool
}

const (
	blankCell rune = 0
	wideTail  rune = -1 // the right half of a two-cell character

	maxParams = 16
	maxParam  = 9999
)

const (
	stGround = iota
	stEscape
	stEscInter
	stCSI
	stString    // OSC, DCS, SOS, PM, APC: skipped up to ST (or BEL)
	stStringEsc // an ESC inside a string, which may begin ST
)

func newGrid(cols, rows int) *grid {
	g := &grid{cells: make([][]rune, rows), cont: make([]bool, rows)}
	for i := range g.cells {
		g.cells[i] = make([]rune, cols)
	}
	return g
}

func newScreen(cols, rows int) *screen {
	s := &screen{}
	s.reset(cols, rows)
	return s
}

func (s *screen) reset(cols, rows int) {
	*s = screen{cols: cols, rows: rows, main: newGrid(cols, rows), autowrap: true, bot: rows - 1, params: make([]int, 0, maxParams)}
	s.g = s.main
}

// resize keeps what fits, with the cursor's row still on the screen. A
// shell redraws its line after a resize; this only has to keep the cursor's
// line until it does.
func (s *screen) resize(cols, rows int) {
	if cols == s.cols && rows == s.rows {
		return
	}
	shift := max(0, s.y-(rows-1))
	keep := func(old *grid) *grid {
		if old == nil {
			return nil
		}
		g := newGrid(cols, rows)
		for r := range rows {
			if from := r + shift; from < len(old.cells) {
				copy(g.cells[r], old.cells[from])
				if cols < s.cols && cols > 0 && g.cells[r][cols-1] != wideTail && cols < len(old.cells[from]) && old.cells[from][cols] == wideTail {
					g.cells[r][cols-1] = blankCell // a wide character cut in half
				}
				g.cont[r] = old.cont[from] && r > 0
			}
		}
		return g
	}
	main, alt := keep(s.main), keep(s.alt)
	onAlt := s.g == s.alt && s.alt != nil
	s.main, s.alt = main, alt
	s.g = s.main
	if onAlt {
		s.g = s.alt
	}
	s.cols, s.rows = cols, rows
	s.x, s.y = min(s.x, cols-1), min(s.y-shift, rows-1)
	s.wrapNext = false
	s.top, s.bot = 0, rows-1
	s.saved.set, s.savedMain.set = false, false
}

// write takes the server's output, which may end in the middle of a
// character or a control sequence.
func (s *screen) write(data []byte) {
	if len(s.pending) > 0 { // at most three bytes of a character begun earlier
		data = append(s.pending, data...)
		s.pending = nil
	}
	for len(data) > 0 {
		b := data[0]
		if b < utf8.RuneSelf {
			s.rune(rune(b))
			data = data[1:]
			continue
		}
		if !utf8.FullRune(data) {
			s.pending = append([]byte(nil), data...)
			return
		}
		r, size := utf8.DecodeRune(data)
		s.rune(r)
		data = data[size:]
	}
}

func (s *screen) rune(r rune) {
	switch s.state {
	case stString:
		switch r {
		case 0x07, 0x9c: // BEL ends an OSC; ST ends any string
			s.state = stGround
		case 0x1b:
			s.state = stStringEsc
		case 0x18, 0x1a:
			s.state = stGround
		}
		return
	case stStringEsc:
		if r == '\\' {
			s.state = stGround
			return
		}
		s.state = stString
		if r == 0x1b {
			s.state = stStringEsc
		}
		return
	}
	// C0 and C1 controls act in every other state, as xterm's do.
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
		s.control(r)
		return
	}
	switch s.state {
	case stEscape:
		s.escape(r)
	case stEscInter:
		s.state = stGround
		if r == '8' && s.inter == '#' {
			s.alignment()
		}
	case stCSI:
		s.csiByte(r)
	default:
		s.print(r)
	}
}

func (s *screen) control(r rune) {
	switch r {
	case 0x1b:
		s.state, s.inter = stEscape, 0
		return
	case 0x18, 0x1a: // CAN and SUB end a sequence
		s.state = stGround
		return
	case 0x9b:
		s.startCSI()
		return
	case 0x90, 0x98, 0x9d, 0x9e, 0x9f:
		s.state = stString
		return
	case 0x9c:
		return
	}
	switch r {
	case 0x08: // BS
		s.wrapNext = false
		if s.x > 0 {
			s.x--
		}
	case 0x09: // HT
		s.wrapNext = false
		s.x = min(s.cols-1, (s.x/8+1)*8)
	case 0x0a, 0x0b, 0x0c, 0x84: // LF, VT, FF, IND
		s.lineFeed()
		if s.newline && r != 0x84 {
			s.x = 0
		}
	case 0x0d: // CR
		s.x, s.wrapNext = 0, false
	case 0x85: // NEL
		s.lineFeed()
		s.x = 0
	case 0x8d: // RI
		s.reverseIndex()
	}
}

func (s *screen) escape(r rune) {
	s.state = stGround
	switch {
	case r >= 0x20 && r <= 0x2f:
		s.state, s.inter = stEscInter, r
	case r == '[':
		s.startCSI()
	case r == ']' || r == 'P' || r == 'X' || r == '^' || r == '_':
		s.state = stString
	case r == '7':
		s.saved = s.cursorNow()
	case r == '8':
		s.restore(s.saved)
	case r == 'D':
		s.lineFeed()
	case r == 'E':
		s.lineFeed()
		s.x = 0
	case r == 'M':
		s.reverseIndex()
	case r == 'c':
		s.reset(s.cols, s.rows)
	}
}

func (s *screen) startCSI() {
	s.state, s.params, s.private, s.inter, s.tooLong = stCSI, s.params[:0], 0, 0, false
	s.params = append(s.params, -1)
}

func (s *screen) csiByte(r rune) {
	last := len(s.params) - 1
	switch {
	case r >= '0' && r <= '9':
		if s.inter != 0 {
			s.tooLong = true // parameters after an intermediate: malformed
		}
		v := max(s.params[last], 0)*10 + int(r-'0')
		s.params[last] = min(v, maxParam)
	case r == ';' || r == ':':
		if len(s.params) == maxParams {
			s.tooLong = true
			return
		}
		s.params = append(s.params, -1)
	case r == '?' || r == '>' || r == '<' || r == '=':
		if last != 0 || s.params[0] != -1 || s.private != 0 {
			s.tooLong = true
		}
		s.private = r
	case r >= 0x20 && r <= 0x2f:
		s.inter = r
	case r >= 0x40 && r <= 0x7e:
		s.state = stGround
		if !s.tooLong && s.inter == 0 {
			s.csi(r)
		}
	default:
		s.tooLong = true
	}
}

// param is the i-th parameter, or def when it is missing or zero (as for the
// counts and positions this model reads).
func (s *screen) param(i, def int) int {
	if i >= len(s.params) || s.params[i] <= 0 {
		return def
	}
	return s.params[i]
}

func (s *screen) csi(final rune) {
	n := s.param(0, 1)
	if s.private != 0 {
		if s.private == '?' && (final == 'h' || final == 'l') {
			for _, p := range s.params {
				s.privateMode(p, final == 'h')
			}
		}
		return
	}
	switch final {
	case '@':
		s.insertBlanks(n)
	case 'A':
		s.moveUp(n)
	case 'B', 'e':
		s.moveDown(n)
	case 'C', 'a':
		s.wrapNext = false
		s.x = min(s.x+n, s.cols-1)
	case 'D':
		s.wrapNext = false
		s.x = max(s.x-n, 0)
	case 'E':
		s.moveDown(n)
		s.x = 0
	case 'F':
		s.moveUp(n)
		s.x = 0
	case 'G', '`':
		s.wrapNext = false
		s.x = min(n, s.cols) - 1
	case 'H', 'f':
		s.place(s.param(0, 1)-1, s.param(1, 1)-1)
	case 'd':
		s.place(n-1, s.x)
	case 'I':
		s.wrapNext = false
		for range min(n, s.cols) {
			s.x = min(s.cols-1, (s.x/8+1)*8)
		}
	case 'Z':
		s.wrapNext = false
		for range min(n, s.cols) {
			s.x = max(0, (s.x-1)/8*8)
		}
	case 'J':
		s.eraseDisplay(s.param(0, 0))
	case 'K':
		s.eraseLine(s.param(0, 0))
	case 'L':
		if s.y >= s.top && s.y <= s.bot {
			s.scrollDownFrom(s.y, n)
			s.x, s.wrapNext = 0, false
		}
	case 'M':
		if s.y >= s.top && s.y <= s.bot {
			s.scrollUpFrom(s.y, n)
			s.x, s.wrapNext = 0, false
		}
	case 'P':
		s.deleteChars(n)
	case 'X':
		s.wrapNext = false
		s.clear(s.y, s.x, min(s.x+n, s.cols))
	case 'S':
		s.scrollUpFrom(s.top, n)
	case 'T':
		if len(s.params) <= 1 {
			s.scrollDownFrom(s.top, n)
		}
	case 'b':
		if s.last != 0 {
			for range min(n, s.cols*s.rows) {
				s.print(s.last)
			}
		}
	case 'r':
		top, bot := s.param(0, 1)-1, s.param(1, s.rows)-1
		if bot >= s.rows {
			bot = s.rows - 1
		}
		if top < bot {
			s.top, s.bot = top, bot
			s.place(0, 0)
		}
	case 's':
		if len(s.params) <= 1 && s.params[0] == -1 {
			s.saved = s.cursorNow()
		}
	case 'u':
		s.restore(s.saved)
	case 'h', 'l':
		for _, p := range s.params {
			switch p {
			case 4:
				s.insert = final == 'h'
			case 20:
				s.newline = final == 'h'
			}
		}
	}
}

func (s *screen) privateMode(p int, on bool) {
	switch p {
	case 6:
		s.origin = on
		s.place(0, 0)
	case 7:
		s.autowrap = on
		if !on {
			s.wrapNext = false
		}
	case 47, 1047:
		s.useAlt(on, false)
	case 1048:
		if on {
			s.saved = s.cursorNow()
		} else {
			s.restore(s.saved)
		}
	case 1049:
		if on && s.alt == nil {
			s.savedMain = s.cursorNow()
			s.useAlt(true, true)
		} else if !on && s.alt != nil {
			s.useAlt(false, false)
			s.restore(s.savedMain)
		}
	case 2004:
		s.paste = on
	}
}

// useAlt shows the alternate buffer (a fresh one) or the main buffer again.
// The alternate buffer is dropped when the main one comes back.
func (s *screen) useAlt(on, fresh bool) {
	switch {
	case on && (s.alt == nil || fresh):
		s.alt = newGrid(s.cols, s.rows)
		s.g = s.alt
	case !on && s.alt != nil:
		s.alt, s.g = nil, s.main
	default:
		return
	}
	s.wrapNext = false
	s.top, s.bot = 0, s.rows-1
}

func (s *screen) cursorNow() cursor {
	return cursor{x: s.x, y: s.y, wrapNext: s.wrapNext, origin: s.origin, set: true}
}

func (s *screen) restore(c cursor) {
	if !c.set {
		s.x, s.y, s.wrapNext, s.origin = 0, 0, false, false
		return
	}
	s.x, s.y, s.wrapNext, s.origin = min(c.x, s.cols-1), min(c.y, s.rows-1), c.wrapNext, c.origin
}

// place moves to a row and column, counted from the scroll region's top in
// origin mode.
func (s *screen) place(row, col int) {
	s.wrapNext = false
	lo, hi := 0, s.rows-1
	if s.origin {
		lo, hi = s.top, s.bot
		row += s.top
	}
	s.y = min(max(row, lo), hi)
	s.x = min(max(col, 0), s.cols-1)
}

func (s *screen) moveUp(n int) {
	s.wrapNext = false
	lo := 0
	if s.y >= s.top {
		lo = s.top
	}
	s.y = max(s.y-n, lo)
}

func (s *screen) moveDown(n int) {
	s.wrapNext = false
	hi := s.rows - 1
	if s.y <= s.bot {
		hi = s.bot
	}
	s.y = min(s.y+n, hi)
}

func (s *screen) lineFeed() {
	s.wrapNext = false
	if s.y == s.bot {
		s.scrollUpFrom(s.top, 1)
	} else if s.y < s.rows-1 {
		s.y++
	}
}

func (s *screen) reverseIndex() {
	s.wrapNext = false
	if s.y == s.top {
		s.scrollDownFrom(s.top, 1)
	} else if s.y > 0 {
		s.y--
	}
}

// scrollUpFrom moves the rows from first to the region's bottom up by n,
// with blank rows coming in at the bottom. Rows are moved, not copied.
func (s *screen) scrollUpFrom(first, n int) {
	if first < s.top || first > s.bot {
		return
	}
	n = min(n, s.bot-first+1)
	g := s.g
	gone := append([][]rune(nil), g.cells[first:first+n]...)
	copy(g.cells[first:], g.cells[first+n:s.bot+1])
	copy(g.cont[first:], g.cont[first+n:s.bot+1])
	for i, row := range gone {
		clear(row)
		g.cells[s.bot-n+1+i] = row
		g.cont[s.bot-n+1+i] = false
	}
	// The row that moved up to first continued a row that is gone.
	g.cont[first] = false
}

// scrollDownFrom moves the rows from first to the region's bottom down by n,
// with blank rows coming in at first.
func (s *screen) scrollDownFrom(first, n int) {
	if first < s.top || first > s.bot {
		return
	}
	n = min(n, s.bot-first+1)
	g := s.g
	gone := append([][]rune(nil), g.cells[s.bot-n+1:s.bot+1]...)
	copy(g.cells[first+n:s.bot+1], g.cells[first:s.bot-n+1])
	copy(g.cont[first+n:s.bot+1], g.cont[first:s.bot-n+1])
	for i, row := range gone {
		clear(row)
		g.cells[first+i] = row
		g.cont[first+i] = false
	}
	if first+n <= s.bot {
		g.cont[first+n] = false
	}
}

func (s *screen) print(r rune) {
	w := runeWidth(r)
	if w == 0 {
		return
	}
	if w == 2 && s.cols < 2 {
		w, r = 1, utf8.RuneError
	}
	g := s.g
	if s.wrapNext && s.autowrap {
		s.lineFeed()
		s.x = 0
		g.cont[s.y] = true
	}
	s.wrapNext = false
	if w == 2 && s.x == s.cols-1 {
		if !s.autowrap {
			return
		}
		s.clear(s.y, s.x, s.cols)
		s.lineFeed()
		s.x = 0
		g.cont[s.y] = true
	}
	if s.insert {
		s.insertBlanks(w)
	}
	row := g.cells[s.y]
	if row[s.x] == wideTail && s.x > 0 {
		row[s.x-1] = blankCell
	}
	row[s.x] = r
	if w == 2 {
		row[s.x+1] = wideTail
	}
	if after := s.x + w; after < s.cols && row[after] == wideTail {
		row[after] = blankCell
	}
	s.last = r
	if s.x+w >= s.cols {
		s.x = s.cols - 1
		s.wrapNext = s.autowrap
		return
	}
	s.x += w
}

// clear blanks cells [from, to) of a row, and the halves of wide characters
// cut at either end.
func (s *screen) clear(y, from, to int) {
	row := s.g.cells[y]
	if from >= to {
		return
	}
	if row[from] == wideTail && from > 0 {
		row[from-1] = blankCell
	}
	if to < s.cols && row[to] == wideTail {
		row[to] = blankCell
	}
	clear(row[from:to])
}

func (s *screen) eraseLine(mode int) {
	s.wrapNext = false
	switch mode {
	case 0:
		s.clear(s.y, s.x, s.cols)
		if s.x == 0 {
			s.g.cont[s.y] = false
		}
	case 1:
		s.clear(s.y, 0, s.x+1)
	case 2:
		s.clear(s.y, 0, s.cols)
		s.g.cont[s.y] = false
	}
}

func (s *screen) eraseDisplay(mode int) {
	s.wrapNext = false
	switch mode {
	case 0:
		s.eraseLine(0)
		for y := s.y + 1; y < s.rows; y++ {
			s.clear(y, 0, s.cols)
			s.g.cont[y] = false
		}
	case 1:
		for y := range s.y {
			s.clear(y, 0, s.cols)
			s.g.cont[y] = false
		}
		s.clear(s.y, 0, s.x+1)
		s.g.cont[s.y] = false
	case 2:
		for y := range s.rows {
			s.clear(y, 0, s.cols)
			s.g.cont[y] = false
		}
	}
}

func (s *screen) insertBlanks(n int) {
	s.wrapNext = false
	row := s.g.cells[s.y]
	n = min(n, s.cols-s.x)
	if row[s.x] == wideTail && s.x > 0 {
		row[s.x-1] = blankCell
		row[s.x] = blankCell
	}
	copy(row[s.x+n:], row[s.x:s.cols-n])
	clear(row[s.x : s.x+n])
	if row[s.cols-1] != wideTail && s.cols >= 2 && runeWidth(row[s.cols-1]) == 2 {
		row[s.cols-1] = blankCell // a wide character pushed half off the row
	}
}

func (s *screen) deleteChars(n int) {
	s.wrapNext = false
	row := s.g.cells[s.y]
	n = min(n, s.cols-s.x)
	if row[s.x] == wideTail && s.x > 0 {
		row[s.x-1] = blankCell
	}
	copy(row[s.x:], row[s.x+n:])
	clear(row[s.cols-n:])
	if row[s.x] == wideTail {
		row[s.x] = blankCell
	}
}

func (s *screen) alignment() {
	for y := range s.rows {
		for x := range s.cols {
			s.g.cells[y][x] = 'E'
		}
		s.g.cont[y] = false
	}
	s.top, s.bot = 0, s.rows-1
	s.x, s.y, s.wrapNext = 0, 0, false
}

// fullScreen says a full-screen program has the screen: an editor, a pager,
// a monitor. Its lines are not commands, and may hold a file's contents.
func (s *screen) fullScreen() bool { return s.alt != nil }

// commandLine reads the line under the cursor, with the rows it wrapped
// across, and up to above more lines over it (lines a bracketed paste put
// there). It returns how many of those were no longer on the screen.
func (s *screen) commandLine(above int) (string, int) {
	g := s.g
	start := s.y
	for start > 0 && g.cont[start] {
		start--
	}
	end := s.y
	for end+1 < s.rows && g.cont[end+1] {
		end++
	}
	lines := []string{s.text(start, end)}
	for range min(above, s.rows) {
		if start == 0 {
			break
		}
		end = start - 1
		start = end
		for start > 0 && g.cont[start] {
			start--
		}
		lines = append(lines, s.text(start, end))
	}
	missing := above - (len(lines) - 1)
	var b strings.Builder
	for i := len(lines) - 1; i >= 0; i-- {
		b.WriteString(lines[i])
		if i > 0 {
			b.WriteByte('\n')
		}
	}
	return b.String(), missing
}

// text is rows first to last as one line, without the blank cells after it.
func (s *screen) text(first, last int) string {
	var b strings.Builder
	for y := first; y <= last; y++ {
		for _, r := range s.g.cells[y] {
			switch r {
			case wideTail:
			case blankCell:
				b.WriteByte(' ')
			default:
				b.WriteRune(r)
			}
		}
	}
	return strings.TrimRight(b.String(), " ")
}

// runeWidth is how many cells a character takes, as xterm.js counts them for
// the characters a command line holds: none for marks, joiners and format
// characters, two for East Asian wide characters and emoji, else one.
func runeWidth(r rune) int {
	switch {
	case r < 0x20 || r >= 0x7f && r < 0xa0:
		return 0
	case r == 0xad || r >= 0x1160 && r <= 0x11ff || r == 0x200b:
		return 0
	case unicode.In(r, unicode.Mn, unicode.Me, unicode.Cf):
		return 0
	case wideRune(r):
		return 2
	}
	return 1
}

func wideRune(r rune) bool {
	return r >= 0x1100 && r <= 0x115f || r == 0x2329 || r == 0x232a ||
		r >= 0x2e80 && r <= 0xa4cf && r != 0x303f || r >= 0xac00 && r <= 0xd7a3 ||
		r >= 0xf900 && r <= 0xfaff || r >= 0xfe10 && r <= 0xfe19 || r >= 0xfe30 && r <= 0xfe6f ||
		r >= 0xff00 && r <= 0xff60 || r >= 0xffe0 && r <= 0xffe6 ||
		r >= 0x1f300 && r <= 0x1f64f || r >= 0x1f900 && r <= 0x1f9ff ||
		r >= 0x20000 && r <= 0x2fffd || r >= 0x30000 && r <= 0x3fffd
}
