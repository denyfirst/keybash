package terminalweb

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// screen is a model of what the person's terminal shows, built from the
// server's output alone, so that the line they typed can be read when they
// press Enter (ADR 0012). It does what the page's own terminal does, xterm.js
// 6.0.0, down to its oddities: a model that read a control in another way than
// the page would record something the person never saw, or miss what they did
// see. TestScreenShowsWhatThePageShows compares the two.
//
// Colours, titles, the clipboard and every other control that moves no text
// are read and dropped. Line drawing letters stay letters. It holds at most
// rows + historyRows rows of the width per buffer, whatever it is sent, and no
// control costs more than a look at each of its rows.
type screen struct {
	cols, rows int
	main, alt  *grid // alt is a full-screen program's, nil until one first comes; no rows are kept above it
	g          *grid // the buffer on show

	wrap, origin, insert, newline, back bool // the modes ?7, ?6, 4, 20 and ?45
	kept                                cell // cellKept while new characters are protected (DECSCA)
	joins                               int  // the width of the character just before, 0 after anything else

	paste bool       // the program asked for bracketed paste (?2004)
	asked func(bool) // told each time it asks or takes that back, outside full-screen programs

	in     typedAt
	parser parser

	spare []*row // rows out of use, to be used again
	moved []*row // room for a scroll's rows
	again []rune // room for a repeated character
}

// typedAt is where on the main buffer the line being typed is. Rows count from
// the screen's first; those that scrolled off it are below zero.
type typedAt struct {
	set       bool // there is one
	begun     bool // a key of it was sent
	from, low int  // the first row, and the lowest one written since
	enter     int  // the row the last Enter was pressed on, above from when none was
	prior     int  // the first row of lines this one may continue: an editor may go back to them
	above     bool // and did
	torn      bool // some of it was cut off, or pushed off the screen's end
	cleared   bool // its first row was erased; what is written next may be higher up
	lost      int  // rows a line given up took: an editor may count them where the screen never had them
}

// start begins a line on row y: where a prompt comes, and again where the first
// key finds the cursor. One that comes right below the last, with no output
// between them, or on a row of it, may be more of the same input. A Ctrl+C
// throws away what the server had yet to send, line ends too, and bash then goes
// back to a row above the one its line began on.
func (in *typedAt) start(y int) {
	next := typedAt{set: true, from: y, low: y, prior: y}
	if y <= in.low+1 {
		next.prior = min(in.prior, y) - in.lost
	}
	if in.set && !in.begun && in.above {
		next.from, next.above = min(in.from, y), true
	}
	next.enter = next.from - 1
	*in = next
}

func (in *typedAt) marks() [4]*int { return [4]*int{&in.from, &in.low, &in.enter, &in.prior} }

// historyRows is how many rows that scrolled off the main buffer are kept: as
// many as the tallest screen has, which may show them again when it grows.
const historyRows = 200

// scrollback is what the page's terminal keeps. Here only the count matters: a
// saved cursor stays with its row until that many have gone.
const scrollback = 10000

// cell is one character's place: the character, how wide it is, and whether
// DECSCA protects it. The zero cell is a blank one.
type cell uint32

const (
	cellRune cell = 1<<21 - 1
	cellNone cell = 1 << 21 // no width: the right half of a wide character, or a mark with nothing to stand on
	cellWide cell = 1 << 22
	cellKept cell = 1 << 23
)

// cellOf is a cell that shows c.
func cellOf(c rune) cell { return cell(c) & cellRune } // #nosec G115 -- a character has 21 bits, and the mask keeps no more.

func (c cell) char() rune { return rune(c & cellRune) }

func (c cell) width() int {
	switch {
	case c&cellNone != 0:
		return 0
	case c&cellWide != 0:
		return 2
	}
	return 1
}

func (c cell) withWidth(w int) cell {
	c &^= cellNone | cellWide
	switch w {
	case 0:
		c |= cellNone
	case 2:
		c |= cellWide
	}
	return c
}

// row is one row of cells. Those from used on are all rest, so filling or
// clearing a row costs nothing.
type row struct {
	cells []cell
	used  int
	rest  cell
	cont  bool // continues the row above: the text reached the last column and wrapped
	kept  bool // may hold protected cells
	wiped bool // everything that is not protected is blank
}

func newRow(cols int) *row { return &row{cells: make([]cell, cols)} }

// at is the cell at x; outside the row there is none, which has no width.
func (r *row) at(x int) cell {
	if x < 0 || x >= len(r.cells) {
		return cellNone
	}
	if x < r.used {
		return r.cells[x]
	}
	return r.rest
}

// open writes out the cells up to x, which so far were only the rest.
func (r *row) open(x int) {
	for ; r.used < x; r.used++ {
		r.cells[r.used] = r.rest
	}
}

func (r *row) put(x int, c cell) {
	if x < 0 || x >= len(r.cells) {
		return
	}
	r.open(x + 1)
	r.cells[x] = c
	r.kept, r.wiped = r.kept || c&cellKept != 0, false
}

// fill makes every cell c, or every one that is not protected.
func (r *row) fill(c cell, protect bool) {
	if protect && r.kept {
		if r.wiped && c == 0 {
			return
		}
		r.open(len(r.cells))
		for x, old := range r.cells {
			if old&cellKept == 0 {
				r.cells[x] = c
			}
		}
		r.wiped = c == 0
		return
	}
	r.used, r.rest, r.kept, r.wiped = 0, c, c&cellKept != 0, false
}

// erase blanks the cells from..to-1, and the halves of wide characters cut at
// either end.
func (r *row) erase(from, to int, protect bool) {
	if protect && r.kept {
		if r.at(from-1).width() == 2 && r.at(from-1)&cellKept == 0 {
			r.put(from-1, 0)
		}
		if to < len(r.cells) && r.at(to-1).width() == 2 && r.at(to)&cellKept == 0 {
			r.put(to, 0)
		}
		for x := from; x < min(to, len(r.cells)); x++ {
			if r.at(x) != 0 && r.at(x)&cellKept == 0 {
				r.put(x, 0)
			}
		}
		return
	}
	if r.at(from-1).width() == 2 {
		r.put(from-1, 0)
	}
	if to < len(r.cells) && r.at(to-1).width() == 2 {
		r.put(to, 0)
	}
	to = min(to, len(r.cells))
	if from >= to {
		return
	}
	if to == len(r.cells) || to >= r.used && r.rest == 0 {
		if r.rest != 0 {
			r.open(from)
		}
		r.used, r.rest = min(r.used, from), 0
		return
	}
	r.open(to)
	clear(r.cells[from:to])
}

// push moves the cells from x on right by n, with c coming in.
func (r *row) push(x, n int, c cell) {
	size := len(r.cells)
	x %= size
	if r.at(x-1).width() == 2 && x > 0 {
		r.put(x-1, c)
	}
	switch {
	case n >= size-x:
		r.open(x)
		r.used, r.rest = x, c
	case n > 0 && (x < r.used || c != r.rest):
		r.open(x)
		end := min(size, r.used+n)
		copy(r.cells[x+n:end], r.cells[x:end-n])
		for i := x; i < x+n; i++ {
			r.cells[i] = c
		}
		r.used = end
	}
	r.kept, r.wiped = r.kept || c&cellKept != 0, false
	if r.at(size-1).width() == 2 {
		r.put(size-1, c)
	}
}

// pull takes n cells out at x, with c coming in at the end.
func (r *row) pull(x, n int, c cell) {
	size := len(r.cells)
	x %= size
	switch {
	case n >= size-x:
		r.open(x)
		r.used, r.rest = x, c
	case x < r.used || c != r.rest:
		if c != r.rest {
			r.open(size)
		}
		r.open(x)
		kept := copy(r.cells[x:], r.cells[min(x+n, r.used):r.used])
		r.used = x + kept
		r.rest = c
	}
	r.kept, r.wiped = r.kept || c&cellKept != 0, false
	if x > 0 && r.at(x-1).width() == 2 {
		r.put(x-1, c)
	}
	if r.at(x).width() == 0 && r.at(x).char() == 0 {
		r.put(x, c)
	}
}

// resize cuts the row or adds blank cells, and says whether text was cut.
func (r *row) resize(cols int) (cut bool) {
	old := len(r.cells)
	switch {
	case cols < old:
		for x := cols; x < old && !cut; x++ {
			cut = r.at(x).char() != 0
			if x >= r.used {
				break
			}
		}
		r.cells, r.used = r.cells[:cols:cols], min(r.used, cols)
	case cols > old:
		if r.rest != 0 {
			r.open(old)
		}
		cells := make([]cell, cols)
		copy(cells, r.cells[:r.used])
		r.cells, r.rest = cells, 0
	}
	return cut
}

// grid is one buffer, with its own cursor, margins and tab stops.
type grid struct {
	rows     []*row // the rows that scrolled off, then the screen's
	hist     int    // how many scrolled off
	base     int    // how many the page's terminal has above its screen
	x, y     int    // x is the width itself once the last column is written
	top, bot int    // the scroll region, inclusive

	savedX, savedY int // savedY counts from the first row above the screen
	savedKept      cell

	tabs   []bool
	tabbed bool // the tab stops are not the usual ones
}

func (g *grid) line(y int) *row { return g.rows[g.hist+y] }

func newScreen(cols, rows int) *screen {
	cols, rows = max(cols, 2), max(rows, 1)
	s := &screen{cols: cols, rows: rows, wrap: true}
	s.main = s.newGrid()
	s.g = s.main
	s.parser.start()
	return s
}

func (s *screen) newGrid() *grid {
	g := &grid{rows: make([]*row, s.rows), bot: s.rows - 1, tabbed: true}
	for i := range g.rows {
		g.rows[i] = newRow(s.cols)
	}
	s.usualTabs(g)
	return g
}

func (s *screen) usualTabs(g *grid) {
	if !g.tabbed && len(g.tabs) > s.cols {
		return
	}
	if len(g.tabs) <= s.cols {
		g.tabs = make([]bool, s.cols+1)
	}
	for x := range g.tabs {
		g.tabs[x] = x%8 == 0 && x < s.cols
	}
	g.tabbed = false
}

// empty is a buffer as new. Its saved cursor stays when it is only left.
func (s *screen) empty(g *grid, saved bool) {
	s.forget(g)
	for _, r := range g.rows {
		r.fill(0, false)
		r.cont = false
	}
	g.base, g.x, g.y, g.top, g.bot = 0, 0, 0, 0, s.rows-1
	if saved {
		g.savedX, g.savedY, g.savedKept = 0, 0, 0
	}
	s.usualTabs(g)
}

// forget drops the rows that scrolled off.
func (s *screen) forget(g *grid) {
	if g.hist > 0 {
		s.spare = append(s.spare, g.rows[:g.hist]...)
		g.rows = append(g.rows[:0], g.rows[g.hist:]...)
		g.hist = 0
	}
}

func (s *screen) blankRow() *row {
	if n := len(s.spare); n > 0 {
		r := s.spare[n-1]
		s.spare = s.spare[:n-1]
		r.fill(0, false)
		r.cont = false
		return r
	}
	return newRow(s.cols)
}

// restart is ESC c: everything as at the start, but for line feed mode.
func (s *screen) restart() {
	s.wrap, s.origin, s.insert, s.back, s.kept, s.paste = true, false, false, false, 0, false
	s.g = s.main
	s.empty(s.main, true)
	if s.alt != nil {
		s.empty(s.alt, true)
	}
	for _, mark := range s.in.marks() {
		*mark = 0
	}
	s.in.cleared = true
}

// softReset is CSI ! p.
func (s *screen) softReset() {
	s.g.top, s.g.bot = 0, s.rows-1
	s.wrap, s.origin, s.insert, s.back, s.kept, s.paste = true, false, false, false, 0, false
	s.g.savedX, s.g.savedY, s.g.savedKept = 0, s.g.base, 0
}

// useAlt shows the buffer full-screen programs use, or the main one again.
// The other buffer is always empty when a program comes to it.
func (s *screen) useAlt(on bool) {
	switch {
	case on && s.g == s.main:
		if s.alt == nil {
			s.alt = s.newGrid()
		}
		s.alt.x, s.alt.y = s.main.x, s.main.y
		s.g = s.alt
	case !on && s.g != s.main:
		s.main.x, s.main.y = s.alt.x, s.alt.y
		s.g = s.main
		s.empty(s.alt, false)
	}
}

// fullScreen says a full-screen program has the screen: an editor, a pager,
// a monitor. Its lines are not commands, and may hold a file's contents.
func (s *screen) fullScreen() bool { return s.g != s.main }

// resize changes the size as the page's terminal does, but leaves wrapped
// lines above the cursor as they are: a shell redraws its own line after it.
func (s *screen) resize(cols, rows int) {
	cols, rows = max(cols, 2), max(rows, 1)
	if cols == s.cols && rows == s.rows {
		return
	}
	s.spare = nil
	for _, g := range []*grid{s.main, s.alt} {
		if g != nil {
			s.resizeGrid(g, cols, rows)
		}
	}
	s.cols, s.rows = cols, rows
}

func (s *screen) resizeGrid(g *grid, cols, rows int) {
	in := &typedAt{} // the line being typed is on the main buffer only
	if g == s.main {
		in = &s.in
	}
	for i, r := range g.rows {
		if y := i - g.hist; r.resize(cols) && in.set && y >= in.from && y <= in.low {
			in.torn = true
		}
	}
	if g == s.g || g == s.main {
		shift := 0 // how far the text moves down
		for n := s.rows; n < rows; n++ {
			// With the cursor on the last row, a row comes back at the top.
			if g.base == 0 || g.y+shift < n-1 {
				g.rows = append(g.rows, newRow(cols))
				continue
			}
			g.base--
			shift++
			if g.hist > 0 {
				g.hist--
			} else {
				g.rows = append([]*row{newRow(cols)}, g.rows...)
			}
		}
		if less := s.rows - rows; less > 0 {
			// Rows below the cursor go first, then those at the top.
			below := min(less, s.rows-1-g.y)
			for y := s.rows - below; y < s.rows; y++ {
				if in.set && y <= in.low && g.line(y).length() > 0 {
					in.torn = true
				}
			}
			g.rows = g.rows[:len(g.rows)-below]
			shift = below - less
			g.base = min(g.base-shift, scrollback)
			g.hist -= shift
		}
		most := historyRows
		if g != s.main {
			most, g.savedY, g.base = 0, max(g.savedY-g.base, 0), 0
		}
		if gone := g.hist - most; gone > 0 {
			g.rows, g.hist = append(g.rows[:0], g.rows[gone:]...), most
		}
		g.x, g.y = min(g.x, cols-1), g.y+shift
		g.savedX, g.top = min(g.savedX, cols-1), 0
		for _, mark := range in.marks() {
			*mark = min(*mark+shift, rows-1)
		}
		in.prior = in.from // what is drawn again now is not being typed
	} else {
		g.rows = g.rows[:min(len(g.rows), rows)]
		for len(g.rows) < rows {
			g.rows = append(g.rows, newRow(cols))
		}
	}
	g.bot = rows - 1
	s.resizeTabs(g, cols)
}

// resizeTabs sets the usual stops from the last one that is there on.
func (s *screen) resizeTabs(g *grid, cols int) {
	if len(g.tabs) <= cols {
		g.tabs = append(g.tabs, make([]bool, cols+1-len(g.tabs))...)
	}
	x := cols
	if !g.tabs[x] {
		for x--; x > 0 && !g.tabs[x]; x-- {
		}
	}
	for ; x < cols; x += 8 {
		g.tabs[x] = true
	}
	g.tabbed = true
}

// hold keeps the cursor on the screen, or in the scroll region in origin
// mode, and off the place after the last column unless most allows it.
func (s *screen) hold(most int) {
	g := s.g
	g.x = min(most, max(0, g.x))
	if s.origin {
		g.y = min(g.bot, max(g.top, g.y))
	} else {
		g.y = min(s.rows-1, max(0, g.y))
	}
}

func (s *screen) restrict() { s.hold(s.cols - 1) }

// place moves the cursor; in origin mode the row counts from the region.
func (s *screen) place(x, y int) {
	if s.origin {
		y += s.g.top
	}
	s.g.x, s.g.y = x, y
	s.restrict()
}

func (s *screen) move(dx, dy int) {
	s.restrict()
	s.place(s.g.x+dx, s.g.y+dy)
}

func (s *screen) moveUp(n int) {
	if room := s.g.y - s.g.top; room >= 0 {
		n = min(room, n)
	}
	s.move(0, -n)
}

func (s *screen) moveDown(n int) {
	if room := s.g.bot - s.g.y; room >= 0 {
		n = min(room, n)
	}
	s.move(0, n)
}

func (s *screen) save() {
	g := s.g
	g.savedX, g.savedY, g.savedKept = g.x, g.base+g.y, s.kept
}

func (s *screen) restore() {
	g := s.g
	g.x, g.y, s.kept = g.savedX, max(g.savedY-g.base, 0), g.savedKept
	s.restrict()
}

func (s *screen) lineFeed() {
	g := s.g
	if s.newline {
		g.x = 0
	}
	g.y++
	switch {
	case g.y == g.bot+1:
		g.y--
		s.scroll(1)
	case g.y >= s.rows:
		g.y = s.rows - 1
	default:
		g.line(g.y).cont = false
	}
	if g.x >= s.cols {
		g.x--
	}
}

func (s *screen) index() {
	s.restrict()
	g := s.g
	g.y++
	if g.y == g.bot+1 {
		g.y--
		s.scroll(1)
	}
	s.restrict()
}

func (s *screen) reverseIndex() {
	s.restrict()
	if g := s.g; g.y == g.top {
		s.down(g.top, g.bot, 1)
	} else {
		g.y--
		s.restrict()
	}
}

func (s *screen) backspace() {
	g := s.g
	if !s.back {
		s.restrict()
		if g.x > 0 {
			g.x--
		}
		return
	}
	s.hold(s.cols)
	if g.x > 0 {
		g.x--
	} else if g.y > g.top && g.y <= g.bot && g.line(g.y).cont {
		g.line(g.y).cont = false
		g.y--
		g.x = s.cols - 1
		if c := g.line(g.y).at(g.x); c.width() == 1 && c.char() == 0 {
			g.x-- // a wide character did not fit there
		}
	}
	s.restrict()
}

func (s *screen) tab() {
	g := s.g
	if g.x >= s.cols {
		return
	}
	for g.x++; g.x < s.cols && !g.tabs[g.x]; g.x++ {
	}
	g.x = min(g.x, s.cols-1)
}

func (s *screen) backTab() {
	g := s.g
	for g.x--; g.x > 0 && !g.tabs[g.x]; g.x-- {
	}
	g.x = max(g.x, 0)
}

func (s *screen) setTab(x int, on bool) {
	if g := s.g; x < len(g.tabs) {
		g.tabs[x], g.tabbed = on, true
	}
}

// scroll moves the scroll region up by n, with blank rows coming in. Rows
// that leave the top of the main buffer are kept.
func (s *screen) scroll(n int) {
	g := s.g
	if g != s.main || g.top > 0 {
		s.up(g.top, g.bot, n)
		return
	}
	for _, mark := range s.in.marks() {
		if *mark <= g.bot || g.bot == s.rows-1 {
			*mark -= n
		}
	}
	s.in.low = max(s.in.low, s.in.from)
	g.base = min(g.base+n, scrollback)
	n = min(n, g.bot+1+historyRows)
	grow := min(n, historyRows-g.hist)
	// The rows used again come from the top, the others are new.
	s.moved = append(s.moved[:0], g.rows[:n-grow]...)
	for _, r := range s.moved {
		r.fill(0, false)
		r.cont = false
	}
	for range grow {
		s.moved = append(s.moved, s.blankRow())
	}
	end := g.hist + g.bot + 1
	for range grow {
		g.rows = append(g.rows, nil)
	}
	copy(g.rows[end+grow:], g.rows[end:len(g.rows)-grow])
	copy(g.rows, g.rows[n-grow:end])
	copy(g.rows[end-(n-grow):], s.moved)
	g.hist += grow
}

// up moves rows first to last up by n, with blank ones coming in below.
func (s *screen) up(first, last, n int) {
	n = min(n, last-first+1)
	if n <= 0 {
		return
	}
	rows := s.g.rows[s.g.hist+first : s.g.hist+last+1]
	s.moved = append(s.moved[:0], rows[:n]...)
	copy(rows, rows[n:])
	s.settle(rows[len(rows)-n:])
	s.shift(first, last, -n)
}

// down moves rows first to last down by n, with blank ones coming in above.
func (s *screen) down(first, last, n int) {
	n = min(n, last-first+1)
	if n <= 0 {
		return
	}
	rows := s.g.rows[s.g.hist+first : s.g.hist+last+1]
	s.moved = append(s.moved[:0], rows[len(rows)-n:]...)
	copy(rows[n:], rows)
	s.settle(rows[:n])
	s.shift(first, last, n)
}

func (s *screen) settle(into []*row) {
	for i, r := range s.moved {
		r.fill(0, false)
		r.cont = false
		into[i] = r
	}
}

// shift moves the marks of the line being typed with rows first to last.
func (s *screen) shift(first, last, by int) {
	if s.g != s.main {
		return
	}
	for i, mark := range s.in.marks() {
		if *mark < first || *mark > last {
			continue
		}
		to := *mark + by
		if i < 2 && (to < first || to > last) {
			s.in.torn = true
		}
		*mark = min(max(to, first), last)
	}
}

// erased notes that the rows first to last are blank now.
func (s *screen) erased(first, last int) {
	if s.g == s.main && s.in.from >= first && s.in.from <= last {
		s.in.cleared = true
	}
}

// wrote notes that text came to the cursor's row.
func (s *screen) wrote() {
	in, y := &s.in, s.g.y
	if s.g != s.main || !in.set {
		return
	}
	if y < in.from && (in.cleared || y >= in.prior) {
		in.from, in.above = y, !in.cleared
	}
	in.cleared = false
	in.low = max(in.low, y)
}

func (s *screen) eraseLine(mode int, protect bool) {
	s.hold(s.cols)
	g := s.g
	r := g.line(g.y)
	switch mode {
	case 0:
		r.erase(g.x, s.cols, protect)
		if g.x == 0 {
			r.cont = false
		}
	case 1:
		r.erase(0, g.x+1, protect)
	case 2:
		r.erase(0, s.cols, protect)
		r.cont = false
	}
	if mode == 2 || mode == 0 && g.x == 0 {
		s.erased(g.y, g.y)
	}
}

func (s *screen) eraseDisplay(mode int, protect bool) {
	s.hold(s.cols)
	g := s.g
	whole := func(first, last int) {
		for y := first; y <= last; y++ {
			g.line(y).fill(0, protect)
			g.line(y).cont = false
		}
		s.erased(first, last)
	}
	switch mode {
	case 0:
		s.eraseLine(0, protect)
		whole(g.y+1, s.rows-1)
	case 1:
		g.line(g.y).erase(0, g.x+1, protect)
		g.line(g.y).cont = false
		// The page's terminal counts this row from the first it keeps.
		if y := g.y + 1 - g.base; g.x+1 >= s.cols && y >= -g.hist && y < s.rows {
			g.line(y).cont = false
		}
		whole(0, g.y-1)
	case 2:
		whole(0, s.rows-1)
	case 3:
		s.forget(g)
		g.base = 0
	}
}

func (s *screen) alignment() {
	s.place(0, 0)
	g, y := s.g, 0
	if g == s.main {
		y = g.y // from the region's first row in origin mode
	}
	for ; y < s.rows; y++ {
		g.line(y).fill('E'|s.kept, false)
		g.line(y).cont = false
	}
	s.place(0, 0)
}

// inRegion says the cursor is between the margins, where whole rows move.
func (s *screen) inRegion() bool { return s.g.y >= s.g.top && s.g.y <= s.g.bot }

// print shows text that came in one piece, all of it printable.
func (s *screen) print(run []rune) {
	g := s.g
	r := g.line(g.y)
	blank := s.kept
	if g.x > 0 && r.at(g.x-1).width() == 2 {
		r.put(g.x-1, blank)
	}
	s.wrote()
	for _, c := range run {
		w, joins := runeWidth(c), s.joins
		if w == 0 && joins > 0 {
			// A mark on the character before it. It takes no cell, so the model
			// leaves it out.
			x := g.x - 1
			if r.at(x).width() == 0 {
				x--
			}
			if over := r.at(x); over.char() == 0 {
				r.put(x, (cellOf(c) | blank).withWidth(joins))
			} else {
				r.put(x, over.withWidth(joins))
			}
			continue
		}
		s.joins = w
		if g.x+w > s.cols {
			if !s.wrap {
				g.x = s.cols - 1
				if w == 2 {
					continue
				}
			} else {
				for x := g.x; x < s.cols; x++ {
					r.put(x, blank)
				}
				s.wrapRow(1)
				r = g.line(g.y)
			}
		}
		if s.insert {
			r.push(g.x, w, blank)
			if r.at(s.cols-1).width() == 2 {
				r.put(s.cols-1, blank)
			}
		}
		r.put(g.x, (cellOf(c) | blank).withWidth(w))
		g.x++
		if w == 2 {
			r.put(g.x, blank|cellNone)
			g.x++
		}
	}
	if c := r.at(g.x); g.x < s.cols && c.width() == 0 && c.char() == 0 {
		r.put(g.x, blank)
	}
}

// wrapRow goes to the start of the next row, n times over, as text that
// reached the last column does. The rows it comes to continue the one above.
func (s *screen) wrapRow(n int) {
	g := s.g
	g.x = 0
	for ; n > 0 && g.y != g.bot && g.y < s.rows-1; n-- {
		g.y++
		g.line(g.y).cont = true
		s.wrote()
	}
	if n == 0 {
		return
	}
	if g.y == g.bot {
		s.scroll(n)
		for y := max(g.top, g.bot-n+1); y <= g.bot; y++ {
			g.line(y).cont = true
		}
		if g == s.main && g.top == 0 {
			for y := max(-g.hist, g.bot-n+1); y < 0; y++ {
				g.line(y).cont = true
			}
		}
	} else {
		g.line(g.y).cont = true // below the region, the last row again
	}
	s.wrote()
}

// repeat prints the character before the cursor n more times (REP).
func (s *screen) repeat(n int) {
	if s.joins == 0 {
		return
	}
	g := s.g
	c := g.line(g.y).at(g.x - s.joins).char()
	w := runeWidth(c)
	if c == 0 {
		return
	}
	if w == 0 {
		n = min(n, 2) // marks on the same character
	} else if !s.wrap {
		n = min(n, 2*s.cols)
	}
	if first := (max(s.cols-g.x, 0)) / max(w, 1); w > 0 && n > first {
		s.copies(c, first)
		n -= first
		// Whole rows of it, then the rest.
		each := s.cols / w
		if whole := (n - 1) / each; whole > 0 && s.wrap {
			r, from := g.line(g.y), g.y
			for x := g.x; x < s.cols; x++ {
				r.put(x, s.kept)
			}
			s.wrapRow(whole)
			s.rowsOf(c, w, whole, from)
			g.x = each * w
			n -= whole * each
		}
	}
	s.copies(c, n)
}

func (s *screen) copies(c rune, n int) {
	if n <= 0 {
		return
	}
	s.again = s.again[:0]
	for range n {
		s.again = append(s.again, c)
	}
	s.print(s.again)
}

// rowsOf fills the n rows that text wrapped to with one character, as many of
// them as are left. It came from the row from, as the rows were before it.
func (s *screen) rowsOf(c rune, w, n, from int) {
	g := s.g
	first := g.y - n + 1
	switch {
	case from > g.bot: // below the region nothing scrolls
		first = min(from+1, g.y)
	case from < g.top:
		first = from + 1
	case g == s.main && g.top == 0:
		first = max(first, -g.hist)
	default:
		first = max(first, g.top)
	}
	one := (cellOf(c) | s.kept).withWidth(w)
	var like *row
	for y := g.y; y >= first; y-- {
		r := g.line(y)
		if w == 1 {
			r.fill(one, false)
			continue
		}
		if like == nil {
			for x := 0; x+1 < s.cols; x += 2 {
				r.put(x, one)
				r.put(x+1, s.kept|cellNone)
			}
			if s.cols%2 == 1 {
				r.put(s.cols-1, s.kept)
			}
			like = r
			continue
		}
		copy(r.cells, like.cells)
		r.used, r.kept, r.wiped = like.used, like.kept, false
	}
}

// What is read back.

// logical is the first and the last row of the line that row y is part of.
func (s *screen) logical(y int) (first, last int) {
	g := s.main
	y = min(max(y, -g.hist), s.rows-1)
	for first = y; first > -g.hist && g.line(first).cont; first-- {
	}
	for last = y; last+1 < s.rows && g.line(last+1).cont; last++ {
	}
	return first, last
}

// typed is what the screen shows of the line being typed, which ends on row
// end: every line of it when it may have several, else the one it ends on, with
// the one it began on when output came between and they are now apart. hidden
// counts its rows that are no longer kept.
func (s *screen) typed(several bool, end int) (text string, hidden int, apart bool) {
	in := &s.in
	first, last := s.logical(end)
	from, to := s.logical(in.from)
	if several {
		var lines []string
		_, low := s.logical(in.low)
		for y := min(from, first); y <= max(last, low); {
			_, to := s.logical(y)
			if line := s.text(y, to); line != "" {
				lines = append(lines, line)
			}
			y = to + 1
		}
		return strings.Join(lines, "\n"), max(0, -s.main.hist-in.from), false
	}
	line := s.text(first, last)
	if from == first {
		return line, 0, false
	}
	// A shell that lists what a word may become draws its line again below.
	if began := s.text(from, to); !strings.HasPrefix(line, began) {
		return began + "\n" + line, 0, true
	}
	in.from = first
	return line, 0, false
}

// ends are the last row to read from a long line's beginning, and the first one
// from its end. The rows between them hold nothing that cutLine keeps, and are
// left out: a line may fill every row there is, and many Enters may ask for it.
func (s *screen) ends(first, last int) (head, tail int) {
	full := s.cols - 1 // the least a full row holds, with a wide character that did not fit
	return first + MaxCommandBytes/full, last - MaxCommandBytes/4/full - 1
}

// before is the line under the cursor, up to the cursor. A long one lacks rows
// from its middle.
func (s *screen) before() string {
	g := s.main
	first, _ := s.logical(g.y)
	head, tail := s.ends(first, g.y)
	var b strings.Builder
	for y := first; y <= g.y; y++ {
		if y > head {
			y = max(y, tail)
		}
		s.cellsOf(y, 0, func(c cell) bool { b.WriteRune(shown(c)); return true })
	}
	return b.String()
}

// follows says the cursor stands right after text, which began at column on
// the line's first row, or anywhere when column is -1.
func (s *screen) follows(column int, text []rune) bool {
	g := s.main
	y, x := s.in.from, column
	if column < 0 {
		// Back from the cursor by as many cells as the text takes.
		y, x = g.y, min(g.x, s.cols)
		for i := len(text) - 1; i >= 0; i-- {
			w := runeWidth(text[i])
			if x == s.cols && w == 1 && text[i] != ' ' && g.line(y).at(x-1).char() == 0 {
				x-- // a wide character did not fit there
			}
			if x -= w; x < 0 {
				if y--; y < -g.hist {
					return false
				}
				x = s.cols - w
				if w == 1 && text[i] != ' ' && g.line(y).at(x).char() == 0 {
					x--
				}
			}
		}
	}
	if y < -g.hist || y > g.y {
		return false
	}
	at := 0
	for ; y <= g.y && at >= 0; y++ {
		s.cellsOf(y, x, func(c cell) bool {
			r := c.char()
			if r == 0 {
				r = ' '
			}
			if at == len(text) || text[at] != r {
				at = -1
				return false
			}
			at++
			return true
		})
		x = 0
	}
	return at == len(text)
}

// cellsOf goes over the characters of row y from column x on, up to the
// cursor on the cursor's row. It leaves out the right halves of wide ones, and
// the last cell of a full row that one did not fit into.
func (s *screen) cellsOf(y, x int, each func(cell) bool) {
	g := s.main
	end := s.cols
	if y == g.y {
		end = min(g.x, end)
	} else if c := g.line(y).at(end - 1); c.char() == 0 && c.width() == 1 && g.line(y+1).at(0).width() == 2 {
		end--
	}
	for ; x < end; x++ {
		if c := g.line(y).at(x); (c.char() != 0 || c.width() != 0) && !each(c) {
			return
		}
	}
}

// blank says the row shows nothing but spaces.
func (r *row) blank() bool {
	for x := range r.length() {
		if c := r.at(x).char(); c != 0 && c != ' ' {
			return false
		}
	}
	return true
}

// length is how many cells of the row are up to its last character.
func (r *row) length() int {
	if r.rest.char() != 0 {
		return len(r.cells)
	}
	for x := r.used; x > 0; x-- {
		if c := r.cells[x-1]; c.char() != 0 {
			return min(x-1+max(c.width(), 1), len(r.cells))
		}
	}
	return 0
}

// text is the main buffer's rows first to last as one line, up to the last
// character. A long one lacks rows from its middle.
func (s *screen) text(first, last int) string {
	for last > first && s.main.line(last).blank() {
		last--
	}
	head, tail := s.ends(first, last)
	var b strings.Builder
	for y := first; y <= last; y++ {
		if y > head {
			y = max(y, tail)
		}
		r := s.main.line(y)
		end := r.length()
		if y < last {
			end = len(r.cells)
		}
		for x := 0; x < end; {
			c := r.at(x)
			b.WriteRune(shown(c))
			x += max(c.width(), 1)
		}
	}
	return strings.TrimRight(b.String(), " ")
}

// shown is a cell's character as the record writes it: one that a page would
// not show as a character of its own, such as a direction isolate, becomes
// U+FFFD, so that the record shows there was something.
func shown(c cell) rune {
	switch r := c.char(); {
	case r == 0:
		return ' '
	case c.width() == 0:
		return utf8.RuneError
	default:
		return plain(r)
	}
}

func plain(r rune) rune {
	if unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
		return utf8.RuneError
	}
	return r
}
