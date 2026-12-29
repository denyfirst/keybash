package terminalweb

import (
	"sort"
	"unicode/utf8"
)

// How the server's bytes become text and controls, as the page's terminal
// reads them: bytes that are no UTF-8 are dropped, an ESC ends whatever was
// begun, and a control string ends at any ESC, at CAN, SUB or ST, and an
// operating system command at BEL too.

const (
	stGround     = iota
	stEscape     // after ESC
	stEscInter   // after ESC and an intermediate byte
	stCSI        // after CSI, before anything else
	stCSIParam   // in its parameters
	stCSIInter   // after its intermediate byte
	stCSIIgnore  // malformed: nothing happens at its end
	stOSC        // a title, a colour, the clipboard: dropped
	stString     // SOS, PM and APC: dropped
	stDCS        // a device control string's own head
	stDCSParam   // in its parameters
	stDCSInter   // after its intermediate byte
	stDCSIgnore  // malformed
	stDCSPassing // its text: dropped
)

// parser is what a control sequence holds until it ends.
type parser struct {
	state   uint8
	collect uint32 // the marks and intermediate bytes, the last lowest
	run     []rune
	begun   [4]byte // a character's bytes that came at the end of a frame

	n        int // parameters, the first always there
	param    [32]int
	subs     int // values after a colon, and which parameter they belong to
	sub      [32]int
	from, to [32]int
	inSub    bool // digits go to the last value after a colon
	full     bool // more parameters than are kept
	subFull  bool
}

const maxParam = 0x7fffffff

func (p *parser) start() {
	p.collect, p.n, p.subs, p.inSub, p.full, p.subFull = 0, 0, 0, false, false, false
	p.next()
}

// next begins another parameter.
func (p *parser) next() {
	p.inSub = false
	if p.n == len(p.param) {
		p.full = true
		return
	}
	p.param[p.n], p.from[p.n], p.to[p.n] = 0, p.subs, p.subs
	p.n++
}

func (p *parser) nextSub() {
	p.inSub = true
	if p.full || p.subs == len(p.sub) {
		p.subFull = true
		return
	}
	p.sub[p.subs] = -1
	p.subs++
	p.to[p.n-1]++
}

func (p *parser) digit(d int) {
	at := &p.param[p.n-1]
	if p.inSub {
		if p.subs == 0 {
			return
		}
		at = &p.sub[p.subs-1]
	}
	if p.full || p.inSub && p.subFull {
		return
	}
	*at = min(max(*at, 0)*10+d, maxParam)
}

// count is parameter i, or 1 when it is missing or zero.
func (p *parser) count(i int) int {
	if i >= p.n || p.param[i] == 0 {
		return 1
	}
	return p.param[i]
}

// write takes the server's output, which may end in the middle of a character
// or a control sequence.
func (s *screen) write(data []byte) {
	s.decode(data)
	run := s.parser.run
	for i := 0; i < len(run); i++ {
		r := run[i]
		if s.parser.state == stGround && printable(r) {
			end := i + 1
			for end < len(run) && printable(run[end]) {
				end++
			}
			s.print(run[i:end])
			i = end - 1
			continue
		}
		s.step(r)
	}
}

func printable(r rune) bool { return r >= 0x20 && r < 0x7f || r >= 0xa0 }

// decode reads the characters into run. It drops what the page's terminal
// drops: bytes that are no UTF-8, and a byte order mark. A character cut by
// the end of a frame is put together with the next one, but for the one the
// page loses: when the byte 0x80 is among those that came before the cut, it
// forgets it and what follows (interim, xterm.js 6.0.0).
func (s *screen) decode(data []byte) {
	p := &s.parser
	p.run = p.run[:0]
	if lead := p.begun[0]; lead != 0 && len(data) > 0 {
		size := sequence(lead)
		have := 1
		for have < size && p.begun[have]&0x3f != 0 {
			have++
		}
		for have < size {
			if len(data) == 0 {
				return
			}
			if data[0]&0xc0 != 0x80 {
				have = -1
				break
			}
			p.begun[have] = data[0]
			data = data[1:]
			have++
		}
		if have == size {
			r := assemble(p.begun[:size])
			if r >= 0 {
				p.run = append(p.run, r)
			} else if size == 2 {
				data = append([]byte{p.begun[1]}, data...)
			}
		}
		p.begun = [4]byte{}
	}
	for i := 0; i < len(data); {
		b := data[i]
		if b < utf8.RuneSelf {
			p.run = append(p.run, rune(b))
			i++
			continue
		}
		size := sequence(b)
		i++
		if size == 0 {
			continue
		}
		begin, end := i-1, i
		for end < len(data) && end-begin < size && data[end]&0xc0 == 0x80 {
			end++
		}
		if end-begin < size {
			if end == len(data) {
				copy(p.begun[:], data[begin:end])
				return
			}
			i = end
			continue
		}
		r := assemble(data[begin:end])
		if r >= 0 {
			p.run = append(p.run, r)
		} else if size == 2 {
			continue // the second byte is looked at again, and dropped
		}
		i = end
	}
}

// sequence is how many bytes a character that begins with b has, 0 when none
// begins so.
func sequence(b byte) int {
	switch {
	case b&0xe0 == 0xc0:
		return 2
	case b&0xf0 == 0xe0:
		return 3
	case b&0xf8 == 0xf0:
		return 4
	}
	return 0
}

// assemble is the character of a whole sequence, or -1 for one that UTF-8 does
// not have, or that is dropped.
func assemble(b []byte) rune {
	r, least := rune(b[0]&0x1f), rune(0x80)
	switch len(b) {
	case 3:
		r, least = rune(b[0]&0x0f), 0x800
	case 4:
		r, least = rune(b[0]&0x07), 0x10000
	}
	for _, c := range b[1:] {
		r = r<<6 | rune(c&0x3f)
	}
	if r < least || r >= 0xd800 && r <= 0xdfff || r == 0xfeff || r > 0x10ffff {
		return -1
	}
	return r
}

// step takes one character that is not text on the screen, or not known to be.
func (s *screen) step(r rune) {
	p := &s.parser
	switch {
	case r == 0x18 || r == 0x1a: // CAN and SUB end whatever was begun
		p.state, s.joins = stGround, 0
		return
	case r == 0x1b:
		if p.state == stOSC || p.state == stDCSPassing {
			s.joins = 0
		}
		p.start()
		p.state = stEscape
		return
	case r >= 0x80 && r < 0xa0:
		s.c1(r)
		return
	case r < 0x20:
		switch {
		case p.state == stOSC && r == 0x07:
			p.state, s.joins = stGround, 0
		case p.state < stOSC:
			s.control(r)
			s.joins = 0
		}
		return
	case r == 0x7f:
		return
	case r >= 0xa0:
		switch p.state {
		case stOSC, stDCSPassing, stCSIIgnore, stDCSIgnore:
		default:
			p.state = stGround // a sequence cut short; the character is dropped
		}
		return
	}
	b := byte(r)
	switch p.state {
	case stEscape:
		s.escape(b)
	case stEscInter:
		if b < 0x30 {
			p.gather(b)
			return
		}
		p.state, s.joins = stGround, 0
		if p.collect == '#' && b == '8' {
			s.alignment()
		}
	case stCSI, stCSIParam:
		switch {
		case b < 0x30:
			p.gather(b)
			p.state = stCSIInter
		case b < 0x3c:
			p.state = stCSIParam
			switch b {
			case ';':
				p.next()
			case ':':
				p.nextSub()
			default:
				p.digit(int(b - '0'))
			}
		case b < 0x40:
			if p.state == stCSIParam {
				p.state = stCSIIgnore
				return
			}
			p.gather(b)
			p.state = stCSIParam
		default:
			s.csi(b)
		}
	case stCSIInter:
		switch {
		case b < 0x30:
			p.gather(b)
		case b < 0x40:
			p.state = stCSIIgnore
		default:
			s.csi(b)
		}
	case stCSIIgnore:
		if b >= 0x40 {
			p.state = stGround
		}
	case stDCS, stDCSParam:
		switch {
		case b < 0x30:
			p.state = stDCSInter
		case b < 0x3c || b < 0x40 && p.state == stDCS:
			p.state = stDCSParam
		case b < 0x40:
			p.state = stDCSIgnore
		default:
			p.state = stDCSPassing
		}
	case stDCSInter:
		if b >= 0x40 {
			p.state = stDCSPassing
		} else if b >= 0x30 {
			p.state = stDCSIgnore
		}
	}
}

func (p *parser) gather(b byte) { p.collect = p.collect<<8 | uint32(b) }

// c1 takes the controls 0x80 to 0x9f, which end or begin a sequence wherever
// they come.
func (s *screen) c1(r rune) {
	p := &s.parser
	switch r {
	case 0x9b:
		p.start()
		p.state = stCSI
	case 0x90:
		p.start()
		p.state = stDCS
	case 0x9d:
		p.state = stOSC
	case 0x98, 0x9e, 0x9f:
		p.state = stString
	case 0x9c:
		if p.state == stOSC || p.state == stDCSPassing {
			s.joins = 0
		}
		p.state = stGround
	default:
		p.state, s.joins = stGround, 0
		switch r {
		case 0x84:
			s.index()
		case 0x85:
			s.g.x = 0
			s.index()
		case 0x88:
			s.setTab(s.g.x, true)
		}
	}
}

func (s *screen) control(r rune) {
	switch r {
	case 0x08:
		s.backspace()
	case 0x09:
		s.tab()
	case 0x0a, 0x0b, 0x0c:
		s.lineFeed()
	case 0x0d:
		s.g.x = 0
	}
}

func (s *screen) escape(b byte) {
	p := &s.parser
	switch b {
	case '[':
		p.start()
		p.state = stCSI
		return
	case ']':
		p.state = stOSC
		return
	case 'P':
		p.start()
		p.state = stDCS
		return
	case 'X', '^', '_':
		p.state = stString
		return
	}
	if b < 0x30 {
		p.gather(b)
		p.state = stEscInter
		return
	}
	p.state, s.joins = stGround, 0
	switch b {
	case '7':
		s.save()
	case '8':
		s.restore()
	case 'D':
		s.index()
	case 'E':
		s.g.x = 0
		s.index()
	case 'H':
		s.setTab(s.g.x, true)
	case 'M':
		s.reverseIndex()
	case 'c':
		s.restart()
	}
}

// The marks and intermediate bytes that make a final byte another control.
const (
	question = uint32('?') << 8
	blankKey = uint32(' ') << 8
	quote    = uint32('\'') << 8
	doubled  = uint32('"') << 8
	bang     = uint32('!') << 8
)

func (s *screen) csi(final byte) {
	p, g := &s.parser, s.g
	p.state = stGround
	defer func() { s.joins = 0 }()
	n := p.count(0)
	switch p.collect<<8 | uint32(final) {
	case '@':
		s.restrict()
		g.line(g.y).push(g.x, n, 0)
	case 'A':
		s.moveUp(n)
	case 'B':
		s.moveDown(n)
	case 'C', 'a':
		s.move(n, 0)
	case 'D':
		s.move(-n, 0)
	case 'E':
		s.moveDown(n)
		g.x = 0
	case 'F':
		s.moveUp(n)
		g.x = 0
	case 'G', '`':
		s.place(n-1, g.y)
	case 'H', 'f':
		s.place(p.count(1)-1, n-1)
	case 'd':
		s.place(g.x, n-1)
	case 'e':
		s.move(0, n)
	case 'I':
		for range min(n, s.cols) {
			s.tab()
		}
	case 'Z':
		if g.x < s.cols {
			for range min(n, s.cols) {
				s.backTab()
			}
		}
	case 'J':
		s.eraseDisplay(p.param[0], false)
	case question | 'J':
		s.eraseDisplay(p.param[0], true)
	case 'K':
		s.eraseLine(p.param[0], false)
	case question | 'K':
		s.eraseLine(p.param[0], true)
	case 'L':
		if s.restrict(); s.inRegion() {
			s.down(g.y, g.bot, n)
			g.x = 0
		}
	case 'M':
		if s.restrict(); s.inRegion() {
			s.up(g.y, g.bot, n)
			g.x = 0
		}
	case 'P':
		s.restrict()
		g.line(g.y).pull(g.x, n, 0)
	case 'X':
		s.restrict()
		g.line(g.y).erase(g.x, g.x+n, false)
	case 'S':
		s.up(g.top, g.bot, n)
	case 'T':
		s.down(g.top, g.bot, n)
	case blankKey | '@':
		s.columns(func(r *row) { r.pull(0, n, 0) })
	case blankKey | 'A':
		s.columns(func(r *row) { r.push(0, n, 0) })
	case quote | '}':
		s.columns(func(r *row) { r.push(g.x, n, 0) })
	case quote | '~':
		s.columns(func(r *row) { r.pull(g.x, n, 0) })
	case 'b':
		s.repeat(n)
	case 'g':
		switch p.param[0] {
		case 0:
			s.setTab(g.x, false)
		case 3:
			clear(g.tabs)
			g.tabbed = true
		}
	case 'h', 'l':
		for _, mode := range p.param[:p.n] {
			switch mode {
			case 4:
				s.insert = final == 'h'
			case 20:
				s.newline = final == 'h'
			}
		}
	case question | 'h', question | 'l':
		for _, mode := range p.param[:p.n] {
			s.privateMode(mode, final == 'h')
		}
	case 'm':
		s.attributes()
	case doubled | 'q':
		switch p.param[0] {
		case 1:
			s.kept = cellKept
		case 0, 2:
			s.kept = 0
		}
	case bang | 'p':
		s.softReset()
	case 'r':
		top, bot := n, s.rows
		if p.n >= 2 && p.param[1] > 0 {
			bot = min(p.param[1], s.rows)
		}
		if bot > top {
			g.top, g.bot = top-1, bot-1
			s.place(0, 0)
		}
	case 's':
		s.save()
	case 'u':
		s.restore()
	}
}

// columns works on each row between the margins, when the cursor is there.
func (s *screen) columns(change func(*row)) {
	if !s.inRegion() {
		return
	}
	for y := s.g.top; y <= s.g.bot; y++ {
		r := s.g.line(y)
		change(r)
		r.cont = false
	}
}

func (s *screen) privateMode(mode int, on bool) {
	switch mode {
	case 6:
		s.origin = on
		s.place(0, 0)
	case 7:
		s.wrap = on
	case 45:
		s.back = on
	case 47, 1047:
		s.useAlt(on)
	case 1048:
		if on {
			s.save()
		} else {
			s.restore()
		}
	case 1049:
		if on {
			s.save()
			s.useAlt(true)
		} else {
			s.useAlt(false)
			s.restore()
		}
	case 2004:
		s.paste = on
		if s.asked != nil && !s.fullScreen() {
			s.asked(on)
		}
	}
}

// attributes reads colours and styles for the one thing in them that matters
// here: 0 ends DECSCA's protection too.
func (s *screen) attributes() {
	p := &s.parser
	for i := 0; i < p.n; i++ {
		switch p.param[i] {
		case 0:
			s.kept = 0
		case 38, 48, 58:
			i += p.colour(i)
		}
	}
}

// colour is how many parameters after i belong to its colour.
func (p *parser) colour(i int) int {
	var got [6]int
	space, more := 0, 0
	for {
		got[more+space] = p.param[i+more]
		if from, to := p.from[i+more], p.to[i+more]; to > from {
			return more // the rest came after colons
		}
		if got[1] == 5 && more+space >= 2 || got[1] == 2 && more+space >= 5 {
			return more
		}
		if got[1] != 0 {
			space = 1
		}
		more++
		if i+more >= p.n || more+space >= len(got) {
			return more
		}
	}
}

// runeWidth is how many cells the page's terminal gives a character: Unicode 6
// as xterm.js has it, so a newer emoji takes one.
func runeWidth(r rune) int {
	switch {
	case r < 0x20 || r >= 0x7f && r < 0xa0:
		return 0
	case r < 0x300:
		return 1
	case inRanges(r, noWidth):
		return 0
	case inRanges(r, twoWide):
		return 2
	}
	return 1
}

// inRanges looks r up among pairs of first and last characters, in order.
func inRanges(r rune, pairs []rune) bool {
	i := sort.Search(len(pairs)/2, func(i int) bool { return pairs[2*i+1] >= r })
	return 2*i < len(pairs) && pairs[2*i] <= r
}

var twoWide = []rune{
	0x1100, 0x115f, 0x2329, 0x232a, 0x2e80, 0x303e, 0x3040, 0xa4cf, 0xac00, 0xd7a3, 0xf900, 0xfaff,
	0xfe10, 0xfe19, 0xfe30, 0xfe6f, 0xff00, 0xff60, 0xffe0, 0xffe6, 0x20000, 0x2fffd, 0x30000, 0x3fffd,
}

// noWidth are the marks that take no cell of their own.
var noWidth = []rune{
	0x0300, 0x036f, 0x0483, 0x0486, 0x0488, 0x0489, 0x0591, 0x05bd, 0x05bf, 0x05bf, 0x05c1, 0x05c2,
	0x05c4, 0x05c5, 0x05c7, 0x05c7, 0x0600, 0x0603, 0x0610, 0x0615, 0x064b, 0x065e, 0x0670, 0x0670,
	0x06d6, 0x06e4, 0x06e7, 0x06e8, 0x06ea, 0x06ed, 0x070f, 0x070f, 0x0711, 0x0711, 0x0730, 0x074a,
	0x07a6, 0x07b0, 0x07eb, 0x07f3, 0x0901, 0x0902, 0x093c, 0x093c, 0x0941, 0x0948, 0x094d, 0x094d,
	0x0951, 0x0954, 0x0962, 0x0963, 0x0981, 0x0981, 0x09bc, 0x09bc, 0x09c1, 0x09c4, 0x09cd, 0x09cd,
	0x09e2, 0x09e3, 0x0a01, 0x0a02, 0x0a3c, 0x0a3c, 0x0a41, 0x0a42, 0x0a47, 0x0a48, 0x0a4b, 0x0a4d,
	0x0a70, 0x0a71, 0x0a81, 0x0a82, 0x0abc, 0x0abc, 0x0ac1, 0x0ac5, 0x0ac7, 0x0ac8, 0x0acd, 0x0acd,
	0x0ae2, 0x0ae3, 0x0b01, 0x0b01, 0x0b3c, 0x0b3c, 0x0b3f, 0x0b3f, 0x0b41, 0x0b43, 0x0b4d, 0x0b4d,
	0x0b56, 0x0b56, 0x0b82, 0x0b82, 0x0bc0, 0x0bc0, 0x0bcd, 0x0bcd, 0x0c3e, 0x0c40, 0x0c46, 0x0c48,
	0x0c4a, 0x0c4d, 0x0c55, 0x0c56, 0x0cbc, 0x0cbc, 0x0cbf, 0x0cbf, 0x0cc6, 0x0cc6, 0x0ccc, 0x0ccd,
	0x0ce2, 0x0ce3, 0x0d41, 0x0d43, 0x0d4d, 0x0d4d, 0x0dca, 0x0dca, 0x0dd2, 0x0dd4, 0x0dd6, 0x0dd6,
	0x0e31, 0x0e31, 0x0e34, 0x0e3a, 0x0e47, 0x0e4e, 0x0eb1, 0x0eb1, 0x0eb4, 0x0eb9, 0x0ebb, 0x0ebc,
	0x0ec8, 0x0ecd, 0x0f18, 0x0f19, 0x0f35, 0x0f35, 0x0f37, 0x0f37, 0x0f39, 0x0f39, 0x0f71, 0x0f7e,
	0x0f80, 0x0f84, 0x0f86, 0x0f87, 0x0f90, 0x0f97, 0x0f99, 0x0fbc, 0x0fc6, 0x0fc6, 0x102d, 0x1030,
	0x1032, 0x1032, 0x1036, 0x1037, 0x1039, 0x1039, 0x1058, 0x1059, 0x1160, 0x11ff, 0x135f, 0x135f,
	0x1712, 0x1714, 0x1732, 0x1734, 0x1752, 0x1753, 0x1772, 0x1773, 0x17b4, 0x17b5, 0x17b7, 0x17bd,
	0x17c6, 0x17c6, 0x17c9, 0x17d3, 0x17dd, 0x17dd, 0x180b, 0x180d, 0x18a9, 0x18a9, 0x1920, 0x1922,
	0x1927, 0x1928, 0x1932, 0x1932, 0x1939, 0x193b, 0x1a17, 0x1a18, 0x1b00, 0x1b03, 0x1b34, 0x1b34,
	0x1b36, 0x1b3a, 0x1b3c, 0x1b3c, 0x1b42, 0x1b42, 0x1b6b, 0x1b73, 0x1dc0, 0x1dca, 0x1dfe, 0x1dff,
	0x200b, 0x200f, 0x202a, 0x202e, 0x2060, 0x2063, 0x206a, 0x206f, 0x20d0, 0x20ef, 0x302a, 0x302f,
	0x3099, 0x309a, 0xa806, 0xa806, 0xa80b, 0xa80b, 0xa825, 0xa826, 0xfb1e, 0xfb1e, 0xfe00, 0xfe0f,
	0xfe20, 0xfe23, 0xfeff, 0xfeff, 0xfff9, 0xfffb, 0x10a01, 0x10a03, 0x10a05, 0x10a06, 0x10a0c, 0x10a0f,
	0x10a38, 0x10a3a, 0x10a3f, 0x10a3f, 0x1d167, 0x1d169, 0x1d173, 0x1d182, 0x1d185, 0x1d18b, 0x1d1aa, 0x1d1ad,
	0x1d242, 0x1d244, 0xe0001, 0xe0001, 0xe0020, 0xe007f, 0xe0100, 0xe01ef,
}
