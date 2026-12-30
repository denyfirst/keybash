package terminalweb

import (
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// MaxCommandBytes bounds one recorded command line; a longer one is cut in
// its middle and says so.
const MaxCommandBytes = 4096

// CommandNote is what the activity record gets for one Enter (ADR 0012).
type CommandNote struct {
	// Line is what the screen showed when Enter was pressed: the line under
	// the cursor, or every line since the input began when it may have more
	// than one, one per line. Nothing typed that the screen did not show is in
	// it.
	Line string
	// Hidden counts lines of the input that are not in Line: rows no longer
	// kept, and lines of a paste the screen never showed.
	Hidden int
	// Cut says the line was longer than MaxCommandBytes.
	Cut bool
	// Unsure says the line may not be whole: the screen had not yet shown what
	// was typed, or other output came between.
	Unsure bool
	// Late says the line was read when the shell took it, not before: it ran
	// without an Enter Keybash knew, or as something else than was recorded.
	Late bool
	// FullScreen and Blank, without a Line, count Enters whose line is not
	// recorded: in a full-screen program (an editor, a pager), and where the
	// screen showed nothing at all.
	FullScreen, Blank int
	// Pasted, at the end only, counts lines a paste ended that no Enter followed.
	Pasted int
}

// A CommandObserver writes a note to the activity record. An error ends the
// session, and an Enter not yet sent never reaches the server. It is called
// for one note at a time.
type CommandObserver func(CommandNote) error

// How long an Enter waits for the screen to show what was typed before it:
// until it does, and a short quiet after, or as long as the server's echo
// takes; at most half as long again, within these bounds.
const (
	commandSettle  = 15 * time.Millisecond
	commandLongest = 300 * time.Millisecond
	commandSlowest = time.Second
)

// CommandStream is a terminal stream that records each command line before
// its Enter reaches the server. It reads the server's output into a model
// of the screen; on Enter it waits briefly for the echo, reads the line the
// person typed, and has it recorded. If that fails the Enter is never sent and
// the session ends as "unrecorded".
//
// It records what the screen showed, so input the server hides (a password
// at a prompt) is never in it. A shell that says when it takes a line, as bash
// and zsh do by ending bracketed paste, is held to what was recorded: a line
// that differs, or that no Enter ran, is recorded then. It is a record of what
// was typed at a prompt, not of everything that ran: see ADR 0012 for what it
// cannot see.
type CommandStream struct {
	Stream
	observe CommandObserver

	mu      sync.Mutex
	screen  *screen
	output  chan struct{} // a token after each output read
	closed  chan struct{}
	once    sync.Once
	quietAt time.Time // when the screen last changed
	sentAt  time.Time // when input was last sent
	echo    bool      // input was sent and nothing came back yet
	asked   time.Time // when a key was sent whose echo is being timed
	echoes  [8]time.Duration
	timed   int // how many echoes were timed

	typing input  // the line being typed, since the last Enter
	prompt string // the shell's, as last seen
	taken  int    // how many lines the shell may take without an Enter, for the keys sent
	stop   bool   // the last key was one that gives a line up (^C, ^Z, ^\, ^D)
	enters []entered
	late   []CommandNote // lines the shell took that were not recorded so
	full   int           // Enters in full-screen programs not yet recorded
	blank  int           // Enters where the screen showed nothing, not yet recorded

	writing sync.Mutex // one note at a time
	failed  atomic.Bool

	settle, longest, slowest time.Duration
}

// input is what is known of the line being typed.
type input struct {
	some     bool   // keys were sent since the last Enter
	answered bool   // and something came back since the first of them
	several  bool   // it may have several lines, or lines Keybash did not see typed
	more     bool   // it goes on with the last line, unless the shell is yet to take that one
	loose    bool   // what is typed need not appear before the cursor
	exact    bool   // text is all of it
	column   int    // where it began on the screen's row in.from; -1 when unknown
	prompt   string // what stood before it there
	text     []rune // the characters typed
	word     int    // where in text the last word begins, or what came after a key that is no character
	pasted   int    // lines ended inside pastes, but for blank ones
	unended  bool   // the last paste has more after the last of them
	quoted   bool   // the last key takes the next one as text (^V, ^Q)
	fetched  bool   // the shell fetches it, once it has run the last one (^O)
}

// entered is an Enter's line, kept until the shell takes it.
type entered struct {
	line    string
	typed   string // the part known to be typed, "" when unknown
	several bool
	unsure  bool
	later   bool // keys were sent after it
}

// maxEnters is how many Enters are kept for the shell to take, and how many
// lines it may take without one after a key: one bound to a whole script runs
// many. A server cannot fill the record by taking lines nobody typed.
const maxEnters = 32

// RecordCommands wraps a terminal opened at columns × rows.
func RecordCommands(stream Stream, columns, rows uint32, observe CommandObserver) *CommandStream {
	c := &CommandStream{Stream: stream, observe: observe, screen: newScreen(int(columns), int(rows)),
		output: make(chan struct{}, 1), closed: make(chan struct{}), settle: commandSettle, longest: commandLongest, slowest: commandSlowest}
	c.screen.asked = c.prompted
	return c
}

func (c *CommandStream) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	if late := c.saw(p[:n]); late != nil {
		err = late
	}
	return n, err
}

func (c *CommandStream) ReadStderr(p []byte) (int, error) {
	n, err := c.Stream.ReadStderr(p)
	if late := c.saw(p[:n]); late != nil {
		err = late
	}
	return n, err
}

// saw takes output into the screen, and records the lines it says the shell
// took otherwise than recorded.
func (c *CommandStream) saw(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	c.mu.Lock()
	c.screen.write(data)
	now := time.Now()
	if !c.asked.IsZero() {
		c.echoes[c.timed%len(c.echoes)] = now.Sub(c.asked)
		c.timed++
		c.asked = time.Time{}
	}
	c.quietAt, c.echo, c.typing.answered = now, false, true
	late := c.late
	c.late = nil
	c.mu.Unlock()
	select {
	case c.output <- struct{}{}:
	default:
	}
	for _, n := range late {
		if err := c.note(n); err != nil {
			return err
		}
	}
	return nil
}

func (c *CommandStream) Resize(columns, rows uint32) error {
	if err := c.Stream.Resize(columns, rows); err != nil {
		return err
	}
	c.mu.Lock()
	c.screen.resize(int(columns), int(rows))
	c.mu.Unlock()
	return nil
}

func (c *CommandStream) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Stream.Close()
}

// Reason is "unrecorded" once a line could not be recorded, else the
// stream's own.
func (c *CommandStream) Reason() Reason {
	if c.failed.Load() {
		return ReasonUnrecorded
	}
	if r, ok := c.Stream.(Reasoned); ok {
		return r.Reason()
	}
	return ""
}

// Rest hands over, once, what no note has counted yet, for the session's end.
func (c *CommandStream) Rest() CommandNote {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := CommandNote{FullScreen: c.full, Blank: c.blank, Pasted: c.typing.pasted}
	c.full, c.blank, c.typing.pasted = 0, 0, 0
	return n
}

// note writes one note, and ends the session when it cannot be written.
func (c *CommandStream) note(n CommandNote) error {
	c.writing.Lock()
	defer c.writing.Unlock()
	if c.failed.Load() {
		return ReasonUnrecorded
	}
	if err := c.observe(n); err != nil {
		c.failed.Store(true)
		return ReasonUnrecorded
	}
	return nil
}

// ErrGivenUp says that input was held back when the person interrupted: from
// the Enter that waited on, nothing of it was sent, nor recorded.
var ErrGivenUp = errors.New("interrupted while an Enter was held back")

// A HoldingStream may hold input back, as an Enter that waits for its line.
// WriteUntil is Write, but once given is closed what is still held back is
// not sent: then it returns ErrGivenUp.
type HoldingStream interface {
	Stream
	WriteUntil(p []byte, given <-chan struct{}) (int, error)
}

// Write sends the person's input. Each Enter that no paste holds waits until
// its line is recorded.
func (c *CommandStream) Write(p []byte) (int, error) { return c.WriteUntil(p, nil) }

// WriteUntil is Write until the person interrupts. What was typed or pasted
// before that and waits here is given up, as a terminal gives up what no
// program has read when it is interrupted.
func (c *CommandStream) WriteUntil(p []byte, given <-chan struct{}) (int, error) {
	if c.failed.Load() {
		return 0, ReasonUnrecorded
	}
	start := 0
	for i := 0; i < len(p); {
		size, enter := c.key(p[i:])
		if !enter {
			i += size
			continue
		}
		if err := c.send(p[start:i]); err != nil {
			return start, err
		}
		if err := c.record(p[i], given); err != nil {
			return i, err
		}
		if err := c.send(p[i : i+1]); err != nil {
			return i, err
		}
		i++
		start = i
	}
	if err := c.send(p[start:]); err != nil {
		return start, err
	}
	return len(p), nil
}

func (c *CommandStream) send(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	c.mu.Lock()
	now := time.Now()
	switch since := now.Sub(c.sentAt); {
	case isEnter(p[0]):
		c.asked = time.Time{} // its answer takes as long as the command
	case !c.echo && since >= max(c.longest, c.delay()), since >= c.slowest:
		c.asked = now // no answer to an earlier key can come for this one's
	}
	c.echo, c.sentAt = true, now
	c.mu.Unlock()
	n, err := c.Stream.Write(p)
	if err == nil && n != len(p) {
		err = ReasonRefused
	}
	return err
}

// What the keys are.

// Paste markers xterm.js sends around pasted text when the program asked
// for bracketed paste.
const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
)

const (
	keyRun = 0x0f // ^O: readline's own key to run the line and fetch the next
	keyEsc = 0x1b
)

func isEnter(b byte) bool { return b == '\r' || b == '\n' || b == keyRun }

// key reads the first key of p, which is sent as one, and says how many bytes
// it has and whether it is an Enter: one that has the line run. Every carriage
// return and line feed is one, but for those of a whole bracketed paste.
func (c *CommandStream) key(p []byte) (size int, enter bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	in, full := &c.typing, c.screen.fullScreen()
	if isEnter(p[0]) {
		return 1, p[0] != keyRun || !full
	}
	quoted := in.quoted && !full
	if p[0] == keyEsc {
		body, size := sequenceIn(p)
		pasted := ""
		if string(p[:size]) == pasteStart && c.screen.paste && !quoted {
			if end := strings.Index(string(p[size:]), pasteEnd); end >= 0 {
				pasted = string(p[size : size+end])
				size += end + len(pasteEnd)
			}
		}
		if full || isReply(p[:size]) {
			return size, false // the terminal's own answer is no key
		}
		c.begin()
		if pasted != "" {
			in.paste(pasted)
			return size, false
		}
		if !isMove(body) {
			in.several, in.loose = true, true
		}
		in.unknown()
		return size, false
	}
	r, size := utf8.DecodeRune(p)
	if full {
		return size, false
	}
	c.begin()
	switch {
	case r == 0x7f || r == 0x08:
		if len(in.text) == 0 {
			in.exact = in.exact && in.column >= 0
			break
		}
		in.text = in.text[:len(in.text)-1]
		in.word = min(in.word, len(in.text))
	case r == 0x15: // ^U takes back all there is before the cursor
		in.text, in.word = in.text[:0], 0
	case r == 0x16 || r == 0x11: // ^V and ^Q
		in.several, in.loose, in.quoted = true, true, true
		in.unknown()
	case r == 0x03 || r == 0x1a || r == 0x1c: // ^C, ^Z and ^\
		c.stop, c.enters = true, nil
		in.unknown()
	case r == 0x04: // ^D
		c.stop = true
		in.unknown()
	case r < 0x20 && strings.ContainsRune("\t\x01\x02\x05\x06\x0b\x0c\x14\x17", r):
		in.unknown() // Tab, and the keys that move or take back within a line
	case r < 0x20 || r >= 0x80 && r < 0xa0 || r == utf8.RuneError:
		in.several, in.loose = true, true
		in.unknown()
	default:
		in.add(r)
	}
	return size, false
}

// begin notes, at a key, where the line it belongs to begins.
func (c *CommandStream) begin() {
	in, on := &c.typing, &c.screen.in
	g := c.screen.main
	c.taken, c.stop, in.quoted = maxEnters, false, false
	for i := range c.enters {
		c.enters[i].later = true
	}
	if in.some {
		return
	}
	*in = input{some: true, exact: true, column: -1}
	switch {
	case on.set && on.begun:
		in.more = true
	case c.quiet():
		on.start(g.y)
		in.column, in.prompt = g.x, c.screen.before()
	case !on.set:
		on.start(g.y)
	}
	on.begun = true
}

// quiet says the screen shows the answer to all that was sent. Before the
// first key of a line, a shell's prompt stands there then.
func (c *CommandStream) quiet() bool {
	if c.echo || time.Since(c.quietAt) < c.settle {
		return false
	}
	if c.screen.paste {
		c.prompt = c.screen.before()
	}
	return true
}

func (in *input) add(r rune) {
	if len(in.text) >= MaxCommandBytes {
		in.unknown()
		return
	}
	if runeWidth(r) == 0 {
		return
	}
	in.text = append(in.text, r)
	if r == ' ' {
		in.word = len(in.text)
	}
}

// unknown notes a key after which the line may be another than the characters
// typed; those that follow are still looked for before the cursor.
func (in *input) unknown() {
	in.exact, in.word = false, len(in.text)
}

// paste takes what a bracketed paste holds: text, its Enters included.
func (in *input) paste(text string) {
	blank := true
	for _, r := range text {
		switch {
		case r == '\r' || r == '\n':
			if !blank {
				in.pasted = min(in.pasted+1, 1<<20)
			}
			blank, in.several = true, true
			in.unknown()
		case r < 0x20 || r >= 0x7f && r < 0xa0 || r == utf8.RuneError:
			in.several = in.several || r != '\t'
			in.unknown()
		default:
			blank = blank && r == ' '
			in.add(r)
		}
	}
	in.unended = !blank
}

// unseen is how many lines of pastes are not among the lines shown.
func (in *input) unseen(shown string) int {
	lines := in.pasted
	if in.pasted > 0 && in.unended {
		lines++
	}
	if shown != "" {
		lines -= 1 + strings.Count(shown, "\n")
	}
	return max(0, lines)
}

// sequenceIn is the escape sequence p begins with: what its keys send, and
// what a terminal answers with. body is what came after ESC [ or ESC O.
func sequenceIn(p []byte) (body string, size int) {
	if len(p) < 2 {
		return "", len(p)
	}
	switch p[1] {
	case '[':
		if len(p) >= 6 && p[2] == 'M' && p[3] >= 0x20 && p[4] >= 0x20 && p[5] >= 0x20 {
			return "M", 6 // the mouse, as older programs ask for it
		}
		for i := 2; i < len(p); i++ {
			if p[i] >= 0x40 && p[i] < 0x7f {
				return string(p[2 : i+1]), i + 1
			}
			if p[i] < 0x20 || p[i] >= 0x7f {
				break
			}
		}
	case 'O':
		if len(p) >= 3 && p[2] >= 0x40 && p[2] < 0x7f {
			return string(p[2:3]), 3
		}
	case ']', 'P':
		for i := 2; i < len(p); i++ {
			switch {
			case p[i] == 0x07:
				return "", i + 1
			case p[i] == keyEsc && i+1 < len(p) && p[i+1] == '\\':
				return "", i + 2
			case p[i] < 0x20:
				return "", 1
			}
		}
	}
	return "", 1
}

// isReply says a sequence is no key: where the cursor is, what the terminal
// is, a colour, the focus or the mouse.
func isReply(p []byte) bool {
	if len(p) < 3 || p[1] != '[' {
		return len(p) >= 3 && p[1] != 'O'
	}
	switch p[len(p)-1] {
	case 'I', 'O':
		return len(p) == 3
	case 'R':
		return len(p) > 3
	case 'c', 'n', 'y':
		return true
	}
	return p[2] == '<' || p[2] == 'M'
}

// isMove says a sequence only moves within one line or deletes from it: the
// arrows left and right, Home, End and Delete, alone or with Ctrl.
func isMove(body string) bool {
	switch strings.TrimPrefix(body, "1;5") {
	case "C", "D", "H", "F", "1~", "3~", "4~", "7~", "8~":
		return true
	}
	return false
}

// Waiting for the screen.

// delay is how long the server's echo takes: longer than most of the last ones
// did, as a single slow one may be the answer to something else.
func (c *CommandStream) delay() time.Duration {
	last := slices.Clone(c.echoes[:min(c.timed, len(c.echoes))])
	if len(last) == 0 {
		return c.slowest
	}
	slices.Sort(last)
	return min(last[len(last)*3/4-len(last)/8], c.slowest)
}

// wait holds an Enter until the screen shows what was typed. It says whether
// it did; when nothing came back at all, the server hides what is typed, and
// there is nothing to miss. Once given is closed the Enter is not to be sent.
func (c *CommandStream) wait(given <-chan struct{}) (shown bool, err error) {
	limit := min(c.slowest, max(c.longest, c.delay()*3/2))
	for {
		select {
		case <-given:
			return false, ErrGivenUp
		default:
		}
		in, now := &c.typing, time.Now()
		sent := now.Sub(c.sentAt)
		left := limit - sent
		next := c.settle - now.Sub(c.quietAt)
		if next <= 0 {
			next = left
			if c.known() {
				if c.whole() {
					return true, nil
				}
			} else if in.loose || c.screen.follows(-1, in.text[in.word:]) {
				back := !c.echo && (!in.fetched || c.screen.paste)
				if left <= 0 || back && sent >= c.delay() {
					return true, nil
				}
				if back {
					next = c.delay() - sent
				}
			}
		}
		if left <= 0 {
			return !in.answered, nil
		}
		c.mu.Unlock()
		timer := time.NewTimer(min(next, left))
		select {
		case <-c.output:
		case <-timer.C:
		case <-given: // said above
		case <-c.closed:
			err = io.ErrClosedPipe
		}
		timer.Stop()
		c.mu.Lock()
		if err != nil {
			return false, err
		}
	}
}

// known says what the screen must show: all that was typed since the prompt,
// where that is known. An editor that went back above it shows more.
func (c *CommandStream) known() bool {
	return c.typing.exact && c.typing.column >= 0 && !c.screen.in.above
}

// whole says it does, with nothing else before the cursor. A shell may have
// drawn the line again further down.
func (c *CommandStream) whole() bool {
	in := &c.typing
	return c.known() && (c.screen.follows(in.column, in.text) || c.screen.before() == in.prompt+plainText(in.text))
}

// record waits for the screen to show what was typed, then has it recorded.
// A bare Enter (nothing typed since the last one) records nothing; an Enter in
// a full-screen program, or where the screen shows nothing, is only counted.
func (c *CommandStream) record(key byte, given <-chan struct{}) error {
	c.mu.Lock()
	if c.screen.fullScreen() {
		c.full++
		c.mu.Unlock()
		return nil
	}
	if !c.typing.some {
		c.quiet()
		c.entered(entered{line: c.screen.text(c.screen.logical(c.screen.main.y))})
		c.endLine(key)
		c.mu.Unlock()
		return nil
	}
	shown, err := c.wait(given)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	note, ok := c.read(shown)
	c.endLine(key)
	c.mu.Unlock()
	if !ok {
		return nil
	}
	return c.note(note)
}

// read is the note for the Enter just pressed. There is none when all that was
// typed was taken back.
func (c *CommandStream) read(shown bool) (CommandNote, bool) {
	in, s := &c.typing, c.screen
	s.in.enter = s.main.y
	e := entered{several: in.several || in.more || s.in.above}
	line, hidden, apart := s.typed(e.several, s.main.y)
	hidden = max(hidden, in.unseen(line))
	// Only what the screen shows is kept, never what was typed unseen.
	whole := c.whole()
	switch {
	case whole:
		// Without what stands after the cursor: a suggestion, the time.
		line, hidden, apart = in.prompt+plainText(in.text), 0, false
		line, e.typed = strings.TrimRight(line, " "), strings.TrimSpace(plainText(in.text))
	case in.exact && s.follows(-1, in.text):
		if !e.several { // what stands above it was not typed
			line, apart = s.text(s.logical(s.main.y)), false
		}
		e.typed = strings.TrimSpace(plainText(in.text))
	case in.column >= 0:
		if rest, ok := strings.CutPrefix(line, in.prompt); ok {
			e.typed = strings.TrimSpace(rest)
		}
	}
	e.unsure = !shown || apart || s.in.torn
	e.line, _ = cutLine(line)
	c.entered(e)
	if whole && len(in.text) == 0 {
		return CommandNote{}, false
	}
	return c.noteOf(line, hidden, e.unsure), true
}

func (c *CommandStream) entered(e entered) {
	if len(c.enters) == maxEnters {
		c.enters = append(c.enters[:0], c.enters[1:]...)
	}
	c.enters = append(c.enters, e)
}

func plainText(text []rune) string {
	var b strings.Builder
	for _, r := range text {
		b.WriteRune(plain(r))
	}
	return b.String()
}

// noteOf makes a line a note, with what was only counted before it. A line
// that is blank is counted too.
func (c *CommandStream) noteOf(line string, hidden int, unsure bool) CommandNote {
	n := CommandNote{Hidden: hidden, Unsure: unsure, FullScreen: c.full, Blank: c.blank}
	c.full, c.blank = 0, 0
	if strings.TrimSpace(line) == "" && hidden == 0 {
		n.Blank++
		n.Unsure = false
		return n
	}
	n.Line, n.Cut = cutLine(line)
	return n
}

// endLine begins another line after an Enter. After ^V the Enter is a
// character of the same line, and after ^O the next line is one the shell
// fetched, which a bare Enter would run.
func (c *CommandStream) endLine(key byte) {
	in := &c.typing
	clear(in.text) // it may be a password
	if in.quoted || key == keyRun {
		*in = input{some: true, several: true, loose: true, column: -1, fetched: key == keyRun}
		c.taken = maxEnters
		return
	}
	*in = input{}
	if !c.screen.paste {
		c.screen.in.set = false
	}
}

// prompted hears the program ask for bracketed paste, as a shell does before
// its prompt, or take that back, as it does when it takes a line: the line on
// the screen then is what it runs. It is called under mu, while output is
// read.
func (c *CommandStream) prompted(on bool) {
	s := c.screen
	if on {
		s.in.start(s.main.y)
		s.in.begun = c.typing.some
		c.typing.column = -1
		return
	}
	if !s.in.set {
		return
	}
	entered := len(c.enters) > 0
	lost := c.typing.pasted + len(c.typing.text)/s.cols // rows, when no Enter ran it
	if entered {
		c.took()
		lost = 0
	} else if c.taken > 0 && !c.stop {
		c.taken--
		c.took()
	}
	s.in.lost = lost
	if c.stop { // given up, and no key since
		clear(c.typing.text)
		c.typing = input{}
	}
	s.in.set, c.stop = false, false
	if !c.typing.some {
		c.taken = 0
	}
	if in := &c.typing; in.some { // typed before the shell asked for it
		in.more = false
		if !entered { // some of it was in the line taken
			in.exact, in.column, in.several, in.loose = false, -1, in.pasted > 0, false
		}
		s.in.start(s.main.y)
		s.in.begun = true
	}
}

// took compares the line the shell takes with the one its Enter recorded.
func (c *CommandStream) took() {
	s := c.screen
	end := s.in.low
	if len(c.enters) > 0 && s.in.enter >= s.in.from {
		end = s.in.enter
	}
	last, _ := cutLine(s.text(s.logical(end)))
	var lines, cut [2]string // as one line, and as several
	var hidden int
	lines[1], hidden, _ = s.typed(true, end)
	lines[0], _, _ = s.typed(false, end)
	for i := range lines {
		cut[i], _ = cutLine(lines[i])
	}
	several := 1
	for i, e := range c.enters {
		several = 0
		if e.several {
			several = 1
		}
		if e.is(cut[several], c.prompt) || !e.several && e.is(last, c.prompt) {
			c.enters = append(c.enters[:0], c.enters[i+1:]...)
			return
		}
	}
	if len(c.enters) > 0 {
		c.enters = append(c.enters[:0], c.enters[1:]...)
	} else {
		c.typing.pasted = 0
	}
	if several == 0 {
		hidden = 0
	}
	if last == strings.TrimSpace(c.prompt) && lines[1] == lines[0] && hidden == 0 {
		return // nothing stands at the prompt
	}
	n := c.noteOf(lines[several], hidden, s.in.torn)
	n.Late = n.Line != ""
	c.late = append(c.late, n)
}

// is says a line on the screen is the one this Enter recorded, though the
// shell may since have drawn it again: with another prompt before it, or
// without what stood at the right edge or was suggested after the cursor.
func (e entered) is(line, prompt string) bool {
	if line == e.line || strings.HasPrefix(e.line, line+"  ") || e.typed != "" && line == strings.TrimLeft(prompt, " ")+e.typed {
		return true
	}
	if e.unsure || e.later {
		return false
	}
	return e.typed != "" && strings.HasSuffix(line, e.typed) || strings.HasPrefix(line, e.line+"  ")
}

// cutLine keeps at most MaxCommandBytes: the line's beginning, and its end,
// where a command may stand after much else.
func cutLine(line string) (string, bool) {
	if len(line) <= MaxCommandBytes {
		return line, false
	}
	const between = " … "
	head, tail := MaxCommandBytes*3/4, len(line)-MaxCommandBytes/4+len(between)
	for !utf8.RuneStart(line[head]) {
		head--
	}
	for tail < len(line) && !utf8.RuneStart(line[tail]) {
		tail++
	}
	return line[:head] + between + line[tail:], true
}
