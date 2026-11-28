package terminalweb

import (
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// MaxCommandBytes bounds one recorded command line; a longer one is cut and
// says so.
const MaxCommandBytes = 4096

// CommandNote is what the activity record gets for one Enter (ADR 0012).
type CommandNote struct {
	// Line is the line under the cursor as the screen showed it when Enter
	// was pressed, with the lines a bracketed paste put above it, one per
	// line. Nothing typed that the screen did not show is in it.
	Line string
	// Hidden counts pasted lines above it that were no longer on the screen.
	Hidden int
	// Cut says the line was longer than MaxCommandBytes.
	Cut bool
	// FullScreen, without a Line, counts the Enters pressed in a full-screen
	// program (an editor, a pager), whose lines are not recorded.
	FullScreen int
}

// A CommandObserver writes a note to the activity record. An error ends the
// session before the Enter reaches the server.
type CommandObserver func(CommandNote) error

// How long an Enter waits for the screen to show what was typed before it:
// the server's echo of the last input, then a short quiet, at most longest.
const (
	commandSettle  = 15 * time.Millisecond
	commandLongest = 300 * time.Millisecond
)

// CommandStream is a terminal stream that records each command line before
// its Enter reaches the server. It reads the server's output into a model
// of the screen; on Enter it waits briefly for the echo, reads the line under
// the cursor, and has it recorded. If that fails the Enter is never sent and
// the session ends as "unrecorded".
//
// It records what the screen showed, so input the server hides (a password
// at a prompt) is never in it. It is a record of what was typed at a prompt,
// not of everything that ran: see ADR 0012 for what it cannot see.
type CommandStream struct {
	Stream
	observe CommandObserver

	mu      sync.Mutex
	screen  *screen
	output  chan struct{} // a token after each output read
	closed  chan struct{}
	once    sync.Once
	quietAt time.Time // when the screen last changed
	echo    bool      // input was sent and nothing came back yet
	typed   bool      // input was sent since the last Enter
	pasted  int       // lines inside bracketed pastes since the last Enter
	inPaste bool
	marker  []byte // a possible paste marker begun in earlier input
	full    int    // Enters in full-screen programs not yet recorded
	failed  atomic.Bool

	settle, longest time.Duration
}

// RecordCommands wraps a terminal opened at columns × rows.
func RecordCommands(stream Stream, columns, rows uint32, observe CommandObserver) *CommandStream {
	return &CommandStream{Stream: stream, observe: observe, screen: newScreen(int(columns), int(rows)),
		output: make(chan struct{}, 1), closed: make(chan struct{}), settle: commandSettle, longest: commandLongest}
}

func (c *CommandStream) Read(p []byte) (int, error) {
	n, err := c.Stream.Read(p)
	c.saw(p[:n])
	return n, err
}

func (c *CommandStream) ReadStderr(p []byte) (int, error) {
	n, err := c.Stream.ReadStderr(p)
	c.saw(p[:n])
	return n, err
}

func (c *CommandStream) saw(data []byte) {
	if len(data) == 0 {
		return
	}
	c.mu.Lock()
	c.screen.write(data)
	c.quietAt, c.echo = time.Now(), false
	c.mu.Unlock()
	select {
	case c.output <- struct{}{}:
	default:
	}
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

// FullScreen hands over the Enters pressed in full-screen programs that no
// note has counted yet, for the session's end.
func (c *CommandStream) FullScreen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.full
	c.full = 0
	return n
}

// Write sends the person's input. Each Enter outside a bracketed paste is
// held until its line is recorded.
func (c *CommandStream) Write(p []byte) (int, error) {
	if c.failed.Load() {
		return 0, ReasonUnrecorded
	}
	start := 0
	for i, b := range p {
		if !c.enter(b) {
			continue
		}
		if err := c.send(p[start:i]); err != nil {
			return start, err
		}
		if err := c.record(); err != nil {
			c.failed.Store(true)
			return i, ReasonUnrecorded
		}
		if _, err := c.Stream.Write(p[i : i+1]); err != nil {
			return i, err
		}
		start = i + 1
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
	c.echo, c.typed = true, true
	c.mu.Unlock()
	n, err := c.Stream.Write(p)
	if err == nil && n != len(p) {
		err = ReasonRefused
	}
	return err
}

// Paste markers xterm.js sends around pasted text when the program asked
// for bracketed paste.
const (
	pasteStart = "\x1b[200~"
	pasteEnd   = "\x1b[201~"
)

// enter reads one input byte and says whether it is an Enter that submits
// a line. Inside a bracketed paste the program takes Enters as text, so they
// only count the lines the paste adds. Markers count only while the program
// asked for them: otherwise the program would take the Enter after them.
func (c *CommandStream) enter(b byte) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b == 0x1b || len(c.marker) > 0 {
		c.marker = append(c.marker, b)
		m := string(c.marker)
		switch {
		case m == pasteStart:
			c.inPaste, c.marker = c.screen.paste, c.marker[:0]
			return false
		case m == pasteEnd:
			c.inPaste, c.marker = false, c.marker[:0]
			return false
		case strings.HasPrefix(pasteStart, m) || strings.HasPrefix(pasteEnd, m):
			return false
		}
		c.marker = c.marker[:0]
		if b == 0x1b {
			c.marker = append(c.marker, b)
			return false
		}
	}
	if b != '\r' && b != '\n' {
		return false
	}
	if c.inPaste && c.screen.paste {
		c.pasted = min(c.pasted+1, 1<<20)
		return false
	}
	c.inPaste = false
	return true
}

// record waits for the screen to show what was typed, then records the line
// under the cursor. A bare Enter (nothing typed since the last one) records
// nothing; an Enter in a full-screen program is only counted.
func (c *CommandStream) record() error {
	c.mu.Lock()
	deadline := time.Now().Add(c.longest)
	for {
		now := time.Now()
		if !c.echo && now.Sub(c.quietAt) >= c.settle || !now.Before(deadline) {
			break
		}
		wait := min(c.settle, deadline.Sub(now))
		if !c.echo {
			wait = min(wait, c.settle-now.Sub(c.quietAt))
		}
		c.mu.Unlock()
		timer := time.NewTimer(wait)
		select {
		case <-c.output:
		case <-timer.C:
		case <-c.closed:
			timer.Stop()
			return ReasonUnrecorded
		}
		timer.Stop()
		c.mu.Lock()
	}
	var notes []CommandNote
	switch {
	case c.screen.fullScreen():
		c.full++
	case c.typed || c.pasted > 0:
		if c.full > 0 {
			notes = append(notes, CommandNote{FullScreen: c.full})
		}
		line, hidden := c.screen.commandLine(c.pasted)
		line, cut := cutLine(line)
		if strings.TrimSpace(line) != "" || hidden > 0 {
			notes = append(notes, CommandNote{Line: line, Hidden: hidden, Cut: cut})
		}
	}
	c.typed, c.pasted = false, 0
	c.mu.Unlock()
	for _, n := range notes {
		if err := c.observe(n); err != nil {
			return err
		}
		if n.FullScreen > 0 {
			c.mu.Lock()
			c.full -= n.FullScreen
			c.mu.Unlock()
		}
	}
	return nil
}

// cutLine keeps at most MaxCommandBytes, ending on a whole character.
func cutLine(line string) (string, bool) {
	if len(line) <= MaxCommandBytes {
		return line, false
	}
	end := MaxCommandBytes
	for end > 0 && !utf8.RuneStart(line[end]) {
		end--
	}
	return line[:end], true
}
