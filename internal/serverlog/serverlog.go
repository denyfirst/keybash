// Package serverlog bounds what the HTTPS server writes about itself. Go's
// server has a line for every connection that fails its handshake and for some
// malformed requests, so whoever reaches the port could write to the server's
// journal without end (ADR 0036).
package serverlog

import (
	"bytes"
	"fmt"
	"io"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// PerMinute is how many messages of each kind are written in a minute.
	PerMinute = 10
	// MaxLine is the most of one message that is written, in bytes: room for a
	// panic and the top of its stack.
	MaxLine = 4096
)

const cut = " [cut]"

// panicked begins the message of a handler that failed. Such messages have a
// minute of their own, so strangers cannot use up the room for the one that
// says what is wrong with Keybash.
var panicked = []byte("http: panic serving")

// Writer passes at most PerMinute messages of each kind to its output, each on
// one line, and counts the rest. The count goes out with the next message of
// that kind that is let through.
type Writer struct {
	mu            sync.Mutex
	out           io.Writer
	now           func() time.Time
	common, panic kind
}

type kind struct {
	since         time.Time
	written, left int
}

// New writes to out, by the clock now.
func New(out io.Writer, now func() time.Time) *Writer { return &Writer{out: out, now: now} }

// Write takes one message, as a log.Logger gives it. A message left out counts
// as written, so that the logger goes on.
func (w *Writer) Write(message []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	k, now := &w.common, w.now()
	if bytes.HasPrefix(message, panicked) {
		k = &w.panic
	}
	// A clock set back begins a new minute too, so nothing is silent for long.
	if k.since.IsZero() || now.Before(k.since) || now.Sub(k.since) >= time.Minute {
		k.since, k.written = now, 0
	}
	if k.written >= PerMinute {
		k.left++
		return len(message), nil
	}
	k.written++
	line := oneLine(message)
	if k.left > 0 {
		line = fmt.Appendf(line, "keybash: %d more like it were left out; at most %d a minute are written\n", k.left, PerMinute)
		k.left = 0
	}
	if _, e := w.out.Write(line); e != nil {
		return 0, e
	}
	return len(message), nil
}

// oneLine is a message as one line of at most MaxLine bytes. What does not
// print, a line break among it, is written as an escape, so no part of a
// message can look like a line of its own.
func oneLine(message []byte) []byte {
	message = bytes.TrimSuffix(message, []byte("\n"))
	line, room := make([]byte, 0, min(len(message), MaxLine)+16), 0
	for len(message) > 0 && len(line) <= MaxLine {
		if len(line) <= MaxLine-len(cut) {
			room = len(line)
		}
		r, size := utf8.DecodeRune(message)
		switch {
		case r == utf8.RuneError && size == 1:
			line = fmt.Appendf(line, `\x%02x`, message[0])
		case r == '\n':
			line = append(line, `\n`...)
		case r == '\t':
			line = append(line, `\t`...)
		case r == '\\':
			line = append(line, `\\`...)
		case unicode.IsPrint(r):
			line = append(line, message[:size]...)
		default:
			line = fmt.Appendf(line, `\u{%x}`, r)
		}
		message = message[size:]
	}
	if len(line) > MaxLine {
		line = append(line[:room], cut...)
	}
	return append(line, '\n')
}
