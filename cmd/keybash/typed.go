package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"
)

// question is one line a command needs: what to ask for on a terminal, and
// whether what is typed must not be seen. Again asks for it a second time, for
// what nobody can read back.
type question struct {
	ask           string
	hidden, again bool
}

// errNotTheSame: what was typed the second time is something else.
var errNotTheSame = errors.New("the two are not the same")

// typed is what a command reads: the lines it needs, one after another. From a
// pipe or a file it takes the input as it comes, whole and at most limit bytes.
// On a terminal it asks for each line, and what is hidden is not shown.
func typed(input io.Reader, prompts io.Writer, limit int, questions ...question) ([]byte, error) {
	terminal, ok := input.(*os.File)
	if !ok || !isTerminal(terminal) {
		raw, e := io.ReadAll(io.LimitReader(input, int64(limit)+1))
		if e == nil && len(raw) > limit {
			clear(raw)
			raw, e = nil, errTooLong
		}
		return raw, e
	}
	// One buffer of the whole size: growing one would leave copies behind.
	all := make([]byte, 0, limit)
	for _, q := range questions {
		start := len(all)
		var e error
		if all, e = askLine(terminal, prompts, q.ask, q.hidden, all); e != nil {
			clear(all)
			return nil, e
		}
		if q.again {
			second, e := askLine(terminal, prompts, "The same again: ", q.hidden, make([]byte, 0, limit))
			same := e == nil && bytes.Equal(all[start:], second)
			clear(second)
			if !same {
				clear(all)
				if e == nil {
					e = errNotTheSame
				}
				return nil, e
			}
		}
		if len(all) == limit {
			clear(all)
			return nil, errTooLong
		}
		all = append(all, '\n')
	}
	return all, nil
}

var errTooLong = errors.New("too long")

// askLine asks for one line and appends it to all, which has the room it may
// take. The terminal shows what is typed again afterwards, however this ends.
func askLine(terminal *os.File, prompts io.Writer, ask string, hidden bool, all []byte) ([]byte, error) {
	if hidden {
		restore, e := hideTyping(terminal)
		if e != nil {
			return all, e
		}
		defer restore()
		// A Ctrl+C ends this program in the middle of the line, and would
		// leave the terminal showing nothing of what is typed next.
		stop, done := make(chan os.Signal, 1), make(chan struct{})
		signal.Notify(stop, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
		defer func() { signal.Stop(stop); close(done) }()
		go func() {
			select {
			case <-stop:
				restore()
				os.Exit(1)
			case <-done:
			}
		}()
	}
	if _, e := io.WriteString(prompts, ask); e != nil {
		return all, e
	}
	var one [1]byte
	defer clear(one[:])
	for {
		n, e := terminal.Read(one[:])
		switch {
		case n == 1 && one[0] == '\n':
			return all, nil
		case n == 1 && len(all) == cap(all):
			return all, errTooLong
		case n == 1:
			all = append(all, one[0])
		case e != nil:
			return all, e
		}
	}
}
