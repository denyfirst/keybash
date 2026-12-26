//go:build linux && (sshprocesslab || nativelab)

package workerstart

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// EndedWhileStarting is the laboratories' look at StartSandbox, which start
// calls with a session's two pipes. It ends one sandbox after another at
// moments spread over the first of its life, most of them just after Bubblewrap
// has made the first process. Nothing may be left of each once its channel
// closes, and a session that is open all the while must stay.
func EndedWhileStarting(start func(input, output *os.File) (context.CancelFunc, <-chan struct{}, error)) error {
	open, err := startLab(start)
	if err != nil {
		return err
	}
	defer open.end()
	if open.first == 0 {
		return errors.New("a sandbox never got its first process")
	}
	for round := range 40 {
		s, err := startLab(func(input, output *os.File) (context.CancelFunc, <-chan struct{}, error) {
			cancel, done, err := start(input, output)
			if err == nil && round%8 == 0 {
				cancel() // before Bubblewrap has done anything
			}
			return cancel, done, err
		}, open.bubblewrap)
		if err != nil {
			return err
		}
		for until := time.Now().Add(time.Duration(round%8) * 50 * time.Microsecond); time.Now().Before(until); {
		}
		s.cancel()
		if err := s.gone(); err != nil {
			s.end()
			return fmt.Errorf("round %d: %w", round, err)
		}
	}
	if left(open.first) || !exists(open.first) {
		return errors.New("an open session was taken for one left behind")
	}
	return nil
}

type labSession struct {
	bubblewrap, first int
	in, out           *os.File
	cancel            context.CancelFunc
	done              <-chan struct{}
}

// startLab starts one sandbox and waits for Bubblewrap to make its first
// process, or to be gone.
func startLab(start func(input, output *os.File) (context.CancelFunc, <-chan struct{}, error), others ...int) (*labSession, error) {
	input, in, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	out, output, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	s := &labSession{in: in, out: out}
	if s.cancel, s.done, err = start(input, output); err != nil {
		return nil, err
	}
	for _, pid := range ours() {
		if name, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm"); string(name) == "bwrap\n" && !left(pid) && (len(others) == 0 || pid != others[0]) {
			s.bubblewrap = pid
		}
	}
	for until := time.Now().Add(2 * time.Second); s.bubblewrap != 0 && s.first == 0 && time.Now().Before(until); {
		if pids, _ := children(s.bubblewrap); len(pids) > 0 {
			s.first = pids[0]
		} else if !exists(s.bubblewrap) {
			break
		}
	}
	return s, nil
}

// gone waits for the sandbox's end, and says what is still there then.
func (s *labSession) gone() error {
	select {
	case <-s.done:
	case <-time.After(3 * time.Second):
		return errors.New("an ended sandbox did not end")
	}
	if s.first != 0 && exists(s.first) {
		return errors.New("a sandbox outlived its Bubblewrap")
	}
	_ = s.out.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := io.Copy(io.Discard, s.out); err != nil {
		return errors.New("somebody still holds the session's output")
	}
	if _, err := s.in.Write([]byte("x")); err == nil {
		return errors.New("somebody still holds the session's input")
	}
	s.end()
	return nil
}

func (s *labSession) end() {
	s.cancel()
	_, _ = s.in.Close(), s.out.Close()
}

func exists(pid int) bool {
	_, err := os.Stat("/proc/" + strconv.Itoa(pid))
	return err == nil
}

// ours lists this program's own children, whichever thread made them.
func ours() []int {
	lists, _ := filepath.Glob("/proc/self/task/*/children")
	var pids []int
	for _, list := range lists {
		text, _ := os.ReadFile(list) // #nosec G304 -- the kernel's own list for this laboratory.
		for _, word := range bytes.Fields(text) {
			if pid, err := strconv.Atoi(string(word)); err == nil {
				pids = append(pids, pid)
			}
		}
	}
	return pids
}
