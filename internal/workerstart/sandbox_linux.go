package workerstart

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// endWait is how long an ended sandbox may take to be gone. Only a process
// the kernel cannot interrupt takes longer, and it must not hold up the
// sessions that end after it.
const endWait = time.Second

// StartSandbox runs Bubblewrap for one session and closes this program's
// copies of input and output, which are the session's. The channel closes once
// Bubblewrap and everything in its sandbox have ended, which cancelling brings
// about at any moment of the start.
//
// Bubblewrap ties the sandbox's first process to its own life, but only once
// the sandbox is built. Killed before that, it left that process behind: some
// went on to run the worker, and some waited for ever for a word from
// Bubblewrap, with the session's connection in their hands. So this program
// takes in what a Bubblewrap leaves, and ends it.
func StartSandbox(life context.Context, args []string, input, output *os.File, files []*os.File, journal io.Writer, session string) (context.Context, context.CancelFunc, <-chan struct{}, error) {
	// Said before anything is started: the kernel then hands this program the
	// children of a child that has ended. Without its list of them they could
	// not be found, and nothing is started.
	if _, err := children(os.Getpid()); err != nil || unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != nil {
		Tell(journal, session, "this kernel does not say what a sandbox leaves behind")
		return nil, nil, nil, errStart
	}
	said, saying, err := os.Pipe()
	if err != nil {
		return nil, nil, nil, errStart
	}
	ctx, cancel := context.WithCancel(life)
	// Cancelling signals only Go's own process handle (a pidfd): a raw number,
	// or a negative one, could name others after reuse.
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", args...) // #nosec G204 -- fixed root-owned tool, fixed sandbox flags and validated operator configuration; no secret, browser or IPC words.
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.ExtraFiles = files
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, saying
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	done, started := make(chan struct{}), make(chan error, 1)
	go onOwnThread(func() {
		defer close(done)
		defer said.Close()
		err := cmd.Start()
		_ = saying.Close()
		if err != nil {
			Tell(journal, session, "Bubblewrap could not be run")
			started <- err
			return
		}
		started <- nil
		words, heard := &Words{}, make(chan struct{})
		go func() { defer close(heard); _, _ = io.Copy(words, said) }()
		_ = cmd.Wait()
		endLeft()
		// Nobody is left to write.
		_ = said.SetReadDeadline(time.Now().Add(endWait))
		<-heard
		words.Tell(journal, session)
	})
	if <-started != nil {
		cancel()
		return nil, nil, nil, errStart
	}
	_, _ = input.Close(), output.Close()
	return ctx, cancel, done, nil
}

// onOwnThread runs one session on a thread it keeps to its end: Linux ties a
// child to the life of the thread that made it, and the Go scheduler may retire
// an idle one. It is never the program's first thread, whose children are
// then only those the kernel hands us (endLeft).
func onOwnThread(run func()) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if unix.Gettid() != os.Getpid() {
		run()
		return
	}
	// This goroutine holds the first thread, so the next one gets another.
	over := make(chan struct{})
	go func() { defer close(over); onOwnThread(run) }()
	<-over
}

// taking is held to read the list of what was handed to us and to take one off
// it: the kernel's list may miss a process when another leaves it meanwhile.
var taking sync.Mutex

// endLeft ends the sandboxes whose Bubblewrap is gone, this session's or
// another's.
func endLeft() {
	taking.Lock()
	handed, _ := children(os.Getpid())
	taking.Unlock()
	for _, pid := range handed {
		end(pid)
	}
}

// children lists the children of a program's first thread, which is the one
// the kernel gives those that lost their parent.
func children(pid int) ([]int, error) {
	number := strconv.Itoa(pid)
	list, err := os.ReadFile("/proc/" + number + "/task/" + number + "/children") // #nosec G304 -- the kernel's own list, by number.
	if err != nil {
		return nil, errStart
	}
	var pids []int
	for _, word := range bytes.Fields(list) {
		if pid, err := strconv.Atoi(string(word)); err == nil {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

// left says whether a process is the first of a sandbox whose Bubblewrap is
// gone: a child of this program with a number in a process namespace below our
// own too. Bubblewrap itself is our child, in our own namespace.
func left(pid int) bool {
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status") // #nosec G304 -- the kernel's own words about a process, by number.
	if err != nil {
		return false
	}
	var parent, numbers int
	for line := range bytes.Lines(status) {
		if value, ok := bytes.CutPrefix(line, []byte("PPid:")); ok {
			parent, _ = strconv.Atoi(string(bytes.TrimSpace(value)))
		} else if value, ok := bytes.CutPrefix(line, []byte("NSpid:")); ok {
			numbers = len(bytes.Fields(value))
		}
	}
	return parent == os.Getpid() && numbers > 1
}

// end kills a process if it is the first of a sandbox left behind, and with it
// the kernel kills all the others: it reports the first ended once none of them
// is there.
func end(pid int) {
	handle, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return
	}
	defer unix.Close(handle)
	// Another session's end may have reaped it, and its number may be another
	// process's by now. The handle stays with the one it was opened for.
	if !left(pid) {
		return
	}
	_ = unix.PidfdSendSignal(handle, unix.SIGKILL, nil, 0)
	ended := []unix.PollFd{{Fd: int32(handle), Events: unix.POLLIN}} // #nosec G115 -- a descriptor just opened.
	for until := time.Now().Add(endWait); ; {
		_, err := unix.Poll(ended, int(max(0, time.Until(until).Milliseconds())))
		if err != unix.EINTR || !time.Now().Before(until) {
			break
		}
	}
	taking.Lock()
	defer taking.Unlock()
	_ = unix.Waitid(unix.P_PIDFD, handle, nil, unix.WEXITED|unix.WNOHANG, nil)
}
