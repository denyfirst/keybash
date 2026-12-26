package workerstart

import (
	"bufio"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The program's first goroutine, which runs TestMain, stays on its first
// thread until there.
func init() { runtime.LockOSThread() }

var sessionThread int

func TestMain(m *testing.M) {
	onOwnThread(func() { sessionThread = unix.Gettid() })
	runtime.UnlockOSThread()
	os.Exit(m.Run())
}

// The kernel hands what a sandbox leaves to the first thread, and its list of
// that thread's children is exact only while no session's own child is on it.
func TestNoSessionRunsOnTheFirstThread(t *testing.T) {
	if sessionThread == 0 || sessionThread == os.Getpid() {
		t.Fatalf("a session begun on thread %d ran on thread %d", os.Getpid(), sessionThread)
	}
}

// Only a sandbox that Bubblewrap left behind is ended. A program of ours, one
// that another of ours left to us, and what belongs to somebody else stay:
// the laboratories show that a sandbox does not.
func TestOnlyASandboxLeftBehindIsEnded(t *testing.T) {
	if unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0) != nil {
		t.Fatal("this program cannot take in what its children leave")
	}
	own := exec.Command("/bin/sleep", "30")
	if own.Start() != nil {
		t.Fatal("a program could not be run")
	}
	defer func() { _ = own.Process.Kill(); _ = own.Wait() }()
	parent := exec.Command("/bin/sh", "-c", "/bin/sleep 30 >/dev/null & echo $!")
	said, err := parent.StdoutPipe()
	if err != nil || parent.Start() != nil {
		t.Fatal("a program could not be run")
	}
	line, _ := bufio.NewReader(said).ReadString('\n')
	_ = parent.Wait()
	adopted, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatal("the program it left was not named")
	}
	defer func() { _ = unix.Kill(adopted, unix.SIGKILL); _, _ = unix.Wait4(adopted, nil, 0, nil) }()
	endLeft()
	time.Sleep(50 * time.Millisecond)
	for name, pid := range map[string]int{"a program of ours": own.Process.Pid, "one that was left to us": adopted, "this program": os.Getpid(), "the first process here": 1} {
		status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
		if err != nil || strings.Contains(string(status), ") Z ") {
			t.Errorf("%s was ended", name)
		}
		if left(pid) {
			t.Errorf("%s is taken for a sandbox left behind", name)
		}
	}
	if left(0) || left(1<<30) {
		t.Error("a process that is not there is taken for a sandbox left behind")
	}
}
