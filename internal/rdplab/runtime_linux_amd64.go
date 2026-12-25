//go:build linux && amd64

package rdplab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/denyfirst/keybash/internal/workerstart"
	"golang.org/x/sys/unix"
)

func rdpRootPath(path string, directory bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return errNative
	}
	for current := path; ; current = filepath.Dir(current) {
		info, err := os.Lstat(current)
		if err != nil {
			return errNative
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode()&os.ModeSymlink != 0 ||
			info.Mode().Perm()&0022 != 0 && !(current != path && info.Mode()&os.ModeSticky != 0) {
			return errNative
		}
		if current == path && !directory {
			if !info.Mode().IsRegular() || st.Nlink != 1 || info.Mode().Perm()&0111 == 0 || info.Size() < 1 || info.Size() > 32*1024*1024 {
				return errNative
			}
		} else if !info.IsDir() {
			return errNative
		}
		if current == "/" {
			return nil
		}
	}
}

// systemFiles are the server's own files a desktop runs on: setpriv, which
// drops root, and the libraries it and the proxy load. Each is bound read-only
// over an empty place in the runtime, as SSH sessions bind theirs, so the
// server's security updates reach desktops and no release carries a copy.
var systemFiles = []struct{ source, place string }{
	{"/usr/bin/setpriv", "/setpriv"},
	{"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2"},
	{"/usr/lib/x86_64-linux-gnu/libc.so.6", "/lib/x86_64-linux-gnu/libc.so.6"},
	{"/usr/lib/x86_64-linux-gnu/libm.so.6", "/lib/x86_64-linux-gnu/libm.so.6"},
	{"/usr/lib/x86_64-linux-gnu/libgcc_s.so.1", "/lib/x86_64-linux-gnu/libgcc_s.so.1"},
	{"/usr/lib/x86_64-linux-gnu/libcap-ng.so.0", "/lib/x86_64-linux-gnu/libcap-ng.so.0"},
}

// rootSystemFile says whether only root can change a system file: the file a
// path leads to, and every directory it lies in.
func rootSystemFile(path string) bool {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || rdpRootPath(filepath.Dir(resolved), true) != nil {
		return false
	}
	info, err := os.Lstat(resolved)
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid) != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

// SystemFiles refuses a server whose own files cannot carry a desktop: one of
// them, or Bubblewrap, is missing or not root's alone.
func SystemFiles() error {
	for _, file := range systemFiles {
		if !rootSystemFile(file.source) {
			return errNative
		}
	}
	if !rootSystemFile("/usr/bin/bwrap") {
		return errNative
	}
	return nil
}

// RuntimeInventory never follows symlinks. Its canonical ordered inventory binds
// every file of the runtime and its permissions: the proxy, and the places the
// server's own files are bound over. Root may replace an approved deployment;
// a hostile host administrator is not excluded.
func RuntimeInventory(path string) ([32]byte, error) {
	var zero [32]byte
	if rdpRootPath(path, true) != nil {
		return zero, errNative
	}
	h := sha256.New()
	count, total := 0, int64(0)
	required := map[string]bool{rdpProxyPath: false, "worker": false, "run/keybash/approved.pem": false, "run/keybash/name": false}
	for _, file := range systemFiles {
		required[file.place[1:]] = false
	}
	directories := map[string]bool{"proc": false, "dev": false, "tmp": false, "run/keybash": false}
	err := filepath.WalkDir(path, func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return errNative
		}
		rel, err := filepath.Rel(path, name)
		if err != nil {
			return errNative
		}
		for _, r := range rel {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("/._+-", r)) {
				return errNative
			}
		}
		info, err := entry.Info()
		if err != nil {
			return errNative
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 || info.Mode().Perm()&0022 != 0 || info.Mode()&(os.ModeSymlink|os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return errNative
		}
		count++
		if count > 1024 {
			return errNative
		}
		if info.IsDir() {
			_, _ = io.WriteString(h, rel+" "+strconv.FormatUint(uint64(info.Mode().Perm()), 8)+" directory\n")
			if _, ok := directories[rel]; ok {
				directories[rel] = true
			}
			return nil
		}
		if !info.Mode().IsRegular() || st.Nlink != 1 || info.Size() < 1 || info.Size() > 64*1024*1024 {
			return errNative
		}
		total += info.Size()
		if total > 512*1024*1024 {
			return errNative
		}
		fd, err := unix.Open(name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			return errNative
		}
		file := os.NewFile(uintptr(fd), "runtime-inventory")
		fileHash := sha256.New()
		n, copyErr := io.Copy(fileHash, io.LimitReader(file, info.Size()+1))
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil || n != info.Size() {
			return errNative
		}
		_, _ = io.WriteString(h, rel+" "+strconv.FormatUint(uint64(info.Mode().Perm()), 8)+" "+hex.EncodeToString(fileHash.Sum(nil))+"\n")
		if _, ok := required[rel]; ok {
			required[rel] = true
		}
		return nil
	})
	for _, present := range required {
		if !present {
			return zero, errNative
		}
	}
	for _, present := range directories {
		if !present {
			return zero, errNative
		}
	}
	if err != nil {
		return zero, errNative
	}
	copy(zero[:], h.Sum(nil))
	return zero, nil
}

func openRDPImage(c ManagerConfig) (*os.File, error) {
	if !c.valid() || rdpRootPath(c.WorkerPath, false) != nil || SystemFiles() != nil {
		return nil, errNative
	}
	digest, err := RuntimeInventory(c.Runtime)
	if err != nil || digest != c.RuntimeDigest {
		return nil, errNative
	}
	fd, err := unix.Open(c.WorkerPath, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errNative
	}
	f := os.NewFile(uintptr(fd), "approved-rdp-worker")
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
		}
	}()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, 32*1024*1024+1))
	if err != nil || n > 32*1024*1024 || !bytes.Equal(h.Sum(nil), c.WorkerDigest[:]) {
		return nil, errNative
	}
	image, err := elf.NewFile(f)
	if err != nil || image.Machine != elf.EM_X86_64 || image.Class != elf.ELFCLASS64 {
		return nil, errNative
	}
	for _, p := range image.Progs {
		if p.Type == elf.PT_INTERP {
			return nil, errNative
		}
	}
	if _, err = f.Seek(0, 0); err != nil {
		return nil, errNative
	}
	ok = true
	return f, nil
}

func rdpSandboxArgs(parent string, c ManagerConfig) []string {
	u, g := strconv.FormatUint(uint64(c.WorkerUID), 10), strconv.FormatUint(uint64(c.WorkerGID), 10)
	args := []string{"--unshare-net", "--unshare-pid", "--unshare-ipc", "--unshare-uts", "--die-with-parent", "--new-session",
		"--hostname", "keybash-rdp-worker", "--cap-drop", "ALL", "--cap-add", "CAP_SETUID", "--cap-add", "CAP_SETGID", "--cap-add", "CAP_SETPCAP",
		"--clearenv", "--setenv", "GOMAXPROCS", "2", "--setenv", "GOMEMLIMIT", "64MiB", "--setenv", "GOTRACEBACK", "none",
		"--ro-bind", c.Runtime, "/"}
	for _, file := range systemFiles {
		args = append(args, "--ro-bind", file.source, file.place)
	}
	return append(args, "--ro-bind", "/proc/self/fd/4", "/worker",
		// memfds have no realpath. Let bwrap consume the sealed public bytes
		// directly into private read-only mounts, never host trust files.
		"--dir", "/run/keybash", "--perms", "0444", "--ro-bind-data", "6", "/run/keybash/approved.pem", "--perms", "0444", "--ro-bind-data", "7", "/run/keybash/name",
		"--proc", "/proc", "--dev", "/dev", "--perms", "1777", "--tmpfs", "/tmp", "--remount-ro", "/", "--chdir", "/",
		"--seccomp", "5", "--", "/setpriv", "--reuid="+u, "--regid="+g, "--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all", "--no-new-privs", "--", "/worker", parent, u, g)
}

// rdpProxyPath is where the runtime holds Keybash's RDP proxy, which every
// desktop runs; the inventory requires it.
const rdpProxyPath = "opt/keybash-rdp/bin/keybash-rdp-proxy"

// runtimeHasProxy says whether the approved runtime holds the proxy: a
// regular, executable, root-owned file inside it, never a link.
func runtimeHasProxy(c ManagerConfig) bool {
	info, err := os.Lstat(filepath.Join(c.Runtime, rdpProxyPath))
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 || info.Mode().Perm()&0o022 != 0 {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == 0
}

// journalSession is what the manager's journal calls a desktop: neither whose
// it was nor to which server, which the manager is never told.
const journalSession = "remote desktop"

// This is a denylist, not a syscall allowlist. The private network deliberately
// permits native loopback sockets. The only external transport is inherited FD3.
func rdpSeccomp() []byte {
	f := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 4},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jt: 1, K: unix.AUDIT_ARCH_X86_64},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 0},
		{Code: unix.BPF_JMP | unix.BPF_JGE | unix.BPF_K, Jf: 1, K: 0x40000000},
		{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_KILL_PROCESS},
	}
	for _, call := range append([]uint32{unix.SYS_PTRACE, unix.SYS_PROCESS_VM_READV, unix.SYS_PROCESS_VM_WRITEV, unix.SYS_UNSHARE, unix.SYS_SETNS, unix.SYS_MOUNT, unix.SYS_UMOUNT2, unix.SYS_PIVOT_ROOT, unix.SYS_BPF, unix.SYS_PERF_EVENT_OPEN, unix.SYS_IO_URING_SETUP, unix.SYS_KEYCTL, unix.SYS_ADD_KEY, unix.SYS_REQUEST_KEY, unix.SYS_OPEN_BY_HANDLE_AT}, kernelSurface...) {
		f = append(f, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: call}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)})
	}
	// libc can fall back to clone when clone3 is explicitly unavailable.
	f = append(f, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 1, K: unix.SYS_CLONE3}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.ENOSYS)})
	// Native fork/thread creation is needed; namespace creation never is.
	f = append(f, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, Jf: 3, K: unix.SYS_CLONE}, unix.SockFilter{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_ABS, K: 16}, unix.SockFilter{Code: unix.BPF_JMP | unix.BPF_JSET | unix.BPF_K, Jf: 1, K: unix.CLONE_NEWNS | unix.CLONE_NEWUTS | unix.CLONE_NEWIPC | unix.CLONE_NEWUSER | unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWCGROUP}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ERRNO | uint32(unix.EPERM)}, unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW})
	var raw bytes.Buffer
	_ = binary.Write(&raw, binary.LittleEndian, f)
	return raw.Bytes()
}

func startRDPProcess(life context.Context, parent string, c ManagerConfig, transport, image, filter, input, output, cert, name *os.File) (context.Context, context.CancelFunc, <-chan struct{}, error) {
	ctx, cancel := context.WithCancel(life)
	cmd := exec.CommandContext(ctx, "/usr/bin/bwrap", rdpSandboxArgs(parent, c)...) // #nosec G204 -- fixed root tool and validated operator configuration; no IPC commands or credentials.
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	cmd.ExtraFiles = []*os.File{transport, image, filter, cert, name}
	words := &workerstart.Words{}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = input, output, words
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL, Setpgid: true}
	cmd.WaitDelay = time.Second
	done, started := make(chan struct{}), make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(done)
		if err := cmd.Start(); err != nil {
			workerstart.Tell(c.Journal, journalSession, "Bubblewrap could not be run")
			started <- err
			return
		}
		started <- nil
		_ = cmd.Wait()
		words.Tell(c.Journal, journalSession)
	}()
	if <-started != nil {
		cancel()
		return nil, nil, nil, errNative
	}
	_ = input.Close()
	_ = output.Close()
	return ctx, cancel, done, nil
}
