package sshtransport

import (
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/terminalweb"
	"golang.org/x/crypto/ssh"
)

// replaceFile sends one replace through a Files worker, says how the page is
// told it ended, and waits for the worker's end. "ended" is a session that
// ended before the answer.
func replaceFile(t *testing.T, serve func(ssh.Channel), name string, content []byte) string {
	t.Helper()
	return writeFile(t, serve, terminalweb.OpReplace, name, len(content), content)
}

// writeFile is replaceFile for either way to write a file, announced with size.
func writeFile(t *testing.T, serve func(ssh.Channel), op terminalweb.FileOp, name string, size int, content []byte) string {
	t.Helper()
	parent, _, done := filesWorkerFixture(t, kindFiles, "both", serve)
	if kind, _ := readFrameWithin(t, parent); kind != frameReady {
		t.Fatalf("frame %d, not ready", kind)
	}
	how := askWrite(t, parent, op, name, size, content)
	_ = parent.Close()
	endsWithin(t, done)
	return how
}

func askWrite(t *testing.T, parent net.Conn, op terminalweb.FileOp, name string, size int, content []byte) string {
	t.Helper()
	data, ok := encodeFileRequest(terminalweb.FileRequest{ID: 1, Op: op, Path: name, Size: uint64(size)}) // #nosec G115 -- a test's own length
	if !ok || writeWorkerFrame(parent, frameFileRequest, data) != nil {
		t.Fatal("request not sent")
	}
	for {
		_ = parent.SetReadDeadline(time.Now().Add(5 * time.Second))
		kind, reply, err := readWorkerFrame(parent)
		if err != nil {
			return "ended"
		}
		switch kind {
		case frameFileAccept:
			_ = writeWorkerFrame(parent, frameFileData, content)
		case frameFileDone:
			return ""
		case frameFileFailed:
			_, why, _ := decodeFailed(reply)
			return string(why)
		default:
			t.Fatalf("frame %d", kind)
		}
	}
}

// steps are the two ways a server lets a file be replaced.
var steps = map[string]bool{"in one step": true, "aside": false}

// A replaced file keeps who may do what with it, or stays. While the new one
// is on its way nobody but its owner can open it.
func TestAReplaceKeepsWhoMayDoWhat(t *testing.T) {
	const deploy, www = 1000, 33
	for how, posix := range steps {
		for _, c := range []struct {
			name   string
			old    memoryFile
			uid    uint32
			groups []uint32
			refuse map[byte]int
			told   string
			left   memoryFile // mode, uid and gid
		}{
			{"a secret", memoryFile{mode: 0600, uid: deploy, gid: deploy}, deploy, nil, nil, "", memoryFile{mode: 0600, uid: deploy, gid: deploy}},
			{"a script", memoryFile{mode: 0755, uid: deploy, gid: deploy}, deploy, nil, nil, "", memoryFile{mode: 0755, uid: deploy, gid: deploy}},
			{"more than the umask leaves", memoryFile{mode: 0666, uid: deploy, gid: deploy}, deploy, nil, nil, "", memoryFile{mode: 0666, uid: deploy, gid: deploy}},
			{"a program run as its owner", memoryFile{mode: 04755, uid: deploy, gid: deploy}, deploy, nil, nil, "", memoryFile{mode: 0755, uid: deploy, gid: deploy}},
			{"for another group of the account", memoryFile{mode: 0640, uid: deploy, gid: www}, deploy, []uint32{www}, nil, "", memoryFile{mode: 0640, uid: deploy, gid: www}},
			{"for a group the account is not in", memoryFile{mode: 0640, uid: deploy, gid: www}, deploy, nil, nil, "not-kept", memoryFile{mode: 0640, uid: deploy, gid: www}},
			{"for a group with less than others", memoryFile{mode: 0604, uid: deploy, gid: www}, deploy, nil, nil, "not-kept", memoryFile{mode: 0604, uid: deploy, gid: www}},
			{"for a group that is like everybody", memoryFile{mode: 0644, uid: deploy, gid: www}, deploy, nil, nil, "", memoryFile{mode: 0644, uid: deploy, gid: deploy}},
			{"somebody else's", memoryFile{mode: 0664, uid: 1001, gid: www}, deploy, []uint32{www}, nil, "", memoryFile{mode: 0664, uid: deploy, gid: www}},
			{"by root", memoryFile{mode: 0640, uid: deploy, gid: www}, 0, nil, nil, "", memoryFile{mode: 0640, uid: deploy, gid: www}},
			{"by root, who may not give it away", memoryFile{mode: 0600, uid: deploy, gid: 0}, 0, nil, map[byte]int{sftpFsetstat: sftpDenied}, "not-kept", memoryFile{mode: 0600, uid: deploy, gid: 0}},
			{"where nothing may be set", memoryFile{mode: 0644, uid: deploy, gid: deploy}, deploy, nil, map[byte]int{sftpFsetstat: sftpUnsupported}, "not-kept", memoryFile{mode: 0644, uid: deploy, gid: deploy}},
			{"where nothing has to be set", memoryFile{mode: 0600, uid: deploy, gid: deploy}, deploy, nil, map[byte]int{sftpFsetstat: sftpUnsupported}, "", memoryFile{mode: 0600, uid: deploy, gid: deploy}},
		} {
			t.Run(c.name+", "+how, func(t *testing.T) {
				t.Parallel()
				old := c.old
				old.data = []byte("old")
				m := &memorySFTP{files: map[string]*memoryFile{"/srv/a": &old}, uid: c.uid, gid: c.uid, groups: c.groups, refuse: c.refuse, posix: posix}
				m.before = func(kind byte) {
					m.mu.Lock()
					defer m.mu.Unlock()
					for name, f := range m.files {
						if kind == sftpWrite && strings.Contains(name, "upload") && f.mode&0077 != 0 {
							t.Errorf("while it is written it has the mode %#o", f.mode)
						}
					}
				}
				if told := replaceFile(t, m.serve, "/srv/a", []byte("new")); told != c.told {
					t.Errorf("the page is told %q, want %q", told, c.told)
				}
				want := map[bool]string{true: "new", false: "old"}[c.told == ""]
				if got := m.files["/srv/a"]; len(m.files) != 1 || got == nil || string(got.data) != want || got.mode != c.left.mode && want == "new" || got.uid != c.left.uid || got.gid != c.left.gid {
					t.Errorf("the server has %s, %+v", m.list(), got)
				}
			})
		}
	}
}

// Wherever a replace is refused, one of the two files is there whole, and the
// page is told when it is under a hidden name.
func TestARefusedReplaceLosesNoFile(t *testing.T) {
	taken := func(m *memorySFTP, name string) {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.files[name] == nil { // a service writes its defaults when its file is gone
			m.files[name] = &memoryFile{data: []byte("defaults"), mode: 0644}
		}
	}
	for _, c := range []struct {
		name  string
		posix bool
		set   func(m *memorySFTP)
		told  string
		left  string // with the random part of a hidden name as *
	}{
		{"no rename in one step", true, func(m *memorySFTP) { m.refuse = map[byte]int{sftpExtended: sftpDenied} }, "denied", `/srv/a 0640 "old"`},
		{"no rename", false, func(m *memorySFTP) { m.refuse = map[byte]int{sftpRename: sftpDenied} }, "denied", `/srv/a 0640 "old"`},
		{"no removal", false, func(m *memorySFTP) { m.refuse = map[byte]int{sftpRemove: sftpDenied} }, "in-part", `/srv/.keybash-replaced-* 0640 "old"; /srv/a 0640 "new"`},
		{"the name is taken again", false, func(m *memorySFTP) {
			m.before = func(kind byte) {
				if kind == sftpRename {
					taken(m, "/srv/a")
				}
			}
		}, "in-part", `/srv/.keybash-replaced-* 0640 "old"; /srv/a 0644 "defaults"`},
		{"only the second rename fails", false, func(m *memorySFTP) {
			n := 0
			m.before = func(kind byte) {
				if kind == sftpRename {
					n++
					m.refuse = map[byte]int{sftpRename: map[bool]int{true: sftpFailure}[n == 2]}
				} else {
					m.refuse = nil
				}
			}
		}, "failed", `/srv/a 0640 "old"`},
		{"it is gone already", false, func(m *memorySFTP) { m.before = gone(m, sftpRename) }, "missing", ""},
		{"one step that is not one", true, func(m *memorySFTP) {
			m.refuse, m.before = map[byte]int{sftpExtended: sftpFailure}, gone(m, sftpExtended)
		}, "in-part", `/srv/.keybash-upload-* 0640 "new"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			m := &memorySFTP{files: map[string]*memoryFile{"/srv/a": {data: []byte("old"), mode: 0640}}, posix: c.posix}
			c.set(m)
			if told := replaceFile(t, m.serve, "/srv/a", []byte("new")); told != c.told {
				t.Errorf("the page is told %q, want %q", told, c.told)
			}
			if got := hiddenAsStars(m.list()); got != c.left {
				t.Errorf("the server has %s, want %s", got, c.left)
			}
		})
	}
}

// A new file whose hidden part does not get its name leaves nothing behind, and
// the page is told why.
func TestAnUploadThatGetsNoNameLeavesNothing(t *testing.T) {
	for _, c := range []struct {
		name string
		set  func(m *memorySFTP)
		told string
		left string
	}{
		{"no rename", func(m *memorySFTP) { m.refuse = map[byte]int{sftpRename: sftpDenied} }, "denied", ""},
		{"the name is taken meanwhile", func(m *memorySFTP) {
			m.before = func(kind byte) {
				if kind == sftpRename {
					m.mu.Lock()
					defer m.mu.Unlock()
					m.files["/srv/a"] = &memoryFile{data: []byte("theirs"), mode: 0644}
				}
			}
		}, "exists", `/srv/a 0644 "theirs"`},
		{"it gets its name", func(*memorySFTP) {}, "", `/srv/a 0644 "new"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			m := &memorySFTP{files: map[string]*memoryFile{}}
			c.set(m)
			if told := writeFile(t, m.serve, terminalweb.OpPut, "/srv/a", 3, []byte("new")); told != c.told {
				t.Errorf("the page is told %q, want %q", told, c.told)
			}
			if got := hiddenAsStars(m.list()); got != c.left {
				t.Errorf("the server has %s, want %s", got, c.left)
			}
		})
	}
}

// The gateway sends a worker no more than the upload announced. A worker that
// gets more ends, and the old file stays.
func TestAWorkerTakesNoMoreThanAnnounced(t *testing.T) {
	for _, op := range []terminalweb.FileOp{terminalweb.OpPut, terminalweb.OpReplace} {
		m := &memorySFTP{files: map[string]*memoryFile{}}
		left := ""
		if op == terminalweb.OpReplace {
			m.files["/srv/a"], left = &memoryFile{data: []byte("old"), mode: 0600}, `/srv/a 0600 "old"`
		}
		if told := writeFile(t, m.serve, op, "/srv/a", 3, []byte("more")); told != "ended" {
			t.Errorf("%s: the page is told %q, and the session goes on", op, told)
		}
		if got := m.list(); strings.Contains(got, "more") || strings.Contains(got, "mor") || op == terminalweb.OpReplace && !strings.Contains(got, left) {
			t.Errorf("%s: the server has %s", op, got)
		}
	}
}

// gone removes /srv/a right before the server serves a request of kind.
func gone(m *memorySFTP, kind byte) func(byte) {
	return func(k byte) {
		if k == kind {
			m.mu.Lock()
			defer m.mu.Unlock()
			delete(m.files, "/srv/a")
		}
	}
}

// hiddenAsStars writes the random part of each hidden name as *.
func hiddenAsStars(list string) string {
	for _, what := range []string{".keybash-upload-", ".keybash-replaced-"} {
		parts := strings.Split(list, what)
		for i := 1; i < len(parts); i++ {
			parts[i] = "*" + parts[i][16:]
		}
		list = strings.Join(parts, what)
	}
	return list
}

// The connection ends before or after any one request of a replace: the old
// file or the new one is there whole, under its name or a hidden one.
func TestAReplaceCutAnywhereLosesNoFile(t *testing.T) {
	for how, posix := range steps {
		t.Run(how, func(t *testing.T) {
			t.Parallel()
			finished := false
			for cut := 1; !finished; cut++ {
				if cut > 40 {
					t.Fatal("a replace that never finishes")
				}
				for _, served := range []bool{false, true} {
					m := &memorySFTP{files: map[string]*memoryFile{"/srv/a": {data: []byte("old"), mode: 0600}}, posix: posix}
					requests := 0
					var channel ssh.Channel
					m.before = func(byte) {
						if requests++; requests == cut && !served || requests == cut+1 && served {
							_ = channel.Close()
							m.mu.Lock()
							m.refuse = map[byte]int{}
							for kind := range byte(201) {
								m.refuse[kind] = sftpFailure
							}
							m.mu.Unlock()
						}
					}
					told := replaceFile(t, func(ch ssh.Channel) { channel = ch; m.serve(ch) }, "/srv/a", []byte("new"))
					list := m.list()
					if named := strings.Contains(list, `/srv/a 0600 "`); !strings.Contains(list, `"old"`) && !strings.Contains(list, `/srv/a 0600 "new"`) || !named && posix {
						t.Errorf("cut at request %d (served: %v): the page is told %q, the server has %s", cut, served, told, list)
					}
					if told == "" && !strings.Contains(list, `/srv/a 0600 "new"`) {
						t.Errorf("cut at request %d: the page is told it is done, the server has %s", cut, list)
					}
					finished = told == "" && requests < cut
				}
			}
		})
	}
}

// A server that accepts Files and says nothing never becomes a page that says
// ready: the worker gives up, and ends by itself.
func TestASilentFilesServerIsNotReady(t *testing.T) {
	saved := filesSetup
	filesSetup = 200 * time.Millisecond
	defer func() { filesSetup = saved }()
	for name, serve := range map[string]func(ssh.Channel){
		"silent":      func(ch ssh.Channel) { _, _ = io.Copy(io.Discard, ch) },
		"half a word": func(ch ssh.Channel) { _, _ = ch.Write([]byte{0, 0, 0, 5, 2, 0}); _, _ = io.Copy(io.Discard, ch) },
		"gone":        func(ch ssh.Channel) { _ = ch.Close() },
		"another protocol's": func(ch ssh.Channel) {
			fmt.Fprint(ch, "This service allows sftp connections only.\n")
			_, _ = io.Copy(io.Discard, ch)
		},
	} {
		parent, _, done := filesWorkerFixture(t, kindFiles, "both", serve)
		if kind, _ := readFrameWithin(t, parent); kind != frameFailed {
			t.Errorf("%s: frame %d", name, kind)
		}
		endsWithin(t, done)
	}
}
