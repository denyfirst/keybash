//go:build browserlab

package identity

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/targetguard"
	"github.com/denyfirst/keybash/internal/terminalweb"
)

// memoryFolder is a server's account as a Files worker sees it: a few folders
// and files in memory, with the worker's rules (no replacing on rename or a
// new upload, only empty folders deleted).
type memoryFolder struct {
	mu    sync.Mutex
	nodes map[string]*memoryNode
	modes []terminalweb.FilesMode
	// While gate is set, everything but a listing waits for a step from it,
	// so a test can open another folder between two operations.
	gate chan struct{}
}
type memoryNode struct {
	dir  bool
	link bool // a link to a folder
	data []byte
	time uint32
	// A size to announce past what is there, as of a file cut short meanwhile.
	announced uint64
}

// fill puts two folders with the same names and other contents in place.
func (m *memoryFolder) fill() {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := uint32(time.Now().Unix())
	const site, old = "/srv/deploy/site", "/srv/deploy/site/old"
	for name := range m.nodes {
		if strings.HasPrefix(name, site) {
			delete(m.nodes, name)
		}
	}
	for _, name := range []string{site, old, old + "/full"} {
		m.nodes[name] = &memoryNode{dir: true, time: now}
	}
	for _, page := range []string{"page-1.txt", "page-2.txt", "page-3.txt"} {
		m.nodes[site+"/"+page] = &memoryNode{data: []byte("live " + page), time: now}
		m.nodes[old+"/"+page] = &memoryNode{data: []byte("old " + page), time: now}
	}
	m.nodes[old+"/full/inside.txt"] = &memoryNode{data: []byte("inside"), time: now}
	m.nodes[old+"/current"] = &memoryNode{link: true, time: now}
	m.nodes[old+"/short.log"] = &memoryNode{data: bytes.Repeat([]byte("line\n"), 8000), time: now, announced: 100000}
}

// control answers the browser test: hold, step and free the operations, fill
// the folders, and tree, what the server holds now.
func (m *memoryFolder) control(what string) (map[string]string, bool) {
	if what == "fill" {
		m.fill()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch what {
	case "fill", "tree":
	case "hold":
		m.gate = make(chan struct{}, 64)
	case "step":
		m.gate <- struct{}{}
	case "free":
		close(m.gate)
		m.gate = nil
	default:
		return nil, false
	}
	tree := map[string]string{}
	for name, node := range m.nodes {
		tree[strings.ToValidUTF8(name, "?")] = string(node.data[:min(len(node.data), 200)])
	}
	return tree, true
}

func newMemoryFolder() *memoryFolder {
	now := uint32(time.Now().Unix())
	return &memoryFolder{nodes: map[string]*memoryNode{
		"/srv/deploy":                 {dir: true, time: now},
		"/srv/deploy/docs":            {dir: true, time: now},
		"/srv/deploy/docs/readme.md":  {data: []byte("# docs\n"), time: now},
		"/srv/deploy/notes.txt":       {data: []byte("synthetic notes\n"), time: now},
		"/srv/deploy/invoice‮txt.exe": {data: []byte("MZ"), time: now},
		"/srv/deploy/\xff\xfe":        {data: []byte("?"), time: now},
		// Names that say less than they are.
		"/srv/deploy/names":                                                    {dir: true, time: now},
		"/srv/deploy/names/in\u00advoice.pdf":                                  {data: []byte("a"), time: now},
		"/srv/deploy/names/invoice.pdf":                                        {data: []byte("b"), time: now},
		"/srv/deploy/names/a\u3164b\U000E0041.txt":                             {data: []byte("c"), time: now},
		"/srv/deploy/names/end\u200b.txt":                                      {data: []byte("d"), time: now},
		"/srv/deploy/names/two  spaces.txt":                                    {data: []byte("e"), time: now},
		"/srv/deploy/names/" + strings.Repeat("Long report ", 14) + ".pdf.exe": {data: []byte("f"), time: now},
		"/srv/deploy/names/" + strings.Repeat("long-folder-", 14) + "-end":     {dir: true, time: now},
		"/srv/deploy/names/" + strings.Repeat("long-link-", 14) + "-tail":      {link: true, time: now},
	}}
}

func (m *memoryFolder) OpenSSH(ctx context.Context, t *targetguard.NamedTarget, pin []byte, user string, c sshkey.Credential) (terminalweb.Stream, error) {
	return echoSSHWorker{}.OpenSSH(ctx, t, pin, user, c)
}
func (m *memoryFolder) OpenFiles(ctx context.Context, _ *targetguard.NamedTarget, _ []byte, _ string, _ sshkey.Credential, mode terminalweb.FilesMode) (terminalweb.FilesStream, error) {
	m.mu.Lock()
	m.modes = append(m.modes, mode)
	m.mu.Unlock()
	s := &memoryFiles{folder: m, replies: make(chan terminalweb.FileReply, 256)}
	context.AfterFunc(ctx, func() { _ = s.Close() })
	return s, nil
}

func (m *memoryFolder) file(name string) ([]byte, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	node, ok := m.nodes[name]
	if !ok || node.dir {
		return nil, false
	}
	return bytes.Clone(node.data), true
}

type memoryFiles struct {
	folder  *memoryFolder
	mu      sync.Mutex
	closed  bool
	replies chan terminalweb.FileReply
	upload  *terminalweb.FileRequest
	body    bytes.Buffer
	cancel  uint32 // a cancel that came before its operation was looked at
	halfway uint32 // a replace that stopped halfway, and says so once cancelled
}

func (s *memoryFiles) reply(r terminalweb.FileReply) {
	if !s.closed {
		s.replies <- r
	}
}
func (s *memoryFiles) fail(id uint32, why terminalweb.FileFailure) {
	s.reply(terminalweb.FileReply{Kind: terminalweb.ReplyFailed, ID: id, Failure: why})
}
func (s *memoryFiles) done(id uint32, size uint64, where string) {
	s.reply(terminalweb.FileReply{Kind: terminalweb.ReplyDone, ID: id, Size: size, Path: where})
}

func (s *memoryFiles) Send(r terminalweb.FileRequest) error {
	s.folder.mu.Lock()
	gate := s.folder.gate
	s.folder.mu.Unlock()
	if gate == nil || r.Op == terminalweb.OpList {
		return s.handle(r)
	}
	go func() {
		<-gate
		_ = s.handle(r)
	}()
	return nil
}

func (s *memoryFiles) handle(r terminalweb.FileRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.folder
	m.mu.Lock()
	defer m.mu.Unlock()
	node, exists := m.nodes[r.Path]
	switch r.Op {
	case terminalweb.OpList:
		where := r.Path
		if where == "" {
			where = "/srv/deploy"
		}
		if folder, ok := m.nodes[where]; !ok || !folder.dir {
			s.fail(r.ID, terminalweb.FailMissing)
			return nil
		}
		var names []string
		for name := range m.nodes {
			if name != where && path.Dir(name) == where {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		var entries []terminalweb.FileEntry
		for _, name := range names {
			n := m.nodes[name]
			kind := terminalweb.KindFile
			target := terminalweb.KindOther
			if n.dir {
				kind = terminalweb.KindDir
			}
			if n.link {
				kind, target = terminalweb.KindLink, terminalweb.KindDir
			}
			entries = append(entries, terminalweb.FileEntry{Name: []byte(path.Base(name)), Kind: kind, Target: target, Size: max(uint64(len(n.data)), n.announced), Time: n.time})
		}
		if len(entries) > 0 {
			s.reply(terminalweb.FileReply{Kind: terminalweb.ReplyEntries, ID: r.ID, Entries: entries})
		}
		s.done(r.ID, 0, where)
	case terminalweb.OpMkdir:
		if exists {
			s.fail(r.ID, terminalweb.FailExists)
			return nil
		}
		m.nodes[r.Path] = &memoryNode{dir: true, time: uint32(time.Now().Unix())}
		s.done(r.ID, 0, "")
	case terminalweb.OpRename:
		if _, taken := m.nodes[r.To]; taken || !exists {
			s.fail(r.ID, terminalweb.FailExists)
			return nil
		}
		m.nodes[r.To] = node
		delete(m.nodes, r.Path)
		s.done(r.ID, 0, "")
	case terminalweb.OpRemove:
		if !exists || node.dir {
			s.fail(r.ID, terminalweb.FailFailed)
			return nil
		}
		delete(m.nodes, r.Path)
		s.done(r.ID, 0, "")
	case terminalweb.OpRmdir:
		for name := range m.nodes {
			if path.Dir(name) == r.Path {
				s.fail(r.ID, terminalweb.FailNotEmpty)
				return nil
			}
		}
		delete(m.nodes, r.Path)
		s.done(r.ID, 0, "")
	case terminalweb.OpGet:
		if !exists || node.dir {
			s.fail(r.ID, terminalweb.FailMissing)
			return nil
		}
		data, size := bytes.Clone(node.data), max(uint64(len(node.data)), node.announced)
		go func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.reply(terminalweb.FileReply{Kind: terminalweb.ReplyAccept, ID: r.ID, Size: size})
			for rest := data; len(rest) > 0; {
				n := min(len(rest), terminalweb.FileChunk)
				s.reply(terminalweb.FileReply{Kind: terminalweb.ReplyData, Data: rest[:n]})
				rest = rest[n:]
			}
			s.done(r.ID, uint64(len(data)), "")
		}()
	case terminalweb.OpPut, terminalweb.OpReplace:
		if exists && (r.Op == terminalweb.OpPut || node.dir) {
			s.fail(r.ID, terminalweb.FailExists)
			return nil
		}
		if r.Size == 0 {
			m.nodes[r.Path] = &memoryNode{time: uint32(time.Now().Unix())}
			s.done(r.ID, 0, "")
			return nil
		}
		s.upload = &r
		s.body.Reset()
		s.reply(terminalweb.FileReply{Kind: terminalweb.ReplyAccept, ID: r.ID})
		if s.cancel == r.ID {
			s.upload = nil
			s.fail(r.ID, terminalweb.FailCancelled)
		}
	}
	return nil
}

func (s *memoryFiles) Upload(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upload == nil {
		return errRefused
	}
	s.body.Write(data)
	if uint64(s.body.Len()) == s.upload.Size {
		s.folder.mu.Lock()
		defer s.folder.mu.Unlock()
		r := *s.upload
		s.upload = nil
		old := s.folder.nodes[r.Path]
		switch dir, name := path.Split(r.Path); {
		case old != nil && name == "half.txt": // stopped with the old file aside
			s.folder.nodes[dir+".keybash-replaced-0011223344556677"] = old
			delete(s.folder.nodes, r.Path)
			s.fail(r.ID, terminalweb.FailInPart)
		case old != nil && name == "late.txt": // the same, but it answers once it is cancelled
			s.folder.nodes[dir+".keybash-replaced-0011223344556677"] = old
			delete(s.folder.nodes, r.Path)
			s.halfway = r.ID
		case old != nil && name == "open.txt":
			s.fail(r.ID, terminalweb.FailNotKept)
		default:
			s.folder.nodes[r.Path] = &memoryNode{data: bytes.Clone(s.body.Bytes()), time: uint32(time.Now().Unix())}
			s.done(r.ID, r.Size, "")
		}
	}
	return nil
}
func (s *memoryFiles) Cancel(id uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.upload != nil && s.upload.ID == id {
		s.upload = nil
		s.fail(id, terminalweb.FailCancelled)
		return nil
	}
	if s.halfway == id && id != 0 {
		s.fail(id, terminalweb.FailInPart)
		return nil
	}
	s.cancel = id
	return nil
}
func (s *memoryFiles) Replies() <-chan terminalweb.FileReply { return s.replies }
func (s *memoryFiles) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		close(s.replies)
	}
	return nil
}

// TestBrowserFilesPage drives the Files page in a browser through the real
// gateway and relay: the card's Files button, a folder with a hidden
// character and an unreadable name, moving around, a new folder, an upload,
// its download, a replace, a rename, a delete, all of these again while another
// folder is opened in between, and the switch going to Download only while the
// page is open.
func TestBrowserFilesPage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Second)
	defer cancel()
	store, _, _, code := custodyFixture(t)
	server := httptest.NewUnstartedServer(nil)
	// Reached by a name on port 443 through a gate the operator named, so its
	// page and its socket carry no port and everything here passes a reverse
	// proxy. TestBrowserPasskeys opens a copy with nothing in front.
	origin := "https://keybash.test"
	catalog := catalogSSHFixture(t)
	folder := newMemoryFolder()
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{catalog}, folder, nil, sessionlimits.Default(), TargetNetworks(serverNetworks, serverProtected),
		FromSources([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}), BehindGate(netip.MustParseAddr("127.0.0.1")))
	if e != nil {
		t.Fatal("files browser fixture refused")
	}
	defer l.Close()
	control, e := token()
	if e != nil {
		t.Fatal("fixture control failed")
	}
	var account string
	server.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/__fixture/") {
			if r.Method != "POST" || r.Header.Get("X-Fixture-Control") != control {
				w.WriteHeader(403)
				return
			}
			if what, ok := strings.CutPrefix(r.URL.Path, "/__fixture/files/"); ok {
				tree, ok := folder.control(what)
				if !ok {
					w.WriteHeader(404)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(tree)
				return
			}
			alice, e := store.lookup("alice")
			if e != nil {
				w.WriteHeader(409)
				return
			}
			mode := "download"
			switch r.URL.Path {
			case "/__fixture/unanswered":
				// A delete whose answer never came, as a start records it; and
				// what is written once a person's share of the record is full,
				// and when old entries leave.
				for _, e := range []activityEntry{
					{Kind: "file-deleted", Detail: map[string]string{"path": "/srv/deploy/gone.txt", "outcome": string(terminalweb.FileUnknown)}},
					{Kind: "files-not-listed", Detail: map[string]string{"count": "12", "downloads": "1", "uploads": "7", "failed": "2", "size": "1536"}},
					{Kind: "files-not-listed", Detail: map[string]string{"count": "1"}},
					{Kind: "commands-not-shown", Detail: map[string]string{"count": "40", "why": "too-many"}},
					{Kind: "commands-not-shown", Detail: map[string]string{"count": "1", "why": "not-on-screen"}},
					{Kind: "commands-not-shown", Detail: map[string]string{"count": "3", "why": "no-enter"}},
					{Kind: "command", Detail: map[string]string{"line": "$ one\ntwo", "above": "1", "late": "yes", "unsure": "yes"}},
					{Kind: "command", Detail: map[string]string{"line": "$ three", "above": "4", "cut": "yes"}},
					{Kind: "record-limit", Detail: map[string]string{"of": "work"}},
					{Kind: "record-limit", Detail: map[string]string{"of": "changes"}},
					{Kind: "record-broken", Detail: map[string]string{"from": "1234", "of": "work"}},
					{Kind: "record-trimmed", Detail: map[string]string{"count": "90", "until": "1767225600", "of": "refused"}},
					{Kind: "record-trimmed", Detail: map[string]string{"count": "95", "until": "1767225600", "of": "work", "young": "yes"}},
				} {
					if e.Kind != "record-trimmed" && e.Kind != "record-broken" {
						e.Actor = alice.ID
					}
					if strings.HasPrefix(e.Kind, "file") || strings.HasPrefix(e.Kind, "command") {
						e.Server, e.Account = catalog.ID, account
					}
					if store.record(time.Now(), e) != nil {
						w.WriteHeader(409)
						return
					}
				}
				_, _ = w.Write([]byte("{}"))
				return
			case "/__fixture/account":
				// Alice, now an administrator, on the catalog server's
				// account, which allows upload and download.
				account, mode = accountFixture(t, l, catalog.ID, "deploy", "", alice.ID), "both"
			case "/__fixture/both":
				mode = "both"
			case "/__fixture/download-only":
				// Download only, and the mark an administrator chose, which
				// the Files page shows as the server's cards do.
				if store.markServer(alice.ID, catalog.ID, "debian") != nil {
					w.WriteHeader(409)
					return
				}
			default:
				w.WriteHeader(404)
				return
			}
			if store.setServerFiles(alice.ID, catalog.ID, mode) != nil {
				w.WriteHeader(409)
				return
			}
			l.mu.Lock()
			_ = l.reloadServersLocked()
			l.mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"account": account})
			return
		}
		l.ServeHTTP(w, r)
	})
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	gate := ordinaryGate(t, server, false, func(*http.Request) string { return "10.66.0.5" })
	config, _ := json.Marshal(struct{ Origin, Address, Code, Password, Control string }{origin, gate.Listener.Addr().String(), code, alicePassword, control})
	command := exec.CommandContext(ctx, "node", filepath.Join("..", "..", "web", "files-browser-test.mjs")) // #nosec G204 -- fixed synthetic browser driver and stdin-only fixture data.
	command.Stdin = bytes.NewReader(config)
	command.Stdout, command.Stderr = os.Stdout, os.Stderr
	if command.Run() != nil {
		t.Fatal("files page browser checks failed")
	}
	recorded := 0
	for _, entry := range entries(t, store, activityFilter{}) {
		if entry.Kind == "signed-in" || entry.Kind == "session-started" {
			recorded++
			if entry.Source != "10.66.0.5" {
				t.Errorf("%s was recorded from %q, not the browser's address", entry.Kind, entry.Source)
			}
		}
	}
	if recorded < 2 {
		t.Fatalf("%d sign-ins and sessions in Activity", recorded)
	}
	if data, ok := folder.file("/srv/deploy/reports/greeting.txt"); ok || data != nil {
		t.Fatal("the deleted file is still on the server")
	}
	if data, ok := folder.file("/srv/deploy/reports/hello.txt"); ok || data != nil {
		t.Fatal("the renamed file kept its old name")
	}
	folder.mu.Lock()
	modes := append([]terminalweb.FilesMode(nil), folder.modes...)
	folder.mu.Unlock()
	if len(modes) < 2 || modes[0] != terminalweb.FilesBoth || modes[len(modes)-1] != terminalweb.FilesDownload {
		t.Fatalf("the worker opened %v", modes)
	}
}
