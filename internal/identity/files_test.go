package identity

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/denyfirst/keybash/internal/sessionlimits"
	"github.com/denyfirst/keybash/internal/sshkey"
	"github.com/denyfirst/keybash/internal/targetguard"
	"github.com/denyfirst/keybash/internal/terminalweb"
	"golang.org/x/crypto/ssh"
)

// filesSSHWorker opens echoing terminals and Files sessions over a tiny
// folder, and counts both, so a test can show what never started. With
// refuse set it fails both instead, as the SSH worker does.
type filesSSHWorker struct {
	terminals, files atomic.Int32
	mu               sync.Mutex
	modes            []terminalweb.FilesMode
	refuse           error
	// Files sessions opened from now on answer a request only once their link
	// is closed, or never.
	late, never bool
	slow        time.Duration // how long it takes to refuse
}

func (w *filesSSHWorker) OpenSSH(ctx context.Context, t *targetguard.NamedTarget, pin []byte, user string, auth sshkey.Credential) (terminalweb.Stream, error) {
	w.terminals.Add(1)
	w.mu.Lock()
	refuse, slow := w.refuse, w.slow
	w.mu.Unlock()
	if refuse != nil {
		time.Sleep(slow)
		return nil, refuse
	}
	return echoSSHWorker{}.OpenSSH(ctx, t, pin, user, auth)
}
func (w *filesSSHWorker) OpenFiles(ctx context.Context, _ *targetguard.NamedTarget, _ []byte, _ string, _ sshkey.Credential, mode terminalweb.FilesMode) (terminalweb.FilesStream, error) {
	w.files.Add(1)
	w.mu.Lock()
	w.modes = append(w.modes, mode)
	refuse, late, never, slow := w.refuse, w.late, w.never, w.slow
	w.mu.Unlock()
	if refuse != nil {
		time.Sleep(slow)
		return nil, refuse
	}
	s := &folderStream{replies: make(chan terminalweb.FileReply, 16), late: late, never: never}
	context.AfterFunc(ctx, func() { _ = s.Close() })
	return s, nil
}

type folderStream struct {
	mu          sync.Mutex
	closed      bool
	replies     chan terminalweb.FileReply
	late, never bool
	waiting     []terminalweb.FileReply // said once the link closes
}

func (s *folderStream) Send(r terminalweb.FileRequest) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errRefused
	}
	if r.Op == terminalweb.OpList {
		s.replies <- terminalweb.FileReply{Kind: terminalweb.ReplyEntries, ID: r.ID, Entries: []terminalweb.FileEntry{{Name: []byte("notes.txt"), Kind: terminalweb.KindFile, Size: 5}}}
		s.replies <- terminalweb.FileReply{Kind: terminalweb.ReplyDone, ID: r.ID, Path: "/srv/deploy"}
		return nil
	}
	switch done := (terminalweb.FileReply{Kind: terminalweb.ReplyDone, ID: r.ID}); {
	case s.never:
	case s.late:
		s.waiting = append(s.waiting, done)
	default:
		s.replies <- done
	}
	return nil
}
func (s *folderStream) Upload([]byte) error                   { return nil }
func (s *folderStream) Cancel(uint32) error                   { return nil }
func (s *folderStream) Replies() <-chan terminalweb.FileReply { return s.replies }
func (s *folderStream) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed {
		s.closed = true
		for _, reply := range s.waiting {
			s.replies <- reply
		}
		close(s.replies)
	}
	return nil
}

type filesLab struct {
	*adminLab
	worker  *filesSSHWorker
	origin  string
	https   *httptest.Server
	server  string // an SSH server alice added
	account string // its account, with bob on it
	bob     *custodyClient
}

func filesFixture(t *testing.T) *filesLab {
	t.Helper()
	store, _, _ := bootstrapped(t)
	https := httptest.NewUnstartedServer(nil)
	origin := "https://" + https.Listener.Addr().String()
	f := &adminLab{t: t, store: store, now: time.Now(), target: catalogSSHFixture(t)}
	_, _, codes := enrollFixture(t, store, "alice", f.now)
	worker := &filesSSHWorker{}
	l, e := NewRemoteLabWithLimits(origin, store, []RemoteTarget{f.target}, worker, nil, sessionlimits.Default(), TargetNetworks(serverNetworks, serverProtected))
	if e != nil {
		t.Fatal("remote constructor refused")
	}
	t.Cleanup(func() { _ = l.Close() })
	https.Config.Handler = l
	https.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	https.StartTLS()
	t.Cleanup(https.Close)
	scans := &fixtureScans{keys: map[netip.AddrPort]ssh.PublicKey{}}
	f.l = l
	l.mu.Lock()
	l.now = func() time.Time { return f.now }
	l.remote.scan = scans.scan
	l.mu.Unlock()
	f.alice = &custodyClient{t: t, l: l}
	f.alice.login()
	f.alice.session("challenge")
	f.alice.expect("POST", "/api/mfa/verify", inputJSON(map[string]string{"code": codes[0]}), 204)
	f.alice.session("ready")
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": codes[1]}), 204)
	f.codes = codes[2:]
	server, _ := addServerFixture(t, f.alice, scans, "Build", "10.20.0.7:22")
	bob, b := f.person("bob", roleUser)
	account := accountFixture(t, l, server, "deploy", "", b.ID)
	return &filesLab{adminLab: f, worker: worker, origin: origin, https: https, server: server, account: account, bob: bob}
}

func (f *filesLab) card() accessRow {
	f.t.Helper()
	var rows []accessRow
	if json.Unmarshal(f.bob.expect("GET", "/api/access", "", 200).Body.Bytes(), &rows) != nil || len(rows) != 1 {
		f.t.Fatal("access list malformed")
	}
	return rows[0]
}

func (f *filesLab) setFiles(value string) {
	f.t.Helper()
	f.alice.expect("POST", "/api/servers/"+f.server+"/files", inputJSON(map[string]string{"files": value}), 204)
}

// lease asks for a lease the way a page does, at path.
func (f *filesLab) lease(path string, status int) string {
	f.t.Helper()
	w := f.bob.expect("POST", path, inputJSON(map[string]string{"account": f.account}), status)
	var data struct{ Lease, Mode string }
	if status == 200 && (json.Unmarshal(w.Body.Bytes(), &data) != nil || len(data.Lease) != 43) {
		f.t.Fatal("lease missing")
	}
	return data.Lease
}

// socket opens a socket at path and sends the page's proof with lease.
func (f *filesLab) socket(ctx context.Context, path, lease string) *websocket.Conn {
	f.t.Helper()
	header := http.Header{"Origin": []string{f.origin}, "Cookie": []string{f.bob.cookie.String()}}
	conn, _, e := websocket.Dial(ctx, strings.Replace(f.origin, "https:", "wss:", 1)+path, &websocket.DialOptions{HTTPClient: f.https.Client(), HTTPHeader: header})
	if e != nil {
		f.t.Fatalf("socket %s refused: %v", path, e)
	}
	if conn.Write(ctx, websocket.MessageText, []byte(inputJSON(map[string]string{"csrf": f.bob.csrf, "lease": lease}))) != nil {
		f.t.Fatal("proof write failed")
	}
	return conn
}

func TestFilesSwitchIsAnAdministratorsChoice(t *testing.T) {
	f := filesFixture(t)
	dave, _ := f.person("dave", roleAuditor)
	page := "/remote/files/" + f.account
	if f.card().Files != "" {
		t.Fatal("a new server allows files")
	}
	f.lease("/api/remote/files", 401)
	if w := f.bob.call("GET", page, ""); w.Code != 404 || strings.Contains(w.Body.String(), `data-owned-remote="files"`) {
		t.Fatalf("the Files page opened while files are off: %d", w.Code)
	}

	path := "/api/servers/" + f.server + "/files"
	for _, body := range []string{
		inputJSON(map[string]string{"files": "all"}), inputJSON(map[string]string{"files": ""}), inputJSON(map[string]string{"files": "Both"}),
		inputJSON(map[string]string{"files": "both", "server": "x"}), `{"files":true}`, `not json`,
	} {
		f.alice.expect("POST", path, body, 400)
	}
	for _, c := range []*custodyClient{f.bob, dave} {
		c.expect("POST", path, inputJSON(map[string]string{"files": "both"}), 403)
	}
	f.alice.expect("POST", "/api/servers/"+strings.Repeat("e", 32)+"/files", inputJSON(map[string]string{"files": "both"}), 404)
	if f.card().Files != "" {
		t.Fatal("a refused request changed the switch")
	}

	f.setFiles("download")
	if card := f.card(); card.Files != "download" || card.Trust != "verified" {
		t.Fatalf("card after download only: %+v", card)
	}
	if row, _ := serverRow(listServersView(t, f.alice), f.server); row.Files != "download" {
		t.Fatalf("server row: %+v", row)
	}
	if w := f.bob.call("GET", page, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `data-owned-remote="files"`) {
		t.Fatalf("the Files page did not open: %d", w.Code)
	}
	w := f.bob.expect("POST", "/api/remote/files", inputJSON(map[string]string{"account": f.account}), 200)
	if !strings.Contains(w.Body.String(), `"mode":"download"`) {
		t.Fatalf("grant: %s", w.Body.String())
	}
	f.bob.expect("POST", "/api/remote/files", inputJSON(map[string]string{"account": f.account, "mode": "both"}), 400)
	dave.expect("POST", "/api/remote/files", inputJSON(map[string]string{"account": f.account}), 403)

	// A change, like any server change, needs a fresh factor.
	f.advance(freshProof + time.Minute)
	f.alice.expect("POST", path, inputJSON(map[string]string{"files": "both"}), 428)
	f.alice.expect("POST", "/api/reauth", inputJSON(map[string]string{"code": f.codes[0]}), 204)
	f.setFiles("both")
	if f.card().Files != "both" {
		t.Fatal("upload and download did not take")
	}
	f.setFiles("off")
	if f.card().Files != "" {
		t.Fatal("off did not take")
	}
	f.lease("/api/remote/files", 401)
	if list, _ := f.store.listServers(); !strings.Contains(func() string {
		for _, s := range list {
			if s.ID == f.server {
				return "files=" + s.Files + ";"
			}
		}
		return ""
	}(), "files=;") {
		t.Fatal("the stored record kept a setting after off")
	}
}

func TestFilesSettingBelongsToSSH(t *testing.T) {
	for _, c := range []struct {
		protocol, files string
		ok              bool
	}{{"ssh", "", true}, {"ssh", "download", true}, {"ssh", "both", true}, {"rdp", "", true}, {"rdp", "download", false}, {"rdp", "both", false}, {"ssh", "all", false}, {"ssh", "off", false}} {
		if validFilesSetting(c.protocol, c.files) != c.ok {
			t.Errorf("%s with %q: want %v", c.protocol, c.files, c.ok)
		}
	}
}

// A terminal's lease never opens Files, a Files lease never opens a
// terminal, and the Files socket opens what the server allows.
func TestFilesSocketTakesOnlyAFilesLease(t *testing.T) {
	f := filesFixture(t)
	f.setFiles("both")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	refused := func(conn *websocket.Conn) {
		t.Helper()
		if _, data, e := conn.Read(ctx); e == nil {
			t.Fatalf("the socket answered %q", data)
		}
	}
	// With no lease waiting, the cookie alone opens no socket (ADR 0032).
	conn, response, e := websocket.Dial(ctx, strings.Replace(f.origin, "https:", "wss:", 1)+"/api/remote/files-socket", &websocket.DialOptions{HTTPClient: f.https.Client(), HTTPHeader: http.Header{"Origin": []string{f.origin}, "Cookie": []string{f.bob.cookie.String()}}})
	if e == nil {
		conn.CloseNow()
		t.Fatal("a socket opened with no lease")
	}
	if response == nil || response.StatusCode != 403 {
		t.Fatalf("a socket with no lease answered %v", response)
	}
	refused(f.socket(ctx, "/api/remote/files-socket", f.lease("/api/remote/open", 200)))
	refused(f.socket(ctx, "/api/remote/socket", f.lease("/api/remote/files", 200)))
	if f.worker.files.Load() != 0 || f.worker.terminals.Load() != 0 {
		t.Fatal("a lease of the other kind started a worker")
	}

	conn = f.socket(ctx, "/api/remote/files-socket", f.lease("/api/remote/files", 200))
	_, data, e := conn.Read(ctx)
	var ready struct{ Type, Mode, Server, Account, Host, System string }
	if e != nil || json.Unmarshal(data, &ready) != nil || ready.Type != "ready" || ready.Mode != "both" || ready.Server != "Build" || ready.Account != "deploy" || ready.System != "" || strings.Contains(string(data), `"system"`) {
		t.Fatalf("ready = %q, %v", data, e)
	}
	if conn.Write(ctx, websocket.MessageText, []byte(`{"type":"list","id":1,"path":""}`)) != nil {
		t.Fatal("write failed")
	}
	if _, data, e = conn.Read(ctx); e != nil || !strings.Contains(string(data), `"name":"notes.txt"`) {
		t.Fatalf("entries = %q, %v", data, e)
	}
	if _, data, e = conn.Read(ctx); e != nil || !strings.Contains(string(data), `"type":"done"`) {
		t.Fatalf("done = %q, %v", data, e)
	}

	// Changing the switch ends the open Files session, and says why.
	f.setFiles("download")
	if _, data, e = conn.Read(ctx); e != nil || string(data) != `{"type":"ended","reason":"access-changed"}` {
		t.Fatalf("after the switch changed: %q, %v", data, e)
	}
	f.worker.mu.Lock()
	modes := append([]terminalweb.FilesMode(nil), f.worker.modes...)
	f.worker.mu.Unlock()
	if len(modes) != 1 || modes[0] != terminalweb.FilesBoth {
		t.Fatalf("the worker opened %v", modes)
	}
	// The new session opens with the new mode, and with the mark an
	// administrator chose for the server since, as its cards show it.
	f.alice.expect("POST", "/api/servers/"+f.server+"/system", inputJSON(map[string]string{"system": "ubuntu"}), 204)
	conn = f.socket(ctx, "/api/remote/files-socket", f.lease("/api/remote/files", 200))
	if _, data, e = conn.Read(ctx); e != nil || json.Unmarshal(data, &ready) != nil || ready.Mode != "download" || ready.System != "ubuntu" {
		t.Fatalf("ready after the change = %q, %v", data, e)
	}
}

// Without the session, from another origin or site, or without exactly its
// proof in the first message, neither a terminal's nor the Files socket starts
// anything, as a desktop's does not (TestTheDesktopRefusesWithoutItsProof).
func TestTheSSHSocketsRefuseWithoutTheirProof(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	for _, one := range []struct {
		lease, socket string
		started       func(*filesSSHWorker) int32
	}{
		{"/api/remote/open", "/api/remote/socket", func(w *filesSSHWorker) int32 { return w.terminals.Load() }},
		{"/api/remote/files", "/api/remote/files-socket", func(w *filesSSHWorker) int32 { return w.files.Load() }},
	} {
		f := filesFixture(t)
		f.setFiles("both")
		cookie := []string{f.bob.cookie.String()}
		good := http.Header{"Origin": []string{f.origin}, "Cookie": cookie}
		dial := func(header http.Header) (*websocket.Conn, int) {
			conn, response, e := websocket.Dial(ctx, strings.Replace(f.origin, "https:", "wss:", 1)+one.socket, &websocket.DialOptions{HTTPClient: f.https.Client(), HTTPHeader: header})
			if e != nil {
				conn = nil
			}
			if response == nil {
				t.Fatalf("%s did not answer: %v", one.socket, e)
			}
			return conn, response.StatusCode
		}
		// None of these redeems the lease, so one lease serves them all, and
		// then opens its one session below.
		raw := f.lease(one.lease, 200)
		for name, header := range map[string]http.Header{
			"no session":     {"Origin": []string{f.origin}},
			"no origin":      {"Cookie": cookie},
			"another origin": {"Origin": []string{"https://attacker.invalid"}, "Cookie": cookie},
			// The WebSocket library checks only the host; the gateway wants
			// its exact origin.
			"the same host without TLS": {"Origin": []string{strings.Replace(f.origin, "https:", "http:", 1)}, "Cookie": cookie},
			"another site":              {"Origin": []string{f.origin}, "Cookie": cookie, "Sec-Fetch-Site": []string{"cross-site"}},
			"another person":            {"Origin": []string{f.origin}, "Cookie": []string{f.alice.cookie.String()}},
		} {
			if conn, code := dial(header); conn != nil || code != 403 {
				if conn != nil {
					_ = conn.CloseNow()
				}
				t.Errorf("%s with %s: %d", one.socket, name, code)
			}
		}
		proof := func(csrf, lease string) []byte {
			return []byte(inputJSON(map[string]string{"csrf": csrf, "lease": lease}))
		}
		for name, first := range map[string]struct {
			kind websocket.MessageType
			data []byte
		}{
			"another session's page": {websocket.MessageText, proof(f.alice.csrf, raw)},
			"no page":                {websocket.MessageText, proof("", raw)},
			"another lease":          {websocket.MessageText, proof(f.bob.csrf, strings.Repeat("A", 43))},
			"the lease alone":        {websocket.MessageText, []byte(inputJSON(map[string]string{"lease": raw}))},
			"one field too many":     {websocket.MessageText, []byte(inputJSON(map[string]string{"csrf": f.bob.csrf, "lease": raw, "more": ""}))},
			"a binary message":       {websocket.MessageBinary, proof(f.bob.csrf, raw)},
		} {
			conn, code := dial(good)
			if conn == nil {
				t.Fatalf("%s with %s: %d", one.socket, name, code)
			}
			_ = conn.Write(ctx, first.kind, first.data)
			if _, data, e := conn.Read(ctx); e == nil {
				t.Errorf("%s with %s answered %q", one.socket, name, data)
			}
			_ = conn.CloseNow()
		}
		if n := one.started(f.worker); n != 0 {
			t.Fatalf("%s: %d started without their proof", one.socket, n)
		}
		// The lease opens one session, once, though another waits.
		f.lease(one.lease, 200)
		conn := f.socket(ctx, one.socket, raw)
		defer conn.CloseNow()
		if _, data, e := conn.Read(ctx); e != nil || !strings.Contains(string(data), `"type":"ready"`) {
			t.Fatalf("%s with its proof: %q, %v", one.socket, data, e)
		}
		again := f.socket(ctx, one.socket, raw)
		if _, data, e := again.Read(ctx); e == nil {
			t.Errorf("%s: a used lease answered %q", one.socket, data)
		}
		_ = again.CloseNow()
		if n := one.started(f.worker); n != 1 {
			t.Errorf("%s: one lease started %d", one.socket, n)
		}
	}
}

// A Files lease granted before the server was switched off opens nothing.
func TestFilesLeaseIsCheckedAgainAtRedeem(t *testing.T) {
	f := filesFixture(t)
	f.setFiles("both")
	lease := f.lease("/api/remote/files", 200)
	f.setFiles("off")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	f.lease("/api/remote/open", 200) // a terminal's still waits, so the socket opens
	conn := f.socket(ctx, "/api/remote/files-socket", lease)
	if _, data, e := conn.Read(ctx); e == nil {
		t.Fatalf("a lease from before the switch went off answered %q", data)
	}
	if f.worker.files.Load() != 0 {
		t.Fatal("a stale lease started a Files worker")
	}

	// The redeem checks the mode itself, not only through the reload that
	// drops a changed lease: here the mode moves under a lease that stayed.
	f.setFiles("both")
	lease = f.lease("/api/remote/files", 200)
	f.l.mu.Lock()
	info := f.l.remote.accounts[f.account]
	info.files = "download"
	f.l.remote.accounts[f.account] = info
	f.l.mu.Unlock()
	conn = f.socket(ctx, "/api/remote/files-socket", lease)
	if _, data, e := conn.Read(ctx); e == nil {
		t.Fatalf("a lease for another mode answered %q", data)
	}
	if f.worker.files.Load() != 0 {
		t.Fatal("a lease for another mode started a Files worker")
	}
}

// A server that says nothing for all the time a start may take is told as one
// that could not be reached: Keybash does not hang up before it knows.
func TestAServerThatIsSilentToTheEndIsTold(t *testing.T) {
	f := filesFixture(t)
	f.setFiles("both")
	f.worker.mu.Lock()
	f.worker.refuse, f.worker.slow = errors.New("synthetic silence"), terminalweb.StartLimit+500*time.Millisecond
	f.worker.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	terminal := f.socket(ctx, "/api/remote/socket", f.lease("/api/remote/open", 200))
	defer terminal.CloseNow()
	files := f.socket(ctx, "/api/remote/files-socket", f.lease("/api/remote/files", 200))
	defer files.CloseNow()
	for name, conn := range map[string]*websocket.Conn{"terminal": terminal, "Files": files} {
		if _, data, e := conn.Read(ctx); e != nil || string(data) != `{"type":"ended","reason":"unreachable"}` {
			t.Errorf("%s: the page was told %q, %v", name, data, e)
		}
	}
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		told := 0
		for _, e := range readActivityPage(t, f.alice, "").Entries {
			if e.Kind == "session-ended" && e.Detail["why"] == "unreachable" {
				told++
			}
		}
		if told == 2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d ends of two are in the record with why", told)
		}
	}
}

// A server that shows another identity than its approved one ends a terminal
// and a Files session before they start: the page is told by its own word,
// and the record says why, and so do they of a worker Keybash itself could not
// start, apart from a server that cannot be reached, which the page is told
// too, as is everything else that keeps a session from starting.
func TestAChangedServerIdentityIsToldAndRecorded(t *testing.T) {
	f := filesFixture(t)
	f.setFiles("both")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ended := func() []activityEntry {
		var all []activityEntry
		for _, e := range readActivityPage(t, f.alice, "").Entries {
			if e.Kind == "session-ended" {
				all = append(all, e)
			}
		}
		return all
	}
	for _, c := range []struct {
		refuse error
		said   string
		why    string
	}{
		{terminalweb.ReasonIdentityChanged, `{"type":"ended","reason":"identity-changed"}`, "identity-changed"},
		{terminalweb.ReasonNotStarted, `{"type":"ended","reason":"not-started"}`, "not-started"},
		{errors.New("synthetic worker failure"), `{"type":"ended","reason":"unreachable"}`, "unreachable"},
		// The record may say more than the page is told.
		{terminalweb.ReasonRefused, `{"type":"ended","reason":"unreachable"}`, "refused"},
	} {
		for _, paths := range [][2]string{{"/api/remote/open", "/api/remote/socket"}, {"/api/remote/files", "/api/remote/files-socket"}} {
			f.worker.mu.Lock()
			f.worker.refuse = c.refuse
			f.worker.mu.Unlock()
			before := len(ended())
			conn := f.socket(ctx, paths[1], f.lease(paths[0], 200))
			_, data, e := conn.Read(ctx)
			if e != nil || string(data) != c.said {
				t.Fatalf("%s, %v: the page was told %q, %v", paths[1], c.refuse, data, e)
			}
			if _, _, e := conn.Read(ctx); e == nil {
				t.Fatalf("%s, %v: the socket stayed open after a session that did not start", paths[1], c.refuse)
			}
			_ = conn.CloseNow()
			var last activityEntry
			for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
				if all := ended(); len(all) > before {
					for _, e := range all {
						if e.Seq > last.Seq {
							last = e
						}
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s, %v: no session-ended entry", paths[1], c.refuse)
				}
			}
			if last.Detail["why"] != c.why {
				t.Fatalf("%s, %v: the record says %q", paths[1], c.refuse, last.Detail["why"])
			}
		}
	}
	f.worker.mu.Lock()
	f.worker.refuse = nil
	f.worker.mu.Unlock()
	f.openTerminal(ctx).conn.CloseNow()
}
