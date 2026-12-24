package updates

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/denyfirst/keybash/internal/sshsig"
)

// The checker connects only to a public address on port 443. The address
// judged is the one really dialled, after the name was resolved.
func TestOnlyPublicAddressesAreDialled(t *testing.T) {
	for address, public := range map[string]bool{
		"140.82.121.3":             true, // github.com
		"185.199.108.133":          true, // githubusercontent.com
		"2606:50c0:8000::154":      true,
		"64:ff9b::8c52:7903":       true, // NAT64 of 140.82.121.3
		"::ffff:140.82.121.3":      true,
		"10.0.0.1":                 false,
		"172.16.5.4":               false,
		"192.168.80.196":           false,
		"127.0.0.1":                false,
		"127.0.0.53":               false,
		"169.254.169.254":          false, // cloud metadata
		"100.64.0.1":               false,
		"0.0.0.0":                  false,
		"0.1.2.3":                  false,
		"192.0.0.8":                false,
		"192.0.2.1":                false,
		"198.18.0.1":               false,
		"198.51.100.1":             false,
		"203.0.113.1":              false,
		"224.0.0.1":                false,
		"240.0.0.1":                false,
		"255.255.255.255":          false,
		"::1":                      false,
		"::":                       false,
		"fc00::1":                  false,
		"fd12:3456::1":             false,
		"fe80::1":                  false,
		"fec0::1":                  false,
		"ff02::1":                  false,
		"64:ff9b::a00:1":           false, // NAT64 of 10.0.0.1
		"64:ff9b:1::1":             false,
		"2001:db8::1":              false,
		"2002:c0a8:5001::1":        false, // 6to4 of 192.168.80.1
		"2001:0:4136:e378::1":      false, // Teredo
		"::ffff:192.168.80.196":    false,
		"::ffff:127.0.0.1":         false,
		"100::1":                   false,
		"fe80::1%eth0":             false,
		"2606:50c0:8000::154%eth0": false,
	} {
		a, err := netip.ParseAddr(address)
		if err != nil {
			t.Fatal(err)
		}
		if got := Public(a); got != public {
			t.Errorf("Public(%s) = %v", address, got)
		}
		err = publicOnly("tcp", netip.AddrPortFrom(a, 443).String(), nil)
		if (err == nil) != public {
			t.Errorf("publicOnly(%s:443) = %v", address, err)
		}
	}
	for _, address := range []string{"140.82.121.3:80", "140.82.121.3:8443", "[2606:50c0:8000::154]:22", "github.com:443", "140.82.121.3"} {
		if publicOnly("tcp", address, nil) == nil {
			t.Errorf("publicOnly(%s) allowed", address)
		}
	}
}

// Redirects stay on GitHub, over HTTPS, a few times at most.
func TestRedirectsStayOnGitHub(t *testing.T) {
	via := []*http.Request{{}}
	for raw, allowed := range map[string]bool{
		"https://github.com/denyfirst/keybash/releases/download/v0.1.0/SHA256SUMS": true,
		"https://release-assets.githubusercontent.com/github-production-release":   true,
		"https://objects.githubusercontent.com/x":                                  true,
		"https://GitHub.com:443/x":                                                 true,
		"http://github.com/x":                                                      false,
		"https://github.com:8443/x":                                                false,
		"https://user@github.com/x":                                                false,
		"https://github.com.example/x":                                             false,
		"https://example.com/x":                                                    false,
		"https://192.168.80.196/x":                                                 false,
		"https://raw.githubusercontent.com/x":                                      false,
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if err := checkRedirect(&http.Request{URL: u}, via); (err == nil) != allowed {
			t.Errorf("redirect to %s: %v", raw, err)
		}
	}
	u, _ := url.Parse("https://github.com/x")
	if checkRedirect(&http.Request{URL: u}, make([]*http.Request, maxRedirects)) == nil {
		t.Error("a sixth redirect was followed")
	}
}

// fakeGitHub answers like GitHub: latest redirects to the release's own
// address, which redirects to the file store.
type fakeGitHub struct {
	mu        sync.Mutex
	tag       string
	sums, sig []byte
	asked     []string
	status    int // for the list, when not 0
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.asked = append(g.asked, r.URL.Path)
	if r.Header.Get("User-Agent") != "keybash" || r.Header.Get("Cookie") != "" {
		http.Error(w, "unexpected request", 400)
		return
	}
	switch r.URL.Path {
	case "/denyfirst/keybash/releases/latest/download/SHA256SUMS", "/denyfirst/keybash/releases/latest/download/SHA256SUMS.sig":
		if g.status != 0 {
			w.WriteHeader(g.status)
			return
		}
		http.Redirect(w, r, "/denyfirst/keybash/releases/download/"+g.tag+"/"+filepath.Base(r.URL.Path), http.StatusFound)
	case "/denyfirst/keybash/releases/download/" + g.tag + "/SHA256SUMS":
		http.Redirect(w, r, "/store/sums?signed=1", http.StatusFound)
	case "/denyfirst/keybash/releases/download/" + g.tag + "/SHA256SUMS.sig":
		http.Redirect(w, r, "/store/sig?signed=1", http.StatusFound)
	case "/store/sums":
		w.Write(g.sums)
	case "/store/sig":
		if g.sig == nil {
			http.NotFound(w, r)
			return
		}
		w.Write(g.sig)
	default:
		http.NotFound(w, r)
	}
}

func fetcherFor(t *testing.T, g *fakeGitHub) *Fetcher {
	t.Helper()
	server := httptest.NewTLSServer(g)
	t.Cleanup(server.Close)
	return &Fetcher{Client: server.Client(), Base: server.URL + "/denyfirst/keybash/releases/latest/download/"}
}

// The signature is fetched from the release the list came from, so a release
// published between the two requests cannot pair with the other's list.
func TestTheSignatureComesFromTheListsRelease(t *testing.T) {
	g := &fakeGitHub{tag: "v0.4.0", sums: []byte("list"), sig: []byte("signature")}
	status, sums, sig := fetcherFor(t, g).Fetch(context.Background())
	if status != Fetched || string(sums) != "list" || string(sig) != "signature" {
		t.Fatalf("Fetch = %c %q %q", status, sums, sig)
	}
	want := []string{
		"/denyfirst/keybash/releases/latest/download/SHA256SUMS", "/denyfirst/keybash/releases/download/v0.4.0/SHA256SUMS", "/store/sums",
		"/denyfirst/keybash/releases/download/v0.4.0/SHA256SUMS.sig", "/store/sig",
	}
	if strings.Join(g.asked, " ") != strings.Join(want, " ") {
		t.Fatalf("asked %q, want %q", g.asked, want)
	}
}

// Each way a fetch fails says which, and returns no file.
func TestAFetchSaysHowItFailed(t *testing.T) {
	big := bytes.Repeat([]byte("a"), MaxSums+1)
	for name, c := range map[string]struct {
		g    *fakeGitHub
		want Status
	}{
		"no release yet":          {&fakeGitHub{tag: "v0.1.0", status: 404}, NoRelease},
		"GitHub failing":          {&fakeGitHub{tag: "v0.1.0", status: 503}, Unreachable},
		"a list with no sig":      {&fakeGitHub{tag: "v0.1.0", sums: []byte("list")}, Unreachable},
		"an oversized list":       {&fakeGitHub{tag: "v0.1.0", sums: big, sig: []byte("s")}, TooLarge},
		"an oversized signature":  {&fakeGitHub{tag: "v0.1.0", sums: []byte("list"), sig: bytes.Repeat([]byte("s"), sshsig.MaxArmored+1)}, TooLarge},
		"an empty list":           {&fakeGitHub{tag: "v0.1.0", sums: []byte{}, sig: []byte("s")}, Unreachable},
		"a release with no files": {&fakeGitHub{tag: "v0.1.0"}, Unreachable},
	} {
		status, sums, sig := fetcherFor(t, c.g).Fetch(context.Background())
		if status != c.want || sums != nil || sig != nil {
			t.Errorf("%s: Fetch = %c %d %d, want %c", name, status, len(sums), len(sig), c.want)
		}
	}

	// A name that does not resolve, and an address that does not answer.
	dnsFail := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.DNSError{Err: "no such host", Name: "github.com", IsNotFound: true}
	}}}
	if status, _, _ := (&Fetcher{Client: dnsFail}).Fetch(context.Background()); status != NoName {
		t.Errorf("an unresolved name: %c", status)
	}
	refused := &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}}}
	if status, _, _ := (&Fetcher{Client: refused}).Fetch(context.Background()); status != Unreachable {
		t.Errorf("a refused connection: %c", status)
	}
}

// The checker's own client dials nothing private, whatever the address: here
// a loopback server that would answer.
func TestTheCheckersClientRefusesPrivateAddresses(t *testing.T) {
	g := &fakeGitHub{tag: "v0.1.0", sums: []byte("list"), sig: []byte("s")}
	server := httptest.NewTLSServer(g)
	defer server.Close()
	f := &Fetcher{Base: server.URL + "/denyfirst/keybash/releases/latest/download/"}
	if status, _, _ := f.Fetch(context.Background()); status != Unreachable {
		t.Fatalf("Fetch = %c, want Unreachable", status)
	}
	if len(g.asked) != 0 {
		t.Fatalf("the loopback server was reached: %q", g.asked)
	}
}

// Answers go through whole, and anything in another shape is refused.
func TestAnswersAreReadOnlyInTheirShape(t *testing.T) {
	var b bytes.Buffer
	if err := WriteAnswer(&b, Fetched, []byte("list"), []byte("sig")); err != nil {
		t.Fatal(err)
	}
	good := b.Bytes()
	if sums, sig, err := ReadAnswer(bytes.NewReader(good)); err != nil || string(sums) != "list" || string(sig) != "sig" {
		t.Fatalf("ReadAnswer = %q %q %v", sums, sig, err)
	}
	for status, want := range map[Status]error{Unreachable: ErrUnreachable, NoName: ErrNoName, NoRelease: ErrNoRelease, TooLarge: ErrUnreadable} {
		var b bytes.Buffer
		if err := WriteAnswer(&b, status, nil, nil); err != nil {
			t.Fatal(err)
		}
		if _, _, err := ReadAnswer(&b); !errors.Is(err, want) {
			t.Errorf("status %c: %v, want %v", status, err, want)
		}
	}
	if _, _, err := ReadAnswer(bytes.NewReader(nil)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("silence: %v", err)
	}
	refusedWrites := map[string]error{
		"no list":           WriteAnswer(&bytes.Buffer{}, Fetched, nil, []byte("s")),
		"an oversized list": WriteAnswer(&bytes.Buffer{}, Fetched, make([]byte, MaxSums+1), []byte("s")),
		"no signature":      WriteAnswer(&bytes.Buffer{}, Fetched, []byte("l"), nil),
		"an unknown status": WriteAnswer(&bytes.Buffer{}, Status('X'), nil, nil),
	}
	for name, err := range refusedWrites {
		if err == nil {
			t.Errorf("%s was written", name)
		}
	}
	for name, data := range map[string][]byte{
		"another first line": append([]byte("keybash-release-list 2\n"), good[len(answerMagic):]...),
		"no status":          []byte(answerMagic),
		"an unknown status":  []byte(answerMagic + "X"),
		"bytes after":        append(append([]byte{}, good...), 0),
		"a failure and more": []byte(answerMagic + "U" + "x"),
		"a cut answer":       good[:len(good)-1],
		"a zero length":      []byte(answerMagic + "F\x00\x00\x00\x00\x00\x00\x00\x01s"),
		"a length past":      []byte(answerMagic + "F\x00\x00\x00\x09list"),
		"an oversized list":  append([]byte(answerMagic+"F\x00\x00\x40\x01"), make([]byte, MaxSums+1)...),
		"too long":           make([]byte, maxAnswer+1),
	} {
		if _, _, err := ReadAnswer(bytes.NewReader(data)); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v, want ErrUnreadable", name, err)
		}
	}
}

// Whatever a checker writes, ReadAnswer returns without panicking, within
// its bounds.
func FuzzReadAnswer(f *testing.F) {
	var b bytes.Buffer
	_ = WriteAnswer(&b, Fetched, []byte("list"), []byte("sig"))
	f.Add(b.Bytes())
	f.Add([]byte(answerMagic + "U"))
	f.Add([]byte(answerMagic + "F\xff\xff\xff\xff"))
	f.Fuzz(func(t *testing.T, data []byte) {
		sums, sig, err := ReadAnswer(bytes.NewReader(data))
		if err == nil && (len(sums) == 0 || len(sums) > MaxSums || len(sig) == 0 || len(sig) > sshsig.MaxArmored) {
			t.Fatalf("out of bounds: %d %d", len(sums), len(sig))
		}
	})
}

// The gateway asks over the socket and reads only a list the key signed. A
// checker that is not there, says nothing, or hangs, is ErrUnavailable or
// ends with the context.
func TestTheGatewayReadsOnlyASignedAnswer(t *testing.T) {
	pub, priv := testKey(t)
	list := []byte(strings.Repeat("ab", 32) + "  keybash_v0.5.0_linux_amd64.tar.gz\n")
	read := func(sums, sig []byte) (string, error) { return readWith(pub, sums, sig) }
	serve := func(t *testing.T, answer func(net.Conn)) string {
		t.Helper()
		socket := filepath.Join(t.TempDir(), "check.sock")
		l, err := net.Listen("unix", socket)
		if err != nil {
			t.Skipf("no unix sockets here: %v", err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				conn, err := l.Accept()
				if err != nil {
					return
				}
				answer(conn)
			}
		}()
		return socket
	}
	write := func(status Status, sums, sig []byte) func(net.Conn) {
		return func(c net.Conn) { _ = WriteAnswer(c, status, sums, sig); c.Close() }
	}
	ctx := context.Background()
	if v, err := ask(ctx, serve(t, write(Fetched, list, sign(priv, Namespace, list))), read); err != nil || v != "v0.5.0" {
		t.Fatalf("ask = %q, %v", v, err)
	}
	changed := bytes.Replace(list, []byte("v0.5.0"), []byte("v0.6.0"), 1)
	if _, err := ask(ctx, serve(t, write(Fetched, changed, sign(priv, Namespace, list))), read); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("a changed list: %v", err)
	}
	if _, err := ask(ctx, serve(t, write(NoRelease, nil, nil)), read); !errors.Is(err, ErrNoRelease) {
		t.Fatalf("no release: %v", err)
	}
	if _, err := ask(ctx, serve(t, func(c net.Conn) { c.Close() }), read); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("silence: %v", err)
	}
	if _, err := ask(ctx, filepath.Join(t.TempDir(), "none.sock"), read); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("no checker: %v", err)
	}
	hung := make(chan net.Conn, 1)
	socket := serve(t, func(c net.Conn) { hung <- c })
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := ask(short, socket, read); err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("a hung checker: %v after %v", err, time.Since(start))
	}
	(<-hung).Close()
}

// The checker takes a socket only when systemd passed exactly one to this
// very process.
func TestOnlyThisProcesssOneSocketIsTaken(t *testing.T) {
	if !activatedHere("4242", "1", 4242) {
		t.Fatal("this process's one socket was not taken")
	}
	for _, c := range []struct {
		pid, fds string
		self     int
	}{
		{"4243", "1", 4242}, {"", "1", 4242}, {"4242", "", 4242}, {"4242", "2", 4242}, {"4242", "0", 4242},
		{"04242", "1", 4242}, {"4242 ", "1", 4242}, {"4242", " 1", 4242}, {"1", "1", 4242}, {"0", "1", 0},
	} {
		if activatedHere(c.pid, c.fds, c.self) {
			t.Errorf("LISTEN_PID=%q LISTEN_FDS=%q taken by %d", c.pid, c.fds, c.self)
		}
	}
}
