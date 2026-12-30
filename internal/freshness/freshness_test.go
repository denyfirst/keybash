package freshness

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
)

func TestPinsFromTheRepository(t *testing.T) {
	pins, err := Pins(os.DirFS("../.."))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]Pin{}
	for _, p := range pins {
		if _, err := plainVersion(p.Version); err != nil {
			t.Fatalf("%s: %v", p.Name, err)
		}
		found[p.Name] = p
	}
	for _, name := range []string{"Go", "golang.org/x/crypto", "golang.org/x/sys", "go.etcd.io/bbolt",
		"Node.js", "pnpm", "staticcheck", "gosec", "govulncheck",
		"actionlint", "playwright", "@xterm/xterm", "@xterm/addon-webgl", "IronRDP", "cargo-audit",
		"Rust", "tokio", "tokio-rustls", "x509-cert", "zeroize"} {
		if _, ok := found[name]; !ok {
			t.Errorf("the check no longer watches %s", name)
		}
	}
	if got := found["staticcheck"].Key; got != "honnef.co/go/tools" {
		t.Errorf("staticcheck is looked up as %q, want its module", got)
	}
	if p := found["IronRDP"]; p.Key != "Devolutions/IronRDP" || p.Prefix != "ironrdp-v" || p.Source != GitHubTag {
		t.Errorf("IronRDP is looked up as %+v", p)
	}
	if p := found["cargo-audit"]; p.Key != "rustsec/rustsec" || p.Prefix != "cargo-audit/v" || p.Source != GitHubRelease {
		t.Errorf("cargo-audit is looked up as %+v", p)
	}
	if _, ok := found["wasm-bindgen-cli"]; ok {
		t.Error("wasm-bindgen-cli is watched on its own, but it must follow IronRDP's Cargo.lock")
	}
	if p := found["tokio"]; p.Source != CratesIO || p.File != crateLock {
		t.Errorf("tokio is looked up as %+v", p)
	}
}

// A tool pinned in several workflows is watched in one of them, so the others
// must name the same version; the Rust toolchain and wasm-bindgen also follow
// the build script, which checks them against IronRDP.
func TestEveryPlaceNamesTheSamePin(t *testing.T) {
	files, err := filepath.Glob("../../.github/workflows/*.yml")
	if err != nil || len(files) < 4 {
		t.Fatalf("workflows %v, %v", files, err)
	}
	files = append(files, "../../scripts/build-ironrdp-web.sh", "../../scripts/build-rdp-proxy.sh", "../../scripts/build-rdp-testpeer.sh")
	for tool, pattern := range map[string]string{
		"Rust": `(?m)(?:rustup toolchain install |RUSTUP_TOOLCHAIN=|^rust=)([0-9]\S*)`,
		// The scan of the newest release reads its version from that release.
		"wasm-bindgen": `(?m)(?:wasm-bindgen-cli --version |^bindgen=)([0-9]\S*)`,
		"cargo-audit":  `cargo-audit --version (\S+)`,
		"govulncheck":  `cmd/govulncheck@(\S+)`,
	} {
		places, first := 0, ""
		for _, file := range files {
			text, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range regexp.MustCompile(pattern).FindAllStringSubmatch(string(text), -1) {
				if places++; first == "" {
					first = m[1]
				}
				if m[1] != first {
					t.Errorf("%s names %s %s, another file %s", file, tool, m[1], first)
				}
			}
		}
		if places < 3 {
			t.Errorf("%s is named in %d places, want at least 3; has the pattern gone stale?", tool, places)
		}
	}
}

func repo() fstest.MapFS {
	return fstest.MapFS{
		"go.mod":                       {Data: []byte("module example\n\ngo 1.27.4\n\nrequire (\n\tgolang.org/x/crypto v0.59.0\n\tgolang.org/x/text v0.44.0 // indirect\n)\n")},
		"scripts/build-ironrdp-web.sh": {Data: []byte("# IronRDP's newest release.\nrelease=ironrdp-v0.17.0\ncommit=e174c2749df6abe00ff75e0b88e5e8f4a8ce3207\nrust=1.94.1\n")},
		"rdp-proxy/Cargo.toml": {Data: []byte("[package]\nname = \"p\"\n\n# Why.\n[dependencies]\n" +
			"ironrdp-core = { git = \"https://github.com/Devolutions/IronRDP.git\", rev = \"e174c2749df6abe00ff75e0b88e5e8f4a8ce3207\", features = [\"std\"] }\n" +
			"# TLS\ntokio-rustls = { version = \"0.26\", default-features = false, features = [\"ring\"] }\nzeroize = \"1\"\n\n[profile.release]\ncodegen-units = 1\n")},
		"rdp-proxy/Cargo.lock": {Data: []byte("version = 4\n\n[[package]]\nname = \"tokio-rustls\"\nversion = \"0.26.6\"\n\n" +
			"[[package]]\nname = \"zeroize\"\nversion = \"1.9.1\"\n\n[[package]]\nname = \"zeroize\"\nversion = \"0.9.2\"\n")},
		".github/workflows/ci.yml": {Data: []byte("https://nodejs.org/dist/v26.13.1/node-v26.13.1-linux-x64.tar.xz\n" +
			"https://registry.npmjs.org/@pnpm/exe.linux-x64/-/exe.linux-x64-12.18.0.tgz\n" +
			"          cargo install --locked wasm-bindgen-cli --version 0.2.129 --root x\n" +
			"          cargo install --locked cargo-audit --version 0.23.0 --root x\n" +
			"          # `go install tool@version` reads the tool's go.mod\n" +
			"          go install honnef.co/go/tools/cmd/staticcheck@v0.8.2\n")},
		"web/package.json": {Data: []byte(`{"devDependencies": {"playwright": "1.65.0"}}`)},
	}
}

func TestPinsRefuseAFileWhoseFormatChanged(t *testing.T) {
	pins, err := Pins(repo())
	if err != nil || len(pins) != 11 {
		t.Fatalf("pins %+v, %v", pins, err)
	}
	versions := map[string]string{}
	for _, p := range pins {
		versions[p.Name] = p.Version
	}
	if _, ok := versions["golang.org/x/text"]; ok {
		t.Fatal("an indirect requirement is watched")
	}
	if versions["Rust"] != "1.94.1" || versions["tokio-rustls"] != "0.26.6" || versions["zeroize"] != "1.9.1" {
		t.Fatalf("pins read as %v", versions)
	}
	manifest := func(old, new string) func(fstest.MapFS) {
		return func(f fstest.MapFS) {
			f["rdp-proxy/Cargo.toml"].Data = bytes.Replace(f["rdp-proxy/Cargo.toml"].Data, []byte(old), []byte(new), 1)
		}
	}
	lock := func(old, new string) func(fstest.MapFS) {
		return func(f fstest.MapFS) {
			f["rdp-proxy/Cargo.lock"].Data = bytes.Replace(f["rdp-proxy/Cargo.lock"].Data, []byte(old), []byte(new), 1)
		}
	}
	for name, change := range map[string]func(fstest.MapFS){
		"Node.js URL gone": func(f fstest.MapFS) {
			f[".github/workflows/ci.yml"].Data = bytes.Replace(f[".github/workflows/ci.yml"].Data, []byte("nodejs.org"), []byte("example.org"), 1)
		},
		"two Node.js versions": func(f fstest.MapFS) {
			f[".github/workflows/ci.yml"].Data = append(f[".github/workflows/ci.yml"].Data, "https://nodejs.org/dist/v26.13.2/node-v26.13.2-linux-x64.tar.xz\n"...)
		},
		"pre-release pin": func(f fstest.MapFS) {
			f["go.mod"].Data = bytes.Replace(f["go.mod"].Data, []byte("v0.59.0"), []byte("v0.60.0-rc.1"), 1)
		},
		"range in package.json": func(f fstest.MapFS) {
			f["web/package.json"].Data = []byte(`{"devDependencies": {"playwright": "^1.65.0"}}`)
		},
		"IronRDP script gone": func(f fstest.MapFS) { delete(f, "scripts/build-ironrdp-web.sh") },
		"IronRDP release gone": func(f fstest.MapFS) {
			f["scripts/build-ironrdp-web.sh"].Data = bytes.Replace(f["scripts/build-ironrdp-web.sh"].Data, []byte("release="), []byte("# newest release, "), 1)
		},
		"IronRDP commit gone": func(f fstest.MapFS) {
			f["scripts/build-ironrdp-web.sh"].Data = bytes.Replace(f["scripts/build-ironrdp-web.sh"].Data, []byte("commit="), []byte("at="), 1)
		},
		"IronRDP of the page and of the proxy apart": func(f fstest.MapFS) {
			f["scripts/build-ironrdp-web.sh"].Data = bytes.Replace(f["scripts/build-ironrdp-web.sh"].Data, []byte("commit=e"), []byte("commit=f"), 1)
		},
		"cargo-audit gone": func(f fstest.MapFS) {
			f[".github/workflows/ci.yml"].Data = bytes.Replace(f[".github/workflows/ci.yml"].Data, []byte("cargo-audit --version"), []byte("cargo-deny --version"), 1)
		},
		"no go line": func(f fstest.MapFS) {
			f["go.mod"].Data = bytes.Replace(f["go.mod"].Data, []byte("go 1.27.4"), nil, 1)
		},
		"Rust toolchain gone": func(f fstest.MapFS) {
			f["scripts/build-ironrdp-web.sh"].Data = bytes.Replace(f["scripts/build-ironrdp-web.sh"].Data, []byte("rust="), []byte("channel="), 1)
		},
		"no proxy manifest":                 func(f fstest.MapFS) { delete(f, "rdp-proxy/Cargo.toml") },
		"no proxy lock":                     func(f fstest.MapFS) { delete(f, "rdp-proxy/Cargo.lock") },
		"no dependencies section":           manifest("[dependencies]", "[deps]"),
		"no crate but IronRDP's":            manifest("[dependencies]\n", "[dependencies]\n[features]\n"),
		"a crate from another repository":   manifest("zeroize = \"1\"", "zeroize = { git = \"https://example.com/z.git\" }"),
		"IronRDP from another repository":   manifest("github.com/Devolutions/", "github.com/example/"),
		"IronRDP without a commit":          manifest("rev = \"e174c2749df6abe00ff75e0b88e5e8f4a8ce3207\"", "branch = \"master\""),
		"a requirement with an operator":    manifest("\"1\"", "\">=1\""),
		"a crate the lock does not hold":    lock("name = \"tokio-rustls\"", "name = \"tokio\""),
		"a crate locked outside its range":  lock("\"0.26.6\"", "\"0.27.0\""),
		"a crate locked twice in its range": lock("\"0.9.2\"", "\"1.8.0\""),
		"a crate locked at a pre-release":   lock("\"1.9.1\"", "\"1.9.1-rc.1\""),
	} {
		f := repo()
		change(f)
		if _, err := Pins(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOlderComparesNumbersNotText(t *testing.T) {
	for _, c := range []struct {
		a, b  string
		older bool
	}{
		{"1.9", "1.10", true}, {"1.10", "1.9", false}, {"1.27.4", "1.27.4", false},
		{"3.33", "3.33.1", true}, {"3.33.1", "3.33", false}, {"3.33.0", "3.33", false},
		{"0.8.2", "0.59.0", true}, {"24.22.3", "26.13.1", true}, {"2.30.0", "2.28.0", false},
	} {
		if got := Older(c.a, c.b); got != c.older {
			t.Errorf("Older(%s, %s) = %v", c.a, c.b, got)
		}
	}
}

func TestPlainVersionRefusesEverythingElse(t *testing.T) {
	for _, ok := range []string{"go1.27.4", "v0.59.0", "3.33.1", "1.6", "v26.13.1"} {
		if _, err := plainVersion(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "1", "v", "1.2.3-rc.1", "1.2.3+build", "1.2.3.4.5", "1.2.3\n| x |",
		"1.2.3](https://example.com)", "<script>", "1. 2", "１.２", "1234567.1"} {
		if _, err := plainVersion(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestEscapeModuleUsesTheProxyCaseEncoding(t *testing.T) {
	if got := escapeModule("github.com/BurntSushi/toml"); got != "github.com/!burnt!sushi/toml" {
		t.Fatal(got)
	}
}

// fakeUpstream answers like the real endpoints and records which requests
// carried the GitHub token.
func fakeUpstream(t *testing.T, answers map[string]string) (Upstream, map[string]string) {
	t.Helper()
	var mu sync.Mutex
	tokens := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		tokens[r.URL.Path] = r.Header.Get("Authorization")
		mu.Unlock()
		body, ok := answers[r.URL.EscapedPath()]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return Upstream{Client: srv.Client(), GoDL: srv.URL + "/dl", Proxy: srv.URL + "/proxy",
		GitHub: srv.URL + "/gh", Node: srv.URL + "/node/index.json", NPM: srv.URL + "/npm", Crates: srv.URL + "/crates", Token: "t"}, tokens
}

func TestCheckAgainstAFakeUpstream(t *testing.T) {
	u, tokens := fakeUpstream(t, map[string]string{
		"/dl": `[{"version":"go1.28rc1","stable":false},{"version":"go1.26.12","stable":true},{"version":"go1.27.5","stable":true}]`,
		"/proxy/github.com/!burnt!sushi/toml/@latest": `{"Version":"v1.6.0"}`,
		"/gh/repos/example/released/releases":         `[{"tag_name":"3.34.0","prerelease":true},{"tag_name":"2.11.9"},{"tag_name":"3.33.1"}]`,
		"/gh/repos/example/tagged/tags":               `[{"name":"1.7.0-RC1"},{"name":"1.5.5"},{"name":"1.6.0"}]`,
		"/node/index.json":                            `[{"version":"v27.1.0","lts":false},{"version":"v24.22.3","lts":"Krypton"},{"version":"v26.13.2","lts":"Lithium"}]`,
		"/npm/@xterm%2Fxterm/latest":                  `{"version":"6.0.0"}`,
		"/crates/to/ki/tokio":                         "{\"vers\":\"1.54.2\",\"yanked\":false}\n{\"vers\":\"1.9.9\"}\n{\"vers\":\"1.55.0\",\"yanked\":true}\n{\"vers\":\"2.0.0-rc.1\",\"yanked\":false}\n",
		// Other products' tags and releases in the same repository are not this pin's.
		"/gh/repos/Devolutions/IronRDP/git/matching-refs/tags/ironrdp-v": `[{"ref":"refs/tags/ironrdp-v0.9.1"},{"ref":"refs/tags/ironrdp-v0.17.0"},{"ref":"refs/tags/ironrdp-v0.18.0-rc.1"},{"ref":"refs/tags/ironrdp-vmconnect-v0.1.0"}]`,
		"/gh/repos/Devolutions/IronRDP/commits/tags/ironrdp-v0.17.0":     `{"sha":"e174c2749df6abe00ff75e0b88e5e8f4a8ce3207"}`,
		"/gh/repos/rustsec/rustsec/releases":                             `[{"tag_name":"rustsec/v0.99.0"},{"tag_name":"0.99.0"},{"tag_name":"cargo-audit/v0.24.0","prerelease":true},{"tag_name":"cargo-audit/v0.23.0"},{"tag_name":"cargo-lock/v11.0.0"}]`,
	})
	pins := []Pin{
		{Name: "Go", Version: "1.27.4", Source: GoToolchain},
		{Name: "toml", Version: "1.6.0", Source: GoModule, Key: "github.com/BurntSushi/toml"},
		{Name: "released", Version: "3.33.1", Source: GitHubRelease, Key: "example/released"},
		{Name: "tagged", Version: "1.5.5", Source: GitHubTag, Key: "example/tagged"},
		{Name: "Node.js", Version: "26.13.1", Source: NodeLTS},
		{Name: "@xterm/xterm", Version: "6.0.0", Source: NPM, Key: "@xterm/xterm"},
		{Name: "IronRDP", Version: "0.17.0", Source: GitHubTag, Key: "Devolutions/IronRDP", Prefix: "ironrdp-v", Commit: "e174c2749df6abe00ff75e0b88e5e8f4a8ce3207"},
		{Name: "tokio", Version: "1.54.1", Source: CratesIO, Key: "tokio"},
		{Name: "cargo-audit", Version: "0.22.2", Source: GitHubRelease, Key: "rustsec/rustsec", Prefix: "cargo-audit/v"},
	}
	want := map[string]struct {
		newest string
		behind bool
	}{
		"Go": {"1.27.5", true}, "toml": {"1.6.0", false}, "released": {"3.33.1", false},
		"tagged": {"1.6.0", true}, "Node.js": {"26.13.2", true}, "@xterm/xterm": {"6.0.0", false},
		"IronRDP": {"0.17.0", false}, "cargo-audit": {"0.23.0", true}, "tokio": {"1.54.2", true},
	}
	for _, r := range Check(context.Background(), u, pins) {
		if r.Err != nil {
			t.Fatalf("%s: %v", r.Name, r.Err)
		}
		if w := want[r.Name]; r.Newest != w.newest || r.Behind() != w.behind {
			t.Errorf("%s: newest %s behind %v, want %s %v", r.Name, r.Newest, r.Behind(), w.newest, w.behind)
		}
	}
	for p, token := range tokens {
		if github := strings.HasPrefix(p, "/gh/"); github != (token == "Bearer t") {
			t.Errorf("%s: Authorization %q", p, token)
		}
	}
}

// What is built is a commit; a release named beside it that stands on another
// one is told, whatever is written down, and so is one that cannot be asked.
func TestAReleaseBesideAnotherCommitIsTold(t *testing.T) {
	const ours, other = "e174c2749df6abe00ff75e0b88e5e8f4a8ce3207", "0174c2749df6abe00ff75e0b88e5e8f4a8ce3207"
	pin := Pin{Name: "IronRDP", File: "x", Version: "0.17.0", Source: GitHubTag, Key: "Devolutions/IronRDP", Prefix: "ironrdp-v", Commit: ours}
	for name, c := range map[string]struct {
		answer, state string
		behind        bool
	}{
		"the same":     {`{"sha":"` + ours + `"}`, "| current |", false},
		"another":      {`{"sha":"` + other + `"}`, "| **builds another commit than this release** |", true},
		"not a commit": {`{"sha":"main"}`, "| lookup failed |", false},
	} {
		u, _ := fakeUpstream(t, map[string]string{
			"/gh/repos/Devolutions/IronRDP/git/matching-refs/tags/ironrdp-v": `[{"ref":"refs/tags/ironrdp-v0.17.0"}]`,
			"/gh/repos/Devolutions/IronRDP/commits/tags/ironrdp-v0.17.0":     c.answer,
		})
		r := Check(context.Background(), u, []Pin{pin})[0]
		r.Held = "2099-01-01"
		var report strings.Builder
		if err := Report(&report, []Result{r}); err != nil || r.Behind() != c.behind || !strings.Contains(report.String(), c.state) {
			t.Errorf("%s: behind %v, %v\n%s", name, r.Behind(), err, report.String())
		}
	}
}

func TestUpstreamAnswersAreOnlyPlainVersions(t *testing.T) {
	hostile := []string{`"1.2.3](https://example.com)"`, `"1.2.3\n| injected |"`, `"<img src=x>"`, `""`, `null`, `42`}
	for _, answer := range hostile {
		u, _ := fakeUpstream(t, map[string]string{"/npm/pnpm/latest": `{"version":` + answer + `}`})
		results := Check(context.Background(), u, []Pin{{Name: "pnpm", File: "x", Version: "12.18.0", Source: NPM, Key: "pnpm"}})
		if results[0].Err == nil {
			t.Errorf("%s accepted as %q", answer, results[0].Newest)
		}
		var report strings.Builder
		if err := Report(&report, results); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(report.String(), "example.com") || strings.Contains(report.String(), "injected") ||
			strings.Contains(report.String(), "<img") || !strings.Contains(report.String(), "lookup failed") {
			t.Errorf("%s reached the report:\n%s", answer, report.String())
		}
	}
}

func TestCratePathFollowsTheIndexLayout(t *testing.T) {
	for name, want := range map[string]string{"a": "1/a", "cc": "2/cc", "ndk": "3/n/ndk", "ring": "ri/ng/ring",
		"x509-cert": "x5/09/x509-cert", "Inflector": "in/fl/inflector"} {
		if got := cratePath(name); got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

func TestCratesIndexAnswersAreChecked(t *testing.T) {
	for name, answer := range map[string]string{"empty": "", "not JSON": "<html>", "every version yanked": `{"vers":"1.0.0","yanked":true}`,
		"a broken line after a good one": "{\"vers\":\"1.0.0\"}\n{\"vers\":", "only a pre-release": `{"vers":"2.0.0-rc.1"}`} {
		u, _ := fakeUpstream(t, map[string]string{"/crates/to/ki/tokio": answer})
		if v, err := u.Newest(context.Background(), Pin{Source: CratesIO, Key: "tokio"}); err == nil {
			t.Errorf("%s: accepted %q", name, v)
		}
	}
	u, asked := fakeUpstream(t, nil)
	for _, key := range []string{"", "a/../b", "tokio?x"} {
		if _, err := u.Newest(context.Background(), Pin{Source: CratesIO, Key: key}); err == nil || len(asked) != 0 {
			t.Errorf("%q reached the index: %v, %v", key, err, asked)
		}
	}
}

func TestUpstreamRefusesErrorsAndOversizedAnswers(t *testing.T) {
	// Each answer below is valid JSON with a plain version, so only the
	// status or size rule can refuse it. The oversized one is a complete
	// object padded with spaces: cut at the limit, it would still parse.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/npm/big/latest":
			_, _ = w.Write([]byte(`{"version":"1.2.3"}` + strings.Repeat(" ", maxAnswer)))
		case "/npm/fits/latest":
			_, _ = w.Write([]byte(`{"version":"1.2.3"}` + strings.Repeat(" ", maxAnswer-len(`{"version":"1.2.3"}`))))
		case "/npm/error/latest":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"version":"1.2.3"}`))
		case "/npm/moved/latest":
			w.WriteHeader(http.StatusNonAuthoritativeInfo)
			_, _ = w.Write([]byte(`{"version":"1.2.3"}`))
		}
	}))
	t.Cleanup(srv.Close)
	u := Upstream{Client: srv.Client(), NPM: srv.URL + "/npm"}
	for _, key := range []string{"big", "error", "moved"} {
		if v, err := u.Newest(context.Background(), Pin{Source: NPM, Key: key}); err == nil {
			t.Errorf("%s: accepted %q", key, v)
		}
	}
	if v, err := u.Newest(context.Background(), Pin{Source: NPM, Key: "fits"}); err != nil || v != "1.2.3" {
		t.Errorf("an answer of exactly the limit: %q, %v", v, err)
	}
}

func TestReportMarksOnlyBehindPins(t *testing.T) {
	var out strings.Builder
	err := Report(&out, []Result{
		{Pin: Pin{Name: "a", File: "f", Version: "1.2.3"}, Newest: "1.2.3"},
		{Pin: Pin{Name: "b", File: "f", Version: "1.2.3"}, Newest: "1.3.0"},
		{Pin: Pin{Name: "c", File: "f", Version: "1.2.3"}, Newest: "1.2.0"},
		{Pin: Pin{Name: "d", File: "f", Version: "1.2.3"}, Err: context.DeadlineExceeded},
		{Pin: Pin{Name: "e", File: "f", Version: "1.2.3"}, Newest: "1.3.0", Held: "2027-03-20"},
		{Pin: Pin{Name: "g", File: "f", Version: "1.2.3"}, Newest: "1.2.3", Held: "2027-03-20"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		"| a | `f` | 1.2.3 | 1.2.3 | current |",
		"| b | `f` | 1.2.3 | 1.3.0 | **behind** |",
		"| c | `f` | 1.2.3 | 1.2.0 | newer than upstream |",
		"| d | `f` | 1.2.3 | ? | lookup failed |",
		"| e | `f` | 1.2.3 | 1.3.0 | held until 2027-03-20 |",
		"| g | `f` | 1.2.3 | 1.2.3 | current |",
	} {
		if !strings.Contains(out.String(), line+"\n") {
			t.Errorf("missing %q in\n%s", line, out.String())
		}
	}
	if strings.Contains(out.String(), "deadline") {
		t.Error("error text reached the report")
	}
}
