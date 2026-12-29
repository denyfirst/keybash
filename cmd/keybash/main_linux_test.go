//go:build linux

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/denyfirst/keybash/internal/identity"
)

// pageKey is the browser page's own key in these tests (X-Keybash-Page-Key).
const pageKey = "Synthetic-page-key-of-one-browser-000000000"

func TestOperatorLinuxInitBootstrapAndOfflineRecovery(t *testing.T) {
	base := t.TempDir()
	data, keys := filepath.Join(base, "data"), filepath.Join(base, "keys")
	for _, dir := range []string{data, keys} {
		if os.Mkdir(dir, 0700) != nil {
			t.Fatal("fixture mkdir failed")
		}
	}
	key := filepath.Join(keys, "instance.key")
	args := []string{"--data", data, "--key-file", key}
	var output bytes.Buffer
	call := func(command string, input string, extra ...string) error {
		return run(append(append([]string{command}, args...), extra...), strings.NewReader(input), &output)
	}
	if call("init", "") != nil {
		t.Fatal("valid private Linux init refused")
	}
	code := strings.TrimSpace(output.String())
	if len(code) != 43 {
		t.Fatal("bootstrap code missing")
	}
	output.Reset()
	if call("bootstrap-renew", "") != nil || strings.TrimSpace(output.String()) == code {
		t.Fatal("offline bootstrap renewal failed")
	}
	code = strings.TrimSpace(output.String())
	output.Reset()
	store, e := identity.OpenFiles(data, key)
	if e != nil {
		t.Fatal("initialized store refused")
	}
	lab, e := identity.NewPersistent("https://127.0.0.1:8443", store)
	if e != nil {
		t.Fatal("persistent lab refused")
	}
	password := "Synthetic operator fixture password 68!"
	body, _ := json.Marshal(map[string]string{"code": code, "username": "alice", "password": password})
	r := httptest.NewRequest("POST", "https://127.0.0.1:8443/api/bootstrap", bytes.NewReader(body))
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	r.RemoteAddr = "127.0.0.1:7890"
	r.Header.Set("Origin", "https://127.0.0.1:8443")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Keybash-Request", "1")
	r.Header.Set("X-Keybash-Page-Key", pageKey)
	w := httptest.NewRecorder()
	lab.ServeHTTP(w, r)
	if w.Code != 204 {
		t.Fatal("operator-to-browser bootstrap refused")
	}
	_ = lab.Close()
	_ = store.Close()
	if call("bootstrap-renew", "") == nil {
		t.Fatal("operator reopened registration")
	}
	// Each operation that leaves an account without a factor prints exactly one
	// fresh one-time setup code, and never the account name or password.
	setupCode := func(what string) string {
		t.Helper()
		printed := output.String()
		output.Reset()
		code := strings.TrimSuffix(printed, "\n")
		if len(code) != 43 || strings.ContainsAny(code, "\n ") || strings.Contains(printed, password) || strings.Contains(printed, "bob") {
			t.Fatalf("%s printed something other than one setup code", what)
		}
		return code
	}
	// A catalog-only flag is refused, not ignored, by every other command.
	if call("account-add", "carol\n"+password+"\n", "--ssh-only") == nil || output.Len() != 0 {
		t.Fatal("account-add accepted the catalog flag")
	}
	if call("account-add", "bob\n"+password+"\n") != nil {
		t.Fatal("operator account add refused")
	}
	added := setupCode("account add")
	if call("account-add", "bob\n"+password+"\n") == nil || output.Len() != 0 {
		t.Fatal("duplicate account accepted or printed a code")
	}
	if call("account-recover", "alice\nSynthetic replacement fixture 83!\n", "--lost-mfa") != nil {
		t.Fatal("operator recovery refused")
	}
	if recovered := setupCode("lost-factor recovery"); recovered == added {
		t.Fatal("setup codes were reused")
	}
	// --admin belongs to recovery alone, where it names an administrator: the
	// way back in when none can sign in.
	if call("account-add", "carol\n"+password+"\n", "--admin") == nil || output.Len() != 0 {
		t.Fatal("account-add accepted --admin")
	}
	if call("account-recover", "bob\n"+password+"\n", "--admin") != nil {
		t.Fatal("administrator recovery refused")
	}
	setupCode("administrator recovery")
	// A command an earlier version had is refused like any unknown one.
	if call("two-admins-off", "") == nil || output.Len() != 0 {
		t.Fatal("two-admins-off accepted")
	}
	if store, e = identity.OpenFiles(data, key); e != nil {
		t.Fatal("store refused after recovery")
	}
	if lab, e = identity.NewPersistent("https://127.0.0.1:8443", store); e != nil {
		t.Fatal("persistent lab refused after recovery")
	}
	ask := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://127.0.0.1:8443"+path, strings.NewReader(body))
		r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		r.RemoteAddr = "127.0.0.1:7890"
		r.Header.Set("Origin", "https://127.0.0.1:8443")
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Keybash-Request", "1")
		r.Header.Set("X-Keybash-Page-Key", pageKey)
		if cookie != nil {
			r.AddCookie(cookie)
		}
		w := httptest.NewRecorder()
		lab.ServeHTTP(w, r)
		return w
	}
	signin, _ := json.Marshal(map[string]string{"username": "bob", "password": password})
	w = ask("POST", "/api/session", string(signin), nil)
	if w.Code != 204 || len(w.Result().Cookies()) != 1 {
		t.Fatal("recovered administrator could not sign in")
	}
	if w = ask("GET", "/api/session", "", w.Result().Cookies()[0]); w.Code != 200 || !strings.Contains(w.Body.String(), `"role":"admin"`) {
		t.Fatal("recovery with --admin did not name an administrator")
	}
	_ = lab.Close()
	_ = store.Close()
	if call("serve-lab", "", "--listen", "0.0.0.0:8443") == nil {
		t.Fatal("public listener accepted")
	}
}

// A whole recovery on a clean host: the backup file and the instance key's
// recovery code are all that move; every account must enroll MFA again.
func TestOperatorLinuxBackupKeyRecoveryAndRestore(t *testing.T) {
	base := t.TempDir()
	dirs := map[string]string{}
	for _, name := range []string{"data", "keys", "offsite", "data2", "keys2", "data3", "keys3", "data4"} {
		dirs[name] = filepath.Join(base, name)
		if os.Mkdir(dirs[name], 0700) != nil {
			t.Fatal("fixture mkdir failed")
		}
	}
	key, key2, key3 := filepath.Join(dirs["keys"], "instance.key"), filepath.Join(dirs["keys2"], "instance.key"), filepath.Join(dirs["keys3"], "instance.key")
	call := func(command, input string, extra ...string) (string, error) {
		var output bytes.Buffer
		e := run(append([]string{command}, extra...), strings.NewReader(input), &output)
		return output.String(), e
	}
	at := func(data, key string, extra ...string) []string {
		return append([]string{"--data", data, "--key-file", key}, extra...)
	}
	// The target networks belong to the gateway's commands: init, which would
	// otherwise succeed here, refuses them and writes nothing.
	if _, e := call("init", "", at(dirs["data4"], filepath.Join(dirs["keys3"], "networks.key"), "--target-networks", "10.44.0.0/24")...); e == nil {
		t.Fatal("init accepted target networks")
	}
	// So does the port people open.
	if _, e := call("init", "", at(dirs["data4"], filepath.Join(dirs["keys3"], "port.key"), "--browser-port", "443")...); e == nil {
		t.Fatal("init accepted a browser port")
	}
	if _, e := call("init", "", at(dirs["data4"], filepath.Join(dirs["keys3"], "gate.key"), "--gate", "10.8.0.1")...); e == nil {
		t.Fatal("init accepted a gate")
	}
	// Only check-tls takes a certificate that has ended on request.
	if _, e := call("init", "", at(dirs["data4"], filepath.Join(dirs["keys3"], "ended.key"), "--also-ended")...); e == nil {
		t.Fatal("init accepted check-tls's flag")
	}
	code, e := call("init", "", at(dirs["data"], key)...)
	if e != nil {
		t.Fatal("valid private Linux init refused")
	}
	store, e := identity.OpenFiles(dirs["data"], key)
	if e != nil {
		t.Fatal("initialized store refused")
	}
	lab, e := identity.NewPersistent("https://127.0.0.1:8443", store)
	if e != nil {
		t.Fatal("persistent lab refused")
	}
	password := "Synthetic operator fixture password 68!"
	body, _ := json.Marshal(map[string]string{"code": strings.TrimSpace(code), "username": "alice", "password": password})
	r := httptest.NewRequest("POST", "https://127.0.0.1:8443/api/bootstrap", bytes.NewReader(body))
	r.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
	r.RemoteAddr = "127.0.0.1:7890"
	r.Header.Set("Origin", "https://127.0.0.1:8443")
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("X-Keybash-Request", "1")
	r.Header.Set("X-Keybash-Page-Key", pageKey)
	w := httptest.NewRecorder()
	lab.ServeHTTP(w, r)
	_ = lab.Close()
	_ = store.Close()
	if w.Code != 204 {
		t.Fatal("operator-to-browser bootstrap refused")
	}
	if _, e := call("account-add", "bob\n"+password+"\n", at(dirs["data"], key)...); e != nil {
		t.Fatal("operator account add refused")
	}

	recovery, e := call("key-export", "", at(dirs["data"], key)...)
	recovery = strings.TrimSpace(recovery)
	if e != nil || !strings.HasPrefix(recovery, "KB1-") || len(recovery) != 73 {
		t.Fatal("instance key recovery code missing")
	}
	beside := filepath.Join(dirs["keys"], "custody.backup")
	if _, e := call("backup", "", at(dirs["data"], key, "--out", beside)...); e == nil {
		t.Fatal("backup written beside its key")
	}
	if _, e := os.Lstat(beside); !os.IsNotExist(e) {
		t.Fatal("refused backup left a file beside the key")
	}
	if _, e := call("backup", "", at(dirs["data"], key)...); e == nil {
		t.Fatal("backup without an output file accepted")
	}
	backup := filepath.Join(dirs["offsite"], "custody.backup")
	printed, e := call("backup", "", at(dirs["data"], key, "--out", backup)...)
	if e != nil || !strings.Contains(printed, "2 accounts, 0 servers, 0 server accounts") || strings.Contains(printed, recovery) {
		t.Fatal("valid backup refused or misreported")
	}
	if info, e := os.Stat(backup); e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("backup file is not private")
	}
	raw, _ := os.ReadFile(backup)
	keyBytes, _ := os.ReadFile(key)
	if bytes.Contains(raw, []byte("alice")) || bytes.Contains(raw, keyBytes) {
		t.Fatal("backup carries a name or the key in plaintext")
	}
	if _, e := call("backup", "", at(dirs["data"], key, "--out", backup)...); e == nil {
		t.Fatal("existing backup replaced")
	}

	// The clean host: a mistyped code writes nothing; the right one, in any case.
	mistyped := []byte(recovery)
	mistyped[10] = map[bool]byte{true: 'B', false: 'A'}[mistyped[10] == 'A']
	if _, e := call("key-import", string(mistyped), at(dirs["data2"], key2)...); e == nil {
		t.Fatal("mistyped recovery code imported")
	}
	if _, e := os.Lstat(key2); !os.IsNotExist(e) {
		t.Fatal("refused import wrote a key")
	}
	if _, e := call("key-import", strings.ToLower(recovery)+"\n", at(dirs["data2"], key2)...); e != nil {
		t.Fatal("valid recovery code refused")
	}
	if restoredKey, e := os.ReadFile(key2); e != nil || !bytes.Equal(restoredKey, keyBytes) {
		t.Fatal("imported key differs from the original")
	}
	if _, e := call("key-import", recovery, at(dirs["data2"], key2)...); e == nil {
		t.Fatal("existing key replaced")
	}
	if _, e := call("restore", "", at(dirs["data2"], key2, "--out", backup)...); e == nil {
		t.Fatal("restore accepted an output flag")
	}
	printed, e = call("restore", "", at(dirs["data2"], key2, "--in", backup)...)
	lines := strings.Split(strings.TrimSuffix(printed, "\n"), "\n")
	if e != nil || len(lines) != 4 || !strings.Contains(lines[0], "2 accounts") || !strings.HasPrefix(lines[2], "alice\t") || !strings.HasPrefix(lines[3], "bob\t") || len(lines[2]) != len("alice\t")+43 || strings.Contains(printed, password) {
		t.Fatalf("restore refused or printed %d lines", len(lines))
	}
	restored, e := identity.OpenFiles(dirs["data2"], key2)
	if e != nil {
		t.Fatal("restored store does not open")
	}
	_ = restored.Close()
	if _, e := call("restore", "", at(dirs["data2"], key2, "--in", backup)...); e == nil {
		t.Fatal("restore replaced an existing database")
	}
	// A look that does not read is left out of a copy, and the command says so;
	// a person's record that does not read ends it, and is told of by its kind.
	damage := func(bucket string, value func(old []byte) []byte) {
		t.Helper()
		db, e := bolt.Open(filepath.Join(dirs["data2"], "custody.db"), 0600, nil)
		if e != nil {
			t.Fatal("the restored database does not open")
		}
		defer func() { _ = db.Close() }()
		if e := db.Update(func(tx *bolt.Tx) error {
			people := tx.Bucket([]byte("accounts-v1"))
			id, old := people.Cursor().First()
			b, e := tx.CreateBucketIfNotExists([]byte(bucket))
			if e != nil {
				return e
			}
			return b.Put(bytes.Clone(id), value(bytes.Clone(old)))
		}); e != nil {
			t.Fatal(e)
		}
	}
	damage("preferences-v1", func([]byte) []byte { return []byte("not a look") })
	around := filepath.Join(dirs["offsite"], "around.backup")
	if printed, e = call("backup", "", at(dirs["data2"], key2, "--out", around)...); e != nil || !strings.HasSuffix(printed, "\nPeople's chosen looks that do not read, and were left out: 1. Check this server's disk.\n") {
		t.Fatalf("a copy around a damaged look: %v, %q", e, printed)
	}
	damage("accounts-v1", func(old []byte) []byte { old[len(old)-1] ^= 1; return old })
	if _, e := call("backup", "", at(dirs["data2"], key2, "--out", filepath.Join(dirs["offsite"], "none.backup"))...); !errors.Is(e, errTold) {
		t.Fatalf("a damaged person was not told of: %v", e)
	}
	if _, e := os.Lstat(filepath.Join(dirs["offsite"], "none.backup")); !os.IsNotExist(e) {
		t.Fatal("a refused backup left a file")
	}
	// Another instance's key opens nothing and leaves nothing behind.
	if _, e := call("init", "", at(dirs["data3"], key3)...); e != nil {
		t.Fatal("second init refused")
	}
	if _, e := call("restore", "", at(dirs["data4"], key3, "--in", backup)...); e == nil {
		t.Fatal("backup restored with another instance's key")
	}
	if left, e := os.ReadDir(dirs["data4"]); e != nil || len(left) != 0 {
		t.Fatal("refused restore left files behind")
	}
}
