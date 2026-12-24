package updates

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/denyfirst/keybash/internal/sshsig"
)

// The key compiled into the gateway is the one strangers verify with: the
// releases@denyfirst.dev line of .allowed_signers, trusted for Keybash
// releases and nothing else.
func TestTheCompiledKeyIsTheListedKey(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", ".allowed_signers"))
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, line := range strings.Split(string(body), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		found++
		if len(fields) < 4 || fields[0] != "releases@denyfirst.dev" || fields[1] != `namespaces="`+Namespace+`"` || fields[2] != "ssh-ed25519" {
			t.Fatalf("unexpected signer line %q", line)
		}
		if fields[3] != ReleaseKey {
			t.Fatalf("the compiled key differs from .allowed_signers")
		}
	}
	if found != 1 {
		t.Fatalf(".allowed_signers lists %d keys, want exactly one", found)
	}
	if _, err := sshsig.ParseKey(ReleaseKey); err != nil {
		t.Fatal(err)
	}
}

// A list names its version only when every Keybash file on it names the same
// release. Other files, a dry run's names and malformed lines are not read.
func TestAListNamesOneVersion(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	good := sum + "  BUILD\n" + sum + "  keybash-rdp-runtime_v0.12.3_linux_amd64.tar.gz\n" + sum + " *keybash_v0.12.3_linux_amd64.tar.gz\n"
	if v, err := LatestVersion([]byte(good)); err != nil || v != "v0.12.3" {
		t.Fatalf("LatestVersion = %q, %v", v, err)
	}
	for name, list := range map[string]string{
		"two versions":        sum + "  keybash_v0.12.3_linux_amd64.tar.gz\n" + sum + "  keybash-rdp-runtime_v0.12.4_linux_amd64.tar.gz\n",
		"no Keybash file":     sum + "  BUILD\n" + sum + "  porchd_v0.27.1_linux_amd64\n",
		"a dry run only":      sum + "  keybash_v0.1.0-rc1_linux_amd64.tar.gz\n",
		"another system":      sum + "  keybash_v0.1.0_darwin_arm64.tar.gz\n",
		"a path":              sum + "  dist/keybash_v0.1.0_linux_amd64.tar.gz\n",
		"a five-digit number": sum + "  keybash_v0.10000.0_linux_amd64.tar.gz\n",
		"three fields":        sum + "  keybash_v0.1.0_linux_amd64.tar.gz extra\n",
		"empty":               "",
		"two versions, CRLF":  sum + "  keybash_v0.1.0_linux_amd64.tar.gz\r\n" + sum + "  keybash_v0.2.0_linux_amd64.tar.gz\n",
	} {
		if v, err := LatestVersion([]byte(list)); err == nil {
			t.Errorf("%s: read as %q", name, v)
		}
	}
}

// Only a release is newer, compared number by number.
func TestNewerComparesReleasesOnly(t *testing.T) {
	for _, c := range []struct {
		running, latest string
		newer           bool
	}{
		{"v0.1.0", "v0.1.1", true},
		{"v0.9.9", "v0.10.0", true},
		{"v1.0.0", "v0.99.99", false},
		{"v0.2.0", "v0.2.0", false},
		{"v0.2.1", "v0.2.0", false},
		{"v0.1.0-rc1", "v0.1.0", false}, // a dry run claims nothing
		{"", "v0.1.0", false},           // a build from source claims nothing
		{"v0.1.0", "v0.2.0-rc1", false},
		{"v0.1.0", "", false},
	} {
		if got := Newer(c.running, c.latest); got != c.newer {
			t.Errorf("Newer(%q, %q) = %v", c.running, c.latest, got)
		}
	}
}

func porchVectors(t *testing.T) (sums, sig, otherSig []byte) {
	t.Helper()
	read := func(name string) []byte {
		body, err := os.ReadFile(filepath.Join("..", "sshsig", "testdata", name))
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	return read("SHA256SUMS"), read("SHA256SUMS.sig"), read("other-key.sig")
}

// The Denyfirst key also signs Porch's releases. The signature on Porch's real
// list is that key's own, and the list still does not verify as Keybash's: it
// is signed for another use. Were it signed for Keybash's, its names would not
// be Keybash's.
func TestAnotherProductsSignedListIsRefused(t *testing.T) {
	sums, sig, _ := porchVectors(t)
	key, err := sshsig.ParseKey(ReleaseKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := sshsig.Verify(key, "file", sums, sig); err != nil {
		t.Fatalf("the real signature does not verify: %v", err)
	}
	if v, err := Read(sums, sig); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("Read = %q, %v; want ErrNotVerified", v, err)
	}
	pub, priv := testKey(t)
	if v, err := readWith(pub, sums, sign(priv, Namespace, sums)); !errors.Is(err, ErrUnreadable) {
		t.Fatalf("readWith = %q, %v; want ErrUnreadable", v, err)
	}
}

// A list Read accepts is one the release key signed for Keybash releases;
// anything else is ErrNotVerified, before a name in it is read.
func TestOnlyTheReleaseKeysSignatureIsRead(t *testing.T) {
	sums, sig, otherSig := porchVectors(t)
	for name, c := range map[string]struct{ sums, sig []byte }{
		"another key's signature": {sums, otherSig},
		"a changed list":          {bytes.Replace(sums, []byte("v0.27.1"), []byte("v0.27.9"), 1), sig},
		"no list":                 {nil, sig},
		"no signature":            {sums, nil},
		"an oversized list":       {bytes.Repeat([]byte("a"), MaxSums+1), sig},
	} {
		if v, err := Read(c.sums, c.sig); !errors.Is(err, ErrNotVerified) {
			t.Errorf("%s: Read = %q, %v; want ErrNotVerified", name, v, err)
		}
	}

	// With a key of the test's own, a Keybash list it signed is read. The same
	// list signed for another use is not, and the release key refuses it.
	pub, priv := testKey(t)
	list := []byte(strings.Repeat("ab", 32) + "  keybash_v0.3.0_linux_amd64.tar.gz\n")
	if v, err := readWith(pub, list, sign(priv, Namespace, list)); err != nil || v != "v0.3.0" {
		t.Fatalf("readWith = %q, %v", v, err)
	}
	for _, ns := range []string{"file", "git", "porch-release@denyfirst.dev", Namespace + ".example", ""} {
		if v, err := readWith(pub, list, sign(priv, ns, list)); !errors.Is(err, ErrNotVerified) {
			t.Errorf("a list signed for %q was read: %q, %v", ns, v, err)
		}
	}
	if _, err := Read(list, sign(priv, Namespace, list)); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("the release key accepted the test key's signature: %v", err)
	}
}

func testKey(t testing.TB) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// sign makes what `ssh-keygen -Y sign -n NS` makes (PROTOCOL.sshsig), for a
// key of the test's own.
func sign(priv ed25519.PrivateKey, ns string, message []byte) []byte {
	str := func(b *bytes.Buffer, s []byte) {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		b.Write(n[:])
		b.Write(s)
	}
	var pub bytes.Buffer
	str(&pub, []byte("ssh-ed25519"))
	str(&pub, priv.Public().(ed25519.PublicKey))
	digest := sha512.Sum512(message)
	var signed bytes.Buffer
	signed.WriteString("SSHSIG")
	str(&signed, []byte(ns))
	str(&signed, nil)
	str(&signed, []byte("sha512"))
	str(&signed, digest[:])
	var sigBlob bytes.Buffer
	str(&sigBlob, []byte("ssh-ed25519"))
	str(&sigBlob, ed25519.Sign(priv, signed.Bytes()))
	var blob bytes.Buffer
	blob.WriteString("SSHSIG")
	blob.Write([]byte{0, 0, 0, 1})
	str(&blob, pub.Bytes())
	str(&blob, []byte(ns))
	str(&blob, nil)
	str(&blob, []byte("sha512"))
	str(&blob, sigBlob.Bytes())
	encoded := base64.StdEncoding.EncodeToString(blob.Bytes())
	var out strings.Builder
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(encoded) > 70 {
		out.WriteString(encoded[:70] + "\n")
		encoded = encoded[70:]
	}
	out.WriteString(encoded + "\n-----END SSH SIGNATURE-----\n")
	return []byte(out.String())
}
