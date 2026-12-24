// Package updates tells an administrator whether a newer signed release of
// Keybash exists, when they ask or once a day if they turned that on, and
// never installs anything (ADR 0013).
//
// # Two processes, so the gateway's network lock stays whole
//
// The gateway's unit lets the kernel reach only loopback, the networks it is
// reached from and the networks its servers are in. It cannot reach GitHub,
// and opening that would let a flaw in the gateway reach everything else.
// So the work is split:
//
//   - The checker (`keybash fetch-release-list`, started by
//     keybash-updates.socket) fetches the latest release's SHA256SUMS and
//     SHA256SUMS.sig from GitHub and hands both back over that socket. It
//     runs as a user of its own made for the run, holds no Keybash data or
//     key, and may reach only public addresses, on port 443, and the local
//     resolver (Fetch).
//   - The gateway asks it (Ask) and checks the signature itself, with the
//     release key compiled into this program (ReleaseKey, the key in
//     .allowed_signers; a test holds the two equal). The version is the only
//     thing taken from the network, and only once the list verifies.
//
// A checker taken over can therefore show a version at most, and only one a
// signed list names. Updating stays a thing the administrator does on the
// server, with commands written into the page, which check the signature
// again before anything is replaced.
//
// The requests carry no cookie, no version and nothing about this
// installation. GitHub sees the server's address and that it asked, which is
// why the daily check is off until an administrator turns it on.
package updates

import (
	"crypto/ed25519"
	"errors"
	"regexp"
	"strconv"
	"strings"

	"github.com/denyfirst/keybash/internal/sshsig"
)

// ReleaseKey is the release signing key, the key field of the
// releases@denyfirst.dev line in .allowed_signers. Compiled in rather than
// fetched: a key fetched beside the files it vouches for vouches for nothing.
const ReleaseKey = "AAAAC3NzaC1lZDI1NTE5AAAAIDD7Ie9zRf76RynH052/Abkv5k2nzosQd2DihyQMixVR"

// Namespace is what a release's list is signed for (ssh-keygen -Y sign -n).
// The Denyfirst key signs every product; this name says that a list is
// Keybash's, so another product's list does not verify here at all.
const Namespace = "keybash-release@denyfirst.dev"

// MaxSums bounds the list read. A release lists four files; anything near
// this is not one.
const MaxSums = 16 << 10

// What a check can end in, besides a version. The pages say each in their
// own words; nothing a server sent is repeated.
var (
	// ErrUnavailable: the checker is not installed or did not answer.
	ErrUnavailable = errors.New("updates: the checker did not answer")
	// ErrUnreachable: GitHub could not be reached, or did not answer as it
	// does.
	ErrUnreachable = errors.New("updates: GitHub could not be reached")
	// ErrNoName: github.com could not be resolved.
	ErrNoName = errors.New("updates: github.com could not be resolved")
	// ErrNoRelease: no release is published yet.
	ErrNoRelease = errors.New("updates: no release is published")
	// ErrNotVerified: the list does not verify with the release key. Do not
	// update.
	ErrNotVerified = errors.New("updates: the release list does not verify with the release key")
	// ErrUnreadable: a list that verifies names no single release, or a
	// file was larger than a release's.
	ErrUnreadable = errors.New("updates: the release list could not be read")
)

// version is a release name: v, then three numbers of at most four digits. A
// dry run's name (v0.1.0-rc1) is not one, and is never offered.
var version = regexp.MustCompile(`^v(\d{1,4})\.(\d{1,4})\.(\d{1,4})$`)

// artifact is a release file whose name carries the version, matched whole:
// the programs' archive or the RDP runtime's (scripts/build-release.sh).
// Another product's list does not verify (Namespace), and names none of these.
var artifact = regexp.MustCompile(`^(?:keybash|keybash-rdp-runtime)_(v\d{1,4}\.\d{1,4}\.\d{1,4})_linux_amd64\.tar\.gz$`)

// Read checks the list's signature with the release key and returns the
// version it names. It returns ErrNotVerified for any list or signature that
// does not verify, before anything in the list is read.
func Read(sums, sig []byte) (string, error) {
	key, err := sshsig.ParseKey(ReleaseKey)
	if err != nil {
		return "", ErrUnreadable
	}
	return readWith(key, sums, sig)
}

// readWith is Read with the key given; only tests give another.
func readWith(key ed25519.PublicKey, sums, sig []byte) (string, error) {
	if len(sums) == 0 || len(sums) > MaxSums || sshsig.Verify(key, Namespace, sums, sig) != nil {
		return "", ErrNotVerified
	}
	return LatestVersion(sums)
}

// LatestVersion reads the version a signed list names. Every versioned file
// on it has to name the same one, or the list is not read at all.
func LatestVersion(sums []byte) (string, error) {
	found := ""
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		m := artifact.FindStringSubmatch(strings.TrimPrefix(fields[1], "*"))
		if m == nil {
			continue
		}
		if found != "" && m[1] != found {
			return "", ErrUnreadable
		}
		found = m[1]
	}
	if found == "" || !version.MatchString(found) {
		return "", ErrUnreadable
	}
	return found, nil
}

// Newer reports whether latest is a later release than running. A running
// version that is not a release's name (a build from source, or a dry run)
// is never behind: the page then shows the latest and claims nothing.
func Newer(running, latest string) bool {
	a, okA := parse(running)
	b, okB := parse(latest)
	if !okA || !okB {
		return false
	}
	for i := range a {
		if b[i] != a[i] {
			return b[i] > a[i]
		}
	}
	return false
}

func parse(v string) ([3]int, bool) {
	m := version.FindStringSubmatch(v)
	if m == nil {
		return [3]int{}, false
	}
	var out [3]int
	for i := range out {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}
