// Package webcert holds the certificate Keybash itself shows browsers, and
// takes a new one while Keybash runs (ADR 0037). It reads two files an
// administrator of the server keeps, a certificate with its chain and its
// private key, and never writes them; an administrator of Keybash may give a
// pair on a page instead (put.go). A pair that would lock people out is not
// taken: the one in use stays until a better one is there.
package webcert

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

const (
	// maxFile bounds each file: a certificate with its chain is a few KiB.
	maxFile = 64 << 10
	// An RSA key's two ends: browsers take none below, Go's TLS none above.
	minRSABits, maxRSABits = 2048, 8192
	// maxIssuer bounds the issuer's name as the page shows it, in characters.
	maxIssuer = 120
)

// Problem says in one word why a pair is not taken. None is no problem.
type Problem string

const (
	None      Problem = ""
	Missing   Problem = "missing"    // a file is not there
	Closed    Problem = "closed"     // Keybash's own account may not read a file
	Garbled   Problem = "garbled"    // not a certificate and a private key as PEM
	Locked    Problem = "locked"     // the key is locked with a passphrase
	Mismatch  Problem = "mismatch"   // the key is another certificate's
	Key       Problem = "key"        // a kind or size of key browsers do not take
	Purpose   Problem = "purpose"    // not a certificate for a website
	OtherName Problem = "other-name" // it does not name the address people open
	NotYet    Problem = "not-yet"    // it is not valid yet
	Ended     Problem = "ended"      // it has ended
)

// Problems are every problem, for whoever has words for each.
var Problems = []Problem{Missing, Closed, Garbled, Locked, Mismatch, Key, Purpose, OtherName, NotYet, Ended}

var sentences = map[Problem]string{
	Missing:   "a file is missing",
	Closed:    "Keybash may not read a file: both must belong to its own account",
	Garbled:   "the files do not hold a certificate and a private key as PEM text",
	Locked:    "the private key is locked with a passphrase, which nobody could type when Keybash starts",
	Mismatch:  "the private key belongs to another certificate",
	Key:       "browsers do not take its kind of key: use ECDSA P-256 or P-384, or RSA of 2048 to 8192 bits",
	Purpose:   "it is not a certificate for a website",
	OtherName: "it does not name the address people open Keybash at",
	NotYet:    "it is not valid yet, by this server's clock",
	Ended:     "it has ended",
}

// Sentence says the problem in words, with no capital and no full stop.
func (p Problem) Sentence() string { return sentences[p] }

// Serves reports whether Keybash starts with a pair that has this problem. A
// certificate that has ended, or is not valid yet, is shown all the same: it
// is the browser that judges it, by its own clock, and a Keybash that does not
// start could tell nobody why.
func (p Problem) Serves() bool { return p == None || p == Ended || p == NotYet }

// State is what people are told of the certificate in use. Nothing in it is
// secret: every browser that connects is shown the certificate.
type State struct {
	Host      string // the name or address people open, which it covers
	Issuer    string // who signed it, by its name; "" when it gives none
	Self      bool   // it is signed by nobody but itself
	Alone     bool   // another signed it, and no certificate but its own is shown
	NotBefore time.Time
	NotAfter  time.Time
	Print     string // SHA256:hex of the certificate
	Page      bool   // an administrator gave it on a page; it is not the files'
}

// Nearness is how near its end a certificate is.
type Nearness int

const (
	Far    Nearness = iota
	Soon            // within a month, or a quarter of its life when that is shorter
	Week            // within a week
	Day             // within a day
	Ending          // it has ended
)

// Near is how near its end the certificate is at now. A certificate of a few
// days passes over the steps that are longer than a quarter of its life, so
// one renewed in good time never comes near.
func (s State) Near(now time.Time) Nearness {
	const day = 24 * time.Hour
	left := s.NotAfter.Sub(now)
	soon := min(30*day, s.NotAfter.Sub(s.NotBefore)/4)
	switch {
	case left <= 0:
		return Ending
	case left <= min(day, soon):
		return Day
	case left <= min(7*day, soon):
		return Week
	case left <= soon:
		return Soon
	}
	return Far
}

// held is what the two files held at one look.
type held struct {
	pair    *tls.Certificate
	leaf    *x509.Certificate
	problem Problem  // why there is no pair
	print   [32]byte // of the contents, or of why they could not be read
	put     [32]byte // of that and of when the files were written
}

// readFile is what a file holds and when it was last written.
func readFile(name string) ([]byte, time.Time, Problem) {
	f, e := os.Open(name) // #nosec G304 -- the two paths the server's administrator gave Keybash.
	switch {
	case errors.Is(e, fs.ErrPermission):
		return nil, time.Time{}, Closed
	case e != nil:
		return nil, time.Time{}, Missing
	}
	defer func() { _ = f.Close() }()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() {
		return nil, time.Time{}, Garbled
	}
	b, e := io.ReadAll(io.LimitReader(f, maxFile+1))
	if e != nil || len(b) > maxFile {
		clear(b)
		return nil, time.Time{}, Garbled
	}
	return b, info.ModTime(), None
}

func readPair(certFile, keyFile string) held {
	none := func(which string, problem Problem) held {
		print := sha256.Sum256([]byte(which + string(problem)))
		return held{problem: problem, print: print, put: print}
	}
	cert, certAt, problem := readFile(certFile)
	if problem != None {
		return none("certificate ", problem)
	}
	key, keyAt, problem := readFile(keyFile)
	defer clear(key)
	if problem != None {
		return none("key ", problem)
	}
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "pair %d ", len(cert))
	_, _ = h.Write(cert)
	_, _ = h.Write(key)
	out := held{print: [32]byte(h.Sum(nil))}
	out.put = sha256.Sum256(fmt.Appendf(nil, "%x %d %d", out.print, certAt.UnixNano(), keyAt.UnixNano()))
	out.pair, out.leaf, out.problem = parsePair(cert, key)
	return out
}

// parsePair reads a certificate with its chain and its private key, and says
// what is wrong with them on their own.
func parsePair(cert, key []byte) (*tls.Certificate, *x509.Certificate, Problem) {
	if keyLocked(key) {
		return nil, nil, Locked
	}
	pair, e := tls.X509KeyPair(cert, key)
	leaf := firstCertificate(cert)
	switch {
	case leaf == nil:
		return nil, nil, Garbled
	case e == nil:
		return &pair, leaf, None
	case !usableKey(leaf):
		return nil, nil, Key
	// A key that reads is another certificate's.
	case privateKey(key) != nil:
		return nil, nil, Mismatch
	}
	return nil, nil, Garbled
}

// firstCertificate is the first certificate in the text: Keybash's own.
func firstCertificate(text []byte) *x509.Certificate {
	for {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return nil
		}
		if block.Type == "CERTIFICATE" {
			leaf, e := x509.ParseCertificate(block.Bytes)
			if e != nil {
				return nil
			}
			return leaf
		}
	}
}

// keyLocked reports a private key kept under a passphrase, in either form.
func keyLocked(text []byte) bool {
	for {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return false
		}
		if block.Type == "ENCRYPTED PRIVATE KEY" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED") {
			return true
		}
	}
}

// usableKey reports whether browsers take the certificate's kind of key.
func usableKey(leaf *x509.Certificate) bool {
	switch key := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() >= minRSABits && key.N.BitLen() <= maxRSABits
	case *ecdsa.PublicKey:
		return key.Curve == elliptic.P256() || key.Curve == elliptic.P384()
	}
	return false
}

// check says why browsers that open host would refuse the certificate now, as
// far as the certificate alone can tell: who trusts its issuer is theirs to
// say. What time alone changes comes last.
func check(leaf *x509.Certificate, host string, now time.Time) Problem {
	serves := len(leaf.ExtKeyUsage) == 0 && len(leaf.UnknownExtKeyUsage) == 0 ||
		slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || slices.Contains(leaf.ExtKeyUsage, x509.ExtKeyUsageAny)
	signs := leaf.KeyUsage == 0 || leaf.KeyUsage&x509.KeyUsageDigitalSignature != 0
	switch {
	case !usableKey(leaf):
		return Key
	case !serves || !signs:
		return Purpose
	case leaf.VerifyHostname(host) != nil:
		return OtherName
	case now.Before(leaf.NotBefore):
		return NotYet
	case !now.Before(leaf.NotAfter):
		return Ended
	}
	return None
}

// Check reads a pair and says why Keybash at host would not take it at now.
func Check(certFile, keyFile, host string, now time.Time) Problem {
	h := readPair(certFile, keyFile)
	if h.problem != None {
		return h.problem
	}
	return check(h.leaf, host, now)
}

// CheckPage says the same of the certificate alone that an administrator gave
// on a page, as the gateway leaves it beside its database: its key is in there.
func CheckPage(certFile, host string, now time.Time) Problem {
	text, _, problem := readFile(certFile)
	if problem != None {
		return problem
	}
	leaf := firstCertificate(text)
	if leaf == nil {
		return Garbled
	}
	return check(leaf, host, now)
}

// issuer is the name of who signed the certificate, as one short line.
func issuer(leaf *x509.Certificate) string {
	name := leaf.Issuer.CommonName
	if name == "" && len(leaf.Issuer.Organization) > 0 {
		name = leaf.Issuer.Organization[0]
	}
	name = strings.Join(strings.FieldsFunc(strings.ToValidUTF8(name, ""), func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
	if r := []rune(name); len(r) > maxIssuer {
		name = string(r[:maxIssuer-1]) + "…"
	}
	return name
}

// shown is the pair in use, with what people are told of it.
type shown struct {
	pair  *tls.Certificate
	state State
}

func show(h held, host string) *shown {
	digest := sha256.Sum256(h.leaf.Raw)
	self := h.leaf.CheckSignatureFrom(h.leaf) == nil || string(h.leaf.RawIssuer) == string(h.leaf.RawSubject)
	return &shown{pair: h.pair, state: State{Host: host, Issuer: issuer(h.leaf), Self: self, Alone: !self && h.pair != nil && len(h.pair.Certificate) == 1,
		NotBefore: h.leaf.NotBefore, NotAfter: h.leaf.NotAfter, Print: "SHA256:" + hex.EncodeToString(digest[:])}}
}

// Keeper holds the pair in use and looks for a new one in the same files.
type Keeper struct {
	certFile, keyFile, host string
	now                     func() time.Time
	journal                 io.Writer
	shown                   atomic.Pointer[shown]

	mu      sync.Mutex // one look at a time; it guards what follows
	used    [32]byte   // what the files held when their pair was taken into use
	beside  [32]byte   // what they held, written when, as a page's pair was kept
	doubt   [32]byte   // what they held at the last look, when that was not taken
	told    [32]byte   // what they held when a refusal was last told
	refused Problem    // why what they hold now is not taken
	before  *shown     // while a pair from a page is tried: the one to go back to
}

// Open reads the pair Keybash starts with: the files', or the one kept from a
// page when there is one and it was put there later. It is refused unless the
// pair Serves; one that has ended starts Keybash, with a line in the journal.
func Open(certFile, keyFile, host string, kept *Kept, now func() time.Time, journal io.Writer) (*Keeper, Problem) {
	h, page := start(readPair(certFile, keyFile), kept, host, now())
	if !h.problem.Serves() {
		return nil, h.problem
	}
	k := &Keeper{certFile: certFile, keyFile: keyFile, host: host, now: now, journal: journal, used: h.print, beside: h.put}
	first := show(h, host)
	first.state.Page = page
	k.shown.Store(first)
	if h.problem != None {
		k.say("Keybash's own certificate: %s. Browsers refuse it until a new one is in its place.", h.problem.Sentence())
	}
	return k, None
}

func (k *Keeper) say(format string, values ...any) {
	_, _ = fmt.Fprintf(k.journal, "keybash: "+format+"\n", values...)
}

// Show is the pair for a connection that begins now (tls.Config's
// GetCertificate). A connection already open keeps the one it began with.
func (k *Keeper) Show(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	s := k.shown.Load()
	k.mark(hello, s)
	return s.pair, nil
}

// State is what people are told of the pair in use, and why what the files
// hold now is not taken; None when they hold the pair in use.
func (k *Keeper) State() (State, Problem) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.shown.Load().state, k.refused
}

// Change is what one look at the files brought: a new pair taken into use, a
// refusal not told before, or neither.
type Change struct {
	Taken   bool
	Refused Problem
}

// Look reads the two files again. A new pair that is right is taken at once.
// One that is not is refused at the second look that finds it so: the first
// may have come while the files were being copied, one after the other.
func (k *Keeper) Look() Change {
	change := k.take(readPair(k.certFile, k.keyFile))
	// Said with nothing held: State must never wait for the journal.
	switch {
	case change.Taken:
		k.say("took the new certificate; it ends on %s. Open sessions stay.", k.shown.Load().state.NotAfter.UTC().Format("2006-01-02 15:04 MST"))
	case change.Refused != None:
		k.say("did not take the new certificate: %s. The one in use stays.", change.Refused.Sentence())
	}
	return change
}

func (k *Keeper) take(h held) Change {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.before != nil {
		return Change{} // one is being tried: the files wait
	}
	if h.problem == None {
		h.problem = check(h.leaf, k.host, k.now())
	}
	same := h.print == k.used
	if now := k.shown.Load().state; now.Page {
		// Files written again are newer than a page's pair, whatever they hold.
		// Nobody needs them while it is in use, and once it has ended they are
		// what is left.
		same = h.problem == Missing || h.put == k.beside && (h.problem != None || k.now().Before(now.NotAfter))
	}
	if same {
		k.doubt, k.told, k.refused = [32]byte{}, [32]byte{}, None
		return Change{}
	}
	if h.problem == None {
		k.shown.Store(show(h, k.host))
		k.used, k.doubt, k.told, k.refused = h.print, [32]byte{}, [32]byte{}, None
		return Change{Taken: true}
	}
	if h.print != k.doubt {
		k.doubt = h.print
		return Change{}
	}
	if h.print == k.told && h.problem == k.refused {
		return Change{}
	}
	k.told, k.refused = h.print, h.problem
	return Change{Refused: h.problem}
}
