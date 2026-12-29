package webcert

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"net"
	"strings"
	"sync/atomic"
	"time"
)

// What an administrator puts in place on a page (ADR 0037, part 2): a
// certificate request whose key is made here, a pair read from what they
// gave, and the minute in which their own browser has to take it.

const (
	// maxGiven bounds how many certificates are read from what was given, and
	// maxPairText what is kept of them; a chain is a few KiB. maxPairKey holds
	// the longest key browsers take, RSA of 8192 bits.
	maxGiven    = 16
	maxPairText = 24 << 10
	maxPairKey  = 8 << 10
	// requestRSABits is the size of an RSA key made for a request.
	requestRSABits = 3072
	// maxCommonName is the longest common name a certificate may have.
	maxCommonName = 64
)

// Pair is a certificate with the ones between it and its authority, the
// certificate first, and its private key, both as PEM text.
type Pair struct {
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

// Bounded reports whether a pair is of a size Keybash keeps.
func (p Pair) Bounded() bool {
	return p.Certificate != "" && len(p.Certificate) <= maxPairText && p.Key != "" && len(p.Key) <= maxPairKey
}

// Until is when the pair's certificate ends; the zero time when there is none.
func (p Pair) Until() time.Time {
	leaf := firstCertificate([]byte(p.Certificate))
	if leaf == nil {
		return time.Time{}
	}
	return leaf.NotAfter
}

// Kept is a pair put in place on a page, with what the server's files held at
// that moment and when they were written (Keeper.Files): files that hold
// something else, or were written again since, are newer.
type Kept struct {
	Pair  Pair   `json:"pair"`
	Files string `json:"files"`
}

// The kinds of key a request may have.
const (
	RSA   = "rsa"   // 3072 bits: almost every authority takes it
	ECDSA = "ecdsa" // P-256: smaller and quicker
)

// NewRequest makes a private key and a certificate request for host, an
// address or a name, both as PEM text.
func NewRequest(kind, host string) (request, key string, e error) {
	var private crypto.Signer
	switch kind {
	case RSA:
		private, e = rsa.GenerateKey(rand.Reader, requestRSABits)
	case ECDSA:
		private, e = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	default:
		e = x509.ErrUnsupportedAlgorithm
	}
	if e != nil {
		return "", "", e
	}
	template := &x509.CertificateRequest{}
	if len(host) <= maxCommonName {
		template.Subject = pkix.Name{CommonName: host}
	}
	if ip := net.ParseIP(host); ip != nil {
		template.IPAddresses = []net.IP{ip}
	} else {
		template.DNSNames = []string{host}
	}
	der, e := x509.CreateCertificateRequest(rand.Reader, template, private)
	if e != nil {
		return "", "", e
	}
	key, e = keyText(private)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), key, e
}

func keyText(private crypto.Signer) (string, error) {
	der, e := x509.MarshalPKCS8PrivateKey(private)
	if e != nil {
		return "", e
	}
	defer clear(der)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}

// privateKey is the first private key in the text, nil when it has none that
// signs.
func privateKey(text []byte) crypto.Signer {
	for {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return nil
		}
		if block.Type != "PRIVATE KEY" && !strings.HasSuffix(block.Type, " PRIVATE KEY") {
			continue
		}
		defer clear(block.Bytes)
		if any, e := x509.ParsePKCS8PrivateKey(block.Bytes); e == nil {
			signer, _ := any.(crypto.Signer)
			return signer
		}
		if key, e := x509.ParsePKCS1PrivateKey(block.Bytes); e == nil {
			return key
		}
		if key, e := x509.ParseECPrivateKey(block.Bytes); e == nil {
			return key
		}
		return nil
	}
}

// Read makes a pair for host of what a person gave: certificates in any order
// and a private key, as PEM text. Keybash's own certificate is the one the key
// belongs to; the ones between it and its authority follow it in their order,
// and any other is left out, as is the authority's own, which browsers go by
// their own copy of. It says why there is no pair, as the files are judged.
func Read(certificates, key, host string, now time.Time) (Pair, Problem) {
	if len(certificates) > maxFile || len(key) > maxFile {
		return Pair{}, Garbled
	}
	secret := []byte(key)
	defer clear(secret)
	if keyLocked(secret) {
		return Pair{}, Locked
	}
	given, ok := readCertificates([]byte(certificates))
	private := privateKey(secret)
	if !ok || private == nil {
		return Pair{}, Garbled
	}
	leaf := belonging(given, private.Public())
	if leaf == nil {
		return Pair{}, Mismatch
	}
	if problem := check(leaf, host, now); problem != None {
		return Pair{}, problem
	}
	var text strings.Builder
	for _, c := range chain(leaf, given) {
		text.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	keyPEM, e := keyText(private)
	pair := Pair{Certificate: text.String(), Key: keyPEM}
	if e != nil || !pair.Bounded() {
		return Pair{}, Garbled
	}
	return pair, None
}

// readCertificates reads every certificate in the text; false when there is
// none, one does not read, or there are more than anybody has.
func readCertificates(text []byte) ([]*x509.Certificate, bool) {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		if block, text = pem.Decode(text); block == nil {
			return out, len(out) > 0
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil || len(out) == maxGiven {
			return nil, false
		}
		out = append(out, c)
	}
}

// belonging is the certificate that holds the public key; of two, as when one
// was renewed with its key, the one that ends later.
func belonging(given []*x509.Certificate, public crypto.PublicKey) *x509.Certificate {
	var out *x509.Certificate
	for _, c := range given {
		own, ok := c.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
		if ok && own.Equal(public) && (out == nil || c.NotAfter.After(out.NotAfter)) {
			out = c
		}
	}
	return out
}

func selfSigned(c *x509.Certificate) bool { return string(c.RawIssuer) == string(c.RawSubject) }

// chain is the certificate and those given that sign it, one after the other,
// without the authority at the top.
func chain(leaf *x509.Certificate, given []*x509.Certificate) []*x509.Certificate {
	out := []*x509.Certificate{leaf}
	for last := leaf; !selfSigned(last) && len(out) <= len(given); {
		var next *x509.Certificate
		for _, c := range given {
			if !selfSigned(c) && string(c.RawSubject) == string(last.RawIssuer) && last.CheckSignatureFrom(c) == nil {
				next = c
				break
			}
		}
		if next == nil {
			break
		}
		out, last = append(out, next), next
	}
	return out
}

// loadPair is a pair as a look at the files would have found it.
func loadPair(p Pair) held {
	key := []byte(p.Key)
	defer clear(key)
	var out held
	out.pair, out.leaf, out.problem = parsePair([]byte(p.Certificate), key)
	return out
}

// connection is where a connection keeps which pair it was shown.
type connection struct{}

// Conn gives a connection the place where Show writes which pair it was
// shown (http.Server's ConnContext).
func Conn(ctx context.Context, _ net.Conn) context.Context {
	return context.WithValue(ctx, connection{}, new(atomic.Pointer[shown]))
}

func (k *Keeper) mark(hello *tls.ClientHelloInfo, s *shown) {
	if hello == nil || hello.Context() == nil {
		return
	}
	if at, ok := hello.Context().Value(connection{}).(*atomic.Pointer[shown]); ok {
		at.Store(s)
	}
}

// Fresh reports whether the connection of ctx was shown the pair browsers are
// shown now: whoever speaks on it took that certificate.
func (k *Keeper) Fresh(ctx context.Context) bool {
	at, ok := ctx.Value(connection{}).(*atomic.Pointer[shown])
	return ok && at.Load() != nil && at.Load() == k.shown.Load()
}

// Files is a word for what the server's files hold now, and when they were
// written.
func (k *Keeper) Files() string {
	h := readPair(k.certFile, k.keyFile)
	return hex.EncodeToString(h.put[:])
}

// Try shows browsers a pair from now on, until Keep or Undo. It refuses while
// another is tried, and a pair Read would not have given.
func (k *Keeper) Try(p Pair) (State, bool) {
	h := loadPair(p)
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.before != nil || h.problem != None || check(h.leaf, k.host, k.now()) != None {
		return State{}, false
	}
	next := show(h, k.host)
	next.state.Page = true
	k.before = k.shown.Swap(next)
	return next.state, true
}

// Keep ends a trial with the pair that was tried in use. files is what Files
// said when it was put in place.
func (k *Keeper) Keep(files string) {
	k.mu.Lock()
	kept := k.before != nil
	if kept {
		k.before, k.beside = nil, filesWord(files)
		k.doubt, k.told, k.refused = [32]byte{}, [32]byte{}, None
	}
	k.mu.Unlock()
	if kept {
		k.say("took the new certificate an administrator gave on the page; it ends on %s. Open sessions stay. To go back to the server's own files, write them again (touch).", k.shown.Load().state.NotAfter.UTC().Format("2006-01-02 15:04 MST"))
	}
}

// Undo ends a trial with the pair from before it in use again.
func (k *Keeper) Undo() {
	k.mu.Lock()
	undone := k.before != nil
	if undone {
		k.shown.Store(k.before)
		k.before = nil
	}
	k.mu.Unlock()
	if undone {
		k.say("went back to the certificate from before: the browser of whoever gave a new one did not open Keybash with it.")
	}
}

// filesWord reads what Files wrote; what is not one is no file's.
func filesWord(files string) [32]byte {
	b, e := hex.DecodeString(files)
	if e != nil || len(b) != sha256.Size {
		return [32]byte{}
	}
	return [32]byte(b)
}

// start chooses what Keybash starts with, of the files and a pair kept from a
// page: the one put there last, unless it is not right and the other is. A
// file that is wrong, or gone, does not stop a Keybash that has a pair.
func start(files held, kept *Kept, host string, now time.Time) (chosen held, page bool) {
	grade := func(h held) held {
		if h.problem == None {
			h.problem = check(h.leaf, host, now)
		}
		return h
	}
	files = grade(files)
	if kept == nil {
		return files, false
	}
	given := grade(loadPair(kept.Pair))
	given.put = filesWord(kept.Files)
	newest, other, pageFirst := given, files, true
	if files.put != given.put {
		newest, other, pageFirst = files, given, false
	}
	switch {
	case newest.problem == None:
		return newest, pageFirst
	case other.problem == None:
		return other, !pageFirst
	case newest.problem.Serves():
		return newest, pageFirst
	case other.problem.Serves():
		return other, !pageFirst
	}
	return files, false
}
