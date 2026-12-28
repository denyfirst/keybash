package identity

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"

	"github.com/denyfirst/keybash/internal/webcert"
	bolt "go.etcd.io/bbolt"
)

// What an administrator gave Keybash for its own certificate on a page (ADR
// 0037, part 2), in one record of the installation namespace: a request that
// waits for the authority's answer, with its private key; the pair in use,
// when it came from a page; and one being tried. The gateway may write no
// other place, so the pair is here and not in the server's files. It is
// sealed as every secret is, and its private keys are told to nobody.
var webCertificateKey = []byte("web-certificate")

const webCertificateSeal = "web-certificate"

// webCertificateFile stands beside the database while a pair from a page is
// kept, and holds its certificate, which every browser is shown, without the
// key. Nobody can open the database of a Keybash that runs; upgrade.sh sees
// here that the next one has a certificate, whatever became of the files.
const webCertificateFile = "certificate.pem"

// writeWebCertificateFile puts the certificate there, or takes the file away
// when there is none.
func (s *Store) writeWebCertificateFile(certificate string) error {
	if certificate == "" {
		if e := s.root.Remove(webCertificateFile); e != nil && !errors.Is(e, fs.ErrNotExist) {
			return errRefused
		}
		return nil
	}
	const next = webCertificateFile + ".new"
	f, e := s.root.OpenFile(next, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if e != nil {
		return errRefused
	}
	_, e = f.WriteString(certificate)
	if ce := f.Close(); e != nil || ce != nil || s.root.Rename(next, webCertificateFile) != nil {
		_ = s.root.Remove(next)
		return errRefused
	}
	return nil
}

// webCertificateRequest is a request whose key was made here.
type webCertificateRequest struct {
	Kind string `json:"kind"` // webcert.RSA or webcert.ECDSA
	Text string `json:"text"` // the request, as PEM text: told to administrators
	Key  string `json:"key"`  // its private key, as PEM text: never told
	Made int64  `json:"made"` // unix seconds
}

type webCertificateRecord struct {
	Request *webCertificateRequest `json:"request,omitempty"`
	Pair    *webcert.Kept          `json:"pair,omitempty"`
	Trial   *webcert.Kept          `json:"trial,omitempty"`
}

// maxWebCertificateRecord holds two pairs and a request, each at its longest.
const maxWebCertificateRecord = 90 * 1024

func (r webCertificateRecord) valid() bool {
	if q := r.Request; q != nil && (q.Kind != webcert.RSA && q.Kind != webcert.ECDSA || q.Text == "" || len(q.Text) > 8*1024 || q.Key == "" || len(q.Key) > 8*1024 || q.Made <= 0) {
		return false
	}
	return (r.Pair == nil || r.Pair.Pair.Bounded()) && (r.Trial == nil || r.Trial.Pair.Bounded())
}

// webCertificate reads the record and its revision; no record is an empty
// one. A record that does not read is refused: nothing is written over it.
func (s *Store) webCertificate(tx *bolt.Tx) (webCertificateRecord, uint64, error) {
	b := tx.Bucket(installationBucket)
	if b == nil || b.Get(webCertificateKey) == nil {
		return webCertificateRecord{}, 0, nil
	}
	plain, revision, e := s.unseal(webCertificateSeal, s.instance, s.instance, b.Get(webCertificateKey))
	if e != nil {
		return webCertificateRecord{}, 0, errRefused
	}
	var r webCertificateRecord
	e = decodeRecord(plain, &r, maxWebCertificateRecord)
	clear(plain)
	if e != nil || !r.valid() {
		return webCertificateRecord{}, 0, errRefused
	}
	return r, revision, nil
}

func (s *Store) webCertificateNow() (webCertificateRecord, error) {
	var r webCertificateRecord
	e := s.view(func(tx *bolt.Tx) error { var e error; r, _, e = s.webCertificate(tx); return e })
	return r, e
}

// WebCertificate is the pair an administrator gave on a page, for the start
// of the gateway; nil when there is none, or none that reads: the server's
// files are there then.
func (s *Store) WebCertificate() *webcert.Kept {
	r, e := s.webCertificateNow()
	if e != nil {
		return nil
	}
	return r.Pair
}

// setWebCertificate changes the record in the transaction that writes notes.
// actor, when it is somebody, must still be an active administrator. change
// edits the record as read inside the transaction; one left with nothing in
// it is removed.
func (s *Store) setWebCertificate(actor string, notes []activityEntry, change func(*webCertificateRecord) error) (webCertificateRecord, error) {
	var saved webCertificateRecord
	e := s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		if actor != "" {
			if by, e := s.readAccount(tx, actor); e != nil || !activeAdmin(by) {
				return errNotAdmin
			}
		}
		r, revision, e := s.webCertificate(tx)
		if e != nil {
			return errRefused
		}
		if e = change(&r); e != nil {
			return e
		}
		if !r.valid() {
			return errRefused
		}
		saved = r
		b, e := tx.CreateBucketIfNotExists(installationBucket)
		if e != nil {
			return errRefused
		}
		if r == (webCertificateRecord{}) {
			if b.Delete(webCertificateKey) != nil {
				return errRefused
			}
			return nil
		}
		plain, e := json.Marshal(r) // #nosec G117 -- intentional bounded secret serialization solely into the sealed record below; never logged or answered.
		if e != nil || len(plain) > maxWebCertificateRecord {
			clear(plain)
			return errRefused
		}
		sealed, e := s.seal(tx, webCertificateSeal, s.instance, s.instance, revision+1, plain)
		clear(plain)
		if e != nil || b.Put(webCertificateKey, sealed) != nil {
			return errRefused
		}
		return nil
	})
	return saved, e
}
