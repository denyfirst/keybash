package identity

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	bolt "go.etcd.io/bbolt"
	berrors "go.etcd.io/bbolt/errors"
)

var metaBucket = []byte("meta-v1")
var accountBucket = []byte("accounts-v1")
var nameBucket = []byte("names-v1")
var credentialBucket = []byte("credentials-v1")
var metaKey = []byte("state")

type storeMeta struct {
	Version      int
	Instance     string
	Bootstrap    [32]byte
	BootstrapEnd int64
	Initialized  bool
	Seals        uint64
	// The activity record (ADR 0012): the next entry's number, and where the
	// chain of each of its parts stands (activityHead), the main part's in
	// fields of its own. Absent until a part's first entry, so earlier
	// metadata reads the same. ActivityYoung is when entries last left too
	// soon and it was said.
	ActivityNext    uint64        `json:",omitempty"`
	ActivityMAC     []byte        `json:",omitempty"`
	ActivityFirst   uint64        `json:",omitempty"`
	ActivityAnchor  []byte        `json:",omitempty"`
	ActivityDropped bool          `json:",omitempty"`
	ActivityWork    *activityHead `json:",omitempty"`
	ActivityRefused *activityHead `json:",omitempty"`
	ActivityYoung   int64         `json:",omitempty"`
	// ActivityAged is when a block last left for its age (mayAge), and
	// ActivityBreaks what was said of each part's chain (tellBreaks).
	ActivityAged   int64          `json:",omitempty"`
	ActivityBreaks []recordBreaks `json:",omitempty"`
	// Running is from the gateway's start to its stop, so that a start tells
	// whether the run before it was cut off (runs).
	Running bool `json:",omitempty"`
	MAC     []byte
}

// Store uses an exclusive, fsynced bbolt file. Only authenticated encrypted
// account/credential envelopes and keyed username indexes enter that file.
// The 32-byte instance key belongs outside the data directory and DB backups.
type Store struct {
	mu      sync.RWMutex
	writing sync.Mutex // one write at a time, from its commit to its erasing
	db      *bolt.DB
	file    storeFile // db's own open file, for eraseFreed
	reads   openReads
	// What a failing disk leaves (ADR 0040). Only a write touches the first
	// four, under writing.
	unsure    bool        // the disk may not hold the state that is read here; see settle
	newest    *naming     // the page that names it, until the disk has it
	over      bool        // a write that failed made that state: reads from before it are not safe from a write
	unsettled bool        // the file may hold what no finished commit wrote; see zeroFreed
	stopped   atomic.Bool // no more writes until Keybash starts again
	dead      atomic.Bool // nor reads: bbolt broke while it held its own lock
	storeNotes
	root               *os.Root
	instance           string
	wrap               cipher.AEAD
	indexKey, checkKey [32]byte
	recoveryKey        [32]byte
	backupKey          [32]byte
	activityKey        [32]byte // chains the activity record (ADR 0012)
	browserKey         [32]byte // signs known browsers' cookies (ADR 0028)
	closed             bool
	// Each person's room in the record, when its parts were last all trimmed,
	// and what a write refused for want of room has to say; see takeRoom. Only
	// a write touches them, under writing.
	rooms      map[roomKey]*personRoom
	trimmedAll time.Time
	limited    *activityEntry
	recordClock
	// Tests only (ADR 0015): the free space a copy sees, a change to a copy
	// between writing it and reading it back (nil: the disk's own), a look
	// at the folder just before a copy's entry is written, and a gateway
	// started on this store planning no copy, so tests that move their clock
	// far are not written to behind their backs.
	backupFree      func(*os.Root) (uint64, bool)
	backupWritten   func(*os.Root, string)
	backupRecording func()
	backupQuiet     bool
}

func (*Store) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[custody store redacted]") }

type sealedRecord struct {
	Version   int
	Revision  uint64
	Key, Data []byte
}
type storedHash struct {
	Version byte
	Salt    [16]byte
	Sum     [32]byte
}
type durableAccount struct {
	ID, Username string
	Hash         storedHash
	Revision     uint64
	Seed         string
	LastCounter  int64
	Recovery     [][32]byte
	// Wrong codes at sign-in (ADR 0033): from every browser this person is not
	// known in, and from each one they are, while it has any.
	wrongCodes
	Browsers []browserCodes `json:",omitempty"`
	// Digest and expiry of the one-time setup code an operator hands over
	// with a new or factor-reset account; absent once MFA is enrolled. Omitted
	// when empty so records without a pending code keep the earlier schema,
	// which an older binary (strict about unknown fields) can still read.
	Enrollment    []byte `json:",omitempty"`
	EnrollmentEnd int64  `json:",omitempty"`
	// Role is roleUser (empty), roleAdmin, roleAuditor or roleApprover. Disabled refuses
	// sign-in. Invited marks an account whose holder has not chosen a password
	// yet: its password is random and unknown, and its setup code is the invite.
	// All omitted when empty, like Enrollment, so earlier records keep their schema.
	Role     string `json:",omitempty"`
	Disabled bool   `json:",omitempty"`
	Invited  bool   `json:",omitempty"`
	// Digest and expiry of a code an administrator issued for a holder who
	// forgot their password. It sets a new one only with the holder's own
	// factor. Omitted when empty, like Enrollment.
	PasswordReset    []byte `json:",omitempty"`
	PasswordResetEnd int64  `json:",omitempty"`
	// Wrong phone or recovery codes given beside it; see resetCodeTries.
	PasswordResetWrong int `json:",omitempty"`
	// Passkeys (ADR 0022): the random handle the person's passkeys carry in
	// place of an account ID, and the passkeys, public keys only. Omitted
	// when empty, like Enrollment.
	Handle   []byte          `json:",omitempty"`
	Passkeys []storedPasskey `json:",omitempty"`
	// PasskeysOnly (ADR 0022, part 3): only a passkey signs the person in
	// and confirms their changes; their password, phone and recovery codes
	// stay stored, unused. It needs at least two passkeys.
	PasskeysOnly bool `json:",omitempty"`
}

// A password alone must not let whoever learns it first enroll their own
// factor. Operator-created and factor-reset accounts need this separate
// one-time code, which expires so an unclaimed account cannot be taken later.
const enrollmentLife = 72 * time.Hour

func issueEnrollment(a *durableAccount, now time.Time) (string, error) {
	code, e := token()
	if e != nil {
		return "", errRefused
	}
	digest, _ := tokenID(code)
	a.Enrollment = digest[:]
	a.EnrollmentEnd = now.Add(enrollmentLife).Unix()
	return code, nil
}

func (durableAccount) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[account redacted]") }
func storedPassword(p PasswordHash) storedHash    { return storedHash{p.version, p.salt, p.sum} }
func (a durableAccount) password() PasswordHash {
	return PasswordHash{a.Hash.Version, a.Hash.Salt, a.Hash.Sum}
}
func randomID() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", errRefused
	}
	return hex.EncodeToString(b[:]), nil
}
func validID(id string) bool {
	b, e := hex.DecodeString(id)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == id
}

func decodeRecord(data []byte, value any, limit int) error {
	if len(data) == 0 || len(data) > limit || !scalarJSON(data) {
		return errRefused
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(value) != nil || d.Decode(new(any)) != io.EOF {
		return errRefused
	}
	return nil
}
func (s *Store) meta(tx *bolt.Tx) (storeMeta, error) {
	var m storeMeta
	for _, name := range [][]byte{metaBucket, accountBucket, nameBucket, credentialBucket} {
		if tx.Bucket(name) == nil {
			return m, errRefused
		}
	}
	if tx.Bucket(metaBucket) == nil || decodeRecord(tx.Bucket(metaBucket).Get(metaKey), &m, 2048) != nil || m.Version != 1 || m.Instance != s.instance || m.Seals > 1<<31 {
		return m, errRefused
	}
	tag := m.MAC
	m.MAC = nil
	data, _ := json.Marshal(m)
	h := hmac.New(sha256.New, s.checkKey[:])
	_, _ = h.Write(data)
	if subtle.ConstantTimeCompare(tag, h.Sum(nil)) != 1 {
		return m, errRefused
	}
	m.MAC = tag
	return m, nil
}
func (s *Store) putMeta(tx *bolt.Tx, m storeMeta) error {
	m.MAC = nil
	data, err := json.Marshal(m)
	if err != nil {
		return errRefused
	}
	h := hmac.New(sha256.New, s.checkKey[:])
	_, _ = h.Write(data)
	m.MAC = h.Sum(nil)
	data, err = json.Marshal(m)
	if err != nil {
		return errRefused
	}
	return tx.Bucket(metaBucket).Put(metaKey, data)
}

// runs records that the gateway starts or stops, with note, and keeps which of
// the two it was. A start after a start says that the run before was cut off.
func (s *Store) runs(on bool, note activityEntry, now time.Time) error {
	return s.updateWhy(func(tx *bolt.Tx) error {
		m, e := s.meta(tx)
		if e != nil {
			return e
		}
		if on && m.Running {
			note.Detail = map[string]string{"after": "cut-off"}
		}
		m.Running = on
		if e = s.putMeta(tx, m); e != nil {
			return e
		}
		return s.appendActivity(tx, now, note)
	})
}
func (s *Store) nameIndex(name string) []byte {
	h := hmac.New(sha256.New, s.indexKey[:])
	_, _ = h.Write([]byte(name))
	return h.Sum(nil)
}
func (s *Store) aad(kind, owner, id string, revision uint64) []byte {
	return []byte(fmt.Sprintf("keybash/v1/%s/%s/%s/%s/%d", s.instance, kind, owner, id, revision))
}
func randomGCM(key []byte) (cipher.AEAD, error) {
	b, e := aes.NewCipher(key)
	if e != nil {
		return nil, errRefused
	}
	return cipher.NewGCMWithRandomNonce(b)
}
func (s *Store) seal(tx *bolt.Tx, kind, owner, id string, revision uint64, plain []byte) ([]byte, error) {
	if !validID(owner) || !validID(id) || revision == 0 || len(plain) > 96*1024 {
		return nil, errRefused
	}
	m, e := s.meta(tx)
	if e != nil || m.Seals >= 1<<31 {
		return nil, errRefused
	}
	var key [32]byte
	if _, e = rand.Read(key[:]); e != nil {
		return nil, errRefused
	}
	defer clear(key[:])
	aead, e := randomGCM(key[:])
	if e != nil {
		return nil, e
	}
	aad := s.aad(kind, owner, id, revision)
	// Both AEADs are exclusively constructed by NewGCMWithRandomNonce;
	// its API requires a nil nonce and internally generates/prefixes randomness.
	wrapped := s.wrap.Seal(nil, nil, key[:], append([]byte("wrap/"), aad...)) // #nosec G407 -- required random-nonce GCM API, never a fixed IV.
	data := aead.Seal(nil, nil, plain, append([]byte("data/"), aad...))       // #nosec G407 -- required random-nonce GCM API, never a fixed IV.
	r := sealedRecord{Version: 1, Revision: revision, Key: wrapped, Data: data}
	m.Seals++
	if s.putMeta(tx, m) != nil {
		return nil, errRefused
	}
	return json.Marshal(r)
}
func (s *Store) unseal(kind, owner, id string, data []byte) ([]byte, uint64, error) {
	var r sealedRecord
	if !validID(owner) || !validID(id) || decodeRecord(data, &r, 160*1024) != nil || r.Version != 1 || r.Revision == 0 || len(r.Key) != 60 || len(r.Data) < 28 || len(r.Data) > 96*1024+28 {
		return nil, 0, errRefused
	}
	aad := s.aad(kind, owner, id, r.Revision)
	key, e := s.wrap.Open(nil, nil, r.Key, append([]byte("wrap/"), aad...))
	if e != nil {
		return nil, 0, errRefused
	}
	defer clear(key)
	aead, e := randomGCM(key)
	if e != nil {
		return nil, 0, errRefused
	}
	plain, e := aead.Open(nil, nil, r.Data, append([]byte("data/"), aad...))
	if e != nil {
		return nil, 0, errRefused
	}
	return plain, r.Revision, nil
}

// InitializeStore requires an existing private Linux directory and a separately
// provisioned instance key. It never replaces an existing file. The returned
// bootstrap code is for the local operator, not a URL, environment or service log.
func InitializeStore(dir string, key []byte) (*Store, string, error) {
	if privateDirectory(dir) != nil {
		return nil, "", errRefused
	}
	return createStore(dir, key)
}
func OpenStore(dir string, key []byte) (*Store, error) {
	if privateDirectory(dir) != nil {
		return nil, errRefused
	}
	return openStore(dir, key)
}
func createStore(dir string, key []byte) (*Store, string, error) {
	if len(key) != 32 {
		return nil, "", errRefused
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return nil, "", errRefused
	}
	f, e := r.OpenFile("custody.db", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		_ = r.Close()
		return nil, "", errRefused
	}
	// The folder too: a power cut could otherwise take the file, and the
	// setup code printed for it, away again.
	e = f.Sync()
	if e == nil {
		e = syncRoot(r)
	}
	_ = f.Close()
	_ = r.Close()
	if e != nil {
		return nil, "", errRefused
	}
	instance, e := randomID()
	if e != nil {
		return nil, "", errRefused
	}
	s, e := openDB(dir, key, instance)
	if e != nil {
		return nil, "", errRefused
	}
	code, e := token()
	if e != nil {
		_ = s.Close()
		return nil, "", errRefused
	}
	digest, _ := tokenID(code)
	e = s.update(func(tx *bolt.Tx) error {
		for _, name := range [][]byte{metaBucket, accountBucket, nameBucket, credentialBucket} {
			if _, e := tx.CreateBucket(name); e != nil {
				return e
			}
		}
		return s.putMeta(tx, storeMeta{Version: 1, Instance: s.instance, Bootstrap: digest, BootstrapEnd: time.Now().Add(15 * time.Minute).Unix()})
	})
	if e != nil {
		_ = s.Close()
		return nil, "", errRefused
	}
	return s, code, nil
}

// openStore opens an existing database and erases what earlier versions
// stored for personal keys, connections, access lists and shared credentials
// (eraseRetired) before anything else reads it. It also erases what a program
// before it removed and left on free pages (ADR 0035).
func openStore(dir string, key []byte) (*Store, error) {
	s, e := openDB(dir, key, "")
	if e != nil {
		return nil, e
	}
	if e = s.takeOver(); e != nil {
		_ = s.Close()
		return nil, e
	}
	return s, nil
}

// takeOver makes sure of the state that the program before this one left. It
// may have been stopped in the middle of a commit, or after one that failed.
func (s *Store) takeOver() error {
	s.unsure, s.unsettled = true, true
	s.eraseNow()
	if !s.unsure && !s.stopped.Load() && s.eraseRetiredOnOpen() == nil {
		return nil
	}
	why := s.damage()
	if why == errRefused && s.stopped.Load() {
		return damagedFile
	} else if why == errRefused && s.unsure {
		return damagedDisk
	}
	return why
}

// openDB opens the pinned database. With no instance it reads the stored one
// and checks the state's tag against the key; a given instance is for a
// database still being written, by creation or restore, before it has state.
func openDB(dir string, key []byte, instance string) (*Store, error) {
	if len(key) != 32 || instance != "" && !validID(instance) {
		return nil, errRefused
	}
	r, e := os.OpenRoot(dir)
	if e != nil {
		return nil, errRefused
	}
	if runtime.GOOS == "linux" && privateRoot(r) != nil {
		_ = r.Close()
		return nil, errRefused
	}
	began := time.Now()
	s := &Store{root: r, recordClock: recordClock{running: func() time.Duration { return time.Since(began) }}}
	var opened *os.File
	ok := false
	defer func() {
		if !ok {
			if s.db != nil {
				if !s.dead.Load() { // or it would wait for a lock bbolt never gives back
					_ = s.db.Close()
				}
			} else if opened != nil {
				_ = opened.Close() // bbolt broke over it
			}
			_ = r.Close()
		}
	}()
	info, e := r.Lstat("custody.db")
	if e != nil || !info.Mode().IsRegular() {
		return nil, errRefused
	}
	options := &bolt.Options{Timeout: time.Second, MaxSize: 256 * 1024 * 1024,
		OpenFile: func(_ string, flags int, mode os.FileMode) (*os.File, error) {
			// Root prevents escaping the pinned directory. Reject symlinks and
			// changed entries as well; host administrator compromise is excluded.
			f, e := r.OpenFile("custody.db", flags&^os.O_CREATE, mode)
			if e != nil {
				return nil, e
			}
			now, e := r.Lstat("custody.db")
			actual, se := f.Stat()
			if e != nil || se != nil || !now.Mode().IsRegular() || !os.SameFile(info, actual) || !os.SameFile(now, actual) {
				_ = f.Close()
				return nil, errRefused
			}
			s.file, opened = f, f
			return f, nil
		}}
	e = s.guard(func() error { var e error; s.db, e = bolt.Open("custody.db", 0600, options); return e })
	switch {
	case errors.Is(e, damagedFile), errors.Is(e, berrors.ErrInvalid), errors.Is(e, berrors.ErrChecksum), errors.Is(e, berrors.ErrVersionMismatch):
		return nil, damagedFile
	case e != nil:
		return nil, errRefused
	}
	initial := instance != ""
	if initial {
		s.instance = instance
	} else {
		_, e = s.read(func(tx *bolt.Tx) error {
			var m storeMeta
			if tx.Bucket(metaBucket) == nil || decodeRecord(tx.Bucket(metaBucket).Get(metaKey), &m, 2048) != nil || m.Version != 1 || !validID(m.Instance) {
				return errRefused
			}
			s.instance = m.Instance
			return nil
		})
	}
	if errors.Is(e, damagedFile) {
		return nil, damagedFile
	} else if e != nil {
		return nil, damagedState
	}
	for _, item := range []struct {
		name   string
		target *[32]byte
	}{{"index", &s.indexKey}, {"check", &s.checkKey}, {"recovery", &s.recoveryKey}, {"backup", &s.backupKey}, {"activity", &s.activityKey}, {"browser", &s.browserKey}} {
		b, e := instanceSubkey(key, s.instance, item.name)
		if e != nil {
			return nil, errRefused
		}
		copy(item.target[:], b)
		clear(b)
	}
	wrapKey, e := instanceSubkey(key, s.instance, "wrap")
	if e != nil {
		return nil, errRefused
	}
	s.wrap, e = randomGCM(wrapKey)
	clear(wrapKey)
	if e != nil {
		return nil, errRefused
	}
	if !initial {
		if _, e = s.read(func(tx *bolt.Tx) error { _, e := s.meta(tx); return e }); e != nil {
			return nil, damagedState
		}
	}
	ok = true
	return s, nil
}

// instanceSubkey derives one purpose's key from the instance key, salted by
// the instance ID.
func instanceSubkey(key []byte, instance, purpose string) ([]byte, error) {
	salt, e := hex.DecodeString(instance)
	if e != nil || len(salt) != 16 {
		return nil, errRefused
	}
	return hkdf.Key(sha256.New, key, salt, "keybash/custody/v1/"+purpose, 32)
}
func (s *Store) view(fn func(*bolt.Tx) error) error {
	last, e := s.read(fn)
	if last {
		s.eraseNow()
	}
	if errors.Is(e, damagedFile) {
		return damagedFile
	} else if e != nil {
		return errRefused
	}
	return nil
}

// read runs fn in a read transaction, and reports whether erasing waited for
// its end.
func (s *Store) read(fn func(*bolt.Tx) error) (last bool, e error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.dead.Load() {
		return false, errRefused
	}
	state := s.reads.begin()
	defer func() { last = s.reads.end(state) }()
	began := false
	e = s.guard(func() error { return s.db.View(func(tx *bolt.Tx) error { began = true; return fn(tx) }) })
	if !began && errors.Is(e, damagedFile) {
		s.dead.Store(true) // it still holds the lock a read begins with
		s.stop()
	}
	return false, e
}

// update runs fn in a write transaction, and takes what it removed or replaced
// out of the file before it returns (eraseFreed).
func (s *Store) update(fn func(*bolt.Tx) error) error {
	s.writing.Lock()
	defer s.writing.Unlock()
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || !s.ready() {
		return errRefused
	}
	if s.commit(fn) != nil {
		s.sayLimit()
		return errRefused
	}
	s.eraseFreed()
	return nil
}

// commit runs fn in a write transaction. The caller has asked ready.
func (s *Store) commit(fn func(*bolt.Tx) error) error {
	var write *bolt.Tx
	made, agreed := 0, false
	e := s.guard(func() error {
		return s.db.Update(func(tx *bolt.Tx) error {
			write, made = tx, tx.ID()
			e := fn(tx)
			agreed = e == nil
			return e
		})
	})
	if errors.Is(e, damagedFile) && (write == nil || write.DB() != nil) {
		// bbolt could not even take the write back, and still holds its lock.
		s.stop()
		return e
	}
	if !agreed {
		return e
	}
	s.reads.committed()
	if e != nil && s.failed(made) {
		return nil
	}
	return e
}
func (s *Store) Close() error {
	s.writing.Lock()
	defer s.writing.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.eraseFreed()
	s.closed = true
	var e error = errRefused
	if !s.stopped.Load() {
		e = s.db.Close()
	} // else bbolt may hold its lock for good; the program ends now
	_ = s.root.Close()
	clear(s.indexKey[:])
	clear(s.checkKey[:])
	clear(s.recoveryKey[:])
	clear(s.backupKey[:])
	clear(s.browserKey[:])
	clear(s.activityKey[:])
	s.wrap = nil
	if e != nil {
		return errRefused
	}
	return nil
}

func (s *Store) readAccount(tx *bolt.Tx, id string) (durableAccount, error) {
	var a durableAccount
	if _, e := s.meta(tx); e != nil {
		return a, e
	}
	b := tx.Bucket(accountBucket)
	if b == nil {
		return a, errRefused
	}
	plain, rev, e := s.unseal("account", id, id, b.Get([]byte(id)))
	if e != nil {
		return a, e
	}
	defer clear(plain)
	// Ten passkeys with the longest IDs and RSA keys fit in 64 KiB.
	if decodeRecord(plain, &a, 64*1024) != nil || a.ID != id || a.Revision != rev || !validAccount(a) {
		return durableAccount{}, errRefused
	}
	return a, nil
}

// validAccount: a record that agrees with itself. It is checked when a
// record is read, and again before one is written, so a change that would
// leave a record nobody can read is refused instead of saved.
func validAccount(a durableAccount) bool {
	if !usernameInput(a.Username) || !a.password().valid() || len(a.Recovery) > 10 || a.LastCounter < -1 || !validWrongCodes(a.wrongCodes) || !validBrowserCodes(a.Browsers) {
		return false
	}
	if a.Seed != "" && !validSeed(a.Seed) || a.EnrollmentEnd < 0 || len(a.Enrollment) != 0 && len(a.Enrollment) != 32 || (len(a.Enrollment) == 0) != (a.EnrollmentEnd == 0) || a.Seed != "" && len(a.Enrollment) != 0 {
		return false
	}
	if !validRole(a.Role) || a.Invited && (a.Seed != "" || len(a.Enrollment) == 0) {
		return false
	}
	if a.PasswordResetEnd < 0 || len(a.PasswordReset) != 0 && len(a.PasswordReset) != 32 || (len(a.PasswordReset) == 0) != (a.PasswordResetEnd == 0) || a.Invited && len(a.PasswordReset) != 0 {
		return false
	}
	if a.PasswordResetWrong < 0 || a.PasswordResetWrong >= resetCodeTries || a.PasswordResetWrong != 0 && len(a.PasswordReset) == 0 {
		return false
	}
	return validPasskeys(a)
}

func (s *Store) saveAccount(tx *bolt.Tx, a durableAccount) error {
	if !validID(a.ID) || !validAccount(a) {
		return errRefused
	}
	plain, e := json.Marshal(a)
	if e != nil {
		return errRefused
	}
	defer clear(plain)
	sealed, e := s.seal(tx, "account", a.ID, a.ID, a.Revision, plain)
	if e != nil {
		return e
	}
	return tx.Bucket(accountBucket).Put([]byte(a.ID), sealed)
}
func (s *Store) lookup(username string) (durableAccount, error) {
	var a durableAccount
	e := s.view(func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		b := tx.Bucket(nameBucket)
		if b == nil {
			return errRefused
		}
		id := b.Get(s.nameIndex(username))
		if id == nil {
			return errRefused
		}
		var e error
		a, e = s.readAccount(tx, string(id))
		if e != nil || a.Username != username {
			return errRefused
		}
		return nil
	})
	return a, e
}
func (s *Store) initialized() (bool, error) {
	var ready bool
	e := s.view(func(tx *bolt.Tx) error { m, e := s.meta(tx); ready = m.Initialized; return e })
	return ready, e
}
func (s *Store) bootstrapValid(code string, now time.Time) bool {
	digest, ok := tokenID(code)
	if !ok {
		return false
	}
	return s.view(func(tx *bolt.Tx) error {
		m, e := s.meta(tx)
		if e != nil || m.Initialized || now.Unix() >= m.BootstrapEnd || subtle.ConstantTimeCompare(digest[:], m.Bootstrap[:]) != 1 {
			return errRefused
		}
		return nil
	}) == nil
}

// newAccount says what createAccount makes: the role, whether a new one-time
// setup code is issued (the first account goes on with the bootstrap code), and
// whether the holder still chooses the password.
type newAccount struct {
	role           string
	setup, invited bool
}

func (s *Store) createAccount(tx *bolt.Tx, name string, hash PasswordHash, now time.Time, kind newAccount) (durableAccount, string, error) {
	a := durableAccount{}
	if !usernameInput(name) || !hash.valid() || !validRole(kind.role) || kind.invited && !kind.setup || tx.Bucket(nameBucket).Get(s.nameIndex(name)) != nil || tx.Bucket(accountBucket).Stats().KeyN >= 256 {
		return a, "", errRefused
	}
	id, e := randomID()
	if e != nil {
		return a, "", e
	}
	if tx.Bucket(accountBucket).Get([]byte(id)) != nil {
		return a, "", errRefused
	}
	a = durableAccount{ID: id, Username: name, Hash: storedPassword(hash), Revision: 1, LastCounter: -1, Role: kind.role, Invited: kind.invited}
	setup := ""
	if kind.setup {
		if setup, e = issueEnrollment(&a, now); e != nil {
			return durableAccount{}, "", e
		}
	}
	if s.saveAccount(tx, a) != nil || tx.Bucket(nameBucket).Put(s.nameIndex(name), []byte(id)) != nil {
		return durableAccount{}, "", errRefused
	}
	return a, setup, nil
}

// enrollmentValid checks an operator-issued first-enrollment code for an
// account that has no factor yet. It never consumes the code; enroll does.
func (s *Store) enrollmentValid(id, code string, now time.Time) bool {
	digest, ok := tokenID(code)
	if !ok {
		return false
	}
	return s.view(func(tx *bolt.Tx) error {
		a, e := s.readAccount(tx, id)
		if e != nil || a.Seed != "" || len(a.Enrollment) != 32 || now.Unix() >= a.EnrollmentEnd || subtle.ConstantTimeCompare(digest[:], a.Enrollment) != 1 {
			return errRefused
		}
		return nil
	}) == nil
}
func (s *Store) bootstrap(code, name string, hash PasswordHash, now time.Time, notes ...activityEntry) error {
	digest, ok := tokenID(code)
	if !ok {
		return errRefused
	}
	return s.update(func(tx *bolt.Tx) error {
		m, e := s.meta(tx)
		if e != nil || m.Initialized || now.Unix() >= m.BootstrapEnd || subtle.ConstantTimeCompare(digest[:], m.Bootstrap[:]) != 1 || tx.Bucket(accountBucket).Stats().KeyN != 0 {
			return errRefused
		}
		// Whoever holds the bootstrap code set this copy up: the first account
		// administers it.
		admin, _, e := s.createAccount(tx, name, hash, now, newAccount{role: roleAdmin})
		if e != nil {
			return e
		}
		// Nobody else could give them a setup code, should they be interrupted
		// before their phone is set up: the one they have stays theirs until then.
		admin.Enrollment, admin.EnrollmentEnd = digest[:], now.Add(enrollmentLife).Unix()
		if e = s.saveAccount(tx, admin); e != nil {
			return e
		}
		m, e = s.meta(tx)
		if e != nil {
			return e
		}
		m.Initialized = true
		clear(m.Bootstrap[:])
		m.BootstrapEnd = 0
		if e = s.putMeta(tx, m); e != nil {
			return e
		}
		// Who this Keybash is for is asked once the phone is set up (ADR
		// 0021); until then nothing is chosen for them.
		_, revision, e := s.mode(tx)
		if e != nil {
			return errRefused
		}
		if e = s.putMode(tx, modeAsk, revision); e != nil {
			return e
		}
		for i := range notes {
			notes[i].Actor = admin.ID
		}
		return s.appendActivity(tx, now, notes...)
	})
}

// CreateAccount is an offline operator operation: the exclusive DB lock prevents
// running it beside the service. HTTP has no registration or owner selector.
// The returned one-time setup code is required, with the password, for the
// account's first MFA enrollment; hand both over separately.
func (s *Store) CreateAccount(name, password string) (string, error) {
	h, e := HashPassword(password)
	if e != nil {
		return "", e
	}
	var setup string
	e = s.update(func(tx *bolt.Tx) error {
		m, e := s.meta(tx)
		if e != nil || !m.Initialized {
			return errRefused
		}
		made, code, e := s.createAccount(tx, name, h, time.Now(), newAccount{setup: true})
		if e != nil {
			return e
		}
		setup = code
		if e = s.teamForNewPerson(tx, time.Now(), "", ""); e != nil {
			return e
		}
		return s.appendActivity(tx, time.Now(), activityEntry{Kind: "console-account-added", Person: made.ID})
	})
	if e != nil {
		return "", errRefused
	}
	return setup, nil
}

// RenewBootstrap is an offline operator action. It cannot reopen registration
// after the first account has been created. Prior setup codes are invalidated.
func (s *Store) RenewBootstrap() (string, error) {
	code, e := token()
	if e != nil {
		return "", errRefused
	}
	digest, _ := tokenID(code)
	e = s.update(func(tx *bolt.Tx) error {
		m, e := s.meta(tx)
		if e != nil || m.Initialized || tx.Bucket(accountBucket).Stats().KeyN != 0 {
			return errRefused
		}
		m.Bootstrap, m.BootstrapEnd = digest, time.Now().Add(15*time.Minute).Unix()
		if e = s.putMeta(tx, m); e != nil {
			return e
		}
		return s.appendActivity(tx, time.Now(), activityEntry{Kind: "console-setup-code"})
	})
	if e != nil {
		return "", errRefused
	}
	return code, nil
}

// RecoverAccount requires the local instance key and exclusive DB lock. This
// trusted operator operation is deliberately absent from the HTTP router.
// Password replacement and optional lost-factor reset commit atomically. An
// account left without a factor gets a fresh one-time setup code, returned
// here; one that keeps its factor returns "". With admin, the account also
// becomes an unblocked administrator: the way back in when no administrator
// can sign in, and the way to name one on a copy that has several accounts
// but none yet.
func (s *Store) RecoverAccount(name, password string, lostFactor, admin bool) (string, error) {
	next, e := HashPassword(password)
	if e != nil {
		return "", e
	}
	var setup string
	e = s.update(func(tx *bolt.Tx) error {
		if _, e := s.meta(tx); e != nil {
			return e
		}
		id := tx.Bucket(nameBucket).Get(s.nameIndex(name))
		a, e := s.readAccount(tx, string(id))
		if e != nil || a.Username != name {
			return errRefused
		}
		a.setPassword(next)
		a.Revision++
		a.Invited = false // the operator chose the password
		approver := a.Role == roleApprover
		if admin {
			a.Role, a.Disabled = roleAdmin, false
		}
		if lostFactor {
			clearFactors(&a) // the phone, recovery codes and passkeys
		}
		if a.Seed == "" {
			if setup, e = issueEnrollment(&a, time.Now()); e != nil {
				return e
			}
		}
		if e = s.saveAccount(tx, a); e != nil {
			return e
		}
		// As any change of role does (changeAccount): approvers are named by
		// that role alone, and a copy refuses an account that names another.
		if admin && approver {
			if e = s.dropApprover(tx, a.ID); e != nil {
				return e
			}
		}
		what := "password"
		if lostFactor {
			what += "-phone"
		}
		if admin {
			what += "-admin"
		}
		return s.appendActivity(tx, time.Now(), activityEntry{Kind: "console-account-recovered", Person: a.ID, Detail: map[string]string{"what": what}})
	})
	if e != nil {
		return "", errRefused
	}
	return setup, nil
}
