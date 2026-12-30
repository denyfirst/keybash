package identity

import (
	"bytes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/version"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"
)

// A backup is a logical copy of every custody namespace, read in one
// transaction, verified record by record, and sealed with a key derived from
// the instance key for that one file. It holds no key and no plaintext
// secret: the records inside are the store's own envelopes, and the file
// encryption also hides their names, counts and sizes. Restoring needs the
// instance key, which is kept and recovered separately (instanceKeyCode).
//
// Restore writes a new database in one transaction that also resets every
// account's MFA. An old backup would otherwise bring back recovery codes
// consumed since it was made, or a factor replaced because it leaked; instead
// each account needs a fresh operator setup code, with its password, to
// enroll again. No database holding the backup's old factors is ever written.

const (
	backupMagic  = "keybash-custody-backup-v1"
	backupSchema = 1
	// The quotas bound the records: 256 accounts with their looks, 256
	// servers and 2048 server accounts stay well under this. A backup of an
	// earlier version also carried up to 64 MiB of personal records, which a
	// restore reads past and drops.
	maxBackupBody = 96 << 20
	// MaxBackupFile bounds what restore reads.
	MaxBackupFile   = maxBackupBody + 4096
	maxBackupRecord = 160 * 1024
	// The records the quotas allow, the requests for access, the changes an
	// earlier version let wait for a second administrator (ADR 0019), the
	// activity record's blocks, and Files operations waiting for their answer.
	maxBackupEntries = 8192 + maxRequests + retiredChanges + 1024 + maxFilesAsked + 64
)

// backupBuckets is every namespace a backup carries, in file order. A store
// holding anything else is refused rather than copied in part. The servers,
// preferences and server accounts namespaces are optional, as on open.
// Retired namespaces are what earlier versions kept for the personal path
// (ADR 0010): a backup never holds their records, and a restore of an earlier
// backup drops them. The credentials namespace stays, empty.
type backupBucket struct {
	id       uint8
	name     []byte
	optional bool
	retired  bool
}

var backupBuckets = []backupBucket{{1, metaBucket, false, false}, {2, accountBucket, false, false}, {3, nameBucket, false, false}, {4, credentialBucket, false, true},
	{5, connectionBucket, true, true}, {6, serverBucket, true, false}, {7, preferenceBucket, true, false}, {8, sharedBucket, true, true}, {9, serverAccountV1Bucket, true, false},
	{10, recordMain.bucket, true, false}, {11, installationBucket, true, false}, {12, serverAccountBucket, true, false}, {13, requestBucket, true, false},
	{14, changeBucket, true, true}, {15, filesAskedBucket, true, false},
	{16, recordWork.bucket, true, false}, {17, recordRefused.bucket, true, false}}

type backupFile struct {
	Header, Sealed []byte // Header is also the sealed body's associated data
}
type backupHeader struct {
	Magic, Instance, Created string
	Salt                     []byte
}
type backupBody struct {
	Schema  uint32
	Program string
	Entries []byte `ssh:"rest"`
}
type backupEntry struct {
	Bucket     uint8
	Key, Value []byte
	Rest       []byte `ssh:"rest"`
}

// BackupSummary describes a backup without anything secret.
type BackupSummary struct {
	Instance                          string
	Created                           time.Time
	Program                           string
	Accounts, Servers, ServerAccounts int
	// The activity record (ADR 0012): its entries, and whether its chain
	// holds. A broken chain does not stop a backup: the copy shows it too.
	// ActivityFrom is the first entry that does not follow, and ActivityTaken
	// how many breaks no block that does not read explains.
	ActivityEntries, ActivityFrom uint64
	ActivityBroken                bool
	ActivityTaken                 int
	// What one flipped bit no longer costs the whole copy: blocks of the
	// activity record that do not read, copied as they are, and chosen looks
	// that do not, left out.
	DamagedBlocks, DamagedLooks int
}

// SetupCode is one account's fresh one-time enrollment code after a restore.
type SetupCode struct{ Username, Code string }

func (SetupCode) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "[setup code redacted]") }

// backupAEAD seals one file. Its key is unique to the file (a random salt), on
// top of GCM's random nonce.
func backupAEAD(backupKey, salt []byte) (cipher.AEAD, error) {
	key, e := hkdf.Key(sha256.New, backupKey, salt, "keybash/backup/v1/file", 32)
	if e != nil {
		return nil, errRefused
	}
	defer clear(key)
	return randomGCM(key)
}

// programVersion is the version a backup records: the release's name when the
// build is one, and its commit when one is known (ADR 0013).
func programVersion() string {
	build, program := version.Running(), "keybash"
	if build.Name != "" {
		program += " " + build.Name
	}
	if build.Commit != "" {
		program += " " + build.Commit[:12]
	}
	return program
}

// Backup writes a sealed copy of the whole store to w. It refuses a store
// that is not initialized or holds any record it could not restore.
func (s *Store) Backup(w io.Writer, now time.Time) (BackupSummary, error) {
	out, _, summary, e := s.sealBackup(now)
	if e != nil {
		return BackupSummary{}, e
	}
	if n, e := w.Write(out); e != nil || n != len(out) {
		return BackupSummary{}, errRefused
	}
	return summary, nil
}

// sealOverhead is what sealing adds to a body: GCM's nonce and its tag.
const sealOverhead = 12 + 16

// sealBackup is a backup file of the whole store, with the SHA-256 of the
// body it sealed: a copy read back is checked against it (ADR 0015). The
// records are verified and copied out in one read transaction, which ends
// before they are sealed: a writer that must grow the database's map waits
// for that transaction, and the gateway with it.
//
// The file is put together where it will stand and sealed there, so a copy
// needs its own size in memory and not several times that: the gateway holds
// everybody's sessions, and shares its limit with them.
func (s *Store) sealBackup(now time.Time) ([]byte, [32]byte, BackupSummary, error) {
	var digest [32]byte
	var summary BackupSummary
	salt := make([]byte, 32)
	if _, e := rand.Read(salt); e != nil {
		return nil, digest, BackupSummary{}, errRefused
	}
	aead, e := backupAEAD(s.backupKey[:], salt)
	if e != nil {
		return nil, digest, BackupSummary{}, errRefused
	}
	created, program := now.UTC().Truncate(time.Second), programVersion()
	header := ssh.Marshal(&backupHeader{Magic: backupMagic, Instance: s.instance, Created: created.Format(time.RFC3339), Salt: salt})
	lead, first := ssh.Marshal(&backupFile{Header: header}), ssh.Marshal(&backupBody{Schema: backupSchema, Program: program})
	lead = lead[:len(lead)-4] // the length of what is sealed is not known yet
	var file []byte
	start := len(lead) + 4
	refused := error(errRefused)
	e = s.view(func(tx *bolt.Tx) error {
		var e error
		if summary, e = s.verifyAll(tx); e != nil {
			refused = e
			return e
		}
		leave := s.damagedLooks(tx)
		size := 0
		if e = eachBackupEntry(tx, leave, func(_ uint8, k, v []byte) error {
			if size += entryOverhead + len(k) + len(v); size > backupRoom {
				return errRefused
			}
			return nil
		}); e != nil {
			return e
		}
		sealed := len(first) + size + sealOverhead
		file = make([]byte, 0, start+sealed)
		file = binary.BigEndian.AppendUint32(append(file, lead...), uint32(sealed)) // #nosec G115 -- bounded by maxBackupBody
		file = append(file, first...)
		// Every key and value is copied: none points into the map once the
		// transaction ends.
		return eachBackupEntry(tx, leave, func(id uint8, k, v []byte) error {
			file = appendBackupEntry(file, id, k, v)
			return nil
		})
	})
	if errors.Is(e, damagedFile) {
		refused = damagedFile
	}
	if e != nil || len(file)+sealOverhead != cap(file) {
		clear(file)
		return nil, digest, BackupSummary{}, refused
	}
	summary.Instance, summary.Created, summary.Program = s.instance, created, program
	body := file[start:]
	digest = sha256.Sum256(body)
	// NewGCMWithRandomNonce requires a nil nonce and generates its own. It
	// seals over the body itself: the room for that is there.
	return aead.Seal(file[:start], nil, body, header), digest, summary, nil // #nosec G407 -- required random-nonce GCM API, never a fixed IV.
}

// entryOverhead is what an entry has beside its key and value.
const entryOverhead = 1 + 4 + 4

// appendBackupEntry appends a backupEntry as ssh.Marshal writes it.
func appendBackupEntry(out []byte, id uint8, k, v []byte) []byte {
	out = binary.BigEndian.AppendUint32(append(out, id), uint32(len(k)))   // #nosec G115 -- bbolt's keys are at most 32 KiB
	out = binary.BigEndian.AppendUint32(append(out, k...), uint32(len(v))) // #nosec G115 -- the caller bounds the sum
	return append(out, v...)
}

// openBackupCopy opens a backup file with this store's own key and returns
// the SHA-256 of its body. It refuses a file of another instance, one that
// does not open, and one whose body does not parse. It opens the file where
// it stands, and leaves nothing of it.
func (s *Store) openBackupCopy(data []byte) ([32]byte, error) {
	var digest [32]byte
	header, aad, sealed, e := parseBackupFile(data)
	if e != nil || header.Instance != s.instance {
		return digest, errRefused
	}
	aead, e := backupAEAD(s.backupKey[:], header.Salt)
	if e != nil {
		return digest, errRefused
	}
	body, e := aead.Open(sealed[:0], nil, sealed, aad)
	if e != nil {
		return digest, errRefused
	}
	defer clear(body)
	if _, _, e := parseBackupBody(body); e != nil {
		return digest, errRefused
	}
	return sha256.Sum256(body), nil
}

// backupRoom is what a backup's records may take; tests lower it.
var backupRoom = maxBackupBody - 1024

// eachBackupEntry gives fn every record, but the looks to leave out.
func eachBackupEntry(tx *bolt.Tx, leave [][]byte, fn func(id uint8, k, v []byte) error) error {
	for _, bucket := range backupBuckets {
		b := tx.Bucket(bucket.name)
		if b == nil || bucket.retired {
			continue // verifyAll has already required the mandatory ones, and the retired ones empty
		}
		if b.ForEach(func(k, v []byte) error {
			if bytes.Equal(bucket.name, preferenceBucket) && slices.ContainsFunc(leave, func(bad []byte) bool { return bytes.Equal(bad, k) }) {
				return nil
			}
			return fn(bucket.id, k, v)
		}) != nil {
			return errRefused
		}
	}
	return nil
}

// verifyAll reads every record as the service would and checks that the
// namespaces hold nothing else, within the quotas writes enforce. A backup is
// taken, and a restore commits, only when this passes. Of what does not read,
// it lets by only what Keybash itself goes on without: a block of the activity
// record (ADR 0012), and how somebody's pages look. For the rest it says which
// kind of record it was (DamagedRecord).
func (s *Store) verifyAll(tx *bolt.Tx) (BackupSummary, error) {
	var summary BackupSummary
	m, e := s.meta(tx)
	if e != nil {
		return summary, damagedState
	}
	if !m.Initialized {
		return summary, errRefused
	}
	if tx.ForEach(func(name []byte, b *bolt.Bucket) error {
		if !slices.ContainsFunc(backupBuckets, func(known backupBucket) bool { return bytes.Equal(known.name, name) }) {
			return errRefused
		}
		return b.ForEach(func(k, v []byte) error {
			if v == nil || bytes.Equal(name, metaBucket) && !bytes.Equal(k, metaKey) {
				return errRefused // a nested namespace, or meta beyond its state
			}
			return nil
		})
	}) != nil {
		return summary, errRefused
	}
	names := tx.Bucket(nameBucket)
	accounts := map[string]bool{}
	if e := tx.Bucket(accountBucket).ForEach(func(k, _ []byte) error {
		a, e := s.readAccount(tx, string(k))
		if e != nil {
			return damagedPerson
		}
		// Each account's own index entry must name it; with the count check
		// below, the index holds exactly one entry per account and nothing else.
		if !bytes.Equal(names.Get(s.nameIndex(a.Username)), k) {
			return damagedName
		}
		if len(accounts) >= 256 {
			return errRefused
		}
		accounts[a.ID] = true
		return nil
	}); e != nil {
		return summary, e
	}
	if len(accounts) == 0 {
		return summary, errRefused
	}
	indexed := 0
	if names.ForEach(func(_, _ []byte) error { indexed++; return nil }) != nil || indexed != len(accounts) {
		return summary, damagedName
	}
	summary.Accounts = len(accounts)
	// At most one look per account, kept under the account's own name: any
	// other is left out.
	summary.DamagedLooks = len(s.damagedLooks(tx))
	// The installation's settings, before the servers, which name its folders.
	if s.verifyInstallation(tx) != nil {
		return BackupSummary{}, damagedSetting
	}
	// Each server record names itself, within the quota.
	servers, e := s.servers(tx)
	if e != nil {
		return BackupSummary{}, damagedServer
	}
	summary.Servers = len(servers)
	// Nothing is left of the personal path (ADR 0010): eraseRetired ran when
	// the store opened, or in the restore's own transaction.
	if left, e := s.retiredLeft(tx); e != nil || left {
		return BackupSummary{}, errRefused
	}
	// Each server account reads, on listed servers, within the quotas, with a
	// name of its own on each, and lists only people who exist and are not
	// auditors: deleting a person or making them an auditor takes them off.
	// An earlier version's accounts were converted when the store opened, or
	// in the restore's own transaction (retiredLeft above).
	list, e := s.serverAccounts(tx, "")
	if e != nil {
		return BackupSummary{}, damagedAccount
	}
	here := map[string][]string{}
	for _, a := range list {
		for _, person := range a.People {
			if !accounts[person] || s.mayHoldAccess(tx, person) != nil {
				return BackupSummary{}, damagedAccount
			}
		}
		// The approvers named for its requests are approvers (ADR 0019):
		// a change of role takes one off.
		for _, person := range a.Approvers {
			if p, e := s.readAccount(tx, person); !accounts[person] || e != nil || p.Role != roleApprover {
				return BackupSummary{}, damagedAccount
			}
		}
		name := strings.ToLower(a.Current.Username)
		for _, link := range a.Links {
			if slices.Contains(here[link.Server], name) || len(here[link.Server]) >= maxServerAccounts {
				return BackupSummary{}, damagedAccount
			}
			here[link.Server] = append(here[link.Server], name)
		}
	}
	summary.ServerAccounts = len(list)
	// Every request for access reads, within its count. One may name an
	// account or a person removed since: it no longer applies, and leaves
	// with its time.
	if _, e := s.requests(tx); e != nil {
		return BackupSummary{}, damagedRequest
	}
	// The blocks of the activity record's parts, within the count of all of
	// them together: a backup from before the parts has all in the main one.
	// Whether each reads, and whether the chains hold, is reported, not
	// required: Keybash goes on past a block that does not read, and a copy of
	// everything else is worth most just when the disk has begun to fail.
	room := uint64(0)
	for _, part := range activityParts {
		room += part.blocks + 1
	}
	for _, part := range activityParts {
		b := tx.Bucket(part.bucket)
		if b == nil {
			continue
		}
		if b.ForEach(func(k, _ []byte) error {
			if len(k) != 8 || room == 0 {
				return errRefused
			}
			room--
			if _, _, e := s.readBlock(b, part, binary.BigEndian.Uint64(k)); e != nil {
				summary.DamagedBlocks++
			}
			return nil
		}) != nil {
			return BackupSummary{}, errRefused
		}
	}
	// Files operations waiting for their answer, each a whole entry: a copy
	// taken meanwhile carries them, and a start on it records them as such.
	if b := tx.Bucket(filesAskedBucket); b != nil {
		n := 0
		if b.ForEach(func(k, _ []byte) error {
			if n++; n > maxFilesAsked {
				return errRefused
			}
			_, e := s.readFileAsked(b, string(k))
			return e
		}) != nil {
			return BackupSummary{}, damagedFiles
		}
	}
	check := s.checkActivity(tx)
	summary.ActivityEntries, summary.ActivityBroken, summary.ActivityFrom, summary.ActivityTaken = check.Entries, check.Broken, check.At, check.Taken
	return summary, nil
}

func parseBackupFile(data []byte) (backupHeader, []byte, []byte, error) {
	var file backupFile
	var header backupHeader
	if len(data) == 0 || len(data) > MaxBackupFile || ssh.Unmarshal(data, &file) != nil || len(file.Header) > 1024 || len(file.Sealed) < 28 || len(file.Sealed) > maxBackupBody+28 {
		return header, nil, nil, errRefused
	}
	if ssh.Unmarshal(file.Header, &header) != nil || header.Magic != backupMagic || !validID(header.Instance) || len(header.Salt) != 32 {
		return backupHeader{}, nil, nil, errRefused
	}
	created, e := time.Parse(time.RFC3339, header.Created)
	if e != nil || created.UTC().Format(time.RFC3339) != header.Created {
		return backupHeader{}, nil, nil, errRefused
	}
	return header, file.Header, file.Sealed, nil
}

// parseBackupBody accepts entries only in canonical order: buckets in file
// order, keys strictly increasing within each, so nothing repeats.
func parseBackupBody(body []byte) ([]backupEntry, string, error) {
	var b backupBody
	if ssh.Unmarshal(body, &b) != nil || b.Schema != backupSchema || !label(b.Program, 256, false) {
		return nil, "", errRefused
	}
	var entries []backupEntry
	for rest := b.Entries; len(rest) > 0; {
		var entry backupEntry
		if ssh.Unmarshal(rest, &entry) != nil {
			return nil, "", errRefused
		}
		rest, entry.Rest = entry.Rest, nil
		if entry.Bucket < 1 || int(entry.Bucket) > len(backupBuckets) || len(entry.Key) == 0 || len(entry.Key) > 128 || len(entry.Value) == 0 || len(entry.Value) > maxBackupRecord || len(entries) >= maxBackupEntries {
			return nil, "", errRefused
		}
		if n := len(entries); n > 0 {
			previous := entries[n-1]
			if entry.Bucket < previous.Bucket || entry.Bucket == previous.Bucket && bytes.Compare(entry.Key, previous.Key) <= 0 {
				return nil, "", errRefused
			}
		}
		entries = append(entries, entry)
	}
	return entries, b.Program, nil
}

// restoreStore creates dir/custody.db from a backup made with the same
// instance key. Nothing is created unless the file opens with that key. The
// copied records, their verification and the MFA reset then commit in one
// transaction. It never replaces a file and removes its own on failure.
func restoreStore(dir string, key, data []byte, now time.Time) (*Store, []SetupCode, BackupSummary, error) {
	header, aad, sealed, e := parseBackupFile(data)
	if e != nil || len(key) != 32 {
		return nil, nil, BackupSummary{}, errRefused
	}
	backupKey, e := instanceSubkey(key, header.Instance, "backup")
	if e != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	aead, e := backupAEAD(backupKey, header.Salt)
	clear(backupKey)
	if e != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	body, e := aead.Open(nil, nil, sealed, aad)
	if e != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	defer clear(body)
	entries, program, e := parseBackupBody(body)
	if e != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	defer root.Close()
	f, e := root.OpenFile("custody.db", os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	created, se := f.Stat()
	ye := f.Sync()
	if ye == nil {
		ye = syncRoot(root) // or a power cut could take the file away again
	}
	_ = f.Close()
	var s *Store
	ok := false
	defer func() {
		if ok {
			return
		}
		if s != nil {
			_ = s.Close()
		}
		if current, e := root.Lstat("custody.db"); e == nil && se == nil && os.SameFile(created, current) {
			_ = root.Remove("custody.db")
		}
	}()
	if se != nil || ye != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	if s, e = openDB(dir, key, header.Instance); e != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	var summary BackupSummary
	var codes []SetupCode
	e = s.update(func(tx *bolt.Tx) error {
		buckets := map[uint8]*bolt.Bucket{}
		for _, bucket := range backupBuckets {
			if bucket.optional && (bucket.retired || !slices.ContainsFunc(entries, func(entry backupEntry) bool { return entry.Bucket == bucket.id })) {
				continue
			}
			b, e := tx.CreateBucket(bucket.name)
			if e != nil {
				return e
			}
			buckets[bucket.id] = b
		}
		for _, entry := range entries {
			// An earlier version's personal records are read past, not kept.
			if backupBuckets[entry.Bucket-1].retired {
				continue
			}
			if buckets[entry.Bucket].Put(entry.Key, entry.Value) != nil {
				return errRefused
			}
		}
		// Its access lists go too, and its accounts become accounts across
		// servers (ADR 0018), before anything is checked.
		if s.eraseRetired(tx) != nil || s.convertAccounts(tx) != nil {
			return errRefused
		}
		// A copy leaves out looks that do not read; one made before that, or
		// by hand, brings none back.
		for _, k := range s.damagedLooks(tx) {
			if tx.Bucket(preferenceBucket).Delete(k) != nil {
				return errRefused
			}
		}
		var e error
		if summary, e = s.verifyAll(tx); e != nil {
			return e
		}
		if codes, e = s.resetFactors(tx, now); e != nil {
			return e
		}
		// The copy was made while a gateway ran; this one has not started yet.
		m, e := s.meta(tx)
		if e != nil {
			return e
		}
		m.Running = false
		if e = s.putMeta(tx, m); e != nil {
			return e
		}
		return s.appendActivity(tx, now, activityEntry{Kind: "restored"})
	})
	if e != nil {
		return nil, nil, BackupSummary{}, errRefused
	}
	summary.Instance, summary.Program = header.Instance, program
	summary.Created, _ = time.Parse(time.RFC3339, header.Created)
	ok = true
	return s, codes, summary, nil
}

// resetFactors clears every account's MFA seed and recovery codes, as offline
// lost-factor recovery does, and issues each a fresh one-time setup code.
// Passwords are kept: enrolling needs the password and that code together.
func (s *Store) resetFactors(tx *bolt.Tx, now time.Time) ([]SetupCode, error) {
	var ids []string
	if tx.Bucket(accountBucket).ForEach(func(k, _ []byte) error { ids = append(ids, string(k)); return nil }) != nil {
		return nil, errRefused
	}
	codes := make([]SetupCode, 0, len(ids))
	for _, id := range ids {
		a, e := s.readAccount(tx, id)
		if e != nil {
			return nil, e
		}
		a.Revision++
		// The phone, recovery codes and passkeys: no passkey comes back
		// with an older copy (ADR 0022).
		clearFactors(&a)
		a.clearReset() // a code from before the backup opens nothing
		code, e := issueEnrollment(&a, now)
		if e != nil || s.saveAccount(tx, a) != nil {
			return nil, errRefused
		}
		codes = append(codes, SetupCode{Username: a.Username, Code: code})
	}
	slices.SortFunc(codes, func(a, b SetupCode) int { return strings.Compare(a.Username, b.Username) })
	return codes, nil
}

// The instance key's recovery code: "KB1-" and the key with a four-byte check
// in base32, grouped by five. It is written down apart from the server and its
// backups (on paper or in a password manager). With a backup it restores
// everything; without it no backup can be opened.
const keyCodePrefix = "KB1"

var keyCodeEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

func keyCheck(key []byte) []byte {
	h := sha256.New()
	_, _ = h.Write([]byte("keybash/instance-key-code/v1/"))
	_, _ = h.Write(key)
	return h.Sum(nil)[:4]
}

func instanceKeyCode(key []byte) (string, error) {
	if len(key) != 32 {
		return "", errRefused
	}
	raw := append(bytes.Clone(key), keyCheck(key)...)
	defer clear(raw)
	text := keyCodeEncoding.EncodeToString(raw)
	var code strings.Builder
	code.WriteString(keyCodePrefix)
	for i := 0; i < len(text); i += 5 {
		code.WriteByte('-')
		code.WriteString(text[i:min(i+5, len(text))])
	}
	return code.String(), nil
}

// parseInstanceKeyCode accepts the code as printed, in either case and with
// or without its separators, and refuses any other text or a failed check.
func parseInstanceKeyCode(code string) ([]byte, error) {
	compact := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(code)))
	text, found := strings.CutPrefix(compact, keyCodePrefix)
	if !found || len(text) != 58 {
		return nil, errRefused
	}
	raw, e := keyCodeEncoding.DecodeString(text)
	if e != nil || len(raw) != 36 || keyCodeEncoding.EncodeToString(raw) != text || subtle.ConstantTimeCompare(keyCheck(raw[:32]), raw[32:]) != 1 {
		clear(raw)
		return nil, errRefused
	}
	key := bytes.Clone(raw[:32])
	clear(raw)
	return key, nil
}

// sameDirectory reports whether two paths' parents resolve to one directory,
// or cannot be resolved (then the caller refuses).
func sameDirectory(a, b string) bool {
	first, e := filepath.EvalSymlinks(filepath.Dir(a))
	if e != nil {
		return true
	}
	second, e := filepath.EvalSymlinks(filepath.Dir(b))
	if e != nil {
		return true
	}
	first, e = filepath.Abs(first)
	if e != nil {
		return true
	}
	second, e = filepath.Abs(second)
	return e != nil || first == second
}
