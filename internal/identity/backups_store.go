package identity

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Copies on this server (ADR 0015). The gateway writes the file `keybash
// backup` writes, from one read transaction, into backups/ in its data
// directory, reached only through the store's own handle on that directory.
// No path from a request reaches the disk: the only name a request may give
// is a copy's, matching copyPattern exactly.

const (
	backupFolder = "backups"
	// A copy is not made when it would leave less than this, and twice its own
	// size, free: the database must always have room to record (ADR 0012).
	backupReserve = 512 << 20
	// The most entries the folder is read for; anything past them is not
	// listed, kept or removed.
	maxFolderEntries = 4096
)

// backupsKey is the schedule's record in the installation namespace.
var backupsKey = []byte("backups")

// backupSettings is how often a copy is made and how many are kept.
type backupSettings struct {
	Every string `json:"every"` // "day", "week" or "off"
	Keep  int    `json:"keep"`  // 7, 14, 30 or 90
}

// defaultBackups applies until an administrator saves a schedule: a copy
// holds nothing the database beside it does not.
var defaultBackups = backupSettings{Every: "day", Keep: 14}

func (b backupSettings) valid() bool {
	return backupInterval(b.Every) >= 0 && slices.Contains([]int{7, 14, 30, 90}, b.Keep)
}

// backupInterval is how far apart copies are made; 0 when off, -1 for no
// schedule Keybash knows.
func backupInterval(every string) time.Duration {
	switch every {
	case "day":
		return 24 * time.Hour
	case "week":
		return 7 * 24 * time.Hour
	case "off":
		return 0
	}
	return -1
}

// backupSettings reads the schedule. No record is the default.
func (s *Store) backupSettings(tx *bolt.Tx) (backupSettings, uint64, error) {
	b := tx.Bucket(installationBucket)
	if b == nil {
		return defaultBackups, 0, nil
	}
	data := b.Get(backupsKey)
	if data == nil {
		return defaultBackups, 0, nil
	}
	plain, revision, e := s.unseal("installation", s.instance, s.instance, data)
	if e != nil {
		return backupSettings{}, 0, e
	}
	defer clear(plain)
	var u backupSettings
	if decodeRecord(plain, &u, 256) != nil || !u.valid() {
		return backupSettings{}, 0, errRefused
	}
	return u, revision, nil
}

// currentBackups is the schedule now. A record that cannot be read reads as
// the default, so copies go on being made.
func (s *Store) currentBackups() backupSettings {
	u := defaultBackups
	if s.view(func(tx *bolt.Tx) error { var e error; u, _, e = s.backupSettings(tx); return e }) != nil {
		return defaultBackups
	}
	return u
}

// setBackups saves the schedule, resealed at the next revision, in the
// transaction that records who changed it.
func (s *Store) setBackups(u backupSettings, note activityEntry) error {
	if !u.valid() {
		return errRefused
	}
	return s.update(s.recorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		_, revision, e := s.backupSettings(tx)
		if e != nil {
			return errRefused
		}
		b, e := tx.CreateBucketIfNotExists(installationBucket)
		if e != nil {
			return errRefused
		}
		plain, e := json.Marshal(u)
		if e != nil {
			return errRefused
		}
		defer clear(plain)
		sealed, e := s.seal(tx, "installation", s.instance, s.instance, revision+1, plain)
		if e != nil {
			return errRefused
		}
		return b.Put(backupsKey, sealed)
	}))
}

// copyPattern is every copy's name: the time it was made, in UTC.
var copyPattern = regexp.MustCompile(`^keybash-[0-9]{8}T[0-9]{6}Z\.backup$`)

const copyLayout = "20060102T150405Z"

func copyName(t time.Time) string { return "keybash-" + t.UTC().Format(copyLayout) + ".backup" }

// copyTime is the time a copy's name says. Anything else is not a copy.
func copyTime(name string) (time.Time, bool) {
	if !copyPattern.MatchString(name) {
		return time.Time{}, false
	}
	t, e := time.Parse(copyLayout, strings.TrimSuffix(strings.TrimPrefix(name, "keybash-"), ".backup"))
	if e != nil || copyName(t) != name {
		return time.Time{}, false
	}
	return t, true
}

// backupCopy is one copy in the folder.
type backupCopy struct {
	Name string
	Made time.Time
	Size int64
	// Ahead: its name says a time that has not come. The clock was ahead when
	// it was made, or is behind now, so nobody knows how old it is.
	Ahead bool
}

// backupWhy is why a copy was not made, in the words Activity and the page
// know.
type backupWhy string

const (
	whyFolder backupWhy = "folder" // the folder could not be made or opened, or is not private
	whyRoom   backupWhy = "room"   // too little free space
	whyWrite  backupWhy = "write"  // the file could not be written whole
	whyCheck  backupWhy = "check"  // it did not read back as written
	whyStore  backupWhy = "store"  // the database could not be read whole; "store-server" and the like name the kind of record (DamagedRecord)
	whyRecord backupWhy = "record" // its entry could not be recorded
)

func (w backupWhy) Error() string { return "backup refused: " + string(w) }

// whyDamaged is whyStore, with the kind of record that did not read when it is
// known.
func whyDamaged(e error) backupWhy {
	var damaged DamagedRecord
	if errors.As(e, &damaged) {
		return whyStore + "-" + backupWhy(damaged)
	}
	return whyStore
}

// backupRoot opens the folder, making it first when asked. It must be a
// private directory, not a link: the folder opened is the one checked.
func (s *Store) backupRoot(create bool) (*os.Root, error) {
	if s.root == nil {
		return nil, whyFolder
	}
	info, e := s.root.Lstat(backupFolder)
	if errors.Is(e, fs.ErrNotExist) {
		if !create {
			return nil, fs.ErrNotExist
		}
		if e = s.root.Mkdir(backupFolder, 0700); e != nil && !errors.Is(e, fs.ErrExist) {
			return nil, whyFolder
		}
		info, e = s.root.Lstat(backupFolder)
	}
	if e != nil || !privateFolder(info) {
		return nil, whyFolder
	}
	r, e := s.root.OpenRoot(backupFolder)
	if e != nil {
		return nil, whyFolder
	}
	opened, e := r.Stat(".")
	if e != nil || !os.SameFile(info, opened) {
		_ = r.Close()
		return nil, whyFolder
	}
	return r, nil
}

// backupPath is where copies are kept, as the page names it.
func (s *Store) backupPath() string {
	if s.root == nil {
		return ""
	}
	return strings.TrimSuffix(s.root.Name(), string(os.PathSeparator)) + string(os.PathSeparator) + backupFolder
}

// listCopies lists the copies, newest first, and those named after now last:
// they must not take the places of copies whose time is known. A folder that
// does not exist yet holds none. Only regular files with a copy's name are
// copies.
func (s *Store) listCopies(now time.Time) ([]backupCopy, error) {
	r, e := s.backupRoot(false)
	if errors.Is(e, fs.ErrNotExist) {
		return []backupCopy{}, nil
	}
	if e != nil {
		return nil, e
	}
	defer r.Close()
	return readCopies(r, now)
}

func readCopies(r *os.Root, now time.Time) ([]backupCopy, error) {
	d, e := r.Open(".")
	if e != nil {
		return nil, whyFolder
	}
	defer d.Close()
	entries, e := d.ReadDir(maxFolderEntries)
	if e != nil && !errors.Is(e, io.EOF) {
		return nil, whyFolder
	}
	out := []backupCopy{}
	for _, entry := range entries {
		made, ok := copyTime(entry.Name())
		if !ok || !entry.Type().IsRegular() {
			continue
		}
		info, e := entry.Info()
		if e != nil || !info.Mode().IsRegular() {
			continue
		}
		out = append(out, backupCopy{Name: entry.Name(), Made: made, Size: info.Size(), Ahead: made.After(now)})
	}
	slices.SortFunc(out, func(a, b backupCopy) int {
		if a.Ahead != b.Ahead {
			if a.Ahead {
				return 1
			}
			return -1
		}
		if c := b.Made.Compare(a.Made); c != 0 {
			return c
		}
		return strings.Compare(b.Name, a.Name)
	})
	return out, nil
}

// partialPattern is a copy still being written or checked: a name no copy
// ever has, so a copy cut short (a crash, a kill, a power cut) is never
// listed, kept, counted or downloaded. A start sweeps what one left.
var partialPattern = regexp.MustCompile(`^\.keybash-partial-[0-9a-f]{32}$`)

// pendingCopy is a copy written and checked under a temporary name, waiting
// for its entry before it takes its own.
type pendingCopy struct {
	r       *os.Root
	temp    string
	created os.FileInfo
	copy    backupCopy
	// How many blocks of the activity record went into it as they are, and
	// how many looks were left out, because they do not read.
	blocks, looks int
	broken        bool // a chain of the record does not hold
}

// prepareCopy writes one copy, made now, under a temporary name, and reads
// it back after it was written: the disk must give back what was written to
// it, and that must open with this installation's backup key, name this
// instance, parse, and hold the body that was sealed. A copy that fails is
// removed.
func (s *Store) prepareCopy(now time.Time) (*pendingCopy, error) {
	out, digest, summary, e := s.sealBackup(now)
	if e != nil {
		return nil, whyDamaged(e)
	}
	r, e := s.backupRoot(true)
	if e != nil {
		return nil, whyFolder
	}
	size := int64(len(out))
	free, known := s.freeSpace(r)
	if !known || free < uint64(backupReserve)+2*uint64(size) { // #nosec G115 -- size is a slice length, never negative
		_ = r.Close()
		return nil, whyRoom
	}
	suffix, e := randomID()
	if e != nil {
		_ = r.Close()
		return nil, whyWrite
	}
	temp := ".keybash-partial-" + suffix
	f, e := r.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if e != nil {
		_ = r.Close()
		return nil, whyWrite
	}
	created, se := f.Stat()
	written := sha256.Sum256(out)
	n, we := f.Write(out)
	ye := f.Sync()
	ce := f.Close()
	if se != nil || we != nil || n != len(out) || ye != nil || ce != nil || syncRoot(r) != nil {
		removeOwnCopy(r, temp, created, se)
		_ = r.Close()
		return nil, whyWrite
	}
	if s.backupWritten != nil {
		s.backupWritten(r, temp)
	}
	back, e := readCopy(r, temp, created)
	if e == nil && back == written {
		// The bytes here are the file's, so what they open to, it does.
		back, e = s.openBackupCopy(out)
	}
	if e != nil || back != digest {
		removeOwnCopy(r, temp, created, nil)
		_ = r.Close()
		return nil, whyCheck
	}
	return &pendingCopy{r: r, temp: temp, created: created, copy: backupCopy{Name: copyName(now), Made: now.UTC().Truncate(time.Second), Size: size},
		blocks: summary.DamagedBlocks, looks: summary.DamagedLooks, broken: summary.ActivityBroken}, nil
}

// keep gives a checked copy its own name. A link never replaces a copy that
// already has that name; the temporary name then goes.
func (p *pendingCopy) keep() error {
	defer p.r.Close()
	if p.r.Link(p.temp, p.copy.Name) != nil {
		removeOwnCopy(p.r, p.temp, p.created, nil)
		return whyWrite
	}
	removeOwnCopy(p.r, p.temp, p.created, nil)
	return nil
}

// drop removes a checked copy that will not be kept.
func (p *pendingCopy) drop() {
	removeOwnCopy(p.r, p.temp, p.created, nil)
	_ = p.r.Close()
}

// sweepPartials removes what copies cut short left: regular files with a
// temporary copy's name, and nothing else.
func (s *Store) sweepPartials() {
	r, e := s.backupRoot(false)
	if e != nil {
		return
	}
	defer r.Close()
	d, e := r.Open(".")
	if e != nil {
		return
	}
	entries, _ := d.ReadDir(maxFolderEntries)
	_ = d.Close()
	removed := false
	for _, entry := range entries {
		if !partialPattern.MatchString(entry.Name()) || !entry.Type().IsRegular() {
			continue
		}
		if info, e := r.Lstat(entry.Name()); e == nil && info.Mode().IsRegular() && r.Remove(entry.Name()) == nil {
			removed = true
		}
	}
	if removed {
		_ = syncRoot(r)
	}
}

// newestCopy is when the newest copy in the folder was made; zero when there
// is none, or the folder cannot be read. One named after now does not say.
func (s *Store) newestCopy(now time.Time) time.Time {
	copies, e := s.listCopies(now)
	if e != nil || len(copies) == 0 || copies[0].Ahead {
		return time.Time{}
	}
	return copies[0].Made
}

// freeSpace is the room left on the folder's disk; tests may say less.
func (s *Store) freeSpace(r *os.Root) (uint64, bool) {
	if s.backupFree != nil {
		return s.backupFree(r)
	}
	return folderFree(r)
}

// readCopy is the SHA-256 of a copy this process wrote, read whole and bounded
// from the same file it created.
func readCopy(r *os.Root, name string, created os.FileInfo) (sum [32]byte, e error) {
	f, e := r.Open(name)
	if e != nil {
		return sum, whyCheck
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || !os.SameFile(created, info) || info.Size() > MaxBackupFile {
		return sum, whyCheck
	}
	h := sha256.New()
	if n, e := io.Copy(h, io.LimitReader(f, MaxBackupFile+1)); e != nil || n > MaxBackupFile {
		return sum, whyCheck
	}
	return [32]byte(h.Sum(nil)), nil
}

// removeOwnCopy removes a file this process created, and only that file.
func removeOwnCopy(r *os.Root, name string, created os.FileInfo, statError error) {
	if statError != nil || created == nil {
		return
	}
	if current, e := r.Lstat(name); e == nil && os.SameFile(created, current) {
		_ = r.Remove(name)
		_ = syncRoot(r)
	}
}

// removeCopy removes one copy by name: a regular file with a copy's name.
func (s *Store) removeCopy(name string) error {
	if _, ok := copyTime(name); !ok {
		return errRefused
	}
	r, e := s.backupRoot(false)
	if e != nil {
		return errRefused
	}
	defer r.Close()
	info, e := r.Lstat(name)
	if e != nil || !info.Mode().IsRegular() {
		return errRefused
	}
	if r.Remove(name) != nil {
		return errRefused
	}
	return syncRoot(r)
}

// openCopy opens one copy for downloading: a regular file with a copy's name
// in the folder, within the size a restore reads. The caller closes it.
func (s *Store) openCopy(name string) (*os.File, int64, error) {
	if _, ok := copyTime(name); !ok {
		return nil, 0, errRefused
	}
	r, e := s.backupRoot(false)
	if e != nil {
		return nil, 0, errRefused
	}
	defer r.Close()
	before, e := r.Lstat(name)
	if e != nil || !before.Mode().IsRegular() {
		return nil, 0, errRefused
	}
	f, e := r.Open(name)
	if e != nil {
		return nil, 0, errRefused
	}
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() <= 0 || info.Size() > MaxBackupFile {
		_ = f.Close()
		return nil, 0, errRefused
	}
	return f, info.Size(), nil
}

// syncRoot makes the folder's entries durable.
func syncRoot(r *os.Root) error {
	d, e := r.Open(".")
	if e != nil {
		return errRefused
	}
	e = d.Sync()
	_ = d.Close()
	if e != nil && !syncUnsupported(e) {
		return errRefused
	}
	return nil
}
