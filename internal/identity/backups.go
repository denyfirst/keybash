package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime/debug"
	"strconv"
	"strings"
	"time"
)

// Backups from the page (ADR 0015). The gateway makes a copy on a schedule
// (every day by default) and when an administrator presses Back up now,
// checks each by reading it back, keeps the newest few, and lets an
// administrator download one. Every copy kept has its entry in Activity.

const (
	// After a start, a copy that is due is made this much later: starting
	// writes nothing, so an upgrade that fails and rolls back changes nothing.
	backupFirstMin, backupFirstMax = 10 * time.Minute, 20 * time.Minute
	// A copy that failed on the schedule is tried again after this.
	backupRetry = time.Hour
	// Back up now, for everyone together.
	backupEvery = time.Minute
)

// backupState is what the gateway knows of its copies besides the folder.
type backupState struct {
	settings backupSettings
	next     time.Time // when the schedule makes the next copy; zero when off or while one is made
	making   bool
	asked    time.Time // when Back up now last started a copy
	outcome  string    // how the last copy ended: "" before any, "made", or a backupWhy
	ended    time.Time
	copy     string // the last copy made
	// What did not read in it: blocks of the activity record, copied as they
	// are, and chosen looks, left out.
	blocks, looks int
}

// startBackupsLocked reads the schedule once the store is open and plans the
// next copy from newest, the newest copy in the folder, which the caller read
// without l.mu. It writes nothing to the database.
func (l *Lab) startBackupsLocked(newest time.Time) {
	if l.store == nil {
		return
	}
	l.backup.settings = l.store.currentBackups()
	if !l.store.backupQuiet {
		l.planBackupLocked(newest)
	}
}

// planBackupLocked sets when the schedule makes its next copy: when newest,
// the newest copy, is as old as the interval, and not sooner than 10 to 20
// minutes from now if one is already due. A copy named after now (the clock
// once ran ahead) is none (newestCopy): nobody knows how old it is.
func (l *Lab) planBackupLocked(newest time.Time) {
	l.backup.next = time.Time{}
	interval := backupInterval(l.backup.settings.Every)
	if interval <= 0 || l.store == nil {
		return
	}
	now := l.now()
	if newest.IsZero() || !now.Before(newest.Add(interval)) {
		l.backup.next = now.Add(jitter(backupFirstMin, backupFirstMax))
		return
	}
	l.backup.next = newest.Add(interval)
}

// scheduledBackupLocked starts the schedule's copy when it is due. The
// expirer calls it every second. A next copy further away than one interval
// was planned by a clock that has been put right since: it is planned again,
// soon, since the copy it counted from may be of any age.
func (l *Lab) scheduledBackupLocked() {
	if l.backup.next.Sub(l.now()) > backupInterval(l.backup.settings.Every) {
		l.planBackupLocked(time.Time{})
	}
	if !l.backup.next.IsZero() && !l.now().Before(l.backup.next) {
		l.startBackupLocked(nil)
	}
}

// backupNotDue reports whether the schedule's copy need not be made after all,
// and then plans it again: the newest copy is younger than the interval. The
// clock was wrong when the copy was planned, as on a machine that starts with
// no time of its own, and a needless copy would push out an old one.
func (l *Lab) backupNotDue(newest, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if newest.IsZero() || !now.Before(newest.Add(backupInterval(l.backup.settings.Every))) {
		return false
	}
	l.backup.making = false
	l.planBackupLocked(newest)
	return true
}

// startBackupLocked starts one copy, by an administrator's session or, with
// none, by the schedule. It reports whether one started.
func (l *Lab) startBackupLocked(by *session) bool {
	if l.store == nil || l.backup.making || l.closed {
		return false
	}
	now := l.now()
	l.backup.making, l.backup.next = true, time.Time{}
	note := activityEntry{Time: now.Unix(), Kind: "backup-made"}
	if by != nil {
		l.backup.asked = now
		note = l.noteLocked(by, "backup-made")
	}
	store, keep := l.store, l.backup.settings.Keep
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		if by == nil && l.backupNotDue(store.newestCopy(now), now) {
			return
		}
		made, e := store.backupOnce(now, keep, note)
		if made.Size > largeCopy {
			// Its memory goes back at once, not when the gateway next needs some.
			debug.FreeOSMemory()
		}
		var why backupWhy
		if made.broken || errors.As(e, &why) && strings.HasPrefix(string(why), string(whyStore)) {
			// Told now, not at the next daily check.
			l.checkRecord(context.Background(), true)
		}
		l.finishBackup(made, e)
	}()
	return true
}

// largeCopy is a copy whose memory is worth giving back at once.
const largeCopy = 8 << 20

// madeCopy is a copy just made, with what did not read in it: blocks of the
// activity record, copied as they are, and chosen looks, left out.
type madeCopy struct {
	backupCopy
	blocks, looks int
	broken        bool // a chain of the record does not hold
}

// backupOnce makes a checked copy under a temporary name, records it, gives
// it its own name, and only then removes the copies past keep. The entry
// comes before the name: a copy cut short at any point leaves at most a
// temporary file, swept at the next start, or an entry whose copy is not
// there; never a copy without its entry. A failure is recorded when it can
// be. The entry says how many older copies the new one replaces; a removal
// that fails is tried again at the next copy, which finds them past keep.
func (s *Store) backupOnce(now time.Time, keep int, note activityEntry) (madeCopy, error) {
	pending, e := s.prepareCopy(now)
	var made madeCopy
	var old []string
	if e == nil {
		made = madeCopy{pending.copy, pending.blocks, pending.looks, pending.broken}
		copies, le := s.listCopies(now)
		switch {
		case le != nil:
			pending.drop()
			e = whyFolder
		default:
			kept := 0
			for _, c := range copies {
				if c.Name == made.Name {
					continue
				}
				if kept++; kept >= keep {
					old = append(old, c.Name)
				}
			}
			note.Detail = map[string]string{"copy": made.Name, "replaces": strconv.Itoa(len(old))}
			if made.blocks > 0 {
				note.Detail["blocks"] = strconv.Itoa(made.blocks)
			}
			if made.looks > 0 {
				note.Detail["looks"] = strconv.Itoa(made.looks)
			}
			if s.backupRecording != nil {
				s.backupRecording()
			}
			if s.record(now, note) != nil {
				pending.drop()
				e = whyRecord
			} else if ke := pending.keep(); ke != nil {
				e = ke
			}
		}
	}
	if e != nil {
		why, ok := e.(backupWhy)
		if !ok {
			why = whyWrite
		}
		failed := note
		failed.Kind, failed.Detail = "backup-failed", map[string]string{"why": string(why)}
		_ = s.record(now, failed)
		return madeCopy{}, why
	}
	for _, name := range old {
		_ = s.removeCopy(name)
	}
	return made, nil
}

// finishBackup keeps how the copy ended and plans the next.
func (l *Lab) finishBackup(made madeCopy, e error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.backup.making, l.backup.ended = false, l.now()
	l.backup.blocks, l.backup.looks = made.blocks, made.looks
	if e != nil {
		why, _ := e.(backupWhy)
		l.backup.outcome = string(why)
		if backupInterval(l.backup.settings.Every) > 0 {
			l.backup.next = l.now().Add(backupRetry)
		}
		return
	}
	l.backup.outcome, l.backup.copy = "made", made.Name
	if interval := backupInterval(l.backup.settings.Every); interval > 0 {
		l.backup.next = made.Made.Add(interval)
	}
}

// backupFailedLocked reports whether the last copy failed: administrators
// are told on Your servers.
func (l *Lab) backupFailedLocked() bool {
	return l.backup.outcome != "" && l.backup.outcome != "made"
}

type copyView struct {
	Name string `json:"name"`
	Made string `json:"made"` // RFC 3339
	Size int64  `json:"size"`
	// Its name says a time that has not come (backupCopy).
	Ahead bool `json:"ahead"`
}

// backupsView is what the Backups page is told.
type backupsView struct {
	Every   string     `json:"every"`
	Keep    int        `json:"keep"`
	Folder  string     `json:"folder"` // where copies are kept on the server
	Copies  []copyView `json:"copies"`
	Listed  bool       `json:"listed"` // false: the folder could not be read
	Making  bool       `json:"making"`
	Outcome string     `json:"outcome"` // "", "made", or why the last copy failed
	Blocks  int        `json:"blocks"`  // blocks of the activity record that did not read, in the last copy made as they are
	Looks   int        `json:"looks"`   // chosen looks that did not read, and are not in it
	Ended   string     `json:"ended"`   // when the last copy ended, RFC 3339
	Next    string     `json:"next"`    // when the schedule makes the next, RFC 3339; "" when off or making
	Wait    int        `json:"wait"`    // seconds until Back up now may run again
}

func (l *Lab) backupsLocked() backupsView {
	v := backupsView{Every: l.backup.settings.Every, Keep: l.backup.settings.Keep, Folder: l.store.backupPath(), Copies: []copyView{},
		Making: l.backup.making, Outcome: l.backup.outcome, Blocks: l.backup.blocks, Looks: l.backup.looks}
	if !l.backup.ended.IsZero() {
		v.Ended = l.backup.ended.UTC().Format(time.RFC3339)
	}
	if !l.backup.next.IsZero() {
		v.Next = l.backup.next.UTC().Format(time.RFC3339)
	}
	if !l.backup.asked.IsZero() {
		if left := backupEvery - l.now().Sub(l.backup.asked); left > 0 {
			v.Wait = int((left + time.Second - 1) / time.Second)
		}
	}
	return v
}

// withCopies adds the folder's copies to a view. It reads the disk, so it is
// called without l.mu.
func (s *Store) withCopies(v backupsView, now time.Time) backupsView {
	copies, e := s.listCopies(now)
	if e != nil {
		return v
	}
	v.Listed = true
	for _, c := range copies {
		v.Copies = append(v.Copies, copyView{Name: c.Name, Made: c.Made.UTC().Format(time.RFC3339), Size: c.Size, Ahead: c.Ahead})
	}
	return v
}

// backupsHTTP serves the Backups page to administrators only:
//
//	GET  /api/backups                  the schedule, the last copy and the copies
//	POST /api/backups/now              make a copy: 202, or 429 within a minute of the last
//	POST /api/backups/schedule         {"every": "day"|"week"|"off", "keep": "7"|"14"|"30"|"90"}
//	POST /api/backups/{copy}/download  the copy, recorded first
//
// The schedule and a download need a factor proved within freshProof (428
// asks the page for a code) and count against the administrator's limit.
// It is called with l.mu held and releases it.
func (l *Lab) backupsHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	if l.roleLocked(s) != roleAdmin || l.store == nil {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	store := l.store
	switch {
	case r.URL.Path == "/api/backups" && r.Method == "GET":
		view, now := l.backupsLocked(), l.now()
		l.mu.Unlock()
		jsonReply(w, store.withCopies(view, now))
	case r.URL.Path == "/api/backups/now" && r.Method == "POST":
		// A copy may replace the oldest one, so making one is a change like
		// any other: pressed again and again it would replace every copy.
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		l.mu.Unlock()
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		l.mu.Lock()
		if l.readyLocked(id, true) != s {
			l.mu.Unlock()
			refuse(w, http.StatusPreconditionRequired)
			return
		}
		if !l.backup.making {
			if !l.backup.asked.IsZero() && l.now().Sub(l.backup.asked) < backupEvery {
				l.mu.Unlock()
				refuse(w, 429)
				return
			}
			l.startBackupLocked(s)
		}
		view, now := l.backupsLocked(), l.now()
		l.mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(store.withCopies(view, now))
	case r.URL.Path == "/api/backups/schedule" && r.Method == "POST":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		note, now := l.noteLocked(s, "backups-changed"), l.now()
		l.mu.Unlock()
		fields, ok := readFields(w, r, 1024, "every", "keep")
		keep, e := strconv.Atoi(fields["keep"])
		next := backupSettings{Every: fields["every"], Keep: keep}
		if !ok || e != nil || fields["keep"] != strconv.Itoa(keep) || !next.valid() {
			refuse(w, 400)
			return
		}
		// The folder is read before l.mu is taken again.
		newest := store.newestCopy(now)
		l.mu.Lock()
		if l.readyLocked(id, true) != s {
			l.mu.Unlock()
			refuse(w, http.StatusPreconditionRequired)
			return
		}
		if next == l.backup.settings {
			l.mu.Unlock()
			w.WriteHeader(204)
			return
		}
		note.Detail = map[string]string{"every": next.Every, "keep": fields["keep"]}
		if store.setBackups(next, note) != nil {
			l.mu.Unlock()
			refuse(w, 503)
			return
		}
		l.backup.settings = next
		if !l.backup.making {
			l.planBackupLocked(newest)
		}
		l.mu.Unlock()
		w.WriteHeader(204)
	case strings.HasPrefix(r.URL.Path, "/api/backups/") && strings.HasSuffix(r.URL.Path, "/download") && r.Method == "POST":
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/backups/"), "/download")
		if _, ok := copyTime(name); !ok {
			l.mu.Unlock()
			refuse(w, 404)
			return
		}
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		note := l.noteLocked(s, "backup-downloaded")
		l.mu.Unlock()
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		f, size, e := store.openCopy(name)
		if e != nil {
			refuse(w, 404)
			return
		}
		defer f.Close()
		// Recorded before a byte is sent: nothing leaves unrecorded.
		note.Detail = map[string]string{"copy": name}
		if store.record(l.now(), note) != nil {
			refuse(w, 503)
			return
		}
		// The server's own write limit is ten seconds for any answer, which
		// would cut a large copy on a slow link: this answer gets a limit
		// sized to the copy, which still ends a reader that stalls.
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(downloadTime(size)))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.WriteHeader(200)
		_, _ = io.Copy(w, io.LimitReader(f, size))
	default:
		l.mu.Unlock()
		refuse(w, 404)
	}
}

// downloadTime is how long a copy of size bytes may take to send: a minute,
// and a second for every 128 KiB (one megabit a second), at most 20 minutes.
func downloadTime(size int64) time.Duration {
	limit := time.Minute + time.Duration(size/(128<<10))*time.Second
	return min(limit, 20*time.Minute)
}

// freshChangeLocked admits a change that needs a factor proved within
// freshProof and counts it against the administrator's limit. On refusal it
// answers, releases l.mu and reports false; otherwise l.mu stays held.
func (l *Lab) freshChangeLocked(w http.ResponseWriter, id [32]byte, s *session) bool {
	if l.readyLocked(id, true) != s {
		l.mu.Unlock()
		refuse(w, http.StatusPreconditionRequired)
		return false
	}
	if !l.attemptLocked("users:"+s.username, userAttempts) {
		l.mu.Unlock()
		identityError(w, errLimited)
		return false
	}
	return true
}
