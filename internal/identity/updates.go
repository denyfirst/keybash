package identity

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/denyfirst/keybash/internal/updates"
	"github.com/denyfirst/keybash/internal/version"
	bolt "go.etcd.io/bbolt"
)

// Knowing of a newer release (ADR 0013). The gateway never reaches GitHub
// itself: it asks the update checker over its socket and checks the
// signature with the release key compiled in (internal/updates). It checks
// when an administrator presses Check now, at most once a minute, and once a
// day if an administrator turned that on; nothing else starts a check. What
// a check found lives in memory only: a restart forgets it, and the next
// check says it again. A newer release the daily check finds is also
// written to Activity, once, so an alert can say one is out (ADR 0024).

// installationBucket is an optional additive namespace for settings of the
// whole installation; the update check's is its one record.
var (
	installationBucket = []byte("installation-v1")
	updatesKey         = []byte("updates")
)

// updateSettings is the update check's setting: whether it runs daily.
type updateSettings struct {
	Daily bool `json:"daily"`
}

// checkEvery bounds Check now, for everyone together.
const checkEvery = time.Minute

// The daily check's first run after a start or after it is turned on, and
// its interval: randomized, so many installations do not ask at one moment
// and the time says nothing about when this one started.
const (
	dailyFirstMin, dailyFirstMax = time.Minute, 10 * time.Minute
	dailyMin, dailyMax           = 23 * time.Hour, 25 * time.Hour
)

// releaseCheck is what the gateway knows of the latest release.
type releaseCheck struct {
	ask      func(context.Context) (string, error) // nil: no checker here
	daily    bool
	next     time.Time // the daily check's next run; zero when it is off
	checking bool
	asked    time.Time     // when the last check started
	latest   string        // the latest release a verified list named
	running  func() string // this copy's release name; nil: version.Running
	outcome  string        // how the last check ended; see outcomeOf
	checked  time.Time     // when it ended
	told     string        // the newer release the daily check last recorded
}

// CheckReleases lets administrators check for a newer release through the
// update checker's socket (updates.Socket on an installed host).
func CheckReleases(socket string) Option {
	return func(l *Lab) error {
		if socket == "" || l.release.ask != nil {
			return errRefused
		}
		line := updates.NewLine(socket)
		l.release.ask = func(ctx context.Context) (string, error) { return updates.Ask(ctx, line) }
		return nil
	}
}

// updateSettings reads the setting. No record is the default: off.
func (s *Store) updateSettings(tx *bolt.Tx) (updateSettings, uint64, error) {
	var u updateSettings
	b := tx.Bucket(installationBucket)
	if b == nil {
		return u, 0, nil
	}
	data := b.Get(updatesKey)
	if data == nil {
		return u, 0, nil
	}
	plain, revision, e := s.unseal("installation", s.instance, s.instance, data)
	if e != nil {
		return updateSettings{}, 0, e
	}
	defer clear(plain)
	if decodeRecord(plain, &u, 256) != nil {
		return updateSettings{}, 0, errRefused
	}
	return u, revision, nil
}

// dailyCheck reports whether the daily check is on. A record that cannot be
// read reads as off: nothing is asked of GitHub on a guess.
func (s *Store) dailyCheck() bool {
	var u updateSettings
	if s.view(func(tx *bolt.Tx) error { var e error; u, _, e = s.updateSettings(tx); return e }) != nil {
		return false
	}
	return u.Daily
}

// setDailyCheck saves the setting, resealed at the next revision, in the
// transaction that records who changed it.
func (s *Store) setDailyCheck(on bool, note activityEntry) error {
	return s.update(s.recorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		u, revision, e := s.updateSettings(tx)
		if e != nil {
			return errRefused
		}
		u.Daily = on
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
		return b.Put(updatesKey, sealed)
	}))
}

// verifyInstallation is the backup's check of the namespace: the update
// check's record, the backup schedule's (ADR 0015), the server folders (ADR
// 0017), the mode (ADR 0021), the alert settings, secrets and cursor (ADR
// 0024) and Keybash's own certificate from a page (ADR 0037), each readable
// and the alerts' three agreeing, and nothing else. An
// earlier version's Two administrators setting was erased before this runs
// (eraseRetired).
func (s *Store) verifyInstallation(tx *bolt.Tx) error {
	b := tx.Bucket(installationBucket)
	if b == nil {
		return nil
	}
	return b.ForEach(func(k, _ []byte) error {
		var e error
		switch string(k) {
		case string(updatesKey):
			_, _, e = s.updateSettings(tx)
		case string(backupsKey):
			_, _, e = s.backupSettings(tx)
		case string(foldersKey):
			_, _, e = s.folders(tx)
		case string(modeKey):
			_, _, e = s.mode(tx)
		case string(alertsKey), string(alertSecretsKey), string(alertCursorKey):
			_, _, e = s.alertConfig(tx)
		case string(webCertificateKey):
			_, _, e = s.webCertificate(tx)
		default:
			e = errRefused
		}
		return e
	})
}

// jitter is a random duration in [low, high).
func jitter(low, high time.Duration) time.Duration {
	var b [8]byte
	if _, e := rand.Read(b[:]); e != nil || high <= low {
		return low
	}
	return low + time.Duration(binary.BigEndian.Uint64(b[:])%uint64(high-low)) // #nosec G115 -- high-low is a positive duration of hours
}

// startReleasesLocked reads the setting once the store is open, and plans
// the first daily check. It writes nothing.
func (l *Lab) startReleasesLocked() {
	if l.store == nil {
		return
	}
	l.release.daily = l.store.dailyCheck()
	if l.release.daily && l.release.ask != nil {
		l.release.next = l.now().Add(jitter(dailyFirstMin, dailyFirstMax))
	}
}

// dailyReleaseLocked starts the daily check when it is due. The expirer
// calls it every second.
func (l *Lab) dailyReleaseLocked() {
	if l.release.daily && !l.release.next.IsZero() && !l.now().Before(l.release.next) {
		l.startReleaseCheckLocked(nil)
	}
}

// startReleaseCheckLocked starts one check, by an administrator's session or,
// with none, by the daily check. It reports whether one started.
func (l *Lab) startReleaseCheckLocked(by *session) bool {
	if l.release.ask == nil || l.release.checking || l.closed {
		return false
	}
	l.release.checking, l.release.asked = true, l.now()
	if l.release.daily {
		// The next daily check counts from this one, whoever started it.
		l.release.next = l.now().Add(jitter(dailyMin, dailyMax))
	}
	var note activityEntry
	if by != nil {
		note = l.noteLocked(by, "release-unverified")
	} else {
		note = activityEntry{Kind: "release-unverified"}
	}
	ask := l.release.ask
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			select {
			case <-l.stop:
				cancel()
			case <-ctx.Done():
			}
		}()
		latest, e := ask(ctx)
		l.finishReleaseCheck(latest, e, note)
	}()
	return true
}

// finishReleaseCheck keeps what a check found. A list that does not verify
// is recorded in the activity record, with whoever asked, and drops what was
// known: nothing from that channel is believed until it verifies again. A
// check that fails otherwise keeps the last release known. A newer release
// the daily check finds is recorded once, for alerts (ADR 0024); after a
// restart, the next daily check records it again. An entry is written
// before the check ends, so whoever sees it ended finds it recorded.
func (l *Lab) finishReleaseCheck(latest string, e error, note activityEntry) {
	l.mu.Lock()
	now, store := l.now(), l.store
	newer := e == nil && note.Actor == "" && latest != l.release.told && updates.Newer(l.runningLocked(), latest)
	l.mu.Unlock()
	if errors.Is(e, updates.ErrNotVerified) && store != nil {
		note.Time = now.Unix()
		_ = store.record(now, note)
	}
	if newer && store != nil && store.record(now, activityEntry{Time: now.Unix(), Kind: "release-newer", Detail: map[string]string{"release": latest}}) == nil {
		l.mu.Lock()
		l.release.told = latest
		l.mu.Unlock()
	}
	l.mu.Lock()
	l.release.checking, l.release.checked = false, now
	l.release.outcome = outcomeOf(e)
	switch {
	case e == nil:
		l.release.latest = latest
	case errors.Is(e, updates.ErrNotVerified), errors.Is(e, updates.ErrNoRelease):
		l.release.latest = ""
	}
	l.mu.Unlock()
}

// outcomeOf names how a check ended, in the words the page knows.
func outcomeOf(e error) string {
	switch {
	case e == nil:
		return "found"
	case errors.Is(e, updates.ErrNoRelease):
		return "none"
	case errors.Is(e, updates.ErrNotVerified):
		return "unverified"
	case errors.Is(e, updates.ErrNoName):
		return "no-name"
	case errors.Is(e, updates.ErrUnreachable):
		return "unreachable"
	case errors.Is(e, updates.ErrUnreadable):
		return "unreadable"
	}
	return "unavailable"
}

// newerLocked is the release an administrator is told of: one later than
// this copy's. A build from source or a dry run is never told.
// runningLocked is this copy's release name, or a dry run's; "" from source.
func (l *Lab) runningLocked() string {
	if l.release.running != nil {
		return l.release.running()
	}
	return version.Running().Name
}

func (l *Lab) newerLocked() string {
	if updates.Newer(l.runningLocked(), l.release.latest) {
		return l.release.latest
	}
	return ""
}

// releasesView is what the Installation page is told.
type releasesView struct {
	Available bool   `json:"available"` // this installation has the checker
	Running   string `json:"running"`   // this copy's release or dry run; "" for a build from source
	Latest    string `json:"latest"`    // the latest release a verified list named
	Newer     bool   `json:"newer"`     // it is later than this copy
	Outcome   string `json:"outcome"`   // how the last check ended; "" before any
	Checked   string `json:"checked"`   // when, RFC 3339
	Checking  bool   `json:"checking"`
	Daily     bool   `json:"daily"`
	Wait      int    `json:"wait"` // seconds until Check now may run again
}

func (l *Lab) releasesLocked() releasesView {
	v := releasesView{Available: l.release.ask != nil, Running: l.runningLocked(), Latest: l.release.latest, Outcome: l.release.outcome, Checking: l.release.checking, Daily: l.release.daily}
	v.Newer = l.newerLocked() != ""
	if !l.release.checked.IsZero() {
		v.Checked = l.release.checked.UTC().Format(time.RFC3339)
	}
	if !l.release.asked.IsZero() {
		if left := checkEvery - l.now().Sub(l.release.asked); left > 0 {
			v.Wait = int((left + time.Second - 1) / time.Second)
		}
	}
	return v
}

// updatesHTTP serves the update check to administrators only:
//
//	GET  /api/updates        what is known
//	POST /api/updates/check  check now: 202, or 429 within a minute of the last
//	POST /api/updates/daily  {"daily": "on"|"off"}, with a factor proved within
//	                         freshProof (428 asks the page for a code)
//
// It is called with l.mu held and releases it.
func (l *Lab) updatesHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	if l.roleLocked(s) != roleAdmin || l.store == nil {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	switch {
	case r.URL.Path == "/api/updates" && r.Method == "GET":
		view := l.releasesLocked()
		l.mu.Unlock()
		jsonReply(w, view)
	case r.URL.Path == "/api/updates/check" && r.Method == "POST":
		l.mu.Unlock()
		if _, ok := readFields(w, r, 1024); !ok {
			refuse(w, 400)
			return
		}
		l.mu.Lock()
		switch {
		case l.release.ask == nil:
			l.mu.Unlock()
			refuse(w, 503)
			return
		case l.release.checking:
		case !l.release.asked.IsZero() && l.now().Sub(l.release.asked) < checkEvery:
			l.mu.Unlock()
			refuse(w, 429)
			return
		default:
			l.startReleaseCheckLocked(s)
		}
		view := l.releasesLocked()
		l.mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(view)
	case r.URL.Path == "/api/updates/daily" && r.Method == "POST":
		if l.readyLocked(id, true) != s {
			l.mu.Unlock()
			refuse(w, http.StatusPreconditionRequired)
			return
		}
		note := l.noteLocked(s, "updates-daily")
		l.mu.Unlock()
		fields, ok := readFields(w, r, 1024, "daily")
		if !ok || fields["daily"] != "on" && fields["daily"] != "off" {
			refuse(w, 400)
			return
		}
		on := fields["daily"] == "on"
		l.mu.Lock()
		if l.readyLocked(id, true) != s {
			l.mu.Unlock()
			refuse(w, http.StatusPreconditionRequired)
			return
		}
		if l.release.ask == nil {
			l.mu.Unlock()
			refuse(w, 503)
			return
		}
		if on == l.release.daily {
			l.mu.Unlock()
			w.WriteHeader(204)
			return
		}
		note.Detail = map[string]string{"to": fields["daily"]}
		if l.store.setDailyCheck(on, note) != nil {
			l.mu.Unlock()
			refuse(w, 503)
			return
		}
		l.release.daily, l.release.next = on, time.Time{}
		if on {
			l.release.next = l.now().Add(jitter(dailyFirstMin, dailyFirstMax))
		}
		l.mu.Unlock()
		w.WriteHeader(204)
	default:
		l.mu.Unlock()
		refuse(w, 404)
	}
}
