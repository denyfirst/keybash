package identity

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/denyfirst/keybash/internal/webcert"
)

// An administrator replaces Keybash's own certificate on Installation (ADR
// 0037, part 2): by a request whose private key is made here and never leaves,
// or with a pair they have. What they give is tried first. Browsers are shown
// it for certificateTrial at most, and it stays only once the browser of the
// administrator who gave it has come back over a connection that began with
// it. One that no browser would take, by an authority it does not know or with
// a certificate missing in between, locks nobody out: the one from before is
// back within the minute.

// certificateTrial is how long that browser has.
const certificateTrial = time.Minute

// webCertificateTrial is the pair being tried.
type webCertificateTrial struct {
	session [32]byte // the sign-in that gave it, whose browser has to take it
	until   time.Time
	kept    webcert.Kept
}

// owedCertificate is what has yet to be written: an entry for Activity, and
// the change to the record that goes with it, if any.
type owedCertificate struct {
	entry  activityEntry
	change func(*webCertificateRecord) error
}

func (o owedCertificate) write(s *Store) error {
	if o.change != nil {
		// A record that does not read any more is left as it is: what happened
		// is written all the same, and nothing waits behind it.
		if _, e := s.webCertificateNow(); e == nil {
			_, e = s.setWebCertificate("", []activityEntry{o.entry}, o.change)
			return e
		}
	}
	return s.record(time.Unix(o.entry.Time, 0), o.entry)
}

// startCertificateLocked reads what a page gave before the start. A trial the
// gateway was stopped in is over: the pair from before it is in use.
func (l *Lab) startCertificateLocked() {
	c := &l.certificate
	if c.keeper == nil || l.store == nil {
		return
	}
	record, e := l.store.webCertificateNow()
	if e != nil {
		return
	}
	c.request = record.Request.shown()
	if record.Trial != nil {
		l.undoCertificateLocked(record.Trial.Pair.Certificate)
	}
	if record.Pair != nil {
		c.page = record.Pair.Pair.Certificate
		if state, _ := c.keeper.State(); !state.Page {
			// It started with the server's files: they are newer, or right
			// where the pair from the page is not any more.
			l.filesTakenLocked(state.NotAfter.Unix())
		}
	}
}

// filesTakenLocked writes, at the next look, that the certificate in use is
// the server's files' and ends then, and forgets one kept from a page.
func (l *Lab) filesTakenLocked(end int64) {
	old := l.certificate.page
	l.certificate.page = ""
	l.certificate.owed = append(l.certificate.owed, owedCertificate{
		activityEntry{Time: l.now().Unix(), Kind: "web-certificate-taken", Detail: map[string]string{"until": strconv.FormatInt(end, 10)}},
		func(r *webCertificateRecord) error {
			// Not one that was given while this waited to be written.
			if r.Pair != nil && r.Pair.Pair.Certificate == old {
				r.Pair = nil
			}
			return nil
		},
	})
}

// undoCertificateLocked writes, at the next look, that a trial ended without
// its pair, the one of that certificate, and forgets the pair.
func (l *Lab) undoCertificateLocked(certificate string) {
	l.certificate.owed = append(l.certificate.owed, owedCertificate{
		activityEntry{Time: l.now().Unix(), Kind: "web-certificate-undone"},
		func(r *webCertificateRecord) error {
			if r.Trial != nil && r.Trial.Pair.Certificate == certificate {
				r.Trial = nil // not one that began while this waited to be written
			}
			return nil
		},
	})
}

// certificateTrialLocked ends a trial whose minute is over, and reports
// whether one still goes on.
func (l *Lab) certificateTrialLocked() bool {
	c := &l.certificate
	if c.trial == nil {
		return false
	}
	if l.now().Before(c.trial.until) {
		return true
	}
	c.keeper.Undo()
	l.undoCertificateLocked(c.trial.kept.Pair.Certificate)
	c.trial = nil
	return false
}

// webCertificateRequestView is a request that waits for its answer.
type webCertificateRequestView struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
	Made int64  `json:"made"` // unix seconds
}

func (q *webCertificateRequest) shown() *webCertificateRequestView {
	if q == nil {
		return nil
	}
	return &webCertificateRequestView{Kind: q.Kind, Text: q.Text, Made: q.Made}
}

// requestCertificate makes a key and a request for this copy's address and
// keeps both; one waits at a time (409). Called with l.mu held and fresh proof
// checked; it releases l.mu.
func (l *Lab) requestCertificate(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	c := &l.certificate
	if c.request != nil || c.making {
		l.mu.Unlock()
		refuse(w, http.StatusConflict)
		return
	}
	c.making = true
	note, host := l.noteLocked(s, "web-certificate-asked"), l.certificateHostLocked()
	l.mu.Unlock()
	made := webCertificateRequest{Made: note.Time}
	fields, ok := readFields(w, r, 1024, "key")
	ok = ok && (fields["key"] == webcert.RSA || fields["key"] == webcert.ECDSA)
	var e error
	if ok {
		made.Kind = fields["key"]
		made.Text, made.Key, e = webcert.NewRequest(made.Kind, host)
	}
	l.mu.Lock()
	c.making = false
	if !ok || e != nil {
		l.mu.Unlock()
		if ok {
			refuse(w, 503)
		} else {
			refuse(w, 400)
		}
		return
	}
	note.Detail = map[string]string{"key": made.Kind}
	l.changeCertificateLocked(w, id, s, note, func(record *webCertificateRecord) error {
		if record.Request != nil {
			return errUnchanged
		}
		record.Request = &made
		return nil
	})
}

// changeCertificateLocked runs one change of the record for the administrator
// of session s and answers with the card: 409 when there is nothing to change.
// Called with l.mu held; it releases it.
func (l *Lab) changeCertificateLocked(w http.ResponseWriter, id [32]byte, s *session, note activityEntry, change func(*webCertificateRecord) error) {
	status := 200
	if l.readyLocked(id, true) != s {
		status = http.StatusPreconditionRequired
	} else if record, e := l.store.setWebCertificate(s.owner, []activityEntry{note}, change); e == nil {
		l.certificate.request = record.Request.shown()
	} else {
		status = certificateRefusal(e)
	}
	view := l.webCertificateLocked()
	l.mu.Unlock()
	if status != 200 {
		refuse(w, status)
		return
	}
	jsonReply(w, view)
}

func certificateRefusal(e error) int {
	switch {
	case errors.Is(e, errUnchanged):
		return http.StatusConflict
	case errors.Is(e, errNotAdmin):
		return 403
	}
	return 503
}

func (l *Lab) certificateHostLocked() string {
	state, _ := l.certificate.keeper.State()
	return state.Host
}

// certificateAnswer says how a replacement began: why it did not, or the
// certificate browsers are shown now and how many seconds the page has to
// come back over it.
type certificateAnswer struct {
	Problem string `json:"problem"`
	Print   string `json:"print"`
	Seconds int    `json:"seconds"`
}

// replaceCertificate reads the pair and tries it. An empty key means the
// request's: the private key made here. Called with l.mu held and fresh proof
// checked; it releases l.mu.
func (l *Lab) replaceCertificate(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	c := &l.certificate
	note, host, now := l.noteLocked(s, "web-certificate-replaced"), l.certificateHostLocked(), l.now()
	l.mu.Unlock()
	fields, ok := readFields(w, r, 96*1024, "certificate", "key")
	defer clear(fields)
	if !ok {
		refuse(w, 400)
		return
	}
	key, way := fields["key"], "own"
	if key == "" {
		record, e := l.store.webCertificateNow()
		if e != nil {
			refuse(w, 503)
			return
		}
		if record.Request == nil {
			refuse(w, http.StatusConflict)
			return
		}
		key, way = record.Request.Key, "request"
	}
	pair, problem := webcert.Read(fields["certificate"], key, host, now)
	if problem != webcert.None {
		jsonReply(w, certificateAnswer{Problem: string(problem)})
		return
	}
	kept := webcert.Kept{Pair: pair, Files: c.keeper.Files()}
	l.mu.Lock()
	defer l.mu.Unlock()
	switch {
	case l.readyLocked(id, true) != s:
		refuse(w, http.StatusPreconditionRequired)
		return
	case c.trial != nil:
		refuse(w, http.StatusConflict)
		return
	case l.closed:
		refuse(w, 503)
		return
	}
	// Recorded before any browser is shown it.
	note.Detail = map[string]string{"until": strconv.FormatInt(pair.Until().Unix(), 10), "way": way}
	if _, e := l.store.setWebCertificate(s.owner, []activityEntry{note}, func(record *webCertificateRecord) error {
		record.Trial = &kept
		return nil
	}); e != nil {
		refuse(w, certificateRefusal(e))
		return
	}
	state, tried := c.keeper.Try(pair)
	if !tried {
		l.undoCertificateLocked(pair.Certificate)
		refuse(w, 503)
		return
	}
	c.trial = &webCertificateTrial{session: id, until: l.now().Add(certificateTrial), kept: kept}
	jsonReply(w, certificateAnswer{Print: state.Print, Seconds: int(certificateTrial / time.Second)})
}

// keepCertificateLocked ends a trial with its pair in use, once the browser of
// the sign-in that gave it asks over a connection that began with it. Over an
// older connection it is asked to begin a new one (409); 410 says that the
// trial is over. Called with l.mu held; it releases it.
func (l *Lab) keepCertificateLocked(w http.ResponseWriter, r *http.Request, id [32]byte) {
	c := &l.certificate
	status := 200
	switch {
	case !l.certificateTrialLocked():
		status = http.StatusGone
	case c.trial.session != id:
		status = 403
	case !c.keeper.Fresh(r.Context()):
		status = http.StatusConflict
		w.Header().Set("Connection", "close")
	default:
		kept := c.trial.kept
		record, e := l.store.setWebCertificate("", nil, func(record *webCertificateRecord) error {
			if record.Request != nil && record.Request.Key == kept.Pair.Key {
				record.Request = nil // answered
			}
			record.Pair, record.Trial = &kept, nil
			return nil
		})
		if e != nil {
			status = 503
			break
		}
		c.request, c.trial, c.page = record.Request.shown(), nil, kept.Pair.Certificate
		c.keeper.Keep(kept.Files)
		c.due = l.now() // its file beside the database is written now
	}
	view := l.webCertificateLocked()
	l.mu.Unlock()
	if status != 200 {
		refuse(w, status)
		return
	}
	jsonReply(w, view)
}
