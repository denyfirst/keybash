package identity

import (
	"net/http"
	"strconv"
	"time"

	"github.com/denyfirst/keybash/internal/webcert"
)

// Keybash's own certificate, the one browsers check before they open it (ADR
// 0037). The keeper takes a new one from the server's files while Keybash
// runs; here the gateway has it look once a minute, records what came of it,
// says in good time that the certificate is about to end, and tells
// administrators where it stands. Servers and sessions do not use it.

// certificateLook is how often the files are read.
const certificateLook = time.Minute

// What is said of the certificate, by the words the pages know.
const (
	certificateEnds    = "soon"
	certificateEnded   = "ended"
	certificateNotYet  = "not-yet"
	certificateRefused = "refused"
)

type webCertificateState struct {
	keeper  *webcert.Keeper // nil: this copy has none, as in a test
	due     time.Time
	looking bool
	// The step last told for the certificate that ends then. It lives in
	// memory: after a restart the step it is at is told once more.
	toldEnd  int64
	toldStep webcert.Nearness
	// Entries not written yet, because the store would not take them.
	owed []activityEntry
}

// WebCertificate has the gateway look after its own certificate.
func WebCertificate(keeper *webcert.Keeper) Option {
	return func(l *Lab) error {
		if keeper == nil || l.certificate.keeper != nil {
			return errRefused
		}
		l.certificate.keeper = keeper
		return nil
	}
}

// certificateDueLocked starts a look at the certificate's files when one is
// due, one at a time. The expirer calls it every second.
func (l *Lab) certificateDueLocked() {
	c := &l.certificate
	if c.keeper == nil || l.store == nil || l.closed || c.looking || l.now().Before(c.due) {
		return
	}
	first := c.due.IsZero()
	c.due = l.now().Add(certificateLook)
	if first {
		return // what it started with was read just now
	}
	c.looking = true
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		change := c.keeper.Look()
		l.mu.Lock()
		l.certificateSeenLocked(change)
		owed, store := c.owed, l.store
		l.mu.Unlock()
		written := 0
		for _, entry := range owed {
			if store.record(time.Unix(entry.Time, 0), entry) != nil {
				break
			}
			written++
		}
		l.mu.Lock()
		c.owed, c.looking = c.owed[written:], false
		l.mu.Unlock()
	}()
}

// certificateSeenLocked turns what a look found, and how near the end is,
// into entries for Activity, from which alerts are made.
func (l *Lab) certificateSeenLocked(change webcert.Change) {
	c, now := &l.certificate, l.now()
	state, _ := c.keeper.State()
	end := state.NotAfter.Unix()
	note := func(kind, key, value string) {
		c.owed = append(c.owed, activityEntry{Time: now.Unix(), Kind: kind, Detail: map[string]string{key: value}})
	}
	if change.Taken {
		note("web-certificate-taken", "until", strconv.FormatInt(end, 10))
	}
	if change.Refused != webcert.None {
		note("web-certificate-refused", "why", string(change.Refused))
	}
	if end != c.toldEnd {
		c.toldEnd, c.toldStep = end, webcert.Far
	}
	if step := state.Near(now); step > c.toldStep {
		c.toldStep = step
		kind := "web-certificate-ends"
		if step == webcert.Ending {
			kind = "web-certificate-ended"
		}
		note(kind, "until", strconv.FormatInt(end, 10))
	}
}

// webCertificateView is what the Installation page is told.
type webCertificateView struct {
	Available bool   `json:"available"`
	Host      string `json:"host"`   // what people open, which it covers
	Issuer    string `json:"issuer"` // who signed it; "" when it does not say
	Self      bool   `json:"self"`   // signed by nobody but itself
	From      int64  `json:"from"`   // unix seconds
	Until     int64  `json:"until"`
	Now       int64  `json:"now"` // by the server's clock, which the state goes by
	Print     string `json:"print"`
	State     string `json:"state"`   // "current", "soon", "ended" or "not-yet"
	Refused   string `json:"refused"` // why the files on the server are not taken; "" when they are
	// The one thing administrators are told of it on their pages now: the
	// state, or "refused"; "" when there is nothing to do.
	Notice string `json:"notice"`
}

func (l *Lab) webCertificateLocked() webCertificateView {
	if l.certificate.keeper == nil {
		return webCertificateView{}
	}
	s, refused := l.certificate.keeper.State()
	v := webCertificateView{Available: true, Host: s.Host, Issuer: s.Issuer, Self: s.Self, From: s.NotBefore.Unix(), Until: s.NotAfter.Unix(), Now: l.now().Unix(), Print: s.Print, State: "current", Refused: string(refused)}
	switch now := l.now(); {
	case now.Before(s.NotBefore):
		v.State = certificateNotYet
	case s.Near(now) == webcert.Ending:
		v.State = certificateEnded
	case s.Near(now) > webcert.Far:
		v.State = certificateEnds
	}
	// The most urgent first: what browsers refuse already, then a new one that
	// was not taken, then the end that comes.
	switch {
	case v.State == certificateEnded || v.State == certificateNotYet:
		v.Notice = v.State
	case v.Refused != "":
		v.Notice = certificateRefused
	case v.State == certificateEnds:
		v.Notice = v.State
	}
	return v
}

// certificateNotice is what administrators see above their pages.
type certificateNotice struct {
	State string `json:"state"`
	Until int64  `json:"until"`
}

// certificateNoticeLocked is the certificate's notice, for the session's own
// answer; nil when there is nothing to do.
func (l *Lab) certificateNoticeLocked() *certificateNotice {
	v := l.webCertificateLocked()
	if v.Notice == "" {
		return nil
	}
	return &certificateNotice{v.Notice, v.Until}
}

// webCertificateHTTP serves GET /api/certificate, administrators only: the
// certificate in use and why the files on the server are not taken, if they
// are not. It is called with l.mu held and releases it.
func (l *Lab) webCertificateHTTP(w http.ResponseWriter, r *http.Request, s *session) {
	admin, view := l.roleLocked(s) == roleAdmin && l.store != nil, l.webCertificateLocked()
	l.mu.Unlock()
	switch {
	case !admin:
		refuse(w, 403)
	case r.URL.Path != "/api/certificate" || r.Method != "GET":
		refuse(w, 404)
	default:
		jsonReply(w, view)
	}
}
