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
// administrators where it stands; web_certificate_put.go is how they replace
// it on a page. Servers and sessions do not use it.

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
	// What is not written yet, because the store would not take it.
	owed    []owedCertificate
	request *webCertificateRequestView // one that waits for its answer
	making  bool                       // a request's key is being made
	trial   *webCertificateTrial       // a pair from a page, until it is kept
	// The certificate of the pair kept from a page, "" for none, and what its
	// file beside the database holds; nil before the first look.
	page string
	file *string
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
	if c.keeper == nil || l.store == nil || l.closed || c.looking || l.certificateTrialLocked() || l.now().Before(c.due) {
		return
	}
	first := c.due.IsZero()
	c.due = l.now().Add(certificateLook)
	c.looking = true
	l.background.Add(1)
	go func() {
		defer l.background.Done()
		var change webcert.Change
		if !first { // what it started with was read just now
			change = c.keeper.Look()
		}
		l.mu.Lock()
		if !first {
			l.certificateSeenLocked(change)
		}
		owed, store, page, file := c.owed, l.store, c.page, c.file
		l.mu.Unlock()
		if (file == nil || *file != page) && store.writeWebCertificateFile(page) == nil {
			file = &page
		}
		written := 0
		for _, what := range owed {
			if what.write(store) != nil {
				break
			}
			written++
		}
		l.mu.Lock()
		c.owed, c.looking, c.file = c.owed[written:], false, file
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
		c.owed = append(c.owed, owedCertificate{entry: activityEntry{Time: now.Unix(), Kind: kind, Detail: map[string]string{key: value}}})
	}
	if change.Taken {
		l.filesTakenLocked(end)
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
	Alone     bool   `json:"alone"`  // another signed it, and only its own is shown
	From      int64  `json:"from"`   // unix seconds
	Until     int64  `json:"until"`
	Now       int64  `json:"now"` // by the server's clock, which the state goes by
	Print     string `json:"print"`
	State     string `json:"state"`   // "current", "soon", "ended" or "not-yet"
	Refused   string `json:"refused"` // why the files on the server are not taken; "" when they are
	Page      bool   `json:"page"`    // an administrator gave it on this page; it is not the files'
	Trying    int64  `json:"trying"`  // unix seconds until which it is only tried; 0 when it is in use
	// A request for the next one, waiting for its answer; null when none does.
	Request *webCertificateRequestView `json:"request"`
	// The one thing administrators are told of it on their pages now: the
	// state, or "refused"; "" when there is nothing to do.
	Notice string `json:"notice"`
}

func (l *Lab) webCertificateLocked() webCertificateView {
	if l.certificate.keeper == nil {
		return webCertificateView{}
	}
	s, refused := l.certificate.keeper.State()
	v := webCertificateView{Available: true, Host: s.Host, Issuer: s.Issuer, Self: s.Self, Alone: s.Alone, From: s.NotBefore.Unix(), Until: s.NotAfter.Unix(), Now: l.now().Unix(), Print: s.Print, State: "current", Refused: string(refused), Page: s.Page, Request: l.certificate.request}
	if l.certificate.trial != nil {
		v.Trying = l.certificate.trial.until.Unix()
	}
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

// webCertificateHTTP serves Keybash's own certificate to administrators only:
//
//	GET  /api/certificate          the one in use, why the files on the server
//	                               are not taken, and a request that waits
//	POST /api/certificate/request  {"key": "rsa"|"ecdsa"}: a key made here and
//	                               its request; 409 while one waits
//	POST /api/certificate/forget   the request, and its key, are deleted
//	POST /api/certificate/replace  {"certificate", "key"}, as PEM text: the pair
//	                               is tried; an empty key is the request's. It
//	                               answers why not, in a word of webcert's
//	POST /api/certificate/keep     the browser took it: it stays; 409 with a
//	                               connection from before it, 410 when it is over
//
// Every change but the last needs a factor proved within freshProof (428 asks
// the page for a code) and counts against the administrator's limit. No answer
// ever holds a private key. It is called with l.mu held and releases it.
func (l *Lab) webCertificateHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	if l.roleLocked(s) != roleAdmin || l.store == nil {
		l.mu.Unlock()
		refuse(w, 403)
		return
	}
	action := r.Method + " " + r.URL.Path
	if action == "GET /api/certificate" {
		view := l.webCertificateLocked()
		l.mu.Unlock()
		jsonReply(w, view)
		return
	}
	if l.certificate.keeper == nil {
		l.mu.Unlock()
		refuse(w, 404)
		return
	}
	switch action {
	case "POST /api/certificate/request":
		if l.freshChangeLocked(w, id, s) {
			l.requestCertificate(w, r, id, s)
		}
	case "POST /api/certificate/forget":
		if !l.freshChangeLocked(w, id, s) {
			return
		}
		if l.certificate.trial != nil {
			l.mu.Unlock()
			refuse(w, http.StatusConflict)
			return
		}
		l.changeCertificateLocked(w, id, s, l.noteLocked(s, "web-certificate-dropped"), func(record *webCertificateRecord) error {
			if record.Request == nil {
				return errUnchanged
			}
			record.Request = nil
			return nil
		})
	case "POST /api/certificate/replace":
		if l.freshChangeLocked(w, id, s) {
			l.replaceCertificate(w, r, id, s)
		}
	case "POST /api/certificate/keep":
		l.keepCertificateLocked(w, r, id)
	default:
		l.mu.Unlock()
		refuse(w, 404)
	}
}
