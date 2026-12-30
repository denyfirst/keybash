package alerts

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime/quotedprintable"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"
)

const mailHost = "smtp.example.test"

// mailTo routes the request's host and port to fake.
func mailTo(fake *fakeMail, port int) *routed {
	return &routed{routes: map[string]string{mailHost + ":" + map[int]string{465: "465", 587: "587"}[port]: fake.address()}}
}

// Mail goes over TLS before anything else: STARTTLS first on 587, TLS from
// the first byte on 465. The password goes only over that TLS, then the
// message, to every recipient.
func TestMailGoesOnlyOverVerifiedTLS(t *testing.T) {
	ca := newAuthority(t)
	for _, port := range []int{587, 465} {
		fake := newFakeMail(t, ca.issue(t, mailHost), port == 465)
		r := mailRequest()
		r.Port = port
		route := mailTo(fake, port)
		if got := route.sender(ca.roots).deliver(context.Background(), r); got != Sent {
			t.Fatalf("%d: %c", port, got)
		}
		_, log, recipients, data := fake.seen()
		want := []string{"EHLO", "STARTTLS", "EHLO", "AUTH(tls)", "MAIL FROM:<alerts@example.test> BODY=8BITMIME", "RCPT", "RCPT", "DATA", "QUIT"}
		if port == 465 {
			want = slices.Delete(want, 1, 3)
		}
		if !slices.Equal(log, want) {
			t.Errorf("%d: the conversation went %q", port, log)
		}
		if !slices.Equal(recipients, r.To) {
			t.Errorf("%d: recipients %q", port, recipients)
		}
		m, err := mail.ReadMessage(strings.NewReader(data))
		if err != nil {
			t.Fatalf("%d: %v", port, err)
		}
		body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
		if err != nil || strings.TrimSuffix(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") != wordsOf(r) {
			t.Errorf("%d: body %q %v", port, body, err)
		}
		if got := route.dialled(); !slices.Equal(got, []string{mailHost + ":" + map[int]string{465: "465", 587: "587"}[port]}) {
			t.Errorf("%d: dialled %q", port, got)
		}
	}
}

// A server that does not offer STARTTLS, one whose certificate does not
// verify for its name, and one whose authority is unknown all end before
// the username, the password or the message is sent.
func TestMailRefusesWhatIsNotVerifiedTLS(t *testing.T) {
	ca := newAuthority(t)
	stripped := newFakeMail(t, ca.issue(t, mailHost), false, func(f *fakeMail) { f.noSTARTTLS = true })
	r := mailRequest()
	if got := mailTo(stripped, 587).sender(ca.roots).deliver(context.Background(), r); got != NoTLS {
		t.Errorf("no STARTTLS: %c", got)
	}
	if _, log, _, _ := stripped.seen(); !slices.Equal(log, []string{"EHLO"}) {
		t.Errorf("no STARTTLS: the conversation went %q", log)
	}
	for name, port := range map[string]int{"587": 587, "465": 465} {
		for cert, issued := range map[string]func() *fakeMail{
			"another authority": func() *fakeMail { return newFakeMail(t, newAuthority(t).issue(t, mailHost), port == 465) },
			"another name":      func() *fakeMail { return newFakeMail(t, ca.issue(t, "mail.example.test"), port == 465) },
		} {
			fake := issued()
			r := mailRequest()
			r.Port = port
			if got := mailTo(fake, port).sender(ca.roots).deliver(context.Background(), r); got != Untrusted {
				t.Errorf("%s, %s: %c", name, cert, got)
			}
			for _, entry := range func() []string { _, log, _, _ := fake.seen(); return log }() {
				if strings.HasPrefix(entry, "AUTH") || strings.HasPrefix(entry, "MAIL") || entry == "DATA" {
					t.Errorf("%s, %s: %s was reached", name, cert, entry)
				}
			}
		}
	}
}

// Every way a mail server can refuse ends in a status, never in its words.
func TestMailSaysHowItFailed(t *testing.T) {
	ca := newAuthority(t)
	cert := ca.issue(t, mailHost)
	for name, c := range map[string]struct {
		setup func(*fakeMail)
		want  Status
	}{
		"no PLAIN":            {func(f *fakeMail) { f.mechanisms = "LOGIN XOAUTH2" }, NoPassword},
		"no AUTH":             {func(f *fakeMail) { f.mechanisms = "" }, NoPassword},
		"a wrong password":    {func(f *fakeMail) { f.pass = "another" }, SignInRefused},
		"sign-in later":       {func(f *fakeMail) { f.authReply = "454 try later" }, Busy},
		"a sender not theirs": {func(f *fakeMail) { f.senderReply = "553 not yours" }, SenderRefused},
		"every recipient refused": {func(f *fakeMail) {
			f.recipientReplies = map[string]string{"ops@example.test": "550 no", "Second.Person+keybash@mail.example.test": "550 no"}
		}, RecipientRefused},
		"every recipient later": {func(f *fakeMail) {
			f.recipientReplies = map[string]string{"ops@example.test": "450 later", "Second.Person+keybash@mail.example.test": "550 no"}
		}, Busy},
		"one recipient refused": {func(f *fakeMail) { f.recipientReplies = map[string]string{"ops@example.test": "550 no"} }, SentToSome},
		"the message refused":   {func(f *fakeMail) { f.dataReply = "554 spam" }, Refused},
		"the message later":     {func(f *fakeMail) { f.dataReply = "451 later" }, Busy},
		"a busy server":         {func(f *fakeMail) { f.greeting = "421 busy" }, Busy},
		"no service":            {func(f *fakeMail) { f.greeting = "554 no service" }, Refused},
	} {
		fake := newFakeMail(t, cert, false, c.setup)
		if got := mailTo(fake, 587).sender(ca.roots).deliver(context.Background(), mailRequest()); got != c.want {
			t.Errorf("%s: %c, want %c", name, got, c.want)
		}
		_, log, recipients, data := fake.seen()
		if slices.Contains(log, "AUTH(plain)") {
			t.Errorf("%s: a password went before TLS", name)
		}
		if c.want == SentToSome && (!slices.Equal(recipients, []string{"Second.Person+keybash@mail.example.test"}) || data == "") {
			t.Errorf("%s: sent to %q", name, recipients)
		}
		if !c.want.Delivered() && c.want != Refused && c.want != Busy && data != "" {
			t.Errorf("%s: the message went anyway", name)
		}
	}
}

// A mail server may look at a message for longer than the whole way there may
// take. Its answer is waited for, since it delivers the message either way; a
// stop of the sender ends the wait.
func TestALateAnswerIsWaitedFor(t *testing.T) {
	ca := newAuthority(t)
	fake := newFakeMail(t, ca.issue(t, mailHost), false, func(f *fakeMail) { f.thinks = 1200 * time.Millisecond })
	s := mailTo(fake, 587).sender(ca.roots)
	s.within = time.Second
	if got := s.deliver(context.Background(), mailRequest()); got != Sent {
		t.Errorf("a server that answers late: %c", got)
	}
	slow := newFakeMail(t, ca.issue(t, mailHost), false, func(f *fakeMail) { f.thinks = 5 * time.Second })
	s = mailTo(slow, 587).sender(ca.roots)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	began := time.Now()
	if got := s.deliver(ctx, mailRequest()); got != Unreachable {
		t.Errorf("a server that does not answer: %c", got)
	}
	if took := time.Since(began); took > 4*time.Second {
		t.Errorf("a stop was waited out for %s", took)
	}
}

// The sender dials only public addresses on the channel's port, judged
// after the name is resolved: a name that leads to loopback is refused
// before a connection, and so is any port but 443, 465 and 587.
func TestTheSenderReachesOnlyPublicAddresses(t *testing.T) {
	// Refused, not "connection refused": the address is judged before a
	// connection is tried, whether or not anything listens there.
	production := &sender{dial: dialPublic}
	r := mailRequest()
	r.Host = "localhost"
	for _, port := range []int{465, 587} {
		r.Port = port
		if got := production.mail(context.Background(), r, "", ""); got != NotPublic {
			t.Errorf("localhost:%d: %c", port, got)
		}
	}
	if _, err := dialPublic(context.Background(), "127.0.0.1", 443); !errors.Is(err, errNotPublic) {
		t.Errorf("127.0.0.1:443: %v", err)
	}
	for _, port := range []int{25, 80, 2525, 8443} {
		if _, err := dialPublic(context.Background(), "smtp.example.test", port); !errors.Is(err, errNotPublic) {
			t.Errorf("port %d: %v", port, err)
		}
	}
	for address, allowed := range map[string]bool{
		"140.82.121.3:443": true, "149.154.167.220:443": true, "[2001:67c:4e8:f004::9]:443": true, "149.154.167.220:587": false,
		"10.0.0.1:443": false, "192.168.80.20:443": false, "127.0.0.1:443": false, "169.254.169.254:443": false,
		"100.64.0.1:443": false, "[::1]:443": false, "[fd12:3456::1]:443": false, "[::ffff:10.0.0.1]:443": false,
		"[64:ff9b::a00:1]:443": false, "api.telegram.org:443": false,
	} {
		if err := publicOn(443)("tcp", address, nil); (err == nil) != allowed {
			t.Errorf("%s: %v", address, err)
		}
	}
	for _, port := range []int{465, 587} {
		if publicOn(port)("tcp", "203.0.114.5:"+map[int]string{465: "465", 587: "587"}[port], nil) != nil {
			t.Errorf("a public mail server on %d refused", port)
		}
		if publicOn(port)("tcp", "192.168.1.5:"+map[int]string{465: "465", 587: "587"}[port], nil) == nil {
			t.Errorf("a private mail server on %d allowed", port)
		}
	}
	// What the message says goes nowhere else: the status is one byte.
	var b bytes.Buffer
	if WriteAnswer(&b, NotPublic) != nil || b.Len() != len(answerMagic)+1 {
		t.Fatal("an answer carries more than its status")
	}
}
