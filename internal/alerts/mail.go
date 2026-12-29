package alerts

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"mime"
	"mime/quotedprintable"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"
)

// mail sends r through its mail server. TLS comes first, always: from the
// first byte on 465, or by STARTTLS on 587, refused before anything else is
// sent when the server does not offer it. The certificate must verify for
// the server's name. Only then does the username and password go, with
// PLAIN, and the message after it.
func (s *sender) mail(ctx context.Context, r Request, subject, words string) Status {
	raw, err := s.connect(ctx, r.Host, r.Port)
	if err != nil {
		return connectStatus(err)
	}
	defer raw.Close()
	deadline, _ := ctx.Deadline()
	if raw.SetDeadline(deadline) != nil {
		return Unreachable
	}
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	conn := raw
	if r.Port == 465 {
		secure := tls.Client(raw, s.tlsConfig(r.Host))
		if err := secure.HandshakeContext(ctx); err != nil {
			return connectStatus(err)
		}
		conn = secure
	}
	c, err := smtp.NewClient(conn, r.Host)
	if err != nil {
		return replyStatus(err, Refused)
	}
	defer c.Close()
	// The name this side gives says nothing about the installation.
	if err := c.Hello("localhost"); err != nil {
		return replyStatus(err, Refused)
	}
	if r.Port == 587 {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return NoTLS
		}
		if err := c.StartTLS(s.tlsConfig(r.Host)); err != nil {
			var reply *textproto.Error
			if errors.As(err, &reply) {
				return replyStatus(err, NoTLS)
			}
			return connectStatus(err)
		}
	}
	if state, ok := c.TLSConnectionState(); !ok || !state.HandshakeComplete {
		return NoTLS
	}
	if ok, mechanisms := c.Extension("AUTH"); !ok || !hasWord(mechanisms, "PLAIN") {
		return NoPassword
	}
	if err := c.Auth(smtp.PlainAuth("", r.Username, r.Password, r.Host)); err != nil {
		return replyStatus(err, SignInRefused)
	}
	if err := c.Mail(r.From); err != nil {
		return replyStatus(err, SenderRefused)
	}
	accepted, waiting := 0, false
	for _, to := range r.To {
		err := c.Rcpt(to)
		if err == nil {
			accepted++
			continue
		}
		var reply *textproto.Error
		if !errors.As(err, &reply) {
			return connectStatus(err)
		}
		waiting = waiting || reply.Code/100 == 4
	}
	if accepted == 0 {
		if waiting {
			return Busy
		}
		return RecipientRefused
	}
	w, err := c.Data()
	if err != nil {
		return replyStatus(err, Refused)
	}
	if _, err := w.Write(message(r, subject, words, time.Now())); err != nil {
		return connectStatus(err)
	}
	if err := w.Close(); err != nil {
		return replyStatus(err, Refused)
	}
	_ = c.Quit()
	if accepted < len(r.To) {
		return SentToSome
	}
	return Sent
}

// replyStatus says how a step ended that the server refused: wait for a
// temporary refusal, permanent for a lasting one, and the connection's
// status for anything that was not a reply.
func replyStatus(err error, permanent Status) Status {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		switch reply.Code / 100 {
		case 4:
			return Busy
		case 5:
			return permanent
		}
		return Unreachable
	}
	return connectStatus(err)
}

func hasWord(list, word string) bool {
	for _, w := range strings.Fields(list) {
		if strings.EqualFold(w, word) {
			return true
		}
	}
	return false
}

// message is r as a mail: bare addresses, the subject encoded, one header
// per line and the recipients folded, the text quoted-printable. Check has
// refused every value that could end a line, so no setting adds a header.
func message(r Request, subject, words string, now time.Time) []byte {
	var id [16]byte
	_, _ = rand.Read(id[:])
	_, domain, _ := strings.Cut(r.From, "@")
	var b bytes.Buffer
	b.WriteString("From: " + r.From + "\r\n")
	b.WriteString("To: " + strings.Join(r.To, ",\r\n ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("Date: " + now.Format(time.RFC1123Z) + "\r\n")
	b.WriteString("Message-ID: <" + hex.EncodeToString(id[:]) + "@" + domain + ">\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n")
	b.WriteString("Auto-Submitted: auto-generated\r\n")
	b.WriteString("\r\n")
	q := quotedprintable.NewWriter(&b)
	_, _ = q.Write([]byte(words))
	_ = q.Close()
	b.WriteString("\r\n")
	return b.Bytes()
}
