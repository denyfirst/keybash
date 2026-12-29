package alerts

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strconv"
)

// Status is how one send ended. The gateway records it and the page says it
// in its own fixed words; nothing Telegram or a mail server said is kept.
type Status byte

const (
	Sent             Status = 'S' // the channel took the message
	SentToSome       Status = 'M' // the mail server took it for some recipients and refused the others
	Invalid          Status = 'I' // the request failed the sender's checks
	NoName           Status = 'N' // the name was not found
	NotPublic        Status = 'P' // the name led only to private, local or reserved addresses
	Unreachable      Status = 'U' // no connection, no answer in time, or an answer unlike the service's
	Untrusted        Status = 'C' // the certificate did not verify for the name
	NoTLS            Status = 'T' // the mail server did not offer STARTTLS
	NoPassword       Status = 'L' // the mail server does not take a username and password
	SignInRefused    Status = 'A' // the bot token, or the username and password, were refused
	SenderRefused    Status = 'F' // the mail server refused the sender address
	RecipientRefused Status = 'R' // the chat, or every recipient, was refused
	Refused          Status = 'D' // the message itself was refused
	Busy             Status = 'W' // the service asked to wait
)

// Known reports whether s is one of the statuses above.
func (s Status) Known() bool {
	switch s {
	case Sent, SentToSome, Invalid, NoName, NotPublic, Unreachable, Untrusted, NoTLS, NoPassword, SignInRefused, SenderRefused, RecipientRefused, Refused, Busy:
		return true
	}
	return false
}

// Delivered reports whether the channel took the message for someone.
func (s Status) Delivered() bool { return s == Sent || s == SentToSome }

// MayPass reports whether the same request may be taken later: what refused it
// is the connection or the service's own moment, not the request.
func (s Status) MayPass() bool {
	return s == NoName || s == NotPublic || s == Unreachable || s == Untrusted || s == NoTLS || s == Busy
}

// The request on the socket: a fixed first line, the channel, the number of
// fields, then each field after its length as two big-endian bytes. The
// gateway then closes its side; the sender reads at most maxRequest bytes,
// and nothing may follow the last field.
//
//	Telegram: token, chat, message
//	Mail:     host, port, username, password, from, message, then each recipient
//
// A message is what it is about and its two times, then a line for each kind
// (Message.text): no words.
//
// The answer: a fixed first line and one status byte.
const (
	requestMagic = "keybash-alert 2\n"
	answerMagic  = "keybash-alert-status 1\n"
	maxRequest   = 16 << 10
	maxAnswer    = len(answerMagic) + 1
	mailFields   = 6
)

// ErrUnreadable refuses a request or an answer in any other shape.
var ErrUnreadable = errors.New("alerts: unreadable on the socket")

// WriteRequest writes r, which must pass Check.
func WriteRequest(w io.Writer, r Request) error {
	if r.Check() != nil {
		return ErrInvalid
	}
	var fields []string
	switch r.Channel {
	case Telegram:
		fields = []string{r.Token, r.Chat, r.Message.text()}
	case Mail:
		fields = append([]string{r.Host, strconv.Itoa(r.Port), r.Username, r.Password, r.From, r.Message.text()}, r.To...)
	}
	var b bytes.Buffer
	b.WriteString(requestMagic)
	b.WriteByte(byte(r.Channel))
	b.WriteByte(byte(len(fields))) // #nosec G115 -- at most mailFields+MaxRecipients, by Check
	for _, f := range fields {
		var n [2]byte
		binary.BigEndian.PutUint16(n[:], uint16(len(f))) // #nosec G115 -- every field is bounded far below 65536 by Check
		b.Write(n[:])
		b.WriteString(f)
	}
	if b.Len() > maxRequest {
		return ErrInvalid
	}
	_, err := w.Write(b.Bytes())
	return err
}

// ReadRequest reads one request to the end of the stream and checks it.
func ReadRequest(r io.Reader) (Request, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxRequest+1))
	if err != nil || len(data) > maxRequest {
		return Request{}, ErrUnreadable
	}
	rest, ok := bytes.CutPrefix(data, []byte(requestMagic))
	if !ok || len(rest) < 2 {
		return Request{}, ErrUnreadable
	}
	channel, count, rest := Channel(rest[0]), int(rest[1]), rest[2:]
	fields := make([]string, 0, count)
	for range count {
		if len(rest) < 2 {
			return Request{}, ErrUnreadable
		}
		n := int(binary.BigEndian.Uint16(rest))
		rest = rest[2:]
		if n == 0 || n > len(rest) {
			return Request{}, ErrUnreadable
		}
		fields = append(fields, string(rest[:n]))
		rest = rest[n:]
	}
	if len(rest) != 0 {
		return Request{}, ErrUnreadable
	}
	req := Request{Channel: channel}
	said := ""
	switch {
	case channel == Telegram && count == 3:
		req.Token, req.Chat, said = fields[0], fields[1], fields[2]
	case channel == Mail && count > mailFields && count <= mailFields+MaxRecipients:
		port, err := strconv.Atoi(fields[1])
		if err != nil || strconv.Itoa(port) != fields[1] {
			return Request{}, ErrUnreadable
		}
		req.Host, req.Port, req.Username, req.Password, req.From, said = fields[0], port, fields[2], fields[3], fields[4], fields[5]
		req.To = fields[mailFields:]
	default:
		return Request{}, ErrUnreadable
	}
	var whole bool
	if req.Message, whole = readMessage(said); !whole || req.Check() != nil {
		return Request{}, ErrInvalid
	}
	return req, nil
}

// WriteAnswer writes one known status.
func WriteAnswer(w io.Writer, s Status) error {
	if !s.Known() {
		return ErrUnreadable
	}
	_, err := w.Write(append([]byte(answerMagic), byte(s)))
	return err
}

// ReadAnswer reads the sender's answer. A sender that says nothing is
// ErrUnavailable; an answer in any other shape is ErrUnreadable.
func ReadAnswer(r io.Reader) (Status, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(maxAnswer)+1))
	if len(data) == 0 {
		return 0, ErrUnavailable
	}
	rest, ok := bytes.CutPrefix(data, []byte(answerMagic))
	if err != nil || !ok || len(rest) != 1 || !Status(rest[0]).Known() {
		return 0, ErrUnreadable
	}
	return Status(rest[0]), nil
}
