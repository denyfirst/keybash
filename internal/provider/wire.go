package provider

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
)

// Status is how one request ended. The gateway acts on it and the page says
// it in its own fixed words; nothing the provider said is kept but, with
// OK, the document or the ID token.
type Status byte

const (
	OK            Status = 'O' // the provider answered: the body follows
	Invalid       Status = 'I' // the request failed the helper's checks
	NoName        Status = 'N' // the name was not found
	NotPublic     Status = 'P' // the name led only to private, local or reserved addresses
	Unreachable   Status = 'U' // no connection, no answer in time, or an answer unlike a provider's
	Untrusted     Status = 'C' // the certificate did not verify for the name
	TooLarge      Status = 'L' // the answer was larger than the helper takes
	Refused       Status = 'R' // another status, or a redirect, which is never followed
	ClientRefused Status = 'K' // the provider refused Keybash's client: its ID, secret or assertion
	GrantRefused  Status = 'G' // the provider refused the code: used, expired, or not for this verifier or address
	Busy          Status = 'W' // the provider asked to wait, or failed on its side
)

// Known reports whether s is one of the statuses above.
func (s Status) Known() bool {
	switch s {
	case OK, Invalid, NoName, NotPublic, Unreachable, Untrusted, TooLarge, Refused, ClientRefused, GrantRefused, Busy:
		return true
	}
	return false
}

// Answer is the helper's answer: a status, and with OK the document a fetch
// got or the ID token an exchange got.
type Answer struct {
	Status Status
	Body   []byte
}

// The request on the socket: a fixed first line, the operation, the number
// of fields, then each field after its length as two big-endian bytes. The
// gateway then closes its side; the helper reads at most maxRequest bytes,
// and nothing may follow the last field.
//
//	Fetch:    url
//	Exchange: url, auth, client ID, secret or assertion, code, verifier, redirect
//
// The answer: a fixed first line, one status byte and, with OK only, the
// body after its length as four big-endian bytes.
const (
	requestMagic   = "keybash-provider 1\n"
	answerMagic    = "keybash-provider-answer 1\n"
	maxRequest     = 24 << 10
	maxAnswer      = len(answerMagic) + 1 + 4 + MaxDocument
	exchangeFields = 7
)

// ErrUnreadable refuses a request or an answer in any other shape.
var ErrUnreadable = errors.New("provider: unreadable on the socket")

// WriteRequest writes r, which must pass Check.
func WriteRequest(w io.Writer, r Request) error {
	if r.Check() != nil {
		return ErrInvalid
	}
	fields := []string{r.URL}
	if r.Op == Exchange {
		fields = append(fields, string(rune(r.Auth)), r.ClientID, r.Secret, r.Code, r.Verifier, r.Redirect)
	}
	var b bytes.Buffer
	b.WriteString(requestMagic)
	b.WriteByte(byte(r.Op))
	b.WriteByte(byte(len(fields))) // #nosec G115 -- one or exchangeFields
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
	op, count, rest := Op(rest[0]), int(rest[1]), rest[2:]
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
	req := Request{Op: op}
	switch {
	case op == Fetch && count == 1:
		req.URL = fields[0]
	case op == Exchange && count == exchangeFields && len(fields[1]) == 1:
		req.URL, req.Auth, req.ClientID, req.Secret = fields[0], Auth(fields[1][0]), fields[2], fields[3]
		req.Code, req.Verifier, req.Redirect = fields[4], fields[5], fields[6]
	default:
		return Request{}, ErrUnreadable
	}
	if req.Check() != nil {
		return Request{}, ErrInvalid
	}
	return req, nil
}

// bodyLimit is the most a body may hold for an operation's answer.
func bodyLimit(op Op) int {
	if op == Exchange {
		return MaxIDToken
	}
	return MaxDocument
}

// WriteAnswer writes one known status, with a body for OK only.
func WriteAnswer(w io.Writer, a Answer) error {
	if !a.Status.Known() || (a.Status == OK) != (len(a.Body) > 0) || len(a.Body) > MaxDocument {
		return ErrUnreadable
	}
	b := append([]byte(answerMagic), byte(a.Status))
	if a.Status == OK {
		b = binary.BigEndian.AppendUint32(b, uint32(len(a.Body))) // #nosec G115 -- at most MaxDocument, above
		b = append(b, a.Body...)
	}
	_, err := w.Write(b)
	return err
}

// ReadAnswer reads the helper's answer to an op request. A helper that says
// nothing is ErrUnavailable; an answer in any other shape, or with a body
// larger than the op takes, is ErrUnreadable.
func ReadAnswer(r io.Reader, op Op) (Answer, error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(maxAnswer)+1))
	if len(data) == 0 {
		return Answer{}, ErrUnavailable
	}
	rest, ok := bytes.CutPrefix(data, []byte(answerMagic))
	if err != nil || !ok || len(rest) < 1 || !Status(rest[0]).Known() {
		return Answer{}, ErrUnreadable
	}
	status, rest := Status(rest[0]), rest[1:]
	if status != OK {
		if len(rest) != 0 {
			return Answer{}, ErrUnreadable
		}
		return Answer{Status: status}, nil
	}
	if len(rest) < 4 {
		return Answer{}, ErrUnreadable
	}
	n := binary.BigEndian.Uint32(rest)
	rest = rest[4:]
	if n == 0 || int64(n) > int64(bodyLimit(op)) || int64(n) != int64(len(rest)) {
		return Answer{}, ErrUnreadable
	}
	return Answer{Status: OK, Body: rest}, nil
}
