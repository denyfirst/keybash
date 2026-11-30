package updates

import (
	"bytes"
	"encoding/binary"
	"io"

	"github.com/denyfirst/keybash/internal/sshsig"
)

// The checker's answer on its socket: a fixed first line, one status byte,
// and for a fetched list the list and its signature, each after its length
// as four big-endian bytes. Nothing follows. The gateway reads at most
// maxAnswer bytes, and believes none of them until the signature verifies.
const answerMagic = "keybash-release-list 1\n"

const maxAnswer = len(answerMagic) + 1 + 4 + MaxSums + 4 + sshsig.MaxArmored

// Status is how the checker's fetch ended.
type Status byte

const (
	Fetched     Status = 'F' // the list and its signature follow
	Unreachable Status = 'U' // GitHub could not be reached, or answered unlike itself
	NoName      Status = 'N' // github.com could not be resolved
	NoRelease   Status = 'R' // no release is published yet
	TooLarge    Status = 'L' // a file was larger than a release's
)

// WriteAnswer writes the checker's answer. Files are written only with
// Fetched, and only within their bounds.
func WriteAnswer(w io.Writer, status Status, sums, sig []byte) error {
	var b bytes.Buffer
	b.WriteString(answerMagic)
	b.WriteByte(byte(status))
	switch status {
	case Fetched:
		if len(sums) == 0 || len(sums) > MaxSums || len(sig) == 0 || len(sig) > sshsig.MaxArmored {
			return ErrUnreadable
		}
		for _, field := range [][]byte{sums, sig} {
			var n [4]byte
			binary.BigEndian.PutUint32(n[:], uint32(len(field))) // #nosec G115 -- bounded by MaxSums and MaxArmored above
			b.Write(n[:])
			b.Write(field)
		}
	case Unreachable, NoName, NoRelease, TooLarge:
	default:
		return ErrUnreadable
	}
	_, err := w.Write(b.Bytes())
	return err
}

// ReadAnswer reads the checker's answer. A checker that says nothing is
// ErrUnavailable; an answer in any other shape is ErrUnreadable.
func ReadAnswer(r io.Reader) (sums, sig []byte, err error) {
	data, err := io.ReadAll(io.LimitReader(r, int64(maxAnswer)+1))
	if len(data) == 0 {
		return nil, nil, ErrUnavailable
	}
	if err != nil || len(data) > maxAnswer {
		return nil, nil, ErrUnreadable
	}
	rest, ok := bytes.CutPrefix(data, []byte(answerMagic))
	if !ok || len(rest) == 0 {
		return nil, nil, ErrUnreadable
	}
	status, rest := Status(rest[0]), rest[1:]
	switch status {
	case Fetched:
	case Unreachable:
		err = ErrUnreachable
	case NoName:
		err = ErrNoName
	case NoRelease:
		err = ErrNoRelease
	case TooLarge:
		err = ErrUnreadable
	default:
		return nil, nil, ErrUnreadable
	}
	if err != nil {
		if len(rest) != 0 {
			return nil, nil, ErrUnreadable
		}
		return nil, nil, err
	}
	sums, rest, ok = field(rest, MaxSums)
	if !ok {
		return nil, nil, ErrUnreadable
	}
	sig, rest, ok = field(rest, sshsig.MaxArmored)
	if !ok || len(rest) != 0 {
		return nil, nil, ErrUnreadable
	}
	return sums, sig, nil
}

// field takes one length-prefixed field, at least a byte and at most limit,
// refusing a length longer than what is left.
func field(b []byte, limit int) ([]byte, []byte, bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(b)
	b = b[4:]
	if n == 0 || uint64(n) > uint64(limit) || uint64(n) > uint64(len(b)) {
		return nil, nil, false
	}
	return b[:n], b[n:], true
}
