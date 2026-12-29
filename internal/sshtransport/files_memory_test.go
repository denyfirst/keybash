package sshtransport

import (
	"encoding/binary"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

type memoryFile struct {
	data     []byte
	mode     uint32
	uid, gid uint32
}

// memorySFTP is a small SFTP version 3 server over a map, with OpenSSH's rules
// for what the worker uses: a rename never replaces, except by the extension
// posix-rename; a new file's mode is what OPEN asks for (0666 when it asks for
// nothing) less the umask 022; only root gives a file away, and anybody else
// chooses among their own groups.
type memorySFTP struct {
	mu       sync.Mutex
	files    map[string]*memoryFile
	before   func(kind byte) // runs before each request is served, on its own
	uid, gid uint32          // the account's
	groups   []uint32        // its other groups
	posix    bool            // posix-rename is offered
	refuse   map[byte]int    // the status that kinds of request get, not served
}

const (
	sftpOpen, sftpClose, sftpRead, sftpWrite byte = 3, 4, 5, 6
	sftpLstat, sftpFstat, sftpFsetstat       byte = 7, 8, 10
	sftpRemove, sftpStat, sftpRename         byte = 13, 17, 18
	sftpExtended                             byte = 200
	sftpStatusReply, sftpHandleReply         byte = 101, 102
	sftpDataReply, sftpAttrsReply            byte = 103, 105
	sftpOK, sftpEOF, sftpMissing             int  = 0, 1, 2
	sftpDenied, sftpFailure, sftpUnsupported int  = 3, 4, 8
)

// list is every file, its mode and what it holds, in order.
func (m *memorySFTP) list() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	names := make([]string, 0, len(m.files))
	for name, f := range m.files {
		names = append(names, fmt.Sprintf("%s %#o %q", name, f.mode, f.data))
	}
	slices.Sort(names)
	return strings.Join(names, "; ")
}

func (m *memorySFTP) serve(channel ssh.Channel) {
	handles, opened := map[string]*memoryFile{}, 0
	for {
		var head [4]byte
		if _, err := io.ReadFull(channel, head[:]); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint32(head[:]))
		if _, err := io.ReadFull(channel, body); err != nil {
			return
		}
		kind, body := body[0], body[1:]
		answer := func(kind byte, fields ...any) {
			out := []byte{kind}
			for _, field := range fields {
				switch v := field.(type) {
				case int:
					out = binary.BigEndian.AppendUint32(out, uint32(v)) // #nosec G115 -- small numbers of a test
				case uint32:
					out = binary.BigEndian.AppendUint32(out, v)
				case uint64:
					out = binary.BigEndian.AppendUint64(out, v)
				case string:
					out = append(binary.BigEndian.AppendUint32(out, uint32(len(v))), v...) // #nosec G115 -- as above
				}
			}
			_, _ = channel.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(out))), out...)) // #nosec G115 -- as above
		}
		if kind == 1 { // INIT
			if m.posix {
				answer(2, 3, "posix-rename@openssh.com", "1")
			} else {
				answer(2, 3)
			}
			continue
		}
		if m.before != nil {
			m.before(kind)
		}
		number := func() uint32 { v := binary.BigEndian.Uint32(body); body = body[4:]; return v }
		id := number()
		text := func() string { n := number(); v := string(body[:n]); body = body[n:]; return v }
		status := func(code int) { answer(sftpStatusReply, id, code, "", "") }
		attrs := func(f *memoryFile) {
			if f == nil {
				status(sftpMissing)
				return
			}
			answer(sftpAttrsReply, id, 1|2|4, uint64(len(f.data)), f.uid, f.gid, 0100000|f.mode) // size, owner and permissions
		}
		if code := m.refuse[kind]; code != 0 {
			status(code)
			continue
		}
		m.mu.Lock()
		switch kind {
		case sftpLstat, sftpStat:
			attrs(m.files[text()])
		case sftpFstat:
			attrs(handles[text()])
		case sftpFsetstat:
			f, flags := handles[text()], number()
			code := sftpOK
			if flags&2 != 0 {
				uid, gid := number(), number()
				if m.uid != 0 && (uid != f.uid || f.uid != m.uid || gid != m.gid && !slices.Contains(m.groups, gid)) {
					code = sftpDenied
				} else {
					f.uid, f.gid = uid, gid
				}
			}
			if flags&4 != 0 {
				if mode := number(); m.uid != 0 && f.uid != m.uid {
					code = sftpDenied
				} else {
					f.mode = mode & 07777
				}
			}
			status(code)
		case sftpOpen:
			name := text()
			flags, wanted := number(), number()
			f := m.files[name]
			if flags&8 != 0 { // CREAT
				mode := uint32(0666)
				if wanted&4 != 0 {
					mode = number()
				}
				f = &memoryFile{mode: mode &^ 022, uid: m.uid, gid: m.gid}
				m.files[name] = f
			}
			if f == nil {
				status(sftpMissing)
				break
			}
			opened++
			handle := fmt.Sprint("h", opened)
			handles[handle] = f
			answer(sftpHandleReply, id, handle)
		case sftpWrite:
			f := handles[text()]
			at := int(binary.BigEndian.Uint64(body)) // #nosec G115 -- as above
			body = body[8:]
			data := text()
			if need := at + len(data); need > len(f.data) {
				f.data = append(f.data, make([]byte, need-len(f.data))...)
			}
			copy(f.data[at:], data)
			status(sftpOK)
		case sftpRead:
			f := handles[text()]
			at := int(binary.BigEndian.Uint64(body)) // #nosec G115 -- as above
			body = body[8:]
			if n := int(number()); at < len(f.data) {
				answer(sftpDataReply, id, string(f.data[at:min(at+n, len(f.data))]))
			} else {
				status(sftpEOF)
			}
		case sftpClose:
			delete(handles, text())
			status(sftpOK)
		case sftpRemove:
			if name := text(); m.files[name] == nil {
				status(sftpMissing)
			} else {
				delete(m.files, name)
				status(sftpOK)
			}
		case sftpRename, sftpExtended:
			if kind == sftpExtended && (text() != "posix-rename@openssh.com" || !m.posix) {
				status(sftpUnsupported)
				break
			}
			from, to := text(), text()
			switch {
			case m.files[from] == nil:
				status(sftpMissing)
			case m.files[to] != nil && kind == sftpRename:
				status(sftpFailure)
			default:
				m.files[to] = m.files[from]
				delete(m.files, from)
				status(sftpOK)
			}
		default:
			status(sftpUnsupported)
		}
		m.mu.Unlock()
	}
}
