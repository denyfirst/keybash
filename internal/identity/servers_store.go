package identity

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/rdpcert"
	"github.com/denyfirst/keybash/internal/targetguard"
	bolt "go.etcd.io/bbolt"
	"golang.org/x/crypto/ssh"
)

// Every server people connect to is a record here, managed on the Servers
// page (docs/adr/0005-web-managed-servers.md). An optional additive namespace
// like connections: a database stays as it was until the first server is
// added or moved in from the operator's server file. Nothing in a record is
// secret, but it decides where the gateway dials and whose sessions may use
// it, so it is sealed like a person's record and cannot be changed on disk
// without the instance key.
var serverBucket = []byte("servers-v1")

const maxServers = 256

var errDuplicate = errors.New("server already listed")

// webServer is one server: at one literal address, where its pinned key or
// exact certificate is the whole identity, or at a DNS name that resolves only
// to its pinned addresses and that its certificate also names. It is reachable
// only inside the target networks root set for the gateway, and only through
// its accounts (ADR 0010): none when an administrator adds it. A server moved
// in from the file keeps its ID; one removed on the page stays as a marker so
// the file never brings it back.
type webServer struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Protocol    string   `json:"protocol"`
	Address     string   `json:"address,omitempty"`
	Hostname    string   `json:"hostname,omitempty"`
	Pins        []string `json:"pins,omitempty"` // sorted, with Hostname
	Port        uint16   `json:"port"`
	HostKey     []byte   `json:"host_key,omitempty"`    // SSH: wire format, Ed25519 only
	Certificate []byte   `json:"certificate,omitempty"` // RDP: the pinned leaf, DER
	Unchecked   bool     `json:"unchecked,omitempty"`   // RDP at an address: pinned without the console check
	// System is the mark its cards show (systemNames), a label only: it
	// changes no target, identity or access.
	System string `json:"system,omitempty"`
	// Files is what an administrator allows of file transfer on an SSH
	// server (ADR 0011): "" (off, the default), "download" or "both".
	Files string `json:"files,omitempty"`
	// Folder is the folder it is in on the pages, "" for none (ADR 0017). It
	// changes no target, identity or access, and must be in the list.
	Folder string `json:"folder,omitempty"`
	// Access is an earlier version's access list, read only to be erased
	// (eraseRetired): a record is never written with one.
	Access   []string `json:"access,omitempty"`
	AddedBy  string   `json:"added_by,omitempty"` // empty when moved from the file
	Added    int64    `json:"added"`
	FromFile bool     `json:"from_file,omitempty"`
	Removed  bool     `json:"removed,omitempty"`
	Revision uint64   `json:"-"`
}

// systemNames are the marks web/systems.mjs draws (TestSystemNamesMatchTheMarks).
var systemNames = map[string]bool{"ubuntu": true, "debian": true, "fedora": true, "redhat": true, "rockylinux": true, "almalinux": true,
	"centos": true, "archlinux": true, "alpinelinux": true, "opensuse": true, "linuxmint": true, "kalilinux": true, "gentoo": true,
	"nixos": true, "raspberrypi": true, "freebsd": true, "apple": true, "linux": true, "windows": true, "server": true}

// serverName is a name people see, as the operator catalog accepts one.
func serverName(name string) bool { return label(name, 160, false) && strings.TrimSpace(name) == name }

// serverAddress reads a canonical literal address: no zone, no IPv4 written
// inside IPv6. The target guard refuses what no server can be.
func serverAddress(value string) (netip.Addr, bool) {
	addr, e := netip.ParseAddr(value)
	return addr, e == nil && addr.Zone() == "" && !addr.Is4In6() && addr.String() == value
}

// ed25519HostKey parses an SSH wire-format Ed25519 public key in its one
// canonical encoding.
func ed25519HostKey(wire []byte) (ssh.PublicKey, bool) {
	if len(wire) == 0 || len(wire) > 256 {
		return nil, false
	}
	key, e := ssh.ParsePublicKey(wire)
	return key, e == nil && key.Type() == ssh.KeyAlgoED25519 && bytes.Equal(key.Marshal(), wire)
}

// endpoints are where the server may be dialled.
func (w webServer) endpoints() []netip.AddrPort {
	var out []netip.AddrPort
	for _, value := range append([]string{w.Address}, w.Pins...) {
		if addr, ok := serverAddress(value); ok {
			out = append(out, netip.AddrPortFrom(addr, w.Port))
		}
	}
	return out
}

func (w webServer) valid() bool {
	if !validID(w.ID) || !serverName(w.Name) || w.Port == 0 || w.Added <= 0 || len(w.Access) > 256 || w.System != "" && !systemNames[w.System] || !validFilesSetting(w.Protocol, w.Files) ||
		w.FromFile != (w.AddedBy == "") || w.AddedBy != "" && !validID(w.AddedBy) || w.Removed && (!w.FromFile || len(w.Access) != 0) ||
		w.Folder != "" && (!validID(w.Folder) || w.Removed) {
		return false
	}
	if !increasing(w.Access) || slices.ContainsFunc(w.Access, func(id string) bool { return !validID(id) }) {
		return false
	}
	// One literal address, or a DNS name with its pinned addresses.
	if w.Hostname == "" {
		if _, ok := serverAddress(w.Address); !ok || len(w.Pins) != 0 {
			return false
		}
	} else if w.Address != "" || !targetguard.CanonicalHostname(w.Hostname) || len(w.Pins) == 0 || len(w.Pins) > 16 || !increasing(w.Pins) || len(w.endpoints()) != len(w.Pins) {
		return false
	}
	switch w.Protocol {
	case "ssh":
		_, ok := ed25519HostKey(w.HostKey)
		return ok && len(w.Certificate) == 0 && !w.Unchecked
	case "rdp":
		// Only an administrator's own choice leaves a server unchecked: never a
		// server from the file, and never one with a name to verify.
		if len(w.HostKey) != 0 || len(w.Certificate) == 0 || len(w.Certificate) > rdpcert.MaxCertificate || w.Unchecked && (w.FromFile || w.Hostname != "") {
			return false
		}
		cert, e := x509.ParseCertificate(w.Certificate)
		if e != nil {
			return false
		}
		// At a literal address the exact certificate is the identity; with a
		// DNS name the certificate must also name the server.
		if w.Hostname == "" {
			return rdpcert.Check(cert) == nil
		}
		return cert.VerifyHostname(w.Hostname) == nil
	}
	return false
}

// increasing: sorted, each value once.
func increasing(list []string) bool {
	for i := 1; i < len(list); i++ {
		if list[i-1] >= list[i] {
			return false
		}
	}
	return true
}

// identity is the pinned key or certificate a connection approves.
func (w webServer) identity() []byte {
	if w.Protocol == "rdp" {
		return w.Certificate
	}
	return w.HostKey
}

func (s *Store) server(tx *bolt.Tx, id string) (webServer, error) { return s.serverWith(tx, id, nil) }

// serverWith reads one server. Its folder must be in the folder list (ADR
// 0017): known is that list when the caller has read it already.
func (s *Store) serverWith(tx *bolt.Tx, id string, known *folderList) (webServer, error) {
	var w webServer
	if _, e := s.meta(tx); e != nil {
		return w, e
	}
	b := tx.Bucket(serverBucket)
	if !validID(id) || b == nil || b.Get([]byte(id)) == nil {
		return w, errMissing
	}
	plain, revision, e := s.unseal("server", id, id, b.Get([]byte(id)))
	if e != nil {
		return w, e
	}
	defer clear(plain)
	if decodeRecord(plain, &w, 64*1024) != nil || w.ID != id || !w.valid() {
		return webServer{}, errRefused
	}
	if w.Folder != "" {
		if known == nil {
			l, _, e := s.folders(tx)
			if e != nil {
				return webServer{}, errRefused
			}
			known = &l
		}
		if known.find(w.Folder) < 0 {
			return webServer{}, errRefused
		}
	}
	w.Revision = revision
	return w, nil
}

// saveServer seals w at its next revision.
func (s *Store) saveServer(tx *bolt.Tx, w webServer) error {
	if !w.valid() || len(w.Access) != 0 || w.Revision >= 1<<31 {
		return errRefused
	}
	// Its folder must be listed: a server that would not read back is never
	// written (ADR 0017).
	if w.Folder != "" {
		if l, _, e := s.folders(tx); e != nil || l.find(w.Folder) < 0 {
			return errRefused
		}
	}
	b, e := tx.CreateBucketIfNotExists(serverBucket)
	if e != nil {
		return errRefused
	}
	plain, e := json.Marshal(w)
	if e != nil {
		return errRefused
	}
	defer clear(plain)
	sealed, e := s.seal(tx, "server", w.ID, w.ID, w.Revision+1, plain)
	if e != nil {
		return errRefused
	}
	return b.Put([]byte(w.ID), sealed)
}

// servers is every record, the removed markers too.
func (s *Store) servers(tx *bolt.Tx) ([]webServer, error) {
	list := make([]webServer, 0)
	b := tx.Bucket(serverBucket)
	if b == nil {
		return list, nil
	}
	folders, _, e := s.folders(tx)
	if e != nil {
		return list, errRefused
	}
	e = b.ForEach(func(k, _ []byte) error {
		w, e := s.serverWith(tx, string(k), &folders)
		if e != nil || len(list) >= maxServers {
			return errRefused
		}
		list = append(list, w)
		return nil
	})
	return list, e
}

func (s *Store) listServers() ([]webServer, error) {
	var list []webServer
	e := s.view(func(tx *bolt.Tx) error { var e error; list, e = s.servers(tx); return e })
	return list, e
}

// changeServers runs one change by an administrator who is active when it
// commits, and keeps the reason fn refused with.
func (s *Store) changeServers(actor string, fn func(*bolt.Tx) error, notes ...activityEntry) error {
	return s.changeServersAct(act{actor: actor}, fn, notes...)
}

// changeServersAct is changeServers for a change that may be a waiting one
// being approved (ADR 0019): then fn must pass its gate, or nothing commits.
func (s *Store) changeServersAct(a act, fn func(*bolt.Tx) error, notes ...activityEntry) error {
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		if by, e := s.readAccount(tx, a.actor); e != nil || !activeAdmin(by) {
			return errRefused
		}
		if e := fn(tx); e != nil {
			return e
		}
		return s.taken(tx, a)
	})
}

// overlaps reports whether a listed server already answers at one of w's endpoints.
func overlaps(list []webServer, w webServer) bool {
	return slices.ContainsFunc(list, func(other webServer) bool {
		return !other.Removed && slices.ContainsFunc(other.endpoints(), func(at netip.AddrPort) bool { return slices.Contains(w.endpoints(), at) })
	})
}

// addServer stores a new SSH server at a literal address, with no accounts. A
// listed server at the same address and port is refused.
func (s *Store) addServer(actor, name, address string, port uint16, hostKey []byte, now time.Time, notes ...activityEntry) (string, error) {
	return s.addServerTo(actor, "", name, address, port, hostKey, now, notes...)
}

// addServerTo is addServer straight into a listed folder, or into none.
func (s *Store) addServerTo(actor, folder, name, address string, port uint16, hostKey []byte, now time.Time, notes ...activityEntry) (string, error) {
	return s.addWebServer(actor, webServer{Name: name, Protocol: "ssh", Address: address, Port: port, HostKey: bytes.Clone(hostKey), Folder: folder}, now, notes...)
}

// addRDPServer stores a new RDP server at a literal address, identified by its
// exact certificate, with no accounts. Unchecked records that the
// administrator chose not to compare it on the server's own screen.
func (s *Store) addRDPServer(actor, name, address string, port uint16, certificate []byte, unchecked bool, now time.Time, notes ...activityEntry) (string, error) {
	return s.addRDPServerTo(actor, "", name, address, port, certificate, unchecked, now, notes...)
}

// addRDPServerTo is addRDPServer straight into a listed folder, or into none.
func (s *Store) addRDPServerTo(actor, folder, name, address string, port uint16, certificate []byte, unchecked bool, now time.Time, notes ...activityEntry) (string, error) {
	return s.addWebServer(actor, webServer{Name: name, Protocol: "rdp", Address: address, Port: port, Certificate: bytes.Clone(certificate), Unchecked: unchecked, Folder: folder}, now, notes...)
}

func (s *Store) addWebServer(actor string, w webServer, now time.Time, notes ...activityEntry) (string, error) {
	id, e := randomID()
	if e != nil {
		return "", e
	}
	w.ID, w.AddedBy, w.Added = id, actor, now.Unix()
	if !w.valid() {
		return "", errRefused
	}
	e = s.changeServers(actor, func(tx *bolt.Tx) error {
		list, e := s.servers(tx)
		if e != nil || len(list) >= maxServers {
			return errRefused
		}
		if overlaps(list, w) {
			return errDuplicate
		}
		// Into a folder listed now, named in its entry as it is called now
		// (ADR 0017); errMissing: deleted since the page showed it.
		if w.Folder != "" {
			folders, _, e := s.folders(tx)
			if e != nil {
				return errRefused
			}
			at := folders.find(w.Folder)
			if at < 0 {
				return errMissing
			}
			noteDetail(notes, "folder", folders.Folders[at].Name)
		}
		for i := range notes {
			notes[i].Server, notes[i].ServerName = id, w.Name
		}
		return s.saveServer(tx, w)
	}, notes...)
	if e != nil {
		return "", e
	}
	return id, nil
}

// editServer changes one listed server; change refuses with a reason.
func (s *Store) editServer(actor, id string, change func(*bolt.Tx, *webServer) error, notes ...activityEntry) error {
	return s.editServerAct(act{actor: actor}, id, change, notes...)
}

func (s *Store) editServerAct(a act, id string, change func(*bolt.Tx, *webServer) error, notes ...activityEntry) error {
	return s.changeServersAct(a, func(tx *bolt.Tx) error {
		w, e := s.server(tx, id)
		if e != nil {
			return e
		}
		if w.Removed {
			return errMissing
		}
		if e = change(tx, &w); e != nil {
			return e
		}
		return s.saveServer(tx, w)
	}, notes...)
}

// markServer sets the mark a server's cards show; "" takes it away.
func (s *Store) markServer(actor, id, system string, notes ...activityEntry) error {
	if system != "" && !systemNames[system] {
		return errRefused
	}
	return s.editServer(actor, id, func(_ *bolt.Tx, w *webServer) error { w.System = system; return nil }, notes...)
}

func (s *Store) renameServer(actor, id, name string, notes ...activityEntry) error {
	if !serverName(name) {
		return errRefused
	}
	return s.editServer(actor, id, func(_ *bolt.Tx, w *webServer) error { w.Name = name; return nil }, notes...)
}

// repinServer replaces an SSH server's pinned host key. Sessions through its
// accounts end, and new ones are checked against the new key. A different
// key is a new identity, which waits for another administrator while Two
// administrators is on (ADR 0019).
func (s *Store) repinServer(actor, id string, hostKey []byte, notes ...activityEntry) error {
	return s.repinServerAct(act{actor: actor}, id, hostKey, notes...)
}

func (s *Store) repinServerAct(a act, id string, hostKey []byte, notes ...activityEntry) error {
	if _, ok := ed25519HostKey(hostKey); !ok {
		return errRefused
	}
	return s.editServerAct(a, id, func(tx *bolt.Tx, w *webServer) error {
		if w.Protocol != "ssh" {
			return errRefused
		}
		if !bytes.Equal(w.HostKey, hostKey) || a.change != "" {
			if e := s.gate(tx, a, change{Kind: "server-identity", Server: id, Identity: bytes.Clone(hostKey), WasIdentity: bytes.Clone(w.HostKey)}); e != nil {
				return e
			}
		}
		w.HostKey = bytes.Clone(hostKey)
		return nil
	}, notes...)
}

// repinCertificate replaces an RDP server's pinned certificate. Sessions
// through its accounts end, and new ones are checked against the new one.
// Checked on the console, the server is checked from then on; pinned without
// that check, a new certificate leaves it unchecked, and the same one leaves
// it as it was. A different certificate waits like a new host key.
func (s *Store) repinCertificate(actor, id string, certificate []byte, unchecked bool, notes ...activityEntry) error {
	return s.repinCertificateAct(act{actor: actor}, id, certificate, unchecked, notes...)
}

func (s *Store) repinCertificateAct(a act, id string, certificate []byte, unchecked bool, notes ...activityEntry) error {
	return s.editServerAct(a, id, func(tx *bolt.Tx, w *webServer) error {
		if w.Protocol != "rdp" {
			return errRefused
		}
		if !bytes.Equal(w.Certificate, certificate) || a.change != "" {
			c := change{Kind: "server-identity", Server: id, Identity: bytes.Clone(certificate), WasIdentity: bytes.Clone(w.Certificate), Unchecked: unchecked}
			if e := s.gate(tx, a, c); e != nil {
				return e
			}
		}
		w.Unchecked = unchecked && (w.Unchecked || !bytes.Equal(w.Certificate, certificate))
		w.Certificate = bytes.Clone(certificate)
		return nil
	}, notes...)
}

// moveServer puts a server at another literal address or port (ADR 0005),
// with the identity that answered there. If that identity is the one pinned,
// the server stays as it was, checked or not. A different one replaces it, and
// an RDP server is left unchecked only if the administrator chose that; that
// waits for another administrator while Two administrators is on. was is
// the identity the administrator's page compared against; if it changed
// meanwhile, nothing moves. No other listed server may answer at the new
// address. Sessions through its accounts end, as when its identity changes.
func (s *Store) moveServer(actor, id string, was []byte, address string, port uint16, identity []byte, unchecked bool, notes ...activityEntry) error {
	return s.moveServerAct(act{actor: actor}, id, was, address, port, identity, unchecked, notes...)
}

func (s *Store) moveServerAct(a act, id string, was []byte, address string, port uint16, identity []byte, unchecked bool, notes ...activityEntry) error {
	if _, ok := serverAddress(address); !ok || port == 0 {
		return errRefused
	}
	return s.editServerAct(a, id, func(tx *bolt.Tx, w *webServer) error {
		// Only a server at a literal address moves: one at a DNS name came
		// from the server file with the addresses its name was pinned to. A
		// waiting move compares the identity pinned now at its gate.
		if w.Hostname != "" || a.change == "" && !bytes.Equal(w.identity(), was) || unchecked && w.Protocol != "rdp" {
			return errRefused
		}
		if w.Address == address && w.Port == port {
			return errUnchanged
		}
		if !bytes.Equal(identity, was) || a.change != "" {
			c := change{Kind: "server-address", Server: id, Address: address, Port: port, Identity: bytes.Clone(identity), WasIdentity: bytes.Clone(w.identity()), Unchecked: unchecked}
			if e := s.gate(tx, a, c); e != nil {
				return e
			}
		}
		w.Address, w.Port = address, port
		if !bytes.Equal(identity, was) {
			if w.Protocol == "rdp" {
				w.Certificate, w.Unchecked = bytes.Clone(identity), unchecked
			} else {
				w.HostKey = bytes.Clone(identity)
			}
		}
		list, e := s.servers(tx)
		if e != nil {
			return errRefused
		}
		if overlaps(slices.DeleteFunc(list, func(other webServer) bool { return other.ID == id }), *w) {
			return errDuplicate
		}
		return nil
	}, notes...)
}

// listedServer reads one listed server, never a removed marker: errMissing
// when there is none.
func (s *Store) listedServer(id string) (webServer, error) {
	var w webServer
	missing := false
	e := s.view(func(tx *bolt.Tx) error {
		var e error
		w, e = s.server(tx, id)
		missing = e == errMissing || e == nil && w.Removed
		return e
	})
	switch {
	case missing:
		return webServer{}, errMissing
	case e != nil:
		return webServer{}, e
	}
	return w, nil
}

// deleteServer removes a server. One that came from the file stays as a
// removed marker, so the file does not bring it back at the next start.
func (s *Store) deleteServer(actor, id string, notes ...activityEntry) error {
	return s.changeServers(actor, func(tx *bolt.Tx) error {
		w, e := s.server(tx, id)
		if e != nil {
			return e
		}
		if w.Removed {
			return errMissing
		}
		// Its accounts go with it.
		if s.dropServerAccounts(tx, id) != nil {
			return errRefused
		}
		if !w.FromFile {
			return tx.Bucket(serverBucket).Delete([]byte(id))
		}
		// A removed marker keeps nothing of its place on the pages (ADR 0017).
		w.Removed, w.Access, w.Folder = true, nil, ""
		return s.saveServer(tx, w)
	}, notes...)
}

// importServers moves the servers in the operator's file into the list, once
// each, with the same ID and no accounts: an administrator gives it accounts
// on the Servers page. A server listed before, the removed markers included,
// is never imported again, and nothing is written when there is nothing new:
// a start then commits nothing.
func (s *Store) importServers(targets []RemoteTarget, now time.Time) error {
	if len(targets) == 0 {
		return nil
	}
	pending := false
	if s.view(func(tx *bolt.Tx) error {
		b := tx.Bucket(serverBucket)
		pending = b == nil || slices.ContainsFunc(targets, func(t RemoteTarget) bool { return b.Get([]byte(t.ID)) == nil })
		return nil
	}) != nil {
		return errRefused
	}
	if !pending {
		return nil
	}
	return s.update(func(tx *bolt.Tx) error {
		list, e := s.servers(tx)
		if e != nil {
			return errRefused
		}
		for _, t := range targets {
			if slices.ContainsFunc(list, func(w webServer) bool { return w.ID == t.ID }) {
				continue
			}
			w, ok := serverFromFile(t, now)
			if !ok || len(list) >= maxServers {
				return errRefused
			}
			if s.saveServer(tx, w) != nil {
				return errRefused
			}
			list = append(list, w)
		}
		return nil
	})
}

// serverFromFile is the record for a server from the operator's file.
func serverFromFile(t RemoteTarget, now time.Time) (webServer, bool) {
	if t.Target == nil {
		return webServer{}, false
	}
	snapshot := t.Target.Snapshot()
	w := webServer{ID: t.ID, Name: t.Name, Protocol: t.Protocol, Port: snapshot.Port, Added: now.Unix(), FromFile: true}
	if t.Target.Literal() {
		w.Address = snapshot.Hostname
	} else {
		w.Hostname, w.Pins = snapshot.Hostname, snapshot.Addresses
	}
	if t.Protocol == "rdp" {
		w.Certificate = bytes.Clone(t.Identity)
	} else {
		w.HostKey = bytes.Clone(t.Identity)
	}
	return w, w.valid()
}
