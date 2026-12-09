package identity

import (
	"bytes"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/denyfirst/keybash/internal/rdpcert"
	"github.com/denyfirst/keybash/internal/targetguard"
	"golang.org/x/crypto/ssh"
)

const (
	serverAttempts = 20 // server changes and scans per administrator and minute
	scanAttempts   = 10 // identity scans per administrator and minute
	maxScans       = 2  // scans running at once in the whole gateway
	// uncheckedPrint stands in an RDP server's fingerprint field when an
	// administrator adds or accepts it without the console check. It is never
	// a fingerprint, so neither can be taken for the other.
	uncheckedPrint = "unchecked"
)

// TargetNetworks names the networks root lets the gateway reach (its unit's
// --target-networks, which the kernel enforces as well) and the protected
// networks it must never reach. Administrators add servers from the web only
// inside the first and outside the second; without this option, nowhere.
func TargetNetworks(networks, protected []netip.Prefix) Option {
	return func(l *Lab) error {
		checked, e := targetguard.ParseNetworks(targetguard.JoinNetworks(networks), protected)
		if e != nil || len(protected) > 64 || l.networks != nil {
			return errRefused
		}
		for _, prefix := range protected {
			if !prefix.IsValid() || prefix.Masked() != prefix || prefix.Addr().Is4In6() {
				return errRefused
			}
		}
		l.networks, l.protected = checked, slices.Clone(protected)
		return nil
	}
}

// guardedTarget is the target guard's approval of one literal endpoint inside
// the target networks, or false.
func guardedTarget(endpoint netip.AddrPort, networks, protected []netip.Prefix) (*targetguard.NamedTarget, bool) {
	if !targetguard.Within(networks, endpoint.Addr()) {
		return nil, false
	}
	policy, e := targetguard.New([]netip.AddrPort{endpoint}, protected)
	if e != nil {
		return nil, false
	}
	target, e := targetguard.NewAddressTarget(policy, endpoint.Addr(), endpoint.Port())
	return target, e == nil
}

// listedLocked reports whether a reachable server already answers at endpoint.
func (l *Lab) listedLocked(endpoint netip.AddrPort) bool {
	for _, t := range l.remote.targets {
		snapshot := t.Target.Snapshot()
		if snapshot.Port == endpoint.Port() && slices.Contains(snapshot.Addresses, endpoint.Addr().String()) {
			return true
		}
	}
	return false
}

// webTargetLocked makes a listed server dialable: every address inside the
// target networks and outside every address the guard refuses, and a worker
// for its protocol. Otherwise it stays listed and nobody can reach it.
func (l *Lab) webTargetLocked(w webServer) (RemoteTarget, bool) {
	if w.Removed || w.Protocol == "ssh" && l.remote.ssh == nil || w.Protocol == "rdp" && l.remote.rdp == nil {
		return RemoteTarget{}, false
	}
	var target *targetguard.NamedTarget
	endpoints := w.endpoints()
	if w.Hostname == "" {
		var ok bool
		if target, ok = guardedTarget(endpoints[0], l.remote.networks, l.remote.protected); !ok {
			return RemoteTarget{}, false
		}
	} else {
		pins := make([]netip.Addr, 0, len(endpoints))
		for _, at := range endpoints {
			if !targetguard.Within(l.remote.networks, at.Addr()) {
				return RemoteTarget{}, false
			}
			pins = append(pins, at.Addr())
		}
		policy, e := targetguard.New(endpoints, l.remote.protected)
		if e != nil {
			return RemoteTarget{}, false
		}
		if target, e = targetguard.NewNamedTarget(policy, w.Hostname, w.Port, pins); e != nil {
			return RemoteTarget{}, false
		}
	}
	return RemoteTarget{ID: w.ID, Name: w.Name, Protocol: w.Protocol, Target: target, Identity: bytes.Clone(w.identity())}, true
}

// reloadServersLocked rebuilds the reachable servers and who may use each
// account from the store, then ends every lease whose person may no longer
// use its account or whose server's identity changed since it was granted. A
// store whose servers or accounts cannot be read leaves none.
func (l *Lab) reloadServersLocked() error {
	list, e := l.store.listServers()
	accounts, ae := l.store.listServerAccounts()
	if e != nil || ae != nil {
		list, accounts = nil, nil
		if e == nil {
			e = ae
		}
	}
	targets, unchecked, infos := make(map[string]RemoteTarget), make(map[string]bool), make(map[string]accountInfo)
	listed := make(map[string]webServer, len(list))
	for _, w := range list {
		if w.Removed {
			continue
		}
		listed[w.ID] = w
		if t, ok := l.webTargetLocked(w); ok {
			targets[w.ID] = t
			if w.Unchecked {
				unchecked[w.ID] = true
			}
		}
	}
	var untilFirst int64
	// A folder's name goes on its servers' cards (ADR 0017); a list that does
	// not read names none.
	folders, _ := l.store.listFolders()
	for _, a := range accounts {
		people := make(map[string]accessTerm, len(a.People))
		for _, person := range a.People {
			people[person] = a.term(person)
		}
		needsApproval := make(map[string]bool, len(a.NeedsApproval))
		for _, person := range a.NeedsApproval {
			needsApproval[person] = true
		}
		for _, t := range a.Terms {
			for _, at := range []int64{t.Until, t.Open} {
				if at != 0 && (untilFirst == 0 || at < untilFirst) {
					untilFirst = at
				}
			}
		}
		// One entry per link, by its ID (ADR 0018): what a person opens on
		// each server the account is on. The links share the people, read
		// only.
		for _, link := range a.Links {
			w, ok := listed[link.Server]
			if !ok {
				continue
			}
			folder := ""
			if at := folders.find(w.Folder); w.Folder != "" && at >= 0 {
				folder = folders.Folders[at].Name
			}
			infos[link.ID] = accountInfo{account: a.ID, server: w.ID, name: w.Name, protocol: w.Protocol, system: w.System, files: w.Files, folder: folder,
				username: a.Current.Username, kind: a.Current.Kind, people: people, needsApproval: needsApproval, approvers: a.Approvers, longest: a.longest(), reaches: len(a.Links)}
		}
	}
	l.remote.targets, l.remote.unchecked, l.remote.accounts, l.remote.untilFirst = targets, unchecked, infos, untilFirst
	for id := range l.remote.seen {
		if _, listed := targets[id]; !listed {
			delete(l.remote.seen, id)
		}
	}
	l.cutLeasesLocked()
	if re := l.reloadRequestsLocked(); e == nil {
		e = re
	}
	return e
}

// serverView is one row of the Servers page: never a credential.
type serverView struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Protocol    string   `json:"protocol"`
	Hostname    string   `json:"hostname"`
	Port        uint16   `json:"port"`
	Addresses   []string `json:"addresses"`
	Fingerprint string   `json:"fingerprint"`
	Available   bool     `json:"available"`
	Certificate string   `json:"certificate,omitempty"` // RDP: see certificateStateLocked
	Expires     int64    `json:"expires,omitempty"`     // RDP: when the pinned certificate ends
	Unchecked   bool     `json:"unchecked,omitempty"`   // RDP: pinned without the console check
	System      string   `json:"system,omitempty"`      // the mark its cards show
	Files       string   `json:"files,omitempty"`       // SSH: what it allows of file transfer, absent when off
	Folder      string   `json:"folder,omitempty"`      // the folder it is in on the pages (ADR 0017), absent when none
	AddedBy     string   `json:"added_by,omitempty"`    // empty when it came from the server file
	Added       int64    `json:"added"`
	// Accounts are the IDs of the accounts on it, in name order. Each is in
	// the list's own Accounts once, however many servers it is on (ADR 0018),
	// so the list grows by the accounts and not by every server they are on.
	Accounts []string `json:"accounts"`
}
type serversView struct {
	Networks []string     `json:"networks"`
	Adding   bool         `json:"adding"` // the viewer administers, this installation serves a protocol and names target networks
	SSH      bool         `json:"ssh"`    // this installation serves SSH
	RDP      bool         `json:"rdp"`    // this installation serves RDP
	Servers  []serverView `json:"servers"`
	Folders  []folderView `json:"folders"` // in name order (ADR 0017)
	// Accounts are every account, once each, as an administrator or auditor
	// may see them (ADR 0010), with who is on each and the servers it is on:
	// never a secret. They are in name order.
	Accounts []accountView     `json:"accounts"`
	Names    map[string]string `json:"names"` // username of everyone on an account, and of whoever added a server or set an account
}

// serversViewLocked is what an administrator manages and an auditor reads.
func (l *Lab) serversViewLocked(admin bool) (serversView, error) {
	list, e := l.store.listServers()
	if e != nil {
		return serversView{}, e
	}
	accounts, e := l.store.listAccounts(l.now())
	if e != nil {
		return serversView{}, e
	}
	accountList, e := l.store.listServerAccounts()
	if e != nil {
		return serversView{}, e
	}
	view := serversView{Networks: make([]string, 0, len(l.remote.networks)), SSH: l.remote.ssh != nil, RDP: l.remote.rdp != nil,
		Servers: make([]serverView, 0, len(list)), Accounts: make([]accountView, 0, len(accountList)), Names: make(map[string]string)}
	view.Adding = admin && (view.SSH || view.RDP) && len(l.remote.networks) > 0
	for _, network := range l.remote.networks {
		view.Networks = append(view.Networks, network.String())
	}
	// Accounts in name order, ignoring case, then by ID: the list's, and each
	// server's.
	slices.SortFunc(accountList, func(a, b serverAccount) int {
		if order := strings.Compare(strings.ToLower(a.Current.Username), strings.ToLower(b.Current.Username)); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
	named := func(id string) {
		if i := slices.IndexFunc(accounts, func(a accountSummary) bool { return a.ID == id }); i >= 0 {
			view.Names[id] = accounts[i].Username
		}
	}
	for _, w := range list {
		if w.Removed {
			continue
		}
		_, reachable := l.remote.targets[w.ID]
		row := serverView{ID: w.ID, Name: w.Name, Protocol: w.Protocol, Hostname: w.Hostname, Port: w.Port, Addresses: slices.Clone(w.Pins),
			Fingerprint: identityFingerprint(RemoteTarget{Protocol: w.Protocol, Identity: w.identity()}), Available: reachable && usableTarget(l.remote.targets[w.ID], l.now()),
			Unchecked: w.Unchecked, System: w.System, Files: w.Files, Folder: w.Folder, Accounts: make([]string, 0), AddedBy: w.AddedBy, Added: w.Added}
		row.Certificate, row.Expires = l.certificateStateLocked(w)
		if w.Hostname == "" {
			row.Hostname, row.Addresses = w.Address, []string{w.Address}
		}
		named(w.AddedBy)
		for _, a := range accountList {
			if _, _, on := a.linkOn(w.ID); on {
				row.Accounts = append(row.Accounts, a.ID)
			}
		}
		view.Servers = append(view.Servers, row)
	}
	// Every account is on a listed server: a link to a removed one does not
	// read (serverAccount.valid).
	for _, a := range accountList {
		view.Accounts = append(view.Accounts, a.view())
		for _, id := range slices.Concat(a.People, a.Approvers, []string{a.SetBy}) {
			named(id)
		}
	}
	slices.SortFunc(view.Servers, func(a, b serverView) int {
		if order := strings.Compare(a.Name, b.Name); order != 0 {
			return order
		}
		return strings.Compare(a.ID, b.ID)
	})
	folders, e := l.store.listFolders()
	if e != nil {
		return serversView{}, e
	}
	view.Folders = make([]folderView, 0, len(folders.Folders))
	for _, f := range folders.sorted() {
		view.Folders = append(view.Folders, folderView{ID: f.ID, Name: f.Name})
	}
	return view, nil
}

// folderView is one folder on the Servers page (ADR 0017).
type folderView struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func serverPort(value string) (uint16, bool) {
	n, e := strconv.ParseUint(value, 10, 16)
	return uint16(n), e == nil && n > 0 && strconv.FormatUint(n, 10) == value // #nosec G115 -- ParseUint's bit size 16 bounds n.
}

// serverProtocol reports a protocol a server on the page can use.
func serverProtocol(value string) bool { return value == "ssh" || value == "rdp" }

// newServerLocked checks where an administrator asks to add a server: a
// literal address and port, an installation that serves the protocol, inside
// the target networks and admitted by the guard, where no reachable server
// already answers. It returns the guarded target a scan dials, or the status
// to refuse with.
func (l *Lab) newServerLocked(protocol, address, port string) (*targetguard.NamedTarget, netip.AddrPort, int) {
	addr, addressOK := serverAddress(address)
	number, portOK := serverPort(port)
	endpoint := netip.AddrPortFrom(addr, number)
	if !addressOK || !portOK || !serverProtocol(protocol) {
		return nil, endpoint, 400
	}
	if protocol == "ssh" && l.remote.ssh == nil || protocol == "rdp" && l.remote.rdp == nil {
		return nil, endpoint, 409
	}
	target, ok := guardedTarget(endpoint, l.remote.networks, l.remote.protected)
	if !ok {
		return nil, endpoint, 403
	}
	if l.listedLocked(endpoint) {
		return nil, endpoint, 409
	}
	return target, endpoint, 0
}

// moveTargetLocked checks where an administrator asks to move a listed server
// (ADR 0005). Only a server at a literal address can move, and only to a new
// address or port that newServerLocked would take for a new server of its
// kind. It returns the server as it is now, the guarded target a scan dials
// and the new endpoint, or the status to refuse with.
func (l *Lab) moveTargetLocked(id, address, port string) (webServer, *targetguard.NamedTarget, netip.AddrPort, int) {
	w, e := l.store.listedServer(id)
	switch {
	case errors.Is(e, errMissing):
		return w, nil, netip.AddrPort{}, 404
	case e != nil:
		return w, nil, netip.AddrPort{}, 503
	case w.Hostname != "":
		// A server at a DNS name came from the server file with its pinned
		// addresses: only one at a literal address moves.
		return w, nil, netip.AddrPort{}, 400
	}
	target, endpoint, refused := l.newServerLocked(w.Protocol, address, port)
	if endpoint == w.endpoints()[0] {
		refused = 400 // nowhere new
	}
	return w, target, endpoint, refused
}

// scanningLocked runs read with l.mu released, at most maxScans at once for the
// whole gateway, and returns with it held again: 0, or the status to refuse with.
func (l *Lab) scanningLocked(ctx context.Context, id [32]byte, s *session, read func()) int {
	if !l.attemptLocked("scan:"+s.username, scanAttempts) || l.remote.scans >= maxScans {
		return 429
	}
	l.remote.scans++
	l.mu.Unlock()
	read()
	l.mu.Lock()
	l.remote.scans--
	if l.closed || l.readyLocked(id, true) != s || ctx.Err() != nil {
		return 401
	}
	return 0
}

// scanLocked reads target's host key: the key, or the status to refuse with.
func (l *Lab) scanLocked(ctx context.Context, id [32]byte, s *session, target *targetguard.NamedTarget) (ssh.PublicKey, int) {
	var key ssh.PublicKey
	var e error
	scan := l.remote.scan
	if refused := l.scanningLocked(ctx, id, s, func() { key, e = scan(ctx, target) }); refused != 0 {
		return nil, refused
	}
	if e != nil || key == nil {
		return nil, 502
	}
	if _, ok := ed25519HostKey(key.Marshal()); !ok {
		return nil, 502
	}
	return key, 0
}

// scanCertificateLocked reads target's RDP certificate: the certificate, or the
// status to refuse with: 502 when nothing answered, 422 when an RDP server
// answered but cannot be used (it does not require NLA, or its handshake failed).
func (l *Lab) scanCertificateLocked(ctx context.Context, id [32]byte, s *session, target *targetguard.NamedTarget) (*x509.Certificate, int) {
	var cert *x509.Certificate
	var e error
	scan := l.remote.scanRDP
	if refused := l.scanningLocked(ctx, id, s, func() { cert, e = scan(ctx, target) }); refused != 0 {
		return nil, refused
	}
	switch {
	case errors.Is(e, rdpcert.ErrNegotiation), errors.Is(e, rdpcert.ErrIdentity):
		return nil, 422
	case e != nil || cert == nil:
		return nil, 502
	}
	return cert, 0
}

// serversHTTP is the Servers page's API, for a ready administrator only.
// Listing needs the ready session; every change and every scan also needs a
// factor proved within freshProof, as on the Users page. A scan dials only
// inside the target networks, through the target guard, and stops at the
// host key or the certificate. Adding or re-pinning scans again and stores what
// the server shows only if it is what the administrator compared. For RDP a
// scan never returns the fingerprint: the administrator brings it from the
// server's own console, so a change cannot be accepted without looking there.
// Returns with l.mu released.
func (l *Lab) serversHTTP(w http.ResponseWriter, r *http.Request, id [32]byte, s *session) {
	status, waiting := 204, ""
	var result any
	defer func() {
		l.mu.Unlock()
		switch {
		case waiting != "":
			waitingReply(w, waiting)
		case result != nil:
			jsonReply(w, result)
		case status == 204:
			w.WriteHeader(204)
		case status == 429:
			identityError(w, errLimited)
		default:
			refuse(w, status)
		}
	}()
	// An auditor reads the list; only an administrator changes it.
	role := l.roleLocked(s)
	if l.remote == nil || role != roleAdmin && (role != roleAuditor || r.URL.Path != "/api/servers" || r.Method != "GET") {
		status = 403
		return
	}
	if r.URL.Path == "/api/servers" && r.Method == "GET" {
		view, e := l.serversViewLocked(role == roleAdmin)
		if e != nil {
			status = 503
			return
		}
		result = view
		return
	}
	// "/api/servers" adds, "/api/servers/scan" reads a new server's identity;
	// "/api/servers/{id}" and "/api/servers/{id}/{action}" change one;
	// "/api/servers/{id}/accounts" adds an account to it, and
	// "/api/servers/{id}/accounts/{account}" with an optional "/{action}"
	// changes an account on it; without an action, DELETE takes it off.
	var server, account, action, folder string
	if rest, isAccounts := strings.CutPrefix(r.URL.Path, "/api/accounts"); isAccounts {
		// Accounts across servers (ADR 0018): "/api/accounts" makes one on
		// the servers named, "/api/accounts/{id}/servers" puts one on more,
		// and "/api/accounts/{id}" with an optional "/{action}" changes one
		// wherever it is; without an action, DELETE removes it from every
		// server.
		parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
		switch {
		case rest == "" && r.Method == "POST":
			action = "accounts-new"
		case !strings.HasPrefix(rest, "/") || len(parts) > 2 || !validID(parts[0]):
			status = 404
			return
		case len(parts) == 1:
			account, action = parts[0], "account"
		default:
			account, action = parts[0], "account-"+parts[1]
		}
	} else if rest := strings.TrimPrefix(r.URL.Path, "/api/servers"); rest == "" || rest == "/scan" {
		action = strings.TrimPrefix(rest, "/")
		if r.Method != "POST" {
			status = 404
			return
		}
	} else if f, isFolder := strings.CutPrefix(rest, "/folders"); isFolder {
		// Folders (ADR 0017): "/api/servers/folders" makes one, and
		// "/api/servers/folders/{id}" renames or removes it.
		switch {
		case f == "" && r.Method == "POST":
			action = "folder-new"
		case strings.HasPrefix(f, "/") && validID(f[1:]) && (r.Method == "POST" || r.Method == "DELETE"):
			folder, action = f[1:], "folder-change"
		default:
			status = 404
			return
		}
	} else {
		parts := strings.Split(strings.TrimPrefix(rest, "/"), "/")
		if !strings.HasPrefix(rest, "/") || len(parts) > 4 || !validID(parts[0]) || len(parts) > 2 && (parts[1] != "accounts" || !validID(parts[2])) {
			status = 404
			return
		}
		server = parts[0]
		switch len(parts) {
		case 2:
			action = parts[1]
		case 3:
			account, action = parts[2], "account"
		case 4:
			account, action = parts[2], "account-"+parts[3]
		}
	}
	if l.readyLocked(id, true) != s {
		status = http.StatusPreconditionRequired
		return
	}
	if !l.attemptLocked("servers:"+s.username, serverAttempts) {
		status = 429
		return
	}
	s.last = l.now()
	actor := s.owner
	type identity struct {
		Fingerprint string `json:"fingerprint"`
		Algorithm   string `json:"algorithm"`
	}
	// rescan reads the current host key of a reachable SSH server.
	rescan := func() (ssh.PublicKey, int) {
		t, ok := l.remote.targets[server]
		if !ok || t.Protocol != "ssh" {
			return nil, 404
		}
		return l.scanLocked(r.Context(), id, s, t.Target)
	}
	// reread reads the current certificate of a reachable RDP server, and
	// remembers what it showed.
	listed, isRDP := l.remote.targets[server]
	isRDP = isRDP && listed.Protocol == "rdp"
	reread := func() (*x509.Certificate, int) {
		cert, refused := l.scanCertificateLocked(r.Context(), id, s, listed.Target)
		if refused == 0 {
			l.noteCertificateLocked(server, cert)
		}
		return cert, refused
	}
	var e error
	var moved *x509.Certificate // an RDP server's certificate at the address it moved to
	switch {
	case server == "" && action == "scan":
		fields, ok := readFields(w, r, 1024, "protocol", "address", "port")
		if !ok {
			status = 400
			return
		}
		target, _, refused := l.newServerLocked(fields["protocol"], fields["address"], fields["port"])
		if refused != 0 {
			status = refused
			return
		}
		if fields["protocol"] == "rdp" {
			cert, refused := l.scanCertificateLocked(r.Context(), id, s, target)
			if refused != 0 {
				status = refused
				return
			}
			if !usableLeaf(cert, target, l.now()) {
				status = 422
				return
			}
			result = struct {
				Expires int64 `json:"expires"`
			}{cert.NotAfter.Unix()}
			return
		}
		key, refused := l.scanLocked(r.Context(), id, s, target)
		if refused != 0 {
			status = refused
			return
		}
		result = identity{ssh.FingerprintSHA256(key), key.Type()}
		return
	case action == "address-scan" && r.Method == "POST":
		// A listed server read at the address it is to move to (ADR 0005):
		// whether the identity pinned now answers there. As anywhere, an RDP
		// server's fingerprint is never said.
		fields, ok := readFields(w, r, 1024, "address", "port")
		if !ok {
			status = 400
			return
		}
		was, target, _, refused := l.moveTargetLocked(server, fields["address"], fields["port"])
		if refused != 0 {
			status = refused
			return
		}
		if was.Protocol == "rdp" {
			cert, refused := l.scanCertificateLocked(r.Context(), id, s, target)
			if refused != 0 {
				status = refused
				return
			}
			if !usableLeaf(cert, target, l.now()) {
				status = 422
				return
			}
			result = struct {
				Expires int64 `json:"expires"`
				Same    bool  `json:"same"`
			}{cert.NotAfter.Unix(), bytes.Equal(cert.Raw, was.Certificate)}
			return
		}
		key, refused := l.scanLocked(r.Context(), id, s, target)
		if refused != 0 {
			status = refused
			return
		}
		result = struct {
			identity
			Same bool `json:"same"`
		}{identity{ssh.FingerprintSHA256(key), key.Type()}, bytes.Equal(key.Marshal(), was.HostKey)}
		return
	case server == "" && action == "":
		// folder, when not empty, puts the new server straight into that listed
		// folder, in the same transaction and entry (ADR 0017).
		fields, ok := readFields(w, r, 2048, "protocol", "name", "address", "port", "fingerprint", "folder")
		unchecked := fields["protocol"] == "rdp" && fields["fingerprint"] == uncheckedPrint
		if !ok || !serverName(fields["name"]) || !validFingerprint(fields["fingerprint"]) && !unchecked || fields["folder"] != "" && !validID(fields["folder"]) {
			status = 400
			return
		}
		target, endpoint, refused := l.newServerLocked(fields["protocol"], fields["address"], fields["port"])
		if refused != 0 {
			status = refused
			return
		}
		var made string
		// What the server shows now must be what the administrator compared,
		// unless they chose not to compare an RDP server: then it is pinned as
		// it answers now, and marked unchecked.
		if fields["protocol"] == "rdp" {
			cert, refused := l.scanCertificateLocked(r.Context(), id, s, target)
			if refused != 0 {
				status = refused
				return
			}
			if !unchecked && certificatePrint(cert) != fields["fingerprint"] {
				status = 409
				return
			}
			if !usableLeaf(cert, target, l.now()) {
				status = 422
				return
			}
			note := l.noteLocked(s, "server-added")
			note.Detail = map[string]string{"protocol": "rdp", "fingerprint": certificatePrint(cert), "address": endpoint.String()}
			if unchecked {
				note.Detail["unchecked"] = "yes"
			}
			made, e = l.store.addRDPServerTo(actor, fields["folder"], fields["name"], endpoint.Addr().String(), endpoint.Port(), cert.Raw, unchecked, l.now(), note)
		} else {
			key, refused := l.scanLocked(r.Context(), id, s, target)
			if refused != 0 {
				status = refused
				return
			}
			if ssh.FingerprintSHA256(key) != fields["fingerprint"] {
				status = 409
				return
			}
			note := l.noteLocked(s, "server-added")
			note.Detail = map[string]string{"protocol": "ssh", "fingerprint": ssh.FingerprintSHA256(key), "address": endpoint.String()}
			made, e = l.store.addServerTo(actor, fields["folder"], fields["name"], endpoint.Addr().String(), endpoint.Port(), key.Marshal(), l.now(), note)
		}
		if e == nil {
			result = struct {
				ID string `json:"id"`
			}{made}
		}
	case action == "name" && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "name")
		if !ok || !serverName(fields["name"]) {
			status = 400
			return
		}
		note := l.serverNoteLocked(s, "server-renamed", server, "")
		note.Detail = map[string]string{"to": fields["name"]}
		e = l.store.renameServer(actor, server, fields["name"], note)
	case action == "system" && r.Method == "POST":
		// A label only: which mark the server's cards show.
		fields, ok := readFields(w, r, 256, "system")
		if !ok || fields["system"] != "" && !systemNames[fields["system"]] {
			status = 400
			return
		}
		note := l.serverNoteLocked(s, "server-picture", server, "")
		note.Detail = map[string]string{"system": cmp.Or(fields["system"], "none")}
		e = l.store.markServer(actor, server, fields["system"], note)
	case action == "files" && r.Method == "POST":
		// File transfer: off, download only, or upload and download (ADR 0011).
		fields, ok := readFields(w, r, 256, "files")
		setting := map[string]string{"off": "", "download": "download", "both": "both"}
		mode, known := setting[fields["files"]]
		if !ok || !known {
			status = 400
			return
		}
		note := l.serverNoteLocked(s, "server-files", server, "")
		note.Detail = map[string]string{"files": fields["files"]}
		e = l.store.setServerFiles(actor, server, mode, note)
	case action == "scan" && r.Method == "POST":
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		if isRDP {
			cert, refused := reread()
			if refused != 0 {
				status = refused
				return
			}
			result = struct {
				Same    bool  `json:"same"`
				Expires int64 `json:"expires"`
			}{certificatePrint(cert) == identityFingerprint(listed), cert.NotAfter.Unix()}
			return
		}
		key, refused := rescan()
		if refused != 0 {
			status = refused
			return
		}
		result = identity{ssh.FingerprintSHA256(key), key.Type()}
		return
	case action == "key" && r.Method == "POST" && isRDP:
		fields, ok := readFields(w, r, 1024, "fingerprint")
		unchecked := fields["fingerprint"] == uncheckedPrint
		if !ok || !validFingerprint(fields["fingerprint"]) && !unchecked {
			status = 400
			return
		}
		cert, refused := reread()
		if refused != 0 {
			status = refused
			return
		}
		if !unchecked && certificatePrint(cert) != fields["fingerprint"] {
			status = 409
			return
		}
		if !usableLeaf(cert, listed.Target, l.now()) {
			status = 422
			return
		}
		note := l.serverNoteLocked(s, "server-identity", server, "")
		note.Detail = map[string]string{"fingerprint": certificatePrint(cert)}
		e = l.store.repinCertificate(actor, server, cert.Raw, unchecked, note)
	case action == "key" && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "fingerprint")
		if !ok || !validFingerprint(fields["fingerprint"]) {
			status = 400
			return
		}
		key, refused := rescan()
		if refused != 0 {
			status = refused
			return
		}
		if ssh.FingerprintSHA256(key) != fields["fingerprint"] {
			status = 409
			return
		}
		note := l.serverNoteLocked(s, "server-identity", server, "")
		note.Detail = map[string]string{"fingerprint": ssh.FingerprintSHA256(key)}
		e = l.store.repinServer(actor, server, key.Marshal(), note)
	case action == "address" && r.Method == "POST":
		// The server moved (ADR 0005). At the new address it must show the
		// identity pinned now (the page sends that fingerprint), or, as for a
		// new server, the one the administrator compared on its console, or an
		// RDP certificate they chose to take unchecked. Its sessions end at the
		// reload below.
		fields, ok := readFields(w, r, 1024, "address", "port", "fingerprint")
		unchecked := fields["fingerprint"] == uncheckedPrint
		if !ok || !validFingerprint(fields["fingerprint"]) && !unchecked {
			status = 400
			return
		}
		was, target, endpoint, refused := l.moveTargetLocked(server, fields["address"], fields["port"])
		if refused == 0 && unchecked && (was.Protocol != "rdp" || was.FromFile) {
			refused = 400
		}
		if refused != 0 {
			status = refused
			return
		}
		var found []byte
		if was.Protocol == "rdp" {
			cert, refused := l.scanCertificateLocked(r.Context(), id, s, target)
			if refused != 0 {
				status = refused
				return
			}
			if !unchecked && certificatePrint(cert) != fields["fingerprint"] {
				status = 409
				return
			}
			if !usableLeaf(cert, target, l.now()) {
				status = 422
				return
			}
			found, moved = cert.Raw, cert
		} else {
			key, refused := l.scanLocked(r.Context(), id, s, target)
			if refused != 0 {
				status = refused
				return
			}
			if ssh.FingerprintSHA256(key) != fields["fingerprint"] {
				status = 409
				return
			}
			found = key.Marshal()
		}
		note := l.serverNoteLocked(s, "server-address", server, "")
		note.Detail = map[string]string{"from": was.endpoints()[0].String(), "to": endpoint.String()}
		if !bytes.Equal(found, was.identity()) {
			note.Detail["fingerprint"] = identityFingerprint(RemoteTarget{Protocol: was.Protocol, Identity: found})
			if unchecked {
				note.Detail["unchecked"] = "yes"
			}
		}
		e = l.store.moveServer(actor, server, was.identity(), endpoint.Addr().String(), endpoint.Port(), found, unchecked, note)
	// The accounts (ADR 0010, ADR 0018). Nothing here answers with a secret;
	// the page reads the list again. A new account is made on the server
	// whose page it was opened from, or on the servers named, that server
	// first.
	case (action == "accounts" || action == "accounts-new") && r.Method == "POST":
		names := []string{"kind", "username", "secret", "people"}
		if action == "accounts-new" {
			names = append(names, "servers")
		}
		fields, ok := readFields(w, r, 32*1024, names...)
		defer clear(fields)
		people, listed := peopleInput(fields["people"])
		servers, named := []string{server}, true
		if action == "accounts-new" {
			servers, named = serversInput(fields["servers"])
		}
		if !ok || !listed || !named || !accountRequest(fields["kind"], fields["username"], fields["secret"]) {
			status = 400
			return
		}
		var made string
		note := l.serverNoteLocked(s, "account-added", "", "")
		note.Detail = map[string]string{"kind": fields["kind"]}
		if len(servers) == 1 {
			note.Server = servers[0]
		}
		if made, e = l.store.addServerAccount(actor, servers, fields["kind"], fields["username"], fields["secret"], people, l.now(), note); e == nil {
			result = struct {
				ID string `json:"id"`
			}{made}
		}
	// Putting an account on more servers (ADR 0018): a password account only
	// with its password typed again, compared and never kept. Wrong ones are
	// limited per account and recorded; a key account takes none.
	case action == "account-servers" && server == "" && r.Method == "POST":
		fields, ok := readFields(w, r, 16*1024, "servers", "secret")
		defer clear(fields)
		servers, named := serversInput(fields["servers"])
		if !ok || !named || fields["secret"] != "" && !passwordSecret(fields["secret"]) {
			status = 400
			return
		}
		if !l.proofLeftLocked(account) {
			status = 429
			return
		}
		notes := make([]activityEntry, 0, len(servers))
		for _, on := range servers {
			notes = append(notes, l.serverNoteLocked(s, "account-put-on", on, account))
		}
		if e = l.store.putAccountOn(actor, account, servers, fields["secret"], notes...); e == errWrongProof {
			l.proofWrongLocked(account)
			if l.store.record(l.now(), l.serverNoteLocked(s, "account-proof-wrong", "", account)) != nil {
				status = 503
				return
			}
			status = 422
			return
		}
	// Putting someone on says how they connect (ADR 0019): needs_approval
	// "yes" for only within a time a request approved, "no" or absent for
	// directly.
	// Taking someone off ends their sessions through it, at the reload below.
	case (action == "account-grant" || action == "account-revoke") && r.Method == "POST":
		var more []string
		if action == "account-grant" {
			more = []string{"needs_approval"}
		}
		fields, ok := readFieldsOr(w, r, 1024, []string{"person"}, more)
		gated, set := fields["needs_approval"]
		if !ok || !validID(fields["person"]) || set && gated != "yes" && gated != "no" {
			status = 400
			return
		}
		note := l.serverNoteLocked(s, "account-person-removed", server, account)
		switch {
		case action == "account-grant" && gated == "yes":
			note.Kind = "may-ask-added"
		case action == "account-grant":
			note.Kind = "account-person-added"
		}
		note.Person = fields["person"]
		e = l.store.setAccountPerson(actor, server, account, fields["person"], action == "account-grant", gated == "yes", l.now(), note)
	// How someone on the account connects (ADR 0019): needing approval takes
	// their direct access away, and their sessions through it end at the
	// reload below; connecting directly gives access.
	case (action == "account-approval-require" || action == "account-approval-lift") && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "person")
		if !ok || !validID(fields["person"]) {
			status = 400
			return
		}
		needed := action == "account-approval-require"
		note := l.serverNoteLocked(s, "approval-lifted", server, account)
		if needed {
			note.Kind = "approval-required"
		}
		note.Person = fields["person"]
		e = l.store.setApproval(actor, server, account, fields["person"], needed, l.now(), note)
	// A listed person's term (ADR 0016): blocked or not, and the moment their
	// access ends. Their sessions through the account end at the reload below.
	case (action == "account-block" || action == "account-unblock") && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "person")
		if !ok || !validID(fields["person"]) {
			status = 400
			return
		}
		blocked := action == "account-block"
		note := l.serverNoteLocked(s, "access-unblocked", server, account)
		if blocked {
			note.Kind = "access-blocked"
		}
		note.Person = fields["person"]
		e = l.store.setAccessTerm(actor, server, account, fields["person"], func(t *accessTerm) { t.Blocked = blocked }, l.now(), note)
	case action == "account-until" && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "person", "until")
		if !ok || !validID(fields["person"]) {
			status = 400
			return
		}
		var until int64
		note := l.serverNoteLocked(s, "access-until", server, account)
		note.Person = fields["person"]
		if fields["until"] != "" {
			var pe error
			until, pe = strconv.ParseInt(fields["until"], 10, 64)
			if pe != nil || strconv.FormatInt(until, 10) != fields["until"] || until < l.now().Add(untilSoonest).Unix() || until > l.now().Add(untilLatest).Unix() {
				status = 400
				return
			}
			note.Detail = map[string]string{"until": fields["until"]}
		}
		e = l.store.setAccessTerm(actor, server, account, fields["person"], func(t *accessTerm) { t.Until = until }, l.now(), note)
	// The approvers named to answer the account's requests (ADR 0019). They
	// give nobody access by themselves.
	case (action == "account-approver-grant" || action == "account-approver-revoke") && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "person")
		if !ok || !validID(fields["person"]) {
			status = 400
			return
		}
		on := action == "account-approver-grant"
		note := l.serverNoteLocked(s, "approver-removed", server, account)
		if on {
			note.Kind = "approver-added"
		}
		note.Person = fields["person"]
		e = l.store.setAccountApprover(actor, server, account, fields["person"], on, l.now(), note)
	case action == "account-longest" && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "seconds")
		seconds, pe := strconv.ParseInt(fields["seconds"], 10, 64)
		if !ok || pe != nil || strconv.FormatInt(seconds, 10) != fields["seconds"] || !slices.Contains(requestTimes, seconds) {
			status = 400
			return
		}
		note := l.serverNoteLocked(s, "longest-changed", server, account)
		note.Detail = map[string]string{"seconds": fields["seconds"]}
		e = l.store.setAccountLongest(actor, server, account, seconds, l.now(), note)
	// Folders (ADR 0017) arrange servers on the pages and change nothing
	// else. Each change is recorded with it; the old name, and the name a
	// server moves into, are read in the store's own transaction.
	case action == "folder-new":
		fields, ok := readFields(w, r, 1024, "name")
		if !ok || !folderName(fields["name"]) {
			status = 400
			return
		}
		note := l.noteLocked(s, "server-folder-made")
		note.Detail = map[string]string{"name": fields["name"]}
		var made string
		if made, e = l.store.addFolder(actor, fields["name"], l.now(), note); e == nil {
			result = struct {
				ID string `json:"id"`
			}{made}
		}
	case action == "folder-change" && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "name")
		if !ok || !folderName(fields["name"]) {
			status = 400
			return
		}
		note := l.noteLocked(s, "server-folder-renamed")
		note.Detail = map[string]string{"to": fields["name"]}
		e = l.store.renameFolder(actor, folder, fields["name"], l.now(), note)
	case action == "folder-change" && r.Method == "DELETE":
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		e = l.store.removeFolder(actor, folder, l.noteLocked(s, "server-folder-removed"))
	case action == "folder" && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "folder")
		if !ok || fields["folder"] != "" && !validID(fields["folder"]) {
			status = 400
			return
		}
		e = l.store.setServerFolder(actor, server, fields["folder"], l.serverNoteLocked(s, "server-moved", server, ""))
	case action == "account-password" && r.Method == "POST":
		fields, ok := readFields(w, r, 8192, "secret")
		defer clear(fields)
		if !ok || !passwordSecret(fields["secret"]) {
			status = 400
			return
		}
		e = l.store.replaceAccountPassword(actor, server, account, fields["secret"], l.now(), l.serverNoteLocked(s, "account-password", server, account))
	// A key account becomes a password account at once, and its key is
	// destroyed (ADR 0018); the other way goes through a waiting key.
	case action == "account-use-password" && r.Method == "POST":
		fields, ok := readFields(w, r, 8192, "secret")
		defer clear(fields)
		if !ok || !passwordSecret(fields["secret"]) {
			status = 400
			return
		}
		e = l.store.useAccountPassword(actor, server, account, fields["secret"], l.now(), l.serverNoteLocked(s, "account-kind-password", server, account))
	case action == "account-next" && (r.Method == "POST" || r.Method == "DELETE"):
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		if r.Method == "POST" {
			e = l.store.nextAccountKey(actor, server, account, l.now(), l.serverNoteLocked(s, "account-key-made", server, account))
		} else {
			e = l.store.dropNextAccountKey(actor, server, account, l.now(), l.serverNoteLocked(s, "account-key-dropped", server, account))
		}
	case action == "account-switch" && r.Method == "POST":
		fields, ok := readFields(w, r, 1024, "fingerprint")
		if !ok || !validFingerprint(fields["fingerprint"]) {
			status = 400
			return
		}
		e = l.store.switchAccountKey(actor, server, account, fields["fingerprint"], l.now(), l.serverNoteLocked(s, "account-key-switched", server, account))
	case action == "account" && r.Method == "DELETE":
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		// Nobody connects through it there any more, from the reload below:
		// on a server's page it comes off that server, and goes when that
		// was its last; on its own, it goes from every server.
		if server != "" {
			e = l.store.takeAccountOff(actor, server, account, l.serverNoteLocked(s, "account-taken-off", server, account))
		} else {
			e = l.store.removeServerAccount(actor, account, l.serverNoteLocked(s, "account-removed", "", account))
		}
	case action == "" && r.Method == "DELETE":
		if _, ok := readFields(w, r, 1024); !ok {
			status = 400
			return
		}
		e = l.store.deleteServer(actor, server, l.serverNoteLocked(s, "server-removed", server, ""))
	default:
		status = 404
		return
	}
	// A change that gives access or trust waits for another administrator
	// while Two administrators is on (ADR 0019): kept, and answered 202.
	if waiting, e = l.waitsLocked(s, e); waiting != "" {
		return
	}
	switch {
	case e == errUnchanged: // nothing to write, and nothing was recorded
		e = nil
	case e == errMissing:
		status = 404
	case e == errDuplicate, e == errPeopleWait, e == errStale, e == errOnAlready:
		status = 409
	case e == errLimited:
		status = 429
	case e != nil:
		status = 403
	default:
		// The change holds now: whoever lost an account, or a lease granted
		// for a server's old identity or address, is cut off at once.
		_ = l.reloadServersLocked()
		if moved != nil {
			// What answered at the new address is what the server shows now.
			l.noteCertificateLocked(server, moved)
		}
	}
	if e != nil {
		result = nil
	}
}
