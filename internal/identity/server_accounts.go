package identity

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	bolt "go.etcd.io/bbolt"
)

// Server accounts (docs/adr/0010-server-accounts.md and
// docs/adr/0018-accounts-across-servers.md). An account is one sign-in: its
// name on the servers, and a key made here or a password an administrator
// typed once. It is on one or more servers, and lists the people who may use
// it on every one of them; nothing else gives anyone a server. Nobody is ever
// shown its secret: no response, page or log carries it, and a key leaves
// only as signatures. An optional additive namespace like servers: a database
// stays as it was until the first account is added.
var serverAccountBucket = []byte("server-accounts-v2") // by the account's ID

// serverAccountV1Bucket is where an earlier version kept each account under
// its one server. This version converts it on opening a database and in a
// restore (convertAccounts), and never writes it.
var serverAccountV1Bucket = []byte("server-accounts-v1")

const (
	maxServerAccounts = 16   // on one server
	maxAllAccounts    = 2048 // on every server together
	maxAccountPeople  = 256
	maxAccountServers = maxServers // the servers one account is on
	maxApprovers      = 16         // named to answer its requests
	// maxAccountRecord is the largest account record written and read, the
	// same limit both ways, and the most a sealed record holds. The largest
	// the rules allow, the longest password escaped in full with every
	// person listed, a term for each, everyone needing approval, every
	// server linked and every approver named, is about 85 KiB
	// (TestTheLargestAccountRecordReadsBack).
	maxAccountRecord = 96 * 1024
)

// requestTimes are the times a request for access may ask for, in seconds
// (ADR 0019): 15 minutes, 1 hour, 4 hours, 8 hours, 1 day and 7 days. An
// account's longest time is one of them; 4 hours unless set.
var requestTimes = []int64{15 * 60, 60 * 60, 4 * 60 * 60, 8 * 60 * 60, 24 * 60 * 60, 7 * 24 * 60 * 60}

const defaultLongest = 4 * 60 * 60

// accountOptions go before a key's line on the server: no forwarding of
// ports, agents or X11 and no user rc, but a terminal, which is all Keybash
// asks for. A key used through a compromised gateway can then do no more on
// the server than a person at its terminal.
const accountOptions = "restrict,pty"

// serverAccount is one account. Links are the servers it is on, sorted by
// server, at least one. Next is a key made to replace Current, a key or, on
// SSH servers only, a password (ADR 0018), waiting until the administrator
// has put it on the servers and switches to it. Generation
// grows with every new secret, and a lease is bound to it, so a secret
// replaced between grant and redeem is never used. People are the IDs of
// everyone who may use it, sorted; changing them leaves the generation as it
// is. Current.Used is never set: whether a key has opened a session is kept
// per server, on its link.
type serverAccount struct {
	ID         string        `json:"id"`
	Links      []accountLink `json:"links"`
	Current    Credential    `json:"current"`
	Next       *Credential   `json:"next,omitempty"`
	Generation uint64        `json:"generation"`
	People     []string      `json:"people,omitempty"`
	// Terms are the terms of listed people who have one (ADR 0016), sorted
	// by person: blocked, or reaching it only until a moment.
	Terms []accessTerm `json:"terms,omitempty"`
	SetBy string       `json:"set_by"`
	Set   int64        `json:"set"`
	// NeedsApproval are the people on it who reach it only within a time a
	// request approved, and Approvers the approvers named to answer their
	// requests, each sorted (ADR 0019): with none named, every approver may.
	// Longest is the most a request may ask for, in seconds, 0 for
	// defaultLongest.
	NeedsApproval []string `json:"needs_approval,omitempty"`
	Approvers     []string `json:"approvers,omitempty"`
	Longest       int64    `json:"longest,omitempty"`
	// OldMayAsk is May ask as records kept it before Needs approval: read,
	// converted (convertMayAsk), and never written.
	OldMayAsk []string `json:"may_ask,omitempty"`
}

// longest is the most a request for the account may ask for, in seconds.
func (a serverAccount) longest() int64 {
	if a.Longest == 0 {
		return defaultLongest
	}
	return a.Longest
}

// needsApproval reports whether person needs approval for the account: they
// reach it only within a time a request approved.
func (a serverAccount) needsApproval(person string) bool {
	_, on := slices.BinarySearch(a.NeedsApproval, person)
	return on
}

// listsValid: Needs approval and Approvers sorted, each person once and
// within their limits, everyone who needs approval on the account, nothing
// left under May ask's old name, and the longest time one a request may ask
// for.
func (a serverAccount) listsValid() bool {
	for _, list := range [][]string{a.NeedsApproval, a.Approvers} {
		if !increasing(list) || slices.ContainsFunc(list, func(id string) bool { return !validID(id) }) {
			return false
		}
	}
	return a.OldMayAsk == nil && len(a.Approvers) <= maxApprovers && (a.Longest == 0 || slices.Contains(requestTimes, a.Longest)) &&
		!slices.ContainsFunc(a.NeedsApproval, func(id string) bool { _, on := slices.BinarySearch(a.People, id); return !on })
}

// convertMayAsk reads a record kept before Needs approval (ADR 0019): each
// person on May ask is on the account and needs approval, and the end such a
// person had on it becomes their approved time, which only a request, or an
// earlier end, set. Someone who was on both reaches it only within an
// approved time from now on. A record without May ask stays as it is, and one
// whose lists are not in order is left for listsValid to refuse. Anyone who
// would not fit on the account any more stays off it: they had no access,
// and lose only the asking.
func (a *serverAccount) convertMayAsk() {
	old := a.OldMayAsk
	if old == nil || !increasing(old) || slices.ContainsFunc(old, func(id string) bool { return !validID(id) }) || a.NeedsApproval != nil || !increasing(a.People) {
		return
	}
	a.OldMayAsk = nil
	for _, person := range old {
		at, listed := slices.BinarySearch(a.People, person)
		if !listed {
			if len(a.People) >= maxAccountPeople {
				continue
			}
			a.People = slices.Insert(a.People, at, person)
		}
		a.NeedsApproval = append(a.NeedsApproval, person)
		if t := a.term(person); t.Until != 0 {
			t.Open, t.Until = t.Until, 0
			a.setTerm(t)
		}
	}
	if len(a.NeedsApproval) == 0 {
		a.NeedsApproval = nil
	}
}

// accountLink is an account on one server. Its ID is what a person opens
// (/remote/{protocol}/{link}) and what a lease is bound to: taking the account
// off the server ends it, and putting it on again makes a new one. The link
// on the first server an account was made on, and on the server an earlier
// version kept it on, has the account's own ID.
type accountLink struct {
	ID     string `json:"id"`
	Server string `json:"server"`
	// Used: the current key has opened a session on this server, so its
	// line is there.
	Used bool `json:"used,omitempty"`
}

// accessTerm is one listed person's term on an account. One with nothing
// set is not kept.
type accessTerm struct {
	Person  string `json:"person"`
	Blocked bool   `json:"blocked,omitempty"`
	Until   int64  `json:"until,omitempty"` // Unix seconds; 0: no end
	// Open is when the time a request approved ends, for someone who needs
	// approval (ADR 0019), Unix seconds; 0: none approved.
	Open int64 `json:"open,omitempty"`
}

// The moments an end may be set to: at least a minute ahead, at most 366
// days.
const (
	untilSoonest = time.Minute
	untilLatest  = 366 * 24 * time.Hour
)

// term is person's term on the account; the zero term when they have none.
func (a serverAccount) term(person string) accessTerm {
	at, found := slices.BinarySearchFunc(a.Terms, person, func(t accessTerm, p string) int { return strings.Compare(t.Person, p) })
	if !found {
		return accessTerm{Person: person}
	}
	return a.Terms[at]
}

// reaches reports whether a listed person's term lets them through now:
// not blocked, not past its end, and, when they need approval, within the
// time a request approved (ADR 0019). It is the one check of access through
// an account: every way in asks it.
func (t accessTerm) reaches(now time.Time, needsApproval bool) bool {
	return !t.Blocked && (t.Until == 0 || now.Unix() < t.Until) && (!needsApproval || t.approvedAt(now))
}

// approvedAt reports whether a time a request approved runs at now.
func (t accessTerm) approvedAt(now time.Time) bool {
	return t.Open != 0 && now.Unix() < t.Open
}

// mayReach reports whether person may use the account now: listed, and
// their term lets them through.
func (a serverAccount) mayReach(person string, now time.Time) bool {
	_, listed := slices.BinarySearch(a.People, person)
	return listed && a.term(person).reaches(now, a.needsApproval(person))
}

// setTerm stores person's term, or drops it when nothing is set.
func (a *serverAccount) setTerm(t accessTerm) {
	at, found := slices.BinarySearchFunc(a.Terms, t.Person, func(x accessTerm, p string) int { return strings.Compare(x.Person, p) })
	switch {
	case !t.Blocked && t.Until == 0 && t.Open == 0 && found:
		a.Terms = slices.Delete(a.Terms, at, at+1)
	case !t.Blocked && t.Until == 0 && t.Open == 0:
	case found:
		a.Terms[at] = t
	default:
		a.Terms = slices.Insert(a.Terms, at, t)
	}
	if len(a.Terms) == 0 {
		a.Terms = nil
	}
}

// termsValid: each term for a listed person, at most one each, in order, and
// with something set; an approved time only for someone who needs approval.
func (a serverAccount) termsValid() bool {
	for i, t := range a.Terms {
		if _, listed := slices.BinarySearch(a.People, t.Person); !listed || !t.Blocked && t.Until == 0 && t.Open == 0 || t.Until < 0 || t.Until >= 1<<40 ||
			t.Open < 0 || t.Open >= 1<<40 || t.Open != 0 && !a.needsApproval(t.Person) ||
			i > 0 && strings.Compare(a.Terms[i-1].Person, t.Person) >= 0 {
			return false
		}
	}
	return len(a.Terms) <= len(a.People)
}

// linkOn is the account's link on a server, and where it is in Links.
func (a serverAccount) linkOn(server string) (accountLink, int, bool) {
	at, found := slices.BinarySearchFunc(a.Links, server, func(l accountLink, s string) int { return strings.Compare(l.Server, s) })
	if !found {
		return accountLink{}, at, false
	}
	return a.Links[at], at, true
}

func (serverAccount) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[server account redacted]")
}

// accountName is an account's name on its servers, as a person types it.
func accountName(username string) bool {
	return label(username, 128, false) && strings.TrimSpace(username) == username
}

// accountSecret checks one secret an account holds, for a server of this
// protocol: a key made here (Ed25519, SSH only), or a password typed by an
// administrator (SSH or RDP). The stored public half must be the key's own.
func accountSecret(protocol string, c Credential) bool {
	if !accountName(c.Username) {
		return false
	}
	checked := c
	if validateCredential(&checked) != nil || checked.Fingerprint != c.Fingerprint || checked.Public != c.Public {
		return false
	}
	switch c.Kind {
	case "ssh-key":
		return protocol == "ssh" && c.Generated && strings.HasPrefix(c.Public, "ssh-ed25519 ")
	case "password":
		return (protocol == "ssh" || protocol == "rdp") && !c.Generated && !c.Used
	}
	return false
}

// valid checks an account against the servers its links name: each listed,
// once, in order, of a protocol its secrets fit, and each link's ID its own.
func (a serverAccount) valid(servers map[string]webServer) bool {
	if !validID(a.ID) || !validID(a.SetBy) || a.Set <= 0 || a.Generation == 0 || a.Generation >= 1<<31 || a.Current.Used ||
		len(a.Links) == 0 || len(a.Links) > maxAccountServers ||
		len(a.People) > maxAccountPeople || !increasing(a.People) || slices.ContainsFunc(a.People, func(id string) bool { return !validID(id) }) ||
		!a.termsValid() || !a.listsValid() {
		return false
	}
	if a.Next != nil && (a.Next.Kind != "ssh-key" || a.Next.Used ||
		a.Next.Username != a.Current.Username || a.Next.Fingerprint == a.Current.Fingerprint) {
		return false
	}
	ids := make(map[string]bool, len(a.Links))
	for i, link := range a.Links {
		w, listed := servers[link.Server]
		if !listed || w.Removed || w.ID != link.Server || !validID(link.ID) || ids[link.ID] ||
			i > 0 && strings.Compare(a.Links[i-1].Server, link.Server) >= 0 || link.Used && a.Current.Kind != "ssh-key" ||
			!accountSecret(w.Protocol, a.Current) || a.Next != nil && !accountSecret(w.Protocol, *a.Next) {
			return false
		}
		ids[link.ID] = true
	}
	return true
}

// accountLine is what goes in the account's authorized_keys on its servers.
func accountLine(c Credential) string {
	if c.Kind != "ssh-key" || c.Public == "" {
		return ""
	}
	return accountOptions + " " + c.Public + " keybash"
}

// linkServers reads the servers an account's links name, as valid needs
// them; one that does not read is left out, and the account with it.
func (s *Store) linkServers(tx *bolt.Tx, a serverAccount) map[string]webServer {
	servers := make(map[string]webServer, len(a.Links))
	for _, link := range a.Links {
		if w, e := s.server(tx, link.Server); e == nil {
			servers[link.Server] = w
		}
	}
	return servers
}

// readAccountRecord unseals and decodes one record, checked against servers,
// or against its own links' servers read now when servers is nil.
func (s *Store) readAccountRecord(tx *bolt.Tx, id string, servers map[string]webServer) (serverAccount, uint64, error) {
	var a serverAccount
	b := tx.Bucket(serverAccountBucket)
	if !validID(id) || b == nil || b.Get([]byte(id)) == nil {
		return a, 0, errMissing
	}
	plain, revision, e := s.unseal("server-account-v2", id, id, b.Get([]byte(id)))
	if e != nil {
		return a, 0, e
	}
	defer clear(plain)
	if decodeRecord(plain, &a, maxAccountRecord) != nil || a.ID != id || len(a.Links) > maxAccountServers {
		return serverAccount{}, 0, errRefused
	}
	a.convertMayAsk() // a record kept before Needs approval (ADR 0019)
	if servers == nil {
		servers = s.linkServers(tx, a)
	}
	if !a.valid(servers) {
		return serverAccount{}, 0, errRefused
	}
	return a, revision, nil
}

// serverAccount reads one account and its record's revision. errMissing means
// there is none.
func (s *Store) serverAccount(tx *bolt.Tx, id string) (serverAccount, uint64, error) {
	if _, e := s.meta(tx); e != nil {
		return serverAccount{}, 0, e
	}
	return s.readAccountRecord(tx, id, nil)
}

// serverAccounts is every account, each read as the service would; with a
// server, only those on it. Link IDs are unique across every account, and a
// link has the ID of no account but its own: a person opens a link by its ID
// alone. Anything else refuses the whole list.
func (s *Store) serverAccounts(tx *bolt.Tx, server string) ([]serverAccount, error) {
	list := make([]serverAccount, 0)
	b := tx.Bucket(serverAccountBucket)
	if b == nil {
		return list, nil
	}
	all, e := s.servers(tx)
	if e != nil {
		return nil, errRefused
	}
	servers := make(map[string]webServer, len(all))
	for _, w := range all {
		servers[w.ID] = w
	}
	if b.ForEach(func(k, _ []byte) error {
		if len(list) >= maxAllAccounts {
			return errRefused
		}
		a, _, e := s.readAccountRecord(tx, string(k), servers)
		if e != nil {
			return errRefused
		}
		list = append(list, a)
		return nil
	}) != nil {
		return nil, errRefused
	}
	ids, links := make(map[string]bool, len(list)), make(map[string]bool)
	for _, a := range list {
		ids[a.ID] = true
	}
	for _, a := range list {
		for _, link := range a.Links {
			if links[link.ID] || link.ID != a.ID && ids[link.ID] {
				return nil, errRefused
			}
			links[link.ID] = true
		}
	}
	if server != "" {
		list = slices.DeleteFunc(list, func(a serverAccount) bool { _, _, on := a.linkOn(server); return !on })
	}
	return list, nil
}

// listServerAccounts is every account, in its own transaction.
func (s *Store) listServerAccounts() ([]serverAccount, error) {
	var list []serverAccount
	e := s.view(func(tx *bolt.Tx) error { var e error; list, e = s.serverAccounts(tx, ""); return e })
	return list, e
}

// readServerAccount is serverAccount in its own transaction, on server when
// one is given; errMissing still means there is none, or none there.
func (s *Store) readServerAccount(server, id string) (serverAccount, error) {
	var a serverAccount
	var why error
	e := s.view(func(tx *bolt.Tx) error {
		if a, _, why = s.serverAccount(tx, id); why == nil && server != "" {
			if _, _, on := a.linkOn(server); !on {
				why = errMissing
			}
		}
		return why
	})
	if why == errMissing {
		return serverAccount{}, errMissing
	}
	return a, e
}

// putServerAccount seals a at the revision after revision (0 for a new one).
func (s *Store) putServerAccount(tx *bolt.Tx, a serverAccount, revision uint64) error {
	if len(a.Links) > maxAccountServers || !a.valid(s.linkServers(tx, a)) || revision >= 1<<31 {
		return errRefused
	}
	b, e := tx.CreateBucketIfNotExists(serverAccountBucket)
	if e != nil {
		return errRefused
	}
	plain, e := json.Marshal(a) // #nosec G117 -- intentional bounded secret serialization solely into the authenticated encrypted envelope; no logs or metadata response.
	if e != nil {
		return errRefused
	}
	defer clear(plain)
	// Nothing is stored that could not be read back.
	if len(plain) > maxAccountRecord {
		return errRefused
	}
	sealed, e := s.seal(tx, "server-account-v2", a.ID, a.ID, revision+1, plain)
	if e != nil {
		return errRefused
	}
	return b.Put([]byte(a.ID), sealed)
}

// newAccountSecret makes the secret an administrator asked for: a key made
// here, or the password they typed. Which servers take it is checked where
// it goes on them (mayPlace).
func newAccountSecret(kind, username, secret string) (Credential, error) {
	var c Credential
	switch {
	case kind == "ssh-key" && secret == "":
		var e error
		if c, e = newGeneratedKey(username); e != nil {
			return Credential{}, errRefused
		}
	case kind == "password":
		c = Credential{Kind: "password", Username: username, Secret: secret}
		if validateCredential(&c) != nil {
			return Credential{}, errRefused
		}
	default:
		return Credential{}, errRefused
	}
	if !accountSecret("ssh", c) {
		return Credential{}, errRefused
	}
	return c, nil
}

// accountRequest checks what an administrator sent before anything is made: a
// kind, an account name, and a password, or nothing for a key made here.
func accountRequest(kind, username, secret string) bool {
	if !accountName(username) {
		return false
	}
	switch kind {
	case "ssh-key":
		return secret == ""
	case "password":
		return passwordSecret(secret)
	}
	return false
}

// passwordSecret is a password as an administrator may type one.
func passwordSecret(secret string) bool {
	return secret != "" && len(secret) <= 4096 && !strings.ContainsRune(secret, 0)
}

// idsInput reads IDs an administrator ticked, sent joined by commas: each
// once and at most limit, in the order sent. Empty is no IDs.
func idsInput(value string, limit int) ([]string, bool) {
	if value == "" {
		return nil, true
	}
	ids := strings.Split(value, ",")
	if len(ids) > limit || slices.ContainsFunc(ids, func(id string) bool { return !validID(id) }) {
		return nil, false
	}
	sorted := slices.Sorted(slices.Values(ids))
	return ids, len(slices.Compact(sorted)) == len(ids)
}

// peopleInput reads the people an administrator ticked: each once, at most
// maxAccountPeople, possibly none, sorted.
func peopleInput(value string) ([]string, bool) {
	people, ok := idsInput(value, maxAccountPeople)
	slices.Sort(people)
	return people, ok
}

// serversInput reads the servers an account is to go on: at least one, each
// once, at most maxAccountServers, in the order sent.
func serversInput(value string) ([]string, bool) {
	servers, ok := idsInput(value, maxAccountServers)
	return servers, ok && len(servers) > 0
}

// mayHoldAccess is a person who may be put on an account: one that exists and
// is not an auditor, who reaches no server.
func (s *Store) mayHoldAccess(tx *bolt.Tx, person string) error {
	a, e := s.readAccount(tx, person)
	if e != nil {
		return errMissing
	}
	if a.Role == roleAuditor {
		return errRefused
	}
	return nil
}

// mayPlace checks that account a can go on each of these servers, beside
// every other account (all, read in the same transaction): a listed server,
// where a is not already, of a protocol its secrets fit (no key on a
// desktop, nor a waiting one), holding fewer than maxServerAccounts and none
// of its name, ignoring case.
func (s *Store) mayPlace(tx *bolt.Tx, all []serverAccount, a serverAccount, servers []string) error {
	for _, server := range servers {
		w, e := s.server(tx, server)
		if e != nil || w.Removed {
			return errMissing
		}
		if _, _, on := a.linkOn(server); on {
			return errDuplicate
		}
		here := 0
		for _, other := range all {
			if _, _, on := other.linkOn(server); !on || other.ID == a.ID {
				continue
			}
			here++
			if strings.EqualFold(other.Current.Username, a.Current.Username) {
				return errDuplicate
			}
		}
		if here >= maxServerAccounts || !accountSecret(w.Protocol, a.Current) || a.Next != nil && !accountSecret(w.Protocol, *a.Next) {
			return errRefused
		}
	}
	return nil
}

// newLinks makes a link for each server, with IDs no account or link has.
// first is the ID of the link on servers[0], when it is the account's own.
func newLinks(all []serverAccount, servers []string, first string) ([]accountLink, error) {
	taken := map[string]bool{}
	for _, a := range all {
		taken[a.ID] = true
		for _, link := range a.Links {
			taken[link.ID] = true
		}
	}
	links := make([]accountLink, 0, len(servers))
	for i, server := range servers {
		id := first
		if i > 0 || first == "" {
			var e error
			if id, e = randomID(); e != nil {
				return nil, e
			}
		}
		if taken[id] {
			return nil, errRefused
		}
		taken[id] = true
		links = append(links, accountLink{ID: id, Server: server})
	}
	return links, nil
}

func sortLinks(links []accountLink) {
	slices.SortFunc(links, func(a, b accountLink) int { return strings.Compare(a.Server, b.Server) })
}

// reach says, in each note about an account, how many servers the change
// reaches when more than one, and names its server when it has one only and
// the note none.
func (s *Store) reach(tx *bolt.Tx, a serverAccount, notes []activityEntry) {
	for i := range notes {
		notes[i].Account = a.ID
		if notes[i].AccountName == "" {
			notes[i].AccountName = a.Current.Username
		}
		switch {
		case len(a.Links) > 1:
			if notes[i].Detail == nil {
				notes[i].Detail = map[string]string{}
			}
			notes[i].Detail["servers"] = strconv.Itoa(len(a.Links))
		case len(a.Links) == 1 && notes[i].Server == "":
			notes[i].Server = a.Links[0].Server
			if w, e := s.server(tx, notes[i].Server); e == nil {
				notes[i].ServerName = w.Name
			}
		}
	}
}

// addServerAccount makes a new account on these servers, with the people
// ticked. On each, its name must differ from every other account's, ignoring
// case. The link on servers[0], the server it was made from, has the
// account's ID.
func (s *Store) addServerAccount(actor string, servers []string, kind, username, secret string, people []string, now time.Time, notes ...activityEntry) (string, error) {
	id, e := randomID()
	if e != nil {
		return "", e
	}
	if len(servers) == 0 || len(servers) > maxAccountServers {
		return "", errRefused
	}
	e = s.changeServers(actor, func(tx *bolt.Tx) error {
		for _, server := range servers {
			if w, e := s.server(tx, server); e != nil || w.Removed {
				return errMissing
			}
		}
		all, e := s.serverAccounts(tx, "")
		if e != nil || len(all) >= maxAllAccounts {
			return errRefused
		}
		// People put on a new account wait for another administrator, each
		// on their own, while Two administrators is on (ADR 0019): the page
		// makes it with nobody, then asks for each.
		if len(people) > 0 {
			if on, _, e := s.twoAdmins(tx); e != nil || on {
				return errPeopleWait
			}
		}
		for _, person := range people {
			if e := s.mayHoldAccess(tx, person); e != nil {
				return e
			}
		}
		c, e := newAccountSecret(kind, username, secret)
		if e != nil {
			return e
		}
		a := serverAccount{ID: id, Current: c, Generation: 1, People: people, SetBy: actor, Set: now.Unix()}
		if e := s.mayPlace(tx, all, a, servers); e != nil {
			return e
		}
		if a.Links, e = newLinks(all, servers, id); e != nil {
			return e
		}
		sortLinks(a.Links)
		s.reach(tx, a, notes)
		return s.putServerAccount(tx, a, 0)
	}, notes...)
	if e != nil {
		return "", e
	}
	return id, nil
}

// errWrongProof: the password typed to put an account on another server is
// not the one it holds. Nothing is written.
var errWrongProof = errors.New("not the account's password")

// samePassword compares a password typed again with the one held, in time
// that does not depend on where they differ, or on their lengths.
func samePassword(held, typed string) bool {
	a, b := sha256.Sum256([]byte(held)), sha256.Sum256([]byte(typed))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

// putAccountOn puts an account on more servers (ADR 0018). A password account
// goes on only with its password typed again (proof), compared with the one
// held and never stored: errWrongProof when it differs, before anything else
// is checked. A key account takes no proof: its key never leaves the gateway.
func (s *Store) putAccountOn(actor, id string, servers []string, proof string, notes ...activityEntry) error {
	return s.putAccountOnAct(act{actor: actor}, id, servers, proof, notes...)
}

// putAccountOnAct is putAccountOn, which waits while Two administrators is on
// when anyone is on the account, those who need approval too: they would
// reach the new servers (ADR 0019). The password is compared when the change
// is asked, and the change keeps the generation of the secret it was
// compared with: one approved later carries no proof, and goes ahead only if
// the account still holds that secret.
func (s *Store) putAccountOnAct(a act, id string, servers []string, proof string, notes ...activityEntry) error {
	if len(servers) == 0 || len(servers) > maxAccountServers {
		return errRefused
	}
	return s.changeServersAct(a, func(tx *bolt.Tx) error {
		acc, revision, e := s.serverAccount(tx, id)
		if e != nil {
			return e
		}
		switch {
		case proof != "" && (a.change != "" || acc.Current.Kind != "password"):
			return errRefused
		case acc.Current.Kind == "password" && a.change == "" && !samePassword(acc.Current.Secret, proof):
			return errWrongProof
		}
		all, e := s.serverAccounts(tx, "")
		if e != nil {
			return errRefused
		}
		if e := s.mayPlace(tx, all, acc, servers); e != nil {
			return e
		}
		if len(acc.Links)+len(servers) > maxAccountServers {
			return errRefused
		}
		links, e := newLinks(all, servers, "")
		if e != nil {
			return e
		}
		// Approving goes through the gate even if nobody reaches the account
		// any more: what was asked is made as asked, or not at all.
		if len(acc.People) > 0 || a.change != "" {
			c := change{Kind: "account-put-on", Account: acc.ID, Servers: slices.Sorted(slices.Values(servers)), Generation: acc.Generation}
			if e := s.gate(tx, a, c); e != nil {
				return e
			}
		}
		acc.Links = append(acc.Links, links...)
		sortLinks(acc.Links)
		for i := range notes {
			notes[i].Account, notes[i].AccountName = acc.ID, acc.Current.Username
		}
		return s.putServerAccount(tx, acc, revision)
	}, notes...)
}

// changeServerAccount applies one change to an existing account: on server
// when one is given, which it must be on, or wherever it is. stamp says the
// change is to its secret, which records who made it and when.
func (s *Store) changeServerAccount(actor, server, id string, now time.Time, stamp bool, change func(tx *bolt.Tx, a *serverAccount) error, notes ...activityEntry) error {
	return s.changeServerAccountAct(act{actor: actor}, server, id, now, stamp, change, notes...)
}

func (s *Store) changeServerAccountAct(a act, server, id string, now time.Time, stamp bool, change func(tx *bolt.Tx, a *serverAccount) error, notes ...activityEntry) error {
	return s.changeServersAct(a, func(tx *bolt.Tx) error {
		acc, revision, e := s.serverAccount(tx, id)
		if e != nil {
			return e
		}
		if _, _, on := acc.linkOn(server); server != "" && !on {
			return errMissing
		}
		if e := change(tx, &acc); e != nil {
			return e
		}
		if stamp {
			acc.SetBy, acc.Set = a.actor, now.Unix()
		}
		s.reach(tx, acc, notes)
		return s.putServerAccount(tx, acc, revision)
	}, notes...)
}

// setAccountPerson puts a person on an account, or takes them off. Putting
// someone on says how they connect (ADR 0019): directly, or only within a
// time a request approved. Either waits for another administrator while Two
// administrators is on: one gives access, and the other lets one
// administrator approve the person's request alone. Taking someone off never
// waits, and their mark and term go with them. errOnAlready: they are on it,
// and connect the other way.
func (s *Store) setAccountPerson(actor, server, id, person string, allowed, needsApproval bool, now time.Time, notes ...activityEntry) error {
	return s.setAccountPersonAct(act{actor: actor}, server, id, person, allowed, needsApproval, now, notes...)
}

func (s *Store) setAccountPersonAct(a act, server, id, person string, allowed, needsApproval bool, now time.Time, notes ...activityEntry) error {
	if !validID(person) || a.change != "" && !allowed || !allowed && needsApproval {
		return errRefused
	}
	return s.changeServerAccountAct(a, server, id, now, false, func(tx *bolt.Tx, acc *serverAccount) error {
		at, listed := slices.BinarySearch(acc.People, person)
		switch {
		case allowed && listed:
			// An approved change finds them on it already: it no longer
			// applies, whichever way they connect.
			if a.change != "" || acc.needsApproval(person) != needsApproval {
				return errOnAlready
			}
			return errUnchanged
		case allowed:
			if e := s.mayHoldAccess(tx, person); e != nil {
				return e
			}
			if len(acc.People) >= maxAccountPeople {
				return errRefused
			}
			kind := "account-person-added"
			if needsApproval {
				kind = "may-ask-added"
			}
			if e := s.gate(tx, a, change{Kind: kind, Server: server, Account: id, Person: person}); e != nil {
				return e
			}
			acc.People = slices.Insert(acc.People, at, person)
			if needsApproval {
				mark, _ := slices.BinarySearch(acc.NeedsApproval, person)
				acc.NeedsApproval = slices.Insert(acc.NeedsApproval, mark, person)
			}
		case listed:
			acc.People = slices.Delete(acc.People, at, at+1)
			dropID(&acc.NeedsApproval, person)
			acc.setTerm(accessTerm{Person: person}) // their term goes with them
		}
		return nil
	}, notes...)
}

// errOnAlready: the person is on the account already, and connects the
// other way: changing that is its own change (setApproval).
var errOnAlready = errors.New("on the account already")

// setApproval says how someone on an account connects (ADR 0019). Needing
// approval takes their direct access away: it never waits, and their
// sessions through it end at the reload that follows. Connecting directly
// gives access: it waits for another administrator while Two administrators
// is on. Either closes a time a request approved. errMissing: they are not
// on it.
func (s *Store) setApproval(actor, server, id, person string, needed bool, now time.Time, notes ...activityEntry) error {
	return s.setApprovalAct(act{actor: actor}, server, id, person, needed, now, notes...)
}

func (s *Store) setApprovalAct(a act, server, id, person string, needed bool, now time.Time, notes ...activityEntry) error {
	if !validID(person) || a.change != "" && needed {
		return errRefused
	}
	return s.changeServerAccountAct(a, server, id, now, false, func(tx *bolt.Tx, acc *serverAccount) error {
		if _, listed := slices.BinarySearch(acc.People, person); !listed {
			return errMissing
		}
		if acc.needsApproval(person) == needed {
			return errUnchanged
		}
		if !needed {
			if e := s.gate(tx, a, change{Kind: "approval-lifted", Server: server, Account: id, Person: person}); e != nil {
				return e
			}
			dropID(&acc.NeedsApproval, person)
		} else {
			at, _ := slices.BinarySearch(acc.NeedsApproval, person)
			acc.NeedsApproval = slices.Insert(acc.NeedsApproval, at, person)
		}
		t := acc.term(person)
		t.Open = 0
		acc.setTerm(t)
		return nil
	}, notes...)
}

// setAccessTerm blocks or unblocks a listed person on an account, or sets or
// removes the moment their access ends (ADR 0016). errMissing: they are not
// on it. An end must be at least a minute and at most 366 days ahead.
// Unblocking, a later end and no end where there was one give access: they
// wait for another administrator while Two administrators is on (ADR 0019).
// Blocking and an earlier end never wait.
func (s *Store) setAccessTerm(actor, server, id, person string, change func(*accessTerm), now time.Time, notes ...activityEntry) error {
	return s.setAccessTermAct(act{actor: actor}, server, id, person, change, now, notes...)
}

func (s *Store) setAccessTermAct(a act, server, id, person string, set func(*accessTerm), now time.Time, notes ...activityEntry) error {
	if !validID(person) {
		return errRefused
	}
	return s.changeServerAccountAct(a, server, id, now, false, func(tx *bolt.Tx, acc *serverAccount) error {
		if _, listed := slices.BinarySearch(acc.People, person); !listed {
			return errMissing
		}
		t := acc.term(person)
		before := t
		set(&t)
		if t == before {
			return errUnchanged
		}
		if t.Person != before.Person || t.Open != before.Open {
			return errRefused // only the block and the end change here
		}
		if t.Until != before.Until && t.Until != 0 && (t.Until < now.Add(untilSoonest).Unix() || t.Until > now.Add(untilLatest).Unix()) {
			return errRefused
		}
		unblocks, later := before.Blocked && !t.Blocked, before.Until != 0 && (t.Until == 0 || t.Until > before.Until)
		switch {
		case unblocks && t.Until != before.Until:
			return errRefused // one change at a time
		case unblocks:
			if e := s.gate(tx, a, change{Kind: "access-unblocked", Server: server, Account: id, Person: person}); e != nil {
				return e
			}
		case later:
			if e := s.gate(tx, a, change{Kind: "access-until", Server: server, Account: id, Person: person, Until: t.Until, WasUntil: before.Until}); e != nil {
				return e
			}
		}
		// Blocking also closes a time a request approved, so unblocking
		// never brings an approval back by itself (ADR 0019).
		if t.Blocked {
			t.Open = 0
		}
		acc.setTerm(t)
		return nil
	}, notes...)
}

// setAccountApprover names an approver to answer an account's requests, or
// takes them off (ADR 0019). Only someone whose role is approver is named.
// Naming one waits for another administrator while Two administrators is on.
func (s *Store) setAccountApprover(actor, server, id, person string, on bool, now time.Time, notes ...activityEntry) error {
	return s.setAccountApproverAct(act{actor: actor}, server, id, person, on, now, notes...)
}

func (s *Store) setAccountApproverAct(a act, server, id, person string, on bool, now time.Time, notes ...activityEntry) error {
	if !validID(person) || a.change != "" && !on {
		return errRefused
	}
	return s.changeServerAccountAct(a, server, id, now, false, func(tx *bolt.Tx, acc *serverAccount) error {
		return s.setListed(tx, &acc.Approvers, person, on, maxApprovers, func(tx *bolt.Tx, person string) error {
			p, e := s.readAccount(tx, person)
			if e != nil {
				return errMissing
			}
			if p.Role != roleApprover {
				return errRefused
			}
			return s.gate(tx, a, change{Kind: "approver-added", Server: server, Account: id, Person: person})
		})
	}, notes...)
}

// setListed puts person on a sorted list of at most limit, once may lets
// them, or takes them off. errUnchanged when it is already so.
func (s *Store) setListed(tx *bolt.Tx, list *[]string, person string, on bool, limit int, may func(*bolt.Tx, string) error) error {
	at, listed := slices.BinarySearch(*list, person)
	switch {
	case on == listed:
		return errUnchanged
	case !on:
		dropID(list, person)
		return nil
	}
	if len(*list) >= limit {
		return errRefused
	}
	if e := may(tx, person); e != nil {
		return e
	}
	*list = slices.Insert(*list, at, person)
	return nil
}

// setAccountLongest sets the most a request for the account may ask for,
// one of requestTimes (ADR 0019). Requests already sent keep their time. A
// longer time waits for another administrator while Two administrators is
// on.
func (s *Store) setAccountLongest(actor, server, id string, seconds int64, now time.Time, notes ...activityEntry) error {
	return s.setAccountLongestAct(act{actor: actor}, server, id, seconds, now, notes...)
}

func (s *Store) setAccountLongestAct(a act, server, id string, seconds int64, now time.Time, notes ...activityEntry) error {
	if !slices.Contains(requestTimes, seconds) {
		return errRefused
	}
	return s.changeServerAccountAct(a, server, id, now, false, func(tx *bolt.Tx, acc *serverAccount) error {
		if acc.longest() == seconds {
			return errUnchanged
		}
		if seconds > acc.longest() || a.change != "" {
			if e := s.gate(tx, a, change{Kind: "longest-changed", Server: server, Account: id, Seconds: seconds, WasSeconds: acc.longest()}); e != nil {
				return e
			}
		}
		acc.Longest = seconds
		if seconds == defaultLongest {
			acc.Longest = 0
		}
		return nil
	}, notes...)
}

// errUnchanged: the change asked for is already so. Nothing is written and
// nothing recorded.
var errUnchanged = errors.New("already so")

// expireAccess takes a person off an account once the end set for them has
// passed (ADR 0016), recorded with no administrator; their mark goes with
// them. It does nothing when their end moved or went since it was seen:
// until must be the one stored.
func (s *Store) expireAccess(id, person string, until int64, now time.Time, note activityEntry) error {
	notes := []activityEntry{note}
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		a, revision, e := s.serverAccount(tx, id)
		if e != nil {
			return e
		}
		at, listed := slices.BinarySearch(a.People, person)
		if t := a.term(person); !listed || t.Until != until || until == 0 || now.Unix() < until {
			return errMissing
		}
		a.People = slices.Delete(a.People, at, at+1)
		dropID(&a.NeedsApproval, person)
		a.setTerm(accessTerm{Person: person})
		s.reach(tx, a, notes)
		return s.putServerAccount(tx, a, revision)
	})
}

// endApprovedTime closes the time a request approved for someone who needs
// approval once it has passed (ADR 0019), recorded with no administrator.
// They stay on the account, and may ask again. It does nothing when the time
// moved or went since it was seen: open must be the one stored.
func (s *Store) endApprovedTime(id, person string, open int64, now time.Time, note activityEntry) error {
	notes := []activityEntry{note}
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		a, revision, e := s.serverAccount(tx, id)
		if e != nil {
			return e
		}
		_, listed := slices.BinarySearch(a.People, person)
		t := a.term(person)
		if !listed || open == 0 || t.Open != open || now.Unix() < open {
			return errMissing
		}
		t.Open = 0
		a.setTerm(t)
		s.reach(tx, a, notes)
		return s.putServerAccount(tx, a, revision)
	})
}

// replaceAccountPassword takes a new password at once, on every server the
// account is on: the administrator changed it on them first.
func (s *Store) replaceAccountPassword(actor, server, id, secret string, now time.Time, notes ...activityEntry) error {
	return s.changeServerAccount(actor, server, id, now, true, func(_ *bolt.Tx, a *serverAccount) error {
		if a.Current.Kind != "password" {
			return errRefused
		}
		next, e := newAccountSecret("password", a.Current.Username, secret)
		if e != nil {
			return e
		}
		a.Current, a.Generation = next, a.Generation+1
		return nil
	}, notes...)
}

// useAccountPassword turns a key account into a password account at once
// (ADR 0018): the password typed is used from the next session on, on every
// server it is on, and the key is destroyed, with any key waiting to replace
// it. Open sessions stay; a lease granted with the key is refused.
func (s *Store) useAccountPassword(actor, server, id, secret string, now time.Time, notes ...activityEntry) error {
	return s.changeServerAccount(actor, server, id, now, true, func(_ *bolt.Tx, a *serverAccount) error {
		if a.Current.Kind != "ssh-key" {
			return errRefused
		}
		c, e := newAccountSecret("password", a.Current.Username, secret)
		if e != nil {
			return e
		}
		a.Current, a.Next, a.Generation = c, nil, a.Generation+1
		for i := range a.Links {
			a.Links[i].Used = false
		}
		return nil
	}, notes...)
}

// fromPassword says, in each note about a waiting key, when the key is to
// replace a password rather than a key.
func fromPassword(a serverAccount, notes []activityEntry) {
	if a.Current.Kind != "password" {
		return
	}
	for i := range notes {
		if notes[i].Detail == nil {
			notes[i].Detail = map[string]string{}
		}
		notes[i].Detail["from"] = "password"
	}
}

// nextAccountKey makes the key that will replace the current key, or the
// password of an account on SSH servers only (ADR 0018), which keeps working
// until the switch. A key made earlier and not switched to is replaced.
func (s *Store) nextAccountKey(actor, server, id string, now time.Time, notes ...activityEntry) error {
	return s.changeServerAccount(actor, server, id, now, true, func(tx *bolt.Tx, a *serverAccount) error {
		for _, link := range a.Links {
			if w, e := s.server(tx, link.Server); e != nil || w.Protocol != "ssh" {
				return errRefused
			}
		}
		fromPassword(*a, notes)
		next, e := newAccountSecret("ssh-key", a.Current.Username, "")
		if e != nil {
			return e
		}
		a.Next = &next
		return nil
	}, notes...)
}

// switchAccountKey makes the waiting key the one used on every server, and
// destroys the old key or forgets the password. The fingerprint is the one
// the administrator saw, so a key made again meanwhile is not switched to
// unseen. The new key has opened a session nowhere yet.
func (s *Store) switchAccountKey(actor, server, id, fingerprint string, now time.Time, notes ...activityEntry) error {
	return s.changeServerAccount(actor, server, id, now, true, func(_ *bolt.Tx, a *serverAccount) error {
		if a.Next == nil {
			return errMissing
		}
		if a.Next.Fingerprint != fingerprint {
			return errDuplicate
		}
		fromPassword(*a, notes)
		a.Current, a.Next, a.Generation = *a.Next, nil, a.Generation+1
		for i := range a.Links {
			a.Links[i].Used = false
		}
		return nil
	}, notes...)
}

// dropNextAccountKey destroys a waiting key; the current key or password
// stays.
func (s *Store) dropNextAccountKey(actor, server, id string, now time.Time, notes ...activityEntry) error {
	return s.changeServerAccount(actor, server, id, now, true, func(_ *bolt.Tx, a *serverAccount) error {
		if a.Next == nil {
			return errMissing
		}
		fromPassword(*a, notes)
		a.Next = nil
		return nil
	}, notes...)
}

// takeAccountOff takes an account off one server, which ends its sessions
// there, and removes it when that was its last. A note of the kind
// "account-taken-off" then becomes "account-removed". A record that no
// longer reads is removed whole: removing it can only take access away.
func (s *Store) takeAccountOff(actor, server, id string, notes ...activityEntry) error {
	return s.changeServers(actor, func(tx *bolt.Tx) error {
		b := tx.Bucket(serverAccountBucket)
		if w, e := s.server(tx, server); e != nil || w.Removed || !validID(id) || b == nil || b.Get([]byte(id)) == nil {
			return errMissing
		}
		a, revision, e := s.serverAccount(tx, id)
		if e != nil {
			return b.Delete([]byte(id))
		}
		_, at, on := a.linkOn(server)
		if !on {
			return errMissing
		}
		for i := range notes {
			notes[i].Account, notes[i].AccountName = a.ID, a.Current.Username
		}
		if len(a.Links) == 1 {
			for i := range notes {
				if notes[i].Kind == "account-taken-off" {
					notes[i].Kind = "account-removed"
				}
			}
			return b.Delete([]byte(id))
		}
		a.Links = slices.Delete(a.Links, at, at+1)
		return s.putServerAccount(tx, a, revision)
	}, notes...)
}

// removeServerAccount destroys an account on every server, even one that no
// longer reads: removing it can only take access away.
func (s *Store) removeServerAccount(actor, id string, notes ...activityEntry) error {
	return s.changeServers(actor, func(tx *bolt.Tx) error {
		b := tx.Bucket(serverAccountBucket)
		if !validID(id) || b == nil || b.Get([]byte(id)) == nil {
			return errMissing
		}
		if a, _, e := s.serverAccount(tx, id); e == nil {
			s.reach(tx, a, notes)
		}
		return b.Delete([]byte(id))
	}, notes...)
}

// dropServerAccounts takes every account off a server, in the transaction
// that removes the server, and removes those it was the last server of.
func (s *Store) dropServerAccounts(tx *bolt.Tx, server string) error {
	b := tx.Bucket(serverAccountBucket)
	if b == nil {
		return nil
	}
	var ids []string
	if b.ForEach(func(k, _ []byte) error { ids = append(ids, string(k)); return nil }) != nil {
		return errRefused
	}
	for _, id := range ids {
		a, revision, e := s.serverAccount(tx, id)
		if e != nil {
			return errRefused
		}
		_, at, on := a.linkOn(server)
		switch {
		case !on:
		case len(a.Links) == 1:
			if b.Delete([]byte(id)) != nil {
				return errRefused
			}
		default:
			a.Links = slices.Delete(a.Links, at, at+1)
			if s.putServerAccount(tx, a, revision) != nil {
				return errRefused
			}
		}
	}
	return nil
}

// dropPerson takes a person off every account, with their mark, and off its
// approvers, in the transaction that deletes them or makes them an auditor.
func (s *Store) dropPerson(tx *bolt.Tx, person string) error {
	return s.dropFromAccounts(tx, func(a *serverAccount) bool {
		at, listed := slices.BinarySearch(a.People, person)
		if listed {
			a.People = slices.Delete(a.People, at, at+1)
			dropID(&a.NeedsApproval, person)
			a.setTerm(accessTerm{Person: person})
		}
		approved := dropID(&a.Approvers, person)
		return listed || approved
	})
}

// dropApprover takes someone who stopped being an approver off every
// account's approvers, in the transaction that changes their role.
func (s *Store) dropApprover(tx *bolt.Tx, person string) error {
	return s.dropFromAccounts(tx, func(a *serverAccount) bool { return dropID(&a.Approvers, person) })
}

// dropFromAccounts applies drop to every account and writes those it
// changed.
func (s *Store) dropFromAccounts(tx *bolt.Tx, drop func(*serverAccount) bool) error {
	list, e := s.serverAccounts(tx, "")
	if e != nil {
		return errRefused
	}
	for _, a := range list {
		if !drop(&a) {
			continue
		}
		_, revision, e := s.serverAccount(tx, a.ID)
		if e != nil || s.putServerAccount(tx, a, revision) != nil {
			return errRefused
		}
	}
	return nil
}

// dropID removes id from a sorted list, reporting whether it was there.
func dropID(list *[]string, id string) bool {
	at, on := slices.BinarySearch(*list, id)
	if on {
		*list = slices.Delete(*list, at, at+1)
		if len(*list) == 0 {
			*list = nil
		}
	}
	return on
}

// markAccountUsed records, once per server, that the account's key with this
// fingerprint has opened a session there. Its secret and generation stay as
// they are.
func (s *Store) markAccountUsed(id, server, fingerprint string, notes ...activityEntry) error {
	return s.update(func(tx *bolt.Tx) error {
		a, revision, e := s.serverAccount(tx, id)
		if e != nil || a.Current.Kind != "ssh-key" || a.Current.Fingerprint != fingerprint {
			return errRefused
		}
		link, at, on := a.linkOn(server)
		if !on {
			return errRefused
		}
		// Only the first use is recorded: two sessions starting together
		// mark it once.
		if link.Used {
			return nil
		}
		a.Links[at].Used = true
		if e = s.putServerAccount(tx, a, revision); e != nil {
			return e
		}
		return s.appendActivity(tx, time.Now(), notes...)
	})
}

// serverAccountV1 is an account as an earlier version kept it: on one server.
type serverAccountV1 struct {
	ID         string       `json:"id"`
	Server     string       `json:"server"`
	Current    Credential   `json:"current"`
	Next       *Credential  `json:"next,omitempty"`
	Generation uint64       `json:"generation"`
	People     []string     `json:"people,omitempty"`
	Terms      []accessTerm `json:"terms,omitempty"`
	SetBy      string       `json:"set_by"`
	Set        int64        `json:"set"`
}

func (serverAccountV1) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[server account redacted]")
}

// convertAccounts turns every account an earlier version kept into an
// account on that one server (ADR 0018), in tx: the same ID, secret,
// generation, people, terms and record of who set it, and one link with the
// account's ID, so the pages, sessions and leases that named it still do.
// Whether its key opened a session moves to the link. Each record must read
// on its listed server, as the service read it; one that does not refuses the
// whole conversion, and the earlier records are dropped only with it.
func (s *Store) convertAccounts(tx *bolt.Tx) error {
	old := tx.Bucket(serverAccountV1Bucket)
	if old == nil {
		return nil
	}
	var list []serverAccount
	if old.ForEach(func(k, v []byte) error {
		server, id, ok := strings.Cut(string(k), "/")
		if !ok || !validID(server) || !validID(id) || len(list) >= maxAllAccounts {
			return errRefused
		}
		plain, _, e := s.unseal("server-account", server, id, v)
		if e != nil {
			return errRefused
		}
		defer clear(plain)
		var was serverAccountV1
		if decodeRecord(plain, &was, 64*1024) != nil || was.ID != id || was.Server != server || was.Current.Used && was.Current.Kind != "ssh-key" {
			return errRefused
		}
		used := was.Current.Used
		was.Current.Used = false
		list = append(list, serverAccount{ID: id, Links: []accountLink{{ID: id, Server: server, Used: used}}, Current: was.Current, Next: was.Next,
			Generation: was.Generation, People: was.People, Terms: was.Terms, SetBy: was.SetBy, Set: was.Set})
		return nil
	}) != nil {
		return errRefused
	}
	if tx.DeleteBucket(serverAccountV1Bucket) != nil {
		return errRefused
	}
	for _, a := range list {
		if b := tx.Bucket(serverAccountBucket); b != nil && b.Get([]byte(a.ID)) != nil {
			return errRefused
		}
		if s.putServerAccount(tx, a, 0) != nil {
			return errRefused
		}
	}
	return nil
}

// accountView is what administrators and auditors see of an account: never
// its secret, nor its links' IDs.
type accountView struct {
	ID              string   `json:"id"`
	Kind            string   `json:"kind"`
	Username        string   `json:"username"`
	Line            string   `json:"line,omitempty"`        // a key's line for the servers' authorized_keys
	Fingerprint     string   `json:"fingerprint,omitempty"` // a key's
	Next            string   `json:"next,omitempty"`        // the line of a key waiting for the switch
	NextFingerprint string   `json:"next_fingerprint,omitempty"`
	People          []string `json:"people"`
	// Terms of the people who have one (ADR 0016).
	Terms []accessTerm `json:"terms"`
	SetBy string       `json:"set_by"`
	Set   int64        `json:"set"`
	// Servers are the servers it is on (ADR 0018), in ID order, each with
	// whether its key has opened a session there.
	Servers []accountPlace `json:"servers"`
	// NeedsApproval, Approvers and Longest are who on it needs approval, the
	// approvers named to answer their requests, and the most a request may
	// ask for, in seconds (ADR 0019). A term's open is the end of a time a
	// request approved.
	NeedsApproval []string `json:"needs_approval"`
	Approvers     []string `json:"approvers"`
	Longest       int64    `json:"longest"`
}

// accountPlace is one server an account is on, and whether its key has
// opened a session there.
type accountPlace struct {
	Server string `json:"server"`
	Used   bool   `json:"used,omitempty"`
}

// view is the account as an administrator or auditor sees it: never its
// secret.
func (a serverAccount) view() accountView {
	v := accountView{ID: a.ID, Kind: a.Current.Kind, Username: a.Current.Username, Line: accountLine(a.Current), Fingerprint: a.Current.Fingerprint,
		People: append([]string{}, a.People...), Terms: append([]accessTerm{}, a.Terms...), SetBy: a.SetBy, Set: a.Set, Servers: make([]accountPlace, 0, len(a.Links)),
		NeedsApproval: append([]string{}, a.NeedsApproval...), Approvers: append([]string{}, a.Approvers...), Longest: a.longest()}
	for _, link := range a.Links {
		v.Servers = append(v.Servers, accountPlace{Server: link.Server, Used: link.Used})
	}
	if a.Next != nil {
		v.Next, v.NextFingerprint = accountLine(*a.Next), a.Next.Fingerprint
	}
	return v
}
