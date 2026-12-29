package identity

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"
)

// The activity record (ADR 0012): who did what, where and when. Entries go
// into sealed blocks of the part of the record they belong to (activityPart),
// each entry chained to the one before it there by an HMAC keyed for this
// alone. The head of each chain lives in the store's authenticated metadata.
// An entry is written in the same transaction as the change it records.
const (
	// activityBlockBytes bounds one block's entries before sealing; a block
	// of entries stays well under the 96 KiB a sealed record may hold.
	activityBlockBytes = 32 * 1024
	// activityKeep is how long entries stay.
	activityKeep = 366 * 24 * time.Hour
	// activityEntryBytes bounds one entry; a path is the longest part.
	activityEntryBytes = 6 * 1024
)

// activityEntry is one line of the record. Every word in Kind and Detail is
// one of a fixed set (activityKinds); names are copied in when the entry is
// written, so a later rename or removal keeps its meaning.
type activityEntry struct {
	Seq         uint64            `json:"seq"`
	Time        int64             `json:"time"`
	Kind        string            `json:"kind"`
	Actor       string            `json:"actor,omitempty"`
	ActorName   string            `json:"actor_name,omitempty"`
	Source      string            `json:"source,omitempty"`
	Person      string            `json:"person,omitempty"`
	PersonName  string            `json:"person_name,omitempty"`
	Server      string            `json:"server,omitempty"`
	ServerName  string            `json:"server_name,omitempty"`
	Account     string            `json:"account,omitempty"`
	AccountName string            `json:"account_name,omitempty"`
	Detail      map[string]string `json:"detail,omitempty"`
	MAC         []byte            `json:"mac,omitempty"`
}

// activityKinds is every kind of entry and the details it may carry.
var activityKinds = map[string][]string{
	// Signing in, and a person's own account.
	"first-admin":      nil,
	"signed-in":        {"factor", "passkey"}, // passkey: its name, when factor is "passkey"
	"sign-in-refused":  {"count", "step"},
	"confirmed":        {"factor", "passkey"},
	"confirm-refused":  {"factor"},
	"signed-out":       {"why"},
	"invite-taken":     nil,
	"reset-taken":      nil,
	"phone-set":        nil,
	"phone-replaced":   nil,
	"password-changed": nil,
	"recovery-renewed": nil,
	// Passkeys (ADR 0022), by their names: one added or removed by its
	// person, and one whose counter went back, which suggests a copy.
	"passkey-added":   {"passkey"},
	"passkey-removed": {"passkey"},
	"passkey-counter": {"passkey"},
	// Passkeys only (ADR 0022, part 3), turned on or off by its person.
	"passkeys-only-on":  nil,
	"passkeys-only-off": nil,
	// People.
	"person-invited":   {"role", "asked"},
	"role-changed":     {"role", "asked"},
	"person-blocked":   {"asked"},
	"person-unblocked": {"asked"},
	"phone-reset":      nil,
	"password-reset":   nil,
	"person-restarted": {"asked"},
	"person-deleted":   {"asked"},
	// Who this Keybash is for (ADR 0021): the first answer, and each move
	// after it ("to" is personal or team). A move with no actor came from a
	// person added at the server's console.
	"mode-chosen":  {"to"},
	"mode-changed": {"to"},
	// Servers and their accounts.
	"server-added":    {"protocol", "fingerprint", "address", "unchecked", "folder"},
	"server-renamed":  {"to"},
	"server-picture":  {"system"},
	"server-files":    {"files"},
	"server-identity": {"fingerprint", "asked"},
	"server-address":  {"from", "to", "fingerprint", "unchecked", "asked"}, // moved (ADR 0005); fingerprint when the identity changed
	"server-removed":  nil,
	// What the gateway read of an RDP server, with no actor (ADR 0024): it
	// shows another certificate than its pin, or its pin ended. Never the
	// fingerprint it read: that comes from the server's own screen.
	"server-certificate-changed": nil,
	"server-certificate-ended":   {"until"},
	// "servers" is how many servers an account change reaches, when more
	// than one (ADR 0018); with one, the entry names it.
	"account-added":          {"kind", "servers"},
	"account-person-added":   {"servers", "asked"},
	"account-person-removed": {"servers"},
	"account-password":       {"servers"},
	"account-key-made":       {"servers", "from"}, // from: "password" for a key to replace one
	"account-key-dropped":    {"servers", "from"},
	"account-key-switched":   {"servers", "from"},
	"account-kind-password":  {"servers"}, // a key account became a password account (ADR 0018)
	"account-key-used":       nil,
	"account-removed":        {"servers"},
	// An account put on one more server, or taken off one (ADR 0018), and a
	// password typed to put one on that was not its own.
	"account-put-on":      {"asked"}, // asked: see two-admins-on below
	"account-taken-off":   nil,
	"account-proof-wrong": nil,
	// A listed person's term on an account (ADR 0016): blocked, unblocked,
	// their end set or removed, and taken off when it passed (no actor).
	"access-blocked":   {"servers"},
	"access-unblocked": {"servers", "asked"},
	"access-until":     {"until", "servers", "asked"},
	"access-expired":   {"until", "servers"},
	// Access on request (ADR 0019): someone put on an account needing
	// approval (may-ask-added: May ask, before Needs approval, was kept as
	// its own list), someone on it coming to need approval or to connect
	// directly, the approvers named to answer, the most a request may ask
	// for, and each request: sent, withdrawn, approved or not (with the
	// approver's reason), expired unanswered (no actor), ended early by its
	// approver, and its time over (no actor). may-ask-removed is no longer
	// written, and still read.
	"may-ask-added":       {"servers", "asked"},
	"may-ask-removed":     {"servers"},
	"approval-required":   {"servers"},
	"approval-lifted":     {"servers", "asked"},
	"approved-time-ended": {"until", "servers"},
	"approver-added":      {"servers", "asked"},
	"approver-removed":    {"servers"},
	"longest-changed":     {"seconds", "servers", "asked"},
	"access-requested":    {"request", "seconds", "reason", "servers"},
	"request-withdrawn":   {"request", "servers"},
	"request-approved":    {"request", "seconds", "until", "servers"},
	"request-denied":      {"request", "reason", "servers"},
	"request-expired":     {"request", "why", "servers"},
	"request-ended":       {"request", "servers"},
	// Two administrators (ADR 0019), which an earlier version had: the
	// setting turned on, or off once another administrator approved it; and
	// each change that waited: asked, denied, withdrawn by its asker, or
	// expired (no actor). An approved change was recorded as itself, by the
	// administrator who approved it, with "asked" naming the one who asked
	// for it. None of these, and no "asked", is written since 9 December
	// 2026; a record from before still reads.
	"two-admins-on":    nil,
	"two-admins-off":   {"asked"},
	"change-asked":     {"change", "kind", "name", "role", "until", "seconds", "fingerprint", "to", "adding", "servers"},
	"change-denied":    {"change", "kind", "servers"},
	"change-withdrawn": {"change", "kind", "servers"},
	"change-expired":   {"change", "kind", "why", "servers"},
	// Server folders (ADR 0017): made, renamed (with the old name), removed,
	// and a server moved into one ("to") or out of one (no detail).
	"server-folder-made":    {"name"},
	"server-folder-renamed": {"name", "to"},
	"server-folder-removed": {"name"},
	"server-moved":          {"to"},
	// Sessions and files.
	"session-started": {"session", "mode"},
	"session-ended":   {"session", "seconds", "why"},
	// An administrator ended someone's session on the Sessions page (ADR 0014).
	"session-stopped": {"session"},
	"file-downloaded": {"path", "size", "outcome", "cut"},
	"file-uploaded":   {"path", "size", "outcome", "cut"},
	"file-replaced":   {"path", "size", "outcome", "cut"},
	"folder-made":     {"path", "outcome", "cut"},
	"renamed":         {"path", "to", "outcome", "cut"},
	"file-deleted":    {"path", "outcome", "cut"},
	"folder-deleted":  {"path", "outcome", "cut"},
	// The operations of one Files session past what the record lists of one
	// person: how many, the downloads and uploads among them, how many
	// failed, and the bytes that moved.
	"files-not-listed": {"count", "downloads", "uploads", "failed", "size"},
	// Terminal command lines, as the screen showed them at Enter ("above":
	// how many lines of it were not on the screen; "unsure": it may not be
	// whole; "late": read when the shell took it), and the lines only counted:
	// in a full-screen program, where the screen showed nothing, pasted and not
	// run, or past what the record lists of one person.
	"command":            {"line", "above", "cut", "unsure", "late"},
	"commands-not-shown": {"count", "why"},
	// The server's console, and the record itself.
	"console-account-added":     nil,
	"console-account-recovered": {"what"},
	"console-setup-code":        nil,
	"console-two-admins-off":    nil, // the host turned Two administrators off (an earlier version)
	"restored":                  nil,
	// Old entries left a part of the record ("of": work or refused, else the
	// main one), "young" when that was too soon; and a person whose entries
	// took all the room one person has ("of": work or changes).
	"record-trimmed": {"count", "until", "of", "young"},
	"record-limit":   {"of"},
	// The update check (ADR 0013): the daily check turned on or off, a
	// release list that did not verify with the release key, and a newer
	// signed release the daily check found (ADR 0024), by its name.
	"updates-daily":      {"to"},
	"release-unverified": nil,
	"release-newer":      {"release"},
	// Keybash's own certificate (ADR 0037). With no actor: a new one from the
	// server's files taken into use, or refused and why, in a word of
	// webcert's; the one in use about to end, or ended; and one from a page
	// that no browser took within its minute. By an administrator: a request
	// made here and for which kind of key, deleted, and a new one put in
	// place, by its request's key or their own.
	"web-certificate-taken":    {"until"},
	"web-certificate-refused":  {"why"},
	"web-certificate-ends":     {"until"},
	"web-certificate-ended":    {"until"},
	"web-certificate-undone":   nil,
	"web-certificate-asked":    {"key"},
	"web-certificate-dropped":  nil,
	"web-certificate-replaced": {"until", "way"},
	// Copies on this server (ADR 0015): made by the schedule (no actor) or by
	// an administrator, failed and why, downloaded, and the schedule changed.
	"backup-made":       {"copy", "replaces", "blocks", "looks"},
	"backup-failed":     {"why"},
	"backup-downloaded": {"copy"},
	"backups-changed":   {"every", "keep"},
	// Alerts (ADR 0024): a channel set up or changed, a channel turned off
	// (its secret forgotten), the groups chosen (each "on" or "off"), and a
	// test message, recorded before it leaves. Which channel, never its chat,
	// server, addresses or secret.
	"alerts-channel-set": {"channel"},
	"alerts-channel-off": {"channel"},
	"alerts-groups":      {"security", "requests", "health"},
	"alerts-test":        {"channel"},
}

// valid checks an entry's shape before it is chained: a known kind, only its
// own details, IDs and sizes in bounds, and text that is text.
func (e activityEntry) valid() bool {
	allowed, known := activityKinds[e.Kind]
	if !known || e.Time <= 0 || len(e.Detail) > len(allowed) {
		return false
	}
	for _, id := range []string{e.Actor, e.Person, e.Server, e.Account} {
		if id != "" && !validID(id) {
			return false
		}
	}
	for _, text := range []string{e.ActorName, e.PersonName, e.ServerName, e.AccountName} {
		if len(text) > 160 || !utf8.ValidString(text) {
			return false
		}
	}
	if len(e.Source) > 64 || !utf8.ValidString(e.Source) {
		return false
	}
	for key, value := range e.Detail {
		limit := 256
		if key == "path" || key == "to" || key == "line" || key == "reason" {
			limit = 4096
		}
		if !contains(allowed, key) || value == "" || len(value) > limit || !utf8.ValidString(value) {
			return false
		}
	}
	return true
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// activityBlock is one sealed block: consecutive entries from First.
type activityBlock struct {
	First   uint64          `json:"first"`
	Entries []activityEntry `json:"entries"`
}

func blockID(n uint64) string  { return fmt.Sprintf("%032x", n) }
func blockKey(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

// chain is the HMAC that ties an entry to everything before it in its part.
func (s *Store) chain(part *activityPart, previous []byte, e activityEntry) []byte {
	e.MAC = nil
	data, _ := json.Marshal(e)
	h := hmac.New(sha256.New, s.activityKey[:])
	if part != recordMain {
		_, _ = h.Write([]byte(part.seal + "/"))
	}
	_, _ = h.Write(previous)
	_, _ = h.Write(binary.BigEndian.AppendUint64(nil, e.Seq))
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func (s *Store) readBlock(b *bolt.Bucket, part *activityPart, n uint64) (activityBlock, uint64, error) {
	var block activityBlock
	var plain []byte
	var revision uint64
	if s.guard(func() (e error) {
		plain, revision, e = s.unseal(part.seal, s.instance, blockID(n), b.Get(blockKey(n)))
		return e
	}) != nil {
		return block, 0, errRefused
	}
	defer clear(plain)
	if decodeRecord(plain, &block, activityBlockBytes+activityEntryBytes) != nil || len(block.Entries) == 0 {
		return activityBlock{}, 0, errRefused
	}
	return block, revision, nil
}

func (s *Store) writeBlock(tx *bolt.Tx, b *bolt.Bucket, part *activityPart, n, revision uint64, block activityBlock) error {
	plain, e := json.Marshal(block)
	if e != nil {
		return errRefused
	}
	sealed, e := s.seal(tx, part.seal, s.instance, blockID(n), revision, plain)
	clear(plain)
	if e != nil {
		return e
	}
	return b.Put(blockKey(n), sealed)
}

// appendActivity chains entries onto their parts of the record inside tx. Each
// entry's names are filled from its IDs where they are still known. Before
// that, old blocks leave a part that is over its size or age, with an entry
// that says so. An entry its person has no room for is errRecordLimit.
func (s *Store) appendActivity(tx *bolt.Tx, now time.Time, entries ...activityEntry) error {
	return s.appendEntries(tx, now, false, entries)
}

// appendEntries is appendActivity; paid entries took their room before.
func (s *Store) appendEntries(tx *bolt.Tx, now time.Time, paid bool, entries []activityEntry) error {
	if len(entries) == 0 {
		return nil
	}
	// A part nothing is written to still loses what is too old, once an hour.
	all := now.Sub(s.trimmedAll).Abs() >= time.Hour
	for _, part := range activityParts {
		if !all && !slices.ContainsFunc(entries, func(e activityEntry) bool { return partOf(e) == part }) {
			continue
		}
		if e := s.trimActivity(tx, part, now); e != nil {
			return e
		}
	}
	if all {
		s.trimmedAll = now
	}
	for _, entry := range entries {
		if e := s.chainEntry(tx, partOf(entry), s.named(tx, entry, now), now, paid); e != nil {
			return e
		}
	}
	return nil
}

// named copies in the names an entry's IDs have now, and its time.
func (s *Store) named(tx *bolt.Tx, e activityEntry, now time.Time) activityEntry {
	if e.Time == 0 {
		e.Time = now.Unix()
	}
	if e.Actor != "" && e.ActorName == "" {
		if a, err := s.readAccount(tx, e.Actor); err == nil {
			e.ActorName = a.Username
		}
	}
	if e.Person != "" && e.PersonName == "" {
		if a, err := s.readAccount(tx, e.Person); err == nil {
			e.PersonName = a.Username
		}
	}
	if e.Server != "" && e.ServerName == "" && tx.Bucket(serverBucket) != nil {
		if w, err := s.server(tx, e.Server); err == nil {
			e.ServerName = w.Name
		}
	}
	if e.Account != "" && e.AccountName == "" && tx.Bucket(serverAccountBucket) != nil {
		if a, _, err := s.serverAccount(tx, e.Account); err == nil {
			e.AccountName = a.Current.Username
		}
	}
	return e
}

// cuttable are the details that may be long: a path, a new name, a command
// line.
// Escaping can make text up to six times longer, so a path of control
// characters would otherwise not fit an entry, and its operation would go
// unrecorded.
var cuttable = []string{"path", "to", "line"}

// cutFloor is what a detail keeps, encoded, while another one is still longer:
// a rename's two paths share the room.
const cutFloor = 2 * 1024

// shortened takes out of the middle of value what does not fit size bytes once
// encoded, on whole characters. Where a path or a line starts and what it ends
// with say the most: the end is the file's own name.
func shortened(value string, size int) string {
	const gap = "…"
	runes, half := []rune(value), (size-len(gap))/2
	fits := func(part func(n int) []rune) []rune {
		return part(sort.Search(len(runes), func(n int) bool {
			data, _ := json.Marshal(string(part(n + 1)))
			return len(data)-len(`""`) > half
		}))
	}
	head := fits(func(n int) []rune { return runes[:n] })
	tail := fits(func(n int) []rune { return runes[len(runes)-n:] })
	return string(head) + gap + string(tail)
}

// fitted chains an entry onto previous in part and encodes it. An entry too
// long to keep has its longest cuttable detail shortened and says so with
// "cut"; any other entry too long is refused.
func (s *Store) fitted(part *activityPart, previous []byte, entry activityEntry) (activityEntry, []byte, error) {
	for range 8 {
		entry.MAC = nil
		if !entry.valid() {
			return entry, nil, errRefused
		}
		entry.MAC = s.chain(part, previous, entry)
		data, e := json.Marshal(entry)
		if e != nil {
			return entry, nil, errRefused
		}
		over := len(data) - activityEntryBytes
		if over <= 0 {
			return entry, data, nil
		}
		key, longest := "", 0
		for _, k := range cuttable {
			if data, _ := json.Marshal(entry.Detail[k]); entry.Detail[k] != "" && len(data) > longest {
				key, longest = k, len(data)
			}
		}
		if key == "" || !contains(activityKinds[entry.Kind], "cut") {
			return entry, nil, errRefused
		}
		value := entry.Detail[key]
		encoded, _ := json.Marshal(value)
		size := len(encoded) - len(`""`) - over - len(`,"cut":"yes"`)
		if len(encoded) > cutFloor {
			size = max(size, cutFloor-len(`""`))
		}
		short := shortened(value, size)
		if len(short) >= len(value) {
			return entry, nil, errRefused
		}
		detail := maps.Clone(entry.Detail)
		detail[key], detail["cut"] = short, "yes"
		entry.Detail = detail
	}
	return entry, nil, errRefused
}

func (s *Store) chainEntry(tx *bolt.Tx, part *activityPart, entry activityEntry, now time.Time, paid bool) error {
	b, e := tx.CreateBucketIfNotExists(part.bucket)
	if e != nil {
		return errRefused
	}
	m, e := s.meta(tx)
	if e != nil {
		return e
	}
	entry.Seq = m.ActivityNext
	if entry.Seq == 0 {
		entry.Seq = 1
	}
	entry, size, e := s.fitted(part, m.head(part).MAC, entry)
	if e != nil {
		return e
	}
	if !paid && !s.takeRoom(part, entry, len(size), now) {
		return errRecordLimit
	}
	// The newest block takes the entry while it has room; otherwise a new
	// block starts. A newest block that does not read is left as it is and a
	// new one starts after it: the check then shows the break, and Keybash
	// stays usable instead of refusing every change, sign-ins included.
	n, revision, block := uint64(1), uint64(1), activityBlock{First: entry.Seq}
	if last, _ := b.Cursor().Last(); last != nil {
		n = binary.BigEndian.Uint64(last)
		current, r, err := s.readBlock(b, part, n)
		if used, _ := json.Marshal(current); err == nil && len(used)+len(size)+1 <= activityBlockBytes {
			block, revision = current, r+1
		} else {
			n++
		}
	}
	block.Entries = append(block.Entries, entry)
	if e = s.writeBlock(tx, b, part, n, revision, block); e != nil {
		return e
	}
	// Sealing counted a seal in the metadata; the head moves on that copy.
	if m, e = s.meta(tx); e != nil {
		return e
	}
	h := m.head(part)
	if h.First == 0 {
		h.First = entry.Seq
	}
	h.MAC = entry.MAC
	m.ActivityNext = entry.Seq + 1
	m.setHead(part, h)
	return s.putMeta(tx, m)
}

// trimActivity removes the oldest whole blocks of part while it is over its
// size or holds entries older than the record keeps, and records what left.
// While a page of the part does not read, nothing leaves it: taking a block
// out can need the pages beside it, and the write this is part of, perhaps a
// sign-in, would be refused with it.
func (s *Store) trimActivity(tx *bolt.Tx, part *activityPart, now time.Time) error {
	b := tx.Bucket(part.bucket)
	if b == nil {
		return nil
	}
	removed, until, forRoom, reads := 0, int64(0), false, false
	for {
		first, e := s.edge(b, false)
		last, le := s.edge(b, true)
		// The last block always stays: it holds the head.
		if e != nil || le != nil || first == last {
			break
		}
		// Blocks are numbered one after another, so the first and last say how many.
		blocks := last - first + 1
		block, _, e := s.readBlock(b, part, first)
		var newest activityEntry
		if e == nil {
			newest = block.Entries[len(block.Entries)-1]
		}
		// An oldest block that does not read stays while the part has room,
		// and leaves when it is over its size, so the part never grows past
		// it; the check shows the break either way.
		if blocks <= part.blocks && (e != nil || now.Sub(time.Unix(newest.Time, 0)) <= activityKeep) {
			break
		}
		if !reads && s.guard(func() error { return b.ForEach(func(_, _ []byte) error { return nil }) }) != nil {
			break
		}
		reads = true
		if e == nil {
			m, e := s.meta(tx)
			if e != nil {
				return e
			}
			h := m.head(part)
			h.First, h.Anchor = newest.Seq+1, newest.MAC
			m.setHead(part, h)
			if e = s.putMeta(tx, m); e != nil {
				return e
			}
			removed, until, forRoom = removed+len(block.Entries), newest.Time, forRoom || blocks > part.blocks
		}
		if b.Delete(blockKey(first)) != nil {
			return errRefused
		}
	}
	if removed == 0 {
		return nil
	}
	m, e := s.meta(tx)
	if e != nil {
		return e
	}
	// The entry stays in the part it is about: a flood there writes nothing
	// into another.
	note := trimmed(&m, part, removed, until, forRoom, now)
	if e = s.putMeta(tx, m); e != nil {
		return e
	}
	return s.chainEntry(tx, part, note, now, true)
}

// record writes entries in their own transaction: for what changes nothing
// else in the store (a sign-out, a session's start and end, a file moved).
func (s *Store) record(now time.Time, entries ...activityEntry) error {
	return s.updateWhy(func(tx *bolt.Tx) error { return s.appendActivity(tx, now, entries...) })
}

// activityCheck is the result of walking the whole chain.
type activityCheck struct {
	Entries uint64
	Broken  bool
	At      uint64 // the first entry that does not follow, when broken
}

// checkActivity walks each part of the record from where it starts to its
// head: every entry must follow the one before it, every block its
// predecessor, and the last entry must be the head the metadata names.
func (s *Store) checkActivity(tx *bolt.Tx) activityCheck {
	m, e := s.meta(tx)
	if e != nil {
		return activityCheck{Broken: true}
	}
	var all activityCheck
	for _, part := range activityParts {
		check := s.checkPart(tx, part, m.head(part), m.ActivityNext)
		all.Entries += check.Entries
		if check.Broken && (!all.Broken || check.At < all.At) {
			all.Broken, all.At = true, check.At
		}
	}
	return all
}

func (s *Store) checkPart(tx *bolt.Tx, part *activityPart, h activityHead, end uint64) activityCheck {
	// next is the lowest number the next entry can have: the parts are
	// numbered together, so each skips what the others hold.
	next, previous := max(h.First, 1), h.Anchor
	check := activityCheck{}
	broken := func() activityCheck { check.Broken, check.At = true, next; return check }
	b := tx.Bucket(part.bucket)
	if b == nil {
		if h.MAC != nil {
			return broken()
		}
		return check
	}
	c := b.Cursor()
	for k, _ := c.First(); k != nil; k, _ = c.Next() {
		if len(k) != 8 {
			return broken()
		}
		block, _, err := s.readBlock(b, part, binary.BigEndian.Uint64(k))
		if err != nil || block.First != block.Entries[0].Seq {
			return broken()
		}
		for _, entry := range block.Entries {
			if entry.Seq < next || entry.Seq >= end || !entry.valid() || subtle.ConstantTimeCompare(entry.MAC, s.chain(part, previous, entry)) != 1 {
				return broken()
			}
			previous, next = entry.MAC, entry.Seq+1
			check.Entries++
		}
	}
	if !hmac.Equal(previous, h.MAC) {
		return broken()
	}
	return check
}

// activityFilter narrows a page of the record.
type activityFilter struct {
	Person, Server string
	Kinds          map[string]bool
	From, To       int64 // unix seconds, inclusive; zero for open
}

func (f activityFilter) matches(e activityEntry) bool {
	if f.Person != "" && e.Actor != f.Person && e.Person != f.Person {
		return false
	}
	if f.Server != "" && e.Server != f.Server {
		return false
	}
	if len(f.Kinds) > 0 && !f.Kinds[e.Kind] {
		return false
	}
	return (f.From == 0 || e.Time >= f.From) && (f.To == 0 || e.Time <= f.To)
}

// readActivity returns up to limit entries, newest first, numbered below
// before (zero for the newest), that match the filter, and the number to ask
// before for the next page (zero when there is none).
func (s *Store) readActivity(before uint64, limit int, filter activityFilter) ([]activityEntry, uint64, error) {
	var out []activityEntry
	var more uint64
	e := s.view(func(tx *bolt.Tx) error {
		for entry := range s.activityFrom(tx, before, true) {
			if !filter.matches(entry) {
				continue
			}
			if len(out) == limit {
				more = out[len(out)-1].Seq
				return nil
			}
			entry.MAC = nil
			out = append(out, entry)
		}
		return nil
	})
	return out, more, e
}

// updateRecorded runs a change and its entries in one transaction: the names
// are taken before the change, so a removal keeps them, the entries are
// chained after it, and both commit or neither does. updateWhyRecorded keeps
// the reason the change refused with.
func (s *Store) updateRecorded(notes []activityEntry, fn func(*bolt.Tx) error) error {
	return s.update(s.recorded(notes, fn))
}

func (s *Store) updateWhyRecorded(notes []activityEntry, fn func(*bolt.Tx) error) error {
	return s.updateWhy(s.recorded(notes, fn))
}

func (s *Store) recorded(notes []activityEntry, fn func(*bolt.Tx) error) func(*bolt.Tx) error {
	if len(notes) == 0 {
		return fn
	}
	now := time.Now()
	if notes[0].Time > 0 {
		now = time.Unix(notes[0].Time, 0)
	}
	return func(tx *bolt.Tx) error {
		for i := range notes {
			notes[i] = s.named(tx, notes[i], now)
		}
		if e := fn(tx); e != nil {
			return e
		}
		return s.appendActivity(tx, now, notes...)
	}
}
