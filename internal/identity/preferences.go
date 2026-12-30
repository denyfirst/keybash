package identity

import (
	"encoding/json"
	"slices"
	"strings"

	bolt "go.etcd.io/bbolt"
)

// Optional additive namespace, like connections: an account's first saved
// choice creates it. A preference is how that account's pages look. It is
// not a secret and authorizes nothing, so a missing one means the pages follow
// the system. It is kept here, sealed like every record, so it is the same in
// every browser; a browser itself keeps only its page key and which folders are
// closed on it.
var preferenceBucket = []byte("preferences-v1")

type preferences struct {
	// Theme is "" (follow the system), "light" or "dark".
	Theme string `json:"theme,omitempty"`
	// Menu is "" (the menu shows its names) or "collapsed" (its icons only).
	Menu string `json:"menu,omitempty"`
	// Picture is how a desktop opens on a scaled screen: "" (the page picks by
	// the screen), "smooth" (100%, enlarged by the browser) or "sharp" (the
	// screen's own pixels and scale).
	Picture string `json:"picture,omitempty"`
	// Text is a terminal's text size, a percentage of its 13 px: "" (100)
	// or one of the terminal page's other steps.
	Text string `json:"text,omitempty"`
	// Zoom is how much larger a desktop shows Windows' pixels: "" (100) or one
	// of the desktop page's other steps.
	Zoom string `json:"zoom,omitempty"`
	// Servers is how the Servers page lays out its servers: "" (a card each)
	// or "list" (a line each, for many servers).
	Servers string `json:"servers,omitempty"`
}

// textSizes and desktopZooms are the terminal and desktop pages' steps other
// than 100 (web/app.mjs, web/remote-desktop.mjs).
var (
	textSizes    = []string{"80", "90", "110", "125", "150", "175", "200"}
	desktopZooms = []string{"110", "125", "150", "175", "200"}
)

func (p preferences) valid() bool {
	return (p.Theme == "" || p.Theme == "light" || p.Theme == "dark") && (p.Menu == "" || p.Menu == "collapsed") &&
		(p.Picture == "" || p.Picture == "smooth" || p.Picture == "sharp") && (p.Text == "" || slices.Contains(textSizes, p.Text)) &&
		(p.Zoom == "" || slices.Contains(desktopZooms, p.Zoom)) && (p.Servers == "" || p.Servers == "list")
}

// stepInput reads a percentage a session page sends: "100" or one of its
// other steps, as written there. Nothing else is accepted. The word kept is
// this program's own, never the request's bytes.
func stepInput(word string, steps []string) (string, bool) {
	if word == "100" {
		return "", true
	}
	if i := slices.Index(steps, word); i >= 0 {
		return steps[i], true
	}
	return "", false
}

// pictureInput reads the word a desktop page sends: "auto", "smooth" or
// "sharp". Nothing else is accepted.
func pictureInput(word string) (string, bool) {
	switch word {
	case "auto":
		return "", true
	case "smooth", "sharp":
		return word, true
	}
	return "", false
}

// serversViewInput reads the word the Servers page sends: "cards" or "list".
// Nothing else is accepted.
func serversViewInput(word string) (string, bool) {
	switch word {
	case "cards":
		return "", true
	case "list":
		return "list", true
	}
	return "", false
}

// preferenceInput reads the words a page sends: "system", "light" or "dark",
// and "open" or "collapsed". Nothing else is accepted.
func preferenceInput(theme, menu string) (preferences, bool) {
	var p preferences
	switch theme {
	case "system":
	case "light", "dark":
		p.Theme = theme
	default:
		return preferences{}, false
	}
	switch menu {
	case "open":
	case "collapsed":
		p.Menu = menu
	default:
		return preferences{}, false
	}
	return p, true
}

// preference reads one account's choices. The record is keyed by the account
// under its own name, so deleting what an account owns takes it too.
func (s *Store) preference(tx *bolt.Tx, owner string) (preferences, uint64, error) {
	var p preferences
	if _, e := s.readAccount(tx, owner); e != nil {
		return p, 0, e
	}
	b := tx.Bucket(preferenceBucket)
	if b == nil {
		return p, 0, nil
	}
	data := b.Get(preferenceKey(owner))
	if data == nil {
		return p, 0, nil
	}
	plain, revision, e := s.unseal("preference", owner, owner, data)
	if e != nil {
		return preferences{}, 0, e
	}
	defer clear(plain)
	if decodeRecord(plain, &p, 256) != nil || !p.valid() {
		return preferences{}, 0, errRefused
	}
	return p, revision, nil
}

// preferencesOf is what an account's pages are drawn with: the system's look
// whenever there is no record or it cannot be read.
func (s *Store) preferencesOf(owner string) preferences {
	var p preferences
	if s.view(func(tx *bolt.Tx) error { var e error; p, _, e = s.preference(tx, owner); return e }) != nil {
		return preferences{}
	}
	return p
}

// setPreferences saves an account's choices, resealed at the next revision.
func (s *Store) setPreferences(owner string, p preferences) error {
	if !p.valid() {
		return errRefused
	}
	return s.changePreferences(owner, func(old *preferences) { *old = p })
}

// lookAttempts is how many choices of how the pages look an account may save a
// minute, all of them together: each is a write.
const lookAttempts = 60

// changePreferences changes some of an account's choices and keeps the rest,
// read and written in one transaction. A choice that is there already writes
// nothing.
func (s *Store) changePreferences(owner string, change func(*preferences)) error {
	if !validID(owner) {
		return errRefused
	}
	same := false
	if e := s.view(func(tx *bolt.Tx) error {
		p, _, e := s.preference(tx, owner)
		was := p
		change(&p)
		same = e == nil && p == was
		return e
	}); e == nil && same {
		return nil
	}
	return s.update(func(tx *bolt.Tx) error {
		if _, e := s.readAccount(tx, owner); e != nil {
			return errRefused
		}
		// One that does not read says nothing any more: the choice starts from
		// Keybash's own look and takes its place.
		p, revision, _ := s.preference(tx, owner)
		change(&p)
		if !p.valid() {
			return errRefused
		}
		b, e := tx.CreateBucketIfNotExists(preferenceBucket)
		if e != nil {
			return errRefused
		}
		plain, e := json.Marshal(p)
		if e != nil {
			return errRefused
		}
		defer clear(plain)
		sealed, e := s.seal(tx, "preference", owner, owner, revision+1, plain)
		if e != nil {
			return errRefused
		}
		return b.Put(preferenceKey(owner), sealed)
	})
}

// preferenceKey is where an account's look is kept: under its own ID.
func preferenceKey(owner string) []byte { return []byte(owner + "/" + owner) }

// lookOwner is whose look a key names, or "" when it is no such key.
func lookOwner(key []byte) string {
	owner, _, _ := strings.Cut(string(key), "/")
	if !validID(owner) || string(preferenceKey(owner)) != string(key) {
		return ""
	}
	return owner
}
