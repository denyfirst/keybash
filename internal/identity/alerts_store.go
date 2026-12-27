package identity

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"slices"

	"github.com/denyfirst/keybash/internal/alerts"
	bolt "go.etcd.io/bbolt"
)

// Where alerts go, and which (ADR 0024). Three records in the installation
// namespace: the settings, which the Alerts page reads; the secrets, the bot
// token and the mail password, opened only to send a message; and the
// cursor, how far delivery has got in Activity. Each is sealed under a name
// of its own, so none reads as another or as any other setting.
var (
	alertsKey       = []byte("alerts")
	alertSecretsKey = []byte("alert-secrets")
	alertCursorKey  = []byte("alert-cursor")
)

const (
	alertsSeal       = "alerts"
	alertSecretsSeal = "alert-secrets"
	alertCursorSeal  = "alert-cursor"
)

// alertGroups are the groups an administrator turns on and off, in the
// order the page shows them. Each is on until it is turned off.
var alertGroups = []string{"security", "requests", "health"}

// The channels, by the words the page and the record use.
var alertChannels = map[string]alerts.Channel{"telegram": alerts.Telegram, "mail": alerts.Mail}

// errAlertsInvalid refuses settings the sender would not take.
var errAlertsInvalid = errors.New("alert settings refused")

// errAlertPassword refuses to keep the saved mail password for another server,
// port or username than it was given for (ADR 0034).
var errAlertPassword = errors.New("alert password is for another mail server")

type telegramChannel struct {
	Chat string `json:"chat"`
}

type mailChannel struct {
	Server   string   `json:"server"`
	Port     int      `json:"port"`
	Username string   `json:"username"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

func (m *mailChannel) equal(o *mailChannel) bool {
	return m != nil && o != nil && m.Server == o.Server && m.Port == o.Port && m.Username == o.Username && m.From == o.From && slices.Equal(m.To, o.To)
}

// signsInAs reports whether m signs in where and as whom o does: the password
// saved for o is m's too.
func (m *mailChannel) signsInAs(o *mailChannel) bool {
	return m.Server == o.Server && m.Port == o.Port && m.Username == o.Username
}

// alertSettings is what the page is shown: the channels set up and the groups
// turned off. Nothing in it is secret.
type alertSettings struct {
	Telegram *telegramChannel `json:"telegram,omitempty"`
	Mail     *mailChannel     `json:"mail,omitempty"`
	Off      []string         `json:"off,omitempty"` // groups turned off, in alertGroups' order
}

// alertSecrets holds each channel's secret while the channel is set up.
type alertSecrets struct {
	Token    string `json:"token,omitempty"`
	Password string `json:"password,omitempty"`
}

// alertCursor is the last Activity entry delivery has handled: its alert
// delivered or dropped, or it makes none. Only the gateway moves it.
type alertCursor struct {
	Seq uint64 `json:"seq"`
}

// alertConfig is the whole setting, the three records read together.
type alertConfig struct {
	settings alertSettings
	secrets  alertSecrets
	// cursor exists exactly while a channel is set up: setting up the first
	// starts it at the newest entry, so nothing from before alerts, and
	// turning off the last forgets it.
	cursor *alertCursor
}

// alertRevisions are the three records' revisions, zero for one absent.
type alertRevisions struct{ settings, secrets, cursor uint64 }

// any reports whether a channel is set up.
func (s alertSettings) any() bool { return s.Telegram != nil || s.Mail != nil }

// alertSample stands in for a message when settings are checked: the
// sender's checks of a channel's fields do not depend on the text.
const alertSample = "Keybash"

// request is the channel's request carrying text, with its secret. The
// channel must be set up.
func (c alertConfig) request(channel alerts.Channel, subject, text string) alerts.Request {
	switch {
	case channel == alerts.Telegram && c.settings.Telegram != nil:
		return alerts.Request{Channel: alerts.Telegram, Token: c.secrets.Token, Chat: c.settings.Telegram.Chat, Text: text}
	case channel == alerts.Mail && c.settings.Mail != nil:
		m := c.settings.Mail
		return alerts.Request{Channel: alerts.Mail, Host: m.Server, Port: m.Port, Username: m.Username, Password: c.secrets.Password,
			From: m.From, To: slices.Clone(m.To), Subject: subject, Text: text}
	}
	return alerts.Request{}
}

// valid reports whether the setting is one this version writes: every
// channel set up is one the sender takes, with its secret; no secret is kept
// without its channel; the cursor exists exactly while a channel does; the
// groups turned off are known, each once, in order.
func (c alertConfig) valid() bool {
	if (c.cursor != nil) != c.settings.any() {
		return false
	}
	last := -1
	for _, group := range c.settings.Off {
		i := slices.Index(alertGroups, group)
		if i <= last {
			return false
		}
		last = i
	}
	if (c.settings.Telegram != nil) != (c.secrets.Token != "") || (c.settings.Mail != nil) != (c.secrets.Password != "") {
		return false
	}
	if c.settings.Telegram != nil && c.request(alerts.Telegram, "", alertSample).Check() != nil {
		return false
	}
	return c.settings.Mail == nil || c.request(alerts.Mail, alertSample, alertSample).Check() == nil
}

// groupOn reports whether a group is on.
func (s alertSettings) groupOn(group string) bool { return !slices.Contains(s.Off, group) }

// alertConfig reads the three records and their revisions. No record is the
// default: no channel, every group on. Records that do not read, or do not
// agree, are refused: nothing is sent, or overwritten, on a guess.
func (s *Store) alertConfig(tx *bolt.Tx) (alertConfig, alertRevisions, error) {
	var c alertConfig
	var r alertRevisions
	if b := tx.Bucket(installationBucket); b != nil {
		if data := b.Get(alertsKey); data != nil {
			plain, revision, e := s.unseal(alertsSeal, s.instance, s.instance, data)
			if e != nil {
				return alertConfig{}, alertRevisions{}, errRefused
			}
			e = decodeRecord(plain, &c.settings, 8*1024)
			clear(plain)
			if e != nil {
				return alertConfig{}, alertRevisions{}, errRefused
			}
			r.settings = revision
		}
		if data := b.Get(alertSecretsKey); data != nil {
			plain, revision, e := s.unseal(alertSecretsSeal, s.instance, s.instance, data)
			if e != nil {
				return alertConfig{}, alertRevisions{}, errRefused
			}
			e = decodeRecord(plain, &c.secrets, 2*1024)
			clear(plain)
			// A secrets record is written only while it holds a secret.
			if e != nil || c.secrets == (alertSecrets{}) {
				return alertConfig{}, alertRevisions{}, errRefused
			}
			r.secrets = revision
		}
		if data := b.Get(alertCursorKey); data != nil {
			plain, revision, e := s.unseal(alertCursorSeal, s.instance, s.instance, data)
			if e != nil {
				return alertConfig{}, alertRevisions{}, errRefused
			}
			c.cursor = new(alertCursor)
			e = decodeRecord(plain, c.cursor, 256)
			clear(plain)
			if e != nil {
				return alertConfig{}, alertRevisions{}, errRefused
			}
			r.cursor = revision
		}
	}
	if !c.valid() {
		return alertConfig{}, alertRevisions{}, errRefused
	}
	return c, r, nil
}

// alertConfigNow reads the whole setting, secrets and cursor included, in a
// transaction of its own.
func (s *Store) alertConfigNow() (alertConfig, error) {
	var c alertConfig
	e := s.view(func(tx *bolt.Tx) error { var e error; c, _, e = s.alertConfig(tx); return e })
	return c, e
}

// alertSettingsNow is the settings alone, for the gateway's memory. A record
// that does not read reads as nothing set up.
func (s *Store) alertSettingsNow() alertSettings {
	c, e := s.alertConfigNow()
	if e != nil {
		return alertSettings{}
	}
	return c.settings
}

// activityHead is the number of the newest Activity entry, zero for none.
func (s *Store) activityHead(tx *bolt.Tx) (uint64, error) {
	m, e := s.meta(tx)
	if e != nil {
		return 0, e
	}
	return max(m.ActivityNext, 1) - 1, nil
}

// setAlerts changes the setting in the transaction that records who changed
// it. actor must still be an active administrator; change edits the setting
// as read inside the transaction, and refuses with errUnchanged when there is
// nothing to write. Settings the sender would not take are errAlertsInvalid.
// The first channel set up starts the cursor at the newest entry, before
// this change's own; the last turned off forgets it. It returns the settings
// saved.
func (s *Store) setAlerts(actor string, note activityEntry, change func(*alertConfig) error) (alertSettings, error) {
	var saved alertSettings
	e := s.updateWhyRecorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errNotAdmin
		}
		c, revisions, e := s.alertConfig(tx)
		if e != nil {
			return errRefused
		}
		if e = change(&c); e != nil {
			return e
		}
		switch {
		case !c.settings.any():
			c.cursor = nil
		case c.cursor == nil:
			head, e := s.activityHead(tx)
			if e != nil {
				return errRefused
			}
			c.cursor = &alertCursor{Seq: head}
		}
		if !c.valid() {
			return errAlertsInvalid
		}
		if e = s.putAlerts(tx, c, revisions); e != nil {
			return e
		}
		saved = c.settings
		return nil
	})
	return saved, e
}

// putAlerts reseals the records at their next revisions. A setting with no
// secret left has no secrets record: turning a channel off forgets its
// secret; and with no channel left, no cursor.
func (s *Store) putAlerts(tx *bolt.Tx, c alertConfig, revisions alertRevisions) error {
	b, e := tx.CreateBucketIfNotExists(installationBucket)
	if e != nil {
		return errRefused
	}
	plain, e := json.Marshal(c.settings)
	if e != nil {
		return errRefused
	}
	sealed, e := s.seal(tx, alertsSeal, s.instance, s.instance, revisions.settings+1, plain)
	clear(plain)
	if e != nil || b.Put(alertsKey, sealed) != nil {
		return errRefused
	}
	if e = s.putAlertCursor(tx, b, c.cursor, revisions.cursor); e != nil {
		return e
	}
	if c.secrets == (alertSecrets{}) {
		if b.Delete(alertSecretsKey) != nil {
			return errRefused
		}
		return nil
	}
	plain, e = json.Marshal(c.secrets) // #nosec G117 -- intentional bounded secret serialization solely into the sealed record below; never logged or answered.
	if e != nil {
		return errRefused
	}
	sealed, e = s.seal(tx, alertSecretsSeal, s.instance, s.instance, revisions.secrets+1, plain)
	clear(plain)
	if e != nil || b.Put(alertSecretsKey, sealed) != nil {
		return errRefused
	}
	return nil
}

// putAlertCursor reseals the cursor at its next revision, or removes it when
// there is none.
func (s *Store) putAlertCursor(tx *bolt.Tx, b *bolt.Bucket, cursor *alertCursor, revision uint64) error {
	if cursor == nil {
		if b.Delete(alertCursorKey) != nil {
			return errRefused
		}
		return nil
	}
	plain, e := json.Marshal(cursor)
	if e != nil {
		return errRefused
	}
	sealed, e := s.seal(tx, alertCursorSeal, s.instance, s.instance, revision+1, plain)
	clear(plain)
	if e != nil || b.Put(alertCursorKey, sealed) != nil {
		return errRefused
	}
	return nil
}

// moveAlertCursor moves the cursor on to entry to, never back and never past
// the newest entry. With no channel set up there is no cursor to move
// (errNotSetUp): delivery never makes one.
func (s *Store) moveAlertCursor(to uint64) error {
	return s.update(func(tx *bolt.Tx) error {
		c, revisions, e := s.alertConfig(tx)
		if e != nil {
			return errRefused
		}
		if c.cursor == nil {
			return errNotSetUp
		}
		head, e := s.activityHead(tx)
		if e != nil || to > head {
			return errRefused
		}
		if to <= c.cursor.Seq {
			return nil
		}
		return s.putAlertCursor(tx, tx.Bucket(installationBucket), &alertCursor{Seq: to}, revisions.cursor)
	})
}

// activityAfter returns up to limit entries numbered after after, oldest
// first, and whether more follow. A block that does not read is passed over,
// as the Activity page passes it.
func (s *Store) activityAfter(after uint64, limit int) ([]activityEntry, bool, error) {
	var out []activityEntry
	more := false
	e := s.view(func(tx *bolt.Tx) error {
		head, e := s.activityHead(tx)
		b := tx.Bucket(activityBucket)
		if e != nil || b == nil || head <= after {
			return e
		}
		c := b.Cursor()
		var k []byte
		if n, found := s.blockFor(b, after+1); found {
			k, _ = c.Seek(blockKey(n))
		} else {
			// A block that does not read: walk back to the block that holds
			// the first entry wanted, then forward from it.
			for k, _ = c.Last(); k != nil; k, _ = c.Prev() {
				if block, _, err := s.readBlock(b, binary.BigEndian.Uint64(k)); err == nil && block.First <= after+1 {
					break
				}
			}
			if k == nil {
				k, _ = c.First()
			}
		}
		for ; k != nil; k, _ = c.Next() {
			block, _, err := s.readBlock(b, binary.BigEndian.Uint64(k))
			if err != nil {
				continue
			}
			for _, entry := range block.Entries {
				if entry.Seq <= after {
					continue
				}
				if len(out) == limit {
					more = true
					return nil
				}
				entry.MAC = nil
				out = append(out, entry)
			}
		}
		return nil
	})
	return out, more, e
}

// blockFor finds, by halving, the block that holds entry seq: the last whose
// first entry is at or before it, or the first block when none is. Blocks
// are numbered one after another. It reports false when a block it looks at
// does not read.
func (s *Store) blockFor(b *bolt.Bucket, seq uint64) (uint64, bool) {
	c := b.Cursor()
	first, _ := c.First()
	last, _ := c.Last()
	if len(first) != 8 || len(last) != 8 {
		return 0, false
	}
	lo, hi := binary.BigEndian.Uint64(first), binary.BigEndian.Uint64(last)
	for lo < hi {
		mid := lo + (hi-lo+1)/2
		block, _, e := s.readBlock(b, mid)
		if e != nil {
			return 0, false
		}
		if block.First <= seq {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo, true
}

// alertTest reads the setting for a test message on channel and records the
// test in the same transaction, before anything leaves. A channel not set up
// is errNotSetUp.
func (s *Store) alertTest(channel alerts.Channel, note activityEntry) (alertConfig, error) {
	var c alertConfig
	e := s.updateWhyRecorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		var e error
		if c, _, e = s.alertConfig(tx); e != nil {
			return errRefused
		}
		if channel == alerts.Telegram && c.settings.Telegram == nil || channel == alerts.Mail && c.settings.Mail == nil {
			return errNotSetUp
		}
		return nil
	})
	if e != nil {
		return alertConfig{}, e
	}
	return c, nil
}

// errNotSetUp refuses a test on a channel that is not set up.
var errNotSetUp = errors.New("the channel is not set up")
