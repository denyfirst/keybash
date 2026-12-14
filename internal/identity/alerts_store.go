package identity

import (
	"encoding/json"
	"errors"
	"slices"

	"github.com/denyfirst/keybash/internal/alerts"
	bolt "go.etcd.io/bbolt"
)

// Where alerts go, and which (ADR 0024). Two records in the installation
// namespace: the settings, which the Alerts page reads, and the secrets, the
// bot token and the mail password, opened only to send a message. Each is
// sealed under a name of its own, so neither reads as the other or as any
// other setting.
var (
	alertsKey       = []byte("alerts")
	alertSecretsKey = []byte("alert-secrets")
)

const (
	alertsSeal       = "alerts"
	alertSecretsSeal = "alert-secrets"
)

// alertGroups are the groups an administrator turns on and off, in the
// order the page shows them. Each is on until it is turned off.
var alertGroups = []string{"security", "requests", "health"}

// The channels, by the words the page and the record use.
var alertChannels = map[string]alerts.Channel{"telegram": alerts.Telegram, "mail": alerts.Mail}

// errAlertsInvalid refuses settings the sender would not take.
var errAlertsInvalid = errors.New("alert settings refused")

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

// alertConfig is the whole setting, both records read together.
type alertConfig struct {
	settings alertSettings
	secrets  alertSecrets
}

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
// without its channel; the groups turned off are known, each once, in order.
func (c alertConfig) valid() bool {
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

// alertConfig reads both records and their revisions. No record is the
// default: no channel, every group on. Records that do not read, or do not
// agree, are refused: nothing is sent, or overwritten, on a guess.
func (s *Store) alertConfig(tx *bolt.Tx) (alertConfig, uint64, uint64, error) {
	var c alertConfig
	var settingsRevision, secretsRevision uint64
	if b := tx.Bucket(installationBucket); b != nil {
		if data := b.Get(alertsKey); data != nil {
			plain, revision, e := s.unseal(alertsSeal, s.instance, s.instance, data)
			if e != nil {
				return alertConfig{}, 0, 0, errRefused
			}
			e = decodeRecord(plain, &c.settings, 8*1024)
			clear(plain)
			if e != nil {
				return alertConfig{}, 0, 0, errRefused
			}
			settingsRevision = revision
		}
		if data := b.Get(alertSecretsKey); data != nil {
			plain, revision, e := s.unseal(alertSecretsSeal, s.instance, s.instance, data)
			if e != nil {
				return alertConfig{}, 0, 0, errRefused
			}
			e = decodeRecord(plain, &c.secrets, 2*1024)
			clear(plain)
			// A secrets record is written only while it holds a secret.
			if e != nil || c.secrets == (alertSecrets{}) {
				return alertConfig{}, 0, 0, errRefused
			}
			secretsRevision = revision
		}
	}
	if !c.valid() {
		return alertConfig{}, 0, 0, errRefused
	}
	return c, settingsRevision, secretsRevision, nil
}

// alertSettingsNow is the settings alone, for the gateway's memory. A record
// that does not read reads as nothing set up.
func (s *Store) alertSettingsNow() alertSettings {
	var c alertConfig
	if s.view(func(tx *bolt.Tx) error { var e error; c, _, _, e = s.alertConfig(tx); return e }) != nil {
		return alertSettings{}
	}
	return c.settings
}

// setAlerts changes the setting in the transaction that records who changed
// it. actor must still be an active administrator; change edits the setting
// as read inside the transaction, and refuses with errUnchanged when there is
// nothing to write. Settings the sender would not take are errAlertsInvalid.
// It returns the settings saved.
func (s *Store) setAlerts(actor string, note activityEntry, change func(*alertConfig) error) (alertSettings, error) {
	var saved alertSettings
	e := s.updateWhyRecorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errNotAdmin
		}
		c, settingsRevision, secretsRevision, e := s.alertConfig(tx)
		if e != nil {
			return errRefused
		}
		if e = change(&c); e != nil {
			return e
		}
		if !c.valid() {
			return errAlertsInvalid
		}
		if e = s.putAlerts(tx, c, settingsRevision, secretsRevision); e != nil {
			return e
		}
		saved = c.settings
		return nil
	})
	return saved, e
}

// putAlerts reseals both records at their next revisions. A setting with no
// secret left has no secrets record: turning a channel off forgets its
// secret.
func (s *Store) putAlerts(tx *bolt.Tx, c alertConfig, settingsRevision, secretsRevision uint64) error {
	b, e := tx.CreateBucketIfNotExists(installationBucket)
	if e != nil {
		return errRefused
	}
	plain, e := json.Marshal(c.settings)
	if e != nil {
		return errRefused
	}
	sealed, e := s.seal(tx, alertsSeal, s.instance, s.instance, settingsRevision+1, plain)
	clear(plain)
	if e != nil || b.Put(alertsKey, sealed) != nil {
		return errRefused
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
	sealed, e = s.seal(tx, alertSecretsSeal, s.instance, s.instance, secretsRevision+1, plain)
	clear(plain)
	if e != nil || b.Put(alertSecretsKey, sealed) != nil {
		return errRefused
	}
	return nil
}

// alertTest reads the setting for a test message on channel and records the
// test in the same transaction, before anything leaves. A channel not set up
// is errNotSetUp.
func (s *Store) alertTest(channel alerts.Channel, note activityEntry) (alertConfig, error) {
	var c alertConfig
	e := s.updateWhyRecorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		var e error
		if c, _, _, e = s.alertConfig(tx); e != nil {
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
