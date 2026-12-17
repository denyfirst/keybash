package identity

import (
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/denyfirst/keybash/internal/oidc"
	"github.com/denyfirst/keybash/internal/provider"
	bolt "go.etcd.io/bbolt"
)

// The sign-in provider (ADR 0025): four records in the installation
// namespace, each sealed under a name of its own, like the alerts' records.
// The settings say which provider, and what saving found there; the secret,
// the client secret, and the client key (provider_key.go), with a new key
// that may wait beside it, are opened only to exchange a code. Turning the
// provider off keeps its settings, off, and forgets the secret and a key
// still waiting; the key in use stays, since its private part never left
// Keybash.
var (
	providerKey       = []byte("provider")
	providerSecretKey = []byte("provider-secret")
)

const (
	providerSeal       = "provider"
	providerSecretSeal = "provider-secret"
	// providerNameMax is the longest name on the button, in characters.
	providerNameMax = 32
	// providerIssuerMax bounds an issuer, so that Activity records it whole.
	providerIssuerMax = 255
	// providerSecretWarn is how long before the secret's end date the card
	// and a Health alert say so.
	providerSecretWarn = 30 * 24 * time.Hour
	// providerEndsYears is how far ahead an end date may be.
	providerEndsYears = 10
	// providerWaySecret proves the client with the secret; providerWayKey
	// with the key.
	providerWaySecret = "secret"
	// providerBackPath is where the provider sends a browser back.
	providerBackPath = "/signin/provider/back"
)

var (
	// errProviderInvalid refuses settings this version would not write.
	errProviderInvalid = errors.New("provider settings refused")
	// errProviderSecret: no secret was typed, and none is saved for this
	// issuer and client ID.
	errProviderSecret = errors.New("the provider needs a client secret")
	// errNotTeam: a provider is for a team only (ADR 0021).
	errNotTeam = errors.New("a provider is for a team only")
)

// providerFound is what saving found in the provider's discovery document.
// It is kept until the next save; only the keys are fetched again later.
type providerFound struct {
	Authorization string `json:"authorization"`
	Token         string `json:"token"`
	Keys          string `json:"keys"`
	// Algorithms and AuthMethods are those the provider listed that Keybash
	// has, in Keybash's order.
	Algorithms  []string `json:"algorithms"`
	AuthMethods []string `json:"auth_methods"`
	// SendsIss: the provider names itself in the answer it sends a browser
	// back with (RFC 9207).
	SendsIss bool `json:"sends_iss,omitempty"`
}

// providerSettings is what the card is shown, and the gateway keeps in
// memory. Nothing in it is secret.
type providerSettings struct {
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	ClientID string `json:"client_id"`
	// Way is how Keybash proves its client: providerWaySecret or
	// providerWayKey.
	Way string `json:"way"`
	// Key is the ID of the key the provider was given, with providerWayKey,
	// and KeyEnds the day its certificate ends.
	Key     string `json:"key,omitempty"`
	KeyEnds string `json:"key_ends,omitempty"`
	// On: people may sign in through it. Off keeps the rest, and the
	// secret is forgotten.
	On bool `json:"on,omitempty"`
	// SecretEnds is the day the secret ends, as typed (2006-01-02), or "".
	SecretEnds string `json:"secret_ends,omitempty"`
	// Warned is the end date Activity was told of, so it is told once: the
	// secret's, or the key's certificate's.
	Warned string `json:"warned,omitempty"`
	// Refused is when the provider refused Keybash's own client, in seconds
	// since 1970, until an exchange passes or the provider is saved or
	// turned off; 0 otherwise.
	Refused int64 `json:"refused,omitempty"`
	// Back is the address the provider sends browsers back to, as it was
	// when saved: a later name or port tells the card it moved.
	Back  string        `json:"back"`
	Found providerFound `json:"found"`
	// Checked is when saving checked the provider, in seconds since 1970.
	Checked int64 `json:"checked"`
}

// providerSecret is the secret's record, written only while it holds one.
type providerSecret struct {
	Secret string `json:"secret"`
}

// providerConfig is the four records read together.
type providerConfig struct {
	settings *providerSettings // nil: never set up
	secret   string
	key      *clientKey // nil: none was made
	next     *clientKey // nil: no new key waits beside the one in use
}

// providerRevisions are the records' revisions, zero for one absent.
type providerRevisions struct{ settings, secret, key, next uint64 }

// endsDay is the end date in use while the provider is on: the secret's,
// or the certificate's of the key it proves the client with; "" otherwise.
func (p *providerSettings) endsDay() string {
	switch {
	case !p.On:
		return ""
	case p.Way == providerWayKey:
		return p.KeyEnds
	}
	return p.SecretEnds
}

// copy is the settings with no slice shared.
func (p *providerSettings) copy() *providerSettings {
	if p == nil {
		return nil
	}
	c := *p
	c.Found.Algorithms, c.Found.AuthMethods = slices.Clone(p.Found.Algorithms), slices.Clone(p.Found.AuthMethods)
	return &c
}

// sameAs reports whether two settings say the same, whenever each was
// checked.
func (p *providerSettings) sameAs(o *providerSettings) bool {
	if p == nil || o == nil {
		return p == o
	}
	a, b := p.copy(), o.copy()
	a.Checked, b.Checked = 0, 0
	return reflect.DeepEqual(a, b)
}

// providerName accepts the name on the button: 1 to 32 letters, digits,
// spaces, ".", "-" and "&", with no space at either end or two together.
// A byte that is not UTF-8 reads as U+FFFD, which is none of these.
func providerName(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > providerNameMax || name[0] == ' ' || name[len(name)-1] == ' ' || strings.Contains(name, "  ") {
		return false
	}
	for _, r := range name {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != ' ' && r != '.' && r != '-' && r != '&' {
			return false
		}
	}
	return true
}

// providerIssuer accepts an issuer Keybash takes and Activity records whole.
func providerIssuer(issuer string) bool {
	return len(issuer) <= providerIssuerMax && oidc.ValidIssuer(issuer)
}

// providerDay reads an end date: a day written 2006-01-02, as midnight UTC.
// The layout takes two digits for the month and the day, and a day the
// month has.
func providerDay(s string) (time.Time, bool) {
	day, e := time.Parse(time.DateOnly, s)
	return day, e == nil
}

// inOrder reports whether list holds at least one of known, each once, in
// known's order.
func inOrder(list, known []string) bool {
	last := -1
	for _, item := range list {
		i := slices.Index(known, item)
		if i <= last {
			return false
		}
		last = i
	}
	return len(list) > 0
}

// secretWay is how a secret goes to this provider: in the header when it
// takes that, in the body when it takes only that, 0 when it takes no
// secret (OpenID Connect Discovery 1.0).
func secretWay(methods []string) provider.Auth {
	switch {
	case slices.Contains(methods, "client_secret_basic"):
		return provider.Basic
	case slices.Contains(methods, "client_secret_post"):
		return provider.Post
	}
	return 0
}

// valid reports whether what saving found is what oidc.ReadDiscovery
// gives, for a provider that takes way.
func (f providerFound) valid(way string) bool {
	for _, address := range []string{f.Authorization, f.Token, f.Keys} {
		if _, _, ok := provider.Target(address); !ok {
			return false
		}
	}
	return inOrder(f.Algorithms, oidc.Algorithms) && inOrder(f.AuthMethods, oidc.ClientAuth) && takesWay(f.AuthMethods, way)
}

// takesWay reports whether a provider that takes methods takes way.
func takesWay(methods []string, way string) bool {
	switch way {
	case providerWaySecret:
		return secretWay(methods) != 0
	case providerWayKey:
		return slices.Contains(methods, "private_key_jwt")
	}
	return false
}

// valid reports whether the setting is one this version writes: settings
// whose every field passes its check; with a secret, the secret exactly
// while the provider is on, and its end date only then; with the key, no
// secret and no end date of one, the day the key's certificate ends, and
// while it is on the key it was given, with a new key beside it, if any. A
// warning is of the end date in use, and a refusal is of a provider that is
// on.
func (c providerConfig) valid() bool {
	p := c.settings
	if p == nil {
		return c.secret == "" && c.next == nil
	}
	if !providerName(p.Name) || !providerIssuer(p.Issuer) || !provider.ValidClientID(p.ClientID) || !p.Found.valid(p.Way) || p.Checked <= 0 {
		return false
	}
	if _, _, ok := provider.Target(p.Back); !ok || !strings.HasSuffix(p.Back, providerBackPath) {
		return false
	}
	if p.Way == providerWayKey {
		// Off, the key may have been made again since.
		if _, ok := providerDay(p.KeyEnds); p.Key == "" || !ok || c.secret != "" || p.SecretEnds != "" {
			return false
		}
		if p.On && (c.key == nil || c.key.id() != p.Key || c.key.ends() != p.KeyEnds) {
			return false
		}
	} else {
		// The end date belongs to the secret, so only to a provider that is
		// on.
		if _, ok := providerDay(p.SecretEnds); p.Key != "" || p.KeyEnds != "" || p.SecretEnds != "" && (!ok || !p.On) {
			return false
		}
		if p.On != (c.secret != "") || c.secret != "" && !provider.ValidSecret(c.secret) {
			return false
		}
	}
	// A new key waits beside the key in use only.
	if c.next != nil && (!p.On || p.Way != providerWayKey || c.next.id() == p.Key) {
		return false
	}
	return (p.Warned == "" || p.Warned == p.endsDay()) && p.Refused >= 0 && (p.Refused == 0 || p.On)
}

// readClientKeyRecord reads the key sealed under seal at name in b: nil
// when there is none, errRefused when it does not read.
func (s *Store) readClientKeyRecord(b *bolt.Bucket, name []byte, seal string) (*clientKey, uint64, error) {
	data := b.Get(name)
	if data == nil {
		return nil, 0, nil
	}
	plain, revision, e := s.unseal(seal, s.instance, s.instance, data)
	if e != nil {
		return nil, 0, errRefused
	}
	var record providerKeyRecord
	e = decodeRecord(plain, &record, providerKeyRecordMax)
	clear(plain)
	key, ok := readClientKey(record)
	clear(record.Key)
	if e != nil || !ok {
		return nil, 0, errRefused
	}
	return key, revision, nil
}

// putClientKeyRecord seals record as the key at name, at revision.
func (s *Store) putClientKeyRecord(tx *bolt.Tx, b *bolt.Bucket, name []byte, seal string, revision uint64, record providerKeyRecord) error {
	plain, e := json.Marshal(record) // #nosec G117 -- intentional serialization of the private key solely into the sealed record below; never logged or answered.
	if e != nil {
		return errRefused
	}
	sealed, e := s.seal(tx, seal, s.instance, s.instance, revision, plain)
	clear(plain)
	if e != nil || b.Put(name, sealed) != nil {
		return errRefused
	}
	return nil
}

// providerConfig reads the records and their revisions. No record is no
// provider. Records that do not read, or do not agree, are refused: nobody
// signs in, and nothing is overwritten, on a guess.
func (s *Store) providerConfig(tx *bolt.Tx) (providerConfig, providerRevisions, error) {
	var c providerConfig
	var r providerRevisions
	if b := tx.Bucket(installationBucket); b != nil {
		if data := b.Get(providerKey); data != nil {
			plain, revision, e := s.unseal(providerSeal, s.instance, s.instance, data)
			if e != nil {
				return providerConfig{}, providerRevisions{}, errRefused
			}
			c.settings = new(providerSettings)
			e = decodeRecord(plain, c.settings, 16*1024)
			clear(plain)
			if e != nil {
				return providerConfig{}, providerRevisions{}, errRefused
			}
			r.settings = revision
		}
		if data := b.Get(providerSecretKey); data != nil {
			plain, revision, e := s.unseal(providerSecretSeal, s.instance, s.instance, data)
			if e != nil {
				return providerConfig{}, providerRevisions{}, errRefused
			}
			var secret providerSecret
			e = decodeRecord(plain, &secret, 2*1024)
			clear(plain)
			// The record is written only while it holds a secret.
			if e != nil || secret.Secret == "" {
				return providerConfig{}, providerRevisions{}, errRefused
			}
			c.secret, r.secret = secret.Secret, revision
		}
		var e error
		if c.key, r.key, e = s.readClientKeyRecord(b, providerClientKey, providerClientKeySeal); e != nil {
			return providerConfig{}, providerRevisions{}, errRefused
		}
		if c.next, r.next, e = s.readClientKeyRecord(b, providerClientKeyNext, providerClientKeyNextSeal); e != nil {
			return providerConfig{}, providerRevisions{}, errRefused
		}
	}
	if !c.valid() {
		return providerConfig{}, providerRevisions{}, errRefused
	}
	return c, r, nil
}

// providerConfigNow reads the records, secret and key included, in a
// transaction of their own.
func (s *Store) providerConfigNow() (providerConfig, error) {
	var c providerConfig
	e := s.view(func(tx *bolt.Tx) error { var e error; c, _, e = s.providerConfig(tx); return e })
	return c, e
}

// providerSettingsNow is the settings alone, for the gateway's memory. A
// record that does not read reads as no provider: nobody signs in through
// one on a guess.
func (s *Store) providerSettingsNow() *providerSettings {
	c, e := s.providerConfigNow()
	if e != nil {
		return nil
	}
	return c.settings
}

// setProvider changes the setting in the transaction that records who
// changed it. actor must still be an active administrator; change edits the
// setting as read inside the transaction, and refuses with errUnchanged when
// there is nothing to write. A provider turned on needs a team
// (errNotTeam); settings this version would not write are
// errProviderInvalid. It returns the settings saved.
func (s *Store) setProvider(actor string, note activityEntry, change func(*providerConfig) error) (*providerSettings, error) {
	var saved *providerSettings
	e := s.updateWhyRecorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errNotAdmin
		}
		c, revisions, e := s.providerConfig(tx)
		if e != nil {
			return errRefused
		}
		var issuer, client string
		if c.settings != nil {
			issuer, client = c.settings.Issuer, c.settings.ClientID
		}
		if e = change(&c); e != nil {
			return e
		}
		if c.settings != nil && c.settings.On {
			if mode, _, e := s.mode(tx); e != nil || mode != modeTeam {
				return errNotTeam
			}
		}
		if e = s.putProvider(tx, c, revisions); e != nil {
			return e
		}
		// Another issuer or client ID: the IDs people are linked by mean
		// nothing to it (ADR 0025).
		if c.settings != nil && (c.settings.Issuer != issuer || c.settings.ClientID != client) {
			if _, e = s.dropLinks(tx); e != nil {
				return e
			}
		}
		saved = c.settings.copy()
		return nil
	})
	return saved, e
}

// warnProvider records, once, that the end date in use, ends, is within
// providerSecretWarn: the secret's, or the certificate's of the key in use,
// so a Health alert says so. Anything else since (the provider turned off,
// which drops the end date, or another end date) is errUnchanged.
func (s *Store) warnProvider(ends string, note activityEntry) (*providerSettings, error) {
	var saved *providerSettings
	e := s.updateWhyRecorded([]activityEntry{note}, func(tx *bolt.Tx) error {
		c, revisions, e := s.providerConfig(tx)
		if e != nil {
			return errRefused
		}
		if c.settings == nil || c.settings.endsDay() != ends || c.settings.Warned == ends {
			return errUnchanged
		}
		c.settings.Warned = ends
		if e = s.putProvider(tx, c, revisions); e != nil {
			return e
		}
		saved = c.settings.copy()
		return nil
	})
	return saved, e
}

// setProviderKey saves record, a key just made, in the transaction that
// records who made it. actor must still be an active administrator of a
// team (errNotTeam). While the provider signs people in with the key, the
// new key waits beside it, replacing any key that waited, and note records
// the key it waits beside: the provider has only that key's certificate.
// Otherwise the new key replaces the key.
func (s *Store) setProviderKey(actor string, note activityEntry, record providerKeyRecord) error {
	if _, ok := readClientKey(record); !ok {
		return errProviderInvalid
	}
	notes := []activityEntry{note}
	return s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		by, e := s.readAccount(tx, actor)
		if e != nil || !activeAdmin(by) {
			return errNotAdmin
		}
		if mode, _, e := s.mode(tx); e != nil || mode != modeTeam {
			return errNotTeam
		}
		c, revisions, e := s.providerConfig(tx)
		if e != nil {
			return errRefused
		}
		b, e := tx.CreateBucketIfNotExists(installationBucket)
		if e != nil {
			return errRefused
		}
		if p := c.settings; p != nil && p.On && p.Way == providerWayKey {
			detail := maps.Clone(notes[0].Detail)
			if detail == nil {
				detail = map[string]string{}
			}
			detail["beside"] = p.Key
			notes[0].Detail = detail
			return s.putClientKeyRecord(tx, b, providerClientKeyNext, providerClientKeyNextSeal, revisions.next+1, record)
		}
		return s.putClientKeyRecord(tx, b, providerClientKey, providerClientKeySeal, revisions.key+1, record)
	})
}

// takeProviderKey makes the new key whose ID is used, which the provider
// just took, the key in use, in the transaction that records it with its
// end and the key before. The key before goes, and with it the warning of
// its certificate's end and any refusal. Anything else since (no key
// waiting, or another) is errUnchanged.
func (s *Store) takeProviderKey(used string, note activityEntry) (*providerSettings, error) {
	var saved *providerSettings
	notes := []activityEntry{note}
	e := s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		c, revisions, e := s.providerConfig(tx)
		if e != nil {
			return errRefused
		}
		// A key waits only beside the key in use (valid).
		if c.next == nil || c.next.id() != used {
			return errUnchanged
		}
		notes[0].Detail = map[string]string{"key": used, "ends": c.next.ends(), "before": c.key.id()}
		record, e := c.next.record()
		if e != nil {
			return errRefused
		}
		e = s.putClientKeyRecord(tx, tx.Bucket(installationBucket), providerClientKey, providerClientKeySeal, revisions.key+1, record)
		clear(record.Key)
		if e != nil {
			return e
		}
		c.key, c.next = c.next, nil
		c.settings.Key, c.settings.KeyEnds, c.settings.Warned, c.settings.Refused = used, c.key.ends(), "", 0
		if e = s.putProvider(tx, c, revisions); e != nil {
			return e
		}
		saved = c.settings.copy()
		return nil
	})
	return saved, e
}

// providerRefused records, once, that the provider refused Keybash's own
// client at at, proved the way it is saved with and, with the key, with
// the key in use, whose ID is key; the card is marked until an exchange
// passes, or the provider is saved or turned off. Anything else since is
// errUnchanged.
func (s *Store) providerRefused(key string, at int64, note activityEntry) (*providerSettings, error) {
	var saved *providerSettings
	notes := []activityEntry{note}
	e := s.updateWhyRecorded(notes, func(tx *bolt.Tx) error {
		c, revisions, e := s.providerConfig(tx)
		if e != nil {
			return errRefused
		}
		p := c.settings
		if p == nil || !p.On || p.Refused != 0 || p.Key != key {
			return errUnchanged
		}
		notes[0].Detail = map[string]string{"way": p.Way}
		if key != "" {
			notes[0].Detail["key"] = key
		}
		p.Refused = at
		if e = s.putProvider(tx, c, revisions); e != nil {
			return e
		}
		saved = p.copy()
		return nil
	})
	return saved, e
}

// providerPassed takes the mark of a refusal off once an exchange passes.
// None is errUnchanged.
func (s *Store) providerPassed() (*providerSettings, error) {
	var saved *providerSettings
	e := s.updateWhy(func(tx *bolt.Tx) error {
		c, revisions, e := s.providerConfig(tx)
		if e != nil {
			return errRefused
		}
		if c.settings == nil || c.settings.Refused == 0 {
			return errUnchanged
		}
		c.settings.Refused = 0
		if e = s.putProvider(tx, c, revisions); e != nil {
			return e
		}
		saved = c.settings.copy()
		return nil
	})
	return saved, e
}

// putProvider reseals the settings and the secret at their next revisions,
// when they are settings this version writes (errProviderInvalid). With no
// secret there is no secret record: turning the provider off forgets it.
// With no key waiting there is no record of one. The keys are written only
// by setProviderKey and takeProviderKey.
func (s *Store) putProvider(tx *bolt.Tx, c providerConfig, revisions providerRevisions) error {
	if !c.valid() {
		return errProviderInvalid
	}
	b, e := tx.CreateBucketIfNotExists(installationBucket)
	if e != nil {
		return errRefused
	}
	if c.settings == nil {
		if b.Delete(providerKey) != nil || b.Delete(providerSecretKey) != nil {
			return errRefused
		}
		return nil
	}
	plain, e := json.Marshal(c.settings)
	if e != nil {
		return errRefused
	}
	sealed, e := s.seal(tx, providerSeal, s.instance, s.instance, revisions.settings+1, plain)
	clear(plain)
	if e != nil || b.Put(providerKey, sealed) != nil {
		return errRefused
	}
	if c.next == nil && b.Delete(providerClientKeyNext) != nil {
		return errRefused
	}
	if c.secret == "" {
		if b.Delete(providerSecretKey) != nil {
			return errRefused
		}
		return nil
	}
	plain, e = json.Marshal(providerSecret{Secret: c.secret}) // #nosec G117 -- intentional bounded secret serialization solely into the sealed record below; never logged or answered.
	if e != nil {
		return errRefused
	}
	sealed, e = s.seal(tx, providerSecretSeal, s.instance, s.instance, revisions.secret+1, plain)
	clear(plain)
	if e != nil || b.Put(providerSecretKey, sealed) != nil {
		return errRefused
	}
	return nil
}
