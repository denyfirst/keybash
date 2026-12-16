package identity

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	bolt "go.etcd.io/bbolt"
)

// People who sign in through the organisation's provider (ADR 0025, part
// 2c). Each person signs in one way: a Keybash password, or the provider.
// An administrator always uses a password, so a provider broken into cannot
// hand anyone the keys to Keybash, and a provider that is down locks no
// administrator out. The store holds these rules: a record that breaks them
// is neither read nor written.

// wayProvider is durableAccount.Way for a provider person.
const wayProvider = "provider"

// providerAccountMax bounds the account name an administrator types: the
// longest name the provider's claims are read with.
const providerAccountMax = 255

var (
	// errProviderAdmin: an administrator never signs in through the provider.
	errProviderAdmin = errors.New("an administrator signs in with a password")
	// errNoProvider: no provider is on to invite someone through.
	errNoProvider = errors.New("no sign-in provider is on")
	// errUsesProvider: the person has no Keybash password to reset.
	errUsesProvider = errors.New("signs in through the provider")
)

// providerAccountName is an account name at the provider, as IT knows it:
// 1 to 255 bytes of text with no space or control character, such as
// aysel@example.com. It is compared, ignoring case, with what the provider
// says when the invite is accepted.
func providerAccountName(name string) bool {
	if name == "" || len(name) > providerAccountMax || !utf8.ValidString(name) {
		return false
	}
	for _, r := range name {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

// providerSubject is a person's ID at the provider, sub: 1 to 255 bytes of
// printable ASCII, as internal/oidc accepts it.
func providerSubject(sub string) bool {
	if sub == "" || len(sub) > 255 {
		return false
	}
	for i := 0; i < len(sub); i++ {
		if sub[i] < 0x20 || sub[i] > 0x7e {
			return false
		}
	}
	return true
}

// validWay: a password person holds nothing of the provider; a provider
// person is no administrator, has an account name, no password reset code
// (they have no password), and a link of both an issuer and an ID, or none.
// A link is made only when the invite is accepted, so an invite holds none.
func validWay(a durableAccount) bool {
	switch a.Way {
	case "":
		return a.ProviderAccount == "" && a.Issuer == "" && a.Subject == ""
	case wayProvider:
		linked := a.Issuer != "" || a.Subject != ""
		return a.Role != roleAdmin && providerAccountName(a.ProviderAccount) && len(a.PasswordReset) == 0 &&
			(!linked || providerIssuer(a.Issuer) && providerSubject(a.Subject) && !a.Invited)
	}
	return false
}

// dropWay makes a a password person, with nothing of the provider left.
func dropWay(a *durableAccount) {
	a.Way, a.ProviderAccount, a.Issuer, a.Subject = "", "", "", ""
}

// setWay makes a sign in the way given, with no link: a provider person
// links their account by accepting a new invite.
func setWay(a *durableAccount, way, account string) {
	dropWay(a)
	if way == wayProvider {
		a.Way, a.ProviderAccount = wayProvider, account
	}
}

// wayFor checks a way an administrator chose for a person: a password, or
// the provider with an account name, which needs a provider that is on and
// a role other than administrator.
func (s *Store) wayFor(tx *bolt.Tx, role, way, account string) error {
	switch {
	case way == "" && account == "":
		return nil
	case way != wayProvider || !providerAccountName(account):
		return errRefused
	case role == roleAdmin:
		return errProviderAdmin
	}
	c, _, e := s.providerConfig(tx)
	if e != nil {
		return errRefused
	}
	if c.settings == nil || !c.settings.On {
		return errNoProvider
	}
	return nil
}

// dropLinks unlinks every provider person: after a restore, so an older
// copy brings back no link removed since, and when the provider's issuer or
// client ID changes, since an ID means something only to the issuer and
// client that gave it. They stay provider people, and sign in again after
// Reset access → Both. It returns how many were linked.
func (s *Store) dropLinks(tx *bolt.Tx) (int, error) {
	all, e := s.accounts(tx)
	if e != nil {
		return 0, errRefused
	}
	dropped := 0
	for _, a := range all {
		if a.Issuer == "" {
			continue
		}
		a.Issuer, a.Subject = "", ""
		a.Revision++
		if s.saveAccount(tx, a) != nil {
			return 0, errRefused
		}
		dropped++
	}
	return dropped, nil
}

// providerRefusals are the words a refused change of a person's way says.
var providerRefusals = map[error]string{
	errProviderAdmin: "admin",
	errNoProvider:    "no-provider",
	errUsesProvider:  "uses-provider",
}

// chosenWay reads the way an administrator chose for a person, from an
// invite or Reset access → Both: no way, or "password", with no account;
// or "provider" with the person's account name there, spaces at its ends
// dropped.
func chosenWay(fields map[string]string) (way, account string, ok bool) {
	switch fields["way"] {
	case "", "password":
		return "", "", fields["account"] == ""
	case wayProvider:
		account = strings.TrimSpace(fields["account"])
		return wayProvider, account, providerAccountName(account)
	}
	return "", "", false
}

// wayDetail is what Activity records of a way chosen: never more than the
// way, and the account name typed.
func wayDetail(way, account string) map[string]string {
	if way == wayProvider {
		return map[string]string{"way": wayProvider, "account": account}
	}
	return map[string]string{"way": "password"}
}
