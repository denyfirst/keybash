// Package alerts sends one alert to Telegram or to a mail server for the
// gateway (ADR 0024), from a process of its own.
//
// # Two processes, so the gateway's network lock stays whole
//
// The gateway's unit lets the kernel reach only loopback, the networks it is
// reached from and the networks its servers are in (ADR 0013). An alert goes
// to Telegram or to a mail server on the internet, and an administrator
// names the mail server. So the gateway never connects to either:
//
//   - The sender (`keybash send-alert`, started by keybash-alerts.socket for
//     each message) takes one request on that socket: one channel's settings,
//     its secret and what to say. It checks them again, writes the words,
//     sends, answers with one status byte and exits. It runs as a user of its own made for the run,
//     holds no Keybash data or key, and may reach only public addresses, on
//     443 for Telegram and on 465 or 587 for mail, and the local resolver.
//   - The gateway hands it the request (Send) and records the status.
//
// A sender taken over holds one message and one secret, and reaches nothing
// the internet does not.
//
// # What leaves the server
//
// The sentences this package holds, the counts and times the gateway gave
// (Message), and a link to the page at the address root gave this copy of
// Keybash. The gateway sends no words, so one that somebody took over can
// neither write to people in Keybash's name nor put data into a text. What it
// can still do is name a channel of its own: a mail server of somebody's sees
// the username, password and addresses it is given. No status, error or record repeats what
// Telegram or a mail server said, and none holds the bot token, which
// Telegram takes in the address.
package alerts

import (
	"errors"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Channel is where one request goes.
type Channel byte

const (
	Telegram Channel = 'T' // a bot's message to one chat, group or channel
	Mail     Channel = 'M' // mail through a server the administrator named
)

// The bounds of a request. Each is checked by the gateway before it sends
// and by the sender before it connects.
const (
	// MaxText is, in bytes, the characters Telegram takes in one message, so
	// none is cut there.
	MaxText       = 4096
	MaxSubject    = 200
	MaxRecipients = 10
	MaxSecret     = 256 // a mail username or password
	maxAddress    = 254
	maxLocal      = 64
	maxHost       = 253
)

// Request is one message for one channel.
type Request struct {
	Channel Channel
	// Telegram: the bot's token from @BotFather, and the chat: its number,
	// or @name for a public channel.
	Token, Chat string
	// Mail: the server and its port, 465 (TLS from the first byte) or 587
	// (STARTTLS); the username and password it signs in with; the sender
	// address; and one to ten recipients.
	Host               string
	Port               int
	Username, Password string
	From               string
	To                 []string
	// Message is what it says; the sender writes the words.
	Message Message
}

// ErrInvalid refuses a request outside its bounds or its shape. It never
// says which field, so no value is repeated.
var ErrInvalid = errors.New("alerts: the request is not one the sender takes")

var (
	// A bot's token: its number, a colon and the secret part. Only these
	// characters may reach the address the token goes into.
	tokenForm = regexp.MustCompile(`^[0-9]{1,20}:[A-Za-z0-9_-]{30,64}$`)
	// A chat: a number, negative for groups and channels, or a public
	// channel's @name.
	chatForm = regexp.MustCompile(`^(-?[1-9][0-9]{0,19}|@[A-Za-z][A-Za-z0-9_]{4,31})$`)
	// A label of a DNS name, lower case.
	labelForm = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	// The local part of a bare address: atoms joined by dots, no quotes.
	localForm = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")
)

// Check refuses a request outside its bounds or its shape: a field the
// channel does not take, a value no header or address may carry, or a size
// over its bound.
func (r Request) Check() error {
	if !r.Message.check() {
		return ErrInvalid
	}
	switch r.Channel {
	case Telegram:
		if !tokenForm.MatchString(r.Token) || !chatForm.MatchString(r.Chat) ||
			r.Host != "" || r.Port != 0 || r.Username != "" || r.Password != "" || r.From != "" || r.To != nil {
			return ErrInvalid
		}
	case Mail:
		if r.Token != "" || r.Chat != "" || !HostName(r.Host) || r.Port != 465 && r.Port != 587 ||
			!text(r.Username, MaxSecret, false) || !text(r.Password, MaxSecret, false) ||
			!Address(r.From) || len(r.To) < 1 || len(r.To) > MaxRecipients {
			return ErrInvalid
		}
		seen := map[string]bool{}
		for _, to := range r.To {
			if !Address(to) || seen[strings.ToLower(to)] {
				return ErrInvalid
			}
			seen[strings.ToLower(to)] = true
		}
	default:
		return ErrInvalid
	}
	return nil
}

// text accepts valid UTF-8 of one to limit bytes with no control character
// but, where lines are allowed, the line break.
func text(s string, limit int, lines bool) bool {
	if s == "" || len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r == '\n' && lines {
			continue
		}
		if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f || r == ' ' || r == ' ' {
			return false
		}
	}
	return true
}

// HostName reports whether s is a mail server's DNS name as the sender
// takes it: lower case, two labels or more, not an address.
func HostName(s string) bool {
	if len(s) > maxHost {
		return false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if !labelForm.MatchString(label) {
			return false
		}
	}
	// The last label of a name is never all digits; an address is not a
	// name.
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}

// Address reports whether s is a bare mail address as the sender takes it:
// local@domain, in ASCII, with no display name, quotes, comments or route,
// and a domain HostName takes.
func Address(s string) bool {
	if len(s) > maxAddress {
		return false
	}
	local, domain, ok := strings.Cut(s, "@")
	return ok && len(local) <= maxLocal && localForm.MatchString(local) && HostName(domain)
}
