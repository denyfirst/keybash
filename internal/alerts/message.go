package alerts

import (
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/denyfirst/keybash/internal/ingress"
)

// About is what one message is about.
type About byte

const (
	AboutEvents About = 'E' // what Activity recorded, by kind
	AboutTest   About = 'T' // a test from the Alerts page
	AboutOff    About = 'O' // the last word of a channel that was turned off
	AboutMoved  About = 'M' // the last word of a channel whose settings changed
)

// Message is what one message says, as the gateway names it: what it is
// about, and for events which kinds, how many and since when. The sender holds
// the sentences and writes the words (Words), so a gateway taken over cannot
// put its own words, or anybody's data, into a message.
type Message struct {
	About About
	// At is when the gateway asked for it, in unix seconds.
	At int64
	// Events, in the order of the kinds, each kind once; and until when more
	// of them may wait, or zero. For AboutEvents alone.
	Events []Event
	Until  int64
}

// Event is what is told of one kind.
type Event struct {
	Kind  string
	Count int
	Since int64 // unix seconds
}

const (
	// MaxCount is the largest number a message says.
	MaxCount = 999_999
	// MaxWait is how far ahead of At a message may say that more waits.
	MaxWait = 24 * 60 * 60
	// maxTime is the end of the year 9999, in unix seconds.
	maxTime = 253_402_300_799
)

// kind is one kind of event: its group on the Alerts page, its fixed sentence
// and the page that shows what happened.
type kind struct{ word, group, sentence, page string }

// kinds are every kind, in the order a message lists them. Kinds that share a
// page come together, so a message carries each link once. The first is in no
// group, so nobody turns off hearing that something was turned off.
var kinds = []kind{
	{"alerts-changed", "", "where alerts go, or which are sent, was changed", "/activity"},
	{"passkeys-only", "security", "the right password of someone who uses passkeys only was refused", "/activity"},
	{"codes", "security", "five wrong codes or more followed a right password, so someone may know it", "/activity"},
	{"passkey-copy", "security", "a passkey's counter went back, which suggests a copy", "/activity"},
	{"refusals", "security", "ten sign-ins or more were refused within ten minutes", "/activity"},
	{"identity-changed", "security", "a session ended because a server showed another identity", "/activity"},
	{"new-admin", "security", "someone became an administrator", "/activity"},
	{"console", "security", "an account was recovered on the server's console", "/activity"},
	{"restored", "security", "a backup was restored", "/activity"},
	{"record-limit", "security", "one person did more than Activity keeps of one person: the rest is only counted, or refused", "/activity"},
	{"record-broken", "security", "Activity is not whole: entries were taken out or changed outside Keybash, or a page of its file does not read", "/activity"},
	{"record-young", "security", "Activity is full: entries less than 30 days old are leaving it", "/activity"},
	{"record-missed", "security", "entries left Activity before they were read for alerts", "/activity"},
	{"not-started", "health", "a session did not start because of a fault in Keybash itself", "/activity"},
	{"server-certificate-changed", "security", "a server shows a different certificate: nobody can connect to its desktop until an administrator checks it", "/servers"},
	{"server-certificate-ended", "health", "a server's certificate has ended: nobody can connect to its desktop until it has a new one", "/servers"},
	{"request", "requests", "a request for access waits for an answer", "/requests"},
	{"backup-failed", "health", "a backup failed", "/backups"},
	{"release-unverified", "health", "a release list did not verify with the release key: do not update", "/installation"},
	{"release-newer", "health", "a newer signed release is out", "/installation"},
	{"web-certificate-ends", "health", "Keybash's own certificate ends soon: replace it, or browsers will not open Keybash", "/installation"},
	{"web-certificate-ended", "health", "Keybash's own certificate has ended: browsers do not open Keybash until it is replaced", "/installation"},
	{"web-certificate-refused", "health", "a new certificate for Keybash itself was not taken: the one in use stays", "/installation"},
}

// Kinds are the words of every kind, in the order a message lists them.
func Kinds() []string {
	words := make([]string, len(kinds))
	for i, k := range kinds {
		words[i] = k.word
	}
	return words
}

// place is where a kind stands in kinds, or -1.
func place(word string) int {
	for i, k := range kinds {
		if k.word == word {
			return i
		}
	}
	return -1
}

// Group is the group on the Alerts page that a kind belongs to: "" for one no
// switch turns off, and for a word that is no kind.
func Group(word string) string {
	if i := place(word); i >= 0 {
		return kinds[i].group
	}
	return ""
}

// check reports whether m is one a sender says: known, bounded and in the one
// order, so the same message is always the same bytes.
func (m Message) check() bool {
	if m.At < 1 || m.At > maxTime {
		return false
	}
	switch m.About {
	case AboutTest, AboutOff, AboutMoved:
		return m.Events == nil && m.Until == 0
	case AboutEvents:
	default:
		return false
	}
	if len(m.Events) == 0 || m.Until != 0 && (m.Until <= m.At || m.Until > m.At+MaxWait) {
		return false
	}
	last := -1
	for _, e := range m.Events {
		i := place(e.Kind)
		if i <= last || e.Count < 1 || e.Count > MaxCount || e.Since < 1 || e.Since > m.At {
			return false
		}
		last = i
	}
	return true
}

// text is m as it crosses the socket: what it is about and its two times, then
// a line for each kind.
func (m Message) text() string {
	number := func(n int64) string { return strconv.FormatInt(n, 10) }
	var b strings.Builder
	b.WriteString(string(rune(m.About)) + " " + number(m.At) + " " + number(m.Until))
	for _, e := range m.Events {
		b.WriteString("\n" + e.Kind + " " + strconv.Itoa(e.Count) + " " + number(e.Since))
	}
	return b.String()
}

// readMessage reads what text wrote, and nothing else: a message has one text.
func readMessage(s string) (Message, bool) {
	lines := strings.Split(s, "\n")
	head := strings.Split(lines[0], " ")
	if len(head) != 3 || len(head[0]) != 1 {
		return Message{}, false
	}
	m := Message{About: About(head[0][0])}
	var e error
	if m.At, e = strconv.ParseInt(head[1], 10, 64); e != nil {
		return Message{}, false
	}
	if m.Until, e = strconv.ParseInt(head[2], 10, 64); e != nil {
		return Message{}, false
	}
	for _, line := range lines[1:] {
		fields := strings.Split(line, " ")
		if len(fields) != 3 {
			return Message{}, false
		}
		count, e := strconv.Atoi(fields[1])
		since, e2 := strconv.ParseInt(fields[2], 10, 64)
		if e != nil || e2 != nil {
			return Message{}, false
		}
		m.Events = append(m.Events, Event{Kind: fields[0], Count: count, Since: since})
	}
	return m, m.check() && m.text() == s
}

// Origin reports whether text is the address a message may link to: an https
// address as a browser writes it, of a name or an address Keybash may have.
func Origin(text string) bool {
	host, ok := ingress.OriginHost(text)
	if !ok || ingress.Name(host) {
		return ok
	}
	ip, e := netip.ParseAddr(host)
	return e == nil && ip.String() == host && !ip.Is4In6() && (ip.IsLoopback() || ip.IsGlobalUnicast())
}

// Words are the subject and the text of m, for the copy of Keybash at origin:
// for each kind its sentence, how many and since when; for each page, one link;
// and until when more may wait. Every kind at once stays under MaxText,
// whatever the copy's name. Times are in the host's zone.
func (m Message) Words(origin string) (subject, text string) {
	host, _ := ingress.OriginHost(origin)
	head := "Keybash (" + host + ")"
	at := time.Unix(m.At, 0)
	switch m.About {
	case AboutTest:
		return subjectOf(head, "a test message"), head + ": a test message from the Alerts page. Alerts will come here.\nOpen: " + origin + "/alerts"
	case AboutOff, AboutMoved:
		about := "where alerts go was changed"
		if m.About == AboutOff {
			about = "alerts were turned off here"
		}
		return subjectOf(head, about), head + ": " + about + ". At " + clock(at, at) +
			". This is the last message with the settings as they were: what was not sent yet is only in Activity.\nOpen: " + origin + "/activity"
	}
	told := make([]kind, len(m.Events))
	whens := make([]string, len(m.Events))
	for i, e := range m.Events {
		told[i] = kinds[place(e.Kind)]
		since := clock(time.Unix(e.Since, 0), at)
		if whens[i] = "At " + since; e.Count > 1 {
			whens[i] = strconv.Itoa(e.Count) + " since " + since
		}
	}
	wait := ""
	if m.Until != 0 {
		wait = " may wait until " + clock(time.Unix(m.Until, 0), at) + "."
	}
	if len(told) == 1 {
		if wait != "" {
			wait = " More of these" + wait
		}
		return subjectOf(head, told[0].sentence), head + ": " + told[0].sentence + ". " + whens[0] + "." + wait + "\nOpen: " + origin + told[0].page
	}
	about := strconv.Itoa(len(told)) + " kinds of alert"
	var b strings.Builder
	b.WriteString(head + ": " + about + ".")
	for i, k := range told {
		if i == 0 || told[i-1].page != k.page {
			b.WriteString("\n")
		}
		b.WriteString("\n" + strings.ToUpper(k.sentence[:1]) + k.sentence[1:] + ". " + whens[i] + ".")
		if i == len(told)-1 || told[i+1].page != k.page {
			b.WriteString("\nOpen: " + origin + k.page)
		}
	}
	if wait != "" {
		b.WriteString("\n\nMore of some of these" + wait)
	}
	return subjectOf(head, about), b.String()
}

// subjectOf is a mail subject: head, then what it is about; without the copy's
// name when that would be too long.
func subjectOf(head, about string) string {
	if subject := head + ": " + about; len(subject) <= MaxSubject {
		return subject
	}
	return "Keybash: " + about
}

// clock says when, in the host's zone: the time alone today, the date too on
// another day.
func clock(at, now time.Time) string {
	at, now = at.Local(), now.Local()
	if at.YearDay() == now.YearDay() && at.Year() == now.Year() {
		return at.Format("15:04 MST")
	}
	return at.Format("2006-01-02 15:04 MST")
}
