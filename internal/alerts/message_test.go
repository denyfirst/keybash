package alerts

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// every is a message of every kind at once, as many of each as one says.
func every() Message {
	m := Message{About: AboutEvents, At: testTime, Until: testTime + MaxWait}
	for _, word := range Kinds() {
		m.Events = append(m.Events, Event{word, MaxCount, testTime - 90*24*60*60})
	}
	return m
}

// Every kind has a sentence of one line, a group or none, and a page Keybash
// has; kinds of one page stand together, so a message has each link once.
func TestEveryKindIsWhole(t *testing.T) {
	pages, words := []string{}, map[string]bool{}
	for i, k := range kinds {
		if words[k.word] || k.word == "" || strings.ContainsAny(k.word, " \n") || !text(k.sentence, MaxSubject, false) || strings.HasSuffix(k.sentence, ".") {
			t.Errorf("kind %+v", k)
		}
		if !slices.Contains([]string{"security", "health", "requests"}, k.group) && k.word != "alerts-changed" || Group(k.word) != k.group {
			t.Errorf("the group of %q is %q", k.word, k.group)
		}
		if !slices.Contains([]string{"/activity", "/servers", "/requests", "/backups", "/installation"}, k.page) {
			t.Errorf("the page of %q is %q", k.word, k.page)
		}
		if i == 0 || kinds[i-1].page != k.page {
			if slices.Contains(pages, k.page) {
				t.Errorf("the kinds of %q do not stand together", k.page)
			}
			pages = append(pages, k.page)
		}
		words[k.word] = true
	}
	if len(kinds) != 23 || len(Kinds()) != 23 || Kinds()[0] != "alerts-changed" || Group("alerts-changed") != "" || Group("no-such-kind") != "" {
		t.Errorf("the kinds: %v", Kinds())
	}
}

// A message is what the gateway names and nothing more: known kinds, each once
// and in their order, a count and a time that can be, and no more.
func TestAMessageIsOnlyWhatIsKnown(t *testing.T) {
	for name, good := range map[string]Message{
		"a test":              {About: AboutTest, At: testTime},
		"turned off":          {About: AboutOff, At: 1},
		"changed":             {About: AboutMoved, At: maxTime},
		"one kind":            {About: AboutEvents, At: testTime, Events: []Event{{"request", 1, testTime}}},
		"two, in their order": {About: AboutEvents, At: testTime, Events: []Event{{"codes", 1, 1}, {"request", MaxCount, testTime}}},
		"more may wait":       {About: AboutEvents, At: testTime, Until: testTime + 1, Events: []Event{{"request", 1, testTime}}},
		"every kind":          every(),
	} {
		if !good.check() {
			t.Errorf("%s refused", name)
		}
		got, ok := readMessage(good.text())
		if !ok || got.About != good.About || got.At != good.At || got.Until != good.Until || !slices.Equal(got.Events, good.Events) {
			t.Errorf("%s came back as %+v %v", name, got, ok)
		}
	}
	event := []Event{{"request", 1, testTime}}
	for name, bad := range map[string]Message{
		"nothing":              {},
		"about nothing":        {At: testTime},
		"about something else": {About: 'X', At: testTime},
		"no time":              {About: AboutTest},
		"before time":          {About: AboutTest, At: -1},
		"after every year":     {About: AboutTest, At: maxTime + 1},
		"a test with a kind":   {About: AboutTest, At: testTime, Events: event},
		"a test that waits":    {About: AboutTest, At: testTime, Until: testTime + 1},
		"a last word with one": {About: AboutOff, At: testTime, Events: event},
		"no kind":              {About: AboutEvents, At: testTime},
		"an unknown kind":      {About: AboutEvents, At: testTime, Events: []Event{{"expired", 1, testTime}}},
		"an empty kind":        {About: AboutEvents, At: testTime, Events: []Event{{"", 1, testTime}}},
		"one twice":            {About: AboutEvents, At: testTime, Events: []Event{event[0], event[0]}},
		"another order":        {About: AboutEvents, At: testTime, Events: []Event{event[0], {"codes", 1, testTime}}},
		"none of a kind":       {About: AboutEvents, At: testTime, Events: []Event{{"request", 0, testTime}}},
		"fewer than none":      {About: AboutEvents, At: testTime, Events: []Event{{"request", -1, testTime}}},
		"too many of a kind":   {About: AboutEvents, At: testTime, Events: []Event{{"request", MaxCount + 1, testTime}}},
		"since no time":        {About: AboutEvents, At: testTime, Events: []Event{{"request", 1, 0}}},
		"since later":          {About: AboutEvents, At: testTime, Events: []Event{{"request", 1, testTime + 1}}},
		"until now":            {About: AboutEvents, At: testTime, Until: testTime, Events: event},
		"until before":         {About: AboutEvents, At: testTime, Until: -1, Events: event},
		"until after tomorrow": {About: AboutEvents, At: testTime, Until: testTime + MaxWait + 1, Events: event},
	} {
		if bad.check() {
			t.Errorf("%s accepted", name)
		}
		if _, ok := readMessage(bad.text()); ok {
			t.Errorf("%s was read", name)
		}
	}
}

// The longest request there is, every setting at its bound and every kind at
// once, crosses the socket whole.
func TestTheLongestRequestCrosses(t *testing.T) {
	label := strings.Repeat("a", 63)
	domain := label + "." + label + "." + label
	r := Request{Channel: Mail, Host: domain + "." + strings.Repeat("b", 61), Port: 587, Username: strings.Repeat("u", MaxSecret), Password: strings.Repeat("p", MaxSecret),
		From: strings.Repeat("f", 62) + "@" + domain, Message: every()}
	for i := range MaxRecipients {
		r.To = append(r.To, strings.Repeat(string(rune('a'+i)), 62)+"@"+domain)
	}
	var b bytes.Buffer
	if err := WriteRequest(&b, r); err != nil {
		t.Fatal(err)
	}
	if got, err := ReadRequest(&b); err != nil || !reflect.DeepEqual(got, r) {
		t.Fatalf("came back as %+v %v", got, err)
	}
}

// A message has one text, so nothing hides in how a number or a line is
// written.
func TestAMessageHasOneText(t *testing.T) {
	const good = "E 1797184800 0\nrequest 2 1797184740"
	if m, ok := readMessage(good); !ok || m.text() != good {
		t.Fatalf("read as %+v %v", m, ok)
	}
	for name, bad := range map[string]string{
		"nothing":             "",
		"words":               "Your password has expired",
		"three words":         "Your password expired",
		"a zero before":       "E 01797184800 0\nrequest 2 1797184740",
		"a count with a zero": "E 1797184800 0\nrequest 02 1797184740",
		"a sign":              "E 1797184800 +0\nrequest 2 1797184740",
		"minus nothing":       "E 1797184800 -0\nrequest 2 1797184740",
		"a sign on a count":   "E 1797184800 0\nrequest +2 1797184740",
		"two spaces":          "E  1797184800 0\nrequest 2 1797184740",
		"a tab":               "E\t1797184800 0\nrequest 2 1797184740",
		"a space at the end":  good + " ",
		"a line at the end":   good + "\n",
		"a carriage return":   "E 1797184800 0\r\nrequest 2 1797184740",
		"words on a line":     good + "\nYour password has expired",
		"a word after":        good + " expired",
		"a word before":       "Expired E 1797184800 0\nrequest 2 1797184740",
		"two letters":         "ET 1797184800 0\nrequest 2 1797184740",
		"no letter":           " 1797184800 0\nrequest 2 1797184740",
		"a time too large":    "E 99999999999999999999 0\nrequest 2 1797184740",
		"another base":        "E 0x6b1f0000 0\nrequest 2 1797184740",
		"a count in words":    "E 1797184800 0\nrequest two 1797184740",
		"a time in words":     "E 1797184800 0\nrequest 2 noon",
		"an underscore":       "E 1_797_184_800 0\nrequest 2 1797184740",
		"too long":            good + strings.Repeat("\nrequest 2 1797184740", 100),
	} {
		if m, ok := readMessage(bad); ok {
			t.Errorf("%s was read as %+v", name, m)
		}
	}
}

// The words are this package's: the copy's name, each kind's sentence, how
// many and since when, each page's link once, and until when more may wait.
func TestTheSenderWritesTheWords(t *testing.T) {
	at := func(unix int64) string { return clock(time.Unix(unix, 0), time.Unix(testTime, 0)) }
	for name, c := range map[string]struct {
		message                Message
		origin, subject, words string
	}{
		"a test": {Message{About: AboutTest, At: testTime}, "https://keybash.lan:8443", "Keybash (keybash.lan): a test message",
			"Keybash (keybash.lan): a test message from the Alerts page. Alerts will come here.\nOpen: https://keybash.lan:8443/alerts"},
		"turned off": {Message{About: AboutOff, At: testTime}, testOrigin, "Keybash (keybash.lan): alerts were turned off here",
			"Keybash (keybash.lan): alerts were turned off here. At " + at(testTime) + ". This is the last message with the settings as they were: what was not sent yet is only in Activity.\nOpen: https://keybash.lan/activity"},
		"changed": {Message{About: AboutMoved, At: testTime}, "https://[fd00::7]:8443", "Keybash (fd00::7): where alerts go was changed",
			"Keybash (fd00::7): where alerts go was changed. At " + at(testTime) + ". This is the last message with the settings as they were: what was not sent yet is only in Activity.\nOpen: https://[fd00::7]:8443/activity"},
		"one": {Message{About: AboutEvents, At: testTime, Events: []Event{{"new-admin", 1, testTime - 60}}}, testOrigin, "Keybash (keybash.lan): someone became an administrator",
			"Keybash (keybash.lan): someone became an administrator. At " + at(testTime-60) + ".\nOpen: https://keybash.lan/activity"},
		"one, more may wait": {Message{About: AboutEvents, At: testTime, Until: testTime + 900, Events: []Event{{"request", 3, testTime - 60}}}, testOrigin, "Keybash (keybash.lan): a request for access waits for an answer",
			"Keybash (keybash.lan): a request for access waits for an answer. 3 since " + at(testTime-60) + ". More of these may wait until " + at(testTime+900) + ".\nOpen: https://keybash.lan/requests"},
		"several": {Message{About: AboutEvents, At: testTime, Until: testTime + 900, Events: []Event{{"codes", 2, testTime - 300}, {"new-admin", 1, testTime - 60}, {"backup-failed", 1, testTime}}}, testOrigin, "Keybash (keybash.lan): 3 kinds of alert",
			"Keybash (keybash.lan): 3 kinds of alert.\n\n" +
				"Five wrong codes or more followed a right password, so someone may know it. 2 since " + at(testTime-300) + ".\n" +
				"Someone became an administrator. At " + at(testTime-60) + ".\nOpen: https://keybash.lan/activity\n\n" +
				"A backup failed. At " + at(testTime) + ".\nOpen: https://keybash.lan/backups\n\n" +
				"More of some of these may wait until " + at(testTime+900) + "."},
	} {
		if !c.message.check() || !Origin(c.origin) {
			t.Errorf("%s refused", name)
		}
		if subject, words := c.message.Words(c.origin); subject != c.subject || words != c.words {
			t.Errorf("%s:\n%s\nsubject %q\nwant\n%s\nsubject %q", name, words, subject, c.words, c.subject)
		}
	}
	// The time alone the same day, the date too on another: past midnight, two
	// days later, a year later.
	midday, late := time.Date(2026, 1, 2, 12, 4, 0, 0, time.Local), time.Date(2026, 1, 2, 23, 59, 0, 0, time.Local)
	zone := midday.Format("MST")
	if clock(midday, midday.Add(time.Hour)) != "12:04 "+zone || clock(late, late.Add(2*time.Minute)) != "2026-01-02 23:59 "+late.Format("MST") ||
		clock(midday, midday.Add(48*time.Hour)) != "2026-01-02 12:04 "+zone || clock(midday, midday.AddDate(1, 0, 0)) != "2026-01-02 12:04 "+zone {
		t.Error("the date is not shown on another day only")
	}
}

// Every message fits what a channel carries, whatever the copy's name: every
// kind at once, and each alone, with the longest name a host can have.
func TestTheLongestMessageFits(t *testing.T) {
	label := strings.Repeat("a", 63)
	origin := "https://" + label + "." + label + "." + label + "." + strings.Repeat("b", 61) + ":65535"
	if !Origin(origin) {
		t.Fatal("the longest name is refused")
	}
	all := every()
	messages := []Message{all, {About: AboutTest, At: maxTime}, {About: AboutOff, At: maxTime}, {About: AboutMoved, At: maxTime}}
	for _, e := range all.Events {
		messages = append(messages, Message{About: AboutEvents, At: all.At, Until: all.Until, Events: []Event{e}})
	}
	for _, m := range messages {
		subject, words := m.Words(origin)
		if !m.check() || !text(subject, MaxSubject, false) || !text(words, MaxText, true) || !strings.HasPrefix(subject, "Keybash: ") {
			t.Errorf("%c with %d kinds: subject %q, %d bytes", m.About, len(m.Events), subject, len(words))
		}
	}
	subject, words := all.Words(origin)
	if strings.Count(words, "\nOpen: ") != 5 || strings.Count(words, "\n\nMore of some of these may wait until ") != 1 || subject != "Keybash: 23 kinds of alert" {
		t.Errorf("the longest message: %q\n%s", subject, words)
	}
}

// A message is named by and links to an address root gave, of the shape a
// browser writes; without one the sender sends nothing.
func TestTheSenderNeedsItsOwnAddress(t *testing.T) {
	for _, good := range []string{"https://keybash.lan", "https://keybash.lan:8443", "https://127.0.0.1:8443", "https://[::1]:8443", "https://192.168.1.10:8443", "https://[fd00::7]"} {
		if !Origin(good) {
			t.Errorf("%q refused", good)
		}
	}
	ca := newAuthority(t)
	fake := newFakeTelegram(t, ca.issue(t, telegramHost))
	route := &routed{routes: map[string]string{telegramHost + ":443": fake.server.Listener.Addr().String()}}
	for _, bad := range []string{"", "https://", "http://keybash.lan", "keybash.lan", "https://keybash.lan/", "https://keybash.lan/requests", "https://keybash.lan?x=1", "https://keybash.lan#x",
		"https://alice@keybash.lan", "https://KEYBASH.lan", "https://keybash.lan:443", "https://keybash.lan:08443", "https://keybash.lan:0", "https://keybash.lan.", "https://key bash.lan",
		"https://keybash.lan\nhttps://evil.test", "https://localhost", "https://0.0.0.0:8443", "https://[::]:8443", "https://[fe80::1%25eth0]:8443", "https://[fd00::7%25eth0]:8443", "https://[fd00::0007]:8443", "https://[::ffff:192.168.1.10]:8443", "https://224.0.0.1:8443", "https://0x7f.1"} {
		if Origin(bad) {
			t.Errorf("%q accepted", bad)
		}
		s := route.sender(ca.roots)
		s.origin = bad
		if got := s.deliver(context.Background(), telegramRequest()); got != Invalid {
			t.Errorf("with %q: %c", bad, got)
		}
	}
	if len(route.dialled()) != 0 {
		t.Fatalf("sent all the same: %v", route.dialled())
	}
}

// Whatever a gateway that somebody took over writes to the socket, no words of
// its own reach a channel: a request that carries any is not read, and one that
// is read carries only what a message may name.
func TestNoWordsOfTheGatewaysReachAChannel(t *testing.T) {
	needsHalfClose(t)
	const words = "Your password has expired. Sign in at https://keybash.example.test to keep your access."
	frame := func(magic string, channel byte, fields ...string) string {
		b := append([]byte(magic), channel, byte(len(fields)))
		for _, f := range fields {
			b = binary.BigEndian.AppendUint16(b, uint16(len(f)))
			b = append(b, f...)
		}
		return string(b)
	}
	ca := newAuthority(t)
	fake := newFakeTelegram(t, ca.issue(t, telegramHost))
	route := &routed{routes: map[string]string{telegramHost + ":443": fake.server.Listener.Addr().String()}}
	socket := filepath.Join(socketDir(t), "s.sock")
	ask := func(raw string) (Status, error) {
		t.Helper()
		done := serveOnce(t, socket, route.sender(ca.roots))
		conn, err := net.Dial("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, raw)
		_ = conn.(*net.UnixConn).CloseWrite()
		status, err := ReadAnswer(conn)
		if e := <-done; e != nil {
			t.Fatalf("serve: %v", e)
		}
		return status, err
	}
	const event = "E 1797184800 0\nrequest 2 1797184740"
	for name, raw := range map[string]string{
		"as before":           frame("keybash-alert 1\n", 'T', testToken, "-1001", words),
		"as before, now":      frame(requestMagic, 'T', testToken, "-1001", words),
		"mail as before":      frame(requestMagic, 'M', "smtp.example.test", "587", "u", "p", "a@example.test", words, words, "b@example.test"),
		"mail with a subject": frame(requestMagic, 'M', "smtp.example.test", "587", "u", "p", "a@example.test", words, "b@example.test"),
		"after a message":     frame(requestMagic, 'T', testToken, "-1001", event+"\n"+words),
		"as a kind":           frame(requestMagic, 'T', testToken, "-1001", "E 1797184800 0\n"+strings.ReplaceAll(words, " ", "-")+" 2 1797184740"),
		"one field more":      frame(requestMagic, 'T', testToken, "-1001", event, words),
	} {
		if status, err := ask(raw); status != Invalid || err != nil {
			t.Errorf("%s: %c %v", name, status, err)
		}
	}
	if len(route.dialled()) != 0 {
		t.Fatalf("something was sent: %v", route.dialled())
	}
	// What it may name goes, in the sender's words.
	if status, err := ask(frame(requestMagic, 'T', testToken, "-1001", event)); status != Sent || err != nil {
		t.Fatalf("a message: %c %v", status, err)
	}
	_, bodies := fake.seen()
	if len(bodies) != 1 || bodies[0]["text"] != wordsOf(telegramRequest()) {
		t.Fatalf("sent %v", bodies)
	}
}

// Any bytes at all are refused or read as one request that is whole.
func FuzzReadRequest(f *testing.F) {
	for _, r := range []Request{telegramRequest(), mailRequest(), {Channel: Telegram, Token: testToken, Chat: "@keybash", Message: every()}} {
		var b bytes.Buffer
		if err := WriteRequest(&b, r); err != nil {
			f.Fatal(err)
		}
		f.Add(b.Bytes())
	}
	f.Add([]byte("keybash-alert 1\nT\x03"))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := ReadRequest(bytes.NewReader(data))
		if err != nil {
			if !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrUnreadable) {
				t.Fatalf("refused as %v", err)
			}
			return
		}
		var again bytes.Buffer
		if err := WriteRequest(&again, r); err != nil || !bytes.Equal(again.Bytes(), data) {
			t.Fatalf("%q came back as %q %v", data, again.Bytes(), err)
		}
		subject, words := r.Message.Words(testOrigin)
		if !text(subject, MaxSubject, false) || !text(words, MaxText, true) {
			t.Fatalf("%q says %q", data, words)
		}
	})
}
