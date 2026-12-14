package alerts

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"testing"
	"time"
)

const testToken = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawQ"

func telegramRequest() Request {
	return Request{Channel: Telegram, Token: testToken, Chat: "-1001234567890",
		Text: "Keybash (keybash.lan): a request for access waits for an answer. 2 since 14:02.\nOpen: https://keybash.lan/requests"}
}

func mailRequest() Request {
	return Request{Channel: Mail, Host: "smtp.example.test", Port: 587, Username: "alerts@example.test", Password: "pässword 1",
		From: "alerts@example.test", To: []string{"ops@example.test", "Second.Person+keybash@mail.example.test"},
		Subject: "Keybash (keybash.lan): 1 alert",
		Text:    "Keybash (keybash.lan): a backup failed. 1 at 03:00.\n.\nOpen: https://keybash.lan/backups"}
}

// A request is checked before anything: every field the channel takes, in
// its shape and bounds, and no field the channel does not take.
func TestRequestsAreCheckedBeforeAnything(t *testing.T) {
	for _, good := range []Request{telegramRequest(), mailRequest()} {
		if err := good.Check(); err != nil {
			t.Fatalf("%c refused: %v", good.Channel, err)
		}
	}
	tenRecipients := mailRequest()
	tenRecipients.To = nil
	for i := range 10 { // MaxRecipients
		tenRecipients.To = append(tenRecipients.To, "ops"+string(rune('a'+i))+"@example.test")
	}
	for name, ok := range map[string]Request{
		"a channel by name": {Channel: Telegram, Token: testToken, Chat: "@keybash_alerts", Text: "x"},
		"implicit TLS":      func() Request { r := mailRequest(); r.Port = 465; return r }(),
		"ten recipients":    tenRecipients,
		"a host with hyphens": func() Request {
			r := mailRequest()
			r.Host = "smtp-relay.example-mail.test"
			r.To = []string{"ops@mail-1.example.test"}
			return r
		}(),
		"the longest text":    func() Request { r := telegramRequest(); r.Text = strings.Repeat("é", 1750); return r }(),
		"the longest subject": func() Request { r := mailRequest(); r.Subject = strings.Repeat("s", 200); return r }(),
		"the longest secret":  func() Request { r := mailRequest(); r.Password = strings.Repeat("p", 256); return r }(),
	} {
		if err := ok.Check(); err != nil {
			t.Errorf("%s refused", name)
		}
	}
	telegram := func(change func(*Request)) Request { r := telegramRequest(); change(&r); return r }
	email := func(change func(*Request)) Request { r := mailRequest(); change(&r); return r }
	for name, bad := range map[string]Request{
		"no channel":             {Text: "x"},
		"another channel":        {Channel: 'W', Text: "x"},
		"no text":                telegram(func(r *Request) { r.Text = "" }),
		"a text too long":        telegram(func(r *Request) { r.Text = strings.Repeat("a", MaxText+1) }),
		"a carriage return":      telegram(func(r *Request) { r.Text = "a\r\nb" }),
		"a control character":    telegram(func(r *Request) { r.Text = "a\x1b[2Jb" }),
		"a C1 control":           telegram(func(r *Request) { r.Text = "a\u0085b" }),
		"a line separator":       telegram(func(r *Request) { r.Text = "a b" }),
		"broken UTF-8":           telegram(func(r *Request) { r.Text = "a\xffb" }),
		"a token with a slash":   telegram(func(r *Request) { r.Token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5/../getMe" }),
		"a token with a query":   telegram(func(r *Request) { r.Token = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsa?x=1" }),
		"a token too short":      telegram(func(r *Request) { r.Token = "123:abc" }),
		"no token":               telegram(func(r *Request) { r.Token = "" }),
		"a chat that is a word":  telegram(func(r *Request) { r.Chat = "ops" }),
		"a chat with a zero":     telegram(func(r *Request) { r.Chat = "0123" }),
		"a chat name too short":  telegram(func(r *Request) { r.Chat = "@abc" }),
		"telegram with a host":   telegram(func(r *Request) { r.Host = "smtp.example.test" }),
		"telegram with a port":   telegram(func(r *Request) { r.Port = 587 }),
		"telegram with a sender": telegram(func(r *Request) { r.From = "a@example.test" }),
		"telegram with a list":   telegram(func(r *Request) { r.To = []string{} }),
		"telegram with a secret": telegram(func(r *Request) { r.Password = "p" }),
		"mail with a token":      email(func(r *Request) { r.Token = testToken }),
		"mail with a chat":       email(func(r *Request) { r.Chat = "-100" }),
		"port 25":                email(func(r *Request) { r.Port = 25 }),
		"port 443":               email(func(r *Request) { r.Port = 443 }),
		"no port":                email(func(r *Request) { r.Port = 0 }),
		"an address for a host":  email(func(r *Request) { r.Host = "192.168.80.20" }),
		"an IPv6 host":           email(func(r *Request) { r.Host = "[::1]" }),
		"a one-label host":       email(func(r *Request) { r.Host = "localhost" }),
		"a host in capitals":     email(func(r *Request) { r.Host = "SMTP.example.test" }),
		"a host with a port":     email(func(r *Request) { r.Host = "smtp.example.test:25" }),
		"a host ending in a dot": email(func(r *Request) { r.Host = "smtp.example.test." }),
		"a host too long":        email(func(r *Request) { r.Host = strings.Repeat("a.", 127) + "test" }),
		"no username":            email(func(r *Request) { r.Username = "" }),
		"a username with a NUL":  email(func(r *Request) { r.Username = "a\x00b" }),
		"a password with a NUL":  email(func(r *Request) { r.Password = "a\x00b" }),
		"a password too long":    email(func(r *Request) { r.Password = strings.Repeat("p", MaxSecret+1) }),
		"no password":            email(func(r *Request) { r.Password = "" }),
		"a subject with a line":  email(func(r *Request) { r.Subject = "Alert\r\nBcc: someone@example.test" }),
		"a subject too long":     email(func(r *Request) { r.Subject = strings.Repeat("s", MaxSubject+1) }),
		"no subject":             email(func(r *Request) { r.Subject = "" }),
		"a sender with a line":   email(func(r *Request) { r.From = "a@example.test\r\nBcc: b@example.test" }),
		"a sender with a name":   email(func(r *Request) { r.From = "Keybash <a@example.test>" }),
		"no recipients":          email(func(r *Request) { r.To = nil }),
		"eleven recipients":      email(func(r *Request) { r.To = append(tenRecipients.To, "k@example.test") }),
		"the same twice":         email(func(r *Request) { r.To = []string{"ops@example.test", "OPS@example.test"} }),
		"two in one":             email(func(r *Request) { r.To = []string{"a@example.test, b@example.test"} }),
		"a quoted local part":    email(func(r *Request) { r.To = []string{`"a b"@example.test`} }),
		"a route":                email(func(r *Request) { r.To = []string{"@relay.example.test:a@example.test"} }),
		"an address literal":     email(func(r *Request) { r.To = []string{"a@[192.168.80.20]"} }),
		"a recipient with a line": email(func(r *Request) {
			r.To = []string{"a@example.test>\r\nRCPT TO:<b@example.test"}
		}),
		"a dot at the start": email(func(r *Request) { r.To = []string{".a@example.test"} }),
		"two dots":           email(func(r *Request) { r.To = []string{"a..b@example.test"} }),
		"no domain":          email(func(r *Request) { r.To = []string{"a@"} }),
		"no at":              email(func(r *Request) { r.To = []string{"a.example.test"} }),
		"a local part too long": email(func(r *Request) {
			r.To = []string{strings.Repeat("a", 65) + "@example.test"}
		}),
		"non-ASCII address": email(func(r *Request) { r.To = []string{"əli@example.test"} }),
	} {
		if !errors.Is(bad.Check(), ErrInvalid) {
			t.Errorf("%s accepted", name)
		}
	}
}

// A request crosses the socket whole, and the sender reads only requests in
// their shape that pass Check.
func TestRequestsAreReadOnlyInTheirShape(t *testing.T) {
	for _, r := range []Request{telegramRequest(), mailRequest()} {
		var b bytes.Buffer
		if err := WriteRequest(&b, r); err != nil {
			t.Fatal(err)
		}
		got, err := ReadRequest(&b)
		if err != nil || got.Channel != r.Channel || got.Token != r.Token || got.Chat != r.Chat || got.Host != r.Host || got.Port != r.Port ||
			got.Username != r.Username || got.Password != r.Password || got.From != r.From || strings.Join(got.To, ",") != strings.Join(r.To, ",") ||
			got.Subject != r.Subject || got.Text != r.Text {
			t.Fatalf("%c came back as %+v %v", r.Channel, got, err)
		}
	}
	bad := telegramRequest()
	bad.Token = "x"
	if err := WriteRequest(io.Discard, bad); !errors.Is(err, ErrInvalid) {
		t.Fatalf("an invalid request was written: %v", err)
	}
	field := func(s string) []byte {
		var n [2]byte
		binary.BigEndian.PutUint16(n[:], uint16(len(s)))
		return append(n[:], s...)
	}
	frame := func(channel byte, count int, fields ...string) []byte {
		b := append([]byte(requestMagic), channel, byte(count))
		for _, f := range fields {
			b = append(b, field(f)...)
		}
		return b
	}
	good := frame('T', 3, testToken, "-100123", "hello")
	if _, err := ReadRequest(bytes.NewReader(good)); err != nil {
		t.Fatalf("a good frame: %v", err)
	}
	for name, raw := range map[string][]byte{
		"nothing":               nil,
		"another magic":         append([]byte("keybash-alert 2\n"), good[len(requestMagic):]...),
		"no count":              []byte(requestMagic + "T"),
		"a field short":         frame('T', 3, testToken, "-100123"),
		"a field more":          frame('T', 4, testToken, "-100123", "hello", "more"),
		"a byte after":          append(append([]byte(nil), good...), 0),
		"a length past the end": append(frame('T', 3, testToken, "-100123"), 0, 9, 'h'),
		"an empty field":        frame('T', 3, testToken, "", "hello"),
		"another channel":       frame('X', 3, testToken, "-100123", "hello"),
		"mail without a recipient": frame('M', 7, "smtp.example.test", "587", "u", "p", "a@example.test",
			"s", "t"),
		"a port with a zero": frame('M', 8, "smtp.example.test", "0587", "u", "p", "a@example.test", "s", "t", "b@example.test"),
		"a port with a sign": frame('M', 8, "smtp.example.test", "+587", "u", "p", "a@example.test", "s", "t", "b@example.test"),
		"too large":          append([]byte(requestMagic+"T\x03"), make([]byte, maxRequest)...),
		"a text that fails":  frame('T', 3, testToken, "-100123", "a\rb"),
	} {
		if _, err := ReadRequest(bytes.NewReader(raw)); err == nil {
			t.Errorf("%s was read", name)
		}
	}
}

// The answer is one known status and nothing else.
func TestAnswersAreReadOnlyInTheirShape(t *testing.T) {
	all := []Status{Sent, SentToSome, Invalid, NoName, NotPublic, Unreachable, Untrusted, NoTLS, NoPassword, SignInRefused, SenderRefused, RecipientRefused, Refused, Busy}
	seen := map[Status]bool{}
	for _, s := range all {
		if seen[s] {
			t.Fatalf("status %c twice", s)
		}
		seen[s] = true
		var b bytes.Buffer
		if err := WriteAnswer(&b, s); err != nil {
			t.Fatal(err)
		}
		if got, err := ReadAnswer(&b); got != s || err != nil {
			t.Errorf("status %c read as %c %v", s, got, err)
		}
		if s.Delivered() != (s == Sent || s == SentToSome) {
			t.Errorf("status %c delivered: %v", s, s.Delivered())
		}
	}
	if WriteAnswer(io.Discard, Status('?')) == nil {
		t.Error("an unknown status was written")
	}
	if _, err := ReadAnswer(bytes.NewReader(nil)); !errors.Is(err, ErrUnavailable) {
		t.Errorf("silence: %v", err)
	}
	for name, raw := range map[string]string{
		"an unknown status": answerMagic + "?",
		"two statuses":      answerMagic + "SS",
		"no status":         answerMagic,
		"another magic":     "keybash-alert-status 2\nS",
		"the request magic": requestMagic + "S",
	} {
		if _, err := ReadAnswer(strings.NewReader(raw)); !errors.Is(err, ErrUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A mail carries exactly its headers: bare addresses, the subject encoded,
// the recipients folded, the text quoted-printable. No setting adds one.
func TestNoSettingAddsAHeader(t *testing.T) {
	r := mailRequest()
	r.Subject = "Keybash (keybash.lan): 2 alerts — ən son"
	r.Text = "Line one: ə.\n.\nA line of " + strings.Repeat("x", 120) + "\nOpen: https://keybash.lan/activity"
	when := time.Date(2026, 12, 13, 18, 4, 5, 0, time.UTC)
	raw := message(r, when)
	header, _, _ := bytes.Cut(raw, []byte("\r\n\r\n"))
	for _, c := range header {
		if c >= 0x80 {
			t.Fatalf("a header carries a byte that is not ASCII: %q", header)
		}
	}
	for _, line := range strings.SplitAfter(string(raw), "\r\n") {
		if len(line) > 1000 {
			t.Fatalf("a line of %d bytes", len(line))
		}
		if strings.Contains(strings.TrimSuffix(line, "\r\n"), "\r") || strings.Contains(strings.TrimSuffix(line, "\r\n"), "\n") {
			t.Fatalf("a bare line break in %q", line)
		}
	}
	m, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for name := range m.Header {
		names = append(names, name)
	}
	if len(names) != 9 {
		t.Fatalf("headers %v", names)
	}
	from, err := mail.ParseAddress(m.Header.Get("From"))
	if err != nil || from.Address != r.From || from.Name != "" {
		t.Fatalf("From %q %v", m.Header.Get("From"), err)
	}
	to, err := m.Header.AddressList("To")
	if err != nil || len(to) != len(r.To) || to[0].Address != r.To[0] || to[1].Address != r.To[1] {
		t.Fatalf("To %q %v", m.Header.Get("To"), err)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(m.Header.Get("Subject"))
	if err != nil || subject != r.Subject {
		t.Fatalf("Subject %q %v", subject, err)
	}
	if date, err := m.Header.Date(); err != nil || !date.Equal(when) {
		t.Fatalf("Date %q %v", m.Header.Get("Date"), err)
	}
	if id := m.Header.Get("Message-Id"); !strings.HasPrefix(id, "<") || !strings.HasSuffix(id, "@example.test>") || len(id) != len("<@example.test>")+32 {
		t.Fatalf("Message-ID %q", id)
	}
	for name, want := range map[string]string{"Mime-Version": "1.0", "Content-Type": "text/plain; charset=utf-8",
		"Content-Transfer-Encoding": "quoted-printable", "Auto-Submitted": "auto-generated"} {
		if got := m.Header.Get(name); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	body, err := io.ReadAll(quotedprintable.NewReader(m.Body))
	if err != nil || strings.TrimSuffix(strings.ReplaceAll(string(body), "\r\n", "\n"), "\n") != r.Text {
		t.Fatalf("body %q %v", body, err)
	}
	if message(r, when) == nil || bytes.Equal(message(r, when), raw) {
		t.Error("two messages share a Message-ID")
	}
}
