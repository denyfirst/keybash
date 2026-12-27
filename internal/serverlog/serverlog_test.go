package serverlog

import (
	"bytes"
	"errors"
	"log"
	"strings"
	"sync"
	"testing"
	"time"
)

type clock struct{ at time.Time }

func (c *clock) now() time.Time { return c.at }

func fixture() (*bytes.Buffer, *clock, *log.Logger) {
	var out bytes.Buffer
	c := &clock{at: time.Date(2026, 12, 27, 6, 0, 0, 0, time.UTC)}
	return &out, c, log.New(New(&out, c.now), "", 0)
}

func lines(out *bytes.Buffer) []string {
	defer out.Reset()
	if out.Len() == 0 {
		return nil
	}
	return strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
}

// Whoever reaches the port cannot fill the journal: ten lines a minute, and
// then one that says how many were left out.
func TestStrangersWriteTenLinesAMinute(t *testing.T) {
	out, c, l := fixture()
	stranger := func(n int) {
		for i := range n {
			l.Printf("http: TLS handshake error from 192.0.2.1:%d: EOF", i)
		}
	}
	stranger(5000)
	if got := lines(out); len(got) != PerMinute || got[9] != "http: TLS handshake error from 192.0.2.1:9: EOF" {
		t.Fatalf("%d lines in the first minute, the last %q", len(got), got[len(got)-1])
	}
	c.at = c.at.Add(time.Minute - 1)
	stranger(1)
	if got := lines(out); got != nil {
		t.Fatalf("still in the minute, and %q was written", got)
	}
	c.at = c.at.Add(1)
	stranger(1)
	want := []string{"http: TLS handshake error from 192.0.2.1:0: EOF", "keybash: 4991 more like it were left out; at most 10 a minute are written"}
	if got := lines(out); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("the next minute began with %q", got)
	}
	// The count begins again, and a quiet minute says nothing of one.
	c.at = c.at.Add(time.Minute)
	stranger(1)
	if got := lines(out); len(got) != 1 {
		t.Fatalf("after a quiet minute: %q", got)
	}
	// A clock set back does not silence it until it catches up.
	stranger(9)
	c.at = c.at.Add(-time.Hour)
	out.Reset()
	stranger(1)
	if got := lines(out); len(got) != 1 {
		t.Fatalf("after the clock went back: %q", got)
	}
}

// A failure of Keybash's own is written however busy strangers were.
func TestAPanicHasRoomOfItsOwn(t *testing.T) {
	out, c, l := fixture()
	for range 100 {
		l.Print("http: URL query contains semicolon, which is no longer a supported separator")
	}
	lines(out)
	const failure = "http: panic serving 192.0.2.1:9: boom\ngoroutine 7 [running]:\n\tmain.f()"
	for range 30 {
		l.Print(failure)
	}
	got := lines(out)
	if len(got) != PerMinute || got[0] != `http: panic serving 192.0.2.1:9: boom\ngoroutine 7 [running]:\n\tmain.f()` {
		t.Fatalf("%d lines, the first %q", len(got), got)
	}
	// Each kind counts what it left out itself.
	c.at = c.at.Add(time.Minute)
	l.Print("http: Accept error")
	l.Print(failure)
	if got := lines(out); len(got) != 4 || !strings.HasPrefix(got[1], "keybash: 90 more") || !strings.HasPrefix(got[3], "keybash: 20 more") {
		t.Fatalf("the next minute: %q", got)
	}
}

// Nothing in a message can look like a line of its own or change a terminal
// that shows the journal, and no message is longer than it may be.
func TestAMessageIsOneBoundedLine(t *testing.T) {
	out, c, l := fixture()
	one := func(message string) string {
		c.at = c.at.Add(time.Minute)
		l.Print(message)
		if out.Len() > MaxLine+1 || strings.Count(out.String(), "\n") != 1 {
			t.Fatalf("%q became %d bytes with %d line breaks", message[:min(len(message), 40)], out.Len(), strings.Count(out.String(), "\n"))
		}
		return lines(out)[0]
	}
	for message, want := range map[string]string{
		"plain, ümlaut and 鍵":                "plain, ümlaut and 鍵",
		"a\nkeybash: b\r\n\tc":               `a\nkeybash: b\u{d}\n\tc`,
		"\x1b[2J\x00\x7f\u2028\u202e\\n":     `\u{1b}[2J\u{0}\u{7f}\u{2028}\u{202e}\\n`,
		"not \xff text \xe9":                 `not \xff text \xe9`,
		"":                                   "",
		strings.Repeat("a", MaxLine):         strings.Repeat("a", MaxLine),
		strings.Repeat("a", MaxLine+1):       strings.Repeat("a", MaxLine-len(cut)) + cut,
		strings.Repeat("a", MaxLine-1) + "鍵": strings.Repeat("a", MaxLine-len(cut)) + cut,
	} {
		if got := one(message); got != want {
			t.Errorf("%.60q was written as %.60q (%d bytes)", message, got, len(got))
		}
	}
	// Every length around the edge, with characters of every written size: a
	// message is cut between two of them, never inside one.
	for unit, written := range map[string]string{"\x01": `\u{1}`, "鍵": "鍵", "\n": `\n`, "\xff": `\xff`, "\U000e0001": `\u{e0001}`} {
		for n := range 12 {
			got, whole := strings.CutSuffix(one(strings.Repeat("a", n)+strings.Repeat(unit, MaxLine)), cut)
			if !whole || strings.ReplaceAll(strings.TrimLeft(got, "a"), written, "") != "" || len(got) <= MaxLine-len(cut)-len(written) {
				t.Errorf("%q after %d others was cut at %q", unit, n, got[len(got)-12:])
			}
		}
		for n := MaxLine - 14; n <= MaxLine; n++ {
			one(strings.Repeat("a", n) + unit)
		}
	}
}

func FuzzAMessageIsOneBoundedLine(f *testing.F) {
	f.Add([]byte("http: TLS handshake error from 192.0.2.1:1: EOF\n"))
	f.Add([]byte("\x1b[31m\nkeybash: \xff\\"))
	f.Fuzz(func(t *testing.T, message []byte) {
		line := oneLine(message)
		if len(line) > MaxLine+1 || bytes.IndexByte(line, '\n') != len(line)-1 {
			t.Fatalf("%q became %q", message, line)
		}
		for _, r := range string(line[:len(line)-1]) {
			if r < ' ' || r == 0x7f {
				t.Fatalf("%q kept a control character", message)
			}
		}
	})
}

type closed struct{}

func (closed) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestAWriterSaysWhenItsOutputFails(t *testing.T) {
	c := &clock{at: time.Unix(1, 0)}
	w := New(closed{}, c.now)
	if n, e := w.Write([]byte("a")); n != 0 || e == nil {
		t.Fatal("a failed output was hidden")
	}
	for range PerMinute {
		_, _ = w.Write([]byte("a"))
	}
	if n, e := w.Write([]byte("abc")); n != 3 || e != nil {
		t.Fatal("a message left out was not taken")
	}
}

func TestManyConnectionsWriteAtOnce(t *testing.T) {
	out, _, l := fixture()
	var all sync.WaitGroup
	for i := range 20 {
		all.Add(1)
		go func() {
			defer all.Done()
			for range 50 {
				l.Printf("http: TLS handshake error %d", i)
			}
		}()
	}
	all.Wait()
	if got := lines(out); len(got) != PerMinute {
		t.Fatalf("%d lines", len(got))
	}
}
