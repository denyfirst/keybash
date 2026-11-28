package identity

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// terminalLab is bob's open terminal, its output acknowledged and kept.
type terminalLab struct {
	f      *filesLab
	conn   *websocket.Conn
	mu     sync.Mutex
	output strings.Builder
}

func (f *filesLab) openTerminal(ctx context.Context) *terminalLab {
	f.t.Helper()
	conn := f.socket(ctx, "/api/remote/socket", f.lease("/api/remote/open", 200))
	if _, data, e := conn.Read(ctx); e != nil || string(data) != `{"type":"ready"}` {
		f.t.Fatalf("the terminal answered %q, %v", data, e)
	}
	term := &terminalLab{f: f, conn: conn}
	go func() {
		for {
			kind, data, e := conn.Read(ctx)
			if e != nil {
				return
			}
			if kind == websocket.MessageBinary && len(data) > 4 {
				term.mu.Lock()
				term.output.Write(data[4:])
				term.mu.Unlock()
				ack, _ := json.Marshal(map[string]any{"type": "ack", "sequence": binary.BigEndian.Uint32(data)})
				_ = conn.Write(ctx, websocket.MessageText, ack)
			}
		}
	}()
	return term
}

// typ sends keys and waits until the server echoed the last of them: by
// then each Enter among them has passed the record.
func (term *terminalLab) typ(ctx context.Context, keys ...string) {
	t := term.f.t
	t.Helper()
	for _, k := range keys {
		if term.conn.Write(ctx, websocket.MessageBinary, []byte(k)) != nil {
			t.Fatalf("typing %q failed", k)
		}
	}
	all := strings.Join(keys, "")
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		term.mu.Lock()
		echoed := strings.HasSuffix(term.output.String(), all)
		term.mu.Unlock()
		if echoed {
			return
		}
	}
	t.Fatalf("the server never echoed %q", all)
}

// waitFor reads the record until an entry of kind is there.
func (f *filesLab) waitFor(kind string) activityEntry {
	f.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if e, ok := findKind(readActivityPage(f.t, f.alice, ""), kind); ok {
			return e
		}
	}
	f.t.Fatalf("no %s entry", kind)
	return activityEntry{}
}

// A line typed in a terminal is in the record before the server gets its
// Enter, in its person's and account's name, as the screen showed it; the
// Commands filter finds it.
func TestActivityRecordsCommandLines(t *testing.T) {
	f := filesFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	term := f.openTerminal(ctx)
	term.typ(ctx, "u", "p", "time -p", "\r")
	page := readActivityPage(t, f.alice, "commands")
	if len(page.Entries) != 1 {
		t.Fatalf("the commands filter shows %v", kindsOf(page))
	}
	line := page.Entries[0]
	if line.Kind != "command" || line.Detail["line"] != "uptime -p" || line.ActorName != "bob" || line.ServerName != "Build" || line.AccountName != "deploy" {
		t.Fatalf("the line reads %+v", line)
	}
	_ = term.conn.Close(websocket.StatusNormalClosure, "")
	if ended := f.waitFor("session-ended"); ended.Seq < line.Seq {
		t.Fatal("the line came after its session's end")
	}
}

// Past a person's budget, lines are counted instead of written one by one,
// and the count is recorded when the session ends.
func TestActivityCountsLinesPastTheBudget(t *testing.T) {
	f := filesFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	term := f.openTerminal(ctx)
	bob := mustLookup(t, f.store, "bob").ID
	f.l.mu.Lock()
	f.l.commands = map[string]*commandBudget{bob: {left: 1, at: f.now}}
	f.l.mu.Unlock()
	term.typ(ctx, "ls", "\r", "pwd", "\r", "id", "\r")
	_ = term.conn.Close(websocket.StatusNormalClosure, "")
	counted := f.waitFor("commands-not-shown")
	lines := readActivityPage(t, f.alice, "commands").Entries
	if len(lines) != 2 || lines[1].Detail["line"] != "ls" || counted.Detail["count"] != "2" || counted.Detail["why"] != "too-fast" {
		t.Fatalf("recorded %+v", lines)
	}
}
