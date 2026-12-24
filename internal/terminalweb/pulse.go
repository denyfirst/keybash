package terminalweb

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// A connection can end without a word: a laptop leaves its network, a VPN
// goes down, a gate in between forgets it. Neither side is told, so each has
// to notice by itself that nothing comes any more.
//
//   - The gateway asks with a WebSocket ping, which the browser itself
//     answers, also for a tab in the background or one that is busy. Any
//     message from the page counts as an answer too.
//   - A page cannot see pings, so every beat it is sent aliveMessage and
//     counts the silence itself (web/connection.mjs).
//
// lostAfter is long on purpose: what is sent again after a break comes later
// each time, up to 50 seconds after it began, and a session that is ended
// takes the person's work with it.
//
// None of this is use of the session: it never keeps a sign-in alive.
const (
	beatEvery = 5 * time.Second
	lostAfter = 60 * time.Second
)

var aliveMessage = []byte(`{"type":"alive"}`)

type pulse struct {
	conn        *websocket.Conn
	every, lost time.Duration
	started     time.Time
	heard       atomic.Int64 // since started, when something last came
	reading     atomic.Bool
}

func newPulse(conn *websocket.Conn, every, lost time.Duration) *pulse {
	return &pulse{conn: conn, every: every, lost: lost, started: time.Now()}
}

func (p *pulse) hear() { p.heard.Store(int64(time.Since(p.started))) }

// read is the relay's one way to read the socket. Silence counts only while
// it waits here: a relay held up by the server's side, such as an upload to a
// slow disk, reads nothing, not even the answer to a ping, and says nothing
// about the browser.
func (p *pulse) read(ctx context.Context) (websocket.MessageType, []byte, error) {
	p.hear()
	p.reading.Store(true)
	kind, data, err := p.conn.Read(ctx)
	p.reading.Store(false)
	p.hear()
	return kind, data, err
}

func (p *pulse) silence() time.Duration {
	if !p.reading.Load() {
		return 0
	}
	return time.Since(p.started) - time.Duration(p.heard.Load())
}

// keep beats until ctx ends, and calls lost once nothing came for too long.
// Whoever ends ctx closes the socket too, which ends a write or a ping still
// on its way; keep waits for both.
func (p *pulse) keep(ctx context.Context, lost func()) {
	var joined sync.WaitGroup
	defer joined.Wait()
	// Not ctx: a write whose context ends closes the socket before the page
	// is told why.
	socket := context.WithoutCancel(ctx)
	var telling, asking atomic.Bool
	ask := func() {
		// One ping on its way is enough: the network brings it, or nothing.
		if p.silence() < p.every/2 || !asking.CompareAndSwap(false, true) {
			return
		}
		joined.Go(func() {
			defer asking.Store(false)
			if p.conn.Ping(socket) == nil {
				p.hear()
			}
		})
	}
	beat := time.NewTicker(p.every)
	defer beat.Stop()
	look := time.NewTicker(p.every / 5)
	defer look.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-look.C:
			if p.silence() >= p.lost {
				lost()
				return
			}
		case <-beat.C:
			// The word to the page goes first and waits as long as it must.
			// The library closes a socket whose ping it cannot send within
			// five seconds, so none is sent into a connection that is full.
			if telling.CompareAndSwap(false, true) {
				joined.Go(func() {
					defer telling.Store(false)
					if p.conn.Write(socket, websocket.MessageText, aliveMessage) == nil {
						ask()
					}
				})
			}
		}
	}
}
