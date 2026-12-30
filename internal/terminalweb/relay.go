package terminalweb

import (
	"context"
	"errors"
	"time"

	"github.com/coder/websocket"
)

// Reason names, with one fixed word the pages have a message for, why a
// relayed session ended. It is either the cause a session's context was
// cancelled with, or what a stream that ended by itself reports. Nothing else
// reaches the page: no remote text, and no word outside this list.
type Reason string

// StartLimit is how long a manager and its worker have to reach a server and
// start a session on it.
const StartLimit = 10 * time.Second

func (r Reason) Error() string { return "session ended: " + string(r) }

const (
	ReasonIdle          Reason = "idle"           // Keybash's idle limit signed the person out
	ReasonExpired       Reason = "expired"        // the sign-in reached its absolute life
	ReasonSignedOut     Reason = "signed-out"     // the sign-in ended for another reason
	ReasonAccessChanged Reason = "access-changed" // the server, the connection or the access changed
	ReasonCredentials   Reason = "credentials"    // the server refused the saved user name or password
	ReasonKey           Reason = "key"            // the server refused the account's key: its line is not there, or no such account
	ReasonAccount       Reason = "account"        // the server refused the account itself
	ReasonTakenOver     Reason = "taken-over"     // another connection took over the remote session
	ReasonRemoteEnded   Reason = "remote-ended"   // the remote computer ended or signed out the session
	ReasonUnreachable   Reason = "unreachable"    // the server could not be reached or refused the connection
	ReasonNotResponding Reason = "not-responding" // the remote side stopped responding
	ReasonRefused       Reason = "refused"        // Keybash ended a stream that sent what it does not accept
	ReasonUnrecorded    Reason = "unrecorded"     // Keybash could not write its activity record (ADR 0012)
	ReasonAdminEnded    Reason = "admin-ended"    // an administrator ended this session on the Sessions page (ADR 0014)
	ReasonBlocked       Reason = "blocked"        // an administrator blocked the person on this account (ADR 0016)
	ReasonAccessEnded   Reason = "access-ended"   // the person's access to this account reached the end an administrator set (ADR 0016)
	// The server showed another identity than the one approved, so nothing
	// was sent to it. It ends a session only before it starts: a terminal
	// or Files says it as an ended message, a desktop by CloseIdentityChanged.
	ReasonIdentityChanged Reason = "identity-changed"
	// Keybash could not start the session's own worker, so the server is not
	// the reason and was sent nothing. Like the one above it ends a session
	// only before it starts; a desktop says it by CloseNotStarted.
	ReasonNotStarted Reason = "not-started"
	// The session ended for none of the reasons above: the person left the
	// shell, or the remote side closed it. The page is told, so an end that
	// comes without any word is a connection that was lost.
	ReasonClosed Reason = "closed"
	// Nothing came from the browser any more (pulse). It goes to the activity
	// record; the page notices by itself, as nothing reaches it either.
	ReasonLost Reason = "connection-lost"
)

var reasons = map[Reason]bool{ReasonIdle: true, ReasonExpired: true, ReasonSignedOut: true, ReasonAccessChanged: true,
	ReasonCredentials: true, ReasonAccount: true, ReasonTakenOver: true, ReasonRemoteEnded: true,
	ReasonUnreachable: true, ReasonNotResponding: true, ReasonRefused: true, ReasonKey: true, ReasonUnrecorded: true, ReasonAdminEnded: true,
	ReasonBlocked: true, ReasonAccessEnded: true, ReasonClosed: true, ReasonLost: true}

// A Reasoned stream can say why it ended by itself.
type Reasoned interface{ Reason() Reason }

// endReason prefers the session's cause, which also explains why the stream
// stopped, then the relay's own; a stream's word counts only when neither
// ended it.
func endReason(session, relay context.Context, stream any) Reason {
	for _, ctx := range []context.Context{session, relay} {
		var cause Reason
		if errors.As(context.Cause(ctx), &cause) && reasons[cause] {
			return cause
		}
	}
	if r, ok := stream.(Reasoned); ok && reasons[r.Reason()] {
		return r.Reason()
	}
	return ReasonClosed
}

// sayEnded tells the page why, for at most a second. Nobody is there to be
// told of a lost connection.
func sayEnded(conn *websocket.Conn, reason Reason) {
	if reason == ReasonLost {
		return
	}
	say, done := context.WithTimeout(context.Background(), time.Second)
	defer done()
	_ = conn.Write(say, websocket.MessageText, []byte(`{"type":"ended","reason":"`+string(reason)+`"}`))
}

// Relay transports an ALREADY authorized socket/stream. The caller owns HTTP
// origin, MFA, CSRF, ownership and one-use admission. Cancellation closes both
// sides and joins the bounded relay workers. It adds no lab bootstrap cookie.
// It returns why the session ended.
func Relay(ctx context.Context, conn *websocket.Conn, stream Stream) Reason {
	return relay(ctx, conn, stream, beatEvery, lostAfter)
}

func relay(ctx context.Context, conn *websocket.Conn, stream Stream, every, lost time.Duration) Reason {
	if ctx == nil || conn == nil || stream == nil {
		if conn != nil {
			_ = conn.CloseNow()
		}
		if stream != nil {
			_ = stream.Close()
		}
		return ReasonClosed
	}
	// The reason is read from the caller's context, never from the relay's
	// own: a stream that stops the moment its session ends can make run end
	// the relay's context before the session's cause reaches it.
	session := ctx
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	defer conn.CloseNow()
	defer stream.Close()
	conn.SetReadLimit(32768)
	// Whatever ends the session stops the remote side first, then says why on
	// the socket for at most a second, then closes it. run cancels ctx on every
	// way out, so this always runs, and Relay waits for it.
	closed := make(chan struct{})
	var reason Reason // set before closed is closed, read after
	context.AfterFunc(ctx, func() {
		defer close(closed)
		_ = stream.Close()
		reason = endReason(session, ctx, stream)
		sayEnded(conn, reason)
		_ = conn.CloseNow()
	})
	run(ctx, cancel, newPulse(conn, every, lost), stream, 0, creditTimeout)
	<-closed
	return reason
}
