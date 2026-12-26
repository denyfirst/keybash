# Account-owned remote session laboratory

> **Since 24 November 2026 (ADR 0010):** people no longer keep their own
> keys, passwords or connections. A server has accounts, each a key Keybash
> makes or a password typed once, and lists the people who sign in as it. The
> personal records, the reveal and the connection approvals described below are
> history; the first start of that version erases what they stored. The
> sealing, MFA and lease rules still hold. See `adr/0010-server-accounts.md`.

20 October update: the owner/global lease and independent pre-proof socket
budgets are now operator-configurable, defaulting to two/eight. Full capacity
returns a fixed busy response without evicting live sessions. Details and
remaining kernel resource gates are in `SESSION-CAPACITY.md`.

15 October 2026. Identity, encrypted custody, connection records and the SSH/
RDP browser transports now share an authorization boundary. This is still a
synthetic loopback laboratory, not an installable remote gateway or audited
production release. Porch and Rootwell remain read-only references.

## Admission and data

`identity.NewRemoteLab` receives an operator-approved immutable catalog of
random target IDs, display names, protocol, guarded `NamedTarget` and copied
SSH wire key/RDP leaf certificate. A browser cannot approve an IP, hostname,
port, host key, certificate, worker address or arbitrary URL. Catalog metadata
is instance-wide and visible to ready MFA accounts. There is no per-team target
ACL or sharing in this slice. Installation-specific control/database networks
still belong in the operator's guard policy, never automatic discovery.

Owned connection records reference an owned credential and catalog ID. The
record also authenticates a SHA256 approval fingerprint of catalog ID, protocol,
logical hostname and approved server identity. Reusing an ID with another
host/key/certificate blocks old connections/grants; it cannot silently retarget
saved credentials. Immutable guarded policy/pin snapshots still control the
actual dial. Catalog changes require a new service instance and revoke all
sessions; no browser hot-reload or permissive fallback exists.

Connection records use existing per-save random-key envelope encryption with
`connection` AAD kind/owner/record/revision. The optional `connections-v1`
namespace is created in the first authorized write transaction. Opening an
older custody DB does not rewrite it or auto-migrate its required schema.
Missing/deleted connection records refuse launch. Limits are 128 connections
per owner and 2048 overall, within the existing 256 MiB DB cap. The optional
namespace's deletion is an availability loss, not a new authority. Old backup/
whole-record rollback limits from `CUSTODY-LAB.md` still apply.

Connections can be created/listed/deleted after MFA. Creation, trust changes
and launching need a ready MFA session: sign-in already proved both factors,
and creation and trust bind only an owned credential to the operator-approved
identity that launch would use anyway. Deletion asks for a factor proved
within ten minutes (see `CUSTODY-LAB.md`). The API accepts only exact
named scalar fields; an `owner`, replacement target/identity or extra field
is refused. SSH needs the owner's nonempty username and a key or password; RDP
needs a username and password. Only the stored credential is tried: no
fallback or credential export is added by launch. The normal custody reveal remains separately authorized.

## Single-use capability and revocation

`POST /api/remote/open` returns a random 256-bit capability with a 30-second
admission lifetime. Only its digest is retained. It is bound to the exact
browser session, account owner, connection and credential; another browser
of the same account cannot consume it. Both grant and consumption check ready
MFA state, current account revision, owner records, protocol/kind and approval
fingerprint. There are at most two pending/active leases per
owner and eight overall. Failed/closed setup consumes the capability too.

A terminal's WebSocket upgrade uses the exact fixed `/api/remote/socket` path
and a desktop's `/api/remote/desktop`, each with the secure HttpOnly cookie and
exact Origin after the common TLS 1.3, loopback, Host and canonical-URL checks.
A browser cannot send the page key there (ADR 0032), so a socket opens only
while a capability that session was given waits unused: the cookie alone takes
no place. No token is accepted in URLs, query strings, storage or subprotocol
headers. Before ANY worker/parser/dial starts, one bounded first frame must
supply CSRF plus capability within five seconds: on the terminal socket a text
frame of exactly those two fields, on the desktop socket IronRDP's RDCleanPath
request (`docs/BROWSER-RDP-PAGE.md`). A desktop's capability sent to the
terminal socket is used up there without starting anything. At most two
upgraded sockets/owner and eight overall can be in admission/active state;
these bounds include sockets that never send a valid proof. This is not a
general TCP accept/DDoS or exact process-memory guarantee.

Lease consumption is serialized before setup. Network, worker creation, key
parsing and response writes do not hold the account mutex. The shared two-slot
KDF/parser budget bounds encrypted key work; setup cancellation fires after
ten seconds. Trusted worker implementations must honor cancellation and return
a stream whose Close unblocks all reads/writes. A nonconforming in-process
callback cannot be forcibly killed by a context; production worker processes
need their own tested kill/resource boundary. Late results are closed and can
never become ready after observed revocation. A terminal's fixed ready
response is sent only after setup. A desktop has none: NLA happens at the RDP
proxy, and the page learns the outcome from IronRDP's own handshake or the
socket's fixed close code.

A connection can end without a word, so each side counts the silence by itself
(`internal/terminalweb/pulse.go`, `web/connection.mjs`). Every five seconds the
gateway sends the page `{"type":"alive"}` and, unless the page sent something
meanwhile, a WebSocket ping, which the browser itself answers, also for a tab in
the background. The page says that no answer comes after 15 seconds; both give
up after 60. TCP sends again ever more slowly, up to 50 seconds after a break
began, so a shorter limit would end sessions whose connection was coming back.
A write to the browser waits as long; until 24 December 2026 it waited ten
seconds, which ended a desktop in use on a short stall. Silence counts only
while the relay waits for the browser: one held up by the server's side reads no
answers either. The beat goes one way: a page that sends it is refused. Neither
it nor the answers are use of the session. Every ending the gateway knows of has
a word, `closed` when there is no other, so a socket that closes without one is
a lost connection.

Contexts bind active streams to logout, idle/absolute expiry, account password/
MFA/recovery revision change and service close. Credential/connection deletion
also cancels matching pending/active leases. Current owned input rechecks live
session state. Entering MFA replacement immediately revokes that browser's
leases, including output-only streams, while retaining the old account factor
until the new one is confirmed. Current owned input refreshes
idle (for a desktop, only fast-path keyboard and mouse input);
output/ACK/status polls do not. Socket close
closes that stream, while account logout cancels all its browser streams. Data
already sent and remote background processes cannot be retracted/guaranteed
killed by closing the transport. The one-second identity sweep remains the
background cancellation bound; individual input/admission checks are immediate.

## Transport and trusted workers

Each terminal's SSH client runs in its own sandboxed worker, which the root
SSH manager starts on the one TCP stream the gateway dialled through the
guarded target (`SSH-PROCESS-LAB.md`); there is no raw browser-selected dial,
local SSH agent or shell subprocess. Key validation still precedes library
parsing, and signing still requires actual host-key verification on that
connection. The earlier in-process SSH worker was removed on 20 November 2026.

`RDPWorker` is an explicit trusted launcher interface, not a plugin or public
worker registration endpoint. It receives exactly one owned username/password,
the guarded target and copied approved certificate. Its own native TLS must
verify that certificate before CredSSP, and cancellation must revoke the broker
and worker. Its one implementation, `rdplab.ManagerWorker`, starts Keybash's RDP
proxy in the manager's worker sandbox through the one-use broker. The synthetic
loopback substitution remains only in `_test.go` files, never a production flag.
There is no unguarded RDP socket or probe-then-trust path.

`terminalweb.Relay` reuses bounded framing, output credit/quotas and control
validation after authorization; no second lab bootstrap cookie is minted.
The socket reader now remains available for output ACKs while remote input
writes wait: ordered input/resize uses a 32-frame queue (at most 1 MiB), with
overflow refusal. A synchronous duplex pipe exposed the previous shared-reader
deadlock. This queue is bounded independently of the existing per-second
frame/byte limit; repeated invalid/overflow traffic closes the connection.

## Browser and remaining product work

The custody page adds owned connections, catalog/credential selectors, deletion
and navigation to SSH/RDP views: the terminal page (xterm) and the IronRDP
desktop page. The capability stays in memory and is sent only in the first socket
frame; background/BFCache handling cannot revive an abandoned async launch.
SSH paste preview and focused RDP input remain enforced. RDP clipboard/remote
resize are still disabled. Explicit SSH clipboard permission applies only to
the terminal document. No external service, CDN or runtime dependency is added.

"Connect" opens each session in its own tab (`target=_blank`, `rel=noopener`;
both pages are same-origin with COOP `same-origin`), and the tab is titled
with the connection's name, read from `/api/connections` and set as text.
A session page is the session alone, filling the window under one slim bar:
it has no menu and no link away, because leaving the page ends its session.
The bar says the connection's state and name and holds the tools. A terminal
keeps its last 10,000 lines to scroll back to (the wheel or Shift+PageUp), in
its page only. A desktop
opens at the size its page has (sent with the socket's proof, bounded as a
resize is) and its screen size is the bar's own menu; text goes both ways with
Copy and Paste as in a terminal, and Ctrl+C and Ctrl+V on the desktop work as
on any computer. Text the remote copies is written to the local clipboard only
when asked: by Copy, or by the person's own Ctrl+C on the desktop, which lets
the one copy that follows within five seconds through. Any other remote copy
only marks Copy with a dot. A paste of several
lines or hidden characters is shown for review first, and a remote copy over
32 KiB is dropped with a notice instead of ending the desktop. A session page
offers no second session: another one, to the same server or another, comes
from Connect on the workspace, in a tab of its own (a second RDP sign-in as
the same user takes over the first desktop). "Full screen" (the whole session,
for both) asks the browser for
full screen and, where it allows (Chromium), Keyboard Lock, so Esc, the
Windows key and Alt+Tab reach the remote and holding Esc leaves. There the bar
steps aside into a small tab at the top centre and comes back from it, when
the pointer rests on it or it is pressed. The rest of the top edge stays the
remote's, so its title bars and corner buttons are never covered. Both need a
click on the page, and closing the session leaves full screen. An ended
session keeps its reason on the page, with Connect again, which only reloads
the page and so asks for a new one-use lease.

`cmd/keybash serve-lab` deliberately remains custody-only: operator catalog
configuration, an installed isolated launcher, target trust/approval UI and
safe deployment have not been packaged. The full linked flow is exercised by
the integration harness through `NewRemoteLab`. Real server credentials are
not used and production service/release is not authorized by this source PR.

For manual UI feedback, `scripts/demo.ps1` runs a disposable, opt-in test-only
preview with simulated terminal/desktop workers. It uses ordinary MFA and owned
connection APIs, not an installed launcher or a CLI admission exception. This
does not change the custody-only `serve-lab` behavior or establish real Windows/
Linux support. See `INTERACTIVE-DEMO.md` for scope and shutdown instructions.

Required evidence includes `TestOwnedRemoteLeaseOwnershipReplayExpiryAndRevocation`,
`TestOwnedRemoteExpiryLimitsAndDelete`, `TestOwnedRemoteSocketEchoLogoutAndLateSetup`,
`TestOwnedRemoteFreshStateCredentialDeletionAndOtherAccount`,
`TestOwnedConnectionEnvelopePersistenceAndOwnerBinding`,
`TestOwnedRemoteChangedApprovalRefusesStoredConnection`,
`TestOwnedRemoteConstructorAndMalformedRequests`, the portable browser pipe
regression, actual SSH key-auth/PTY browser integration and actual isolated
native NLA/viewer/broker integration. See `VERIFICATION.md` for sabotage and
separate adversarial maintainer self-review. Independent candidate audit,
installed workers, packaging/update/restore/key rotation, real host/browser/
clipboard/load matrices and separately authorized signed release remain gates.
