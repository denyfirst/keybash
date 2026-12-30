# Keybash RDP proxy (ADR 0008, step 2)

17 November 2026. Design for the credential-injecting proxy that replaces
guacd and FreeRDP when a desktop runs in the browser (ADR 0008, D). Since
20 November (step 3e3 of `BROWSER-RDP-PAGE.md`) every desktop runs it, and
guacd and FreeRDP have left; the text below keeps the order it was built in.

## Where it runs

The boundary stays exactly as `RDP-WORKSPACE-INTEGRATION.md` describes it:

- the gateway dials Windows through the target guard;
- the root RDP manager hands the connected socket, two pipes and the two
  sealed trust files to the fixed worker;
- the worker runs under its own identity, in private network, PID and mount
  namespaces, with no capabilities, `no_new_privs`, seccomp and a read-only
  runtime.

The Go worker keeps every check it makes today, and keeps descriptor 3 (the
socket to Windows) to itself. Instead of guacd it starts
`/opt/keybash-rdp/bin/keybash-rdp-proxy`, which reaches Windows through the
same loopback bridge guacd used (`127.0.0.1:3390`), and talks to the gateway
over the worker's pipes. The proxy is written in Rust on IronRDP's connector,
TLS and RDCleanPath crates, at the commit `scripts/build-ironrdp-web.sh` pins.

## What crosses the pipes

Frames of a type byte, a 32-bit length and the payload, both ways, each at
most 64 KiB:

- **Setup**, once, gateway to proxy, before anything else: format version,
  user name, domain, password, whether the clipboard is allowed, and the
  largest desktop the account may open (`identity.DesktopBounds`). The values
  are checked as today's plan checks them (`newNativePlan`). The user name and
  the domain are the account's name taken apart (`identity.WindowsName`).
- **Browser**, gateway to proxy: one WebSocket binary message from the
  browser, unchanged.
- **Desktop**, proxy to gateway: bytes for the browser, sent as one binary
  message.
- **Ended**, proxy to gateway: one fixed code: credentials refused (1, which
  for now also covers an account Windows refuses), unreachable (3), remote
  ended (6), Windows stopped answering (7); or, for a refusal, exactly three
  bytes: 5, the side that sent
  what was refused, and what it was, as codes from a fixed list (below, "Why
  a desktop was refused"). 4, once a certificate change, is not sent: that is
  a refusal by Windows now. The gateway maps the end to the end-reason words
  it already has, and shows nothing else.

The proxy reads the pinned certificate from `/run/keybash/approved.pem` and
the server name from `/run/keybash/name`, as FreeRDP did.

## The handshake

1. The browser sends an RDCleanPath request. Only its X.224 connection
   request is used, and it must ask for TLS alone. The destination and token
   fields are ignored: the target and the access are the gateway's. A
   preconnection blob is refused.
2. The proxy sends Windows its own X.224 request (TLS, CredSSP, CredSSP with
   early user authorization), and Windows must select NLA. The request carries
   no routing cookie: nothing about the account (user name, domain, password)
   crosses the network before TLS. It then completes TLS 1.2 or 1.3 with its own verifier (`rdp-proxy/src/pin.rs`):
   - the leaf certificate must be byte for byte the pinned one, inside its
     validity dates, or the session ends as "refused" (Windows, "certificate
     or TLS") before any credential is sent;
   - the handshake signature is still checked with that certificate's key, so
     the pinned certificate alone, which is public, does not pass;
   - no platform roots, no resumption, no key log.
   IronRDP's own callback verifier is not used: it asks the callback only after
   platform-root validation fails, so a publicly trusted certificate for the
   name would pass without the pin, and the sandbox has no root store anyway.
   The certificate's fixed rules (not a CA, server use, key strength, the name)
   were checked when it was approved (`internal/rdpcert`).
3. The proxy completes CredSSP with NTLM. Kerberos network requests are
   refused: the sandbox has no route to a KDC.
4. The proxy answers the RDCleanPath request with the X.224 confirmation
   (TLS) and the pinned certificate.
5. The browser's MCS Connect Initial is decoded, checked and re-encoded. It
   is never forwarded as it came.
   - The selected protocol is set to what Windows selected.
   - The desktop size and scale must be within the bounds: even, at least 200
     by 200, at most full HD times one of Windows' scales (`desktop_allowed`).
   - Only allowed static channels, each once: `drdynvc` always, and `cliprdr`
     when the clipboard is allowed. The page asks for nothing else, so any
     other channel (drives, printers, smart cards, sound, RemoteApp) ends the
     session as "refused". Dropping it instead would shift the channel numbers
     Windows answers with.
   - No monitor layout: one monitor, the desktop's size.
   - The redirection, message-channel and UDP blocks are removed.

The whole handshake, from the browser's first byte to the checked Connect
Initial, must finish within 30 seconds, so a stalled browser or server cannot
hold a worker.

## After the handshake

The proxy relays both ways and checks what it passes on
(`rdp-proxy/src/channels.rs`):

- Every TPKT and fast-path PDU is framed and bounded (at most 65,535 bytes, at
  least its own header) and checked whole before it passes.
- Windows' MCS Connect Response must number exactly the static channels the
  browser asked for. Only the I/O and user channels, `drdynvc` and, when the
  account allows the clipboard, `cliprdr` carry data; the browser may join no
  other.
- A browser's message on a channel is encoded again and must be the very bytes
  that came. IronRDP writes a message in one way, so nothing honest is refused,
  and nothing can follow a message, or stand in its header, that Windows would
  read and the proxy did not.
- Every channel has a number of its own. A message meets the rules of the
  channel whose number it has, so Windows may give no number twice, and names
  the user channel once: not the I/O channel's, nor one of the browser's
  channels', nor another one later.
- What Windows says on the I/O and user channels passes as it came, but for
  three things (`rdp-proxy/src/share.rs`). Windows may put several PDUs in one
  message; each is read.
  - The desktop it says it opens (Demand Active) is at most 3840 by 2160, full
    HD at 200%. The page takes memory for that size at once, and it need not be
    the size the browser asked for.
  - The auto-reconnect cookie in its logon information (Save Session Info)
    lets whoever has it back into the session without a password. The page
    never uses it, so its secret is blanked. Logon information that is
    compressed or cut, so that it cannot be read, ends the session.
  - A redirection to another server can carry the account's name and password.
    Keybash opens a desktop on the server the person chose, with that server's
    pinned certificate, so a redirection ends the session as "refused". One that
    says it is only for information is left out, and the session goes on.
  - So a Windows server that is part of a farm with a connection broker opens
    no desktop when the broker sends the person to another member.
- The browser's Client Info, its first message on the I/O channel, is written
  again before it reaches Windows. A second one ends the session.
  - it names the account the proxy signed in with, with no password and no
    redirection cookie in the password's place, so the page cannot sign in
    as anyone else through Keybash;
  - it carries no auto-reconnect cookie, so the page cannot reach a session
    the proxy did not sign in for;
  - a program to run instead of the desktop, a working folder or RemoteApp
    ends the session as "refused". The guacd path never asked for them.
- `drdynvc` chunks must come in order, uncompressed, and a message is at most
  65,535 bytes; the protocol's own are at most 1,600 (MS-RDPEDYC). While a
  desktop starts, the page's IronRDP reads a message as one of the I/O
  channel's, whichever channel it came on. The bound keeps a `drdynvc` message
  from passing for one.
- Neither side may have the other gather more than 64 MiB of a message that
  comes in parts (`MAX_GATHERED`, since 19 December), or a hostile Windows
  server could fill the page's memory by never finishing one. The largest
  desktop's picture, full HD at 200%, is 32 MiB with no compression.
  - A dynamic channel message counts as the whole its first part declares.
  - A fast-path update from Windows counts as its fragments so far.
  - The proxy checks this because every byte from Windows passes it. Since
    0.19.0 the page's IronRDP bounds dynamic channel messages itself, also at 64
    MiB (#2593); its fast-path fragments still have no bound there.
- Anything malformed, oversized or out of order ends the session as
  "refused".
- On `drdynvc`, Windows may ask for any dynamic channel, but the browser may
  open only these two:
  - `Microsoft::Windows::RDS::Graphics`;
  - `Microsoft::Windows::RDS::DisplayControl`, whose monitor layouts must be one
    primary monitor at the origin, within the desktop bounds, whole in one PDU.
  The browser's page registers nothing else, so it refuses the rest itself. If
  it opens another channel anyway, or data arrives on a channel that is not
  open, the session ends. Soft-sync, which needs the UDP transport, is refused.
- On `cliprdr`, only text, within the gateway's own limits
  (`rdp-proxy/src/clipboard.rs`). Every clipboard message is gathered whole,
  checked and written again in chunks; nothing passes as it came:
  - capabilities keep only long format names, so neither side offers files or
    locks;
  - a format list keeps only Unicode text (`CF_UNICODETEXT`);
  - a side may ask only for Unicode text, at most 64 requests waiting, and data
    passes only to a side that asked;
  - data passes only from a side whose latest list offered text, as valid text
    of at most 32 KiB in UTF-8, cut at its first NUL, and paced as the gateway
    paces it (a burst of 128 transfers, then one a second, each way). Text that
    fails any of these reaches the asker as a failure, and the session goes on.
    A response over 64 KiB is counted, never kept;
  - file contents, locks and anything else end the session; the browser's
    temporary directory, which is only for files, never reaches Windows;
  - the browser's clipboard speaks only after Windows' clipboard opens with
    its Monitor Ready (MS-RDPECLIP 1.3.2.1). Windows' clipboard program,
    rdpclip, can stop answering a session, even across new connections, and
    IronRDP still sends its capabilities, temporary directory and format list
    with each paste. Before Windows' clipboard opens, those three are checked
    and dropped, so the paste fails on the page and the desktop goes on;
    anything else from the browser ends the session. Nothing is recorded, so
    IronRDP says them again once Windows' clipboard opens.
    - Seen on 2026-11-23 against the test VM's Windows Server 2025: the proxy
      heard nothing from Windows on `cliprdr`, and every paste ended the
      desktop as "refused". Restarting rdpclip in the session opened the
      clipboard, and the paste went through.
    - Windows' capabilities still come once per desktop. If rdpclip starts
      over after the clipboard opened, its second capabilities end the
      desktop, and the next connection opens the clipboard again.
- Revocation, the idle limit and sign-out end the session as they do now.
  The gateway closes the pipes, and the manager ends the worker.
- Windows can stop answering without a word: no power, no network. The kernel
  ends its connection after 150 seconds without an answer
  (`internal/targetguard/silence.go`), the bridge resets the proxy's side, and
  the page says that the remote side stopped responding. Measured on 2026-12-30
  with the server's network taken away: a quiet connection ended after 152 s,
  one with an unanswered keystroke after 150 s.
- The proxy has at most 512 MiB of memory, and its worker sets that before the
  gateway sends it anything. A server that sends an endless sign-in answer ends
  its own desktop and no other.
- A desktop that ends on Keybash's side tells Windows so, as a client ends a
  session. That covers a closed tab, a reload, Disconnect, and a browser
  message the proxy refuses. The proxy sends the MCS Disconnect Provider
  Ultimatum (user requested) and TLS's close, at a PDU boundary and within one
  second. A write to Windows cut part way through a PDU leaves nothing to add.
  - On a normal close the gateway closes both pipes first, so nothing more
    crosses between the browser and the proxy. It revokes the lease only once
    the worker has finished, or after two seconds; the worker waits up to one
    second for its bridge to pass those last bytes on.
  - A lease revoked from outside is killed at once, as before.
  - Tests: `an_end_on_keybash_side_says_goodbye_to_windows`,
    `an_end_from_windows_says_nothing_more`,
    `TestAClosedDesktopEndsBeforeItsLeaseIsRevoked` and
    `TestAClosedDesktopIsRevokedWithinTheGoodbyeWait`.
- Windows needs a moment after a desktop to one account ends before it starts
  the next one's picture. Measured on 2026-11-22 against Windows Server 2025,
  with the goodbye above or without it:
  - a desktop opened again at once (a reload, a closed tab, Connect again, a
    picture change) got "Connected" and a black screen. Windows sent the
    connection sequence and nothing more;
  - opened 0.3 s after the last one ended, it was black; 0.8 s after, it drew;
  - immediate reloads alternated between a picture and a black screen.
  - So the gateway notes when each desktop to a server and Windows account
    ends, and the next one to them waits out the rest of 1.5 seconds before
    anything reaches the server (`TestADesktopOpenedAtOnceWaitsForTheLastOneToSettle`).
  - A desktop to another account, or one opened later, does not wait.
  - The settle makes it rare, not impossible: one in ten reloads was still
    black, and a desktop opened 3 seconds after a long one ended was black
    once. Windows' log names the stall (event 36, `CsrConnected` /
    `EvCsrInitialized`), and Windows ends such a connection itself within a
    minute; the desktop page waits for that and opens the desktop again once
    (`BROWSER-RDP-PAGE.md`).

What the proxy cannot check is the video content: graphics-pipeline records
and H.264 reach the browser's WebAssembly and its sandboxed decoder (ADR 0008,
Decision).

## Why a desktop was refused

The page says only that Keybash ended the session because the server sent
something it does not accept, whichever side it was. An administrator finds why
in the gateway's journal, one line for each desktop that ended so:

```text
journalctl -u keybash-gateway | grep 'desktop refused'
desktop refused: side=windows reason="clipboard capabilities"
```

- `side` is who sent what was refused: `browser`, `windows`, or `keybash` for
  Keybash's own parts (the gateway's frames, the setup, the trust files, the
  proxy's own state). `unknown` is a code outside the list.
- `reason` is a word from a fixed list. The proxy refuses with a code
  (`rdp-proxy/src/refusal.rs`), and only the side's and the refusal's codes
  cross, in the Ended frame. The proxy's binary holds no words at all.
- The gateway names the codes from its own copy of the list
  (`internal/rdplab/refusals.go`); a test reads the proxy's file and compares
  the two, code for code. A code outside the list is `unknown`. An Ended frame
  of any other shape, a malformed frame, or a kind the proxy never sends is
  the gateway's own refusal: `side=keybash reason="proxy frame"`.
- A browser message that is not binary, or empty, is refused by the gateway
  itself: `side=browser reason="desktop message not binary"`.
- A handshake that runs out of its 30 seconds names the side it was waiting
  on, with `handshake too slow`.
- The line is written only when the page was told "refused", once per
  desktop. Other endings (credentials, unreachable, remote ended, sign-out,
  idle) write nothing.
- Nothing from the session reaches the line: no clipboard text, no user name,
  password, server, address, person or proof. Before it is written, the
  gateway checks the words again (`terminalweb.Refusal.Line`): a side outside
  the four, or a word of anything but letters, digits, spaces and `.'-`, or
  over 64 bytes, is written as `unknown`, and the line is always one line.
- The proxy's standard error, and the worker's, stay discarded: the worker
  points its own at `/dev/null` before anything else, and gives the proxy
  none. The codes are the only way out. The gateway writes the line to its standard error, which
  the service keeps in the journal (`StandardError=journal`).

Examples:

| Line | What happened |
|---|---|
| `side=windows reason="clipboard capabilities"` | Windows' clipboard program, rdpclip, started over after the clipboard opened, and its second capabilities ended the desktop |
| `side=browser reason="clipboard before Windows' is open"` | the page sent clipboard data before Windows' clipboard opened |
| `side=windows reason="certificate or TLS"` | Windows showed another certificate than the approved one, or its TLS failed, at the proxy's own check |
| `side=windows reason="NLA not selected"` | Windows answered without NLA: it selected TLS alone or standard RDP security, or refused the negotiation |
| `side=browser reason="display layout outside the bounds"` | the page asked for a layout beyond the desktop bounds |
| `side=windows reason="handshake too slow"` | Windows did not finish its part of the handshake within 30 seconds |
| `side=windows reason="desktop size outside the bounds"` | Windows opened a desktop larger than any Keybash asks for |
| `side=windows reason="redirection to another server"` | a connection broker sent the person to another server of its farm |

## Order of pull requests

- **2a.** The proxy crate (`rdp-proxy/`, built by `scripts/build-rdp-proxy.sh`):
  - pipe framing, setup, the handshake with the pinned verifier, the checked
    Connect Initial, the deadline and the relay;
  - unit tests for each rule, with malformed and oversized input, and an
    end-to-end test that plays the browser with IronRDP's own connector;
  - CI runs the tests, clippy and rustfmt, builds twice and compares the
    bytes, and checks licences and advisories on its compiled crates.
  - On 17 November the end-to-end test passed against the test VM's Windows
    Server 2025 (NLA with HYBRID_EX, TLS 1.3). It runs against any NLA server
    named in `KEYBASH_PROXY_TEST`. Since 3e1, CI's proxy job runs it against
    Keybash's test peer (`rdp-testpeer/`, IronRDP's own server; a trailing
    `,peer` in the variable), and checks that the peer opened a desktop.
- **2b.** The worker starts the proxy instead of guacd for a desktop that
  asks for it:
  - the gateway asks the manager with a second fixed lease packet
    (`start-proxy/v1`), and the manager refuses it unless the approved runtime
    holds the proxy (`/opt/keybash-rdp/bin/keybash-rdp-proxy`, bound into the
    runtime inventory like every other file);
  - the manager passes the worker one fixed word, and the worker keeps every
    check it makes for guacd, then starts the proxy on the same bridge, with
    its own pipes and an empty environment;
  - `rdplab.ManagerWorker.OpenBrowserRDP` sends the setup frame and returns a
    stream of whole messages, with the proxy's end code as the pages' word.
    The clipboard is on since the page arrived (3d);
  - `build-stage.sh --with-rdp-proxy` built the proxy into the runtime (since
    3e3, `--with-rdp` builds a runtime of the proxy alone);
  - the native lab ran the proxy in the sandbox against the FreeRDP sample
    server with NLA (since 3e3, against the test peer).
  The gateway's relay to the browser came with the page in step 3.
- **2c.** The `drdynvc` allowlist with display-control bounds, then the text
  clipboard filter.
  - The first part is done. Unit tests cover each rule. An end-to-end test plays
    a whole desktop with IronRDP's own session code: it passed against the test
    VM's Windows Server 2025, where display control opened, a 1280 by 720 layout
    passed, and 3840 by 2160 at 100% ended the session.
  - The clipboard filter is the second part. Unit tests check each rule against
    IronRDP's own clipboard encoder and decoder. Against the test VM's Windows
    Server 2025, a desktop with IronRDP's clipboard client got long names only
    and had its text offer accepted. A command on the desktop read the
    browser's text (Windows asked for it) and wrote it back with " back"
    added; Windows' format lists reached the browser holding only Unicode
    text, and the paste returned "Keybash clipboard: héllo 🙂 back".
  - The gateway sent the setup with the clipboard off until step 3 (3d) turned
    it on with the page, whose clipboard runs only on the person's own copy and
    paste.
- **2d.** Randomised tests of every parser the proxy runs on bytes it does not
  control (`rdp-proxy/src/fuzz.rs`): the PDU splitter, the channel checks on
  whole desktops, the clipboard with messages cut at random, the Connect
  Initial check, the setup and pipe frames, and the trust files.
  - Each is fed mutations of real messages, after a valid start so the deeper
    states are reached, and plain noise. The seeds are fixed, so a failure
    repeats.
  - The rule for each: no panic, which release builds raise on integer
    overflow too, and whatever passes stays within its bounds.
  - CI runs 3,000 rounds of each; `KEYBASH_FUZZ_ROUNDS` runs more. They are
    ordinary tests on stable Rust, with no new dependency.
- **2e.** The Client Info written again (above). Until then the proxy passed
  it as the browser wrote it. Against the test VM's Windows Server 2025, the
  desktop, display control and the clipboard round trip came up with it
  written again.

Step 3 brings the page (`BROWSER-RDP-PAGE.md`).
