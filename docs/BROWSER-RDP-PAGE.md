# Keybash desktop page on IronRDP (ADR 0008, step 3)

18 November 2026. Design for the desktop page that runs IronRDP in the
browser, through Keybash's RDP proxy (`BROWSER-RDP-PROXY.md`). It replaces
guacd and FreeRDP outright. Keybash has no users yet, so there is no
per-server choice and no release where both run (ADR 0008, update of 18
November).

## What stays the same for a person

The Servers page, the Open button, the desktop tab and its session bar look
and work as they do now:

- Screen: the size menu, and Smooth or Sharp, kept with the account;
- Copy: the desktop's text goes to the person's clipboard when they ask;
- Paste: the person's own text, shown first when it has several lines or hidden
  characters;
- special keys (Ctrl+Alt+Del), fullscreen, disconnect and reconnect;
- the end reasons, in the same words.

The bar keeps one line at any width, on the desktop and the terminal page
alike (`sessionChrome` in `remote.mjs`). When its parts do not fit, the least
needed step out first, in this order:

1. the wordmark and the size;
2. the labels of full screen and Ctrl+Alt+Del;
3. the labels of copy and paste;
4. every label;
5. the status word, whose dot stays, and the kind.

A tool without its label keeps its name for screen readers and in its title.
The connection's name keeps at least a few letters before anything steps
out. The bar fits again when the window's width or the bar's words change:
"Waiting for Windows" is longer than "Connected". Both pages' browser tests
narrow the bar from 1,600 pixels to a phone's width and back, with the
longer word too. At every width nothing may overlap or leave the bar, and a
wide bar must show everything again.

The screen menu is as high as the page has room for, and the rest of it
scrolls; on a phone on its side its two parts stand beside each other, so
Smooth and Sharp are in sight. The tab that brings the bar back in full screen
stays small under a finger, which finds it in the 44 pixels around it.

What changes is underneath: Windows' RDP reaches the page, and IronRDP draws
the desktop on the GPU. H.264 is decoded by the browser's own decoder
(WebCodecs), as Keybash's IronRDP patch already provides.

## The module

- `scripts/build-ironrdp-web.sh` builds it from IronRDP's pinned commit with
  the patches in `ironrdp/`, in the order the script lists them: any fix
  IronRDP merged after the release, then Keybash's two. On v0.19.0 there are
  only Keybash's: `memory-bounds.diff` bounds what a server's bytes may make
  IronRDP keep, and `graphics-pipeline.diff` is the pipeline the page draws.
  The module's memory has a ceiling of 768 MiB (`DEPENDENCIES.md`). It uses
  Rust 1.94.1 and wasm-bindgen 0.2.129, and makes `ironrdp_web.js` and
  `ironrdp_web_bg.wasm`. CI already builds it twice and compares the bytes,
  and checks licences and advisories on what it compiles.
- `scripts/vendor-ironrdp-web.py` vendors the two files into
  `web/vendor/ironrdp/`, with IronRDP's licences, the build's crate list
  (`CRATES.txt`), the licence texts of the crates and of Rust's standard
  library, and a manifest:
  - IronRDP's commit;
  - each patch, in the order applied, with its SHA-256;
  - the toolchain;
  - each file's SHA-256.
  The gateway embeds them like every other asset, and serves only the two
  files the page loads, to a signed-in session, the WebAssembly as
  `application/wasm`. Git keeps their bytes exactly (`.gitattributes`).
- **The vendored bytes must equal the build.** CI rebuilds the module and
  fails unless the result is byte for byte what is vendored
  (`vendor-ironrdp-web.py --check`). A changed module can only arrive through
  the pinned source and the patches. A Go test checks the embedded files
  against the manifest.
- Before the module is vendored, the pin moves to IronRDP's newest commit,
  if its changes pass the same checks. The freshness check keeps watching
  IronRDP's releases.
- When the page loads the module (3d), and not before, the desktop page's
  Content Security Policy gains `'wasm-unsafe-eval'` in `script-src`, and
  nothing else. WebAssembly needs it to compile; it does not allow evaluating
  JavaScript. Other pages keep their policy. `connect-src` stays the gateway's
  own origin.

## Connecting

1. The person opens a server; the page gets a single-use lease, as now.
2. The page starts IronRDP's session with:
   - the address `wss://<the gateway's origin>/api/remote/desktop`;
   - the token `<csrf>.<lease>`. IronRDP carries it inside its first
     message, the RDCleanPath request, and never in the address;
   - CredSSP off, so it asks for TLS alone, as the proxy requires;
   - no user name and no password: the browser never holds the credential;
   - the size from the Screen menu, within the proxy's bounds (`desktop_allowed`).
3. The gateway's new endpoint makes the checks the current socket makes: the
   origin, the signed-in session, the account's access to the server, and
   capacity. Then:
   - the first WebSocket message must be binary, at most 8 KiB, and a
     well-formed RDCleanPath request (strict DER);
   - its token's CSRF part is compared in constant time;
   - its lease is redeemed once, for this account and this server, as now;
   - `rdplab.ManagerWorker.OpenBrowserRDP` starts the proxy with the stored
     credential, the pinned certificate and the clipboard on;
   - the request goes on to the proxy with the token and destination
     removed: the proxy needs neither.
4. Then whole messages pass both ways, with today's limits: byte rates, the
   idle limit, revocation and sign-out. When the session ends, the gateway
   closes the socket with a code the page maps to its end-reason words. The
   proxy's own codes map as `OpenBrowserRDP` maps them now. A desktop whose
   server could not be reached never starts, and closes as `unreachable`
   (4009); until 22 December 2026 it closed without a word, and the page could
   not say why. One whose worker or proxy Keybash itself could not start closes
   as `not-started` (4021, ADR 0031), and the server is not blamed.

A desktop that has not answered within 20 seconds of being asked for ends with
a clear message ("The desktop did not start"), and Connect again tries once
more. The page asks only once its module is there: until 22 December 2026 the
20 seconds and the proof's 30 ran while it downloaded. The server's own ten
seconds for an answer went on cutting it off below about six megabits a
second until 29 December 2026. Now each answer has time by its size
(`internal/identity/assets.go`), and the module, 7.5 MB, crosses compressed,
as about 2.3 MB. The browser keeps it and asks each time whether it is still
the same, so the next desktop does not wait for it. (Browsers keep nothing from
an address whose certificate they do not trust: there it crosses each time.)
Until the first picture the
tab shows the opening screen (`web/opening.mjs`), and once the desktop ended,
or could not start, its drawing is back over the reason.

IronRDP tells the page when its session ends, but not when the module itself
stops, by a fault or at its memory's ceiling. The page then ends the desktop on
the browser's word of it ("The desktop stopped answering, so it was closed."),
or a second after the socket closes, so the last picture never stays as if it
were live.

Windows sometimes connects a desktop and does not show it. Its own log says
why: the session manager stalls on the new connection (TerminalServices-
LocalSessionManager event 36, "An error occurred when transitioning from
CsrConnected in response to EvCsrInitialized", 0x80004005). It was seen when
a desktop to the same account arrived 0.3 to 3 seconds after the last one
ended (the gateway's settle, `BROWSER-RDP-PROXY.md`, makes that rare), and
after Keybash itself restarted. Windows ends the stalled connection itself,
up to a minute later. Ending it sooner does not help: a desktop opened before
Windows gives up stalls too. The one opened after has always drawn.
- So after five seconds with no picture the page says it is waiting for
  Windows, and keeps the desktop open.
- When Windows ends a desktop that never drew, the page waits three seconds
  and opens it again once, marked `#again` in the address. The mark goes from
  the address at once, and the page says why it opened again.
- If that one is ended with no picture too, or no picture comes within 75
  seconds, the page says so, and Connect again tries once more.
- A picture is a frame of the graphics pipeline, or a bitmap IronRDP drew
  itself, so a server without the pipeline is never opened again. Any other
  ending (the person's own, sign-out, a refusal, a lost connection) is never
  retried.
- The page stores nothing for this: the mark alone carries it across the
  reload.

## The clipboard

The setup turns the clipboard on; the proxy keeps it to text
(`BROWSER-RDP-PROXY.md`). The page acts only on what the person does:

- what Windows copies is held in the page, and nothing writes the person's
  own clipboard by itself. Copy writes it there, and so does the person's own
  Ctrl+C on the desktop, for the one copy that follows within five seconds; the
  copy panel opens only when the browser refuses;
- Paste reads the person's own clipboard only when they press it or Ctrl+V. One
  line goes at once; several lines, or hidden characters, are shown first and
  go only when they confirm.
- A paste Windows does not take within three seconds is not typed. If
  Windows never answered, the notice says to sign out of Windows if this
  keeps happening: Windows' clipboard program, rdpclip, can stop answering a
  session, even across new connections, and only a new sign-in starts it
  again. The proxy keeps the desktop open meanwhile (`BROWSER-RDP-PROXY.md`).

## Under a finger

Added in January 2027 (`web/remote-desktop-touch.mjs`). Windows' buttons are small
and a finger covers them, so where the main pointer is a finger the whole screen
is a touchpad. With a mouse none of this runs: the page asks for the same size,
draws in the same way and sends the same input as before.

- **The pointer** is drawn by the page, with Windows' own image for it. A finger
  moves it by as much as the finger moves, a quick one by up to 2.6 times that.
  A tap, two taps, a tap of two fingers and a hold after a tap are a click, a
  double click, a right click and a drag. A hold presses 520 ms after the click
  before it, since Windows takes two presses within half a second for a double
  click. What the browser takes away, as when a call comes in, is let go.
- **The picture** is moved and made larger by the page alone, up to three times.
  It is the same canvas under a transform, so neither Windows nor the proxy sends
  or draws anything more for it.
- **The size.** Windows is asked for the phone's shape with 640 points on its
  shorter side, at most twice the screen's own; Smooth and Sharp as elsewhere. The
  space a keyboard leaves is never asked for as a size: the picture moves under
  the keyboard instead, and the pointer stays in sight.
- **The keyboard** of a phone names no keys; it only changes a text field. The page
  keeps one out of sight, and what changed in it is what was typed: letters go as
  Unicode input, so Windows' own layout does not matter, and what a correction
  took back goes as Backspace. Enter and the row's keys go as scan codes, and so
  does a letter with Ctrl, Alt or the Windows key. Several lines at once, or
  hidden characters, are a paste and are shown first. The field is emptied at each
  Enter and when the keyboard goes.
- **Tests**: `web/remote-desktop-touch.test.mjs` for the rules, and
  `TestBrowserDesktopUnderAFinger` in a real browser with a phone's screen and
  touches, against a stand-in for Windows that says what it was told.

## What leaves

Once the page passes the maintainer's test on the Windows VM, everything only
guacd and FreeRDP use leaves, each part in its own pull request:

- guacd and FreeRDP in the runtime, the stage build and the native lab;
- the PNG viewer path and `vendor/guacamole.mjs`;
- their freshness watches, dependency notes and lab documents;
- the security-invariant rows that only they meet. The rows the proxy meets
  stay or replace them.

## Order of pull requests

- **3a.** This design and the ADR's update.
- **3b.** The module: the pin moved to IronRDP master `abfc97b` (PR 92), then
  the vendored files and manifest, CI's byte check, and serving them. No page
  uses them yet, so the CSP waits for 3d.
- **3c.** The gateway's desktop endpoint, `/api/remote/desktop`
  (`internal/identity/remote_desktop.go`):
  - today's admission checks, and the page's proof read strictly from the
    RDCleanPath request (`internal/rdcleanpath`, whose encoding is byte for
    byte IronRDP's);
  - the request forwarded with an empty destination and token;
  - `terminalweb.RelayMessages`: whole binary messages, today's input budget,
    a write limit of a lost connection's minute (`docs/OWNED-REMOTE-LAB.md`),
    and endings as WebSocket closes. Codes 4001 to 4018 carry the reason's word,
    4020 a changed certificate, and 4021 a worker that did not start. The one
    text message, the gateway's word that it is still there, is taken out by
    the page before IronRDP sees it;
  - only fast-path input (keys, mouse) counts as activity for the idle limit.
  Tested against a test proxy. The real proxy's own path through the worker
  sandbox is the native lab's (2b); the whole path meets Windows with the
  page in 3d.
- **3d.** The page: `/remote/rdp/<account>` serves `remote-desktop.html`, IronRDP
  in place of guacd, with the same session bar:
  - **The module** loads under the page's own policy, which alone adds
    `'wasm-unsafe-eval'`. The page's one WebSocket opens only to the desktop
    endpoint. IronRDP does not pass the socket's close on, so the page reads
    the close itself, and an ending is told only when its code and word
    agree. The page holds no user name or password.
  - **Input**:
    - each key goes as the scan code Windows' own driver reports;
    - a held modifier or lock key is sent once;
    - the pointer and the wheel go at most once a display frame, the wheel
      at most 255 units a message;
    - the wheel goes in Windows' own units: a browser's notch or touchpad
      travel of 100 pixels is 120 units, Windows' notch, so scrolling moves
      as far as it does on Windows itself;
    - only the five mouse buttons IronRDP knows are sent;
    - Shift, Ctrl, Alt and the Windows key follow what each event says,
      so one held before the desktop had focus still counts;
    - AltGr stays down for the character it types, though the browser then
      says that neither Ctrl nor Alt is held;
    - on a Mac, ⌘ with A, C, F, X or Z goes as Ctrl with it, by the letter and
      not the key's place, and ⌘V is the browser's own paste. Any other key
      goes with the Windows key. macOS tells no page that a key came up while
      ⌘ is held, so each goes down and up at once. Its number pad is always
      numbers, so Windows' NumLock is told to be on;
    - a held key or button is let go when the desktop loses focus;
    - a finger has rules of its own (Under a finger, above).
  - **The picture**: Windows' graphics pipeline. Where the browser decodes
    H.264, it is offered as in step 2, and Windows chooses 4:4:4 or 4:2:0,
    once its administrator turned H.264 on (ADR 0008). Windows Server 2025
    never used the older 4:2:0-only mode when that was offered alone. The
    page draws the main view, all that server sends. When the session ends,
    the picture is cleared. Keybash's patch hands the page records it draws
    on the GPU (`remote-desktop-gfx.mjs`), within fixed bounds:
    - the largest desktop (full HD at 200%);
    - 16 surfaces and twice that many pixels;
    - the 16 MiB small cache, emptied when Windows closes the channel;
    - four video decoders, those on their way out among them;
    - 4,096 items to a record, and 131,072 records and items to a batch;
    - 256 MiB and 32 pictures waiting to be drawn.
    A record past these ends the desktop before anything is allocated for it.
    An ordinary Windows does not come to the last ones: from 128 MiB or 20
    pictures on the page answers nothing more until it has drawn, so Windows
    sends nothing either. Should the browser draw nothing for 20 seconds, the
    desktop is closed, with words of its own.
    The page draws for 50 ms at most before it looks at the keys and buttons
    again, so no batch, however long, takes Disconnect away from the person.
  - **The rest**: the look Windows draws (ClearType, the theme; wallpaper,
    animations and live dragging off, as guacd had it), Smooth or Sharp, Fit
    or a fixed size through display control, and the 20-second start limit.
  - **The clipboard**: the gateway's setup turns it on for the proxy, which
    keeps it to bounded text. A paste goes to Windows' clipboard, and only
    once Windows has taken the format list does the remote's Ctrl+V follow.
  - **Tests**:
    - node tests for the input rules and the renderer's bounds;
    - `TestBrowserDesktopPage` in a real browser against a test proxy;
    - `TestOnlyTheDesktopPageMayCompileWebAssembly`;
    - `TestTheDesktopsEngineArrivesOverASlowLink`;
    - the maintainer's test on the Windows VM.
  The native lab's owned-page test drove guacd's page, which the UI no
  longer reaches, so it leaves here; the native end-to-end test returns in 3e.
- **3e.** guacd, FreeRDP and what only they use leave, in steps, so nothing
  is left untested in between:
  - **3e1.** A test peer from the pinned IronRDP's own server
    (`rdp-testpeer/`, test-only, never shipped): TLS and NLA with one
    account, a grey desktop, and a line for each desktop, key press and
    click. CI's proxy job runs the proxy's end-to-end tests against it, so
    they no longer need Windows. The clipboard test, which drives Windows'
    own desktop, still needs Windows.
  - **3e2.** guacd's page, its viewer path and `vendor/guacamole.mjs` leave.
    The gateway's terminal socket is for terminals only: its proof is exactly
    the CSRF value and a lease, and a desktop's lease is used up there without
    starting anything. `identity.RDPWorker` is the RDP proxy alone, and its
    request carries no size: the proxy checks the page's own. The gateway's
    tests that went through guacd's path (sign-out during setup, idle, a
    server that changed, roles) now go through the desktop socket. The native
    lab's guacd desktop is reached only by its own tests until 3e3.
  - **3e3.** guacd and FreeRDP leave the runtime, the stage build and the
    native lab, whose NLA peer becomes the test peer, with their freshness
    watches, dependency notes and documents. The worker starts only the proxy,
    with no mode word; the manager has one start word; the runtime is the
    proxy, `setpriv` and their OS libraries (since 20 December the proxy
    alone, ADR 0026), and its inventory requires the proxy. The native lab meets the sandboxed proxy with the test peer: the
    right and a wrong password, a wrong gateway, Windows' own certificate
    pinned exactly, eight certificate and protocol refusals, and the installed
    service; CI mutates the proxy's pin both ways there.
  - **3e4.** A native end-to-end test on the test peer: this page, the
    gateway, the manager and the sandboxed proxy, with input checked at the
    peer. It comes last, in a native lab that no longer builds FreeRDP.
    `TestNativeRDPDesktopFromThePageToThePeer` runs a fresh installation's
    pages in a real browser, the gateway as its own UID, the manager, the
    proxy in the worker's sandbox and the test peer: sign-up, the second
    factor, the saved password, the peer's grey desktop drawn on the page, a
    click, the pointer and a key seen by the peer, and signing out ending the
    desktop with its words and no picture left.
