# Protocol dependency review

## Licence (2026-11-13)

Keybash is licensed under the GNU Affero General Public License v3.0
(`LICENSE`, the text published at gnu.org), like Porch. Anyone who runs a
modified Keybash for others must offer those users its source.

Every licence of code Keybash ships or vendors can be combined into AGPL-3.0
code. `third-party/README.md` lists each component, its licence and its text.

Since 19 December 2026 the list is checked and goes out with every release:

- **Go modules and browser files:** `internal/publication/licences_test.go`
  asks Go which modules the released programs contain. Each must be on the
  list with its own licence file, byte for byte, and so must Go itself and
  every package in `web/vendor/`. Each text must be exactly the licence the
  list names; one added sentence stops the test until a person reads it.
- **Releases:** `scripts/build-release.sh` puts `LICENSE`, the list and every
  text it names into the programs' archive, and refuses to build without one.
  Until this change the archives carried none. No release had been published.
- **Rust crates:** `scripts/rust-licences.py` checks each crate's declared
  licence against a fixed list. Since 20 December it also collects every
  licence text and notice of the crates cargo really compiled: 265 for the
  browser module, 225 for the RDP proxy. The build stops if a crate carries
  none.
  - IronRDP's own crates take their repository's texts.
  - Five crates are published without a text: `asn1-rs-impl`, `winscard` and
    three of gloo's. Their repositories' MIT texts are kept in
    `scripts/rust-licences/`.
  - Rust's standard library is compiled in too. The Rust project's own list of
    its licences ships as the toolchain carries it.
  - The module's two lists are vendored beside it and go into the programs'
    archive. The proxy's go into the RDP runtime's archive.
- **Ubuntu's files** (`setpriv`, the C library, `libcap-ng` and `libgcc`) are
  GPL and LGPL. Until 20 December the RDP runtime carried copies, whose texts
  and source a release would have had to offer. Now it carries none: a
  desktop runs on the server's own (ADR 0026).

xterm's two packages contain helpers from Visual Studio Code, which xterm's own
licence file does not mention. Microsoft's MIT notice is on the list for them.
`creack/pty` is used by tests only, and no program contains `x/term`, so
neither is on the list.

Apache-2.0 code can be combined into GPLv3-family works, but not the other
way round. FreeRDP and guacamole-server (Apache-2.0) left with guacd on
20 November 2026. Test-only tools (Playwright, Node.js, pnpm) are not shipped. For the
planned H.264 encoder, AGPL-3.0 admits OpenH264 (BSD-2-Clause), FFmpeg (LGPL)
and x264 (GPL-2.0-or-later); patents are a separate review in that decision.

## guacd and FreeRDP removed (2026-11-20)

Step 3e3 of `BROWSER-RDP-PAGE.md`. Every desktop runs Keybash's RDP proxy, so
guacamole-server 1.6.0 and FreeRDP 3.33.1 leave with everything only they used:

- the source build (`scripts/build-native-runtime.sh`), Keybash's patches and
  its OpenSSL identity callback (`native/`), and the clipboard codec mutations;
- their libraries and OpenSSL's legacy provider in the RDP runtime, which holds
  the proxy alone since 20 December (ADR 0026);
- the gateway's PNG viewer, the Guacamole wire and clipboard codecs, and their
  pacing (`internal/rdplab`);
- the freshness watches on FreeRDP and guacamole-server.

Their reviews (the source runtime, the FreeRDP security updates and the
Guacamole browser client) were removed from this file with them; the git
history keeps them up to `1c91783`. The native lab now meets the proxy with the
test peer ("RDP test peer").

## IronRDP browser client build (2026-11-17)

Step 1 of ADR 0008's order of work. The desktop page has used this build since
step 3, and every release carries it.

- Source: IronRDP (Devolutions, MIT OR Apache-2.0) at its release
  `ironrdp-v0.19.0`, commit `de18d6d59a6f13f2d0f56f8ddd92bf0f4a6fc680`
  (19 December 2026). The script fetches that commit by its full hash and
  checks the result. From 18 to 21 December the pin was the release
  `ironrdp-v0.18.0`, `e174c2749df6abe00ff75e0b88e5e8f4a8ce3207` (13
  December). Until 18 December it was
  `abfc97b299f04622cb7860f344a35bbea9bd4361` on master (17 November), 733
  commits after `ironrdp-v0.17.0` (July 2026), because the browser build's
  graphics pipeline client existed only on master then.
  - 18 November: moved from `fe9608b2ab` (15 November) to master's head, 15
    commits later: fixes to the graphics pipeline's acknowledgements across a
    reset, a clean end after a shutdown request, and the web client's client
    name and keyboard layout. Keybash's patch was replayed on it, with one
    conflict in the web session's dynamic channels resolved by keeping both
    sides.
  - 18 December: moved to the release. Its lock holds `rsa` 0.10.0, `url`
    2.5.9 and `curve25519-dalek` 5.1.0, so the three advisory reviews below
    for the module end. Among the release's changes the desktop takes are
    RemoteFX Progressive clipped by row and a vectorised wavelet step (the
    lossless default), Progressive state kept for a refused surface, a
    resize held until Display Control is ready, leftover bytes kept after
    connecting, and dynamic channels' early data kept. The release also
    brings its own H.264 path for the browser, which turns each WebCodecs
    picture into RGB in WebAssembly; the page keeps its own, which draws the
    picture on the GPU (ADR 0008), and the release's path is not used.
  - Measured before the move, against `abfc97b`, on Windows Server 2025 with
    its defaults (H.264 off), in one Windows session, the two modules served
    alike and run in turn: the same picture, the same pictures per second and
    browser CPU while scrolling, the same time to the first picture, and
    scroll to picture 57.8 ms against 61.8 ms. Windows' own reply, 50 to 60
    ms, is most of that time and moves by up to 10 ms between sets of runs;
    the part the module does was the same or faster in every set. The
    numbers and the method are in the pull request that made the move.
  - The proxy and the test peer move with it, with no change in what they
    do:
    - The proxy's lock takes `rustls` 0.23.49: `sspi` 0.24, which IronRDP's
      CredSSP uses, requires 0.23.48 or later.
      Since 0.23.48 rustls deprecates its ring provider, because ring has
      no post-quantum key exchange. The proxy keeps ring, from one named
      function in `rdp-proxy/src/pin.rs`, with X25519 and the NIST curves as
      before. A post-quantum key exchange with Windows would need
      `aws-lc-rs`, a C library built from source, and is a decision of its
      own.
    - IronRDP's CredSSP now names its package. The proxy asks for NTLM,
      which `None` meant before. Its connector names no audio playback
      (`AudioPlaybackMode::Disabled`), which the old flag meant.
    - The proxy's tests send the scale as the browser now does, with the
      device scale and the physical size.
    - The test peer's key events carry one more field, the Pause key's
      prefix, which it ignores. IronRDP's server no longer takes a TLS
      provider by itself; the peer names `aws-lc-rs`, which it had from
      tokio-rustls' defaults before. Without one it stops at its first
      connection, and the proxy's end-to-end tests fail.
  - 21 December: moved to the release `ironrdp-v0.19.0`, 165 commits after
    v0.18.0, with the same Rust 1.94.1 and wasm-bindgen 0.2.129. What the
    desktop takes from it:
    - the four fixes Keybash had taken early (below), now upstream's own;
    - Progressive, Windows' default picture with H.264 off: negative
      coefficients refined in the upgrade pass (#2817), and a new tile
      decoder built so tiles can be decoded on several threads (#2648); the
      module runs it on its one thread;
    - RLE without an allocation for each scan line (#2861);
    - bounds in the page: a dynamic channel message being gathered is bounded
      by default (#2593), and so is a Display Control message (#2784), and a
      Close for a channel the server never created is ignored (#2804). The
      proxy has bounded what Windows can make the page gather since 19
      December (64 MiB), so the page now has a second bound of its own;
    - the browser's time zone in the Client Info (#2716, #2780): the offset
      from `Date.getTimezoneOffset()` and the zone's IANA name, where the old
      module sent UTC. The proxy keeps the time zone the browser sends, as it
      did. Windows applies it only with time zone redirection on, which is
      off by default;
    - also: H.264 frame regions are checked (#2877; the page decodes H.264
      itself, and Windows' default has it off), window surfaces are kept
      across resets (#2639), and the connector wipes passwords when it drops
      them (#2722).
    - Standard RDP Security for clients (#2105) puts `ironrdp-rdpsec`, with
      `rc4`, into the module, the proxy and the test peer. None of them can
      use it: the page asks the proxy for TLS alone and the proxy refuses any
      other request, confirms only TLS to the browser, and refuses Windows
      unless Windows chooses NLA. The proxy's test for that refusal passes
      against the new crates.
    - Not taken: the web crate's drive redirection (#2778) starts only when
      the page gives it a drive callback, which the page never does. The
      module asks Windows for the same channels as before, and exports the
      same functions; its JavaScript glue gains only the three calls that
      read the browser's time zone.
    - Upstream's master after the release (to `a150b280` of 20 December) has
      nothing worth taking early: its speed work is in the native client
      (#2896, #2764) or in the compositor the module turns off (#2762), and
      the rest are features the page does not use.
  - With it the proxy and the test peer take:
    - IronRDP's crates at the release. Their connector configuration has two
      new fields, which the proxy names with their old meaning: no flag for
      several audio devices, and no dynamic time zone key.
    - `tokio` 1.55.0. Its notes were read: among others, the one-thread
      runtime the proxy uses gathers its driver's wake-ups, readiness is kept
      after large reads and writes the system caps, and timers no longer
      oversleep by a fraction of a millisecond. No API the proxy uses
      changed.
    - `zeroize` 1.9.2: faster zeroing of slices, the same guarantees.
    - `x509-cert` 0.3.2, with `der` 0.8, `spki` 0.8 and `const-oid` 0.10,
      which `sspi` already used. The proxy's own copies of `der` 0.7, `spki`
      0.7, `pkcs1`, `pkcs8` and `const-oid` 0.9 go. A certificate's fields
      are now read through methods; the pin reads the same key and dates,
      and its tests pass.
  - Measured on the test VM, the proxy as main builds it against this one,
    with the same throwaway check built into both and run in turn: 33.6 MB
    of graphics traffic cut as Windows cuts it (23,385 PDUs on the graphics
    channel, from frame markers to 200 KB updates).
    - The checks alone: 743 against 745 ns per PDU (6 runs each, p = 0.96).
    - The relay on the proxy's own runtime, over loopback sockets: one 900
      byte message passes in 13.1 against 13.0 µs (24 runs side by side,
      paired p = 0.04 in the new one's favour; 99th percentile 54.6 against
      59.6 µs, p = 0.48), and the whole traffic at 581 against 618 MB/s
      (p = 0.21). The VM has two speeds of its own, about 9 and 13 µs for a
      message, which come and go over seconds for both builds alike. Two
      earlier sets, not side by side, gave the old build the lower median
      (10.3 against 13.1 µs, p = 0.29): 8 of its 16 runs fell in the fast
      state and 6 of the new one's. Within each state the two are the same.
  - Measured on 21 December, main's module (v0.18.0 with the four fixes)
    against this one, with the test VM's Windows Server 2025 on its defaults
    and Edge:
    - Picture: the two test pictures drawn on the Windows desktop come out
      byte for byte the same from both modules, at 32.15 dB PSNR (the noisy
      one) and 45.13 dB (the smooth one), in four runs taken in turn. In the
      first run Windows sent the smooth one a little differently (556 pixels,
      45.132 dB); the modules did not differ.
    - Speed, the same bytes into both modules: one recorded session (2,348
      messages: the first picture, a file list typed and scrolled in
      PowerShell, the two pictures and a resize) fed to each module 24 times
      in turn, in two halves of opposite order. Both draw 6,924 times and end
      on the same picture. The module spends 817 against 837 ms (p = 0.63),
      the graphics pipeline with all it calls 537 against 546 ms (p = 0.77),
      and Progressive 152 against 125 ms (p = 0.19); main-thread script time
      without the profiler is 1,725 against 1,785 ms (p = 0.76). Time moved
      between functions, as the compiler inlined differently, without
      growing in total.
    - The recording is made with one module and fed to both, so its channel
      ids must fit each. IronRDP orders the static channels by their Rust
      type ids, which change from build to build: main's module asks for
      `drdynvc` before `cliprdr`, this one after. This module's copy of the
      recording swaps the two ids in its 2,557 Send Data Indications and is
      otherwise the same bytes. Windows gives the ids in the order a client
      asks, so a live session is not affected.
    - Speed, live: while scrolling, 16 against 17 pictures per second and
      browser CPU 0.41 against 0.43 cores; from a turn of the wheel to its
      picture 45 and 39 ms against 42 and 39 ms, of which the module's own
      part 1.7 and 1.5 against 0.9 and 1.3 ms (four runs in turn).
- From 18 to 21 December, IronRDP's own fixes merged after v0.18.0 were
  applied from `ironrdp/upstream-fixes.diff` before Keybash's patch. Each was
  upstream's commit as merged, its tests included. All four applied to that
  release without a conflict, and Keybash's patch applied after them
  unchanged. `ironrdp-v0.19.0` holds all four, so the file went with the move
  to it, and the build lists only Keybash's patch:
  - `da1b96a` (#2705): Progressive's inverse wavelet runs on 12.4 fixed-point
    samples, as Microsoft's RDP 8.1 does, instead of whole numbers that lose
    a little detail at each step. Progressive is Windows' default picture
    when H.264 is off.
  - `41c3dd0` (#2760): ClearCodec's column cache follows the server's order
    even where a column is cut off at the picture's edge, and a cached column
    taller than its band no longer writes below the band. Before, text could
    be drawn from the wrong columns until the next full picture.
  - `2128e27` (#2761): Planar is decoded straight into the four-byte pixels
    the page draws, with no three-byte copy in between.
  - `786a333` (#2758): ZGFX, which unpacks every graphics update, finds each
    token in a nine-bit table instead of searching for it, and copies
    without a temporary buffer.
  - With both patches, `ironrdp-egfx`'s 76 tests, `ironrdp-graphics`' 265
    and IronRDP's core suite of 4,020 passed. One `ironrdp-egfx` test went
    with #2761, together with the three-byte conversion it tested. On
    v0.19.0, with Keybash's patch, `ironrdp-egfx`'s 91 tests and the core
    suite's 5,544 pass; the build's `--with-tests`, which CI runs, runs those
    two.
  - Measured on 18 December against the release alone, with the test VM's
    Windows Server 2025 on its defaults (H.264 off) and Edge 159:
    - Picture: two test pictures drawn on the Windows desktop, scored
      against the same pixels made locally, come out at 45.38 dB PSNR
      instead of 43.13 (a smooth one) and 32.32 dB instead of 32.12 (a
      noisy one). The runs agree to 0.01 dB.
    - Speed, the same bytes into both modules: one recorded session (1,770
      messages: the first picture, scrolling, a line typed in PowerShell,
      the two pictures and a resize) fed to each module with no Windows
      behind it. The module spends 29% less time (ZGFX 89% less; Progressive
      and ClearCodec the same, with everything they call), main-thread
      script time is 9% lower, the scrolling part is handled 13% faster, and
      both draw the same 1,719 frames. Windows sent no Planar there.
    - Speed, live: while scrolling, the same pictures per second (11.0) and
      browser CPU (0.46 cores). Two small parts of the 70 ms from a turn of
      the wheel to its picture went up: the module's own, 0.6 to 0.9 ms, and
      from Windows' answer to the picture, 2.0 to 2.7 ms. The same bytes fed
      to both modules do not show that, and its cause is not established.
  - On v0.19.0 the file no longer applied, as intended, and was removed.
- Keybash's first patch, `ironrdp/memory-bounds.diff` (139 lines added, 28
  removed), bounds what a server's bytes may make IronRDP keep, which upstream
  left to the server:
  - a decompressed graphics message is at most 64 MiB instead of 256, and its
    commands are handled one at a time, not read into a list first; at most
    1,024 answers come of one message;
  - a pointer is at most 384 by 384, Windows' largest, its lengths are added
    without wrapping round, and only the 32 places a client offers are kept;
  - each has its tests in IronRDP's own crates, and `web/ironrdp.test.mjs` plays
    a hostile Windows against the vendored module: seven ways to make it grow,
    each within its bound.
- The module may never have more than 768 MiB (`--max-memory` in
  `scripts/build-ironrdp-web.sh`): past that the desktop ends, not the tab.
- Keybash's second patch, `ironrdp/graphics-pipeline.diff`, is the change
  measured in ADR 0008's step 2:
  - `ironrdp-egfx` gains a handler-rendering mode. Its CPU compositor keeps no
    pixels, and H.264 and alpha updates go to the handler undecoded;
  - `ironrdp-web` gains a renderer that hands each frame's surface commands to
    the page in one batch;
  - On `ironrdp-v0.18.0`, 676 lines added and 6 removed. The release's lock
    already holds every crate the patch used to move (below), so the patch
    no longer touches the lock. The release checks that a surface has
    pixels before it decodes Progressive into it; the compositor keeps none
    in handler-rendering mode, so the patch counts every surface as having
    them. Without that, Windows' default lossless picture would never reach
    the page. Two new tests cover the mode: Progressive is still decoded,
    and H.264 and alpha reach the handler undecoded. Each fails when its
    part of the patch is undone. IronRDP's clippy lints pass for the
    browser target, and `ironrdp-egfx`'s 77 tests pass.
  - On `ironrdp-v0.19.0`, 704 lines added and 6 removed. Two places met
    upstream's changes. The pipeline client now also offers extended
    capability sets, filtered by the same H.264 rule, so the patch's choice
    of what to advertise feeds both. The compositor now counts what is
    reserved beside each surface and gives each surface its pixel format, so
    the disabled compositor also returns early from releasing a reservation
    and keeps the new signature. Every compositor method that keeps or
    returns pixels still returns early when it is disabled. A third test
    checks that the client advertises the H.264 the handler names, though it
    holds no decoder. Each of the three fails when its part of the patch is
    undone. IronRDP's rustfmt passes, and its clippy lints for
    `ironrdp-egfx` with its tests and for the browser target.
  - Since 30 December 2026, 986 lines added and 6 removed. In
    handler-rendering mode nothing bounded the surfaces the handler was given,
    nor the tiles kept to refine a picture: both are bounded now, by size and by
    number, and a batch of records to the page is at most 64 MiB. Memory is also
    taken ahead for a large surface. Measured in Node, whose engine is
    Edge's, with the module before and after, on the same pictures: the first
    one of 3840 by 2160 takes 0.6 s instead of 2.3, of 1920 by 1080 0.17 s
    instead of 0.25; later pictures, and 10,000 small ones, take the same. The
    module holds 70 MiB instead of 64 at 1920 by 1080, and 227 instead of 226 at
    3840 by 2160.
  - On `abfc97b`, 621 lines added, 28 removed (597 and 7 before the move to
    `abfc97b`, where the web session's dynamic channels also take
    upstream's camera channels; in the lock, two of each move
    `pin-project-lite` since 3 December, two `serde_json` since 8 December,
    six `serde`, `serde_core` and `serde_derive` since 9 December, and two
    `ecdsa` and two `p521` since 10 December).
- The built module is vendored in `web/vendor/ironrdp/`
  (`scripts/vendor-ironrdp-web.py`), with IronRDP's licences, the crate list
  and a manifest of the pin. CI rebuilds it and fails unless the vendored
  bytes are that build's. On 21 December, on `ironrdp-v0.19.0`,
  `ironrdp_web_bg.wasm` is 7,530,637 bytes (SHA-256 `3dffc9bd…`, built twice
  on the test VM as CI builds it, byte for byte the same) and
  `ironrdp_web.js` 76,768 bytes: 142 KB more than before (52 KB more
  gzipped, 39 KB with Brotli). On 18 December, on `ironrdp-v0.18.0` with
  the four upstream fixes, `ironrdp_web_bg.wasm` was 7,388,289 bytes (SHA-256
  `db339782…`, built twice on the test VM as CI builds it, byte for byte the
  same) and `ironrdp_web.js` 76,314 bytes. On the release alone the wasm was
  7,388,262 bytes (`97b6c93b…`). The release adds about 737 KB of code, spread
  over the web crate (its own H.264 path, held layouts), the session, RemoteApp
  and newer ASN.1 and allocation code, and 207 KB of function names. On 10
  December, on `abfc97b`, the wasm was
  6,358,740 bytes (`f2acf4eb…`) and the glue 71,831 bytes. Before `p521`
  moved, the wasm was 6,360,695 bytes (`fa821c46…`); before `ecdsa` moved,
  6,358,652 bytes (`664147fe…`); before `serde` moved, 6,358,557 bytes
  (`a071aad2…`); before `serde_json` moved, 6,358,085 bytes (`49dda193…`).
  On 19 November, before `pin-project-lite` moved, it was 6,355,712 bytes
  (`ee732622…`).
- Toolchain: Rust 1.94.1, which IronRDP's `rust-toolchain.toml` names, and
  wasm-bindgen 0.2.129, which its `Cargo.lock` holds. The script refuses any
  other version of either. Its flags are IronRDP's own release flags for the
  browser build, plus a path rewrite. wasm-opt is not used.
  - wasm-bindgen writes its own build into the module's producers record. A
    prebuilt binary adds its git hash (`0.2.129 (165586f85)`), so its module
    differs from CI's by 12 bytes. The script therefore requires the record to
    read exactly `0.2.129`, as `cargo install --locked` builds the CLI, which
    CI does. Found on 19 November: a module vendored from a prebuilt binary
    did not match CI's build. Rebuilt with the CI-built CLI on the test VM, it
    was byte for byte CI's.
- Crates come from crates.io into a private, empty Cargo home and are checked
  against the lock's checksums. The build then runs offline.
- `scripts/rust-licences.py` walks the browser crate's dependency graph for
  its target: normal and build dependencies, not dev ones. That is 510 crates
  on `ironrdp-v0.19.0` (403 on v0.18.0, 388 on `abfc97b`), a superset of the
  265 compiled (266, 261), because `cargo metadata` unifies features across
  IronRDP's workspace. Each SPDX
  expression must be satisfiable from licences that combine into AGPL-3.0.
  A crate without one stops the build until reviewed, and the list goes
  beside the output (`CRATES.txt`), with the licence texts of the compiled
  ones (see Licence above).
- CI builds twice in different directories and compares every byte, and runs the
  tests of `ironrdp-egfx` and `ironrdp-testsuite-core` once.
- Advisories:
  - The build records every crate cargo really compiled (`BUILT.txt`).
  - `cargo audit` reads IronRDP's whole lock, which also holds its native
    tools and tests. `scripts/rust-advisories.py` fails on any advisory of any
    kind on a compiled crate, unless it is reviewed, with the reason it does
    not apply. Since 20 December the reviews are in
    `scripts/pin-decisions.json`, each with a day to look again
    (`STAYING-CURRENT.md`); "the script" below means that list.
  - On 17 November the lock had 18 vulnerabilities and 15 warnings: in
    hickory (DNS), zstd, libz-sys, rsa, and five unmaintained crates. Of these
    the browser build compiles only `rsa` 0.10.0-rc.18, whose RUSTSEC-2023-0071
    (the Marvin timing attack) needs RSA decryption or signing with a private
    key. The browser client holds no private key, and Keybash's proxy does TLS
    and NLA itself, so the browser never uses RDP standard security. It is
    reviewed in the script.
  - On 8 November the advisory named `rsa` 0.10.0 as the fix; every 0.10.0
    release candidate, rc.18 included, stays affected. IronRDP moved to it on
    10 December (with sspi 0.24 and picky rc.31) and released it in
    `ironrdp-v0.18.0` on 13 December. On 18 December the pin moved there,
    with the graphics patch made again for it, and the module, the proxy
    and the test peer all compile `rsa` 0.10.0. The review is gone from the
    script, so the advisory on any compiled `rsa` fails the build again.
  - On 20 November RUSTSEC-2026-0592 reported a stack overflow in
    `Url::origin` on nested `blob:` URLs, fixed in `url` 2.5.9. The proxy's
    lock took 2.5.9 at once; the module kept 2.5.8 from IronRDP's lock,
    reviewed in the script (nothing compiled calls `Url::origin`), until the
    move to `ironrdp-v0.18.0`, whose lock holds 2.5.9. The test peer takes
    2.5.9 with the same move.
  - On 17 November RUSTSEC-2026-0543 marked `chrono` unmaintained
    (informational, no known flaw). IronRDP's web crate links it only to
    switch on its `wasmbind` feature, and nothing in the lock depends on it
    or calls it, so none of its code is reachable in the module. It is
    reviewed in the script until IronRDP drops it; upstream master still had
    it that day. `ironrdp-v0.18.0` still has it (0.4.46), and its native
    glutin client now uses it too, but that client is not built: in the
    module, still nothing but the web crate depends on it.
  - On 18 November nine "unsound" advisories (RUSTSEC-2026-0574 to 0582)
    covered `heapless` before 0.9.4. The proxy compiles 0.7.17, only through
    `iso7816` 0.1.4, which `sspi`'s smart-card emulation (`winscard`) uses.
    `iso7816` requires 0.7, so no update reaches a fixed release. The
    advisories name the functions affected:
    - queues, maps, deques, history buffers, sorted lists and the pools;
    - `Vec`'s `IntoIter` drop, when an element's own drop panics.
    `iso7816` uses only `heapless::Vec<u8, N>`, and a `u8` has no drop. Nor
    does anything sign in with a smart card: the proxy uses NTLM with the
    stored password, and the page uses no CredSSP. They are reviewed in the
    script until `winscard` moves on: `iso7816` 0.2 already takes the fixed
    `heapless`, but `winscard` 0.5.0 of 10 December still asks for
    `iso7816` 0.1. Until 20 December the review named the wrong crate to
    wait for.
  - On 29 November RUSTSEC-2026-0620 reported wrong scalar multiplication in
    `curve25519-dalek`'s AVX-512 backend, fixed in 5.1.0. It covers only
    x86_64, and only a build that selects that backend, by its cfg or the
    `avx512ifma` and `avx512vl` target features. Keybash sets neither.
    - The proxy's lock takes 5.1.0, which changes nothing else in the lock.
    - The browser module was built from IronRDP's lock at the pinned commit,
      which held 5.0.0. The module is wasm32, where the backend does not
      exist, and it was reviewed in the script until the move to
      `ironrdp-v0.18.0` on 18 December, whose lock holds 5.1.0. The test
      peer takes 5.1.0 with the same move.
  - On 2 December `pin-project-lite` 0.2.16 to 0.2.18 were yanked. 0.2.19
    makes its macro reject declarations that `pin-project` rejects; one of
    them could break the drop guarantee of pinned data. Code that was valid
    before compiles as before. A yanked crate is not reviewed away: every lock
    moves to 0.2.19, the one change in each.
    - The proxy's lock and the test peer's take it directly.
    - IronRDP's lock at the pinned commit holds 0.2.17, so Keybash's patch
      also moves that entry: two lines, the version and its checksum, which
      cargo checks when it fetches. The module's crate list names 0.2.19.
    - The module is not byte for byte the old one. Rebuilt on the test VM
      as CI builds it, it is CI's exact module. Its 142 imports are the
      same. Its 98 exports are the same apart from the names of seven
      closure shims, which carry crate hashes, and the JavaScript glue
      changes only those names and their shim numbers. The wasm has 13 more
      functions, 982 more bytes of code and 320 more of data.
  - On 6 December RUSTSEC-2026-0649 and 0650 reported two flaws in
    `serde_json` 1.0.131 to 1.0.156, both fixed in 1.0.157:
    - a `RawValue` deserialized from a `Map` was not checked as one JSON
      value;
    - a crafted `$serde_json::private::RawValue` key let parsing a `Value`
      pass the nesting limit and overflow the stack.
    The proxy, the test peer and the browser module all compiled 1.0.154.
    1.0.157 has the same dependencies, so every lock moves to it, the one
    change in each:
    - The proxy's lock and the test peer's take it directly.
    - Keybash's patch moves IronRDP's entry, as it does for
      `pin-project-lite`.
    - The module is rebuilt on the test VM as CI builds it.
  - On 8 December `serde`, `serde_core` and `serde_derive` 1.0.229 were
    yanked, with no reason given, as 1.0.230 came out from the same
    publisher. 1.0.229 had moved `serde_derive` to `syn` 3, which needs
    Rust 1.71, while `serde` and `serde_core` still declared 1.56.
    1.0.230 declares 1.71 for all three and drops `#[automatically_derived]`
    from inherent impls; its dependencies are 1.0.229's. Keybash builds
    with Rust 1.94.1. A yanked crate is not reviewed away, so every lock
    moves to 1.0.230, the three entries' versions and checksums in each:
    - The proxy's lock and the test peer's take it directly.
    - Keybash's patch moves IronRDP's three entries.
    - The module is rebuilt on the test VM as CI builds it.
  - On 9 December `ecdsa` 0.17.0 was yanked as 0.17.1 came out. 0.17.1
    fixes how a P-521 digest becomes a scalar when signing, verifying and
    recovering a key (FIPS 186-5 `bits2int`: only the leftmost bits of a
    longer digest count), and returns an error for invalid Unicode in a
    signature's hex. It needs Rust 1.87 and `elliptic-curve` 0.14.2; every
    lock holds 0.14.3, and Keybash builds with Rust 1.94.1. `p256`, `p384`
    and `p521` pull it in, and `picky` uses P-521. A yanked crate is not
    reviewed away, so every lock moves to 0.17.1, the entry's version and
    checksum in each:
    - The proxy's lock and the test peer's take it directly.
    - Keybash's patch moves IronRDP's entry. The patch was regenerated from
      a clean checkout of the pinned commit (`git diff --full-index`, the
      old one first regenerated byte for byte), and applies to a clean
      checkout.
    - The module is rebuilt on the test VM as CI builds it.
  - Later on 9 December `p521` 0.14.0 was yanked too, and RUSTSEC-2026-0662
    explains why: with `ecdsa` 0.17.0, deterministically signing a P-521
    prehash of 66 bytes or more could reuse a nonce, and two such
    signatures reveal the private key. 0.14.1 requires `ecdsa` 0.17.1,
    which every lock holds since the move above, and `elliptic-curve`
    0.14.3, which every lock holds; its features are 0.14.0's. The
    advisory asks for a new key wherever a P-521 key signed such a
    prehash. Keybash has none to replace: the proxy and the module are RDP
    clients that sign in with a password and hold no private key, and the
    test peer is a lab server that runs only in tests. Every lock moves to
    0.14.1, the entry's version and checksum in each, as for `ecdsa`:
    - The proxy's lock and the test peer's take it directly.
    - Keybash's patch moves IronRDP's entry, regenerated the same way.
    - The module is rebuilt on the test VM as CI builds it.
  - The proxy in step 2 compiles other crates, so it gets its own list and
    its own review.
- Weighed and left: npm's web-client packages and wasm-pack. Keybash writes
  its own page around the module (step 3). wasm-bindgen's output alone needs
  neither, nor their dependency trees.

## The C compiler of the RDP proxy (2026-12-25)

ring's cryptography is C and assembly, and every Linux program is linked with
the C library's start-up code, so the RDP proxy needs a C compiler. Until now
it was the machine's own. ADR 0030 pins it: 19 packages of Ubuntu 24.04, by
version and SHA-256, in `scripts/pinned-cc.sh`.

- **What they are:** gcc 13.3.0-6ubuntu2~24.04.2, binutils 2.42-4ubuntu2.12, the C
  library 2.39-0ubuntu8.14 with its headers and the kernel's, libgcc, and the
  libraries gcc and binutils load (gmp, isl, mpc, mpfr, jansson, zstd, zlib).
  They were Ubuntu's newest on this date.
- **Where the hashes come from:** each package was fetched from Launchpad,
  where the build fetches it, and compared with the SHA-512 in Ubuntu's signed
  index for 24.04.
- **What ships of them:** the C library's start-up code and libgcc, linked into
  the proxy. Both have licence exceptions for exactly that, and nothing else of
  gcc or the C library is in a release. As before, the proxy loads the server's
  own C library.
- **What does not change:** the same compiler family built the proxy before.
  The proxy's tests run against the program the pinned one makes.

## OTP and QR in the standard library (2026-11-01)

`github.com/pquerna/otp` and `github.com/boombuler/barcode` (a 2019
pseudo-version) are removed; nothing replaces them. The one-time password is
RFC 4226's HMAC-SHA1 with dynamic truncation, about ten lines in
`identity.hotp`, pinned by the RFC 4226 appendix D and RFC 6238 appendix B
vectors (`TestHOTPIsTheRFCAlgorithm`). `factorCounter` keeps the same window
(one 30-second step either side), constant-time comparison, replay refusal
and durable budget.

The enrollment QR code comes from `internal/qrcode`: byte mode, level M,
versions 1 to 10 only, about 300 lines with no imports beyond `errors`.
`TestEncodeDrawsWhatKeybashDrewBefore` pins a digest of 228 codes covering
every version and all eight masks, taken from the removed encoder: the codes
are identical module for module. The same codes were decoded independently
(jsQR 1.4.0, outside the repository) back to their inputs, the published
"HELLO WORLD" 1-M error correction is a test vector, and every code is read
back in-test through its syndromes and byte segment. The licences of the
removed modules are no longer shipped. The two sections below are kept as
the record of the earlier adoption.

## Interface typeface (2026-10-26)

The pages adopt the Denyfirst design Porch established, including its typeface:
Schibsted Grotesk, the variable Latin subset from
`@fontsource-variable/schibsted-grotesk` 5.3.0, under the SIL Open Font License
1.1 (`third-party/schibsted-grotesk-LICENSE.txt`). The file is byte-identical
to the one Porch pinned (SHA-256 `4c8b93f4…a75e05`), copied rather than
fetched; `web/assets_test.go` pins the hash, so a different file is a reviewed
change. A font is a program the browser parses, so it is served only from this
server with an exact `font/woff2` type and `nosniff`, every page policy limits
fonts to `font-src 'self'`, and no stylesheet loads any other URL or import.
It adds no Go or JavaScript dependency and nothing at runtime outside the page.

## RDP test peer (2026-11-20)

`rdp-testpeer/` is a synthetic RDP server for tests only: IronRDP's own
`ironrdp-server` at the commit the browser module and the proxy pin, with
TLS and NLA (`docs/BROWSER-RDP-PAGE.md`, 3e1). CI's proxy job and the native
lab build it with `scripts/build-rdp-testpeer.sh` from its committed
`Cargo.lock`: the proxy's end-to-end tests run against it, and since 3e3 so
does the native lab's sandboxed proxy. No stage, runtime or release contains
it, so its crates are not part of Keybash's licence or advisory review. Among
them is `aws-lc-rs`, which `ironrdp-server`'s TLS brings in; the proxy keeps
ring.

## Libraries and test tools (2026-12-20)

The weekly check (ADR 0027) found these pins behind. Each moves to its newest
release, and every licence text is unchanged. The RDP proxy's own crates
(tokio, zeroize 1.9.2, x509-cert 0.3.2) moved with IronRDP 0.19.0 a day later, so
the proxy changed once and was measured once.

- `github.com/coder/websocket` 1.8.15 to 1.8.17. Every desktop, terminal and
  file stream passes through it. Reviewed in the source:
  - A close frame that arrives during a read is answered after the read lock
    is released. Before, the answer could wait on that lock.
  - A ping that arrives after our own close frame is still answered, as RFC
    6455 allows.
  - `Close` replaces invalid UTF-8 and cuts a long reason to 123 bytes
    instead of failing. Keybash closes with fixed codes and short ASCII
    reasons, so nothing changes for it.
  - Handshake headers are parsed lazily. Keybash offers no subprotocol and
    turns compression off.
  - Speed, on the test VM with four threads and 14 alternating rounds, a
    message stream over TLS like a desktop's: 16 KiB messages take 48.7 µs old
    and 50.4 µs new (medians; means 50.8 and 50.5), 128 KiB messages 311.3 and
    310.4 µs. Processor time per round is 2.08 against 2.17 s and 3.37 against
    3.38 s. Every difference lies inside the rounds' own spread, and the
    allocations are the same.
- `golang.org/x/crypto` 0.59.0 to 0.62.0. SSH changes reviewed for Keybash:
  - A host key accepted when the connection opened is not checked again on a
    re-key. A different key on a re-key still reaches the callback, and
    Keybash's callback accepts only the one pinned Ed25519 key, so a changed
    key still ends the session.
  - The X25519 and P-256 key exchanges move after P-384 and P-521.
    ML-KEM768-X25519 stays first. Terminals use `SupportedAlgorithms()`, so a
    server without ML-KEM now gets P-384 or P-521 when it offers them. Reading
    a server's key stays on curve25519 alone.
  - Composite ML-DSA keys are added. Keybash accepts only Ed25519 host keys.
  - `nacl/box` rejects low-order public keys. Keybash does not import it, and
    `argon2` is unchanged.
- `golang.org/x/sys` 0.50.0 to 0.51.0. None of the changed functions is one
  Keybash calls.
- `go.etcd.io/bbolt` 1.5.0 to 1.5.1. `DeleteBucket` no longer leaves the pages
  of nested buckets marked wrongly, and `Tx.Check` finds more damage. Keybash
  creates no nested bucket and deletes only top-level ones, so its databases
  were not affected.
- `golang.org/x/term` 0.48.0 to 0.49.0 comes with them. Only upstream tests
  reach it.

Test and analysis tools, none of which runs in the product:

- Node 26.13.1 to 26.15.1, still the active LTS line. 26.15.0 was a security
  release (TLS, HTTP/2). `SHASUMS256.txt` has a good signature from Rafael
  Gonzaga's key `890C08DB8579162FEE0DF9DB8BEAB4DFCF555EF4`, listed in Node's
  README, and CI pins the Linux archive's SHA-256 from it.
- pnpm 12.18.0 to 12.30.1. The Linux binary's SHA-256 matches its published
  sha512 integrity. Regenerating the lock changed only Playwright and
  playwright-core, 1.65.0 to 1.66.1, whose integrities match the registry. The
  audit reports no known vulnerability.
- govulncheck stays at 1.9.0. Releases 1.10.0 and 1.11.0, built with Go 1.27.5,
  stop before they scan anything: they cannot load the standard library's
  `math/rand/v2`, whose generic methods are new in Go 1.27. This happens on
  Linux and Windows, for Keybash and for a module of five lines. 1.9.0 scans
  the same code and reports nothing. The decision is in
  `scripts/pin-decisions.json`, to be looked at again on 2027-01-20.

## One crate and two tools (2026-12-30)

The weekly check found these behind. The licence texts are unchanged.

- `tokio` 1.55.0 to 1.55.1, in the RDP proxy and the test peer. Its four
  repairs are in places the proxy does not use: `copy_buf`, broadcast channels,
  directories, and one blocking wait inside another on the same thread. The
  lock files' checksum is the registry's, and nothing else in them moved.
- pnpm 12.30.1 to 12.31.0, which brings the web tests' packages. The Linux
  binary's SHA-256 in CI is that of the archive whose SHA-512 the registry
  publishes. Its security repairs are in parts CI does not use: registry
  addresses that hold a password, and programs' shims.
- gosec 2.30.0 to 2.31.0. Its new and mended rules find nothing in Keybash.

## Toolchain security update (2026-12-11)

The pin moves from Go 1.27.4 to 1.27.5. The live vulnerability gate reported
GO-2026-7052 on 1.27.4: excessive CPU use when many trailers are forwarded,
in the HTTP/2 code inside `net/http`, which Keybash's server and its update
check both reach. 1.27.5 contains the upstream correction, and the gate
reports nothing on it. See the
[Go release history](https://go.dev/doc/devel/release#go1.27.5).

## Toolchain and test tools (2026-11-13)

Go moves from 1.26.11 to 1.27.4, the current release. 1.26 still receives
security fixes until 1.28, so this keeps Keybash current rather than closing
a known hole. Raising the `go` line also moves GODEBUG defaults to 1.27. The
removed settings (`tlsrsakex`, `tls3des`, `tls10server`, `tlsunsafeekm`,
`x509keypairleaf`, `asynctimerchan`) only restored older behaviour, and
Keybash set none of them; `tracebacklabels=1` matters only with goroutine
labels, which Keybash does not use. Unix-socket reads now return a bare
`io.EOF`; no Keybash code looks inside the wrapped error. `go mod tidy` now
keeps one block for direct requirements.

Go 1.27's new DEFLATE encoder makes the PNG rebuild faster. On a 14-thread
Windows desktop, `BenchmarkFastNormalizeDesktop` takes 72 ms instead of 80 ms
for a full-HD picture and 4.0 ms instead of 4.7 ms for a 256-pixel tile.
Decoding is about 3% slower (inflate's `huffSym`). The parallel
`BenchmarkViewerFrameOfTiles` spends 4% less CPU but finishes about 5% later
(64.5 against 61.2 ms, nine alternating runs each). The desktop measured then
was limited by guacd and Windows, not by this stage; the viewer left with guacd.

`golang.org/x/crypto` 0.59.0, `x/sys` 0.50.0 and `x/term` 0.48.0 are the
current releases; their licences are unchanged. The crypto release deletes its
unmaintained OpenPGP packages, so govulncheck no longer reports GO-2026-5932
for the module (it still does for 0.58.0); the CI import ban stays as a guard.
SSH changes reviewed for Keybash: DSA support is removed (Keybash pins Ed25519
host keys and never accepted DSA user keys), certificates with no principals
are rejected, peer-controlled strings are quoted in errors and banners
escaped, `OpenChannel` fails once the connection is lost, and rejected
public-key queries count towards a server's attempt limit. `x/sys` now
rejects a short `SCM_CREDENTIALS` payload; Keybash reads peer credentials
through `SO_PEERCRED` instead.

Analysis tools move to staticcheck v0.8.2, gosec v2.30.0 and govulncheck
v1.9.0 (actionlint v1.7.12 is current). All pass on Linux, and govulncheck
reports no vulnerability.

Test tools: Node 26.13.1, the active LTS line since October (24 is now in
maintenance). Its `SHASUMS256.txt` has a good signature from a release key
listed in Node's README, and CI pins the Linux archive's SHA-256. pnpm 12.18.0
is a native program whose wrapper package would fetch the binary from the
registry without our pin, so CI downloads `@pnpm/exe.linux-x64` itself, pins
its SHA-256 (which matched the registry's sha512 integrity) and runs it
without npm. pnpm 12 keeps lockfile format 9.0; regenerating it changed only
Playwright and playwright-core, 1.64.0 to 1.65.0, whose integrities match the
registry. The audit reports no known vulnerability. None of these tools runs
in the product.

## Toolchain security update (2026-11-11)

The pin was moved to Go 1.26.11 (`go.mod` names today's). The live vulnerability gate reported
GO-2026-6859 on 1.26.10: an HTTP/1 server can crash through a race on a
request body bounded by `MaxBytesReader`, which Keybash uses for every JSON
body. 1.26.11 contains the upstream correction. See the
[Go release history](https://go.dev/doc/devel/release#go1.26.11).

## Toolchain security update (2026-10-21)

The pin was then Go 1.26.10. The live vulnerability gate reported
GO-2026-6809 in crypto/x509 on 1.26.9; 1.26.10 contains the upstream certificate
verification correction. See the [Go release history](https://go.dev/doc/devel/release#go1.26.10).
Historical adoption notes below describe the toolchain at adoption time.
All native/browser/service and analysis gates must pass with the updated pin.

## Durable custody adoption (2026-10-15)

Pinned `go.etcd.io/bbolt v1.5.0` (v1.5.1 since 2026-12-20, above) (MIT, tag
`e7a8b2dd498494a3766ba24dd94d3509e5588485`, released 2026-06-21), module sum
`h1:S7GAl7Fxv12yohbwFfIbQCGDWbQbtDGPET4P/bD4lxU=`. Reviewed pinned open,
exclusive locking, rooted OpenFile callback, fsync defaults, MaxSize allocation,
transaction rollback and bounded lookup/write behavior. It needs Go 1.25;
the existing Go 1.26.9 pin is unchanged. It uses the already pinned x/sys;
its dependency build/benchmark/test graph is not the runtime inventory.
No bbolt CLI, network service, dynamic module/plugin or migration auto-run.

Pinned until 2026-11-01 (removed; see above) `github.com/pquerna/otp v1.5.0` (Apache-2.0, tag
`5971b1ef1d6652fec2caed37f11e5cacd9249f78`, released 2025-05-16), sum
`h1:NMMR+WrmaqXU4EzdGJEE1aUUI0AMRzsp96fFFWNPwxs=`. Reviewed HOTP/TOTP
validation, digit/algorithm selection, seed decoding and skew adapter. Keybash
calls the six-digit SHA1 HMAC OTP API and owns transactional replay/budget
enforcement, not the cryptographic algorithm. The root library imports
`github.com/boombuler/barcode v1.0.1-0.20190219062509-6c824513bacc` (MIT), sum
`h1:biVzkmvwrH8WK8raXaxBx6fRVTlJILwEwQGL1I/ByEI=`. This older transitive
dependency is retained explicitly in the inventory. Maintenance age limits this
adoption; monitor the OTP/module advisories, and review removal/update before
release. Do not silently update either dependency or widen the parser/import
surface.

## QR enrollment (2026-10-29, superseded 2026-11-01)

The same pinned barcode module now becomes a direct dependency for one call:
`qr.Encode(uri, qr.M, qr.Auto)` in `identity.seedQR`, the encoder pquerna/otp's
own `Key.Image` uses. Reviewed at the pin: a pure-Go encoder with no I/O,
`unsafe` or reflection imports. Its module iteration runs two internal
goroutines that the same call drains to completion. No decoder and no image
codec is reached. The input is
only `otpauth://totp/Keybash:` with a validated account name, a server-made
base32 seed and a fixed issuer (at most 142 bytes), so no untrusted or
unbounded data is ever encoded. The output is checked to be a square of 21 to
57 modules before use. No barcode parsing, other symbology or `barcode.Scale`
is used. `TestSeedQRCarriesExactlyTheSeed` checks the drawing against an
independent reading of the QR format information (level M, both copies,
reading order), so a transposed or mirrored code fails. A full content decoder
is not part of the test; the factor confirmation with a current code remains
the end-to-end proof. The module and sum are unchanged.

Licenses are in `docs/third-party/`. `go list -deps`/`govulncheck` inventory
included the crypto/sys packages, bbolt, OTP and barcode at the time. Sum-file
entries additionally include upstream test/tool dependencies; they are not
all linked runtime packages. No newly adopted reachable symbol/package advisory
was reported by the scan; the excluded OpenPGP module advisory below remains.
This is neither independent audit nor a blanket vulnerability-free claim.

The embedded common-password dataset is SecLists
`Passwords/Common-Credentials/10k-most-common.txt`, Git blob
`a93ea7f91f095b38728795ecd6ec731e59b8c112`, SHA256
`68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce`.
Its MIT license is preserved as `docs/third-party/seclists-LICENSE.txt`
(source license blob `fbd3be5da1b5c7363ab6d581e4cc6a22a8893683`). It is
bundled data, not an online password lookup; no user password leaves self-host.
It needs deliberate corpus refresh/review and does not cover all breached
passwords. The test pins its exact bytes.

Primary references: [bbolt API](https://pkg.go.dev/go.etcd.io/bbolt@v1.5.1),
[pinned bbolt source](https://github.com/etcd-io/bbolt/tree/v1.5.1),
[OTP API](https://pkg.go.dev/github.com/pquerna/otp@v1.5.0/hotp),
[pinned OTP source](https://github.com/pquerna/otp/tree/v1.5.0),
[Go random-nonce GCM](https://pkg.go.dev/crypto/cipher#NewGCMWithRandomNonce),
[SecLists source](https://github.com/danielmiessler/SecLists/tree/master/Passwords/Common-Credentials).

## Password identity adoption (2026-10-15)

The identity lab adds `golang.org/x/crypto/argon2` from the already pinned
v0.58.0 module, plus its `blake2b` implementation and architecture helpers.
No module/version or external identity service is added. Existing BSD notices
apply. Reviewed the pinned `IDKey` implementation/API, fixed-cost validation,
memory/work allocation, salt generation and constant-time digest comparison.
The library owns Argon2; Keybash does not implement or fork a password KDF.

The opaque lab hash fixes 64 MiB, three passes, four lanes, 16 random salt
bytes and 32 output bytes. There is no untrusted serialized cost field/parser.
Two concurrent derivations are allowed, with bounded attempts and no request
queue. The KDF itself is not interruptible; canceled/stale work must finish
within that fixed cost and cannot issue a session. These controls are not a
process-RAM limit or calibrated production throughput claim. Hash storage,
migration, password blocklist, MFA and durable encrypted seed custody are
separate gates in `IDENTITY-LAB.md`.

Local module verification and reachable-symbol/package vulnerability checks
passed; the existing excluded OpenPGP module advisory below remains relevant.
No claim that the entire crypto module is vulnerability-free. CI repeats these
checks, JSON fuzzing, race tests and the Chromium identity browser fixture.

Primary sources: [pinned Argon2 API](https://pkg.go.dev/golang.org/x/crypto@v0.58.0/argon2),
[Go source](https://cs.opensource.google/go/x/crypto/+/refs/tags/v0.58.0:argon2/argon2.go),
[OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).

## Original protocol review

Reviewed on 2026-10-13 for the SSH library lab, not an entire product release.
Maintainer/update owner: Denyfirst. Keep exact module versions and checksums;
review each upgrade and rerun dependency, vulnerability and protocol gates.

## Adopted SSH dependency

`golang.org/x/crypto v0.58.0` (tag commit
`8fdf07b3114278fb3b78c1cf1814e08bd851eb4c`, published 2026-10-09) is the Go
extended crypto module, maintained through the Go project. It requires Go
1.26.0; Keybash was then pinned to Go 1.26.9. The initial direct runtime import was
`golang.org/x/crypto/ssh`. Use `go mod verify` and the checksum database; no
vendored protocol fork, custom crypto or external SSH executable is introduced.

License: BSD-3-Clause. The original license texts for crypto and sys are in
`third-party/` and ship with each release. Keybash's own licence is AGPL-3.0
since 2026-11-13 (see Licence above).

The graph now selects `x/sys v0.51.0`, `x/term v0.49.0`, `x/net v0.65.0` and
`x/text v0.45.0` (x/crypto is v0.62.0 since 2026-12-20). `x/sys` supplies architecture-dependent CPU support. `x/term`
is reached by upstream SSH tests, not our terminal implementation. net/text
are upstream module requirements, not current Keybash runtime imports.
`go.mod`, `go.sum`, `go mod graph`, `go mod why -m`, and per-platform package
inventories are the source of truth; the graph is not a runtime SBOM.

## Vulnerability result and excluded code

`govulncheck -show verbose ./...` found zero affected imported packages and
zero reachable vulnerable symbols on the reviewed source. It also reported
module-level [GO-2026-5932](https://pkg.go.dev/vuln/GO-2026-5932): the module's
unmaintained OpenPGP packages, with no fixed version. Keybash does not import
them. x/crypto 0.59.0 (2026-11-13 update) deletes those packages, and
govulncheck no longer reports the advisory.
This is not a claim that the whole crypto module is vulnerability-free.
Local and CI gates reject OpenPGP imports, including test/transitive imports.
Do not waive a future reachable SSH vulnerability based on this scoped result.

## Parser, protocol and resource review

Inspected the pinned module source: `client.go`, `client_auth.go`,
`handshake.go`, `common.go`, `cipher.go` and `channel.go`. Host-key signature
verification and our pin callback precede client authentication. The library
tries `none` before supplied auth methods; Keybash refuses setup unless its own
credential was actually used, which happens only after the host key matched its
pin. A session offers one credential, with no fallback to another and no agent: a
key (Ed25519, ECDSA, or RSA of 2048 to 8192 bits signing with SHA-2; the gateway
itself makes only Ed25519 ones), or a password, also through a single hidden
keyboard-interactive prompt. Host keys are Ed25519 only, and SSH certificates are
not taken.

Key exchange and ciphers use `SupportedAlgorithms()`, rather than legacy
defaults; MACs are explicitly SHA-256/SHA-512 (including EtM). Legacy key
exchange is refused. The pinned transport caps SSH packets at 256 KiB,
channel payloads at 32 KiB, and channel windows at 2 MiB. Its pending-packet
queue is bounded to 64 packets. These are source limits, not an installation
capacity guarantee. Use isolated workers and aggregate session quotas before
deployment; a malicious authenticated server can still consume resources.

Our public host pin input is at most 256 bytes; username is bounded ASCII;
setup has a ten-second total budget, cancellation closes transport, and PTY
dimensions/input frames are bounded. No private key parser, persistent trust
store, banner renderer or terminal escape parser is introduced in this slice.
Runtime connections use the guard's already-open stream, not `ssh.Dial`.
No forwarding handlers, local process or raw SSH client is exposed to callers.

## Browser lab adoption (2026-10-13)

- `github.com/coder/websocket v1.8.15` (v1.8.17 since 2026-12-20): Coder-maintained Go WebSocket library,
  ISC license, no additional module requirements. Reviewed accept/origin rules,
  context closure, message limits and disabled compression. Our exact Origin,
  owner, TLS 1.3 and loopback checks precede upgrade; library defaults alone are
  insufficient because missing Origin is accepted by default. License retained.
- `github.com/creack/pty v1.1.24`: MIT, no additional module requirements;
  Linux test fixture only. Reviewed PTY creation, controlling session, resize and
  close/process cleanup. It is not imported by shipped runtime packages. Fixed
  Bash executable/arguments, a temporary directory and a minimal environment
  are confined to `_linux_test.go`; never expose this as a product worker.
- `@xterm/xterm 6.0.0`: MIT, no runtime dependencies. Exact registry integrity
  is locked in `web/pnpm-lock.yaml`; JS/CSS/license are served locally and their
  SHA-256 inventory is in `web/vendor/manifest.json`. `vendor.mjs` reconstructs
  them from the locked package; CI refuses differences. No CDN or attach addon.
  The gateway's own model of the screen follows this version (ADR 0012): with
  another, `web/terminal-screens.test.mjs` fails when anything it shows has
  changed. Then run `node web/terminal-screens.mjs --write`, and
  `TestScreenShowsWhatThePageShows` names each case the model must learn.
- `@xterm/addon-webgl 0.19.0`: MIT, released with xterm 6.0.0, no dependencies
  or peer dependencies. Its registry integrity is locked beside xterm's (and
  matched the downloaded tarball); `vendor.mjs` copies `lib/addon-webgl.js` and
  its licence and records their SHA-256 in the manifest. Reviewed: no network,
  storage, workers, `eval`/`Function` or HTML insertion. Its bundled VS Code
  helpers post a numeric id to the page's own window to schedule work, and hold
  an unused cookie reader (the session cookie is HttpOnly). It draws the
  terminal through WebGL 2, about twice as fast as the DOM renderer on a
  full-HD terminal (3.6 MB of coloured output: 0.9–1.0 s against 1.4–2.1 s,
  56–71 against 28–44 frames a second, Edge on an Intel GPU). Without WebGL 2,
  or once the GPU drops the context, the DOM renderer draws, in the same session
  (`TestBrowserTerminalOnTheGPU`).
- Playwright/core `1.66.1`: Apache-2.0, browser-test tooling only. Node `26.15.1`
  and pnpm `12.31.0` are CI tools; Node's official Linux archive and pnpm's
  Linux binary package are pinned by SHA-256 before extraction. Install scripts
  are disabled; browser installation is an explicit test setup step. These are
  not runtime product requirements.

Go call/package scanning found no affected imported packages/reachable symbols;
since x/crypto 0.59.0 the module-level OpenPGP advisory no longer applies.
The locked JS graph audit reported no known advisories. These dated scans do not replace review.

The lab caps WebSocket input at 32 KiB, control JSON at 1 KiB, and outgoing
frames at 8 KiB plus sequence. At most 32 outgoing frames await in-order
render credit; the original lab socket keeps an 8 MiB total output ceiling,
owned sessions have none. Two queued chunks and bounded stream reader buffers
bound memory. Duplicate/wrong/unsent credit
and unknown/duplicate control fields close the stream. Rate caps and absolute
expiry are lab controls, not an installation capacity or production login claim.

The browser certificate exception exists only in an isolated automated context
against a synthetic loopback TLS server; no system trust is modified. Windows
clipboard APIs are mocked so tests do not read/overwrite the user's clipboard.
Linux headless CI exercises native Clipboard API separately. Neither is a
full browser/OS permission matrix. Application code has no TLS-ignore option.

Sources: [xterm security](https://xtermjs.org/docs/guides/security/),
[Coder WebSocket](https://github.com/coder/websocket/tree/v1.8.17),
[PTY fixture library](https://github.com/creack/pty/tree/v1.1.24),
[Node checksums](https://nodejs.org/dist/v26.15.1/SHASUMS256.txt).

## Remaining adoptions

The native RDP lab builds Keybash's RDP proxy and its test peer from their
committed locks; its runtime holds the proxy, and the server's own `setpriv`
and libraries are bound over it (`NATIVE-RDP-LAB.md`). x/sys is a direct dependency for Unix peer
credentials. Native vulnerability evidence is the Rust advisory checks on the
compiled crates, separate from Go's govulncheck and the browser graph audit.

The RDP identity checks (`rdplab/identity.go`) and the certificate reader
(`rdpcert`) introduce no module, native binary or browser dependency; they use
the pinned Go standard library's X.509. The tagged Linux isolation fixture uses
runner-provided util-linux unshare/setpriv and sudo, and only a temporary fixed
test child. This does not package a sandbox. See ADR 0003 for limits.

The database is bbolt, reviewed under "Durable custody" above. A new dependency
gets the same review first: its exact version, full graph, license, advisories,
resource limits and update process.

Primary references: [SSH API at the pinned version](https://pkg.go.dev/golang.org/x/crypto@v0.58.0/ssh),
[upstream source](https://github.com/golang/crypto/tree/v0.58.0/ssh), and
[Go vulnerability management](https://go.dev/doc/security/vuln/).


## Operating-system marks (2026-10-30)

A server's cards can show the mark of its operating system, picked by an
administrator. The marks for Ubuntu, Debian, Fedora, Red Hat, Rocky
Linux, AlmaLinux, CentOS, Arch Linux, Alpine Linux, openSUSE, Linux Mint, Kali
Linux, Gentoo, NixOS, Raspberry Pi, FreeBSD, macOS (Apple) and Linux (Tux)
come from Simple Icons `simple-icons@16.35.0` (npm, released 2026-10-11),
licensed CC0-1.0. The licence is in `docs/third-party/simple-icons-LICENSE.md`
(SHA-256 `9046848b63a5c92bff14e4accca80bd987e0623b74adf9226ce5198d312b79d5`). The Windows mark (four squares in Windows blue) and the generic server line drawing are our own; no Microsoft file is copied.

This follows the same rule as the bundled typeface. The data was copied once
from `cdn.jsdelivr.net/npm/simple-icons@16.35.0/icons/<slug>.svg`, fetched
twice by different clients with identical digests. Only each file's single
`path` data is kept, checked against `[MmLlHhVvCcSsQqTtAaZz0-9., -]`, in
`web/systems.mjs`, and drawn by DOM calls. No SVG file, script or URL is
shipped, nothing is fetched at runtime, and the CSP is unchanged. The server
accepts only these names (`TestSystemNamesMatchTheMarks`). Each mark is its
owner's trademark, shown only to say which system a server runs. Updating
means repeating this with a new pinned version and new digests.

| Mark | SHA-256 of the source SVG |
|---|---|
| almalinux | `d31e95e025c2299efb0fcbf64965081c5815ae32a54ad39db20b0c16327a6ef6` |
| alpinelinux | `d37d0a7873c65174308d63929f09ab93c3aaa7f5c5df79cdec4be532e015fc98` |
| apple | `2a1509dccd25e6d2bc7a11a8e52941077e1a48555e192ce638699b9f083c2a7c` |
| archlinux | `2b1d26b4a1194c40dc068b2aba4b3a5f9ea83b6a8f1da04c229d03fe80308bfa` |
| centos | `94a3ca4414ed77c8bdf1ff0bd6d40d64ac4e27bd863889af50044ab6167ce1fa` |
| debian | `8835536d63c80990f9c90c935982ba329d163e707c894278ca6bd73258d1962b` |
| fedora | `c234757373cab5ed80d7b2df8ff26ea039bcec16a9e9a47adbd29f5d0e94489a` |
| freebsd | `57c61b8658266e79ae3d753d367ebb56d5157e929fc72b2bc6ba7fe7a1059584` |
| gentoo | `894c74754481396130effc60dc3f3a4022bfa863c1ec78344f3c77bb9b73851f` |
| kalilinux | `0ceffe5e8ce02aae42f7f5f6cada390f79e5ab6450a4e460b03127a370c33a1a` |
| linux | `7e55f2779ae11a83c9dad2d0414a65d8ca7867d0716ce58bfe41ed299ae1447f` |
| linuxmint | `ab7e227a8e7b7d167d8bc4617c6323c205b4565ce1c206e6d1fd677669cd27d4` |
| nixos | `08e3442ba2b81fd8bb50c745ab354b96128a80e8884969f7dace33fe7d15a921` |
| opensuse | `22f842b1d6b2cf32b7b1a569708c2ca73bd5cae627def4e45e15d07915f0d6bf` |
| raspberrypi | `ab35cdb6cfd69779dfa54c8f15f0ed3c514ff6c07f1c941dd47a61115a208c59` |
| redhat | `3d0e1854a9dad1a8ad11132843f522f948197ec0e0ee49b7a51d5fdf44230568` |
| rockylinux | `a65476b168c4ef14c6b743e7eb3875e56c9d60ca15bbaef57a72a6cdeab242d0` |
| ubuntu | `b0aca674c881a07bb60b26afbcee07093ae419e29ee38e376f938817fa66ae03` |
