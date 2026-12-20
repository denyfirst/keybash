# Third-party licences

Keybash is licensed under the AGPL-3.0 (`LICENSE`). Its programs also contain
the work below, each under its own licence. A release carries this list and
every text it names in `licences/`, beside Keybash's own `LICENSE`.

| Component | Licence | Text |
|---|---|---|
| Go's runtime and standard library | BSD-3-Clause | `go-LICENSE.txt` |
| `golang.org/x/crypto` | BSD-3-Clause | `golang-x-crypto-LICENSE.txt` |
| `golang.org/x/sys` | BSD-3-Clause | `golang-x-sys-LICENSE.txt` |
| `go.etcd.io/bbolt` | MIT | `bbolt-LICENSE.txt` |
| `github.com/coder/websocket` | ISC | `coder-websocket-LICENSE.txt` |
| `@xterm/xterm` | MIT | `xterm-LICENSE.txt` |
| `@xterm/addon-webgl` | MIT | `xterm-addon-webgl-LICENSE.txt` |
| Visual Studio Code's helpers inside both xterm packages | MIT | `vscode-LICENSE.txt` |
| IronRDP, the desktop's browser module | MIT OR Apache-2.0 | `IRONRDP-LICENSE-MIT`, `IRONRDP-LICENSE-APACHE` |
| The Rust crates compiled into that module | each its own, beside its text | `IRONRDP-CRATES-LICENSES.txt` |
| Rust's standard library, compiled into that module | each part its own, beside its text | `RUST-LIBRARY-LICENSES.html` |
| Schibsted Grotesk, the pages' typeface | OFL-1.1 | `schibsted-grotesk-LICENSE.txt` |
| SecLists' list of common passwords | MIT | `seclists-LICENSE.txt` |
| Simple Icons' operating-system marks | CC0-1.0 | `simple-icons-LICENSE.md` |

In the repository, the xterm and IronRDP texts are beside their code in
`web/vendor/`; the others are in this directory.

`internal/publication/licences_test.go` checks the list. Every Go module a
release's programs contain and every package in `web/vendor/` must be on it,
with the component's own text, and each text must be exactly the licence the
list names. A licence the test does not know stops it until a person reviews
it.

The texts of the Rust crates are collected by the module's build
(`scripts/rust-licences.py`), which stops if a crate carries none. The list for
Rust's standard library is the Rust project's own, from the toolchain that
built the module.

## The RDP runtime

The RDP runtime is an archive of its own. It holds Keybash's RDP proxy, under
`LICENSE`, and carries the same two texts for the proxy in
`licences/rdp-runtime/`: `RDP-PROXY-CRATES-LICENSES.txt` and
`RUST-LIBRARY-LICENSES.html`.

It holds no file of the operating system. A desktop's sandbox runs on the
server's own `setpriv`, C library, `libgcc` and `libcap-ng`, as an SSH
session's does, so a release carries no GPL or LGPL program or library.
`scripts/build-release.sh` refuses a runtime with any other file in it.
