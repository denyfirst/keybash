#!/bin/sh
# Builds keybash-rdp-proxy (docs/BROWSER-RDP-PROXY.md) from rdp-proxy/ with
# its Cargo.lock, the toolchain IronRDP pins and the C compiler
# scripts/pinned-cc.sh pins. It installs nothing and never writes into an
# existing path. The same source gives the same bytes on any Linux x86-64
# machine: nothing of the caller's environment, cargo settings or compiler
# reaches the build. CI builds it twice and compares the results.
#   build-rdp-proxy.sh NEW_ABSOLUTE_OUTPUT [--with-tests]
# Needs rustup with the pinned toolchain (with clippy and rustfmt for the
# tests), python3, curl and dpkg-deb.
set -eu
# The same toolchain as scripts/build-ironrdp-web.sh, which checks it against
# IronRDP's rust-toolchain.toml.
rust=1.94.1
usage() { echo 'usage: build-rdp-proxy.sh NEW_ABSOLUTE_OUTPUT [--with-tests]' >&2; exit 1; }
test "$#" -ge 1 && test "$#" -le 2 || usage
out="$1"
tests=no
if test "$#" = 2; then test "$2" = --with-tests || usage; tests=yes; fi
test "$(uname -sm)" = 'Linux x86_64' || { echo 'Linux x86-64 only' >&2; exit 1; }
case "${out}" in /*) ;; *) usage ;; esac
test "${out}" = "$(realpath -m -- "${out}")" || usage
test ! -e "${out}" && test ! -L "${out}" || { echo 'output exists; choose a new directory' >&2; exit 1; }
repo="$(pwd)"
test -f "${repo}/rdp-proxy/Cargo.lock" || { echo 'run from the keybash repository root' >&2; exit 1; }
# The browser and the proxy speak with the same IronRDP: every git dependency
# names the commit scripts/build-ironrdp-web.sh pins.
commit="$(sed -n 's/^commit=\([0-9a-f]\{40\}\)$/\1/p' "${repo}/scripts/build-ironrdp-web.sh")"
revs="$(grep -c 'rev = ' "${repo}/rdp-proxy/Cargo.toml")"
test -n "${commit}" && test "${revs}" -gt 0 && test "$(grep -c "rev = \"${commit}\"" "${repo}/rdp-proxy/Cargo.toml")" = "${revs}" ||
  { echo 'rdp-proxy must use the IronRDP commit build-ironrdp-web.sh pins' >&2; exit 1; }

work="$(mktemp -d /tmp/keybash-rdp-proxy.XXXXXX)"
trap 'rm -rf "${work}"' EXIT
# Cargo reads settings from every directory above the source, and one of them
# could name another compiler or other flags.
above="${repo}/rdp-proxy"
while :; do
  for settings in "${above%/}/.cargo/config" "${above%/}/.cargo/config.toml"; do
    test ! -e "${settings}" && test ! -L "${settings}" ||
      { echo "${settings} would change this build; build where there is none" >&2; exit 1; }
  done
  test "${above}" != / || break
  above="$(dirname -- "${above}")"
done
sh "${repo}/scripts/pinned-cc.sh" "${work}/cc"
# Fresh, private state: crates and IronRDP's commit come in checked against
# Cargo.lock; build paths are rewritten so they leave no trace. The variables
# named here are the only ones a build sees.
mkdir "${work}/home"
clean() {
  env -i PATH="${PATH}" HOME="${work}/home" RUSTUP_HOME="${RUSTUP_HOME:-${HOME}/.rustup}" LC_ALL=C TZ=UTC \
    RUSTUP_TOOLCHAIN="${rust}" CARGO_HOME="${work}/cargo" CARGO_TARGET_DIR="${work}/target" CARGO_INCREMENTAL=0 \
    CC="${work}/cc/bin/cc" AR="${work}/cc/bin/ar" CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER="${work}/cc/bin/cc" \
    RUSTFLAGS="--remap-path-prefix=${work}=/build --remap-path-prefix=${repo}=/keybash" "$@"
}
test "$(clean rustc --version | cut -d ' ' -f 2)" = "${rust}" || { echo "rustup has no Rust ${rust} toolchain" >&2; exit 1; }

cd "${repo}/rdp-proxy"
# The way out through a network's own proxy is let through for this step alone:
# what comes back is checked against Cargo.lock.
way="${https_proxy:-${HTTPS_PROXY:-}}"
clean ${way:+"https_proxy=${way}"} cargo fetch --locked
clean python3 "${repo}/scripts/rust-licences.py" --manifest "${repo}/rdp-proxy/Cargo.toml" --package keybash-rdp-proxy \
  --target x86_64-unknown-linux-gnu > "${work}/crates.txt"
if test "${tests}" = yes; then
  clean cargo fmt --check
  clean cargo clippy --locked --offline --all-targets -- -D warnings
  clean ${KEYBASH_PROXY_TEST:+"KEYBASH_PROXY_TEST=${KEYBASH_PROXY_TEST}"} cargo test --locked --offline
fi
# cargo's own record of every crate it compiled, for the advisory check.
clean cargo build --locked --offline --release --message-format=json-render-diagnostics > "${work}/build.json"
clean python3 "${repo}/scripts/rust-advisories.py" built < "${work}/build.json" > "${work}/built.txt"
# Every licence text of those crates, and Rust's own list for its standard
# library, which is compiled in too.
clean python3 "${repo}/scripts/rust-licences.py" --manifest "${repo}/rdp-proxy/Cargo.toml" --package keybash-rdp-proxy \
  --target x86_64-unknown-linux-gnu --built "${work}/built.txt" > "${work}/licences.txt"
library="$(clean rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html"
grep -q '<h1>Copyright notices for The Rust Standard Library</h1>' "${library}" ||
  { echo "Rust ${rust} has no licence list for its standard library" >&2; exit 1; }
mkdir -m 0755 -- "${out}"
cp "${work}/target/release/keybash-rdp-proxy" "${out}/keybash-rdp-proxy"
cp "${work}/crates.txt" "${out}/CRATES.txt"
cp "${work}/licences.txt" "${out}/RDP-PROXY-CRATES-LICENSES.txt"
cp "${library}" "${out}/RUST-LIBRARY-LICENSES.html"
cp "${work}/built.txt" "${out}/BUILT.txt"
cp "${repo}/rdp-proxy/Cargo.lock" "${out}/Cargo.lock"
cd "${out}"
sha256sum -- * > "${work}/SHA256SUMS"
mv "${work}/SHA256SUMS" "${out}/SHA256SUMS"
cat "${out}/SHA256SUMS"
echo "RDP proxy ready: ${out}"
