#!/bin/sh
# Builds IronRDP's browser client (WebAssembly) from its pinned commit with
# the patches below, for the desktop page of ADR 0008. It installs nothing and
# never writes into an existing path. The same inputs give the same bytes:
# CI builds it twice in different directories and compares the results.
#   build-ironrdp-web.sh NEW_ABSOLUTE_OUTPUT [--with-tests]
# Needs git, rustup with the pinned toolchain and its wasm32 target,
# wasm-bindgen-cli at the version below, built by `cargo install --locked` as
# CI builds it (a prebuilt binary is refused, see below), and python3.
set -eu
# IronRDP's newest release (19 December 2026), which has the graphics pipeline
# the browser build needs, and that release's commit: the build goes by the
# commit alone. That the two belong together is asked every week
# (internal/freshness), and that rdp-proxy/Cargo.toml names the same commit.
release=ironrdp-v0.19.0
commit=de18d6d59a6f13f2d0f56f8ddd92bf0f4a6fc680
# The toolchain IronRDP's own rust-toolchain.toml names at that commit, and
# the wasm-bindgen its Cargo.lock holds: the CLI must match the library.
rust=1.94.1
bindgen=0.2.129
# Applied in this order. A fix IronRDP merged after the release goes in a
# patch ahead of Keybash's change, as ironrdp/upstream-fixes.diff did until
# v0.19.0 held all of them. memory-bounds.diff bounds what a server's bytes may
# make IronRDP keep; graphics-pipeline.diff is the pipeline of the desktop page.
# The manifest of the vendored module records each digest.
patches='ironrdp/memory-bounds.diff ironrdp/graphics-pipeline.diff'
# The most memory the module may ever take, 768 MiB: a browser refuses it more,
# and the desktop ends instead of the tab. Two pictures of 3840 by 2160 with all
# that is kept to refine them take under 500.
most=805306368
usage() { echo 'usage: build-ironrdp-web.sh NEW_ABSOLUTE_OUTPUT [--with-tests]' >&2; exit 1; }
test "$#" -ge 1 && test "$#" -le 2 || usage
out="$1"
tests=no
if test "$#" = 2; then test "$2" = --with-tests || usage; tests=yes; fi
test "$(uname -sm)" = 'Linux x86_64' || { echo 'Linux x86-64 only' >&2; exit 1; }
case "${out}" in /*) ;; *) usage ;; esac
test "${out}" = "$(realpath -m -- "${out}")" || usage
test ! -e "${out}" && test ! -L "${out}" || { echo 'output exists; choose a new directory' >&2; exit 1; }
repo="$(pwd)"
for patch in ${patches}; do
  test -f "${repo}/${patch}" || { echo 'run from the keybash repository root' >&2; exit 1; }
done

work="$(mktemp -d /tmp/keybash-ironrdp.XXXXXX)"
trap 'rm -rf "${work}"' EXIT
src="${work}/ironrdp"
git init -q "${src}"
git -C "${src}" fetch -q --depth 1 https://github.com/Devolutions/IronRDP.git "${commit}"
git -C "${src}" -c advice.detachedHead=false checkout -q FETCH_HEAD
test "$(git -C "${src}" rev-parse HEAD)" = "${commit}" || { echo "IronRDP did not check out at ${commit} (${release})" >&2; exit 1; }
grep -qx "channel = \"${rust}\"" "${src}/rust-toolchain.toml" || { echo "IronRDP at this commit does not name Rust ${rust}" >&2; exit 1; }
for patch in ${patches}; do
  git -C "${src}" apply --check "${repo}/${patch}"
  git -C "${src}" apply "${repo}/${patch}"
done
locked="$(awk '$0 == "name = \"wasm-bindgen\"" { getline; gsub(/version = |"/, ""); print; exit }' "${src}/Cargo.lock")"
test "${locked}" = "${bindgen}" || { echo "IronRDP's Cargo.lock holds wasm-bindgen ${locked}, not ${bindgen}" >&2; exit 1; }
test "$(wasm-bindgen --version 2>/dev/null)" = "wasm-bindgen ${bindgen}" || { echo "wasm-bindgen ${bindgen} is needed on PATH" >&2; exit 1; }

# Fresh, private state: crates come from crates.io and are checked against the
# Cargo.lock checksums; build paths are rewritten so they leave no trace.
export RUSTUP_TOOLCHAIN="${rust}"
export CARGO_HOME="${work}/cargo"
export CARGO_TARGET_DIR="${work}/target"
export CARGO_INCREMENTAL=0
test "$(rustc --version | cut -d ' ' -f 2)" = "${rust}" || { echo "rustup has no Rust ${rust} toolchain" >&2; exit 1; }
# IronRDP's own release flags for its browser build (xtask web), plus the
# memory's ceiling and the path rewrite; RUSTFLAGS replaces its
# .cargo/config.toml, so the getrandom backend is repeated here.
export RUSTFLAGS="-Ctarget-feature=+simd128,+bulk-memory --cfg getrandom_backend=\"wasm_js\" -Copt-level=s -Ccodegen-units=1 -Cllvm-args=-enable-dfa-jump-thread -Clink-arg=--max-memory=${most} --remap-path-prefix=${work}=/build"

cd "${src}"
cargo fetch --locked
python3 "${repo}/scripts/rust-licences.py" --manifest "${src}/Cargo.toml" --package ironrdp-web \
  --target wasm32-unknown-unknown > "${work}/crates.txt"
if test "${tests}" = yes; then
  # Keybash's patches change the pipeline client and the codecs, whose own
  # tests run natively, and IronRDP's core suite runs with the patches too.
  env -u RUSTFLAGS cargo test --locked --offline -p ironrdp-egfx -p ironrdp-graphics -p ironrdp-testsuite-core
fi
# cargo's own record of every crate it compiled, for the advisory check.
cargo build --locked --offline --release --target wasm32-unknown-unknown -p ironrdp-web \
  --message-format=json-render-diagnostics > "${work}/build.json"
python3 "${repo}/scripts/rust-advisories.py" built < "${work}/build.json" > "${work}/built.txt"
# Every licence text of those crates, and Rust's own list for its standard
# library, which is compiled in too.
python3 "${repo}/scripts/rust-licences.py" --manifest "${src}/Cargo.toml" --package ironrdp-web \
  --target wasm32-unknown-unknown --built "${work}/built.txt" > "${work}/licences.txt"
library="$(rustc --print sysroot)/share/doc/rust/COPYRIGHT-library.html"
grep -q '<h1>Copyright notices for The Rust Standard Library</h1>' "${library}" ||
  { echo "Rust ${rust} has no licence list for its standard library" >&2; exit 1; }
mkdir -m 0755 -- "${out}"
wasm-bindgen --target web --no-typescript --out-dir "${out}" \
  "${CARGO_TARGET_DIR}/wasm32-unknown-unknown/release/ironrdp_web.wasm"
# wasm-bindgen writes its own build into the module's producers record. It
# must read exactly the pinned version, as `cargo install --locked` builds the
# CLI (CI does): a prebuilt binary adds its git hash, and its module would
# differ from CI's by those bytes, so vendored bytes could never match.
python3 -I - "${out}/ironrdp_web_bg.wasm" "${bindgen}" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
version = sys.argv[2].encode()
want = b"\x0cwasm-bindgen" + bytes([len(version)]) + version
if data.count(b"\x0cwasm-bindgen") != 1 or want not in data:
    raise SystemExit(f"wasm-bindgen must be {sys.argv[2]} built by `cargo install --locked`, as CI builds it")
PY
cp "${src}/LICENSE-MIT" "${out}/IRONRDP-LICENSE-MIT"
cp "${src}/LICENSE-APACHE" "${out}/IRONRDP-LICENSE-APACHE"
cp "${work}/crates.txt" "${out}/CRATES.txt"
cp "${work}/licences.txt" "${out}/IRONRDP-CRATES-LICENSES.txt"
cp "${library}" "${out}/RUST-LIBRARY-LICENSES.html"
cp "${work}/built.txt" "${out}/BUILT.txt"
cp "${src}/Cargo.lock" "${out}/Cargo.lock"
cd "${out}"
sha256sum -- * > "${work}/SHA256SUMS"
mv "${work}/SHA256SUMS" "${out}/SHA256SUMS"
cat "${out}/SHA256SUMS"
echo "IronRDP browser client ready: ${out}"
