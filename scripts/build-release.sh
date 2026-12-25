#!/bin/sh
# The one copy of the release build (ADR 0013). build-release.yml runs it on a
# runner from the maintainer's signed tag; the maintainer runs it again, on
# Linux for the RDP runtime and through release.ps1 for the programs, and signs
# only the same bytes; reproduce.yml runs it once more after the release is
# published.
#   build-release.sh TAG NEW_OUT            the programs and the RDP runtime
#   build-release.sh TAG NEW_OUT --no-rdp   the programs alone: what a Windows
#                                           computer can rebuild
# With RDP it needs Ubuntu's or Debian's tools (curl, dpkg-deb, python3) and
# rustup with the Rust build-rdp-proxy.sh names; Go alone otherwise.
# It writes keybash_TAG_linux_amd64.tar.gz and, with RDP,
# keybash-rdp-runtime_TAG_linux_amd64.tar.gz into NEW_OUT. Both unpack into
# the same directory, a stage install.sh and upgrade.sh take as it is.
set -eu
usage() { echo 'usage: build-release.sh TAG NEW_OUT [--no-rdp]' >&2; exit 1; }
refuse() { echo "release build refused: $*" >&2; exit 1; }
test "$#" -ge 2 && test "$#" -le 3 || usage
tag="$1"
out="$2"
rdp=yes
if test "$#" = 3; then test "$3" = --no-rdp || usage; rdp=no; fi
# Its characters first: grep reads line by line, and would take a name with a
# line break in it for its first line.
case "${tag}" in '' | *[!A-Za-z0-9.-]*) refuse 'the tag is not a release or dry-run name' ;; esac
printf '%s\n' "${tag}" | grep -Eqx 'v[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}(-rc[0-9]{1,4})?' || refuse 'the tag is not a release or dry-run name'
grep -qx 'module github.com/denyfirst/keybash' go.mod 2>/dev/null || refuse 'run from the keybash repository root'
test ! -e "${out}" || refuse "${out} exists; choose a new directory"
# Local changes would build other bytes than the commit names, and so would a
# file added where the build looks.
test -z "$(git status --porcelain --untracked-files=no)" || refuse 'the checkout has changes'
test -z "$(git status --porcelain --untracked-files=all -- cmd internal web rdp-proxy scripts docs/third-party)" ||
  refuse 'the checkout has files its commit does not'
commit="$(git rev-parse HEAD)"
when="$(git log -1 --format=%ct HEAD)"

# Exactly the toolchain go.mod names, whatever Go is installed, and only the
# modules go.mod and go.sum name. Nothing this machine sets for Go has a say,
# in the environment, in `go env -w`'s file or in a go.work above this folder:
# it would change the bytes, and look like a release that was tampered with
# (ADR 0030).
toolchain="go$(sed -n 's/^go \([0-9.]*\)$/\1/p' go.mod)"
test "${toolchain}" != go || refuse 'go.mod names no Go version'
# The target is set on each build alone: the packer runs here, on this machine.
export GOTOOLCHAIN="${toolchain}" GOFLAGS=-mod=readonly CGO_ENABLED=0
export GOENV=off GOWORK=off GOEXPERIMENT='' GOFIPS140=off GOAMD64=v1
unset GOOS GOARCH GOROOT GODEBUG GOCACHEPROG
# Nor may it switch off the public record a downloaded toolchain or module is
# checked against. Where they are fetched from, GOPROXY, stays the machine's.
unset GOSUMDB GONOSUMDB GONOPROXY GOPRIVATE GOINSECURE
test "$(go env GOVERSION)" = "${toolchain}" || refuse "Go ${toolchain} is not the one building"
go mod verify >/dev/null

mkdir -p -- "${out}"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
name="keybash_${tag}_linux_amd64"
stage="${work}/programs/${name}"
mkdir -p "${stage}/bin" "${stage}/scripts"
stamp="-X github.com/denyfirst/keybash/internal/version.name=${tag} -X github.com/denyfirst/keybash/internal/version.commit=${commit} -X github.com/denyfirst/keybash/internal/version.stamp=${when}"
for program in keybash keybash-ssh-manager keybash-ssh-worker keybash-service-check keybash-service-plan keybash-test-tls \
  keybash-rdp-manager keybash-rdp-worker keybash-rdp-inventory; do
  GOOS=linux GOARCH=amd64 go build -trimpath -buildvcs=false -ldflags "-s -w ${stamp}" -o "${stage}/bin/${program}" "./cmd/${program}"
done
for script in install.sh upgrade.sh uninstall.sh; do
  cp "scripts/${script}" "${stage}/scripts/${script}"
done
# Keybash's licence, and the list of the work its programs contain with every
# licence text it names; a release never goes out without one of them.
cp LICENSE "${stage}/LICENSE"
mkdir "${stage}/licences"
cp docs/third-party/* web/vendor/*-LICENSE.txt web/vendor/ironrdp/*LICENSE* "${stage}/licences/"
texts="$(sed -n 's/^| .* | .* | \(`.*`\) |$/\1/p' docs/third-party/README.md | tr -d '`,')"
test -n "${texts}" || refuse 'the list of licences names no text'
for text in ${texts}; do
  test -s "${stage}/licences/${text}" || refuse "the licence text ${text} is missing"
done
printf '%s\n' "${commit}" > "${stage}/source-revision"
go run ./cmd/keybash-release-pack -root "${work}/programs" -top "${name}" -time "${when}" -out "${out}/${name}.tar.gz"

if test "${rdp}" = yes; then
  test "$(uname -sm)" = 'Linux x86_64' || refuse 'the RDP runtime builds on Linux x86-64 only; use --no-rdp'
  # The archive is named for the runtime, but its directory is the programs':
  # both unpack into one stage.
  mkdir -p "${work}/runtime/${name}"
  sh scripts/build-rdp-proxy.sh "${work}/proxy"
  python3 scripts/build-rdp-runtime.py --proxy "${work}/proxy/keybash-rdp-proxy" --output "${work}/runtime/${name}/runtime"
  # Keybash's proxy is the only program in it; the rest are empty places for
  # the server's own files. Another's file would need its licence and source.
  test "$(cd "${work}/runtime/${name}/runtime" && find . -type f ! -size 11c)" = ./opt/keybash-rdp/bin/keybash-rdp-proxy ||
    refuse 'the RDP runtime holds a file that is not Keybash'"'"'s'
  # This archive can be downloaded alone, so it carries its own licences.
  mkdir -p "${work}/runtime/${name}/licences/rdp-runtime"
  cp LICENSE "${work}/runtime/${name}/LICENSE"
  cp "${work}/proxy/RDP-PROXY-CRATES-LICENSES.txt" "${work}/proxy/RUST-LIBRARY-LICENSES.html" "${work}/runtime/${name}/licences/rdp-runtime/"
  go run ./cmd/keybash-release-pack -root "${work}/runtime" -top "${name}" -time "${when}" -out "${out}/keybash-rdp-runtime_${tag}_linux_amd64.tar.gz"
fi
echo "Release ${tag} built in ${out}, from ${commit}:"
(cd "${out}" && sha256sum --text -- *)
