#!/bin/sh
# Runs scripts/build-release.sh as an account that can do nothing but build
# (ADR 0030). A release compiles other people's code: the crates' build scripts
# and macros run while it is made. As the runner's own account, which may use
# sudo, they could read the job's token out of the runner's memory, and with it
# write to the repository.
#   build-apart.sh TAG NEW_OUT [--no-rdp]
# systemd makes the account for this one build. It has no rights, sees no
# process but its own, and nothing it starts is left once the build is over. It
# gets the commit that is checked out and gives back the archives, both through
# a pipe: it is never given a folder of the caller's to write in.
# Needs systemd, sudo without a password, and what build-release.sh needs.
set -eu
usage() { echo 'usage: build-apart.sh TAG NEW_OUT [--no-rdp]' >&2; exit 1; }
refuse() { echo "release build refused: $*" >&2; exit 1; }
test "$#" -ge 2 && test "$#" -le 3 || usage
tag="$1"
out="$2"
if test "$#" = 3; then test "$3" = --no-rdp || usage; fi
case "${tag}" in '' | -* | *[!A-Za-z0-9.-]*) refuse 'the tag is not a release or dry-run name' ;; esac
test ! -e "${out}" && test ! -L "${out}" || refuse "${out} exists; choose a new directory"
test -z "$(git status --porcelain --untracked-files=no)" || refuse 'the checkout has changes'

unit="keybash-build-$$"
work="$(mktemp -d)"
trap 'rm -rf "${work}"; sudo -n rm -rf -- "/var/lib/private/${unit}" "/var/lib/${unit}"' EXIT
# The commit alone: no other branch, no setting and no file beside it.
git clone -q --no-local --no-tags --depth 1 "file://$(pwd)" "${work}/keybash"
test "$(git -C "${work}/keybash" rev-parse HEAD)" = "$(git rev-parse HEAD)" || refuse 'the copy is another commit'
tar -cf "${work}/source.tar" -C "${work}" keybash

# Rust is the caller's, to read. The rest of /home does not exist in there.
rustup="${RUSTUP_HOME:-${HOME}/.rustup}"
cargo="${CARGO_HOME:-${HOME}/.cargo}/bin"
rust=''
if test "$#" = 2; then
  test -d "${rustup}" && test -d "${cargo}" || refuse 'there is no rustup'
  rust="--property=BindReadOnlyPaths=${rustup}:/srv/rustup ${cargo}:/srv/cargo"
fi

# Words for the shell inside: it says what it could do beside building, and
# builds only where that is nothing.
inside='set -eu
  refuse() { echo "release build refused: $*" >&2; exit 1; }
  test "$(id -u)" != 0 || refuse "the build runs as root"
  if sudo -n true 2> /dev/null; then refuse "the build may use sudo"; fi
  for process in /proc/[0-9]*; do
    test ! -e "${process}" || test "$(stat -c %u "${process}")" = "$(id -u)" || refuse "the build sees a process of another account"
  done
  cd "${STATE_DIRECTORY}"
  export HOME="${STATE_DIRECTORY}"
  tar -xf -
  cd keybash
  sh scripts/build-release.sh "$@" >&2
  tar -cf - -C "$2" .'

# shellcheck disable=SC2086 # one property, or none
sudo -n systemd-run --quiet --pipe --wait --collect --unit="${unit}" \
  --property=DynamicUser=yes --property=StateDirectory="${unit}" --property=StateDirectoryMode=0700 --property=TemporaryFileSystem=/srv:ro \
  --property=ProtectProc=invisible --property=ProcSubset=pid --property=ProtectHome=yes --property=PrivateDevices=yes \
  --property=PrivateIPC=yes --property=ProtectKernelTunables=yes --property=ProtectControlGroups=yes \
  --property=CapabilityBoundingSet= --property=RestrictNamespaces=yes --property=LockPersonality=yes \
  --property=IPAddressDeny=link-local --property=KillMode=control-group ${rust:+"${rust}"} \
  --setenv=PATH="/srv/cargo:${PATH}" --setenv=RUSTUP_HOME=/srv/rustup \
  -- /bin/sh -c "${inside}" sh "${tag}" ../out ${3:+"$3"} < "${work}/source.tar" > "${work}/out.tar" ||
  refuse 'the build did not end well'

# What comes back is read by name, each file's bytes alone: no link, no path
# and no mode of the build's.
mkdir -- "${out}"
for name in "keybash_${tag}_linux_amd64.tar.gz" ${rust:+"keybash-rdp-runtime_${tag}_linux_amd64.tar.gz"}; do
  tar -xOf "${work}/out.tar" "./${name}" > "${out}/${name}" && test -s "${out}/${name}" || refuse "the build gave no ${name}"
done
echo "Release ${tag} built apart in ${out}, from $(git rev-parse HEAD):"
(cd "${out}" && sha256sum --text -- *)
