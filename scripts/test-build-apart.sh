#!/bin/sh
# What a release build may not do, tried from inside one: a stand-in for
# scripts/build-release.sh asks for more than building, and this looks at what
# scripts/build-apart.sh makes of it. CI runs it before the bytes are compared
# by anybody. Needs systemd and sudo without a password; it leaves nothing.
set -eu
fail() { echo "build apart: $*" >&2; exit 1; }
apart="$(cd "$(dirname -- "$0")" && pwd)/build-apart.sh"
test -f "${apart}" || fail 'there is no build-apart.sh'
tag=v0.0.0-rc1
name="keybash_${tag}_linux_amd64.tar.gz"
work="$(mktemp -d)"
# What the runner is to a build: a process of this account that holds a token.
KEYBASH_LAB_TOKEN=held sleep 900 &
holder=$!
trap 'kill "${holder}" 2> /dev/null || true; rm -rf "${work}"' EXIT
tries=0
until tr '\0' '\n' < "/proc/${holder}/environ" | grep -qx KEYBASH_LAB_TOKEN=held; do
  tries=$((tries + 1))
  test "${tries}" -lt 50 || fail 'this account cannot read its own token'
  sleep 0.1
done

git init -q "${work}/keybash"
cd "${work}/keybash"
mkdir scripts
cp "${apart}" scripts/build-apart.sh
# build LINES: a commit whose build does that, run apart into ../out.
build() {
  rm -rf "${work}/out"
  # shellcheck disable=SC2016 # the build's own words
  { printf 'set -eu\ntag="$1" out="$2" holder=%s\nmkdir -- "${out}"\n' "${holder}"; printf '%s\n' "$1"; } > scripts/build-release.sh
  git add scripts
  git -c user.name=lab -c user.email=lab@example.invalid -c commit.gpgsign=false commit -q --allow-empty -m lab
  sh scripts/build-apart.sh "${tag}" "${work}/out" --no-rdp > "${work}/said" 2>&1
}

# shellcheck disable=SC2016 # as above
build '
may() { if "$@" > /dev/null 2>&1; then echo "a build may: $*" >&2; exit 1; fi; }
may sudo -n true
may test -e "/proc/${holder}"
may cat "/proc/${holder}/environ"
may kill -0 "${holder}"
may ls /home
may touch /usr/keybash-lab
may touch /etc/keybash-lab
test "$(id -u)" != 0
env | grep -i token && exit 1
setsid sleep 617 < /dev/null > /dev/null 2>&1 &
echo programs > "${out}/keybash_${tag}_linux_amd64.tar.gz"
echo more > "${out}/more"' || { cat "${work}/said" >&2; fail 'an ordinary build was stopped, or may do more than build'; }
test "$(ls "${work}/out")" = "${name}" && test "$(cat "${work}/out/${name}")" = programs || fail 'what came back is not what was asked for'
test ! -e /usr/keybash-lab && test ! -e /etc/keybash-lab || fail 'a build wrote outside'
if pgrep -fx 'sleep 617' > /dev/null; then fail 'a process outlived the build'; fi

# refused WHY LINES: a build that gives no archive ends the release.
refused() {
  if build "$2"; then fail "taken: $1"; fi
  grep -q '^release build refused: ' "${work}/said" || { cat "${work}/said" >&2; fail "it does not say why: $1"; }
}
# shellcheck disable=SC2016 # as above
refused 'a link in place of the archive' 'ln -s /etc/passwd "${out}/keybash_${tag}_linux_amd64.tar.gz"'
# shellcheck disable=SC2016 # as above
refused 'an empty archive' ': > "${out}/keybash_${tag}_linux_amd64.tar.gz"'
refused 'nothing' ':'
# shellcheck disable=SC2016 # as above
refused 'a build that failed at its end' 'echo programs > "${out}/keybash_${tag}_linux_amd64.tar.gz"; exit 3'
# shellcheck disable=SC2016 # as above
refused 'archives that could not all be read' 'echo programs > "${out}/keybash_${tag}_linux_amd64.tar.gz"; mkdir "${out}/closed"; chmod 0 "${out}/closed"'
# shellcheck disable=SC2016 # as above
build 'echo programs > "${out}/keybash_${tag}_linux_amd64.tar.gz"' || fail 'a build that only builds was stopped'
echo changed >> scripts/build-release.sh
if sh scripts/build-apart.sh "${tag}" "${work}/other" --no-rdp > "${work}/said" 2>&1; then fail 'taken: a checkout with changes'; fi
test -z "$(systemctl list-units --all --plain --no-legend 'keybash-build-*')" || fail 'a unit is left'
test -z "$(sudo -n find /var/lib /var/lib/private -maxdepth 1 -name 'keybash-build-*')" || fail 'a folder is left'
echo 'A build apart: no rights, no process but its own, nothing left, and only the archives come back.'
