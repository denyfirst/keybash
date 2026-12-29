#!/bin/sh
# Runs every fuzz target of the repository, two million inputs each. The
# targets are found here, never listed by hand: ci.yml named them once, and two
# new ones never ran.
#   fuzz.sh identity    those of internal/identity, the slowest
#   fuzz.sh rest        all the others
#   fuzz.sh list        prints every target and its part, and runs nothing
# CI runs the two parts at the same time.
set -eu
inputs=2000000
targets="$(grep -rE '^func Fuzz[A-Za-z0-9_]+\(' --include='*_test.go' cmd internal web |
  sed -E 's#^(.*)/[^/]+_test\.go:func (Fuzz[A-Za-z0-9_]+)\(.*#\1 \2#' | sort)"
part_of() { case "$1" in internal/identity) echo identity ;; *) echo rest ;; esac; }
wanted="${1-}"
case "$#-${wanted}" in
  1-list)
    echo "${targets}" | while read -r package target; do echo "$(part_of "${package}") ${package} ${target}"; done
    exit 0
    ;;
  1-identity | 1-rest) ;;
  *) echo 'usage: fuzz.sh identity | rest | list' >&2; exit 2 ;;
esac
log="$(mktemp)"
trap 'rm -f "${log}"' EXIT
ran=0
while read -r package target; do
  test "$(part_of "${package}")" = "${wanted}" || continue
  echo "== ${package} ${target}"
  status=0
  # A count of inputs, not a time, avoids Go #75804's cancellation race. Go
  # takes its own -timeout off a target that fuzzes, so this one stops a hang.
  # An input that reaches something new is shortened for up to a minute unless
  # that has a count too: every worker did only that for most of 15 minutes.
  timeout --kill-after=30s 15m go test "./${package}" -run='^$' -fuzz="^${target}\$" -fuzztime="${inputs}x" -fuzzminimizetime=1000x </dev/null >"${log}" 2>&1 || status=$?
  cat "${log}"
  test "${status}" -eq 0 || { echo "${target} failed, or ran for 15 minutes: ${status}" >&2; exit 1; }
  # Go passes a target it does not find, so the inputs are read back.
  fed="$(sed -nE 's/^fuzz: elapsed: .*, execs: ([0-9]+) .*/\1/p' "${log}" | tail -n 1)"
  test "${fed:-0}" -ge "${inputs}" || { echo "${target} ran ${fed:-0} inputs, not ${inputs}" >&2; exit 1; }
  ran=$((ran + 1))
done <<EOF
${targets}
EOF
test "${ran}" -gt 0 || { echo "no fuzz target in ${wanted}" >&2; exit 1; }
echo "${ran} fuzz targets, ${inputs} inputs each"
