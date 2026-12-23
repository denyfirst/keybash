#!/bin/sh
# Tests main-checks.sh against a gh that lists the runs it is given.
# Run from the repository root. Needs jq.
set -eu
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir "${work}/bin"
cat > "${work}/bin/gh" <<'GH'
#!/bin/sh
set -eu
echo "$*" > "${FAKE}/call"
test ! -e "${FAKE}/down" || { echo 'gh: no answer' >&2; exit 4; }
while test "$#" -gt 1 && test "$1" != --jq; do shift; done
jq -r "$2" "${FAKE}/runs.json"
GH
chmod +x "${work}/bin/gh"
export PATH="${work}/bin:${PATH}" FAKE="${work}"
failed=0
# expect NAME STATUS TEXT RUNS: the script's exit and a piece of its report.
expect() {
  printf '%s' "$4" > "${work}/runs.json"
  status=0
  sh scripts/main-checks.sh > "${work}/report" 2> "${work}/stderr" || status=$?
  if test "${status}" -ne "$2" || ! grep -qF -- "$3" "${work}/report" "${work}/stderr"; then
    echo "WRONG: $1: exit ${status}" >&2
    cat "${work}/report" "${work}/stderr" >&2
    failed=1
  fi
}
run() { printf '{"conclusion":"%s","headSha":"abc123","url":"https://github.com/example/repo/actions/runs/7"}' "$1"; }
expect 'a green run' 0 'ended as **success**, at commit abc123: https://github.com/example/repo/actions/runs/7' "[$(run success)]"
for conclusion in failure cancelled timed_out startup_failure skipped action_required; do
  expect "a run that ended as ${conclusion}" 3 "ended as **${conclusion}**, at commit abc123" "[$(run "${conclusion}")]"
done
expect 'only the newest run counts' 3 'ended as **failure**' "[$(run failure),$(run success)]"
expect 'no run at all' 1 'no run of CI on main has ended' '[]'
touch "${work}/down"
expect 'no answer from GitHub' 1 'gh: no answer' "[$(run success)]"
rm "${work}/down"
# A pull request's run, or one still going, is not main's.
for part in '--workflow ci.yml' '--branch main' '--event push' '--status completed'; do
  grep -qF -- "${part}" "${work}/call" || { echo "WRONG: gh is not asked for ${part}" >&2; failed=1; }
done
test "${failed}" -eq 0
echo 'main-checks.sh says how main ended, and never takes no answer for a green run'
