#!/bin/sh
# Tests freshness-issue.sh against a gh that only writes down what it is asked.
# Run from the repository root. Needs GNU date and jq.
set -eu
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT
mkdir "${work}/bin"
cat > "${work}/bin/gh" <<'GH'
#!/bin/sh
set -eu
if test "$1 $2" = 'issue list'; then
  case "$*" in *" --author github-actions[bot] "*) ;; *) echo 'asked for the issues of everybody' >&2; exit 1 ;; esac
  while test "$#" -gt 1 && test "$1" != --jq; do shift; done
  jq -r "$2" "${FAKE}/issues.json"
  exit 0
fi
echo "$*" >> "${FAKE}/calls"
while test "$#" -gt 1; do
  if test "$1" = --body-file; then cat "$2" > "${FAKE}/body"; fi
  shift
done
GH
chmod +x "${work}/bin/gh"
export PATH="${work}/bin:${PATH}" FAKE="${work}" RUNNER_TEMP="${work}"
export GITHUB_SERVER_URL=https://github.com GITHUB_REPOSITORY=example/repo GITHUB_RUN_ID=7
echo 'the report' > "${work}/report.md"

# issue AGE_IN_HOURS: the open issues gh lists, "Ours" among others. One of the
# same title is a stranger's, listed first, as the newest is.
bot='"author":{"is_bot":true,"login":"app/github-actions"}'
others='{"number":99,"title":"Ours","createdAt":"2020-01-01T00:00:00Z","author":{"is_bot":false,"login":"app/github-actions"}},{"number":98,"title":"Ours","createdAt":"2020-01-01T00:00:00Z","author":{"is_bot":true,"login":"app/another"}},{"number":4,"title":"Ours, almost","createdAt":"2020-01-01T00:00:00Z",'"${bot}"'}'
issue() {
  created="$(date -u -d "@$(($(date -u +%s) - $1 * 3600))" +%FT%TZ)"
  printf '[%s,{"number":81,"title":"Ours","createdAt":"%s",%s}]\n' "${others}" "${created}" "${bot}" > "${work}/issues.json"
}
# expect NAME STATUS CALL TEXT -- ARGS...: the script's exit, the start of its
# one call to gh and a piece of the body; an empty CALL means it asked nothing.
expect() {
  name="$1" want="$2" call="$3" text="$4"
  shift 5
  rm -f "${work}/calls" "${work}/body"
  status=0
  sh scripts/freshness-issue.sh "$@" 2> "${work}/stderr" || status=$?
  touch "${work}/calls" "${work}/body"
  ok=yes calls="$(wc -l < "${work}/calls")"
  test "${status}" = "${want}" || ok=no
  if test -z "${call}"; then
    test "${calls}" = 0 || ok=no
  else
    test "${calls}" = 1 || ok=no
    grep -q -- "^${call}" "${work}/calls" || ok=no
  fi
  grep -qF -- "${text}" "${work}/body" || test -z "${text}" || ok=no
  if test "${ok}" = no; then
    echo "${name}: exit ${status}, calls and body:" >&2
    cat "${work}/calls" "${work}/body" "${work}/stderr" >&2
    exit 1
  fi
}
none() { printf '[%s]\n' "${others}" > "${work}/issues.json"; }

none
expect 'a first finding opens an issue' 0 'issue create --title Ours ' 'Open for 0 days; act within 14' -- open Ours "${work}/report.md" 14
expect 'its report is in the body' 0 'issue create ' 'the report' -- open Ours "${work}/report.md" 14
expect 'nothing found and nothing open' 0 '' '' -- close Ours
issue 49
expect 'a later finding adds to it' 0 'issue comment 81 ' 'Open for 2 days; act within 14' -- open Ours "${work}/report.md" 14
expect 'nothing found closes it' 0 'issue close 81 ' '' -- close Ours
issue $((14 * 24 + 23))
expect 'the last day of the limit' 0 'issue comment 81 ' 'Open for 14 days; act within 14' -- open Ours "${work}/report.md" 14
issue $((15 * 24 + 1))
expect 'past the limit the report goes out and the run fails' 1 'issue comment 81 ' '**Overdue:** open for 15 days, and the limit is 14.' -- open Ours "${work}/report.md" 14
expect 'an overdue issue still closes' 0 'issue close 81 ' '' -- close Ours
expect 'no limit named' 2 '' '' -- open Ours "${work}/report.md"
expect 'closing with a report' 2 '' '' -- close Ours "${work}/report.md"
expect 'another word' 2 '' '' -- reopen Ours
echo 'freshness issue: opened, added to, overdue and closed as expected'
