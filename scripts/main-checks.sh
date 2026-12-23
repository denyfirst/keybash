#!/bin/sh
# Says how main's own CI ended the last time. A pull request is merged on its
# own green checks; main then runs them again, and nobody waits for that run.
# On 22 December 2026 it was red three times in a row before anyone looked.
# Prints a report. Exits 0 when the run passed, 3 when it did not, and 1 when
# there is no answer, which is never read as "passed".
# Needs gh with GH_TOKEN (actions: read) and GH_REPO.
set -eu
last="$(gh run list --workflow ci.yml --branch main --event push --status completed --limit 1 \
  --json conclusion,headSha,url --jq '.[0] // empty | "\(.conclusion) \(.headSha) \(.url)"')" || exit 1
test -n "${last}" || { echo 'no run of CI on main has ended' >&2; exit 1; }
conclusion="${last%% *}"
rest="${last#* }"
echo "The last run of CI on \`main\` ended as **${conclusion}**, at commit ${rest%% *}: ${rest#* }"
if test "${conclusion}" = success; then exit 0; fi
echo
echo 'Find out why before the next change. A test that fails now and then fails for a reason too: do not only run it again.'
exit 3
