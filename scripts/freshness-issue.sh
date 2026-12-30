#!/bin/sh
# Keep the one issue a scheduled freshness job owns: open it, or add the new
# report to it while it stays open; close it once a run finds nothing.
#   freshness-issue.sh open TITLE REPORT_FILE DAYS
#   freshness-issue.sh close TITLE
# DAYS is how long the issue may stay open (docs/STAYING-CURRENT.md). Past it
# the report still goes out, and the script fails, so the run turns red.
# Needs gh with GH_TOKEN (issues: write) and GH_REPO. Titles are fixed by the
# workflow; the report is written by Keybash's own checks. Anybody can open an
# issue with the same title, so only one the workflows opened is this job's.
set -eu
usage() { echo 'usage: freshness-issue.sh open TITLE REPORT_FILE DAYS | close TITLE' >&2; exit 2; }
case "$#-${1-}" in 4-open | 2-close) ;; *) usage ;; esac
action="$1"
title="$2"
run="${GITHUB_SERVER_URL}/${GITHUB_REPOSITORY}/actions/runs/${GITHUB_RUN_ID}"
found="$(gh issue list --state open --limit 100 --author 'github-actions[bot]' --json number,title,createdAt,author \
  --jq "map(select(.title == \"${title}\" and .author.is_bot and .author.login == \"app/github-actions\")) | .[0] // empty | \"\\(.number) \\(.createdAt)\"")"
number="${found%% *}"
case "${action}" in
  open)
    limit="$4"
    age=0
    if test -n "${number}"; then
      created="$(date -u -d "${found#* }" +%s)"
      age=$((($(date -u +%s) - created) / 86400))
    fi
    overdue=no
    if test "${age}" -gt "${limit}"; then overdue=yes; fi
    body="${RUNNER_TEMP}/keybash-issue.md"
    {
      printf 'Found by the scheduled run %s on %s.\n' "${run}" "$(date -u +%F)"
      if test "${overdue}" = yes; then
        printf '**Overdue:** open for %s days, and the limit is %s.\n\n' "${age}" "${limit}"
      else
        printf 'Open for %s days; act within %s (docs/STAYING-CURRENT.md).\n\n' "${age}" "${limit}"
      fi
      head -c 60000 "$3"
    } > "${body}"
    if test -n "${number}"; then
      gh issue comment "${number}" --body-file "${body}"
    else
      gh issue create --title "${title}" --body-file "${body}"
    fi
    if test "${overdue}" = yes; then
      echo "\"${title}\" has been open for ${age} days; the limit is ${limit}" >&2
      exit 1
    fi
    ;;
  close)
    if test -n "${number}"; then
      gh issue close "${number}" --comment "The scheduled run ${run} on $(date -u +%F) found nothing."
    fi
    ;;
esac
