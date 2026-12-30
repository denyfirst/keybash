#!/bin/sh
# Upgrades an installed Keybash to the programs of a stage made by
# scripts/build-stage.sh. Run as root:  upgrade.sh --stage=/abs/stage
#
# It keeps everything install.sh chose. The IDs, limits, listener, networks
# and server name are read back from the installed gateway unit and accepted
# only if the installed service plan, given them, writes every installed unit
# again byte for byte, so a unit edited by hand is refused. The catalog, TLS
# pair, keys and data stay where they are. Every check runs before the first
# change: the new programs must accept this host's catalog and TLS pair and
# write a plan from the same settings with the new workers' digests.
#
# The gateway may reach only its target networks; the kernel denies every
# other address to its unit. They are kept too, --target-networks=NETS names
# others, and an install from before that boundary gets one host network per
# catalog server, so it reaches what it reached before and nothing more.
# --cpu-percent, --memory-mib and --tasks replace the aggregate limits the
# same way; the new plan checks their range before anything changes.
#
# It goes on to a later release, or the same one again. An older one it refuses
# without --back, since that brings back every fault mended since.
#
# The update checker's socket and service (ADR 0013) and the alert sender's
# (ADR 0024) are kept like every unit; an install from before either gets
# it, and if that upgrade fails it is left without it again. They add no
# account: systemd makes one per run.
#
# The work is done in a systemd unit of its own, keybash-upgrade. A terminal
# that closes does not cut it off, not even one opened through this Keybash.
#
# The old programs, units, RDP runtime and database are copied to
# /var/backups/keybash/<time>, and the new programs, runtime and units are
# written beside the old ones, all while Keybash still runs: a full disk stops
# the upgrade there. The services stop, which ends open sessions, for the
# database's copy and for renames alone: X becomes X.old and X.new becomes X.
# If the new version does not come up, or no session can start with it, the
# renames are taken back, the database is put back and the old version starts.
# If the machine goes down in the middle, the next run takes back what is half
# done, starts the old version, and then upgrades. A new version that was whole
# in its place stays: it may have run since. Then the next run says where the
# version before it is. See docs/INSTALL.md.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

refuse() { printf 'upgrade refused: %s\n' "$1" >&2; exit 1; }
fail() { printf 'upgrade failed: %s\n' "$1" >&2; exit 1; }

# --- Host -------------------------------------------------------------------
test "$(id -u)" = 0 || refuse 'run as root'
test "$(uname -sm)" = 'Linux x86_64' || refuse 'Linux x86-64 only'
test "$(cat /proc/1/comm)" = systemd || refuse 'systemd must be PID 1'
for tool in systemctl systemd-run systemd-analyze sha256sum install find ss cmp date setpriv timeout; do
  command -v "${tool}" >/dev/null 2>&1 || refuse "missing ${tool}"
done

# --- A unit of its own --------------------------------------------------------
# Started by hand, this copies itself aside, has systemd run the copy, and
# waits to show what it said. What follows runs in the copy.
state() { systemctl show -p ActiveState --value keybash-upgrade.service; }
case "$0" in
  /run/keybash-upgrade.??????/upgrade.sh) work="${0%/upgrade.sh}" ;;
  *)
    test -f "$0" || refuse 'run it as a file: sh upgrade.sh --stage=/abs/stage'
    test "$(state)" = inactive || refuse 'another upgrade is running (journalctl -u keybash-upgrade)'
    work="$(mktemp -d /run/keybash-upgrade.XXXXXX)"
    cat -- "$0" > "${work}/upgrade.sh"
    test "$#" = 0 || printf '%s\n' "$@" > "${work}/options"
    left_alone() {
      printf '%s\n' 'The upgrade goes on without this terminal. How it ended: journalctl -u keybash-upgrade' >&2
      exit 130
    }
    printf '%s\n' 'Upgrading. If this terminal closes, the upgrade goes on; then see: journalctl -u keybash-upgrade'
    systemd-run --quiet --collect --unit=keybash-upgrade --service-type=exec --description='Keybash upgrade' \
      /bin/sh "${work}/upgrade.sh" || { rm -rf -- "${work}"; refuse 'systemd did not start it (is another upgrade running?)'; }
    trap left_alone HUP INT TERM
    while test ! -e "${work}/status"; do
      case "$(state)" in inactive | failed) break ;; esac
      sleep 0.2
    done
    status=1
    if test -e "${work}/status"; then
      cat -- "${work}/out"
      cat -- "${work}/err" >&2
      status="$(cat -- "${work}/status")"
    else
      printf '%s\n' 'upgrade failed: it was cut off. Run the same line again: it first takes back what is half done.' >&2
    fi
    rm -rf -- "${work}"
    exit "${status}"
    ;;
esac

libexec=/usr/local/libexec/keybash
runtime=/usr/local/lib/keybash/rdp
systemd=/etc/systemd/system
database=/var/lib/keybash/custody.db
backups=/var/backups/keybash
needrestart=/etc/needrestart/conf.d

# Everything an upgrade replaces. While it does, X.new is what comes and X.old
# what was there, empty when there was nothing.
places="${libexec} ${runtime} ${needrestart}/keybash.conf"
for unit in keybash.slice keybash-gateway.service keybash-ssh-manager.service keybash-rdp-manager.service \
  keybash-updates.socket keybash-updates.service keybash-alerts.socket keybash-alerts.service; do
  places="${places} ${systemd}/${unit}"
done
beside() {
  for path in ${places}; do test ! -e "${path}.$1" || return 0; done
  return 1
}
drop() {
  dropped=0
  for path in ${places}; do rm -rf -- "${path}.$1" || dropped=1; done
  return "${dropped}"
}
swap() {
  for path in ${places}; do
    test -e "${path}.new" || continue
    if test -e "${path}"; then mv -T -- "${path}" "${path}.old"; else : > "${path}.old"; fi
    mv -T -- "${path}.new" "${path}"
  done
}
# Takes a swap back, whole or cut off anywhere, also in here: as long as one
# X.old is left there is an X.new too.
unswap() {
  for path in ${places}; do
    test -e "${path}.old" || continue
    if test -e "${path}"; then mv -T -- "${path}" "${path}.new" || return 1; fi
    if test -f "${path}.old" && test ! -s "${path}.old"; then
      rm -f -- "${path}.old" || return 1
    else
      mv -T -- "${path}.old" "${path}" || return 1
    fi
  done
}

# On the disk, so that a machine that goes down leaves it as it is told here.
settled() {
  for path in "${libexec%/*}" "${systemd}" "${database%/*}" "${backups}"; do test ! -d "${path}" || sync -f -- "${path}"; done
}

phase=checks backup='' enabled='' enabled_before='' added_sockets='' listen='' rdp=no
as_gateway() { setpriv --reuid=keybash-gateway --regid=keybash-gateway --clear-groups --reset-env -- "$@"; }
# The gateway has opened its port, however long its database takes, and every
# unit runs. One that has ended opens none.
ready() {
  attempt=0
  until ss -Hltn "sport = :${listen##*:}" | grep -q .; do
    systemctl is-active --quiet keybash-gateway.service || return 1
    attempt=$((attempt + 1))
    test "${attempt}" -lt 120 || return 1
    sleep 0.5
  done
  # shellcheck disable=SC2086 # enabled holds fixed unit names
  for unit in ${enabled}; do systemctl is-active --quiet "${unit}" || return 1; done
}
# The database as it was before the new version ran, which may have written to
# it. The gateway's own account writes it, in the gateway's own folder: root
# follows no name there. A new file takes the old one's place in one step; one
# that could not be written whole gives its room back.
database_back() {
  # shellcheck disable=SC2016 # the inner shell expands them
  as_gateway /bin/sh -c 'set -eu; umask 077; rm -rf -- "$1.back"; set -C
    { cat > "$1.back" && mv -fT -- "$1.back" "$1"; } || { rm -rf -- "$1.back"; exit 1; }' \
    sh "${database}" < "${backup}/custody.db" && cmp -s "${backup}/custody.db" "${database}"
}
# Puts the previous version back and starts it. Each step is checked here,
# since a failing command in a condition does not stop the script.
back() {
  # shellcheck disable=SC2086
  systemctl stop ${enabled} 2>/dev/null
  # An install that had no update checker or alert sender has none again.
  for socket in ${added_sockets}; do
    systemctl disable "${socket}" 2>/dev/null
    systemctl stop "${socket}" "${socket%.socket}.service" 2>/dev/null
  done
  enabled="${enabled_before}"
  # The database first: cut off between the two, a version finds one that it
  # can read. Only a new version that ran can have written to it.
  if test "${phase}" = started; then database_back || phase=database; fi
  unswap || return 1
  settled
  systemctl daemon-reload || return 1
  test "${phase}" != database || return 1
  # shellcheck disable=SC2086
  systemctl reset-failed ${enabled} 2>/dev/null
  # shellcheck disable=SC2086
  systemctl start ${enabled} || return 1
  ready
}
finish() {
  status=$?
  trap '' HUP INT TERM
  trap - EXIT
  set +e
  if test "${status}" != 0; then
    case "${phase}" in
      checks) ;;
      prepare)
        rm -rf -- "${backup}.part"
        printf '%s\n' 'Nothing was replaced; the running version is unchanged.' >&2
        ;;
      stopped)
        rm -rf -- "${backup}.part"
        if back; then
          printf '%s\n' 'The previous version is back and running; nothing was replaced.' >&2
        else
          printf '%s\n' 'Nothing was replaced, but Keybash did not start again. Inspect:' \
            '  journalctl -u keybash-gateway -u keybash-ssh-manager' >&2
        fi
        ;;
      *)
        if back; then
          printf '%s\n' "The previous version is back and running. Its copies stay in ${backup}." >&2
        elif test "${phase}" = database; then
          printf '%s\n' 'The previous programs are back, but the database could not be put back, so Keybash is stopped.' \
            'Make room on the disk if it is full, then:' \
            "  install -o keybash-gateway -g keybash-gateway -m 0600 ${backup}/custody.db ${database}" \
            '  systemctl start keybash-gateway' >&2
        else
          printf '%s\n' 'The previous version was put back but does not run, or could not be put back whole.' \
            'Inspect: journalctl -u keybash-gateway -u keybash-ssh-manager' \
            'Run the same line again once the cause is gone: it first takes back what is half done.' \
            "The previous programs, units and runtime are also in ${backup}." >&2
        fi
        ;;
    esac
  fi
  beside old || drop new
  rm -rf -- "${work}/installed" "${work}/plan" "${work}/certificate.pem"
  cat -- "${work}/out" "${work}/err" >&3
  printf '%s\n' "${status}" > "${work}/status.part"
  mv -- "${work}/status.part" "${work}/status"
  exit "${status}"
}
exec 3>&1 > "${work}/out" 2> "${work}/err"
trap finish EXIT
# Told once is enough: a second signal must not cut off the way back.
trap 'trap "" HUP INT TERM; exit 129' HUP
trap 'trap "" HUP INT TERM; exit 130' INT
trap 'trap "" HUP INT TERM; exit 143' TERM

stage='' networks='' cpu=keep memory=keep tasks=keep older=no
if test -e "${work}/options"; then
  while IFS= read -r argument; do
    case "${argument}" in
      --stage=*) stage="${argument#*=}" ;;
      --target-networks=*) networks="${argument#*=}" ;;
      --cpu-percent=*) cpu="${argument#*=}" ;;
      --memory-mib=*) memory="${argument#*=}" ;;
      --tasks=*) tasks="${argument#*=}" ;;
      --back) older=yes ;;
      *) refuse "unknown option ${argument} (options take the --name=value form)" ;;
    esac
  done < "${work}/options"
fi
# A limit named here replaces the installed one; the new service plan checks
# its range. Unnamed limits are kept.
for value in "${cpu}" "${memory}" "${tasks}"; do
  case "${value}" in keep) continue ;; '' | *[!0-9]* | 0*) refuse 'limits are positive integers' ;; esac
  test "${#value}" -le 9 || refuse 'limit out of range'
done

# --- What an upgrade that was cut off left --------------------------------------
# A copy that was not finished: nothing else would remove it, and it may hold
# the database. This unit is the only upgrade there is.
rm -rf -- "${backups}"/????????T??????Z.part
cut=no
if beside old || beside new; then
  cut=yes
  # Both are there only in the middle of the renames. The new version has not
  # run then. Without the one or the other, the installed files are whole.
  if beside old && beside new; then
    unswap || fail 'an upgrade was cut off, and what it had replaced could not be put back'
    printf '%s\n' 'An upgrade that was cut off has been taken back.'
  else
    before=''
    if beside old; then
      before="$(find "${backups}" -mindepth 1 -maxdepth 1 -type d -name '????????T??????Z' 2>/dev/null | sort | tail -n 1)"
    fi
    test -z "${before}" || printf '%s\n' 'The last upgrade had put its new version in place when it was cut off, so that one stays.' \
      "If it does not run, the version before it is in ${before} (docs/INSTALL.md)."
    # What it replaced is whole. The sockets it added are enabled after that.
    for socket in keybash-updates.socket keybash-alerts.socket; do
      if test -e "${systemd}/${socket}.old" && test ! -s "${systemd}/${socket}.old"; then
        systemctl enable --quiet "${socket}"
      fi
    done
  fi
  drop old
  drop new
  settled
  systemctl daemon-reload
fi

# --- The installed Keybash ----------------------------------------------------
test -d "${libexec}" && test ! -L "${libexec}" || refuse 'Keybash is not installed here (install.sh installs it)'
if test -e "${systemd}/keybash-rdp-manager.service" || test -L "${systemd}/keybash-rdp-manager.service"; then rdp=yes; fi
programs='keybash keybash-ssh-manager keybash-ssh-worker keybash-service-check keybash-service-plan'
units='keybash.slice keybash-gateway.service keybash-ssh-manager.service'
enabled='keybash-ssh-manager.service'
if test "${rdp}" = yes; then
  programs="${programs} keybash-rdp-manager keybash-rdp-worker keybash-rdp-inventory"
  units="${units} keybash-rdp-manager.service"
  enabled="${enabled} keybash-rdp-manager.service"
  test -d "${runtime}" && test ! -L "${runtime}" || refuse "${runtime} is missing"
fi
# The update checker (ADR 0013) and the alert sender (ADR 0024) came after
# the first installs. An install with one keeps it, checked like every unit;
# one without it gets it. Each is a socket and a service, never one alone.
added='' add_sockets=''
for pair in keybash-updates:'the update checker' keybash-alerts:'the alert sender'; do
  found=''
  for unit in "${pair%%:*}.socket" "${pair%%:*}.service"; do
    if test -e "${systemd}/${unit}" || test -L "${systemd}/${unit}"; then found="${found}x"; fi
  done
  case "${found}" in
    xx)
      units="${units} ${pair%%:*}.socket ${pair%%:*}.service"
      enabled="${enabled} ${pair%%:*}.socket"
      ;;
    '')
      added="${added} ${pair%%:*}.socket ${pair%%:*}.service"
      add_sockets="${add_sockets} ${pair%%:*}.socket"
      ;;
    *) refuse "only one of ${pair#*:}'s two units is installed (remove it by hand, then upgrade again)" ;;
  esac
done
enabled="${enabled} keybash-gateway.service"
enabled_before="${enabled}"
# The whole directory is replaced, so it may hold nothing else.
set --
for program in ${programs}; do
  test -f "${libexec}/${program}" && test ! -L "${libexec}/${program}" || refuse "${libexec}/${program} is missing"
  set -- "$@" ! -name "${program}"
done
extra="$(find "${libexec}" -mindepth 1 -maxdepth 1 "$@" -print -quit)"
test -z "${extra}" || refuse "${extra} is not Keybash's; move it elsewhere"
for unit in ${units}; do
  test -f "${systemd}/${unit}" && test ! -L "${systemd}/${unit}" || refuse "${systemd}/${unit} is missing"
done
for file in /etc/sysusers.d/keybash.conf /etc/keybash/targets.json /etc/keybash/tls/cert.pem /etc/keybash/tls/key.pem \
  /etc/keybash/keys/instance.key "${database}"; do
  test -f "${file}" && test ! -L "${file}" || refuse "${file} is missing"
done

# An upgrade that was cut off may have left Keybash stopped.
# shellcheck disable=SC2086
if test "${cut}" = yes; then systemctl start ${enabled} || true; fi

# --- Stage ------------------------------------------------------------------
case "${stage}" in /*) ;; *) refuse '--stage must be an absolute path' ;; esac
test -d "${stage}/bin" && test ! -L "${stage}" && test ! -L "${stage}/bin" || refuse 'stage has no bin directory'
staged_rdp=no
if test -e "${stage}/runtime" || test -L "${stage}/runtime"; then staged_rdp=yes; fi
test "${staged_rdp}" = "${rdp}" || refuse 'the stage and this installation differ in RDP; an upgrade keeps the mode (reinstall to change it)'
if test "${rdp}" = yes; then
  test -d "${stage}/runtime" && test ! -L "${stage}/runtime" || refuse 'stage runtime is not a directory'
  test -z "$(find "${stage}/runtime" -type l -print -quit)" || refuse 'stage runtime contains a symlink'
  test -z "$(find "${stage}/runtime" -type f -links +1 -print -quit)" || refuse 'stage runtime contains a hard link'
fi
for program in ${programs}; do
  test -f "${stage}/bin/${program}" && test ! -L "${stage}/bin/${program}" && test -x "${stage}/bin/${program}" ||
    refuse "stage lacks ${program}"
done

# The release a program says it is, or nothing for a build from source. A dry
# run of a release comes before it: "~" sorts so.
release_of() {
  "$1" version 2>/dev/null |
    sed -n 's/^keybash \(v[0-9]\{1,4\}\.[0-9]\{1,4\}\.[0-9]\{1,4\}\)\(-\(rc[0-9]\{1,4\}\)\)\{0,1\}[ ,].*$/\1~\3/p' | sed 's/~$//'
}
installed="$(release_of "${libexec}/keybash")"
staged="$(release_of "${stage}/bin/keybash")"
if test "${older}" = no && test -n "${installed}" && test -n "${staged}" && test "${installed}" != "${staged}" &&
  test "$(printf '%s\n%s\n' "${installed}" "${staged}" | sort -V | head -n 1)" = "${staged}"; then
  refuse "this stage is $(printf '%s' "${staged}" | tr '~' '-'), older than the installed $(printf '%s' "${installed}" | tr '~' '-'): it brings back every fault mended since. To go back all the same, add --back"
fi
# The kernel's network boundary is tried before anything is stopped: each unit
# tries it as it starts, and does not start without it.
held="$(systemd-run --quiet --wait --collect --pipe --property=IPAddressDeny=any \
  "${stage}/bin/keybash-service-check" --role=network 2>&1 </dev/null)" ||
  refuse "no service on this host could be kept to its networks. ${held}"

# --- The settings install.sh chose -------------------------------------------
# The plan wrote them into the gateway unit: integers and digests on the start
# check's line, the listener and its exposure on the start line. Each word must
# be one of the plan's own; the plan check below proves they are exactly its.
set -f
pre="$(sed -n 's|^ExecStartPre=/usr/local/libexec/keybash/keybash-service-check --role=gateway ||p' "${systemd}/keybash-gateway.service")"
start="$(sed -n 's|^ExecStart=/usr/local/libexec/keybash/keybash serve-[a-z]*-lab ||p' "${systemd}/keybash-gateway.service")"
test -n "${pre}" && test -n "${start}" && test "$(printf '%s\n' "${pre}" | wc -l)" = 1 && test "$(printf '%s\n' "${start}" | wc -l)" = 1 ||
  refuse 'the gateway unit is not one install.sh wrote'
kept='' exposure='' listen='' old_networks='' old_worker='' old_rdp_worker='' old_runtime=''
for word in ${pre}; do
  case "${word}" in
    --worker-digest=*) old_worker="${word#*=}" ;;
    --rdp-worker-digest=*) old_rdp_worker="${word#*=}" ;;
    --rdp-runtime-digest=*) old_runtime="${word#*=}" ;;
    --gateway-uid=* | --gateway-gid=* | --worker-uid=* | --worker-gid=* | --cpu-percent=* | --memory-mib=* | --tasks=*)
      case "${word#*=}" in '' | *[!0-9]*) refuse "unexpected setting in the gateway unit: ${word}" ;; esac
      kept="${kept} ${word}"
      ;;
    *) refuse "unexpected setting in the gateway unit: ${word}" ;;
  esac
done
for word in ${start}; do
  case "${word}" in
    --listen=* | --allow-from=* | --server-name=* | --browser-port=* | --gate=*)
      printf '%s\n' "${word#*=}" | grep -Eqx '[][A-Za-z0-9.:,/_-]{1,255}' || refuse "unexpected setting in the gateway unit: ${word}"
      case "${word}" in --listen=*) listen="${word#*=}" ;; *) exposure="${exposure} ${word}" ;; esac
      ;;
    --target-networks=*)
      old_networks="${word#*=}"
      case "${old_networks}" in '' | *[!0-9a-f.:,/]*) refuse "unexpected setting in the gateway unit: ${word}" ;; esac
      test "${#old_networks}" -le 4096 || refuse 'unexpected setting in the gateway unit: the target networks are too long'
      ;;
    --data=/var/lib/keybash | --key-file=/etc/keybash/keys/instance.key | --tls-cert=/etc/keybash/tls/cert.pem | \
      --tls-key=/etc/keybash/tls/key.pem | --config=/etc/keybash/targets.json | \
      --ssh-manager=/run/keybash-manager/control.sock | --rdp-manager=/run/keybash-rdp-manager/control.sock) ;;
    *) refuse "unexpected setting in the gateway unit: ${word}" ;;
  esac
done
test -n "${listen}" && test -n "${old_worker}" || refuse 'the gateway unit is not one install.sh wrote'
old_rdp=''
if test "${rdp}" = yes; then
  test -n "${old_rdp_worker}" && test -n "${old_runtime}" || refuse 'the gateway unit is not one install.sh wrote'
  old_rdp="--rdp-worker-digest=${old_rdp_worker} --rdp-runtime-digest=${old_runtime}"
else
  test -z "${old_rdp_worker}${old_runtime}" || refuse 'the gateway unit names an RDP runtime this host lacks'
fi

# --- Checks with the installed and the new programs -----------------------------
digest() { sha256sum -- "$1" | cut -d ' ' -f 1; }
# What the managers' journal says since "$1" of a session that did not start.
# The managers write it quoted, so it holds no control character.
why_not() {
  journalctl --sync 2>/dev/null || true
  journalctl --quiet --no-pager --output=cat --since="@$1" -u keybash-ssh-manager.service -u keybash-rdp-manager.service 2>/dev/null |
    grep ' did not start: ' | tail -n 1 || true
}
# One worker of each kind, started the way a session's is and ended before it is
# given anything, by the installed keybash as the gateway's account.
sessions_start() {
  set -- --ssh-manager=/run/keybash-manager/control.sock
  test "${rdp}" = no || set -- "$@" --rdp-manager=/run/keybash-rdp-manager/control.sock
  as_gateway "${libexec}/keybash" check-sessions "$@" >/dev/null 2>&1
}

# shellcheck disable=SC2086 # kept, exposure and old_rdp hold only the words checked above
"${libexec}/keybash-service-plan" ${kept} --worker-digest="${old_worker}" ${old_rdp} --listen="${listen}" ${exposure} \
  ${old_networks:+"--target-networks=${old_networks}"} \
  --output="${work}/installed" >/dev/null || refuse 'the installed service plan refused the settings read back from the gateway unit'
for unit in ${units}; do
  cmp -s "${work}/installed/${unit}" "${systemd}/${unit}" ||
    refuse "${systemd}/${unit} is not what this installation's plan writes (edited by hand?)"
done
cmp -s "${work}/installed/keybash.conf" /etc/sysusers.d/keybash.conf ||
  refuse '/etc/sysusers.d/keybash.conf is not what this installation'"'"'s plan writes'

if test "${rdp}" = yes; then
  "${stage}/bin/keybash" check-targets --config=/etc/keybash/targets.json >/dev/null || refuse 'catalog refused by the new version (keybash check-targets)'
else
  "${stage}/bin/keybash" check-targets --config=/etc/keybash/targets.json --ssh-only >/dev/null ||
    refuse 'catalog refused by the new version (keybash check-targets --ssh-only)'
fi
# The networks the gateway may reach: given with --target-networks, or kept
# from the installed unit. An install from before this boundary gets one host
# network per catalog server, so it reaches what it reached before and no more.
test -n "${networks}" || networks="${old_networks}"
if test -z "${networks}"; then
  networks="$("${stage}/bin/keybash" check-targets --config=/etc/keybash/targets.json --print-host-networks)" ||
    refuse 'catalog refused by the new version (keybash check-targets)'
fi
test -n "${networks}" || refuse 'name the networks your servers are in with --target-networks'
"${stage}/bin/keybash" check-targets --config=/etc/keybash/targets.json --target-networks="${networks}" >/dev/null ||
  refuse 'target networks refused: every catalog server must lie inside them, and none may touch a protected network, loopback, link-local or a metadata address'
# One that has ended does not stop an upgrade: the gateway starts with it, and
# may be the only thing that tells people so (ADR 0037). Neither do files that
# are wrong, or gone, where an administrator gave the certificate on the page:
# the gateway leaves that one, without its key, beside the database.
# The gateway runs and may change what stands there: its own account reads it.
page_certificate=''
if as_gateway test -f /var/lib/keybash/certificate.pem; then
  as_gateway timeout 10 head -c 1048576 /var/lib/keybash/certificate.pem > "${work}/certificate.pem" ||
    refuse '/var/lib/keybash/certificate.pem cannot be read'
  page_certificate="--page-certificate=${work}/certificate.pem"
fi
# shellcheck disable=SC2086
"${stage}/bin/keybash" check-tls --also-ended ${page_certificate} --tls-cert=/etc/keybash/tls/cert.pem --tls-key=/etc/keybash/tls/key.pem --listen="${listen}" ${exposure} >/dev/null ||
  refuse 'TLS pair refused by the new version (keybash check-tls)'
new_rdp=''
if test "${rdp}" = yes; then
  # The runtime is prepared beside the installed one, owned and moded as
  # install.sh leaves it, so its inventory is the one the manager will check.
  # The worker, which is not root, reads it whatever umask it was unpacked under.
  cp -R -- "${stage}/runtime" "${runtime}.new" || refuse 'the new RDP runtime could not be copied (is the disk full?)'
  chown -R root:root "${runtime}.new"
  chmod -R u=rwX,go=rX "${runtime}.new"
  test -z "$(find "${runtime}.new" -type l -print -quit)" || refuse 'prepared runtime contains a symlink'
  new_runtime="$("${stage}/bin/keybash-rdp-inventory" "${runtime}.new")" || refuse 'the new RDP runtime was refused'
  new_rdp_worker="$(digest "${stage}/bin/keybash-rdp-worker")"
  new_rdp="--rdp-worker-digest=${new_rdp_worker} --rdp-runtime-digest=${new_runtime}"
fi
new_worker="$(digest "${stage}/bin/keybash-ssh-worker")"
# The kept settings, with any limit named on the command line in its place.
settings=''
for word in ${kept}; do
  case "${word}" in
    --cpu-percent=*) test "${cpu}" = keep || word="--cpu-percent=${cpu}" ;;
    --memory-mib=*) test "${memory}" = keep || word="--memory-mib=${memory}" ;;
    --tasks=*) test "${tasks}" = keep || word="--tasks=${tasks}" ;;
  esac
  settings="${settings} ${word}"
done
# shellcheck disable=SC2086 # settings holds only the checked words of kept and the checked limits
"${stage}/bin/keybash-service-plan" ${settings} --worker-digest="${new_worker}" ${new_rdp} --listen="${listen}" ${exposure} \
  --target-networks="${networks}" --output="${work}/plan" >/dev/null || refuse 'the new service plan refused this installation'"'"'s settings'
grep -qx 'IPAddressDeny=0.0.0.0/0 ::/0' "${work}/plan/keybash-gateway.service" || refuse 'the new service plan has no network boundary'
grep -qx 'IPAddressAllow=127.0.0.53/32 64:ff9b::/96' "${work}/plan/keybash-updates.service" &&
  grep -qx 'DynamicUser=yes' "${work}/plan/keybash-updates.service" || refuse 'the new service plan has no boundary for the update checker'
grep -qx 'IPAddressAllow=127.0.0.53/32 64:ff9b::/96' "${work}/plan/keybash-alerts.service" &&
  grep -qx 'DynamicUser=yes' "${work}/plan/keybash-alerts.service" || refuse 'the new service plan has no boundary for the alert sender'
cmp -s "${work}/plan/keybash.conf" /etc/sysusers.d/keybash.conf || refuse 'the new plan changes the service accounts; reinstall instead'
planned=''
for unit in ${units} ${added}; do planned="${planned} ${work}/plan/${unit}"; done
# shellcheck disable=SC2086 # planned holds fixed unit names under the private work directory
systemd-analyze verify ${planned} >/dev/null || refuse 'the new units do not verify (systemd-analyze verify)'
revision=''
if test -f "${stage}/source-revision"; then
  revision="$(head -c 41 "${stage}/source-revision" | tr -d '\n')"
  printf '%s\n' "${revision}" | grep -Eqx '[0-9a-f]{40}' || revision=''
fi
backup="${backups}/$(date -u +%Y%m%dT%H%M%SZ)"
while test -e "${backup}" || test -L "${backup}"; do
  sleep 1
  backup="${backups}/$(date -u +%Y%m%dT%H%M%SZ)"
done
kib_free() { df --output=avail -k -- "$1" | tail -n 1 | tr -d ' '; }

# --- Upgrade: all that needs room, while Keybash runs ----------------------------
phase=prepare
# Called in a condition, where a failing command does not stop the script.
prepare() {
  test -d /var/backups || install -d -o root -g root -m 0755 /var/backups || return 1
  test -d "${backups}" || install -d -o root -g root -m 0700 "${backups}" || return 1
  install -d -o root -g root -m 0700 "${backup}.part" "${backup}.part/bin" "${backup}.part/units" || return 1
  for program in ${programs}; do cp -p -- "${libexec}/${program}" "${backup}.part/bin/${program}" || return 1; done
  for unit in ${units}; do cp -p -- "${systemd}/${unit}" "${backup}.part/units/${unit}" || return 1; done
  test "${rdp}" = no || cp -Rp -- "${runtime}" "${backup}.part/runtime" || return 1
  # Its place only: it is copied again, over this, once the gateway has stopped.
  as_gateway timeout 300 head -c 268435456 "${database}" > "${backup}.part/custody.db" || return 1
  install -d -o root -g root -m 0755 "${libexec}.new" || return 1
  for program in ${programs}; do
    install -o root -g root -m 0755 "${stage}/bin/${program}" "${libexec}.new/${program}" || return 1
  done
  for unit in ${units} ${added}; do install -o root -g root -m 0644 "${work}/plan/${unit}" "${systemd}/${unit}.new" || return 1; done
  # Keeps an automatic library update from restarting the managers.
  test -d "${needrestart}" || install -d -o root -g root -m 0755 "${needrestart%/*}" "${needrestart}" || return 1
  install -o root -g root -m 0644 "${work}/plan/needrestart.conf" "${needrestart}/keybash.conf.new" || return 1
  # What putting the database back would take, and some.
  test "$(kib_free "${database%/*}")" -ge "$(($(stat -c %s -- "${database}") / 1024 + 32768))"
}
prepare || fail "the copies of the previous version and the new one could not be written, or leave no room to go back (df -h /usr/local ${backups%/*} ${database%/*})"
test "$(digest "${libexec}.new/keybash-ssh-worker")" = "${new_worker}" || fail 'the SSH worker changed while upgrading'
test "${rdp}" = no || test "$(digest "${libexec}.new/keybash-rdp-worker")" = "${new_rdp_worker}" || fail 'the RDP worker changed while upgrading'
settled

# --- The change -----------------------------------------------------------------
phase=stopped
# shellcheck disable=SC2086
systemctl stop ${enabled}
# Nothing runs as the gateway now, so what stands there stays what it is.
test -f "${database}" && test ! -L "${database}" || fail "${database} is not a plain file"
cp -p -- "${database}" "${backup}.part/custody.db" && cmp -s "${database}" "${backup}.part/custody.db" ||
  fail 'the database could not be copied'
mv -T -- "${backup}.part" "${backup}"
settled
phase=swapped
swap
settled
systemctl daemon-reload
added_sockets="${add_sockets}"
# The gateway takes the folders of the sockets it asks as it starts, so a
# socket that is new here starts before it.
for socket in ${added_sockets}; do
  systemctl enable "${socket}" 2>/dev/null
  enabled="${socket} ${enabled}"
done
phase=started
# shellcheck disable=SC2086
systemctl start ${enabled} || fail 'the new version did not start'
ready || fail 'the new version did not come up'
asked="$(date +%s)"
sessions_start || {
  why="$(why_not "${asked}")"
  fail "no session can start with the new version (keybash check-sessions). ${why:-See journalctl -u keybash-ssh-manager -u keybash-rdp-manager}"
}
# From here on it is done, whatever this unit is told.
trap '' HUP INT TERM
phase=checks
drop old || true

printf '%s\n' "Keybash is upgraded and running${revision:+ (source ${revision})}." \
  "The previous programs, units and database are in ${backup}." \
  'Remove that directory once the new version works for you.'
