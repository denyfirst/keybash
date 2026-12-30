#!/bin/sh
# Installs Keybash from a stage made by scripts/build-stage.sh onto a fresh
# Linux x86-64 host with systemd and cgroup v2. Run as root.
#
# It never replaces an existing file, unit or account: the checks, including
# those of the catalog, the TLS pair, the target networks and the service plan,
# run before the first change. Two can only run after it, on what was
# installed: that systemd takes the units, and that a session can start. Where
# one of them fails it stops there, before there is any data, and says how to
# take the programs off again.
# The bootstrap code and the instance key's recovery code go to this terminal
# only: without one it refuses. See docs/INSTALL.md.
#
# With --restore=FILE it starts on a copy of an earlier Keybash: it asks for
# that one's recovery code, and shows each person's setup code instead. See
# docs/BACKUP-RESTORE.md.
set -eu
umask 022
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

refuse() { printf 'install refused: %s\n' "$1" >&2; exit 1; }

stage='' catalog='' cert='' key='' listen=127.0.0.1:8443 allow='' name='' opened='' gate='' networks=''
cpu=auto memory=auto tasks=512 gateway_id='' worker_id='' copy=''
for argument in "$@"; do
  case "${argument}" in
    --stage=*) stage="${argument#*=}" ;;
    --catalog=*) catalog="${argument#*=}" ;;
    --tls-cert=*) cert="${argument#*=}" ;;
    --tls-key=*) key="${argument#*=}" ;;
    --listen=*) listen="${argument#*=}" ;;
    --allow-from=*) allow="${argument#*=}" ;;
    --server-name=*) name="${argument#*=}" ;;
    --browser-port=*) opened="${argument#*=}" ;;
    --gate=*) gate="${argument#*=}" ;;
    --target-networks=*) networks="${argument#*=}" ;;
    --cpu-percent=*) cpu="${argument#*=}" ;;
    --memory-mib=*) memory="${argument#*=}" ;;
    --tasks=*) tasks="${argument#*=}" ;;
    --gateway-id=*) gateway_id="${argument#*=}" ;;
    --worker-id=*) worker_id="${argument#*=}" ;;
    --restore=*) copy="${argument#*=}"; test -n "${copy}" || refuse '--restore names the copy to start on' ;;
    *) refuse "unknown option ${argument} (options take the --name=value form)" ;;
  esac
done

libexec=/usr/local/libexec/keybash
runtime=/usr/local/lib/keybash/rdp
units='keybash.slice keybash-gateway.service keybash-ssh-manager.service keybash-rdp-manager.service keybash-updates.socket keybash-updates.service keybash-alerts.socket keybash-alerts.service'

# --- Host -------------------------------------------------------------------
test "$(id -u)" = 0 || refuse 'run as root'
test "$(uname -sm)" = 'Linux x86_64' || refuse 'Linux x86-64 only'
test "$(cat /proc/1/comm)" = systemd || refuse 'systemd must be PID 1'
test -f /sys/fs/cgroup/cgroup.controllers || refuse 'cgroup v2 is required'
for tool in systemctl systemd-run systemd-sysusers systemd-analyze getent sha256sum install find setpriv prlimit ip ss nproc; do
  command -v "${tool}" >/dev/null 2>&1 || refuse "missing ${tool}"
done
# The aggregate CPU limit leaves one processor to the host and gives Keybash the
# rest, at least two and at most the plan's 6400%. A fixed 200% throttled the
# desktops of every larger machine while they scrolled.
if test "${cpu}" = auto; then
  processors="$(nproc)" || refuse 'nproc failed'
  case "${processors}" in '' | *[!0-9]*) refuse 'nproc gave no number' ;; esac
  cpu=$(( processors > 3 ? (processors - 1) * 100 : 200 ))
  test "${cpu}" -le 6400 || cpu=6400
fi
# The aggregate memory limit is half the machine's memory, at least 1024 MiB: a
# desktop at 200% with the graphics pipeline peaks near 700 MB.
if test "${memory}" = auto; then
  total="$(sed -n 's/^MemTotal: *\([0-9]*\) kB$/\1/p' /proc/meminfo)"
  case "${total}" in '' | *[!0-9]*) refuse 'the memory size could not be read' ;; esac
  memory=$(( total / 2048 ))
  test "${memory}" -ge 1024 || memory=1024
  test "${memory}" -le 1048576 || memory=1048576
fi
test -x /usr/bin/bwrap || refuse 'missing /usr/bin/bwrap (apt-get install bubblewrap)'
test -x /usr/bin/setpriv || refuse 'missing /usr/bin/setpriv'
# Every session's sandbox runs setpriv on this server's own libraries, at the
# paths Debian and Ubuntu keep them; a desktop's also runs the proxy on them.
library_here() {
  test -f "/usr/lib/x86_64-linux-gnu/$1" ||
    refuse "missing /usr/lib/x86_64-linux-gnu/$1, where Debian and Ubuntu keep it; docs/INSTALL.md names the systems Keybash runs on"
}
for library in ld-linux-x86-64.so.2 libc.so.6 libcap-ng.so.0; do library_here "${library}"; done

# --- Stage ------------------------------------------------------------------
case "${stage}" in /*) ;; *) refuse '--stage must be an absolute path' ;; esac
test -d "${stage}/bin" && test ! -L "${stage}" && test ! -L "${stage}/bin" || refuse 'stage has no bin directory'
programs='keybash keybash-ssh-manager keybash-ssh-worker keybash-service-check keybash-service-plan'
rdp=no
if test -e "${stage}/runtime"; then
  rdp=yes
  programs="${programs} keybash-rdp-manager keybash-rdp-worker keybash-rdp-inventory"
  test -d "${stage}/runtime" && test ! -L "${stage}/runtime" || refuse 'stage runtime is not a directory'
  for library in libm.so.6 libgcc_s.so.1; do library_here "${library}"; done
  test -z "$(find "${stage}/runtime" -type l -print -quit)" || refuse 'stage runtime contains a symlink'
  test -z "$(find "${stage}/runtime" -type f -links +1 -print -quit)" || refuse 'stage runtime contains a hard link'
fi
for program in ${programs}; do
  test -f "${stage}/bin/${program}" && test ! -L "${stage}/bin/${program}" && test -x "${stage}/bin/${program}" ||
    refuse "stage lacks ${program}"
done

# --- The kernel's network boundary ---------------------------------------------
# The kernel keeps the gateway, the update checker and the alert sender from
# every address they must not reach. Where it cannot, as in some containers,
# systemd says nothing of it, so it is tried here, and by each unit as it starts.
held="$(systemd-run --quiet --wait --collect --pipe --property=IPAddressDeny=any \
  "${stage}/bin/keybash-service-check" --role=network 2>&1 </dev/null)" ||
  refuse "no service on this host could be kept to its networks. Install Keybash on a machine of its own, or in a virtual machine. ${held}"

# --- Fresh host: nothing of Keybash may exist ---------------------------------
for path in "${libexec}" /usr/local/lib/keybash /etc/keybash /var/lib/keybash /etc/sysusers.d/keybash.conf \
  /run/keybash-manager /run/keybash-rdp-manager /run/keybash-updates /run/keybash-alerts /run/systemd/system.control/keybash.slice.d; do
  test ! -e "${path}" && test ! -L "${path}" || refuse "${path} already exists (this installer only installs fresh)"
done
inventory="$(systemctl list-unit-files --all --no-legend --no-pager; systemctl list-units --all --no-legend --no-pager --plain)" ||
  refuse 'cannot list systemd units'
for unit in ${units}; do
  test ! -e "/etc/systemd/system/${unit}" || refuse "/etc/systemd/system/${unit} already exists"
  if printf '%s\n' "${inventory}" | tr -s ' \t' '\n\n' | grep -qx "${unit}"; then refuse "${unit} is already known to systemd"; fi
done
for account in keybash-gateway keybash-worker; do
  if getent passwd "${account}" >/dev/null || getent group "${account}" >/dev/null; then refuse "account ${account} already exists"; fi
done

# --- Identities: given, or the first free pair below 65534 -------------------
free_id() {
  getent passwd "$1" >/dev/null && return 1
  getent group "$1" >/dev/null && return 1
  return 0
}
pick_id() {
  candidate=65533
  while test "${candidate}" -ge 60000; do
    if test "${candidate}" != "$1" && free_id "${candidate}"; then printf '%s\n' "${candidate}"; return 0; fi
    candidate=$((candidate - 1))
  done
  return 1
}
for value in "${gateway_id}" "${worker_id}"; do
  case "${value}" in '') ;; *[!0-9]* | 0*) refuse 'IDs are positive integers' ;; esac
done
# Limits are checked again by the service plan; here they must be plain numbers.
for value in "${cpu}" "${memory}" "${tasks}"; do
  case "${value}" in '' | *[!0-9]* | 0*) refuse 'limits are positive integers' ;; esac
  test "${#value}" -le 9 || refuse 'limit out of range'
done
test -n "${gateway_id}" || gateway_id="$(pick_id none)" || refuse 'no free gateway ID'
test -n "${worker_id}" || worker_id="$(pick_id "${gateway_id}")" || refuse 'no free worker ID'
test "${gateway_id}" != "${worker_id}" || refuse 'gateway and worker IDs must differ'
for id in "${gateway_id}" "${worker_id}"; do
  test "${#id}" -le 10 && test "${id}" -le 2147483647 && test "${id}" != 65534 || refuse "ID ${id} is out of range"
  free_id "${id}" || refuse "ID ${id} is already in use"
done

# --- Configuration, checked with the staged programs -------------------------
work="$(mktemp -d /run/keybash-install.XXXXXX)"
changed=no
echoes=''
finish() {
  status=$?
  test -z "${echoes}" || stty "${echoes}" || true # the terminal may be gone
  rm -rf -- "${work}"
  if test "${status}" != 0 && test "${changed}" = yes; then
    printf '%s\n' 'Install stopped after it had changed this host; nothing was rolled back.' \
      'Inspect: systemctl status keybash-gateway; journalctl -u keybash-gateway -u keybash-ssh-manager' \
      'Program files and units can be removed with scripts/uninstall.sh; data stays.' >&2
  fi
  exit "${status}"
}
trap finish EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM
chmod 0700 "${work}"
# The catalog loader requires a root-owned file in root-owned directories.
# Servers are added on the Servers page, so the file usually lists none; one
# given with --catalog moves into that page at the first start.
for file in ${catalog:+"${catalog}"} "${cert}" "${key}"; do
  case "${file}" in /*) ;; *) refuse '--catalog, --tls-cert and --tls-key must be absolute paths' ;; esac
  test -f "${file}" && test ! -L "${file}" || refuse "${file} is not a regular file"
done
if test -n "${catalog}"; then
  install -o root -g root -m 0644 "${catalog}" "${work}/targets.json"
else
  printf '%s\n' '{"version":1,"protected_networks":[],"targets":[]}' > "${work}/targets.json"
  chmod 0644 "${work}/targets.json"
fi
if test "${rdp}" = yes; then
  "${stage}/bin/keybash" check-targets --config="${work}/targets.json" >/dev/null || refuse 'catalog refused (keybash check-targets)'
else
  "${stage}/bin/keybash" check-targets --config="${work}/targets.json" --ssh-only >/dev/null ||
    refuse 'catalog refused: it must be valid and, without an RDP runtime in the stage, SSH only'
fi
set -- --listen="${listen}"
test -z "${allow}" || set -- "$@" --allow-from="${allow}"
test -z "${name}" || set -- "$@" --server-name="${name}"
test -z "${opened}" || set -- "$@" --browser-port="${opened}"
test -z "${gate}" || set -- "$@" --gate="${gate}"
# The check prints the address people open, as the gateway will hold them to it.
origin="$("${stage}/bin/keybash" check-tls --tls-cert="${cert}" --tls-key="${key}" "$@")" ||
  refuse 'the TLS pair or the listener was refused: the pair must load, be valid now and cover the address or --server-name browsers use; ports are plain numbers, --server-name, --browser-port and --gate need --allow-from, and --gate is one address inside it'
origin="${origin#TLS certificate valid for }"
origin="${origin%.}"
case "${origin}" in https://*) ;; *) refuse 'keybash check-tls did not name the address people open' ;; esac
# The gateway listens on its address also while the host does not have it, as
# after a power cut, so one that was mistyped has to be seen here.
address="${listen%:*}"
address="${address#[}"
address="${address%]}"
case "${address}" in
  127.* | ::1) ;;
  *)
    test -n "$(ip -o address show to "${address}" 2>/dev/null)" ||
      refuse "this host has no address ${address}. Name one that 'ip address' shows with --listen"
    ;;
esac
# The gateway runs without root's rights, so it cannot take a port the kernel
# keeps for root, such as 443.
first="$(cat /proc/sys/net/ipv4/ip_unprivileged_port_start 2>/dev/null)" || first=1024
test "${listen##*:}" -ge "${first}" ||
  refuse "the gateway cannot listen on port ${listen##*:}: it has none of root's rights. Keep --listen on a port such as 8443; if a gate in front of it takes port ${listen##*:}, add --browser-port=${listen##*:}"
# The gateway reaches only these networks: the kernel denies every other
# address to its unit, and the Servers page adds servers inside them only.
# Without --target-networks it reaches exactly the catalog's servers; with no
# catalog they must be named, so nothing wider is ever allowed by default.
if test -z "${networks}"; then
  networks="$("${stage}/bin/keybash" check-targets --config="${work}/targets.json" --print-host-networks)" || refuse 'catalog refused (keybash check-targets)'
fi
if test -z "${networks}"; then
  local_network="$(ip -o -4 route show scope link 2>/dev/null | awk '$1 ~ /^[0-9.]+\/[0-9]+$/ {print $1; exit}')" || local_network=''
  refuse "name the networks your servers are in, for example --target-networks=${local_network:-192.168.1.0/24}${local_network:+ (the network this host is in)}"
fi
"${stage}/bin/keybash" check-targets --config="${work}/targets.json" --target-networks="${networks}" >/dev/null ||
  refuse 'target networks refused: every catalog server must lie inside them, and none may touch a protected network, loopback, link-local or a metadata address'
set -- "$@" --target-networks="${networks}"
digest() { sha256sum -- "$1" | cut -d ' ' -f 1; }
ssh_digest="$(digest "${stage}/bin/keybash-ssh-worker")"
plan_args="--gateway-uid=${gateway_id} --gateway-gid=${gateway_id} --worker-uid=${worker_id} --worker-gid=${worker_id} --worker-digest=${ssh_digest} --cpu-percent=${cpu} --memory-mib=${memory} --tasks=${tasks}"
# shellcheck disable=SC2086 # plan_args holds only the integers and digest above
"${stage}/bin/keybash-service-plan" ${plan_args} "$@" --output="${work}/preview" >/dev/null ||
  refuse 'service plan refused (listener, networks, server name or limits)'
# The plan renders the kernel boundary only when it is given networks, so this
# is checked on what will be installed, whatever led here.
grep -qx 'IPAddressDeny=0.0.0.0/0 ::/0' "${work}/preview/keybash-gateway.service" || refuse 'the service plan has no network boundary'
# The update checker (ADR 0013) runs as a user of its own and may reach no
# private address but the stub resolver.
grep -qx 'IPAddressAllow=127.0.0.53/32 64:ff9b::/96' "${work}/preview/keybash-updates.service" &&
  grep -qx 'DynamicUser=yes' "${work}/preview/keybash-updates.service" || refuse 'the service plan has no boundary for the update checker'
# So does the alert sender (ADR 0024), which reaches mail servers and Telegram.
grep -qx 'IPAddressAllow=127.0.0.53/32 64:ff9b::/96' "${work}/preview/keybash-alerts.service" &&
  grep -qx 'DynamicUser=yes' "${work}/preview/keybash-alerts.service" || refuse 'the service plan has no boundary for the alert sender'

# At the end it shows two codes, once. In a file or a log they would stay, and
# the recovery code opens every backup (ADR 0036).
test -t 1 || refuse 'run it on a terminal, with no pipe or file after it: at the end it shows two codes once, and neither may stay in a file or a log'

# A copy is opened, and put back into a database, before the first change too:
# with a wrong code, or a file that is not whole, nothing has happened here. The
# database and the key wait in /run, which is memory and root's alone.
if test -n "${copy}"; then
  case "${copy}" in /*) ;; *) refuse '--restore must be an absolute path' ;; esac
  test -f "${copy}" && test ! -L "${copy}" || refuse "${copy} is not a regular file"
  test -t 0 || refuse 'run it with the keyboard as its input: with --restore it asks for the recovery code'
  # The database takes up to twice what the copy holds, and grows in steps.
  size="$(stat -c %s -- "${copy}")" || refuse "the size of ${copy} could not be read"
  room="$(df --output=avail -B1 -- "${work}" | tail -n 1 | tr -d ' ')" || refuse 'the room in /run could not be read'
  test "${room}" -gt "$((size * 3 + 33554432))" || refuse "/run has too little room to open this copy: $((room / 1048576)) MiB. Give this host more memory"
  mkdir -m 0700 "${work}/data" "${work}/keys"
  attempt=0
  while :; do
    printf '%s' 'Recovery code of the Keybash this copy is from (KB1-...). Paste or type it; it is not shown: '
    echoes="$(stty -g)"
    stty -echo
    IFS= read -r code || code=''
    stty "${echoes}"
    echoes=''
    printf '\n'
    if printf '%s\n' "${code}" | "${stage}/bin/keybash" key-import --data="${work}/data" --key-file="${work}/keys/instance.key" 2>/dev/null; then break; fi
    attempt=$((attempt + 1))
    test "${attempt}" -lt 3 || refuse 'that is not a recovery code either. It starts with KB1 and has 73 characters with its dashes; capitals and dashes do not matter'
    printf '%s\n' 'That is not a whole recovery code: a character is wrong or missing. Try again.'
  done
  unset code
  people="$("${stage}/bin/keybash" restore --data="${work}/data" --key-file="${work}/keys/instance.key" --in="${copy}" 2>/dev/null)" ||
    refuse 'the copy was not opened: it is from a Keybash with another recovery code, or the file is not whole'
fi

# --- Install: the first change -------------------------------------------------
changed=yes
mkdir -m 0755 -p /usr/local/libexec
mkdir -m 0755 "${libexec}"
for program in ${programs}; do
  install -o root -g root -m 0755 "${stage}/bin/${program}" "${libexec}/${program}"
  test "$(digest "${libexec}/${program}")" = "$(digest "${stage}/bin/${program}")" || refuse "${program} changed while installing"
done
test "$(digest "${libexec}/keybash-ssh-worker")" = "${ssh_digest}" || refuse 'SSH worker changed while installing'
if test "${rdp}" = yes; then
  mkdir -m 0755 -p /usr/local/lib/keybash
  cp -R -- "${stage}/runtime" "${runtime}"
  chown -R root:root "${runtime}"
  # The worker, which is not root, reads it whatever umask it was unpacked under.
  chmod -R u=rwX,go=rX "${runtime}"
  test -z "$(find "${runtime}" -type l -print -quit)" || refuse 'installed runtime contains a symlink'
  test -z "$(find "${runtime}" -type f -links +1 -print -quit)" || refuse 'installed runtime contains a hard link'
  rdp_digest="$(digest "${libexec}/keybash-rdp-worker")"
  runtime_digest="$("${libexec}/keybash-rdp-inventory" "${runtime}")" || refuse 'installed RDP runtime refused'
  set -- "$@" --rdp-worker-digest="${rdp_digest}" --rdp-runtime-digest="${runtime_digest}"
fi
# shellcheck disable=SC2086
"${libexec}/keybash-service-plan" ${plan_args} "$@" --output="${work}/plan" >/dev/null || refuse 'service plan refused'
# Ubuntu ships sysusers.d under /usr/lib; create /etc's only when absent, so
# an existing directory's owner and mode are never changed.
test -d /etc/sysusers.d || install -d -o root -g root -m 0755 /etc/sysusers.d
install -o root -g root -m 0644 "${work}/plan/keybash.conf" /etc/sysusers.d/keybash.conf
for unit in ${units}; do
  if test -f "${work}/plan/${unit}"; then install -o root -g root -m 0644 "${work}/plan/${unit}" "/etc/systemd/system/${unit}"; fi
done
# An automatic library update must not restart the managers: that would end
# every open session. The file waits here for a needrestart installed later.
test -d /etc/needrestart/conf.d || install -d -o root -g root -m 0755 /etc/needrestart /etc/needrestart/conf.d
install -o root -g root -m 0644 "${work}/plan/needrestart.conf" /etc/needrestart/conf.d/keybash.conf
systemd-sysusers /etc/sysusers.d/keybash.conf
for account in keybash-gateway:"${gateway_id}" keybash-worker:"${worker_id}"; do
  test "$(id -u "${account%%:*}")" = "${account#*:}" && test "$(id -g "${account%%:*}")" = "${account#*:}" ||
    refuse "${account%%:*} was not created with ID ${account#*:}"
done

install -d -o root -g root -m 0755 /etc/keybash
install -d -o keybash-gateway -g keybash-gateway -m 0700 /etc/keybash/keys /etc/keybash/tls /var/lib/keybash
install -o root -g root -m 0644 "${work}/targets.json" /etc/keybash/targets.json
install -o keybash-gateway -g keybash-gateway -m 0600 "${cert}" /etc/keybash/tls/cert.pem
install -o keybash-gateway -g keybash-gateway -m 0600 "${key}" /etc/keybash/tls/key.pem

as_gateway() {
  setpriv --reuid=keybash-gateway --regid=keybash-gateway --clear-groups --reset-env -- "$@"
}
managers='keybash-ssh-manager.service'
test "${rdp}" = no || managers="${managers} keybash-rdp-manager.service"
# The update checker's and the alert sender's sockets; each program starts per
# request.
enabled="${managers} keybash-updates.socket keybash-alerts.socket keybash-gateway.service"
# shellcheck disable=SC2086
systemd-analyze verify /etc/systemd/system/keybash.slice /etc/systemd/system/keybash-updates.service /etc/systemd/system/keybash-alerts.service \
  $(printf '/etc/systemd/system/%s ' ${enabled})
systemctl daemon-reload
# The managers first, and one worker of each kind, started the way a session's
# is and ended before it is given anything. A host whose Bubblewrap cannot
# build the sandbox is refused here, before there is any data, and not at the
# first Connect.
# shellcheck disable=SC2086
systemctl enable --now ${managers}
# What the managers' journal says since "$1" of a session that did not start.
# The managers write it quoted, so it holds no control character.
why_not() {
  journalctl --sync 2>/dev/null || true
  journalctl --quiet --no-pager --output=cat --since="@$1" -u keybash-ssh-manager.service -u keybash-rdp-manager.service 2>/dev/null |
    grep ' did not start: ' | tail -n 1 || true
}
asked="$(date +%s)"
if test "${rdp}" = yes; then rdp_manager='--rdp-manager=/run/keybash-rdp-manager/control.sock'; else rdp_manager=''; fi
as_gateway "${libexec}/keybash" check-sessions --ssh-manager=/run/keybash-manager/control.sock ${rdp_manager:+"${rdp_manager}"} >/dev/null 2>&1 || {
  why="$(why_not "${asked}")"
  refuse "no session can start on this host (keybash check-sessions). ${why:-See journalctl -u keybash-ssh-manager -u keybash-rdp-manager}"
}
if test -n "${copy}"; then
  # Nothing has run as the gateway in these two folders yet, so root may write
  # there by name.
  install -o keybash-gateway -g keybash-gateway -m 0600 "${work}/keys/instance.key" /etc/keybash/keys/instance.key
  install -o keybash-gateway -g keybash-gateway -m 0600 "${work}/data/custody.db" /var/lib/keybash/custody.db
  sync -f /etc/keybash/keys /var/lib/keybash
else
  bootstrap="$(as_gateway "${libexec}/keybash" init --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key)" ||
    refuse 'database initialization failed'
fi
# It opens the database with the key first, a restored one too.
recovery="$(as_gateway "${libexec}/keybash" key-export --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key)" ||
  refuse 'instance key recovery code failed'
# shellcheck disable=SC2086
systemctl enable --now ${enabled}
attempt=0
until systemctl is-active --quiet keybash-gateway.service && ss -Hltn "sport = :${listen##*:}" | grep -q .; do
  attempt=$((attempt + 1))
  test "${attempt}" -lt 20 || refuse 'the gateway did not start listening'
  sleep 0.5
done
# shellcheck disable=SC2086
for unit in ${enabled}; do systemctl is-active --quiet "${unit}" || refuse "${unit} is not running"; done

printf '%s\n' "Keybash is installed and running at ${origin}" \
  "Mode: $(test "${rdp}" = yes && echo 'SSH and RDP' || echo 'SSH only'); gateway ID ${gateway_id}, worker ID ${worker_id}."
if test -n "${copy}"; then
  printf '%s\n' '' \
    '--- Shown once. Do not paste into chat, logs, tickets or screenshots. ---' \
    "${people}" \
    '---' \
    "Everyone opens ${origin}/login, signs in with their own password, and sets up" \
    'their phone again with their code, within 72 hours. Passkeys are added again.' \
    'The recovery code stays the one you gave. Servers outside --target-networks' \
    'are listed, but not reached.'
  exit 0
fi
printf '%s\n' 'Update check: off. An administrator can check, or turn on a daily check, on the Installation page.' \
  '' \
  '--- Shown once. Do not paste into chat, logs, tickets or screenshots. ---' \
  "Bootstrap code (first account, valid 15 minutes): ${bootstrap}" \
  "Instance key recovery code: ${recovery}" \
  '  Write it down apart from this server and from any backup. Without it no' \
  '  backup can be restored; with a backup, it opens everything.' \
  '---' \
  "Open ${origin}/login and create the first account with the bootstrap code." \
  'Keep the code until its phone is set up: should you be interrupted, sign in' \
  'and give it again, within 72 hours.' \
  'If it expired with no account made: systemctl stop keybash-gateway; then as' \
  'keybash-gateway run' \
  '  keybash bootstrap-renew --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key' \
  '  and start the service again.'
