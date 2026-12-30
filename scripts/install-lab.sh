#!/bin/sh
# CI only, on a disposable runner: builds a stage, checks that the installer
# refuses bad input before changing anything and a host that starts no session
# before there is data, installs, checks the running
# service end to end, upgrades it (refusals first, a new worker digest, a unit
# without its network boundary, an older release, a failed upgrade put back, a closed terminal, a full disk, an upgrade cut off,
# upgrader mutations), refuses a second install,
# uninstalls (keeping data), starts on a copy of what that was, and runs
# installer mutations in both directions.
# Removes everything it made.
#   install-lab.sh            SSH only
#   install-lab.sh RUNTIME    also the RDP service, from a scripts/build-rdp-runtime.py tree
# Synthetic secrets only; the installer's secret output is never printed.
set -eu
test "$(cat /proc/1/comm)" = systemd
runtime="${1:-}"
work="$(mktemp -d /tmp/keybash-install-lab.XXXXXX)"
case "${work}" in /tmp/keybash-install-lab.*) ;; *) exit 1 ;; esac
chmod 755 "${work}"
reset_host() {
  sudo -n systemctl stop keybash-upgrade.service 2>/dev/null || true
  sudo -n sh scripts/uninstall.sh >/dev/null 2>&1 || true
  sudo -n umount /var/backups/keybash 2>/dev/null || true
  sudo -n rm -rf -- /var/lib/keybash /etc/keybash /var/backups/keybash /run/keybash-upgrade.??????
  for account in keybash-gateway keybash-worker; do
    sudo -n userdel "${account}" 2>/dev/null || true
    sudo -n groupdel "${account}" 2>/dev/null || true
  done
}
forward=''
no_forward() {
  # shellcheck disable=SC2086 # forward holds this script's own rule
  test -z "${forward}" || sudo -n iptables -t nat -D ${forward} || true
  forward=''
}
# A Bubblewrap that builds no sandbox, in the place of this host's own, which
# is only covered: nothing on the host changes.
broken=no
break_bubblewrap() { sudo -n mount --bind "${work}/bwrap" /usr/bin/bwrap && broken=yes; }
mend_bubblewrap() {
  test "${broken}" = no || sudo -n umount /usr/bin/bwrap || return 1
  broken=no
}
trap 'mend_bubblewrap; no_forward; reset_host; sudo -n ip link del kb-lab0 2>/dev/null || true; sudo -n rm -rf -- "${work}"' EXIT
installed_paths='/usr/local/libexec/keybash /usr/local/lib/keybash /etc/keybash /var/lib/keybash /etc/sysusers.d/keybash.conf /etc/systemd/system/keybash-gateway.service /etc/systemd/system/keybash-updates.socket /etc/systemd/system/keybash-alerts.socket /etc/needrestart/conf.d/keybash.conf'

stage="${work}/stage"
if test -n "${runtime}"; then
  sh scripts/build-stage.sh "${stage}" --rdp-runtime="${runtime}"
  # As a release unpacked under a strict umask leaves it. The worker, which is
  # not root, must still read what is installed from it.
  chmod -R go-rwx "${stage}/runtime"
else
  sh scripts/build-stage.sh "${stage}"
fi
"${stage}/bin/keybash-test-tls" --address 127.0.0.1 --output "${work}/tls" >/dev/null
"${stage}/bin/keybash-test-tls" --name other.lan --output "${work}/other-tls" >/dev/null
"${stage}/bin/keybash-test-tls" --name keybash.lan --output "${work}/gate-tls" >/dev/null
"${stage}/bin/keybash-test-tls" --name rdp.invalid --output "${work}/rdp-tls" >/dev/null
ssh-keygen -q -t ed25519 -N '' -C '' -f "${work}/host"
hostkey="$(cut -d ' ' -f 1,2 "${work}/host.pub")"
ssh_target="{\"id\":\"$(printf 'a%.0s' $(seq 32))\",\"name\":\"Install lab SSH\",\"protocol\":\"ssh\",\"hostname\":\"ssh.invalid\",\"port\":22,\"addresses\":[\"10.44.0.8\"],\"ssh_host_key\":\"${hostkey}\"}"
rdp_certificate="$(openssl x509 -in "${work}/rdp-tls/cert.pem" -outform DER | base64 -w0)"
rdp_target="{\"id\":\"$(printf 'b%.0s' $(seq 32))\",\"name\":\"Install lab RDP\",\"protocol\":\"rdp\",\"hostname\":\"rdp.invalid\",\"port\":3389,\"addresses\":[\"10.44.0.9\"],\"rdp_certificate\":\"${rdp_certificate}\"}"
printf '{"version":1,"protected_networks":["10.99.0.0/16"],"targets":[%s]}\n' "${ssh_target}" > "${work}/ssh.json"
printf '{"version":1,"protected_networks":["10.99.0.0/16"],"targets":[%s,%s]}\n' "${ssh_target}" "${rdp_target}" > "${work}/mixed.json"
catalog="${work}/ssh.json"
test -z "${runtime}" || catalog="${work}/mixed.json"
base="--stage=${stage} --catalog=${catalog} --tls-cert=${work}/tls/cert.pem --tls-key=${work}/tls/key.pem"

# on_terminal SHOWN COMPLAINTS COMMAND...: runs the command on a terminal, as a
# person does, and keeps what the terminal showed; the installer shows its codes
# nowhere else. What it complains of goes to a file of its own. The keyboard
# types what the file named in typed holds, or nothing.
typed=''
on_terminal() {
  shown="$1" complaints="$2"
  shift 2
  command=''
  for word in "$@"; do command="${command} '$(printf %s "${word}" | sed "s/'/'\\\\''/g")'"; done
  ended=0
  script --echo never -qec "${command} 2>'${complaints}'" /dev/null <"${typed:-/dev/null}" >"${shown}.raw" || ended=$?
  tr -d '\r' <"${shown}.raw" >"${shown}"
  rm -f -- "${shown}.raw"
  return "${ended}"
}

# refused LABEL INSTALLER ARGS...: refused with the preflight message, and the
# host is exactly as before.
refused() {
  label="$1" installer="$2"
  shift 2
  if on_terminal "${work}/refused.out" "${work}/refused.err" sudo -n sh "${installer}" "$@"; then
    echo "install accepted: ${label}" >&2
    return 1
  fi
  if ! grep -q '^install refused: ' "${work}/refused.err" || grep -q 'Install stopped after it had changed' "${work}/refused.err"; then
    echo "install did not refuse before changing the host: ${label}" >&2
    return 1
  fi
  for path in ${installed_paths}; do
    if test -e "${path}"; then
      echo "refused install left ${path}: ${label}" >&2
      return 1
    fi
  done
  echo "Refused before any change: ${label} ($(cut -c1-80 "${work}/refused.err"))"
}
# shellcheck disable=SC2086 # base holds fixed, space-free lab paths
install_ok() {
  if ! on_terminal "${work}/install.out" "${work}/install.err" sudo -n sh "$1" ${base}; then
    cat "${work}/install.err" >&2
    sudo -n journalctl --no-pager -n 60 -u keybash-gateway.service -u keybash-ssh-manager.service -u keybash-rdp-manager.service >&2 || true
    return 1
  fi
}
# On a host where no session can start, the install stops, says why in
# Bubblewrap's own words, and leaves no data behind.
printf '#!/bin/sh\necho "bwrap: lab: no sandbox here" >&2\nexit 1\n' > "${work}/bwrap"
chmod 755 "${work}/bwrap"
sudo -n chown root:root "${work}/bwrap"
# shellcheck disable=SC2086 # base holds fixed, space-free lab paths
no_session_refused() {
  if on_terminal "${work}/install.out" "${work}/install.err" sudo -n sh "$1" ${base}; then return 1; fi
  grep -q '^install refused: no session can start on this host (keybash check-sessions)\. .* did not start: its sandbox said "bwrap: lab: no sandbox here"$' "${work}/install.err" &&
    grep -q '^Install stopped after it had changed this host' "${work}/install.err" && sudo -n test ! -e /var/lib/keybash/custody.db && test ! -s "${work}/install.out"
}
# With its output in a file or a log, the two codes would stay there: the install
# says so and changes nothing, though everything else about it is right.
# shellcheck disable=SC2086 # base holds fixed, space-free lab paths
no_terminal_refused() {
  if sudo -n sh "$1" ${base} >"${work}/refused.out" 2>"${work}/refused.err"; then return 1; fi
  grep -q '^install refused: run it on a terminal, with no pipe or file after it' "${work}/refused.err" && test ! -s "${work}/refused.out" &&
    ! grep -q 'Install stopped after it had changed' "${work}/refused.err" && test ! -e /etc/keybash && test ! -e /usr/local/libexec/keybash
}
# Without a server file the networks must be named, and the refusal says so;
# refused alone cannot tell this from a refusal for another reason.
no_networks_refused() {
  refused "$1" "$2" --stage="${stage}" --tls-cert="${work}/tls/cert.pem" --tls-key="${work}/tls/key.pem" &&
    grep -q '^install refused: name the networks your servers are in, for example --target-networks=' "${work}/refused.err"
}
# The gateway has none of root's rights, so a port the kernel keeps for root is
# refused by name, before any change.
root_port_refused() {
  refused "$1" "$2" --stage="${stage}" --tls-cert="${work}/tls/cert.pem" --tls-key="${work}/tls/key.pem" --target-networks=10.44.0.0/24 --listen=127.0.0.1:443 &&
    grep -q '^install refused: the gateway cannot listen on port 443: .* add --browser-port=443$' "${work}/refused.err"
}
# The gateway starts on an address the host does not have yet, so an install on
# one that it never had is refused by name, before any change.
strange_address_refused() {
  refused "$1" "$2" --stage="${stage}" --tls-cert="${work}/gate-tls/cert.pem" --tls-key="${work}/gate-tls/key.pem" --target-networks=10.44.0.0/24 \
    --listen=192.0.2.10:8443 --allow-from=192.0.2.0/24 --server-name=keybash.lan &&
    grep -q '^install refused: this host has no address 192.0.2.10\. ' "${work}/refused.err"
}
# On a host whose kernel keeps no service from any address, the install stops
# before any change. The lab's kernel does, so here the stage's own check says so.
unheld="${work}/stage-unheld"
cp -R "${stage}" "${unheld}"
mv "${unheld}/bin/keybash-service-check" "${unheld}/bin/keybash-service-check-real"
cat > "${unheld}/bin/keybash-service-check" <<END
#!/bin/sh
test "\$*" != --role=network || { echo 'lab: no boundary here' >&2; exit 1; }
exec ${unheld}/bin/keybash-service-check-real "\$@"
END
chmod 755 "${unheld}/bin/keybash-service-check"
no_boundary_refused() {
  refused "$1" "$2" --stage="${unheld}" --catalog="${catalog}" --tls-cert="${work}/tls/cert.pem" --tls-key="${work}/tls/key.pem" &&
    grep -q '^install refused: no service on this host could be kept to its networks\. .* lab: no boundary here$' "${work}/refused.err"
}
# An install behind a gate: people open https://keybash.lan, port 443, and the
# gate passes them to this host's own address on 8443, one the lab gives it, so
# that it can also take it away. curl stands in for the
# browser and the gate: it sends the Host a browser sends for 443, and says as
# the gate that the request is from a device behind it, unless device is empty.
own_address=10.77.0.10
sudo -n ip link add kb-lab0 type dummy
sudo -n ip link set kb-lab0 up
address_there() { sudo -n ip address add "${own_address}/24" dev kb-lab0; }
address_gone() { sudo -n ip address del "${own_address}/24" dev kb-lab0; }
address_there
gate="--stage=${stage} --tls-cert=${work}/gate-tls/cert.pem --tls-key=${work}/gate-tls/key.pem --target-networks=10.44.0.0/24 --listen=${own_address}:8443 --allow-from=${own_address}/32 --server-name=keybash.lan"
device=10.99.0.5
through_gate() {
  curl --silent --show-error --cacert "${work}/gate-tls/ca.pem" --connect-to "::${own_address}:8443" ${device:+-H "X-Forwarded-For: ${device}"} -o /dev/null -w '%{http_code}' "$@"
}
gate_serves() {
  test "$(through_gate https://keybash.lan/login)" = 200 && test "$(through_gate https://keybash.lan:8443/login)" = 403 &&
    test "$(through_gate -H 'Host: keybash.lan:443' https://keybash.lan/login)" = 403 &&
    test "$(device='' through_gate https://keybash.lan/login)" = 403 &&
    test "$(through_gate -H 'X-Forwarded-For: 10.99.0.6' https://keybash.lan/login)" = 403 &&
    grep -q -- " --server-name=keybash.lan --browser-port=443 --gate=${own_address} --target-networks=10.44.0.0/24\$" /etc/systemd/system/keybash-gateway.service
}
# shellcheck disable=SC2086 # gate holds fixed, space-free lab paths and one address
gate_install_ok() {
  on_terminal "${work}/install.out" "${work}/install.err" sudo -n sh "$1" ${gate} --browser-port=443 --gate="${own_address}" &&
    grep -q '^Keybash is installed and running at https://keybash.lan$' "${work}/install.out" &&
    grep -q '^Open https://keybash.lan/login and create the first account' "${work}/install.out" && gate_serves
}
gate_failed() {
  echo "$1" >&2
  cat "${work}/install.err" >&2
  sudo -n journalctl --no-pager -n 60 -u keybash-gateway.service >&2 || true
  exit 1
}
bare_install_ok() {
  if ! on_terminal "${work}/install.out" "${work}/install.err" sudo -n sh "$1" --stage="${stage}" --tls-cert="${work}/tls/cert.pem" --tls-key="${work}/tls/key.pem" --target-networks=10.44.0.0/24; then
    cat "${work}/install.err" >&2
    sudo -n journalctl --no-pager -n 60 -u keybash-gateway.service -u keybash-ssh-manager.service -u keybash-rdp-manager.service >&2 || true
    return 1
  fi
}

if sh scripts/install.sh ${base} >/dev/null 2>"${work}/refused.err" || ! grep -q '^install refused: run as root' "${work}/refused.err"; then
  echo 'install ran without root' >&2
  exit 1
fi
# shellcheck disable=SC2086
{
  refused relative-stage scripts/install.sh --stage=stage --catalog="${catalog}" --tls-cert="${work}/tls/cert.pem" --tls-key="${work}/tls/key.pem"
  refused unknown-option scripts/install.sh ${base} --force
  no_networks_refused no-servers-no-networks scripts/install.sh || { echo 'an install with no server file did not ask for its networks' >&2; cat "${work}/refused.err" >&2; exit 1; }
  refused other-name-certificate scripts/install.sh --stage="${stage}" --catalog="${catalog}" --tls-cert="${work}/other-tls/cert.pem" --tls-key="${work}/other-tls/key.pem"
  refused mismatched-key scripts/install.sh --stage="${stage}" --catalog="${catalog}" --tls-cert="${work}/tls/cert.pem" --tls-key="${work}/other-tls/key.pem"
  refused lan-without-networks scripts/install.sh ${base} --listen=192.0.2.10:8443
  refused all-interfaces scripts/install.sh ${base} --listen=0.0.0.0:8443 --allow-from=192.0.2.0/24
  refused injected-name scripts/install.sh ${base} --listen=192.0.2.10:8443 --allow-from=192.0.2.0/24 '--server-name=keybash.lan --tls-key=/tmp/x'
  root_port_refused root-port scripts/install.sh || { echo 'a port only root can take was not refused by name' >&2; cat "${work}/refused.err" >&2; exit 1; }
  strange_address_refused strange-address scripts/install.sh || { echo 'an address this host does not have was not refused by name' >&2; cat "${work}/refused.err" >&2; exit 1; }
  no_boundary_refused no-network-boundary scripts/install.sh || { echo 'a host that keeps no service to its networks was not refused for that' >&2; cat "${work}/refused.err" >&2; exit 1; }
  refused loopback-browser-port scripts/install.sh ${base} --browser-port=443
  refused padded-browser-port scripts/install.sh ${gate} --browser-port=0443
  refused injected-browser-port scripts/install.sh ${gate} '--browser-port=443 --tls-key=/tmp/x'
  refused loopback-gate scripts/install.sh ${base} --gate=127.0.0.1
  refused gate-not-admitted scripts/install.sh ${gate} --gate=192.0.2.7
  refused gate-network scripts/install.sh ${gate} --gate="${own_address}/32"
  refused injected-gate scripts/install.sh ${gate} "--gate=${own_address} --tls-key=/tmp/x"
  refused tiny-cpu scripts/install.sh ${base} --cpu-percent=5
  refused word-in-limit scripts/install.sh ${base} '--tasks=512 --output=/etc'
  refused nobody-id scripts/install.sh ${base} --gateway-id=65534
  refused same-ids scripts/install.sh ${base} --gateway-id=65000 --worker-id=65000
  refused padded-id scripts/install.sh ${base} --gateway-id=065000
  refused server-outside-networks scripts/install.sh ${base} --target-networks=10.45.0.0/24
  refused protected-target-network scripts/install.sh ${base} --target-networks=10.44.0.0/24,10.99.0.0/24
  refused metadata-target-network scripts/install.sh ${base} --target-networks=10.44.0.0/24,169.254.0.0/16
  refused injected-networks scripts/install.sh ${base} '--target-networks=10.44.0.0/24 --listen=0.0.0.0:8443'
}
if test -z "${runtime}"; then
  refused rdp-catalog-without-runtime scripts/install.sh --stage="${stage}" --catalog="${work}/mixed.json" --tls-cert="${work}/tls/cert.pem" --tls-key="${work}/tls/key.pem"
fi
sudo -n groupadd --system keybash-worker
refused existing-account scripts/install.sh ${base}
sudo -n groupdel keybash-worker

no_terminal_refused scripts/install.sh || { echo 'an install whose codes would end up in a file was not refused first' >&2; cat "${work}/refused.err" >&2; exit 1; }
echo 'An install without a terminal to show its codes on is refused before any change'

break_bubblewrap
no_session_refused scripts/install.sh || { echo 'a host that starts no session was not refused for that' >&2; cat "${work}/install.err" >&2; exit 1; }
mend_bubblewrap
reset_host
echo 'A host whose Bubblewrap builds no sandbox is refused, in its own words, before there is any data'

install_ok scripts/install.sh
bootstrap="$(sed -n 's/^Bootstrap code (first account, valid 15 minutes): \([A-Za-z0-9_-]\{43\}\)$/\1/p' "${work}/install.out")"
test "${#bootstrap}" = 43
grep -Eq '^Instance key recovery code: KB1(-[A-Z2-7]{5}){11}-[A-Z2-7]{3}$' "${work}/install.out"
grep -q '^Keybash is installed and running at https://127.0.0.1:8443$' "${work}/install.out"
enabled='keybash-ssh-manager.service keybash-gateway.service'
test -z "${runtime}" || enabled="${enabled} keybash-rdp-manager.service"
for unit in ${enabled}; do
  systemctl is-active --quiet "${unit}"
  test "$(systemctl is-enabled "${unit}")" = enabled
done
# Every request but a page's carries the browser's own page key (ADR 0032).
page_key='Synthetic-page-key-of-one-browser-000000000'
# Verified HTTPS through the test authority, then the printed bootstrap code.
status="$(curl --silent --show-error --cacert "${work}/tls/ca.pem" -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/login)"
test "${status}" = 200
status="$(curl --silent --show-error --cacert "${work}/tls/ca.pem" -o /dev/null -w '%{http_code}' \
  -H 'Origin: https://127.0.0.1:8443' -H 'X-Keybash-Request: 1' -H "X-Keybash-Page-Key: ${page_key}" -H 'Content-Type: application/json' \
  --data "{\"code\":\"${bootstrap}\",\"username\":\"installlab\",\"password\":\"Install lab synthetic passphrase 42!\"}" \
  https://127.0.0.1:8443/api/bootstrap)"
test "${status}" = 204
unset bootstrap
check_owner() {
  actual="$(sudo -n stat -c '%U:%G %a' "$1")"
  test "${actual}" = "$2" || { echo "$1 is ${actual}, expected $2" >&2; exit 1; }
}
check_owner /usr/local/libexec/keybash 'root:root 755'
check_owner /usr/local/libexec/keybash/keybash 'root:root 755'
check_owner /etc/keybash 'root:root 755'
check_owner /etc/keybash/targets.json 'root:root 644'
check_owner /etc/keybash/keys 'keybash-gateway:keybash-gateway 700'
check_owner /etc/keybash/keys/instance.key 'keybash-gateway:keybash-gateway 600'
check_owner /etc/keybash/tls 'keybash-gateway:keybash-gateway 700'
check_owner /etc/keybash/tls/key.pem 'keybash-gateway:keybash-gateway 600'
check_owner /var/lib/keybash 'keybash-gateway:keybash-gateway 700'
check_owner /var/lib/keybash/custody.db 'keybash-gateway:keybash-gateway 600'
check_owner /etc/systemd/system/keybash-gateway.service 'root:root 644'
# The gateway reaches only its target networks, which systemd loaded; without
# --target-networks they are one host network per catalog server.
hosts=10.44.0.8/32
test -z "${runtime}" || hosts=10.44.0.8/32,10.44.0.9/32
bounded() {
  grep -qx 'IPAddressDeny=0.0.0.0/0 ::/0' /etc/systemd/system/keybash-gateway.service &&
    grep -qx "IPAddressAllow=127.0.0.1/32 ::1/128 $(printf '%s' "$1" | tr ',' ' ')" /etc/systemd/system/keybash-gateway.service &&
    grep -q -- " --target-networks=$1\$" /etc/systemd/system/keybash-gateway.service &&
    systemctl show --property=IPAddressAllow keybash-gateway.service | grep -qF "$(printf '%s' "$1" | cut -d , -f 1 | cut -d / -f 1)"
}
bounded "${hosts}" || { echo 'the install has no network boundary' >&2; exit 1; }
# An automatic update of the host leaves the services that hold open sessions
# alone. The file is read as needrestart reads it, and asked about each unit.
leaves_sessions() {
  check_owner /etc/needrestart/conf.d/keybash.conf 'root:root 644' &&
    test "$(perl -e 'our %nrconf; eval do { local (@ARGV, $/) = shift; <> }; die $@ if $@;
      for my $unit (@ARGV) { print "$unit\n" if grep { $unit =~ /$_/ && !$nrconf{override_rc}{$_} } keys %{$nrconf{override_rc}} }' \
      /etc/needrestart/conf.d/keybash.conf keybash-gateway.service keybash-ssh-manager.service keybash-rdp-manager.service \
      keybash-updates.service keybash-alerts.service ssh.service | tr '\n' ' ')" = 'keybash-gateway.service keybash-ssh-manager.service keybash-rdp-manager.service '
}
leaves_sessions || { echo 'an automatic update of the host would end every session' >&2; exit 1; }
# Of the host's /run the running gateway has only the folders of what it asks:
# not D-Bus, not the resolver's, not snapd's. systemd/incoming is one that systemd
# gives every unit with mounts of its own, empty and closed to it.
sees_only_its_own() {
  managers='keybash-manager'
  test -z "${runtime}" || managers='keybash-manager keybash-rdp-manager'
  seen="/proc/$(systemctl show --property=MainPID --value keybash-gateway.service)/root/run"
  saw="$(sudo -n find "${seen}" -mindepth 1 -printf '%P\n' -path "${seen}/keybash-*" -prune | LC_ALL=C sort | tr '\n' ' ')"
  test "${saw}" = "keybash-alerts ${managers} keybash-updates systemd systemd/incoming " || { echo "$1: the gateway has in /run: ${saw}" >&2; exit 1; }
}
sees_only_its_own 'the install'
# Its sandbox is on, not only written down: no capability, a filter on its
# system calls, no device of the host's, and no program but Keybash's own runs
# in it.
sandboxed() {
  own="$(systemctl show --property=MainPID --value keybash-gateway.service)"
  sudo -n grep -qx 'CapBnd:	0000000000000000' "/proc/${own}/status" && sudo -n grep -qx 'Seccomp:	2' "/proc/${own}/status" &&
    sudo -n test ! -e "/proc/${own}/root/dev/kmsg" && sudo -n test -e "/proc/${own}/root/dev/null" &&
    sudo -n grep -Eq ' / / [^ ]*,noexec' "/proc/${own}/mountinfo" && sudo -n grep ' /usr/local/libexec/keybash ' "/proc/${own}/mountinfo" | grep -qv noexec
}
sandboxed || { echo 'the installed gateway runs without its sandbox' >&2; exit 1; }
echo 'Installed service runs, serves verified HTTPS and accepted the printed bootstrap code'

# Keybash takes a new certificate from its two files while it runs (ADR 0037).
# Files root put there, which the gateway's own account may not read, are
# refused in words and the one in use stays; once the account may read them,
# the same process serves them. It takes three minutes, so one of the two
# installs does it.
if test -z "${runtime}"; then
  "${stage}/bin/keybash-test-tls" --address 127.0.0.1 --output "${work}/next-tls" >/dev/null
  print_of() { openssl x509 -in "$1" -noout -fingerprint -sha256; }
  served() { openssl s_client -connect 127.0.0.1:8443 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256; }
  gateway_process() { systemctl show --property=MainPID --value keybash-gateway.service; }
  gateway_said() { sudo -n journalctl --no-pager --output=cat -u keybash-gateway.service | grep -qF "$1"; }
  serves_next() { test "$(served)" = "$(print_of "${work}/next-tls/cert.pem")"; }
  within_three_minutes() {
    tries=0
    until "$@"; do
      tries=$((tries + 1))
      test "${tries}" -lt 90 || return 1
      sleep 2
    done
  }
  certificate_failed() {
    echo "$1" >&2
    sudo -n ls -l /etc/keybash/tls >&2
    sudo -n journalctl --no-pager -n 30 -u keybash-gateway.service >&2 || true
    exit 1
  }
  gateway_before="$(gateway_process)"
  test "$(served)" = "$(print_of "${work}/tls/cert.pem")" || certificate_failed 'the gateway does not serve the certificate it was installed with'
  sudo -n install -o root -g root -m 0600 "${work}/next-tls/cert.pem" /etc/keybash/tls/cert.pem
  sudo -n install -o root -g root -m 0600 "${work}/next-tls/key.pem" /etc/keybash/tls/key.pem
  within_three_minutes gateway_said 'did not take the new certificate: Keybash may not read a file' || certificate_failed 'files the gateway may not read were not told of'
  test "$(served)" = "$(print_of "${work}/tls/cert.pem")" || certificate_failed 'the certificate in use went with a pair that was refused'
  sudo -n chown keybash-gateway:keybash-gateway /etc/keybash/tls/cert.pem /etc/keybash/tls/key.pem
  within_three_minutes serves_next || certificate_failed 'the new certificate was not taken'
  test "$(gateway_process)" = "${gateway_before}" || certificate_failed 'the gateway restarted to take its certificate'
  gateway_said 'took the new certificate; it ends on ' || certificate_failed 'the journal does not say that the certificate was taken'
  # The rest of this lab trusts and gives the pair that is served now.
  cp -- "${work}/next-tls/ca.pem" "${work}/next-tls/cert.pem" "${work}/next-tls/key.pem" "${work}/tls/"
  echo 'A new certificate is served by the process that was running; one it may not read is refused in words'
fi

# The update checker (ADR 0013): its socket listens for the gateway's group
# only, and each connection starts the checker, which asks GitHub and
# answers. With no release published yet the answer is R; once there is one,
# F with its list. Another account is refused the socket.
# A helper answers one connection and ends, and one that came just before its
# end is closed without a word: the gateway asks once more, and so do these.
ask_checker() {
  sudo -n setpriv --reuid="$1" --regid="$1" --clear-groups --reset-env -- python3 -I -c '
import socket, time
data = b""
for last in False, True:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(45)
    try:
        s.connect("/run/keybash-updates/check.sock")
    except OSError:
        print("refused")
        raise SystemExit
    try:
        while chunk := s.recv(65536):
            data += chunk
    except ConnectionError:
        pass
    if data or last:
        break
    time.sleep(1)
head = b"keybash-release-list 1\n"
print(chr(data[len(head)]) if data.startswith(head) and len(data) > len(head) else "malformed")
'
}
checker_works() {
  systemctl is-active --quiet keybash-updates.socket && test "$(systemctl is-enabled keybash-updates.socket)" = enabled &&
    test "$(sudo -n stat -c '%U:%G %a %F' /run/keybash-updates/check.sock)" = 'root:keybash-gateway 660 socket' &&
    case "$(ask_checker keybash-gateway)" in R | F) true ;; *) false ;; esac &&
    test "$(ask_checker keybash-worker)" = refused
}
check_owner /etc/systemd/system/keybash-updates.socket 'root:root 644'
check_owner /etc/systemd/system/keybash-updates.service 'root:root 644'
checker_failed() {
  echo "$1: the update checker answers the gateway $(ask_checker keybash-gateway), another account $(ask_checker keybash-worker)" >&2
  sudo -n journalctl --no-pager -n 30 -u keybash-updates.service -u keybash-updates.socket >&2 || true
  exit 1
}
checker_works || checker_failed 'an install has no working update checker'
echo 'The update checker answers the gateway, from GitHub, and refuses another account'

# The alert sender (ADR 0024): its socket too is the gateway group's only.
# The gateway's request for a Telegram bot token Telegram never issued goes
# out through the sender's sandbox, over verified TLS, and comes back A, the
# sign-in refused. Another account is refused the socket.
ask_sender() {
  sudo -n setpriv --reuid="$1" --regid="$1" --clear-groups --reset-env -- python3 -I -c '
import socket, struct, time
fields = [b"1:" + b"A" * 35, b"-1001", b"T 1 0"]
request = b"keybash-alert 2\nT" + bytes([len(fields)]) + b"".join(struct.pack(">H", len(f)) + f for f in fields)
data = b""
for last in False, True:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(45)
    try:
        s.connect("/run/keybash-alerts/send.sock")
    except OSError:
        print("refused")
        raise SystemExit
    try:
        s.sendall(request)
        s.shutdown(socket.SHUT_WR)
        while chunk := s.recv(65536):
            data += chunk
    except OSError as e:
        if not isinstance(e, ConnectionError) and e.errno != 107:
            raise
    if data or last:
        break
    time.sleep(1)
head = b"keybash-alert-status 1\n"
print(chr(data[len(head)]) if data.startswith(head) and len(data) == len(head) + 1 else "malformed")
'
}
# Telegram, or a runner's way to it, is away now and then: U is no answer, W
# is asked to wait. The gateway sends such an alert again (ADR 0024). So does
# this, sooner, and says what Telegram answers the runner itself, outside the
# sandbox. Every other answer counts as it is.
sender_answer() {
  for pause in 2 5 10 20 0; do
    answer="$(ask_sender keybash-gateway)"
    case "${answer}" in U | W) ;; *) break ;; esac
    test "${pause}" -gt 0 || break
    outside="$(curl --silent --show-error --max-time 10 --output /dev/null --write-out '%{http_code} in %{time_total} s' \
      https://api.telegram.org/bot1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/getMe 2>&1)" || true
    echo "The alert sender answered ${answer}; outside its sandbox Telegram answered: ${outside}. Again in ${pause} s." >&2
    sleep "${pause}"
  done
  echo "${answer}"
}
sender_works() {
  systemctl is-active --quiet keybash-alerts.socket && test "$(systemctl is-enabled keybash-alerts.socket)" = enabled &&
    test "$(sudo -n stat -c '%U:%G %a %F' /run/keybash-alerts/send.sock)" = 'root:keybash-gateway 660 socket' &&
    test "$(sender_answer)" = A &&
    test "$(ask_sender keybash-worker)" = refused
}
check_owner /etc/systemd/system/keybash-alerts.socket 'root:root 644'
check_owner /etc/systemd/system/keybash-alerts.service 'root:root 644'
sender_failed() {
  echo "$1: the alert sender answers the gateway $(ask_sender keybash-gateway), another account $(ask_sender keybash-worker)" >&2
  sudo -n journalctl --no-pager -n 30 -u keybash-alerts.service -u keybash-alerts.socket >&2 || true
  exit 1
}
sender_works || sender_failed 'an install has no working alert sender'
echo 'The alert sender takes the gateway'"'"'s request to Telegram and back, and refuses another account'

# A sender that cannot start for a time, on a host out of memory or in the
# middle of a change, does not take its socket with it: alerts go out again as
# soon as it starts again, and nobody has to notice.
broken=/etc/systemd/system/keybash-alerts.service.d
sudo -n mkdir "${broken}"
printf '[Service]\nExecStart=\nExecStart=/bin/false\n' | sudo -n tee "${broken}/fails.conf" > /dev/null
sudo -n systemctl daemon-reload
for attempt in 1 2 3 4; do
  test "$(ask_sender keybash-gateway)" = malformed || { echo "attempt ${attempt}: a sender that cannot start answered" >&2; exit 1; }
done
systemctl show --property=ExecStart keybash-alerts.service | grep -q /bin/false || { echo 'the sender was not made to fail' >&2; exit 1; }
systemctl is-active --quiet keybash-alerts.socket || sender_failed 'a sender that cannot start took its socket with it'
sudo -n rm -r "${broken}"
sudo -n systemctl daemon-reload
sudo -n systemctl reset-failed keybash-alerts.service
sender_works || sender_failed 'the alert sender did not come back after failed starts'
echo 'An alert sender that cannot start leaves its socket open, and works again once it can'

# --- Upgrade ------------------------------------------------------------------
# Stage B is stage A with an SSH worker that differs only in its build ID, so
# its digest is new and every unit that pins it must change.
sum_of() { sha256sum -- "$1" | cut -d ' ' -f 1; }
stage_b="${work}/stage-b"
cp -R "${stage}" "${stage_b}"
CGO_ENABLED=0 go build -trimpath -ldflags=-buildid=keybash-upgrade-lab -o "${stage_b}/bin/keybash-ssh-worker" ./cmd/keybash-ssh-worker
worker_a="$(sum_of "${stage}/bin/keybash-ssh-worker")"
worker_b="$(sum_of "${stage_b}/bin/keybash-ssh-worker")"
test "${worker_a}" != "${worker_b}"
snapshot() {
  installed
  sudo -n sha256sum /var/lib/keybash/custody.db
}
# All of it but the database, which says of every stop and every start of
# Keybash that it was. What an upgrade that failed did to the database is told
# by whether the account of before signs in again.
installed() {
  sudo -n sha256sum /usr/local/libexec/keybash/* /etc/sysusers.d/keybash.conf
  sudo -n find /etc/needrestart/conf.d -name 'keybash*' -exec sha256sum {} + | sort
  # Every Keybash unit file, and which are enabled.
  sudo -n find /etc/systemd/system -maxdepth 1 -name 'keybash*' -type f -exec sha256sum {} + | sort
  sudo -n find /etc/systemd/system -mindepth 2 -maxdepth 2 -name 'keybash*' -type l | sort
  if test -d /usr/local/lib/keybash; then sudo -n find /usr/local/lib/keybash -type f -exec sha256sum {} + | sort; fi
}
serves() { test "$(curl --silent --show-error --cacert "${work}/tls/ca.pem" -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/login)" = 200; }
signs_in() {
  status="$(curl --silent --show-error --cacert "${work}/tls/ca.pem" -o /dev/null -w '%{http_code}' \
    -H 'Origin: https://127.0.0.1:8443' -H 'X-Keybash-Request: 1' -H "X-Keybash-Page-Key: ${page_key}" -H 'Content-Type: application/json' \
    --data '{"username":"installlab","password":"Install lab synthetic passphrase 42!"}' https://127.0.0.1:8443/api/session)"
  test "${status}" = 204
}
pinned() {
  grep -q -- "--worker-digest=$1 " /etc/systemd/system/keybash-gateway.service &&
    grep -q -- "--worker-sha256=$1 " /etc/systemd/system/keybash-ssh-manager.service &&
    test "$(sum_of /usr/local/libexec/keybash/keybash-ssh-worker)" = "$1"
}
# What one run of the upgrade keeps for itself.
work_left() { test -n "$(sudo -n find /run -maxdepth 1 -name 'keybash-upgrade.*' -print -quit)"; }
# refused_upgrade LABEL UPGRADER ARGS...: refused first, nothing left behind,
# and the host and the running service are exactly as before.
refused_upgrade() {
  label="$1" upgrader="$2"
  shift 2
  before="$(snapshot)"
  if sudo -n sh "${upgrader}" "$@" >"${work}/upgrade.out" 2>"${work}/upgrade.err"; then
    echo "upgrade accepted: ${label}" >&2
    return 1
  fi
  if ! grep -q '^upgrade refused: ' "${work}/upgrade.err" || test "$(snapshot)" != "${before}" || work_left ||
    ! systemctl is-active --quiet keybash-gateway.service; then
    echo "upgrade did not refuse before changing the host: ${label}" >&2
    return 1
  fi
  echo "Upgrade refused before any change: ${label} ($(cut -c1-80 "${work}/upgrade.err"))"
}
# A backup is named by the second, so two upgrades never share one. The lab
# also upgrades seconds apart, after failures it causes on purpose, and
# systemd refuses a loaded unit's sixth start within ten seconds
# (start-limit-hit), which no real upgrade comes near. So each lab upgrade
# starts from a clear count; the starts one upgrade makes still count.
next_upgrade() {
  sleep 1
  sudo -n systemctl reset-failed 'keybash*'
}
upgrade_ok() {
  next_upgrade
  if ! sudo -n sh "$1" --stage="$2" >"${work}/upgrade.out" 2>"${work}/upgrade.err"; then
    cat "${work}/upgrade.err" >&2
    sudo -n journalctl --no-pager -n 60 -u keybash-gateway.service -u keybash-ssh-manager.service -u keybash-rdp-manager.service >&2 || true
    return 1
  fi
  grep -q '^Keybash is upgraded and running' "${work}/upgrade.out"
}
signs_in

if sh scripts/upgrade.sh --stage="${stage_b}" >/dev/null 2>"${work}/upgrade.err" || ! grep -q '^upgrade refused: run as root' "${work}/upgrade.err"; then
  echo 'upgrade ran without root' >&2
  exit 1
fi
stage_lacking="${work}/stage-lacking"
cp -R "${stage_b}" "${stage_lacking}"
rm -f -- "${stage_lacking}/bin/keybash-service-check"
stage_mode="${work}/stage-mode"
cp -R "${stage_b}" "${stage_mode}"
if test -n "${runtime}"; then rm -rf -- "${stage_mode}/runtime"; else mkdir "${stage_mode}/runtime"; fi
refused_upgrade unknown-option scripts/upgrade.sh --stage="${stage_b}" --force
refused_upgrade relative-stage scripts/upgrade.sh --stage=stage-b
refused_upgrade stage-lacks-program scripts/upgrade.sh --stage="${stage_lacking}"
refused_upgrade other-mode scripts/upgrade.sh --stage="${stage_mode}"
# One at a time: the unit's name is taken as long as an upgrade runs.
sudo -n systemd-run --quiet --collect --unit=keybash-upgrade sleep 600
before="$(snapshot)"
if sudo -n sh scripts/upgrade.sh --stage="${stage_b}" >/dev/null 2>"${work}/upgrade.err" ||
  ! grep -q '^upgrade refused: another upgrade is running' "${work}/upgrade.err" || test "$(snapshot)" != "${before}"; then
  echo 'upgrade ran beside another upgrade' >&2
  exit 1
fi
if sudo -n sh scripts/uninstall.sh >/dev/null 2>"${work}/upgrade.err" ||
  ! grep -q '^uninstall refused: an upgrade is running' "${work}/upgrade.err" || test "$(snapshot)" != "${before}"; then
  echo 'uninstall ran beside an upgrade' >&2
  exit 1
fi
sudo -n systemctl stop keybash-upgrade.service
# A unit edited by hand is refused: its settings could not be read back.
sudo -n cp -p /etc/systemd/system/keybash-gateway.service "${work}/gateway.unit"
edit_unit() { printf '%s\n' '# edited by hand' | sudo -n tee -a /etc/systemd/system/keybash-gateway.service >/dev/null; }
edit_unit
refused_upgrade edited-unit scripts/upgrade.sh --stage="${stage_b}"
sudo -n cp -p "${work}/gateway.unit" /etc/systemd/system/keybash-gateway.service

upgrade_ok scripts/upgrade.sh "${stage_b}"
pinned "${worker_b}" || { echo 'the upgrade did not pin the new worker everywhere' >&2; exit 1; }
for unit in ${enabled}; do
  systemctl is-active --quiet "${unit}"
  test "$(systemctl is-enabled "${unit}")" = enabled
done
serves
signs_in || { echo 'the account made before the upgrade no longer signs in' >&2; exit 1; }
backup="$(sudo -n find /var/backups/keybash -mindepth 1 -maxdepth 1 -type d)"
test "$(printf '%s\n' "${backup}" | wc -l)" = 1
test "$(sudo -n sha256sum "${backup}/bin/keybash-ssh-worker" | cut -d ' ' -f 1)" = "${worker_a}"
check_owner /var/backups/keybash 'root:root 700'
check_owner "${backup}" 'root:root 700'
check_owner "${backup}/custody.db" 'keybash-gateway:keybash-gateway 600'
if work_left; then echo 'the upgrade left its work directory behind' >&2; exit 1; fi
echo 'Upgrade pinned the new worker, kept the account and left a root-only backup'

# The upgrade kept the network boundary. An install from before it, whose
# gateway unit the plan wrote without one, gets one host network per catalog
# server. --target-networks names others, and later upgrades keep them; it is
# refused before any change when it leaves a server out.
bounded "${hosts}" || { echo 'the upgrade lost the network boundary' >&2; exit 1; }
# A unit whose lines the kernel does not keep to does not start: here the line
# is gone, and the unit's own check says what a kernel without it would.
sudo -n cp -p /etc/systemd/system/keybash-gateway.service "${work}/bounded.unit"
sudo -n sed -i '/^IPAddressDeny=/d' /etc/systemd/system/keybash-gateway.service
sudo -n systemctl daemon-reload
asked="$(date +%s)"
if sudo -n systemctl restart keybash-gateway.service 2>/dev/null; then echo 'the gateway started without its network boundary' >&2; exit 1; fi
sudo -n systemctl stop keybash-gateway.service
sudo -n journalctl --sync
sudo -n journalctl --quiet --no-pager --output=cat --since="@${asked}" -u keybash-gateway.service |
  grep -q '^the kernel does not keep a service on this host from the addresses it must not reach' || { echo 'the gateway did not say why it does not start' >&2; exit 1; }
sudo -n cp -p "${work}/bounded.unit" /etc/systemd/system/keybash-gateway.service
sudo -n systemctl daemon-reload
sudo -n systemctl reset-failed 'keybash*'
sudo -n systemctl start keybash-gateway.service
# systemd says "started" once the program runs; its port opens a moment later.
for _ in $(seq 100); do if serves 2>/dev/null; then break; fi; sleep 0.1; done
bounded "${hosts}" && serves || { echo 'the gateway did not come back with its network boundary' >&2; exit 1; }
echo 'The gateway starts with its network boundary only'
refused_upgrade no-network-boundary scripts/upgrade.sh --stage="${unheld}" &&
  grep -q '^upgrade refused: no service on this host could be kept to its networks\. lab: no boundary here$' "${work}/upgrade.err" ||
  { echo 'an upgrade on a host that keeps no service to its networks was not refused for that' >&2; exit 1; }
sudo -n sed -i -e '/^IPAddressDeny=/d' -e '/^IPAddressAllow=/d' -e '/ --role=network$/d' -e 's| --target-networks=[^ ]*$||' /etc/systemd/system/keybash-gateway.service
sudo -n rm -f -- /etc/needrestart/conf.d/keybash.conf
sudo -n systemctl daemon-reload
if grep -q 'IPAddress\|--role=network\|--target-networks' /etc/systemd/system/keybash-gateway.service; then echo 'the older unit was not reconstructed' >&2; exit 1; fi
upgrade_ok scripts/upgrade.sh "${stage_b}"
bounded "${hosts}" || { echo 'an install from before the boundary did not get one' >&2; exit 1; }
sees_only_its_own 'an install from before the boundary, upgraded'
leaves_sessions || { echo 'an older install did not get the file for automatic updates' >&2; exit 1; }
refused_upgrade server-outside-networks scripts/upgrade.sh --stage="${stage_b}" --target-networks=10.45.0.0/24
next_upgrade
sudo -n sh scripts/upgrade.sh --stage="${stage_b}" --target-networks=10.44.0.0/24 >"${work}/upgrade.out" 2>"${work}/upgrade.err" ||
  { cat "${work}/upgrade.err" >&2; exit 1; }
bounded 10.44.0.0/24 || { echo 'the upgrade did not set the named networks' >&2; exit 1; }
upgrade_ok scripts/upgrade.sh "${stage_b}"
bounded 10.44.0.0/24 || { echo 'the next upgrade did not keep the named networks' >&2; exit 1; }
serves
signs_in
echo 'Upgrades keep, set and add the network boundary, and refuse networks that leave a server out'

# Releases, stamped as scripts/build-release.sh stamps them, go forward; an
# older one is refused before any change until --back asks for it.
stage_v="${work}/stage-v"
cp -R "${stage_b}" "${stage_v}"
as_release() {
  at="github.com/denyfirst/keybash/internal/version"
  CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags "-s -w -X ${at}.name=$1 -X ${at}.commit=$(git rev-parse HEAD) -X ${at}.stamp=$(git log -1 --format=%ct HEAD)" -o "${stage_v}/bin/keybash" ./cmd/keybash
  "${stage_v}/bin/keybash" version | grep -q "^keybash $1[ ,]"
}
runs_release() { /usr/local/libexec/keybash/keybash version | grep -q "^keybash $1[ ,]"; }
as_release v9.10.0
upgrade_ok scripts/upgrade.sh "${stage_v}" && runs_release v9.10.0 || { echo 'a build from source did not go on to a release' >&2; exit 1; }
for older in v9.9.0 v9.10.0-rc2; do
  as_release "${older}"
  refused_upgrade "older-${older}" scripts/upgrade.sh --stage="${stage_v}" && runs_release v9.10.0 &&
    grep -q "^upgrade refused: this stage is ${older}, older than the installed v9\.10\.0: " "${work}/upgrade.err" ||
    { echo "an upgrade to the older ${older} was not refused for that" >&2; exit 1; }
done
next_upgrade
sudo -n sh scripts/upgrade.sh --stage="${stage_v}" --back >"${work}/upgrade.out" 2>"${work}/upgrade.err" && runs_release v9.10.0-rc2 && serves && signs_in ||
  { echo 'an upgrade told to go back did not' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
upgrade_ok scripts/upgrade.sh "${stage_b}"
echo 'A release goes back to an older one only when asked to'

# The aggregate limits are kept, an upgrade that names one replaces it, and a
# limit the plan or the upgrader refuses changes nothing.
slice_limits() { sed -n -e 's/^CPUQuota=//p' -e 's/^MemoryMax=//p' -e 's/^TasksMax=//p' /etc/systemd/system/keybash.slice | tr '\n' ' '; }
refused_upgrade cpu-below-plan scripts/upgrade.sh --stage="${stage_b}" --cpu-percent=5
refused_upgrade memory-with-unit scripts/upgrade.sh --stage="${stage_b}" --memory-mib=1G
refused_upgrade tasks-empty scripts/upgrade.sh --stage="${stage_b}" --tasks=
next_upgrade
sudo -n sh scripts/upgrade.sh --stage="${stage_b}" --cpu-percent=300 --memory-mib=1536 --tasks=600 >"${work}/upgrade.out" 2>"${work}/upgrade.err" ||
  { cat "${work}/upgrade.err" >&2; exit 1; }
test "$(slice_limits)" = '300% 1536M 600 ' || { echo "the upgrade did not set the named limits: $(slice_limits)" >&2; exit 1; }
test "$(cat /sys/fs/cgroup/keybash.slice/cpu.max)" = '300000 100000' || { echo 'the slice does not run at the new CPU limit' >&2; exit 1; }
upgrade_ok scripts/upgrade.sh "${stage_b}"
test "$(slice_limits)" = '300% 1536M 600 ' || { echo 'the next upgrade did not keep the limits' >&2; exit 1; }
serves
signs_in
echo 'Upgrades keep and replace the aggregate limits, and refuse limits that are not plain numbers in range'

# Stage C passes every check, and says which release it is, but its gateway
# never serves: the upgrade must put the previous programs, units and database
# back and start them.
stage_c="${work}/stage-c"
cp -R "${stage_b}" "${stage_c}"
mv "${stage_c}/bin/keybash" "${stage_c}/bin/keybash-real"
# Told to, once, it spoils the database, as a new version may that writes what
# the old one cannot read; or it leaves in its own folder what a gateway
# somebody has taken over could: names that lead to a file of root's. A
# program, not a script: what the gateway runs as may start no other.
cat > "${work}/stage-c.go" <<END
package main

import (
	"os"
	"strings"
	"syscall"
)

func main() {
	if len(os.Args) > 1 && (strings.HasPrefix(os.Args[1], "check-") || os.Args[1] == "version") {
		_ = syscall.Exec("${stage_c}/bin/keybash-real", os.Args, os.Environ())
		os.Exit(1)
	}
	if os.Chdir("/var/lib/keybash") != nil {
		os.Exit(1)
	}
	if os.Remove("spoil") == nil {
		_ = os.WriteFile("custody.db", []byte("spoilt"), 0o600)
	}
	if _, err := os.Lstat("plant"); err == nil {
		_, _ = os.Remove("custody.db"), os.Remove("custody.db.back")
		if os.Symlink("${work}/victim", "custody.db") == nil && os.Symlink("${work}/victim", "custody.db.back") == nil {
			_ = os.Remove("plant")
		}
	}
	os.Exit(1)
}
END
CGO_ENABLED=0 go build -o "${stage_c}/bin/keybash" "${work}/stage-c.go"
broken_upgrade() {
  next_upgrade
  before="$(installed)"
  if sudo -n sh "$1" --stage="${stage_c}" >"${work}/upgrade.out" 2>"${work}/upgrade.err"; then return 1; fi
  grep -q '^upgrade failed: ' "${work}/upgrade.err" && grep -q '^The previous version is back and running' "${work}/upgrade.err" &&
    test "$(installed)" = "${before}" && serves && signs_in
}
sudo -n touch /var/lib/keybash/spoil
broken_upgrade scripts/upgrade.sh || { echo 'a failed upgrade did not put the previous version back' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
sudo -n test ! -e /var/lib/keybash/spoil || { echo 'the lab gateway spoilt no database' >&2; exit 1; }
echo 'A failed upgrade put the previous programs, units and database back and started them'
printf '%s\n' untouched > "${work}/victim"
sudo -n touch /var/lib/keybash/plant
broken_upgrade scripts/upgrade.sh || { echo 'links in the data folder kept a failed upgrade from going back' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
sudo -n test ! -e /var/lib/keybash/plant || { echo 'the lab gateway planted no links' >&2; exit 1; }
test "$(cat "${work}/victim")" = untouched || { echo 'root wrote through a link in the data folder' >&2; exit 1; }
sudo -n test ! -L /var/lib/keybash/custody.db
check_owner /var/lib/keybash/custody.db 'keybash-gateway:keybash-gateway 600'
echo 'Going back, root follows no name the gateway left in its folder'

# So must an upgrade after which no session can start, though the gateway
# serves: here Bubblewrap changed since the last one.
sessionless_upgrade() {
  next_upgrade
  before="$(installed)"
  break_bubblewrap
  if sudo -n sh "$1" --stage="${stage_b}" >"${work}/upgrade.out" 2>"${work}/upgrade.err"; then
    mend_bubblewrap
    return 1
  fi
  mend_bubblewrap
  grep -q '^upgrade failed: no session can start with the new version (keybash check-sessions)\. .* did not start: its sandbox said "bwrap: lab: no sandbox here"$' "${work}/upgrade.err" &&
    grep -q '^The previous version is back and running' "${work}/upgrade.err" && test "$(installed)" = "${before}" && serves && signs_in
}
sessionless_upgrade scripts/upgrade.sh || { echo 'an upgrade after which no session starts was not put back for that' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
echo 'An upgrade after which no session can start put the previous version back and said why'

# The terminal closes: sudo and the shell in it end, the upgrade does not.
wait_for() {
  tries=0
  until "$@"; do
    tries=$((tries + 1))
    test "${tries}" -lt 1200 || return 1
    sleep 0.1
  done
}
upgrade_state() { systemctl show -p ActiveState --value keybash-upgrade.service; }
upgrade_runs() { test "$(upgrade_state)" = active; }
upgrade_over() { test "$(upgrade_state)" = inactive; }
gateway_down() { ! systemctl is-active --quiet keybash-gateway.service; }
next_upgrade
asked="$(date +%s)"
script --echo never -qec "sudo -n sh scripts/upgrade.sh --stage='${stage}'" /dev/null </dev/null >/dev/null 2>&1 &
terminal=$!
wait_for upgrade_runs
kill -KILL "${terminal}"
wait "${terminal}" 2>/dev/null || true
upgrade_runs || { echo 'the upgrade was over, or ended, when its terminal closed' >&2; exit 1; }
wait_for upgrade_over
sudo -n journalctl --sync
sudo -n journalctl --quiet --no-pager --output=cat --since="@${asked}" -u keybash-upgrade.service > "${work}/upgrade.out"
grep -q '^Keybash is upgraded and running' "${work}/upgrade.out" && pinned "${worker_a}" && serves && signs_in ||
  { echo 'an upgrade did not outlive its terminal' >&2; cat "${work}/upgrade.out" >&2; exit 1; }
sudo -n rm -rf -- /run/keybash-upgrade.??????
echo 'An upgrade goes on when its terminal closes, and the journal says how it ended'

# Told to end while Keybash is stopped, it starts the previous version again.
next_upgrade
before="$(installed)"
sudo -n sh scripts/upgrade.sh --stage="${stage_b}" >"${work}/upgrade.out" 2>"${work}/upgrade.err" &
upgrading=$!
wait_for gateway_down
sudo -n systemctl stop keybash-upgrade.service
if wait "${upgrading}" || ! grep -q '^The previous version is back and running' "${work}/upgrade.err" ||
  test "$(installed)" != "${before}" || ! serves || ! signs_in; then
  echo 'an upgrade told to end did not put the previous version back' >&2
  cat "${work}/upgrade.err" >&2
  exit 1
fi
echo 'An upgrade told to end puts the previous version back'

# A full disk is met while Keybash still runs.
next_upgrade
before="$(snapshot)"
gateway_pid="$(systemctl show -p MainPID --value keybash-gateway.service)"
sudo -n mount -t tmpfs -o size=4m,mode=0700 tmpfs /var/backups/keybash
if sudo -n sh scripts/upgrade.sh --stage="${stage_b}" >"${work}/upgrade.out" 2>"${work}/upgrade.err" ||
  ! grep -q '^upgrade failed: the copies of the previous version' "${work}/upgrade.err" ||
  ! grep -q '^Nothing was replaced; the running version is unchanged' "${work}/upgrade.err" ||
  test -n "$(sudo -n find /var/backups/keybash -mindepth 1 -print -quit)" || test "$(snapshot)" != "${before}" ||
  test "$(systemctl show -p MainPID --value keybash-gateway.service)" != "${gateway_pid}"; then
  echo 'a full disk did not stop an upgrade before its first change' >&2
  cat "${work}/upgrade.err" >&2
  exit 1
fi
sudo -n umount /var/backups/keybash
echo 'A full disk stops an upgrade while Keybash runs, and leaves nothing behind'

# An install from before the update checker has neither of its units. A
# failed upgrade leaves it so; a good one adds both, and the checker works.
no_checker() {
  sudo -n systemctl disable --now keybash-updates.socket 2>/dev/null
  sudo -n rm -f /etc/systemd/system/keybash-updates.socket /etc/systemd/system/keybash-updates.service
  sudo -n rm -rf /run/keybash-updates
  sudo -n systemctl daemon-reload
}
checker_absent() {
  test ! -e /etc/systemd/system/keybash-updates.socket && test ! -e /etc/systemd/system/keybash-updates.service &&
    test ! -e /etc/systemd/system/sockets.target.wants/keybash-updates.socket && ! systemctl is-active --quiet keybash-updates.socket
}
no_checker
broken_upgrade scripts/upgrade.sh || { echo 'a failed upgrade of an install without the checker was not put back' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
checker_absent || { echo 'a failed upgrade left the update checker behind' >&2; exit 1; }
upgrade_ok scripts/upgrade.sh "${stage_b}"
checker_works || checker_failed 'an upgrade did not add a working update checker'
sees_only_its_own 'an upgrade that adds the update checker'
sudo -n rm -f /etc/systemd/system/keybash-updates.service
sudo -n systemctl daemon-reload
refused_upgrade half-a-checker scripts/upgrade.sh --stage="${stage_b}"
sudo -n systemctl disable --now keybash-updates.socket 2>/dev/null
sudo -n rm -f /etc/systemd/system/keybash-updates.socket
sudo -n systemctl daemon-reload
upgrade_ok scripts/upgrade.sh "${stage_b}"
checker_works || checker_failed 'the upgrade after a half-removed checker did not add a working one'
serves
signs_in
echo 'An upgrade adds the update checker to an install without it, a failed one does not, and half a checker is refused'

# The same for the alert sender (ADR 0024), alone and together with the
# checker, and half a sender is refused by name.
no_sender() {
  sudo -n systemctl disable --now keybash-alerts.socket 2>/dev/null
  sudo -n rm -f /etc/systemd/system/keybash-alerts.socket /etc/systemd/system/keybash-alerts.service
  sudo -n rm -rf /run/keybash-alerts
  sudo -n systemctl daemon-reload
}
sender_absent() {
  test ! -e /etc/systemd/system/keybash-alerts.socket && test ! -e /etc/systemd/system/keybash-alerts.service &&
    test ! -e /etc/systemd/system/sockets.target.wants/keybash-alerts.socket && ! systemctl is-active --quiet keybash-alerts.socket
}
no_sender
broken_upgrade scripts/upgrade.sh || { echo 'a failed upgrade of an install without the sender was not put back' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
sender_absent || { echo 'a failed upgrade left the alert sender behind' >&2; exit 1; }
upgrade_ok scripts/upgrade.sh "${stage_b}"
sender_works || sender_failed 'an upgrade did not add a working alert sender'
no_checker
no_sender
broken_upgrade scripts/upgrade.sh || { echo 'a failed upgrade of an install without both was not put back' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
checker_absent && sender_absent || { echo 'a failed upgrade left the checker or the sender behind' >&2; exit 1; }
upgrade_ok scripts/upgrade.sh "${stage_b}"
checker_works || checker_failed 'an upgrade that adds both did not add a working update checker'
sender_works || sender_failed 'an upgrade that adds both did not add a working alert sender'
sees_only_its_own 'an upgrade that adds both'
sudo -n systemctl disable --now keybash-alerts.socket 2>/dev/null
sudo -n rm -f /etc/systemd/system/keybash-alerts.socket
sudo -n systemctl daemon-reload
refused_upgrade half-a-sender scripts/upgrade.sh --stage="${stage_b}"
grep -q "^upgrade refused: only one of the alert sender's two units is installed" "${work}/upgrade.err" ||
  { echo 'half a sender was refused for another reason' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
sudo -n rm -f /etc/systemd/system/keybash-alerts.service
sudo -n systemctl daemon-reload
upgrade_ok scripts/upgrade.sh "${stage_b}"
sender_works || sender_failed 'the upgrade after a half-removed sender did not add a working one'
serves
signs_in
echo 'An upgrade adds the alert sender, alone or with the checker; a failed one does not, and half a sender is refused'

# Mutations on a copy of the upgrader, never the repository file. Each must
# make the check it targets fail; a real upgrade then leaves the host working.
fresh_upgrader() { cp scripts/upgrade.sh "${work}/upgrader.sh"; }
mutate_upgrader() {
  test "$(grep -cF -- "$1" "${work}/upgrader.sh")" = 1 || { echo "upgrader mutation anchor missing: $1" >&2; exit 1; }
  awk -v old="$1" -v new="$2" '{ i = index($0, old); if (i) $0 = substr($0, 1, i - 1) new substr($0, i + length(old)); print }' \
    "${work}/upgrader.sh" > "${work}/upgrader.next"
  mv "${work}/upgrader.next" "${work}/upgrader.sh"
}
escaped_upgrade() { echo "upgrader mutation escaped: $1" >&2; exit 1; }
# Refusing direction: without the plan check, an edited unit is upgraded over.
fresh_upgrader
mutate_upgrader 'cmp -s "${work}/installed/${unit}" "${systemd}/${unit}" ||' 'true ||'
edit_unit
if refused_upgrade edited-unit "${work}/upgrader.sh" --stage="${stage_b}" >/dev/null 2>&1; then escaped_upgrade skip-unit-check; fi
# Restoring direction: without restore, a failed upgrade leaves the host down.
fresh_upgrader
mutate_upgrader '  unswap || return 1' '  true'
if broken_upgrade "${work}/upgrader.sh" >/dev/null 2>&1; then escaped_upgrade skip-restore; fi
upgrade_ok scripts/upgrade.sh "${stage}"
pinned "${worker_a}"
# Restoring direction: without its database too, the old version does not run.
# The line the upgrade names for that puts it back by hand.
fresh_upgrader
mutate_upgrader 'then database_back || phase=database; fi' 'then true; fi'
sudo -n touch /var/lib/keybash/spoil
if broken_upgrade "${work}/upgrader.sh" >/dev/null 2>&1; then escaped_upgrade skip-database; fi
newest="$(sudo -n find /var/backups/keybash -mindepth 1 -maxdepth 1 -type d | sort | tail -n 1)"
sudo -n install -o keybash-gateway -g keybash-gateway -m 0600 "${newest}/custody.db" /var/lib/keybash/custody.db
upgrade_ok scripts/upgrade.sh "${stage}"
serves
signs_in
# Cut off between two renames, as by a machine that goes down, it leaves a host
# without Keybash. The next upgrade takes back what is half done, and upgrades.
fresh_upgrader
mutate_upgrader 'mv -T -- "${path}.new" "${path}"' \
  'test "${path##*/}" != keybash-ssh-manager.service || kill -KILL $$; mv -T -- "${path}.new" "${path}"'
next_upgrade
if sudo -n sh "${work}/upgrader.sh" --stage="${stage_b}" >"${work}/upgrade.out" 2>"${work}/upgrade.err" ||
  ! grep -q '^upgrade failed: it was cut off. Run the same line again' "${work}/upgrade.err" ||
  test -e /etc/systemd/system/keybash-ssh-manager.service || test ! -e /etc/systemd/system/keybash-ssh-manager.service.old ||
  serves 2>/dev/null; then
  echo 'the lab cut no upgrade off in the middle' >&2
  cat "${work}/upgrade.err" >&2
  exit 1
fi
upgrade_ok scripts/upgrade.sh "${stage_b}"
grep -q '^An upgrade that was cut off has been taken back' "${work}/upgrade.out"
pinned "${worker_b}"
test -z "$(sudo -n find /usr/local/libexec /usr/local/lib/keybash /etc/systemd/system /etc/needrestart/conf.d /var/backups/keybash -maxdepth 1 \
  \( -name '*.new' -o -name '*.old' -o -name '*.part' \) -print -quit)"
serves
signs_in
echo 'An upgrade cut off in the middle is taken back by the next one, which then upgrades'
# Refusing direction: an upgrade that starts no session must not stay.
fresh_upgrader
mutate_upgrader 'sessions_start || {' 'true || {'
if sessionless_upgrade "${work}/upgrader.sh" >/dev/null 2>&1; then escaped_upgrade skip-session-check; fi
# Accepting direction: one that starts sessions must.
fresh_upgrader
mutate_upgrader 'check-sessions "$@"' 'check-session "$@"'
if upgrade_ok "${work}/upgrader.sh" "${stage_b}" 2>/dev/null; then escaped_upgrade wrong-session-check; fi
# Accepting direction: a valid upgrade must pin the worker it installs.
fresh_upgrader
mutate_upgrader '--worker-digest="${new_worker}" ${new_rdp}' '--worker-digest="${old_worker}" ${new_rdp}'
if upgrade_ok "${work}/upgrader.sh" "${stage}" 2>/dev/null && pinned "${worker_a}"; then escaped_upgrade pin-installed-worker; fi
upgrade_ok scripts/upgrade.sh "${stage}"
pinned "${worker_a}"
serves
# Accepting direction: an install without the checker must get it.
no_checker
fresh_upgrader
mutate_upgrader 'for unit in ${units} ${added}; do install' 'for unit in ${units}; do install'
if upgrade_ok "${work}/upgrader.sh" "${stage}" 2>/dev/null && checker_works; then escaped_upgrade skip-adding-checker; fi
upgrade_ok scripts/upgrade.sh "${stage}"
checker_works || checker_failed 'the upgrade after the skip-adding-checker mutant did not add a working checker'
# Restoring direction: a failed upgrade must take back the units it added.
no_checker
fresh_upgrader
mutate_upgrader 'rm -f -- "${path}.old" || return 1' 'mv -T -- "${path}.new" "${path}"; rm -f -- "${path}.old"'
if broken_upgrade "${work}/upgrader.sh" >/dev/null 2>&1 && checker_absent; then escaped_upgrade keep-added-checker; fi
no_checker
upgrade_ok scripts/upgrade.sh "${stage}"
checker_works || checker_failed 'the upgrade after the keep-added-checker mutant did not add a working checker'
# Accepting direction: a sender the upgrade adds must be switched on.
no_sender
fresh_upgrader
mutate_upgrader 'systemctl enable "${socket}" 2>/dev/null' 'true'
if upgrade_ok "${work}/upgrader.sh" "${stage}" 2>/dev/null && sender_works; then escaped_upgrade skip-enabling-sender; fi
no_sender
upgrade_ok scripts/upgrade.sh "${stage}"
sender_works || sender_failed 'the upgrade after the skip-enabling-sender mutant did not add a working sender'
# Refusing direction: a new plan whose sender lacks the stub resolver's line
# stops the upgrade before its first change, and only the sender's boundary
# check stops it: without that check the same upgrade goes through.
fresh_upgrader
mutate_upgrader '--output="${work}/plan" >/dev/null || refuse' \
  "--output=\"\${work}/plan\" >/dev/null && sed -i '/^IPAddressAllow=/d' \"\${work}/plan/keybash-alerts.service\" || refuse"
refused_upgrade sender-without-boundary "${work}/upgrader.sh" --stage="${stage}" &&
  grep -q '^upgrade refused: the new service plan has no boundary for the alert sender' "${work}/upgrade.err" ||
  { echo 'a plan without the sender'"'"'s boundary was not refused by its check' >&2; cat "${work}/upgrade.err" >&2; exit 1; }
# The first mutant's sed also names the sender's plan file, so this anchor is
# the check's own message, which appears once.
mutate_upgrader "|| refuse 'the new service plan has no boundary for the alert sender'" '|| true'
if refused_upgrade sender-without-boundary "${work}/upgrader.sh" --stage="${stage}" >/dev/null 2>&1; then escaped_upgrade skip-sender-boundary-check; fi
# That mutant installed a sender without the line; it goes, and comes back whole.
no_sender
upgrade_ok scripts/upgrade.sh "${stage}"
sender_works || sender_failed 'the upgrade after the skip-sender-boundary-check mutant did not add a working sender'
serves
echo 'Upgrader mutations in both directions failed their intended checks; the host runs stage A again'

# Over an existing install, refusal must come first and change nothing.
before="$(sudo -n sha256sum /etc/systemd/system/keybash-*.service /etc/keybash/targets.json /var/lib/keybash/custody.db)"
if sudo -n sh scripts/install.sh ${base} >/dev/null 2>"${work}/again.err" || ! grep -q '^install refused: .* already exists' "${work}/again.err"; then
  echo 'second install was not refused first' >&2
  exit 1
fi
test "$(sudo -n sha256sum /etc/systemd/system/keybash-*.service /etc/keybash/targets.json /var/lib/keybash/custody.db)" = "${before}"
systemctl is-active --quiet keybash-gateway.service

sudo -n sh scripts/uninstall.sh >/dev/null
for unit in ${enabled}; do
  if systemctl is-active --quiet "${unit}"; then echo "${unit} still runs" >&2; exit 1; fi
  test ! -e "/etc/systemd/system/${unit}"
done
test ! -e /usr/local/libexec/keybash
checker_absent && test ! -e /run/keybash-updates || { echo 'uninstall left the update checker' >&2; exit 1; }
sender_absent && test ! -e /run/keybash-alerts || { echo 'uninstall left the alert sender' >&2; exit 1; }
test ! -e /etc/needrestart/conf.d/keybash.conf || { echo 'uninstall left the file for automatic updates' >&2; exit 1; }
sudo -n test -f /var/lib/keybash/custody.db
sudo -n test -f /etc/keybash/keys/instance.key
if on_terminal "${work}/again.out" "${work}/again.err" sudo -n sh scripts/install.sh ${base} || ! grep -q '^install refused: .* already exists' "${work}/again.err"; then echo 'install reused leftover data' >&2; exit 1; fi
echo 'Uninstall removed programs and units and kept the data'

# Back from a copy, as docs/BACKUP-RESTORE.md says it for the same server: the
# old data is put aside, the two accounts go, and the installer starts on the
# copy. The code is typed on the terminal, and shown nowhere.
kept() {
  command="$1"
  shift
  sudo -n setpriv --reuid=keybash-gateway --regid=keybash-gateway --clear-groups --reset-env -- \
    "${stage}/bin/keybash" "${command}" --data=/var/lib/keybash --key-file=/etc/keybash/keys/instance.key "$@"
}
sudo -n install -d -o keybash-gateway -g keybash-gateway -m 0700 /var/lib/keybash/backups
kept key-export > "${work}/code"
kept backup --out=/var/lib/keybash/backups/keybash-20261201T031500Z.backup >/dev/null
mkdir -m 0700 "${work}/spare" "${work}/spare-keys"
"${stage}/bin/keybash" init --data="${work}/spare" --key-file="${work}/spare-keys/instance.key" >/dev/null
"${stage}/bin/keybash" key-export --data="${work}/spare" --key-file="${work}/spare-keys/instance.key" > "${work}/other-code"
before="${work}/before"
sudo -n mkdir -m 700 "${before}"
sudo -n mv /var/lib/keybash "${before}/data"
sudo -n mv /etc/keybash "${before}/etc"
sudo -n userdel keybash-gateway
sudo -n userdel keybash-worker
again="--stage=${stage} --tls-cert=${before}/etc/tls/cert.pem --tls-key=${before}/etc/tls/key.pem --target-networks=10.44.0.0/24 --restore=${before}/data/backups/keybash-20261201T031500Z.backup"
# Another Keybash's code opens nothing, and nothing of the host has changed.
# shellcheck disable=SC2086 # again holds fixed, space-free lab paths
other_code_refused() {
  typed="${work}/other-code"
  as_asked=yes
  refused restore-other-code "$1" ${again} && grep -q '^install refused: the copy was not opened: ' "${work}/refused.err" || as_asked=no
  typed=''
  test "${as_asked}" = yes
}
# In the answer: a setup code for each person, and neither the bootstrap code
# nor the recovery code. Nothing of the copy stays where it was opened.
# shellcheck disable=SC2086 # again holds fixed, space-free lab paths
restore_ok() {
  typed="${work}/code"
  as_asked=yes
  on_terminal "${work}/install.out" "${work}/install.err" sudo -n sh "$1" ${again} || as_asked=no
  typed=''
  test "${as_asked}" = yes || return 1
  setup="$(sed -n 's/^installlab\t\([A-Za-z0-9_-]\{43\}\)$/\1/p' "${work}/install.out")"
  test "${#setup}" = 43 && ! grep -q 'KB1-[A-Z2-7]\|^Bootstrap code' "${work}/install.out" &&
    test -z "$(sudo -n find /run -maxdepth 1 -name 'keybash-install.*' -print -quit)" &&
    sudo -n cmp -s "${before}/etc/keys/instance.key" /etc/keybash/keys/instance.key && serves && signs_in
}
restore_failed() {
  echo "$1" >&2
  cat "${work}/install.err" >&2
  sudo -n journalctl --no-pager -n 60 -u keybash-gateway.service >&2 || true
  exit 1
}
other_code_refused scripts/install.sh || restore_failed 'a copy was not refused with the code of another Keybash'
restore_ok scripts/install.sh || restore_failed 'an install did not start on a copy'
check_owner /etc/keybash/keys/instance.key 'keybash-gateway:keybash-gateway 600'
check_owner /var/lib/keybash 'keybash-gateway:keybash-gateway 700'
check_owner /var/lib/keybash/custody.db 'keybash-gateway:keybash-gateway 600'
for unit in ${enabled}; do systemctl is-active --quiet "${unit}"; done
# With the password they had, a person sets up the phone again, and only with
# the code they were given.
restored_says() {
  curl --silent --show-error --cacert "${work}/tls/ca.pem" --cookie "${work}/cookies" --cookie-jar "${work}/cookies" -o /dev/null -w '%{http_code}' \
    -H 'Origin: https://127.0.0.1:8443' -H 'X-Keybash-Request: 1' -H "X-Keybash-Page-Key: ${page_key}" -H 'Content-Type: application/json' \
    -H "X-Keybash-CSRF: ${csrf}" --data "$2" "https://127.0.0.1:8443$1"
}
: > "${work}/cookies"
csrf=''
test "$(restored_says /api/session '{"username":"installlab","password":"Install lab synthetic passphrase 42!"}')" = 204
csrf="$(curl --silent --show-error --cacert "${work}/tls/ca.pem" --cookie "${work}/cookies" -H 'X-Keybash-Request: 1' -H "X-Keybash-Page-Key: ${page_key}" \
  https://127.0.0.1:8443/api/session | sed -n 's/.*"csrf":"\([A-Za-z0-9_-]*\)".*/\1/p')"
test -n "${csrf}"
test "$(restored_says /api/mfa/enrollment "{\"setup\":\"$(printf 'A%.0s' $(seq 43))\"}")" = 403
test "$(restored_says /api/mfa/enrollment "{\"setup\":\"${setup}\"}")" = 200 || restore_failed 'the setup code from the copy opens no enrolment'
unset setup csrf
rm -f -- "${work}/cookies"
reset_host
echo 'An install starts on a copy with its recovery code alone: the same key, people and passwords, and the phone is set up again'

# A new install needs no server file, only the networks its servers are in:
# the services start inside that boundary, and an upgrade keeps it.
bare_install_ok scripts/install.sh
sudo -n grep -qF '"targets":[]' /etc/keybash/targets.json || { echo 'the install did not write an empty server file' >&2; exit 1; }
check_owner /etc/keybash/targets.json 'root:root 644'
for unit in ${enabled}; do systemctl is-active --quiet "${unit}"; done
bounded 10.44.0.0/24 || { echo 'an install with no server file has no network boundary' >&2; exit 1; }
serves || { echo 'an install with no server file does not serve' >&2; exit 1; }
upgrade_ok scripts/upgrade.sh "${stage_b}"
bounded 10.44.0.0/24 || { echo 'an upgrade with no server file lost the named networks' >&2; exit 1; }
serves
reset_host
echo 'A new install with no server file starts inside its named networks, and an upgrade keeps them'

# Behind a gate: the address people open has no port, and only that address is
# answered. The first account is made through it, and an upgrade keeps it.
gate_install_ok scripts/install.sh || gate_failed 'an install behind a gate does not answer at the address people open'
bootstrap="$(sed -n 's/^Bootstrap code (first account, valid 15 minutes): \([A-Za-z0-9_-]\{43\}\)$/\1/p' "${work}/install.out")"
through_gate_post() {
  through_gate -H "Origin: $1" -H 'X-Keybash-Request: 1' -H "X-Keybash-Page-Key: ${page_key}" -H 'Content-Type: application/json' --data "$3" "https://keybash.lan$2"
}
first_account="{\"code\":\"${bootstrap}\",\"username\":\"installlab\",\"password\":\"Install lab synthetic passphrase 42!\"}"
sign_in='{"username":"installlab","password":"Install lab synthetic passphrase 42!"}'
test "$(through_gate_post https://keybash.lan:443 /api/bootstrap "${first_account}")" = 403
test "$(through_gate_post https://keybash.lan:8443 /api/bootstrap "${first_account}")" = 403
test "$(through_gate_post https://keybash.lan /api/bootstrap "${first_account}")" = 204
unset bootstrap first_account
# The host's own firewall is such a gate too: here port 443 is really open. A
# firewall says nothing about who asks, so curl does, as a named gate would.
forward="OUTPUT -p tcp -d ${own_address} --dport 443 -j DNAT --to-destination ${own_address}:8443"
# shellcheck disable=SC2086 # the rule's words
sudo -n iptables -t nat -A ${forward}
status="$(curl --silent --show-error --cacert "${work}/gate-tls/ca.pem" --resolve "keybash.lan:443:${own_address}" -H "X-Forwarded-For: ${device}" -o /dev/null -w '%{http_code} %{remote_port}' https://keybash.lan/login)" || true
no_forward
test "${status}" = '200 443' || { echo "https://keybash.lan on port 443 answered ${status}" >&2; exit 1; }
# Refusing direction: an upgrader that does not know the port must not go on.
fresh_upgrader
mutate_upgrader ' | --browser-port=* | --gate=*)' ' | --gate=*)'
if upgrade_ok "${work}/upgrader.sh" "${stage_b}" 2>/dev/null; then escaped_upgrade forget-browser-port; fi
# Nor one that does not know the gate.
fresh_upgrader
mutate_upgrader ' | --gate=*)' ')'
if upgrade_ok "${work}/upgrader.sh" "${stage_b}" 2>/dev/null; then escaped_upgrade forget-gate; fi
upgrade_ok scripts/upgrade.sh "${stage_b}"
gate_serves || { echo 'an upgrade lost the port people open, or the gate' >&2; exit 1; }
test "$(through_gate_post https://keybash.lan /api/session "${sign_in}")" = 204
# After a power cut the host may be up before its network. The gateway starts
# all the same, says so, and answers once its address is there.
asked="$(date +%s)"
address_gone
sudo -n systemctl restart keybash-gateway.service
sleep 3
systemctl is-active --quiet keybash-gateway.service || gate_failed 'the gateway did not start before its address was there'
sudo -n journalctl --sync
sudo -n journalctl --quiet --no-pager --output=cat --since="@${asked}" -u keybash-gateway.service |
  grep -q "^this machine has no address ${own_address} now; Keybash answers there once it does$" || gate_failed 'the gateway did not say that its address is missing'
address_there
gate_serves || gate_failed 'the gateway does not answer though its address is there'
test "$(through_gate_post https://keybash.lan /api/session "${sign_in}")" = 204
echo 'The gateway starts before its address is there, and answers once it is'
reset_host
echo 'Behind a gate, an install answers at https://keybash.lan alone, and an upgrade keeps it'

# Mutations on a copy of the installer, never the repository file. Each must
# make the check above that it targets fail; the host is reset after each.
fresh_mutant() { cp scripts/install.sh "${work}/mutant.sh"; }
mutate() {
  test "$(grep -cF -- "$1" "${work}/mutant.sh")" = 1 || { echo "mutation anchor missing: $1" >&2; exit 1; }
  awk -v old="$1" -v new="$2" '{ i = index($0, old); if (i) $0 = substr($0, 1, i - 1) new substr($0, i + length(old)); print }' \
    "${work}/mutant.sh" > "${work}/mutant.next"
  mv "${work}/mutant.next" "${work}/mutant.sh"
}
escaped() { echo "installer mutation escaped: $1" >&2; exit 1; }

# Refusing direction: a wrong certificate must stop the install first.
fresh_mutant
mutate '"${stage}/bin/keybash" check-tls ' 'sh -c "echo TLS certificate valid for https://127.0.0.1:8443." '
if refused other-name-certificate "${work}/mutant.sh" --stage="${stage}" --catalog="${catalog}" --tls-cert="${work}/other-tls/cert.pem" --tls-key="${work}/other-tls/key.pem" >/dev/null 2>&1; then
  escaped skip-tls-check
fi
reset_host
# Refusing direction: a port only root can take must stop the install before
# its first change, not leave a gateway that cannot start.
fresh_mutant
mutate 'test "${listen##*:}" -ge "${first}" ||' 'true ||'
if root_port_refused root-port "${work}/mutant.sh" >/dev/null 2>&1; then escaped skip-port-check; fi
reset_host
# Refusing direction: so must an address the host does not have.
fresh_mutant
mutate 'test -n "$(ip -o address show to "${address}" 2>/dev/null)" ||' 'true ||'
if strange_address_refused strange-address "${work}/mutant.sh" >/dev/null 2>&1; then escaped skip-address-check; fi
reset_host
# Refusing direction: so must a kernel that keeps no service to its networks.
fresh_mutant
mutate 'refuse "no service on this host could be kept to its networks.' ': "'
if no_boundary_refused no-network-boundary "${work}/mutant.sh" >/dev/null 2>&1; then escaped skip-kernel-boundary-check; fi
reset_host
# Accepting direction: the port people open must reach the gateway.
fresh_mutant
mutate 'set -- "$@" --browser-port="${opened}"' 'true'
if gate_install_ok "${work}/mutant.sh"; then escaped drop-browser-port; fi
reset_host
# So must the gate that says who asks.
fresh_mutant
mutate 'set -- "$@" --gate="${gate}"' 'true'
if gate_install_ok "${work}/mutant.sh"; then escaped drop-gate; fi
reset_host
if test -z "${runtime}"; then
  fresh_mutant
  mutate '--config="${work}/targets.json" --ssh-only' '--config="${work}/targets.json"'
  if refused rdp-catalog "${work}/mutant.sh" --stage="${stage}" --catalog="${work}/mixed.json" --tls-cert="${work}/tls/cert.pem" --tls-key="${work}/tls/key.pem" >/dev/null 2>&1; then
    escaped skip-ssh-only
  fi
  reset_host
fi
# Without every fresh-host check, a second install no longer refuses first.
fresh_mutant
mutate 'test ! -e "${path}" && test ! -L "${path}" ||' 'true ||'
mutate 'test ! -e "/etc/systemd/system/${unit}" ||' 'true ||'
mutate 'if printf '\''%s\n'\'' "${inventory}"' 'if false && printf '\''%s\n'\'' "${inventory}"'
mutate 'if getent passwd "${account}" >/dev/null || getent group "${account}" >/dev/null; then' 'if false; then'
install_ok scripts/install.sh
if ! on_terminal "${work}/again.out" "${work}/again.err" sudo -n sh "${work}/mutant.sh" ${base} && grep -q '^install refused: .* already exists' "${work}/again.err"; then
  escaped skip-fresh-checks
fi
reset_host
# Refusing direction: the codes must not be written where they stay.
fresh_mutant
mutate 'test -t 1 || refuse' 'true || refuse'
if no_terminal_refused "${work}/mutant.sh"; then escaped skip-terminal-check; fi
reset_host
# Refusing direction: a host that starts no session must not be installed on.
fresh_mutant
mutate 'as_gateway "${libexec}/keybash" check-sessions' 'true "${libexec}/keybash" check-sessions'
break_bubblewrap
if no_session_refused "${work}/mutant.sh"; then escaped skip-session-check; fi
mend_bubblewrap
reset_host
# Accepting direction: one that starts them must.
fresh_mutant
mutate '" check-sessions --ssh-manager=' '" check-session --ssh-manager='
if install_ok "${work}/mutant.sh" 2>/dev/null; then escaped wrong-session-check; fi
reset_host
# Accepting direction: a valid install must succeed.
fresh_mutant
mutate 'getent group "$1" >/dev/null && return 1' 'return 1'
if install_ok "${work}/mutant.sh" 2>/dev/null; then escaped no-free-id; fi
reset_host
# Refusing direction: networks that leave a server out must stop the install
# before its first change.
fresh_mutant
mutate '"${stage}/bin/keybash" check-targets --config="${work}/targets.json" --target-networks="${networks}"' 'true'
if refused server-outside-networks "${work}/mutant.sh" ${base} --target-networks=10.45.0.0/24 >/dev/null 2>&1; then
  escaped skip-target-networks-check
fi
reset_host
# Refusing direction: a plan without the network boundary must stop the install.
fresh_mutant
mutate 'set -- "$@" --target-networks="${networks}"' 'true'
if install_ok "${work}/mutant.sh" 2>/dev/null; then escaped skip-boundary-check; fi
reset_host
# Accepting direction: without that check too, the install lacks the boundary.
fresh_mutant
mutate 'set -- "$@" --target-networks="${networks}"' 'true'
mutate '"${work}/preview/keybash-gateway.service" || refuse' '"${work}/preview/keybash-gateway.service" || true'
install_ok "${work}/mutant.sh"
if bounded "${hosts}"; then escaped drop-network-boundary; fi
reset_host
# Refusing direction: with no server file, no network may be assumed.
fresh_mutant
mutate 'refuse "name the networks your servers are in' 'true "name the networks your servers are in'
if no_networks_refused skip-no-networks "${work}/mutant.sh" >/dev/null 2>&1; then escaped skip-no-networks-refusal; fi
reset_host
# Accepting direction: an install with no server file must start.
fresh_mutant
mutate '{"version":1,"protected_networks":[],"targets":[]}' '{"version":1,"targets":[]}'
if bare_install_ok "${work}/mutant.sh" 2>/dev/null; then escaped broken-empty-file; fi
reset_host
# Refusing direction: a code that does not open the copy must stop the install
# before its first change.
fresh_mutant
mutate '--in="${copy}" 2>/dev/null)" ||' '--in="${copy}" 2>/dev/null)" || true ||'
if other_code_refused "${work}/mutant.sh" >/dev/null 2>&1; then escaped skip-copy-check; fi
reset_host
# Accepting direction: the gateway must be able to open what was restored.
fresh_mutant
mutate 'install -o keybash-gateway -g keybash-gateway -m 0600 "${work}/data/custody.db"' 'install -o root -g root -m 0600 "${work}/data/custody.db"'
if restore_ok "${work}/mutant.sh" 2>/dev/null; then escaped root-owned-database; fi
reset_host
echo 'Installer mutations in both directions failed their intended checks'
