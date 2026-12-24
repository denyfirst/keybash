#!/bin/sh
# Runs the lines of docs/VERIFY.md as a person pastes them, without RDP and
# with it: each statement runs whether or not the one before it worked. The
# release is made here, served from this machine instead of GitHub, and signed
# with a throwaway key instead of Denyfirst's. Rootwell's test, for Keybash's
# lines. The Installation page shows the same lines; web/custody-browser-test.mjs
# holds them equal.
#
#   sh scripts/release-lines-test.sh
#
# A stand-in for sudo keeps what the lines hand to root, and runs nothing. A
# good release reaches it unpacked, also when a download drops twice and is
# tried again. A changed file, another key, a signature made for another use,
# another release's or another product's list, a list that does not name a file
# exactly once and as plain text, no signature or a missing file prints STOP and
# leaves root nothing to run.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
fail() {
	printf 'release lines: %s\n' "$1" >&2
	exit 1
}
namespace=keybash-release@denyfirst.dev
version=v0.1.0
page="${root}/docs/VERIFY.md"

# A block: the sh block after its marker in VERIFY.md.
block() {
	awk -v marker="<!-- scripts/release-lines-test.sh runs these lines $1 -->" '$0 == marker { m = 1; next }
		m == 1 && /^```sh$/ { m = 2; next }
		m == 2 && /^```$/ { exit }
		m == 2 { print }' "${page}" >"$2"
	[ -s "$2" ] || fail "VERIFY.md has no lines marked: $1"
}
block 'as they are, without RDP.' "${tmp}/ssh"
block 'as they are, with RDP.' "${tmp}/rdp"
block 'after each of the two above.' "${tmp}/upgrade"

# The signer line, as this repository trusts it: the lines write it out whole.
signer=$(grep '^releases@denyfirst.dev ' "${root}/.allowed_signers")
key=$(printf '%s\n' "${signer}" | awk '{ for (i = 2; i < NF; i++) if ($i == "ssh-ed25519") { print $i, $(i + 1); exit } }')
[ -n "${key}" ] || fail '.allowed_signers holds no release key'
once() {
	[ "$(grep -cF -- "$2" "$1")" = 1 ] || fail "$(basename "$1") does not hold this once: $2"
}
# shellcheck disable=SC2016 # the lines' own text, ${V} and all
for lines in ssh rdp; do
	once "${tmp}/${lines}" "echo '${signer}' > allowed_signers"
	once "${tmp}/${lines}" "-n ${namespace} "
	once "${tmp}/${lines}" 'https://github.com/denyfirst/keybash/releases/download/${V}/'
done
for lines in ssh rdp upgrade; do
	grep -qxF "V=${version}" "${tmp}/${lines}" || fail "VERIFY.md's lines do not name ${version}"
done
! grep -n 'allowed_signers' "${page}" | grep -E 'curl|wget' || fail 'the key is fetched, not written out'

# The same lines, with the release served from here and the throwaway key.
# Nothing else in them changes.
ssh-keygen -q -t ed25519 -N '' -C test -f "${tmp}/key"
ssh-keygen -q -t ed25519 -N '' -C other -f "${tmp}/other"
served="${tmp}/served"
here=$(mkdir -p "${served}" && cd "${served}" && { pwd -W 2>/dev/null || pwd; })
case "${here}" in /*) ;; *) here="/${here}" ;; esac
for lines in ssh rdp; do
	sed -e "s|https://github\.com/denyfirst/keybash/releases/download/|file://${here}/|" \
		-e "s|${key}|$(cut -d' ' -f1,2 "${tmp}/key.pub")|" "${tmp}/${lines}" >"${tmp}/${lines}.sh"
	! grep -q 'github\.com' "${tmp}/${lines}.sh" || fail 'the lines would still reach GitHub'
done

# A release: the two archives under the names the build gives them.
folder="keybash_${version}_linux_amd64"
programs="${folder}.tar.gz"
runtime="keybash-rdp-runtime_${version}_linux_amd64.tar.gz"
# shellcheck disable=SC2016 # the build script's own text
for name in 'name="keybash_${tag}_linux_amd64"' '/keybash-rdp-runtime_${tag}_linux_amd64.tar.gz"'; do
	grep -qF "${name}" "${root}/scripts/build-release.sh" || fail "build-release.sh no longer names its files so: ${name}"
done
build="${tmp}/build"
mkdir -p "${build}/a/${folder}/bin" "${build}/a/${folder}/scripts" "${build}/b/${folder}/runtime" "${build}/files"
echo 'the gateway' >"${build}/a/${folder}/bin/keybash"
echo 'echo the release upgrades' >"${build}/a/${folder}/scripts/upgrade.sh"
echo 'the proxy' >"${build}/b/${folder}/runtime/keybash-rdp-proxy"
(cd "${build}/a" && tar -czf "../files/${programs}" "${folder}")
(cd "${build}/b" && tar -czf "../files/${runtime}" "${folder}")
echo "tag ${version}" >"${build}/files/BUILD"
(cd "${build}/files" && sha256sum -- * | sed 's/ \*/  /') >"${tmp}/SHA256SUMS"

rel="${served}/${version}"
release() {
	rm -rf "${rel}"
	mkdir -p "${rel}"
	cp "${build}/files/"* "${tmp}/SHA256SUMS" "${rel}/"
}
sign() { # [$1 the key, [$2 what it signs for]]
	rm -f "${rel}/SHA256SUMS.sig"
	ssh-keygen -q -Y sign -f "${1:-${tmp}/key}" -n "${2:-${namespace}}" "${rel}/SHA256SUMS" 2>/dev/null
}

# Stands in for sudo: keeps the command, and the directory it would act on.
mkdir "${tmp}/bin"
cat >"${tmp}/bin/sudo" <<'EOF'
#!/bin/sh
printf '%s\n' "$*" >"${STUB}/command"
[ -f "$2" ] && cp -R "$(dirname "$(dirname "$2")")" "${STUB}/stage"
EOF
# The lines wait before they try a download again. Not here.
printf '#!/bin/sh\n' >"${tmp}/bin/sleep"
chmod 755 "${tmp}/bin/sudo" "${tmp}/bin/sleep"
# Stands in for a connection that drops: the first try of each file fails as a
# reset does and leaves a part of it, the second one of the list too, and the
# next goes to curl. Nothing is asked for once more after that.
mkdir "${tmp}/flaky"
cat >"${tmp}/flaky/curl" <<EOF
#!/bin/sh
for a in "\$@"; do last=\$a; done
name=\$(basename "\${last}")
printf x >>"\${FLAKY}/\${name}"
case "\${name} \$(cat "\${FLAKY}/\${name}")" in
*' x') printf 'a part' >"\${name}" ;;
'SHA256SUMS xx') ;;
*) exec '$(command -v curl)' "\$@" ;;
esac
echo 'curl: (35) Recv failure: Connection reset by peer' >&2
exit 35
EOF
chmod 755 "${tmp}/flaky/curl"

front=''
fresh() {
	rm -rf "${tmp:?}/person"
	mkdir "${tmp}/person"
}
paste() { # $1 ssh or rdp, [$2 the shell the lines are typed into]
	rm -rf "${tmp:?}/stub"
	mkdir "${tmp}/stub"
	cat "${tmp}/$1.sh" "${tmp}/upgrade" >"${tmp}/typed"
	# shellcheck disable=SC2086 # the shell's name and its options, split
	(cd "${tmp}/person" && HOME="${tmp}/person" PATH="${front}${tmp}/bin:${PATH}" STUB="${tmp}/stub" PS1='' PS2='' \
		${2:-sh} <"${tmp}/typed") >"${tmp}/out" 2>&1 || true
}
handed() { [ -d "${tmp}/stub/stage" ] && (cd "${tmp}/stub/stage" && find . -type f | LC_ALL=C sort | tr '\n' ' '); }
failed=0
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${tmp}/out"
	failed=1
}
passes() { # $1 ssh or rdp, $2 what is tried, [$3 the shell]
	paste "$1" "${3:-}"
	want='./bin/keybash ./scripts/upgrade.sh '
	[ "$1" = ssh ] || want='./bin/keybash ./runtime/keybash-rdp-proxy ./scripts/upgrade.sh '
	stage="${tmp}/person/keybash-releases/${version}/${folder}"
	if ! grep -q "^Good \"${namespace}\" signature for releases@denyfirst.dev" "${tmp}/out" ||
		! grep -qxF "${programs}: OK" "${tmp}/out" || grep -q '^STOP' "${tmp}/out"; then
		wrong "$1: $2: it did not verify"
	elif [ "$1" = rdp ] && ! grep -qxF "${runtime}: OK" "${tmp}/out"; then
		wrong "$1: $2: the runtime was not checked"
	elif [ "$(cat "${tmp}/stub/command")" != "sh ${folder}/scripts/upgrade.sh --stage=${stage}" ] || [ "$(handed)" != "${want}" ]; then
		wrong "$1: $2: root was handed: $(cat "${tmp}/stub/command") with $(handed)"
	else
		echo "ok    $1: $2"
	fi
}
stops() { # $1 what is tried, [$2 the blocks, [$3 the shell]]
	for kind in ${2:-ssh rdp}; do
		# A copy checked and unpacked before must not stand in for this one.
		fresh
		mkdir -p "${tmp}/person/keybash-releases/${version}/${folder}/scripts"
		echo 'echo an older copy' >"${tmp}/person/keybash-releases/${version}/${folder}/scripts/upgrade.sh"
		paste "${kind}" "${3:-}"
		if ! grep -qx 'STOP: the release did not verify, and was removed' "${tmp}/out"; then
			wrong "${kind}: $1: no STOP"
		elif [ -n "$(handed)" ]; then
			wrong "${kind}: $1: root was handed $(handed)"
		elif [ "$(ls -A "${tmp}/person/keybash-releases/${version}")" != allowed_signers ]; then
			wrong "${kind}: $1: left behind: $(ls -A "${tmp}/person/keybash-releases/${version}")"
		else
			echo "ok    stopped, ${kind}: $1"
		fi
	done
}

release
sign
for kind in ssh rdp; do
	fresh
	passes "${kind}" 'a good release reaches root unpacked'
	# The same lines again, over a copy somebody added a file to.
	echo 'added' >"${tmp}/person/keybash-releases/${version}/${folder}/bin/added"
	passes "${kind}" 'pasted again, it is unpacked afresh'
	# As typed into a shell that expands "!", as bash does for a person.
	if command -v bash >/dev/null 2>&1; then
		fresh
		passes "${kind}" 'typed into an interactive bash' 'bash --norc --noprofile --noediting -i -o histexpand'
	fi
	fresh
	rm -rf "${tmp}/tries"
	mkdir "${tmp}/tries"
	front="${tmp}/flaky:"
	export FLAKY="${tmp}/tries"
	passes "${kind}" 'a download that drops twice is tried again'
	front=''
	files="${programs}"
	[ "${kind}" = ssh ] || files="${files} ${runtime}"
	for f in SHA256SUMS SHA256SUMS.sig ${files}; do
		want=xx
		[ "${f}" != SHA256SUMS ] || want=xxx
		[ "$(cat "${tmp}/tries/${f}" 2>/dev/null)" = "${want}" ] || wrong "${kind}: ${f} was not asked for until it came, and no more"
	done
done

release
sign
printf 'x' >>"${rel}/${programs}"
stops 'the programs changed after signing'

release
sign
printf 'x' >>"${rel}/${runtime}"
stops 'the runtime changed after signing' rdp

release
sign "${tmp}/other"
stops 'a list signed by another key'

release
stops 'no signature'

release
: >"${rel}/SHA256SUMS.sig"
stops 'an empty signature'

# The right key, signing for another use: Porch and Mohur sign for "file".
for use in file git porch-release@denyfirst.dev; do
	release
	sign "${tmp}/key" "${use}"
	stops "a list signed for ${use}"
done

release
sign
printf '%064d  added\n' 0 >>"${rel}/SHA256SUMS"
stops 'a line added to the list after signing'

# Another product's list, signed as Keybash's would be, with somebody's own
# archives beside it: a list that does not name a file cannot vouch for it.
release
for f in "${programs}" "${runtime}"; do printf 'x' >>"${rel}/${f}"; done
{
	grep ' BUILD$' "${tmp}/SHA256SUMS"
	printf '%064d  porch_%s_linux_amd64.tar.gz\n' 0 "${version}"
} >"${rel}/SHA256SUMS"
sign
stops "another product's list, with archives beside it"

# Another release's genuinely signed list, served as this one's.
release
sed "s/_${version}_/_v0.0.9_/" "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
sign
stops "another release's list"

named() { # $1 what is tried, $2 the sed command, [$3 the blocks]
	release
	sed "$2" "${tmp}/SHA256SUMS" >"${rel}/SHA256SUMS"
	! cmp -s "${tmp}/SHA256SUMS" "${rel}/SHA256SUMS" || fail "the list did not change for: $1"
	sign
	stops "$1" "${3:-}"
}
named 'a list that does not name the programs' "/ ${programs}\$/d"
named 'a list that does not name the runtime' "/ ${runtime}\$/d" rdp
named 'a list that names the programs only inside a longer name' "s/  ${programs}\$/  ${programs}.old/"
named 'a list that names the programs only after another word' "s/  ${programs}\$/  old-${programs}/"
named 'a list that names the runtime only inside a longer name' "s/  ${runtime}\$/  ${runtime}.old/" rdp
named 'a list that names the programs twice' "/ ${programs}\$/p"
named 'a list that names the runtime twice' "/ ${runtime}\$/p" rdp
# Names are compared as plain text: a version's dots are not "any character".
named 'a version that differs only where its dots are' 's/_v0\.1\.0_/_v0x1x0_/'
named 'a line that ends in a space' "s/  ${programs}\$/  ${programs} /"
named 'a line with a carriage return' "s/  ${programs}\$/  ${programs}$(printf '\r')/"
named 'a line with one space' "s/  ${programs}\$/ ${programs}/"
# A line sha256sum cannot read is one it warns about and passes over.
named 'a hash one digit short' "s/^.\\(.*  ${programs}\\)\$/\\1/"
named 'a hash that is not hex' "s/^.\\(.*  ${programs}\\)\$/g\\1/"

release
: >"${rel}/SHA256SUMS"
sign
stops 'an empty list'

# A list that names only a file the lines write themselves, whose bytes anybody
# knows: sha256sum --ignore-missing checks that one and succeeds.
release
for f in "${programs}" "${runtime}"; do printf 'x' >>"${rel}/${f}"; done
sed -n "s/^echo '\\(.*\\)' > allowed_signers\$/\\1/p" "${tmp}/ssh.sh" | sha256sum | sed 's/ .*$/  allowed_signers/' >"${rel}/SHA256SUMS"
sign
stops 'a list that names only the key file the lines write'

release
sign
rm "${rel}/${programs}"
stops 'the programs missing from the release'

release
sign
rm "${rel}/${runtime}"
stops 'the runtime missing from the release' rdp

rm -rf "${rel}"
stops 'no such release'

# Signed, listed and whole, and still no archive.
release
printf 'not an archive\n' >"${rel}/${programs}"
(cd "${rel}" && sha256sum -- BUILD ./*.tar.gz | sed -e 's/ \*/  /' -e 's|  \./|  |') >"${tmp}/sums" && mv "${tmp}/sums" "${rel}/SHA256SUMS"
sign
stops 'a signed file that does not unpack'

# In a shell where a pattern that matches nothing stops the command, as zsh's
# does and bash's with failglob: the lines hold none.
for shell in 'bash -O failglob' zsh; do
	if ! command -v "${shell%% *}" >/dev/null 2>&1; then
		echo "skip  ${shell%% *} is not on this machine"
		continue
	fi
	release
	sign
	for kind in ssh rdp; do
		fresh
		passes "${kind}" "in ${shell}, a good release" "${shell}"
	done
	printf 'x' >>"${rel}/${programs}"
	stops "in ${shell}, the programs changed after signing" '' "${shell}"
done

# Every awk this machine has reads the list alike: Ubuntu's own is mawk.
for tool in mawk gawk original-awk busybox; do
	command -v "${tool}" >/dev/null 2>&1 || continue
	rm -rf "${tmp}/awk"
	mkdir "${tmp}/awk"
	ln -s "$(command -v "${tool}")" "${tmp}/awk/awk"
	front="${tmp}/awk:"
	release
	sign
	for kind in ssh rdp; do
		fresh
		passes "${kind}" "with ${tool} as awk, a good release"
	done
	named "with ${tool} as awk, a list that names the programs twice" "/ ${programs}\$/p"
	named "with ${tool} as awk, a line with a carriage return" "s/  ${programs}\$/  ${programs}$(printf '\r')/"
	named "with ${tool} as awk, a hash that is not hex" "s/^.\\(.*  ${programs}\\)\$/g\\1/"
	named "with ${tool} as awk, a hash one digit short" "s/^.\\(.*  ${programs}\\)\$/\\1/"
	front=''
done

[ "${failed}" -eq 0 ] || fail 'the lines did something wrong'
echo 'The lines of docs/VERIFY.md did the right thing in every case.'
