#!/bin/sh
# Runs scripts/check-release-list.sh against a stand-in release: a good one
# passes, with and without its signature beside it, and each way a list or a
# folder can be wrong is refused with its own reason, so a check that stopped
# working cannot hide behind a later one. Rootwell's test, for Keybash's files.
#
#   sh scripts/test-release-list.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
check="${here}/check-release-list.sh"
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT

tag=v1.2.3
good="${tmp}/good"
mkdir "${good}"
programs="keybash_${tag}_linux_amd64.tar.gz"
runtime="keybash-rdp-runtime_${tag}_linux_amd64.tar.gz"
printf 'the programs\n' >"${good}/${programs}"
printf 'the runtime\n' >"${good}/${runtime}"
# BUILD as build-release.yml writes it.
cat >"${good}/BUILD" <<EOF
tag ${tag}
commit 0123456789abcdef0123456789abcdef01234567
toolchain go version go1.27.5 linux/amd64
goroot /opt/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.5.linux-amd64
rust rustc 1.94.1 (e408947bf 2026-03-25)
runner Linux X64 ubuntu24 20261129.29.1
buildscript 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
cgo disabled
runtime built-twice-identical
workflow 12345678901
EOF
# As the workflow writes it. --text, which is the default on Linux, so Git for
# Windows writes the same two spaces.
(cd "${good}" && sha256sum --text -- * | sort -k2 >../SHA256SUMS && mv ../SHA256SUMS SHA256SUMS)

failed=0
release() { # a fresh copy of the good release
	rm -rf "${tmp}/case"
	cp -R "${good}" "${tmp}/case"
}
relist() { # writes the case's list again from its files
	(cd "${tmp}/case" && rm SHA256SUMS && sha256sum --text -- * | sort -k2 >../SHA256SUMS && mv ../SHA256SUMS SHA256SUMS)
}
passes() {
	if out=$(sh "${check}" "${tmp}/case" "${2-${tag}}" 2>&1); then
		echo "ok    passes: $1"
	else
		echo "WRONG: refused $1"
		printf '%s\n' "${out}" | sed 's/^/      /'
		failed=1
	fi
}
refused() { # $1 what, $2 the reason it has to give
	if out=$(sh "${check}" "${tmp}/case" "${3-${tag}}" 2>&1); then
		echo "WRONG: passed $1"
		failed=1
	elif ! printf '%s\n' "${out}" | grep -qF -- "$2"; then
		echo "WRONG: refused $1, but not because: $2"
		printf '%s\n' "${out}" | sed 's/^/      /'
		failed=1
	else
		echo "ok    refused: $1"
	fi
}
edit() { # rewrites the case's list with a sed script
	sed "$1" "${tmp}/case/SHA256SUMS" >"${tmp}/edited"
	mv "${tmp}/edited" "${tmp}/case/SHA256SUMS"
}

release
passes 'a good release'
printf 'signature\n' >"${tmp}/case/SHA256SUMS.sig"
passes 'a good release with its signature beside it'

release
edit 's/  BUILD$/ BUILD/'
refused 'a line with one space' 'not a hash, two spaces and a plain name'
release
edit 's/  BUILD$/ *BUILD/'
refused 'a line in binary form' 'not a hash, two spaces and a plain name'
release
edit 's/  BUILD$/  BUILD /'
refused 'a name with a space after it' 'not a hash, two spaces and a plain name'
release
edit 's/^\([0-9a-f]\{64\}\)  BUILD$/\1  ..\/BUILD/'
refused 'a name with a path in it' 'not a hash, two spaces and a plain name'
release
edit '1s/^./F/'
refused 'a hash in capitals' 'not a hash, two spaces and a plain name'
release
{ echo; cat "${tmp}/case/SHA256SUMS"; } >"${tmp}/edited" && mv "${tmp}/edited" "${tmp}/case/SHA256SUMS"
refused 'an empty line' 'not a hash, two spaces and a plain name'
release
sed 's/$/\r/' "${tmp}/case/SHA256SUMS" >"${tmp}/edited" && mv "${tmp}/edited" "${tmp}/case/SHA256SUMS"
refused 'Windows line endings' 'carriage returns'
release
: >"${tmp}/case/SHA256SUMS"
refused 'an empty list' 'SHA256SUMS is empty'
release
rm "${tmp}/case/SHA256SUMS"
refused 'no list' 'holds no SHA256SUMS'

release
{
	cat "${tmp}/case/SHA256SUMS"
	grep ' BUILD$' "${tmp}/case/SHA256SUMS"
} >"${tmp}/edited" && mv "${tmp}/edited" "${tmp}/case/SHA256SUMS"
refused 'a name listed twice' 'more than once'
for required in BUILD "${programs}" "${runtime}"; do
	release
	grep -vF "  ${required}" "${tmp}/case/SHA256SUMS" >"${tmp}/edited" && mv "${tmp}/edited" "${tmp}/case/SHA256SUMS"
	rm "${tmp}/case/${required}"
	refused "a list without ${required}" "does not list ${required}"
done
for other in keybash_v9.9.9_linux_amd64.tar.gz "keybash_${tag}_linux_arm64.tar.gz" "${programs}.old" "porch_${tag}_linux_amd64.tar.gz"; do
	release
	printf 'other\n' >"${tmp}/case/${other}"
	relist
	refused "${other}, listed beside the rest" 'which is not a file of v1.2.3'
done
release
printf 'notes\n' >"${tmp}/case/NOTES.md"
relist
refused 'a file of no release, listed' 'which is not a file of v1.2.3'
release
refused 'the list checked as another release' 'does not list keybash_v1.2.4_linux_amd64.tar.gz' v1.2.4

release
printf 'extra\n' >"${tmp}/case/extra"
refused 'a file the list does not name' 'extra is in the release but not on the list'
release
printf 'hidden\n' >"${tmp}/case/.hidden"
refused 'a hidden file the list does not name' '.hidden is in the release but not on the list'
release
mkdir "${tmp}/case/folder"
refused 'a folder in the release' 'folder is not a plain file'
release
rm "${tmp}/case/${runtime}"
refused 'a listed file missing' 'missing or does not match'
release
printf 'changed\n' >>"${tmp}/case/${programs}"
refused 'a listed file changed' 'missing or does not match'

record() { # $1 what, $2 a sed script for BUILD, $3 the reason; the list agrees
	release
	sed "$2" "${good}/BUILD" >"${tmp}/case/BUILD"
	relist
	refused "a build record with $1" "$3"
}
record 'a second build script' '7{p;s/0/f/g;}' 'not the ten lines'
record 'a line more' '10{p;s/.*/note all is well/;}' 'not the ten lines'
record 'a line less' '8d' 'not the ten lines'
record 'a line that does not end' '10s/$/\nx/' 'not the ten lines'
record 'a runtime built only once' '9d' 'not the ten lines'
record 'a terminal code' '6s/$/\x1b[2J/' 'characters that do not print'
record 'Windows line endings' 's/$/\r/' 'characters that do not print'
record 'its lines in another order' '1{h;d;};2G' 'line 1 of BUILD'
n=0
for wrong in 's/v1.2.3/v1x2.3/' 's/ 0123/ 123/' 's/go1.27.5/devel/' 's/@/ /' 's/)$/) and more/' 's/X64/ARM64/' \
	's/$/0/' 's/disabled/enabled/' 's/twice/once/' 's/1/x/'; do
	n=$((n + 1))
	record "a wrong line ${n}" "${n}${wrong}" "line ${n} of BUILD is not as the workflow writes it"
done
release
printf 'x' >>"${tmp}/case/BUILD"
relist
refused 'a build record with an eleventh line that does not end' 'not the ten lines'

release
for bad in v1.2 v1.2.3-beta1 v1.2.30000 'v1.2.3;id' 'v1.2.3 ' "$(printf 'v1.2.3\nv1.2.3')" ''; do
	refused "the tag '${bad}'" 'vX.Y.Z' "${bad}"
done

[ "${failed}" -eq 0 ] || {
	echo 'check-release-list.sh did something wrong' >&2
	exit 1
}
echo 'check-release-list.sh passed a good release and refused every wrong one.'
