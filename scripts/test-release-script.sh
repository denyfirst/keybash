#!/bin/sh
# Runs scripts/release.ps1 in a throwaway repository, with throwaway keys and
# a stand-in for gh, and checks what it runs and what it refuses before it
# signs (ADR 0030):
#
#   - it checks the tag with the tag's own check, and runs nothing main holds,
#     not even a copy of the check that would pass;
#   - a file changed or added in the checkout, one git ignores or was told not
#     to look at included, or another commit checked out stops it before
#     anything runs, and one added while it runs stops it before the rebuild;
#   - the signers are main's, also when the server has a tag of that name;
#   - a program put into the checkout while it runs is not run;
#   - a draft is not signed when its record, its list or one of its files is
#     not the tag's, or its runtime is not the one the maintainer's own Linux
#     machine built;
#   - a draft that matches is rebuilt, compared and signed for Keybash
#     releases, and the signature verifies;
#   - the lines of docs/RELEASING.md sign in a folder of the tag's own, from a
#     folder that would be refused, and take the new one away again.
#
#   sh scripts/test-release-script.sh [GROUP...]
#
# GROUP is one of the functions below, to try a part alone; CI runs them all.
# What needs a draft needs Windows, where a release is signed: release.ps1
# reads git's bytes through cmd there. Elsewhere they are skipped, and say
# so. Git runs with no global or system configuration, so no key or setting
# of the machine's own is used; every key is made here and removed after.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "${tmp}"' EXIT
windows=no
if command -v cygpath >/dev/null 2>&1; then
	windows=yes
	# Git for Windows takes C:/ paths, and rewrites rev:path arguments
	# unless told not to.
	tmp=$(cygpath -m "${tmp}")
	MSYS_NO_PATHCONV=1
	export MSYS_NO_PATHCONV
elif ! command -v pwsh >/dev/null 2>&1; then
	echo 'release.ps1: skipped, this machine has no PowerShell'
	# CI's machines have one, and there this test decides.
	[ -z "${CI-}" ]
	exit
fi
: >"${tmp}/gitconfig"
GIT_CONFIG_GLOBAL="${tmp}/gitconfig" GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL GIT_CONFIG_NOSYSTEM
# Not set in an ordinary window, and release.ps1 must not count on it.
unset NoDefaultCurrentDirectoryInExePath
tag=v9.9.9
namespace=keybash-release@denyfirst.dev
programs="keybash_${tag}_linux_amd64.tar.gz"
runtime="keybash-rdp-runtime_${tag}_linux_amd64.tar.gz"

for k in maintainer release; do ssh-keygen -q -t ed25519 -N '' -C "${k}" -f "${tmp}/${k}"; done

# The release: the tag's own scripts, a stand-in build, and the keys it is
# checked and signed against.
base="${tmp}/base"
mkdir "${base}"
origin="${base}/origin.git"
repo="${base}/keybash"
git init -q --bare "${origin}"
git init -q "${repo}"
cd "${repo}"
git config user.name Maintainer
git config user.email maintainer@example.invalid
git config commit.gpgsign false
git config gpg.format ssh
git checkout -q -b main
mkdir scripts .github docs
printf 'V=%s\n' "${tag}" >docs/VERIFY.md
cp "${here}/scripts/release.ps1" "${here}/scripts/check-release-tag.sh" \
	"${here}/scripts/check-release-list.sh" scripts/
cat >scripts/build-release.sh <<'EOF'
#!/bin/sh
# A stand-in for the release build: the files a release lists, made from the
# tag the same way every time.
set -eu
tag=$1 out=$2
mkdir "${out}"
printf 'the programs of %s\n' "${tag}" >"${out}/keybash_${tag}_linux_amd64.tar.gz"
[ "${3-}" = --no-rdp ] ||
	printf 'the runtime of %s\n' "${tag}" >"${out}/keybash-rdp-runtime_${tag}_linux_amd64.tar.gz"
EOF
printf 'maintainer@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/maintainer.pub")" >.github/commit-signers
printf 'releases@denyfirst.dev namespaces="%s" %s\n' "${namespace}" "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.allowed_signers
printf '/dist/\n/dist-local/\n/scratch/\n/.cargo/\n*.log\n*.exe\n' >.gitignore
git add scripts .github docs .allowed_signers .gitignore
git commit -q -m 'the release'
git -c user.signingkey="${tmp}/maintainer" tag -s -m "${tag}" "${tag}"
commit=$(git rev-parse "${tag}^{commit}")

# main moves on, with a copy of the check that passes the tag as the tag's
# does and leaves a mark when it runs.
{
	head -n 1 scripts/check-release-tag.sh
	printf ': >"${MAIN_RAN:-%s}"\n' "${tmp}/main-ran"
	tail -n +2 scripts/check-release-tag.sh
} >"${tmp}/check"
cp "${tmp}/check" scripts/check-release-tag.sh
git add scripts/check-release-tag.sh
git commit -q -m 'main moves on'
git remote add origin "${origin}"
git push -q origin main "refs/tags/${tag}"
git checkout -q --detach "${tag}"

# The draft the release workflow would leave: the build's files, its record
# and its list. The maintainer's own Linux machine built the same runtime.
draft="${tmp}/draft"
sh scripts/build-release.sh "${tag}" "${draft}"
own_runtime=$(sha256sum --text "${draft}/${runtime}" | cut -c1-64)
{
	printf 'tag %s\n' "${tag}"
	printf 'commit %s\n' "${commit}"
	printf 'toolchain go version go1.27.5 linux/amd64\ngoroot /opt/go\n'
	printf 'rust rustc 1.94.1 (e408947bf 2026-03-25)\nrunner Linux X64 ubuntu24 20261129.29.1\n'
	printf 'buildscript %s\n' "$(git show "${tag}:scripts/build-release.sh" | sha256sum | cut -c1-64)"
	printf 'cgo disabled\nruntime built-twice-identical\nworkflow 1\n'
} >"${draft}/BUILD"
list() { # writes the list of the draft in $1
	rm -f "$1/SHA256SUMS"
	(cd "$1" && sha256sum --text -- * | LC_ALL=C sort -k2) >"$1.sums"
	mv "$1.sums" "$1/SHA256SUMS"
}
list "${draft}"

# main's copy of the check is real: it passes the tag and leaves its mark.
git fetch -q origin main
sh "${tmp}/check" "${tag}" refs/remotes/origin/main >/dev/null && [ -e "${tmp}/main-ran" ] || {
	echo "main's copy of the check did not pass the tag, or left no mark" >&2
	exit 1
}

# Stands in for gh. A release download gives the draft, or nothing; with
# GH_STUB=dirty it also adds a file to the checkout, and with GH_STUB=planted
# a program called git, as anything running beside the script could.
cat >"${tmp}/gh-stub.sh" <<'EOF'
case "$1 $2" in
'release download') ;;
'release view') exit 1 ;;
*) exit 2 ;;
esac
[ "${GH_STUB}" != none ] || exit 1
dir=
while [ "$#" -gt 0 ]; do
	[ "$1" = --dir ] && dir=$2
	shift
done
if command -v cygpath >/dev/null 2>&1; then dir=$(cygpath -u "${dir}"); fi
mkdir -p "${dir}" && cp "${GH_DRAFT}"/* "${dir}/"
[ "${GH_STUB}" != dirty ] || : >"${GH_CHECKOUT}/stray.go"
[ "${GH_STUB}" != planted ] || printf '@type nul >"%s"\r\n@exit /b 1\r\n' "${GH_MARK}" >"${GH_CHECKOUT}/git.cmd"
EOF
mkdir "${tmp}/bin"
if [ "${windows}" = yes ]; then
	printf '@"%s" "%s" %%*\r\n@exit /b %%ERRORLEVEL%%\r\n' "$(cygpath -w "$(command -v sh)")" \
		"${tmp}/gh-stub.sh" >"${tmp}/bin/gh.cmd"
	stubs=$(cygpath -u "${tmp}/bin")
	key=$(cygpath -w "${tmp}/release")
else
	printf '#!/bin/sh\nexec sh "%s" "$@"\n' "${tmp}/gh-stub.sh" >"${tmp}/bin/gh"
	chmod +x "${tmp}/bin/gh"
	stubs="${tmp}/bin" key="${tmp}/release"
fi

# What the Linux machine printed, as an argument. Empty: the script asks, and
# ${typed} is what it is told.
said_runtime=${own_runtime} typed=
run() { # $1 the stand-in's mode, [$2 the draft]; the output goes to ${at}/out
	rm -f "${at}/main-ran"
	status=0
	set -- "$1" "${2:-${draft}}" -Tag "${tag}" -SigningKey "${key}"
	[ -z "${said_runtime}" ] || set -- "$@" -RuntimeSha256 "${said_runtime}"
	mode=$1 from=$2
	shift 2
	if [ "${windows}" = yes ]; then
		set -- powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(cygpath -w scripts/release.ps1)" "$@"
	else
		set -- pwsh -NoProfile -File scripts/release.ps1 "$@"
	fi
	printf '%s\n' "${typed}" | PATH="${stubs}:${PATH}" GH_STUB="${mode}" GH_DRAFT="${from}" \
		GH_CHECKOUT="${repo}" GH_MARK="${mark}" MAIN_RAN="${at}/main-ran" "$@" >"${at}/out" 2>&1 || status=$?
	# On one line: PowerShell breaks an error at the window's width, and puts a
	# bar before each part.
	sed 's/\x1b\[[0-9;]*m//g; s/^ *| //' "${at}/out" | tr -s ' \r\n' ' ' >"${at}/said"
}
failed=0
wrong() {
	echo "WRONG: $1"
	sed 's/^/      /' "${at}/out"
	failed=1
}
has() { grep -qF -- "$1" "${at}/said"; }
ran_main() { [ -e "${at}/main-ran" ]; }

before() { # $1 what, $2 what it has to name: it stops before anything runs
	run none
	if [ "${status}" = 0 ] || ! has 'has changes before anything runs' || ! has "$2" || has 'Checking the tag'; then
		wrong "$1 did not stop it before anything ran"
	else
		echo "ok    $1 stops it before anything runs"
	fi
}

# Drafts that are not the tag's, each with a list that agrees with it
# unless the list is what is wrong.
unsigned() { # $1 what, $2 what it has to say, [$3 what it must not have said yet]
	run draft "${at}/other"
	if [ "${status}" = 0 ] || ! has "$2" || ! has 'Nothing was signed' || [ -e "${signature}" ] ||
		{ [ -n "${3-}" ] && has "$3"; }; then
		wrong "$1 did not stop it"
	else
		echo "ok    $1 is not signed"
	fi
	rm -rf "${at}/other"
	cp -R "${draft}" "${at}/other"
}

checkout() {
	: >stray.go
	before 'a file added to the checkout' '?? stray.go'
	rm stray.go
	printf '# changed\n' >>.gitignore
	before 'a changed file' 'M .gitignore'
	git checkout -q -- .gitignore
	git update-index --assume-unchanged docs/VERIFY.md
	printf 'changed\n' >>docs/VERIFY.md
	before 'a changed file git was told not to look at' 'h docs/VERIFY.md'
	git update-index --no-assume-unchanged docs/VERIFY.md
	git checkout -q -- docs/VERIFY.md
	# Each of these git ignores. cargo and go read settings and sources from
	# folders git status says nothing about.
	for stray in scripts/build.log git.exe scratch/notes .cargo/config.toml; do
		mkdir -p "$(dirname "${stray}")"
		: >"${stray}"
		case "${stray}" in
		scratch/* | .cargo/*) shown="!! ${stray%/*}/" ;;
		*) shown="!! ${stray}" ;;
		esac
		before "${stray}, which git ignores," "${shown}"
		rm "${stray}"
		case "${stray}" in scratch/* | .cargo/*) rmdir "${stray%/*}" ;; esac
	done

	git checkout -q main
	run none
	if [ "${status}" = 0 ] || ! has "HEAD is $(git rev-parse HEAD) but ${tag} points at" || has 'Checking the tag'; then
		wrong 'another commit checked out did not stop it before anything ran'
	else
		echo 'ok    another commit checked out stops it before anything runs'
	fi
	git checkout -q --detach "${tag}"
}

signers() {
	# main trusts the tag's signer no more, and the server has a tag with main's
	# name, on the commit that still did.
	trusting=$(git rev-parse main)
	git push -q origin "${trusting}:refs/tags/main"
	git checkout -q main
	printf 'other@example.invalid namespaces="git" %s\n' "$(cut -d' ' -f1,2 "${tmp}/release.pub")" >.github/commit-signers
	git commit -q -m 'the signer goes' .github/commit-signers
	git push -q origin main:refs/heads/main
	# The push moved this too. The maintainer's checkout has not heard of it.
	git update-ref refs/remotes/origin/main "${trusting}"
	git checkout -q --detach "${tag}"
	run none
	if [ "${status}" = 0 ] || ! has "is not signed by a key in refs/remotes/origin/main's" || has 'Downloading'; then
		wrong 'it checked the tag against signers main no longer trusts'
	else
		echo 'ok    the signers are the ones main has now, whatever tags the server has'
	fi
	git push -q origin :refs/tags/main
	git push -q --force origin "${trusting}:refs/heads/main"
	git update-ref refs/heads/main "${trusting}"

	run none
	if [ "${status}" = 0 ] || ! has "release tag ${tag}: annotated, named ${tag}" || ! has "No release found for ${tag}"; then
		wrong "the tag's own check did not run, or the missing draft did not stop it"
	elif ran_main; then
		wrong "it ran main's copy of the check"
	else
		echo "ok    the tag's own check runs, and nothing of main's"
	fi
}

runtime_hash() {
	# The runtime's hash. It is asked for once the tag has passed, beside the line
	# that builds it from the very commit the tag names.
	said_runtime=0123
	run none
	if [ "${status}" = 0 ] || ! has '-RuntimeSha256 takes 64' || has 'Checking the tag'; then
		wrong 'something that is no hash was taken for the runtime'
	else
		echo 'ok    something that is no hash is not taken for the runtime'
	fi
	said_runtime=
	for typed in '' 'yes' "${own_runtime}  ${programs}"; do
		run none
		if [ "${status}" = 0 ] || ! has "git checkout -q --detach ${commit} && sh scripts/build-release.sh ${tag} ../keybash-${tag}-out" ||
			! has "That is not the hash of ${runtime}" || has 'Downloading'; then
			wrong "asked for the runtime's hash, it went on with: ${typed:-nothing}"
		else
			echo "ok    asked for the runtime's hash, it does not go on with: ${typed:-nothing}"
		fi
	done
	typed="${own_runtime}  ${runtime}"
	run none
	if ! has 'Downloading the draft' || ! has "No release found for ${tag}"; then
		wrong 'the line the Linux machine prints was not taken'
	else
		echo 'ok    the line the Linux machine prints is taken as it is'
	fi
	said_runtime=${own_runtime} typed=
}

added_meanwhile() {
	run dirty
	if [ "${status}" = 0 ] || ! has 'has changes after the checks, before the rebuild' || ! has 'stray.go' ||
		has 'Rebuilding the programs' || [ -e "${signature}" ]; then
		wrong 'a file added while it ran did not stop it before the rebuild'
	elif ran_main; then
		wrong "it ran main's copy of the check"
	else
		echo 'ok    a file added while it runs stops it before the rebuild, and nothing is signed'
	fi
	rm -f stray.go

	run planted
	if [ -e "${at}/planted-ran" ]; then
		wrong 'a program called git in the checkout was run'
	elif [ "${status}" = 0 ] || ! has "build script matches the tag's" || ! has 'git.cmd' || [ -e "${signature}" ]; then
		wrong 'a program put into the checkout while it ran did not stop it before the rebuild'
	else
		echo 'ok    a program put into the checkout while it runs is not run, and stops it before the rebuild'
	fi
	rm -f git.cmd
}

drafts() {
	cp -R "${draft}" "${at}/other"
	printf 'something else\n' >"${at}/other/${programs}"
	list "${at}/other"
	unsigned 'a draft with programs that are not what the tag builds' "differs: ${programs}"
	printf 'something else\n' >"${at}/other/${runtime}"
	list "${at}/other"
	unsigned 'a draft with a runtime the Linux machine did not build' 'and the one your Linux machine built is' 'Rebuilding the programs'
	printf 'one more\n' >"${at}/other/keybash_${tag}_linux_arm64.tar.gz"
	list "${at}/other"
	unsigned 'a draft with a file the tag does not build' "which is not a file of ${tag}" 'Build record'
	printf 'one more\n' >"${at}/other/extra"
	unsigned 'a draft with a file its list does not name' 'does not say exactly what the draft holds' 'Build record'
}

records() {
	cp -R "${draft}" "${at}/other"
	sed '7p' "${draft}/BUILD" >"${at}/other/BUILD"
	list "${at}/other"
	unsigned 'a draft whose record names two build scripts' 'not the ten lines' 'Build record'
	sed 's/^commit ......../commit 00000000/' "${draft}/BUILD" >"${at}/other/BUILD"
	list "${at}/other"
	unsigned 'a draft built from another commit' 'The build records commit 00000000' 'Rebuilding the programs'
	sed 's/^buildscript ......../buildscript 00000000/' "${draft}/BUILD" >"${at}/other/BUILD"
	list "${at}/other"
	unsigned 'a draft built by another script' "was not built by ${tag}'s own scripts/build-release.sh" 'Rebuilding the programs'

	# Another run's signature lies on the draft, and this one stops: it must
	# not stay where the upload would find it.
	printf 'an older signature\n' >"${at}/other/SHA256SUMS.sig"
	printf 'something else\n' >"${at}/other/${programs}"
	(cd "${at}/other" && sha256sum --text BUILD "${runtime}" "${programs}" | LC_ALL=C sort -k2 >SHA256SUMS)
	unsigned 'a draft that carries an older signature' "differs: ${programs}"
}

signs() {
	run draft
	if [ "${status}" != 0 ] || ! has "${programs} is identical" || ! has "${runtime} is the one your Linux machine built" ||
		! has 'Signed.' || [ ! -f "${signature}" ]; then
		wrong 'a draft that matches was not rebuilt, compared and signed'
	elif ! ssh-keygen -Y verify -f .allowed_signers -I releases@denyfirst.dev -n "${namespace}" \
		-s "${signature}" <"${repo}/dist/${tag}/SHA256SUMS" >"${at}/out" 2>&1; then
		wrong 'the signature does not verify for Keybash releases'
	elif ran_main; then
		wrong "it ran main's copy of the check"
	else
		echo 'ok    a draft that matches is rebuilt, compared and signed, and the signature verifies'
	fi

	# A key the tag does not list: made, tried as a user would, and taken away.
	key=$(cygpath -w "${tmp}/maintainer")
	run draft
	if [ "${status}" = 0 ] || ! has 'did not verify against .allowed_signers' || [ -e "${signature}" ]; then
		wrong 'a signature by another key stayed'
	else
		echo 'ok    a signature by another key does not stay'
	fi
}

pasted() {
	# The dry run's lines and the release's, as they are pasted, in the folder
	# somebody works in: main, with a file git ignores where the build looks.
	git checkout -q main
	: >scripts/build.log
	tr -d '\r' <"${here}/docs/RELEASING.md" | sed "s/v0\.1\.0\(-rc1\)\{0,1\}/${tag}/g" | awk -v out="${at}/lines" '
		/^```/ { on = 0 }
		/^git worktree add / { on = 1; n++ }
		/^Set-Location \.\.\\keybash$/ { on = 2; m++ }
		on == 1 { print >(out "-sign" n) }
		on == 2 { print >(out "-away" m) }
		/^powershell\.exe / || /^git worktree remove / { on = 0 }'
	own="${at}/keybash-release"
	paste() { # $1 the lines, in a window opened in the folder somebody works in
		PATH="${stubs}:${PATH}" GH_STUB=draft GH_DRAFT="${draft}" \
			powershell.exe -NoProfile -NonInteractive -Command - <"$1" >"${at}/out" 2>&1 || true
	}
	for n in 1 2; do
		if ! grep -q '^powershell\.exe ' "${at}/lines-sign${n}" 2>/dev/null ||
			! grep -q '^git worktree remove ' "${at}/lines-away${n}" 2>/dev/null; then
			echo 'docs/RELEASING.md no longer signs in a folder of its own twice, and takes it away each time' >"${at}/out"
			wrong "the documented lines are not the ones this runs (${n})"
			continue
		fi
		sed "s|^\(powershell\.exe .*\)\$|\1 -SigningKey \"${tmp}/release\" -RuntimeSha256 ${own_runtime}|" "${at}/lines-sign${n}" >"${at}/sign"
		paste "${at}/sign"
		if [ ! -f "${own}/dist/${tag}/SHA256SUMS.sig" ]; then
			wrong "the documented lines signed nothing in a folder of the tag's own (${n})"
			continue
		fi
		{ echo 'Set-Location ..\keybash-release' && cat "${at}/lines-away${n}"; } >"${at}/away"
		paste "${at}/away"
		if [ -e "${own}" ] || [ "$(git worktree list | wc -l)" -ne 1 ]; then
			wrong "the documented lines left the folder they signed in (${n})"
			rm -rf "${own}"
			git worktree prune
		else
			echo "ok    the documented lines sign in a folder of the tag's own, and take it away again (${n})"
		fi
	done
	[ ! -e "${at}/lines-sign3" ] || wrong 'docs/RELEASING.md signs in a third place this does not run'
}

# Each group in a copy of the repository and its origin of its own, at the
# same time as the others: most of what a run takes is waiting.
in_a_copy() { # $1 the group
	at="${tmp}/$1"
	mkdir "${at}"
	cp -R "${base}/origin.git" "${base}/keybash" "${at}/"
	origin="${at}/origin.git" repo="${at}/keybash"
	cd "${repo}"
	git remote set-url origin "${origin}"
	git update-index -q --refresh
	signature="${repo}/dist/${tag}/SHA256SUMS.sig"
	mark="${at}/planted-ran"
	[ "${windows}" = no ] || mark=$(cygpath -w "${mark}")
	"$1"
	[ "${failed}" = 0 ] || exit 1
	: >"${at}/passed"
}
groups='checkout signers runtime_hash'
if [ "${windows}" = yes ]; then
	groups="${groups} added_meanwhile drafts records signs pasted"
fi
[ "$#" = 0 ] || groups="$*"
cd "${tmp}"
for group in ${groups}; do
	(in_a_copy "${group}") >"${tmp}/${group}.log" 2>&1 &
done
wait
for group in ${groups}; do
	cat "${tmp}/${group}.log"
	[ -e "${tmp}/${group}/passed" ] || {
		echo "WRONG: the cases of ${group} did not all pass"
		failed=1
	}
done
[ "${windows}" = yes ] ||
	echo 'skip  the rebuild and the signature: release.ps1 reads git through cmd, which this machine lacks'

[ "${failed}" -eq 0 ] || {
	echo 'release.ps1 did something wrong' >&2
	exit 1
}
echo "release.ps1 ran only the tag's own files and refused what it must."
