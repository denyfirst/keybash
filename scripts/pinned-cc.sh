#!/bin/sh
# Lays out the C compiler that helps build the RDP proxy (ADR 0030): ring's C
# and assembly go through it, and every program is linked with the C library's
# own start-up code. With the machine's own compiler the same source gave other
# bytes as soon as Ubuntu published an update, so a release could not be
# rebuilt later, or on another machine.
#   pinned-cc.sh NEW_ABSOLUTE_DIR
# It fetches Ubuntu 24.04's packages, each named here with its SHA-256, and
# unpacks them. NEW_ABSOLUTE_DIR/bin/cc and /ar then run that compiler against
# that C library, and nothing is installed. KEYBASH_CC_CACHE may name a
# directory that keeps the packages between builds; every use checks them.
# Moving to newer ones: docs/STAYING-CURRENT.md.
set -eu
usage() { echo 'usage: pinned-cc.sh NEW_ABSOLUTE_DIR' >&2; exit 1; }
test "$#" = 1 || usage
out="$1"
test "$(uname -sm)" = 'Linux x86_64' || { echo 'Linux x86-64 only' >&2; exit 1; }
case "${out}" in /*) ;; *) usage ;; esac
case "${out}" in *[!A-Za-z0-9/._-]*) echo 'choose a directory whose name is plain' >&2; exit 1 ;; esac
test ! -e "${out}" && test ! -L "${out}" || { echo 'output exists; choose a new directory' >&2; exit 1; }
packages() {
  cat <<'EOF'
473138991ceb188c8e2c8f474221d8c60401ea2875a8765847163958b64da60e gcc-13-x86-64-linux-gnu_13.3.0-6ubuntu2~24.04.2_amd64.deb
49ed57cca1eec0b6225f97102a2f2de11f2c634357918d8a1c10e8a999fb2cd0 cpp-13-x86-64-linux-gnu_13.3.0-6ubuntu2~24.04.2_amd64.deb
577669ab6c521d0b874575d0a680b716cbc8bbdcd03840551c61fe249a4b7b4c libgcc-13-dev_13.3.0-6ubuntu2~24.04.2_amd64.deb
bd898cf6c8a202568504ad00b8553c3ccc28fef3a3a3f6bad49c2c616566c79c binutils-x86-64-linux-gnu_2.42-4ubuntu2.12_amd64.deb
9681352d1e2e9ae04910f27179fcb0a9977dc6aca8100d819edbdfd0c8e51854 libbinutils_2.42-4ubuntu2.12_amd64.deb
87efe5c972579f2b8a973a4c42abc4b45a190b044b5ecb941d12be89a08b48ba libctf0_2.42-4ubuntu2.12_amd64.deb
d070d870cbcd601f39c1dda72b7ee38721ae03ae24815d1b656d723a176159e9 libctf-nobfd0_2.42-4ubuntu2.12_amd64.deb
78361191154e26b78f83ebe2ca6c9eff1edd12ff1ce1a5ed048b6c6187d83c81 libsframe1_2.42-4ubuntu2.12_amd64.deb
285f8a505dfa8e1b33f357a9d8d3477ad35bf18c0b34771a6df4c25923f3ae0d libgmp10_6.3.0+dfsg-2ubuntu6.1_amd64.deb
4e040926e50fb961fae9bf95660189d468336a4a17bc321872c434fc8f777e7f libisl23_0.26-3build1.1_amd64.deb
cebe6098bb3d66fdacac9dc6fe406a651216d9c00f27c3f9c159d15d96cdf864 libmpc3_1.3.1-1build1.1_amd64.deb
aebc1c8b69a1f98bb43dfc268daecd181116dbf40b13ee4e822eb4bdd52b493a libmpfr6_4.2.1-1build1.1_amd64.deb
0cf79113f5d193ce9af2be2ff4b2c3b30dd4e55a0b6c47f7d28f6c849ff3aa60 libjansson4_2.14-2build2_amd64.deb
e1fde746dfc7e66f0606c2d4e2c55c8f1f430f37ac3a634680ba77e73c114bdb libzstd1_1.5.5+dfsg2-2ubuntu0.1_amd64.deb
376249c8de139568221dbb242318cc8cb8f02299e3a62b7432948e1754fbddf9 zlib1g_1.3.dfsg-3.1ubuntu2.3_amd64.deb
d8a19cfaa7f524f8027ba84763c984c2ca1667cc73f22c8bf9b9f8160e1019b6 libc6_2.39-0ubuntu8.14_amd64.deb
1ee6a7cef6d2ee9afb84dad70f68723ec749110503d0ea70485beec2d1487d54 libc6-dev_2.39-0ubuntu8.14_amd64.deb
7f73898296df2842701361260233d9938c7d3b4a8bbdf358db315ad7f156f193 libgcc-s1_14.2.0-4ubuntu2~24.04.2_amd64.deb
6d0ad16587ae547de7a777b27e41ad0f90e981c36e6cf9b5b99da8714d032834 linux-libc-dev_6.8.0-163.163_amd64.deb
EOF
}
matches() { printf '%s  %s\n' "$1" "$2" | sha256sum --status --strict -c - 2>/dev/null; }

mkdir -m 0755 -- "${out}" "${out}/root" "${out}/bin" "${out}/lib"
cache="${KEYBASH_CC_CACHE:-${out}/packages}"
mkdir -p -- "${cache}"
# Ubuntu's archive keeps only its newest packages; Launchpad, where Ubuntu
# builds them, keeps every one.
packages | while read -r sum file; do
  kept="${cache}/${file}"
  matches "${sum}" "${kept}" || {
    rm -f -- "${kept}.part"
    for try in 1 2 3 4; do
      curl -fsSL --proto '=https' --connect-timeout 20 --max-time 300 -o "${kept}.part" \
        "https://launchpad.net/ubuntu/+archive/primary/+files/$(printf '%s' "${file}" | sed 's/+/%2B/g')" && break
      sleep "$((try * 5))"
    done
    test -f "${kept}.part" || { echo "pinned-cc: ${file} could not be fetched from launchpad.net" >&2; exit 1; }
    mv -- "${kept}.part" "${kept}"
  }
  matches "${sum}" "${kept}" || { echo "pinned-cc: ${file} is not the package this script names" >&2; exit 1; }
  dpkg-deb --extract "${kept}" "${out}/root"
done
root="${out}/root"
for dir in lib lib64; do test -e "${root}/${dir}" || ln -s "usr/${dir}" "${root}/${dir}"; done
# The compiler's own libraries, apart from the C library it links against: that
# one belongs to the program being built, and this machine's runs the compiler.
libs="${root}/usr/lib/x86_64-linux-gnu"
for name in libbfd libopcodes libctf libctf-nobfd libsframe libgmp libisl libmpc libmpfr libjansson libzstd libz; do
  found=no
  for file in "${libs}/${name}".so.* "${libs}/${name}"-*.so; do
    test -f "${file}" && cp -P -- "${file}" "${out}/lib/" && found=yes
  done
  test "${found}" = yes || { echo "pinned-cc: the packages hold no ${name}" >&2; exit 1; }
done
wrap() { # $1 the name it gets, $2 what it runs
  printf '#!/bin/sh\nLD_LIBRARY_PATH=%s exec %s "$@"\n' "${out}/lib" "$2" > "${out}/bin/$1"
  chmod 755 "${out}/bin/$1"
}
wrap cc "${root}/usr/bin/x86_64-linux-gnu-gcc-13 --sysroot=${root} -B${root}/usr/bin/x86_64-linux-gnu-"
wrap ar "${root}/usr/bin/x86_64-linux-gnu-ar"
# It runs, and it is the one named here.
"${out}/bin/cc" --version | head -n 1
