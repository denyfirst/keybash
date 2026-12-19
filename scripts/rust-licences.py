"""Check the licence of every crate a Rust package builds with, for one target.

Runs `cargo metadata` on an already fetched, locked workspace and walks the
package's normal and build dependencies (not dev-dependencies). Each crate's
SPDX expression must be satisfiable from licences that combine into Keybash's
AGPL-3.0. A crate without an expression, or with any other licence, stops the
build until a person reviews it. Prints "name version licence", sorted.

With --built, prints the licence texts instead, for the crates cargo really
compiled (the list scripts/rust-advisories.py makes): every licence file each
crate carries, for the release to ship. A crate without one stops the build.
"""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

# Every one of these can be combined into AGPL-3.0 code.
ALLOWED = {
    "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSL-1.0", "CC0-1.0", "ISC",
    "MIT", "MIT-0", "MPL-2.0", "Unicode-3.0", "Unicode-DFS-2016", "Unlicense", "Zlib",
}
EXCEPTIONS = {"LLVM-exception"}
TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9.+-]+)")

# The files that hold a licence or a notice, whatever directory of the crate
# they are in, and the endings that make such a name code instead.
NOTICE = re.compile(r"(?i)^(licen[cs]e|copying|notice|copyright|unlicense)")
CODE = {".c", ".h", ".py", ".rs", ".sh", ".toml"}
# Crates published without their licence text. Each declares MIT or
# Apache-2.0; their repositories' own MIT texts are in scripts/rust-licences/.
SHARED = Path(__file__).with_name("rust-licences")
WITHOUT_TEXT = {
    "asn1-rs-impl": "asn1-rs-LICENSE-MIT",
    "gloo-net": "gloo-LICENSE-MIT",
    "gloo-timers": "gloo-LICENSE-MIT",
    "gloo-utils": "gloo-LICENSE-MIT",
    "winscard": "sspi-rs-LICENSE-MIT",
}
# A file of fewer words only names a licence or a holder. The shortest licence
# allowed above, 0BSD, has about 100.
LEAST_WORDS = 60
ENTRY, TEXT = "=" * 80, "-" * 80


def tokens(expression):
    # Old crates write "MIT/Apache-2.0" for "MIT OR Apache-2.0".
    text, out, at = expression.replace("/", " OR "), [], 0
    while at < len(text):
        if text[at:].strip() == "":
            break
        match = TOKEN.match(text, at)
        if not match:
            raise ValueError("unreadable licence expression")
        out.append(match.group(1))
        at = match.end()
    return out


def allowed(expression):
    """True when the SPDX expression can be met with allowed licences only."""
    items, at = tokens(expression), 0

    def take(word=None):
        nonlocal at
        if at >= len(items) or (word and items[at] != word):
            raise ValueError("malformed licence expression")
        at += 1
        return items[at - 1]

    def single():
        if at < len(items) and items[at] == "(":
            take("(")
            value = either()
            take(")")
            return value
        name = take()
        if name in ("AND", "OR", "WITH", ")"):
            raise ValueError("malformed licence expression")
        ok = name in ALLOWED
        if at < len(items) and items[at] == "WITH":
            take("WITH")
            exception = take()
            ok = ok and exception in EXCEPTIONS
        return ok

    def both():
        value = single()
        while at < len(items) and items[at] == "AND":
            take("AND")
            value = single() and value
        return value

    def either():
        value = both()
        while at < len(items) and items[at] == "OR":
            take("OR")
            value = both() or value
        return value

    result = either()
    if at != len(items):
        raise ValueError("malformed licence expression")
    return result


def notices(directory, inside):
    """The licence files of a directory, and of those inside it when asked."""
    found = directory.rglob("*") if inside else directory.iterdir()
    return sorted(p for p in found if NOTICE.match(p.name) and p.suffix.lower() not in CODE and p.is_file())


def licence_files(package, shared=SHARED):
    """Each licence file of one crate, with the name to show for it."""
    crate, name = Path(package["manifest_path"]).parent, package["name"]
    found = notices(crate, True)
    if name in WITHOUT_TEXT:
        if found:
            raise SystemExit(f"{name} carries its own licence text now; take it off WITHOUT_TEXT")
        return [(shared / WITHOUT_TEXT[name], "its repository's LICENSE-MIT")]
    if found:
        return [(path, path.relative_to(crate).as_posix()) for path in found]
    if (package["source"] or "").startswith("registry+"):
        return []
    # A crate of IronRDP's repository: the licence is at the checkout's root.
    for parent in crate.parents:
        found = notices(parent, False)
        if found or (parent / ".git").exists():
            break
    return [(path, f"its repository's {path.name}") for path in found]


def licence_texts(packages, built, shared=SHARED):
    """What ships for the compiled crates: every text, once, under the crates
    that carry it. Texts that differ only in where their lines break are one."""
    names = {(package["name"], package["version"]) for package in packages}
    if not built or not built <= names:
        raise SystemExit(f"compiled crates the dependency graph does not name: {sorted(built - names)}")
    entries, missing = {}, []
    for package in sorted(packages, key=lambda package: (package["name"], package["version"])):
        crate = f"{package['name']} {package['version']}"
        if (package["name"], package["version"]) not in built:
            continue
        whole = False
        for path, shown in licence_files(package, shared):
            try:
                text = path.read_text(encoding="utf-8-sig").strip("\n")
            except UnicodeDecodeError:
                raise SystemExit(f"{crate}: {shown} is not UTF-8 text")
            lines = text.split("\n")
            if not text.strip() or ENTRY in lines or TEXT in lines:
                raise SystemExit(f"{crate}: {shown} is empty or holds this file's own dividers")
            whole = whole or len(text.split()) >= LEAST_WORDS
            entry = entries.setdefault(" ".join(text.split()), (text, []))
            entry[1].append(f"{crate}, {package.get('license')}: {shown}")
        if not whole:
            missing.append(crate)
    if missing:
        print("no licence text to ship for:", *missing, sep="\n  ", file=sys.stderr)
        raise SystemExit(1)
    out = [
        f"{len(built)} Rust crates are compiled into this program. Below is every licence text",
        "they carry, each once, under the crates it came with: name, version, the",
        "licence the crate declares, and the file's name.",
    ]
    for text, crates in entries.values():
        out += ["", ENTRY, *crates, TEXT, text]
    return "\n".join(out)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--package", required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--built", type=Path)
    args = parser.parse_args()
    raw = subprocess.run(
        ["cargo", "metadata", "--locked", "--offline", "--format-version", "1",
         "--manifest-path", args.manifest, "--filter-platform", args.target],
        capture_output=True, check=True,
    ).stdout
    metadata = json.loads(raw)
    packages = {package["id"]: package for package in metadata["packages"]}
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    roots = [id for id, package in packages.items() if package["name"] == args.package and package["source"] is None]
    if len(roots) != 1:
        raise SystemExit("package not found once in the workspace")
    seen, pending = set(), roots[:]
    while pending:
        id = pending.pop()
        if id in seen:
            continue
        seen.add(id)
        for dep in nodes[id]["deps"]:
            if any(kind["kind"] in (None, "build") for kind in dep["dep_kinds"]):
                pending.append(dep["pkg"])
    refused, rows = [], []
    # The package itself is Keybash's own code or the crate being built for it;
    # the rule is for what it pulls in.
    seen.discard(roots[0])
    if args.built:
        built = {tuple(line.split()) for line in args.built.read_text().splitlines()}
        built.discard((packages[roots[0]]["name"], packages[roots[0]]["version"]))
        print(licence_texts([packages[id] for id in seen], built))
        return
    for id in seen:
        package = packages[id]
        licence = package.get("license") or ""
        try:
            ok = bool(licence) and allowed(licence)
        except ValueError:
            ok = False
        rows.append(f"{package['name']} {package['version']} {licence or '(none)'}")
        if not ok:
            refused.append(rows[-1])
    if refused:
        print("licences not allowed without review:", *sorted(refused), sep="\n  ", file=sys.stderr)
        raise SystemExit(1)
    print(*sorted(rows), sep="\n")


if __name__ == "__main__":
    main()
