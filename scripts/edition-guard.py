"""Keep Business code out of this repository (ADR 0020).

Keybash's Business edition is new code in a private repository: Go files named
`*_business.go`, built with the `business` build constraint. None of it may
land here, and nothing here may expect it. This fails, naming each file, on:

- a tracked path with a directory named `business`;
- a tracked file named `*_business.go`;
- a Go file whose build constraint (`//go:build` or `// +build`, before its
  package clause) names `business`.

Run from the repository root: python3 scripts/edition-guard.py
"""
import re
import subprocess
import sys

WORD = re.compile(r"[A-Za-z0-9_.]+")


def constraint_names(text):
    """The names a Go file's build constraints use, read up to its package clause."""
    names = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("package ") or stripped == "package":
            break
        if stripped.startswith("//go:build") or stripped.startswith("// +build"):
            body = stripped.split("build", 1)[1]
            names.update(WORD.findall(body))
    return names


def problems(path, read):
    """Why one tracked path may not be here: an empty list when it may.

    read returns the file's text, and is called only for Go files."""
    out = []
    parts = path.split("/")
    if "business" in parts[:-1]:
        out.append("a directory named business")
    if parts[-1].endswith("_business.go"):
        out.append("a file named *_business.go")
    if parts[-1].endswith(".go") and "business" in constraint_names(read(path)):
        out.append("a build constraint naming business")
    return out


def tracked():
    listing = subprocess.run(["git", "ls-files", "-z"], check=True, capture_output=True).stdout
    return [name.decode("utf-8") for name in listing.split(b"\0") if name]


def main():
    def read(path):
        with open(path, encoding="utf-8", errors="replace") as handle:
            return handle.read()

    found = [(path, why) for path in tracked() for why in problems(path, read)]
    for path, why in found:
        print(f"{path}: {why} (Business code stays in its own repository, ADR 0020)")
    if found:
        sys.exit(1)
    print("edition guard: no Business code here")


if __name__ == "__main__":
    main()
