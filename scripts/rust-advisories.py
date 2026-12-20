"""RustSec advisories against the crates a build really compiled.

  rust-advisories.py built < cargo-json-messages > BUILT.txt
      Lists "name version" for every crate cargo compiled, read from
      `cargo build --message-format=json-render-diagnostics`.
  rust-advisories.py check --built BUILT.txt AUDIT.json
      Reads `cargo audit --json` for a whole lock. An advisory of any kind
      (vulnerability, unsound, unmaintained, yanked) on a compiled crate fails,
      unless scripts/pin-decisions.json names it with the reason it does not
      apply. Advisories on crates the build never compiled are listed, not
      fatal: IronRDP's lock also holds its native tools and tests. It exits 3
      when one fails, and 1 when a file cannot be read.
"""
import argparse
import json
import re
import sys
from pathlib import Path

DECISIONS = Path(__file__).with_name("pin-decisions.json")


def reviewed(text):
    """Advisory ID -> the crate it was reviewed for, from pin-decisions.json,
    which holds the reason and the day to look again."""
    out = {}
    for decision in json.loads(text)["decisions"]:
        ids = decision.get("advisories", [])
        if not isinstance(ids, list):
            raise ValueError("advisories must be a list")
        for id in ids:
            if not re.fullmatch(r"RUSTSEC-[0-9]{4}-[0-9]{4}", id) or id in out:
                raise ValueError(f"not one RustSec advisory: {id!r}")
            if not re.fullmatch(r"[A-Za-z0-9_-]+", decision["crate"]) or not decision["reason"].strip():
                raise ValueError(f"{id} needs its crate and a reason")
            out[id] = decision["crate"]
    return out


def package_name_version(package_id):
    """Cargo's package ID spec: "source#name@version", or "path#version" when
    the name is the path's last part."""
    left, sep, right = package_id.rpartition("#")
    if not sep or not left or not right:
        raise ValueError("unreadable package id")
    if "@" in right:
        name, _, version = right.partition("@")
    else:
        name, version = left.rstrip("/").rsplit("/", 1)[-1], right
    if not name or not version or any(c.isspace() for c in name + version):
        raise ValueError("unreadable package id")
    return name, version


def built(lines):
    seen = set()
    for line in lines:
        line = line.strip()
        if not line.startswith("{"):
            continue
        message = json.loads(line)
        if message.get("reason") == "compiler-artifact":
            seen.add(package_name_version(message["package_id"]))
    if not seen:
        raise SystemExit("no compiled crate in cargo's messages")
    return sorted(seen)


def findings(audit):
    """(id, kind, name, version, title) for every advisory in an audit report."""
    out = []
    vulnerabilities = audit["vulnerabilities"]["list"]
    if not isinstance(vulnerabilities, list):
        raise ValueError("unreadable audit report")
    entries = [("vulnerability", entry) for entry in vulnerabilities]
    for kind, items in audit.get("warnings", {}).items():
        if not isinstance(items, list):
            raise ValueError("unreadable audit report")
        entries += [(kind, entry) for entry in items]
    for kind, entry in entries:
        package, advisory = entry["package"], entry.get("advisory") or {}
        out.append((advisory.get("id") or "(no advisory)", kind, package["name"], package["version"], advisory.get("title", "")))
    return out


def check(built_rows, audit, exceptions):
    compiled = set(built_rows)
    fatal = 0
    for id, kind, name, version, title in sorted(findings(audit)):
        if (name, version) not in compiled:
            state = "not built"
        elif exceptions.get(id) == name:
            state = "built, reviewed"
        else:
            state = "BUILT"
            fatal += 1
        print(f"{state:16} {id:18} {kind:13} {name} {version}: {title}"[:200])
    return fatal


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("built")
    checker = sub.add_parser("check")
    checker.add_argument("--built", required=True)
    checker.add_argument("audit")
    args = parser.parse_args()
    if args.command == "built":
        for name, version in built(sys.stdin):
            print(name, version)
        return
    with open(args.built, encoding="utf-8") as f:
        rows = [tuple(line.split()) for line in f if line.strip()]
    if not rows or any(len(row) != 2 for row in rows):
        raise SystemExit("unreadable list of compiled crates")
    with open(args.audit, encoding="utf-8") as f:
        audit = json.load(f)
    fatal = check(rows, audit, reviewed(DECISIONS.read_text(encoding="utf-8")))
    if fatal:
        print(f"{fatal} advisories reach crates the build compiled", file=sys.stderr)
        raise SystemExit(3)


if __name__ == "__main__":
    main()
