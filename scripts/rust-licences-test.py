"""Tests scripts/rust-licences.py: the licence expression rule, and which
licence texts it collects for the crates a build compiled.

Run from the repository root: python3 scripts/rust-licences-test.py
"""
import importlib.util
from pathlib import Path
import tempfile
from contextlib import redirect_stderr
import io

spec = importlib.util.spec_from_file_location("licences", Path(__file__).with_name("rust-licences.py"))
licences = importlib.util.module_from_spec(spec)
spec.loader.exec_module(licences)

CASES = {
    "MIT": True,
    "MIT OR Apache-2.0": True,
    "MIT/Apache-2.0": True,
    "(MIT OR Apache-2.0) AND Unicode-3.0": True,
    "Apache-2.0 WITH LLVM-exception": True,
    "Apache-2.0 OR LGPL-2.1-or-later OR MIT": True,
    "MIT AND (GPL-3.0 OR Zlib)": True,
    "GPL-2.0 WITH LLVM-exception OR MIT": True,
    "GPL-3.0": False,
    "SSPL-1.0": False,
    "MIT AND GPL-2.0": False,
    "Apache-2.0 WITH Other-exception": False,
    "(GPL-3.0 OR SSPL-1.0) AND MIT": False,
}
MALFORMED = ["", " ", "MIT OR", "(MIT", "MIT)", "AND MIT", "MIT WITH", "MIT;rm", "MIT OR OR Zlib", "()"]

for expression, want in CASES.items():
    got = licences.allowed(expression)
    assert got is want, f"{expression!r}: {got}, want {want}"
for expression in MALFORMED:
    try:
        licences.allowed(expression)
    except ValueError:
        continue
    raise SystemExit(f"malformed {expression!r} accepted")
print(f"licence rule: {len(CASES)} expressions and {len(MALFORMED)} malformed ones as expected")

REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
GIT = "git+https://github.com/Devolutions/IronRDP.git?rev=0#0"
A, B, C = (f"Permission is granted to {who}. " + "word " * 60 + "end" for who in "ABC")


def collect(root, crates, built=None):
    """The texts for made-up crates: {"name version": (source, {file: text})}."""
    packages = []
    for place, (crate, (source, files)) in enumerate(crates.items()):
        name, version = crate.split()
        home = root / "repo/crates" if source != REGISTRY else root / "registry"
        directory = home / f"{place}-{name}"
        (directory / "src").mkdir(parents=True)
        (directory / "Cargo.toml").write_text("")
        for file, text in files.items():
            (directory / file).parent.mkdir(parents=True, exist_ok=True)
            (directory / file).write_bytes(text if isinstance(text, bytes) else text.encode())
        packages.append({"name": name, "version": version, "source": source, "license": "MIT",
                         "manifest_path": str(directory / "Cargo.toml")})
    built = {tuple(crate.split()) for crate in crates} if built is None else built
    with redirect_stderr(io.StringIO()) as problem:
        try:
            return licences.licence_texts(packages, built, root / "shared")
        except SystemExit as stop:
            return "REFUSED " + str(stop) + problem.getvalue()


def entries(text):
    """{names line: text} as the list writes them."""
    out = {}
    for entry in text.split("\n" + licences.ENTRY + "\n")[1:]:
        names, body = entry.split("\n" + licences.TEXT + "\n")
        out[names] = body.strip("\n")
    return out


def case(name, crates, want, built=None, repository=("LICENSE-MIT", A), git=True):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "shared").mkdir()
        (root / "shared/gloo-LICENSE-MIT").write_text(B)
        (root / "repo/crates").mkdir(parents=True)
        # Above the checkout: nobody's licence.
        (root / "LICENSE").write_text("Not this one. " + A)
        if git:
            (root / "repo/.git").mkdir()
        if repository:
            (root / "repo" / repository[0]).write_text(repository[1])
        got = collect(root, crates, built)
        if isinstance(want, str):
            assert got.startswith("REFUSED ") and want in got, f"{name}: {got}"
        else:
            assert entries(got) == want, f"{name}: {entries(got)}"
            count = len({line.split(",")[0] for names in want for line in names.split("\n")})
            assert got.startswith(f"{count} Rust crates are compiled into this program."), f"{name}: {got[:80]}"


case("each text with its crate and file", {"b 1.0.0": (REGISTRY, {"LICENSE-MIT": B}), "a 2.0.0": (REGISTRY, {"LICENSE.md": A})},
     {"a 2.0.0, MIT: LICENSE.md": A, "b 1.0.0, MIT: LICENSE-MIT": B})
case("one text of two crates once, whatever its line breaks",
     {"a 1.0.0": (REGISTRY, {"LICENSE": A}), "b 1.0.0": (REGISTRY, {"COPYING": A.replace(" ", "\r\n", 1)})},
     {"a 1.0.0, MIT: LICENSE\nb 1.0.0, MIT: COPYING": A})
case("every text a crate carries, deep ones and notices too",
     {"a 1.0.0": (REGISTRY, {"LICENSE-MIT": A, "NOTICE": B, "third_party/c/LICENSE": C})},
     {"a 1.0.0, MIT: LICENSE-MIT": A, "a 1.0.0, MIT: NOTICE": B, "a 1.0.0, MIT: third_party/c/LICENSE": C})
case("code named after a licence is no licence", {"a 1.0.0": (REGISTRY, {"src/license_exchange.rs": A})}, "no licence text")
case("a crate that was not compiled needs none", {"a 1.0.0": (REGISTRY, {"LICENSE": A}), "b 1.0.0": (REGISTRY, {})},
     {"a 1.0.0, MIT: LICENSE": A}, built={("a", "1.0.0")})
case("a crate without a text", {"a 1.0.0": (REGISTRY, {"LICENSE": A}), "b 1.0.0": (REGISTRY, {})}, "b 1.0.0")
case("a crate that only names its licence", {"a 1.0.0": (REGISTRY, {"LICENSE": "MIT OR Apache-2.0"})}, "no licence text")
case("short notices beside a whole text", {"a 1.0.0": (REGISTRY, {"COPYRIGHT": "Copyright A", "LICENSE": A, "NOTICE": "By A"})},
     {"a 1.0.0, MIT: COPYRIGHT": "Copyright A", "a 1.0.0, MIT: LICENSE": A, "a 1.0.0, MIT: NOTICE": "By A"})
case("another version's text is not enough", {"a 1.0.0": (REGISTRY, {"LICENSE": A}), "a 2.0.0": (REGISTRY, {})}, "a 2.0.0")
case("a compiled crate the graph does not know", {"a 1.0.0": (REGISTRY, {"LICENSE": A})}, "does not name", built={("a", "1.0.0"), ("z", "1.0.0")})
case("nothing compiled", {"a 1.0.0": (REGISTRY, {"LICENSE": A})}, "does not name", built=set())
case("IronRDP's crates take their repository's",
     {"a 1.0.0": (GIT, {}), "b 1.0.0": (None, {})},
     {"a 1.0.0, MIT: its repository's LICENSE-MIT\nb 1.0.0, MIT: its repository's LICENSE-MIT": A})
case("and nothing from above it", {"a 1.0.0": (GIT, {})}, "no licence text", repository=None)
case("a listed crate takes the kept text", {"gloo-net 0.7.0": (REGISTRY, {})}, {"gloo-net 0.7.0, MIT: its repository's LICENSE-MIT": B})
case("a listed crate that now carries its own", {"gloo-net 0.7.0": (REGISTRY, {"LICENSE": A})}, "WITHOUT_TEXT")
case("an empty text", {"a 1.0.0": (REGISTRY, {"LICENSE": " \n"})}, "empty")
case("a text with the list's own divider", {"a 1.0.0": (REGISTRY, {"LICENSE": A + "\n" + licences.ENTRY + "\nb"})}, "dividers")
case("a text that is not UTF-8", {"a 1.0.0": (REGISTRY, {"LICENSE": b"\xff\xfe\x00"})}, "not UTF-8")

# The texts kept for crates that carry none are there, and no other.
kept = sorted(path.name for path in licences.SHARED.iterdir())
assert kept == sorted(set(licences.WITHOUT_TEXT.values())), kept
for name in kept:
    assert "Permission is hereby granted, free of charge" in " ".join((licences.SHARED / name).read_text().split()), name
print("licence texts: 18 sets of made-up crates as expected")
