"""Tests the rules of scripts/edition-guard.py on made-up paths and files.

Run from the repository root: python3 scripts/edition-guard-test.py
"""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("guard", Path(__file__).with_name("edition-guard.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)

FILES = {
    "internal/identity/saml_business.go": "package identity\n",
    "internal/business/ldap.go": "package business\n",
    "business/README.md": "",
    "internal/identity/tagged.go": "//go:build business\n\npackage identity\n",
    "internal/identity/tagged_and.go": "//go:build linux && business\n\npackage identity\n",
    "internal/identity/tagged_not.go": "//go:build !business\n\npackage identity\n",
    "internal/identity/old_tag.go": "// +build business\n\npackage identity\n",
    "internal/identity/plain.go": "package identity\n\n//go:build business is only a comment here\n",
    "internal/identity/other_tag.go": "//go:build browserlab\n\npackage identity\n",
    "internal/identity/businesslike.go": "//go:build businesslike\n\npackage identity\n",
    "docs/adr/0020-free-and-business-editions.md": "business",
    "web/business.css": "",
}
WANT = {
    "internal/identity/saml_business.go": ["a file named *_business.go"],
    "internal/business/ldap.go": ["a directory named business"],
    "business/README.md": ["a directory named business"],
    "internal/identity/tagged.go": ["a build constraint naming business"],
    "internal/identity/tagged_and.go": ["a build constraint naming business"],
    "internal/identity/tagged_not.go": ["a build constraint naming business"],
    "internal/identity/old_tag.go": ["a build constraint naming business"],
    "internal/identity/plain.go": [],
    "internal/identity/other_tag.go": [],
    "internal/identity/businesslike.go": [],
    "docs/adr/0020-free-and-business-editions.md": [],
    "web/business.css": [],
}

for path, want in WANT.items():
    got = guard.problems(path, FILES.__getitem__)
    assert got == want, f"{path}: {got}, want {want}"
print(f"edition guard rules: {len(WANT)} paths as expected")
