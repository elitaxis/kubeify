#!/usr/bin/env python3
"""Content fingerprint of everything a compiled Rust binary can depend on.

CI reuses binaries it already compiled (kubeify-server for the browser tests,
the static binaries for the image and installer tests) when nothing they are
built from changed, for example on a dashboard-only pull request. The cache
key is this fingerprint and is only ever matched exactly, so a changed input
always means a new build.

The rule is "everything except": every file git tracks counts, unless
EXCLUDED says it cannot reach a Rust binary. A new directory or file type is
therefore an input until someone excludes it. That covers what cargo itself
does not track (`.sqlx/`, `.cargo/`, the toolchain file) and the workflow
that sets the flags and build environment (`.github/workflows/ci.yml`).

    fingerprint.py                      print the fingerprint
    fingerprint.py inputs               list the files it covers
    fingerprint.py verify DEPFILE...    check cargo's dep-info against it

`verify` runs after every real build: it reads the dep-info files cargo
writes next to a binary (`target/<profile>/<binary>.d`), which list every
file rustc and the build scripts read, and fails if one of them is in the
repository but not covered. So an `include_str!` of an excluded file cannot
silently make a cached binary stale.
"""

import fnmatch
import hashlib
import os
import subprocess
import sys

# Bump to discard every cached binary.
VERSION = "1"

# Tracked paths that never reach a Rust binary. `*` also matches `/`.
EXCLUDED = (
    "web/*",
    "docs/*",
    "*.md",
    "LICENSE",
    ".editorconfig",
    ".gitignore",
    ".github/dependabot.yml",
    ".github/workflows/release.yml",
    # Scripts and container files that run or package the binaries.
    "deploy/ci/*",
    "deploy/dev/*",
    "deploy/docker/*",
    "deploy/test/*",
)

# Excluded by a pattern above, but an input after all.
INCLUDED = ("crates/*", "xtask/*", "deploy/ci/fingerprint.py")


class FingerprintError(Exception):
    pass


def is_input(path):
    if any(fnmatch.fnmatchcase(path, p) for p in INCLUDED):
        return True
    return not any(fnmatch.fnmatchcase(path, p) for p in EXCLUDED)


def git(root, *args):
    return subprocess.run(["git", "-C", root, *args], check=True, stdout=subprocess.PIPE).stdout


def repo_root():
    return git(".", "rev-parse", "--show-toplevel").decode().strip()


def tracked(root):
    """[(path, mode)] of the tracked files, sorted."""
    out = []
    for entry in git(root, "ls-files", "-s", "-z").split(b"\0"):
        if entry:
            meta, path = entry.split(b"\t", 1)
            out.append((path.decode(), meta.split()[0].decode()))
    return sorted(set(out))


def inputs(root):
    return [(path, mode) for path, mode in tracked(root) if is_input(path)]


def fingerprint(root):
    """Hashes names, modes and the contents on disk (not the index)."""
    h = hashlib.sha256(f"kubeify-binaries {VERSION}\n".encode())
    for path, mode in inputs(root):
        full = os.path.join(root, path)
        if os.path.islink(full):
            data = os.readlink(full).encode()
        elif os.path.isfile(full):
            with open(full, "rb") as fh:
                data = fh.read()
        else:
            raise FingerprintError(f"{path} is tracked but missing from the checkout")
        h.update(f"{mode} {hashlib.sha256(data).hexdigest()} {path}\n".encode())
    return h.hexdigest()


def dep_paths(text):
    """The prerequisites in a Makefile-style dep-info file."""
    for line in text.replace("\\\n", " ").splitlines():
        if line.startswith("#") or ": " not in line:
            continue
        # Cargo escapes spaces in names with a backslash.
        for word in line.split(": ", 1)[1].replace("\\ ", "\0").split():
            yield word.replace("\0", " ")


def verify(root, depfiles):
    """Every repository file in the dep-info must be covered by the fingerprint."""
    covered = {path for path, _ in inputs(root)}
    root = os.path.realpath(root)
    seen, missing = set(), set()
    for depfile in depfiles:
        with open(depfile, encoding="utf-8") as fh:
            for dep in dep_paths(fh.read()):
                rel = os.path.relpath(os.path.realpath(os.path.join(root, dep)), root)
                if rel.startswith("../") or rel.startswith("target/"):
                    continue
                if os.path.isdir(os.path.join(root, rel)):
                    # A build script's rerun-if-changed on a directory.
                    if not any(p.startswith(rel + "/") for p in covered):
                        missing.add(rel)
                    continue
                seen.add(rel)
                if rel not in covered:
                    missing.add(rel)
    # .git/HEAD and refs mean the binary embeds the commit, which the
    # fingerprint cannot cover: CI pins those values instead.
    if missing:
        raise FingerprintError(
            "the build read files the fingerprint does not cover: "
            + ", ".join(sorted(missing))
            + " (see EXCLUDED in deploy/ci/fingerprint.py)"
        )
    if not seen:
        raise FingerprintError(f"no repository files in {', '.join(depfiles)}; is this cargo's dep-info?")
    return len(seen)


def main(argv):
    args = argv[1:]
    try:
        root = repo_root()
        if not args:
            print(fingerprint(root))
        elif args == ["inputs"]:
            for path, _ in inputs(root):
                print(path)
        elif args[0] == "verify" and len(args) > 1:
            print(f"ok: {verify(root, args[1:])} source files in the dep-info, all covered")
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except FingerprintError as e:
        print(f"::error file=deploy/ci/fingerprint.py::{e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
