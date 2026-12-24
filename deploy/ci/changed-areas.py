#!/usr/bin/env python3
"""Decides which CI areas a change touches, so CI skips jobs it cannot affect.

Reads changed paths (one per line) on stdin and prints `area=true|false`
lines for $GITHUB_OUTPUT. An area says what changed; each job in
.github/workflows/ci.yml runs when an area it exercises changed:

    rust    the Rust workspace: Rust jobs; the web suites (they build and
            run kubeify-server); images and installer tests (they ship it)
    web     the dashboard: web jobs; images (they embed the web build)
    deploy  images, compose, installer and their scripts: image and
            installer jobs
    docs    documentation: nothing beyond the always-on doc link check

`--all` (push to main, schedule, manual runs) turns every area on, and so
does any path matching ALL_PATHS: the workflows, the toolchain and the Cargo
manifests. A path the table does not know also turns everything on: when in
doubt, run the job.

    git diff --name-only HEAD^1 HEAD | deploy/ci/changed-areas.py
"""

import fnmatch
import sys

AREAS = ("rust", "web", "deploy", "docs")

# Changes here can affect any job.
ALL_PATHS = (
    ".github/*",
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/*",
    "deploy/ci/changed-areas.py",
)

# (pattern, areas); every matching rule applies. In fnmatch, `*` also
# matches `/`.
RULES = (
    ("crates/*", {"rust"}),
    ("xtask/*", {"rust"}),
    (".sqlx/*", {"rust"}),
    ("deny.toml", {"rust"}),
    ("clippy.toml", {"rust"}),
    ("rustfmt.toml", {"rust"}),
    # Checked against the server (OpenAPI drift, a unit test) and the
    # generated web client (pnpm gen:api).
    ("openapi/*", {"rust", "web"}),
    ("web/*", {"web"}),
    ("deploy/*", {"deploy"}),
    (".dockerignore", {"deploy"}),
    # Embedded by the CLI (include_str!) or read by xtask.
    ("deploy/agent/*", {"rust"}),
    ("deploy/release/*", {"rust"}),
    # Drives Rust test sharding and post-test leak checks.
    ("deploy/ci/test-shards.py", {"rust"}),
    ("deploy/test/docker-leaks.sh", {"rust"}),
    # Decides which binaries the web, image and installer jobs reuse.
    ("deploy/ci/fingerprint.py", {"rust", "web"}),
    ("docs/*", {"docs"}),
    ("*.md", {"docs"}),
    ("LICENSE", set()),
    (".editorconfig", set()),
    (".gitignore", set()),
)


def areas_for(path):
    """The areas one path touches; every area for unknown paths."""
    if any(fnmatch.fnmatchcase(path, p) for p in ALL_PATHS):
        return set(AREAS), "forces every job"
    hits = [areas for pattern, areas in RULES if fnmatch.fnmatchcase(path, pattern)]
    if not hits:
        return set(AREAS), "unknown path, runs every job"
    return set().union(*hits), None


def decide(paths, run_all=False):
    """Returns ({area: bool}, notes)."""
    on, notes = set(), []
    if run_all:
        on = set(AREAS)
        notes.append("full run: every area")
    for path in paths:
        areas, note = areas_for(path)
        on |= areas
        if note:
            notes.append(f"{path}: {note}")
    return {a: a in on for a in AREAS}, notes


def main(argv):
    run_all = "--all" in argv[1:]
    paths = [line.strip() for line in sys.stdin if line.strip()]
    result, notes = decide(paths, run_all)
    print(f"{len(paths)} changed path(s)", file=sys.stderr)
    for note in notes:
        print(f"  {note}", file=sys.stderr)
    for area, value in result.items():
        print(f"{area}={'true' if value else 'false'}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
