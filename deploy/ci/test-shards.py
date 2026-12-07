#!/usr/bin/env python3
"""Splits `cargo test --workspace` into shards that CI runs in parallel jobs.

A shard is a list of integration test target names (the files under
`crates/*/tests/`). The catch-all shard `rest` runs everything else: every
test target not listed here, the lib and bin unit tests, and the doctests. So
a new test file runs in `rest` until someone moves it into a shard of its own.

Every command first checks the table against `cargo metadata` and fails when
a listed target no longer exists or is listed twice. A name is the unit of
assignment: `--test mesh` runs the `mesh` target of every package that has
one, so a name shared by two packages lands in one shard.

Every shard runs `cargo test --workspace --locked` with target filters, so the
dependency graph and its features are the same as one unsharded run; only
which test binaries are built and run differs. Examples are not built here
(`cargo clippy --all-targets` compiles them).

    test-shards.py names          JSON list of shard names (CI matrix; no cargo)
    test-shards.py check          validate the table against cargo metadata
    test-shards.py plan           print each shard's targets
    test-shards.py run SHARD      run one shard's cargo test commands
    test-shards.py commands SHARD print them instead

Timings (seconds, GitHub's ubuntu-24.04 runner, run 47738380479) sized the
shards: aim for about 6-7 minutes of tests each, plus the compile.
"""

import json
import os
import subprocess
import sys

REST = "rest"

SHARDS = {
    "k8s-edge": ["k8s_edge"],  # 415
    "k8s-workloads": ["k8s_workloads"],  # 377
    "backups": ["k8s_backups", "backups", "k8s_council", "k8s_lock"],  # 216+146+17+4
    "server-ops": ["operations", "builds", "hostmaint", "clusters"],  # 104+100+94+84
    "server-flows": [  # 89+74+56+51+38+32+32
        "github_e2e",
        "self_update",
        "agents",
        "routing",
        "deploy",
        "github",
        "backup_review",
    ],
    # REST: everything else, about 290 s of tests.
}

# Target kinds `cargo test` runs by default and how the catch-all selects them.
UNIT_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro", "bin"}


class ShardError(Exception):
    pass


def cargo():
    return os.environ.get("CARGO", "cargo")


def test_targets(metadata):
    """Maps each integration test name to the packages that have it.

    Fails on targets this script cannot place: benches or examples that
    `cargo test` would run (test = true), and targets behind
    required-features (a plain `cargo test` skips them; a `--test` filter
    would make cargo error instead).
    """
    members = set(metadata["workspace_members"])
    tests = {}
    for pkg in metadata["packages"]:
        if pkg["id"] not in members:
            continue
        for t in pkg["targets"]:
            kinds = set(t["kind"])
            if "test" in kinds:
                if t.get("required-features"):
                    raise ShardError(
                        f"{pkg['name']}: test target {t['name']} has required-features; "
                        "teach deploy/ci/test-shards.py how to run it"
                    )
                tests.setdefault(t["name"], []).append(pkg["name"])
            elif kinds & {"bench", "example"} and t.get("test"):
                raise ShardError(
                    f"{pkg['name']}: {'/'.join(sorted(kinds))} target {t['name']} has test = true; "
                    "teach deploy/ci/test-shards.py how to run it"
                )
            elif kinds - UNIT_KINDS - {"custom-build", "bench", "example"}:
                raise ShardError(f"{pkg['name']}: unknown target kind {t['kind']} for {t['name']}")
    return tests


def plan(metadata, shards=SHARDS):
    """Returns {shard: [test names]} with every test target placed exactly once."""
    tests = test_targets(metadata)
    errors = []
    if REST in shards:
        errors.append(f"'{REST}' is the catch-all shard; do not list it")
    seen = {}
    for shard, names in shards.items():
        for name in names:
            if name in seen:
                errors.append(f"test target {name} is in shard {seen[name]} and {shard}")
                continue
            seen[name] = shard
            if name not in tests:
                errors.append(f"shard {shard} lists {name}, which is not a test target of any workspace package")
        if not names:
            errors.append(f"shard {shard} is empty")
    if errors:
        raise ShardError("\n".join(errors))
    out = {shard: list(names) for shard, names in shards.items()}
    out[REST] = sorted(n for n in tests if n not in seen)
    # Every test name lands in exactly one shard.
    placed = [n for names in out.values() for n in names]
    assert sorted(placed) == sorted(tests), "shard plan lost or duplicated a target"
    return out, tests


def commands(shard, planned):
    base = [cargo(), "test", "--workspace", "--locked"]
    if shard not in planned:
        raise ShardError(f"unknown shard {shard}; expected one of {list(planned)}")
    filters = [arg for name in planned[shard] for arg in ("--test", name)]
    if shard != REST:
        return [base + filters]
    # `--doc` cannot be combined with other target filters.
    return [base + ["--lib", "--bins"] + filters, base + ["--doc"]]


def load_metadata():
    out = subprocess.run(
        [cargo(), "metadata", "--format-version", "1", "--no-deps", "--locked"],
        check=True,
        stdout=subprocess.PIPE,
    )
    return json.loads(out.stdout)


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd = argv[1]
    if cmd == "names":
        print(json.dumps(list(SHARDS) + [REST]))
        return 0
    try:
        planned, tests = plan(load_metadata())
        if cmd == "check":
            n = sum(len(v) for v in tests.values())
            print(f"ok: {len(tests)} test names ({n} targets) in {len(planned)} shards")
        elif cmd == "plan":
            for shard, names in planned.items():
                extra = " + lib/bin unit tests + doctests" if shard == REST else ""
                shown = [f"{n} ({', '.join(tests[n])})" for n in names]
                print(f"{shard}: {', '.join(shown) or '-'}{extra}")
        elif cmd in ("run", "commands") and len(argv) == 3:
            for c in commands(argv[2], planned):
                print("+ " + " ".join(c), file=sys.stderr if cmd == "run" else sys.stdout, flush=True)
                if cmd == "run":
                    rc = subprocess.run(c, check=False).returncode
                    if rc != 0:
                        return rc
        else:
            print(__doc__, file=sys.stderr)
            return 2
    except ShardError as e:
        for line in str(e).splitlines():
            print(f"::error file=deploy/ci/test-shards.py::{line}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
