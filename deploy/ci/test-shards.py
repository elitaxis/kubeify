#!/usr/bin/env python3
"""Splits `cargo test --workspace` into shards that CI runs in parallel jobs.

A shard is a list of integration test target names (the files under
`crates/*/tests/`), or a single test slice of a heavy target listed in
`SPLIT_TARGETS` (plus any whole targets `SPLIT_EXTRAS` adds to that slice). The catch-all shard `rest` runs everything else: every
test target not listed here, the lib and bin unit tests, and the doctests. So
a new test file runs in `rest` until someone moves it into a shard of its own.

Every command first checks the table against `cargo metadata` and fails when
a listed target no longer exists or is listed twice. A name is the unit of
assignment: `--test mesh` runs the `mesh` target of every package that has
one, so a name shared by two packages lands in one shard.

For targets in `SPLIT_TARGETS`, exactly one sub-shard must be `None` (the
catch-all, which runs `--skip` for every named sibling), so newly added tests
inside a split file are never dropped. Named sub-shards verify via `--list`
that their test still exists so renames fail loudly instead of passing 0 tests.

Every shard runs `cargo test --workspace --locked` with target filters, so the
dependency graph and its features are the same as one unsharded run; only
which test binaries are built and run differs. Examples are not built here
(`cargo clippy --all-targets` compiles them).

    test-shards.py names                 JSON list of shard names (CI matrix; no cargo)
    test-shards.py check                 validate the table against cargo metadata
    test-shards.py plan                  print each shard's targets
    test-shards.py images SHARD          pinned Docker images referenced by SHARD's tests
    test-shards.py prepull SHARD         best-effort parallel docker pull of SHARD's images
    test-shards.py run [--no-run] SHARD  run one shard's cargo test commands
    test-shards.py commands [--no-run] SHARD  print them instead

Timings (test-step seconds on GitHub's 4-vCPU ubuntu-24.04 runner, run
48968106481, plus local runs of the k3s tests after they were split) size the
11 shards so every job (~30 s setup, 2-3 min compile, tests) ends in about
8.5 minutes, with peak workflow concurrency within 20 jobs. The three k3s
tests are each about 2-4 minutes; the comments give each target's seconds.
"""

import concurrent.futures
import json
import os
import re
import subprocess
import sys

REST = "rest"

# Multi-test integration binaries split across shards so concurrent k3s clusters
# do not contend on one 4-vCPU runner. Each target maps {shard_name: exact_test
# or None}. Exactly one entry per target must be None (catch-all via --skip).
SPLIT_TARGETS = {
    "k8s_workloads": {
        # kubernetes_workloads_rollouts, ~230 s
        "k8s-workloads": None,
        # ~140 s
        "k8s-workloads-isolation": "kubernetes_workloads_cron_storage_and_isolation",
    },
}

SHARDS = {
    "k8s-edge": ["k8s_edge", "github", "certs_e2e", "vulnscan"],  # 215 (local)+29+27+19
    "hostmaint-auto": ["hostmaint_auto", "hostmaint"],  # 302+39
    "k8s-backups": ["k8s_backups", "k8s_council", "k8s_lock", "self_backup", "auth", "certs"],  # 276+14+4+6+15+16
    "railpack": ["railpack", "clusters"],  # 197+87
    "backups": ["backups", "backup_review", "routing"],  # 186+38+55
    "server-ops": ["operations", "builds", "routing_review", "docker_reconcile"],  # 139+121+18+17
    # The fastest compile (~105 s) leaves room for more test time.
    "server-deploy": ["project_summary", "rolling", "deploy", "hardening", "deploy_controls"],  # 192+97+47+16+15
    "server-flows": ["isolation", "github_e2e", "self_update"],  # 129+89+71 (faster w/ shared PG)
    # REST: everything else (~50 fast binaries + lib/bin unit tests + doctests,
    # ~3 min w/ shared PG; its compile is the longest, ~5 min).
}

# Whole test targets that also run on a split sub-shard (after its test), to
# use the time a k3s test leaves on its runner.
SPLIT_EXTRAS = {
    "k8s-workloads": ["agents"],  # 56
    "k8s-workloads-isolation": ["railpack_gates"],  # 129
}

# Target kinds `cargo test` runs by default and how the catch-all selects them.
UNIT_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro", "bin"}

# Pinned container image references inside integration test source files that
# can be pre-pulled in the background while Cargo compiles.
IMAGE_RE = re.compile(
    r'"((?:mirror\.gcr\.io|ghcr\.io)/[a-zA-Z0-9._/-]+'
    r'(?::[a-zA-Z0-9._-]+(?:@sha256:[0-9a-f]{64})?|@sha256:[0-9a-f]{64})'
    r'|sourcemation/minio@sha256:[0-9a-f]{64})"'
)


class ShardError(Exception):
    pass


def cargo():
    return os.environ.get("CARGO", "cargo")


def shard_names():
    names = []
    for subshards in SPLIT_TARGETS.values():
        names.extend(subshards.keys())
    names.extend(SHARDS.keys())
    names.append(REST)
    return names


def test_targets(metadata):
    """Maps each integration test name to [(package_name, src_path), ...].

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
                tests.setdefault(t["name"], []).append((pkg["name"], t["src_path"]))
            elif kinds & {"bench", "example"} and t.get("test"):
                raise ShardError(
                    f"{pkg['name']}: {'/'.join(sorted(kinds))} target {t['name']} has test = true; "
                    "teach deploy/ci/test-shards.py how to run it"
                )
            elif kinds - UNIT_KINDS - {"custom-build", "bench", "example"}:
                raise ShardError(f"{pkg['name']}: unknown target kind {t['kind']} for {t['name']}")
    return tests


def plan(metadata, shards=SHARDS, split_targets=SPLIT_TARGETS, split_extras=SPLIT_EXTRAS):
    """Returns ({shard: ShardSpec}, tests) with every test target placed exactly once.

    Each ShardSpec is a dict with:
      - targets: list of integration test target names
      - filter_args: optional list of test-harness args after `--`
      - exact_test: optional test name whose presence must be verified via `--list`
      - extra_targets: whole targets run in a second command (split sub-shards only)
    """
    tests = test_targets(metadata)
    errors = []
    if REST in shards:
        errors.append(f"'{REST}' is the catch-all shard; do not list it")

    seen_targets = {}
    seen_shards = set()
    out = {}

    for target, subshards in split_targets.items():
        if target not in tests:
            errors.append(f"split target {target} is not a test target of any workspace package")
        elif target in seen_targets:
            errors.append(f"test target {target} is split more than once")
        seen_targets[target] = f"split({target})"

        catch_alls = [s for s, test_name in subshards.items() if test_name is None]
        named = [test_name for test_name in subshards.values() if test_name is not None]
        if len(catch_alls) != 1:
            errors.append(f"split target {target} must have exactly one catch-all (None) shard, found {len(catch_alls)}")
        if len(named) != len(set(named)):
            errors.append(f"split target {target} lists duplicate test names")
        if not named:
            errors.append(f"split target {target} has no named sub-shards")

        for shard, test_name in subshards.items():
            if shard == REST:
                errors.append(f"'{REST}' is the catch-all shard; do not use it in SPLIT_TARGETS")
            if shard in seen_shards:
                errors.append(f"shard {shard} is defined more than once")
            seen_shards.add(shard)
            if test_name is not None:
                out[shard] = {
                    "targets": [target],
                    "filter_args": ["--exact", test_name],
                    "exact_test": test_name,
                    "extra_targets": [],
                }
            else:
                skip_args = [arg for n in named for arg in ("--skip", n)]
                out[shard] = {
                    "targets": [target],
                    "filter_args": skip_args,
                    "exact_test": None,
                    "extra_targets": [],
                }

    for shard, names in split_extras.items():
        if shard not in out:
            errors.append(f"SPLIT_EXTRAS names {shard}, which is not a split sub-shard")
            continue
        for name in names:
            if name in seen_targets:
                errors.append(f"test target {name} is in {seen_targets[name]} and {shard}")
                continue
            seen_targets[name] = shard
            if name not in tests:
                errors.append(f"shard {shard} lists {name}, which is not a test target of any workspace package")
        out[shard]["extra_targets"] = list(names)

    for shard, names in shards.items():
        if shard in seen_shards:
            errors.append(f"shard {shard} is defined more than once")
        seen_shards.add(shard)
        for name in names:
            if name in seen_targets:
                errors.append(f"test target {name} is in {seen_targets[name]} and {shard}")
                continue
            seen_targets[name] = shard
            if name not in tests:
                errors.append(f"shard {shard} lists {name}, which is not a test target of any workspace package")
        if not names:
            errors.append(f"shard {shard} is empty")
        out[shard] = {
            "targets": list(names),
            "filter_args": [],
            "exact_test": None,
            "extra_targets": [],
        }

    if errors:
        raise ShardError("\n".join(errors))

    out[REST] = {
        "targets": sorted(n for n in tests if n not in seen_targets),
        "filter_args": [],
        "exact_test": None,
        "extra_targets": [],
    }
    # Every test name lands in at least one shard (split targets appear once per sub-shard).
    placed = {n for spec in out.values() for n in spec["targets"] + spec["extra_targets"]}
    assert placed == set(tests), "shard plan lost or duplicated a target"
    return out, tests


def commands(shard, planned, no_run=False):
    base = [cargo(), "test", "--workspace", "--locked"]
    if shard not in planned:
        raise ShardError(f"unknown shard {shard}; expected one of {list(planned)}")
    spec = planned[shard]
    filters = [arg for name in spec["targets"] for arg in ("--test", name)]
    extras = [arg for name in spec["extra_targets"] for arg in ("--test", name)]
    if shard != REST:
        cmd = base + filters
        if no_run:
            return [cmd + extras + ["--no-run"]]
        if spec["filter_args"]:
            cmd = cmd + ["--"] + spec["filter_args"]
        # Extras run whole, in their own command: the harness filters above
        # (`--exact`/`--skip`) would apply to every binary of one command.
        return [cmd] + ([base + extras] if extras else [])
    # `--doc` cannot be combined with other target filters, and `--no-run` does
    # not apply to doctests (`cargo test --doc --no-run` is unsupported).
    unit_and_tests = base + ["--lib", "--bins"] + filters
    if no_run:
        return [unit_and_tests + ["--no-run"]]
    return [unit_and_tests, base + ["--doc"]]


def shard_images(shard, planned, tests):
    """Returns pinned Docker image references found in this shard's test files."""
    if shard not in planned:
        raise ShardError(f"unknown shard {shard}; expected one of {list(planned)}")
    images = set()
    for target in planned[shard]["targets"] + planned[shard]["extra_targets"]:
        for _, src_path in tests[target]:
            try:
                with open(src_path, encoding="utf-8") as fh:
                    text = fh.read()
            except OSError:
                continue
            for m in IMAGE_RE.finditer(text):
                ref = m.group(1)
                if "{" not in ref and "}" not in ref and not ref.endswith("0" * 32):
                    images.add(ref)
    return sorted(images)


def prepull_images(images):
    """Best-effort parallel `docker pull -q` (up to 4 concurrent pulls)."""
    if not images:
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        list(
            pool.map(
                lambda img: subprocess.run(
                    ["docker", "pull", "-q", img],
                    check=False,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                ),
                images,
            )
        )


def verify_exact_test(shard, planned):
    """Ensure a named sub-shard's test actually exists (catches renames)."""
    spec = planned[shard]
    exact = spec["exact_test"]
    if not exact:
        return
    filters = [arg for name in spec["targets"] for arg in ("--test", name)]
    cmd = [cargo(), "test", "--workspace", "--locked"] + filters + ["--", "--list", "--exact", exact]
    res = subprocess.run(cmd, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if res.returncode != 0:
        raise ShardError(f"failed to list tests for {shard}: {res.stderr.strip()}")
    if f"{exact}: test" not in res.stdout:
        raise ShardError(
            f"shard {shard} expects test '{exact}' in {spec['targets']}, but `--list` did not find it; "
            "update SPLIT_TARGETS in deploy/ci/test-shards.py"
        )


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
        print(json.dumps(shard_names()))
        return 0
    try:
        planned, tests = plan(load_metadata())
        if cmd == "check":
            n = sum(len(v) for v in tests.values())
            print(f"ok: {len(tests)} test names ({n} targets) in {len(planned)} shards")
        elif cmd == "plan":
            for shard, spec in planned.items():
                extra = " + lib/bin unit tests + doctests" if shard == REST else ""
                if spec["filter_args"]:
                    extra = f" [{' '.join(spec['filter_args'])}]"
                shown = [f"{n} ({', '.join(pkg for pkg, _ in tests[n])})" for n in spec["targets"]]
                if spec["extra_targets"]:
                    extra += f"; then {', '.join(spec['extra_targets'])}"
                print(f"{shard}: {', '.join(shown) or '-'}{extra}")
        elif cmd == "images" and len(argv) == 3:
            for img in shard_images(argv[2], planned, tests):
                print(img)
        elif cmd == "prepull" and len(argv) >= 3:
            exclude = set()
            args = argv[2:]
            while len(args) >= 2 and args[0] == "--exclude":
                exclude.add(args[1])
                args = args[2:]
            if len(args) != 1:
                print(__doc__, file=sys.stderr)
                return 2
            imgs = [i for i in shard_images(args[0], planned, tests) if i not in exclude]
            prepull_images(imgs)
        elif cmd in ("run", "commands"):
            args = argv[2:]
            no_run = False
            if args and args[0] == "--no-run":
                no_run = True
                args = args[1:]
            if len(args) != 1:
                print(__doc__, file=sys.stderr)
                return 2
            shard = args[0]
            if cmd == "run" and not no_run:
                verify_exact_test(shard, planned)
            for c in commands(shard, planned, no_run=no_run):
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
