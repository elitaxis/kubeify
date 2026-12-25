#!/usr/bin/env python3
"""Splits `cargo test --workspace` into shards that CI runs in parallel jobs.

A shard is a list of integration test target names (the files under
`crates/*/tests/`), or single parts of a heavy target listed in
`SPLIT_TARGETS`. Two shards are special: `unit` runs the lib and bin unit
tests and the doctests, and the catch-all `rest` runs every test target not
listed here. So a new test file runs in `rest` until someone moves it.

`run` compiles the shard's test binaries with one cargo command, then starts
them itself instead of leaving that to cargo, which runs one binary after
another: tests that mostly wait (for containers, leader ticks) share the
runner, tests that need the CPUs or their own k3s cluster do not (WEIGHTS).

Every command first checks the table against `cargo metadata` and fails when
a listed target no longer exists or is listed twice. A name is the unit of
assignment: `mesh` stands for the `mesh` target of every package that has
one, so a name shared by two packages lands in one shard. `run` also fails
unless cargo produced exactly the executables the shard should run and every
one of them ran.

For targets in `SPLIT_TARGETS`, exactly one part must be `None` (the
catch-all, which runs `--skip` for every named sibling), so newly added tests
inside a split file are never dropped. Named parts verify via `--list` that
their test still exists, so renames fail loudly instead of passing 0 tests.

Every shard compiles with `cargo test --workspace --locked` and target
filters, so the dependency graph and its features are the same as one
unsharded run; only which test binaries are built and run differs. Examples
are not built here (`cargo clippy --all-targets` compiles them).

    test-shards.py names                 JSON list of shard names (CI matrix; no cargo)
    test-shards.py check                 validate the table against cargo metadata
    test-shards.py plan                  print each shard's targets
    test-shards.py images SHARD          pinned Docker images referenced by SHARD's tests
    test-shards.py prepull SHARD         best-effort parallel docker pull of SHARD's images
    test-shards.py run [--no-run] SHARD  compile (and run) one shard's tests
"""

import concurrent.futures
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

REST = "rest"
UNIT = "unit"

# Integration test targets run in parts: {target: {part: exact_test or None}}.
# Exactly one part per target must be None (catch-all via --skip). A part is
# listed in SHARDS as `target:part`, so the parts can run on different runners
# (each starts its own k3s cluster).
SPLIT_TARGETS = {
    "k8s_workloads": {
        "rollouts": None,
        "isolation": "kubernetes_workloads_cron_storage_and_isolation",
    },
}

# What runs where. Each job prints a "shard summary" to balance the shards by:
# about 45 s of setup, 2 minutes until the server library is compiled and 3 s
# per test binary come before the tests. The longest single tests (about 5 min)
# are the floor, so fill the other shards up to that and no further.
# SHARED_EDGE tests run one at a time within a shard, so spread them.
SHARDS = {
    "k3s-backups": ["k8s_backups", "project_summary"],
    "k3s-rollouts": ["k8s_workloads:rollouts"],
    "k3s-edge": ["k8s_edge", "hostmaint_auto", "k8s_council", "vulnscan"],
    "k3s-clusters": ["k8s_workloads:isolation", "clusters", "k8s_lock"],
    "edge-backups": ["backups", "routing", "deploy_controls", "hostmaint", "certs_e2e"],
    "edge-rolling": [
        "operations",
        "rolling",
        "github_e2e",
        "build_multiarch_e2e",
        "cli_build_e2e",
        "self_update",
    ],
    "builds": ["railpack", "build_cache", "builds", "deploy"],
    "server-access": ["isolation", "railpack_gates"],
    "server-cloudflare": ["cloudflare_dns", "cloudflare_saas", "agents", "cloudflare"],
    "server-api": [
        "api",
        "build_multiarch",
        "chat",
        "build_placement",
        "github",
        "auth",
        "certs",
        "backup_review",
        "hardening",
        "routing_review",
        "attention",
        "routing_middlewares",
    ],
    # UNIT: lib and bin unit tests, doctests.
    # REST: everything else (~45 fast binaries).
}

# How `run` packs a shard: (seconds, weight) per unit, for units that are long
# or do not have the default weight. Longest first; the weights of the
# binaries running at one time add up to at most CPUs + 1. A test that only
# waits weighs 1, one that drives containers 2, and a binary that keeps the
# CPUs busy or starts a k3s cluster 4: on a 4-vCPU runner it shares the
# machine with a waiting test at most, because timing-sensitive tests fail
# when two of them compete. Wrong seconds cost time, never coverage.
DEFAULT_WEIGHT = (15, 4)
WEIGHTS = {
    "hostmaint_auto": (303, 1),  # waits for the leader's one-minute ticks
    "project_summary": (193, 1),
    "k8s_backups": (267, 4),
    "k8s_workloads:rollouts": (325, 4),
    "k8s_edge": (183, 4),
    "k8s_workloads:isolation": (120, 4),
    "clusters": (86, 4),
    "railpack": (178, 2),
    "backups": (174, 2),
    "operations": (136, 2),
    "build_cache": (134, 2),
    "rolling": (108, 2),
    "builds": (100, 2),
    "github_e2e": (83, 2),
    "self_update": (64, 2),
    "cli_build_e2e": (62, 2),
    "build_multiarch_e2e": (56, 2),
    "routing": (54, 2),
    "deploy": (50, 2),
    "hostmaint": (40, 2),
    "vulnscan": (29, 2),
    "certs_e2e": (25, 2),
    "docker_reconcile": (25, 2),
    "deploy_controls": (21, 2),
    "container_usage": (10, 2),
    "upload_sweep": (4, 2),
    "probe_half_close": (3, 2),
    "probe_redirects": (3, 2),
    "image_index": (3, 2),
    "edge_api_listing": (4, 2),
    "route_from_any_server": (14, 2),
    "traefik_templates": (10, 2),
    "unknown_host_page": (3, 2),
    "cloudflare_origin": (14, 2),
    "cloudflare_aop": (3, 2),
    "workload_purge": (2, 2),
    "secret_snapshots": (3, 2),
    "command_payloads": (2, 2),
    "expand_contract": (3, 2),
    "resource_errors": (2, 2),
    "server_metrics": (2, 2),
    "cloudflare_evidence": (2, 2),
    "db_pool": (4, 2),
    "oauth_public_url": (4, 2),
    "isolation": (116, 4),
    "railpack_gates": (124, 4),
    "cloudflare_dns": (111, 4),
    "agents": (66, 4),
    "cloudflare_saas": (53, 4),
    "attention": (62, 4),
    "api": (54, 4),
}

# Tests that deploy through an agent on the runner's own Docker Engine share
# the edge's fixed container names (and remove them when they finish), so only
# one of them runs at a time. Read from the source: a new test that names one
# of these containers is serialized without anyone listing it.
SHARED_EDGE_RE = re.compile(r'"kubeify-(?:edge|probe)(?:-next)?"')

# Target kinds `cargo test` runs by default and how the catch-all selects them.
UNIT_KINDS = {"lib", "rlib", "dylib", "cdylib", "staticlib", "proc-macro", "bin"}

# Pinned container image references inside integration test source files that
# can be pre-pulled while something else is running.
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
    return [*SHARDS, UNIT, REST]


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


def unit_targets(metadata):
    """The (package, target name, kind) of every lib and bin `cargo test` tests."""
    members = set(metadata["workspace_members"])
    units = set()
    for pkg in metadata["packages"]:
        if pkg["id"] not in members:
            continue
        for t in pkg["targets"]:
            if set(t["kind"]) & UNIT_KINDS and t.get("test"):
                units.add((pkg["name"], t["name"], "bin" if "bin" in t["kind"] else "lib"))
    return units


def split_unit(unit):
    """`target:part` -> (target, part); `target` -> (target, None)."""
    target, _, part = unit.partition(":")
    return target, part or None


def plan(metadata, shards=SHARDS, split_targets=SPLIT_TARGETS):
    """Returns ({shard: [unit, ...]}, tests) with every test target placed exactly once."""
    tests = test_targets(metadata)
    errors = []
    for special in (REST, UNIT):
        if special in shards:
            errors.append(f"'{special}' is filled automatically; do not list it")

    for target, parts in split_targets.items():
        if target not in tests:
            errors.append(f"split target {target} is not a test target of any workspace package")
        named = [t for t in parts.values() if t is not None]
        if len(parts) - len(named) != 1:
            errors.append(
                f"split target {target} must have exactly one catch-all (None) part, "
                f"found {len(parts) - len(named)}"
            )
        if not named:
            errors.append(f"split target {target} has no named parts")
        if len(named) != len(set(named)):
            errors.append(f"split target {target} lists duplicate test names")

    seen = {}
    out = {}
    for shard, units in shards.items():
        if not units:
            errors.append(f"shard {shard} is empty")
        for unit in units:
            if unit in seen:
                errors.append(f"test target {unit} is in {seen[unit]} and {shard}")
                continue
            seen[unit] = shard
            target, part = split_unit(unit)
            if target not in tests:
                errors.append(f"shard {shard} lists {unit}, which is not a test target of any workspace package")
            elif target in split_targets and part is None:
                errors.append(f"shard {shard} lists {target}, which is split; list its parts")
            elif part is not None and part not in split_targets.get(target, {}):
                errors.append(f"shard {shard} lists {unit}, which is not a part in SPLIT_TARGETS")
        out[shard] = list(units)

    # The catch-all takes whole targets and parts nobody listed.
    every_unit = []
    for target in sorted(tests):
        parts = split_targets.get(target)
        every_unit += [f"{target}:{p}" for p in parts] if parts else [target]
    out[UNIT] = []
    out[REST] = [u for u in every_unit if u not in seen]

    for unit in WEIGHTS:
        if unit not in every_unit:
            errors.append(f"WEIGHTS lists {unit}, which is not a test target or part")
    if errors:
        raise ShardError("\n".join(errors))
    placed = [u for units in out.values() for u in units]
    assert sorted(placed) == sorted(every_unit), "shard plan lost or duplicated a target"
    return out, tests


def filter_args(unit, split_targets=SPLIT_TARGETS):
    """The test-harness arguments that select a unit's tests in its binary."""
    target, part = split_unit(unit)
    if part is None:
        return []
    exact = split_targets[target][part]
    if exact is not None:
        return ["--exact", exact]
    return [arg for t in split_targets[target].values() if t is not None for arg in ("--skip", t)]


def exact_test(unit, split_targets=SPLIT_TARGETS):
    target, part = split_unit(unit)
    return split_targets[target][part] if part is not None else None


def units_of(shard, planned):
    if shard not in planned:
        raise ShardError(f"unknown shard {shard}; expected one of {list(planned)}")
    return planned[shard]


def build_command(shard, planned):
    """The cargo command that compiles everything a shard runs."""
    if shard == UNIT:
        filters = ["--lib", "--bins"]
    else:
        targets = dict.fromkeys(split_unit(u)[0] for u in units_of(shard, planned))
        filters = [arg for t in targets for arg in ("--test", t)]
    return [cargo(), "test", "--workspace", "--locked", *filters, "--no-run"]


def test_sources(unit, tests):
    for _, src_path in tests[split_unit(unit)[0]]:
        try:
            with open(src_path, encoding="utf-8") as fh:
                yield fh.read()
        except OSError:
            continue


def shard_images(shard, planned, tests):
    """Returns pinned Docker image references found in this shard's test files."""
    images = set()
    for unit in units_of(shard, planned):
        for text in test_sources(unit, tests):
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


def verify_exact_test(unit, path, cwd, env):
    """Ensure a named part's test actually exists (catches renames)."""
    exact = exact_test(unit)
    if exact is None:
        return
    res = subprocess.run(
        [path, "--list", "--exact", exact],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        cwd=cwd,
        env=env,
    )
    if res.returncode != 0:
        raise ShardError(f"failed to list the tests of {unit}: {res.stderr.strip()}")
    if f"{exact}: test" not in res.stdout:
        raise ShardError(
            f"{unit} expects test '{exact}', but `--list` did not find it; "
            "update SPLIT_TARGETS in deploy/ci/test-shards.py"
        )


def load_metadata():
    out = subprocess.run(
        [cargo(), "metadata", "--format-version", "1", "--no-deps", "--locked"],
        check=True,
        stdout=subprocess.PIPE,
    )
    return json.loads(out.stdout)


def expected_binaries(shard, planned, metadata):
    """{(package, target, kind)} of the test executables a shard runs."""
    if shard == UNIT:
        return unit_targets(metadata)
    tests = test_targets(metadata)
    targets = {split_unit(u)[0] for u in units_of(shard, planned)}
    return {(pkg, t, "test") for t in targets for pkg, _ in tests[t]}


def collect_binaries(messages, metadata, want):
    """Maps cargo's JSON messages to the test executables it produced.

    Fails unless they are exactly the ones in `want`.
    """
    packages = {p["id"]: p for p in metadata["packages"]}
    found = {}
    for line in messages:
        if not line.startswith("{"):
            continue
        m = json.loads(line)
        if m.get("reason") != "compiler-artifact" or not m.get("executable") or not m["profile"]["test"]:
            continue
        pkg = packages.get(m["package_id"])
        if pkg is None:
            continue
        kinds = set(m["target"]["kind"])
        key = (pkg["name"], m["target"]["name"], "test" if "test" in kinds else "bin" if "bin" in kinds else "lib")
        if key in found and found[key]["path"] != m["executable"]:
            raise ShardError(f"cargo built {key} twice")
        found[key] = {
            "package": key[0],
            "target": key[1],
            "kind": key[2],
            "path": m["executable"],
            "manifest": pkg["manifest_path"],
            "version": pkg["version"],
        }
    if set(found) != want:
        raise ShardError(
            f"cargo's test executables are not the shard's: missing {sorted(want - set(found))}, "
            f"unexpected {sorted(set(found) - want)}"
        )
    return [found[k] for k in sorted(found)]


def compile_shard(shard, planned):
    """Compiles a shard; returns (exit code, cargo's JSON messages)."""
    cmd = build_command(shard, planned)
    print("+ " + " ".join(cmd), file=sys.stderr, flush=True)
    res = subprocess.run(
        [*cmd, "--message-format=json-render-diagnostics"], check=False, stdout=subprocess.PIPE, text=True
    )
    return res.returncode, res.stdout.splitlines()


def shard_jobs(shard, planned, binaries):
    """[(unit, binary)]: every binary of a shard, once per part it is split into."""
    if shard == UNIT:
        return [(f"{b['target']} ({b['kind']} unit tests)", b) for b in binaries]
    return [(u, b) for u in units_of(shard, planned) for b in binaries if b["target"] == split_unit(u)[0]]


class CpuMeter:
    """Share of the machine's CPU time spent busy since construction."""

    def __init__(self):
        self.start = self.read()

    @staticmethod
    def read():
        try:
            with open("/proc/stat", encoding="ascii") as fh:
                v = [int(x) for x in fh.readline().split()[1:9]]
            return sum(v), v[3] + v[4]
        except OSError:
            return 0, 0

    def busy(self):
        total, idle = self.read()
        total, idle = total - self.start[0], idle - self.start[1]
        return 100 * (1 - idle / total) if total else 0.0


def test_env(binary):
    """The environment `cargo test` gives a test binary."""
    return {
        **os.environ,
        "CARGO_MANIFEST_DIR": os.path.dirname(binary["manifest"]),
        "CARGO_MANIFEST_PATH": binary["manifest"],
        "CARGO_PKG_NAME": binary["package"],
        "CARGO_PKG_VERSION": binary["version"],
    }


def shares_edge(unit, tests):
    return split_unit(unit)[0] in tests and any(SHARED_EDGE_RE.search(t) for t in test_sources(unit, tests))


def schedule(jobs, capacity, run):
    """Runs jobs (dicts with name, seconds, weight, exclusive) in parallel.

    Longest first; a job starts when its weight fits in what is left of
    `capacity` and no other job of its `exclusive` group is running. Returns
    {name: result of run(job)}.
    """
    waiting = sorted(jobs, key=lambda j: (-j["seconds"], j["name"]))
    lock = threading.Condition()
    running, results = [], {}

    def fits(job):
        if not running:
            return True
        if sum(r["weight"] for r in running) + job["weight"] > capacity:
            return False
        return job["exclusive"] is None or all(r["exclusive"] != job["exclusive"] for r in running)

    def work(job):
        try:
            result = run(job)
        except Exception as e:  # noqa: BLE001 (reported as this job's failure)
            result = e
        with lock:
            results[job["name"]] = result
            running.remove(job)
            lock.notify_all()

    with lock:
        while waiting:
            job = next((j for j in waiting if fits(j)), None)
            if job is None:
                lock.wait()
                continue
            waiting.remove(job)
            running.append(job)
            threading.Thread(target=work, args=(job,), daemon=True).start()
        while running:
            lock.wait()
    return results


def run_binaries(pairs, tests):
    """Runs every binary of a shard and reports all failures, not just the first."""
    jobs = []
    for unit, b in pairs:
        cwd, env = os.path.dirname(b["manifest"]), test_env(b)
        is_test = b["kind"] == "test"
        if is_test:
            verify_exact_test(unit, b["path"], cwd, env)
        seconds, weight = WEIGHTS.get(unit, DEFAULT_WEIGHT)
        jobs.append(
            {
                "name": f"{b['package']} {unit}",
                "cmd": [b["path"], *(filter_args(unit) if is_test else [])],
                "cwd": cwd,
                "env": env,
                "seconds": seconds,
                "weight": weight,
                "exclusive": "edge" if is_test and shares_edge(unit, tests) else None,
            }
        )
    if len({j["name"] for j in jobs}) != len(jobs):
        raise ShardError("two test binaries share a name")

    capacity = (os.cpu_count() or 4) + 1
    logs = tempfile.mkdtemp(prefix="kubeify-shard-")
    printing = threading.Lock()
    active, took = {}, {}
    began, meter = time.monotonic(), CpuMeter()

    def show(name, log, title):
        with printing:
            print(f"::group::{title}", flush=True)
            with open(log, "rb") as fh:
                shutil.copyfileobj(fh, sys.stdout.buffer)
            print("\n::endgroup::", flush=True)

    def interrupted(signum, _frame):
        # A cancelled or timed-out job: say what was still running.
        for name, log in list(active.items()):
            show(name, log, f"interrupted: {name}")
        os._exit(128 + signum)

    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGINT, interrupted)

    def run(job):
        name = job["name"]
        log = os.path.join(logs, re.sub(r"[^A-Za-z0-9_.-]+", "_", name) + ".log")
        active[name] = log
        t0 = time.monotonic()
        with printing:
            print(f"[{t0 - began:4.0f}s] start {name}", flush=True)
        with open(log, "wb") as fh:
            rc = subprocess.run(
                job["cmd"], cwd=job["cwd"], env=job["env"], stdout=fh, stderr=subprocess.STDOUT, check=False
            ).returncode
        del active[name]
        took[name] = time.monotonic() - t0
        verdict = "ok" if rc == 0 else f"FAILED (exit {rc})"
        show(name, log, f"[{time.monotonic() - began:4.0f}s] {verdict} {name} ({took[name]:.0f}s)")
        return rc

    results = schedule(jobs, capacity, run)
    wall = time.monotonic() - began
    print(
        f"\nshard summary: {len(results)} binaries, {sum(took.values()):.0f}s of tests in {wall:.0f}s, "
        f"CPUs {meter.busy():.0f}% busy"
    )
    for name in sorted(took, key=took.get, reverse=True)[:20]:
        print(f"  {took[name]:5.0f}s {name}")
    failed = sorted(n for n, rc in results.items() if rc != 0)
    for name in failed:
        print(f"::error title=Test binary failed::{name}: {results[name]}")
    if set(results) != {j["name"] for j in jobs}:
        raise ShardError("not every binary of the shard ran")
    return 1 if failed else 0


def run_shard(shard, metadata, planned, tests, no_run=False):
    want = expected_binaries(shard, planned, metadata)
    rc, messages = compile_shard(shard, planned)
    if rc != 0:
        return rc
    binaries = collect_binaries(messages, metadata, want)
    if no_run:
        return 0
    rc = run_binaries(shard_jobs(shard, planned, binaries), tests)
    if shard == UNIT:
        # Doctests need the compiler, so cargo runs them.
        cmd = [cargo(), "test", "--workspace", "--locked", "--doc"]
        print("+ " + " ".join(cmd), file=sys.stderr, flush=True)
        rc = subprocess.run(cmd, check=False).returncode or rc
    return rc


def main(argv):
    if len(argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    cmd, args = argv[1], argv[2:]
    if cmd == "names":
        print(json.dumps(shard_names()))
        return 0
    try:
        metadata = load_metadata()
        planned, tests = plan(metadata)
        if cmd == "check":
            n = sum(len(v) for v in tests.values())
            print(f"ok: {len(tests)} test names ({n} targets) in {len(planned)} shards")
        elif cmd == "plan":
            for shard, units in planned.items():
                shown = [f"{u} ({', '.join(pkg for pkg, _ in tests[split_unit(u)[0]])})" for u in units]
                print(f"{shard}: {', '.join(shown) or 'lib and bin unit tests, doctests'}")
        elif cmd == "images" and len(args) == 1:
            for img in shard_images(args[0], planned, tests):
                print(img)
        elif cmd == "prepull" and args:
            exclude = set()
            while len(args) >= 2 and args[0] == "--exclude":
                exclude.add(args[1])
                args = args[2:]
            if len(args) != 1:
                print(__doc__, file=sys.stderr)
                return 2
            prepull_images([i for i in shard_images(args[0], planned, tests) if i not in exclude])
        elif cmd == "run" and args:
            no_run = args[0] == "--no-run"
            args = args[1:] if no_run else args
            if len(args) != 1:
                print(__doc__, file=sys.stderr)
                return 2
            return run_shard(args[0], metadata, planned, tests, no_run)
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
