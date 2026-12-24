#!/usr/bin/env python3
"""Unit tests for the CI scripts in this directory (stdlib only, no cargo).

python3 deploy/ci/test_ci_scripts.py
"""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))


def load(name):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), os.path.join(HERE, f"{name}.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


shards = load("test-shards")
fingerprint = load("fingerprint")


def target(name, kind="test", test=True):
    return {"name": name, "kind": [kind], "src_path": f"/w/crates/a/tests/{name}.rs", "test": test}


def metadata(*targets):
    pkg = {
        "id": "a 1.0.0",
        "name": "a",
        "version": "1.0.0",
        "manifest_path": "/w/crates/a/Cargo.toml",
        "targets": list(targets),
    }
    return {"workspace_root": "/w", "workspace_members": ["a 1.0.0"], "packages": [pkg]}


def artifact(name, kind="test", test=True, path=None):
    return json.dumps(
        {
            "reason": "compiler-artifact",
            "package_id": "a 1.0.0",
            "target": {"name": name, "kind": [kind]},
            "profile": {"test": test},
            "executable": path or f"/w/target/debug/build/{name}",
        }
    )


class Plan(unittest.TestCase):
    META = metadata(target("one"), target("two"), target("big"), target("a", "lib"))
    SPLIT = {"big": {"slow": None, "fast": "the_fast_test"}}

    def plan(self, table, split=None):
        with mock.patch.object(shards, "WEIGHTS", {}):
            return shards.plan(self.META, table, self.SPLIT if split is None else split)[0]

    def test_every_target_lands_once_and_new_ones_in_rest(self):
        got = self.plan({"x": ["one", "big:slow"]})
        self.assertEqual(got, {"x": ["one", "big:slow"], "unit": [], "rest": ["big:fast", "two"]})

    def test_mistakes_fail(self):
        for table, message in [
            ({"x": ["gone"]}, "not a test target"),
            ({"x": ["one"], "y": ["one"]}, "is in x and y"),
            ({"x": ["big"]}, "list its parts"),
            ({"x": ["big:renamed"]}, "not a part"),
            ({"x": []}, "is empty"),
            ({"rest": ["one"]}, "do not list it"),
            ({"unit": ["one"]}, "do not list it"),
        ]:
            with self.subTest(table=table), self.assertRaisesRegex(shards.ShardError, message):
                self.plan(table)

    def test_a_split_needs_one_catch_all(self):
        for split in [{"big": {"a": "t1", "b": "t2"}}, {"big": {"a": None, "b": None}}, {"gone": {"a": None, "b": "t"}}]:
            with self.subTest(split=split), self.assertRaises(shards.ShardError):
                self.plan({}, split)

    def test_split_filters_cover_everything(self):
        self.assertEqual(shards.filter_args("big:fast", self.SPLIT), ["--exact", "the_fast_test"])
        self.assertEqual(shards.filter_args("big:slow", self.SPLIT), ["--skip", "the_fast_test"])
        self.assertEqual(shards.filter_args("one", self.SPLIT), [])


class Binaries(unittest.TestCase):
    META = metadata(target("one"), target("two"), target("a", "lib"), target("tool", "bin"), target("demo", "example", test=False))
    PLAN = {"x": ["one"], "unit": [], "rest": ["two"]}

    def collect(self, shard, *messages):
        want = shards.expected_binaries(shard, self.PLAN, self.META)
        return shards.collect_binaries(messages, self.META, want)

    def test_every_shard_expects_its_own_executables(self):
        wants = [shards.expected_binaries(s, self.PLAN, self.META) for s in self.PLAN]
        self.assertEqual(wants, [{("a", "one", "test")}, {("a", "a", "lib"), ("a", "tool", "bin")}, {("a", "two", "test")}])

    def test_maps_executables(self):
        # The plain server binary tests start is not a test executable.
        plain = artifact("tool", "bin", test=False)
        got = self.collect("x", "not json", artifact("one"), plain)
        self.assertEqual([(b["target"], b["kind"], b["path"]) for b in got], [("one", "test", "/w/target/debug/build/one")])
        self.assertEqual([u for u, _ in shards.shard_jobs("x", self.PLAN, got)], ["one"])
        units = self.collect("unit", artifact("a", "lib"), artifact("tool", "bin"))
        self.assertEqual([u for u, _ in shards.shard_jobs("unit", self.PLAN, units)], ["a (lib unit tests)", "tool (bin unit tests)"])

    def test_a_missing_or_unknown_executable_fails(self):
        with self.assertRaisesRegex(shards.ShardError, "missing .*'one'"):
            self.collect("x")
        with self.assertRaisesRegex(shards.ShardError, "unexpected .*'two'"):
            self.collect("x", artifact("one"), artifact("two"))
        with self.assertRaisesRegex(shards.ShardError, "twice"):
            self.collect("x", artifact("one"), artifact("one", path="/w/other"))


class Schedule(unittest.TestCase):
    def run_jobs(self, specs, capacity):
        jobs = [dict(zip(("name", "seconds", "weight", "exclusive"), s)) for s in specs]
        lock, running, peak, clashes = threading.Lock(), [], [0], []

        def run(job):
            with lock:
                running.append(job)
                peak[0] = max(peak[0], sum(j["weight"] for j in running))
                groups = [j["exclusive"] for j in running if j["exclusive"]]
                if len(groups) != len(set(groups)):
                    clashes.append(groups)
            time.sleep(0.02)
            with lock:
                running.remove(job)
            if job["name"] == "boom":
                raise OSError("boom")
            return 0

        return shards.schedule(jobs, capacity, run), peak[0], clashes

    def test_respects_capacity_and_exclusive_groups(self):
        specs = [(f"j{i}", i, 2, "edge" if i % 2 else None) for i in range(12)]
        results, peak, clashes = self.run_jobs(specs, 6)
        self.assertEqual(results, {f"j{i}": 0 for i in range(12)})
        self.assertLessEqual(peak, 6)
        self.assertEqual(clashes, [])

    def test_a_job_heavier_than_the_machine_still_runs(self):
        self.assertEqual(self.run_jobs([("big", 1, 9, None), ("small", 1, 1, None)], 4)[0], {"big": 0, "small": 0})

    def test_an_exception_is_a_failure(self):
        results, _, _ = self.run_jobs([("boom", 1, 1, None), ("ok", 1, 1, None)], 4)
        self.assertIsInstance(results["boom"], OSError)
        self.assertEqual(results["ok"], 0)


class RunBinaries(unittest.TestCase):
    """The real runner, with shell scripts as test binaries."""

    def run_scripts(self, scripts):
        root = os.path.realpath(self.enterContext(tempfile.TemporaryDirectory()))
        pairs = []
        for name, script in scripts.items():
            path = os.path.join(root, name)
            if script is not None:
                with open(path, "w", encoding="utf-8") as fh:
                    fh.write(f"#!/bin/sh\n{script}\n")
                os.chmod(path, 0o755)
            binary = {"package": "a", "target": name, "kind": "test", "path": path, "version": "1.0.0"}
            pairs.append((name, {**binary, "manifest": os.path.join(root, "Cargo.toml")}))
        # In its own process: the runner installs signal handlers.
        code = (
            "import importlib.util, json, sys\n"
            f"s = importlib.util.spec_from_file_location('t', {os.path.join(HERE, 'test-shards.py')!r})\n"
            "m = importlib.util.module_from_spec(s); s.loader.exec_module(m)\n"
            "sys.exit(m.run_binaries(json.loads(sys.argv[1]), {}))\n"
        )
        res = subprocess.run(
            [sys.executable, "-c", code, json.dumps(pairs)], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
        )
        return res.returncode, res.stdout

    def test_all_binaries_run_and_failures_are_reported(self):
        rc, out = self.run_scripts({"good": "echo hello $CARGO_PKG_NAME; pwd", "bad": "echo broken; exit 101", "last": "echo last"})
        self.assertEqual(rc, 1, out)
        for text in ("hello a", "broken", "last", "FAILED (exit 101) a bad", "3 binaries"):
            self.assertIn(text, out)

    def test_success(self):
        rc, out = self.run_scripts({"good": "true"})
        self.assertEqual(rc, 0, out)

    def test_a_binary_that_cannot_start_fails(self):
        rc, out = self.run_scripts({"good": "true", "lost": None})
        self.assertEqual(rc, 1, out)
        self.assertIn("Test binary failed::a lost", out)


class Fingerprint(unittest.TestCase):
    def repo(self, files):
        root = self.enterContext(tempfile.TemporaryDirectory())
        subprocess.run(["git", "init", "-q", root], check=True)
        for path, text in files.items():
            self.write(root, path, text)
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)
        return root

    @staticmethod
    def write(root, path, text):
        full = os.path.join(root, path)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(text)

    FILES = {
        "crates/a/src/lib.rs": "a",
        "crates/a/README.md": "doc",
        ".sqlx/q.json": "{}",
        "web/src/x.ts": "x",
        "docs/a.md": "d",
        "something/new": "n",
        ".github/workflows/ci.yml": "flags",
    }

    def test_only_excluded_files_leave_it_unchanged(self):
        root = self.repo(self.FILES)
        before = fingerprint.fingerprint(root)
        for path, changes in [
            ("web/src/x.ts", False),
            ("docs/a.md", False),
            ("crates/a/src/lib.rs", True),
            ("crates/a/README.md", True),
            (".sqlx/q.json", True),
            ("something/new", True),
            (".github/workflows/ci.yml", True),
        ]:
            with self.subTest(path=path):
                self.write(root, path, "changed")
                self.assertEqual(fingerprint.fingerprint(root) != before, changes)
                self.write(root, path, self.FILES[path])
                self.assertEqual(fingerprint.fingerprint(root), before)

    def test_added_removed_and_renamed_files_change_it(self):
        root = self.repo(self.FILES)
        before = fingerprint.fingerprint(root)
        self.write(root, "crates/a/migrations/2.sql", "")
        subprocess.run(["git", "-C", root, "add", "-A"], check=True)
        added = fingerprint.fingerprint(root)
        subprocess.run(["git", "-C", root, "mv", "crates/a/migrations/2.sql", "crates/a/migrations/3.sql"], check=True)
        self.assertEqual(len({before, added, fingerprint.fingerprint(root)}), 3)
        os.remove(os.path.join(root, "crates/a/src/lib.rs"))
        with self.assertRaisesRegex(fingerprint.FingerprintError, "missing from the checkout"):
            fingerprint.fingerprint(root)

    def test_verify_catches_an_uncovered_input(self):
        root = self.repo(self.FILES)
        dep = os.path.join(root, "bin.d")

        def verify(*paths):
            real = os.path.realpath(root)
            with open(dep, "w", encoding="utf-8") as fh:
                fh.write(f"{real}/target/debug/bin: " + " ".join(f"{real}/{p}" for p in paths) + "\n")
            return fingerprint.verify(root, [dep])

        self.assertEqual(verify("crates/a/src/lib.rs", "target/debug/build/out.rs", "crates/a"), 1)
        for uncovered in ("web/src/x.ts", ".git/HEAD", "docs"):
            with self.subTest(uncovered=uncovered), self.assertRaisesRegex(fingerprint.FingerprintError, uncovered):
                verify("crates/a/src/lib.rs", uncovered)
        with self.assertRaisesRegex(fingerprint.FingerprintError, "no repository files"):
            verify("target/debug/build/out.rs")

    def test_dep_info_with_spaces_and_continuations(self):
        text = "/t/bin: /w/a\\ b.rs \\\n  /w/c.rs\n\n/w/c.rs:\n"
        self.assertEqual(list(fingerprint.dep_paths(text)), ["/w/a b.rs", "/w/c.rs"])


if __name__ == "__main__":
    unittest.main()
