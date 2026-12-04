#!/usr/bin/env python3
"""Resource sampler for the load and chaos tests (runs on the test host).

Every --interval seconds appends one JSON line to --out with:
  - CPU (% of one core, averaged over the interval) and RSS (MiB) of every
    kubeify-server, kubeify-agent, postgres (summed per container) and
    traefik process, keyed by "<process>@<container or host>";
  - Postgres: connections by state and by application, and the job queue
    (counts by state, oldest due queued job's lag, running by kind),
    read with psql in the --pg-container.

Standard library only; reads /proc. Stop it with SIGTERM.
"""

import argparse
import json
import os
import re
import subprocess
import time

WATCH = ("kubeify-server", "kubeify-agent", "postgres", "traefik", "dockerd")
HZ = os.sysconf("SC_CLK_TCK")
PAGE = os.sysconf("SC_PAGE_SIZE")


def containers():
    try:
        out = subprocess.run(["docker", "ps", "--no-trunc", "--format", "{{.ID}} {{.Names}}"],
                             capture_output=True, text=True, timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    return dict(line.split(" ", 1) for line in out.splitlines() if " " in line)


def where(pid, names):
    try:
        with open(f"/proc/{pid}/cgroup") as f:
            cg = f.read()
    except OSError:
        return None
    ids = re.findall(r"([0-9a-f]{64})", cg)
    # The outermost container (a DinD node, not the workload inside it).
    for cid in ids:
        if cid in names:
            return names[cid]
    return "host" if not ids else ids[0][:12]


def snapshot(names):
    out = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat") as f:
                st = f.read()
        except OSError:
            continue
        comm = st[st.index("(") + 1:st.rindex(")")]
        if comm not in WATCH:
            continue
        rest = st[st.rindex(")") + 2:].split()
        ticks = int(rest[11]) + int(rest[12])
        rss = int(rest[21]) * PAGE
        key = f"{comm}@{where(d, names)}"
        t, r = out.get(key, (0, 0))
        out[key] = (t + ticks, r + rss)
    return out


def psql(container, sql):
    try:
        p = subprocess.run(["docker", "exec", container, "psql", "-U", "postgres", "-d", "kubeify",
                            "-At", "-F", "\t", "-c", sql],
                           capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if p.returncode != 0:
        return None
    return [line.split("\t") for line in p.stdout.splitlines() if line]


def db_stats(container):
    res = {}
    rows = psql(container, "SELECT coalesce(application_name, ''), coalesce(state, ''), count(*) "
                           "FROM pg_stat_activity WHERE datname = 'kubeify' GROUP BY 1, 2")
    if rows is not None:
        res["connections"] = sum(int(r[2]) for r in rows)
        res["connections_by_state"] = {}
        for r in rows:
            res["connections_by_state"][r[1] or "?"] = res["connections_by_state"].get(r[1] or "?", 0) + int(r[2])
    rows = psql(container, "SELECT state, count(*) FROM jobs GROUP BY 1")
    if rows is not None:
        res["jobs"] = {r[0]: int(r[1]) for r in rows}
    rows = psql(container, "SELECT coalesce(extract(epoch FROM now() - min(run_at)), 0)::int, count(*) "
                           "FROM jobs WHERE state = 'queued' AND run_at <= now()")
    if rows:
        res["due_queued"] = int(rows[0][1])
        res["queue_lag_seconds"] = int(rows[0][0])
    rows = psql(container, "SELECT kind, count(*) FROM jobs WHERE state = 'running' GROUP BY 1")
    if rows is not None:
        res["running_by_kind"] = {r[0]: int(r[1]) for r in rows}
    return res


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    p.add_argument("--interval", type=float, default=5)
    p.add_argument("--pg-container", default="kload-pg")
    a = p.parse_args()
    names = containers()
    prev, prev_t = snapshot(names), time.time()
    n = 0
    while True:
        time.sleep(a.interval)
        n += 1
        if n % 6 == 0:
            names = containers()
        cur, now = snapshot(names), time.time()
        dt = now - prev_t
        procs = {}
        for k, (ticks, rss) in cur.items():
            t0 = prev.get(k, (ticks, 0))[0]
            procs[k] = {"cpu": round(max(ticks - t0, 0) / HZ / dt * 100, 1),
                        "rss_mib": round(rss / 1048576, 1)}
        line = {"t": round(now, 1), "procs": procs, "db": db_stats(a.pg_container)}
        with open(a.out, "a") as f:
            f.write(json.dumps(line, sort_keys=True) + "\n")
        prev, prev_t = cur, now


if __name__ == "__main__":
    main()
