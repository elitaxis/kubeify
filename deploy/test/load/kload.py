#!/usr/bin/env python3
"""Kubeify load-test driver (Phase 10). Standard library only.

Runs on the test host (vps3) against a control plane installed by
deploy/test/load/remote-load.sh. Every subcommand reads and updates a JSON
state file (session cookies, inventory, results), so phases can be run one
by one and re-run:

  kload.py --base URL --ca PEM --state FILE setup --token T
  kload.py ... wait-servers --count 6
  kload.py ... populate --images FILE [--orgs 3 --apps 14 --compose 2 --dbs 2 --cron 2]
  kload.py ... deploy-all [--label initial]
  kload.py ... churn
  kload.py ... latency --label NAME [--seconds 60 --clients 6 --rps 15]
                        [--direct http://IP:8080 --users 20 --rps 60]
  kload.py ... pages --label NAME [--rounds 20]
  kload.py ... backups --s3-endpoint URL --s3-key K --s3-secret S --bucket B
  kload.py ... report

Results go to state["results"]; `report` prints them as JSON.

The API is reached through the installer's Traefik (the bootstrap port), as
a browser would, with a session cookie and the CSRF header. `--direct`
targets a kubeify-server container directly, as the trusted proxy, and
spreads requests over `--users` simulated client addresses with
X-Forwarded-For (the per-client rate limit, 20 rps, would otherwise cap a
single test client).
"""

from __future__ import annotations

import argparse
import concurrent.futures as cf
import http.client
import json
import os
import random
import ssl
import statistics
import sys
import threading
import time
import urllib.parse

PASSWORD = "correct horse battery staple 1"
EMAIL = "owner@example.com"
TERMINAL = {"succeeded", "failed", "cancelled", "superseded"}


# --------------------------------------------------------------------------
# HTTP


class Api:
    """One keep-alive connection (use one per thread)."""

    def __init__(self, base: str, ca: str | None, cookies: dict[str, str], xff: str | None = None,
                 origin: str | None = None, timeout: float = 60):
        u = urllib.parse.urlsplit(base)
        self.https = u.scheme == "https"
        self.host = u.hostname or "localhost"
        self.port = u.port or (443 if self.https else 80)
        self.origin = origin or f"{u.scheme}://{u.netloc}"
        self.cookies = cookies
        self.xff = xff
        self.timeout = timeout
        self.ctx = None
        if self.https:
            self.ctx = ssl.create_default_context(cafile=ca) if ca else ssl._create_unverified_context()
        self.conn: http.client.HTTPConnection | None = None

    def _connect(self) -> http.client.HTTPConnection:
        if self.conn is None:
            if self.https:
                self.conn = http.client.HTTPSConnection(self.host, self.port, context=self.ctx,
                                                        timeout=self.timeout)
            else:
                self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        return self.conn

    def call(self, method: str, path: str, body=None) -> tuple[int, object, float]:
        """Returns (status, json-or-text, seconds). Status 0: connection error."""
        if not path.startswith("/api/"):
            path = "/api/v1" + path
        headers = {"Accept": "application/json", "Origin": self.origin}
        if self.cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            csrf = next((v for k, v in self.cookies.items() if k.endswith("kubeify_csrf")), None)
            if csrf:
                headers["X-CSRF-Token"] = csrf
        if self.xff:
            headers["X-Forwarded-For"] = self.xff
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        for attempt in range(2):
            start = time.perf_counter()
            try:
                c = self._connect()
                c.request(method, path, body=data, headers=headers)
                r = c.getresponse()
                raw = r.read()
                elapsed = time.perf_counter() - start
                for k, v in r.getheaders():
                    if k.lower() == "set-cookie":
                        name, _, rest = v.partition("=")
                        self.cookies[name.strip()] = rest.split(";", 1)[0]
                try:
                    payload = json.loads(raw) if raw else None
                except ValueError:
                    payload = raw.decode(errors="replace")[:500]
                return r.status, payload, elapsed
            except (OSError, http.client.HTTPException) as e:
                if self.conn is not None:
                    self.conn.close()
                self.conn = None
                if attempt == 1:
                    return 0, str(e), time.perf_counter() - start
        return 0, "unreachable", 0.0

    def must(self, method: str, path: str, body=None, ok=(200, 201, 202, 204)):
        st, d, _ = self.call(method, path, body)
        if st not in ok:
            raise SystemExit(f"{method} {path} -> {st}: {json.dumps(d)[:800]}")
        return d


def items(d):
    if isinstance(d, dict):
        for k in ("items", "domains", "servers"):
            if isinstance(d.get(k), list):
                return d[k]
    return d if isinstance(d, list) else []


# --------------------------------------------------------------------------
# State


class State:
    def __init__(self, path: str):
        self.path = path
        self.d = {}
        if os.path.exists(path):
            with open(path) as f:
                self.d = json.load(f)
        self.d.setdefault("cookies", {})
        self.d.setdefault("results", {})
        self.lock = threading.Lock()

    def save(self):
        # Two phases may run at once (latency during churn): keep results
        # the other process saved meanwhile.
        if os.path.exists(self.path):
            try:
                with open(self.path) as f:
                    disk = json.load(f)
                for k, v in disk.get("results", {}).items():
                    self.d["results"].setdefault(k, v)
            except (OSError, ValueError):
                pass
        tmp = f"{self.path}.{os.getpid()}.tmp"
        with open(tmp, "w") as f:
            json.dump(self.d, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)


def pct(values, p):
    if not values:
        return None
    v = sorted(values)
    k = (len(v) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(v) - 1)
    return v[lo] + (v[hi] - v[lo]) * (k - lo)


def summary(values):
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "p50": round(pct(values, 50), 4),
        "p95": round(pct(values, 95), 4),
        "p99": round(pct(values, 99), 4),
        "max": round(max(values), 4),
        "mean": round(statistics.fmean(values), 4),
    }


def log(*a):
    print(time.strftime("%H:%M:%S"), *a, flush=True)


# --------------------------------------------------------------------------
# Phases


def cmd_setup(a, s: State, api: Api):
    st, d, _ = api.call("POST", "/setup", {
        "token": a.token, "email": EMAIL, "password": PASSWORD,
        "display_name": "Load Owner", "org_name": "Load A"})
    if st not in (200, 201, 204):
        log("setup answered", st, d, "- logging in instead")
    if not any(k.endswith("kubeify_session") for k in api.cookies):
        api.must("POST", "/auth/login", {"email": EMAIL, "password": PASSWORD})
    # Never a real CA: automatic issuance off (domains keep the default
    # certificate); a private directory that does not exist.
    api.must("PUT", "/instance/acme", {"directory_url": "https://127.0.0.1:14000/dir",
                                       "auto_issue": False})
    bs = api.must("GET", "/instance/backup-settings")
    bs["allow_private_endpoints"] = True
    api.must("PUT", "/instance/backup-settings", bs)
    s.d["cookies"] = api.cookies
    log("owner signed in; ACME auto-issue off; private backup endpoints allowed")


def cmd_join_tokens(a, s: State, api: Api):
    out = []
    for i in range(1, a.count + 1):
        t = api.must("POST", "/join-tokens", {"server_name": f"{a.prefix}{i}", "ttl_seconds": 3600})
        out.append(t["secret"])
    print("\n".join(out))


def servers(api: Api):
    return items(api.must("GET", "/servers"))


def cmd_wait_servers(a, s: State, api: Api):
    deadline = time.time() + a.timeout
    while True:
        sv = servers(api)
        online = [x for x in sv if x.get("status") == "online"
                  and (x.get("facts") or {}).get("docker", {}).get("state") == "running"]
        if len(online) >= a.count:
            log(f"{len(online)} servers online:", ", ".join(x["name"] for x in online))
            s.d["servers"] = [{"id": x["id"], "name": x["name"], "cp": x["is_control_plane"]}
                              for x in online]
            return
        if time.time() > deadline:
            raise SystemExit(f"only {len(online)}/{a.count} servers online: "
                             + ", ".join(f"{x['name']}={x.get('status')}" for x in sv))
        time.sleep(3)


def health(port=80):
    return {"probe": {"type": "http", "port": port, "path": "/"},
            "interval_seconds": 2, "timeout_seconds": 2, "retries": 3}


def cmd_populate(a, s: State, api: Api):
    with open(a.images) as f:
        img = json.load(f)
    nodes = [x for x in s.d["servers"] if not x["cp"]]
    if not nodes:
        raise SystemExit("no node servers")
    orgs = items(api.must("GET", "/orgs"))
    org_ids = [orgs[0]["id"]]
    for n in range(1, a.orgs):
        o = api.must("POST", "/orgs", {"name": f"Load {chr(65 + n)}"})
        org_ids.append(o["id"])
    inv = {"orgs": [], "resources": [], "cron": []}
    rr = 0

    def place():
        nonlocal rr
        n = nodes[rr % len(nodes)]
        rr += 1
        return {"server_id": n["id"]}

    for oi, org in enumerate(org_ids):
        o = {"id": org, "projects": []}
        for pi in range(2):
            p = api.must("POST", f"/orgs/{org}/projects",
                         {"name": f"Shop {oi}-{pi}", "environments": ["production"]})
            env = p["environments"][0]["id"]
            o["projects"].append({"id": p["project"]["id"], "env": env})
        inv["orgs"].append(o)
        envs = [x["env"] for x in o["projects"]]
        for i in range(a.apps):
            env = envs[i % 2]
            nginx = i % 3 == 2
            image = img["nginx_old"] if nginx else img["whoami"]
            spec = {"source": {"type": "image", "image": image},
                    "replicas": 2 if i % 5 == 4 else 1,
                    "ports": [{"container_port": 80}],
                    "health_check": health(), "drain_seconds": 1}
            r = api.must("POST", f"/environments/{env}/resources", {
                "name": f"App {oi}-{i}", "slug": f"app-{oi}-{i}", "kind": "app",
                "placement": place(), "spec": spec})
            inv["resources"].append({"id": r["id"], "kind": "app", "org": org, "env": env,
                                     "nginx": nginx, "slug": r["slug"]})
            if i < 4:
                host = f"app-{i}.o{oi}.load-test.example.com"
                api.must("POST", f"/resources/{r['id']}/domains", {"hostname": host})
        for i in range(a.compose):
            env = envs[i % 2]
            compose = (
                "services:\n"
                "  web:\n"
                f"    image: {img['whoami']}\n"
                "    ports: ['80']\n"
                "  worker:\n"
                f"    image: {img['busybox']}\n"
                "    command: ['sh', '-c', 'while true; do echo work; sleep 30; done']\n")
            r = api.must("POST", f"/environments/{env}/resources", {
                "name": f"Stack {oi}-{i}", "slug": f"stack-{oi}-{i}", "kind": "app",
                "placement": place(),
                # Compose releases are resolved by the build service; with no
                # dedicated builder, let the app's own server do it.
                "spec": {"source": {"type": "compose", "inline": compose},
                         "build": {"allow_app_server": True}}})
            inv["resources"].append({"id": r["id"], "kind": "compose", "org": org, "env": env,
                                     "slug": r["slug"]})
        for i in range(a.dbs):
            env = envs[i % 2]
            engine = "postgres" if i % 2 == 0 else "redis"
            r = api.must("POST", f"/environments/{env}/databases", {
                "name": f"DB {oi}-{i}", "slug": f"db-{oi}-{i}", "engine": engine,
                "deploy": False, "placement": place()})
            rid = r.get("id") or r.get("resource", {}).get("id")
            inv["resources"].append({"id": rid, "kind": "database", "engine": engine, "org": org,
                                     "env": env, "slug": f"db-{oi}-{i}"})
        nginx_apps = [x for x in inv["resources"] if x["org"] == org and x.get("nginx")]
        for i in range(min(a.cron, len(nginx_apps))):
            c = api.must("POST", f"/resources/{nginx_apps[i]['id']}/cron-jobs", {
                "name": f"tick {i}", "slug": f"tick-{i}", "schedule": "*/2 * * * *",
                "command": ["sh", "-c", "echo tick; date"], "enabled": False})
            inv["cron"].append({"id": c["id"], "resource": nginx_apps[i]["id"], "org": org})
    s.d["inventory"] = inv
    s.d["cookies"] = api.cookies
    kinds = {}
    for r in inv["resources"]:
        kinds[r["kind"]] = kinds.get(r["kind"], 0) + 1
    log(f"populated {len(inv['resources'])} resources {kinds} and {len(inv['cron'])} cron jobs "
        f"in {len(org_ids)} orgs / {sum(len(o['projects']) for o in inv['orgs'])} projects "
        f"on {len(nodes)} servers")


def wait_deployments(api: Api, started: dict[str, float], timeout: float):
    """started: deployment id -> submit time. Returns id -> (state, seconds, record)."""
    done = {}
    deadline = time.time() + timeout
    while len(done) < len(started) and time.time() < deadline:
        for did in list(started):
            if did in done:
                continue
            st, d, _ = api.call("GET", f"/deployments/{did}")
            if st != 200:
                continue
            dep = d.get("deployment", d)
            if dep.get("state") in TERMINAL:
                done[did] = (dep["state"], time.time() - started[did], dep)
        time.sleep(2)
    return done


def deploy_many(api: Api, s: State, actions, label: str, timeout=1800):
    """actions: list of (resource, method, path, body). Submits all at once."""
    started, by_res, errors = {}, {}, []
    t0 = time.time()
    for r, method, path, body in actions:
        st, d, _ = api.call(method, path, body)
        if st not in (200, 201, 202):
            errors.append({"resource": r["slug"], "status": st, "body": d})
            continue
        dep = d.get("deployment", d) if isinstance(d, dict) else {}
        did = dep.get("id")
        if did:
            started[did] = time.time()
            by_res[did] = r
    submit = time.time() - t0
    log(f"[{label}] submitted {len(started)} deployments in {submit:.1f}s ({len(errors)} refused)")
    done = wait_deployments(api, started, timeout)
    total = time.time() - t0
    states = {}
    for st, _, _ in done.values():
        states[st] = states.get(st, 0) + 1
    ok = [secs for (st, secs, _) in done.values() if st == "succeeded"]
    failed = [{"resource": by_res[k]["slug"], "state": v[0], "error": v[2].get("error_code"),
               "message": (v[2].get("error_message") or "")[:200]}
              for k, v in done.items() if v[0] != "succeeded"]
    res = {
        "submitted": len(started), "refused": errors[:10], "states": states,
        "unfinished": len(started) - len(done), "submit_seconds": round(submit, 1),
        "wall_seconds": round(total, 1),
        "throughput_per_min": round(len(ok) / total * 60, 2) if total else None,
        "time_to_healthy": summary(ok),
        "server_duration": summary([v[2].get("duration_seconds") or 0 for v in done.values()
                                    if v[0] == "succeeded"]),
        "failures": failed[:20],
    }
    s.d["results"][f"deploy:{label}"] = res
    for k, v in done.items():
        by_res[k].setdefault("deployments", []).append(k)
    log(f"[{label}] {states} in {total:.0f}s; time-to-healthy {res['time_to_healthy']}")
    return res


def cmd_deploy_all(a, s: State, api: Api):
    inv = s.d["inventory"]
    acts = [(r, "POST", f"/resources/{r['id']}/deploy", {}) for r in inv["resources"]]
    random.Random(7).shuffle(acts)
    deploy_many(api, s, acts, a.label, timeout=a.timeout)


def cmd_churn(a, s: State, api: Api):
    inv = s.d["inventory"]
    apps = [r for r in inv["resources"] if r["kind"] == "app" and r.get("deployments")]
    rng = random.Random(11)
    rng.shuffle(apps)
    # 1. config change + deploy (new release) for 20 apps.
    changed = apps[:20]
    for r in changed:
        api.must("POST", f"/resources/{r['id']}/variables",
                 {"name": "LOAD_WAVE", "value": str(int(time.time()))})
    deploy_many(api, s, [(r, "POST", f"/resources/{r['id']}/deploy", {}) for r in changed],
                "config-change")
    # 2. image change (nginx 1.28 -> 1.29) for the nginx apps among them.
    with open(a.images) as f:
        img = json.load(f)
    nginx = [r for r in apps if r.get("nginx")][:8]
    for r in nginx:
        res = api.must("GET", f"/resources/{r['id']}")
        spec = res["spec"]
        spec["source"]["image"] = img["nginx_new"]
        api.must("PATCH", f"/resources/{r['id']}", {"spec": spec})
    deploy_many(api, s, [(r, "POST", f"/resources/{r['id']}/deploy", {}) for r in nginx],
                "image-change")
    # 3. redeploy (same release) for 10 others.
    deploy_many(api, s, [(r, "POST", f"/resources/{r['id']}/redeploy", {}) for r in apps[20:30]],
                "redeploy")
    # 4. rollback to the first deployment for the changed apps.
    acts = []
    for r in changed[:10] + nginx[:4]:
        first = r["deployments"][0]
        acts.append((r, "POST", f"/resources/{r['id']}/rollback",
                     {"deployment_id": first, "reason": "load test"}))
    deploy_many(api, s, acts, "rollback")


def endpoint_pool(s: State):
    inv = s.d["inventory"]
    res = [r for r in inv["resources"] if r.get("deployments")] or inv["resources"]
    srv = s.d["servers"]
    pool = []
    for o in inv["orgs"]:
        pool += [("orgs/projects", f"/orgs/{o['id']}/projects"),
                 ("orgs/audit", f"/orgs/{o['id']}/audit?limit=50"),
                 ("orgs/backups", f"/orgs/{o['id']}/backups?limit=50")]
        for p in o["projects"]:
            pool += [("projects/get", f"/projects/{p['id']}"),
                     ("projects/activity", f"/projects/{p['id']}/activity?limit=50"),
                     ("environments/resources", f"/environments/{p['env']}/resources")]
    for r in res:
        pool += [("resources/get", f"/resources/{r['id']}"),
                 ("resources/deployments", f"/resources/{r['id']}/deployments?limit=20"),
                 ("resources/containers", f"/resources/{r['id']}/containers"),
                 ("resources/logs", f"/resources/{r['id']}/logs?limit=200"),
                 ("resources/domains", f"/resources/{r['id']}/domains")]
        for d in r.get("deployments", [])[-1:]:
            pool.append(("deployments/get", f"/deployments/{d}"))
    for x in srv:
        pool += [("servers/get", f"/servers/{x['id']}"),
                 ("servers/metrics", f"/servers/{x['id']}/metrics?limit=120")]
    pool += [("servers/list", "/servers"), ("me", "/me"), ("orgs/list", "/orgs")]
    return pool


def run_latency(a, s: State, label: str, make_api, clients: int, rps: float, seconds: float):
    pool = endpoint_pool(s)
    lat: dict[str, list[float]] = {}
    codes: dict[str, dict[str, int]] = {}
    lock = threading.Lock()
    stop = time.time() + seconds
    interval = clients / rps if rps else 0

    def worker(i):
        api = make_api(i)
        rng = random.Random(i)
        nxt = time.time()
        while time.time() < stop:
            name, path = rng.choice(pool)
            st, _, secs = api.call("GET", path)
            with lock:
                lat.setdefault(name, []).append(secs)
                c = codes.setdefault(name, {})
                c[str(st)] = c.get(str(st), 0) + 1
            nxt += interval
            delay = nxt - time.time()
            if delay > 0:
                time.sleep(delay)
            else:
                nxt = time.time()

    t0 = time.time()
    with cf.ThreadPoolExecutor(clients) as ex:
        list(ex.map(worker, range(clients)))
    wall = time.time() - t0
    total = sum(len(v) for v in lat.values())
    allv = [x for v in lat.values() for x in v]
    res = {"clients": clients, "target_rps": rps, "achieved_rps": round(total / wall, 1),
           "all": summary(allv),
           "endpoints": {k: dict(summary(v), codes=codes[k]) for k, v in sorted(lat.items())}}
    s.d["results"][f"latency:{label}"] = res
    bad = {k: c for k, c in codes.items() if any(x != "200" for x in c)}
    log(f"[latency {label}] {total} requests, {res['achieved_rps']} rps, all {res['all']}; "
        f"non-200: {bad}")


def cmd_latency(a, s: State, api: Api):
    if a.direct:
        def make(i):
            return Api(a.direct, None, dict(s.d["cookies"]), xff=f"198.18.{i // 250}.{i % 250 + 1}",
                       origin=a.base)
        run_latency(a, s, a.label, make, a.users, a.rps, a.seconds)
    else:
        def make(i):
            return Api(a.base, a.ca, dict(s.d["cookies"]))
        run_latency(a, s, a.label, make, a.clients, a.rps, a.seconds)


def cmd_pages(a, s: State, api: Api):
    """API-level timings of the busiest dashboard views: each view's
    requests are sent in parallel (as the browser does); the view time is
    the slowest of them."""
    inv = s.d["inventory"]
    org = inv["orgs"][0]
    proj = org["projects"][0]
    res = next(r for r in inv["resources"] if r.get("deployments"))
    srv = next((x for x in s.d["servers"] if not x["cp"]), s.d["servers"][0])
    views = {
        "servers": ["/servers"],
        "server": [f"/servers/{srv['id']}", f"/servers/{srv['id']}/metrics?limit=120",
                   f"/servers/{srv['id']}/containers", f"/servers/{srv['id']}/events"],
        "projects": [f"/orgs/{org['id']}/projects", "/servers"],
        "environment": [f"/projects/{proj['id']}", f"/projects/{proj['id']}/environments",
                        f"/environments/{proj['env']}/resources"],
        "resource": [f"/resources/{res['id']}", f"/resources/{res['id']}/deployments?limit=20",
                     f"/resources/{res['id']}/containers", f"/resources/{res['id']}/domains"],
        "logs": [f"/resources/{res['id']}/logs?limit=500"],
        "activity": [f"/projects/{proj['id']}/activity?limit=50", f"/orgs/{org['id']}/audit?limit=50"],
        "backups": [f"/orgs/{org['id']}/backups?limit=50", f"/orgs/{org['id']}/backup-destinations"],
    }
    apis = [Api(a.base, a.ca, dict(s.d["cookies"])) for _ in range(6)]
    out = {}
    with cf.ThreadPoolExecutor(6) as ex:
        for name, paths in views.items():
            times, codes = [], {}
            for _ in range(a.rounds):
                t0 = time.perf_counter()
                rs = list(ex.map(lambda ip: apis[ip[0]].call("GET", ip[1]), enumerate(paths)))
                times.append(time.perf_counter() - t0)
                for st, _, _ in rs:
                    codes[str(st)] = codes.get(str(st), 0) + 1
                time.sleep(0.4)
            out[name] = dict(summary(times), codes=codes, requests=len(paths))
    s.d["results"][f"pages:{a.label}"] = out
    log(f"[pages {a.label}]", json.dumps({k: (v['p50'], v['p95']) for k, v in out.items()}))


def cmd_backups(a, s: State, api: Api):
    inv = s.d["inventory"]
    dbs = [r for r in inv["resources"] if r["kind"] == "database" and r.get("deployments")]
    dest = {}
    for o in inv["orgs"]:
        d = api.must("POST", f"/orgs/{o['id']}/backup-destinations", {
            "name": "minio", "config": {
                "kind": "s3", "endpoint": a.s3_endpoint, "region": "us-east-1",
                "bucket": a.bucket, "prefix": f"o-{o['id'][:8]}", "access_key_id": a.s3_key,
                "secret_access_key": a.s3_secret, "path_style": True}})
        dest[o["id"]] = d["id"]
    s.d["destinations"] = dest
    started = {}
    t0 = time.time()
    for r in dbs:
        b = api.must("POST", f"/resources/{r['id']}/backups", {"destination_ids": [dest[r["org"]]]})
        bid = b.get("id") or b.get("backup", {}).get("id")
        started[bid] = (time.time(), r)
        r.setdefault("backups", []).append(bid)
    done = {}
    while len(done) < len(started) and time.time() - t0 < a.timeout:
        for bid, (t, r) in started.items():
            if bid in done:
                continue
            st, d, _ = api.call("GET", f"/backups/{bid}")
            b = d.get("backup", d) if isinstance(d, dict) else {}
            if st == 200 and b.get("status") in ("succeeded", "failed", "partial", "cancelled"):
                done[bid] = (b["status"], time.time() - t, b.get("size_bytes"), b.get("error"))
        time.sleep(2)
    states = {}
    for v in done.values():
        states[v[0]] = states.get(v[0], 0) + 1
    res = {"backups": len(started), "states": states, "unfinished": len(started) - len(done),
           "seconds": summary([v[1] for v in done.values() if v[0] == "succeeded"]),
           "wall_seconds": round(time.time() - t0, 1),
           "errors": [v[3] for v in done.values() if v[0] != "succeeded"][:5]}
    s.d["results"]["backups"] = res
    log("[backups]", json.dumps(res))


def cmd_report(a, s: State, api: Api):
    json.dump(s.d["results"], sys.stdout, indent=1, sort_keys=True)
    print()



# --------------------------------------------------------------------------
# Host helpers (the driver runs on the test host)

import subprocess  # noqa: E402


def sh(cmd: str, check=False, timeout=300) -> str:
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise SystemExit(f"command failed ({p.returncode}): {cmd}\n{p.stdout}\n{p.stderr}")
    return p.stdout.strip()


def psql(sql: str) -> list[list[str]]:
    out = subprocess.run(["docker", "exec", "kload-pg", "psql", "-U", "postgres", "-d", "kubeify",
                          "-At", "-F", "\t", "-c", sql], capture_output=True, text=True, timeout=60)
    return [line.split("\t") for line in out.stdout.splitlines() if line]


def sign_v4(method, url, key, secret, region="us-east-1", payload=b""):
    import datetime
    import hashlib
    import hmac
    u = urllib.parse.urlsplit(url)
    now = datetime.datetime.now(datetime.timezone.utc)
    amz = now.strftime("%Y%m%dT%H%M%SZ")
    day = now.strftime("%Y%m%d")
    ph = hashlib.sha256(payload).hexdigest()
    headers = {"host": u.netloc, "x-amz-content-sha256": ph, "x-amz-date": amz}
    signed = ";".join(sorted(headers))
    canon = "\n".join([method, u.path or "/", u.query, "".join(f"{k}:{headers[k]}\n" for k in sorted(headers)),
                       signed, ph])
    scope = f"{day}/{region}/s3/aws4_request"
    sts = "\n".join(["AWS4-HMAC-SHA256", amz, scope, hashlib.sha256(canon.encode()).hexdigest()])

    def h(k, m):
        return hmac.new(k, m.encode(), hashlib.sha256).digest()

    k = h(h(h(h(("AWS4" + secret).encode(), day), region), "s3"), "aws4_request")
    sig = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (f"AWS4-HMAC-SHA256 Credential={key}/{scope}, SignedHeaders={signed}, "
                                f"Signature={sig}")
    return headers


def cmd_mkbucket(a, s: State, api: Api):
    url = f"{a.s3_endpoint.rstrip('/')}/{a.bucket}"
    u = urllib.parse.urlsplit(url)
    for _ in range(30):
        try:
            c = http.client.HTTPConnection(u.hostname, u.port or 80, timeout=10)
            c.request("PUT", u.path, headers=sign_v4("PUT", url, a.s3_key, a.s3_secret))
            r = c.getresponse()
            body = r.read()
            if r.status in (200, 409) or b"BucketAlreadyOwnedByYou" in body:
                log("bucket", a.bucket, "ready", r.status)
                return
        except OSError:
            pass
        time.sleep(2)
    raise SystemExit("could not create the bucket")


def resource_server(api: Api, rid: str) -> str | None:
    st, d, _ = api.call("GET", f"/resources/{rid}")
    return (d or {}).get("server_id") if st == 200 else None


def server_name(s: State, sid: str) -> str:
    return next((x["name"] for x in s.d["servers"] if x["id"] == sid), sid)


def hooks(s: State, since: float) -> list[dict]:
    out = []
    path = os.path.join(os.path.dirname(s.path), "hooks.jsonl")
    if os.path.exists(path):
        with open(path) as f:
            for line in f:
                h = json.loads(line)
                if h["t"] >= since:
                    out.append(h["body"])
    return out


class Prober(threading.Thread):
    """Polls an endpoint through Traefik and records failures (dashboard
    availability during an incident)."""

    def __init__(self, s: State, a, path="/servers", every=0.5):
        super().__init__(daemon=True)
        self.api = Api(a.base, a.ca, dict(s.d["cookies"]), timeout=10)
        self.path, self.every = path, every
        self.ok = self.bad = 0
        self.errors: dict[str, int] = {}
        self.lat: list[float] = []
        self.outages: list[tuple[float, float]] = []
        self._stop = threading.Event()
        self._down_since = None

    def run(self):
        while not self._stop.is_set():
            st, _, secs = self.api.call("GET", self.path)
            now = time.time()
            if st == 200:
                self.ok += 1
                self.lat.append(secs)
                if self._down_since is not None:
                    self.outages.append((self._down_since, now))
                    self._down_since = None
            else:
                self.bad += 1
                self.errors[str(st)] = self.errors.get(str(st), 0) + 1
                if self._down_since is None:
                    self._down_since = now
            time.sleep(self.every)

    def stop(self):
        self._stop.set()
        self.join(15)
        if self._down_since is not None:
            self.outages.append((self._down_since, time.time()))
        return {"ok": self.ok, "failed": self.bad, "errors": self.errors,
                "longest_outage_s": round(max((b - a for a, b in self.outages), default=0), 1),
                "latency": summary(self.lat)}


def wait_ready(api: Api, timeout=300):
    t0 = time.time()
    while time.time() - t0 < timeout:
        st, _, _ = api.call("GET", "/ready")
        if st == 200:
            return time.time() - t0
        time.sleep(1)
    return None


def deploy_ids(api: Api, rid: str) -> list[str]:
    st, d, _ = api.call("GET", f"/resources/{rid}/deployments?limit=100")
    return [x["id"] for x in items(d)] if st == 200 else []


def submit(api: Api, rid: str, what="redeploy") -> str | None:
    st, d, _ = api.call("POST", f"/resources/{rid}/{what}", {})
    if st in (201, 202) and isinstance(d, dict):
        return d.get("deployment", d).get("id")
    log(f"{what} {rid} -> {st} {json.dumps(d)[:300]}")
    return None


def apps_on(api: Api, s: State, node: str, kinds=("app",)) -> list[dict]:
    out = []
    for r in s.d["inventory"]["resources"]:
        if r["kind"] in kinds and r.get("deployments"):
            sid = r.get("server") or resource_server(api, r["id"])
            r["server"] = sid
            if server_name(s, sid) == node:
                out.append(r)
    return out


def cmd_chaos_prepare(a, s: State, api: Api):
    org = s.d["inventory"]["orgs"][0]["id"]
    ch = api.must("POST", f"/orgs/{org}/notification-channels", {
        "kind": "webhook", "name": f"chaos hook {int(time.time())}", "settings": {"url": a.hook}})
    ch = ch["channel"]
    api.must("PUT", f"/orgs/{org}/notification-rules",
             {"rules": [{"channel_id": ch["id"], "events": ["*"], "min_severity": "info"}]})
    pol = api.must("GET", "/host-maintenance/policy")
    pol["disk_low_percent"] = 20
    api.must("PUT", "/host-maintenance/policy", pol)
    if not s.d.get("destinations"):
        dest = {}
        for o in s.d["inventory"]["orgs"]:
            d = api.must("POST", f"/orgs/{o['id']}/backup-destinations", {
                "name": "minio", "config": {
                    "kind": "s3", "endpoint": a.s3_endpoint, "region": "us-east-1",
                    "bucket": a.bucket, "prefix": f"o-{o['id'][:8]}", "access_key_id": a.s3_key,
                    "secret_access_key": a.s3_secret, "path_style": True}})
            dest[o["id"]] = d["id"]
        s.d["destinations"] = dest
    s.d["hook_channel"] = ch["id"]
    log("webhook channel", ch["id"], "subscribed to every event; disk.low below 20 % free")


def duplicates(api: Api, rids: list[str], before: dict[str, int], expected_new: int = 1):
    """Deployments created per resource since `before` (must be expected_new)."""
    bad = {}
    for rid in rids:
        n = len(deploy_ids(api, rid)) - before.get(rid, 0)
        if n != expected_new:
            bad[rid] = n
    return bad


def running_containers(node: str, rid: str) -> int:
    out = sh(f"docker exec {node} docker ps -q --filter label=kubeify.resource={rid} "
             f"--filter label=kubeify.role=app 2>/dev/null || true")
    if not out:
        out = sh(f"docker exec {node} docker ps -q --filter label=kubeify.resource={rid}")
    return len([x for x in out.splitlines() if x])


def cmd_chaos_pg(a, s: State, api: Api):
    """(d) Restart Postgres while deploys and backups run."""
    t0 = time.time()
    apps = [r for r in s.d["inventory"]["resources"] if r["kind"] == "app" and r.get("deployments")][:10]
    before = {r["id"]: len(deploy_ids(api, r["id"])) for r in apps}
    prober = Prober(s, a)
    prober.start()
    started = {}
    for r in apps:
        did = submit(api, r["id"])
        if did:
            started[did] = time.time()
    time.sleep(3)
    running = psql("SELECT kind, count(*) FROM jobs WHERE state = 'running' GROUP BY 1")
    log("running jobs before the restart:", running)
    t_restart = time.time()
    sh("docker restart -t 5 kload-pg", check=True)
    ready_after = wait_ready(api)
    log(f"Postgres restarted; API ready again after {ready_after}s")
    done = wait_deployments(api, started, 900)
    states = {}
    for st, _, _ in done.values():
        states[st] = states.get(st, 0) + 1
    time.sleep(10)
    stuck = psql("SELECT count(*) FROM jobs WHERE state = 'running' AND lease_expires_at < now()")
    dup = duplicates(api, [r["id"] for r in apps], before)
    res = {"deploys": states, "unfinished": len(started) - len(done),
           "api_ready_after_restart_s": round(ready_after, 1) if ready_after else None,
           "probe": prober.stop(), "expired_leases_left": stuck,
           "duplicate_deployments": dup, "restart_at_s": round(t_restart - t0, 1),
           "failures": [{"state": v[0], "error": v[2].get("error_code"),
                         "message": (v[2].get("error_message") or "")[:200]}
                        for v in done.values() if v[0] != "succeeded"]}
    s.d["results"]["chaos:postgres-restart"] = res
    log("[chaos pg]", json.dumps(res))


def server_containers():
    out = sh("docker ps --format '{{.Names}}' --filter name=^kubeify-server")
    return [x for x in out.splitlines() if x in ("kubeify-server", "kubeify-server-b")]


def ensure_second_instance():
    """Starts kubeify-server-b: the same image, configuration, secrets and
    networks (with the `server` alias, so Traefik and the web app balance
    over both by DNS) but its own data volume (own instance ID)."""
    if "kubeify-server-b" in server_containers():
        return
    info = json.loads(sh("docker inspect kubeify-server", check=True))[0]
    cfg, hc = info["Config"], info["HostConfig"]
    args = ["docker", "run", "-d", "--name", "kubeify-server-b", "--hostname", "kubeify-server-b",
            "--restart", "unless-stopped"]
    if cfg.get("User"):
        args += ["--user", cfg["User"]]
    for e in cfg.get("Env") or []:
        if not e.startswith(("PATH=", "HOSTNAME=")):
            args += ["-e", e]
    for m in info.get("Mounts", []):
        if m["Type"] == "bind":
            args += ["-v", f"{m['Source']}:{m['Destination']}" + ("" if m.get("RW", True) else ":ro")]
        elif m["Type"] == "volume" and m["Destination"] == "/var/lib/kubeify":
            args += ["-v", "kload-server-b-data:/var/lib/kubeify"]
        elif m["Type"] == "volume":
            args += ["-v", f"{m['Name']}:{m['Destination']}"]
    if hc.get("ReadonlyRootfs"):
        args.append("--read-only")
    for path, opts in (hc.get("Tmpfs") or {}).items():
        args += ["--tmpfs", f"{path}:{opts}" if opts else path]
    for k, v in (cfg.get("Labels") or {}).items():
        if not k.startswith("com.docker"):
            args += ["--label", f"{k}={v}"]
    nets = list(info["NetworkSettings"]["Networks"].items())
    first, rest = nets[0], nets[1:]
    args += ["--network", first[0]]
    for al in (first[1].get("Aliases") or []):
        if al != info["Config"]["Hostname"] and not al.startswith(info["Id"][:12]):
            args += ["--network-alias", al]
    args += [cfg["Image"]] + (cfg.get("Cmd") or [])
    subprocess.run(args, check=True, capture_output=True, text=True)
    for name, n in rest:
        cmd = ["docker", "network", "connect"]
        for al in (n.get("Aliases") or []):
            if al != info["Config"]["Hostname"] and not al.startswith(info["Id"][:12]):
                cmd += ["--alias", al]
        subprocess.run(cmd + [name, "kubeify-server-b"], check=True, capture_output=True, text=True)
    log("started kubeify-server-b on", [n for n, _ in nets])


def instance_of_container(name: str) -> str:
    host = sh(f"docker inspect -f '{{{{.Config.Hostname}}}}' {name}")
    rows = psql(f"SELECT id FROM control_plane_instances WHERE hostname = '{host}' "
                "ORDER BY heartbeat_at DESC LIMIT 1")
    return rows[0][0] if rows else host


def leaders():
    return {r[0]: (r[1], r[2]) for r in psql("SELECT name, holder, term FROM leader_terms")}


def cmd_chaos_ha(a, s: State, api: Api):
    """(a) Kill one control-plane instance of two mid-deploy."""
    ensure_second_instance()
    t0 = time.time()
    while len(psql("SELECT id FROM control_plane_instances WHERE heartbeat_at > now() - interval '30 seconds'")) < 2:
        if time.time() - t0 > 300:
            raise SystemExit("the second instance did not register")
        time.sleep(2)
    names = {c: instance_of_container(c) for c in ("kubeify-server", "kubeify-server-b")}
    log("instances:", names, "leaders:", leaders())
    apps = [r for r in s.d["inventory"]["resources"] if r["kind"] == "app" and r.get("deployments")][:12]
    before = {r["id"]: len(deploy_ids(api, r["id"])) for r in apps}
    prober = Prober(s, a)
    prober.start()
    started, by_dep = {}, {}
    for r in apps:
        did = submit(api, r["id"])
        if did:
            started[did] = time.time()
            by_dep[did] = r
    # Kill the instance that leads (every singleton role runs there), while
    # it runs deploy jobs of its own (both instances claim).
    lead = leaders().get("maintenance", ("", ""))[0]
    victim = next((c for c, i in names.items() if i == lead), "kubeify-server")
    jobs_held = []
    for _ in range(120):
        rows = psql("SELECT id FROM jobs WHERE state = 'running' AND kind = 'deploy.run' "
                    f"AND locked_by LIKE '%/{names[victim]}'")
        if rows:
            jobs_held = [r[0] for r in rows]
            break
        time.sleep(0.25)
    leader_before = leaders()
    log(f"killing {victim} (holds {len(jobs_held)} running deploy jobs); leaders {leader_before}")
    t_kill = time.time()
    sh(f"docker update --restart=no {victim} >/dev/null && docker kill -s KILL {victim}", check=True)
    # Leader failover.
    failover = None
    victim_iid = names[victim]
    while time.time() - t_kill < 180:
        ls = leaders()
        survivor = names["kubeify-server-b" if victim == "kubeify-server" else "kubeify-server"]
        if ls and all(h == survivor for h, _ in ls.values()):
            failover = time.time() - t_kill
            break
        time.sleep(1)
    log(f"leaders after kill: {leaders()} (all moved after {failover}s)")
    done = wait_deployments(api, started, 900)
    states = {}
    for st, _, _ in done.values():
        states[st] = states.get(st, 0) + 1
    recovered = psql("SELECT id, attempts, state, coalesce(last_error, '') FROM jobs WHERE id IN ("
                     + ",".join(f"'{j}'" for j in jobs_held) + ")") if jobs_held else []
    dup = duplicates(api, [r["id"] for r in apps], before)
    # Each resource runs exactly its replicas (no doubled containers).
    extra = {}
    for did, r in by_dep.items():
        res = api.must("GET", f"/resources/{r['id']}")
        want = res.get("spec", {}).get("replicas", 1) or 1
        node = server_name(s, res.get("server_id"))
        got = running_containers(node, r["id"])
        if got != want:
            extra[r["slug"]] = {"want": want, "got": got}
    probe = prober.stop()
    sh(f"docker start {victim} >/dev/null && docker update --restart=unless-stopped {victim}")
    back = wait_ready(api, 300)
    res = {"victim": victim, "deploy_jobs_on_victim": len(jobs_held),
           "leader_failover_s": round(failover, 1) if failover else None,
           "deploys": states, "unfinished": len(started) - len(done),
           "recovered_jobs": [{"attempts": int(x[1]), "state": x[2], "last_error": x[3][:160]}
                              for x in recovered],
           "duplicate_deployments": dup, "replica_mismatch": extra, "probe": probe,
           "victim_back_ready_s": round(back, 1) if back else None,
           "failures": [{"state": v[0], "error": v[2].get("error_code"),
                         "message": (v[2].get("error_message") or "")[:200]}
                        for v in done.values() if v[0] != "succeeded"]}
    s.d["results"]["chaos:control-plane-kill"] = res
    log("[chaos ha]", json.dumps(res))


def server_status(api: Api, sid: str) -> str:
    st, d, _ = api.call("GET", f"/servers/{sid}")
    return (d or {}).get("status", "?") if st == 200 else f"http-{st}"


def wait_status(api: Api, sid: str, want: str, timeout=300):
    t0 = time.time()
    while time.time() - t0 < timeout:
        if server_status(api, sid) == want:
            return round(time.time() - t0, 1)
        time.sleep(1)
    return None


def backup_wait(api: Api, bid: str, timeout=900):
    t0 = time.time()
    while time.time() - t0 < timeout:
        st, d, _ = api.call("GET", f"/backups/{bid}")
        if st == 200 and d.get("status") in ("succeeded", "failed", "partial", "cancelled"):
            d["_t"] = time.time()
            return d
        time.sleep(2)
    return {"status": "timeout"}


def start_backup(api: Api, s: State, r: dict) -> str | None:
    st, d, _ = api.call("POST", f"/resources/{r['id']}/backups",
                        {"destination_ids": [s.d["destinations"][r["org"]]]})
    if st in (200, 201, 202):
        return d.get("id")
    log(f"backup of {r['slug']} -> {st} {json.dumps(d)[:300]}")
    return None


def db_events(since: float, kinds=None, server=None) -> dict[str, int]:
    """Notification events recorded since `since` (epoch seconds), by kind:
    what the control plane decided to notify, independent of delivery."""
    where = [f"occurred_at >= to_timestamp({since})"]
    if kinds:
        where.append("kind IN (" + ",".join(f"'{k}'" for k in kinds) + ")")
    if server:
        where.append(f"server_id = '{server}'")
    rows = psql("SELECT kind, count(*) FROM notification_events WHERE " + " AND ".join(where)
                + " GROUP BY 1")
    return {r[0]: int(r[1]) for r in rows}


def deliveries(since: float) -> dict[str, int]:
    """Webhook deliveries of events since `since`, by state."""
    rows = psql("SELECT d.status, count(*) FROM notification_deliveries d JOIN notification_events e "
                f"ON e.id = d.event_id WHERE e.occurred_at >= to_timestamp({since}) GROUP BY 1")
    return {r[0]: int(r[1]) for r in rows}


def events_of(s: State, since: float, kinds=None, server=None):
    out = []
    for h in hooks(s, since):
        if kinds and h.get("type") not in kinds:
            continue
        if server and h.get("server_id") != server:
            continue
        out.append(h)
    return out


def cmd_chaos_agent(a, s: State, api: Api):
    """(b) SIGKILL an agent during deploys; stop a whole server during a
    backup. Offline detection, job outcomes, recovery, notifications."""
    res = {}
    # 1. SIGKILL the agent process (the server keeps running).
    node = "kload-node-2"
    sid = next(x["id"] for x in s.d["servers"] if x["name"] == node)
    apps = apps_on(api, s, node)[:3]
    before = {r["id"]: len(deploy_ids(api, r["id"])) for r in apps}
    t0 = time.time()
    started = {}
    for r in apps:
        did = submit(api, r["id"])
        if did:
            started[did] = time.time()
    time.sleep(2)
    sh(f"docker exec {node} sh -c 'touch /run/kubeify-hold; pkill -9 -x kubeify-agent'", check=True)
    t_kill = time.time()
    offline = wait_status(api, sid, "offline", 600)
    log(f"{node}: agent SIGKILLed; server offline after {offline}s")
    time.sleep(20)
    mid = {did: api.call("GET", f"/deployments/{did}")[1] for did in started}
    sh(f"docker exec {node} rm -f /run/kubeify-hold", check=True)
    online = wait_status(api, sid, "online", 600)
    log(f"{node}: agent restarted; online after {online}s")
    done = wait_deployments(api, started, 900)
    after = {}
    for st, _, dep in done.values():
        after[st] = after.get(st, 0) + 1
    # Converge: one more deploy of each must succeed.
    retry = {}
    for r in apps:
        did = submit(api, r["id"], "deploy")
        if did:
            retry[did] = time.time()
    retried = wait_deployments(api, retry, 900)
    ev = events_of(s, t0, server=sid)
    kinds = {}
    for e in ev:
        kinds[e.get("type")] = kinds.get(e.get("type"), 0) + 1
    res["agent-sigkill"] = {
        "offline_after_s": offline, "online_after_restart_s": online,
        "deploys_during": after,
        "deploy_states_while_down": {k: (v or {}).get("deployment", v or {}).get("state") for k, v in mid.items()},
        "failures": [{"state": v[0], "error": v[2].get("error_code"),
                      "message": (v[2].get("error_message") or "")[:200]} for v in done.values()
                     if v[0] != "succeeded"],
        "redeploy_after_recovery": {k: v[0] for k, v in retried.items()},
        "duplicate_deployments": duplicates(api, [r["id"] for r in apps], before,
                                            expected_new=2),
        "server_notifications": kinds,
        "deploy_failed_notifications": len(events_of(s, t0, kinds=("deploy.failed",))),
        "events_recorded": db_events(t0),
        "deliveries": deliveries(t0),
        "kill_at_s": round(t_kill - t0, 1),
    }
    log("[chaos agent-sigkill]", json.dumps(res["agent-sigkill"]))

    # 2. Kill the whole server container during a backup.
    node = "kload-node-3"
    dbs = [r for r in apps_on(api, s, node, kinds=("database",))]
    if not dbs:
        # Fall back to any node hosting a database (never the small-disk node).
        for i in range(1, a.nodes):
            dbs = apps_on(api, s, f"kload-node-{i}", kinds=("database",))
            if dbs:
                node = f"kload-node-{i}"
                break
    db = dbs[0]
    sid = next(x["id"] for x in s.d["servers"] if x["name"] == node)
    # Make the dump big enough to be caught in flight.
    if db.get("engine") == "postgres":
        sh(f"docker exec {node} sh -c \"docker exec $(docker exec {node} docker ps -q --filter "
           f"label=kubeify.resource={db['id']} | head -n 1) psql -U postgres -c "
           f"'CREATE TABLE IF NOT EXISTS ballast AS SELECT g, md5(g::text) AS m FROM generate_series(1, 3000000) g'\" ")
    t0 = time.time()
    bid = start_backup(api, s, db)
    for _ in range(120):
        st, d, _ = api.call("GET", f"/backups/{bid}")
        if st == 200 and d.get("status") == "running":
            break
        time.sleep(0.5)
    sh(f"docker kill {node}", check=True)
    t_kill = time.time()
    offline = wait_status(api, sid, "offline", 600)
    b1 = backup_wait(api, bid, 1200)
    log(f"{node}: killed during backup {bid}; offline after {offline}s; backup {b1.get('status')}: "
        f"{(b1.get('error') or '')[:200]}")
    sh(f"docker start {node}", check=True)
    online = wait_status(api, sid, "online", 900)
    # Workloads come back with the server (restart policies inside it).
    time.sleep(30)
    st, cont, _ = api.call("GET", f"/resources/{db['id']}/containers")
    bid2 = start_backup(api, s, db)
    b2 = backup_wait(api, bid2, 1200) if bid2 else {"status": "not started"}
    ev = events_of(s, t0, server=sid)
    kinds = {}
    for e in ev:
        kinds[e.get("type")] = kinds.get(e.get("type"), 0) + 1
    res["server-kill-during-backup"] = {
        "node": node, "offline_after_s": offline, "online_after_start_s": online,
        "backup_during": {"status": b1.get("status"), "error": (b1.get("error") or "")[:300]},
        "db_status_after": (cont or {}).get("status", {}).get("summary") if st == 200 else st,
        "backup_after": {"status": b2.get("status"), "error": (b2.get("error") or "")[:300]},
        "server_notifications": kinds,
        "backup_failed_notifications": len(events_of(s, t0, kinds=("backup.failed",))),
        "events_recorded": db_events(t0),
        "deliveries": deliveries(t0),
        "backup_failed_after_s": round((b1.get("_t") or time.time()) - t_kill, 1),
    }
    log("[chaos server-kill]", json.dumps(res["server-kill-during-backup"]))
    s.d["results"]["chaos:agent"] = res


def node_df(node: str) -> tuple[int, int]:
    out = sh(f"docker exec {node} df -B1 /disk | tail -n 1")
    parts = out.split()
    return int(parts[1]), int(parts[3])


def cmd_chaos_disk(a, s: State, api: Api):
    """(c) Fill a node's root filesystem, then the Postgres volume."""
    res = {}
    node = a.node
    sid = next(x["id"] for x in s.d["servers"] if x["name"] == node)
    apps = apps_on(api, s, node)
    dbs = apps_on(api, s, node, kinds=("database",))
    total, avail = node_df(node)
    t0 = time.time()
    fill = max(avail - 1024 * 1024, 0)
    sh(f"docker exec {node} fallocate -l {fill} /disk/root/kload-fill", check=True)
    # Whatever is left (reserved blocks aside): write until ENOSPC.
    sh(f"docker exec {node} dd if=/dev/zero of=/disk/root/kload-fill2 bs=64k 2>/dev/null; true")
    total, avail2 = node_df(node)
    log(f"{node}: filled {fill >> 20} MiB; {avail2 >> 20} MiB of {total >> 20} MiB free")
    low = None
    while time.time() - t0 < 600:
        if db_events(t0, kinds=("disk.low",), server=sid):
            low = round(time.time() - t0, 1)
            break
        time.sleep(5)
    st, disk, _ = api.call("GET", f"/servers/{sid}/disk")
    log(f"disk.low notification after {low}s")
    # A deploy that needs a new image (not on the node) and a backup.
    outcome = {}
    if apps:
        r = next((x for x in apps if x.get("nginx")), apps[0])
        spec = api.must("GET", f"/resources/{r['id']}")["spec"]
        with open(a.images) as f:
            img = json.load(f)
        spec["source"]["image"] = img["nginx_new"] if spec["source"].get("image") != img["nginx_new"] else img["nginx_old"]
        api.must("PATCH", f"/resources/{r['id']}", {"spec": spec})
        did = submit(api, r["id"], "deploy")
        d = wait_deployments(api, {did: time.time()}, 900).get(did) if did else None
        outcome["deploy_full"] = {"state": d[0], "error": d[2].get("error_code"),
                                  "message": (d[2].get("error_message") or "")[:300]} if d else None
    if dbs:
        bid = start_backup(api, s, dbs[0])
        b = backup_wait(api, bid, 900) if bid else {}
        outcome["backup_full"] = {"status": b.get("status"), "error": (b.get("error") or "")[:300]}
    sh(f"docker exec {node} rm -f /disk/root/kload-fill /disk/root/kload-fill2", check=True)
    time.sleep(10)
    if apps:
        did = submit(api, r["id"], "deploy")
        d = wait_deployments(api, {did: time.time()}, 900).get(did) if did else None
        outcome["deploy_after_free"] = d[0] if d else None
    if dbs:
        bid = start_backup(api, s, dbs[0])
        b = backup_wait(api, bid, 900) if bid else {}
        outcome["backup_after_free"] = b.get("status")
        st2, cont, _ = api.call("GET", f"/resources/{dbs[0]['id']}/containers")
        outcome["db_after"] = (cont or {}).get("status", {}).get("summary") if st2 == 200 else st2
    res["node-root-full"] = dict(outcome, node=node, disk_low_after_s=low,
                                 disk_low_events=db_events(t0, kinds=("disk.low",), server=sid),
                                 disk_low_webhooks=len(events_of(s, t0, kinds=("disk.low",), server=sid)),
                                 disk_view=disk if st == 200 else st)
    log("[chaos node disk]", json.dumps(res["node-root-full"])[:1500])

    # Postgres volume.
    prober = Prober(s, a)
    prober.start()
    t0 = time.time()
    psql("CREATE EXTENSION IF NOT EXISTS amcheck")
    avail = int(sh("df -B1 --output=avail /mnt/kload-pg | tail -n 1"))
    sh(f"fallocate -l {max(avail - 1024 * 1024, 0)} /mnt/kload-pg/kload-fill", check=True)
    sh("dd if=/dev/zero of=/mnt/kload-pg/kload-fill2 bs=64k 2>/dev/null; true")
    log("Postgres volume full:", sh("df -h /mnt/kload-pg | tail -n 1"))
    # Writes during the incident: variables (small rows) and deploys (job
    # rows, logs, audit, events), enough to need new pages and WAL.
    apps = [x for x in s.d["inventory"]["resources"] if x["kind"] == "app" and x.get("deployments")]
    r = apps[0]
    writes, deploys = [], {}
    for i in range(12):
        st, d, _ = api.call("POST", f"/resources/{r['id']}/variables",
                            {"name": f"FULL_{int(time.time())}_{i}", "value": "x" * 2000})
        writes.append({"status": st, "code": (d or {}).get("code") if isinstance(d, dict) else None})
        did = submit(api, apps[i % len(apps)]["id"])
        if did:
            deploys[did] = time.time()
        time.sleep(5)
    full_states = {}
    for did in deploys:
        st, d, _ = api.call("GET", f"/deployments/{did}")
        dep = (d or {}).get("deployment", {}) if st == 200 else {}
        full_states[dep.get("state", f"http-{st}")] = full_states.get(dep.get("state", f"http-{st}"), 0) + 1
    sh("rm -f /mnt/kload-pg/kload-fill /mnt/kload-pg/kload-fill2", check=True)
    ready = wait_ready(api, 600)
    did = submit(api, r["id"], "deploy")
    d = wait_deployments(api, {did: time.time()}, 900).get(did) if did else None
    amcheck = sh("docker exec kload-pg pg_amcheck -U postgres -d kubeify --heapallindexed 2>&1; echo exit=$?",
                 timeout=900)
    pg_log = sh("docker logs --since 15m kload-pg 2>&1 | grep -iE 'PANIC|FATAL|space|could not' | tail -n 8")
    server_log = sh("docker logs --since 15m kubeify-server 2>&1 | grep -iE 'space|could not extend|53100' | tail -n 5")
    res["postgres-volume-full"] = {
        "writes_during": writes, "deploy_states_while_full": full_states,
        "deploys_after_free": {v[0]: 1 for v in wait_deployments(api, deploys, 900).values()},
        "probe": prober.stop(),
        "api_ready_after_free_s": round(ready, 1) if ready else None,
        "deploy_after": d[0] if d else None,
        "pg_amcheck": amcheck[-300:], "postgres_log": pg_log[-1500:],
        "server_log": server_log[-1500:],
        "seconds": round(time.time() - t0, 1),
    }
    log("[chaos pg disk]", json.dumps(res["postgres-volume-full"])[:2000])
    s.d["results"]["chaos:disk"] = res

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base", required=True)
    p.add_argument("--ca")
    p.add_argument("--state", required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    x = sub.add_parser("setup")
    x.add_argument("--token", required=True)
    x = sub.add_parser("join-tokens")
    x.add_argument("--count", type=int, required=True)
    x.add_argument("--prefix", default="node-")
    x = sub.add_parser("wait-servers")
    x.add_argument("--count", type=int, required=True)
    x.add_argument("--timeout", type=float, default=600)
    x = sub.add_parser("populate")
    x.add_argument("--images", required=True)
    x.add_argument("--orgs", type=int, default=3)
    x.add_argument("--apps", type=int, default=14)
    x.add_argument("--compose", type=int, default=2)
    x.add_argument("--dbs", type=int, default=2)
    x.add_argument("--cron", type=int, default=2)
    x = sub.add_parser("deploy-all")
    x.add_argument("--label", default="initial")
    x.add_argument("--timeout", type=float, default=2400)
    x = sub.add_parser("churn")
    x.add_argument("--images", required=True)
    x = sub.add_parser("latency")
    x.add_argument("--label", required=True)
    x.add_argument("--seconds", type=float, default=60)
    x.add_argument("--clients", type=int, default=6)
    x.add_argument("--rps", type=float, default=15)
    x.add_argument("--direct")
    x.add_argument("--users", type=int, default=20)
    x = sub.add_parser("pages")
    x.add_argument("--label", required=True)
    x.add_argument("--rounds", type=int, default=20)
    x = sub.add_parser("backups")
    x.add_argument("--s3-endpoint", required=True)
    x.add_argument("--s3-key", required=True)
    x.add_argument("--s3-secret", required=True)
    x.add_argument("--bucket", required=True)
    x.add_argument("--timeout", type=float, default=900)
    sub.add_parser("report")
    for name in ("mkbucket", "chaos-prepare"):
        x = sub.add_parser(name)
        x.add_argument("--s3-endpoint", required=True)
        x.add_argument("--s3-key", required=True)
        x.add_argument("--s3-secret", required=True)
        x.add_argument("--bucket", required=True)
        if name == "chaos-prepare":
            x.add_argument("--hook", required=True)
    sub.add_parser("chaos-pg")
    sub.add_parser("chaos-ha")
    x = sub.add_parser("chaos-agent")
    x.add_argument("--nodes", type=int, default=5)
    x = sub.add_parser("chaos-disk")
    x.add_argument("--node", required=True)
    x.add_argument("--nodes", type=int, default=5)
    x.add_argument("--images", default="images.json")
    a = p.parse_args()
    s = State(a.state)
    api = Api(a.base, a.ca, s.d["cookies"])
    try:
        globals()["cmd_" + a.cmd.replace("-", "_")](a, s, api)
    finally:
        s.save()


if __name__ == "__main__":
    main()
