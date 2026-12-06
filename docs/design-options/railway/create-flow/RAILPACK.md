# Railpack: zero-config builds

**Builder field.** Git sources (`git`, and `dockerfile` with a `git` or `github`
repository) take `builder: auto | dockerfile | railpack`, plus optional
`build_command` / `start_command` (Railpack only). `auto` uses the Dockerfile
at the configured path when it exists, else Railpack. An omitted `builder`
means `dockerfile`: stored specs stay byte-identical (no data migration, no
config-hash drift, older control planes still parse them during a rolling
update). The create flow sends `auto` explicitly.

**Mechanism** (Railpack v0.43.1, MIT; checked against its docs "Running Railpack
in production"). On the builder agent, inside the existing build container
(pinned BuildKit image):
1. The agent downloads the Railpack CLI and the mise binary it shells out to,
   checks each tarball's SHA-256 against the pins sent by the control plane,
   caches them under its state directory and copies them into the container.
2. `/usr/local/bin/railpack prepare <context> --plan-out … --info-out …`
   (absolute path, under `env -i` with a fixed `PATH`/`HOME`/`NO_COLOR`),
   overrides as `--build-cmd` / `--start-cmd`; build variables are passed
   by name (`--env NAME`, values in the process environment, never argv).
   Names that would change how the planner, mise or a program they start
   runs (`PATH`, `HOME`, `LD_*`, `MISE_*`, `GO*`, `*_PROXY`, `SSL_*`,
   `TMPDIR`, ...; `railpack::reaches_planner`) are passed as `--env
   NAME=kubeify-build-variable` instead: declared in the plan, real value
   only as the BuildKit secret. A `railpack.json` (or `RAILPACK_CONFIG_FILE`)
   that resolves outside the checkout, is not a regular file or exceeds
   512 KiB is refused before Railpack runs.
3. The plan's `railpack-builder` / `railpack-runtime` images are rewritten to
   pinned digests. The plan is read back unscrubbed (secrets are masked
   in logs and reported output only, never in what BuildKit builds); a
   plan over 512 KiB fails as "Railpack's plan is too large".
4. `buildctl build --frontend=gateway.v0 --opt
   source=ghcr.io/railwayapp/railpack-frontend@sha256:…`, every build variable as
   a BuildKit secret plus `secrets-hash` and a per-resource `cache-key`. Same
   log streaming, stages, registry push and builder placement as Dockerfile
   builds. Railpack's frontend rejects several platforms: `builder:
   railpack` with more than one `build.platforms` entry is refused at
   validation, `auto` that resolves to Railpack fails the build saying so.
   `auto` that finds the Dockerfile while `build_command`/`start_command`
   are set logs a warning that they are ignored.

**Mixed versions.** Agents announce `railpack` in their `Hello`
capabilities (stored as `servers.agent_capabilities`). Builds with
`auto`/`railpack` prefer such servers and fail with "the agent … is too old
for Railpack builds; update that agent" on one that is not; a build
result whose builder does not match the request (an old agent ignoring
it) is rejected. Detection only runs on capable servers. Stored specs
with `builder` or a defaulted port cannot be read by a control plane of
an earlier release (`deny_unknown_fields`): Kubeify has no mechanism for
that, so during a rolling control-plane update to this release, don't
create or edit resources with these fields until every instance runs it
(the upgrade notes in `docs/install.md` say so).

**Detection** runs on a builder agent (new `SourceDetect` command): Kubeify's
control plane has no checkout and must not fetch user repositories itself.
Shallow fetch (depth 1, existing fetch code), command timeout
`deploy.git_timeout` + 3 min (at most 320 s; the route has its own 360 s
request timeout instead of the instance's 30 s), outputs capped at 512 KiB,
output scrubbed of credentials. The scratch container has 1 GiB of memory
(no swap), 2 CPUs and 512 processes; its workspace volume is removed on
every failure path (Docker volumes take no size limit, the checkout is
shallow). At most 2 detections per server (counted with builds when
choosing the least busy server; the agent refuses a third). An explicit
`build_server_id` must qualify like an automatic choice (labelled
`role=builder`, or the environment builds on app servers; ready; agent
capable). A repeated identical request while one runs waits for that
one's result. Build variables are **not** applied during detection.
Using a resource's stored credentials (`resource_id`) and recording an SSH
host key on first use are audited (`source.detect_with_credentials`,
`git_host_key.record`).

```
POST /api/v1/environments/{environment_id}/source/detect   (resource:create)
{ "source": <Source: git | dockerfile>, "resource_id"?: uuid, "build_server_id"?: uuid }
200 { "builder": "dockerfile" | "railpack" | null, "requested_builder": "auto" | …,
      "commit": str|null, "dockerfile_path": str|null,
      "railpack": { "providers": [str], "framework", "language_version",
                    "package_manager", "build_command", "start_command",
                    "version" } | null,
      "port": int|null, "problems": [{ "code", "message", "hint" }],
      "warnings": [{ "code", "message", "hint" }], "server_id": uuid|null }
```
`resource_id` reuses that resource's stored Git credentials (deploy key or
token); GitHub sources use a short-lived installation token.

**Port.** Railpack apps listen on `$PORT`. A resource created, or updated,
with a non-Dockerfile builder and no ports gets `ports: [{container_port:
8080, defaulted: true}]` (so domains work). The mark is Kubeify's: clients
cannot set it, editing the ports clears it, sending back what was read
keeps it. Each build sets a defaulted port from the builder it resolved
to (the Dockerfile's first `EXPOSE`d TCP port, unchanged when it exposes
none; Railpack: 8080) in the release, the stored spec and the domains
that targeted the old port. After a Railpack build, the release's runtime
environment gets `PORT=<first TCP container port>` unless the user set
`PORT`. Dockerfile builds are otherwise unchanged. Deployments expose the
builder the build used (`builder: dockerfile | railpack | null`, from
`config.build.images`; rollbacks and redeploys show their release's).

**Pins.** CLI tarball SHA-256 (amd64/arm64), mise 2026.11.12 SHA-256, frontend,
builder and runtime images by ghcr digest. **Not every image is pinned**:
Railpack v0.43.1's frontend (`buildkit/build_llb/build_graph.go`) hashes
the secrets of a step that lists some but not all of them in an
`alpine:latest` container. No plan names that image, so Kubeify cannot
rewrite it; the build log says when a plan takes that path. Kubeify does
not vendor the frontend.

**Risks.** mise downloads language toolchains during the build (verified by
mise, not pinned by Kubeify); a few providers name extra images (PHP's
`composer`) that are not rewritten; detection needs an online builder; SSH
repositories need a resource's deploy key before detection can read them.
