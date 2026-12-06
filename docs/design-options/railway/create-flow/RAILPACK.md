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
2. `railpack prepare <context> --plan-out … --info-out …`, overrides as
   `--build-cmd` / `--start-cmd`; build variables are passed by name (`--env
   NAME`, values in the process environment, never argv).
3. The plan's `railpack-builder` / `railpack-runtime` images are rewritten to
   pinned digests.
4. `buildctl build --frontend=gateway.v0 --opt
   source=ghcr.io/railwayapp/railpack-frontend@sha256:…`, every build variable as
   a BuildKit secret plus `secrets-hash` and a per-resource `cache-key`. Same
   log streaming, stages, registry push and builder placement as Dockerfile
   builds.

**Detection** runs on a builder agent (new `SourceDetect` command): Kubeify's
control plane has no checkout and must not fetch user repositories itself.
Shallow fetch (depth 1, existing fetch code), command timeout
`deploy.git_timeout` + 3 min, outputs capped at 512 KiB, output scrubbed of
credentials.

```
POST /api/v1/environments/{environment_id}/source/detect   (resource:create)
{ "source": <Source: git | dockerfile>, "resource_id"?: uuid, "build_server_id"?: uuid }
200 { "builder": "dockerfile" | "railpack" | null, "requested_builder": "auto" | …,
      "commit": str|null, "dockerfile_path": str|null,
      "railpack": { "providers": [str], "framework", "language_version",
                    "package_manager", "build_command", "start_command",
                    "version" } | null,
      "port": int|null, "problems": [{ "code", "message", "hint" }],
      "server_id": uuid|null }
```
`resource_id` reuses that resource's stored Git credentials (deploy key or
token); GitHub sources use a short-lived installation token.

**Port.** Railpack apps listen on `$PORT`. A resource created with a non-
Dockerfile builder and no ports gets `ports: [{container_port: 8080}]` (so
domains work). After a Railpack build, the release's runtime environment gets
`PORT=<first TCP container port>` unless the user set `PORT`. Dockerfile builds
are unchanged.

**Pins.** CLI tarball SHA-256 (amd64/arm64), mise 2026.11.12 SHA-256, frontend,
builder and runtime images by ghcr digest.

**Risks.** mise downloads language toolchains during the build (verified by
mise, not pinned by Kubeify); a few providers name extra images (PHP's
`composer`) that are not rewritten; detection needs an online builder; SSH
repositories need a resource's deploy key before detection can read them.
