import type { Page } from "@playwright/test"
import type { DomainList, Project, ProjectDetail, Resource, Server } from "../../../src/lib/api/types"
import { installSampleApi, sampleData, sampleIds } from "./sample-api"

// The sample project with names only the tailnet opens (decision n94): the suite has no Tailscale, so the domains, the
// project's switch and the servers' Tailscale state are answered here, over the sample API.

type Domain = DomainList["domains"][number]
type Tailscale = Server["tailscale"]

export const API = sampleIds.res.api
export const WEB = sampleIds.res.web
export const ADDRESSES = ["100.101.102.103", "fd7a:115c:a1e0::1234:5678"]
export const ready: Tailscale = { state: "ready", version: "1.94.2", addresses: ADDRESSES, dns_name: "ams-1.tail1a2b3.ts.net", message: null }
export const loggedOut: Tailscale = { state: "logged_out", version: "1.94.2", addresses: [], dns_name: null, message: "Tailscale is installed but not logged in" }

const at = "2026-12-01T12:00:00Z"

export function domain(resource: string, hostname: string, over: Partial<Domain> = {}): Domain {
  return {
    id: `d-${hostname}`,
    resource_id: resource,
    hostname,
    path_prefix: "/",
    strip_prefix: false,
    target_port: 8080,
    component: null,
    kind: "custom",
    url: `https://${hostname}/`,
    https_redirect: true,
    www_redirect: "none",
    www_alias: null,
    request_headers: {},
    response_headers: {},
    ip_allowlist: [],
    rate_limit: null,
    basic_auth_users: [],
    middlewares: [],
    cloudflare: [],
    cloudflare_proxy: "auto",
    upstream_scheme: "http",
    upstream_insecure_skip_verify: false,
    access: "public",
    effective_access: "public",
    access_source: "domain",
    access_problem: null,
    created_at: at,
    updated_at: at,
    ...over,
  }
}

const problems: Partial<Record<Tailscale["state"], string>> = { not_installed: "tailscale_not_installed", logged_out: "tailscale_logged_out", too_old: "tailscale_too_old", conflict: "tailscale_conflict", unknown: "server_unknown" }

export interface TailscaleOptions {
  projectOnly?: boolean
  tailscale?: Tailscale
  // Each app's names, as chosen; the project's switch and the server's state are applied here, like the API does.
  names?: Record<string, Domain[]>
  // What is wrong with every Tailscale-only name, instead of what the server's state says.
  problem?: Domain["access_problem"]
  // The name "Generate domain" gives (none: it isn't offered).
  generates?: string
  // How long each DNS check takes, in the order they are asked.
  dnsDelays?: number[]
  // What turning the project's switch on answers with 409.
  blockers?: unknown[]
  // api publishes port 8080 on its server.
  publishedPort?: boolean
  // postgres is reachable from the internet.
  publicDatabase?: boolean
}

export interface TailscaleApi {
  // The bodies sent, like ["PATCH /projects/…", {…}].
  sent: [string, unknown][]
  options: TailscaleOptions
}

export async function installTailscaleApi(page: Page, options: TailscaleOptions = {}): Promise<TailscaleApi> {
  await installSampleApi(page)
  const data = sampleData(Date.now())
  const api: TailscaleApi = { sent: [], options }
  const names = (): Record<string, Domain[]> => api.options.names ?? { [API]: [domain(API, "api.larchwood.example", { access: "tailscale" }), domain(API, "www.larchwood.example")] }
  const effective = (resource: string): Domain[] =>
    (names()[resource] ?? []).map((item) => {
      const tailnet = api.options.projectOnly || item.access === "tailscale"
      const state = (api.options.tailscale ?? ready).state
      return {
        ...item,
        effective_access: tailnet ? "tailscale" : "public",
        access_source: api.options.projectOnly ? "project" : "domain",
        access_problem: !tailnet ? null : (api.options.problem ?? (problems[state] ? { code: problems[state], message: (api.options.tailscale ?? ready).message ?? "" } : null)),
      }
    })
  const withExposure = (resource: Record<string, unknown>): Record<string, unknown> => {
    const all = effective(String(resource.id))
    const shown = all.find((item) => item.effective_access === "public") ?? all[0]
    const exposure: Resource["exposure"] = shown
      ? { kind: shown.effective_access === "public" ? "public-domain" : "tailscale-domain", domain: { id: shown.id, hostname: shown.hostname, path_prefix: "/", kind: shown.kind, url: shown.url, may_be_public: shown.access_problem?.code === "not_applied" }, ports: [], services: [] }
      : { kind: "private", domain: null, ports: [], services: [] }
    return { ...resource, exposure }
  }
  const project = (): Project => ({ ...(data.project as unknown as Project), tailscale_only: api.options.projectOnly ?? false })
  // The sample servers’ usage is cut short for the list; a server’s own page needs all of it or none.
  const servers = data.servers.map((server) => ({ ...server, metrics: null, tailscale: api.options.tailscale ?? ready }))

  await page.route("**/api/v1/**", async (route) => {
    const request = route.request()
    const method = request.method()
    const path = new URL(request.url()).pathname.replace("/api/v1", "")
    const json = (body: unknown, status = 200) => route.fulfill({ status, contentType: status < 400 ? "application/json" : "application/problem+json", body: JSON.stringify(body) })
    if (method !== "GET") api.sent.push([`${method} ${path}`, request.postDataJSON() as unknown])

    if (path === "/me/permissions") {
      const permissions = ["domain:manage", "project:read", "project:update", "resource:read", "resource:update", "deploy:create", "settings:manage", "custom_hostname:manage", "environment:update"]
      return json({ user_id: "u", instance_admin: true, instance_permissions: ["instance:servers", "instance:settings"], permissions, held_anywhere: permissions })
    }
    if (path === `/projects/${sampleIds.project}`) {
      if (method === "PATCH") {
        const { tailscale_only: next } = request.postDataJSON() as { tailscale_only?: boolean }
        if (next && api.options.blockers) return json({ type: "about:blank", title: "Conflict", status: 409, code: "conflict", reason: "project_has_public_access", detail: "the project has public access", blockers: api.options.blockers }, 409)
        api.options.projectOnly = next
        return json(project())
      }
      return json({ project: project(), environments: data.environments } as unknown as ProjectDetail)
    }
    if (path === "/servers") return json(servers)
    const server = servers.find((item) => path === `/servers/${item.id}`)
    if (server) return json(server)
    const list = /^\/environments\/([^/]+)\/resources$/.exec(path)
    if (list && method === "GET" && !request.url().includes("deleted")) return json({ items: (data.byEnv[list[1]!] ?? []).map(withExposure) })
    const one = /^\/resources\/([^/]+)$/.exec(path)
    const found = one ? Object.values(data.byEnv).flat().find((item) => item.id === one[1]) : undefined
    if (found) return json(withExposure(api.options.publishedPort ? { ...found, ports: [{ container_port: 8080, host_port: 8080, protocol: "tcp" }], spec: { ...found.spec, ports: [{ container_port: 8080, publish: { host_port: 8080 } }] } } : found))
    const domains = /^\/resources\/([^/]+)\/domains$/.exec(path)
    if (domains && method === "GET") {
      return json({
        domains: effective(domains[1]!),
        ports: [8080],
        compose: false,
        routing: null,
        ingress_hostname: null,
        route_from_any_server: false,
        generated_available: Boolean(api.options.generates),
        generated_unavailable: api.options.generates ? null : "no_generated_base",
        auto_domains: false,
        tailscale: api.options.tailscale ?? ready,
      } satisfies DomainList)
    }
    if (domains) return json(domain(domains[1]!, String((request.postDataJSON() as { hostname: string }).hostname)), 201)
    if (/\/domains\/dns-check$/.test(path)) {
      const { access } = request.postDataJSON() as { access?: string }
      const delay = api.options.dnsDelays?.shift()
      if (delay) await new Promise((resolve) => setTimeout(resolve, delay))
      return json({ status: "ok", message: access === "public" ? "It points to the server’s public address." : "It points to the server’s Tailscale addresses.", expected: ADDRESSES, found: ADDRESSES })
    }
    const generated = /^\/resources\/([^/]+)\/domains\/generate$/.exec(path)
    if (generated) {
      const added = domain(generated[1]!, api.options.generates!, { kind: "generated" })
      api.options.names = { ...names(), [generated[1]!]: [...(names()[generated[1]!] ?? []), added] }
      return json(effective(generated[1]!).at(-1), 201)
    }
    if (/^\/domains\/[^/]+$/.test(path)) return json({})
    if (path === `/databases/${sampleIds.res.postgres}`) {
      return json({
        id: sampleIds.res.postgres,
        name: "postgres",
        slug: "postgres",
        engine: "postgres",
        version: "17",
        public: api.options.publicDatabase ?? false,
        connection: { host: "postgres", port: 5432, user: "app", database: "app", reference: "${{ postgres.DATABASE_URL }}", public_host: null, public_port: null, tls: null },
      })
    }
    if (/^\/environments\/[^/]+\/routing$/.test(path)) return json({ auto_domains: false, base_available: true })
    if (/\/custom-hostnames\/settings$/.test(path)) return json({ enabled: false, candidates: [], problems: [], count: 0, max_per_resource: 50, status: "off", cname_target: null })
    if (/\/certificates\/status$/.test(path)) return json({ items: [] })
    if (/\/middlewares$/.test(path)) return json({ middlewares: [] })
    return route.fallback()
  })
  return api
}
