import type { Domain, ServerTailscale, TailscaleState } from "@/lib/api/types"

// Tailscale-only names (decision n94): who can open a name, and what is in the way when nobody can. No React and no
// `@/` runtime imports, so the unit tests run this file directly.

// What is wrong, then what to do about it: words around one command to run on the server.
export interface TailscaleProblem {
  problem: string
  before: string
  command?: string
  after?: string
}

const problems: Record<string, (server: string) => TailscaleProblem> = {
  tailscale_not_installed: (server) => ({ problem: `Tailscale isn’t installed on ${server}.`, before: "Install it there, then run", command: "tailscale up", after: "." }),
  tailscale_logged_out: (server) => ({ problem: `Tailscale isn’t running on ${server}.`, before: "Run", command: "tailscale up", after: " there." }),
  agent_too_old: (server) => ({ problem: `The Kubeify agent on ${server} is out of date.`, before: "Update it to open names over Tailscale." }),
  server_unknown: (server) => ({ problem: `Kubeify can’t tell yet whether Tailscale runs on ${server}.`, before: "It can once the server is connected and has reported." }),
}

// A server that hasn't confirmed yet that it stopped answering a name on the internet. The one problem where a name is
// open to more people than it should be, so it is never worded like the others: those only say nobody can open it.
const NOT_APPLIED = "not_applied"

// The API's own words stand in for a code this page doesn't know.
export function tailscaleProblem(problem: { code: string; message: string }, server = "the server"): TailscaleProblem {
  if (problem.code === NOT_APPLIED) return { problem: "This name may still be open to the internet.", before: problem.message }
  // Many things can be in the way (another program on a port, Funnel, a setting Tailscale dropped): only the server
  // knows which, and says what to do.
  if (problem.code === "tailscale_conflict") {
    return { problem: `Something on ${server} is in the way of Tailscale-only names.`, before: problem.message || "Run `tailscale serve status` there to see what uses ports 80 and 443." }
  }
  // Too old may mean the package was updated and the old program still runs: the server knows.
  if (problem.code === "tailscale_too_old") return { problem: `Tailscale on ${server} is too old.`, before: problem.message || "Run `tailscale update` there to get 1.92 or newer." }
  return problems[problem.code]?.(server) ?? { problem: problem.message, before: "" }
}

// The short state next to a name with a problem.
export function accessState(problem: { code: string }): { tone: "danger" | "warning"; label: string; mayBePublic: boolean } {
  const mayBePublic = problem.code === NOT_APPLIED
  return mayBePublic ? { tone: "danger", label: "May still be open to the internet", mayBePublic } : { tone: "warning", label: "Can’t be reached now", mayBePublic }
}

// Whether any of the names may still be open to the internet: worth asking again until a server confirms.
export function mayStillBePublic(domains: readonly Partial<Pick<Domain, "access_problem">>[]): boolean {
  return domains.some((domain) => domain.access_problem?.code === NOT_APPLIED)
}

const stateCode: Record<Exclude<TailscaleState, "ready">, string> = {
  not_installed: "tailscale_not_installed",
  logged_out: "tailscale_logged_out",
  too_old: "tailscale_too_old",
  conflict: "tailscale_conflict",
  unknown: "server_unknown",
}

// The same, from a server's state: null when it is ready.
export function tailscaleStateProblem(tailscale: Partial<Pick<ServerTailscale, "state" | "message">> | null | undefined, server?: string): TailscaleProblem | null {
  const state = tailscale?.state ?? "unknown"
  if (state === "ready") return null
  return tailscaleProblem({ code: stateCode[state] ?? "server_unknown", message: tailscale?.message ?? "" }, server)
}

// The records a Tailscale-only name needs.
export function tailnetRecords(addresses: readonly string[]): { type: "A" | "AAAA"; value: string }[] {
  return addresses.map((value) => ({ type: value.includes(":") ? "AAAA" : "A", value }))
}

// The setup line the domain form shows for one, above the records themselves.
export function tailscaleInstruction(tailscale: Pick<ServerTailscale, "addresses"> | null | undefined, server = "the server"): string {
  if (tailscale?.addresses.length) return `At your domain provider, point the name at ${server}’s Tailscale addresses, below.`
  return `The name has to point at ${server}’s Tailscale addresses. They show here once Tailscale runs there.`
}

// Names with a problem, by reason: one server is usually behind all of them. Those that may still be public come first.
export function unreachable<T extends Pick<Domain, "hostname"> & Partial<Pick<Domain, "access_problem">>>(domains: readonly T[]): { code: string; message: string; hostnames: string[] }[] {
  const byCode = new Map<string, { code: string; message: string; hostnames: string[] }>()
  for (const { hostname, access_problem: problem } of domains) {
    if (!problem) continue
    const group = byCode.get(problem.code) ?? { ...problem, hostnames: [] }
    if (!group.hostnames.includes(hostname)) group.hostnames.push(hostname)
    byCode.set(problem.code, group)
  }
  return [...byCode.values()].sort((a, b) => Number(b.code === NOT_APPLIED) - Number(a.code === NOT_APPLIED))
}

// Why a name can't be Tailscale only, when that is known before asking. Only the instant addresses Kubeify makes: a
// person's own sslip.io name may well lead to a Tailscale address.
export function tailscaleRefusal(domain: Pick<Domain, "hostname" | "kind"> | null, kubernetes: boolean): string | null {
  if (kubernetes) return "Not available for apps on Kubernetes."
  if (domain && domain.kind !== "custom" && domain.hostname.endsWith(".sslip.io")) return "Instant addresses (sslip.io) are always public. Use a domain of your own."
  return null
}

// What a project's switch would change: the names it takes off the internet, and the ones it would put back.
// `kept`: names that stay Tailscale only by their own choice.
export function projectSwitchNames(domains: readonly Pick<Domain, "hostname" | "access" | "effective_access">[]): { publicNow: string[]; becomePublic: string[]; kept: string[] } {
  const names = (test: (domain: (typeof domains)[number]) => boolean) => [...new Set(domains.filter(test).map((domain) => domain.hostname))].sort()
  return {
    publicNow: names((domain) => domain.effective_access !== "tailscale"),
    becomePublic: names((domain) => domain.effective_access === "tailscale" && domain.access !== "tailscale"),
    kept: names((domain) => domain.access === "tailscale"),
  }
}

export interface PublicAccessBlocker {
  resource_id: string
  resource_name: string
  kind: string
  detail: string
}

// For a blocker without words of its own.
const blockerText: Record<string, string> = {
  port: "Publishes a port on the server",
  host_network: "Uses the server’s network",
  database: "Is reachable from the internet",
  customer_domain: "Has customer domains",
  kubernetes: "Has domains on Kubernetes",
}

export function blockerLabel(blocker: Pick<PublicAccessBlocker, "kind" | "detail">): string {
  return blocker.detail || (blockerText[blocker.kind] ?? "Is open to the internet")
}

// Where each kind is turned off: the resource's tab and the section on it.
export function blockerPlace(kind: string): { tab?: "settings" | "domains"; hash?: string } {
  switch (kind) {
    case "port":
      return { tab: "settings", hash: "ports-title" }
    case "host_network":
      return { tab: "settings" }
    case "database":
      return { hash: "public-access-title" }
    case "customer_domain":
      return { tab: "domains", hash: "customer-domains-title" }
    case "kubernetes":
      return { tab: "domains" }
    default:
      return {}
  }
}
