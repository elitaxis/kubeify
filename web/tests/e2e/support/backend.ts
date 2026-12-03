import { execFileSync } from "node:child_process"
import { createHmac } from "node:crypto"
import { existsSync, readFileSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import path from "node:path"
import { expect, request, type APIRequestContext, type Page } from "@playwright/test"

export const stateDir = path.join(tmpdir(), "kubeify-web-e2e")
export const ownerStatePath = path.join(stateDir, "owner-state.json")
const ownerInfoPath = path.join(stateDir, "owner.json")
const backendStatePath = path.join(stateDir, "state.json")

export const owner = {
  name: "Ada Lindqvist",
  email: "ada@larchwood.example",
  password: "copper kettle harbour lantern",
  org: "Larchwood",
}

export function backendState(): { setupToken: string; apiUrl: string; logFile: string } {
  return JSON.parse(readFileSync(backendStatePath, "utf8"))
}

export interface OwnerInfo {
  totpSecret: string
  lastStep: number
}

export function saveOwnerInfo(info: OwnerInfo) {
  writeFileSync(ownerInfoPath, JSON.stringify(info))
}

export function ownerInfo(): OwnerInfo | null {
  return existsSync(ownerInfoPath) ? JSON.parse(readFileSync(ownerInfoPath, "utf8")) : null
}

function base32(secret: string): Buffer {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
  let bits = ""
  for (const char of secret.replace(/=+$/, "").toUpperCase()) {
    const value = alphabet.indexOf(char)
    if (value >= 0) bits += value.toString(2).padStart(5, "0")
  }
  const bytes: number[] = []
  for (let i = 0; i + 8 <= bits.length; i += 8) bytes.push(parseInt(bits.slice(i, i + 8), 2))
  return Buffer.from(bytes)
}

export function totpStep(now = Date.now()): number {
  return Math.floor(now / 1000 / 30)
}

// RFC 6238: SHA-1, 6 digits, 30 s steps.
export function totp(secret: string, step = totpStep()): string {
  const counter = Buffer.alloc(8)
  counter.writeBigUInt64BE(BigInt(step))
  const digest = createHmac("sha1", base32(secret)).update(counter).digest()
  const offset = digest[digest.length - 1]! & 0x0f
  const code = (digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000
  return code.toString().padStart(6, "0")
}

// The server accepts each time step once, so a second code waits for the next step.
export async function freshTotp(secret: string, afterStep: number): Promise<{ code: string; step: number }> {
  while (totpStep() <= afterStep) await new Promise((resolve) => setTimeout(resolve, 500))
  const step = totpStep()
  return { code: totp(secret, step), step }
}

function csrfFrom(state: { cookies: { name: string; value: string }[] }): string | undefined {
  return state.cookies.find((cookie) => cookie.name === "kubeify_csrf" || cookie.name === "__Host-kubeify_csrf")?.value
}

// An API client acting as a browser session: it echoes the CSRF cookie like the dashboard does.
export class Api {
  private constructor(readonly context: APIRequestContext) {}

  static async as(storageState: string | undefined, baseURL: string): Promise<Api> {
    return new Api(await request.newContext({ baseURL, storageState }))
  }

  static forPage(page: Page): Api {
    return new Api(page.request)
  }

  private async headers(): Promise<Record<string, string>> {
    const csrf = csrfFrom(await this.context.storageState())
    const origin = new URL(process.env.E2E_BASE_URL ?? "http://localhost:3100").origin
    return csrf ? { "X-CSRF-Token": csrf, Origin: origin } : { Origin: origin }
  }

  async get<T>(path: string): Promise<T> {
    const response = await this.context.get(`/api/v1${path}`)
    expect(response.status(), `GET ${path}: ${await response.text()}`).toBeLessThan(400)
    return response.json() as Promise<T>
  }

  async send<T>(method: "POST" | "PATCH" | "PUT" | "DELETE", path: string, data?: unknown, expected?: number): Promise<T> {
    const response = await this.context.fetch(`/api/v1${path}`, { method, data, headers: await this.headers() })
    const text = await response.text()
    if (expected !== undefined) expect(response.status(), `${method} ${path}: ${text}`).toBe(expected)
    else expect(response.status(), `${method} ${path}: ${text}`).toBeLessThan(400)
    return (text ? JSON.parse(text) : undefined) as T
  }

  dispose() {
    return this.context.dispose()
  }
}

export interface Org {
  id: string
  name: string
  slug: string
}

export async function defaultOrg(api: Api): Promise<Org> {
  const { items } = await api.get<{ items: (Org & { is_default: boolean })[] }>("/orgs")
  return items.find((item) => item.is_default) ?? items[0]!
}

export function unique(prefix: string): string {
  return `${prefix}-${Date.now().toString(36)}${Math.floor(Math.random() * 1000).toString(36)}`
}

// Runs one SQL statement in the suite's throwaway Postgres (for states the API can't reach on purpose,
// like an account without a password or an aged session). Returns the unaligned, tuples-only output.
export function sql(statement: string): string {
  const container = process.env.E2E_PG_CONTAINER ?? "kubeify-web-e2e-pg"
  return execFileSync("docker", ["exec", container, "psql", "-U", "kubeify", "-d", "kubeify", "-v", "ON_ERROR_STOP=1", "-tAc", statement], { encoding: "utf8" }).trim()
}

export interface Member {
  email: string
  password: string
  statePath: string
}

// The owner invites someone with `roleId` at org scope; they sign up with the invite and sign in.
// Their signed-in browser state is saved at `statePath`.
export async function inviteMember(owner: Api, orgId: string, roleId: string, prefix: string, statePath: string, baseURL: string): Promise<Member> {
  const email = `${unique(prefix)}@larchwood.example`
  const password = "amber orchard signal ferry"
  const invite = await owner.send<{ token: string }>("POST", `/orgs/${orgId}/invites`, { email, role_id: roleId, send_email: false })
  const member = await Api.as(undefined, baseURL)
  await member.send("POST", "/auth/signup", { email, password, display_name: "Mo Member", invite_token: invite.token }, 202)
  const login = await member.send<{ status: string }>("POST", "/auth/login", { email, password })
  expect(login.status).toBe("signed_in")
  await member.context.storageState({ path: statePath })
  await member.dispose()
  return { email, password, statePath }
}

export async function roleId(api: Api, orgId: string, key: string): Promise<string> {
  const { items } = await api.get<{ items: { id: string; key: string }[] }>(`/orgs/${orgId}/roles`)
  return items.find((role) => role.key === key)!.id
}
