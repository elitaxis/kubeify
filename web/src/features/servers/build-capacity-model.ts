// A server's build capacity (decision n86): how many builds it runs at once and the CPU and memory its build daemons
// may use. Mirrors the API's rules so the form can say what's wrong before saving.
import type { Server } from "@/lib/api/types"

export type ServerBuild = Server["build"]

export type BuildDraft = { concurrency: number | null; cpus: number | null; memoryMb: number | null }

export const MAX_CONCURRENCY = 64
export const MIN_CPUS = 0.1
export const MAX_CPUS = 1024
export const MIN_MEMORY_MB = 512
export const MAX_MEMORY_MB = 4 * 1024 * 1024

// Builds at once when nothing is set: half the CPU cores, at least 1 and at most 8 (1 when the cores are unknown).
export function autoConcurrency(cores: number | null | undefined): number {
  if (!cores || cores <= 0) return 1
  return Math.min(8, Math.max(1, Math.floor(cores / 2)))
}

export function draftFrom(build: Pick<ServerBuild, "concurrency" | "cpus" | "memory_mb"> | undefined): BuildDraft {
  return { concurrency: build?.concurrency ?? null, cpus: build?.cpus ?? null, memoryMb: build?.memory_mb ?? null }
}

export function sameDraft(a: BuildDraft, b: BuildDraft): boolean {
  return a.concurrency === b.concurrency && a.cpus === b.cpus && a.memoryMb === b.memoryMb
}

// Field errors keyed like the API's (`build/concurrency`, ...).
export function checkDraft(draft: BuildDraft): Record<string, string> {
  const errors: Record<string, string> = {}
  const { concurrency, cpus, memoryMb } = draft
  if (concurrency !== null && (!Number.isInteger(concurrency) || concurrency < 1 || concurrency > MAX_CONCURRENCY)) {
    errors["build/concurrency"] = `Enter a whole number from 1 to ${MAX_CONCURRENCY}, or leave it empty for automatic.`
  }
  if (cpus !== null && (!Number.isFinite(cpus) || cpus < MIN_CPUS || cpus > MAX_CPUS)) {
    errors["build/cpus"] = `Enter from ${MIN_CPUS} to ${MAX_CPUS} cores, or leave it empty for no limit.`
  }
  if (memoryMb !== null && (!Number.isInteger(memoryMb) || memoryMb < MIN_MEMORY_MB || memoryMb > MAX_MEMORY_MB)) {
    errors["build/memory_mb"] = `Enter at least ${MIN_MEMORY_MB} MB, or leave it empty for no limit.`
  }
  return errors
}

export function payloadOf(draft: BuildDraft): { concurrency: number | null; cpus: number | null; memory_mb: number | null } {
  return { concurrency: draft.concurrency, cpus: draft.cpus, memory_mb: draft.memoryMb }
}

// "2 at a time, automatic from 4 CPU cores" or "3 at a time". A server row without `build` (an older control plane,
// or a fixture) reads as automatic from its cores.
export function concurrencyLine(build: Pick<ServerBuild, "concurrency" | "effective_concurrency"> | null | undefined, cores: number | null | undefined): string {
  if (!build) return `${plural(autoConcurrency(cores))}${cores ? `, automatic from ${cores} CPU core${cores === 1 ? "" : "s"}` : ", automatic"}`
  const n = build.effective_concurrency
  const count = `${n} build${n === 1 ? "" : "s"} at a time`
  if (build.concurrency !== null && build.concurrency !== undefined) return count
  return cores ? `${count}, automatic from ${cores} CPU core${cores === 1 ? "" : "s"}` : `${count}, automatic`
}

// "Builds linux/amd64 natively, and linux/arm64 by emulation."
export function platformsLine(build: Pick<ServerBuild, "platform" | "emulated_platforms"> | null | undefined): string {
  const native = build?.platform ? `Builds ${build.platform} natively` : "Its architecture is unknown"
  const emulated = build?.emulated_platforms ?? []
  if (emulated.length === 0) return `${native}.`
  return `${native}, and ${emulated.join(", ")} by emulation.`
}

// "1 running of 2" for the overview.
export function usageLine(build: Pick<ServerBuild, "running" | "effective_concurrency"> | null | undefined): string {
  if (!build) return "Unknown"
  return `${build.running} running of ${build.effective_concurrency}`
}

function plural(n: number): string {
  return `${n} build${n === 1 ? "" : "s"} at a time`
}
