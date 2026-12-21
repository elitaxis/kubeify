// A resource's build plan in words (decision n86): which platforms it builds and where each group builds now.
import type { BuildPlan } from "@/lib/api/types"

export type BuildGroup = BuildPlan["groups"][number]

export function sourceLine(plan: Pick<BuildPlan, "platforms" | "source">): string {
  if (plan.source === "build_platforms") return `Builds ${plan.platforms.join(", ")}, as set below.`
  if (plan.source === "deploy_servers") return `Builds ${plan.platforms.join(", ")}: the platform of the servers it runs on.`
  return "Builds for the build server’s own platform (the servers it runs on have an unknown architecture)."
}

export type GroupLine = { platforms: string; where: string; tone: "neutral" | "warning" | "danger" }

export function groupLine(group: BuildGroup): GroupLine {
  const platforms = group.platforms.length > 0 ? group.platforms.join(", ") : "Its own platform"
  if (group.error_code) return { platforms, where: group.message ?? group.error_code, tone: "danger" }
  const server = group.server_name ?? "a build server"
  const how = group.native ? `natively on ${server}` : `by emulation on ${server} (slower)`
  if (group.busy) return { platforms, where: `${how}; it’s busy, so the build would wait`, tone: "warning" }
  if (!group.native) return { platforms, where: how, tone: "warning" }
  return { platforms, where: how, tone: "neutral" }
}
