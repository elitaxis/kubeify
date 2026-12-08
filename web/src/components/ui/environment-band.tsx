// EnvironmentBand is gone (the top bar's environment switcher replaced it). This path stays only so
// screens that still import `Tag` or `EnvironmentSummary` from here keep building; import `Tag` from
// "./tag" in new code, and delete this file once nothing imports it.
import type { Tone } from "./status"

export { Tag } from "./tag"

export interface EnvironmentSummary {
  tone: Tone
  status: string
  detail?: string
}
