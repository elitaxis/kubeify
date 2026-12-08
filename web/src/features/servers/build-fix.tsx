"use client"

import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import type { EnvironmentBuildSettings, Resource, Server } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { useServerAccess } from "./access"
import { requestAddServer } from "./add-intent"
import styles from "./servers.module.css"

const BUILD_CODES = new Set(["no_build_server", "build_server_required", "build_server_unavailable"])

export function isBuildPlacementFailure(code: string | null | undefined): boolean {
  return Boolean(code && BUILD_CODES.has(code))
}

// The way out of a deploy that failed because nothing could build it (n54): the setting that caused it, the app's
// server when it's the one that's down, and, for people who manage servers, Add server with "Dedicated build
// server" already chosen. Nothing for any other failure.
export function BuildServerFix({ code, resource }: { code: string | null | undefined; resource: Pick<Resource, "id" | "server_id" | "project_id" | "environment_id"> }) {
  const relevant = isBuildPlacementFailure(code)
  const router = useRouter()
  const { canManage } = useServerAccess()
  const settings = useApi<EnvironmentBuildSettings>(relevant && code === "no_build_server" ? `/environments/${resource.environment_id}/build-settings` : null)
  const appServer = useApi<Server>(relevant && code === "no_build_server" && resource.server_id ? `/servers/${resource.server_id}` : null)
  if (!relevant) return null

  const buildSetting = (
    <Link className="link" href={`/resources/${resource.id}/settings#build-title` as Route}>
      Build settings
    </Link>
  )
  const environmentSetting = (
    <Link className="link" href={`/projects/${resource.project_id}/environments/${resource.environment_id}#builds-title` as Route}>
      Environment builds
    </Link>
  )
  const addBuildServer = canManage ? (
    <button
      type="button"
      className="link"
      onClick={() => {
        requestAddServer({ purpose: "builds" })
        router.push("/servers" as Route)
      }}
    >
      Add a build server
    </button>
  ) : null

  if (code === "build_server_unavailable") return buildSetting
  if (code === "build_server_required") {
    return (
      <span className={styles.fixes}>
        {buildSetting}
        {environmentSetting}
      </span>
    )
  }
  // no_build_server: either this environment requires a build server and none is online, or the app's own server
  // (its fallback builder) is offline.
  const required = settings.data ? !settings.data.builds_on_app_servers : false
  const server = appServer.data
  return (
    <span className={styles.fixes}>
      {required ? environmentSetting : server && server.status !== "online" ? (
        <Link className="link" href={`/servers/${server.id}` as Route} translate="no">
          Open {server.name}
        </Link>
      ) : null}
      {addBuildServer}
    </span>
  )
}
