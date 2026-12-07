"use client"

import { useMemo } from "react"
import type { GithubApp, GithubInstallation, GithubRepositoryView, ItemList } from "@/lib/api/types"
import { apiKey, invalidate, useApi, useApiMany, usePolling } from "@/lib/data"
import { byPushed } from "./model"

export interface RepoChoice extends GithubRepositoryView {
  installationId: string
}

export function reposKey(installationId: string): string {
  return apiKey(`/github/installations/${installationId}/repositories`, { sort: "pushed" })
}

// Every repository the org's GitHub installations can reach, latest push first. `poll` refetches the
// installations and their lists (the connect step waits on them).
export function useGithubRepos(orgId: string | null | undefined, poll = 0) {
  const installationsKey = orgId ? `/orgs/${orgId}/github/installations` : null
  const appsKey = orgId ? `/orgs/${orgId}/github/apps` : null
  const installations = useApi<ItemList<GithubInstallation>>(installationsKey)
  const apps = useApi<ItemList<GithubApp>>(appsKey)
  usePolling(poll ? installationsKey : null, poll)
  usePolling(poll ? appsKey : null, poll)
  const active = useMemo(() => (installations.data?.items ?? []).filter((item) => !item.suspended), [installations.data])
  const keys = useMemo(() => active.map((item) => reposKey(item.id)), [active])
  const lists = useApiMany<ItemList<GithubRepositoryView>>(keys)
  usePolling(poll && keys[0] ? keys[0] : null, poll)
  const signature = keys.map((key) => lists.get(key)?.updatedAt ?? 0).join(",")
  const repos = useMemo(() => {
    const out: RepoChoice[] = []
    for (const installation of active) {
      for (const repo of lists.get(reposKey(installation.id))?.data?.items ?? []) {
        if (!repo.archived && !out.some((item) => item.full_name === repo.full_name)) out.push({ ...repo, installationId: installation.id })
      }
    }
    return out.sort(byPushed)
    // eslint-disable-next-line react-hooks/exhaustive-deps -- `lists` is a new map every render; `signature` stands for its data
  }, [active, signature])
  const reposLoading = keys.some((key) => !lists.get(key)?.data && !lists.get(key)?.error)
  const listError = keys.map((key) => lists.get(key)?.error).find(Boolean)
  return {
    loaded: Boolean(installations.data),
    // A failed request (installations, apps, or a repository list), with a way to ask again.
    error: (installations.data ? undefined : installations.error) ?? (apps.data ? undefined : apps.error) ?? listError,
    retry: () => Promise.all([installations.reload(), apps.reload(), ...keys.map((key) => invalidate(key))]).then(() => undefined),
    installations: installations.data?.items ?? [],
    active,
    apps: apps.data?.items ?? [],
    appsLoaded: Boolean(apps.data),
    repos,
    reposLoading,
    connected: active.length > 0,
  }
}
