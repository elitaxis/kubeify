import { ExternalLink, LoaderCircle } from "lucide-react"
import { useEffect, useMemo, useState } from "react"
import { useFilters } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { buttonClass } from "@/components/ui/button-class"
import { Notice } from "@/components/ui/notice"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { invalidate } from "@/lib/data"
import { useNow } from "@/lib/clock"
import { AddList, repoRows, type AddItem } from "./add-list"
import type { StepContext } from "./context"
import { reposKey, useGithubRepos } from "./github"
import styles from "./create.module.css"

const WAIT_MS = 12_000

// ?new=github: choose one of the installations' repositories (the palette's "Deploy a repository" lands here).
// An installation that lists none yet is asked again (sync, then polling) before the panel says plainly that
// nothing is visible and how to grant access.
export function RepoPicker({ ctx, deployedIn, onChoose }: { ctx: StepContext; deployedIn: Readonly<Record<string, string[]>>; onChoose: (repo: string) => void }) {
  const [since, setSince] = useState<number | null>(null)
  const now = useNow(1000)
  const waiting = since !== null && now - since < WAIT_MS
  const github = useGithubRepos(ctx.project.org_id, waiting ? 3000 : 0)
  const [{ query }, setFilter] = useFilters({ query: "" })
  const [syncError, setSyncError] = useState<string | null>(null)
  const empty = github.loaded && !github.reposLoading && github.repos.length === 0
  const loading = !github.loaded || github.reposLoading
  const items = useMemo<AddItem[]>(
    () => (loading && github.repos.length === 0 ? [{ value: "loading-repos", step: "loading", group: "code", label: "Loading repositories…", names: [], icon: LoaderCircle }] : repoRows(github.repos, deployedIn, now)),
    [loading, github.repos, deployedIn, now],
  )
  const app = github.apps.find((item) => item.state === "active")

  const askAgain = async () => {
    setSince(Date.now())
    setSyncError(null)
    if (!ctx.can.providerManage) return
    try {
      await Promise.all(github.active.map((item) => api.post(`/github/installations/${item.id}/repositories/sync`)))
      await invalidate(...github.active.map((item) => reposKey(item.id)))
    } catch (caught) {
      setSyncError(errorMessage(caught))
    }
  }

  // Nothing listed yet: ask GitHub once on arrival, when this person may (provider:manage). Others are told who can.
  const canSync = ctx.can.providerManage
  // Until permissions load, canSync is false: decided per render, so it syncs once they arrive.
  const [askedOnce, setAsked] = useState(false)
  const asked = askedOnce || !canSync
  useEffect(() => {
    if (!empty || askedOnce || !canSync) return
    const timer = window.setTimeout(() => {
      setAsked(true)
      void askAgain()
    }, 0)
    return () => window.clearTimeout(timer)
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once, when the list turns out empty
  }, [empty, askedOnce, canSync])

  if (github.error) {
    return (
      <div className={styles.missing}>
        <Notice tone="danger" title="Couldn’t load the GitHub repositories" action={<Button onClick={() => void github.retry()}>Try again</Button>}>
          {errorMessage(github.error)}
        </Notice>
      </div>
    )
  }

  if (empty) {
    return (
      <div className={styles.missing}>
        {waiting || !asked || ctx.permsLoading ? (
          <p className={styles.waiting} role="status">
            Asking GitHub which repositories the app can see…
          </p>
        ) : (
          <Notice
            title="No repositories are visible to Kubeify’s GitHub App"
            action={
              <span className={styles.deniedActions}>
                {app?.install_url && ctx.can.providerManage ? (
                  <a href={app.install_url} target="_blank" rel="noreferrer" className={buttonClass({ variant: "secondary" })}>
                    Choose repositories on GitHub
                    <ExternalLink aria-hidden="true" />
                    <span className="visually-hidden">(opens in a new tab)</span>
                  </a>
                ) : null}
                {canSync ? (
                  <Button onClick={() => void askAgain()}>
                    Ask GitHub again
                  </Button>
                ) : null}
              </span>
            }
          >
            {canSync
              ? "GitHub reports no repositories for the app. On GitHub, open the app’s installation settings and give it access to the repositories you want to deploy, then ask again."
              : "GitHub reports no repositories for the app. Ask an organization owner or admin to give it access to repositories on GitHub and refresh the list."}
          </Notice>
        )}
        {syncError ? (
          <p className={styles.dangerText} role="alert">
            {syncError}
          </p>
        ) : null}
      </div>
    )
  }

  return (
    <AddList
      items={items}
      visible={items}
      query={query}
      onQueryChange={(value) => setFilter("query", value)}
      restore={null}
      onChoose={(item) => item.repo && onChoose(item.repo.full_name)}
      canCreate={ctx.can.create}
      environment={ctx.environment.name}
      githubAccount={github.active.length === 1 ? github.active[0]!.account_login : undefined}
      autoFocus={false}
      repositoriesOnly
    />
  )
}
