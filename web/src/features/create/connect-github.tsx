import { useSelector } from "@tanstack/react-form"
import { Check, ExternalLink, LoaderCircle } from "lucide-react"
import { useEffect, useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { buttonClass } from "@/components/ui/button-class"
import { sendForm, useAppForm } from "@/components/ui/app-form"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { ManifestFlow } from "@/lib/api/types"
import { invalidate } from "@/lib/data"
import { PublicAddressFix } from "@/features/github/github-settings"
import type { StepContext } from "./context"
import { reposKey, useGithubRepos } from "./github"
import { sourceLabels } from "./model"
import styles from "./create.module.css"

const TAB = "kubeify-github"

// GitHub needs a top-level form POST of the manifest; it goes to the tab opened on the click.
function postManifest(flow: ManifestFlow) {
  const form = document.createElement("form")
  form.method = "post"
  form.action = flow.post_url
  form.target = TAB
  form.hidden = true
  const field = document.createElement("input")
  field.type = "hidden"
  field.name = "manifest"
  field.value = JSON.stringify(flow.manifest)
  form.append(field)
  document.body.append(form)
  form.submit()
  form.remove()
}

// Inline: create Kubeify's GitHub App and install it, each in a new tab. The panel moves on only once the API
// reports an installation with repositories (polled), not when this tab gets focus back.
export function ConnectGithub({ ctx, onConnected }: { ctx: StepContext; onConnected: () => void }) {
  const [waiting, setWaiting] = useState(false)
  const github = useGithubRepos(ctx.project.org_id, waiting ? 3000 : 0)
  const form = useAppForm({
    defaultValues: { organization: "" },
    onSubmit: async ({ value }) => {
      const flow = await api.post<ManifestFlow>(`/orgs/${ctx.project.org_id}/github/apps/manifest`, { organization: value.organization.trim() || null })
      postManifest(flow)
      setWaiting(true)
    },
  })
  const [error, setError] = useState<ReactNode>(null)
  const starting = useSelector(form.store, (state) => state.isSubmitting)
  const [syncing, setSyncing] = useState(false)
  const app = github.apps.find((item) => item.state === "active") ?? null
  // Installed: the repository picker takes over (it asks GitHub again when nothing is listed yet).
  const ready = github.connected

  useEffect(() => {
    if (ready) onConnected()
  }, [ready, onConnected])

  if (github.error && (!github.loaded || !github.appsLoaded)) {
    return (
      <div className={styles.connect}>
        <Notice tone="danger" title="Couldn’t check GitHub" action={<Button onClick={() => void github.retry()}>Try again</Button>}>
          {errorMessage(github.error)}
        </Notice>
      </div>
    )
  }
  if (!github.loaded || !github.appsLoaded) return <SkeletonLines lines={5} label="Checking GitHub…" />

  const createApp = async () => {
    setError(null)
    // Opened on the click, so it isn't blocked; the manifest form posts into it.
    const tab = window.open("", TAB)
    if (!tab) {
      setError("The browser blocked the new tab. Allow pop-ups for this site and try again.")
      return
    }
    tab.opener = null
    try {
      await sendForm(form)
    } catch (caught) {
      tab.close()
      setError(
        caught instanceof ApiError && caught.status === 409 ? (
          <>
            GitHub has to reach Kubeify over HTTPS. <PublicAddressFix />
          </>
        ) : (
          errorMessage(caught)
        ),
      )
    }
  }

  const step1Done = Boolean(app)
  const installed = github.connected
  return (
    <div className={styles.connect}>
      <h3 className={styles.connectTitle}>Connect GitHub first</h3>
      <p className={styles.connectLead}>
        Kubeify needs its own GitHub App to read your repositories. You create it and choose its repositories on GitHub, in a new tab. This panel stays open and moves on when GitHub is ready.
      </p>
      {!ctx.can.providerManage ? (
        <Notice title="Only organization owners and admins can connect GitHub">Ask one of them to connect it.</Notice>
      ) : null}
      <ol className={styles.connectSteps}>
        <li data-state={step1Done ? "done" : "current"}>
          <span className={styles.connectNum} aria-hidden="true">
            {step1Done ? <Check /> : "1"}
          </span>
          <div>
            <p className={styles.connectStep}>
              Create the app on GitHub{step1Done ? <span className="visually-hidden"> (done)</span> : null}
            </p>
            {step1Done ? (
              <p className={styles.quiet}>
                <span className="mono">{app?.name}</span> is ready.
              </p>
            ) : ctx.can.providerManage ? (
              <>
                <p className={styles.quiet}>Opens github.com in a new tab. The app’s keys are stored encrypted.</p>
                <div className={styles.narrow}>
                  <form.AppField name="organization">
                    {(field) => (
                      <field.Text label="Create it under" description="A GitHub organization. Leave empty for your own account." mono placeholder="acme" spellCheck={false} autoCapitalize="off" name="github-organization" />
                    )}
                  </form.AppField>
                </div>
                <Button variant="primary" onClick={createApp} pending={starting}>
                  Create GitHub App
                  <ExternalLink aria-hidden="true" />
                  <span className="visually-hidden">(opens in a new tab)</span>
                </Button>
              </>
            ) : null}
          </div>
        </li>
        <li data-state={installed ? "done" : step1Done ? "current" : "waiting"}>
          <span className={styles.connectNum} aria-hidden="true">
            {installed ? <Check /> : "2"}
          </span>
          <div>
            <p className={styles.connectStep}>Install it on repositories</p>
            <p className={styles.quiet}>All of them or just a few. Pushes to them can then deploy automatically.</p>
            {step1Done && !installed && app?.install_url && ctx.can.providerManage ? (
              <a href={app.install_url} target="_blank" rel="noreferrer" className={buttonClass({ variant: "primary" })} onClick={() => setWaiting(true)}>
                Install on GitHub
                <ExternalLink aria-hidden="true" />
                <span className="visually-hidden">(opens in a new tab)</span>
              </a>
            ) : null}
            {installed && github.repos.length === 0 ? (
              <div className={styles.connectWait}>
                <p className={styles.quiet}>Installed. Loading its repositories…</p>
                {ctx.can.providerManage ? (
                  <Button
                    pending={syncing}
                    onClick={async () => {
                      setSyncing(true)
                      setWaiting(true)
                      try {
                        await Promise.all(github.active.map((item) => api.post(`/github/installations/${item.id}/repositories/sync`)))
                        await invalidate(...github.active.map((item) => reposKey(item.id)))
                      } catch (caught) {
                        setError(errorMessage(caught))
                      } finally {
                        setSyncing(false)
                      }
                    }}
                  >
                    Ask GitHub again
                  </Button>
                ) : null}
              </div>
            ) : null}
          </div>
        </li>
      </ol>
      {waiting && !ready ? (
        <p className={styles.waiting} role="status">
          <LoaderCircle aria-hidden="true" className={styles.spin} />
          Waiting for GitHub. This moves on once {step1Done ? "the app is installed and its repositories are loaded" : "the app is created"}.
        </p>
      ) : null}
      {error ? (
        <p className={styles.dangerText} role="alert">
          {error}
        </p>
      ) : null}
      <div className={styles.without}>
        <h3 className={styles.blockTitle}>Or deploy without GitHub</h3>
        <div className={styles.withoutRow}>
          <Button onClick={() => ctx.goto("git")}>
            {sourceLabels.git}
          </Button>
          <Button onClick={() => ctx.goto("image")}>
            {sourceLabels.image}
          </Button>
          <Button onClick={() => ctx.goto("compose")}>
            {sourceLabels.compose}
          </Button>
          <Button onClick={() => ctx.goto("database")}>
            Database
          </Button>
        </div>
      </div>
    </div>
  )
}
