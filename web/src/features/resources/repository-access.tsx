"use client"

import { SaveBar } from "@/components/ui/save-bar"
import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { ConfirmDialog } from "@/components/ui/dialog"
import { DetailList } from "@/components/ui/detail-list"
import { FormField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { announce } from "@/components/ui/announce"
import { startSave } from "@/components/ui/save-result"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { DeployKey, GitCheck, GitStatus } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { shortCommit } from "./model"
import { useResource } from "./resource-screen"
import styles from "./resources.module.css"

const fixes: Record<string, string> = {
  git_auth_failed: "Add the deploy key to the repository (read access), or check the access token.",
  git_host_key_changed: "The Git host now has a different key than before. If you expected that, forget the old key under Settings, Registry and Git.",
  git_ref_not_found: "Check the branch, tag or commit under Source.",
  git_repository_not_found: "Check the repository URL, and that the key or token can see it.",
  git_unreachable: "The build server couldn’t reach the Git host. Check the repository URL and the network.",
  no_build_server: "No server can build it right now. Bring this app’s server back online, make a server a dedicated build server (Servers, the server, Settings), or turn off “Require a build server” in the environment’s settings.",
  build_server_unavailable: "The build server chosen under Build is offline. Bring it back, or set Build server to Automatic.",
  build_server_required: "This environment requires a dedicated build server. Choose one under Build, or set it to Automatic, or turn off “Require a build server” in the environment’s settings.",
}

export function RepositoryAccess({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const key = `/resources/${resource.id}/git`
  const status = useApi<GitStatus>(key)
  const [fresh, setFresh] = useState<DeployKey | null>(null)
  const [check, setCheck] = useState<GitCheck | null>(null)
  const [checking, setChecking] = useState(false)
  const [savingToken, setSavingToken] = useState(false)
  const [rotating, setRotating] = useState(false)
  const [removing, setRemoving] = useState(false)
  const [token, setToken] = useState("")
  const [user, setUser] = useState("")
  const data = status.data
  const repo = data?.repository
  const credentials = data?.credentials

  const generate = async () => {
    try {
      const created = await api.post<DeployKey>(`${key}/deploy-key`)
      setFresh(created)
      setCheck(null)
      await invalidate(key)
    } catch (caught) {
      notify.error("Couldn’t generate a deploy key", { description: errorMessage(caught) })
    }
  }

  const runCheck = async () => {
    setChecking(true)
    try {
      setCheck(await api.post<GitCheck>(`${key}/check`))
      await invalidate(key)
    } catch (caught) {
      notify.error("Couldn’t check the connection", { description: errorMessage(caught) })
    } finally {
      setChecking(false)
    }
  }

  return (
    <Section id="repository" title="Repository access" description={repo ? `${repo.transport === "ssh" ? "SSH" : "HTTPS"} to ${repo.host}` : undefined} layout="aside" level={3}>
      {status.error ? (
        <LoadError error={status.error} onRetry={() => status.reload()} what="repository access" />
      ) : !data ? (
        <SkeletonLines lines={3} label="Loading repository access…" />
      ) : !repo ? (
        <p className={styles.muted}>The source has no repository.</p>
      ) : (
        <div className={styles.form}>
          {data.hint && !fresh ? <p className={styles.muted}>{data.hint}</p> : null}
          {fresh ? (
            <div className={styles.keyBox} aria-live="polite">
              <Notice tone="warning" title="Add this key to the repository’s deploy keys (read access)">
                {fresh.replaced ? "It replaces the earlier key. Remove the old one from the Git host." : "Copy it now. You can see it again below."}
              </Notice>
              <Copyable variant="block" value={fresh.public_key} label="public key" />
              <p className={styles.note}>
                Fingerprint (SHA-256) <span className="mono">{fresh.fingerprint}</span>
              </p>
            </div>
          ) : null}
          {repo.transport === "ssh" ? (
            credentials?.kind === "deploy_key" ? (
              !fresh ? (
                <DetailList
                  termWidth="7rem"
                  items={[
                    { term: "Deploy key", value: credentials.public_key ? <Copyable value={credentials.public_key} label="public key" display={`${credentials.public_key.slice(0, 32)}…`} /> : "—" },
                    { term: "Fingerprint (SHA-256)", value: <span className="mono">{credentials.fingerprint}</span> },
                    { term: "Created", value: formatRelative(credentials.created_at) },
                  ]}
                />
              ) : null
            ) : canEdit ? (
              <div>
                <Button variant="primary" onClick={() => void generate()}>
                  Generate deploy key
                </Button>
              </div>
            ) : (
              <p className={styles.muted}>No deploy key yet.</p>
            )
          ) : canEdit ? (
            <form
              className={styles.form}
              onSubmit={async (event) => {
                event.preventDefault()
                const attempt = startSave(event)
                setSavingToken(true)
                try {
                  await api.put(`${key}/token`, { token, username: user.trim() || null })
                  setToken("")
                  attempt.saved()
                  await invalidate(key)
                } catch (caught) {
                  attempt.failed(errorMessage(caught))
                } finally {
                  setSavingToken(false)
                }
              }}
            >
              <div className={styles.formPair}>
              <FormField label={credentials?.kind === "https_token" ? "New access token" : "Access token"} description="Stored encrypted and never shown again. Read access to the repository is enough.">
                <TextInput type="password" value={token} onValueChange={(value: string) => setToken(value)} autoComplete="new-password" name="git-token" />
              </FormField>
              <FormField label="Username" description={credentials?.https_user ? `Now ${credentials.https_user}` : "Leave empty to use x-access-token."}>
                <TextInput value={user} onValueChange={(value: string) => setUser(value)} name="git-user" />
              </FormField>
              </div>
              <SaveBar dirty={Boolean(token)} pending={savingToken} saveLabel="Save token" onDiscard={() => setToken("")} />
            </form>
          ) : null}
          {canEdit ? (
            <div className={styles.formActions}>
              <Button onClick={() => void runCheck()} pending={checking}>
                Check connection
              </Button>
              {credentials?.kind === "deploy_key" ? (
                <Button variant="ghost" onClick={() => setRotating(true)}>
                  Rotate key
                </Button>
              ) : null}
              {credentials ? (
                <Button variant="ghost" onClick={() => setRemoving(true)}>
                  Remove sign-in
                </Button>
              ) : null}
            </div>
          ) : null}
          {check ? (
            check.ok ? (
              <Notice tone="success" title={`Connected. ${repo.ref} is at ${shortCommit(check.commit) ?? "—"}.`} live>
                {check.host_keys_recorded && check.host_key_fingerprints.length
                  ? `Saved the Git host’s keys on first use: ${check.host_key_fingerprints.join(", ")}. Compare them with the fingerprints your Git host publishes.`
                  : undefined}
              </Notice>
            ) : (
              <Notice
                tone="danger"
                title={check.message ?? "Couldn’t reach the repository."}
                live
                action={check.code === "git_host_key_changed" ? <Link href={"/settings/registry" as Route} className="link">Git host keys</Link> : undefined}
              >
                {check.code ? fixes[check.code] : undefined}
              </Notice>
            )
          ) : null}
          {data.host_keys.length > 0 ? (
            <p className={styles.note}>
              Saved keys for {repo.host}: <span className="mono">{data.host_keys.map((hostKey) => `${hostKey.key_type} ${hostKey.fingerprint}`).join(", ")}</span>
            </p>
          ) : null}
        </div>
      )}
      <ConfirmDialog
        open={rotating}
        onOpenChange={setRotating}
        title="Rotate the deploy key?"
        description="A new key replaces the current one right away. Builds fail until you add the new key to the repository and remove the old one. This can’t be undone."
        confirmLabel="Rotate key"
        onConfirm={generate}
      />
      <ConfirmDialog
        open={removing}
        onOpenChange={setRemoving}
        title="Remove the repository sign-in?"
        description="Builds of a private repository fail until you add a key or token again. This can’t be undone."
        confirmLabel="Remove"
        tone="danger"
        onConfirm={async () => {
          await api.delete(`${key}/credentials`)
          setFresh(null)
          announce("Repository sign-in removed")
          await invalidate(key)
        }}
      />
    </Section>
  )
}
