"use client"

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
  git_auth_failed: "Add the deploy key to the repository (read access), or check the token.",
  git_host_key_changed: "The host presented a different key than before. If that’s expected, forget the old one under Settings › Registry and Git.",
  git_ref_not_found: "Check the branch, tag or commit in Source.",
  git_repository_not_found: "Check the repository URL, and that the key or token can see it.",
  git_unreachable: "The build server couldn’t reach the host. Check the URL and the network.",
  no_build_server: "Nothing can build it right now. Bring this app’s server back online, make a server a dedicated build server (Servers, the server, Settings), or, if this environment requires a build server, turn that off in the environment’s settings.",
  build_server_unavailable: "The build server chosen in Build is offline. Bring it back, or set Build server to Automatic.",
  build_server_required: "This environment requires a dedicated build server. Choose one, or Automatic, in Build, or turn off Require a build server in the environment’s settings.",
}

export function RepositoryAccess({ canEdit }: { canEdit: boolean }) {
  const { resource } = useResource()
  const key = `/resources/${resource.id}/git`
  const status = useApi<GitStatus>(key)
  const [fresh, setFresh] = useState<DeployKey | null>(null)
  const [check, setCheck] = useState<GitCheck | null>(null)
  const [checking, setChecking] = useState(false)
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
    <Section id="repository" title="Repository access" description={repo ? `${repo.transport === "ssh" ? "SSH" : "HTTPS"} · ${repo.host}` : undefined} layout="aside">
      {status.error ? (
        <LoadError error={status.error} onRetry={() => status.reload()} what="repository access" />
      ) : !data ? (
        <SkeletonLines lines={3} label="Loading repository access…" />
      ) : !repo ? (
        <p className={styles.muted}>No repository in the source.</p>
      ) : (
        <div className={styles.form}>
          {data.hint && !fresh ? <p className={styles.muted}>{data.hint}</p> : null}
          {fresh ? (
            <div className={styles.keyBox} aria-live="polite">
              <Notice tone="warning" title="Add this key to the repository’s deploy keys (read access)">
                {fresh.replaced ? "It replaces the earlier key: remove the old one from the Git host." : "Copy it now; you can always see it again below."}
              </Notice>
              <Copyable variant="block" value={fresh.public_key} label="public key" />
              <p className={styles.note}>
                Fingerprint <span className="mono">{fresh.fingerprint}</span>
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
                    { term: "Fingerprint", value: <span className="mono">{credentials.fingerprint}</span> },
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
              className={styles.formRow}
              onSubmit={async (event) => {
                event.preventDefault()
                try {
                  await api.put(`${key}/token`, { token, username: user.trim() || null })
                  setToken("")
                  notify.success("Token saved")
                  await invalidate(key)
                } catch (caught) {
                  notify.error("Couldn’t save the token", { description: errorMessage(caught) })
                }
              }}
            >
              <FormField label={credentials?.kind === "https_token" ? "New access token" : "Access token"} description="Write-only. Read access to the repository is enough.">
                <TextInput type="password" value={token} onValueChange={(value: string) => setToken(value)} autoComplete="new-password" name="git-token" />
              </FormField>
              <FormField label="User" description={credentials?.https_user ? `Now ${credentials.https_user}` : "Empty: x-access-token"}>
                <TextInput value={user} onValueChange={(value: string) => setUser(value)} name="git-user" />
              </FormField>
              <div className={styles.formActions}>
                <Button type="submit" disabled={!token}>
                  Save token
                </Button>
              </div>
            </form>
          ) : null}
          {canEdit ? (
            <div className={styles.formActions}>
              <Button onClick={() => void runCheck()} disabled={checking} aria-busy={checking || undefined}>
                {checking ? "Checking…" : "Check connection"}
              </Button>
              {credentials?.kind === "deploy_key" ? (
                <Button variant="ghost" onClick={() => setRotating(true)}>
                  Rotate key
                </Button>
              ) : null}
              {credentials ? (
                <Button variant="ghost" onClick={() => setRemoving(true)}>
                  Remove credentials
                </Button>
              ) : null}
            </div>
          ) : null}
          {check ? (
            check.ok ? (
              <Notice tone="success" title={`Connected · ${repo.ref} is at ${shortCommit(check.commit) ?? "—"}`} live>
                {check.host_keys_recorded && check.host_key_fingerprints.length
                  ? `Recorded the host’s keys on first use: ${check.host_key_fingerprints.join(", ")}. Compare them with your Git host’s published fingerprints.`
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
              Known host keys for {repo.host}: <span className="mono">{data.host_keys.map((hostKey) => `${hostKey.key_type} ${hostKey.fingerprint}`).join(", ")}</span>
            </p>
          ) : null}
        </div>
      )}
      <ConfirmDialog
        open={rotating}
        onOpenChange={setRotating}
        title="Rotate the deploy key?"
        description="A new key replaces the current one right away. Builds fail until you add the new key to the repository and remove the old one."
        confirmLabel="Rotate key"
        onConfirm={generate}
      />
      <ConfirmDialog
        open={removing}
        onOpenChange={setRemoving}
        title="Remove the repository credentials?"
        description="Builds of a private repository fail until you add a key or token again."
        confirmLabel="Remove"
        tone="danger"
        onConfirm={async () => {
          await api.delete(`${key}/credentials`)
          setFresh(null)
          notify.success("Credentials removed")
          await invalidate(key)
        }}
      />
    </Section>
  )
}
