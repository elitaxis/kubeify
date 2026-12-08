"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { buttonClass } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, LabelsInput, RadioField, Segmented, TextInput } from "@/components/ui/forms"
import { Status } from "@/components/ui/status"
import { api } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { CreatedJoinToken, ItemList, JoinToken, Org, Server } from "@/lib/api/types"
import { invalidate, useApi, useNow, usePolling } from "@/lib/data"
import { countdown, JOIN_TOKENS_KEY } from "./join-tokens"
import { parseLabel, PURPOSE_OPTIONS, type ServerPurpose } from "./model"
import styles from "./servers.module.css"

const SERVERS_KEY = "/servers"
const WATCH_MS = 3000

const lifetimes = [
  { value: "900", label: "15 min" },
  { value: "3600", label: "1 hour" },
  { value: "86400", label: "24 hours" },
]

export function labelsFromText(list: readonly string[]): { labels: Record<string, string>; error?: string } {
  const labels: Record<string, string> = {}
  for (const text of list) {
    const pair = parseLabel(text)
    if (!pair) continue
    const [key, value] = pair
    if (!/^[a-z0-9]([a-z0-9._/-]{0,61}[a-z0-9])?$/.test(key)) {
      return { labels, error: `“${key}” isn’t a valid key: use lowercase letters, digits, “.”, “-”, “_” or “/”.` }
    }
    if (!/^[A-Za-z0-9._-]{0,63}$/.test(value)) return { labels, error: `“${value}” isn’t a valid value: use letters, digits, “.”, “-” or “_”.` }
    labels[key] = value
  }
  return { labels }
}

// The result step: the command once, its expiry, then the server as it joins.
function JoinCommand({ token }: { token: CreatedJoinToken }) {
  const now = useNow(1000)
  const left = new Date(token.expires_at).getTime() - now
  const tokens = useApi<JoinToken[]>(JOIN_TOKENS_KEY)
  const servers = useApi<Server[]>(SERVERS_KEY)
  const stored = tokens.data?.find((item) => item.id === token.id)
  const joinedId = stored?.used_by_server_id
  const joined = joinedId ? servers.data?.find((server) => server.id === joinedId) : undefined
  const watching = !joined && left > 0 && stored?.state !== "revoked"
  usePolling(watching ? JOIN_TOKENS_KEY : null, WATCH_MS)
  usePolling(joinedId && !joined ? SERVERS_KEY : null, WATCH_MS)

  return (
    <div className={styles.joinResult}>
      <p className={styles.joinLead}>Run this as root on the new server. It works once; it isn’t shown again after you close this.</p>
      <Copyable value={token.command} label="join command" variant="block" />
      {token.shared ? <p className={styles.joinMeta}>Joins as a shared server: no host shell and no privileged workloads on it.</p> : null}
      <p className={styles.joinMeta}>
        The agent pins the CA <span className="mono">{token.ca_fingerprint}</span>.
      </p>
      <div className={styles.joinStatus}>
        {joined ? (
          <>
            <Status tone="success" label={`${joined.name} joined`} live />
            <Link href={`/servers/${joined.id}` as Route} className={buttonClass({ variant: "secondary", size: "sm" })}>
              Open {joined.name}
            </Link>
          </>
        ) : joinedId ? (
          <Status tone="progress" label="Enrolled, loading the server…" live />
        ) : stored?.state === "revoked" ? (
          <Status tone="idle" label="This command was revoked" live />
        ) : left <= 0 ? (
          <Status tone="danger" label="This command expired" detail="close this and create a new one" live />
        ) : (
          <>
            <Status tone="progress" label="Waiting for the server to join" live />
            <span className={styles.countdown}>
              Expires in {countdown(left)}
            </span>
          </>
        )}
      </div>
    </div>
  )
}

export function AddServerDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  const [name, setName] = useState("")
  const [labels, setLabels] = useState<string[]>([])
  const [purpose, setPurpose] = useState<ServerPurpose>("apps")
  const [ttl, setTtl] = useState("900")
  // Untouched: shared when the instance has more than one org.
  const [sharedChoice, setSharedChoice] = useState<boolean | null>(null)
  const orgs = useApi<ItemList<Org>>(open ? "/instance/orgs" : null)
  const shared = sharedChoice ?? (orgs.data?.items.length ?? 0) > 1
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [created, setCreated] = useState<CreatedJoinToken | null>(null)
  const [generation, setGeneration] = useState(0)

  const reset = () => {
    setName("")
    setLabels([])
    setPurpose("apps")
    setTtl("900")
    setSharedChoice(null)
    setErrors({})
    setCreated(null)
    setGeneration((value) => value + 1)
  }

  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) reset()
        onOpenChange(next)
      }}
      title="Add server"
      description={created ? undefined : "Creates a single-use command that connects a Linux server running Docker."}
      submitLabel="Create join command"
      size="lg"
      footer={created ? <DialogDone /> : undefined}
      onSubmit={async () => {
        setErrors({})
        const parsed = labelsFromText(labels)
        if (parsed.error) {
          setErrors({ labels: parsed.error })
          return false
        }
        try {
          const token = await api.post<CreatedJoinToken>("/join-tokens", {
            server_name: name.trim() || null,
            labels: parsed.labels,
            purpose,
            ttl_seconds: Number(ttl),
            shared,
          })
          setCreated(token)
          void invalidate(JOIN_TOKENS_KEY)
          return false
        } catch (caught) {
          const byField = fieldErrors(caught)
          if (Object.keys(byField).length === 0) throw caught
          setErrors({ name: byField.server_name ?? byField.name ?? "", labels: byField.labels ?? "", purpose: byField.purpose ?? "", ttl: byField.ttl_seconds ?? "" })
          return false
        }
      }}
    >
      {created ? (
        <JoinCommand token={created} />
      ) : (
        <>
          <FormField label="Name" description="Leave empty to use the server’s host name." error={errors.name || undefined}>
            <TextInput name="server-name" mono spellCheck={false} autoCapitalize="off" placeholder="ams-2" value={name} onValueChange={(value: string) => setName(value)} autoFocus />
          </FormField>
          <RadioField label="Purpose" name="server-purpose" options={PURPOSE_OPTIONS} value={purpose} onValueChange={(value) => setPurpose(value as ServerPurpose)} />
          {errors.purpose ? <span className={styles.error}>{errors.purpose}</span> : null}
          <FormField label="Labels" description="key=value, like zone=ams. Placement can ask for them. Space or Enter adds one." error={errors.labels || undefined}>
            <LabelsInput key={generation} onValueChange={setLabels} placeholder="zone=ams" />
          </FormField>
          <CheckboxField
            label="Other orgs’ apps or builds may run here"
            description="Turns off the host shell and privileged workloads (privileged containers, host paths, the host network) on this server. Leave it off only for a server one org uses, or one you will dedicate."
            checked={shared}
            onCheckedChange={setSharedChoice}
          />
          <div className={styles.choice}>
            <span className={styles.choiceLabel} aria-hidden="true">
              Expires after
            </span>
            <Segmented aria-label="Expires after" value={ttl} onValueChange={(value) => setTtl(String(value))} options={lifetimes} />
            {errors.ttl ? <span className={styles.error}>{errors.ttl}</span> : null}
          </div>
        </>
      )}
    </TaskDialog>
  )
}
