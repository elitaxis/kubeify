"use client"

import type { Route } from "next"
import Link from "next/link"
import { useCallback, useEffect, useState } from "react"
import { buttonClass } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { Disclosure } from "@/components/ui/disclosure"
import { DialogDone, TaskDialog } from "@/components/ui/dialog"
import { CheckboxField, FormField, LabelsInput, RadioField, Segmented, TextInput } from "@/components/ui/forms"
import { Status } from "@/components/ui/status"
import { api } from "@/lib/api"
import { fieldErrors } from "@/lib/api/messages"
import type { CreatedJoinToken, ItemList, JoinToken, Org, Server } from "@/lib/api/types"
import { invalidate, useApi, useNow, usePolling } from "@/lib/data"
import { countdown, JOIN_TOKENS_KEY } from "./join-tokens"
import { joinReason, parseLabel, PURPOSE_OPTIONS, type ServerPurpose } from "./model"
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

// The one-line join command, one step per line (download, the token, the installer, the join) so the long token
// wraps on its own line. No indent: a wrapped indent would leave a blank line before the token. Still valid shell
// if someone selects it by hand; Copy gives the original line.
export function joinCommandDisplay(command: string): string {
  return command
    .replace(/ \| /, " |\n")
    .replace(/' (sh -s )/, "' \\\n$1")
    .replace(/ (join --server )/, " \\\n$1")
}

// "87:89:26:…:E8:CE": enough to compare by eye; Copy gives the whole fingerprint.
export function shortFingerprint(fingerprint: string): string {
  const parts = fingerprint.split(":")
  return parts.length > 6 ? `${parts.slice(0, 3).join(":")}:…:${parts.slice(-2).join(":")}` : fingerprint
}

// The result step: the command once, its expiry, then the server as it joins.
function JoinCommand({ token, onJoined }: { token: CreatedJoinToken; onJoined: (server: Server) => void }) {
  const now = useNow(1000)
  const left = new Date(token.expires_at).getTime() - now
  const tokens = useApi<JoinToken[]>(JOIN_TOKENS_KEY)
  const servers = useApi<Server[]>(SERVERS_KEY)
  const stored = tokens.data?.find((item) => item.id === token.id)
  const joinedId = stored?.used_by_server_id
  const joined = joinedId ? servers.data?.find((server) => server.id === joinedId) : undefined
  const watching = !joined && left > 0 && stored?.state !== "revoked"
  const details: DetailItem[] = [
    {
      term: "Connects to",
      value: (
        <span>
          <code className="mono">{token.join_address}</code>
          <span className={styles.muted}> · {joinReason(token)}</span>
        </span>
      ),
    },
    ...(token.shared ? [{ term: "Shared server", value: "Yes: no server terminal, and no apps that take full control of the server." }] : []),
    { term: "Kubeify’s certificate", value: <Copyable value={token.ca_fingerprint} display={shortFingerprint(token.ca_fingerprint)} label="certificate fingerprint" /> },
  ]
  usePolling(watching ? JOIN_TOKENS_KEY : null, WATCH_MS)
  usePolling(joinedId && !joined ? SERVERS_KEY : null, WATCH_MS)
  // The list behind the dialog shares this cache: refresh it the moment the token reports a server.
  useEffect(() => {
    if (joinedId) void invalidate(SERVERS_KEY)
  }, [joinedId])
  useEffect(() => {
    if (joined) onJoined(joined)
  }, [joined, onJoined])

  return (
    <div className={styles.joinResult}>
      <p className={styles.joinLead}>Paste this in the new server’s terminal, as administrator (root). It works once and isn’t shown again after you close this.</p>
      <Copyable value={token.command} display={joinCommandDisplay(token.command)} label="join command" variant="block" />
      <div className={styles.joinDetails}>
        <Disclosure title="Details">
          <DetailList items={details} termWidth="9rem" label="Join command details" />
        </Disclosure>
      </div>
      <div className={styles.joinStatus}>
        {joined ? (
          <Status tone="success" label={`${joined.name} joined`} live />
        ) : joinedId ? (
          <Status tone="progress" label="Joined, loading the server…" live />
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

export function AddServerDialog({ open, onOpenChange, defaultPurpose = "apps" }: { open: boolean; onOpenChange: (open: boolean) => void; defaultPurpose?: ServerPurpose }) {
  const [name, setName] = useState("")
  const [labels, setLabels] = useState<string[]>([])
  const [purpose, setPurpose] = useState<ServerPurpose>(defaultPurpose)
  const [ttl, setTtl] = useState("900")
  // Untouched: shared when the instance has more than one org.
  const [sharedChoice, setSharedChoice] = useState<boolean | null>(null)
  const orgs = useApi<ItemList<Org>>(open ? "/instance/orgs" : null)
  const shared = sharedChoice ?? (orgs.data?.items.length ?? 0) > 1
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [created, setCreated] = useState<CreatedJoinToken | null>(null)
  const [joined, setJoined] = useState<Server | null>(null)
  const [generation, setGeneration] = useState(0)
  const onJoined = useCallback((server: Server) => setJoined(server), [])

  const reset = () => {
    setName("")
    setLabels([])
    setPurpose(defaultPurpose)
    setTtl("900")
    setSharedChoice(null)
    setErrors({})
    setCreated(null)
    setJoined(null)
    setGeneration((value) => value + 1)
  }

  return (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        if (!next) {
          if (created) void invalidate(SERVERS_KEY)
          reset()
        }
        onOpenChange(next)
      }}
      title="Add server"
      description={created ? undefined : "Creates a one-time command that connects a Linux server running Docker."}
      submitLabel="Create join command"
      size="lg"
      footer={
        joined ? (
          <>
            <DialogDone label="Done" variant="secondary" />
            <Link href={`/servers/${joined.id}` as Route} className={buttonClass({ variant: "primary" })} onClick={() => onOpenChange(false)}>
              Open {joined.name}
            </Link>
          </>
        ) : created ? (
          <DialogDone />
        ) : undefined
      }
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
          return { refused: caught }
        }
      }}
    >
      {created ? (
        <JoinCommand token={created} onJoined={onJoined} />
      ) : (
        <>
          <FormField label="Name" description="Leave empty to use the server’s own name." error={errors.name || undefined}>
            <TextInput name="server-name" mono spellCheck={false} autoCapitalize="off" placeholder="ams-2" value={name} onValueChange={(value: string) => setName(value)} autoFocus />
          </FormField>
          <RadioField label="Purpose" name="server-purpose" options={PURPOSE_OPTIONS} value={purpose} onValueChange={(value) => setPurpose(value as ServerPurpose)} />
          {errors.purpose ? <span className={styles.error}>{errors.purpose}</span> : null}
          <FormField label="Labels" description="Apps can ask for servers by label. Type key=value, like zone=ams, then press Space or Enter." error={errors.labels || undefined}>
            <LabelsInput key={generation} onValueChange={setLabels} placeholder="zone=ams" />
          </FormField>
          <CheckboxField
            label="Let other organizations’ apps and builds run here"
            description="Turns off the server terminal and apps that take full control of the server (privileged containers, host paths, host network). Leave it unchecked only if one organization will use this server."
            checked={shared}
            onCheckedChange={setSharedChoice}
          />
          <FormField label="Command expires after" error={errors.ttl || undefined}>
            <Segmented aria-label="Command expires after" value={ttl} onValueChange={(value) => setTtl(String(value))} options={lifetimes} />
          </FormField>
        </>
      )}
    </TaskDialog>
  )
}
