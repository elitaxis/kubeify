"use client"

import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { ConfirmDialog } from "@/components/ui/dialog"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { JoinToken } from "@/lib/api/types"
import { invalidate, useApi, useNow, usePolling } from "@/lib/data"
import { formatRelative } from "@/lib/format"
import { LabelTags } from "./parts"
import styles from "./servers.module.css"

export const JOIN_TOKENS_KEY = "/join-tokens"

export function countdown(ms: number): string {
  const total = Math.max(0, Math.floor(ms / 1000))
  const hours = Math.floor(total / 3600)
  const minutes = Math.floor((total % 3600) / 60)
  const seconds = total % 60
  const mm = String(minutes).padStart(hours > 0 ? 2 : 1, "0")
  const ss = String(seconds).padStart(2, "0")
  return hours > 0 ? `${hours}:${mm}:${ss}` : `${mm}:${ss}`
}

function RevokeButton({ token }: { token: JoinToken }) {
  const [open, setOpen] = useState(false)
  const name = token.server_name ?? "join command"
  return (
    <>
      <Button size="sm" aria-label={`Revoke ${token.server_name ? `join command for ${token.server_name}` : "join command"}`} onClick={() => setOpen(true)}>
        Revoke
      </Button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        tone="danger"
        title={token.server_name ? `Revoke the join command for ${token.server_name}?` : "Revoke this join command?"}
        description="Whoever still has it can no longer join a server with it. Servers that already joined are not affected; you can create a new command any time."
        confirmLabel="Revoke"
        onConfirm={async () => {
          await api.delete(`/join-tokens/${token.id}`)
          notify.success(token.server_name ? `Revoked the join command for ${name}` : "Revoked the join command")
          await invalidate(JOIN_TOKENS_KEY)
        }}
      />
    </>
  )
}

// Ticks on its own, so the table's columns stay the same between seconds.
function Countdown({ until }: { until: string }) {
  const now = useNow(1000)
  return <span className={styles.countdown}>{countdown(new Date(until).getTime() - now)}</span>
}

// Join commands that still work: someone may be about to run one.
export function JoinTokensSection() {
  const tokens = useApi<JoinToken[]>(JOIN_TOKENS_KEY)
  usePolling(JOIN_TOKENS_KEY, 30_000)
  // Expired commands drop out within a few seconds; each countdown ticks every second on its own.
  const now = useNow(5000)
  const active = useMemo(
    () => (tokens.data ?? []).filter((token) => token.state === "active" && new Date(token.expires_at).getTime() > now),
    [tokens.data, now],
  )

  const columns = useMemo<Column<JoinToken>[]>(
    () => [
      {
        key: "name",
        header: "Server name",
        cell: (row) => (
          <StackedCell
            primary={row.server_name ? <span translate="no">{row.server_name}</span> : <span className={styles.muted}>Its host name</span>}
            secondary={row.purpose === "builds" ? "Build server" : undefined}
          />
        ),
        sortValue: (row) => row.server_name ?? "",
      },
      { key: "labels", header: "Labels", cell: (row) => <LabelTags labels={row.labels} empty={<span className={styles.faint}>—</span>} />, hideOnNarrow: true },
      { key: "created", header: "Created", cell: (row) => formatRelative(row.created_at), sortValue: (row) => row.created_at, muted: true, hideOnNarrow: true },
      {
        key: "expires",
        header: "Expires in",
        cell: (row) => <Countdown until={row.expires_at} />,
        sortValue: (row) => row.expires_at,
        align: "end",
      },
      { key: "revoke", header: "", cell: (row) => <RevokeButton token={row} />, align: "end" },
    ],
    [],
  )

  if (tokens.error && !tokens.data) {
    return (
      <Section id="join-tokens" title="Join commands">
        <LoadError error={tokens.error} onRetry={() => tokens.reload()} what="join commands" />
      </Section>
    )
  }
  if (active.length === 0) return null
  return (
    <Section id="join-tokens" title="Unused join commands" description={String(active.length)}>
      <DataTable label="Unused join commands" columns={columns} rows={active} rowKey={(row) => row.id} defaultSort={{ key: "expires", direction: "ascending" }} dense />
    </Section>
  )
}
