"use client"

import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell, type Column } from "@/components/ui/data-table"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { MyInvite, MyInviteList } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatDate } from "@/lib/format"
import screen from "@/features/shared/screens.module.css"
import styles from "./account.module.css"

function where(invite: MyInvite): string {
  if (invite.scope.type === "environment") return `${invite.environment_name ?? "One environment"} in ${invite.project_name ?? "a project"}`
  if (invite.scope.type === "project") return invite.project_name ?? "One project"
  return "Whole organization"
}

/**
 * Pending invites addressed to the signed-in user. Being added to an org
 * always needs this consent; accepting needs a verified email address.
 * Shown only while something is pending.
 */
export function Invitations() {
  const invites = useApi<MyInviteList>("/me/invites")
  const [busy, setBusy] = useState<string | null>(null)
  const items = invites.data?.items ?? []
  if (invites.error || items.length === 0) return null
  const verified = invites.data?.email_verified ?? false

  const act = async (invite: MyInvite, action: "accept" | "decline") => {
    setBusy(invite.id)
    try {
      await api.post(`/me/invites/${invite.id}/${action}`)
      if (action === "accept") {
        notify.success(`You joined ${invite.org.name}`)
        await invalidate("/me/invites", "/orgs", "/me/permissions")
      } else {
        announce(`Declined the invite to ${invite.org.name}`)
        await invalidate("/me/invites")
      }
    } catch (caught) {
      notify.error(action === "accept" ? "Couldn’t accept the invite" : "Couldn’t decline the invite", { description: errorMessage(caught) })
      await invalidate("/me/invites")
    } finally {
      setBusy(null)
    }
  }

  const actions = (row: MyInvite) => (
    <span className={screen.rowActions}>
      <Button size="sm" variant="ghost" disabled={busy !== null} aria-label={`Decline the invite to ${row.org.name}`} onClick={() => act(row, "decline")}>
        Decline
      </Button>
      <Button size="sm" variant="primary" disabled={!verified || busy !== null} aria-label={`Accept the invite to ${row.org.name}`} onClick={() => act(row, "accept")}>
        Accept
      </Button>
    </span>
  )

  // On a phone the role and the two buttons move under the organization, so nothing is cut off at the edge.
  const columns: Column<MyInvite>[] = [
    {
      key: "org",
      header: "Organization",
      cell: (row) => (
        <>
          <StackedCell primary={row.org.name} secondary={row.invited_by ? `From ${row.invited_by}` : undefined} />
          <div className={styles.inviteNarrow}>
            <span>
              {row.role.name} · {where(row)}
            </span>
            {actions(row)}
          </div>
        </>
      ),
      sortValue: (row) => row.org.name,
    },
    { key: "role", header: "Role", hideOnNarrow: true, cell: (row) => <StackedCell primary={row.role.name} secondary={where(row)} /> },
    { key: "expires", header: "Expires", cell: (row) => formatDate(row.expires_at), sortValue: (row) => row.expires_at, muted: true, hideOnNarrow: true },
    {
      key: "actions",
      header: "",
      align: "end",
      hideOnNarrow: true,
      cell: actions,
    },
  ]

  return (
    <Section id="invitations" title="Invitations" description="Nothing changes until you accept.">
      <div className={styles.invitations}>
        {verified ? null : (
          <Notice tone="warning" title="Verify your email address to accept">
            Use “Send verification email” below, then come back. The link in an invite email also works.
          </Notice>
        )}
        <DataTable label="Invitations" columns={columns} rows={items} rowKey={(row) => row.id} />
      </div>
    </Section>
  )
}
