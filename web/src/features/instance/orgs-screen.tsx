"use client"

import type { Route } from "next"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { ConfirmDialog } from "@/components/ui/dialog"
import { Tag } from "@/components/ui/environment-band"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import type { ItemList, Org } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatDate, plural } from "@/lib/format"
import screen from "@/features/shared/screens.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]

// Every org of the instance, read-only: being an instance admin grants nothing inside an org.
export function InstanceOrgsScreen() {
  const orgs = useApi<ItemList<Org>>("/instance/orgs")
  const [promoting, setPromoting] = useState<Org | null>(null)
  const list = orgs.data?.items ?? []
  return (
    <>
      <PageHeader title="Organizations" trail={trail} meta={orgs.data ? <span>{plural(list.length, "organization")}</span> : undefined} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <p className={screen.note}>
            Every organization on this instance. You only see inside the ones you’re a member of. Sign-in group mappings add people to the default organization.
          </p>
          {orgs.error ? (
            <LoadError error={orgs.error} onRetry={() => orgs.reload()} what="organizations" />
          ) : (
            <DataTable
              label="Organizations"
              rows={list}
              rowKey={(row) => row.id}
              loading={!orgs.data}
              defaultSort={{ key: "name", direction: "ascending" }}
              columns={[
                {
                  key: "name",
                  header: "Name",
                  cell: (row) => (
                    <StackedCell
                      primary={
                        <span className={screen.inlineName}>
                          <span translate="no">{row.name}</span>
                          {row.is_default ? <Tag>Default</Tag> : null}
                        </span>
                      }
                      secondary={row.slug}
                      mono
                    />
                  ),
                  sortValue: (row) => row.name,
                },
                { key: "created", header: "Created", cell: (row) => formatDate(row.created_at), muted: true, hideOnNarrow: true, sortValue: (row) => row.created_at },
                {
                  key: "default",
                  header: "",
                  align: "end",
                  cell: (row) =>
                    row.is_default ? null : (
                      <Button size="sm" variant="ghost" onClick={() => setPromoting(row)} aria-label={`Make ${row.name} the default organization`}>
                        Make default
                      </Button>
                    ),
                },
              ]}
            />
          )}
          <Section id="default-org" title="Default organization" layout="aside" description="Where sign-in group mappings grant roles. It can only be deleted once another organization is the default.">
            <p className={screen.muted}>{list.find((item) => item.is_default)?.name ?? "None"}</p>
          </Section>
        </RequireInstanceAdmin>
      </SettingsBody>
      <ConfirmDialog
        open={promoting !== null}
        onOpenChange={(open) => (open ? undefined : setPromoting(null))}
        title={promoting ? `Make ${promoting.name} the default?` : "Make default?"}
        description="Sign-in group mappings will grant roles here from now on. Roles they granted in the current default organization are removed."
        confirmLabel="Make default"
        onConfirm={async () => {
          if (!promoting) return
          await api.put("/instance/default-org", { org_id: promoting.id })
          notify.success(`${promoting.name} is now the default organization`)
          await invalidate("/instance/orgs", "/orgs")
        }}
      />
    </>
  )
}
