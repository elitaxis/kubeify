"use client"

import type { Route } from "next"
import { useState } from "react"
import { Button } from "@/components/ui/button"
import { DataTable } from "@/components/ui/data-table"
import { ConfirmDialog } from "@/components/ui/dialog"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { RequireInstanceAdmin } from "@/features/settings/instance-gate"
import { SettingsBody } from "@/features/settings/settings-body"
import { api } from "@/lib/api"
import type { RotateKeysResponse } from "@/lib/api/types"
import styles from "@/features/shared/screens.module.css"
import instanceStyles from "./instance.module.css"

const trail = [{ label: "Settings", href: "/settings" as Route }]

export function KeysScreen() {
  const [confirming, setConfirming] = useState(false)
  const [result, setResult] = useState<RotateKeysResponse | null>(null)
  return (
    <>
      <PageHeader title="Encryption keys" trail={trail} />
      <SettingsBody>
        <RequireInstanceAdmin>
          <Section id="rotate" title="Rotate data keys" description="Stored secrets are encrypted with data keys, which are wrapped by the master key." layout="aside">
            <div className={instanceStyles.result}>
              <p className={styles.muted}>Rotating creates new data keys for new writes. Existing secrets stay readable; nothing goes offline.</p>
              <div>
                <Button onClick={() => setConfirming(true)}>Rotate keys</Button>
              </div>
              {result ? (
                <DataTable
                  label="Rotated keys"
                  dense
                  rows={result.rotated}
                  rowKey={(row) => `${row.owner}-${row.version}`}
                  columns={[
                    { key: "owner", header: "Key", cell: (row) => row.owner, mono: true },
                    { key: "version", header: "New version", cell: (row) => row.version, align: "end" },
                  ]}
                  empty="No keys needed rotating."
                />
              ) : null}
            </div>
          </Section>
          <Section id="master-key" title="Master key" description="Lives on the server, never in the database." layout="aside">
            <p className={styles.muted}>
              To replace it, point <span className="mono">secrets.master_key_file</span> at the new key on the host and list the old one in{" "}
              <span className="mono">secrets.previous_master_key_files</span>.
            </p>
          </Section>
          <ConfirmDialog
            open={confirming}
            onOpenChange={setConfirming}
            title="Rotate data keys?"
            description="New secrets will use the new keys. Existing secrets keep working. This is recorded in the audit log."
            confirmLabel="Rotate keys"
            onConfirm={async () => {
              const response = await api.post<RotateKeysResponse>("/instance/keys/rotate")
              setResult(response)
              notify.success(response.rotated.length === 1 ? "Rotated 1 key" : `Rotated ${response.rotated.length} keys`)
            }}
          />
        </RequireInstanceAdmin>
      </SettingsBody>
    </>
  )
}
