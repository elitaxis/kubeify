"use client"

import type { Route } from "next"
import Link from "next/link"
import { useState } from "react"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { DataTable, StackedCell } from "@/components/ui/data-table"
import { DestructiveConfirm } from "@/components/ui/dialog"
import { Disclosure } from "@/components/ui/disclosure"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import { invalidate, useApi, useNow, usePolling } from "@/lib/data"
import { formatDateTime, formatRelative, timeAttrs } from "@/lib/format"
import { usePermissions } from "@/lib/workspace"
import { resourceHref } from "@/features/resources/model"
import {
  backupRoutes,
  backupStatus,
  formatMs,
  formatSize,
  kindLabel,
  restoreModeWords,
  restoreStatus,
  restoreTestStatus,
  running,
  sourceWords,
  triggerWord,
  type Backup,
  type BackupArtifact,
  type BackupCopy,
  type Restore,
  type RestoreList,
  relativeIn,
} from "./model"
import { RestoreDialog } from "./restore"
import { SNAPSHOT_NOTE } from "./schedules"
import styles from "./backups.module.css"

const copyTones = { stored: "success", failed: "danger", pending: "progress", pruned: "idle" } as const
const copyWords = { stored: "Stored", failed: "Failed", pending: "Writing", pruned: "Removed" } as const

export function BackupScreen({ id }: { id: string }) {
  const key = `/backups/${id}`
  const backup = useApi<Backup>(key)
  const restores = useApi<RestoreList>(backup.data ? `/backups/${id}/restores` : null)
  const active = backup.data ? running(backup.data.status) || running(backup.data.restore_test_status ?? "") : false
  usePolling(key, active ? 3000 : 30_000)
  usePolling(backup.data ? `/backups/${id}/restores` : null, restores.data?.items.some((item) => running(item.status)) ? 3000 : 30_000)
  const perms = usePermissions({ orgId: backup.data?.org_id, projectId: backup.data?.project_id, environmentId: backup.data?.environment_id })

  if (!backup.data) {
    const missing = backup.error instanceof ApiError && backup.error.status === 404
    return (
      <>
        <PageHeader title={missing ? "Backup not found" : "Backup"} trail={[{ label: "Backups", href: backupRoutes.overview }]} />
        {missing ? (
          <Notice title="This backup doesn’t exist, or you don’t have access to it." action={<Link href={backupRoutes.overview} className="link">Go to Backups</Link>} />
        ) : backup.error ? (
          <LoadError error={backup.error} onRetry={() => backup.reload()} what="this backup" />
        ) : (
          <SkeletonLines lines={6} label="Loading backup…" />
        )}
      </>
    )
  }
  return (
    <BackupDetailView
      backup={backup.data}
      restores={restores.data?.items ?? []}
      restoresLoading={restores.loading && !restores.data}
      canRestore={perms.can("backup:restore")}
      canTest={perms.can("backup:create")}
      canDelete={perms.can("backup:manage")}
    />
  )
}

export interface BackupDetailViewProps {
  backup: Backup
  restores: readonly Restore[]
  restoresLoading?: boolean
  canRestore: boolean
  canTest: boolean
  canDelete: boolean
  now?: number
  topbarEnd?: React.ReactNode
}

export function BackupDetailView({ backup, restores, restoresLoading = false, canRestore, canTest, canDelete, now: fixedNow, topbarEnd }: BackupDetailViewProps) {
  const clock = useNow(30_000)
  const now = fixedNow ?? (clock || undefined)
  const [restoring, setRestoring] = useState(false)
  const [deleting, setDeleting] = useState(false)
  const status = backupStatus(backup)
  const snapshot = backup.method === "snapshot"
  const restorable = !backup.pruned_at && (backup.status === "succeeded" || backup.status === "partial")
  const test = restoreTestStatus(backup.restore_test_status)
  const passed = backup.restore_test_status === "passed"

  const testRestore = async () => {
    try {
      await api.post(`/backups/${backup.id}/restore-test`)
      notify.success("Testing the restore", { description: "It restores into a temporary copy and checks that it opens." })
      await invalidate(`/backups/${backup.id}`)
    } catch (caught) {
      notify.error("Couldn’t start the restore test", { description: errorMessage(caught) })
    }
  }

  const menu = [
    ...(canTest && !snapshot && restorable && !running(backup.restore_test_status ?? "") ? [{ id: "test", label: "Test restore", onSelect: () => void testRestore() }] : []),
    ...(canDelete && !running(backup.status) && !backup.pruned_at ? [{ id: "delete", label: "Delete…", danger: true, separated: true, onSelect: () => setDeleting(true) }] : []),
  ]

  const facts: DetailItem[] = [
    {
      term: "Resource",
      value: backup.resource_id ? (
        <Link className="link" href={backupRoutes.resource(backup.resource_id)} translate="no">
          {backup.resource_name}
        </Link>
      ) : (
        <span translate="no">{backup.resource_name} (deleted)</span>
      ),
    },
    { term: "What", value: sourceWords(backup) },
    { term: "Started by", value: triggerWord(backup.trigger) },
    { term: "Started", value: <time {...timeAttrs(backup.started_at ?? backup.created_at)}>{formatDateTime(backup.started_at ?? backup.created_at)}</time> },
    { term: "Took", value: formatMs(backup.duration_ms) },
    { term: "Size", value: backup.plaintext_size ? `${formatSize(backup.stored_size)} stored · ${formatSize(backup.plaintext_size)} before compression` : formatSize(backup.stored_size) },
    ...(snapshot ? [] : [{ term: "Can be opened with", value: keyHolders(backup.key_holders) }]),
    ...(backup.kubernetes?.restore_size ? [{ term: "Restore size", value: backup.kubernetes.restore_size }] : []),
  ]

  return (
    <>
      <PageHeader
        title={`Backup of ${backup.resource_name}`}
        crumb={formatDateTime(backup.created_at)}
        topbarEnd={topbarEnd}
        trail={[
          { label: "Backups", href: backupRoutes.overview },
          ...(backup.resource_id ? [{ label: backup.resource_name, href: backupRoutes.resource(backup.resource_id) }] : []),
        ]}
        status={<Status tone={status.tone} label={status.label} detail={status.detail} />}
        meta={
          <>
            <span>{formatRelative(backup.created_at, now)}</span>
            <span className="hide-narrow">{sourceWords(backup)}</span>
            {backup.kubernetes ? <span className="hide-narrow">Kubernetes · {backup.kubernetes.namespace}</span> : null}
          </>
        }
        actions={
          <>
            {menu.length ? <ActionMenu label="More actions for this backup" items={menu} /> : null}
            {canRestore && restorable ? (
              <Button variant="primary" onClick={() => setRestoring(true)}>
                Restore…
              </Button>
            ) : null}
          </>
        }
      />
      <div className={styles.page}>
        {backup.pruned_at ? <Notice title={`Removed from every destination ${relativeIn(backup.pruned_at, now)}.`}>The record stays for the history; it can’t be restored.</Notice> : null}
        {backup.error && backup.status !== "partial" ? (
          <Section id="error" title="What went wrong">
            <pre className={styles.error}>{backup.error}</pre>
          </Section>
        ) : null}
        <div className={styles.split}>
          <div className={styles.page}>
            {snapshot ? (
              <Section id="snapshot" title="Snapshot">
                <p className={styles.muted}>{SNAPSHOT_NOTE}</p>
              </Section>
            ) : (
              <>
                <Section id="copies" title="Copies" description={`${backup.copies.filter((copy) => copy.status === "stored").length} of ${backup.copies.length} stored`}>
                  <DataTable<BackupCopy>
                    label="Copies"
                    dense
                    rows={backup.copies}
                    rowKey={(row) => row.destination_id}
                    empty="Not written anywhere yet."
                    columns={[
                      { key: "destination", header: "Destination", cell: (row) => <StackedCell primary={row.destination_name ?? "Deleted destination"} secondary={row.destination_kind ? kindLabel(row.destination_kind) : undefined} /> },
                      {
                        key: "status",
                        header: "Status",
                        cell: (row) => <Status tone={copyTones[row.status as keyof typeof copyTones] ?? "idle"} label={copyWords[row.status as keyof typeof copyWords] ?? row.status} detail={row.status === "failed" && row.error ? row.error : undefined} />,
                      },
                      { key: "size", header: "Size", cell: (row) => (row.stored_bytes ? formatSize(row.stored_bytes) : "—"), align: "end", mono: true },
                    ]}
                  />
                </Section>
                <Section id="restore-test" title="Restore test" description={backup.restore_test_at ? formatRelative(backup.restore_test_at, now) : undefined}>
                  {test ? (
                    <div className={styles.stack}>
                      <Status tone={test.tone} label={test.label} detail={passed ? tablesChecked(backup.restore_test_message) : (backup.restore_test_message ?? undefined)} />
                      {!passed && backup.restore_test_output ? <pre className={styles.output}>{backup.restore_test_output}</pre> : null}
                    </div>
                  ) : (
                    <p className={styles.muted}>Not tested yet. Choose “Test restore” to restore it into a temporary copy and check that it opens.</p>
                  )}
                </Section>
              </>
            )}
            <Section id="restores" title="Restores of this backup" description={restores.length ? String(restores.length) : undefined}>
              <RestoresTable rows={restores} loading={restoresLoading} now={now} empty="Never restored." />
            </Section>
          </div>
          <Section id="details" title="Details">
            <DetailList items={facts} termWidth="8.5rem" />
          </Section>
        </div>
        <FileDetails backup={backup} snapshot={snapshot} />
      </div>
      {restoring ? <RestoreDialog backup={backup} kubernetes={Boolean(backup.kubernetes)} onClose={() => setRestoring(false)} /> : null}
      {deleting ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setDeleting(false))}
          resourceName={backup.resource_name}
          resourceKind="resource"
          actionLabel="Delete backup of"
          consequences={
            snapshot
              ? ["The snapshot is deleted from the cluster.", "The history keeps a record that it existed."]
              : [
                  `It’s removed from ${backup.copies.filter((copy) => copy.status === "stored").length === 1 ? "its destination" : `all ${backup.copies.filter((copy) => copy.status === "stored").length} destinations`}.`,
                  "It can’t be restored afterwards.",
                  "The history keeps a record that it existed.",
                ]
          }
          onConfirm={async () => {
            await api.delete(`/backups/${backup.id}`, undefined, { query: { confirm: backup.resource_name } })
            notify.success("Backup deleted")
            setDeleting(false)
            await invalidate(`/backups/${backup.id}`, "/backups", "/resources", "/orgs")
          }}
        />
      ) : null}
    </>
  )
}

// "SELECT 1 ok, 38 tables" → "38 tables checked"; the raw result is in File details.
function tablesChecked(message: string | null | undefined): string | undefined {
  const tables = /(\d+) tables?/.exec(message ?? "")
  return tables ? `${tables[1]} ${tables[1] === "1" ? "table" : "tables"} checked` : undefined
}

function keyHolders(holders: readonly string[]): string {
  const words = holders.map((holder) => (holder === "org" ? "Organization key" : holder === "recovery" ? "Recovery key" : holder))
  return words.length ? words.join(", ") : "—"
}

// The technical facts last: the stored files with their fingerprints, the backup’s ID and where it sits in Kubernetes.
function FileDetails({ backup, snapshot }: { backup: Backup; snapshot: boolean }) {
  const claim = backup.kubernetes?.claim
  const snapshotName = backup.kubernetes?.snapshot
  return (
    <Disclosure title="File details">
      <DetailList
        termWidth="8.5rem"
        items={[
          { term: "Backup ID", value: <Copyable value={backup.id} label="backup ID" /> },
          ...(claim ? [{ term: "Storage claim", value: <span className={styles.mono}>{claim}</span> }] : []),
          ...(snapshotName ? [{ term: "Snapshot", value: <span className={styles.mono}>{`${snapshotName}${backup.kubernetes?.snapshot_class ? ` (${backup.kubernetes.snapshot_class})` : ""}`}</span> }] : []),
        ]}
      />
      {snapshot ? null : (
        <>
          {backup.restore_test_status === "passed" && (backup.restore_test_message || backup.restore_test_output) ? (
            <div className={styles.stack}>
              <p className={styles.note}>Restore test result</p>
              {backup.restore_test_message ? <pre className={styles.output}>{backup.restore_test_message}</pre> : null}
              {backup.restore_test_output ? <pre className={styles.output}>{backup.restore_test_output}</pre> : null}
            </div>
          ) : null}
          <DataTable<BackupArtifact>
            label="Files"
            dense
            rows={backup.artifacts}
            rowKey={(row) => row.name}
            empty="No files yet."
            columns={[
              { key: "name", header: "File", cell: (row) => <StackedCell primary={<span className="mono">{row.name}</span>} secondary={`${formatSize(row.plaintext_size)} · ${row.content_type}`} /> },
              { key: "stored", header: "Fingerprint (SHA-256) as stored", cell: (row) => <Copyable value={row.stored_sha256} label={`SHA-256 fingerprint of the stored ${row.name}`} display={`${row.stored_sha256.slice(0, 16)}…`} /> },
              { key: "plain", header: "Fingerprint (SHA-256) once opened", cell: (row) => <Copyable value={row.plaintext_sha256} label={`SHA-256 fingerprint of ${row.name} once opened`} display={`${row.plaintext_sha256.slice(0, 16)}…`} />, hideOnNarrow: true },
            ]}
          />
          <p className={styles.note}>The stored fingerprint can be checked without any key. The other one is checked after the file is opened.</p>
        </>
      )}
    </Disclosure>
  )
}

export function RestoresTable({ rows, loading = false, now, empty, showBackup = false }: { rows: readonly Restore[]; loading?: boolean; now?: number; empty: string; showBackup?: boolean }) {
  return (
    <DataTable<Restore>
      label="Restores"
      dense
      rows={rows}
      rowKey={(row) => row.id}
      loading={loading}
      empty={empty}
      rowHref={showBackup ? (row) => backupRoutes.backup(row.backup_id) : undefined}
      columns={[
        { key: "when", header: "When", cell: (row) => <time dateTime={row.created_at} title={formatDateTime(row.created_at)}>{formatRelative(row.created_at, now)}</time> },
        {
          key: "target",
          header: "Into",
          cell: (row) =>
            row.target_resource_id && !showBackup ? (
              <StackedCell primary={<Link className="link" href={resourceHref(row.target_resource_id) as Route} translate="no">{row.target_resource_name}</Link>} secondary={restoreModeWords[row.mode]} />
            ) : (
              <StackedCell primary={<span translate="no">{row.target_resource_name}</span>} secondary={restoreModeWords[row.mode]} />
            ),
        },
        {
          key: "status",
          header: "Status",
          cell: (row) => {
            const status = restoreStatus(row.status)
            const detail = row.recovery ? `Recovering: ${row.recovery}` : row.status === "failed" && row.error ? row.error.split("\n")[0] : undefined
            return <Status tone={row.recovery ? "warning" : status.tone} label={status.label} detail={detail} />
          },
        },
        { key: "safety", header: "Safety backup", cell: (row) => (row.safety_backup_id ? <Link className="link" href={backupRoutes.backup(row.safety_backup_id)}>Open</Link> : <span className={styles.faint}>—</span>), hideOnNarrow: true },
      ]}
    />
  )
}
