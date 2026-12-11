"use client"

// The Phase 7 backup screens rendered from their real components with sample data, for review and
// screenshots of populated states (the e2e server has no agent, so it never stores a backup).
import { Archive, Plus } from "lucide-react"
import { useMemo, useState } from "react"
import { Button } from "@/components/ui/button"
import { PageHeader } from "@/components/ui/page-header"
import { ResourceTabs } from "@/components/ui/resource-tabs"
import { Section } from "@/components/ui/section"
import { Status } from "@/components/ui/status"
import type { AuditEvent, Resource, Server } from "@/lib/api/types"
import { useNow } from "@/lib/data"
import { BackupDetailView, RestoresTable } from "@/features/backups/backup-detail"
import { DestinationsTable } from "@/features/backups/destinations"
import { backupsTabs } from "@/features/backups/frame"
import { BackupsTable } from "@/features/backups/history"
import { backupRoutes, selfStatusLine, type Backup, type Destination, type Policy, type Restore, type SelfBackupRun, type SelfBackupSettings } from "@/features/backups/model"
import { BackupsOverviewView } from "@/features/backups/overview"
import { SchedulesSection } from "@/features/backups/schedules"
import { SelfBackupView } from "@/features/backups/self-backup"
import styles from "@/features/backups/backups.module.css"
import { SampleTag } from "../sample-tag"

export const backupSampleRoutes = {
  overview: "/_gallery/screens/backups-sample",
  detail: "/_gallery/screens/backup-sample",
  resource: "/_gallery/screens/resource-backups-sample",
  kubeify: "/_gallery/screens/self-backup-sample",
}

const ORG = "0193b3f2-0000-7000-8000-000000000001"
const PROJECT = "0193b3f2-0000-7000-8000-000000000002"
const ENV = "0193b3f2-0000-7000-8000-000000000003"
const PG = "0193b3f2-0000-7000-8000-0000000000a1"
const UPLOADS = "0193b3f2-0000-7000-8000-0000000000a2"
const REDIS = "0193b3f2-0000-7000-8000-0000000000a3"
const R2 = "0193b3f2-0000-7000-8000-0000000000d1"
const SFTP = "0193b3f2-0000-7000-8000-0000000000d2"
const LOCAL = "0193b3f2-0000-7000-8000-0000000000d3"
const SERVER = "0193b3f2-0000-7000-8000-000000000005"
const POLICY = "0193b3f2-0000-7000-8000-0000000000e1"
const MIN = 60_000
const HOUR = 60 * MIN
const DAY = 24 * HOUR
const cfg = (value: Record<string, unknown>) => value as Destination["config"]
const sha = (seed: string) => Array.from({ length: 64 }, (_, index) => "0123456789abcdef"[(seed.charCodeAt(index % seed.length) * (index + 7)) % 16]).join("")

function samples(now: number) {
  const iso = (ago: number) => new Date(now - ago).toISOString()
  const destinations: Destination[] = [
    { id: R2, org_id: ORG, name: "offsite-r2", kind: "s3", server_id: null, config: cfg({ endpoint: "https://8f2c.r2.cloudflarestorage.com", region: "auto", bucket: "larchwood-backups", prefix: "kubeify", path_style: false, access_key_id: "AKIA…", secret_access_key_set: true }), last_test_at: iso(3 * HOUR), last_test_ok: true, last_test_message: "Wrote, read back and deleted a probe in 312 ms.", usage: { policies: 3, stored_backups: 42, schedules: [{ id: POLICY, name: "nightly", resource_id: PG, resource_name: "postgres" }], self_backups: false }, created_at: iso(40 * DAY), updated_at: iso(3 * HOUR) },
    { id: SFTP, org_id: ORG, name: "nas-sftp", kind: "sftp", server_id: null, config: cfg({ host: "nas.larchwood.example", port: 22, username: "kubeify", path: "/volume1/backups", host_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK0", password_set: true, private_key_set: false }), last_test_at: iso(2 * HOUR), last_test_ok: false, last_test_message: "connection timed out after 10 s", usage: { policies: 1, stored_backups: 9, schedules: [{ id: POLICY, name: "nightly", resource_id: PG, resource_name: "postgres" }], self_backups: false }, created_at: iso(20 * DAY), updated_at: iso(2 * HOUR) },
    { id: LOCAL, org_id: ORG, name: "ams-1-disk", kind: "local", server_id: SERVER, config: cfg({ path: "/srv/kubeify-backups" }), last_test_at: null, last_test_ok: null, last_test_message: null, usage: { policies: 0, stored_backups: 0, schedules: [], self_backups: false }, created_at: iso(2 * DAY), updated_at: iso(2 * DAY) },
  ]
  const copy = (id: string, status: string, bytes: number, error = "") => ({ destination_id: id, destination_name: destinations.find((item) => item.id === id)?.name ?? null, destination_kind: destinations.find((item) => item.id === id)?.kind ?? null, status, stored_bytes: bytes, error })
  const base = (over: Partial<Backup> & Pick<Backup, "id" | "resource_name" | "created_at">): Backup => ({
    org_id: ORG,
    project_id: PROJECT,
    environment_id: ENV,
    resource_id: PG,
    trigger: "schedule",
    source: "database",
    engine: "postgres",
    method: "archive",
    status: "succeeded",
    artifacts: [],
    key_holders: ["org", "recovery"],
    copies: [copy(R2, "stored", 48_200_000), copy(SFTP, "stored", 48_200_000)],
    stored_size: 48_200_000,
    plaintext_size: 312_000_000,
    duration_ms: 41_000,
    policy_id: POLICY,
    restore_test_status: "passed",
    restore_test_at: over.created_at,
    restore_test_message: "SELECT 1 ok, 38 tables",
    kubernetes: null,
    ...over,
  })
  const backups: Backup[] = [
    base({ id: "b-001", resource_name: "postgres", created_at: iso(2 * HOUR), status: "partial", copies: [copy(R2, "stored", 48_400_000), copy(SFTP, "failed", 0, "sftp: connection timed out after 10 s")], restore_test_status: null }),
    base({ id: "b-002", resource_name: "uploads", resource_id: UPLOADS, source: "volume", engine: null, volume: "uploads", created_at: iso(3 * HOUR), stored_size: 1_820_000_000, plaintext_size: 2_400_000_000, duration_ms: 212_000, restore_test_status: null, copies: [copy(R2, "stored", 1_820_000_000)] }),
    base({ id: "b-003", resource_name: "redis", resource_id: REDIS, engine: "redis", created_at: iso(5 * HOUR), status: "failed", copies: [copy(R2, "failed", 0, "dump: redis-cli exited 1")], error: "dump failed: redis-cli --rdb exited with status 1 (NOAUTH Authentication required)", stored_size: null, plaintext_size: null, restore_test_status: null }),
    base({ id: "b-004", resource_name: "postgres", created_at: iso(DAY + 2 * HOUR) }),
    base({ id: "b-005", resource_name: "uploads", resource_id: UPLOADS, source: "volume", engine: null, volume: "uploads", created_at: iso(DAY + 3 * HOUR), stored_size: 1_790_000_000, duration_ms: 205_000, restore_test_status: null, copies: [copy(R2, "stored", 1_790_000_000)] }),
    base({ id: "b-006", resource_name: "postgres", trigger: "manual", policy_id: null, created_at: iso(DAY + 9 * HOUR), restore_test_status: "failed", restore_test_message: "pg_restore: error: could not execute query" }),
    base({ id: "b-007", resource_name: "postgres", created_at: iso(2 * DAY + 2 * HOUR) }),
    base({ id: "b-008", resource_name: "redis", resource_id: REDIS, engine: "redis", created_at: iso(DAY + 5 * HOUR), stored_size: 2_100_000, plaintext_size: 9_800_000, duration_ms: 3_000, copies: [copy(R2, "stored", 2_100_000)] }),
  ]
  const detail: Backup = base({
    id: "0193b3f2-0000-7000-8000-0000000000b4",
    resource_name: "postgres",
    created_at: iso(DAY + 2 * HOUR),
    started_at: iso(DAY + 2 * HOUR),
    finished_at: iso(DAY + 2 * HOUR - 41_000),
    server_id: SERVER,
    artifacts: [{ name: "postgres.dump", content_type: "application/vnd.postgresql.custom", plaintext_size: 312_000_000, plaintext_sha256: sha("plain-postgres"), stored_size: 48_200_000, stored_sha256: sha("stored-postgres") }],
    restore_test_output: "pg_restore: restored 38 tables\nSELECT 1 → 1\nSELECT count(*) FROM information_schema.tables WHERE table_schema = 'public' → 38",
  })
  const restores: Restore[] = [
    { id: "r-1", backup_id: detail.id, target_resource_id: "0193b3f2-0000-7000-8000-0000000000c1", target_resource_name: "postgres-staging", mode: "other", status: "succeeded", steps: [{ key: "prepare", title: "Prepare the target", state: "succeeded" }, { key: "safety_backup", title: "Safety backup of the target", state: "succeeded" }, { key: "restore", title: "Verify the backup and restore it", state: "succeeded" }], created_at: iso(20 * HOUR), finished_at: iso(20 * HOUR - 90_000), safety_backup_id: "b-safety" },
  ]
  const policies: Policy[] = [
    { id: POLICY, resource_id: PG, resource_name: "postgres", name: "nightly", source: "database", method: "archive", schedule: "0 3 * * *", timezone: "Europe/Amsterdam", enabled: true, retention: { keep_last: 7, keep_daily: 7, keep_weekly: 4, keep_monthly: 6 }, restore_test: true, missed_after_seconds: 3600, destination_ids: [R2, SFTP], created_at: iso(40 * DAY), next_run_at: iso(-14 * HOUR), last_backup: { id: "b-001", status: "partial", trigger: "schedule", created_at: iso(2 * HOUR), stored_size: 48_400_000 } },
    { id: "p-2", resource_id: PG, resource_name: "postgres", name: "hourly-volume", source: "volume", volume: "data", method: "archive", schedule: "0 * * * *", timezone: "UTC", enabled: false, retention: { keep_last: 24, keep_daily: 0, keep_weekly: 0, keep_monthly: 0 }, restore_test: false, missed_after_seconds: 600, destination_ids: [R2], created_at: iso(10 * DAY), next_run_at: null, last_backup: null },
  ]
  const missed: AuditEvent[] = [
    { id: "m-1", occurred_at: iso(30 * HOUR), action: "backup.missed", actor: { kind: "system", label: "Kubeify" }, target: { type: "resource", id: UPLOADS, label: "uploads" }, metadata: { policy: "nightly", missed: 1, reason: "the previous backup was still running" } } as unknown as AuditEvent,
  ]
  const settings: SelfBackupSettings = {
    installation_id: "0193b3f2-0000-7000-8000-00000000f001",
    enabled: true,
    schedule: "0 3 * * *",
    timezone: "UTC",
    retention: { keep_last: 7, keep_daily: 7, keep_weekly: 4, keep_monthly: 6 },
    destination_ids: [R2, SFTP],
    recovery_key: { set: false, key_id: null, public_key: null, set_at: null, manifest_verify_key: null },
    next_run_at: iso(-9 * HOUR),
    last_success_at: iso(DAY + 3 * HOUR),
    last_failure_at: iso(3 * HOUR),
    running: null,
    install_settings_recorded_at: iso(40 * DAY),
    problems: [{ code: "no_recovery_key", message: "no recovery key is set: run `kubeify backup recovery-key export` on the control-plane host first (self-backups are only useful with it)" }],
    updated_at: iso(DAY),
  }
  const runs: SelfBackupRun[] = [
    { id: "0193b3f2-0000-7000-8000-00000000f101", status: "failed", trigger: "schedule", kubeify_version: "0.7.0", schema_version: 20261231120000, recovery_key_id: "rk-3f9a1c2e4b6d8f00", plaintext_size: 0, stored_size: 0, destinations: [], error: "refused: no recovery key is set", missed_count: 0, created_at: iso(3 * HOUR), scheduled_for: iso(3 * HOUR), verified: false, stored_copies: 0, counts_for_update: false },
    { id: "0193b3f2-0000-7000-8000-00000000f102", status: "partial", trigger: "schedule", kubeify_version: "0.7.0", schema_version: 20261231120000, recovery_key_id: "rk-3f9a1c2e4b6d8f00", plaintext_size: 84_000_000, stored_size: 21_400_000, destinations: [{ id: R2, ok: true, stored_bytes: 21_400_000 }, { id: SFTP, ok: false, error: "connection timed out after 10 s", stored_bytes: 0 }], error: "", missed_count: 0, created_at: iso(DAY + 3 * HOUR), finished_at: iso(DAY + 3 * HOUR - 52_000), verified: true, stored_copies: 1, counts_for_update: false },
    { id: "0193b3f2-0000-7000-8000-00000000f103", status: "succeeded", trigger: "cli", kubeify_version: "0.6.2", schema_version: 20261230090000, recovery_key_id: "rk-3f9a1c2e4b6d8f00", plaintext_size: 81_000_000, stored_size: 20_900_000, destinations: [{ id: R2, ok: true, stored_bytes: 20_900_000 }, { id: SFTP, ok: true, stored_bytes: 20_900_000 }], error: "", missed_count: 0, created_at: iso(3 * DAY), restored_at: null, verified: true, stored_copies: 2, counts_for_update: true },
    { id: "0193b3f2-0000-7000-8000-00000000f105", status: "succeeded", trigger: "schedule", kubeify_version: "0.6.1", schema_version: 20261230090000, recovery_key_id: "rk-3f9a1c2e4b6d8f00", plaintext_size: 80_000_000, stored_size: 20_700_000, destinations: [{ id: R2, ok: true, stored_bytes: 20_700_000 }], error: "", missed_count: 0, created_at: iso(4 * DAY), verified: false, stored_copies: 1, counts_for_update: false },
    { id: "0193b3f2-0000-7000-8000-00000000f104", status: "missed", trigger: "schedule", kubeify_version: "0.6.2", schema_version: 20261230090000, recovery_key_id: "", plaintext_size: 0, stored_size: 0, destinations: [], error: "the control plane was down", missed_count: 2, created_at: iso(5 * DAY), verified: false, stored_copies: 0, counts_for_update: false },
  ]
  const resource = { id: PG, org_id: ORG, project_id: PROJECT, environment_id: ENV, kind: "database", slug: "postgres", name: "postgres", spec: { volumes: [] } } as unknown as Resource
  const servers = [{ id: SERVER, name: "ams-1" }] as unknown as Server[]
  return { destinations, backups, detail, restores, policies, missed, settings, runs, resource, servers }
}

// The recent backups, for other samples (the Overview).
export function sampleBackupList(now: number): Backup[] {
  return samples(now).backups
}

function useSamples() {
  const now = useNow(60_000)
  return { now: now || undefined, data: useMemo(() => samples(now || Date.UTC(2026, 11, 3, 12)), [now]) }
}

function Frame({ tab, status, actions, children }: { tab: string; status?: React.ReactNode; actions?: React.ReactNode; children: React.ReactNode }) {
  return (
    <>
      <PageHeader title="Backups" status={status} actions={actions} topbarEnd={<SampleTag />} />
      <ResourceTabs label="Backups" tabs={backupsTabs(true)} value={tab}>
        {(current) => (current === tab ? children : null)}
      </ResourceTabs>
    </>
  )
}

export function BackupsOverviewSample() {
  const { now, data } = useSamples()
  return (
    <Frame tab="overview" actions={<Button variant="primary">Create schedule</Button>}>
      <BackupsOverviewView
        backups={data.backups}
        destinations={data.destinations}
        missed={data.missed}
        now={now}
        history={
          <Section id="history" title="History">
            <BackupsTable label="Backup history" rows={data.backups} now={now} showResource />
          </Section>
        }
      />
    </Frame>
  )
}

export function BackupDetailSample() {
  const { now, data } = useSamples()
  return <BackupDetailView backup={data.detail} restores={data.restores} canRestore canTest canDelete now={now} topbarEnd={<SampleTag />} />
}

export function ResourceBackupsSample() {
  const { now, data } = useSamples()
  const [creating, setCreating] = useState(false)
  return (
    <>
      <PageHeader
        title="postgres"
        crumb="Backups"
        trail={[{ label: "Backups", href: backupRoutes.overview }]}
        status={<Status tone="warning" label="Partly stored 2 hours ago" />}
        meta={<span>Database</span>}
        topbarEnd={<SampleTag />}
        actions={
          <Button variant="primary">
            <Archive aria-hidden="true" />
            Back up now
          </Button>
        }
      />
      <div className={styles.page}>
        <SchedulesSection resource={data.resource} policies={data.policies} loading={false} destinations={data.destinations} kubernetes={false} canManage canRun now={now} creating={creating} onCreatingChange={setCreating} />
        <Section id="history" title="Backups" description="Newest first. Pick one to restore it.">
          <BackupsTable label="Backups of postgres" rows={data.backups.filter((item) => item.resource_id === PG)} now={now} policyName={(id) => data.policies.find((policy) => policy.id === id)?.name} />
        </Section>
        <Section id="restores" title="Restores into this resource">
          <RestoresTable rows={[]} now={now} empty="Nothing restored into it yet." showBackup />
        </Section>
      </div>
    </>
  )
}

export function SelfBackupSample() {
  const { now, data } = useSamples()
  const line = selfStatusLine(data.settings, now)
  return (
    <Frame
      tab="kubeify"
      status={<Status tone={line.tone} label={line.label} />}
      actions={
        <Button variant="primary" disabled focusableWhenDisabled>
          <Archive aria-hidden="true" />
          Back up now
        </Button>
      }
    >
      <SelfBackupView
        settings={data.settings}
        runs={data.runs}
        destinations={data.destinations}
        now={now}
        destinationsSection={
          <Section id="instance-destinations" title="Destinations for Kubeify’s backups" actions={<Button size="sm"><Plus aria-hidden="true" />Add destination</Button>}>
            <DestinationsTable rows={data.destinations.slice(0, 2)} loading={false} servers={data.servers} canManage instanceAdmin scope={{ kind: "instance" }} />
          </Section>
        }
      />
    </Frame>
  )
}
