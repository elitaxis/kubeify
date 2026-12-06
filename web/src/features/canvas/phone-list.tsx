"use client"

import { ChevronRight, Plus } from "lucide-react"
import Link from "next/link"
import { buttonClass } from "@/components/ui/button-class"
import { StatusDot, type Tone } from "@/components/ui/status"
import { ActivityPreview } from "@/features/activity/project-activity"
import { ProjectRequests } from "@/features/deploy-controls/requests"
import { newResourceHref } from "@/features/projects/project-overview"
import type { Environment, Project } from "@/lib/api/types"
import type { CanvasNode } from "./model"
import { kindIcon, StageBar, useDeployProgress } from "./tile"
import styles from "./canvas.module.css"

function Row({ node, onOpen }: { node: CanvasNode; onOpen: (id: string) => void }) {
  const progress = useDeployProgress(node)
  const Icon = kindIcon[node.kind]
  return (
    <li>
      <button type="button" className={styles.phoneRow} data-node-id={node.id} onClick={() => onOpen(node.id)}>
        <span className={styles.tileIcon} aria-hidden="true">
          <Icon />
        </span>
        <span className={styles.phoneRowText}>
          <span className={styles.phoneRowName}>
            <span translate="no">{node.name}</span>
            <span className="visually-hidden">, {node.kindLabel},</span>
            <span className="mono">{node.meta}</span>
          </span>
          <span className={styles.phoneRowStatus}>
            <StatusDot tone={node.tone} />
            {node.status}
          </span>
          {node.pending ? <span className={styles.tableWaiting}>Deploy waiting for approval</span> : null}
          {progress ? <StageBar progress={progress} /> : null}
        </span>
        <ChevronRight aria-hidden="true" className={styles.phoneChevron} />
      </button>
    </li>
  )
}

export function PhoneRows({ label, nodes, onOpen }: { label: string; nodes: readonly CanvasNode[]; onOpen: (id: string) => void }) {
  return (
    <ul className={styles.phoneRows} aria-label={label}>
      {nodes.map((node) => (
        <Row key={node.id} node={node} onOpen={onOpen} />
      ))}
    </ul>
  )
}

// Phones: the canvas becomes a list, with anything waiting for approval on top.
export function PhoneList({
  project,
  environment,
  environments,
  nodes,
  summary,
  onOpen,
  canCreate,
}: {
  project: Project
  environment: Environment
  environments: readonly Environment[]
  nodes: readonly CanvasNode[]
  summary: { tone: Tone; status: string }
  onOpen: (id: string) => void
  canCreate: boolean
}) {
  return (
    <div className={styles.phoneList}>
      <div data-phone-approvals="" tabIndex={-1} className={styles.phoneApprovals}>
        <ProjectRequests orgId={project.org_id} projectId={project.id} id="phone-approvals" />
      </div>
      <div className={styles.phoneHead}>
        <h2 tabIndex={-1} data-phone-list-heading="">
          Resources
        </h2>
        <span className={styles.quiet}>{nodes.length}</span>
        <span className={styles.phoneSummary}>
          <StatusDot tone={summary.tone} />
          {summary.status}
        </span>
      </div>
      <PhoneRows label={`Resources in ${environment.name}`} nodes={nodes} onOpen={onOpen} />
      {canCreate ? (
        <Link href={newResourceHref(project.id, environment)} className={`${buttonClass({ variant: "secondary", block: true })} ${styles.phoneNew}`}>
          <Plus aria-hidden="true" />
          New resource
        </Link>
      ) : null}
      <ActivityPreview project={project} environments={environments} id="phone-activity" limit={5} />
    </div>
  )
}
