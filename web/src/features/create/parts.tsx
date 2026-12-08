"use client"

import { Check, ChevronRight, CircleAlert, CornerDownLeft, LoaderCircle, Plus, RotateCw, type LucideIcon } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useMemo, useState, useSyncExternalStore, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { FormField, SelectInput, TextInput } from "@/components/ui/forms"
import { RefusalNotice } from "@/features/deploy-controls/trigger"
import { isBuildServer } from "@/features/servers/model"
import type { Builder, Environment, Server } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { builderLabel, dotenvNames, PREFILL_KEY } from "./model"
import type { FlowState, StepView } from "./flow"
import styles from "./create.module.css"

const noSubscribe = () => () => {}

// Apple keyboards say ⌘, others Ctrl. Both work everywhere; the hint shows the one on this keyboard.
export function useModKey(): "⌘" | "Ctrl" {
  return useSyncExternalStore(
    noSubscribe,
    () => (/Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent) ? "⌘" : "Ctrl"),
    () => "Ctrl",
  )
}

// The form's head: what it is, its name, and where it comes from and goes to.
export function StepHead({ icon: Icon, name, onName, nameError, placeholder, children }: { icon: LucideIcon; name: string; onName: (value: string) => void; nameError?: string; placeholder: string; children?: ReactNode }) {
  return (
    <div className={styles.head}>
      <span className={styles.headIcon} aria-hidden="true">
        <Icon />
      </span>
      <div className={styles.headMain}>
        <FormField label="Name" error={nameError}>
          <TextInput
            className={styles.nameInput}
            value={name}
            onValueChange={(value: string) => onName(value)}
            placeholder={placeholder}
            spellCheck={false}
            autoCapitalize="off"
            name="resource-name"
            data-add-autofocus="name"
          />
        </FormField>
        {children ? <div className={styles.headLine}>{children}</div> : null}
      </div>
    </div>
  )
}

export function EnvironmentSelect({ environments, current, onSelect }: { environments: readonly Environment[]; current: Environment; onSelect: (slug: string) => void }) {
  return (
    <span className={styles.chip}>
      <SelectInput
        aria-label="Environment"
        value={current.slug}
        onValueChange={(next) => next && next !== current.slug && onSelect(next)}
        options={environments.map((env) => ({ value: env.slug, label: env.protected ? `${env.name} (protected)` : env.name }))}
      />
    </span>
  )
}

// "Build and run" folded: "root / · Auto" (the path is the one thing in it people copy).
export function BuildSummary({ root, builder }: { root: string; builder: Builder }) {
  return (
    <>
      root <span className="mono">{root.trim() || "/"}</span> · {builder === "auto" ? "Auto" : builderLabel[builder]}
    </>
  )
}

// A folded section: its title and a one-line summary of what's inside.
export function Fold({ title, summary, children, defaultOpen = false, id }: { title: string; summary: ReactNode; children: ReactNode; defaultOpen?: boolean; id?: string }) {
  return (
    <details className={styles.fold} open={defaultOpen || undefined} id={id}>
      <summary>
        <ChevronRight aria-hidden="true" className={styles.foldChevron} />
        <span className={styles.foldTitle}>{title}</span>
        <span className={styles.foldSummary}>{summary}</span>
      </summary>
      <div className={styles.foldBody}>{children}</div>
    </details>
  )
}

export function VariablesFold({ value, onChange, canWrite, hint, open = false }: { value: string; onChange: (value: string) => void; canWrite: boolean; hint?: ReactNode; open?: boolean }) {
  const count = useMemo(() => dotenvNames(value).length, [value])
  return (
    <Fold title="Variables" summary={!canWrite ? "Needs env:write" : count ? `${count} to set` : "None yet · paste a .env"} defaultOpen={open} key={open ? "open" : "closed"}>
      {canWrite ? (
        <FormField label="KEY=value, one per line" description={hint ?? <>References like <span className="mono">{"${{ postgres.DATABASE_URL }}"}</span> resolve at deploy time.</>}>
          <textarea className={styles.code} value={value} onChange={(event) => onChange(event.target.value)} spellCheck={false} name="variables" rows={4} placeholder={"DATABASE_URL=${{ postgres.DATABASE_URL }}\nLOG_LEVEL=info"} />
        </FormField>
      ) : (
        <p className={styles.note}>Setting variables needs env:write here, which your role doesn’t include. Add them later in its Environment tab, or ask an admin.</p>
      )}
    </Fold>
  )
}

export function ServerFold({ value, onChange, error }: { value: string; onChange: (value: string) => void; error?: string }) {
  const servers = useApi<Server[]>("/servers")
  const list = (servers.data ?? []).filter((server) => !server.removed_at)
  const chosen = list.find((server) => server.id === value)
  return (
    <Fold title="Server" summary={chosen ? chosen.name : "Automatic, most free memory"} defaultOpen={Boolean(error)}>
      <FormField
        label="Runs on"
        description={`Each resource runs on one server; its replicas share it. It builds there too unless you have a build server.${list.some(isBuildServer) ? " Dedicated build servers run builds only." : ""}`}
        error={error}
      >
        <SelectInput
          value={value}
          onValueChange={(next) => onChange(next ?? "auto")}
          options={[
            { value: "auto", label: "Automatic (most free memory)" },
            ...list.map((server) =>
              isBuildServer(server)
                ? { value: server.id, label: `${server.name} (build server, builds only)`, disabled: true }
                : { value: server.id, label: `${server.name}${server.status === "online" ? "" : ` (${server.status})`}` },
            ),
          ]}
        />
      </FormField>
    </Fold>
  )
}

function StepItem({ step }: { step: StepView }) {
  return (
    <li className={styles.step} data-state={step.state}>
      {step.state === "done" ? <Check aria-hidden="true" /> : step.state === "failed" ? <CircleAlert aria-hidden="true" /> : step.state === "running" ? <LoaderCircle aria-hidden="true" className={styles.spin} /> : null}
      <span>
        {step.state === "done" ? step.label.replace(/^Create /, "Created ").replace(/^Set /, "Set ").replace(/^Start deploy/, "Started deploy") : step.label}
        {step.state === "failed" ? " failed" : step.state === "running" ? "…" : null}
      </span>
      <span className="visually-hidden">{step.state === "waiting" ? ", not started" : step.state === "done" ? ", done" : null}</span>
    </li>
  )
}

export interface FooterAction {
  label: string
  // Why it can't run now; shown beside it.
  blocked: string | null
  // What it will do, when it can.
  summary: ReactNode
  icon?: "deploy" | "create"
}

// "More options": the full form, with what was entered. Everything goes over in one handoff in this tab's session
// storage under a key of its own (`?prefill=<id>`), written as soon as the link is pressed. A new tab (Ctrl/⌘-click,
// a middle click, the context menu) has its own session storage, so the form there starts from the environment only.
export interface MoreOptions {
  href: Route
  stash: Record<string, string>
  // What won't carry over, said next to the link.
  note?: string | null
}

const STASH_TTL_MS = 60 * 60 * 1000

function MoreLink({ more }: { more: MoreOptions }) {
  const [id] = useState(() => crypto.randomUUID())
  const href = `${more.href}&prefill=${id}` as Route
  const write = () => {
    try {
      // Presses that never navigated leave handoffs behind: drop the ones older than an hour.
      const now = Date.now()
      for (let index = sessionStorage.length - 1; index >= 0; index--) {
        const key = sessionStorage.key(index)
        if (!key?.startsWith(`${PREFILL_KEY}:`) || key === `${PREFILL_KEY}:${id}`) continue
        let at = 0
        try {
          at = Number((JSON.parse(sessionStorage.getItem(key) ?? "{}") as { __at?: unknown }).__at) || 0
        } catch {
          at = 0
        }
        if (now - at > STASH_TTL_MS) sessionStorage.removeItem(key)
      }
      sessionStorage.setItem(`${PREFILL_KEY}:${id}`, JSON.stringify({ ...more.stash, __at: now }))
    } catch {
      // Without storage the full form starts from the environment alone.
    }
  }
  return (
    <span className={styles.more}>
      <Link
        href={href}
        className="link"
        onPointerDown={write}
        onKeyDown={write}
        onAuxClick={write}
        onContextMenu={write}
        onClick={write}
      >
        More options
      </Link>
    </span>
  )
}

// The one primary action, its reason or summary, the steps once it runs, and Resume after a later step failed.
// `resumeBlocked` holds Resume back with a reason (the server refused the variables as they are).
export function FlowFooter({ flow, action, more, environment, resumeBlocked = null }: { flow: FlowState; action: FooterAction; more?: MoreOptions; environment: string; resumeBlocked?: string | null }) {
  const mod = useModKey()
  const created = Boolean(flow.bound)
  const resumable = flow.phase === "failed" && created && flow.failed !== null && flow.failed !== "create"
  const failedStep = flow.steps.find((step) => step.key === flow.failed)
  const label = resumable && failedStep ? `Resume: ${failedStep.label.charAt(0).toLowerCase()}${failedStep.label.slice(1)}` : action.label
  const running = flow.phase === "running"
  const blocked = resumable ? resumeBlocked : action.blocked
  const disabled = running || (resumable ? Boolean(resumeBlocked) : created || Boolean(action.blocked))
  const Icon = action.icon === "create" ? Plus : RotateCw
  const fieldErrors = flow.phase === "failed" && flow.failed === "create" ? Object.entries(flow.fieldErrors) : []
  return (
    <footer className={styles.foot}>
      {flow.outcome?.kind === "refused" ? <RefusalNotice refusal={flow.outcome.refusal} environment={environment} /> : null}
      {flow.error && flow.phase === "failed" ? (
        <div className={styles.failure} role="alert">
          <CircleAlert aria-hidden="true" />
          <div>
            <p>
              {created && flow.bound ? (
                <>
                  <strong>
                    {flow.bound.name} was created, but “{failedStep?.label}” failed.
                  </strong>{" "}
                  {flow.error}{" "}
                  {flow.refusedVariables !== null ? "Correct the variables above, then Resume; nothing is created twice." : "Resume picks up from that step; nothing is created twice."}
                </>
              ) : (
                <>
                  <strong>Couldn’t create it.</strong> {fieldErrors.length ? "The server refused these fields:" : flow.error}
                </>
              )}
            </p>
            {fieldErrors.length ? (
              <ul className={styles.fieldErrors} aria-label="Fields the server refused">
                {fieldErrors.map(([field, message]) => (
                  <li key={field}>
                    <code>{field}</code> {message}
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        </div>
      ) : null}
      <div className={styles.footRow}>
        <Button type="submit" variant="primary" disabled={disabled} aria-busy={running || undefined} aria-keyshortcuts={disabled ? undefined : "Control+Enter Meta+Enter"} aria-describedby="add-foot-note" data-add-submit="">
          <Icon aria-hidden="true" />
          {label}
          {disabled ? null : (
            <kbd aria-hidden="true" className={styles.submitKbd}>
              {mod === "⌘" ? "⌘" : "Ctrl+"}
              <CornerDownLeft />
            </kbd>
          )}
        </Button>
        <div id="add-foot-note" className={styles.footNote} aria-live="polite">
          {flow.steps.length > 0 && (running || flow.phase === "failed" || flow.phase === "done") ? (
            <>
              <ol className={styles.steps} aria-label="Steps">
                {flow.steps.map((step) => (
                  <StepItem key={step.key} step={step} />
                ))}
              </ol>
              {resumable && blocked ? <p className={styles.blocked}>{blocked}</p> : null}
            </>
          ) : blocked ? (
            <p className={styles.blocked}>{blocked}</p>
          ) : (
            <p className={styles.summary}>{action.summary}</p>
          )}
        </div>
        {more && !created ? <MoreLink more={more} /> : null}
      </div>
      {more?.note && !created ? <p className={styles.moreNote}>{more.note}</p> : null}
    </footer>
  )
}

// The dashed tile the canvas shows while a form is filled in.
export interface GhostDraft {
  name: string
  kind: "app" | "service" | "database" | "volume"
  meta: string
  services?: string[]
  status: string
}

// Once created, the form's fields are disabled; its scroll area then takes focus itself so it can still be
// scrolled from the keyboard.
export function readOnlyScroll(readOnly: boolean) {
  return readOnly ? { tabIndex: 0, role: "region", "aria-label": "What was entered" } : {}
}
