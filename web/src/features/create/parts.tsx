import { Check, ChevronRight, CircleAlert, CornerDownLeft, LoaderCircle } from "lucide-react"
import { Children, isValidElement, useMemo, useState, useSyncExternalStore, type ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { CodeEditor, FieldRow, FieldStack, FormField, SelectInput, TextInput } from "@/components/ui/forms"
import { wordsFrom } from "@/features/activity/actions"
import { RefusalNotice } from "@/features/deploy-controls/trigger"
import { isBuildServer } from "@/features/servers/model"
import type { Builder, Environment, Server } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { plural } from "@/lib/format"
import { linkTo } from "@/lib/links"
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

// The form's head: its name in a normal cell, then (a row of cells) where it comes from and goes to.
// With nothing else to say about where it comes from, the Environment cell shares the Name's row.
export function StepHead({ name, onName, nameError, placeholder, children }: { name: string; onName: (value: string) => void; nameError?: string; placeholder: string; children?: ReactNode }) {
  const cells = Children.toArray(children)
  const environment = cells.filter((cell) => isValidElement(cell) && cell.type === EnvironmentSelect)
  const others = cells.filter((cell) => !environment.includes(cell))
  const nameCell = (
    <FormField label="Name" error={nameError}>
      <TextInput value={name} onValueChange={(value: string) => onName(value)} placeholder={placeholder} spellCheck={false} autoCapitalize="off" name="resource-name" data-add-autofocus="name" />
    </FormField>
  )
  return others.length === 0 ? (
    <FieldRow>
      {nameCell}
      {environment}
    </FieldRow>
  ) : (
    <FieldStack>
      {nameCell}
      <FieldRow>
        {others}
        {environment}
      </FieldRow>
    </FieldStack>
  )
}

export function EnvironmentSelect({ environments, current, onSelect }: { environments: readonly Environment[]; current: Environment; onSelect: (slug: string) => void }) {
  return (
    <FormField label="Environment">
      <SelectInput
        value={current.slug}
        onValueChange={(next) => next && next !== current.slug && onSelect(next)}
        options={environments.map((env) => ({ value: env.slug, label: env.protected ? `${env.name} (protected)` : env.name }))}
      />
    </FormField>
  )
}

// "Build settings" folded: "Automatic · folder web" (the folder is the one thing in it people copy).
export function BuildSummary({ root, builder }: { root: string; builder: Builder }) {
  const folder = root.trim().replace(/^\/+|\/+$/g, "")
  return (
    <>
      {builder === "auto" ? "Automatic" : builderLabel[builder]}
      {folder ? (
        <>
          {" · folder "}
          <span className="mono">{folder}</span>
        </>
      ) : null}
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
    <Fold title="Variables" summary={!canWrite ? "Your role can’t set them" : count ? `${plural(count, "variable")}` : "None"} defaultOpen={open} key={open ? "open" : "closed"}>
      {canWrite ? (
        <FormField label="One per line, as NAME=value" description={hint ?? <>To use another resource’s value, write <span className="mono">{"${{ postgres.DATABASE_URL }}"}</span>. It’s filled in when the app deploys.</>}>
          <CodeEditor value={value} onChange={(event) => onChange(event.target.value)} spellCheck={false} name="variables" rows={4} placeholder={"DATABASE_URL=${{ postgres.DATABASE_URL }}\nLOG_LEVEL=info"} />
        </FormField>
      ) : (
        <p className={styles.note}>Your role can’t set variables here. Ask an organization admin to add them later, under Settings → Variables.</p>
      )}
    </Fold>
  )
}

export function ServerFold({ value, onChange, error }: { value: string; onChange: (value: string) => void; error?: string }) {
  const servers = useApi<Server[]>("/servers")
  const list = (servers.data ?? []).filter((server) => !server.removed_at)
  const chosen = list.find((server) => server.id === value)
  return (
    <Fold title="Server" summary={chosen ? chosen.name : "Chosen automatically"} defaultOpen={Boolean(error)}>
      <FormField
        label="Runs on"
        description={`The app and its copies run on one server. It also builds there, unless you have a build server.${list.some(isBuildServer) ? " Build servers only build." : ""}`}
        error={error}
      >
        <SelectInput
          value={value}
          onValueChange={(next) => onChange(next ?? "auto")}
          options={[
            { value: "auto", label: "Automatic: the server with the most free memory" },
            ...list.map((server) =>
              isBuildServer(server)
                ? { value: server.id, label: `${server.name} (build server, only builds)`, disabled: true }
                : { value: server.id, label: `${server.name}${server.status === "online" ? "" : ` (${server.status})`}` },
            ),
          ]}
        />
      </FormField>
    </Fold>
  )
}

// What the server's field paths mean to the person filling the form (anything else: the last word of the path).
const fieldNames: Record<string, string> = {
  name: "Name",
  slug: "Short name",
  context: "Folder to build from",
  url: "Repository URL",
  ref: "Branch",
  dockerfile: "Dockerfile",
  builder: "Build with",
  build_command: "Build command",
  start_command: "Start command",
  image: "Image",
  container_port: "Port",
  server_id: "Server",
  path: "Path in the repository",
  inline: "Compose file",
}

function fieldName(path: string): string {
  const last = path.split("/").filter(Boolean).pop() ?? path
  return fieldNames[last] ?? wordsFrom(last)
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
  // What it will do, when it can: one short line.
  summary: ReactNode
}

// "More options": the full form, with what was entered. Everything goes over in one handoff in this tab's session
// storage under a key of its own (`?prefill=<id>`), written as soon as the link is pressed. A new tab (Ctrl/⌘-click,
// a middle click, the context menu) has its own session storage, so the form there starts from the environment only.
export interface MoreOptions {
  projectId: string
  environment: string
  stash: Record<string, string>
  // What won't carry over, said next to the link.
  note?: string | null
}

const STASH_TTL_MS = 60 * 60 * 1000

function MoreLink({ more }: { more: MoreOptions }) {
  const [id] = useState(() => crypto.randomUUID())
  const link = linkTo({ to: "/projects/$projectId/new", params: { projectId: more.projectId }, search: { environment: more.environment, prefill: id } })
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
        {...link}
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
  const fieldErrors = flow.phase === "failed" && flow.failed === "create" ? Object.entries(flow.fieldErrors) : []
  return (
    <footer className={styles.foot} data-toast-clear="">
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
                  {flow.refusedVariables !== null ? "Correct the variables above, then choose Resume. Nothing is created twice." : "Resume continues from that step. Nothing is created twice."}
                </>
              ) : (
                <>
                  <strong>Couldn’t create it.</strong> {fieldErrors.length ? "These fields need fixing:" : flow.error}
                </>
              )}
            </p>
            {fieldErrors.length ? (
              <ul className={styles.fieldErrors} aria-label="Fields the server refused">
                {fieldErrors.map(([field, message]) => (
                  <li key={field}>
                    <strong>{fieldName(field)}:</strong> {message}
                  </li>
                ))}
              </ul>
            ) : null}
          </div>
        </div>
      ) : null}
      <div className={styles.footRow}>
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
        <Button type="submit" variant="primary" disabled={disabled} pending={running} aria-keyshortcuts={disabled ? undefined : "Control+Enter Meta+Enter"} aria-describedby="add-foot-note" data-add-submit="" className={styles.submit}>
          {label}
          {disabled ? null : (
            <kbd aria-hidden="true" className={styles.submitKbd}>
              {mod === "⌘" ? "⌘" : "Ctrl+"}
              <CornerDownLeft />
            </kbd>
          )}
        </Button>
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
