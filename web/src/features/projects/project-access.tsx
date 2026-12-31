import { useState } from "react"
import { announce } from "@/components/ui/announce"
import { ConfirmDialog } from "@/components/ui/dialog"
import { SwitchField } from "@/components/ui/forms"
import { Link } from "@/components/ui/link"
import { Notice } from "@/components/ui/notice"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { domainsKey, routed } from "@/features/resources/address"
import { resourceLink } from "@/features/resources/pages"
import { accessState, blockerLabel, blockerPlace, mayStillBePublic, projectSwitchNames, unreachable, type PublicAccessBlocker } from "@/features/resources/tailscale"
import { AccessProblemNotice } from "@/features/resources/tailscale-parts"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { DomainList, Environment, ItemList, Project, Resource } from "@/lib/api/types"
import { invalidate, useApiMany, usePolling } from "@/lib/data"
import { plural } from "@/lib/format"
import styles from "./project-access.module.css"

// Everything a project's switch changes elsewhere: its resources' names, exposures and certificates.
const inProject = (key: string) => /^\/(resources|environments|databases)\//.test(key)

// What stands in the way of turning it on, from the refusal (`project_has_public_access`).
function blockersOf(error: unknown): PublicAccessBlocker[] | null {
  if (!(error instanceof ApiError)) return null
  if (error.code !== "project_has_public_access" && error.reason !== "project_has_public_access") return null
  const { blockers } = error.problem
  return Array.isArray(blockers) ? (blockers as PublicAccessBlocker[]) : []
}

// The names of every app in the project, preview environments included: what the switch is about to change.
function useProjectNames(environments: readonly Environment[], enabled: boolean) {
  const lists = useApiMany<ItemList<Resource>>(enabled ? environments.map((environment) => `/environments/${environment.id}/resources`) : [])
  const resources = [...lists.values()].flatMap((list) => list.data?.items ?? []).filter(routed)
  const domains = useApiMany<DomainList>(enabled ? resources.map((resource) => domainsKey(resource.id)) : [])
  const reads = [...lists.values(), ...domains.values()]
  const pending = [...domains].flatMap(([key, list]) => (mayStillBePublic(list.data?.domains ?? []) ? [{ key, domains: list.data?.domains ?? [] }] : []))
  return {
    ...projectSwitchNames([...domains.values()].flatMap((list) => list.data?.domains ?? [])),
    // Names a server may still answer on the internet, and the lists to ask again until it doesn't.
    stillPublic: unreachable(pending.flatMap((item) => item.domains)).filter((group) => accessState(group).mayBePublic),
    pendingKeys: pending.map((item) => item.key),
    error: reads.find((read) => read.error)?.error,
    loading: reads.some((read) => read.loading),
  }
}

function Names({ names, label }: { names: readonly string[]; label: string }) {
  return (
    <ul className={styles.names} aria-label={label}>
      {names.map((name) => (
        <li key={name} className="mono" translate="no">
          {name}
        </li>
      ))}
    </ul>
  )
}

function AskAgain({ path }: { path: string }) {
  usePolling(path, 10_000)
  return null
}

// While the switch is on: the names it hasn't taken off the internet yet.
function StillPublic({ environments }: { environments: readonly Environment[] }) {
  const { stillPublic, pendingKeys } = useProjectNames(environments, true)
  return (
    <>
      {pendingKeys.map((key) => (
        <AskAgain key={key} path={key} />
      ))}
      {stillPublic.map((group) => (
        <AccessProblemNotice key={group.code} group={group} server={undefined} />
      ))}
    </>
  )
}

// The project's "Tailscale only" switch (decision n94). Both ways ask first: on takes its public names off the
// internet, off puts names on it, which is the risky way and lists every one of them.
export function ProjectAccess({ project, environments, canUpdate }: { project: Project; environments: readonly Environment[]; canUpdate: boolean }) {
  const on = project.tailscale_only ?? false
  const [asking, setAsking] = useState<{ id: number; turnOn: boolean } | null>(null)
  const [blockers, setBlockers] = useState<PublicAccessBlocker[] | null>(null)

  const save = async (next: boolean) => {
    try {
      await api.patch(`/projects/${project.id}`, { tailscale_only: next })
    } catch (caught) {
      const found = blockersOf(caught)
      if (!found) throw caught
      // The dialog closes; the page lists them, so they are still there on the way back from the first one.
      setBlockers(found)
      return
    }
    setBlockers(null)
    announce(next ? `${project.name} is Tailscale only` : `${project.name} can be opened from the internet`)
    await invalidate(`/projects/${project.id}`, `/orgs/${project.org_id}/projects`, `/orgs/${project.org_id}/certificates/status`, inProject)
  }

  return (
    <>
      <Section
        id="project-access"
        title="Who can open it"
        layout="aside"
        description={canUpdate ? "For every app in this project, now and later." : "Ask a project maintainer or an organization admin to change this."}
      >
        <div className={styles.access}>
          <SwitchField
            label="Tailscale only"
            description={
              on
                ? "Only devices signed in to your Tailscale network (tailnet) can open its domains, and nothing in it can be opened to the internet."
                : "Off: each domain is public or Tailscale only by its own setting. Turn it on to keep the whole project on your Tailscale network (tailnet)."
            }
            checked={on}
            disabled={!canUpdate}
            onCheckedChange={(checked: boolean) => {
              // The names as they are now, not as some page read them earlier.
              void invalidate((key) => /^\/environments\/[^/]+\/resources$/.test(key) || /^\/resources\/[^/]+\/domains$/.test(key))
              setBlockers(null)
              setAsking((last) => ({ id: (last?.id ?? 0) + 1, turnOn: checked }))
            }}
          />
          {on ? <StillPublic environments={environments} /> : null}
          {blockers ? (
            <Notice live tone="warning" title={blockers.length === 1 ? "One thing here is open to the internet another way" : "Some things here are open to the internet another way"}>
              Turn {blockers.length === 1 ? "it" : "them"} off first, then turn on Tailscale only.
            </Notice>
          ) : null}
          {blockers?.length ? (
            <ul className={styles.blockers} aria-label="Turn off first">
              {blockers.map((blocker) => {
                const { tab, hash } = blockerPlace(blocker.kind)
                return (
                  <li key={`${blocker.resource_id}-${blocker.kind}-${blocker.detail}`}>
                    <Link className="link" {...resourceLink(blocker.resource_id, tab, hash)} translate="no">
                      {blocker.resource_name}
                    </Link>
                    <span>{blockerLabel(blocker)}</span>
                  </li>
                )
              })}
            </ul>
          ) : null}
        </div>
      </Section>
      {asking ? (
        <SwitchConfirm
          key={asking.id}
          project={project}
          environments={environments}
          turnOn={asking.turnOn}
          // Only its own question: the switch may have been pressed again while this one was closing.
          onClosed={() => setAsking((current) => (current === asking ? null : current))}
          onConfirm={() => save(asking.turnOn)}
        />
      ) : null}
    </>
  )
}

function SwitchConfirm({ project, environments, turnOn, onClosed, onConfirm }: { project: Project; environments: readonly Environment[]; turnOn: boolean; onClosed: () => void; onConfirm: () => Promise<void> }) {
  const [open, setOpen] = useState(true)
  const names = useProjectNames(environments, true)
  const list = turnOn ? names.publicNow : names.becomePublic
  const known = !names.loading && !names.error
  const affected = names.loading ? (
    <SkeletonLines lines={3} label="Reading this project’s domains…" />
  ) : names.error ? (
    <Notice tone="danger" title="Couldn’t read this project’s domains">
      {errorMessage(names.error)}
      {turnOn ? null : " Close this and try again: Kubeify won’t turn it off without saying which names become public."}
    </Notice>
  ) : list.length > 0 ? (
    <Names names={list} label={turnOn ? "No longer on the internet" : "Becomes public"} />
  ) : null
  return (
    <ConfirmDialog
      open={open}
      // The dialog leaves the page once it has closed, so the switch gets the focus back.
      onOpenChange={(next) => {
        setOpen(next)
        if (!next) window.setTimeout(onClosed, 300)
      }}
      title={turnOn ? `Make ${project.name} Tailscale only?` : `Open ${project.name} to the internet?`}
      description={
        !known
          ? turnOn
            ? "Its domains will open only from devices on your Tailscale network."
            : "Its domains can be opened from the internet again."
          : turnOn
            ? list.length
              ? `${list.length === 1 ? "This name opens" : `These ${list.length} names open`} only from devices on your Tailscale network once every server has confirmed it, usually within seconds. A server that is offline may go on answering ${list.length === 1 ? "it" : "them"} on the internet until it’s back; this page says so.`
              : "No name in it is public now. Domains added later will open only from devices on your Tailscale network."
            : list.length
              ? `Once their servers have confirmed it, usually within seconds, anyone on the internet can open ${list.length === 1 ? "this name" : `these ${list.length} names`}.`
              : "No name becomes public now. New domains can be public again."
      }
      confirmLabel={turnOn ? "Turn on Tailscale only" : list.length ? `Make ${plural(list.length, "name")} public` : "Turn off Tailscale only"}
      tone={turnOn ? "default" : "danger"}
      confirmDisabled={turnOn ? names.loading : !known}
      onConfirm={onConfirm}
    >
      {affected}
      <ul className={styles.changes}>
        {turnOn ? (
          <>
            <li>DNS records must point at the servers’ Tailscale addresses. Kubeify changes the ones it keeps at Cloudflare; change the others yourself.</li>
            <li>HTTPS needs a DNS provider or your own certificate.</li>
            <li>Published ports, public databases, customer domains and the server’s network can’t be used while it’s on.</li>
          </>
        ) : (
          <>
            {names.kept.length ? <li>{names.kept.length === 1 ? `${names.kept[0]} stays` : `${names.kept.length} names stay`} Tailscale only by {names.kept.length === 1 ? "its" : "their"} own setting.</li> : null}
            <li>DNS records must point at the servers’ public addresses again. Kubeify changes the ones it keeps at Cloudflare.</li>
            <li>Ports, databases and customer domains can be opened to the internet again.</li>
          </>
        )}
      </ul>
    </ConfirmDialog>
  )
}
