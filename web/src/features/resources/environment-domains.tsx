"use client"

import type { Route } from "next"
import Link from "next/link"
import { SwitchField } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Environment, EnvironmentRouting } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import styles from "./resources.module.css"

// Generated names for every app of an environment (environment settings → Domains). Off unless someone turns it on:
// apps are private by default and each one is published from its own Domains tab (decision n56).
export function EnvironmentDomains({ environment, canEdit }: { environment: Environment; canEdit: boolean }) {
  const key = `/environments/${environment.id}/routing`
  const routing = useApi<EnvironmentRouting>(key)
  return (
    <Section
      id="generated-domains"
      title="Generated domains"
      layout="aside"
      description="Apps are private by default: only resources in this environment reach them. Each one can get a domain from its Domains tab."
    >
      {routing.error ? (
        <LoadError error={routing.error} onRetry={() => routing.reload()} what="domain settings" />
      ) : (
        <div>
          <SwitchField
            label="Publish every app under a generated name"
            description={
              canEdit
                ? "Every app with a port in this environment, now and later, becomes reachable from the internet. Names stay if you turn this off."
                : "Ask an admin to change this."
            }
            checked={routing.data?.auto_domains ?? false}
            disabled={!canEdit || !routing.data}
            onCheckedChange={async (checked: boolean) => {
              try {
                const next = await api.put<EnvironmentRouting>(key, { auto_domains: checked })
                setCached(key, next)
                notify.success(checked ? "Publishing every app under a generated name" : "New apps stay private", checked ? undefined : { description: "Names already given out stay until removed." })
              } catch (caught) {
                notify.error("Couldn’t save", { description: errorMessage(caught) })
              }
            }}
          />
          <p className={styles.note}>
            Pull request previews always get a generated name. The base is set in <Link href={"/settings/instance/domains" as Route}>Settings → Domains</Link>.
          </p>
        </div>
      )}
    </Section>
  )
}
