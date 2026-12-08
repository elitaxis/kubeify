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

// Generated names for every app of an environment (environment settings → Domains).
export function EnvironmentDomains({ environment, canEdit }: { environment: Environment; canEdit: boolean }) {
  const key = `/environments/${environment.id}/routing`
  const routing = useApi<EnvironmentRouting>(key)
  return (
    <Section
      id="generated-domains"
      title="Generated domains"
      layout="aside"
      description="Every app with a port gets a name under the wildcard base (or an sslip.io-style name, when an admin turned those on). Services get one from their Domains tab."
    >
      {routing.error ? (
        <LoadError error={routing.error} onRetry={() => routing.reload()} what="domain settings" />
      ) : (
        <div>
          <SwitchField
            label="Generate a domain for each app"
            description={canEdit ? "Names appear within seconds and stay when this is turned off. A name removed on a resource’s Domains tab stays removed." : "Changing this needs domain:manage on the environment."}
            checked={routing.data?.auto_domains ?? false}
            disabled={!canEdit || !routing.data}
            onCheckedChange={async (checked: boolean) => {
              try {
                const next = await api.put<EnvironmentRouting>(key, { auto_domains: checked })
                setCached(key, next)
                notify.success(checked ? "Generated domains on" : "Generated domains off")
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
