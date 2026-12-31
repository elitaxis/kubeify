import { Link } from "@/components/ui/link"
import { SwitchField } from "@/components/ui/forms"
import { Section } from "@/components/ui/section"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { Environment, EnvironmentRouting } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { useWorkspace } from "@/lib/workspace"
import styles from "./resources.module.css"

// Generated names for every app of an environment (environment settings → Domains). Off unless someone turns it on:
// apps are private by default and each one is published from its own Domains tab (decision n56).
export function EnvironmentDomains({ environment, canEdit, tailscaleOnly = false }: { environment: Environment; canEdit: boolean; tailscaleOnly?: boolean }) {
  const key = `/environments/${environment.id}/routing`
  const routing = useApi<EnvironmentRouting>(key)
  const { instanceAdmin } = useWorkspace()
  return (
    <Section
      id="generated-domains"
      title="Generated domains"
      layout="aside"
      description="Apps are private by default: only other apps in this environment can reach them. Each one can get an address from its Domains tab."
    >
      {routing.error ? (
        <LoadError error={routing.error} onRetry={() => routing.reload()} what="domain settings" />
      ) : (
        <div>
          <SwitchField
            label={tailscaleOnly ? "Give every app a generated name" : "Publish every app under a generated name"}
            description={
              canEdit
                ? tailscaleOnly
                  ? "Every app with a port in this environment, now and later, gets a name that only devices on your Tailscale network can open: the project is Tailscale only. Names stay if you turn this off."
                  : "Every app with a port in this environment, now and later, becomes reachable from the internet. Names stay if you turn this off."
                : "Ask an organization admin to change this."
            }
            checked={routing.data?.auto_domains ?? false}
            disabled={!canEdit || !routing.data}
            onCheckedChange={async (checked: boolean) => {
              try {
                const next = await api.put<EnvironmentRouting>(key, { auto_domains: checked })
                setCached(key, next)
                announce(checked ? (tailscaleOnly ? "Every app gets a generated name" : "Publishing every app under a generated name") : "New apps stay private")
              } catch (caught) {
                notify.error("Couldn’t save", { description: errorMessage(caught) })
              }
            }}
          />
          {routing.data && !routing.data.base_available ? (
            <p className={styles.note}>No domain for generated addresses is set up yet, so nothing is named until there is one.</p>
          ) : null}
          <p className={styles.note}>
            Pull request previews always get a generated name. Names go under your organization’s domain for generated addresses (
            <Link to="/settings/certificates" hash="generated-domains">Settings, Domains and certificates</Link>)
            {tailscaleOnly ? (
              ", otherwise under this Kubeify’s. Instant addresses (sslip.io) are always public, so they aren’t used here."
            ) : instanceAdmin ? (
              <>
                , otherwise under this Kubeify’s, or instant addresses (sslip.io) (<Link to="/settings/instance/domains">Settings, Kubeify, Domains</Link>).
              </>
            ) : (
              ", otherwise under this Kubeify’s, which a Kubeify admin sets."
            )}
          </p>
        </div>
      )}
    </Section>
  )
}
