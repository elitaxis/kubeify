"use client"

import { useSyncExternalStore, type CSSProperties, type ReactNode } from "react"
import { BrandMark } from "@/components/shell/brand"
import type { VersionResponse } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import styles from "./auth.module.css"

const noSubscription = () => () => {}

// The address this instance is reached at; empty while rendering on the server.
export function useInstanceHost(): string {
  return useSyncExternalStore(
    noSubscription,
    () => window.location.host,
    () => "",
  )
}

function useSecureConnection(): boolean | null {
  return useSyncExternalStore(
    noSubscription,
    () => window.location.protocol === "https:",
    () => null,
  )
}

// The signed-out pages share the app's layout: the dotted canvas on the left sets the instance's address as
// display type with its facts under it, and the form sits in a docked panel on the right, like a resource
// panel once you're in. On phones the canvas folds away into a plain top bar and footer. Controls inside use
// the ruled treatment (n74).
export function AuthFrame({ children }: { children: ReactNode }) {
  const { data: version } = useApi<VersionResponse>("/version")
  const host = useInstanceHost()
  const secure = useSecureConnection()
  return (
    <AuthFrameView host={host} secure={secure} version={version?.version}>
      {children}
    </AuthFrameView>
  )
}

type AuthFrameViewProps = {
  host: string
  secure: boolean | null
  version?: string
  badge?: ReactNode
  children: ReactNode
}

export function AuthFrameView({ host, secure, version, badge, children }: AuthFrameViewProps) {
  return (
    <div className={styles.page} data-controls="ruled">
      <header className={styles.top}>
        <span className={styles.brand} translate="no">
          <BrandMark />
          Kubeify
        </span>
        {badge}
      </header>
      <main id="main" tabIndex={-1} className={styles.body}>
        {children}
      </main>
      <footer className={styles.foot}>
        {host ? (
          <div className={styles.plate}>
            <p className={styles.instance}>
              <span className={styles.instanceLabel}>Instance</span>
              <span className={styles.plateHost} translate="no" style={{ "--chars": host.length } as CSSProperties}>
                {host}
              </span>
            </p>
            <dl className={styles.facts}>
              <div>
                <dt>Version</dt>
                <dd className="mono" translate="no">
                  {version ?? "…"}
                </dd>
              </div>
              {secure === null ? null : (
                <div>
                  <dt>Connection</dt>
                  <dd>{secure ? "HTTPS" : "HTTP, not encrypted"}</dd>
                </div>
              )}
              <div>
                <dt>Hosting</dt>
                <dd>Self-hosted</dd>
              </div>
            </dl>
          </div>
        ) : null}
        <p className={styles.footMeta}>
          <span translate="no">{version ? `Kubeify ${version}` : "Kubeify"}</span>
          <span>Self-hosted</span>
        </p>
      </footer>
    </div>
  )
}

// `lead` is the line under the title. `narrowLead` repeats what the canvas already says (the instance
// address), so it shows only on phones, where the canvas is folded away.
export function AuthHeading({ title, lead, step, narrowLead = false }: { title: string; lead?: ReactNode; step?: string; narrowLead?: boolean }) {
  return (
    <>
      {step ? <p className={styles.step}>{step}</p> : null}
      <h1 className={styles.title}>{title}</h1>
      {lead ? (
        <p className={styles.lead}>{narrowLead ? <span className={styles.narrowOnly}>{lead}</span> : lead}</p>
      ) : (
        <div className={styles.lead} />
      )}
    </>
  )
}

export function FormError({ children }: { children: ReactNode }) {
  if (!children) return null
  return (
    <p className={styles.formError} role="alert">
      {children}
    </p>
  )
}

export { styles as authStyles }
