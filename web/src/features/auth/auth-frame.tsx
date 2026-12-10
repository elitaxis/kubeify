"use client"

import { useEffect, useSyncExternalStore, type CSSProperties, type ReactNode } from "react"
import { BrandMark } from "@/components/shell/brand"
import type { VersionResponse } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { AuthSchematic } from "./auth-schematic"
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

// Two treatments of the canvas side are on trial (n90): "schematic" draws a few resource tiles in the
// canvas's own style; "address" sets the instance's address as display type with its facts under it.
// `?frame=schematic|address` picks one for this tab (kept in session storage so it survives navigation).
const frames = ["schematic", "address"] as const
export type FrameVariant = (typeof frames)[number]
const DEFAULT_FRAME: FrameVariant = "address"
const FRAME_KEY = "kubeify-auth-frame"
const isFrame = (value: string | null): value is FrameVariant => (frames as readonly (string | null)[]).includes(value)

function readFrame(): FrameVariant {
  const asked = new URLSearchParams(window.location.search).get("frame")
  if (isFrame(asked)) return asked
  try {
    const saved = window.sessionStorage.getItem(FRAME_KEY)
    if (isFrame(saved)) return saved
  } catch {
    // Storage blocked: the default it is.
  }
  return DEFAULT_FRAME
}

function useFrameVariant(): FrameVariant {
  const frame = useSyncExternalStore(noSubscription, readFrame, () => DEFAULT_FRAME)
  useEffect(() => {
    const asked = new URLSearchParams(window.location.search).get("frame")
    if (!isFrame(asked)) return
    try {
      window.sessionStorage.setItem(FRAME_KEY, asked)
    } catch {
      // Storage blocked: the choice lasts for this page only.
    }
  }, [])
  return frame
}

// The signed-out pages share the app's layout: the dotted canvas on the left names the instance, and the
// form sits in a docked panel on the right, like a resource panel once you're in. On phones the canvas folds
// away into a plain top bar and footer. Controls inside use the ruled treatment (n90).
export function AuthFrame({ children }: { children: ReactNode }) {
  const { data: version } = useApi<VersionResponse>("/version")
  const host = useInstanceHost()
  const secure = useSecureConnection()
  const frame = useFrameVariant()
  return (
    <div className={styles.page} data-frame={frame} data-controls="ruled">
      <header className={styles.top}>
        <span className={styles.brand} translate="no">
          <BrandMark />
          Kubeify
        </span>
      </header>
      {frame === "schematic" ? (
        <div className={styles.stage} aria-hidden="true">
          <AuthSchematic />
        </div>
      ) : null}
      <main id="main" tabIndex={-1} className={styles.body}>
        {children}
      </main>
      <footer className={styles.foot}>
        {host && frame === "schematic" ? (
          <p className={styles.instance}>
            <span className={styles.instanceLabel}>Instance</span>
            <span className={styles.instanceHost} translate="no">
              {host}
            </span>
          </p>
        ) : null}
        {host && frame === "address" ? (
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
                  {version?.version ?? "…"}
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
          <span translate="no">{version ? `Kubeify ${version.version}` : "Kubeify"}</span>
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
