"use client"

import type { ReactNode } from "react"
import { BrandMark } from "@/components/shell/brand"
import type { VersionResponse } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import styles from "./auth.module.css"

export function AuthFrame({ children }: { children: ReactNode }) {
  const { data: version } = useApi<VersionResponse>("/version")
  return (
    <div className={styles.page}>
      <header className={styles.top}>
        <span className={styles.brand} translate="no">
          <BrandMark />
          Kubeify
        </span>
      </header>
      <main id="main" tabIndex={-1} className={styles.body}>
        {children}
      </main>
      <footer className={styles.foot}>
        <span translate="no">{version ? `Kubeify ${version.version}` : "Kubeify"}</span>
        <span className={styles.footEnd}>Self-hosted</span>
      </footer>
    </div>
  )
}

export function AuthHeading({ title, lead, step }: { title: string; lead?: ReactNode; step?: string }) {
  return (
    <>
      {step ? <p className={styles.step}>{step}</p> : null}
      <h1 className={styles.title}>{title}</h1>
      {lead ? <p className={styles.lead}>{lead}</p> : <div className={styles.lead} />}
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
