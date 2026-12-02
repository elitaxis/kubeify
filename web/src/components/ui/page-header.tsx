import type { Route } from "next"
import Link from "next/link"
import type { ReactNode } from "react"
import styles from "./page-header.module.css"

export interface TrailItem {
  label: string
  href?: Route
}

export interface PageHeaderProps {
  title: string
  description?: ReactNode
  trail?: readonly TrailItem[]
  status?: ReactNode
  meta?: ReactNode
  actions?: ReactNode
}

export function PageHeader({ title, description, trail, status, meta, actions }: PageHeaderProps) {
  return (
    <header className={styles.header}>
      {trail && trail.length > 0 ? (
        <nav aria-label="Breadcrumb" className={styles.trail}>
          <ol className={styles.trailList}>
            {trail.map((item) => (
              <li key={item.label}>
                {item.href ? (
                  <Link href={item.href} translate="no">
                    {item.label}
                  </Link>
                ) : (
                  <span translate="no">{item.label}</span>
                )}
              </li>
            ))}
          </ol>
        </nav>
      ) : null}
      <div className={styles.heading}>
        <div className={styles.titleRow}>
          <h1 className={styles.title}>{title}</h1>
          {status}
        </div>
        {description ? <p className={styles.description}>{description}</p> : null}
        {meta ? <div className={styles.meta}>{meta}</div> : null}
      </div>
      {actions ? <div className={styles.actions}>{actions}</div> : null}
    </header>
  )
}
