import { Lock } from "lucide-react"
import type { ReactNode } from "react"
import { Link } from "@/components/ui/link"
import { TopbarPortal } from "@/components/shell/topbar-slot"
import type { AppLink } from "@/lib/links"
import styles from "./page-header.module.css"

export interface TrailItem {
  label: string
  link?: AppLink
  // Protected environments carry a lock wherever they're named.
  locked?: boolean
}

export interface PageHeaderProps {
  title: string
  description?: ReactNode
  trail?: readonly TrailItem[]
  // Explicit label for the top bar, even on a page without a trail.
  crumb?: string
  status?: ReactNode
  meta?: ReactNode
  actions?: ReactNode
  topbarEnd?: ReactNode
}

function CrumbLabel({ item }: { item: TrailItem }) {
  return (
    <>
      <span translate="no">{item.label}</span>
      {item.locked ? (
        <>
          <Lock aria-hidden="true" className={styles.lock} />
          <span className="visually-hidden">(protected)</span>
        </>
      ) : null}
    </>
  )
}

// The topbar holds where you are; the head holds what this is, its state and the one primary action.
export function PageHeader({ title, description, trail, crumb, status, meta, actions, topbarEnd }: PageHeaderProps) {
  const hasTrail = Boolean(trail && trail.length > 0)
  const crumbs = hasTrail ? (
    <nav aria-label="Breadcrumb" className={styles.crumbs}>
      <ol className={styles.crumbList}>
        {trail?.map((item) => (
          <li key={item.label} className={styles.crumb}>
            {item.link ? (
              <Link {...item.link} className={styles.crumbLink}>
                <CrumbLabel item={item} />
              </Link>
            ) : (
              <span className={styles.crumbText}>
                <CrumbLabel item={item} />
              </span>
            )}
          </li>
        ))}
        <li className={styles.crumb}>
          <span aria-current="page" className={styles.current} translate="no">
            {crumb ?? title}
          </span>
        </li>
      </ol>
    </nav>
  ) : (
    <div className={styles.crumbs} aria-hidden={crumb ? undefined : true}>
      <span className={styles.current}>{crumb ?? title}</span>
    </div>
  )
  return (
    <>
      {/* Inside the app shell the crumbs and topbarEnd go into its top bar; elsewhere they keep their own bar. */}
      <TopbarPortal
        slot="start"
        fallback={
          <div className={styles.topbar} data-topbar="">
            {crumbs}
            {topbarEnd ? <div className={styles.topbarEnd}>{topbarEnd}</div> : null}
          </div>
        }
      >
        {crumbs}
      </TopbarPortal>
      {topbarEnd ? <TopbarPortal slot="end">{topbarEnd}</TopbarPortal> : null}
      <div className={styles.head} data-page-head="">
        <div className={styles.heading}>
          <h1 className={styles.title}>{title}</h1>
          {status || meta ? (
            <div className={styles.meta}>
              {status ? <span className={styles.status}>{status}</span> : null}
              {meta}
            </div>
          ) : null}
          {description ? <p className={styles.description}>{description}</p> : null}
        </div>
        {actions ? <div className={styles.actions}>{actions}</div> : null}
      </div>
    </>
  )
}
