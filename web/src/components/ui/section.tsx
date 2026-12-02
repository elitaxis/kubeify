import type { ReactNode } from "react"
import styles from "./section.module.css"

export interface SectionProps {
  id: string
  title: string
  // Stack: a short aside after the title ("5", "last 5 min"). Aside: a line under the title.
  description?: ReactNode
  actions?: ReactNode
  layout?: "stack" | "aside"
  children?: ReactNode
  className?: string
}

// A titled region of a page. Stacked sections are spaced, not boxed; aside sections are settings rows.
export function Section({ id, title, description, actions, layout = "stack", children, className }: SectionProps) {
  const titleId = `${id}-title`
  return (
    <section aria-labelledby={titleId} data-layout={layout} className={className ? `${styles.section} ${className}` : styles.section}>
      <div className={styles.head}>
        <h2 id={titleId} className={styles.title}>
          {title}
        </h2>
        {description ? <span className={styles.description}>{description}</span> : null}
        {actions ? <div className={styles.actions}>{actions}</div> : null}
      </div>
      {children ? <div className={styles.body}>{children}</div> : null}
    </section>
  )
}
