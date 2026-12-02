import type { ReactNode } from "react"
import styles from "./section.module.css"

export interface SectionProps {
  id: string
  title: string
  description?: ReactNode
  actions?: ReactNode
  layout?: "stack" | "aside"
  children?: ReactNode
  className?: string
}

// A titled region of a page, separated from its neighbours by a single hairline.
export function Section({ id, title, description, actions, layout = "stack", children, className }: SectionProps) {
  const titleId = `${id}-title`
  return (
    <section
      aria-labelledby={titleId}
      data-layout={layout}
      className={className ? `${styles.section} ${className}` : styles.section}
    >
      <div className={styles.head}>
        <div className={styles.titles}>
          <h2 id={titleId} className={styles.title}>
            {title}
          </h2>
          {description ? <p className={styles.description}>{description}</p> : null}
        </div>
        {actions ? <div className={styles.actions}>{actions}</div> : null}
      </div>
      {children ? <div className={styles.body}>{children}</div> : null}
    </section>
  )
}
