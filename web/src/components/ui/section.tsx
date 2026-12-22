import type { ReactNode } from "react"
import styles from "./section.module.css"

export interface SectionProps {
  id: string
  title: string
  // A few words after the title ("5", "last 5 min"); a sentence, and anything in a settings row, on a line under it.
  description?: ReactNode
  actions?: ReactNode
  layout?: "stack" | "aside"
  // The heading level, for rows grouped under a heading of their own (3), else 2.
  level?: 2 | 3
  // Keeps the title for assistive technology only, where the heading above or the one field's label already says it.
  hideTitle?: boolean
  children?: ReactNode
  className?: string
}

// A titled region of a page. Stacked sections are spaced, not boxed; `layout="aside"` is a settings row: the title and
// a line about it, then the fields under them.
export function Section({ id, title, description, actions, layout = "stack", level = 2, hideTitle = false, children, className }: SectionProps) {
  const titleId = `${id}-title`
  const Heading = level === 3 ? "h3" : "h2"
  return (
    <section aria-labelledby={titleId} data-layout={layout} data-level={level} className={className ? `${styles.section} ${className}` : styles.section}>
      <div className={hideTitle ? `${styles.head} ${styles.titleHidden}` : styles.head}>
        <Heading id={titleId} className={styles.title}>
          {title}
        </Heading>
        {description ? (
          <span className={styles.description} data-sentence={typeof description === "string" && description.length > 32 ? "" : undefined}>
            {description}
          </span>
        ) : null}
        {actions ? <div className={styles.actions}>{actions}</div> : null}
      </div>
      {children ? <div className={styles.body}>{children}</div> : null}
    </section>
  )
}
