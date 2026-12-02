import type { CSSProperties, ReactNode } from "react"
import { Status, type StatusTone } from "./status"
import styles from "./terminal-frame.module.css"

export interface TerminalFrameProps {
  // Where the shell runs, shown as a path: resource · environment · server.
  target: readonly string[]
  connection: { tone: StatusTone; label: string }
  actions?: ReactNode
  height?: string
  // A quiet line about auditing or recording ("Audited · recorded"); omitted when empty.
  note?: string
  // xterm.js mounts into the element carrying data-terminal-host; children are the pre-connect placeholder.
  children?: ReactNode
  hostRef?: (element: HTMLDivElement | null) => void
}

export function TerminalFrame({ target, connection, actions, height, note, children, hostRef }: TerminalFrameProps) {
  const style = height ? ({ "--terminal-height": height } as CSSProperties) : undefined
  return (
    <section className={styles.frame} style={style} aria-label={`Terminal: ${target.join(", ")}`}>
      <div className={styles.bar}>
        <span className={styles.target} translate="no">
          {target.map((part, index) => (
            <span key={part}>
              {index > 0 ? (
                <span className={styles.sep} aria-hidden="true">
                  {" / "}
                </span>
              ) : null}
              {part}
            </span>
          ))}
        </span>
        <Status tone={connection.tone} label={connection.label} />
        <span className={styles.spacer} />
        {note ? <span className={styles.audit}>{note}</span> : null}
        {actions ? <div className={styles.actions}>{actions}</div> : null}
      </div>
      <div className={styles.host} data-terminal-host="" ref={hostRef} tabIndex={0} aria-label="Terminal output">
        {children}
      </div>
    </section>
  )
}

export function TerminalPlaceholder({ lines }: { lines: readonly { prompt?: string; text: string; dim?: boolean }[] }) {
  return (
    <pre className={styles.placeholder} translate="no">
      {lines.map((line, index) => (
        <span key={`${index}-${line.text}`}>
          {line.prompt ? <span className={styles.prompt}>{line.prompt} </span> : null}
          <span className={line.dim ? styles.dim : undefined}>{line.text}</span>
          {"\n"}
        </span>
      ))}
      <span className={styles.prompt}>$ </span>
      <span className={styles.cursor} aria-hidden="true" />
    </pre>
  )
}
