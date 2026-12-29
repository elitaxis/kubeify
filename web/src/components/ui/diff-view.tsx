import styles from "./diff-view.module.css"

type Kind = "same" | "add" | "del"

interface DiffLine {
  kind: Kind
  text: string
  before?: number
  after?: number
}

// Longest-common-subsequence line diff; config files here are short, so O(n·m) is fine.
export function diffLines(before: string, after: string): DiffLine[] {
  const a = before === "" ? [] : before.split("\n")
  const b = after === "" ? [] : after.split("\n")
  const table: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0))
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      table[i]![j] = a[i] === b[j] ? table[i + 1]![j + 1]! + 1 : Math.max(table[i + 1]![j]!, table[i]![j + 1]!)
    }
  }
  const lines: DiffLine[] = []
  let i = 0
  let j = 0
  while (i < a.length || j < b.length) {
    if (i < a.length && j < b.length && a[i] === b[j]) {
      lines.push({ kind: "same", text: a[i]!, before: i + 1, after: j + 1 })
      i++
      j++
    } else if (j < b.length && (i >= a.length || table[i]![j + 1]! > table[i + 1]![j]!)) {
      lines.push({ kind: "add", text: b[j]!, after: j + 1 })
      j++
    } else {
      lines.push({ kind: "del", text: a[i]!, before: i + 1 })
      i++
    }
  }
  return lines
}

const spoken: Record<Kind, string> = { same: "", add: "Added: ", del: "Removed: " }

export interface DiffViewProps {
  label: string
  before: string
  after: string
}

// Config before and after, one column; changed lines are marked by sign and a faint tint.
export function DiffView({ label, before, after }: DiffViewProps) {
  const lines = diffLines(before, after)
  const added = lines.filter((line) => line.kind === "add").length
  const removed = lines.filter((line) => line.kind === "del").length
  return (
    <figure className={styles.diff}>
      <figcaption className={styles.head}>
        <span className={styles.file} translate="no">
          {label}
        </span>
        <span className={styles.summary}>
          <span className={styles.added}>+{added}</span>
          <span className={styles.removed}>−{removed}</span>
          <span className="visually-hidden">
            {added} lines added, {removed} removed
          </span>
        </span>
      </figcaption>
      <ol className={styles.lines} aria-label={`Changes to ${label}`}>
        {lines.map((line, index) => (
          <li key={`${index}-${line.kind}-${line.before ?? ""}-${line.after ?? ""}`} className={styles.line} data-kind={line.kind}>
            <span className={styles.number} aria-hidden="true">
              {line.before ?? ""}
            </span>
            <span className={styles.number} aria-hidden="true">
              {line.after ?? ""}
            </span>
            <span className={styles.sign} aria-hidden="true">
              {line.kind === "add" ? "+" : line.kind === "del" ? "−" : ""}
            </span>
            <span className={styles.code} translate="no">
              <span className="visually-hidden">{spoken[line.kind]}</span>
              {line.text || " "}
            </span>
          </li>
        ))}
      </ol>
    </figure>
  )
}

export interface VariableChange {
  key: string
  from?: string
  to?: string
}

// Variable edits as key, old → new. Added and removed keys say so in words.
export function ChangeList({ label, changes }: { label: string; changes: readonly VariableChange[] }) {
  return (
    <div className={styles.changeList}>
      <table className={styles.changes} aria-label={label}>
        <tbody>
          {changes.map((change) => (
            <tr key={change.key}>
              <th scope="row" className={styles.changeKey} translate="no">
                {change.key}
              </th>
              <td className={styles.changeValue} translate="no">
                {change.from !== undefined ? (
                  <>
                    <del className={styles.from}>
                      <span className="visually-hidden">from </span>
                      {change.from}
                    </del>
                    {change.to !== undefined ? (
                      <span className={styles.arrow} aria-hidden="true">
                        →
                      </span>
                    ) : null}
                  </>
                ) : (
                  <span className={styles.added}>added </span>
                )}
                {change.to !== undefined ? (
                  <ins className={styles.to}>
                    <span className="visually-hidden">to </span>
                    {change.to}
                  </ins>
                ) : (
                  <span className={styles.added}> removed</span>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
