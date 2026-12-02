"use client"

import { createVirtualizer } from "@ui-sdk/core"
import { ArrowDown, ArrowUp, ArrowUpDown } from "lucide-react"
import { useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type CSSProperties, type ReactNode } from "react"
import { Skeleton } from "./skeleton"
import styles from "./data-table.module.css"

export interface Column<T> {
  key: string
  header: string
  cell: (row: T) => ReactNode
  sortValue?: (row: T) => string | number
  align?: "start" | "end"
  mono?: boolean
  muted?: boolean
  width?: string
}

type SortDirection = "ascending" | "descending"

export interface DataTableProps<T> {
  label: string
  columns: readonly Column<T>[]
  rows: readonly T[]
  rowKey: (row: T) => string
  loading?: boolean
  empty?: ReactNode
  defaultSort?: { key: string; direction: SortDirection }
  // Long lists render only the rows in view. "auto" turns it on past 50 rows.
  virtualize?: boolean | "auto"
  height?: string
  footer?: ReactNode
}

const ROW_HEIGHT = 40
const noopSubscribe = () => () => {}
const emptyItems: readonly never[] = []

// The virtualizer reads rows lazily; the source is updated after each sort, outside render.
function tableVirtualizer<T>(rowKey: (row: T) => string) {
  let rows: readonly T[] = []
  const source = { set: (next: readonly T[]) => void (rows = next) }
  const virtual = createVirtualizer({
    count: () => rows.length,
    estimate: () => ROW_HEIGHT,
    key: (index) => {
      const row = rows[index]
      return row === undefined ? String(index) : rowKey(row)
    },
    overscan: 8,
  })
  return { virtual, source }
}

export function DataTable<T>({
  label,
  columns,
  rows,
  rowKey,
  loading = false,
  empty,
  defaultSort,
  virtualize = "auto",
  height,
  footer,
}: DataTableProps<T>) {
  const [sort, setSort] = useState(defaultSort)
  const sorted = useMemo(() => {
    const column = columns.find((c) => c.key === sort?.key)
    if (!sort || !column?.sortValue) return rows
    const value = column.sortValue
    const factor = sort.direction === "ascending" ? 1 : -1
    return [...rows].sort((a, b) => {
      const x = value(a)
      const y = value(b)
      return (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })) * factor
    })
  }, [rows, columns, sort])

  const isVirtual = virtualize === true || (virtualize === "auto" && sorted.length > 50)
  const scroller = useRef<HTMLDivElement>(null)
  const [{ virtual, source }] = useState(() => tableVirtualizer<T>(rowKey))

  useEffect(() => {
    if (!isVirtual || !scroller.current) return
    return virtual.connect(scroller.current)
  }, [isVirtual, virtual])

  useLayoutEffect(() => {
    source.set(sorted)
    virtual.refresh()
  }, [sorted, virtual, source])

  const items = useSyncExternalStore(
    isVirtual ? virtual.subscribe : noopSubscribe,
    () => (isVirtual ? virtual.items() : emptyItems),
    () => emptyItems,
  )

  const toggleSort = (key: string) => {
    setSort((current) =>
      current?.key === key
        ? { key, direction: current.direction === "ascending" ? "descending" : "ascending" }
        : { key, direction: "ascending" },
    )
  }

  const visible: { row: T; index: number }[] = isVirtual
    ? items.flatMap((item) => {
        const row = sorted[item.index]
        return row === undefined ? [] : [{ row, index: item.index }]
      })
    : sorted.map((row, index) => ({ row, index }))
  const first = items[0]
  const last = items.at(-1)
  const topSpace = isVirtual && first ? first.start : 0
  const bottomSpace = isVirtual && last ? Math.max(0, virtual.size() - (last.start + last.size)) : 0
  const style = height ? ({ "--table-height": height } as CSSProperties) : undefined

  return (
    <div>
      <div ref={scroller} className={styles.wrap} data-virtual={isVirtual || undefined} style={style} tabIndex={isVirtual ? 0 : undefined} role={isVirtual ? "region" : undefined} aria-label={isVirtual ? label : undefined}>
        <table className={styles.table} aria-busy={loading || undefined} aria-rowcount={isVirtual ? sorted.length + 1 : undefined}>
          <caption className={styles.caption}>{label}</caption>
          <thead>
            <tr aria-rowindex={isVirtual ? 1 : undefined}>
              {columns.map((column) => {
                const active = sort?.key === column.key
                return (
                  <th
                    key={column.key}
                    scope="col"
                    className={styles.th}
                    data-align={column.align}
                    style={column.width ? { width: column.width } : undefined}
                    aria-sort={active ? sort.direction : undefined}
                  >
                    {column.sortValue ? (
                      <button type="button" className={styles.sort} onClick={() => toggleSort(column.key)}>
                        {column.header}
                        {active ? (
                          sort.direction === "ascending" ? <ArrowUp aria-hidden="true" /> : <ArrowDown aria-hidden="true" />
                        ) : (
                          <ArrowUpDown aria-hidden="true" />
                        )}
                      </button>
                    ) : (
                      column.header
                    )}
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {loading ? (
              Array.from({ length: 4 }, (_, index) => (
                <tr key={`loading-${index}`} className={styles.row}>
                  {columns.map((column) => (
                    <td key={column.key} className={styles.td}>
                      <Skeleton width={index % 2 ? "60%" : "80%"} />
                    </td>
                  ))}
                </tr>
              ))
            ) : sorted.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className={styles.emptyCell}>
                  {empty ?? "Nothing here yet."}
                </td>
              </tr>
            ) : (
              <>
                {topSpace > 0 ? (
                  <tr className={styles.spacer} aria-hidden="true">
                    <td colSpan={columns.length} style={{ height: topSpace }} />
                  </tr>
                ) : null}
                {visible.map(({ row, index }) => (
                  <tr key={rowKey(row)} className={styles.row} aria-rowindex={isVirtual ? index + 2 : undefined}>
                    {columns.map((column, columnIndex) => {
                      const Cell = columnIndex === 0 ? "th" : "td"
                      return (
                        <Cell
                          key={column.key}
                          scope={columnIndex === 0 ? "row" : undefined}
                          className={styles.td}
                          data-align={column.align}
                          data-mono={column.mono || undefined}
                          data-muted={column.muted || undefined}
                          style={columnIndex === 0 ? { fontWeight: "inherit", textAlign: "start" } : undefined}
                        >
                          <span className={styles.cell}>{column.cell(row)}</span>
                        </Cell>
                      )
                    })}
                  </tr>
                ))}
                {bottomSpace > 0 ? (
                  <tr className={styles.spacer} aria-hidden="true">
                    <td colSpan={columns.length} style={{ height: bottomSpace }} />
                  </tr>
                ) : null}
              </>
            )}
          </tbody>
        </table>
      </div>
      {footer ? <div className={styles.footer}>{footer}</div> : null}
    </div>
  )
}
