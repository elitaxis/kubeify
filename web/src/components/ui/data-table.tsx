"use client"

import { createVirtualizer } from "@ui-sdk/core"
import { ArrowDown, ArrowUp, ChevronRight } from "lucide-react"
import type { Route } from "next"
import Link from "next/link"
import { useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore, type CSSProperties, type ReactNode } from "react"
import { Skeleton } from "./skeleton"
import styles from "./data-table.module.css"

export interface Column<T> {
  key: string
  // Empty for a column of row actions; it's announced as "Actions".
  header: string
  cell: (row: T) => ReactNode
  sortValue?: (row: T) => string | number
  align?: "start" | "end"
  mono?: boolean
  muted?: boolean
  width?: string
  // Dropped below 900px so the name and status always fit a phone.
  hideOnNarrow?: boolean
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
  dense?: boolean
  // Makes each row open a page: the first cell becomes a link that covers the row.
  rowHref?: (row: T) => Route | undefined
  // Makes each row open something in place (a drawer, a dialog): the first cell becomes a button.
  onRowSelect?: (row: T) => void
  // The row whose details are open beside the table (marked and announced as current).
  selectedKey?: string | null
}

// A name with a quieter line under it, like an image or a repository.
export function StackedCell({
  primary,
  secondary,
  mono = false,
  hideSecondaryOnNarrow = false,
}: {
  primary: ReactNode
  secondary?: ReactNode
  mono?: boolean
  hideSecondaryOnNarrow?: boolean
}) {
  return (
    <span className={styles.stacked}>
      <span className={styles.primary}>{primary}</span>
      {secondary ? (
        <span className={[styles.secondary, mono ? "mono" : undefined, hideSecondaryOnNarrow ? "hide-narrow" : undefined].filter(Boolean).join(" ")}>{secondary}</span>
      ) : null}
    </span>
  )
}

const ROW_HEIGHT = 45
const DENSE_ROW_HEIGHT = 37
const noopSubscribe = () => () => {}
const emptyItems: readonly never[] = []

// The virtualizer reads rows lazily; the source is updated after each sort, outside render.
function tableVirtualizer<T>(rowKey: (row: T) => string, rowHeight: number) {
  let rows: readonly T[] = []
  const source = { set: (next: readonly T[]) => void (rows = next) }
  const virtual = createVirtualizer({
    count: () => rows.length,
    estimate: () => rowHeight,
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
  dense = false,
  rowHref,
  onRowSelect,
  selectedKey,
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
  const [{ virtual, source }] = useState(() => tableVirtualizer<T>(rowKey, dense ? DENSE_ROW_HEIGHT : ROW_HEIGHT))

  useEffect(() => {
    if (!isVirtual || !scroller.current) return
    return virtual.connect(scroller.current)
  }, [isVirtual, virtual])

  // Marks a table that's wider than its frame (its first column is then pinned) and one that's scrolled sideways.
  // Written straight to the element so resizing and scrolling never re-render the rows.
  useLayoutEffect(() => {
    const wrap = scroller.current
    const table = wrap?.querySelector("table")
    if (!wrap || !table) return
    const mark = () => {
      const overflow = table.offsetWidth > wrap.clientWidth + 1
      wrap.toggleAttribute("data-overflow", overflow)
      wrap.toggleAttribute("data-scrolled", overflow && wrap.scrollLeft > 0)
      if (overflow) wrap.style.setProperty("--table-width", `${table.offsetWidth}px`)
    }
    mark()
    if (typeof ResizeObserver === "undefined") return
    const observer = new ResizeObserver(mark)
    observer.observe(wrap)
    observer.observe(table)
    wrap.addEventListener("scroll", mark, { passive: true })
    return () => {
      observer.disconnect()
      wrap.removeEventListener("scroll", mark)
    }
  }, [])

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

  const linked = Boolean(rowHref || onRowSelect)
  const columnCount = columns.length + (linked ? 1 : 0)

  return (
    <div className={styles.root}>
      <div
        ref={scroller}
        className={styles.wrap}
        data-virtual={isVirtual || undefined}
        style={style}
        tabIndex={isVirtual ? 0 : undefined}
        role={isVirtual ? "region" : undefined}
        aria-label={isVirtual ? label : undefined}
      >
        <table className={styles.table} data-dense={dense || undefined} aria-busy={loading || undefined} aria-rowcount={isVirtual ? sorted.length + 1 : undefined}>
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
                    data-optional={column.hideOnNarrow || undefined}
                    style={column.width ? { width: column.width } : undefined}
                    aria-sort={active ? sort.direction : undefined}
                  >
                    {column.sortValue ? (
                      <button type="button" className={styles.sort} data-active={active || undefined} onClick={() => toggleSort(column.key)}>
                        {column.header}
                        {active && sort.direction === "descending" ? <ArrowDown aria-hidden="true" /> : <ArrowUp aria-hidden="true" />}
                      </button>
                    ) : column.header ? (
                      column.header
                    ) : (
                      <span className="visually-hidden">Actions</span>
                    )}
                  </th>
                )
              })}
              {linked ? (
                <th scope="col" className={`${styles.th} ${styles.chevron}`} data-optional="">
                  <span className="visually-hidden">Open</span>
                </th>
              ) : null}
            </tr>
          </thead>
          <tbody>
            {loading ? (
              Array.from({ length: 4 }, (_, index) => (
                <tr key={`loading-${index}`} className={styles.row}>
                  {columns.map((column) => (
                    <td key={column.key} className={styles.td} data-optional={column.hideOnNarrow || undefined}>
                      <Skeleton width={index % 2 ? "60%" : "80%"} />
                    </td>
                  ))}
                  {linked ? <td className={styles.td} data-optional="" /> : null}
                </tr>
              ))
            ) : sorted.length === 0 ? (
              <tr>
                <td colSpan={columnCount} className={styles.emptyCell}>
                  {empty ?? "Nothing here yet."}
                </td>
              </tr>
            ) : (
              <>
                {topSpace > 0 ? (
                  <tr className={styles.spacer} aria-hidden="true">
                    <td colSpan={columnCount} style={{ height: topSpace }} />
                  </tr>
                ) : null}
                {visible.map(({ row, index }) => {
                  const href = rowHref?.(row)
                  const selectable = !href && onRowSelect !== undefined
                  const key = rowKey(row)
                  const selected = selectedKey !== undefined && selectedKey === key
                  return (
                    <tr key={key} className={styles.row} data-linked={href || selectable ? "" : undefined} data-selected={selected || undefined} aria-rowindex={isVirtual ? index + 2 : undefined}>
                      {columns.map((column, columnIndex) => {
                        const Cell = columnIndex === 0 ? "th" : "td"
                        const content = column.cell(row)
                        return (
                          <Cell
                            key={column.key}
                            scope={columnIndex === 0 ? "row" : undefined}
                            className={columnIndex === 0 ? `${styles.td} ${styles.rowHeader}` : styles.td}
                            data-align={column.align}
                            data-mono={column.mono || undefined}
                            data-muted={column.muted || undefined}
                            data-optional={column.hideOnNarrow || undefined}
                          >
                            {columnIndex === 0 && href ? (
                              <Link href={href} className={styles.rowLink} data-row-link="" data-row-key={key} aria-current={selected ? "true" : undefined}>
                                {content}
                              </Link>
                            ) : columnIndex === 0 && selectable ? (
                              <button
                                type="button"
                                className={`${styles.rowLink} ${styles.rowButton}`}
                                data-row-link=""
                                data-row-key={key}
                                aria-current={selected ? "true" : undefined}
                                onClick={() => onRowSelect(row)}
                              >
                                {content}
                              </button>
                            ) : (
                              content
                            )}
                          </Cell>
                        )
                      })}
                      {linked ? (
                        <td className={`${styles.td} ${styles.chevron}`} data-optional="">
                          {href || selectable ? <ChevronRight aria-hidden="true" /> : null}
                        </td>
                      ) : null}
                    </tr>
                  )
                })}
                {bottomSpace > 0 ? (
                  <tr className={styles.spacer} aria-hidden="true">
                    <td colSpan={columnCount} style={{ height: bottomSpace }} />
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
