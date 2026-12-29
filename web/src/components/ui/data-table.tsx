import { columnFilteringFeature, createFilteredRowModel, createSortedRowModel, rowSortingFeature, tableFeatures, useTable, type ColumnDef, type RowData } from "@tanstack/react-table"
import { useVirtualizer } from "@tanstack/react-virtual"
import { ArrowDown, ArrowUp, ChevronRight } from "lucide-react"
import { useCallback, useLayoutEffect, useMemo, useRef, type CSSProperties, type ReactNode } from "react"
import type { AppLink } from "@/lib/links"
import { Link } from "./link"
import { Skeleton } from "./skeleton"
import styles from "./data-table.module.css"

export interface Column<T> {
  key: string
  // Empty for a column of row actions; it's announced as "Actions".
  header: string
  cell: (row: T) => ReactNode
  // Only from the row: rows are sorted again when they change, not when this function does.
  sortValue?: (row: T) => string | number
  filter?: (row: T, value: string) => boolean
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
  // Local filters by column key. Leave this out for lists filtered by the API.
  filters?: Readonly<Record<string, string>>
  defaultSort?: { key: string; direction: SortDirection }
  // Long lists render only the rows in view. "auto" turns it on past 50 rows.
  virtualize?: boolean | "auto"
  height?: string
  footer?: ReactNode
  dense?: boolean
  // Makes each row open a page: the first cell becomes a link that covers the row.
  rowLink?: (row: T) => AppLink | undefined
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
const features = tableFeatures({
  columnFilteringFeature,
  filteredRowModel: createFilteredRowModel(),
  rowSortingFeature,
  sortedRowModel: createSortedRowModel(),
})

const compare = (x: string | number, y: string | number) => (typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true }))

// TanStack Table filters and sorts the rows; what a column looks like stays in `Column`, which this component draws itself.
function toColumnDef<T extends RowData>({ key, sortValue, filter }: Column<T>): ColumnDef<typeof features, T> {
  return {
    id: key,
    accessorFn: sortValue ?? (() => null),
    enableColumnFilter: !!filter,
    filterFn: filter ? (row, _id, value: string) => filter(row.original, value) : undefined,
    enableSorting: sortValue !== undefined,
    sortFn: sortValue ? (a, b) => compare(sortValue(a.original), sortValue(b.original)) : undefined,
  }
}

export function DataTable<T extends RowData>({
  label,
  columns,
  rows,
  rowKey,
  loading = false,
  empty,
  filters,
  defaultSort,
  virtualize = "auto",
  height,
  footer,
  dense = false,
  rowLink,
  onRowSelect,
  selectedKey,
}: DataTableProps<T>) {
  const columnFilters = useMemo(
    () => Object.entries(filters ?? {}).flatMap(([id, value]) => value ? [{ id, value }] : []),
    [filters],
  )
  const table = useTable({
    state: { columnFilters },
    manualFiltering: !filters,
    features,
    columns: useMemo(() => columns.map((column) => toColumnDef(column)), [columns]),
    data: rows,
    getRowId: rowKey,
    // A header switches between ascending and descending; the rows never go back to unsorted.
    enableSortingRemoval: false,
    enableMultiSort: false,
    sortDescFirst: false,
    initialState: { sorting: defaultSort ? [{ id: defaultSort.key, desc: defaultSort.direction === "descending" }] : [] },
  })
  const sorted = table.getRowModel().rows

  const isVirtual = virtualize === true || (virtualize === "auto" && sorted.length > 50)
  const scroller = useRef<HTMLDivElement>(null)
  // The same function while the rows are the same: a new one makes the virtualizer measure every row again.
  const itemKey = useCallback((index: number) => sorted[index]?.id ?? index, [sorted])
  // eslint-disable-next-line react-hooks/incompatible-library -- about the React Compiler, which this app doesn't use
  const virtual = useVirtualizer({
    count: sorted.length,
    enabled: isVirtual,
    getScrollElement: () => scroller.current,
    estimateSize: () => (dense ? DENSE_ROW_HEIGHT : ROW_HEIGHT),
    getItemKey: itemKey,
    overscan: 8,
    useFlushSync: false,
  })
  const items = isVirtual ? virtual.getVirtualItems() : []

  // Marks a table that's wider than its frame (its first column is then pinned) and one that's scrolled sideways.
  // Written straight to the element so resizing and scrolling never re-render the rows.
  useLayoutEffect(() => {
    const wrap = scroller.current
    const table = wrap?.querySelector("table")
    if (!wrap || !table) return
    const mark = () => {
      const overflow = wrap.scrollWidth > wrap.clientWidth + 1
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

  const visible: { id: string; row: T; index: number }[] = isVirtual
    ? items.flatMap(({ index }) => {
        const row = sorted[index]
        return row === undefined ? [] : [{ id: row.id, row: row.original, index }]
      })
    : sorted.map((row, index) => ({ id: row.id, row: row.original, index }))
  const first = items[0]
  const last = items.at(-1)
  const topSpace = isVirtual && first ? first.start : 0
  const bottomSpace = isVirtual && last ? Math.max(0, virtual.getTotalSize() - last.end) : 0
  const style = height ? ({ "--table-height": height } as CSSProperties) : undefined

  const linked = Boolean(rowLink || onRowSelect)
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
                const order = table.getColumn(column.key)?.getIsSorted() || undefined
                return (
                  <th
                    key={column.key}
                    scope="col"
                    className={styles.th}
                    data-align={column.align}
                    data-optional={column.hideOnNarrow || undefined}
                    style={column.width ? { width: column.width } : undefined}
                    aria-sort={order && (order === "asc" ? "ascending" : "descending")}
                  >
                    {column.sortValue ? (
                      <button type="button" className={styles.sort} data-active={order ? true : undefined} onClick={() => table.getColumn(column.key)?.toggleSorting()}>
                        {column.header}
                        {order === "desc" ? <ArrowDown aria-hidden="true" /> : <ArrowUp aria-hidden="true" />}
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
                {visible.map(({ id: key, row, index }) => {
                  const link = rowLink?.(row)
                  const selectable = !link && onRowSelect !== undefined
                  const selected = selectedKey !== undefined && selectedKey === key
                  return (
                    <tr key={key} className={styles.row} data-linked={link || selectable ? "" : undefined} data-selected={selected || undefined} aria-rowindex={isVirtual ? index + 2 : undefined}>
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
                            {columnIndex === 0 && link ? (
                              <Link {...link} className={styles.rowLink} data-row-link="" data-row-key={key} current={selected ? "true" : undefined}>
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
                          {link || selectable ? <ChevronRight aria-hidden="true" /> : null}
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
