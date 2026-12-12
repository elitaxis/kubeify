"use client"

import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandGroupLabel,
  CommandInput,
  CommandItem,
  CommandItemIcon,
  CommandItemText,
  CommandList,
  CommandPage,
  CommandShortcut,
} from "@ui-sdk/react/command"
import {
  Dialog,
  DialogBackdrop,
  DialogContent,
  DialogShortcut,
  DialogTitle,
  DialogTrigger,
} from "@ui-sdk/react/dialog"
import { usePreference } from "@ui-sdk/react/preferences"
import { Check, ChevronRight, Search } from "lucide-react"
import { useRouter } from "next/navigation"
import { useEffect, useMemo, useRef, useState, type ReactNode } from "react"
import { colorScheme } from "@/components/theme/color-scheme"
import { rankScore } from "@/lib/rank"
import { navigate } from "@/lib/navigation"
import { useCommandGroups, usePaletteController, usePaletteOpenState, type PaletteCommand, type PaletteContext, type PaletteGroup } from "./registry"
import styles from "./command-palette.module.css"

// ---- Ranking ----

// The add list's order: a label that starts with the query, then a word in it that does, then one containing
// it, then a keyword or the hint ("storefront · production"). Several words match when each one does.
export function commandScore(command: PaletteCommand, query: string): number {
  const item = { names: [command.label], keywords: [...(command.keywords ?? []), ...(command.hint ? [command.hint] : [])] }
  const whole = rankScore(item, query)
  if (whole > 0) return whole
  const words = query.trim().split(/\s+/)
  return words.length > 1 && words.every((word) => rankScore(item, word) > 0) ? 1 : 0
}

// Each group's matches best first (ties keep the group's order), and the groups by their best match.
export function rankGroups(groups: readonly PaletteGroup[], query: string): PaletteGroup[] {
  return groups
    .map((group, index) => {
      const scored = group.commands
        .map((command, position) => ({ command, position, score: commandScore(command, query) }))
        .filter((entry) => entry.score > 0)
        .sort((a, b) => b.score - a.score || a.position - b.position)
      return { group: { ...group, commands: scored.map((entry) => entry.command) }, index, best: scored[0]?.score ?? 0 }
    })
    .filter((entry) => entry.best > 0)
    .sort((a, b) => b.best - a.best || a.index - b.index)
    .map((entry) => entry.group)
}

// ---- Recent ----

const RECENT_KEY = "kubeify-palette-recent"
const RECENT_LIMIT = 5
// Recent rows carry their own value: the same command may also show in Go to or among the page's commands.
const RECENT_PREFIX = "recent:"

function readRecent(): string[] {
  try {
    const parsed: unknown = JSON.parse(localStorage.getItem(RECENT_KEY) ?? "[]")
    return Array.isArray(parsed) ? parsed.filter((id): id is string => typeof id === "string").slice(0, RECENT_LIMIT) : []
  } catch {
    return []
  }
}

function remember(id: string): string[] {
  const next = [id, ...readRecent().filter((other) => other !== id)].slice(0, RECENT_LIMIT)
  try {
    localStorage.setItem(RECENT_KEY, JSON.stringify(next))
  } catch {
    // Blocked storage (a private window): Recent stays empty.
  }
  return next
}

function flatten(commands: PaletteCommand[], into: Map<string, PaletteCommand>) {
  for (const command of commands) {
    into.set(command.id, command)
    if (command.kind === "page") flatten(command.commands, into)
  }
  return into
}

function collectPages(commands: PaletteCommand[], into: Extract<PaletteCommand, { kind: "page" }>[] = []) {
  for (const command of commands) {
    if (command.kind === "page") {
      into.push(command)
      collectPages(command.commands, into)
    }
  }
  return into
}

function CommandRow({ command, current }: { command: PaletteCommand; current: boolean }) {
  const Icon = command.icon
  return (
    <CommandItem
      value={command.id}
      label={command.label}
      keywords={command.keywords}
      shortcut={command.shortcut}
      disabled={command.disabled}
      page={command.kind === "page" ? command.id : undefined}
      className={styles.item}
    >
      {Icon ? (
        <CommandItemIcon className={styles.itemIcon}>
          <Icon aria-hidden="true" />
        </CommandItemIcon>
      ) : null}
      <CommandItemText className={styles.itemText}>{command.label}</CommandItemText>
      {command.hint ? <span className={styles.itemHint}>{command.hint}</span> : null}
      {current ? (
        <span className={styles.itemMeta}>
          <Check aria-hidden="true" />
          <span className="visually-hidden">(current)</span>
        </span>
      ) : null}
      {command.shortcut ? (
        <CommandShortcut className={styles.shortcut} render={<kbd />} />
      ) : command.keys ? (
        <span className={styles.keys} aria-hidden="true">
          {command.keys.map((key) => (
            <kbd key={key}>{key}</kbd>
          ))}
        </span>
      ) : null}
      {command.kind === "page" ? <ChevronRight aria-hidden="true" className={styles.chevron} /> : null}
    </CommandItem>
  )
}

// The top bar's search is the dialog's one DialogTrigger (it names the dialog for agents and owns the
// shortcut). On phones the same button shrinks to its icon.
export function CommandPaletteTrigger({ variant = "topbar" }: { variant?: "topbar" }) {
  return (
    <DialogTrigger shortcut="mod+k" className={styles.trigger} data-variant={variant}>
      <Search aria-hidden="true" className={styles.triggerIcon} />
      <span className={styles.triggerLabel}>
        <span className={styles.wide}>Search or jump to…</span>
        <span className={styles.short}>Search</span>
      </span>
      <DialogShortcut className={styles.triggerKbd} render={<kbd />} />
    </DialogTrigger>
  )
}

// The dialog root renders no element: it wraps the shell so both search triggers live inside it.
export function CommandPalette({ children }: { children: ReactNode }) {
  const router = useRouter()
  const palette = usePaletteController()
  const groups = useCommandGroups()
  const { value: theme } = usePreference(colorScheme)
  const [open, setOpen] = usePaletteOpenState()
  const [pages, setPages] = useState<string[]>([])
  // Controlled so every open starts empty: the content stays mounted through its exit transition, and a
  // Ctrl+K pressed before that ends (right after running a command that re-renders a heavy page) would
  // otherwise reopen it with the last search still in the field.
  const [query, setQuery] = useState("")
  // The highlighted command, by identity. When the commands change under it (a resize past the phone
  // breakpoint drops "Table view"), the highlight clears instead of jumping to another command.
  const [highlight, setHighlight] = useState<string | null>(null)
  // Ids of the last commands run, newest first; read again whenever the palette opens.
  const [recent, setRecent] = useState<string[]>([])
  // Whether the highlight was cleared because its command was unregistered (not just filtered out).
  const [lost, setLost] = useState(false)
  // Whether the person moved the highlight (arrows, pointer) since the search last changed.
  const [chosen, setChosen] = useState(false)
  // Where focus was before the palette opened (a field, say, when Cmd/Ctrl+K was pressed in it): closing
  // returns there instead of to the search button.
  const before = useRef<HTMLElement | null>(null)
  useEffect(() => {
    const onFocus = (event: FocusEvent) => {
      const target = event.target
      if (target instanceof HTMLElement && target !== document.body && !target.closest("[data-palette-content]")) before.current = target
    }
    document.addEventListener("focusin", onFocus)
    return () => document.removeEventListener("focusin", onFocus)
  }, [])

  // A command that yields to another one registered now (the shell's "api" link to the page's "open api") is
  // left out everywhere.
  const visibleGroups = useMemo(() => {
    const ids = new Set(groups.flatMap((group) => group.commands.map((command) => command.id)))
    const kept = (command: PaletteCommand) => !command.yieldsTo || !ids.has(command.yieldsTo)
    return groups.map((group) => (group.commands.every(kept) ? group : { ...group, commands: group.commands.filter(kept) })).filter((group) => group.commands.length > 0)
  }, [groups])
  const allCommands = useMemo(() => visibleGroups.flatMap((group) => group.commands), [visibleGroups])
  const byId = useMemo(() => flatten(allCommands, new Map()), [allCommands])
  const subPages = useMemo(() => collectPages(allCommands), [allCommands])
  const currentPage = pages.at(-1)
  const currentPageLabel = currentPage ? byId.get(currentPage)?.label.replace(/…$/, "") : undefined

  // Before anything is typed: Go to, Recent and the page's own commands. Typing searches everything, ranked.
  const browsing = query.trim() === ""
  const shown = useMemo<PaletteGroup[]>(() => {
    if (!browsing) return rankGroups(visibleGroups, query)
    const browse = visibleGroups.filter((group) => !group.catalog)
    const onScreen = new Set(browse.flatMap((group) => group.commands.map((command) => command.id)))
    // A recent id may now be yielded to another command, or be the one another command yields to.
    const resolve = (id: string): PaletteCommand | undefined => {
      const direct = byId.get(id) ?? allCommands.find((command) => command.yieldsTo === id)
      if (direct) return direct
      const hidden = groups.flatMap((group) => group.commands).find((command) => command.id === id)
      return hidden?.yieldsTo ? byId.get(hidden.yieldsTo) : undefined
    }
    const seen = new Set<string>()
    const recentCommands = recent.flatMap((id) => {
      const command = resolve(id)
      if (!command || command.kind === "page" || onScreen.has(command.id) || seen.has(command.id)) return []
      seen.add(command.id)
      return [{ ...command, id: `${RECENT_PREFIX}${command.id}` }]
    })
    const [first, ...rest] = browse
    // Recent goes right after Go to (the first group).
    return [...(first ? [first] : []), ...(recentCommands.length ? [{ id: "recent", label: "Recent", order: 1, commands: recentCommands }] : []), ...rest]
  }, [browsing, visibleGroups, query, recent, byId, allCommands, groups])

  const lookup = (value: string) => byId.get(value.startsWith(RECENT_PREFIX) ? value.slice(RECENT_PREFIX.length) : value)

  // While a search is typed, the best match is highlighted, also when better results arrive later (resources
  // load when the palette opens), until the person moves the highlight themselves. When the highlighted command
  // itself goes away (a resize dropped "Table view"), the highlight stays cleared rather than jumping.
  const subPage = currentPage ? byId.get(currentPage) : undefined
  const best = browsing
    ? undefined
    : subPage?.kind === "page"
      ? rankGroups([{ id: subPage.id, label: subPage.label, order: 0, commands: subPage.commands }], query)[0]?.commands[0]?.id
      : shown[0]?.commands[0]?.id
  // The command the palette highlighted on its own, to notice when it is unregistered.
  const [auto, setAuto] = useState<string | null>(null)
  if (!browsing && !chosen) {
    const gone = auto !== null && !lookup(auto)
    if (gone && !lost) {
      setLost(true)
      setAuto(null)
    } else if (!gone && !lost && (best ?? null) !== auto) setAuto(best ?? null)
  }
  const highlighted = browsing || chosen ? highlight : lost ? null : (best ?? null)

  // Through the page's navigation policy: in the canvas, "api settings" with api open replaces, not pushes.
  const context: PaletteContext = { navigate: (href) => navigate(router, href) }

  const runCommand = async (value: string) => {
    const command = lookup(value)
    if (!command || command.kind === "page") return
    setOpen(false)
    if (command.id !== "account:sign-out") setRecent(remember(command.id))
    if (command.kind === "link") context.navigate(command.href)
    else await command.run(context)
  }

  const isCurrent = (command: PaletteCommand) => command.id === `theme:${theme}`

  return (
    <Dialog
      controller={palette}
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (next) {
          setQuery("")
          setRecent(readRecent())
          setLost(false)
          setChosen(false)
          setAuto(null)
        }
        // Opening highlights the first command (Go to's first), so Enter runs it right away.
        setHighlight(next ? (visibleGroups.find((group) => !group.catalog)?.commands[0]?.id ?? null) : null)
        if (!next) setPages([])
      }}
    >
      {children}
      <DialogBackdrop className={styles.backdrop} data-layer="" />
      <DialogContent
        className={styles.content}
        data-layer=""
        data-palette-content=""
        finalFocus={() => {
          const target = before.current
          return target && target.isConnected && target.getClientRects().length > 0 && !target.closest("[inert]") ? target : undefined
        }}
      >
        <DialogTitle className="visually-hidden">Command palette</DialogTitle>
        <Command
          className={styles.command}
          pages={pages}
          onPagesChange={setPages}
          query={query}
          onQueryChange={(next) => {
            setQuery(next)
            setLost(false)
            setChosen(false)
            setAuto(null)
          }}
          onAction={runCommand}
          // The ranking below decides what shows and in which order; the filter agrees with it, so the best
          // match is highlighted and marked.
          filter={(item, text) => {
            const command = typeof item.value === "string" ? lookup(item.value) : undefined
            return command ? commandScore(command, text) : 0
          }}
          value={highlighted !== null && !lookup(highlighted) ? null : highlighted}
          onValueChange={(next, details) => {
            if (details.reason === "item-removed") {
              details.cancel()
              setLost(highlighted !== null && !lookup(highlighted))
              setHighlight(null)
              return
            }
            if (next !== null) setLost(false)
            if (details.reason === "list-navigation" || details.reason === "item-hover") setChosen(true)
            setHighlight(next)
          }}
        >
          <div className={styles.searchRow}>
            <Search aria-hidden="true" />
            {currentPageLabel ? <span className={styles.pageChip}>{currentPageLabel}</span> : null}
            <CommandInput
              className={styles.input}
              aria-label="Search commands"
              placeholder={currentPageLabel ? "Filter" : "Search projects, servers, or actions"}
              autoComplete="off"
              spellCheck={false}
            />
          </div>
          <CommandEmpty className={styles.empty}>No matching commands.</CommandEmpty>
          <CommandList className={styles.list}>
            <CommandPage>
              {shown.map((group) => (
                <CommandGroup key={group.id} className={styles.group}>
                  <CommandGroupLabel className={styles.groupLabel}>{group.label}</CommandGroupLabel>
                  {group.commands.map((command) => (
                    <CommandRow key={command.id} command={command} current={isCurrent(command)} />
                  ))}
                </CommandGroup>
              ))}
            </CommandPage>
            {subPages.map((page) => (
              <CommandPage key={page.id} value={page.id}>
                {page.commands.map((command) => (
                  <CommandRow key={command.id} command={command} current={isCurrent(command)} />
                ))}
              </CommandPage>
            ))}
          </CommandList>
          <footer className={styles.footer} aria-hidden="true">
            <span>
              <kbd>↑</kbd> <kbd>↓</kbd> to move
            </span>
            <span>
              <kbd>enter</kbd> to open
            </span>
            <span>
              <kbd>esc</kbd> {currentPage ? "to go back" : "to close"}
            </span>
          </footer>
        </Command>
      </DialogContent>
    </Dialog>
  )
}
