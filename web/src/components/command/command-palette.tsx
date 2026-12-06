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
import { navigate } from "@/lib/navigation"
import { useCommandGroups, usePaletteController, type PaletteCommand, type PaletteContext } from "./registry"
import styles from "./command-palette.module.css"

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
  const [open, setOpen] = useState(false)
  const [pages, setPages] = useState<string[]>([])
  // Controlled so every open starts empty: the content stays mounted through its exit transition, and a
  // Ctrl+K pressed before that ends (right after running a command that re-renders a heavy page) would
  // otherwise reopen it with the last search still in the field.
  const [query, setQuery] = useState("")
  // The highlighted command, by identity. When the commands change under it (a resize past the phone
  // breakpoint drops "Table view"), the highlight clears instead of jumping to another command.
  const [highlight, setHighlight] = useState<string | null>(null)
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

  const allCommands = useMemo(() => groups.flatMap((group) => group.commands), [groups])
  const byId = useMemo(() => flatten(allCommands, new Map()), [allCommands])
  const subPages = useMemo(() => collectPages(allCommands), [allCommands])
  const currentPage = pages.at(-1)
  const currentPageLabel = currentPage ? byId.get(currentPage)?.label.replace(/…$/, "") : undefined

  // Through the page's navigation policy: in the canvas, "api settings" with api open replaces, not pushes.
  const context: PaletteContext = { navigate: (href) => navigate(router, href) }

  const runCommand = async (value: string) => {
    const command = byId.get(value)
    if (!command || command.kind === "page") return
    setOpen(false)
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
        if (next) setQuery("")
        // Opening highlights the first command, so Enter runs it right away.
        setHighlight(next ? (groups[0]?.commands[0]?.id ?? null) : null)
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
          onQueryChange={setQuery}
          onAction={runCommand}
          value={highlight !== null && !byId.has(highlight) ? null : highlight}
          onValueChange={(next, details) => {
            if (details.reason === "item-removed") {
              details.cancel()
              setHighlight(null)
              return
            }
            setHighlight(next)
          }}
        >
          <div className={styles.searchRow}>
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
              {groups.map((group) => (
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
