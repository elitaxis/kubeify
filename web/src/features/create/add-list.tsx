"use client"

import { Command, CommandEmpty, CommandGroup, CommandGroupLabel, CommandInput, CommandItem, CommandItemIcon, CommandList } from "@ui-sdk/react/command"
import { ArrowDown, ArrowUp, Box, FolderGit2, ChevronRight, CornerDownLeft, Database, GitBranch, HardDrive, Layers, LoaderCircle, Search, type LucideIcon } from "lucide-react"
import { useMemo, useState, type ReactNode } from "react"
import type { CatalogueEngine } from "@/lib/api/types"
import { useNow } from "@/lib/data"
import type { RepoChoice } from "./github"
import { pushedAgo, rank, repoName, type AddStep, type Rankable } from "./model"
import styles from "./create.module.css"

export interface AddItem extends Rankable {
  value: string
  // "loading" holds the first place while repositories load, so Enter right after N waits instead of picking
  // whatever row happened to be first.
  step: AddStep | "all-repos" | "loading"
  group: "github" | "database" | "other"
  label: string
  icon: LucideIcon
  mono?: boolean
  meta?: string
  tag?: string
  repo?: RepoChoice
  engine?: string
}

const others: AddItem[] = [
  { value: "image", step: "image", group: "other", label: "Docker image", names: ["Docker image"], keywords: ["container", "registry", "ghcr", "pull"], icon: Box, meta: "any registry" },
  { value: "compose", step: "compose", group: "other", label: "Docker Compose", names: ["Docker Compose"], keywords: ["stack", "yaml", "services"], icon: Layers, meta: "paste or from a repository" },
  { value: "git", step: "git", group: "other", label: "Git URL", names: ["Git URL"], keywords: ["gitlab", "gitea", "bitbucket", "ssh", "repository"], icon: GitBranch, meta: "any Git host" },
  { value: "volume", step: "volume", group: "other", label: "Volume", names: ["Volume"], keywords: ["storage", "disk", "data"], icon: HardDrive, meta: "storage apps can share" },
]

const engineKeywords: Record<string, string[]> = {
  postgres: ["sql", "database", "db", "pg"],
  mysql: ["sql", "database", "db"],
  mariadb: ["sql", "database", "db", "mysql"],
  mongodb: ["nosql", "database", "db", "mongo"],
  redis: ["cache", "queue", "database", "kv"],
  valkey: ["cache", "redis", "database", "kv"],
}

export function repoRows(repos: readonly RepoChoice[], deployedIn: Readonly<Record<string, string[]>>, now: number): AddItem[] {
  return repos.map((repo) => ({
    value: `repo:${repo.full_name}`,
    step: "github",
    group: "github",
    label: repo.full_name,
    names: [repoName(repo.full_name), repo.full_name],
    keywords: ["github", "repository", "deploy"],
    icon: FolderGit2,
    mono: true,
    meta: pushedAgo(repo.pushed_at, now) ?? (repo.private ? "private" : "public"),
    tag: deployedIn[repo.full_name]?.length ? deployedIn[repo.full_name]!.join(", ") : undefined,
    repo,
  }))
}

export function buildItems({
  repos,
  connected,
  engines,
  deployedIn,
  showAllRepos,
  now,
  loading = false,
}: {
  repos: readonly RepoChoice[]
  connected: boolean
  loading?: boolean
  engines: readonly CatalogueEngine[]
  deployedIn: Readonly<Record<string, string[]>>
  showAllRepos: boolean
  now: number
}): { all: AddItem[]; visible: AddItem[] } {
  const repoItems = repoRows(repos, deployedIn, now)
  const connect: AddItem[] = connected
    ? []
    : [{ value: "connect", step: "github", group: "github", label: "Connect GitHub", names: ["Connect GitHub", "GitHub"], keywords: ["repository", "deploy", "app", "install"], icon: FolderGit2, meta: "deploy on every push" }]
  const databases: AddItem[] = engines.map((engine) => ({
    value: `database:${engine.engine}`,
    step: "database",
    group: "database",
    label: engine.label,
    names: [engine.label],
    keywords: [engine.engine, ...(engineKeywords[engine.engine] ?? ["database"])],
    icon: Database,
    meta: engine.versions.find((version) => version.default)?.version ?? engine.versions[0]?.version,
    engine: engine.engine,
  }))
  const all = [...repoItems, ...connect, ...databases, ...others]
  const shownRepos = showAllRepos ? repoItems : repoItems.slice(0, 3)
  const more: AddItem[] =
    !showAllRepos && repoItems.length > 3
      ? [{ value: "all-repos", step: "all-repos", group: "github", label: "All repositories", names: ["All repositories"], icon: ChevronRight, meta: String(repoItems.length) }]
      : []
  const wait: AddItem[] = loading && repoItems.length === 0 ? [{ value: "loading-repos", step: "loading", group: "github", label: "Loading repositories…", names: [], icon: LoaderCircle }] : []
  return { all, visible: [...wait, ...shownRepos, ...more, ...connect, ...databases, ...others] }
}

function Row({ item, disabled, environment }: { item: AddItem; disabled: boolean; environment: string }) {
  const Icon = item.icon
  return (
    <CommandItem value={item.value} disabled={disabled} className={styles.row} data-step={item.step}>
      <CommandItemIcon className={styles.rowIcon}>
        <Icon aria-hidden="true" className={item.step === "loading" ? styles.spin : undefined} />
      </CommandItemIcon>
      <span className={item.mono ? `${styles.rowLabel} mono` : styles.rowLabel} translate={item.mono ? "no" : undefined}>
        {item.label}
      </span>
      {item.tag ? (
        <span className={styles.rowTag}>
          in {environment}: {item.tag}
        </span>
      ) : null}
      {item.meta ? <span className={item.group === "database" || item.step === "all-repos" ? `${styles.rowMeta} mono` : styles.rowMeta}>{item.meta}</span> : null}
      <CornerDownLeft aria-hidden="true" className={styles.rowEnter} />
    </CommandItem>
  )
}

const groupLabels: Record<AddItem["group"], string> = { github: "Deploy from GitHub", database: "Database", other: "Other sources" }

export function AddList({
  items,
  visible,
  query,
  onQueryChange,
  restore,
  onChoose,
  canCreate,
  environment,
  githubAccount,
  autoFocus,
  notice,
  keys,
}: {
  items: readonly AddItem[]
  visible: readonly AddItem[]
  query: string
  onQueryChange: (query: string) => void
  // The row to highlight when coming back from a step.
  restore: string | null
  onChoose: (item: AddItem) => void
  canCreate: boolean
  environment: string
  githubAccount?: string
  autoFocus: boolean
  notice?: ReactNode
  keys: boolean
}) {
  const ranked = useMemo(() => (query.trim() ? rank(items, query) : null), [items, query])
  const byValue = useMemo(() => new Map([...items, ...visible].map((item) => [item.value, item])), [items, visible])
  const groups = (["github", "database", "other"] as const).map((group) => ({ group, rows: visible.filter((item) => item.group === group) })).filter((entry) => entry.rows.length > 0)
  // The first row stays highlighted while rows arrive (repositories load after databases), so N then Enter picks
  // the newest repository, until the person moves the highlight themselves.
  const order = ranked ?? groups.flatMap((entry) => entry.rows)
  const first = order.find((item) => canCreate || item.step === "all-repos" || item.step === "loading")?.value ?? null
  const [highlight, setHighlight] = useState<string | null>(restore)
  const [moved, setMoved] = useState(Boolean(restore))
  const [seenFirst, setSeenFirst] = useState(first)
  if (seenFirst !== first) {
    setSeenFirst(first)
    if (!moved) setHighlight(first)
  }
  return (
    <Command
      className={styles.list}
      filter={false}
      query={query}
      onQueryChange={(next) => onQueryChange(next)}
      value={highlight !== null && !byValue.has(highlight) ? null : highlight}
      onValueChange={(next, details) => {
        if (details.reason === "list-navigation" || details.reason === "item-hover") setMoved(true)
        else if (details.reason === "input-change") setMoved(false)
        setHighlight(next)
      }}
      loop
      onAction={(value) => {
        const item = byValue.get(value)
        if (item) onChoose(item)
      }}
    >
      <div className={styles.searchRow}>
        <Search aria-hidden="true" />
        <CommandInput
          className={styles.search}
          aria-label="Search repositories, databases and images"
          placeholder="Search repositories, databases, images…"
          autoComplete="off"
          spellCheck={false}
          autoFocus={autoFocus}
          data-add-search=""
        />
      </div>
      <div className={styles.listBody}>
        {notice}
        <CommandEmpty className={styles.empty}>Nothing matches “{query.trim()}”. Try a repository, an engine or “image”.</CommandEmpty>
        <CommandList className={styles.listbox} aria-label="Things you can add" data-add-list="">
          {ranked ? (
            <CommandGroup className={styles.group}>
              <CommandGroupLabel className={styles.groupLabel}>Best matches</CommandGroupLabel>
              {ranked.map((item) => (
                <Row key={item.value} item={item} disabled={!canCreate && item.step !== "all-repos" && item.step !== "loading"} environment={environment} />
              ))}
            </CommandGroup>
          ) : (
            groups.map(({ group, rows }) => (
              <CommandGroup key={group} className={styles.group}>
                <CommandGroupLabel className={styles.groupLabel}>
                  {groupLabels[group]}
                  {group === "github" && githubAccount ? <span className={styles.groupHint}> · {githubAccount}</span> : null}
                </CommandGroupLabel>
                {rows.map((item) => (
                  <Row key={item.value} item={item} disabled={!canCreate && item.step !== "all-repos" && item.step !== "loading"} environment={environment} />
                ))}
              </CommandGroup>
            ))
          )}
        </CommandList>
      </div>
      <footer className={styles.listFoot} aria-hidden="true">
        <span>
          <kbd>
            <ArrowUp />
          </kbd>
          <kbd>
            <ArrowDown />
          </kbd>{" "}
          move
        </span>
        <span>
          <kbd>
            <CornerDownLeft />
          </kbd>{" "}
          choose
        </span>
        <span>
          <kbd>esc</kbd> close
        </span>
        {keys ? (
          <span className={styles.listFootEnd}>
            From the canvas: <kbd data-shortcut-hint="">N</kbd>
          </span>
        ) : null}
      </footer>
    </Command>
  )
}

export function useListNow(): number {
  return useNow(60_000)
}
