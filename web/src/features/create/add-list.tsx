"use client"

import { Command, CommandEmpty, CommandGroup, CommandGroupLabel, CommandInput, CommandItem, CommandItemIcon, CommandList } from "@ui-sdk/react/command"
import { ArrowDown, ArrowUp, Box, FolderGit2, ChevronRight, CornerDownLeft, Database, GitBranch, HardDrive, Layers, LoaderCircle, Search, type LucideIcon } from "lucide-react"
import { useMemo, useState, type ReactNode } from "react"
import type { CatalogueEngine } from "@/lib/api/types"
import { useNow } from "@/lib/data"
import { rank, type Rankable } from "@/lib/rank"
import type { RepoChoice } from "./github"
import { pushedAgo, repoName, sourceLabels, type AddStep } from "./model"
import styles from "./create.module.css"

// What the person has or needs, in the order the list shows them.
const groupOrder = ["code", "app", "data"] as const
type AddGroup = (typeof groupOrder)[number]
const groupLabels: Record<AddGroup, string> = { code: "Your own code", app: "Ready-made apps", data: "Databases and storage" }

export interface AddItem extends Rankable {
  value: string
  // "loading" holds the first place while repositories load, so Enter right after N waits instead of picking
  // whatever row happened to be first.
  step: AddStep | "all-repos" | "loading"
  group: AddGroup
  label: string
  // One plain line under the label: what it's for, with the technical name or examples people may know.
  description?: string
  icon: LucideIcon
  mono?: boolean
  meta?: string
  tag?: string
  repo?: RepoChoice
  engine?: string
}

// The technical names stay searchable, and so does every example a description mentions.
const otherCode: AddItem = {
  value: "git",
  step: "git",
  group: "code",
  label: sourceLabels.git,
  description: "Use a Git URL, such as one from GitLab or Bitbucket",
  names: ["Git URL", sourceLabels.git],
  keywords: ["gitlab", "gitea", "bitbucket", "ssh", "repository"],
  icon: GitBranch,
}
const readyMade: AddItem[] = [
  {
    value: "image",
    step: "image",
    group: "app",
    label: sourceLabels.image,
    description: "Run a Docker image, such as WordPress or Grafana",
    names: ["Docker image", sourceLabels.image],
    keywords: ["container", "registry", "ghcr", "pull", "wordpress", "grafana"],
    icon: Box,
  },
  {
    value: "compose",
    step: "compose",
    group: "app",
    label: sourceLabels.compose,
    description: "Use a Docker Compose file, pasted or from a repository",
    names: ["Docker Compose", sourceLabels.compose],
    keywords: ["stack", "yaml", "services"],
    icon: Layers,
  },
]
const storage: AddItem = {
  value: "volume",
  step: "volume",
  group: "data",
  label: "Storage",
  description: "Keep files that several apps can use",
  names: ["Storage", "Volume"],
  keywords: ["volume", "storage", "disk", "data", "files"],
  icon: HardDrive,
}

const engineKeywords: Record<string, string[]> = {
  postgres: ["sql", "database", "db", "pg"],
  mysql: ["sql", "database", "db", "wordpress"],
  mariadb: ["sql", "database", "db", "mysql"],
  mongodb: ["nosql", "database", "db", "mongo"],
  redis: ["cache", "queue", "database", "kv"],
  valkey: ["cache", "redis", "database", "kv"],
}

// An engine the catalogue adds later shows its name and version alone.
const engineDescriptions: Record<string, string> = {
  postgres: "A good first choice for most apps",
  mysql: "Used by WordPress and many other websites",
  mariadb: "Works with most apps made for MySQL",
  mongodb: "Stores flexible documents instead of tables",
  redis: "Fast data for caches and queues",
  valkey: "Open-source alternative to Redis",
}

export function repoRows(repos: readonly RepoChoice[], deployedIn: Readonly<Record<string, string[]>>, now: number): AddItem[] {
  return repos.map((repo) => ({
    value: `repo:${repo.full_name}`,
    step: "github",
    group: "code",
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
    : [{ value: "connect", step: "github", group: "code", label: "Connect GitHub", names: ["Connect GitHub", "GitHub"], keywords: ["repository", "deploy", "app", "install"], icon: FolderGit2, description: "Choose a website or app from your GitHub account" }]
  const databases: AddItem[] = engines.map((engine) => ({
    value: `database:${engine.engine}`,
    step: "database",
    group: "data",
    label: engine.label,
    description: engineDescriptions[engine.engine],
    names: [engine.label],
    keywords: [engine.engine, ...(engineKeywords[engine.engine] ?? ["database"])],
    icon: Database,
    meta: engine.versions.find((version) => version.default)?.version ?? engine.versions[0]?.version,
    engine: engine.engine,
  }))
  const rest = [...connect, otherCode, ...readyMade, ...databases, storage]
  const all = [...repoItems, ...rest]
  const shownRepos = showAllRepos ? repoItems : repoItems.slice(0, 3)
  const more: AddItem[] =
    !showAllRepos && repoItems.length > 3
      ? [{ value: "all-repos", step: "all-repos", group: "code", label: "All repositories", names: ["All repositories"], icon: ChevronRight, meta: String(repoItems.length) }]
      : []
  const wait: AddItem[] = loading && repoItems.length === 0 ? [{ value: "loading-repos", step: "loading", group: "code", label: "Loading repositories…", names: [], icon: LoaderCircle }] : []
  return { all, visible: [...wait, ...shownRepos, ...more, ...rest] }
}

function Row({ item, disabled, environment }: { item: AddItem; disabled: boolean; environment: string }) {
  const Icon = item.icon
  return (
    <CommandItem value={item.value} disabled={disabled} className={styles.row} data-step={item.step}>
      <CommandItemIcon className={styles.rowIcon}>
        <Icon aria-hidden="true" className={item.step === "loading" ? styles.spin : undefined} />
      </CommandItemIcon>
      <span className={styles.rowText}>
        <span className={item.mono ? `${styles.rowLabel} mono` : styles.rowLabel} translate={item.mono ? "no" : undefined}>
          {item.label}
        </span>
        {item.description ? <span className={styles.rowDescription}>{item.description}</span> : null}
      </span>
      {item.tag ? (
        <span className={styles.rowTag}>
          in {environment} as {item.tag}
        </span>
      ) : null}
      {item.meta ? <span className={item.step === "database" || item.step === "all-repos" ? `${styles.rowMeta} mono` : styles.rowMeta}>{item.meta}</span> : null}
      <CornerDownLeft aria-hidden="true" className={styles.rowEnter} />
    </CommandItem>
  )
}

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
  repositoriesOnly = false,
  notice,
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
  repositoriesOnly?: boolean
  notice?: ReactNode
}) {
  const ranked = useMemo(() => (query.trim() ? rank(items, query) : null), [items, query])
  const byValue = useMemo(() => new Map([...items, ...visible].map((item) => [item.value, item])), [items, visible])
  const groups = groupOrder.map((group) => ({ group, rows: visible.filter((item) => item.group === group) })).filter((entry) => entry.rows.length > 0)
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
          aria-label={repositoriesOnly ? "Search repositories" : "Search repositories, apps, databases and storage"}
          placeholder={repositoriesOnly ? "Search repositories…" : "Search code, apps, databases, storage…"}
          autoComplete="off"
          spellCheck={false}
          autoFocus={autoFocus}
          data-add-search=""
        />
      </div>
      <div className={styles.listBody} tabIndex={0} role="region" aria-label="Choices">
        {notice}
        <CommandEmpty className={styles.empty}>Nothing matches “{query.trim()}”. {repositoriesOnly ? "Try another repository name." : "Try a repository name, “database” or “storage”."}</CommandEmpty>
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
                  {group === "code" && githubAccount ? <span className={styles.groupHint}> · {githubAccount} on GitHub</span> : null}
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
      </footer>
    </Command>
  )
}

export function useListNow(): number {
  return useNow(60_000)
}
