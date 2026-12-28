import { Menu, MenuContent, MenuGroup, MenuGroupLabel, MenuItem, MenuItemIndicator, MenuRadioGroup, MenuRadioItem, MenuSeparator, MenuTrigger } from "@ui-sdk/react/menu"
import { Check, ChevronDown, ChevronsUpDown, Lock, Plus } from "lucide-react"
import { Link } from "@/components/ui/link"
import { StatusDot, type Tone } from "@/components/ui/status"
import type { AppLink } from "@/lib/links"
import styles from "./canvas.module.css"

export interface EnvironmentChoice {
  slug: string
  name: string
  protected: boolean
  tone: Tone
  // "1 of 5 running", "Deploy freeze until 18:00", "Deploying"
  summary: string
  count?: number
}

// The environment switcher in the top bar: a menu of radio items, each with its status dot and the
// protected lock. Choosing one is a route change; Escape returns focus to the button.
export function EnvironmentSwitcher({
  environments,
  current,
  onSelect,
  onNew,
}: {
  environments: readonly EnvironmentChoice[]
  current: string
  onSelect: (slug: string) => void
  // "New environment…" at the end of the menu (people who may create one).
  onNew?: () => void
}) {
  const selected = environments.find((env) => env.slug === current) ?? environments[0]
  if (!selected) return null
  return (
    <Menu>
      <MenuTrigger className={styles.envButton} aria-label={`Environment: ${selected.name}${selected.protected ? ", protected" : ""}, ${selected.summary}`} data-focus-key="environment">
        <StatusDot tone={selected.tone} />
        <span translate="no">{selected.name}</span>
        {selected.protected ? <Lock aria-hidden="true" className={styles.envLock} /> : null}
        <ChevronDown aria-hidden="true" className={styles.envChevron} />
      </MenuTrigger>
      <MenuContent className={styles.envMenu} side="bottom" align="start" sideOffset={6}>
        <MenuRadioGroup
          value={selected.slug}
          onValueChange={(value) => {
            if (typeof value === "string" && value !== selected.slug) onSelect(value)
          }}
        >
          <MenuGroupLabel className={styles.menuLabel}>Environments</MenuGroupLabel>
          {environments.map((env) => (
            <MenuRadioItem key={env.slug} value={env.slug} closeOnSelect className={styles.envItem} label={env.name}>
              <MenuItemIndicator keepMounted className={styles.envCheck}>
                {env.slug === selected.slug ? <Check aria-hidden="true" /> : null}
              </MenuItemIndicator>
              <span className={styles.envName}>
                <StatusDot tone={env.tone} />
                <span translate="no">{env.name}</span>
                {env.protected ? (
                  <>
                    <Lock aria-hidden="true" className={styles.envLock} />
                    <span className="visually-hidden">, protected</span>
                  </>
                ) : null}
              </span>
              {env.count !== undefined ? <span className={styles.envCount}>{env.count === 1 ? "1 resource" : `${env.count} resources`}</span> : <span />}
              <span className={styles.envSummary}>
                <span className="visually-hidden">, </span>
                {env.summary}
              </span>
            </MenuRadioItem>
          ))}
        </MenuRadioGroup>
        {onNew ? (
          <>
            <MenuSeparator className={styles.menuSeparator} />
            <MenuItem className={`${styles.menuItem} ${styles.menuAction}`} onClick={onNew}>
              <Plus aria-hidden="true" className={styles.menuIcon} />
              New environment…
            </MenuItem>
          </>
        ) : null}
      </MenuContent>
    </Menu>
  )
}

export interface ProjectChoice {
  id: string
  name: string
  link: AppLink
}

// The project crumb: a menu of the org's projects (it replaced the sidebar's nested project list).
export function ProjectSwitcher({ projects, current, settingsLink }: { projects: readonly ProjectChoice[]; current: ProjectChoice; settingsLink?: AppLink }) {
  return (
    <Menu>
      <MenuTrigger className={styles.crumbButton} aria-label={`Project: ${current.name}. Switch project`}>
        <span translate="no">{current.name}</span>
        <ChevronsUpDown aria-hidden="true" />
      </MenuTrigger>
      <MenuContent className={styles.envMenu} side="bottom" align="start" sideOffset={6}>
        <MenuGroup>
          <MenuGroupLabel className={styles.menuLabel}>Projects</MenuGroupLabel>
          {projects.map((project) => (
            <MenuItem key={project.id} className={styles.menuItem} render={<Link {...project.link} current={project.id === current.id ? "page" : undefined} />}>
              <span translate="no">{project.name}</span>
              {project.id === current.id ? <Check aria-hidden="true" className={styles.menuCheck} /> : null}
            </MenuItem>
          ))}
        </MenuGroup>
        <MenuSeparator className={styles.menuSeparator} />
        <MenuItem className={styles.menuItem} render={<Link to="/projects" />}>
          All projects
        </MenuItem>
        {settingsLink ? (
          <MenuItem className={styles.menuItem} render={<Link {...settingsLink} />}>
            Project settings
          </MenuItem>
        ) : null}
      </MenuContent>
    </Menu>
  )
}
