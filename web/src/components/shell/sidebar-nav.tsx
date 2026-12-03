"use client"

import Link from "next/link"
import { usePathname } from "next/navigation"
import { StatusDot } from "@/components/ui/status"
import { isCurrentPath, navItems } from "./nav-items"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

export function SidebarNav({
  label,
  workspace,
  onNavigate,
}: {
  label: string
  workspace?: Workspace
  onNavigate?: () => void
}) {
  const pathname = usePathname()
  return (
    <nav aria-label={label} className={styles.nav}>
      <ul className={styles.navList}>
        {navItems.map((item) => {
          const current = isCurrentPath(pathname, item.href)
          const Icon = item.icon
          const projects = item.href === "/projects" ? workspace?.projects : undefined
          const approvals = item.href === "/projects" && workspace?.approvals && workspace.approvals.count > 0 ? workspace.approvals : undefined
          const count = item.href === "/servers" ? workspace?.serverCount : undefined
          return (
            <li key={item.href}>
              <Link href={item.href} className={styles.navLink} aria-current={current ? "page" : undefined} onClick={onNavigate}>
                <Icon aria-hidden="true" />
                {item.label}
                {count !== undefined ? <span className={styles.navCount}>{count}</span> : null}
              </Link>
              {(projects && projects.length > 0) || approvals ? (
                <ul className={styles.subnav} aria-label="Projects">
                  {approvals ? (
                    <li>
                      <Link href={approvals.href} className={styles.subLink} aria-current={pathname.startsWith(approvals.href) ? "true" : undefined} onClick={onNavigate}>
                        Approvals
                        <span className={styles.navCount}>
                          {approvals.count}
                          <span className="visually-hidden"> waiting for you</span>
                        </span>
                      </Link>
                    </li>
                  ) : null}
                  {(projects ?? []).map((project) => {
                    const inside = project.paths?.includes(pathname) ?? pathname === project.href
                    return (
                      <li key={project.id ?? project.href}>
                        <Link href={project.href} className={styles.subLink} aria-current={inside ? "true" : undefined} onClick={onNavigate} translate="no">
                          {project.name}
                          {project.tone ? (
                            <>
                              <StatusDot tone={project.tone} className={styles.subDot} />
                              <span className="visually-hidden">, {project.toneLabel}</span>
                            </>
                          ) : null}
                        </Link>
                      </li>
                    )
                  })}
                </ul>
              ) : null}
            </li>
          )
        })}
      </ul>
    </nav>
  )
}
