"use client"

import Link from "next/link"
import { usePathname } from "next/navigation"
import { isCurrentPath, navItems } from "./nav-items"
import styles from "./shell.module.css"

export function SidebarNav({ label, onNavigate }: { label: string; onNavigate?: () => void }) {
  const pathname = usePathname()
  return (
    <nav aria-label={label} className={styles.nav}>
      <ul className={styles.navList}>
        {navItems.map((item) => {
          const current = isCurrentPath(pathname, item.href)
          const Icon = item.icon
          return (
            <li key={item.href}>
              <Link
                href={item.href}
                className={styles.navLink}
                aria-current={current ? "page" : undefined}
                onClick={onNavigate}
              >
                <Icon aria-hidden="true" className={styles.navIcon} />
                {item.label}
              </Link>
            </li>
          )
        })}
      </ul>
    </nav>
  )
}
