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
          return (
            <li key={item.href}>
              <Link
                href={item.href}
                className={styles.navLink}
                aria-current={current ? "page" : undefined}
                onClick={onNavigate}
              >
                <svg viewBox="0 0 10 10" aria-hidden="true" focusable="false" className={styles.here}>
                  <circle cx="5" cy="5" r="4.2" fill="none" stroke="currentColor" strokeWidth="1.2" />
                  <circle cx="5" cy="5" r="2" fill="currentColor" />
                </svg>
                {item.label}
              </Link>
            </li>
          )
        })}
      </ul>
    </nav>
  )
}
