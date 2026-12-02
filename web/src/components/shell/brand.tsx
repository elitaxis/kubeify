import Link from "next/link"
import styles from "./shell.module.css"

export function Brand() {
  return (
    <Link href="/projects" className={styles.brand} translate="no">
      <svg viewBox="0 0 24 24" aria-hidden="true" className={styles.brandMark}>
        <rect x="2.75" y="2.75" width="18.5" height="18.5" rx="5" fill="var(--color-accent)" />
        <path
          d="M8.5 7v10M8.5 12.25 14.75 7M10.9 10.3 15.5 17"
          fill="none"
          stroke="var(--color-accent-text)"
          strokeWidth="1.9"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      <span>Kubeify</span>
    </Link>
  )
}
