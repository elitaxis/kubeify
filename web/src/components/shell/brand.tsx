import { Link } from "@/components/ui/link"
import { HOME_ROUTE } from "./nav-items"
import styles from "./shell.module.css"

// An ink square with a drawn K: the only mark. It inverts with the theme.
export function BrandMark({ className }: { className?: string }) {
  return (
    <span className={className ? `${styles.mark} ${className}` : styles.mark} aria-hidden="true">
      <svg viewBox="0 0 12 12" focusable="false">
        <path d="M3 1.75v8.5M3 6.25l5.5-4.5M5 4.6l4 5.65" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      </svg>
    </span>
  )
}

export function Brand({ className }: { className?: string }) {
  return (
    <Link to={HOME_ROUTE} className={className ? `${styles.brand} ${className}` : styles.brand} translate="no">
      <BrandMark />
      <span>Kubeify</span>
    </Link>
  )
}
