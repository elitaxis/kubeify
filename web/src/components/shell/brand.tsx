import { Link } from "@/components/ui/link"
import { HOME_ROUTE } from "./nav-items"
import styles from "./shell.module.css"

// A cube in two solid pieces, its top lifted off: the only mark. It takes the text color around it, so it follows the
// theme. The site icon draws the same path (src/assets/icon.svg): change both.
export function BrandMark({ className }: { className?: string }) {
  return (
    <span className={className ? `${styles.mark} ${className}` : styles.mark} aria-hidden="true">
      <svg viewBox="0 0 16 16" fill="currentColor" focusable="false">
        <path d="M8 .75 15 4.5 8 8.25 1 4.5zM1 6.6 8 10.35l7-3.75v4.9L8 15.25 1 11.5z" />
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
