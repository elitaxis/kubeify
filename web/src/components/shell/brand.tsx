import Link from "next/link"
import { ring } from "@/components/ui/contour"
import styles from "./shell.module.css"

const rings = [
  ring({ cx: 11.6, cy: 12.6, radius: 10.2, wobble: 0.06, phase: 0.4 }),
  ring({ cx: 12.6, cy: 11.6, radius: 6.4, wobble: 0.08, phase: 1.1 }),
]

// The contour mark: two survey rings around a summit.
export function BrandMark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" aria-hidden="true" focusable="false" className={className}>
      {rings.map((d, index) => (
        <path key={d} d={d} fill="none" stroke="currentColor" strokeWidth={index === 0 ? 1.7 : 1.5} strokeLinejoin="round" />
      ))}
      <path d="M13 8.4 15.4 12.4h-4.8Z" fill="currentColor" />
    </svg>
  )
}

export function Brand() {
  return (
    <Link href="/projects" className={styles.brand} translate="no">
      <BrandMark className={styles.brandMark} />
      <span>Kubeify</span>
    </Link>
  )
}
