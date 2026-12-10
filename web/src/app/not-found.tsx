import type { Metadata } from "next"
import Link from "next/link"
import { HOME_ROUTE } from "@/components/shell/nav-items"
import { buttonClass } from "@/components/ui/button-class"
import styles from "./not-found.module.css"

export const metadata: Metadata = { title: "Page not found" }

export default function NotFound() {
  return (
    <main id="main" className={styles.page}>
      <h1 className={styles.title}>Page not found</h1>
      <p className={styles.text}>The page you’re looking for doesn’t exist or has moved.</p>
      <Link href={HOME_ROUTE} className={buttonClass({ variant: "primary", className: styles.link })}>
        Go to Overview
      </Link>
    </main>
  )
}
