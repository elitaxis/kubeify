import type { ErrorComponentProps } from "@tanstack/react-router"
import { useEffect, useState } from "react"
import { Button } from "@/components/ui/button"
import { buttonClass } from "@/components/ui/button-class"
import { Link } from "@/components/ui/link"
import { HOME_ROUTE } from "./nav-items"
import styles from "./message-page.module.css"

export function NotFound() {
  return (
    <main id="main" className={styles.page}>
      <h1 className={styles.title}>Page not found</h1>
      <p className={styles.text}>The page you’re looking for doesn’t exist or has moved.</p>
      <Link to={HOME_ROUTE} className={buttonClass({ variant: "primary", className: styles.link })}>
        Go to Overview
      </Link>
    </main>
  )
}

const NEXT = "0"
const DONE = "1"

// Kubeify was updated while this tab was open: the page's styles are gone from the server under their old name. The
// router reloads by itself for a missing script, but Vite asks for the styles first and gives up on them. The key to
// remember the reload by, so a file that is really missing doesn't reload for ever; null for any other error.
function reloadKey(error: unknown): string | null {
  if (!(error instanceof Error) || !error.message.startsWith("Unable to preload CSS")) return null
  const key = `kubeify-reloaded:${error.message}`
  try {
    if (sessionStorage.getItem(key) === DONE) return null
    // Takes the room now: without storage there is no telling a second time, so no reload at all.
    sessionStorage.setItem(key, NEXT)
    return key
  } catch {
    return null
  }
}

// A page that broke while rendering or loading its code. What the API answers is shown by the screens themselves.
export function RouteError({ error }: ErrorComponentProps) {
  const [key] = useState(() => reloadKey(error))
  useEffect(() => {
    if (!key) return
    sessionStorage.setItem(key, DONE)
    window.location.reload()
  }, [key])
  if (key) return null
  return (
    <main id="main" className={styles.page} role="alert">
      <h1 className={styles.title}>This page stopped working</h1>
      <p className={styles.text}>{(error instanceof Error && error.message) || "Something went wrong while showing it."}</p>
      <Button variant="primary" className={styles.link} onClick={() => window.location.reload()}>
        Reload the page
      </Button>
    </main>
  )
}
