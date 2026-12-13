"use client"

import { Toast, ToastAction, ToastClose, ToastDescription, ToastRegion, ToastTitle, createToaster } from "@ui-sdk/react/toast"
import { X } from "lucide-react"
import { useEffect } from "react"
import { buttonClass } from "./button"
import { StatusDot, type Tone } from "./status"
import styles from "./toast.module.css"

// One queue for the app: notify("Deploy queued"), notify.success(...), notify.error(...).
export const notify = createToaster()

const toneFor: Record<string, Tone> = {
  success: "success",
  error: "danger",
  warning: "warning",
  loading: "progress",
  info: "idle",
  default: "idle",
}

// The toast region is a persistent top-layer popover that ui-sdk hides and re-shows whenever another popup opens
// inside a dialog, to stay on top. Each re-show fires `toggle` on the region. Password managers' inline menus
// (Bitwarden's, appended inside the open dialog) answer every `toggle` by re-showing themselves, which ui-sdk sees
// as a popup opening in the dialog and answers by re-showing the region: a loop that makes Bitwarden disable its
// menu with "This page is interfering with the Bitwarden experience". The region's re-shows are internal stacking,
// not something opening, so keep them from the rest of the page (ui-sdk itself ignores them).
export function ToastViewport() {
  useEffect(() => {
    // A listener per mount, so one viewport unmounting never removes another's.
    const hideRegionToggles = (event: Event) => {
      if (event.target instanceof Element && event.target.matches('[data-slot="toast-region"]')) event.stopImmediatePropagation()
    }
    window.addEventListener("toggle", hideRegionToggles, true)
    return () => window.removeEventListener("toggle", hideRegionToggles, true)
  }, [])

  return (
    <ToastRegion toaster={notify} className={styles.region} aria-label="Status messages" pendingAnnouncement="Working…">
      {(toast) => (
        <Toast className={styles.toast}>
          <StatusDot tone={toneFor[toast.type] ?? "idle"} className={styles.dot} />
          <div className={styles.text}>
            <ToastTitle className={styles.title} />
            <ToastDescription className={styles.description} />
          </div>
          {toast.action ? <ToastAction className={buttonClass({ variant: "secondary", size: "sm", className: styles.action })} /> : null}
          <ToastClose className={buttonClass({ variant: "ghost", size: "sm", iconOnly: true, className: styles.close })} aria-label="Dismiss">
            <X aria-hidden="true" />
          </ToastClose>
        </Toast>
      )}
    </ToastRegion>
  )
}
