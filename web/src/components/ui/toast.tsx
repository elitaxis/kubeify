"use client"

import { Toast, ToastAction, ToastClose, ToastDescription, ToastRegion, ToastTitle, createToaster } from "@ui-sdk/react/toast"
import { X } from "lucide-react"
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

export function ToastViewport() {
  return (
    <ToastRegion toaster={notify} className={styles.region} aria-label="Status messages" pendingAnnouncement="Working…">
      {(toast) => (
        <Toast className={styles.toast}>
          <StatusDot tone={toneFor[toast.type] ?? "idle"} className={styles.dot} />
          <div className={styles.text}>
            <ToastTitle className={styles.title} />
            <ToastDescription className={styles.description} />
          </div>
          <div className={styles.actions}>
            {toast.action ? <ToastAction className={buttonClass({ variant: "secondary", size: "sm" })} /> : null}
            <ToastClose className={buttonClass({ variant: "ghost", size: "sm", iconOnly: true })} aria-label="Dismiss">
              <X aria-hidden="true" />
            </ToastClose>
          </div>
        </Toast>
      )}
    </ToastRegion>
  )
}
