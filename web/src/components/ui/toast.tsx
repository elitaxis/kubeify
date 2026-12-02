"use client"

import {
  Toast,
  ToastAction,
  ToastClose,
  ToastDescription,
  ToastRegion,
  ToastTitle,
  createToaster,
} from "@ui-sdk/react/toast"
import { X } from "lucide-react"
import { buttonClass } from "./button"
import { StatusSymbol, type Tone } from "./symbol"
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
    <ToastRegion toaster={notify} className={styles.region} pendingAnnouncement="Working…">
      {(toast) => (
        <Toast className={styles.toast}>
          <span className={styles.mark}>
            <StatusSymbol tone={toneFor[toast.type] ?? "idle"} size="md" />
          </span>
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
