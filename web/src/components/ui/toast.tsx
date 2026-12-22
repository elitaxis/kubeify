"use client"

import { Toast, ToastAction, ToastClose, ToastDescription, ToastRegion, ToastTitle, createToaster, type ToastOptions, type ToastType } from "@ui-sdk/react/toast"
import { CircleAlert, CircleCheck, Info, LoaderCircle, TriangleAlert, X, type LucideIcon } from "lucide-react"
import { useEffect, type ReactNode } from "react"
import { buttonClass } from "./button"
import styles from "./toast.module.css"

type Options = ToastOptions<string>
type Show = (message: string | Options, options?: Options) => string

const toaster = createToaster()

// Success says one thing and leaves. A warning or an error stays long enough to read twice (more for a longer one);
// ui-sdk stops every timer while the pointer or focus is in the toasts, or the window is in the background.
function durationFor(type: ToastType, options: Options): number | undefined {
  const length = `${options.title ?? ""}${options.description ?? ""}`.length
  const reading = length * 60
  if (type === "loading") return undefined
  if (type === "error") return Math.max(10_000, 4000 + 2 * reading)
  if (type === "warning") return Math.max(8000, 3000 + 2 * reading)
  return Math.max(options.action ? 7000 : 4000, 2000 + reading)
}

// The same thing said twice is one toast: without an id of its own a toast is known by what it says, so a repeat
// restarts the one that's showing instead of stacking a copy.
function sameWords(type: ToastType, options: Options): string {
  let hash = 5381
  for (const char of `${options.title ?? ""}\u0000${options.description ?? ""}`) hash = (Math.imul(hash, 33) ^ char.codePointAt(0)!) >>> 0
  return `toast-${type}-${hash.toString(36)}`
}

function complete(type: ToastType, message: string | Options, options?: Options): Options {
  const all: Options = { ...(typeof message === "string" ? { title: message } : message), ...options, type }
  return { ...all, id: all.id ?? sameWords(type, all), duration: all.duration ?? durationFor(type, all) }
}

const show =
  (type: ToastType): Show =>
  (message, options) =>
    toaster(complete(type, message, options))

type Settled<Value> = string | Options | ((value: Value) => string | Options)
interface PromiseMessages<Value> {
  loading: string | Options
  // Without one the toast goes: the page shows the result.
  success?: Settled<Value>
  error?: Settled<unknown>
}

// The loading toast turns into its result, in place. What came back can say it went wrong too (`type: "error"`).
function follow<Value>(promise: Promise<Value> | (() => Promise<Value>), messages: PromiseMessages<Value>): string {
  const id = show("loading")(messages.loading)
  const settle = <Result,>(type: ToastType, message: Settled<Result> | undefined, value: Result) => {
    if (message === undefined) return toaster.dismiss(id)
    const said = typeof message === "function" ? message(value) : message
    const options: Options = typeof said === "string" ? { title: said } : said
    const kind = options.type ?? type
    const shown = toaster.update(id, { description: undefined, action: undefined, ...options, type: kind, duration: options.duration ?? durationFor(kind, options) })
    // Closing the loading toast is no answer to what went wrong afterwards.
    if (!shown && (kind === "error" || kind === "warning")) show(kind)(options)
  }
  ;(typeof promise === "function" ? promise() : promise).then(
    (value) => settle("success", messages.success, value),
    (error: unknown) => settle("error", messages.error, error),
  )
  return id
}

// One queue for the app: notify("Deploy queued"), notify.success(...), notify.error(...). Toast what happened somewhere
// else, later or out of sight; what the page already shows, or an error that belongs to a field, isn't a toast.
export const notify: Show & {
  success: Show
  error: Show
  info: Show
  warning: Show
  loading: Show
  // Shows the loading message, then turns the same toast into the result.
  promise: <Value>(promise: Promise<Value> | (() => Promise<Value>), messages: PromiseMessages<Value>) => string
  update: (id: string, options: string | Options) => boolean
  dismiss: (id?: string) => void
} = Object.assign(show("default"), {
  success: show("success"),
  error: show("error"),
  info: show("info"),
  warning: show("warning"),
  loading: show("loading"),
  promise: follow,
  update: (id: string, options: string | Options) => toaster.update(id, options),
  dismiss: (id?: string) => toaster.dismiss(id),
})

const icons: Record<ToastType, LucideIcon> = {
  success: CircleCheck,
  error: CircleAlert,
  warning: TriangleAlert,
  loading: LoaderCircle,
  info: Info,
  default: Info,
}

const GAP = 12

// Bars people act on at the bottom of the window (a panel's or a dialog's footer, the chat composer, a save row) carry
// `data-toast-clear`. The toasts sit above any that would be under them.
function placeAbove(region: HTMLElement) {
  region.style.removeProperty("--clear")
  const box = region.getBoundingClientRect()
  let top = box.top
  let bottom = box.bottom
  let clear = 0
  const bars = [...document.querySelectorAll<HTMLElement>("[data-toast-clear]")]
    .map((bar) => bar.getBoundingClientRect())
    .filter((bar) => bar.width > 0 && bar.height > 0 && bar.left < box.right && bar.right > box.left && bar.top < window.innerHeight)
    .sort((a, b) => b.top - a.top)
  for (const bar of bars) {
    if (bar.top >= bottom || bar.bottom <= top) continue
    const up = bottom - bar.top + GAP
    clear += up
    top -= up
    bottom -= up
  }
  if (clear > 0 && top > 0) region.style.setProperty("--clear", `${Math.round(clear)}px`)
}

function useClearance() {
  useEffect(() => {
    let frame = 0
    const place = () => {
      cancelAnimationFrame(frame)
      frame = requestAnimationFrame(() => {
        const region = document.querySelector<HTMLElement>('[data-slot="toast-region"]')
        if (region) placeAbove(region)
      })
    }
    place()
    // What's at the bottom changes under a toast that stays: a panel opens, a page loads, the window turns.
    const observer = new MutationObserver((records) => {
      if (records.some((record) => !(record.target instanceof Element && record.target.closest('[data-slot="toast-region"]')))) place()
    })
    observer.observe(document.body, { childList: true, subtree: true })
    window.addEventListener("resize", place)
    window.addEventListener("scroll", place, { capture: true, passive: true })
    return () => {
      cancelAnimationFrame(frame)
      observer.disconnect()
      window.removeEventListener("resize", place)
      window.removeEventListener("scroll", place, { capture: true })
    }
  }, [])
}

function ToastBody({ type, action }: { type: ToastType; action: ReactNode }) {
  useClearance()
  const Icon = icons[type]
  return (
    <>
      <Icon aria-hidden="true" className={styles.icon} />
      <div className={styles.text}>
        <ToastTitle className={styles.title} />
        <ToastDescription className={styles.description} />
      </div>
      {action}
      <ToastClose className={styles.close} aria-label="Dismiss">
        <X aria-hidden="true" />
      </ToastClose>
    </>
  )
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
    <ToastRegion toaster={toaster} className={styles.region} aria-label="Status messages" pendingAnnouncement="Working…">
      {(toast) => (
        <Toast className={styles.toast}>
          <ToastBody type={toast.type} action={toast.action ? <ToastAction className={buttonClass({ variant: "secondary", size: "sm", className: styles.action })} /> : null} />
        </Toast>
      )}
    </ToastRegion>
  )
}
