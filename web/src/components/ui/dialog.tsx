import { useSelector } from "@tanstack/react-form"
import {
  AlertDialog,
  AlertDialogBackdrop,
  AlertDialogClose,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@ui-sdk/react/alert-dialog"
import {
  Dialog,
  DialogBackdrop,
  DialogClose,
  DialogContent,
  DialogDescription,
  DialogTitle,
  DialogTrigger,
} from "@ui-sdk/react/dialog"
import { useId, useRef, useState, type ReactNode } from "react"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import { Button, buttonClass, type ButtonVariant } from "./button"
import { useAppForm } from "./app-form"
import styles from "./dialog.module.css"

// What had focus when a dialog opened, for it to go back to. The first field of a dialog can take focus before ui-sdk
// notes where it was, so it's read here, as `open` turns true. Something that's gone by then (a closed menu's item) is
// left to ui-sdk, which knows where that came from.
function useOpener(open: boolean): () => HTMLElement | undefined {
  const [state, setState] = useState(() => ({ open, opener: open ? focused() : null }))
  if (state.open !== open) setState({ open, opener: open ? focused() : state.opener })
  const { opener } = state
  return () => (opener?.isConnected ? opener : undefined)
}

function focused(): HTMLElement | null {
  const element = typeof document === "undefined" ? null : document.activeElement
  return element instanceof HTMLElement && element !== document.body ? element : null
}

// The same error may be written with or without its capital and period.
const comparable = (words: string) => words.trim().toLowerCase().replace(/[.!?]$/, "")

export interface DialogTriggerSpec {
  label: ReactNode
  variant?: ButtonVariant
  size?: "sm" | "md"
  ariaLabel?: string
}

export type SubmitResult = void | boolean | { refused: unknown }

export interface TaskDialogProps {
  // Leave out the trigger to open the dialog from elsewhere (a menu item) with `open`.
  trigger?: DialogTriggerSpec
  open?: boolean
  onOpenChange?: (open: boolean) => void
  title: string
  description?: ReactNode
  children: ReactNode
  submitLabel: string
  // Return false (or throw) to keep the dialog open; a thrown error is shown above the buttons. Return `{ refused }`
  // with the error when the form shows it at its fields: what no field shows is then said above the buttons too.
  onSubmit?: () => SubmitResult | Promise<SubmitResult>
  submitDisabled?: boolean
  // Replaces the Cancel/submit buttons, for a result step ("Done").
  footer?: ReactNode
  size?: "md" | "lg"
}

// A focused task over the page: a form with one clear submit. Prefer inline editing when it fits.
export function TaskDialog({
  trigger,
  open: openProp,
  onOpenChange,
  title,
  description,
  children,
  submitLabel,
  onSubmit,
  submitDisabled = false,
  footer,
  size = "md",
}: TaskDialogProps) {
  const [ownOpen, setOwnOpen] = useState(false)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const open = openProp ?? ownOpen
  const opener = useOpener(open)
  const form = useRef<HTMLFormElement>(null)
  const setOpen = (next: boolean) => {
    if (!next && pending) return
    if (next) setError(null)
    setOwnOpen(next)
    onOpenChange?.(next)
  }
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      {trigger ? (
        <DialogTrigger className={buttonClass({ variant: trigger.variant ?? "secondary", size: trigger.size })} aria-label={trigger.ariaLabel}>
          {trigger.label}
        </DialogTrigger>
      ) : null}
      <DialogBackdrop className={styles.backdrop} data-layer="" />
      <DialogContent className={styles.content} data-layer="" data-size={size} finalFocus={opener}>
        <div className={styles.header}>
          <DialogTitle className={styles.title}>{title}</DialogTitle>
          {description ? <DialogDescription className={styles.description}>{description}</DialogDescription> : null}
        </div>
        <form
          ref={form}
          className={styles.body}
          noValidate={false}
          onSubmit={async (event) => {
            event.preventDefault()
            if (pending || footer) return
            setPending(true)
            setError(null)
            try {
              const result = await onSubmit?.()
              setPending(false)
              if (result !== false && typeof result !== "object") {
                setOwnOpen(false)
                onOpenChange?.(false)
              } else if (typeof result === "object") {
                // The form shows what was refused at its fields; what it has no field for is said above the buttons,
                // or the button would look like it does nothing.
                const { refused } = result
                window.setTimeout(() => {
                  if (!form.current) return
                  if (!form.current.querySelector("[data-invalid], [aria-invalid='true'], [role='alert']")) return setError(errorMessage(refused))
                  // Some of it has a field here; the rest is said too.
                  const shown = comparable(form.current.textContent)
                  const unsaid = Object.values(fieldErrors(refused)).find((words) => !shown.includes(comparable(words)))
                  if (unsaid) setError(unsaid)
                }, 50)
              }
            } catch (caught) {
              setPending(false)
              setError(errorMessage(caught))
            }
          }}
        >
          {children}
          {error ? (
            <p className={styles.error} role="alert">
              {error}
            </p>
          ) : null}
          <div className={styles.footer} data-toast-clear="">
            {footer ?? (
              <>
                <DialogClose className={buttonClass({ variant: "ghost" })} disabled={pending}>
                  Cancel
                </DialogClose>
                <Button type="submit" variant="primary" disabled={submitDisabled} pending={pending}>
                  {submitLabel}
                </Button>
              </>
            )}
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}

// A plain Close button for a TaskDialog footer.
export function DialogDone({ label = "Done", variant = "primary" }: { label?: string; variant?: ButtonVariant }) {
  return <DialogClose className={buttonClass({ variant })}>{label}</DialogClose>
}

export interface DestructiveConfirmProps {
  // The exact name the person must type, like the resource or server name.
  resourceName: string
  resourceKind: string
  actionLabel: string
  // Defaults to "<actionLabel> <resourceName>?"; for an action whose label doesn't read as a question with the name.
  title?: ReactNode
  consequences: readonly string[]
  // Shows a failed confirm's error in place of the one-sentence message (e.g. a list of what blocks it); return
  // nothing to keep the sentence.
  errorContent?: (error: unknown) => ReactNode
  // Defaults to "Type the <kind> name to confirm"; for an ID or other value that isn't a name.
  confirmLabel?: string
  onConfirm: () => void | Promise<void>
  // Defaults to "This can’t be undone." Soft deletes say how to get it back instead.
  description?: ReactNode
  // Leave out the trigger (open it with `open`) when a menu item starts it.
  trigger?: boolean
  triggerLabel?: string
  triggerSize?: "sm" | "md"
  // A disabled trigger with the reason beside it, when the action can't run right now.
  disabledReason?: string
  open?: boolean
  onOpenChange?: (open: boolean) => void
}

// Deleting, wiping or detaching production things: the person types the name to arm the button.
export function DestructiveConfirm({
  resourceName,
  resourceKind,
  actionLabel,
  title,
  consequences,
  errorContent,
  confirmLabel,
  onConfirm,
  description = "This can’t be undone. This will happen:",
  trigger = true,
  triggerLabel,
  triggerSize,
  disabledReason,
  open,
  onOpenChange,
}: DestructiveConfirmProps) {
  const form = useAppForm({ defaultValues: { confirm: "" } })
  const armed = useSelector(form.store, (state) => state.values.confirm.trim() === resourceName)
  // Enter in the name field is the button, once the name is right.
  const confirmRef = useRef<HTMLButtonElement | null>(null)
  const hintId = useId()
  const reasonId = useId()
  const controlled = open === undefined ? {} : { open }
  const opener = useOpener(open ?? false)
  return (
    <AlertDialog
      {...controlled}
      onOpenChange={(next) => {
        if (!next) form.reset()
        onOpenChange?.(next)
      }}
    >
      {trigger ? (
        disabledReason ? (
          <span className={styles.disabledTrigger}>
            <button type="button" className={buttonClass({ variant: "danger-secondary", size: triggerSize })} aria-disabled="true" aria-describedby={reasonId}>
              {triggerLabel ?? actionLabel}
            </button>
            <span id={reasonId} className={styles.reason}>
              {disabledReason}
            </span>
          </span>
        ) : (
          <AlertDialogTrigger className={buttonClass({ variant: "danger-secondary", size: triggerSize })}>{triggerLabel ?? actionLabel}</AlertDialogTrigger>
        )
      ) : null}
      <AlertDialogBackdrop className={styles.backdrop} data-layer="" />
      <AlertDialogContent className={styles.content} data-layer="" finalFocus={open === undefined ? undefined : opener}>
        <div className={styles.header}>
          <AlertDialogTitle className={styles.title}>
            {title ?? (
              <>
                {actionLabel} <span translate="no">{resourceName}</span>?
              </>
            )}
          </AlertDialogTitle>
          <AlertDialogDescription className={styles.description}>{description}</AlertDialogDescription>
        </div>
        <ul className={styles.consequences}>
          {consequences.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
        <form.AppField name="confirm">
          {(field) => (
            <field.Text
              label={confirmLabel ?? `Type the ${resourceKind} name to confirm`}
              description={
                <span id={hintId}>
                  Enter <span className={styles.name}>{resourceName}</span> exactly.
                </span>
              }
              mono
              onKeyDown={(event) => {
                if (event.key !== "Enter" || event.nativeEvent.isComposing) return
                event.preventDefault()
                if (armed) confirmRef.current?.click()
              }}
              spellCheck={false}
              autoCapitalize="off"
              name="confirm-name"
            />
          )}
        </form.AppField>
        <AlertDialogClose
          ref={confirmRef}
          value="confirm"
          className={buttonClass({ variant: "danger" })}
          disabled={!armed}
          data-agent-confirm={`${actionLabel} ${resourceKind} ${resourceName}`}
          action={async () => {
            if (armed) await onConfirm()
          }}
          render={(props, state) => {
            const custom = state.error ? errorContent?.(state.error) : null
            return (
              <>
                {custom ? (
                  <div role="alert">{custom}</div>
                ) : state.error ? (
                  <p className={styles.error} role="alert">
                    {errorMessage(state.error)}
                  </p>
                ) : null}
                <div className={styles.footer} data-toast-clear="">
                  <AlertDialogClose className={buttonClass({ variant: "ghost" })}>Cancel</AlertDialogClose>
                  <button {...props} aria-busy={state.pending || undefined} data-pending={state.pending ? "" : undefined}>
                    {actionLabel}
                  </button>
                </div>
              </>
            )
          }}
        />
      </AlertDialogContent>
    </AlertDialog>
  )
}

export interface ConfirmDialogProps {
  title: string
  description: ReactNode
  confirmLabel: string
  onConfirm: () => void | Promise<void>
  open: boolean
  onOpenChange: (open: boolean) => void
  tone?: "default" | "danger"
  // Not yet: what the question lists is still loading, or couldn't be read.
  confirmDisabled?: boolean
  // Options that change what the confirmation does (a checkbox, say).
  children?: ReactNode
}

// A yes/no question for actions that are easy to redo, like rotating keys or revoking an invite.
export function ConfirmDialog({ title, description, confirmLabel, onConfirm, open, onOpenChange, tone = "default", confirmDisabled = false, children }: ConfirmDialogProps) {
  const opener = useOpener(open)
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogBackdrop className={styles.backdrop} data-layer="" />
      <AlertDialogContent className={styles.content} data-layer="" finalFocus={opener}>
        <div className={styles.header}>
          <AlertDialogTitle className={styles.title}>{title}</AlertDialogTitle>
          <AlertDialogDescription className={styles.description}>{description}</AlertDialogDescription>
        </div>
        {children ? <div className={styles.body}>{children}</div> : null}
        <AlertDialogClose
          value="confirm"
          className={buttonClass({ variant: tone === "danger" ? "danger" : "primary" })}
          disabled={confirmDisabled}
          action={async () => {
            await onConfirm()
          }}
          render={(props, state) => (
            <>
              {state.error ? (
                <p className={styles.error} role="alert">
                  {errorMessage(state.error)}
                </p>
              ) : null}
              <div className={styles.footer} data-toast-clear="">
                <AlertDialogClose className={buttonClass({ variant: "ghost" })}>Cancel</AlertDialogClose>
                <button {...props} aria-busy={state.pending || undefined} data-pending={state.pending ? "" : undefined}>
                  {confirmLabel}
                </button>
              </div>
            </>
          )}
        />
      </AlertDialogContent>
    </AlertDialog>
  )
}
