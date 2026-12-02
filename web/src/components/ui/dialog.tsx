"use client"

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
import { useId, useState, type ReactNode } from "react"
import { buttonClass, type ButtonVariant } from "./button"
import { FormField, TextInput } from "./forms"
import { StatusDot } from "./status"
import styles from "./dialog.module.css"

export interface TaskDialogProps {
  trigger: { label: ReactNode; variant?: ButtonVariant; ariaLabel?: string }
  title: string
  description?: ReactNode
  children: ReactNode
  submitLabel: string
  onSubmit?: () => void | Promise<void>
}

// A focused task over the page: a form with one clear submit. Prefer inline editing when it fits.
export function TaskDialog({ trigger, title, description, children, submitLabel, onSubmit }: TaskDialogProps) {
  const [open, setOpen] = useState(false)
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger className={buttonClass({ variant: trigger.variant ?? "secondary" })} aria-label={trigger.ariaLabel}>
        {trigger.label}
      </DialogTrigger>
      <DialogBackdrop className={styles.backdrop} />
      <DialogContent className={styles.content}>
        <div className={styles.header}>
          <DialogTitle className={styles.title}>{title}</DialogTitle>
          {description ? <DialogDescription className={styles.description}>{description}</DialogDescription> : null}
        </div>
        <form
          className={styles.body}
          onSubmit={async (event) => {
            event.preventDefault()
            await onSubmit?.()
            setOpen(false)
          }}
        >
          {children}
          <div className={styles.footer}>
            <DialogClose className={buttonClass({ variant: "secondary" })}>Cancel</DialogClose>
            <button type="submit" className={buttonClass({ variant: "primary" })}>
              {submitLabel}
            </button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  )
}

export interface DestructiveConfirmProps {
  // The exact name the person must type, like the resource or server name.
  resourceName: string
  resourceKind: string
  actionLabel: string
  consequences: readonly string[]
  onConfirm: () => void | Promise<void>
}

// Deleting, wiping or detaching production things: the person types the name to arm the button.
export function DestructiveConfirm({ resourceName, resourceKind, actionLabel, consequences, onConfirm }: DestructiveConfirmProps) {
  const [typed, setTyped] = useState("")
  const armed = typed.trim() === resourceName
  const hintId = useId()
  return (
    <AlertDialog onOpenChange={(open) => (open ? undefined : setTyped(""))}>
      <AlertDialogTrigger className={buttonClass({ variant: "danger-secondary" })}>{actionLabel}</AlertDialogTrigger>
      <AlertDialogBackdrop className={styles.backdrop} />
      <AlertDialogContent className={styles.content}>
        <div className={styles.header}>
          <AlertDialogTitle className={styles.title}>
            {actionLabel} <span translate="no">{resourceName}</span>?
          </AlertDialogTitle>
          <AlertDialogDescription className={styles.description}>
            This can’t be undone. Here’s what happens:
          </AlertDialogDescription>
        </div>
        <ul className={styles.consequences}>
          {consequences.map((item) => (
            <li key={item}>
              <StatusDot tone="danger" className={styles.consequenceDot} />
              <span>{item}</span>
            </li>
          ))}
        </ul>
        <FormField
          label={`Type the ${resourceKind} name to confirm`}
          description={
            <span id={hintId}>
              Enter <span className={styles.name}>{resourceName}</span> exactly.
            </span>
          }
        >
          <TextInput
            mono
            value={typed}
            onValueChange={(value: string) => setTyped(value)}
            spellCheck={false}
            autoCapitalize="off"
            name="confirm-name"
          />
        </FormField>
        <div className={styles.footer}>
          <AlertDialogClose className={buttonClass({ variant: "secondary" })}>Cancel</AlertDialogClose>
          <AlertDialogClose
            value="confirm"
            className={buttonClass({ variant: "danger" })}
            disabled={!armed}
            data-agent-confirm={`${actionLabel} ${resourceKind} ${resourceName}`}
            action={async () => {
              if (armed) await onConfirm()
            }}
          >
            {actionLabel}
          </AlertDialogClose>
        </div>
      </AlertDialogContent>
    </AlertDialog>
  )
}
