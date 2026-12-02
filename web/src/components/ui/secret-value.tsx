"use client"

import { Check, Copy, Eye, EyeOff } from "lucide-react"
import { useEffect, useId, useState } from "react"
import { Button } from "./button"
import { useCopy } from "./copyable"
import styles from "./secret-value.module.css"

export interface SecretValueProps {
  label: string
  // Called on reveal. The server decides; the UI never holds the value until this resolves.
  onReveal: () => Promise<string>
  canReveal?: boolean
  deniedReason?: string
  hideAfterMs?: number
}

export function SecretValue({ label, onReveal, canReveal = true, deniedReason, hideAfterMs = 30_000 }: SecretValueProps) {
  const [value, setValue] = useState<string | null>(null)
  const [pending, setPending] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const { copied, copy } = useCopy()
  const reasonId = useId()

  useEffect(() => {
    if (value === null) return
    const timer = window.setTimeout(() => setValue(null), hideAfterMs)
    return () => window.clearTimeout(timer)
  }, [value, hideAfterMs])

  const reveal = async () => {
    setPending(true)
    setError(null)
    try {
      setValue(await onReveal())
    } catch {
      setError("Couldn’t reveal the value. Check your role, then try again.")
    } finally {
      setPending(false)
    }
  }

  const revealed = value !== null
  return (
    <span className={styles.secret}>
      {revealed ? (
        <code className={styles.value} translate="no">
          {value}
        </code>
      ) : (
        <span className={`${styles.value} ${styles.masked}`} aria-label={`${label} hidden`}>
          ••••••••••••
        </span>
      )}
      {revealed ? (
        <>
          <Button variant="ghost" size="sm" iconOnly aria-label={`Copy ${label}`} onClick={() => copy(value)}>
            {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
          </Button>
          <Button variant="ghost" size="sm" onClick={() => setValue(null)}>
            <EyeOff aria-hidden="true" />
            Hide
          </Button>
        </>
      ) : (
        <Button
          variant="ghost"
          size="sm"
          disabled={!canReveal || pending}
          focusableWhenDisabled
          aria-describedby={!canReveal && deniedReason ? reasonId : undefined}
          aria-label={`Reveal ${label}`}
          onClick={reveal}
        >
          <Eye aria-hidden="true" />
          {pending ? "Revealing…" : "Reveal"}
        </Button>
      )}
      {!canReveal && deniedReason ? (
        <span id={reasonId} className={styles.reason}>
          {deniedReason}
        </span>
      ) : null}
      {error ? (
        <span className={styles.error} role="alert">
          {error}
        </span>
      ) : null}
      <span className="visually-hidden" aria-live="polite">
        {revealed ? `${label} revealed; hides again in ${Math.round(hideAfterMs / 1000)} seconds` : ""}
      </span>
    </span>
  )
}
