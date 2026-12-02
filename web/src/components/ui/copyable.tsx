"use client"

import { Check, Copy } from "lucide-react"
import { useEffect, useRef, useState } from "react"
import { buttonClass } from "./button"
import { Hint } from "./tooltip"
import styles from "./copyable.module.css"

export function useCopy(resetMs = 1600) {
  const [copied, setCopied] = useState(false)
  const timer = useRef<number | undefined>(undefined)
  useEffect(() => () => window.clearTimeout(timer.current), [])
  const copy = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text)
      setCopied(true)
      window.clearTimeout(timer.current)
      timer.current = window.setTimeout(() => setCopied(false), resetMs)
    } catch {
      setCopied(false)
    }
  }
  return { copied, copy }
}

export interface CopyableProps {
  value: string
  label: string
  display?: string
  variant?: "inline" | "block"
}

// IDs, connection strings and join commands: shown in mono, copied whole with one press.
export function Copyable({ value, label, display, variant = "inline" }: CopyableProps) {
  const { copied, copy } = useCopy()
  return (
    <span className={variant === "block" ? styles.block : styles.copyable}>
      <code className={styles.value} translate="no" title={variant === "inline" ? value : undefined}>
        {display ?? value}
      </code>
      <Hint
        hint={copied ? "Copied" : `Copy ${label}`}
        aria-label={`Copy ${label}`}
        className={`${buttonClass({ variant: "ghost", size: "sm", iconOnly: true })} ${styles.button}`}
        data-copied={copied || undefined}
        onClick={() => copy(value)}
      >
        {copied ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
      </Hint>
      <span className="visually-hidden" aria-live="polite">
        {copied ? `${label} copied` : ""}
      </span>
    </span>
  )
}

// A stable short reference for a resource or deploy, shown the same way everywhere.
export function Ref({ children, label }: { children: string; label?: string }) {
  return (
    <span className={styles.ref} translate="no" aria-label={label}>
      {children}
    </span>
  )
}
