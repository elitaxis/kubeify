"use client"

import { ArrowRight, CornerDownLeft } from "lucide-react"
import { useState, type KeyboardEvent } from "react"
import { TextInput, type TextInputProps } from "@/components/ui/forms"
import styles from "./auth.module.css"

// The end of a full-width button on the sign-in pages: the Enter key on a form's submit (an arrow on touch
// screens, which have no Enter key to point at), an arrow on a button or link that moves on.
export function BarTrail({ enter = false }: { enter?: boolean }) {
  return (
    <span className={styles.trail} aria-hidden="true">
      {enter ? (
        <>
          <CornerDownLeft className={styles.enterKey} />
          <ArrowRight className={styles.touchArrow} />
        </>
      ) : (
        <ArrowRight />
      )}
    </span>
  )
}

const capsLockOn = (event: KeyboardEvent<HTMLInputElement>) => event.getModifierState?.("CapsLock") ?? false

// A password field that says when Caps Lock is on, at the end of the field, while it has focus.
export function PasswordInput({ onKeyDown, onKeyUp, onBlur, className, ...props }: Omit<TextInputProps, "type">) {
  const [caps, setCaps] = useState(false)
  return (
    <>
      <TextInput
        type="password"
        inputSize="lg"
        {...props}
        className={[caps ? styles.capsRoom : undefined, className].filter(Boolean).join(" ") || undefined}
        onKeyDown={(event) => {
          setCaps(capsLockOn(event))
          onKeyDown?.(event)
        }}
        onKeyUp={(event) => {
          setCaps(capsLockOn(event))
          onKeyUp?.(event)
        }}
        onBlur={(event) => {
          setCaps(false)
          onBlur?.(event)
        }}
      />
      <span className={styles.caps} role="status">
        {caps ? "Caps Lock is on" : null}
      </span>
    </>
  )
}
