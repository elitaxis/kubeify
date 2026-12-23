"use client"

import { Button as BaseButton } from "@ui-sdk/react/button"
import type { ComponentProps, ReactNode } from "react"
import { Hint } from "./tooltip"
import { buttonClass, type ButtonSize, type ButtonVariant } from "./button-class"

export { buttonClass, buttonStyles, type ButtonSize, type ButtonVariant } from "./button-class"

export interface ButtonProps extends Omit<ComponentProps<typeof BaseButton>, "className"> {
  className?: string
  variant?: ButtonVariant
  size?: ButtonSize
  iconOnly?: boolean
  block?: boolean
  // The action is running (a save, a submit). The button keeps its colors, width and focus, shows a 2px bar along
  // its bottom edge, and ignores presses and form submits until it clears. Prefer it to a "Saving…" label.
  pending?: boolean
  // Why it can't be pressed right now, when that isn't plain from what's around it: shown on hover and focus. The
  // button is disabled while there is one.
  disabledReason?: string | null
}

// One solid primary per view: the action the screen exists for. Everything else is secondary or ghost.
export function Button({ variant = "secondary", size = "md", iconOnly = false, block = false, pending = false, className, disabled, disabledReason, focusableWhenDisabled, ...props }: ButtonProps) {
  if (disabledReason && !pending) {
    return (
      <Hint hint={disabledReason} aria-disabled="true" aria-label={props["aria-label"]} className={buttonClass({ variant, size, iconOnly, block, className })}>
        {props.children as ReactNode}
      </Hint>
    )
  }
  // Pending is aria-disabled, not natively disabled, so the button keeps focus and presses do nothing.
  const busy = pending ? { "aria-busy": true, "data-pending": "" } : null
  return (
    <BaseButton
      {...props}
      {...busy}
      disabled={disabled || pending}
      focusableWhenDisabled={focusableWhenDisabled || pending}
      className={buttonClass({ variant, size, iconOnly, block, className })}
    />
  )
}
