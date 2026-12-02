"use client"

import { Button as BaseButton } from "@ui-sdk/react/button"
import type { ComponentProps } from "react"
import { buttonClass, type ButtonSize, type ButtonVariant } from "./button-class"

export { buttonClass, buttonStyles, type ButtonSize, type ButtonVariant } from "./button-class"

export interface ButtonProps extends Omit<ComponentProps<typeof BaseButton>, "className"> {
  className?: string
  variant?: ButtonVariant
  size?: ButtonSize
  iconOnly?: boolean
  block?: boolean
}

// One solid primary per view: the action the screen exists for. Everything else is secondary or ghost.
export function Button({ variant = "secondary", size = "md", iconOnly = false, block = false, className, ...props }: ButtonProps) {
  return <BaseButton {...props} className={buttonClass({ variant, size, iconOnly, block, className })} />
}

