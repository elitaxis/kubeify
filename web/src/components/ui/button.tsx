"use client"

import { Button as BaseButton } from "@ui-sdk/react/button"
import type { ComponentProps } from "react"
import styles from "./button.module.css"

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger"
export type ButtonSize = "sm" | "md"

export interface ButtonProps extends Omit<ComponentProps<typeof BaseButton>, "className"> {
  className?: string
  variant?: ButtonVariant
  size?: ButtonSize
  iconOnly?: boolean
}

export function buttonClass({
  variant = "secondary",
  size = "md",
  iconOnly = false,
  className,
}: { variant?: ButtonVariant; size?: ButtonSize; iconOnly?: boolean; className?: string | undefined } = {}) {
  return [styles.button, styles[variant], size === "sm" ? styles.sm : undefined, iconOnly ? styles.icon : undefined, className]
    .filter(Boolean)
    .join(" ")
}

// One primary per view: the action the screen exists for. Everything else is secondary or ghost.
export function Button({ variant = "secondary", size = "md", iconOnly = false, className, ...props }: ButtonProps) {
  return <BaseButton {...props} className={buttonClass({ variant, size, iconOnly, className })} />
}

export const buttonStyles = styles
