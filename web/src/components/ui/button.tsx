"use client"

import { Button as BaseButton } from "@ui-sdk/react/button"
import type { ComponentProps } from "react"
import styles from "./button.module.css"

type Variant = "primary" | "secondary" | "ghost"

export interface ButtonProps extends ComponentProps<typeof BaseButton> {
  variant?: Variant
  iconOnly?: boolean
}

export function Button({ variant = "secondary", iconOnly = false, className, ...props }: ButtonProps) {
  const classes = [styles.button, styles[variant], iconOnly ? styles.icon : undefined, className]
    .filter(Boolean)
    .join(" ")
  return <BaseButton {...props} className={classes} />
}

export const buttonStyles = styles
