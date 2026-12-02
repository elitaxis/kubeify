import styles from "./button.module.css"

export type ButtonVariant = "primary" | "secondary" | "ghost" | "danger" | "danger-secondary"
export type ButtonSize = "sm" | "md" | "lg"

const variantClass: Record<ButtonVariant, string | undefined> = {
  primary: styles.primary,
  secondary: undefined,
  ghost: styles.ghost,
  danger: styles.danger,
  "danger-secondary": styles.dangerSecondary,
}

export function buttonClass({
  variant = "secondary",
  size = "md",
  iconOnly = false,
  block = false,
  className,
}: { variant?: ButtonVariant; size?: ButtonSize; iconOnly?: boolean; block?: boolean; className?: string | undefined } = {}) {
  return [
    styles.button,
    variantClass[variant],
    size === "sm" ? styles.sm : size === "lg" ? styles.lg : undefined,
    iconOnly ? styles.icon : undefined,
    block ? styles.block : undefined,
    className,
  ]
    .filter(Boolean)
    .join(" ")
}

export const buttonStyles = styles
