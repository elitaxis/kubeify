"use client"

import { Tooltip, TooltipContent, TooltipShortcut, TooltipTrigger } from "@ui-sdk/react/tooltip"
import type { ComponentProps, ReactNode } from "react"
import styles from "./tooltip.module.css"

export interface HintProps extends Omit<ComponentProps<typeof TooltipTrigger>, "content"> {
  hint: ReactNode
  shortcut?: string
  side?: "top" | "bottom" | "left" | "right"
  children: ReactNode
}

// A trigger with a short plain-text hint and, when the action has one, its keyboard shortcut.
export function Hint({ hint, shortcut, side = "top", children, ...trigger }: HintProps) {
  return (
    <Tooltip shortcut={shortcut} delay={400}>
      <TooltipTrigger {...trigger}>{children}</TooltipTrigger>
      <TooltipContent className={styles.content} side={side} sideOffset={6}>
        {hint}
        {shortcut ? <TooltipShortcut className={styles.shortcut} /> : null}
      </TooltipContent>
    </Tooltip>
  )
}
