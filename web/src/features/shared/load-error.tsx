"use client"

import { Button } from "@/components/ui/button"
import { Notice } from "@/components/ui/notice"
import { errorMessage } from "@/lib/api/messages"

export function LoadError({ error, onRetry, what = "this page" }: { error: unknown; onRetry: () => void; what?: string }) {
  return (
    <Notice
      tone="danger"
      title={`Couldn’t load ${what}`}
      live
      action={
        <Button size="sm" onClick={onRetry}>
          Try again
        </Button>
      }
    >
      {errorMessage(error)}
    </Notice>
  )
}
