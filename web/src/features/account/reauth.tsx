"use client"

import { useCallback, useRef, useState, type ReactNode } from "react"
import { TaskDialog } from "@/components/ui/dialog"
import { FormField, TextInput } from "@/components/ui/forms"
import { ApiError } from "@/lib/api"
import type { AccountView } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import type { Reauth } from "./second-factor"

export class ReauthCancelled extends Error {
  constructor() {
    super("Re-authentication was cancelled.")
    this.name = "ReauthCancelled"
  }
}

interface Pending {
  run: (proof: Reauth) => Promise<unknown>
  resolve: (value: unknown) => void
  reject: (reason: unknown) => void
}

// Sensitive account changes first try without a prompt (recent sign-ins don't need one);
// when the server asks, this shows a password or code prompt and retries with it.
export function useReauth(): { run: <T>(fn: (proof: Reauth) => Promise<T>) => Promise<T>; dialog: ReactNode } {
  const account = useApi<AccountView>("/me")
  const [open, setOpen] = useState(false)
  const [password, setPassword] = useState("")
  const [code, setCode] = useState("")
  const pending = useRef<Pending | null>(null)

  const run = useCallback(async <T,>(fn: (proof: Reauth) => Promise<T>): Promise<T> => {
    try {
      return await fn({})
    } catch (caught) {
      if (!(caught instanceof ApiError) || caught.reason !== "reauthentication_required") throw caught
      setPassword("")
      setCode("")
      setOpen(true)
      return new Promise<T>((resolve, reject) => {
        pending.current = { run: fn, resolve: resolve as (value: unknown) => void, reject }
      })
    }
  }, [])

  const hasPassword = account.data?.has_password ?? true
  const hasTotp = account.data?.two_factor.totp ?? false

  const dialog = (
    <TaskDialog
      open={open}
      onOpenChange={(next) => {
        setOpen(next)
        if (!next && pending.current) {
          pending.current.reject(new ReauthCancelled())
          pending.current = null
        }
      }}
      title="Confirm it’s you"
      description={hasPassword ? "Enter your password to continue." : "Enter a code from your authenticator app to continue."}
      submitLabel="Continue"
      onSubmit={async () => {
        const current = pending.current
        if (!current) return
        const proof: Reauth = password ? { current_password: password } : { totp_code: code.trim() }
        const result = await current.run(proof)
        pending.current = null
        current.resolve(result)
      }}
    >
      {hasPassword ? (
        <FormField label="Password">
          <TextInput type="password" name="current-password" autoComplete="current-password" value={password} onValueChange={(value: string) => setPassword(value)} autoFocus />
        </FormField>
      ) : null}
      {hasTotp ? (
        <FormField label={hasPassword ? "Or a code from your authenticator app" : "Authentication code"}>
          <TextInput name="totp-code" inputMode="numeric" autoComplete="one-time-code" mono value={code} onValueChange={(value: string) => setCode(value)} maxLength={6} />
        </FormField>
      ) : null}
    </TaskDialog>
  )

  return { run, dialog }
}
