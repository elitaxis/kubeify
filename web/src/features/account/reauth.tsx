"use client"

import { useCallback, useRef, useState, type ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { TaskDialog } from "@/components/ui/dialog"
import { FormField, TextInput } from "@/components/ui/forms"
import { dropMediation } from "@/features/auth/login-screen"
import { api, ApiError } from "@/lib/api"
import type { AccountView, PasskeyOptions } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { useSession } from "@/lib/session"
import { getPasskey, PasskeyCancelled, passkeysSupported } from "@/lib/webauthn"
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

// The ways this account can confirm it's you. With none of them (it signs in through a provider only),
// the only proof is a fresh sign-in.
export function reauthMethods(account: AccountView | undefined, passkeysInBrowser: boolean) {
  const password = account?.has_password ?? true
  const totp = account?.two_factor.totp ?? false
  const passkey = (account?.two_factor.passkeys ?? 0) > 0 && passkeysInBrowser
  return { password, totp, passkey, none: Boolean(account) && !password && !totp && !passkey }
}

function reauthDescription(methods: ReturnType<typeof reauthMethods>): string {
  if (methods.none) return "Your account signs in through a provider, so sign in again to continue. You’ll come back here afterwards."
  if (methods.password) return "Enter your password to continue."
  if (methods.totp) return "Enter a code from your authenticator app to continue."
  return "Use your passkey to continue."
}

// Asks the browser for one of the account's passkeys and returns the proof the server checks.
async function passkeyProof(): Promise<Reauth> {
  const start = await api.post<PasskeyOptions>("/me/reauth/passkey")
  const credential = await getPasskey(dropMediation(start.options))
  return { passkey: { challenge_token: start.challenge_token ?? "", credential } }
}

// Sensitive account changes first try without a prompt (recent sign-ins don't need one);
// when the server asks, this shows a password, code or passkey prompt and retries with it.
export function useReauth(): { run: <T>(fn: (proof: Reauth) => Promise<T>) => Promise<T>; dialog: ReactNode } {
  const account = useApi<AccountView>("/me")
  const { signOut } = useSession()
  const [open, setOpen] = useState(false)
  const [password, setPassword] = useState("")
  const [code, setCode] = useState("")
  const viaPasskey = useRef(false)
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

  const methods = reauthMethods(account.data, passkeysSupported())
  const typed = methods.password || methods.totp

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
      description={reauthDescription(methods)}
      submitLabel={methods.none ? "Sign in again" : typed ? "Continue" : "Use passkey"}
      onSubmit={async () => {
        const current = pending.current
        if (!current) return
        if (methods.none) {
          pending.current = null
          current.reject(new ReauthCancelled())
          await signOut(`${window.location.pathname}${window.location.search}`)
          return
        }
        const passkey = viaPasskey.current || !typed
        viaPasskey.current = false
        let proof: Reauth
        if (passkey) {
          try {
            proof = await passkeyProof()
          } catch (caught) {
            // Closing the browser's passkey prompt keeps this dialog open to try again.
            if (caught instanceof PasskeyCancelled) return false
            throw caught
          }
        } else {
          proof = password ? { current_password: password } : { totp_code: code.trim() }
        }
        const result = await current.run(proof)
        pending.current = null
        current.resolve(result)
      }}
    >
      {methods.password ? (
        <FormField label="Password">
          <TextInput type="password" name="current-password" autoComplete="current-password" value={password} onValueChange={(value: string) => setPassword(value)} autoFocus />
        </FormField>
      ) : null}
      {methods.totp ? (
        <FormField label={methods.password ? "Or a code from your authenticator app" : "Authentication code"}>
          <TextInput name="totp-code" inputMode="numeric" autoComplete="one-time-code" mono value={code} onValueChange={(value: string) => setCode(value)} maxLength={6} />
        </FormField>
      ) : null}
      {methods.passkey && typed ? (
        <div>
          <Button type="submit" variant="ghost" onClick={() => (viaPasskey.current = true)}>
            Use a passkey instead
          </Button>
        </div>
      ) : null}
    </TaskDialog>
  )

  return { run, dialog }
}
