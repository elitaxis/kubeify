"use client"

import { Fingerprint } from "lucide-react"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useEffect, useMemo, useState, type FormEvent } from "react"
import { Button } from "@/components/ui/button"
import { CodeField, FormField, TextInput, FieldGroup } from "@/components/ui/forms"
import { SkeletonLines } from "@/components/ui/skeleton"
import { api, ApiError } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { MfaMethod, PasskeyOptions, SignInResponse } from "@/lib/api/types"
import { clearFragment, pendingReturn, useLocationParams } from "@/lib/location"
import { loginRoute, safeReturnTo, useSession } from "@/lib/session"
import { getPasskey, PasskeyCancelled } from "@/lib/webauthn"
import { BarTrail } from "./auth-controls"
import { AuthHeading, FormError, authStyles as styles } from "./auth-frame"
import { dropMediation } from "./login-screen"

const methodOrder: MfaMethod[] = ["totp", "passkey", "recovery_code"]

export function MfaScreen() {
  const router = useRouter()
  const { refresh } = useSession()
  const { query, fragment, ready } = useLocationParams()
  // After a provider sign-in the server sends people here without the return path.
  const returnTo = safeReturnTo(query.get("return_to") ?? pendingReturn())
  const token = fragment.get("mfa_token")
  const methods = useMemo(
    () =>
      (fragment.get("methods") ?? "")
        .split(",")
        .filter((item): item is MfaMethod => (methodOrder as string[]).includes(item))
        .sort((a, b) => methodOrder.indexOf(a) - methodOrder.indexOf(b)),
    [fragment],
  )
  const [chosen, setMethod] = useState<MfaMethod | null>(null)
  const method = chosen ?? methods[0] ?? null
  const [code, setCode] = useState("")
  const [error, setError] = useState<string | null>(null)
  const [expired, setExpired] = useState(false)
  const [pending, setPending] = useState(false)

  useEffect(() => {
    if (token) clearFragment()
  }, [token])

  const done = async (response: SignInResponse) => {
    if ("mfa_token" in response) return
    await refresh()
    router.replace(returnTo)
  }

  const fail = (caught: unknown) => {
    if (caught instanceof ApiError && caught.reason === "challenge_invalid") setExpired(true)
    setError(errorMessage(caught))
    setCode("")
  }

  const verifyCode = async (value: string) => {
    if (!token || !method || method === "passkey" || pending) return
    setPending(true)
    setError(null)
    try {
      await done(await api.post<SignInResponse>("/auth/login/mfa", { mfa_token: token, method, code: value.trim() }))
    } catch (caught) {
      fail(caught)
      setPending(false)
    }
  }

  const signInWithPasskey = async () => {
    if (!token) return
    setError(null)
    try {
      const start = await api.post<PasskeyOptions>("/auth/login/mfa/passkey", { mfa_token: token })
      const credential = await getPasskey(dropMediation(start.options))
      await done(await api.post<SignInResponse>("/auth/login/mfa", { mfa_token: token, method: "passkey", credential }))
    } catch (caught) {
      if (!(caught instanceof PasskeyCancelled)) fail(caught)
    }
  }

  if (!ready) return <SkeletonLines lines={3} label="Loading…" />

  if (!token || expired || methods.length === 0) {
    return (
      <div className={styles.form}>
        <AuthHeading title="Sign-in expired" lead="This second step is only valid for a few minutes. Sign in again to get a new one." />
        <Link href={loginRoute(returnTo)} className={`${styles.submit} link`}>
          Back to sign in
        </Link>
      </div>
    )
  }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    void verifyCode(code)
  }

  const others = methods.filter((item) => item !== method)
  const switchLabel: Record<MfaMethod, string> = {
    totp: "Use your authenticator app",
    passkey: "Use a passkey",
    recovery_code: "Use a recovery code",
  }

  return (
    <div className={styles.form}>
      <AuthHeading
        title="Confirm it’s you"
        lead={
          method === "passkey"
            ? "Use the passkey you added to this account."
            : method === "recovery_code"
              ? "Enter one of the recovery codes you saved. Each works once."
              : "Enter the 6-digit code from your authenticator app."
        }
      />
      {method === "passkey" ? (
        <Button variant="primary" size="lg" block onClick={signInWithPasskey} pendingAnnouncement="Waiting for your passkey">
          <Fingerprint aria-hidden="true" />
          Use passkey
          <BarTrail />
        </Button>
      ) : (
        <form onSubmit={submit}>
          <FieldGroup>
            {method === "totp" ? (
              <CodeField
                label="Authentication code"
                value={code}
                onValueChange={setCode}
                onComplete={(value) => void verifyCode(value)}
                autoFocus
                disabled={pending}
              />
            ) : (
              <FormField label="Recovery code">
                <TextInput
                  name="recovery-code"
                  mono
                  inputSize="lg"
                  autoComplete="off"
                  spellCheck={false}
                  autoCapitalize="off"
                  placeholder="xxxx-xxxx-xxxx-xxxx"
                  required
                  value={code}
                  onValueChange={(value: string) => setCode(value)}
                  autoFocus
                />
              </FormField>
            )}
          </FieldGroup>
          <Button variant="primary" type="submit" size="lg" block className={styles.submit} pending={pending}>
            Verify
            <BarTrail enter />
          </Button>
        </form>
      )}
      {error ? <FormError>{error}</FormError> : null}
      {others.length > 0 ? (
        <div className={styles.methods}>
          {others.map((item) => (
            <button
              key={item}
              type="button"
              className={styles.textButton}
              onClick={() => {
                setMethod(item)
                setCode("")
                setError(null)
              }}
            >
              {switchLabel[item]}
            </button>
          ))}
        </div>
      ) : null}
    </div>
  )
}
