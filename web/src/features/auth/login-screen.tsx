import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { Fingerprint } from "lucide-react"
import { useEffect, useRef, useState, type FormEvent } from "react"
import { sendForm, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button } from "@/components/ui/button"
import { FieldGroup } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import { api, ApiError } from "@/lib/api"
import { errorMessage, reasonMessage } from "@/lib/api/messages"
import type { PasskeyOptions, SignInOptions, SignInResponse } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { clearPendingReturn, pendingReturn, storePendingReturn, useLocationParams } from "@/lib/location"
import { DEFAULT_ROUTE, providerReturnTo, safeReturnTo, useSession } from "@/lib/session"
import { conditionalMediationAvailable, getPasskey, PasskeyCancelled, passkeysSupported } from "@/lib/webauthn"
import { linkFromAddress, linkTo, type AppLink } from "@/lib/links"
import { BarTrail, PasswordInput } from "./auth-controls"
import { AuthHeading, FormError, authStyles as styles, useInstanceHost } from "./auth-frame"
import { ProviderButton, startOAuth } from "./provider-button"

export function mfaLink(response: { mfa_token: string; methods: string[] }, returnTo: string): AppLink {
  const fragment = new URLSearchParams({ mfa_token: response.mfa_token, methods: response.methods.join(",") })
  return linkTo({ to: "/login/mfa", search: returnTo && returnTo !== DEFAULT_ROUTE ? { return_to: returnTo } : {}, hash: fragment.toString() })
}

// Sends a signed-in visitor on to where they were going.
export function useLeaveWhenSignedIn(returnTo: string, enabled = true) {
  const { state } = useSession()
  const navigate = useNavigate()
  useEffect(() => {
    if (!enabled || state.status !== "signed-in") return
    navigate({ ...linkFromAddress(safeReturnTo(returnTo)), replace: true })
  }, [enabled, state.status, returnTo, navigate])
}

export function LoginScreen() {
  const navigate = useNavigate()
  const { refresh } = useSession()
  const { query, ready } = useLocationParams()
  const oauthError = query.get("error")
  // A failed provider sign-in comes back without the return path.
  const returnTo = safeReturnTo(query.get("return_to") ?? (oauthError ? pendingReturn() : null))
  const options = useApi<SignInOptions>("/auth/providers")
  const [error, setError] = useState<string | null>(null)
  const [unverified, setUnverified] = useState(false)
  const [resent, setResent] = useState(false)
  const autofill = useRef<AbortController | null>(null)
  const host = useInstanceHost()

  useLeaveWhenSignedIn(returnTo, ready)

  useEffect(() => {
    if (options.data?.setup_available) navigate({ to: "/setup", replace: true })
  }, [options.data, navigate])

  const finish = async (response: SignInResponse) => {
    if ("mfa_token" in response) {
      // The second step falls back to a provider sign-in's return path; this one isn't that.
      if (returnTo === DEFAULT_ROUTE) clearPendingReturn()
      navigate(mfaLink(response, returnTo))
      return
    }
    await refresh()
    navigate({ ...linkFromAddress(returnTo), replace: true })
  }

  const form = useAppForm({
    defaultValues: { email: "", password: "" },
    onSubmit: async ({ value }) => {
      autofill.current?.abort()
      await finish(await api.post<SignInResponse>("/auth/login", { email: value.email.trim(), password: value.password }))
    },
  })
  // Signed in, it stays pending until the next page is there.
  const pending = useSelector(form.store, (state) => state.isSubmitting || state.isSubmitSuccessful)

  // Passkeys in the email field's autofill, where the browser supports it.
  const passkeysOn = Boolean(options.data?.passkeys)
  useEffect(() => {
    if (!passkeysOn || !passkeysSupported()) return
    const controller = new AbortController()
    autofill.current = controller
    void (async () => {
      if (!(await conditionalMediationAvailable())) return
      try {
        const start = await api.post<PasskeyOptions>("/auth/passkey/options")
        const credential = await getPasskey(start.options, { conditional: true, signal: controller.signal })
        const response = await api.post<SignInResponse>("/auth/passkey/verify", { challenge_token: start.challenge_token, credential })
        await finish(response)
      } catch (caught) {
        if (!controller.signal.aborted && !(caught instanceof PasskeyCancelled) && caught instanceof ApiError && caught.reason !== "passkeys_unavailable") {
          setError(errorMessage(caught))
        }
      }
    })()
    return () => controller.abort()
    // finish only reads stable values; restarting autofill on every render would cancel it.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [passkeysOn])

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (pending) return
    setError(null)
    setUnverified(false)
    try {
      await sendForm(form)
    } catch (caught) {
      setUnverified(caught instanceof ApiError && caught.reason === "email_not_verified")
      setError(errorMessage(caught))
    }
  }

  const passkeySignIn = async () => {
    setError(null)
    autofill.current?.abort()
    try {
      const start = await api.post<PasskeyOptions>("/auth/passkey/options")
      const credential = await getPasskey(dropMediation(start.options))
      await finish(await api.post<SignInResponse>("/auth/passkey/verify", { challenge_token: start.challenge_token, credential }))
    } catch (caught) {
      if (!(caught instanceof PasskeyCancelled)) setError(errorMessage(caught))
    }
  }

  const resend = async () => {
    await api.post("/auth/email/resend", { email: form.state.values.email.trim() })
    setResent(true)
  }

  if (!options.data) {
    return (
      <div className={styles.form}>
        <AuthHeading title="Sign in" />
        {options.error ? (
          <Notice tone="danger" title="Couldn’t reach Kubeify" action={<Button size="sm" onClick={() => options.reload()}>Try again</Button>} />
        ) : (
          <SkeletonLines lines={4} label="Loading sign-in options…" />
        )}
      </div>
    )
  }

  const { password: passwordOn, passkeys, providers, registration_mode } = options.data
  const canSignUp = registration_mode === "open" || registration_mode === "email_domain"
  const hasAlternatives = passkeys || providers.length > 0

  return (
    <div className={styles.form}>
      <AuthHeading title="Sign in" lead={host ? <>to <span translate="no">{host}</span></> : undefined} narrowLead />
      {oauthError ? (
        <div className={styles.notice}>
          <Notice tone="danger" title={reasonMessage(oauthError) ?? "Sign-in didn’t finish. Try again."} live />
        </div>
      ) : null}
      {passwordOn ? (
        <form onSubmit={submit}>
          <FieldGroup>
            <form.AppField name="email">
              {(field) => (
                <field.Text
                  label="Email"
                  type="email"
                  name="email"
                  placeholder="you@company.com"
                  autoComplete={passkeys ? "username webauthn" : "username"}
                  spellCheck={false}
                  autoCapitalize="off"
                  inputSize="lg"
                  required
                />
              )}
            </form.AppField>
            <form.AppField name="password">
              {(field) => (
                <field.Box
                  label="Password"
                  labelAside={
                    <Link to="/forgot-password" className="link">
                      Forgot password?
                    </Link>
                  }
                >
                  <PasswordInput
                    name="password"
                    placeholder="Enter your password"
                    autoComplete="current-password"
                    required
                    value={field.state.value}
                    onValueChange={(value: string) => field.handleChange(value)}
                  />
                </field.Box>
              )}
            </form.AppField>
          </FieldGroup>
          <Button variant="primary" type="submit" size="lg" block className={styles.signIn} pending={pending}>
            Sign in
            <BarTrail enter />
          </Button>
        </form>
      ) : null}
      {error ? (
      <FormError>
        {error}
        {unverified ? (
          <>
            {" "}
            {resent ? (
              "We sent a new link. Check your inbox."
            ) : (
              <button type="button" className={styles.textButton} onClick={resend}>
                Send a new verification link
              </button>
            )}
          </>
        ) : null}
      </FormError>
      ) : null}
      {hasAlternatives ? (
        <>
          {passwordOn ? <div className={styles.or}>or</div> : null}
          <div className={styles.alts}>
            {passkeys ? (
              <Button size="lg" block className={styles.alt} onClick={passkeySignIn} pendingAnnouncement="Waiting for your passkey">
                <Fingerprint aria-hidden="true" />
                Sign in with a passkey
                <BarTrail />
              </Button>
            ) : null}
            {providers.map((provider) => (
              <ProviderButton
                key={provider.slug}
                provider={provider}
                onStart={() => {
                  if (returnTo === DEFAULT_ROUTE) clearPendingReturn()
                  else storePendingReturn(returnTo)
                  return startOAuth(provider.slug, { mode: "login", return_to: providerReturnTo(returnTo) }).catch((caught) => setError(errorMessage(caught)))
                }}
              />
            ))}
          </div>
        </>
      ) : null}
      {canSignUp ? (
        <p className={styles.switch}>
          New here?{" "}
          <Link to="/signup" className="link">
            Create an account
          </Link>
        </p>
      ) : null}
    </div>
  )
}

// A button press asks for any passkey right away; the server's options are tuned for autofill.
export function dropMediation(options: object): object {
  const copy: Record<string, unknown> = { ...options }
  delete copy.mediation
  return copy
}
