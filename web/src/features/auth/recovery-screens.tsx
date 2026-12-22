"use client"

import type { Route } from "next"
import Link from "next/link"
import { useRouter } from "next/navigation"
import { useEffect, useRef, useState, type FormEvent } from "react"
import { Button, buttonClass } from "@/components/ui/button"
import { FormField, TextInput, FieldGroup } from "@/components/ui/forms"
import { SkeletonLines } from "@/components/ui/skeleton"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { SignInOptions, SignInResponse } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { clearFragment, clearPendingInvite, pendingInvite, storePendingInvite, useLocationParams } from "@/lib/location"
import { DEFAULT_ROUTE, useSession } from "@/lib/session"
import { BarTrail, PasswordInput } from "./auth-controls"
import { AuthHeading, FormError, authStyles as styles } from "./auth-frame"
import { mfaRoute, useLeaveWhenSignedIn } from "./login-screen"

function BackToSignIn({ label = "Back to sign in" }: { label?: string }) {
  return (
    <p className={styles.switch}>
      <Link href="/login" className="link">
        {label}
      </Link>
    </p>
  )
}

export function SignupScreen() {
  const router = useRouter()
  const { refresh } = useSession()
  const { query, ready } = useLocationParams()
  const options = useApi<SignInOptions>("/auth/providers")
  const [name, setName] = useState("")
  const [email, setEmail] = useState("")
  const [password, setPassword] = useState("")
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [error, setError] = useState<string | null>(null)
  const [pending, setPending] = useState(false)
  const [sentTo, setSentTo] = useState<string | null>(null)
  const [accountReady, setReady] = useState(false)

  useLeaveWhenSignedIn(DEFAULT_ROUTE, ready && !query.has("invite"))
  const invite = ready && query.has("invite") ? pendingInvite() : null

  if (!options.data || !ready) return <SkeletonLines lines={4} label="Loading…" />

  const mode = options.data.registration_mode
  if (!invite && (mode === "disabled" || mode === "invite_only")) {
    return (
      <div className={styles.form}>
        <AuthHeading title="Sign-up is closed" lead="Joining is by invitation only. Ask an organization admin to invite you." />
        <BackToSignIn label="Sign in instead" />
      </div>
    )
  }

  if (accountReady) {
    return (
      <div className={styles.form}>
        <AuthHeading title="Your account is ready" lead="Sign in with your email and password to continue." />
        <Link href="/login" className={buttonClass({ variant: "primary", size: "lg", block: true })}>
          Sign in
          <BarTrail />
        </Link>
      </div>
    )
  }

  if (sentTo) {
    return (
      <div className={styles.form}>
        <AuthHeading title="Check your email" lead={<>If <span translate="no">{sentTo}</span> can be used here, it has a link to finish signing up.</>} />
        <BackToSignIn />
      </div>
    )
  }

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (pending) return
    setPending(true)
    setErrors({})
    setError(null)
    try {
      const response = await api.post<{ status: string }>("/auth/signup", {
        display_name: name.trim(),
        email: email.trim(),
        password,
        invite_token: invite,
      })
      clearPendingInvite()
      if (response.status !== "sign_in") {
        setSentTo(email.trim())
        setPending(false)
        return
      }
      // The account is ready (sign-up itself never signs in): sign in with what was just typed.
      try {
        const signedIn = await api.post<SignInResponse>("/auth/login", { email: email.trim(), password })
        if ("mfa_token" in signedIn) {
          router.replace(mfaRoute(signedIn, DEFAULT_ROUTE))
          return
        }
        await refresh()
        router.replace(DEFAULT_ROUTE)
      } catch {
        setReady(true)
        setPending(false)
      }
    } catch (caught) {
      const byField = fieldErrors(caught)
      setErrors(byField)
      if (Object.keys(byField).length === 0) setError(errorMessage(caught))
      setPending(false)
    }
  }

  return (
    <form className={styles.form} onSubmit={submit}>
      <AuthHeading
        title="Create your account"
        lead={invite ? "Use the email address the invite was sent to." : mode === "email_domain" ? "Sign-up is limited to your organization’s email domains." : undefined}
      />
      <FieldGroup>
        <FormField label="Your name" error={errors.display_name}>
          <TextInput name="name" autoComplete="name" inputSize="lg" required value={name} onValueChange={(value: string) => setName(value)} />
        </FormField>
        <FormField label="Email" error={errors.email}>
          <TextInput type="email" name="email" autoComplete="email" spellCheck={false} autoCapitalize="off" inputSize="lg" required value={email} onValueChange={(value: string) => setEmail(value)} />
        </FormField>
        <FormField label="Password" description="At least 12 characters. A few unrelated words work well." error={errors.password}>
          <PasswordInput name="new-password" autoComplete="new-password" required minLength={12} value={password} onValueChange={(value: string) => setPassword(value)} />
        </FormField>
      </FieldGroup>
      <Button variant="primary" type="submit" size="lg" block className={styles.submit} pending={pending}>
        Create account
        <BarTrail enter />
      </Button>
      {error ? <FormError>{error}</FormError> : null}
      <p className={styles.switch}>
        Have an account?{" "}
        <Link href={invite ? ("/login?return_to=%2Finvite" as Route) : "/login"} className="link">
          Sign in
        </Link>
      </p>
    </form>
  )
}

export function ForgotPasswordScreen() {
  const [email, setEmail] = useState("")
  const [sent, setSent] = useState(false)
  const [sending, setSending] = useState(false)
  const [error, setError] = useState<string | null>(null)

  if (sent) {
    return (
      <div className={styles.form}>
        <AuthHeading title="Check your email" lead={<>If an account uses <span translate="no">{email.trim()}</span>, it has a link to reset the password. The link works for one hour.</>} />
        <BackToSignIn />
      </div>
    )
  }

  return (
    <form
      className={styles.form}
      onSubmit={async (event) => {
        event.preventDefault()
        setError(null)
        setSending(true)
        try {
          await api.post("/auth/password/forgot", { email: email.trim() })
          setSent(true)
        } catch (caught) {
          setError(errorMessage(caught))
        } finally {
          setSending(false)
        }
      }}
    >
      <AuthHeading title="Reset your password" lead="We’ll email you a link to choose a new one." />
      <FieldGroup>
        <FormField label="Email">
          <TextInput type="email" name="email" autoComplete="email" spellCheck={false} autoCapitalize="off" inputSize="lg" required value={email} onValueChange={(value: string) => setEmail(value)} />
        </FormField>
      </FieldGroup>
      <Button variant="primary" type="submit" size="lg" block className={styles.submit} pending={sending}>
        Send reset link
        <BarTrail enter />
      </Button>
      {error ? <FormError>{error}</FormError> : null}
      <BackToSignIn />
    </form>
  )
}

// Tokens arrive in the URL fragment; read once, then drop them from the address bar.
function useFragmentToken(): { token: string | null; ready: boolean } {
  const { fragment, ready } = useLocationParams()
  const token = fragment.get("token")
  useEffect(() => {
    if (token) clearFragment()
  }, [token])
  return { token, ready }
}

function InvalidLink({ title, children }: { title: string; children?: React.ReactNode }) {
  return (
    <div className={styles.form}>
      <AuthHeading title={title} lead="This link has expired or was already used." />
      {children}
      <BackToSignIn />
    </div>
  )
}

export function ResetPasswordScreen() {
  const { token, ready } = useFragmentToken()
  const [password, setPassword] = useState("")
  const [confirm, setConfirm] = useState("")
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [error, setError] = useState<string | null>(null)
  const [invalid, setInvalid] = useState(false)
  const [done, setDone] = useState(false)
  const [changing, setChangingPassword] = useState(false)

  if (!ready) return <SkeletonLines lines={3} label="Loading…" />
  if (!token || invalid) {
    return (
      <InvalidLink title="Can’t reset the password">
        <Link href="/forgot-password" className={buttonClass({ variant: "primary", size: "lg", block: true })}>
          Request a new link
          <BarTrail />
        </Link>
      </InvalidLink>
    )
  }
  if (done) {
    return (
      <div className={styles.form}>
        <AuthHeading title="Password changed" lead="Other sessions were signed out. Sign in with your new password." />
        <Link href="/login" className={buttonClass({ variant: "primary", size: "lg", block: true })}>
          Sign in
          <BarTrail />
        </Link>
      </div>
    )
  }

  return (
    <form
      className={styles.form}
      onSubmit={async (event) => {
        event.preventDefault()
        setErrors({})
        setError(null)
        if (password !== confirm) {
          setErrors({ confirm: "The passwords don’t match." })
          return
        }
        setChangingPassword(true)
        try {
          await api.post("/auth/password/reset", { token, password })
          setDone(true)
        } catch (caught) {
          if (caught instanceof ApiError && caught.reason === "token_invalid") setInvalid(true)
          const byField = fieldErrors(caught)
          setErrors(byField)
          if (!byField.password) setError(errorMessage(caught))
        } finally {
          setChangingPassword(false)
        }
      }}
    >
      <AuthHeading title="Choose a new password" />
      <FieldGroup>
        <FormField label="New password" description="At least 12 characters." error={errors.password}>
          <PasswordInput name="new-password" autoComplete="new-password" required minLength={12} value={password} onValueChange={(value: string) => setPassword(value)} />
        </FormField>
        <FormField label="Confirm new password" error={errors.confirm}>
          <PasswordInput name="confirm-password" autoComplete="new-password" required value={confirm} onValueChange={(value: string) => setConfirm(value)} />
        </FormField>
      </FieldGroup>
      <Button variant="primary" type="submit" size="lg" block className={styles.submit} pending={changing}>
        Change password
        <BarTrail enter />
      </Button>
      {error ? <FormError>{error}</FormError> : null}
    </form>
  )
}

export function VerifyEmailScreen() {
  const { token, ready } = useFragmentToken()
  const { state } = useSession()
  const [result, setStatus] = useState<"verifying" | "verified" | "invalid" | "error">("verifying")
  const [error, setError] = useState<string | null>(null)
  const started = useRef(false)
  const status = ready && !token ? "invalid" : result

  useEffect(() => {
    if (!ready || !token || started.current) return
    started.current = true
    api
      .post("/auth/email/verify", { token })
      .then(() => setStatus("verified"))
      .catch((caught: unknown) => {
        setStatus(caught instanceof ApiError && caught.reason === "token_invalid" ? "invalid" : "error")
        setError(errorMessage(caught))
      })
  }, [ready, token])

  if (status === "verifying") return <SkeletonLines lines={2} label="Verifying your email…" />
  if (status === "verified") {
    const signedIn = state.status === "signed-in"
    return (
      <div className={styles.form}>
        <AuthHeading title="Email verified" lead={signedIn ? "You’re all set." : "Sign in to continue."} />
        <Link href={signedIn ? DEFAULT_ROUTE : "/login"} className={buttonClass({ variant: "primary", size: "lg", block: true })}>
          {signedIn ? "Go to Projects" : "Sign in"}
          <BarTrail />
        </Link>
      </div>
    )
  }
  if (status === "error") {
    return (
      <div className={styles.form}>
        <AuthHeading title="Couldn’t verify your email" />
        <FormError>{error}</FormError>
        <BackToSignIn />
      </div>
    )
  }
  return (
    <InvalidLink title="Can’t verify this email">
      <ResendVerification />
    </InvalidLink>
  )
}

function ResendVerification() {
  const [email, setEmail] = useState("")
  const [sent, setSent] = useState(false)
  const [sending, setSending] = useState(false)
  if (sent) return <p className={styles.message}>If that address has an account waiting for verification, we sent a new link.</p>
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        setSending(true)
        try {
          await api.post("/auth/email/resend", { email: email.trim() })
          setSent(true)
        } finally {
          setSending(false)
        }
      }}
    >
      <FieldGroup>
        <FormField label="Email">
          <TextInput type="email" name="email" autoComplete="email" spellCheck={false} autoCapitalize="off" inputSize="lg" required value={email} onValueChange={(value: string) => setEmail(value)} />
        </FormField>
      </FieldGroup>
      <Button variant="primary" type="submit" size="lg" block className={styles.submit} pending={sending}>
        Send a new link
        <BarTrail enter />
      </Button>
    </form>
  )
}

export function InviteScreen() {
  const router = useRouter()
  const { state } = useSession()
  const { fragment, ready } = useLocationParams()
  const [error, setError] = useState<string | null>(null)
  const [invalid, setInvalid] = useState(false)
  const fromLink = fragment.get("token")
  const token = ready ? (fromLink ?? pendingInvite()) : null

  useEffect(() => {
    if (!fromLink) return
    storePendingInvite(fromLink)
    clearFragment()
  }, [fromLink])

  if (!ready || state.status === "loading") return <SkeletonLines lines={3} label="Loading…" />
  if (!token || invalid) {
    return <InvalidLink title="Can’t open this invite" />
  }

  if (state.status === "signed-out") {
    return (
      <div className={styles.form}>
        <AuthHeading title="You’re invited to Kubeify" lead="Create an account with the email address the invite was sent to, or sign in if you already have one." />
        <div className={styles.actions}>
          <Link href={"/signup?invite=1" as Route} className={buttonClass({ variant: "primary", size: "lg", block: true })}>
            Create account
            <BarTrail />
          </Link>
          <Link href={"/login?return_to=%2Finvite" as Route} className={buttonClass({ size: "lg", block: true })}>
            Sign in
            <BarTrail />
          </Link>
        </div>
      </div>
    )
  }

  return (
    <div className={styles.form}>
      <AuthHeading title="Join the organization" lead={<>You’re signed in as <span translate="no">{state.user.email}</span>. The invite must be for this address.</>} />
      <Button
        variant="primary"
        size="lg"
        block
        onClick={async () => {
          setError(null)
          try {
            await api.post("/me/invites/accept", { token })
            clearPendingInvite()
            router.replace(DEFAULT_ROUTE)
          } catch (caught) {
            if (caught instanceof ApiError && caught.reason === "token_invalid") setInvalid(true)
            setError(errorMessage(caught))
          }
        }}
      >
        Accept invite
        <BarTrail />
      </Button>
      {error ? <FormError>{error}</FormError> : null}
    </div>
  )
}
