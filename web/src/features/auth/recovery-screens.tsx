import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useEffect, useRef, useState, type FormEvent } from "react"
import { sendForm, showFieldErrors, submitDialog, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button, buttonClass } from "@/components/ui/button"
import { FieldGroup } from "@/components/ui/forms"
import { SkeletonLines } from "@/components/ui/skeleton"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { SignInOptions, SignInResponse } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { clearFragment, clearPendingInvite, pendingInvite, storePendingInvite, useLocationParams } from "@/lib/location"
import { DEFAULT_ROUTE, useSession } from "@/lib/session"
import { linkTo } from "@/lib/links"
import { BarTrail, PasswordInput } from "./auth-controls"
import { AuthHeading, FormError, authStyles as styles } from "./auth-frame"
import { mfaLink, useLeaveWhenSignedIn } from "./login-screen"

function BackToSignIn({ label = "Back to sign in" }: { label?: string }) {
  return (
    <p className={styles.switch}>
      <Link to="/login" className="link">
        {label}
      </Link>
    </p>
  )
}

export function SignupScreen() {
  const navigate = useNavigate()
  const { refresh } = useSession()
  const { query, ready } = useLocationParams()
  const options = useApi<SignInOptions>("/auth/providers")
  const [error, setError] = useState<string | null>(null)
  const [sentTo, setSentTo] = useState<string | null>(null)
  const [accountReady, setReady] = useState(false)

  useLeaveWhenSignedIn(DEFAULT_ROUTE, ready && !query.has("invite"))
  const invite = ready && query.has("invite") ? pendingInvite() : null

  const form = useAppForm({
    defaultValues: { display_name: "", email: "", password: "" },
    onSubmit: async ({ value }) => {
      const email = value.email.trim()
      const response = await api.post<{ status: string }>("/auth/signup", {
        display_name: value.display_name.trim(),
        email,
        password: value.password,
        invite_token: invite,
      })
      clearPendingInvite()
      if (response.status !== "sign_in") {
        setSentTo(email)
        return
      }
      // The account is ready (sign-up itself never signs in): sign in with what was just typed.
      try {
        const signedIn = await api.post<SignInResponse>("/auth/login", { email, password: value.password })
        if ("mfa_token" in signedIn) {
          navigate({ ...mfaLink(signedIn, DEFAULT_ROUTE), replace: true })
          return
        }
        await refresh()
        navigate({ to: DEFAULT_ROUTE, replace: true })
      } catch {
        setReady(true)
      }
    },
  })
  // Signed in, it stays pending until the next page is there.
  const pending = useSelector(form.store, (state) => state.isSubmitting || state.isSubmitSuccessful)

  if (!options.data || !ready) return <SkeletonLines lines={4} label="Loading…" />

  const mode = options.data.registration_mode
  if (!invite && mode === "disabled") {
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
        <Link to="/login" className={buttonClass({ variant: "primary", size: "lg", block: true })}>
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
    setError(null)
    try {
      await submitDialog(form)
    } catch (caught) {
      setError(errorMessage(caught))
    }
  }

  return (
    <form className={styles.form} onSubmit={submit}>
      <AuthHeading
        title="Create your account"
        lead={invite ? "Use the email address the invite was sent to." : mode === "email_domain" ? "Sign-up is limited to your organization’s email domains." : undefined}
      />
      <FieldGroup>
        <form.AppField name="display_name">{(field) => <field.Text label="Your name" name="name" autoComplete="name" inputSize="lg" required />}</form.AppField>
        <form.AppField name="email">
          {(field) => <field.Text label="Email" type="email" name="email" autoComplete="email" spellCheck={false} autoCapitalize="off" inputSize="lg" required />}
        </form.AppField>
        <form.AppField name="password">
          {(field) => (
            <field.Box label="Password" description="At least 12 characters. A few unrelated words work well.">
              <PasswordInput name="new-password" autoComplete="new-password" required minLength={12} value={field.state.value} onValueChange={(value: string) => field.handleChange(value)} />
            </field.Box>
          )}
        </form.AppField>
      </FieldGroup>
      <Button variant="primary" type="submit" size="lg" block className={styles.submit} pending={pending}>
        Create account
        <BarTrail enter />
      </Button>
      {error ? <FormError>{error}</FormError> : null}
      <p className={styles.switch}>
        Have an account?{" "}
        <Link {...(invite ? linkTo({ to: "/login", search: { return_to: "/invite" } }) : { to: "/login" })} className="link">
          Sign in
        </Link>
      </p>
    </form>
  )
}

export function ForgotPasswordScreen() {
  const [sent, setSent] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const form = useAppForm({
    defaultValues: { email: "" },
    onSubmit: async ({ value }) => {
      await api.post("/auth/password/forgot", { email: value.email.trim() })
      setSent(true)
    },
  })
  const email = useSelector(form.store, (state) => state.values.email)
  const sending = useSelector(form.store, (state) => state.isSubmitting)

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
        try {
          await sendForm(form)
        } catch (caught) {
          setError(errorMessage(caught))
        }
      }}
    >
      <AuthHeading title="Reset your password" lead="We’ll email you a link to choose a new one." />
      <FieldGroup>
        <form.AppField name="email">
          {(field) => <field.Text label="Email" type="email" name="email" autoComplete="email" spellCheck={false} autoCapitalize="off" inputSize="lg" required />}
        </form.AppField>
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
  const [error, setError] = useState<string | null>(null)
  const [invalid, setInvalid] = useState(false)
  const [done, setDone] = useState(false)
  const form = useAppForm({
    defaultValues: { password: "", confirm: "" },
    onSubmit: async ({ value }) => {
      await api.post("/auth/password/reset", { token, password: value.password })
      setDone(true)
    },
  })
  const changing = useSelector(form.store, (state) => state.isSubmitting)

  if (!ready) return <SkeletonLines lines={3} label="Loading…" />
  if (!token || invalid) {
    return (
      <InvalidLink title="Can’t reset the password">
        <Link to="/forgot-password" className={buttonClass({ variant: "primary", size: "lg", block: true })}>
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
        <Link to="/login" className={buttonClass({ variant: "primary", size: "lg", block: true })}>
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
        setError(null)
        const { password, confirm } = form.state.values
        if (password !== confirm) {
          showFieldErrors(form, { confirm: "The passwords don’t match." })
          return
        }
        try {
          await submitDialog(form, { errorsFor: (caught) => ({ password: fieldErrors(caught).password }) })
        } catch (caught) {
          if (caught instanceof ApiError && caught.reason === "token_invalid") setInvalid(true)
          setError(errorMessage(caught))
        }
      }}
    >
      <AuthHeading title="Choose a new password" />
      <FieldGroup>
        <form.AppField name="password">
          {(field) => (
            <field.Box label="New password" description="At least 12 characters.">
              <PasswordInput name="new-password" autoComplete="new-password" required minLength={12} value={field.state.value} onValueChange={(value: string) => field.handleChange(value)} />
            </field.Box>
          )}
        </form.AppField>
        <form.AppField name="confirm">
          {(field) => (
            <field.Box label="Confirm new password">
              <PasswordInput name="confirm-password" autoComplete="new-password" required value={field.state.value} onValueChange={(value: string) => field.handleChange(value)} />
            </field.Box>
          )}
        </form.AppField>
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
        <Link to={signedIn ? DEFAULT_ROUTE : "/login"} className={buttonClass({ variant: "primary", size: "lg", block: true })}>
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
  const [sent, setSent] = useState(false)
  const form = useAppForm({
    defaultValues: { email: "" },
    onSubmit: async ({ value }) => {
      await api.post("/auth/email/resend", { email: value.email.trim() })
      setSent(true)
    },
  })
  const sending = useSelector(form.store, (state) => state.isSubmitting)
  if (sent) return <p className={styles.message}>If that address has an account waiting for verification, we sent a new link.</p>
  return (
    <form
      onSubmit={async (event) => {
        event.preventDefault()
        await sendForm(form)
      }}
    >
      <FieldGroup>
        <form.AppField name="email">
          {(field) => <field.Text label="Email" type="email" name="email" autoComplete="email" spellCheck={false} autoCapitalize="off" inputSize="lg" required />}
        </form.AppField>
      </FieldGroup>
      <Button variant="primary" type="submit" size="lg" block className={styles.submit} pending={sending}>
        Send a new link
        <BarTrail enter />
      </Button>
    </form>
  )
}

export function InviteScreen() {
  const navigate = useNavigate()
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
          <Link to="/signup" search={{ invite: "1" }} className={buttonClass({ variant: "primary", size: "lg", block: true })}>
            Create account
            <BarTrail />
          </Link>
          <Link to="/login" search={{ return_to: "/invite" }} className={buttonClass({ size: "lg", block: true })}>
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
            navigate({ to: DEFAULT_ROUTE, replace: true })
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
