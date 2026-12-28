import { useSelector } from "@tanstack/react-form"
import { useNavigate } from "@tanstack/react-router"
import { useState, type FormEvent } from "react"
import { submitDialog, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { Button, buttonClass } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { FieldGroup } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { defaultPasskeyName, registerPasskey, TotpSetup } from "@/features/account/second-factor"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors } from "@/lib/api/messages"
import type { SetupStatusView, TotpEnrollment } from "@/lib/api/types"
import { useApi } from "@/lib/data"
import { DEFAULT_ROUTE, useSession } from "@/lib/session"
import { PasskeyCancelled, passkeysSupported } from "@/lib/webauthn"
import { BarTrail, PasswordInput } from "./auth-controls"
import { AuthHeading, FormError, authStyles as styles } from "./auth-frame"
import accountStyles from "@/features/account/account.module.css"

type Step = "owner" | "second-factor" | "totp" | "finished"

export function SetupScreen() {
  const status = useApi<SetupStatusView>("/setup")
  const [step, setStep] = useState<Step>("owner")
  const [completedElsewhere, setCompletedElsewhere] = useState(false)

  if (step !== "owner") return <SecondFactorStep step={step} setStep={setStep} />
  if (!status.data) {
    return status.error ? (
      <div className={styles.form}>
        <AuthHeading title="Set up Kubeify" />
        <Notice tone="danger" title="Couldn’t reach Kubeify" action={<Button size="sm" onClick={() => status.reload()}>Try again</Button>} />
      </div>
    ) : (
      <SkeletonLines lines={4} label="Loading…" />
    )
  }
  if (completedElsewhere || status.data.status === "completed") {
    return (
      <div className={styles.form}>
        <AuthHeading title="Setup is already done" lead="This Kubeify already has an owner. Sign in to continue." />
        <Link to="/login" className={buttonClass({ variant: "primary", size: "lg", block: true })}>
          Sign in
          <BarTrail />
        </Link>
      </div>
    )
  }
  if (status.data.status === "no_token") {
    return (
      <div className={`${styles.form} ${styles.wide}`}>
        <AuthHeading title="The setup token is missing" lead="Setup needs the one-time token the installer printed. To get a new one, run this on the server:" />
        <Copyable variant="block" label="command" value="kubeify install --new-setup-token" />
        <p className={`${styles.message} ${styles.submit}`}>Then reload this page.</p>
      </div>
    )
  }
  return <OwnerForm onDone={() => setStep("second-factor")} onCompleted={() => setCompletedElsewhere(true)} />
}

function ownerErrors(error: unknown) {
  if (error instanceof ApiError && error.reason === "invalid_setup_token") return { token: "The setup token is incorrect. Copy it again from the installer’s output." }
  return fieldErrors(error)
}

function OwnerForm({ onDone, onCompleted }: { onDone: () => void; onCompleted: () => void }) {
  const { refresh } = useSession()
  const [error, setError] = useState<string | null>(null)
  const form = useAppForm({
    defaultValues: { token: "", org_name: "", display_name: "", email: "", password: "" },
    onSubmit: async ({ value }) => {
      await api.post("/setup", {
        token: value.token.trim(),
        org_name: value.org_name.trim(),
        display_name: value.display_name.trim(),
        email: value.email.trim(),
        password: value.password,
      })
      await refresh()
      onDone()
    },
  })
  const pending = useSelector(form.store, (state) => state.isSubmitting)

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (pending) return
    setError(null)
    try {
      await submitDialog(form, { errorsFor: ownerErrors })
    } catch (caught) {
      if (caught instanceof ApiError && caught.reason === "setup_completed") return onCompleted()
      setError(errorMessage(caught))
    }
  }

  return (
    <form className={styles.form} onSubmit={submit}>
      <AuthHeading step="Step 1 of 2" title="Create the owner account" lead="The owner can change every setting." />
      <FieldGroup>
        <form.AppField name="token">
          {(field) => (
            <field.Text
              label="Setup token"
              description="Printed by the installer. Lost it? Run kubeify install --new-setup-token on the server."
              name="setup-token"
              mono
              inputSize="lg"
              spellCheck={false}
              autoCapitalize="off"
              autoComplete="off"
              required
            />
          )}
        </form.AppField>
        <form.AppField name="org_name">{(field) => <field.Text label="Organization name" name="organization" autoComplete="organization" inputSize="lg" required />}</form.AppField>
        <form.AppField name="display_name">{(field) => <field.Text label="Your name" name="name" autoComplete="name" inputSize="lg" required />}</form.AppField>
        <form.AppField name="email">
          {(field) => (
            <field.Text
              label="Email"
              description="For sign-in, password resets and alerts."
              type="email"
              name="email"
              autoComplete="email"
              spellCheck={false}
              autoCapitalize="off"
              inputSize="lg"
              required
            />
          )}
        </form.AppField>
        <form.AppField name="password">
          {(field) => (
            <field.Box label="Password" description="At least 12 characters.">
              <PasswordInput name="new-password" autoComplete="new-password" required minLength={12} value={field.state.value} onValueChange={(value: string) => field.handleChange(value)} />
            </field.Box>
          )}
        </form.AppField>
      </FieldGroup>
      <Button variant="primary" type="submit" size="lg" block className={styles.submit} pending={pending}>
        Create owner account
        <BarTrail enter />
      </Button>
      {error ? <FormError>{error}</FormError> : null}
    </form>
  )
}

function SecondFactorStep({ step, setStep }: { step: Step; setStep: (step: Step) => void }) {
  const navigate = useNavigate()
  const [error, setError] = useState<string | null>(null)
  const [added, setAdded] = useState<string | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const canUsePasskeys = passkeysSupported()
  const finish = () => navigate({ to: DEFAULT_ROUTE, replace: true })

  if (step === "totp") {
    return (
      <div className={`${styles.form} ${styles.wide}`}>
        <AuthHeading step="Step 2 of 2" title="Set up an authenticator app" />
        <TotpSetup start={() => api.post<TotpEnrollment>("/me/totp", {})} onConfirmed={() => setConfirmed(true)} onDone={finish} doneLabel="Continue to Kubeify" />
        {confirmed ? null : (
          <p className={styles.skip}>
            <button type="button" className={styles.textButton} onClick={() => setStep("second-factor")}>
              Back
            </button>
          </p>
        )}
      </div>
    )
  }

  if (added) {
    return (
      <div className={styles.form}>
        <AuthHeading step="Step 2 of 2" title="Passkey added" lead={<Status tone="success" label={`${added} is ready for your next sign-in.`} />} />
        <Button variant="primary" size="lg" block onClick={finish}>
          Continue to Kubeify
          <BarTrail />
        </Button>
      </div>
    )
  }

  return (
    <div className={`${styles.form} ${styles.wide}`}>
      <AuthHeading
        step="Step 2 of 2"
        title="Add a second sign-in step"
        lead="Recommended. The owner account controls everything here, so protect it with more than a password."
      />
      <div>
        {canUsePasskeys ? (
          <div className={accountStyles.factorRow}>
            <span className={accountStyles.factorName}>
              <span className={accountStyles.factorLabel}>Passkey</span>
              <span className={accountStyles.faint}>Use your device or a security key.</span>
            </span>
            <Button
              variant="primary"
              onClick={async () => {
                setError(null)
                const name = defaultPasskeyName()
                try {
                  await registerPasskey(name)
                  setAdded(name)
                } catch (caught) {
                  if (!(caught instanceof PasskeyCancelled)) setError(errorMessage(caught))
                }
              }}
            >
              Add passkey
            </Button>
          </div>
        ) : null}
        <div className={accountStyles.factorRow}>
          <span className={accountStyles.factorName}>
            <span className={accountStyles.factorLabel}>Authenticator app</span>
            <span className={accountStyles.faint}>A 6-digit code from an app on your phone.</span>
          </span>
          <Button variant={canUsePasskeys ? "secondary" : "primary"} onClick={() => setStep("totp")}>
            Set up
          </Button>
        </div>
      </div>
      {error ? <FormError>{error}</FormError> : null}
      <p className={styles.skip}>
        <button type="button" className={styles.textButton} onClick={finish}>
          Skip for now
        </button>
      </p>
    </div>
  )
}
