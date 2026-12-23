"use client"

import Link from "next/link"
import { useRouter } from "next/navigation"
import { useState, type FormEvent } from "react"
import { Button, buttonClass } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { FormField, TextInput, FieldGroup } from "@/components/ui/forms"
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
        <Link href="/login" className={buttonClass({ variant: "primary", size: "lg", block: true })}>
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

function OwnerForm({ onDone, onCompleted }: { onDone: () => void; onCompleted: () => void }) {
  const { refresh } = useSession()
  const [values, setValues] = useState({ token: "", org_name: "", display_name: "", email: "", password: "" })
  const [errors, setErrors] = useState<Record<string, string>>({})
  const [error, setError] = useState<string | null>(null)
  const [pending, setPending] = useState(false)
  const set = (key: keyof typeof values) => (value: string) => setValues((current) => ({ ...current, [key]: value }))

  const submit = async (event: FormEvent) => {
    event.preventDefault()
    if (pending) return
    setPending(true)
    setErrors({})
    setError(null)
    try {
      await api.post("/setup", {
        token: values.token.trim(),
        org_name: values.org_name.trim(),
        display_name: values.display_name.trim(),
        email: values.email.trim(),
        password: values.password,
      })
      await refresh()
      onDone()
    } catch (caught) {
      setPending(false)
      if (caught instanceof ApiError && caught.reason === "setup_completed") return onCompleted()
      if (caught instanceof ApiError && caught.reason === "invalid_setup_token") {
        setErrors({ token: "The setup token is incorrect. Copy it again from the installer’s output." })
        return
      }
      const byField = fieldErrors(caught)
      setErrors(byField)
      if (Object.keys(byField).length === 0) setError(errorMessage(caught))
    }
  }

  return (
    <form className={styles.form} onSubmit={submit}>
      <AuthHeading step="Step 1 of 2" title="Create the owner account" lead="The owner can change every setting." />
      <FieldGroup>
        <FormField label="Setup token" description="Printed by the installer. Lost it? Run kubeify install --new-setup-token on the server." error={errors.token}>
          <TextInput name="setup-token" mono inputSize="lg" spellCheck={false} autoCapitalize="off" autoComplete="off" required value={values.token} onValueChange={set("token")} />
        </FormField>
        <FormField label="Organization name" error={errors.org_name}>
          <TextInput name="organization" autoComplete="organization" inputSize="lg" required value={values.org_name} onValueChange={set("org_name")} />
        </FormField>
        <FormField label="Your name" error={errors.display_name}>
          <TextInput name="name" autoComplete="name" inputSize="lg" required value={values.display_name} onValueChange={set("display_name")} />
        </FormField>
        <FormField label="Email" description="For sign-in, password resets and alerts." error={errors.email}>
          <TextInput type="email" name="email" autoComplete="email" spellCheck={false} autoCapitalize="off" inputSize="lg" required value={values.email} onValueChange={set("email")} />
        </FormField>
        <FormField label="Password" description="At least 12 characters." error={errors.password}>
          <PasswordInput name="new-password" autoComplete="new-password" required minLength={12} value={values.password} onValueChange={set("password")} />
        </FormField>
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
  const router = useRouter()
  const [error, setError] = useState<string | null>(null)
  const [added, setAdded] = useState<string | null>(null)
  const [confirmed, setConfirmed] = useState(false)
  const canUsePasskeys = passkeysSupported()
  const finish = () => router.replace(DEFAULT_ROUTE)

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
