import { useSelector } from "@tanstack/react-form"
import { useEffect, useMemo, useRef, useState, type FormEvent } from "react"
import { encode } from "uqr"
import { sendForm, useAppForm } from "@/components/ui/app-form"
import { Button } from "@/components/ui/button"
import { Copyable, useCopy } from "@/components/ui/copyable"
import { CodeField, FormField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { SkeletonLines } from "@/components/ui/skeleton"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { RecoveryCodes, TotpEnrollment } from "@/lib/api/types"
import { createPasskey } from "@/lib/webauthn"
import styles from "./account.module.css"

// Dark modules on a light ground in both themes: that's what scanners read reliably.
export function QrCode({ value, label }: { value: string; label: string }) {
  const { data, size } = useMemo(() => encode(value, { ecc: "M", border: 2 }), [value])
  const path = useMemo(() => {
    let d = ""
    data.forEach((row, y) =>
      row.forEach((on, x) => {
        if (on) d += `M${x} ${y}h1v1h-1z`
      }),
    )
    return d
  }, [data])
  return (
    <svg className={styles.qr} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label} shapeRendering="crispEdges">
      <rect width={size} height={size} fill="#ffffff" />
      <path d={path} fill="#121212" />
    </svg>
  )
}

function downloadText(fileName: string, text: string) {
  const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }))
  const link = document.createElement("a")
  link.href = url
  link.download = fileName
  link.click()
  URL.revokeObjectURL(url)
}

// Shown once: the server keeps only hashes.
export function RecoveryCodesView({ codes }: { codes: readonly string[] }) {
  const { copied, copy } = useCopy()
  const text = `${codes.join("\n")}\n`
  return (
    <div className={styles.codesBlock}>
      <Notice tone="warning" title="Save these now. You won’t see them again.">
        Each code signs you in once if you lose your authenticator or passkey.
      </Notice>
      <ol className={styles.codes} aria-label="Recovery codes">
        {codes.map((code) => (
          <li key={code} className="mono" translate="no">
            {code}
          </li>
        ))}
      </ol>
      <div className={styles.row}>
        <Button size="sm" onClick={() => copy(text)}>
          {copied ? "Copied" : "Copy all"}
        </Button>
        <Button size="sm" onClick={() => downloadText("kubeify-recovery-codes.txt", text)}>
          Download
        </Button>
      </div>
    </div>
  )
}

// The codes with an explicit acknowledgement: closing stays off until they're confirmed saved,
// because nothing shows them again.
export function RecoveryCodesStep({ codes, onDone, doneLabel = "Done", size }: { codes: readonly string[]; onDone: () => void; doneLabel?: string; size?: "sm" }) {
  const form = useAppForm({ defaultValues: { saved: false } })
  const saved = useSelector(form.store, (state) => state.values.saved)
  return (
    <div className={styles.codesStep}>
      <RecoveryCodesView codes={codes} />
      <form.AppField name="saved">{(field) => <field.Checkbox label="I’ve saved these codes somewhere safe" />}</form.AppField>
      <div>
        <Button variant="primary" size={size} disabled={!saved} onClick={onDone}>
          {doneLabel}
        </Button>
      </div>
    </div>
  )
}

// Proof for sensitive account changes: the password, an authenticator code or a passkey step-up.
export type Reauth = { current_password?: string; totp_code?: string; passkey?: { challenge_token: string; credential: object } }

// Enrolling an authenticator app: scan or type the secret, confirm a code, then keep the recovery codes.
export function TotpSetup({
  start,
  onConfirmed,
  onDone,
  onCancel,
  doneLabel = "Done",
}: {
  // Starts enrollment, asking to re-authenticate first when the server wants that.
  start: () => Promise<TotpEnrollment>
  onConfirmed?: () => void
  onDone: () => void
  // Offered until the code is confirmed; after that only the saved-codes acknowledgement closes the step.
  onCancel?: () => void
  doneLabel?: string
}) {
  const [enrollment, setEnrollment] = useState<TotpEnrollment | null>(null)
  const started = useRef(false)
  const [error, setError] = useState<string | null>(null)
  const [codes, setCodes] = useState<string[] | null>(null)
  const form = useAppForm({
    defaultValues: { code: "" },
    onSubmit: async ({ value }) => {
      const result = await api.post<RecoveryCodes>("/me/totp/confirm", { code: value.code })
      setCodes(result.recovery_codes)
      onConfirmed?.()
    },
  })
  const pending = useSelector(form.store, (state) => state.isSubmitting)

  const begin = async () => {
    setError(null)
    try {
      setEnrollment(await start())
    } catch (caught) {
      setError(caught instanceof Error && caught.name === "ReauthCancelled" ? "Confirm it’s you to set up the app." : errorMessage(caught))
    }
  }

  useEffect(() => {
    if (started.current) return
    started.current = true
    void begin()
    // Starts once on mount; `begin` reads the latest `start` when retried.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const confirm = async () => {
    if (pending || form.state.values.code.length < 6) return
    setError(null)
    try {
      await sendForm(form)
    } catch (caught) {
      setError(errorMessage(caught))
      form.setFieldValue("code", "")
    }
  }

  if (codes) {
    return (
      <div className={styles.flow}>
        <RecoveryCodesStep codes={codes} onDone={onDone} doneLabel={doneLabel} />
      </div>
    )
  }

  if (!enrollment) {
    return error ? (
      <div className={styles.flow}>
        <p className={styles.error} role="alert">
          {error}
        </p>
        <div className={styles.row}>
          <Button onClick={begin}>Try again</Button>
          {onCancel ? (
            <Button variant="ghost" onClick={onCancel}>
              Cancel
            </Button>
          ) : null}
        </div>
      </div>
    ) : (
      <SkeletonLines lines={3} label="Preparing your authenticator setup…" />
    )
  }

  const submit = (event: FormEvent) => {
    event.preventDefault()
    void confirm()
  }

  return (
    <form className={styles.flow} onSubmit={submit}>
      <div className={styles.qrRow}>
        <QrCode value={enrollment.otpauth_uri} label="QR code for your authenticator app" />
        <div className={styles.qrText}>
          <p>Scan the code with an authenticator app, or enter the key by hand.</p>
          <Copyable variant="block" label="setup key" value={enrollment.secret} />
        </div>
      </div>
      <form.AppField name="code">
        {(field) => (
          <CodeField
            label="Code from the app"
            value={field.state.value}
            onValueChange={(value) => field.handleChange(value)}
            onComplete={(value) => {
              field.handleChange(value)
              void confirm()
            }}
            error={error ?? undefined}
            disabled={pending}
            autoFocus
          />
        )}
      </form.AppField>
      <div className={styles.row}>
        <Button variant="primary" type="submit" pending={pending}>
          Turn on
        </Button>
        {onCancel ? (
          <Button type="button" variant="ghost" onClick={onCancel} disabled={pending}>
            Cancel
          </Button>
        ) : null}
      </div>
    </form>
  )
}

export function defaultPasskeyName(): string {
  if (typeof navigator === "undefined") return "Passkey"
  const ua = navigator.userAgent
  const platform = /iPhone|iPad/.test(ua) ? "iPhone" : /Android/.test(ua) ? "Android" : /Mac/.test(ua) ? "Mac" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : null
  return platform ? `Passkey on ${platform}` : "Passkey"
}

// Registers a passkey: the server's options, the browser's prompt, then the server stores it.
export async function registerPasskey(name: string, reauth: Reauth = {}) {
  const options = await api.post<{ challenge_token?: string | null; options: object }>("/me/passkeys/options", reauth)
  const credential = await createPasskey(options.options)
  return api.post("/me/passkeys", { challenge_token: options.challenge_token, name: name.trim() || defaultPasskeyName(), credential })
}

export function PasskeyNameField({ value, onValueChange }: { value: string; onValueChange: (value: string) => void }) {
  return (
    <FormField label="Name" description="To tell your passkeys apart, like the device it lives on.">
      <TextInput name="passkey-name" value={value} onValueChange={(next: string) => onValueChange(next)} maxLength={100} />
    </FormField>
  )
}
