import { useSelector } from "@tanstack/react-form"
import { useNavigate, useSearch } from "@tanstack/react-router"
import { useEffect, useState } from "react"
import { showFieldErrors, submitDialog, useAppForm } from "@/components/ui/app-form"
import { Link } from "@/components/ui/link"
import { ActionMenu } from "@/components/ui/action-menu"
import { Button, buttonClass } from "@/components/ui/button"
import { DataTable, type Column } from "@/components/ui/data-table"
import { DestructiveConfirm, TaskDialog } from "@/components/ui/dialog"
import { Notice } from "@/components/ui/notice"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { announce } from "@/components/ui/announce"
import { notify } from "@/components/ui/toast"
import { ProviderIcon, startOAuth } from "@/features/auth/provider-button"
import { AccountBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api, ApiError } from "@/lib/api"
import { errorMessage, fieldErrors, reasonMessage } from "@/lib/api/messages"
import type { AccountView, IdentityView, PasskeyView, RecoveryCodes, SignInOptions, TotpEnrollment } from "@/lib/api/types"
import { invalidate, useApi } from "@/lib/data"
import { formatDate, formatRelative } from "@/lib/format"
import { DEFAULT_ROUTE, safeReturnTo, useSession } from "@/lib/session"
import { PasskeyCancelled, passkeysSupported } from "@/lib/webauthn"
import { linkFromAddress, linkTo } from "@/lib/links"
import styles from "./account.module.css"
import screen from "@/features/shared/screens.module.css"
import { ReauthCancelled, useReauth } from "./reauth"
import { defaultPasskeyName, PasskeyNameField, RecoveryCodesStep, registerPasskey, TotpSetup } from "./second-factor"

const refreshAccount = () => invalidate("/me", "/me/passkeys", "/me/identities")

function quiet(caught: unknown): boolean {
  return caught instanceof ReauthCancelled || caught instanceof PasskeyCancelled
}

// Re-authentication prompts are dialogs too; open them only after the confirm that started them has closed.
function afterClose(fn: () => void) {
  window.setTimeout(fn, 120)
}

export function SecurityScreen() {
  const account = useApi<AccountView>("/me")
  const { linked, error, required, return_to } = useSearch({ from: "/_app/account/security" })
  const navigate = useNavigate()
  const { state, refresh } = useSession()
  const reauth = useReauth()

  useEffect(() => {
    if (linked) notify.success("Account linked")
    if (error) notify.error("Couldn’t link the account", { description: reasonMessage(error) ?? "Try again." })
    // Said once: without them a reload is quiet.
    if (linked || error) navigate({ to: "/account/security", replace: true, resetScroll: false })
  }, [linked, error, navigate])

  const mustEnroll = (state.status === "signed-in" && state.twoFactorSetupRequired) || required === "1"

  // Where the person was going when they were sent here to enroll.
  const returnTo = safeReturnTo(return_to)

  const onFactorChange = async () => {
    await refreshAccount()
    if (state.status === "signed-in" && state.twoFactorSetupRequired) await refresh()
  }

  return (
    <>
      <PageHeader title="Security" trail={[{ label: "Account", link: linkTo({ to: "/account" }) }]} />
      <AccountBody>
        {mustEnroll && account.data && !account.data.two_factor.enabled ? (
          <Notice tone="warning" title="Set up two-factor sign-in to continue" live>
            This Kubeify requires two-factor sign-in. Set up an authenticator app or add a passkey.
          </Notice>
        ) : null}
        {returnTo !== DEFAULT_ROUTE && account.data?.two_factor.enabled ? (
          <Notice
            tone="success"
            title="Two-factor sign-in is on"
            live
            action={
              <Link {...linkFromAddress(returnTo)} className={buttonClass({ variant: "primary", size: "sm" })}>
                Continue
              </Link>
            }
          >
            Save any recovery codes shown below, then continue where you left off.
          </Notice>
        ) : null}
        {account.error ? (
          <LoadError error={account.error} onRetry={() => account.reload()} what="your security settings" />
        ) : !account.data ? (
          <SkeletonLines lines={6} label="Loading security settings…" />
        ) : (
          <div>
            <PasswordSection account={account.data} run={reauth.run} />
            <TwoFactorSection account={account.data} run={reauth.run} onChange={onFactorChange} />
            <PasskeysSection run={reauth.run} onChange={onFactorChange} />
            <IdentitiesSection run={reauth.run} />
          </div>
        )}
      </AccountBody>
      {reauth.dialog}
    </>
  )
}

// Setting or changing the password is a sensitive change: with a password the current one is the proof;
// without one (passkey or provider sign-in only) a stale session confirms through the re-auth prompt.
function PasswordSection({ account, run }: { account: AccountView; run: ReturnType<typeof useReauth>["run"] }) {
  const [failure, setFailure] = useState<string | null>(null)
  const form = useAppForm({
    defaultValues: { current_password: "", new_password: "", confirm: "" },
    onSubmit: async ({ value }) => {
      await run((proof) => api.post("/me/password", { ...proof, current_password: account.has_password ? value.current_password : (proof.current_password ?? null), new_password: value.new_password }))
      // Not `reset()`: that would end the pending state before the account is read again.
      for (const name of ["current_password", "new_password", "confirm"] as const) form.setFieldValue(name, "")
      notify.success("Password changed", { description: "Your other sessions were signed out." })
      await refreshAccount()
    },
  })
  const saving = useSelector(form.store, (state) => state.isSubmitting)

  const errorsFor = (error: unknown) => {
    const byField = fieldErrors(error)
    if (account.has_password && error instanceof ApiError && (error.reason === "reauthentication_failed" || error.reason === "invalid_credentials")) byField.current_password = "That isn’t your current password."
    if (byField.password && !byField.new_password) byField.new_password = byField.password
    return byField
  }
  const failed = (error: unknown, element: HTMLFormElement) => {
    if (quiet(error)) return
    const byField = errorsFor(error)
    const message = Object.values(byField)[0] ?? errorMessage(error)
    if (!element.isConnected) notify.error("Couldn’t change the password", { description: message })
    else if (!byField.new_password && !(account.has_password && byField.current_password)) setFailure(message)
  }
  return (
    <Section id="password" title="Password" description={account.has_password ? "Changing it signs out your other sessions." : "You sign in without a password. Set one as a fallback."} layout="aside">
      <form
        className={styles.form}
        onSubmit={async (event) => {
          event.preventDefault()
          setFailure(null)
          const { new_password, confirm } = form.state.values
          if (new_password !== confirm) {
            showFieldErrors(form, { confirm: "The passwords don’t match." })
            return
          }
          const element = event.currentTarget
          try {
            const result = await submitDialog(form, { errorsFor })
            if (typeof result === "object") failed(result.refused, element)
          } catch (caught) {
            failed(caught, element)
          }
        }}
      >
        <input type="text" name="username" autoComplete="username" value={account.user.email} readOnly hidden />
        {account.has_password ? (
          <form.AppField name="current_password">
            {(field) => <field.Text label="Current password" type="password" name="current-password" autoComplete="current-password" required />}
          </form.AppField>
        ) : null}
        <form.AppField name="new_password">
          {(field) => <field.Text label="New password" description="At least 12 characters." type="password" name="new-password" autoComplete="new-password" required minLength={12} />}
        </form.AppField>
        <form.AppField name="confirm">
          {(field) => <field.Text label="Confirm new password" type="password" name="confirm-password" autoComplete="new-password" required />}
        </form.AppField>
        <div className={styles.formActions}>
          <Button type="submit" pending={saving}>
            {account.has_password ? "Change password" : "Set password"}
          </Button>
          {failure ? (
            <p className={styles.formError} role="alert">
              Couldn’t change the password. {failure}
            </p>
          ) : null}
        </div>
      </form>
    </Section>
  )
}

type Run = <T>(fn: (proof: { current_password?: string; totp_code?: string }) => Promise<T>) => Promise<T>

function TwoFactorSection({ account, run, onChange }: { account: AccountView; run: Run; onChange: () => Promise<void> }) {
  const [enrolling, setEnrolling] = useState(false)
  const [codes, setCodes] = useState<string[] | null>(null)
  const factor = account.two_factor

  return (
    <Section
      id="two-factor"
      title="Two-factor authentication"
      description={factor.required ? "Required on this Kubeify." : "A second step after your password: a code or a passkey."}
      layout="aside"
    >
      <div className={styles.stack}>
        <div>
          <div className={styles.factorRow}>
            <span className={styles.factorName}>
              <span className={styles.factorLabel}>Authenticator app</span>
              {factor.totp ? <Status tone="success" label="On" /> : <Status tone="idle" label="Off" />}
            </span>
            {enrolling ? null : factor.totp ? (
              <Button
                size="sm"
                onClick={async () => {
                  try {
                    await run((proof) => api.delete("/me/totp", proof))
                    announce("Authenticator app turned off")
                    await onChange()
                  } catch (caught) {
                    if (!quiet(caught)) notify.error("Couldn’t turn it off", { description: errorMessage(caught) })
                  }
                }}
              >
                Turn off
              </Button>
            ) : (
              <Button size="sm" variant="primary" onClick={() => setEnrolling(true)}>
                Set up
              </Button>
            )}
          </div>
          {factor.totp && factor.recovery_codes_remaining >= 0 && !enrolling && !codes ? (
            <div className={styles.factorRow}>
              <span className={styles.factorName}>
                <span className={styles.factorLabel}>Recovery codes</span>
                <span className={styles.faint}>{factor.recovery_codes_remaining === 1 ? "1 code left" : `${factor.recovery_codes_remaining} codes left`}</span>
              </span>
              <Button
                size="sm"
                onClick={async () => {
                  try {
                    const result = await run((proof) => api.post<RecoveryCodes>("/me/recovery-codes", proof))
                    setCodes(result.recovery_codes)
                    await onChange()
                  } catch (caught) {
                    if (!quiet(caught)) notify.error("Couldn’t create new codes", { description: errorMessage(caught) })
                  }
                }}
              >
                Generate new codes
              </Button>
            </div>
          ) : null}
        </div>
        {/* Stays mounted once the app is on: confirming returns the recovery codes, shown in this same step. */}
        {enrolling ? (
          <TotpSetup
            start={() => run((proof) => api.post<TotpEnrollment>("/me/totp", proof))}
            onConfirmed={() => void onChange()}
            onDone={() => setEnrolling(false)}
            onCancel={() => setEnrolling(false)}
          />
        ) : null}
        {codes ? <RecoveryCodesStep codes={codes} size="sm" onDone={() => setCodes(null)} /> : null}
      </div>
    </Section>
  )
}

function PasskeysSection({ run, onChange }: { run: Run; onChange: () => Promise<void> }) {
  const passkeys = useApi<PasskeyView[]>("/me/passkeys")
  const [adding, setAdding] = useState(false)
  const [renaming, setRenaming] = useState<PasskeyView | null>(null)
  const [removing, setRemoving] = useState<PasskeyView | null>(null)
  const supported = passkeysSupported()
  const form = useAppForm({
    defaultValues: { name: defaultPasskeyName() },
    onSubmit: async ({ value }) => {
      await run((proof) => registerPasskey(value.name, proof))
      announce("Passkey added")
      await onChange()
    },
  })

  const remove = async (passkey: PasskeyView) => {
    await run((proof) => api.delete(`/me/passkeys/${passkey.id}`, proof))
    announce(`Removed ${passkey.name}`)
    await onChange()
  }

  const columns: Column<PasskeyView>[] = [
    { key: "name", header: "Name", cell: (row) => row.name, sortValue: (row) => row.name },
    { key: "added", header: "Added", cell: (row) => formatDate(row.created_at), muted: true, hideOnNarrow: true },
    { key: "used", header: "Last used", cell: (row) => (row.last_used_at ? formatRelative(row.last_used_at) : "Never"), muted: true },
    {
      key: "actions",
      header: "",
      align: "end",
      width: "3rem",
      cell: (row) => (
        <ActionMenu
          label={`Actions for ${row.name}`}
          items={[
            { id: "rename", label: "Rename", onSelect: () => setRenaming(row) },
            { id: "remove", label: "Remove", danger: true, separated: true, onSelect: () => setRemoving(row) },
          ]}
        />
      ),
    },
  ]

  return (
    <Section id="passkeys" title="Passkeys" description="Sign in with Face ID, Touch ID, Windows Hello or a security key, no password needed." layout="aside">
      <div className={styles.stack}>
        {passkeys.error ? (
          <LoadError error={passkeys.error} onRetry={() => passkeys.reload()} what="passkeys" />
        ) : (passkeys.data ?? []).length > 0 || !passkeys.data ? (
          <DataTable label="Passkeys" dense columns={columns} rows={passkeys.data ?? []} rowKey={(row) => row.id} loading={!passkeys.data} />
        ) : null}
        <div className={screen.row}>
          <Button
            size="sm"
            disabled={!supported}
            onClick={() => {
              form.reset()
              setAdding(true)
            }}
          >
            Add passkey
          </Button>
          {!supported ? <span className={screen.note}>This browser doesn’t support passkeys.</span> : null}
        </div>
      </div>
      <TaskDialog
        open={adding}
        onOpenChange={setAdding}
        title="Add a passkey"
        description="Your browser will ask you to create it."
        submitLabel="Continue"
        onSubmit={async () => {
          try {
            return await submitDialog(form)
          } catch (caught) {
            if (quiet(caught)) return false
            throw caught
          }
        }}
      >
        <form.AppField name="name">{(field) => <PasskeyNameField value={field.state.value} onValueChange={(value) => field.handleChange(value)} />}</form.AppField>
      </TaskDialog>
      <RenameDialog key={renaming?.id ?? "closed"} passkey={renaming} onClose={() => setRenaming(null)} onRenamed={() => passkeys.reload()} />
      {removing ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setRemoving(null))}
          resourceName={removing.name}
          resourceKind="passkey"
          actionLabel="Remove passkey"
          consequences={["It stops working for signing in to Kubeify.", "The passkey itself stays on your device until you delete it there."]}
          onConfirm={async () => {
            const target = removing
            try {
              await api.delete(`/me/passkeys/${target.id}`, {})
              announce(`Removed ${target.name}`)
              await onChange()
            } catch (caught) {
              if (caught instanceof ApiError && caught.reason === "reauthentication_required") {
                afterClose(() => void remove(target).catch((error: unknown) => (quiet(error) ? undefined : notify.error("Couldn’t remove the passkey", { description: errorMessage(error) }))))
                return
              }
              throw caught
            }
          }}
        />
      ) : null}
    </Section>
  )
}

function RenameDialog({ passkey, onClose, onRenamed }: { passkey: PasskeyView | null; onClose: () => void; onRenamed: () => Promise<void> }) {
  const form = useAppForm({
    defaultValues: { name: passkey?.name ?? "" },
    onSubmit: async ({ value }) => {
      if (!passkey) return
      await api.patch(`/me/passkeys/${passkey.id}`, { name: value.name.trim() })
      await onRenamed()
    },
  })
  return (
    <TaskDialog
      open={passkey !== null}
      onOpenChange={(open) => (open ? undefined : onClose())}
      title="Rename passkey"
      submitLabel="Save"
      onSubmit={() => submitDialog(form)}
    >
      <form.AppField name="name">{(field) => <PasskeyNameField value={field.state.value} onValueChange={(value) => field.handleChange(value)} />}</form.AppField>
    </TaskDialog>
  )
}

// Linking adds a way to sign in, so the server asks for re-authentication like other new factors.
function IdentitiesSection({ run }: { run: ReturnType<typeof useReauth>["run"] }) {
  const identities = useApi<IdentityView[]>("/me/identities")
  const options = useApi<SignInOptions>("/auth/providers")
  const [unlinking, setUnlinking] = useState<IdentityView | null>(null)
  const linked = new Set((identities.data ?? []).map((item) => item.provider))
  const available = (options.data?.providers ?? []).filter((provider) => !linked.has(provider.slug))

  if (!identities.data?.length && available.length === 0) return null

  return (
    <Section id="identities" title="Linked accounts" description="Other ways to sign in to this account." layout="aside">
      <div className={styles.stack}>
        {identities.error ? <LoadError error={identities.error} onRetry={() => identities.reload()} what="linked accounts" /> : null}
        {identities.data && identities.data.length > 0 ? (
          <DataTable
            label="Linked accounts"
            dense
            rows={identities.data}
            rowKey={(row) => row.id}
            columns={[
              { key: "provider", header: "Provider", cell: (row) => row.provider_name },
              { key: "email", header: "Account", cell: (row) => row.email ?? "—", muted: true },
              { key: "last", header: "Last sign-in", cell: (row) => (row.last_login_at ? formatRelative(row.last_login_at) : "Never"), muted: true, hideOnNarrow: true },
              {
                key: "unlink",
                header: "",
                align: "end",
                cell: (row) => (
                  <Button size="sm" variant="ghost" onClick={() => setUnlinking(row)} aria-label={`Unlink ${row.provider_name}`}>
                    Unlink
                  </Button>
                ),
              },
            ]}
          />
        ) : null}
        {available.length > 0 ? (
          <div className={screen.row}>
            {available.map((provider) => (
              <Button
                key={provider.slug}
                size="sm"
                onClick={() =>
                  run((proof) => startOAuth(provider.slug, { mode: "link", return_to: "/account/security", ...proof })).catch((caught: unknown) => {
                    if (quiet(caught)) return
                    notify.error(`Couldn’t start linking ${provider.name}`, { description: errorMessage(caught) })
                  })
                }
              >
                <ProviderIcon kind={provider.kind} />
                Link {provider.name}
              </Button>
            ))}
          </div>
        ) : null}
      </div>
      {unlinking ? (
        <DestructiveConfirm
          trigger={false}
          open
          onOpenChange={(open) => (open ? undefined : setUnlinking(null))}
          resourceName={unlinking.provider_name}
          resourceKind="provider"
          actionLabel="Unlink account"
          description="You can link it again later."
          consequences={[`You can no longer sign in with ${unlinking.provider_name}.`]}
          onConfirm={async () => {
            await api.delete(`/me/identities/${unlinking.id}`)
            announce(`Unlinked ${unlinking.provider_name}`)
            await refreshAccount()
          }}
        />
      ) : null}
    </Section>
  )
}
