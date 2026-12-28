import { useSelector } from "@tanstack/react-form"
import { useState } from "react"
import { saveForm, useAppForm } from "@/components/ui/app-form"
import { KeepDraft } from "@/components/ui/keep-draft"
import { SaveBar } from "@/components/ui/save-bar"
import { Button } from "@/components/ui/button"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SkeletonLines } from "@/components/ui/skeleton"
import { Status } from "@/components/ui/status"
import { notify } from "@/components/ui/toast"
import { AccountBody } from "@/features/settings/settings-body"
import { LoadError } from "@/features/shared/load-error"
import { api } from "@/lib/api"
import { errorMessage } from "@/lib/api/messages"
import type { AccountView } from "@/lib/api/types"
import { setCached, useApi } from "@/lib/data"
import { formatDate } from "@/lib/format"
import { useSession } from "@/lib/session"
import styles from "@/features/shared/screens.module.css"
import { Invitations } from "./invitations"

export function ProfileScreen() {
  const account = useApi<AccountView>("/me")
  return (
    <>
      <PageHeader title="Account" meta={account.data ? <span>Member since {formatDate(account.data.created_at)}</span> : undefined} />
      <AccountBody>
        {account.error ? (
          <LoadError error={account.error} onRetry={() => account.reload()} what="your account" />
        ) : account.data ? (
          <KeepDraft version={account.data.user.display_name}><Profile account={account.data} /></KeepDraft>
        ) : (
          <SkeletonLines lines={4} label="Loading your account…" />
        )}
      </AccountBody>
    </>
  )
}

function Profile({ account }: { account: AccountView }) {
  const { refresh } = useSession()
  const [sent, setSent] = useState(false)
  const form = useAppForm({
    defaultValues: { display_name: account.user.display_name },
    onSubmit: async ({ value }) => {
      setCached("/me", await api.patch<AccountView>("/me", { display_name: value.display_name.trim() }))
      await refresh()
    },
  })
  const name = useSelector(form.store, (state) => state.values.display_name)
  const saving = useSelector(form.store, (state) => state.isSubmitting)

  return (
    <div>
      <Invitations />
      <Section id="profile" title="Profile" description="How you appear to others in Kubeify." layout="aside">
        <form className={styles.form} onSubmit={saveForm(form)}>
          <form.AppField name="display_name">{(field) => <field.Text label="Name" name="name" autoComplete="name" required />}</form.AppField>
          <SaveBar dirty={name.trim() !== account.user.display_name} pending={saving} primary onDiscard={() => form.reset()} />
        </form>
      </Section>
      <Section id="email" title="Email" description="For sign-in, password resets and alerts." layout="aside">
        <div className={styles.form}>
          <p translate="no">{account.user.email}</p>
          <div className={styles.row}>
            {account.user.email_verified ? (
              <Status tone="success" label="Verified" />
            ) : (
              <>
                <Status tone="warning" label="Not verified" />
                {sent ? (
                  <span className={styles.muted} role="status">
                    Sent. Check your inbox.
                  </span>
                ) : (
                  <Button
                    size="sm"
                    onClick={async () => {
                      try {
                        await api.post("/me/email/verification")
                        setSent(true)
                      } catch (caught) {
                        notify.error("Couldn’t send the email", { description: errorMessage(caught) })
                      }
                    }}
                  >
                    Send verification email
                  </Button>
                )}
              </>
            )}
          </div>
        </div>
      </Section>
    </div>
  )
}
