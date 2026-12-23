"use client"

import { X } from "lucide-react"
import { Button } from "@/components/ui/button"
import { FieldRow, FormField, TextInput } from "@/components/ui/forms"
import styles from "./resources.module.css"

export interface UserDraft {
  username: string
  password: string
  // Already saved: leaving the password empty keeps it.
  stored: boolean
}

// The users of a password prompt: a plain labelled group (not one big cell), one row of cells per user with the
// remove button level with them, and Add user under the rows. Used by the domain dialog and by access rules.
export function PasswordUsers({
  id,
  title,
  users,
  onChange,
  error,
}: {
  id: string
  title: string
  users: UserDraft[]
  onChange: (next: UserDraft[]) => void
  error?: string
}) {
  const update = (index: number, patch: Partial<UserDraft>) => onChange(users.map((user, at) => (at === index ? { ...user, ...patch } : user)))
  return (
    <div role="group" aria-labelledby={`${id}-title`} className={styles.form}>
      <div>
        <p id={`${id}-title`} className={styles.fieldTitle}>
          {title}
        </p>
        <p className={styles.note}>{users.some((user) => user.stored) ? "Leave a saved user’s password empty to keep it." : "Passwords are stored hashed and never shown again."}</p>
      </div>
      {users.map((user, index) => {
        const who = user.username.trim() ? `for ${user.username.trim()}` : `for user ${index + 1}`
        return (
          <FieldRow key={index}>
            <FormField label="Username" labelDetail={user.username.trim() ? undefined : `${index + 1}`}>
              <TextInput value={user.username} onValueChange={(next: string) => update(index, { username: next })} autoCapitalize="off" spellCheck={false} />
            </FormField>
            <FormField label="Password" labelDetail={who}>
              <TextInput
                type="password"
                value={user.password}
                onValueChange={(next: string) => update(index, { password: next })}
                autoComplete="new-password"
                placeholder={user.stored ? "Unchanged" : "8 characters or more"}
              />
            </FormField>
            <Button variant="ghost" iconOnly aria-label={`Remove user ${user.username || index + 1}`} onClick={() => onChange(users.filter((_, at) => at !== index))}>
              <X aria-hidden="true" />
            </Button>
          </FieldRow>
        )
      })}
      <div>
        <Button size="sm" onClick={() => onChange([...users, { username: "", password: "", stored: false }])}>
          Add user
        </Button>
      </div>
      {error ? <p className={styles.danger}>{error}</p> : null}
    </div>
  )
}
