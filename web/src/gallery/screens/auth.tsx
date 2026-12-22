"use client"

import Link from "next/link"
import { Fingerprint } from "lucide-react"
import type { ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { FormField, TextInput, FieldStack } from "@/components/ui/forms"
import { PasswordInput } from "@/features/auth/auth-controls"
import { AuthFrameView, AuthHeading, authStyles as styles } from "@/features/auth/auth-frame"
import { ProviderIcon } from "@/features/auth/provider-button"
import { mockRoutes } from "../fixtures"
import { SampleTag } from "../sample-tag"

const host = "kubeify.larchwood.example"

function AuthFrame({ children }: { children: ReactNode }) {
  return (
    <AuthFrameView host={host} version="0.4.0" secure badge={<SampleTag />}>
      {children}
    </AuthFrameView>
  )
}

export function SignInMock() {
  return (
    <AuthFrame>
      <form className={styles.form} onSubmit={(event) => event.preventDefault()}>
        <AuthHeading title="Sign in" lead={`to ${host}`} narrowLead />
        <FieldStack>
          <FormField label="Email">
            <TextInput type="email" name="email" autoComplete="username" spellCheck={false} placeholder="you@company.com" inputSize="lg" />
          </FormField>
          <FormField
            label="Password"
            labelAside={
              <Link href={mockRoutes.signIn} className="link">
                Forgot password?
              </Link>
            }
          >
            <PasswordInput name="password" placeholder="Enter your password" autoComplete="current-password" />
          </FormField>
        </FieldStack>
        <Button variant="primary" type="submit" size="lg" block className={styles.submit}>
          Sign in
        </Button>
        <div className={styles.or}>or</div>
        <div className={styles.alts}>
          <Button size="lg" block>
            <Fingerprint aria-hidden="true" />
            Sign in with a passkey
          </Button>
          <Button size="lg" block>
            <ProviderIcon kind="github" />
            Continue with GitHub
          </Button>
          <Button size="lg" block>
            <ProviderIcon kind="oidc" />
            Continue with SSO
          </Button>
        </div>
      </form>
    </AuthFrame>
  )
}

export function SetupMock() {
  return (
    <AuthFrame>
      <form className={styles.form} onSubmit={(event) => event.preventDefault()}>
        <AuthHeading step="Step 1 of 2" title="Create the owner account" lead="The owner can change every setting." />
        <FieldStack>
          <FormField label="Setup token" description="Printed by the installer. Lost it? Run kubeify install --new-setup-token on the server.">
            <TextInput name="setup-token" mono inputSize="lg" spellCheck={false} autoComplete="off" />
          </FormField>
          <FormField label="Organization name">
            <TextInput name="organization" autoComplete="organization" inputSize="lg" />
          </FormField>
          <FormField label="Your name">
            <TextInput name="name" autoComplete="name" inputSize="lg" />
          </FormField>
          <FormField label="Email" description="For sign-in, password resets and alerts.">
            <TextInput type="email" name="email" autoComplete="email" spellCheck={false} inputSize="lg" />
          </FormField>
          <FormField label="Password" description="At least 12 characters.">
            <PasswordInput name="new-password" autoComplete="new-password" />
          </FormField>
        </FieldStack>
        <Button variant="primary" type="submit" size="lg" block className={styles.submit}>
          Create owner account
        </Button>
      </form>
    </AuthFrame>
  )
}
