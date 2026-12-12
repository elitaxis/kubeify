"use client"

import Link from "next/link"
import { Fingerprint } from "lucide-react"
import type { ReactNode } from "react"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { FormField, TextInput } from "@/components/ui/forms"
import { BarTrail, PasswordInput } from "@/features/auth/auth-controls"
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
        <div className={styles.credentials}>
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
        </div>
        <Button variant="primary" type="submit" size="lg" block className={styles.signIn}>
          Sign in
          <BarTrail enter />
        </Button>
        <div className={styles.or}>or</div>
        <div className={styles.alts}>
          <Button size="lg" block className={styles.alt}>
            <Fingerprint aria-hidden="true" />
            Sign in with a passkey
            <BarTrail />
          </Button>
          <Button size="lg" block className={styles.alt}>
            <ProviderIcon kind="github" />
            Continue with GitHub
            <BarTrail />
          </Button>
          <Button size="lg" block className={styles.alt}>
            <ProviderIcon kind="oidc" />
            Continue with SSO
            <span className={styles.hint}>OIDC</span>
            <BarTrail />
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
        <AuthHeading step="Step 1 of 3" title="Create the owner account" lead="The owner can change every setting." />
        <div className={styles.fields}>
          <div className={styles.fingerprint}>
            <span className={styles.fingerprintLabel}>Certificate fingerprint</span>
            <Copyable
              variant="block"
              label="certificate fingerprint"
              value="SHA256 3B:1F:9A:0C:77:E2:41:D8:5C:0E:9B:12:6F:A3:88:4D:E0:19:C2:7B:55:06:AF:31:D4:8E:62:0B:93:F7:1C:9E"
            />
            <span className={styles.fingerprintNote}>It should match the one the installer printed. If it doesn’t, close this page.</span>
          </div>
          <FormField label="Your name">
            <TextInput name="name" autoComplete="name" inputSize="lg" />
          </FormField>
          <FormField label="Email" description="For sign-in, password resets and alerts.">
            <TextInput type="email" name="email" autoComplete="email" spellCheck={false} inputSize="lg" />
          </FormField>
          <FormField label="Password" description="At least 12 characters.">
            <PasswordInput name="new-password" autoComplete="new-password" />
          </FormField>
        </div>
        <Button variant="primary" type="submit" size="lg" block className={styles.submit}>
          Create owner account
          <BarTrail enter />
        </Button>
      </form>
    </AuthFrame>
  )
}
