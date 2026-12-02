"use client"

import Link from "next/link"
import { Fingerprint, KeyRound } from "lucide-react"
import type { ReactNode } from "react"
import { BrandMark } from "@/components/shell/brand"
import { Button } from "@/components/ui/button"
import { Copyable } from "@/components/ui/copyable"
import { FormField, TextInput } from "@/components/ui/forms"
import { mockRoutes } from "../fixtures"
import { SampleTag } from "../sample-tag"
import styles from "./auth.module.css"

function GitHubMark() {
  return (
    <svg viewBox="0 0 16 16" aria-hidden="true" focusable="false" className={styles.githubMark}>
      <path
        fill="currentColor"
        d="M8 1.5a6.5 6.5 0 0 0-2.06 12.67c.33.06.44-.14.44-.31v-1.1c-1.81.39-2.19-.87-2.19-.87-.3-.75-.72-.95-.72-.95-.59-.4.04-.4.04-.4.65.05 1 .67 1 .67.58 1 1.52.71 1.89.54.06-.42.23-.71.41-.87-1.44-.17-2.96-.72-2.96-3.21 0-.71.25-1.29.67-1.74-.07-.17-.29-.83.06-1.72 0 0 .55-.18 1.79.67a6.2 6.2 0 0 1 3.26 0c1.24-.85 1.79-.67 1.79-.67.35.89.13 1.55.06 1.72.42.45.67 1.03.67 1.74 0 2.5-1.52 3.04-2.97 3.2.24.2.44.6.44 1.2v1.79c0 .17.11.38.45.31A6.5 6.5 0 0 0 8 1.5Z"
      />
    </svg>
  )
}

function AuthFrame({ children }: { children: ReactNode }) {
  return (
    <div className={styles.page}>
      <header className={styles.top}>
        <span className={styles.brand} translate="no">
          <BrandMark />
          Kubeify
        </span>
      </header>
      <main id="main" className={styles.body}>
        {children}
      </main>
      <footer className={styles.foot}>
        <span>Kubeify 0.4.0</span>
        <span className={styles.footEnd}>
          <SampleTag />
          <span>
            Self-hosted ·{" "}
            <Link href={mockRoutes.signIn} className="link">
              Status
            </Link>
          </span>
        </span>
      </footer>
    </div>
  )
}

export function SignInMock() {
  return (
    <AuthFrame>
      <form className={styles.form} onSubmit={(event) => event.preventDefault()}>
        <h1 className={styles.title}>Sign in</h1>
        <p className={styles.lead}>to kubeify.larchwood.example</p>
        <div className={styles.fields}>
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
            <TextInput type="password" name="password" autoComplete="current-password" inputSize="lg" />
          </FormField>
        </div>
        <Button variant="primary" type="submit" size="lg" block className={styles.submit}>
          Sign in
        </Button>
        <div className={styles.or}>or</div>
        <div className={styles.alts}>
          <Button size="lg" block className={styles.alt}>
            <Fingerprint aria-hidden="true" />
            Sign in with a passkey
          </Button>
          <Button size="lg" block className={styles.alt}>
            <GitHubMark />
            Continue with GitHub
          </Button>
          <Button size="lg" block className={styles.alt}>
            <KeyRound aria-hidden="true" />
            Continue with SSO
            <span className={styles.hint}>OIDC</span>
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
        <p className={styles.step}>Step 1 of 3</p>
        <h1 className={styles.title}>Create the owner account</h1>
        <p className={styles.lead}>The owner can change every setting. You can add admins later.</p>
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
            <TextInput type="password" name="new-password" autoComplete="new-password" inputSize="lg" />
          </FormField>
        </div>
        <Button variant="primary" type="submit" size="lg" block className={styles.submit}>
          Create owner account
        </Button>
      </form>
    </AuthFrame>
  )
}
