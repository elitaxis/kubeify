"use client"

import type { ReactNode } from "react"
import { BrandMark } from "@/components/shell/brand"
import { Button } from "@/components/ui/button"
import { ContourField } from "@/components/ui/contour"
import { Copyable } from "@/components/ui/copyable"
import { FormField, TextInput } from "@/components/ui/forms"
import { Notice } from "@/components/ui/notice"
import { StatusSymbol } from "@/components/ui/symbol"
import { SAMPLE_NOTE } from "../fixtures"
import styles from "./auth.module.css"

function AuthFrame({ aside, children }: { aside: ReactNode; children: ReactNode }) {
  return (
    <div className={styles.page}>
      <aside className={styles.collar} aria-label="Instance">
        <span className={styles.brand} translate="no">
          <BrandMark className={styles.brandMark} />
          Kubeify
        </span>
        <ContourField className={styles.field} size={400} rings={14} seed={2.6} />
        <div className={styles.instance}>{aside}</div>
      </aside>
      <main id="main" className={styles.body}>
        {children}
      </main>
    </div>
  )
}

export function SignInMock() {
  return (
    <AuthFrame
      aside={
        <>
          <span className={styles.instanceLabel}>Signing in to</span>
          <span className={styles.instanceName} translate="no">
            kubeify.larchwood.example
          </span>
        </>
      }
    >
      <form className={styles.form} onSubmit={(event) => event.preventDefault()}>
        <h1 className={styles.title}>Sign In</h1>
        <Notice title="Static mock">{SAMPLE_NOTE}</Notice>
        <FormField label="Email">
          <TextInput type="email" name="email" autoComplete="email" spellCheck={false} placeholder="you@example.com…" />
        </FormField>
        <FormField label="Password">
          <TextInput type="password" name="password" autoComplete="current-password" />
        </FormField>
        <Button variant="primary" type="submit" className={styles.submit}>
          Sign In
        </Button>
        <p className={styles.foot}>
          Forgot your password? Ask an admin of this instance to send a reset link.
        </p>
      </form>
    </AuthFrame>
  )
}

export function SetupMock() {
  return (
    <AuthFrame
      aside={
        <>
          <span className={styles.instanceLabel}>Setting up a new instance</span>
          <ol className={styles.steps}>
            <li aria-current="step">
              <StatusSymbol tone="progress" size="md" />
              Create the owner account
            </li>
            <li>
              <StatusSymbol tone="idle" size="md" />
              Name your organization
            </li>
            <li>
              <StatusSymbol tone="idle" size="md" />
              Connect your first server
            </li>
          </ol>
        </>
      }
    >
      <form className={styles.form} onSubmit={(event) => event.preventDefault()}>
        <h1 className={styles.title}>Create the Owner Account</h1>
        <p className={styles.lede}>The owner can manage every setting, including sign-in, mail and updates. You can add more admins later.</p>
        <Notice title="Static mock">{SAMPLE_NOTE}</Notice>
        <div className={styles.fingerprint}>
          <Notice tone="success" title="Check the certificate first">
            The fingerprint below should match the one the installer printed. If it doesn’t, close this page.
          </Notice>
          <Copyable variant="block" label="certificate fingerprint" value="SHA256 3B:1F:9A:0C:77:E2:41:D8:5C:0E:9B:12:6F:A3:88:4D:E0:19:C2:7B:55:06:AF:31:D4:8E:62:0B:93:F7:1C:9E" />
        </div>
        <FormField label="Your name">
          <TextInput name="name" autoComplete="name" />
        </FormField>
        <FormField label="Email" description="For sign-in, password resets and alerts.">
          <TextInput type="email" name="email" autoComplete="email" spellCheck={false} />
        </FormField>
        <FormField label="Password" description="At least 12 characters. A passphrase works well.">
          <TextInput type="password" name="new-password" autoComplete="new-password" />
        </FormField>
        <Button variant="primary" type="submit" className={styles.submit}>
          Create Owner Account
        </Button>
      </form>
    </AuthFrame>
  )
}
