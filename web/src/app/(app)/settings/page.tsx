import type { Metadata } from "next"
import { ThemeSwitch } from "@/components/theme/theme-switch"
import { PageHeader } from "@/components/ui/page-header"
import styles from "./settings.module.css"

export const metadata: Metadata = { title: "Settings" }

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings">Preferences for you and for this Kubeify instance.</PageHeader>
      <section className={styles.section} aria-labelledby="appearance-title">
        <div className={styles.sectionHead}>
          <h2 id="appearance-title" className={styles.sectionTitle}>
            Appearance
          </h2>
          <p className={styles.sectionDescription}>Saved in this browser.</p>
        </div>
        <div className={styles.row}>
          <div className={styles.rowText}>
            <h3 id="theme-label" className={styles.rowTitle}>
              Theme
            </h3>
            <p id="theme-description" className={styles.rowDescription}>
              System follows your device’s light or dark setting.
            </p>
          </div>
          <ThemeSwitch labelledBy="theme-label" describedBy="theme-description" />
        </div>
      </section>
      <section className={styles.section} aria-labelledby="instance-title">
        <div className={styles.sectionHead}>
          <h2 id="instance-title" className={styles.sectionTitle}>
            Instance
          </h2>
          <p className={styles.sectionDescription}>
            Sign-in providers, mail delivery, registration, members and updates will be managed here once accounts
            arrive in a later release.
          </p>
        </div>
      </section>
    </>
  )
}
