import { ShortcutKeysSwitch } from "@/components/theme/shortcut-keys-switch"
import { ThemeSwitch } from "@/components/theme/theme-switch"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { AccountBody } from "@/features/settings/settings-body"
import styles from "@/features/settings/settings.module.css"
import { linkTo } from "@/lib/links"

// How this browser shows Kubeify to you: theme and single-key shortcuts, saved in the browser.
export function PreferencesScreen() {
  return (
    <>
      <PageHeader title="Preferences" trail={[{ label: "Account", link: linkTo({ to: "/account" }) }]} />
      <AccountBody>
        <Section id="appearance" title="Appearance" description="Saved in this browser." layout="aside">
          <div className={styles.preferences}>
            <ThemeSwitch />
            <ShortcutKeysSwitch />
          </div>
        </Section>
      </AccountBody>
    </>
  )
}
