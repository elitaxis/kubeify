import type { Metadata } from "next"
import { ShortcutKeysSwitch } from "@/components/theme/shortcut-keys-switch"
import { ThemeSwitch } from "@/components/theme/theme-switch"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { SettingsBody } from "@/features/settings/settings-body"
import { InstanceAbout } from "./instance-about"
import styles from "./settings.module.css"

export const metadata: Metadata = { title: "Settings" }

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" />
      <SettingsBody>
        <div>
          <Section id="appearance" title="Appearance" description="Saved in this browser." layout="aside">
            <div className={styles.appearance}>
              <ThemeSwitch />
              <ShortcutKeysSwitch />
            </div>
          </Section>
          <Section id="instance" title="About" description="The Kubeify server this dashboard talks to." layout="aside">
            <InstanceAbout />
          </Section>
        </div>
      </SettingsBody>
    </>
  )
}
