import type { Metadata } from "next"
import { ThemeSwitch } from "@/components/theme/theme-switch"
import { PageHeader } from "@/components/ui/page-header"
import { Section } from "@/components/ui/section"
import { InstanceAbout } from "./instance-about"

export const metadata: Metadata = { title: "Settings" }

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="Preferences for you and for this Kubeify instance." />
      <Section id="appearance" title="Appearance" description="Saved in this browser." layout="aside">
        <ThemeSwitch />
      </Section>
      <Section
        id="instance"
        title="Instance"
        description="The Kubeify server this dashboard talks to."
        layout="aside"
      >
        <InstanceAbout />
      </Section>
      <Section
        id="access"
        title="Sign-In and Members"
        description="Sign-in providers, mail delivery, registration and members are managed here once accounts arrive in a later release."
      />
    </>
  )
}
