import { useLocation } from "@tanstack/react-router"
import { Menu, MenuContent, MenuGroup, MenuGroupLabel, MenuItem, MenuSeparator, MenuTrigger } from "@ui-sdk/react/menu"
import { UserRound } from "lucide-react"
import { Link } from "@/components/ui/link"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

// The signed-in person: avatar, name and address at the foot of the sidebar (the avatar alone on the rail), the
// avatar at the end of the phone bar. On Account pages it is the current place, marked like a current rail item.
export function UserArea({
  account,
  onSignOut,
  version,
  placement = "rail",
}: {
  account?: Workspace["account"]
  onSignOut?: () => void
  version?: string
  placement?: "rail" | "bar"
}) {
  const pathname = useLocation({ select: (location) => location.pathname })
  const current = pathname === "/account" || pathname.startsWith("/account/")
  if (account && onSignOut) {
    return (
      <Menu onAction={(value) => (value === "sign-out" ? onSignOut() : undefined)}>
        <MenuTrigger className={styles.accountButton} data-placement={placement} data-current={current || undefined}>
          <span className={styles.avatar} aria-hidden="true">
            {account.initials}
          </span>
          {placement === "rail" ? (
            <span className={`${styles.who} ${styles.railText}`} aria-hidden="true">
              <span className={styles.whoMain}>{account.name}</span>
              <span className={styles.whoSub}>{account.email}</span>
            </span>
          ) : null}
          <span className="visually-hidden">
            Account: {account.name}
            {current ? " (current section)" : ""}
          </span>
        </MenuTrigger>
        <MenuContent className={styles.menu} sideOffset={8} align="end" side={placement === "rail" ? "right" : "bottom"}>
          <MenuGroup>
            <MenuGroupLabel className={styles.menuWho}>
              <span className={styles.whoName}>{account.name}</span>
              <span className={styles.whoNote}>{account.email}</span>
            </MenuGroupLabel>
            <MenuItem className={styles.menuItem} render={<Link to="/account" />}>
              Account
            </MenuItem>
            <MenuItem className={styles.menuItem} render={<Link to="/account/preferences" />}>
              Preferences
            </MenuItem>
            <MenuItem className={styles.menuItem} render={<Link to="/account/security" />}>
              Security
            </MenuItem>
          </MenuGroup>
          <MenuSeparator className={styles.menuSeparator} />
          <MenuItem value="sign-out" className={styles.menuItem}>
            Sign out
          </MenuItem>
          {version ? (
            <>
              <MenuSeparator className={styles.menuSeparator} />
              {/* Information, not an action: a disabled item stays reachable by keyboard and is read as such. */}
              <MenuItem value="version" disabled className={styles.menuFoot}>
                <span translate="no">Kubeify {version}</span>
              </MenuItem>
            </>
          ) : null}
        </MenuContent>
      </Menu>
    )
  }
  if (account) {
    return (
      <span className={styles.accountButton} data-placement={placement} role="img" aria-label={`Signed in as ${account.name}`}>
        <span className={styles.avatar} aria-hidden="true">
          {account.initials}
        </span>
        {placement === "rail" ? (
          <span className={`${styles.who} ${styles.railText}`} aria-hidden="true">
            <span className={styles.whoMain}>{account.name}</span>
            <span className={styles.whoSub}>{account.email}</span>
          </span>
        ) : null}
      </span>
    )
  }
  return (
    <span className={styles.accountButton} data-placement={placement} role="img" aria-label="Not signed in">
      <span className={styles.avatar} data-empty="" aria-hidden="true">
        <UserRound />
      </span>
    </span>
  )
}
