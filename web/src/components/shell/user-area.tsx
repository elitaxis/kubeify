import { UserRound } from "lucide-react"
import type { Workspace } from "./workspace"
import styles from "./shell.module.css"

// Until accounts exist this says so plainly instead of showing a fake person.
export function UserArea({ account }: { account?: Workspace["account"] }) {
  if (account) {
    return (
      <div className={styles.account}>
        <span className={styles.avatar} aria-hidden="true">
          {account.initials}
        </span>
        <span className={styles.who}>
          <span className={styles.whoName}>{account.name}</span>
          <span className={styles.whoNote}>{account.email}</span>
        </span>
      </div>
    )
  }
  return (
    <div className={styles.account}>
      <span className={styles.avatar} data-empty="" aria-hidden="true">
        <UserRound />
      </span>
      <span className={styles.who}>
        <span className={styles.whoName}>Not signed in</span>
        <span className={styles.whoNote}>Accounts arrive later</span>
      </span>
    </div>
  )
}
