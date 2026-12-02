import { UserRound } from "lucide-react"
import styles from "./shell.module.css"

// Placeholder until accounts exist: says so plainly instead of showing a fake person.
export function UserArea() {
  return (
    <div className={styles.user}>
      <span className={styles.avatar} aria-hidden="true">
        <UserRound />
      </span>
      <span className={styles.userText}>
        <span className={styles.userName}>Not signed in</span>
        <span className={styles.userNote}>Accounts arrive in a later release</span>
      </span>
    </div>
  )
}
