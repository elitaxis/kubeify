import type { ReactNode } from "react"
import { Copyable } from "@/components/ui/copyable"
import styles from "./instance.module.css"

// A DNS record to create at the person's domain provider, as Type, Name and Value. Text values can be copied; a
// ReactNode is shown as is (a sentence for a value Kubeify can't know, like "your server’s IP address").
export function DnsRecord({ type, name, value }: { type: string; name: ReactNode; value: ReactNode }) {
  return (
    <div className={styles.record} role="group" aria-label="DNS record to add at your domain provider">
      <p className={styles.recordTitle}>DNS record to add at your domain provider</p>
      <dl className={styles.recordGrid}>
        <div>
          <dt>Type</dt>
          <dd className="mono">{type}</dd>
        </div>
        <div>
          <dt>Name</dt>
          <dd>{typeof name === "string" ? <Copyable value={name} label="record name" /> : name}</dd>
        </div>
        <div>
          <dt>Value</dt>
          <dd>{typeof value === "string" ? <Copyable value={value} label="record value" /> : value}</dd>
        </div>
      </dl>
    </div>
  )
}
