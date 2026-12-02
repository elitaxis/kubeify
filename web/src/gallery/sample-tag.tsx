import { SAMPLE_NOTE } from "./fixtures"
import styles from "./screens/screens.module.css"

// Every mock says it's sample data, in one quiet place.
export function SampleTag() {
  return (
    <span className={styles.sampleTag} title={SAMPLE_NOTE}>
      Sample data
      <span className="visually-hidden">: {SAMPLE_NOTE}</span>
    </span>
  )
}
