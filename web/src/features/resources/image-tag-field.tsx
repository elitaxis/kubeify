import { Button } from "@/components/ui/button"
import { CheckboxField } from "@/components/ui/forms"
import { imageTag } from "./image-tag"
import styles from "./resources.module.css"

interface ImageTagFieldProps {
  image: string
  enabled: boolean
  disabled?: boolean
  onChange: (enabled: boolean, image: string) => void
}

export function ImageTagField({ image, enabled, disabled, onChange }: ImageTagFieldProps) {
  const { pinned, tag, reference } = imageTag(image)
  if (pinned) {
    return (
      <div className={styles.formActions}>
        <p className={styles.note}>This digest pins one build. Automatic updates require a tag.</p>
        <Button type="button" size="sm" disabled={disabled || !tag} onClick={() => onChange(true, reference)}>
          {tag.length > 24 ? "Track this tag automatically" : `Track :${tag} automatically`}
        </Button>
      </div>
    )
  }
  return (
    <CheckboxField
      label="Deploy automatically when this tag changes"
      checked={enabled}
      disabled={disabled}
      onCheckedChange={(next) => onChange(next, image)}
      description="Once this tag is deployed, Kubeify checks for new builds hourly by default. Change the interval under Automatic updates."
    />
  )
}
