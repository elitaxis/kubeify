// What a select shows for a form's value: "" means nothing chosen yet (the placeholder), unless it is an option itself
// ("Let Kubeify choose").
export function selectValue(value: string, options: readonly { value: string }[]): string | null {
  return value === "" && !options.some((option) => option.value === "") ? null : value
}
