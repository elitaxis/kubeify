// A short name is the name in a form fit for web addresses and commands ("My shop" → "my-shop"). Where it only
// repeats the name, there's nothing to add by showing both.
export function repeatsName(name: string, shortName: string): boolean {
  const spelled = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
  return spelled === shortName.trim().toLowerCase() || name.trim().toLowerCase() === shortName.trim().toLowerCase()
}
