// The reason a backup failed in plain words, where the raw error is one we recognise. The full text is on the
// backup's own page; a list never shows raw tool output.
export function failureReason(error: string): string | undefined {
  // Every destination refused or was out of reach: its "authentication failed" isn't the database's. Older backups
  // have only "<destination id>: <error>", or "no destination is reachable" and "no usable destination".
  if (/backup destination|^no (?:usable )?destination|^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}: /i.test(error)) return "No backup destination could be used"
  if (/NOAUTH|authentication required|authentication failed|access denied|password/i.test(error)) return "The database refused the password"
  if (/timed out|timeout/i.test(error)) return "The connection timed out"
  if (/no space left|disk full/i.test(error)) return "The disk is full"
  if (/connection refused|could not connect|cannot connect/i.test(error)) return "Couldn’t connect"
  return undefined
}
