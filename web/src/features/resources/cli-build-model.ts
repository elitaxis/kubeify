// `kubeify build` (n88): what the dashboard shows with a CI token.

/** Permissions of a `kubeify build` token: build or deploy, follow the build. */
export const CLI_BUILD_PERMISSIONS = ["deploy:create", "resource:read", "log:read"]

/** The commands shown with a new token (n88). */
export function cliBuildCommands(origin: string, resourceId: string): { local: string; workflow: string } {
  return {
    local: `kubeify login ${origin}\nkubeify build . --resource ${resourceId}            # build only\nkubeify build . --resource ${resourceId} --deploy   # build and deploy`,
    workflow: [
      "- name: Build and deploy",
      "  env:",
      `    KUBEIFY_URL: ${origin}`,
      "    KUBEIFY_TOKEN: ${{ secrets.KUBEIFY_TOKEN }}",
      `    KUBEIFY_RESOURCE: ${resourceId}`,
      "  run: kubeify build . --deploy",
    ].join("\n"),
  }
}
