import { Copyable } from "@/components/ui/copyable"
import { DetailList, type DetailItem } from "@/components/ui/detail-list"
import { Link } from "@/components/ui/link"
import { Notice } from "@/components/ui/notice"
import type { DomainList, Project } from "@/lib/api/types"
import { linkTo, type AppLink } from "@/lib/links"
import { accessState, tailnetRecords, tailscaleProblem, tailscaleStateProblem, type TailscaleProblem, type unreachable } from "./tailscale"
import styles from "./resources.module.css"

// What Tailscale-only names (decision n94) say on more than one screen.

// The API's messages put commands between backticks.
function WithCommands({ text }: { text: string }) {
  return text.split("`").map((part, index) =>
    index % 2 ? (
      <span key={index} className="mono" translate="no">
        {part}
      </span>
    ) : (
      part
    ),
  )
}

// What to do about a problem: "Run `tailscale up` there."
export function TailscaleFix({ problem }: { problem: TailscaleProblem }) {
  if (!problem.command) return <WithCommands text={problem.before} />
  return (
    <>
      {problem.before}{" "}
      <span className="mono" translate="no">
        {problem.command}
      </span>
      {problem.after}
    </>
  )
}

// One notice per reason (`unreachable`): what is wrong, what to do, and what it means for which names.
export function AccessProblemNotice({ group, server }: { group: ReturnType<typeof unreachable>[number]; server: string | undefined }) {
  const problem = tailscaleProblem(group, server)
  const { tone, mayBePublic } = accessState(group)
  const one = group.hostnames.length === 1
  const names = group.hostnames.join(", ")
  if (mayBePublic) {
    return (
      <Notice tone={tone} title={one ? `${names} may still be open to the internet` : `${group.hostnames.length} names may still be open to the internet`}>
        <TailscaleFix problem={problem} />
        {one ? null : ` The names: ${names}.`}
      </Notice>
    )
  }
  return (
    <Notice tone={tone} title={problem.problem}>
      <TailscaleFix problem={problem} /> {one ? `Until then nobody can open ${names}.` : `Until then nobody can open these ${group.hostnames.length} names: ${names}.`}
    </Notice>
  )
}

export function projectAccessLink(projectId: string): AppLink {
  return linkTo({ to: "/projects/$projectId/settings", params: { projectId }, hash: "project-access-title" })
}

// Why something that would open a resource to the internet is off. `what` starts the sentence ("Databases can’t be
// opened to the internet").
export function ProjectTailscaleOnly({ project, what }: { project: Pick<Project, "id">; what: string }) {
  return (
    <>
      {what} while this project is Tailscale only.{" "}
      <Link className="link" {...projectAccessLink(project.id)}>
        Project settings
      </Link>
    </>
  )
}

// What a Tailscale-only name still needs, in the domain dialog: a server that is ready, DNS records (unless Kubeify
// keeps them) and a certificate that doesn't need the internet.
export function TailscaleSetup({ tailscale, server, managed }: { tailscale: DomainList["tailscale"] | undefined; server: string | undefined; managed: boolean }) {
  const problem = tailscaleStateProblem(tailscale, server)
  const records = tailnetRecords(tailscale?.addresses ?? [])
  const items: DetailItem[] = [
    ...(managed
      ? [{ term: "DNS", value: "Kubeify points the name at the server’s Tailscale addresses." }]
      : records.map((record) => ({
          term: `${record.type} record`,
          value: <Copyable value={record.value} label={`${record.type} record address`} />,
        }))),
    {
      term: "Certificate",
      value: (
        <span>
          HTTPS needs a DNS provider or your own certificate, in{" "}
          <Link className="link" to="/settings/certificates">
            Domains and certificates
          </Link>
          . Let’s Encrypt can’t check the name over the internet.
        </span>
      ),
    },
  ]
  return (
    <div className={styles.tailscaleSetup}>
      {problem ? (
        <Notice tone="warning" title={problem.problem}>
          <TailscaleFix problem={problem} /> Until then nobody can open the name.
        </Notice>
      ) : null}
      <DetailList label="What a Tailscale-only name needs" items={items} termWidth="6.5rem" />
    </div>
  )
}
