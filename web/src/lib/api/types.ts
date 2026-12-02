import type { components } from "./schema"

type S = components["schemas"]

export type AccountView = S["AccountView"]
export type ApiTokenView = S["ApiTokenView"]
export type AuditEvent = S["AuditEvent"]
export type AuditPage = S["AuditPage"]
export type AuthSettingsView = S["AuthSettingsView"]
export type BuiltinRoleInfo = S["BuiltinRoleInfo"]
export type CreatedInvite = S["CreatedInvite"]
export type CreatedToken = S["CreatedToken"]
export type Environment = S["Environment"]
export type IdentityView = S["IdentityView"]
export type InstanceSettings = S["InstanceSettings"]
export type Invite = S["Invite"]
export type MailSettingsView = S["MailSettingsView"]
export type Membership = S["Membership"]
export type MfaMethod = S["MfaMethod"]
export type MyPermissions = S["MyPermissions"]
export type Org = S["Org"]
export type PasskeyOptions = S["PasskeyOptions"]
export type PasskeyView = S["PasskeyView"]
export type PermissionCatalog = S["PermissionCatalog"]
export type PermissionInfo = S["PermissionInfo"]
export type Project = S["Project"]
export type ProjectDetail = S["ProjectDetail"]
export type ProviderKind = S["ProviderKind"]
export type ProviderSettings = S["ProviderSettings"]
export type ProviderView = S["ProviderView"]
export type RecoveryCodes = S["RecoveryCodes"]
export type RegistrationMode = S["RegistrationMode"]
export type Role = S["Role"]
export type RotateKeysResponse = S["RotateKeysResponse"]
export type ScopeView = S["ScopeView"]
export type SessionInfo = S["SessionInfo"]
export type SessionUser = S["SessionUser"]
export type SessionView = S["SessionView"]
export type SetupStatusView = S["SetupStatusView"]
export type SignInOptions = S["SignInOptions"]
export type SignInResponse = S["SignInResponse"]
export type TotpEnrollment = S["TotpEnrollment"]
export type VersionResponse = S["VersionResponse"]
export type PublicProvider = S["PublicProvider"]
export type SmtpSecurity = S["SmtpSecurity"]
export type MailProviderKind = S["MailProviderKind"]
export type Server = S["Server"]
export type ServerState = S["ServerState"]
export type HostFacts = S["HostFactsView"]
export type ServerMetrics = S["MetricsView"]
export type ServerEvent = S["ServerEventView"]
export type PingResult = S["PingResult"]
export type JoinToken = S["JoinToken"]
export type JoinTokenState = S["JoinTokenState"]
export type CreatedJoinToken = S["CreatedJoinToken"]
export type ServerMesh = S["ServerMeshView"]
export type MeshPeer = S["MeshPeerView"]
export type MeshReport = S["MeshReport"]
export type ServerFirewall = S["ServerFirewallView"]
export type FirewallReport = S["FirewallReport"]
export type MeshSettings = S["MeshSettingsView"]
export type UpdateMeshSettings = S["UpdateMeshSettingsRequest"]
export type RotationRequested = S["RotationRequested"]

export interface ItemList<T> {
  items: T[]
}

// Phase 3: resources, deployments, builds and operations.
export type Resource = S["Resource"]
export type ResourceKind = S["ResourceKind"]
export type ResourceSpec = S["ResourceSpec"]
export type ResourceStatus = S["ResourceStatusView"]
export type ResourceSource = S["Source"]
export type Repository = S["Repository"]
export type PortConfig = S["PortConfig"]
export type HealthCheck = S["HealthCheck"]
export type Probe = S["Probe"]
export type VolumeMount = S["VolumeMount"]
export type FileMount = S["FileMount"]
export type Hook = S["Hook"]
export type RestartPolicy = S["RestartPolicy"]
export type BuildSettings = S["BuildSettings"]
export type CreateResourceRequest = S["CreateResourceRequest"]
export type Deployment = S["Deployment"]
export type DeploymentState = S["DeploymentState"]
export type DeploymentDetail = S["DeploymentDetail"]
export type DeploymentList = S["DeploymentList"]
export type DeploymentDiff = S["DeploymentDiff"]
export type DeployPreview = S["DeployPreview"]
export type StageView = S["StageView"]
export type ContainerView = S["ContainerView"]
export type ContainerList = S["ContainerList"]
export type ServerContainer = S["ServerContainerView"]
export type ServerContainers = S["ServerContainers"]
export type ServerPorts = S["ServerPorts"]
export type Variable = S["Variable"]
export type VariableWriteResult = S["VariableWriteResult"]
export type RevealedVariable = S["RevealedVariable"]
export type ResolvedVariables = S["ResolvedVariables"]
export type ResolvedVariable = S["ResolvedVariableView"]
export type VariableHistory = S["VariableHistory"]
export type VariableChangeView = S["VariableChangeView"]
export type VariableGroup = S["VariableGroup"]
export type ExportResult = S["ExportResult"]
export type ComposeValidation = S["ComposeValidation"]
export type ComposeService = S["ComposeServiceView"]
export type GitStatus = S["GitStatusView"]
export type GitCheck = S["GitCheckView"]
export type DeployKey = S["DeployKeyView"]
export type HostKey = S["HostKeyView"]
export type Catalogue = S["Catalogue"]
export type CatalogueEngine = S["CatalogueEngine"]
export type Engine = S["Engine"]
export type DatabaseView = S["DatabaseView"]
export type ExposureResult = S["ExposureResult"]
export type CronJob = S["CronJobView"]
export type CronJobRequest = S["CronJobRequest"]
export type CronRun = S["CronRunView"]
export type CronRunLogs = S["CronRunLogs"]
export type Concurrency = S["Concurrency"]
export type VolumeList = S["VolumeList"]
export type FileListing = S["FileListing"]
export type FileEntry = S["FileEntry"]
export type OrgRegistry = S["OrgRegistryView"]
export type ManagedRegistry = S["ManagedRegistryView"]
export type RegistryGcPlan = S["RegistryGcPlan"]
export type OperationsSettings = S["OperationsSettings"]
export type TerminalSession = S["TerminalSessionView"]
export type HostShellTicket = S["HostShellTicket"]
export type LogUsage = S["LogUsage"]
export type EnvironmentBuildSettings = S["EnvironmentBuildSettings"]
export type QueuedJob = S["QueuedJob"]

// Deployment log lines (`GET /deployments/{id}/logs` and the events stream).
export type DeploymentLogLine = S["LogLineView"]
export type DeploymentLogPage = S["LogPage"]

// The OpenAPI document names two different types LogLineView/LogPage (deployments and resource logs), so the
// resource log shapes below are written by hand from crates/server/src/api/logs.rs.
export type LogLevel = "unknown" | "debug" | "info" | "warn" | "error"

export interface ResourceLogLine {
  seq: number
  at: string
  container: string
  replica: number
  deployment_id?: string | null
  role: string
  stream: string
  level: LogLevel
  line: string
}

export interface ResourceLogPage {
  items: ResourceLogLine[]
  next_before?: string | null
  scanned: number
  scan_limited: boolean
}

export type LogStreamMessage = { type: "lines"; lines: ResourceLogLine[] } | { type: "gap"; skipped: number }

export type DeploymentStreamMessage =
  | { type: "snapshot"; deployment: Deployment }
  | { type: "logs"; lines: DeploymentLogLine[] }
  | { type: "progress"; percent?: number | null; message?: string | null }

export type TerminalServerMessage =
  | { type: "opened"; session_id: string; recorded: boolean; idle_timeout_seconds: number; max_session_seconds: number }
  | { type: "closed"; exit_code?: number | null; reason?: string | null }
  | { type: "error"; message: string }
