// Mesh and firewall status (`GET /servers/{id}/mesh`, `GET /servers/{id}/firewall`; `instance:servers`).
// TEMP: mirrors crates/server/src/api/mesh.rs until openapi.json carries these schemas.

export interface MeshPeer {
  server_id: string
  name?: string | null
  public_key: string
  endpoint: string
  last_handshake?: string | null
  handshake_age_secs?: number | null
  relayed: boolean
  allowed_ips: string[]
  rx_bytes: number
  tx_bytes: number
}

export interface MeshReport {
  provider: string
  interface: string
  overlay_address: string
  listen_port: number
  relay_connected: boolean
  applied_revision: number
  error: string
}

export interface ServerMesh {
  provider: string
  overlay_ip?: string | null
  public_key?: string | null
  rotation_stage?: string | null
  rotation_requested: boolean
  last_rotated_at?: string | null
  endpoints: string[]
  observed_ips: string[]
  revision: number
  applied_revision: number
  in_sync: boolean
  relay_in_use: boolean
  reported_at?: string | null
  report?: MeshReport | null
  peers: MeshPeer[]
}

export interface FirewallReport {
  managed: boolean
  backend: string
  ruleset: string
  applied_at?: string | null
  drift: boolean
  drift_detail: string
  error: string
}

export interface ServerFirewall {
  reported_at?: string | null
  report?: FirewallReport | null
}
