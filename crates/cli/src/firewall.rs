//! The host firewall question in `kubeify install` and `kubeify join`.
//!
//! The agent does the work (`kubeify-agent firewall plan|apply|confirm|
//! revert`, see `kubeify_agent::firewall`); this module shows the rule set,
//! asks before changing anything, applies it with a revert timer, checks
//! that the agent is still connected and — interactively — that a new SSH
//! session works, then confirms. If the installer's SSH session dies before
//! that, the timer restores the previous rules on its own.
//!
//! With `--yes` nobody answers the SSH question, so the change is confirmed
//! only with proof that the admin's SSH port stays open: the port of the
//! current SSH session (`SSH_CONNECTION`) is allowed, or — without a
//! session — `sshd -T` and sshd's listening sockets agree and are all
//! allowed. Otherwise the revert timer stays armed and the command prints
//! how to confirm (`kubeify-agent firewall confirm`).
//!
//! ufw must deny incoming traffic by default for the policy to hold; when
//! it does not, the admin is asked whether Kubeify may set it (`--yes`
//! agrees; restored on uninstall).
//!
//! What [`offer`] returns is read back from the agent afterwards
//! (`kubeify-agent firewall status --json`), not assumed: `kubeify install`
//! records it, and a re-run re-offers a firewall that was reverted or is
//! still unconfirmed.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::agent::{self, AgentLayout};
use crate::error::{Error, Result};
use crate::prompt::{self, Answer};
use crate::ui;

/// Seconds before an unconfirmed firewall change reverts itself.
pub const CONFIRM_WITHIN: u64 = 180;

fn ports_arg(ports: &[u16]) -> String {
    ports
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

async fn agent_cmd(al: &AgentLayout, args: Vec<String>) -> Result<String> {
    let al = al.clone();
    tokio::task::spawn_blocking(move || {
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        agent::run_agent(&al, &refs)
    })
    .await
    .map_err(|e| Error::Invalid(format!("agent task failed: {e}")))?
}

/// What this host's agent reports about the firewall (`kubeify-agent
/// firewall status --json`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiveFirewall {
    /// Kubeify manages it (also while an apply is unconfirmed).
    #[serde(default)]
    pub managed: bool,
    /// `nftables`, `ufw`, `firewalld` (empty: nothing applied).
    #[serde(default)]
    pub backend: String,
    /// The live rules differ from the applied ones.
    #[serde(default)]
    pub drift: bool,
    /// An apply is not confirmed yet: it reverts at `pending_deadline`
    /// unless `kubeify-agent firewall confirm` runs.
    #[serde(default)]
    pub pending: bool,
    /// When the unconfirmed apply reverts (unix seconds).
    #[serde(default)]
    pub pending_deadline: Option<i64>,
    /// Why the last apply failed.
    #[serde(default)]
    pub error: String,
}

impl LiveFirewall {
    /// Parses `firewall status --json` output.
    #[must_use]
    pub fn parse(out: &str) -> Option<Self> {
        serde_json::from_str(out.trim()).ok()
    }

    /// Asks this host's agent (`None`: it cannot be asked).
    #[must_use]
    pub fn read(al: &AgentLayout) -> Option<Self> {
        agent::run_agent(al, &["firewall", "status", "--json"])
            .ok()
            .and_then(|o| Self::parse(&o))
    }

    /// Managed and confirmed.
    #[must_use]
    pub const fn in_force(&self) -> bool {
        self.managed && !self.pending
    }

    /// Anything of Kubeify's firewall is left: managed, an unconfirmed
    /// apply, or rules a backend applied.
    #[must_use]
    pub fn present(&self) -> bool {
        self.managed || self.pending || !self.backend.is_empty()
    }

    /// In force, applied by a backend, without drift and without a failed
    /// apply: nothing for a re-run to do.
    #[must_use]
    pub fn healthy(&self) -> bool {
        self.in_force() && !self.drift && self.error.is_empty() && !self.backend.is_empty()
    }
}

/// The firewall's state after [`offer`], as the agent reports it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Kubeify manages it.
    pub managed: bool,
    /// The apply is not confirmed yet (it reverts on its own).
    pub pending: bool,
    /// The admin accepted the firewall, but it is not in force: the revert
    /// timer restored the previous rules before the change was confirmed.
    /// Neither "managed" nor "declined": the question stays open (the next
    /// `kubeify install` asks again).
    pub unsettled: bool,
    /// The admin answered no to applying it (or to ufw's default-deny),
    /// and nothing of Kubeify's is in force. `kubeify install` remembers
    /// that like `--firewall=skip` (n83); the other reasons for "not
    /// changed" (no `nft`, a failed plan, a reverted change) are not a
    /// decline and stay open.
    pub declined: bool,
}

/// `kubeify-agent firewall plan --json`.
#[derive(Debug, Clone, Default, Deserialize)]
struct PlanView {
    backend: String,
    ruleset: String,
    #[serde(default)]
    notes: Vec<String>,
    #[serde(default)]
    ssh_ports: Vec<u16>,
    #[serde(default)]
    ufw_default_incoming: Option<String>,
    /// The current SSH session's port (or a consistent sshd detection) is
    /// allowed.
    #[serde(default)]
    ssh_proven: bool,
}

impl PlanView {
    /// ufw's default incoming policy lets traffic in.
    fn ufw_allows_by_default(&self) -> Option<&str> {
        (self.backend == "ufw")
            .then_some(self.ufw_default_incoming.as_deref())
            .flatten()
            .filter(|d| !matches!(*d, "deny" | "reject"))
    }
}

/// What to do after an unattended (`--yes`) apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Unattended {
    /// The SSH port provably stays open: confirm.
    Confirm,
    /// No proof: leave the revert timer armed.
    LeaveArmed,
}

fn unattended(plan: &PlanView) -> Unattended {
    if plan.ssh_proven {
        Unattended::Confirm
    } else {
        Unattended::LeaveArmed
    }
}

/// [`LiveFirewall::read`] off the async runtime's threads.
pub async fn read_live(al: &AgentLayout) -> Option<LiveFirewall> {
    agent_cmd(
        al,
        vec!["firewall".into(), "status".into(), "--json".into()],
    )
    .await
    .ok()
    .and_then(|o| LiveFirewall::parse(&o))
}

/// What to record after [`offer`]: what the agent reports, else (it cannot
/// be asked) what the installer did, marked unconfirmed so the next run
/// checks again. An accepted change the agent no longer reports as
/// managed was reverted before it was confirmed: unsettled, never
/// "declined".
fn settled(live: Option<&LiveFirewall>, assumed: Outcome) -> Outcome {
    let unsettled = Outcome {
        unsettled: true,
        ..Outcome::default()
    };
    match live {
        _ if assumed.unsettled => unsettled,
        Some(l) if assumed.managed && !l.managed => unsettled,
        // A decline leaves an earlier Kubeify firewall in force when there
        // is one: that is still managed, not declined.
        Some(l) => Outcome {
            managed: l.managed,
            pending: l.pending,
            unsettled: false,
            declined: assumed.declined && !l.managed,
        },
        None => Outcome {
            pending: assumed.managed,
            ..assumed
        },
    }
}

/// Offers the firewall; returns its state as the agent reports it
/// afterwards. `previous`: the earlier answer (`Some(true)`: already
/// managed — kept without asking again when it is confirmed and nothing
/// drifted). `if_declined`: what happens after the admin answers no (the
/// end of the "not changed" line).
pub async fn offer(
    al: &AgentLayout,
    public_tcp: &[u16],
    answer: Answer,
    previous: Option<bool>,
    if_declined: &str,
) -> Result<Outcome> {
    let assumed = offer_inner(al, public_tcp, answer, previous, if_declined).await?;
    let live = read_live(al).await;
    let out = settled(live.as_ref(), assumed);
    if live.is_none() && !out.declined {
        ui::warn(
            "cannot read the host firewall state back from the agent (kubeify-agent firewall \
             status); the next `kubeify install` checks it again",
        );
    } else if out.unsettled {
        ui::warn(
            "you accepted the host firewall, but it is NOT in force: the change was not \
             confirmed in time and its revert timer restored the previous rules. Nothing is \
             recorded as decided; re-run `kubeify install` (or `kubeify join` on a joined \
             server) to be asked again",
        );
    }
    Ok(out)
}

async fn offer_inner(
    al: &AgentLayout,
    public_tcp: &[u16],
    answer: Answer,
    previous: Option<bool>,
    if_declined: &str,
) -> Result<Outcome> {
    let not_changed = Outcome::default();
    let declined = Outcome {
        declined: true,
        ..Outcome::default()
    };
    let ports = ports_arg(public_tcp);
    if previous == Some(true)
        && let Some(l) = read_live(al).await
        && l.healthy()
    {
        ui::detail(&format!(
            "host firewall: managed by Kubeify ({}), no drift",
            l.backend
        ));
        return Ok(Outcome {
            managed: true,
            ..Outcome::default()
        });
    }
    let plan = match agent_cmd(
        al,
        vec![
            "firewall".into(),
            "plan".into(),
            "--public-tcp".into(),
            ports.clone(),
            "--json".into(),
        ],
    )
    .await
    .and_then(|out| {
        serde_json::from_str::<PlanView>(&out)
            .map_err(|e| Error::Invalid(format!("unexpected firewall plan: {e}")))
    }) {
        Ok(p) => p,
        Err(e) => {
            ui::warn(&format!("host firewall: not configured ({e})"));
            if e.to_string().contains("nft is not installed") {
                ui::detail(
                    "install nftables (Debian/Ubuntu: apt-get install nftables; Fedora/RHEL: \
                     dnf install nftables), then re-run to be asked again",
                );
            }
            return Ok(not_changed);
        }
    };
    // Never apply a rule set that would cut off the public ports.
    if let Some(missing) = public_tcp
        .iter()
        .find(|p| !plan_allows_tcp(&plan.ruleset, **p))
    {
        return Err(Error::Invalid(format!(
            "the firewall plan does not allow public port {missing}; not applying it"
        )));
    }
    ui::out(&format!(
        "\nHost firewall ({backend}). Kubeify would apply this rule set (inbound: SSH, the \
         public ports {ports}, the mesh; everything else dropped; Docker-published ports \
         limited to the public ports):\n\n{}",
        indent(&plan.ruleset),
        backend = plan.backend,
    ));
    for n in &plan.notes {
        ui::detail(&format!("note: {n}"));
    }
    let mut extra: Vec<String> = Vec::new();
    if let Some(d) = plan.ufw_allows_by_default() {
        let q = format!(
            "ufw's default incoming policy is '{d}', so the rules above would not block \
             anything. Let Kubeify set it to deny? (restored when Kubeify is uninstalled)"
        );
        if !prompt::confirm(answer, &q)? {
            ui::detail(&format!(
                "host firewall: not changed (ufw must deny incoming traffic by default: run \
                 `ufw default deny incoming` yourself; {if_declined})"
            ));
            return Ok(declined);
        }
        extra.push("--ufw-default-deny".into());
    }
    let question = format!(
        "Apply this firewall now? (the current rules come back automatically after {CONFIRM_WITHIN} s \
         unless the change is confirmed)"
    );
    if !prompt::confirm(answer, &question)? {
        ui::detail(&format!("host firewall: not changed ({if_declined})"));
        return Ok(declined);
    }
    let mut argv = vec![
        "firewall".into(),
        "apply".into(),
        "--public-tcp".into(),
        ports,
        "--confirm-within".into(),
        CONFIRM_WITHIN.to_string(),
    ];
    argv.extend(extra);
    let applied = agent_cmd(al, argv).await?;
    for l in applied.lines().filter(|l| l.starts_with("# ")) {
        ui::detail(l.trim_start_matches("# "));
    }
    // The agent must still reach the control plane through the new rules.
    let al2 = al.clone();
    let connected =
        tokio::task::spawn_blocking(move || agent::wait_connected(&al2, Duration::from_secs(60)))
            .await
            .map_err(|e| Error::Invalid(format!("wait task failed: {e}")))?;
    if let Err(e) = connected {
        let _ = agent_cmd(
            al,
            vec!["firewall".into(), "revert".into(), "--pending".into()],
        )
        .await;
        return Err(Error::Unhealthy {
            name: "firewall".into(),
            detail: format!(
                "the agent lost its connection after the firewall change, so it was reverted: {e}"
            ),
        });
    }
    let keep = match answer {
        Answer::AssumeYes => match unattended(&plan) {
            Unattended::Confirm => true,
            Unattended::LeaveArmed => {
                ui::warn(&format!(
                    "the firewall is applied but NOT confirmed: --yes could not prove that your \
                     SSH port stays open (allowed SSH ports: {}; no SSH session port among them, \
                     and sshd's configuration and listening sockets do not agree). It reverts \
                     automatically in {CONFIRM_WITHIN} s. Check that a new SSH session works, \
                     then run:  kubeify-agent firewall confirm",
                    ports_arg(&plan.ssh_ports)
                ));
                return Ok(Outcome {
                    managed: true,
                    pending: true,
                    ..Outcome::default()
                });
            }
        },
        Answer::Interactive => prompt::confirm(
            answer,
            "Firewall applied. Open a NEW SSH session to this server now (keep this one open): \
             can you still log in?",
        )?,
    };
    if !keep {
        agent_cmd(
            al,
            vec!["firewall".into(), "revert".into(), "--pending".into()],
        )
        .await?;
        ui::warn("the firewall change was reverted; the previous rules are back");
        return Ok(not_changed);
    }
    let confirmed = agent_cmd(al, vec!["firewall".into(), "confirm".into()]).await?;
    if !confirmation_took(&confirmed) {
        // The window ran out while the question was open: the revert
        // timer already restored the previous rules ("nothing to confirm").
        return Ok(Outcome {
            unsettled: true,
            ..Outcome::default()
        });
    }
    ui::detail("host firewall applied and confirmed (`kubeify-agent firewall status` shows it)");
    Ok(Outcome {
        managed: true,
        ..Outcome::default()
    })
}

/// `kubeify install --firewall=skip` (n83): removes Kubeify's firewall
/// (`kubeify-agent firewall revert`: its nft table, the ufw/firewalld rules
/// it added and the ufw default policy it set) and stops the agent from
/// managing it, then checks that the agent reports nothing left. Tried a
/// few times: a refresh the running agent had already started when the
/// revert ran can put the rules back once.
pub async fn remove(al: &AgentLayout) -> Result<()> {
    let mut left = None;
    for attempt in 0..3 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        agent_cmd(al, vec!["firewall".into(), "revert".into()])
            .await
            .map_err(|e| {
                Error::Invalid(format!(
                    "`kubeify-agent firewall revert` failed: {e}; Kubeify's host firewall stays \
                     until it is removed: fix the cause and re-run `kubeify install \
                     --firewall=skip` (every `kubeify install` retries it until then)"
                ))
            })?;
        match read_live(al).await {
            Some(l) if l.present() => left = Some(l),
            _ => return Ok(()),
        }
    }
    Err(still_applied(left.as_ref()))
}

/// [`remove`]'s error when the agent still reports Kubeify's firewall.
fn still_applied(left: Option<&LiveFirewall>) -> Error {
    Error::Unhealthy {
        name: "firewall".into(),
        detail: format!(
            "Kubeify's host firewall is still applied after `kubeify-agent firewall revert` \
             ({}); check `kubeify-agent firewall status` and re-run `kubeify install \
             --firewall=skip` (every `kubeify install` retries it until then)",
            left.map_or_else(String::new, |l| if l.backend.is_empty() {
                "managed".to_owned()
            } else {
                l.backend.clone()
            })
        ),
    }
}

/// Whether `kubeify-agent firewall confirm` confirmed a pending apply (it
/// prints `nothing to confirm` when the revert timer was faster).
fn confirmation_took(out: &str) -> bool {
    out.lines().any(|l| l.trim() == "firewall confirmed")
}

/// Whether a printed rule set allows TCP `port` (nft `tcp dport { ... }`,
/// or a ufw/firewalld rule).
fn plan_allows_tcp(plan: &str, port: u16) -> bool {
    plan.lines().any(|l| {
        let l = l.trim();
        if l.starts_with("tcp dport") && l.contains("accept") {
            let inner = l
                .trim_start_matches("tcp dport")
                .split("accept")
                .next()
                .unwrap_or("");
            return inner
                .split(|c: char| !c.is_ascii_digit())
                .any(|n| n == port.to_string());
        }
        l.contains(&format!(" {port}/tcp")) || l.contains(&format!("={port}/tcp"))
    })
}

fn indent(s: &str) -> String {
    s.lines()
        .map(|l| format!("    {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_removal_reads_as_one_line() {
        let e = still_applied(Some(&LiveFirewall {
            managed: true,
            backend: "nftables".into(),
            ..LiveFirewall::default()
        }))
        .to_string();
        assert!(!e.contains('\n') && !e.contains("  "), "{e}");
        assert!(e.contains("revert` (nftables); check"), "{e}");
    }

    #[test]
    fn plan_port_check() {
        let nft = "table inet kubeify {\n\t\ttcp dport { 22 } accept comment \"ssh\"\n\t\ttcp dport { 80, 443, 8443 } accept\n}";
        assert!(plan_allows_tcp(nft, 443) && plan_allows_tcp(nft, 22));
        assert!(!plan_allows_tcp(nft, 44));
        assert!(!plan_allows_tcp("tcp dport { 22 } accept", 8443));
        assert!(plan_allows_tcp(
            "ufw allow 8443/tcp comment 'kubeify: public'",
            8443
        ));
        assert!(plan_allows_tcp(
            "firewall-cmd --permanent --add-port=443/tcp",
            443
        ));
    }

    #[test]
    fn yes_confirms_only_with_ssh_proof() {
        let plan = |proven| PlanView {
            backend: "nftables".into(),
            ssh_ports: vec![22],
            ssh_proven: proven,
            ..PlanView::default()
        };
        assert_eq!(unattended(&plan(true)), Unattended::Confirm);
        assert_eq!(unattended(&plan(false)), Unattended::LeaveArmed);
        // The agent's JSON.
        let p: PlanView = serde_json::from_str(
            r#"{"backend":"ufw","ruleset":"ufw allow 22/tcp","notes":[],"ssh_ports":[22],
                "ufw_default_incoming":"allow","ssh_evidence":{"session":null,"sshd_t":[22],"listening":[]},
                "ssh_proven":false}"#,
        )
        .unwrap();
        assert_eq!(unattended(&p), Unattended::LeaveArmed);
        assert_eq!(p.ufw_allows_by_default(), Some("allow"));
        let deny = PlanView {
            ufw_default_incoming: Some("deny".into()),
            ..p.clone()
        };
        assert_eq!(deny.ufw_allows_by_default(), None);
        let nft = PlanView {
            backend: "nftables".into(),
            ..p
        };
        assert_eq!(nft.ufw_allows_by_default(), None);
    }

    /// N3: the recorded state is what the agent reports after the offer;
    /// when it cannot be asked, an apply counts as unconfirmed (re-checked
    /// by the next run).
    #[test]
    fn the_recorded_state_is_read_back() {
        let o = |managed, pending| Outcome {
            managed,
            pending,
            ..Outcome::default()
        };
        let confirmed = o(true, false);
        let live = LiveFirewall::parse(
            r#"{"managed":true,"backend":"nftables","applied_at":1,"drift":false,
                "drift_detail":"","ruleset":"","error":"","pending":true,
                "pending_deadline":1700000000}"#,
        )
        .unwrap();
        assert!(!live.in_force());
        assert_eq!(live.pending_deadline, Some(1_700_000_000));
        assert_eq!(settled(Some(&live), confirmed), o(true, true));
        // An agent from before `pending` was reported.
        let old = LiveFirewall::parse(r#"{"managed":true,"backend":"ufw","drift":false}"#).unwrap();
        assert!(old.in_force());
        assert_eq!(settled(None, confirmed), o(true, true));
        assert_eq!(settled(None, Outcome::default()), Outcome::default());
        assert!(LiveFirewall::parse("managed: true").is_none());
        // Declined: nothing applied, nothing to read back.
        let unmanaged = LiveFirewall::parse(r#"{"managed":false,"drift":false}"#).unwrap();
        assert_eq!(
            settled(Some(&unmanaged), Outcome::default()),
            Outcome::default()
        );
        let declined = Outcome {
            declined: true,
            ..Outcome::default()
        };
        assert_eq!(settled(Some(&unmanaged), declined), declined);
        assert_eq!(settled(None, declined), declined);
        // Declining a re-offer leaves an earlier Kubeify firewall (drifted
        // here) in force: managed, not declined (offered again).
        let drifted = LiveFirewall {
            managed: true,
            backend: "nftables".into(),
            drift: true,
            ..LiveFirewall::default()
        };
        assert_eq!(settled(Some(&drifted), declined), o(true, false));
    }

    /// F1 (P2 R5): accepted, but reverted before the confirmation — by the
    /// time the admin answered, or right after the CLI confirmed — is
    /// unsettled (asked again), never recorded as declined, and the
    /// confirmation is believed only when the agent says it confirmed.
    #[test]
    fn an_accepted_but_reverted_firewall_is_unsettled() {
        let unsettled = Outcome {
            unsettled: true,
            ..Outcome::default()
        };
        let accepted = Outcome {
            managed: true,
            ..Outcome::default()
        };
        let reverted = LiveFirewall::parse(r#"{"managed":false,"drift":false}"#).unwrap();
        assert_eq!(settled(Some(&reverted), accepted), unsettled);
        assert_ne!(settled(Some(&reverted), accepted), Outcome::default());
        // "nothing to confirm": the timer was faster. Whatever the agent
        // reports now (a previous Kubeify policy may be back in force), the
        // accepted change is not.
        let restored = LiveFirewall {
            managed: true,
            backend: "nftables".into(),
            ..LiveFirewall::default()
        };
        assert_eq!(settled(Some(&restored), unsettled), unsettled);
        assert_eq!(settled(None, unsettled), unsettled);
        assert!(confirmation_took("firewall confirmed\n"));
        assert!(!confirmation_took("nothing to confirm\n"));
        assert!(!confirmation_took(""));
    }

    /// n83: what `kubeify install --firewall=skip` removes.
    #[test]
    fn anything_applied_or_managed_is_present() {
        assert!(!LiveFirewall::default().present());
        for l in [
            LiveFirewall {
                managed: true,
                ..LiveFirewall::default()
            },
            LiveFirewall {
                pending: true,
                ..LiveFirewall::default()
            },
            LiveFirewall {
                backend: "nftables".into(),
                ..LiveFirewall::default()
            },
        ] {
            assert!(l.present(), "{l:?}");
        }
    }

    /// F2 (P2 R5): a firewall with a failed apply or without a backend is
    /// not healthy (the re-run fast path does not keep it).
    #[test]
    fn errors_and_missing_backends_are_not_healthy() {
        let ok = LiveFirewall {
            managed: true,
            backend: "nftables".into(),
            ..LiveFirewall::default()
        };
        assert!(ok.healthy());
        assert!(
            !LiveFirewall {
                error: "nft: syntax error".into(),
                ..ok.clone()
            }
            .healthy()
        );
        assert!(
            !LiveFirewall {
                backend: String::new(),
                ..ok.clone()
            }
            .healthy()
        );
        assert!(
            !LiveFirewall {
                drift: true,
                ..ok.clone()
            }
            .healthy()
        );
        assert!(
            !LiveFirewall {
                pending: true,
                ..ok
            }
            .healthy()
        );
    }

    #[test]
    fn ports_are_joined() {
        assert_eq!(ports_arg(&[80, 443, 8443]), "80,443,8443");
        assert_eq!(indent("a\nb"), "    a\n    b");
    }
}
