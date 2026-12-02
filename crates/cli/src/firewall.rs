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

use std::time::Duration;

use serde::Deserialize;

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

/// Offers the firewall; returns whether Kubeify now manages it.
/// `previous`: the earlier answer (`Some(true)`: already managed — kept
/// without asking again when nothing drifted).
pub async fn offer(
    al: &AgentLayout,
    public_tcp: &[u16],
    answer: Answer,
    previous: Option<bool>,
) -> Result<bool> {
    let ports = ports_arg(public_tcp);
    if previous == Some(true)
        && let Ok(out) = agent_cmd(
            al,
            vec!["firewall".into(), "status".into(), "--json".into()],
        )
        .await
        && let Ok(v) = serde_json::from_str::<serde_json::Value>(&out)
        && v["managed"] == true
        && v["drift"] == false
    {
        ui::detail(&format!(
            "host firewall: managed by Kubeify ({}), no drift",
            v["backend"].as_str().unwrap_or("")
        ));
        return Ok(true);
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
            return Ok(false);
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
            ui::detail(
                "host firewall: not changed (ufw must deny incoming traffic by default; run \
                 `ufw default deny incoming` yourself or re-run to be asked again)",
            );
            return Ok(false);
        }
        extra.push("--ufw-default-deny".into());
    }
    let question = format!(
        "Apply this firewall now? (the current rules come back automatically after {CONFIRM_WITHIN} s \
         unless the change is confirmed)"
    );
    if !prompt::confirm(answer, &question)? {
        ui::detail("host firewall: not changed (re-run to be asked again)");
        return Ok(false);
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
                return Ok(true);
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
        return Ok(false);
    }
    agent_cmd(al, vec!["firewall".into(), "confirm".into()]).await?;
    ui::detail("host firewall applied and confirmed (`kubeify-agent firewall status` shows it)");
    Ok(true)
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

    #[test]
    fn ports_are_joined() {
        assert_eq!(ports_arg(&[80, 443, 8443]), "80,443,8443");
        assert_eq!(indent("a\nb"), "    a\n    b");
    }
}
