//! The host firewall question in `kubeify install` and `kubeify join`.
//!
//! The agent does the work (`kubeify-agent firewall plan|apply|confirm|
//! revert`, see `kubeify_agent::firewall`); this module shows the rule set,
//! asks before changing anything, applies it with a revert timer, checks
//! that the agent is still connected and — interactively — that a new SSH
//! session works, then confirms. If the installer's SSH session dies before
//! that, the timer restores the previous rules on its own.

use std::time::Duration;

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
        ],
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            ui::warn(&format!("host firewall: not configured ({e})"));
            return Ok(false);
        }
    };
    // Never apply a rule set that would cut off the public ports.
    if let Some(missing) = public_tcp.iter().find(|p| !plan_allows_tcp(&plan, **p)) {
        return Err(Error::Invalid(format!(
            "the firewall plan does not allow public port {missing}; not applying it"
        )));
    }
    ui::out(&format!(
        "\nHost firewall. Kubeify would apply this rule set (inbound: SSH, the public ports \
         {ports}, the mesh; everything else dropped; Docker-published ports limited to the \
         public ports):\n\n{}",
        indent(&plan)
    ));
    let question = format!(
        "Apply this firewall now? (the current rules come back automatically after {CONFIRM_WITHIN} s \
         unless the change is confirmed)"
    );
    if !prompt::confirm(answer, &question)? {
        ui::detail("host firewall: not changed (re-run to be asked again)");
        return Ok(false);
    }
    let applied = agent_cmd(
        al,
        vec![
            "firewall".into(),
            "apply".into(),
            "--public-tcp".into(),
            ports,
            "--confirm-within".into(),
            CONFIRM_WITHIN.to_string(),
        ],
    )
    .await?;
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
        Answer::AssumeYes => true,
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
    fn ports_are_joined() {
        assert_eq!(ports_arg(&[80, 443, 8443]), "80,443,8443");
        assert_eq!(indent("a\nb"), "    a\n    b");
    }
}
