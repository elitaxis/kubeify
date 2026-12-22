//! Node status in plain language (spec §7 "Visibility").

use serde::{Deserialize, Serialize};

/// One node condition as Kubernetes reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema), schema(as = NodeCondition))]
pub struct Condition {
    /// `Ready`, `MemoryPressure`, `DiskPressure`, `PIDPressure`,
    /// `NetworkUnavailable`, ...
    #[serde(rename = "type")]
    pub kind: String,
    /// `True`, `False` or `Unknown`.
    pub status: String,
    /// Machine reason.
    #[serde(default)]
    pub reason: String,
    /// Human message from the node.
    #[serde(default)]
    pub message: String,
}

/// Overall health of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema), schema(as = NodeHealth))]
pub enum Health {
    /// Ready and no pressure.
    Healthy,
    /// Ready, but under pressure or cordoned.
    Warning,
    /// Not ready or not reporting.
    Failing,
}

/// A node's status: health and a short label ("Ready", "Memory
/// pressure", "Not ready", "Ready, cordoned").
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct NodeStatus {
    /// Health.
    pub health: Health,
    /// Plain-language label.
    pub label: String,
}

fn pressure_label(kind: &str) -> Option<&'static str> {
    match kind {
        "MemoryPressure" => Some("low on memory"),
        "DiskPressure" => Some("low on disk space"),
        "PIDPressure" => Some("Too many processes"),
        "NetworkUnavailable" => Some("Network unavailable"),
        _ => None,
    }
}

/// Summarizes conditions (and whether the node is cordoned).
#[must_use]
pub fn summarize(conditions: &[Condition], unschedulable: bool) -> NodeStatus {
    let ready = conditions.iter().find(|c| c.kind == "Ready");
    let (mut health, mut parts): (Health, Vec<&str>) = match ready.map(|c| c.status.as_str()) {
        Some("True") => (Health::Healthy, vec!["Ready"]),
        Some("False") => (Health::Failing, vec!["Not ready"]),
        _ => (Health::Failing, vec!["No recent reports"]),
    };
    for c in conditions {
        if c.status == "True"
            && let Some(l) = pressure_label(&c.kind)
        {
            parts.push(l);
            if health == Health::Healthy {
                health = Health::Warning;
            }
        }
    }
    let mut label = parts.join(", ");
    if unschedulable {
        label.push_str(", new apps paused");
        if health == Health::Healthy {
            health = Health::Warning;
        }
    }
    NodeStatus { health, label }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(kind: &str, status: &str) -> Condition {
        Condition {
            kind: kind.into(),
            status: status.into(),
            reason: String::new(),
            message: String::new(),
        }
    }

    #[test]
    fn labels() {
        let ok = [c("Ready", "True"), c("MemoryPressure", "False")];
        assert_eq!(
            summarize(&ok, false),
            NodeStatus {
                health: Health::Healthy,
                label: "Ready".into()
            }
        );
        let mem = [
            c("Ready", "True"),
            c("MemoryPressure", "True"),
            c("DiskPressure", "True"),
        ];
        let s = summarize(&mem, false);
        assert_eq!(s.health, Health::Warning);
        assert_eq!(s.label, "Ready, low on memory, low on disk space");
        let s = summarize(&[c("Ready", "False")], true);
        assert_eq!(s.health, Health::Failing);
        assert_eq!(s.label, "Not ready, new apps paused");
        assert_eq!(
            summarize(&[c("Ready", "Unknown")], false).label,
            "No recent reports"
        );
        assert_eq!(summarize(&[], false).label, "No recent reports");
        let s = summarize(&ok, true);
        assert_eq!(
            (s.health, s.label.as_str()),
            (Health::Warning, "Ready, new apps paused")
        );
    }
}
