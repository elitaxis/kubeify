//! TCP/UDP ports, port ranges and `port[/proto]` specs.
//!
//! Accepted syntax:
//!
//! | input            | meaning                         |
//! |------------------|---------------------------------|
//! | `8080`           | single TCP port (TCP default)   |
//! | `53/udp`         | single UDP port                 |
//! | `30000-30100`    | inclusive TCP range             |
//! | `5000-5010/tcp`  | inclusive TCP range             |
//!
//! Port `0` (an "any port" wildcard to the OS) is never valid. Whitespace is
//! not trimmed: the API boundary rejects it so stored values stay canonical.

use std::fmt;
use std::num::NonZeroU16;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ValidationFailure;

/// Ports below this need root / `CAP_NET_BIND_SERVICE`.
pub const FIRST_UNPRIVILEGED_PORT: u16 = 1024;

/// Why a port value was rejected.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PortError {
    /// Empty input.
    #[error("port is empty")]
    Empty,
    /// Not a decimal number.
    #[error("'{0}' is not a port number")]
    NotANumber(String),
    /// Port 0.
    #[error("port 0 is not allowed; use a port between 1 and 65535")]
    Zero,
    /// Above 65535.
    #[error("port {0} is out of range; use a port between 1 and 65535")]
    OutOfRange(u64),
    /// Range start greater than end.
    #[error(
        "port range {start}-{end} is reversed; the first port must not be greater than the second"
    )]
    ReversedRange {
        /// Start.
        start: u16,
        /// End.
        end: u16,
    },
    /// Unknown protocol suffix.
    #[error("unknown protocol '{0}'; use 'tcp' or 'udp'")]
    UnknownProtocol(String),
}

impl ValidationFailure for PortError {
    fn code(&self) -> &'static str {
        match self {
            Self::Empty => "port_empty",
            Self::NotANumber(_) => "port_not_a_number",
            Self::Zero => "port_zero",
            Self::OutOfRange(_) => "port_out_of_range",
            Self::ReversedRange { .. } => "port_range_reversed",
            Self::UnknownProtocol(_) => "port_unknown_protocol",
        }
    }
}

/// A valid port number (1–65535).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Port(NonZeroU16);

impl Port {
    /// Validates a numeric port from any integer source (JSON, DB `int4`).
    pub fn new(value: i64) -> Result<Self, PortError> {
        if value == 0 {
            return Err(PortError::Zero);
        }
        let v = u16::try_from(value).map_err(|_| PortError::OutOfRange(value.unsigned_abs()))?;
        NonZeroU16::new(v).map(Self).ok_or(PortError::Zero)
    }

    /// The port number.
    #[must_use]
    pub const fn get(self) -> u16 {
        self.0.get()
    }

    /// Whether binding this port requires privileges (< 1024).
    #[must_use]
    pub const fn is_privileged(self) -> bool {
        self.0.get() < FIRST_UNPRIVILEGED_PORT
    }
}

/// Parses a decimal port string.
pub fn parse_port(s: &str) -> Result<Port, PortError> {
    if s.is_empty() {
        return Err(PortError::Empty);
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(PortError::NotANumber(s.to_owned()));
    }
    // Too many digits to fit in u64 is still just "out of range".
    let n: u64 = s.parse().unwrap_or(u64::MAX);
    if n == 0 {
        return Err(PortError::Zero);
    }
    u16::try_from(n)
        .ok()
        .and_then(NonZeroU16::new)
        .map(Port)
        .ok_or(PortError::OutOfRange(n))
}

impl FromStr for Port {
    type Err = PortError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_port(s)
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl Serialize for Port {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u16(self.get())
    }
}

impl<'de> Deserialize<'de> for Port {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let n = i64::deserialize(d)?;
        Self::new(n).map_err(serde::de::Error::custom)
    }
}

/// Transport protocol.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    /// TCP (the default).
    #[default]
    Tcp,
    /// UDP.
    Udp,
}

impl Protocol {
    /// Lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

impl FromStr for Protocol {
    type Err = PortError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "tcp" | "TCP" => Ok(Self::Tcp),
            "udp" | "UDP" => Ok(Self::Udp),
            other => Err(PortError::UnknownProtocol(other.to_owned())),
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An inclusive port range. A single port is a range with `start == end`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortRange {
    start: Port,
    end: Port,
}

impl PortRange {
    /// Builds a range, rejecting reversed bounds.
    pub fn new(start: Port, end: Port) -> Result<Self, PortError> {
        if start > end {
            return Err(PortError::ReversedRange {
                start: start.get(),
                end: end.get(),
            });
        }
        Ok(Self { start, end })
    }

    /// A range holding one port.
    #[must_use]
    pub const fn single(port: Port) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// First port.
    #[must_use]
    pub const fn start(&self) -> Port {
        self.start
    }

    /// Last port (inclusive).
    #[must_use]
    pub const fn end(&self) -> Port {
        self.end
    }

    /// Number of ports in the range.
    #[must_use]
    pub const fn len(&self) -> u32 {
        (self.end.get() - self.start.get()) as u32 + 1
    }

    /// Always `false`; ranges hold at least one port.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }

    /// Whether `port` lies inside the range.
    #[must_use]
    pub fn contains(&self, port: Port) -> bool {
        self.start <= port && port <= self.end
    }

    /// Whether two ranges share at least one port.
    #[must_use]
    pub fn overlaps(&self, other: &Self) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Iterates every port in the range.
    pub fn iter(&self) -> impl Iterator<Item = Port> + use<> {
        (self.start.get()..=self.end.get())
            .filter_map(NonZeroU16::new)
            .map(Port)
    }
}

impl FromStr for PortRange {
    type Err = PortError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.split_once('-') {
            Some((a, b)) => Self::new(parse_port(a)?, parse_port(b)?),
            None => parse_port(s).map(Self::single),
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

/// A port or range with a protocol, e.g. `53/udp` or `30000-30100/tcp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PortSpec {
    /// Port(s).
    pub range: PortRange,
    /// Protocol.
    pub protocol: Protocol,
}

impl PortSpec {
    /// Whether two specs collide (same protocol, overlapping ports).
    #[must_use]
    pub fn conflicts_with(&self, other: &Self) -> bool {
        self.protocol == other.protocol && self.range.overlaps(&other.range)
    }
}

impl FromStr for PortSpec {
    type Err = PortError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (ports, protocol) = match s.split_once('/') {
            Some((p, proto)) => (p, proto.parse()?),
            None => (s, Protocol::Tcp),
        };
        Ok(Self {
            range: ports.parse()?,
            protocol,
        })
    }
}

impl fmt::Display for PortSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.range, self.protocol)
    }
}

macro_rules! string_serde {
    ($t:ty) => {
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                s.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}
string_serde!(PortRange);
string_serde!(PortSpec);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_table() {
        let ok: &[(&str, u16)] = &[("1", 1), ("80", 80), ("08080", 8080), ("65535", 65535)];
        for (s, want) in ok {
            assert_eq!(parse_port(s).unwrap().get(), *want, "{s}");
        }
        let bad: &[(&str, &str)] = &[
            ("", "port_empty"),
            ("0", "port_zero"),
            ("000", "port_zero"),
            ("65536", "port_out_of_range"),
            ("99999999999999999999999", "port_out_of_range"),
            ("-1", "port_not_a_number"),
            ("+80", "port_not_a_number"),
            (" 80", "port_not_a_number"),
            ("80a", "port_not_a_number"),
            ("8.0", "port_not_a_number"),
        ];
        for (s, code) in bad {
            assert_eq!(parse_port(s).unwrap_err().code(), *code, "{s:?}");
        }
    }

    #[test]
    fn numeric_constructor() {
        assert_eq!(Port::new(443).unwrap().get(), 443);
        assert!(Port::new(443).unwrap().is_privileged());
        assert!(!Port::new(1024).unwrap().is_privileged());
        assert_eq!(Port::new(0).unwrap_err(), PortError::Zero);
        assert_eq!(Port::new(-5).unwrap_err().code(), "port_out_of_range");
        assert_eq!(Port::new(70000).unwrap_err().code(), "port_out_of_range");
    }

    #[test]
    fn spec_table() {
        let ok: &[(&str, &str, u32)] = &[
            ("80", "80/tcp", 1),
            ("53/udp", "53/udp", 1),
            ("53/UDP", "53/udp", 1),
            ("30000-30100", "30000-30100/tcp", 101),
            ("5000-5000/tcp", "5000/tcp", 1),
            ("1-65535/udp", "1-65535/udp", 65535),
        ];
        for (s, canon, len) in ok {
            let spec: PortSpec = s.parse().unwrap();
            assert_eq!(spec.to_string(), *canon, "{s}");
            assert_eq!(spec.range.len(), *len, "{s}");
            assert_eq!(spec.range.iter().count() as u32, *len, "{s}");
        }
        let bad: &[(&str, &str)] = &[
            ("80/sctp", "port_unknown_protocol"),
            ("80/", "port_unknown_protocol"),
            ("/tcp", "port_empty"),
            ("100-50", "port_range_reversed"),
            ("1-2-3", "port_not_a_number"),
            ("-80", "port_empty"),
            ("80-", "port_empty"),
            ("0-10", "port_zero"),
        ];
        for (s, code) in bad {
            assert_eq!(s.parse::<PortSpec>().unwrap_err().code(), *code, "{s:?}");
        }
    }

    #[test]
    fn overlap_and_conflict() {
        let p = |s: &str| s.parse::<PortSpec>().unwrap();
        assert!(p("8000-8010").conflicts_with(&p("8010-8020")));
        assert!(!p("8000-8010").conflicts_with(&p("8011-8020")));
        assert!(!p("53/tcp").conflicts_with(&p("53/udp")));
        assert!(p("1-65535").range.contains(parse_port("443").unwrap()));
    }

    #[test]
    fn serde_roundtrip() {
        let spec: PortSpec = serde_json::from_str("\"53/udp\"").unwrap();
        assert_eq!(serde_json::to_string(&spec).unwrap(), "\"53/udp\"");
        let port: Port = serde_json::from_str("8080").unwrap();
        assert_eq!(serde_json::to_string(&port).unwrap(), "8080");
        assert!(serde_json::from_str::<Port>("0").is_err());
        assert!(serde_json::from_str::<Port>("70000").is_err());
    }
}
