//! A minimal DNS transport: one message to one server over UDP, retried
//! over TCP when truncated (or always over TCP for updates).

use std::net::SocketAddr;
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use super::DnsError;

/// Per-exchange timeout.
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(5);

fn proto(e: impl std::fmt::Display) -> DnsError {
    DnsError::Network(format!("DNS: {e}"))
}

async fn udp(server: SocketAddr, bytes: &[u8]) -> Result<Vec<u8>, DnsError> {
    let bind: SocketAddr = if server.is_ipv4() {
        "0.0.0.0:0".parse().map_err(proto)?
    } else {
        "[::]:0".parse().map_err(proto)?
    };
    let sock = tokio::net::UdpSocket::bind(bind).await.map_err(proto)?;
    sock.connect(server).await.map_err(proto)?;
    sock.send(bytes).await.map_err(proto)?;
    let mut buf = vec![0_u8; 4096];
    let n = sock.recv(&mut buf).await.map_err(proto)?;
    buf.truncate(n);
    Ok(buf)
}

async fn tcp(server: SocketAddr, bytes: &[u8]) -> Result<Vec<u8>, DnsError> {
    let mut s = tokio::net::TcpStream::connect(server)
        .await
        .map_err(proto)?;
    let len = u16::try_from(bytes.len()).map_err(|_| proto("message too large"))?;
    s.write_all(&len.to_be_bytes()).await.map_err(proto)?;
    s.write_all(bytes).await.map_err(proto)?;
    let mut lb = [0_u8; 2];
    s.read_exact(&mut lb).await.map_err(proto)?;
    let mut buf = vec![0_u8; usize::from(u16::from_be_bytes(lb))];
    s.read_exact(&mut buf).await.map_err(proto)?;
    Ok(buf)
}

/// Sends `msg` to `server`; `tcp_only` for updates.
pub async fn exchange(
    server: SocketAddr,
    msg: &Message,
    tcp_only: bool,
) -> Result<Message, DnsError> {
    let bytes = msg.to_vec().map_err(proto)?;
    let id = msg.metadata.id;
    let run = async {
        let raw = if tcp_only {
            tcp(server, &bytes).await?
        } else {
            udp(server, &bytes).await?
        };
        let resp = Message::from_vec(&raw).map_err(proto)?;
        if resp.metadata.truncation && !tcp_only {
            return Message::from_vec(&tcp(server, &bytes).await?).map_err(proto);
        }
        Ok(resp)
    };
    let resp = tokio::time::timeout(EXCHANGE_TIMEOUT, run)
        .await
        .map_err(|_| DnsError::Network(format!("DNS server {server} didn’t answer.")))??;
    if resp.metadata.id != id || resp.metadata.message_type != MessageType::Response {
        return Err(DnsError::Network(
            "The DNS server returned an unexpected answer.".into(),
        ));
    }
    Ok(resp)
}

/// A query message for `name`/`rtype` (`recursive`: RD set).
pub fn query_message(name: &str, rtype: RecordType, recursive: bool) -> Result<Message, DnsError> {
    let name = Name::from_ascii(name)
        .map_err(|e| DnsError::Config(format!("Check the DNS name. Details: {e}")))?;
    let mut m = Message::new(rand::random::<u16>(), MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = recursive;
    m.add_query(Query::query(name, rtype));
    Ok(m)
}

/// TXT strings at `name` (joined per record) from `server`.
pub async fn txt(server: SocketAddr, name: &str, recursive: bool) -> Result<Vec<String>, DnsError> {
    let resp = exchange(
        server,
        &query_message(name, RecordType::TXT, recursive)?,
        false,
    )
    .await?;
    Ok(resp
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::TXT(t) => Some(
                t.txt_data
                    .iter()
                    .map(|b| String::from_utf8_lossy(b).into_owned())
                    .collect::<String>(),
            ),
            _ => None,
        })
        .collect())
}
