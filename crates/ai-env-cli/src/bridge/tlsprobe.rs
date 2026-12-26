//! `ai-env doctor --tls`: the key exchange that each AWS endpoint agrees to with this Mac's one TLS client
//! ([`tls::client_config`], which offers `X25519MLKEM768` first). A hybrid with ML-KEM keeps what goes there closed to
//! whoever records it now and has a quantum computer one day.
//!
//! A probe is a TLS handshake and nothing more: it sends no request, reads no credential and asks for no Touch ID. It is
//! opt-in, since it dials out. It says nothing of the aws CLI, whose TLS is its own.
use super::api::normalize_endpoint;
use super::awscli::{LAMBDA_CORE_URL, LOGS_URL, SSM_URL, STS_URL};
use super::config::{Paths, REGION};
use super::tls;
use super::vm::registry::{list_rows, VmRow};
use crate::commands::{DoctorLine, Tag};
use rustls::{ClientConfig, ClientConnection, NamedGroup};
use rustls_pki_types::ServerName;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long one endpoint has, from its first TCP connection to the end of the handshake.
const WITHIN: Duration = Duration::from_secs(10);

/// The groups that stay closed to a quantum computer.
const HYBRIDS: [NamedGroup; 3] = [NamedGroup::X25519MLKEM768, NamedGroup::secp256r1MLKEM768, NamedGroup::secp384r1MLKEM1024];

/// A row per endpoint: SSM, STS, Lambda, CloudWatch Logs, S3, and that of the newest VM in this Mac's records.
#[must_use]
pub fn rows() -> Vec<DoctorLine> {
    let mut hosts: Vec<String> = [SSM_URL, STS_URL, LAMBDA_CORE_URL, LOGS_URL].iter().map(|url| url.trim_start_matches("https://").to_string()).collect();
    hosts.push(format!("s3.{REGION}.amazonaws.com"));
    let vm = Paths::resolve().and_then(|paths| list_rows(&paths)).map_err(|e| e.to_string()).and_then(|rows| newest_endpoint(&rows));
    hosts.extend(vm.as_ref().ok().cloned());
    let mut lines: Vec<DoctorLine> = std::thread::scope(|scope| {
        let probes: Vec<_> = hosts.iter().map(|host| scope.spawn(move || row(host, &probe(host)))).collect();
        probes.into_iter().map(|p| p.join().expect("a probe does not panic")).collect()
    });
    if let Err(why) = vm {
        lines.push(DoctorLine::row(Tag::Skip, format!("tls, a MicroVM's endpoint: {why}")));
    }
    lines
}

/// The endpoint of the VM started last, its bare host.
fn newest_endpoint(rows: &[VmRow]) -> Result<String, String> {
    let newest = rows.iter().filter(|r| r.endpoint.is_some()).max_by(|a, b| a.created.cmp(&b.created));
    let endpoint = newest.and_then(|r| r.endpoint.as_deref()).ok_or("no VM in this Mac's records to probe")?;
    normalize_endpoint(endpoint).map_err(|e| e.to_string())
}

/// The row of one endpoint.
fn row(host: &str, agreed: &Result<NamedGroup, String>) -> DoctorLine {
    match agreed {
        Ok(group) if HYBRIDS.contains(group) => DoctorLine::row(Tag::Ok, format!("tls {host}: {group:?}, a post-quantum hybrid")),
        Ok(group) => DoctorLine::row(Tag::Warn, format!("tls {host}: {group:?}, classical: a recording of this traffic can be opened by a quantum computer one day")),
        Err(why) => DoctorLine::row(Tag::Warn, format!("tls {host}: no handshake: {why}")),
    }
}

/// [`agreed_group`] of `host`'s port 443, at the first of its addresses that answers.
fn probe(host: &str) -> Result<NamedGroup, String> {
    let by = Instant::now() + WITHIN;
    let mut last = "the name has no address".to_string();
    for addr in (host, 443).to_socket_addrs().map_err(|e| e.to_string())? {
        match agreed_group(tls::client_config(), host, addr, by) {
            Ok(group) => return Ok(group),
            Err(why) => last = why,
        }
    }
    Err(last)
}

/// The key exchange group of one full handshake with `addr` as `host`, ended by `by`; no byte of data is sent.
pub fn agreed_group(config: Arc<ClientConfig>, host: &str, addr: SocketAddr, by: Instant) -> Result<NamedGroup, String> {
    let left = || by.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or_else(|| "no answer in time".to_string());
    let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
    let mut conn = ClientConnection::new(config, name).map_err(|e| e.to_string())?;
    let mut tcp = TcpStream::connect_timeout(&addr, left()?).map_err(|e| e.to_string())?;
    let io = |e: std::io::Error| if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) { "no answer in time".to_string() } else { e.to_string() };
    while conn.is_handshaking() || conn.wants_write() {
        let left = left()?;
        tcp.set_read_timeout(Some(left)).and_then(|()| tcp.set_write_timeout(Some(left))).map_err(|e| e.to_string())?;
        if conn.wants_write() {
            conn.write_tls(&mut tcp).map_err(io)?;
        } else if conn.read_tls(&mut tcp).map_err(io)? == 0 {
            return Err("it closed the connection".into());
        } else {
            conn.process_new_packets().map_err(|e| e.to_string())?;
        }
    }
    conn.negotiated_key_exchange_group().map(|group| group.name()).ok_or_else(|| "no key exchange".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_row_says_whether_the_key_exchange_is_post_quantum() {
        for (group, name) in HYBRIDS.into_iter().zip(["X25519MLKEM768", "secp256r1MLKEM768", "secp384r1MLKEM1024"]) {
            assert_eq!(row("ssm.example.test", &Ok(group)), DoctorLine::row(Tag::Ok, format!("tls ssm.example.test: {name}, a post-quantum hybrid")));
        }
        for group in [NamedGroup::X25519, NamedGroup::secp256r1, NamedGroup::secp384r1] {
            assert_eq!(
                row("ssm.example.test", &Ok(group)),
                DoctorLine::row(Tag::Warn, format!("tls ssm.example.test: {group:?}, classical: a recording of this traffic can be opened by a quantum computer one day"))
            );
        }
        assert_eq!(row("s3.example.test", &Err("no answer in time".into())), DoctorLine::row(Tag::Warn, "tls s3.example.test: no handshake: no answer in time"));
    }

    #[test]
    fn the_newest_vm_with_an_endpoint_is_probed() {
        let vm = |created: &str, endpoint: Option<&str>| VmRow { created: created.into(), endpoint: endpoint.map(str::to_string), ..VmRow::default() };
        let host = |label: &str| format!("{label}.lambda-microvm.eu-central-1.on.aws");
        let rows = [vm("2026-12-24T10:00:00.000Z", Some(&host("b"))), vm("2026-12-24T11:00:00.000Z", Some(&host("c"))), vm("2026-12-24T09:00:00.000Z", Some(&host("a"))), vm("2026-12-24T12:00:00.000Z", None)];
        assert_eq!(newest_endpoint(&rows), Ok(host("c")));
        assert_eq!(newest_endpoint(&rows[3..]), Err("no VM in this Mac's records to probe".into()));
        // Only a MicroVM's endpoint is ever dialed.
        assert!(newest_endpoint(&[vm("2026-12-24T10:00:00.000Z", Some("vm.example.test"))]).is_err());
    }
}
