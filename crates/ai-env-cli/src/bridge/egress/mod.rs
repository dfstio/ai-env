//! The S5 egress allowlist, Mac side: the shared contract every part works
//! from. MicroVMs with `--egress vpc` get the stack's network connector,
//! whose subnet has no route out; the only way out is TCP 3128 to a squid
//! CONNECT allowlist (`infra/egress.ts`, `infra/proxy/*`). S13
//! (plans/s13-contracts.md §I-infra): and TCP [`RELAY_PORT`] to the relay's
//! private address [`RELAY_IP`], the VMs' second and last way out, which
//! [`NO_PROXY`] keeps away from squid. The private relay is a second server
//! beside that one, at [`PRIVATE_RELAY_IP`] and at one IPv6 address
//! ([`Ipv6Plan`]): `infra::Entrances` says which of the two a stack has and
//! which one its VMs use, and the egress check's rule ([`EGRESS_RULE`]) is 3
//! from then on.
//!
//! Here: the constants of `infra/egress-config.json` (a test keeps both in
//! step), the echo gate's matching rules ([`ExpectedEcho`]: a VM must echo
//! exactly the connectors its egress requires, or it is terminated), the
//! proxy environment ([`proxy_env`]), the hostname and parameter grammar the
//! proxy's reload script enforces too ([`is_valid_host`], [`parse_hosts`],
//! [`parse_extras`]) and the hosts it serves ([`effective_hosts`]), the
//! squid access-log line ([`parse_squid_line`]), the parameter hashes
//! `ai-env-proxy-reload --status` prints ([`value_sha256`]), the record of
//! passing `ai-env egress check` runs ([`EgressVerified`]), and
//! [`credential_gate`], which S7's credential delivery calls: no credential
//! ever enters a VM that is not on the verified VPC path.
//!
//! The operator commands live in `cli` (`ai-env egress …`, `ai-env proxy
//! …`) and `ops` (the aws CLI calls); `ai-env egress check` in `check`.
pub mod check;
pub mod cli;
pub mod ops;

use crate::bridge::api::managed_connector_arn;
use crate::bridge::config::{is_connector_arn, is_platform_address, is_rfc1918, BridgeConfig, EgressCfg, Paths};
use crate::bridge::errors::BridgeError;
use crate::bridge::infra::{read_infra_state, write_atomic_mode, Entrances, InfraState};
use crate::bridge::registry::{ensure_private_dir, read_regular_file};
use crate::bridge::vm::registry::{VmRow, GATE_PASSED};
use crate::bridge::vm::run::Egress;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

// ---- infra/egress-config.json -------------------------------------------------------------

/// The proxy's fixed private address in the proxy subnet.
pub const PROXY_IP: &str = "10.42.0.10";
/// squid's port; the VM security group's only egress rule.
pub const PROXY_PORT: u16 = 3128;
pub const VPC_CIDR: &str = "10.42.0.0/16";
pub const PROXY_SUBNET_CIDR: &str = "10.42.0.0/24";
/// The connector's subnet: route table `local` only.
pub const VM_SUBNET_CIDR: &str = "10.42.1.0/24";
/// The only DNS servers the proxy may reach (UDP/TCP 53); the VMs reach none.
pub const RESOLVERS: [&str; 2] = ["1.1.1.1", "9.9.9.9"];
pub const CONNECTOR_NAME: &str = "ai-env-egress";
/// SSM parameters `<prefix>/{squid.conf,allow,extras,suspended}`.
pub const PARAMETER_PREFIX: &str = "/ai-env/proxy";
/// The squid access log in CloudWatch Logs (the CloudWatch agent ships it).
pub const LOG_GROUP: &str = "/ai-env/egress/squid";
/// The four proxy parameters, in the order `--status` prints their hashes.
pub const PARAMS: [&str; 4] = ["squid.conf", "allow", "extras", "suspended"];
/// Standard-tier SSM parameters hold at most 4 KB; a longer value is refused before any `put-parameter`.
pub const PARAM_MAX_BYTES: usize = 4096;
/// The proxy's three SSM Command documents (S8 operators), which Pulumi makes
/// from `infra/proxy/documents/{reload,status,patch}.json`: the only documents
/// ai-env-ops and ai-env-deployer may send, and only to the proxy instance
/// (`AWS-RunShellScript` is never sent). A test holds the files to what the
/// CLI sends.
pub const RELOAD_DOCUMENT: &str = "ai-env-proxy-reload";
pub const STATUS_DOCUMENT: &str = "ai-env-proxy-status";
pub const PATCH_DOCUMENT: &str = "ai-env-proxy-patch";
/// The reload document's one parameter, a `String` with these allowed values;
/// the first is its default.
pub const RELOAD_MODE_PARAMETER: &str = "mode";
pub const RELOAD_MODES: [&str; 2] = ["apply", "if-changed"];
/// `send-command --document-version`: the literal argument `$DEFAULT` (no shell is involved).
pub const DOCUMENT_VERSION: &str = "$DEFAULT";

/// Every key of `infra/egress-config.json` with its value as Rust sees it
/// (numbers and booleans as text, arrays joined with `,`); a unit test reads
/// the JSON and requires both to agree, key for key. S13 appends the relay's
/// seven, the private relay six more.
pub const EGRESS_CONSTS: [(&str, &str); 35] = [
    ("vpcCidr", VPC_CIDR),
    ("proxySubnetCidr", PROXY_SUBNET_CIDR),
    ("vmSubnetCidr", VM_SUBNET_CIDR),
    ("azId", "euc1-az1"),
    ("proxyIp", PROXY_IP),
    ("proxyPort", "3128"),
    ("instanceType", "t4g.nano"),
    ("resolvers", "1.1.1.1,9.9.9.9"),
    ("dnsMode", "none"),
    ("enableDnsQueryLog", "false"),
    ("logGroup", LOG_GROUP),
    ("logRetentionDays", "14"),
    ("parameterPrefix", PARAMETER_PREFIX),
    ("connectorName", CONNECTOR_NAME),
    ("proxyRoleName", "ai-env-egress-proxy"),
    ("operatorRoleName", "ai-env-egress-operator"),
    ("proxyInstanceProfileName", "ai-env-egress-proxy"),
    ("vmSecurityGroupName", "ai-env-vm-egress"),
    ("proxySecurityGroupName", "ai-env-proxy"),
    ("reloadDocumentName", RELOAD_DOCUMENT),
    ("statusDocumentName", STATUS_DOCUMENT),
    ("patchDocumentName", PATCH_DOCUMENT),
    ("relayIp", RELAY_IP),
    ("relayPort", "7443"),
    ("relayInstanceType", "t4g.nano"),
    ("relaySecurityGroupName", "ai-env-relay"),
    ("relayParameterPrefix", RELAY_PARAMETER_PREFIX),
    ("relayLogGroup", RELAY_LOG_GROUP),
    ("relayLogRetentionDays", "90"),
    ("relaySubnetCidr", RELAY_SUBNET_CIDR),
    ("relayPrivateIp", PRIVATE_RELAY_IP),
    ("relayResolvers6", "2606:4700:4700::1111,2620:fe::fe"),
    ("vmNetwork", VM_NETWORK),
    ("privateRelayInstanceType", "t4g.micro"),
    ("privateRelaySecurityGroupName", PRIVATE_RELAY_GROUP),
];

/// `<prefix>/<param>` (`/ai-env/proxy/allow`).
#[must_use]
pub fn param_name(param: &str) -> String {
    format!("{PARAMETER_PREFIX}/{param}")
}

// ---- S13: the relay (infra/egress-config.json's relay keys, plans/s13-contracts.md §I-infra.3.4) ----------

/// S13: the relay's fixed private address in the proxy subnet: the VMs' second and last way out (TCP [`RELAY_PORT`]).
pub const RELAY_IP: &str = "10.42.0.20";
/// The security group of the relay at [`RELAY_IP`], by its name: once the private relay serves, `state/infra.toml` has that
/// one's group id alone.
pub const RELAY_GROUP: &str = "ai-env-relay";
/// The private relay's own subnet, and its fixed address there. It has no public address.
pub const RELAY_SUBNET_CIDR: &str = "10.42.2.0/24";
pub const PRIVATE_RELAY_IP: &str = "10.42.2.20";
/// The private relay's security group, by its name: a stack has the group before it has the server.
pub const PRIVATE_RELAY_GROUP: &str = "ai-env-private-relay";
/// The only DNS servers the private relay may reach (UDP/TCP 53): [`RESOLVERS`]' own IPv6 addresses.
pub const RELAY_RESOLVERS6: [&str; 2] = ["2606:4700:4700::1111", "2620:fe::fe"];
/// The private relay's host part in its subnet's IPv6 network, as in its IPv4 address (infra/egress-spec.ts `ipv6Plan`).
pub const RELAY_IPV6_HOST: u16 = 0x20;
/// How a VM reaches the private relay: `DualStack`, by its IPv6 address, or `IPv4`, by [`PRIVATE_RELAY_IP`].
pub const VM_NETWORK: &str = "DualStack";
/// [`VM_NETWORK`] as the judges take it, so that a test asks them both ways.
pub const VMS_HAVE_IPV6: bool = matches!(VM_NETWORK.as_bytes(), b"DualStack");
/// S13: the relay's private port: the VM security group's second egress rule.
pub const RELAY_PORT: u16 = 7443;
/// The messenger's port on the private relay in a stack with MESSENGER=on (infra/egress-spec.ts `MESSENGER_PORT`; a test
/// keeps both in step), open to the bastion and to the VMs.
pub const MESSENGER_PORT: u16 = 8443;
/// S13: the relay's SSM parameters `<prefix>/<name>` (`ai-env relay` writes them as the deployer; the relay's reload unit reads them).
pub const RELAY_PARAMETER_PREFIX: &str = "/ai-env/relay";
/// S13: the relay's log group (its request log, its reload unit's lines, its diagnostics, its patch log).
pub const RELAY_LOG_GROUP: &str = "/ai-env/relay";
/// S13: what the relay's reload unit fetches, in its order (infra/relay/reload.py, policies.ts RELAY_PARAMETERS):
/// `binary` is the stack's, the rest `ai-env relay`'s; `tls` alone is a SecureString. `access` (the restricted grants a chat
/// is approved for) is R-147's, before `tls`. The old relay reads `artifact` for `binary`, and `peers` too.
pub const RELAY_PARAMETERS: [&str; 8] = ["binary", "workers", "grants", "token-signers", "agent-key", "agent-revoked", "access", "tls"];
/// S13: `no_proxy` on vpc spawns: loopback, then the relays, which a VM reaches directly and never through squid. The
/// private one's IPv6 address is not known when an image is built, and the relay client asks no proxy setting; its name is
/// for a program that connects to it by a fixed address.
pub const NO_PROXY: &str = "localhost,127.0.0.1,::1,10.42.0.20,10.42.2.20,ai-env-relay";
/// The name the relay's certificate carries: what every dialer checks, whatever address it dials.
pub const RELAY_NAME: &str = "ai-env-relay";

/// What the stack makes of the VPC's one IPv6 block, a /56 (infra/egress-spec.ts `ipv6Plan`; a test keeps both in step): the
/// network with number 1 is the VMs', number 2 the private relay's, as in their IPv4 networks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6Plan {
    /// The first address of the VMs' /64.
    pub vms: Ipv6Addr,
    /// The first address of the relay's /64.
    pub relay: Ipv6Addr,
    /// The relay's one address in it.
    pub address: Ipv6Addr,
}

impl Ipv6Plan {
    /// Of `block` as AWS writes one; `None` for anything but a /56 of global addresses, written from its first one.
    #[must_use]
    pub fn of(block: &str) -> Option<Ipv6Plan> {
        let first: Ipv6Addr = block.strip_suffix("/56")?.parse().ok()?;
        let segments = first.segments();
        if !is_global_ipv6(first) || segments[3] & 0xff != 0 || segments[4..] != [0; 4] {
            return None;
        }
        let part = |number: u16, host: u16| {
            let mut s = segments;
            (s[3], s[7]) = (s[3] | number, host);
            Ipv6Addr::from(s)
        };
        Some(Ipv6Plan { vms: part(1, 0), relay: part(2, 0), address: part(2, RELAY_IPV6_HOST) })
    }
}

/// Whether `ip` is in 2000::/3, where every address of the internet is.
#[must_use]
pub fn is_global_ipv6(ip: Ipv6Addr) -> bool {
    ip.segments()[0] & 0xe000 == 0x2000
}

/// Whether `ip` is in the network of `first` and `length`.
#[must_use]
pub fn in_ipv6_network(ip: Ipv6Addr, first: Ipv6Addr, length: u8) -> bool {
    let shift = 128 - u32::from(length.min(128));
    u128::from(ip).checked_shr(shift).unwrap_or(0) == u128::from(first).checked_shr(shift).unwrap_or(0)
}

/// `<RELAY_PARAMETER_PREFIX>/<param>` (`/ai-env/relay/workers`).
#[must_use]
pub fn relay_param_name(param: &str) -> String {
    format!("{RELAY_PARAMETER_PREFIX}/{param}")
}

// ---- connectors and the echo gate ---------------------------------------------------------

/// The managed `INTERNET_EGRESS` connector: what an `internet` VM must echo.
#[must_use]
pub fn internet_egress_arn() -> String {
    managed_connector_arn("INTERNET_EGRESS")
}

/// A connector ARN as the gate compares it: trimmed, and a final all-digit
/// version segment (`:N`) dropped — only after the resource name, so a
/// connector named `123` keeps its name. Anything else is kept as is.
#[must_use]
pub fn normalize_connector(arn: &str) -> String {
    let arn = arn.trim();
    let parts: Vec<&str> = arn.split(':').collect();
    match parts.last() {
        Some(last) if parts.len() >= 8 && !last.is_empty() && last.bytes().all(|c| c.is_ascii_digit()) => parts[..parts.len() - 1].join(":"),
        _ => arn.to_string(),
    }
}

/// The configured connector's Id, from `state/infra.toml` (the live
/// `get-network-connector` read of `ai-env infra status`): the echo may name
/// the connector by Id instead of name. Only trusted when the state's
/// `connector_arn` is the configured connector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorAlias {
    /// The configured connector, normalised.
    pub arn: String,
    /// Its Id (`[A-Za-z0-9_-]`, 1–64).
    pub id: String,
}

impl ConnectorAlias {
    /// `Some` when `state` records `connector_id` and its `connector_arn`
    /// equals `configured` (both normalised). An Id that is a managed
    /// connector's name (`INTERNET_EGRESS`, …) or the configured connector's
    /// own name is never an alias. Residual, accepted: a second connector in
    /// the same account NAMED like our Id would match the Id form; creating
    /// one needs the rights to repoint ours anyway (`UpdateNetworkConnector`).
    #[must_use]
    pub fn from_state(state: &InfraState, configured: &str) -> Option<ConnectorAlias> {
        let id = state.connector_id.as_deref()?.trim();
        let recorded = state.connector_arn.as_deref()?;
        let name = normalize_connector(configured).rsplit_once(":network-connector:").map(|(_, n)| n.to_string()).unwrap_or_default();
        let managed = ["HTTP_INGRESS", "SHELL_INGRESS", "INTERNET_EGRESS"].iter().any(|m| id.eq_ignore_ascii_case(m)) || id.to_ascii_lowercase().contains("aws-network-connector");
        let id_ok = (1..=64).contains(&id.len()) && id.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-')) && !managed && id != name;
        (id_ok && is_connector_arn(configured) && normalize_connector(recorded) == normalize_connector(configured)).then(|| ConnectorAlias { arn: normalize_connector(configured), id: id.to_string() })
    }

    /// [`ConnectorAlias::from_state`] over `state/infra.toml`; `None` when it
    /// is missing or unreadable.
    #[must_use]
    pub fn load(paths: &Paths, configured: &str) -> Option<ConnectorAlias> {
        read_infra_state(paths).ok().flatten().and_then(|s| ConnectorAlias::from_state(&s, configured))
    }

    /// `entry` (normalised) in the alias's name form when it is the Id form
    /// (the bare Id, or the ARN with the Id as its resource name).
    fn resolve(&self, entry: &str) -> Option<String> {
        let prefix = self.arn.rsplit_once(":network-connector:").map(|(p, _)| p)?;
        (entry == self.id || entry == format!("{prefix}:network-connector:{}", self.id)).then(|| self.arn.clone())
    }
}

/// The connectors a VM must echo, exactly: `[INTERNET_EGRESS]` for
/// `internet`, the planned connectors for `vpc` (normalised, sorted, without
/// duplicates).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedEcho {
    connectors: Vec<String>,
}

impl ExpectedEcho {
    /// For a run of `egress` that sends `planned`; `None` for `vpc` without
    /// a connector (fail closed).
    #[must_use]
    pub fn for_plan(egress: Egress, planned: &[String]) -> Option<ExpectedEcho> {
        let connectors: Vec<String> = match egress {
            Egress::Internet => vec![internet_egress_arn()],
            Egress::Vpc => planned.iter().map(|a| normalize_connector(a)).filter(|a| !a.is_empty()).collect::<BTreeSet<_>>().into_iter().collect(),
        };
        (!connectors.is_empty()).then_some(ExpectedEcho { connectors })
    }

    /// For a VM row: its `egress` (`internet` | `vpc`) and, for `vpc`, its
    /// `egress_connectors`. `None` for a `vpc` row without connectors (a row
    /// written before S5) or an unknown egress: fail closed.
    #[must_use]
    pub fn for_row(row: &VmRow) -> Option<ExpectedEcho> {
        let egress = row.egress.parse::<Egress>().ok()?;
        ExpectedEcho::for_plan(egress, &row.egress_connectors)
    }

    /// The expected connectors (normalised, sorted).
    #[must_use]
    pub fn connectors(&self) -> &[String] {
        &self.connectors
    }

    /// Is `echoed` exactly the expected set? Each entry is normalised and an
    /// Id-form entry of `alias` becomes its name form; an empty echo never
    /// matches (the caller asks `GetMicrovm` first), nor does a missing or an
    /// extra connector.
    #[must_use]
    pub fn matches(&self, echoed: &[String], alias: Option<&ConnectorAlias>) -> bool {
        if echoed.is_empty() {
            return false;
        }
        let got: BTreeSet<String> = echoed
            .iter()
            .map(|e| {
                let n = normalize_connector(e);
                alias.and_then(|a| a.resolve(&n)).unwrap_or(n)
            })
            .collect();
        got.into_iter().eq(self.connectors.iter().cloned())
    }
}

/// [`ExpectedEcho::for_plan`].
#[must_use]
pub fn expected_echo(egress: Egress, planned: &[String]) -> Option<ExpectedEcho> {
    ExpectedEcho::for_plan(egress, planned)
}

/// [`ExpectedEcho::matches`].
#[must_use]
pub fn echo_matches(expected: &ExpectedEcho, echoed: &[String], alias: Option<&ConnectorAlias>) -> bool {
    expected.matches(echoed, alias)
}

// ---- proxy environment --------------------------------------------------------------------

/// `http://<ip>:<port>`.
#[must_use]
pub fn proxy_url(ip: &str, port: u16) -> String {
    format!("http://{ip}:{port}")
}

/// The environment a process in a `vpc` VM needs to reach the allowlist:
/// both spellings of `https_proxy`/`http_proxy` (curl reads `http_proxy` in
/// lowercase only) and `no_proxy` for loopback and the relays ([`NO_PROXY`]),
/// which a VM reaches directly, never through squid (S13). S6 sets them at
/// spawn; `ai-env egress env` prints them.
#[must_use]
pub fn proxy_env(ip: &str, port: u16) -> Vec<(&'static str, String)> {
    let url = proxy_url(ip, port);
    let no_proxy = NO_PROXY.to_string();
    vec![("https_proxy", url.clone()), ("HTTPS_PROXY", url.clone()), ("http_proxy", url.clone()), ("HTTP_PROXY", url), ("no_proxy", no_proxy.clone()), ("NO_PROXY", no_proxy)]
}

/// The proxy address the VMs are told (`egress env`, S6's spawn env) and
/// doctor compares the running proxy with: `[aws].proxy_private_ip`, else
/// `state/infra.toml`'s, else [`PROXY_IP`] — each only when RFC 1918
/// (trimmed); with the source it came from.
#[must_use]
pub fn effective_proxy_ip<'a>(configured: Option<&'a str>, state: Option<&'a InfraState>) -> (&'a str, &'static str) {
    let rfc = |v: Option<&'a str>| v.map(str::trim).filter(|ip| is_rfc1918(ip));
    match (rfc(configured), rfc(state.and_then(|s| s.proxy_private_ip.as_deref()))) {
        (Some(ip), _) => (ip, "[aws].proxy_private_ip"),
        (None, Some(ip)) => (ip, "state/infra.toml"),
        (None, None) => (PROXY_IP, "the default"),
    }
}

// ---- hostnames and parameter lines --------------------------------------------------------

/// A host the proxy may allow: lowercase LDH labels of 1–63 characters (no
/// leading or trailing `-`), at least two labels, at most 253 characters, no
/// trailing dot, and a last label that starts with a letter — so no IP
/// literal in any notation, no wildcard, port, scheme, path or `_`.
/// `infra/proxy/reload.sh` applies the same rule to every parameter line.
#[must_use]
pub fn is_valid_host(h: &str) -> bool {
    if h.is_empty() || h.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = h.split('.').collect();
    let label_ok = |l: &str| (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
    labels.len() >= 2 && labels.iter().all(|l| label_ok(l)) && labels.last().is_some_and(|l| l.as_bytes()[0].is_ascii_lowercase())
}

/// What `ai-env egress allow` accepts from the operator: trimmed, one
/// trailing dot dropped, lowercased, then [`is_valid_host`]. `Err` says why.
pub fn normalize_host(input: &str) -> Result<String, String> {
    let t = input.trim_matches(|c: char| c.is_ascii_whitespace());
    let t = t.strip_suffix('.').unwrap_or(t);
    if !t.is_ascii() {
        return Err(format!("{input:?}: not ASCII (use the punycode form, xn--…)"));
    }
    let h = t.to_ascii_lowercase();
    if is_valid_host(&h) {
        Ok(h)
    } else {
        Err(format!("{input:?}: not an exact host name (lowercase letters, digits and dashes in dot-separated labels; no IP literal, wildcard, port, scheme, path or _)"))
    }
}

/// Is `h` an AWS service host — the one class of hosts where a VM's own
/// credentials authenticate? `amazonaws.com` and `amazonaws.com.cn` with every
/// subdomain, and the `.aws` domain (`api.aws`, `on.aws`, and so the MicroVM
/// endpoints themselves).
///
/// `ai-env egress allow` refuses these always (S7 D2), and `ai-env egress
/// status` reports one already listed as drift: IMDSv2 hands uid 1000 the
/// execution role's credentials (measured in S6 part B) and that role carries
/// no source condition, so the proxy is what keeps them inside the VM.
/// `--remove` still works. Compared on the normalised form
/// ([`normalize_host`]), one trailing dot tolerated; a host that merely
/// contains the text (`notamazonaws.com`, `amazonaws.com.evil.test`) is not one.
#[must_use]
pub fn is_aws_service_host(h: &str) -> bool {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    let under = |domain: &str| h == domain || h.ends_with(&format!(".{domain}"));
    under("amazonaws.com") || under("amazonaws.com.cn") || under("aws")
}

/// A workspace slug in `extras`: 1–64 of `[A-Za-z0-9._-]`, never `.` or `..`.
#[must_use]
pub fn is_valid_slug(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s != "." && s != ".." && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// The line number of the first byte outside printable ASCII, TAB, CR and LF
/// anywhere in `value` (comments included), as `infra/proxy/reload.sh`
/// refuses it (a NUL, a form feed, any non-ASCII byte).
fn bad_byte_line(value: &str) -> Option<usize> {
    value.lines().position(|l| l.bytes().any(|b| !(b == b'\t' || b == b'\r' || (0x20..0x7f).contains(&b)))).map(|i| i + 1)
}

/// The meaningful lines of a parameter value: ASCII whitespace trimmed (as
/// `infra/proxy/reload.sh` does under `LC_ALL=C`), blank lines and `#`
/// comments skipped, each with its 1-based line number. Callers refuse the
/// value first when [`bad_byte_line`] finds a byte the script refuses.
fn lines(value: &str) -> impl Iterator<Item = (usize, &str)> {
    value.lines().enumerate().map(|(i, l)| (i + 1, l.trim_matches(|c: char| c == ' ' || c == '\t' || c == '\r'))).filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

/// `Err` naming the line of the first byte the reload script refuses.
fn printable(value: &str) -> Result<(), String> {
    match bad_byte_line(value) {
        Some(n) => Err(format!("line {n}: a byte outside printable ASCII, TAB, CR and LF")),
        None => Ok(()),
    }
}

/// The hosts of an `allow` or `suspended` value (one per line); `Err` names
/// the first invalid line by number only (a parameter value never reaches an
/// error text, a log or an audit row).
pub fn parse_hosts(value: &str) -> Result<Vec<String>, String> {
    printable(value)?;
    lines(value).map(|(n, l)| if is_valid_host(l) { Ok(l.to_string()) } else { Err(format!("line {n}: not a valid host")) }).collect()
}

/// One `extras` line: a host and the workspaces that asked for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extra {
    pub host: String,
    pub slugs: BTreeSet<String>,
}

/// The `extras` value: `host<TAB>slug[,slug…]` per line. `Err` names the
/// first invalid line (bad host, bad or no slug, a host twice).
pub fn parse_extras(value: &str) -> Result<Vec<Extra>, String> {
    printable(value)?;
    let mut out: Vec<Extra> = Vec::new();
    for (n, l) in lines(value) {
        let Some((host, slugs)) = l.split_once('\t') else {
            return Err(format!("line {n}: not host<TAB>slug[,slug…]"));
        };
        if !is_valid_host(host) {
            return Err(format!("line {n}: not a valid host"));
        }
        let slugs: BTreeSet<String> = slugs.split(',').map(str::to_string).collect();
        if slugs.iter().any(|s| !is_valid_slug(s)) {
            return Err(format!("line {n}: not a list of workspace slugs"));
        }
        if out.iter().any(|e| e.host == host) {
            return Err(format!("line {n}: a host listed twice"));
        }
        out.push(Extra { host: host.to_string(), slugs });
    }
    Ok(out)
}

/// The hosts the proxy serves: (allow ∪ extras) − suspended, exact names
/// (squid.conf's `dstdomain -n` lists match exact names only, and squid
/// denies `suspended` before it allows `allowed` or `extras`; the reload
/// script's `effective` computes the same set). What `egress allow|suspend`
/// say, and what `egress check` judges `proxy-github` by.
#[must_use]
pub fn effective_hosts(allow: &[String], extras: &[Extra], suspended: &BTreeSet<String>) -> BTreeSet<String> {
    allow.iter().chain(extras.iter().map(|e| &e.host)).filter(|h| !suspended.contains(*h)).cloned().collect()
}

/// The first line of the `extras` parameter, exactly as `infra/egress.ts`
/// creates it: SSM refuses an empty value, so an empty list is this line alone.
pub const EXTRAS_HEADER: &str = "# ai-env egress extras: host<TAB>slug[,slug...] per line, written by `ai-env egress allow`\n";
/// The first line of the `suspended` parameter, as `infra/egress.ts` creates it.
pub const SUSPENDED_HEADER: &str = "# ai-env egress suspended hosts: one per line, written by `ai-env egress suspend`\n";

/// The `extras` value: [`EXTRAS_HEADER`], then the extras sorted by host
/// (hosts without a slug dropped).
#[must_use]
pub fn render_extras(extras: &[Extra]) -> String {
    let mut sorted: Vec<&Extra> = extras.iter().filter(|e| !e.slugs.is_empty()).collect();
    sorted.sort_by(|a, b| a.host.cmp(&b.host));
    let body: String = sorted.iter().map(|e| format!("{}\t{}\n", e.host, e.slugs.iter().cloned().collect::<Vec<_>>().join(","))).collect();
    format!("{EXTRAS_HEADER}{body}")
}

/// One host per line, sorted, no duplicates (no header).
#[must_use]
pub fn render_hosts(hosts: &[String]) -> String {
    hosts.iter().collect::<BTreeSet<_>>().into_iter().map(|h| format!("{h}\n")).collect()
}

/// The `suspended` value: [`SUSPENDED_HEADER`], then [`render_hosts`].
#[must_use]
pub fn render_suspended(hosts: &[String]) -> String {
    format!("{SUSPENDED_HEADER}{}", render_hosts(hosts))
}

/// Does `value` fit a standard-tier parameter ([`PARAM_MAX_BYTES`])?
#[must_use]
pub fn fits_parameter(value: &str) -> bool {
    value.len() <= PARAM_MAX_BYTES
}

// ---- squid's access log -------------------------------------------------------------------

/// One access-log line of the `aienv` format
/// (`aienv %ts.%03tu %6tr %>a %Ss/%03>Hs %<st %rm %>rd:%>rP`): hosts only,
/// never a path or a query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquidLine {
    /// `<unix seconds>.<ms>` as logged.
    pub ts: String,
    pub elapsed_ms: u64,
    /// The client address (`%>a`): a VM's connector ENI.
    pub client: String,
    /// `TCP_TUNNEL`, `TCP_DENIED`, …
    pub code: String,
    pub status: u16,
    pub bytes: u64,
    /// `CONNECT`, `GET`, …
    pub method: String,
    /// The requested host (`-` when squid logged none).
    pub host: String,
    pub port: Option<u16>,
}

/// Parse one line (anything before the `aienv` marker — a CloudWatch or
/// `aws logs tail` prefix — is ignored); `None` for any other line.
#[must_use]
pub fn parse_squid_line(line: &str) -> Option<SquidLine> {
    let start = line.match_indices("aienv ").map(|(i, _)| i).find(|&i| i == 0 || line.as_bytes()[i - 1].is_ascii_whitespace())?;
    let f: Vec<&str> = line[start..].split_whitespace().collect();
    let [_, ts, elapsed, client, code_status, bytes, method, dest] = f.as_slice() else { return None };
    let (code, status) = code_status.split_once('/')?;
    let (host, port) = match dest.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => (h, p.parse().ok()),
        _ => (*dest, None),
    };
    Some(SquidLine {
        ts: (*ts).to_string(),
        elapsed_ms: elapsed.parse().ok()?,
        client: (*client).to_string(),
        code: code.to_string(),
        status: status.parse().ok()?,
        bytes: bytes.parse().unwrap_or(0),
        method: (*method).to_string(),
        host: host.to_string(),
        port,
    })
}

// ---- parameter hashes ---------------------------------------------------------------------

/// Hex SHA-256 over a parameter's exact `Value` bytes (the JSON string of
/// `aws ssm get-parameters`, decoded): what `ai-env-proxy-reload --status`
/// prints as `sha256_<param>` and `ai-env egress status` compares.
#[must_use]
pub fn value_sha256(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

/// The golden vectors both sides assert (`egress::tests` and
/// `tests/proxy_docker.rs`): a value and the first 8 digits of its [`value_sha256`].
pub const GOLDEN: [(&str, &str); 2] = [
    ("api.anthropic.com\nplatform.claude.com\n", "2df4d969"),
    ("github.com\tai-env,other-ws\n", "75850efa"),
];

/// The one line `ai-env-proxy-reload --status` prints, as `key=value`
/// pairs (`squid=active allowed=4 … sha256_allow=<hex> … parse=ok`); `Err`
/// for a token without `=`, an empty or odd key, or a key twice.
pub fn parse_reload_status(line: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for tok in line.split_whitespace() {
        let (k, v) = tok.split_once('=').ok_or_else(|| format!("reload --status: {tok:?} is not key=value"))?;
        if k.is_empty() || !k.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'.')) {
            return Err(format!("reload --status: bad key {k:?}"));
        }
        if out.insert(k.to_string(), v.to_string()).is_some() {
            return Err(format!("reload --status: {k} twice"));
        }
    }
    if out.is_empty() {
        return Err("reload --status printed nothing".into());
    }
    Ok(out)
}

// ---- passing `egress check` runs ----------------------------------------------------------

/// The configured connector as a live `lambda-core get-network-connector`
/// answered: what a passing check is bound to. A recreated connector (same
/// name, same ARN) has another Id; an `UpdateNetworkConnector` that changes
/// what the VMs' traffic meets (subnets, security groups, the protocol)
/// changes these facts, as it bumps a `Version` when the answer carries one;
/// either way an earlier pass no longer applies.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConnectorFacts {
    pub id: String,
    /// `Version` as answered (a number, kept as text); empty when the answer
    /// carries none (measured 1 Oct 2026: the connector Pulumi created
    /// answers without one, unlike the CLI model).
    pub version: String,
    /// `Configuration.VpcEgressConfiguration.NetworkProtocol` (`IPv4`): a
    /// switch to dual stack must void a pass.
    pub network_protocol: String,
    /// `Configuration.VpcEgressConfiguration.SubnetIds`, sorted.
    pub subnet_ids: Vec<String>,
    /// `Configuration.VpcEgressConfiguration.SecurityGroupIds`, sorted.
    pub security_group_ids: Vec<String>,
}

impl ConnectorFacts {
    /// The facts of a `get-network-connector` answer; `None` when any is
    /// missing or malformed (a non-string id or protocol, no subnet, no
    /// security group, a `Version` that is neither a number nor text), or the
    /// connector is not ACTIVE or has an update that did not succeed
    /// (`LastUpdateStatus` other than `Successful`: the configuration answered
    /// may not be the one in force). A missing or null `Version` is empty.
    #[must_use]
    pub fn from_get(doc: &serde_json::Value) -> Option<ConnectorFacts> {
        if doc.get("State").and_then(serde_json::Value::as_str) != Some("ACTIVE") {
            return None;
        }
        match doc.get("LastUpdateStatus") {
            None | Some(serde_json::Value::Null) => {}
            Some(serde_json::Value::String(s)) if s == "Successful" => {}
            Some(_) => return None,
        }
        let id = doc.get("Id")?.as_str()?.trim().to_string();
        let version = match doc.get("Version") {
            None | Some(serde_json::Value::Null) => String::new(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            Some(serde_json::Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
            Some(_) => return None,
        };
        let vpc = doc.get("Configuration")?.get("VpcEgressConfiguration")?;
        let list = |k: &str| -> Option<Vec<String>> {
            let mut v: Vec<String> = vpc.get(k)?.as_array()?.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<_>>()?;
            v.sort();
            (!v.is_empty()).then_some(v)
        };
        let network_protocol = vpc.get("NetworkProtocol")?.as_str()?.trim().to_string();
        let facts = ConnectorFacts { id, version, network_protocol, subnet_ids: list("SubnetIds")?, security_group_ids: list("SecurityGroupIds")? };
        facts.complete().then_some(facts)
    }

    /// Every fact a pass is bound to present (`version` may be empty: the
    /// service does not always answer one).
    #[must_use]
    pub fn complete(&self) -> bool {
        !self.id.is_empty() && !self.network_protocol.is_empty() && !self.subnet_ids.is_empty() && !self.security_group_ids.is_empty()
    }
}

/// One passing `ai-env egress check`: valid for exactly this image, image
/// version and connector — a new version or another connector needs a new
/// check — and bound to the connector's live facts and the image version's
/// creation time, so a recreated connector or a rebuilt version of the same
/// number never inherits it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VerifiedRecord {
    pub image_arn: String,
    /// The version the VM echoed.
    pub image_version: String,
    /// The connector, normalised ([`normalize_connector`]).
    pub connector: String,
    pub vm_id: String,
    /// RFC 3339 UTC.
    pub at: String,
    /// One line: every case with its verdict.
    pub cases: String,
    /// The hosts the check asks the proxy to refuse that were allowlisted
    /// when it ran (`check::ALLOWLISTABLE` on the effective allowlist the
    /// network verification read): their cases were recorded, not judged
    /// (`proxy-github=recorded:allowlisted`); this record does not show them
    /// refused. Empty for records written before the field.
    #[serde(default)]
    pub allowlisted: Vec<String>,
    /// The DNS verdict of the run (`no-dns` | `platform-dns:<ip>[,<ip>…]`).
    pub dns: String,
    /// The rule `dns` was judged by ([`DNS_RULE`]); 0 for records written
    /// before the field (example.com asked, any platform reply passed),
    /// which the credential gate and `--if-needed` never honour.
    pub dns_rule: u32,
    /// The egress check's rule the run passed by ([`EGRESS_RULE`]); 0 for
    /// records written before the field (S9: no transcript store's cases),
    /// which the credential gate and `--if-needed` never honour.
    #[serde(default)]
    pub egress_rule: u32,
    /// The addresses of the relays the run asked ([`relays_to_ask`]). The gate
    /// wants every relay the stack has now among them: a second relay means a
    /// new rule in the VMs' group, which only a new check has tried. One that
    /// is gone since is no reason to ask again. Empty for records written
    /// before the field.
    #[serde(default)]
    pub relays: Vec<String>,
    /// What the squid-log cross-check found.
    pub squid_log: String,
    /// The VM-independent network verification the check ran before
    /// recording (route table, security groups, NACL, VPC, connector, the
    /// proxy's parameters): one line. The case markers are VM-reported; this
    /// and the squid log are not.
    pub network: String,
    /// The configured connector's live facts when the check ran.
    pub connector_facts: ConnectorFacts,
    /// The image version's `created_at` (`ListMicrovmImageVersions`, Unix
    /// seconds) when the check ran.
    pub image_created_at: Option<i64>,
}

/// `state/egress-verified.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EgressVerified {
    pub records: Vec<VerifiedRecord>,
    /// Normalised connector → the last time (Unix seconds) a failing check
    /// revoked its records: a pass from a check that started before that is
    /// never recorded.
    pub revocations: BTreeMap<String, u64>,
}

impl EgressVerified {
    /// The file, or an empty set when it does not exist. A symlink, a
    /// non-regular file or a file that does not parse is an error.
    pub fn load(paths: &Paths) -> Result<EgressVerified, BridgeError> {
        let path = paths.egress_verified();
        match read_regular_file(&path)? {
            None => Ok(EgressVerified::default()),
            Some(text) => toml::from_str(&text).map_err(|e| BridgeError::Config(format!("{}: {}", path.display(), e.message()))),
        }
    }

    /// Write the file atomically, 0600, in a 0700 `state/`.
    pub fn save(&self, paths: &Paths) -> Result<(), BridgeError> {
        let path = paths.egress_verified();
        if let Some(dir) = path.parent() {
            ensure_private_dir(dir)?;
        }
        let body = toml::to_string_pretty(self).map_err(|e| BridgeError::Config(format!("{}: {e}", path.display())))?;
        write_atomic_mode(&path, format!("# Written by `ai-env egress check` (passing runs only); read by the S5 credential gate.\n{body}").as_bytes(), 0o600)
    }

    /// The record of (image, version, connector), the connector compared normalised.
    #[must_use]
    pub fn find(&self, image_arn: &str, image_version: &str, connector: &str) -> Option<&VerifiedRecord> {
        let c = normalize_connector(connector);
        self.records.iter().find(|r| r.image_arn == image_arn && r.image_version == image_version && r.connector == c)
    }

    /// Remove every record of `connector` (normalised), whatever its image:
    /// the network is shared, so a failing check of any image revokes them
    /// all; remember `at_unix` so no pass of a check that started earlier is
    /// recorded later. Returns how many were removed.
    pub fn revoke_connector(&mut self, connector: &str, at_unix: u64) -> usize {
        let c = normalize_connector(connector);
        let before = self.records.len();
        self.records.retain(|r| r.connector != c);
        let last = self.revocations.entry(c).or_default();
        *last = (*last).max(at_unix);
        before - self.records.len()
    }

    /// Add `rec` (its connector normalised), replacing the record of the same
    /// key — unless the check started (`started_unix`) at or before the
    /// connector's last revocation: then nothing is recorded (`false`).
    pub fn record(&mut self, mut rec: VerifiedRecord, started_unix: u64) -> bool {
        rec.connector = normalize_connector(&rec.connector);
        if self.revocations.get(&rec.connector).is_some_and(|&at| started_unix <= at) {
            return false;
        }
        self.records.retain(|r| !(r.image_arn == rec.image_arn && r.image_version == rec.image_version && r.connector == rec.connector));
        self.records.push(rec);
        true
    }

    /// Load, apply `f`, save — under `flock(state/egress-verified.toml.lock)`,
    /// so a record and a revocation never undo each other.
    pub fn update<T>(paths: &Paths, f: impl FnOnce(&mut EgressVerified) -> T) -> Result<T, BridgeError> {
        let path = paths.egress_verified();
        if let Some(dir) = path.parent() {
            ensure_private_dir(dir)?;
        }
        let mut name = path.file_name().map(std::ffi::OsStr::to_os_string).unwrap_or_default();
        name.push(".lock");
        let _guard = crate::bridge::vm::lock::lock_blocking(&path.with_file_name(name))?;
        let mut v = EgressVerified::load(paths)?;
        let out = f(&mut v);
        v.save(paths)?;
        Ok(out)
    }
}

// ---- the credential gate ------------------------------------------------------------------

/// The `dns-path` probe's verdict when no name resolves from a `vpc` VM.
pub const DNS_NONE: &str = "no-dns";
/// The prefix of the verdict when platform resolvers replied, and only with
/// an empty NOERROR — no answer and no authority section — to a name that
/// exists nowhere, and gave no address for example.com:
/// `platform-dns:<ip>[,<ip>…]`, every such server in case order. The
/// platform's stub answers so: it answers locally and sends nothing out
/// (canarytokens and interactsh, 2 Oct 2026). Anything that goes upstream
/// answers differently: a validating recursor, or a forwarder passing its
/// reply on, answers a missing name with the zone's SOA in AUTHORITY
/// (example.com sits on Cloudflare: an empty NOERROR WITH an SOA, "black
/// lies"), which is `platform-dns-answered:`, never accepted. Blind spot: a
/// forwarder that strips the SOA and answers example.com without an address
/// (`check::DnsServer::Platform`).
pub const DNS_PLATFORM_PREFIX: &str = "platform-dns:";
/// The DNS rule a record's verdict was judged by (`VerifiedRecord::dns_rule`).
/// 1: the run asks a fresh `d<nonce>.example.com` (and example.com only of a
/// server that replied), and a platform reply counts only as an empty
/// NOERROR, every server that replied named. 0 (no field): example.com was
/// asked and a platform reply passed whatever its status — evidence the
/// gate cannot tell from the new, so it is never honoured.
pub const DNS_RULE: u32 = 1;
/// The egress check's rule a record passed by (`VerifiedRecord::egress_rule`):
/// 3 (the private relay): the cases of both relays and of the bastion ran, as
/// far as the stack has them, the record names the relays it asked
/// ([`VerifiedRecord::relays`]) and the network verification judged both
/// relays' rows, routes and rules; 2 (S13): the relay's cases ran (`relay-other-port` judged closed,
/// `relay-port` recorded) and the network verification judged the relay's
/// rows (`relay-sg`, `relay-endpoint`) and the VM security group's and NACL's
/// relay rules `ok`; 1 (S9): the transcript store's seven cases; 0 (no field):
/// before S9. A pass by an earlier rule never describes this network: the
/// credential gate never honours it (condition `egress_rule`,
/// [`credential_precheck`]) and `--if-needed` checks again.
pub const EGRESS_RULE: u32 = 3;

/// The relays a check has to ask and a pass has to name, by `state/infra.toml`: the old one while it exists, the private
/// one from the day its server does, at the address the VMs' rules name. No file, or one from before the private relay, is
/// a stack with the old one alone. `Err`: a word this ai-env does not know, or no address of the private relay.
pub fn relays_to_ask(state: Option<&InfraState>) -> Result<Vec<String>, String> {
    let entrances = state.map_or(Ok(Entrances::Public), InfraState::entrances)?;
    let mut relays = Vec::new();
    if entrances.has_old() {
        relays.push(RELAY_IP.to_string());
    }
    if entrances.has_private() {
        relays.push(if VMS_HAVE_IPV6 { private_relay(state)?.to_string() } else { PRIVATE_RELAY_IP.to_string() });
    }
    Ok(relays)
}

/// The private relay's IPv6 address (`relay_address`).
pub fn private_relay(state: Option<&InfraState>) -> Result<Ipv6Addr, String> {
    let recorded = state.and_then(|s| s.relay_address.as_deref()).unwrap_or_default();
    recorded.parse().ok().filter(|ip| is_global_ipv6(*ip)).ok_or_else(|| "state/infra.toml has no address of the private relay (relay_address): make infra-status WRITE=1".to_string())
}

/// [`relays_to_ask`] of this Mac's `state/infra.toml`: what the credential gate takes beside the newest dns-path verdict.
pub fn relays_now(paths: &Paths) -> Result<Vec<String>, String> {
    read_infra_state(paths).map_err(|e| e.to_string()).and_then(|s| relays_to_ask(s.as_ref()))
}

/// The first of `now` that `record` did not ask.
pub(super) fn relay_not_asked<'a>(record: &VerifiedRecord, now: &'a [String]) -> Option<&'a String> {
    now.iter().find(|r| !record.relays.contains(r))
}

/// Does `verdict` let credentials in? `no-dns` always; `platform-dns:` only
/// followed by a non-empty list in which every entry parses, is a platform
/// address ([`is_platform_address`]: a public resolver that answers is open
/// DNS, whatever the list says) and is one of `accepted` — the resolvers the
/// operator tested and named (`EgressCfg::accepted_resolvers`), compared as
/// parsed addresses. Anything else never (`platform-dns-answered:`,
/// `platform-dns-resolves:`, `open-dns:`, an empty or malformed list).
#[must_use]
pub fn dns_verdict_ok(verdict: &str, accepted: &[std::net::IpAddr]) -> bool {
    if verdict == DNS_NONE {
        return true;
    }
    let Some(list) = verdict.strip_prefix(DNS_PLATFORM_PREFIX) else { return false };
    !list.is_empty() && list.split(',').all(|s| is_platform_address(s) && s.parse::<std::net::IpAddr>().is_ok_and(|ip| accepted.contains(&ip)))
}

/// Whether the credential gate accepts `verdict` under `egress`.
#[must_use]
pub fn dns_accepted(verdict: &str, egress: &EgressCfg) -> bool {
    dns_verdict_ok(verdict, &egress.accepted_resolvers())
}

/// The newest `dns-path` row of `lab/probes.jsonl` a live probe wrote: its
/// verdict and `ts`. Rows whose note carries [`check::FAKE_SHELL_NOTE`] are
/// skipped (debug builds: a file stood in for the VM's shell, which proves
/// nothing about the network, so such a row may never decide). `Ok(None)`
/// when there is none; `Err` naming the file when it cannot be read (doctor
/// says so; the gate refuses).
pub fn newest_dns_path_row(paths: &Paths) -> Result<Option<(String, String)>, String> {
    let path = paths.probes();
    let rows = crate::bridge::census::read_rows(&path, None).map_err(|e| format!("{}: {e}", path.display()))?;
    let live = |r: &serde_json::Value| !r.get("note").and_then(|n| n.as_str()).is_some_and(|n| n.contains(check::FAKE_SHELL_NOTE));
    Ok(rows.into_iter().rev().find(|r| r.get("probe").and_then(|p| p.as_str()) == Some("dns-path") && live(r)).map(|r| {
        let field = |k: &str| r.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
        (field("verdict"), field("ts"))
    }))
}

/// The verdict of [`newest_dns_path_row`]: what the credential gate reads as
/// its network-wide kill switch (S7 passes it as read: an unreadable file and
/// no row each refuse, saying which).
pub fn newest_dns_path(paths: &Paths) -> Result<Option<String>, String> {
    newest_dns_path_row(paths).map(|row| row.map(|(verdict, _)| verdict))
}

/// What to write in `[egress]`, for the legacy `accept_platform_dns = true`,
/// given the newest dns-path verdict `newest`: the line naming its platform
/// resolvers (`accept_platform_dns = "fd00:ec2::253"`, a list for several),
/// "remove the line" for `no-dns` (which needs no acceptance), else a
/// placeholder — a resolver is named only from a `platform-dns:` verdict,
/// the empty reply the operator tested, never from any other.
#[must_use]
pub fn pin_suggestion(newest: Option<&str>) -> String {
    if newest == Some(DNS_NONE) {
        return "remove the line".to_string();
    }
    let parsed: Option<Vec<std::net::IpAddr>> = newest.and_then(|v| v.strip_prefix(DNS_PLATFORM_PREFIX)).filter(|l| !l.is_empty()).and_then(|l| l.split(',').map(|s| s.parse::<std::net::IpAddr>().ok().filter(|_| is_platform_address(s))).collect());
    let mut ips: Vec<std::net::IpAddr> = Vec::new();
    for ip in parsed.unwrap_or_default() {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    match ips.as_slice() {
        [] => "accept_platform_dns = \"<the resolver you tested>\"".to_string(),
        [one] => format!("accept_platform_dns = \"{one}\""),
        many => format!("accept_platform_dns = [{}]", many.iter().map(|ip| format!("\"{ip}\"")).collect::<Vec<_>>().join(", ")),
    }
}

/// `the credential gate accepts|does NOT accept <verdict> (<what the
/// configuration accepts>)`: what `ai-env lab run dns-path` prints.
#[must_use]
pub fn acceptance_line(verdict: &str, egress: &EgressCfg) -> String {
    format!("the credential gate {} {verdict} ({})", if dns_accepted(verdict, egress) { "accepts" } else { "does NOT accept" }, egress.dns_acceptance())
}

/// What the credential gate compares with, read live by its caller (S7) just
/// before the credential is sent: the VM's egress and ingress as
/// `GetMicrovm` reports them, the image and version it reports, the configured
/// connector's Id alias ([`ConnectorAlias::load`]) when known, the connector's
/// facts from a `GetNetworkConnector` made now
/// ([`MicrovmApi::get_network_connector`](crate::bridge::api::MicrovmApi::get_network_connector)),
/// and the VM's image version's `created_at` from `ListMicrovmImageVersions`.
#[derive(Debug, Clone, Copy)]
pub struct LiveEcho<'a> {
    pub connectors: &'a [String],
    /// The ingress connectors as echoed: exactly `[HTTP_INGRESS]`, or no
    /// credential ([`credential_gate`]).
    pub ingress: &'a [String],
    /// The image ARN and version `GetMicrovm` reports now.
    pub image: (&'a str, &'a str),
    pub alias: Option<&'a ConnectorAlias>,
    pub connector: Option<&'a ConnectorFacts>,
    pub image_created_at: Option<i64>,
}

/// Why the credential gate refused, with a stable `condition` id for the audit
/// row and the tests ([`credential_precheck`] and [`credential_gate`] name one
/// each). `why` is the operator's sentence, and says what to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateRefusal {
    pub condition: &'static str,
    pub why: String,
}

impl GateRefusal {
    fn new(condition: &'static str, why: impl Into<String>) -> GateRefusal {
        GateRefusal { condition, why: why.into() }
    }

    /// The refusal as the policy error its caller exits 9 with, naming the VM.
    #[must_use]
    pub fn policy(&self, vm_id: &str) -> BridgeError {
        BridgeError::Policy(format!("no credential for {}: {}", if vm_id.is_empty() { "this VM" } else { vm_id }, self.why))
    }
}

impl std::fmt::Display for GateRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

/// How old a passing `ai-env egress check` may be before a credential needs a
/// fresh one (S7 D7). The record is bound to the image version, the build and
/// the connector's facts, so age alone proves nothing; this bounds how long
/// anything the record does NOT bind — the route table, the security group
/// rules, the NACL, the proxy's own configuration — may have drifted unseen.
pub const MAX_RECORD_AGE_S: u64 = 7 * 24 * 60 * 60;

/// Proof that the credential gate passed for one VM: minted only by
/// [`credential_gate`], so no secret-bearing spawn can be built without one
/// (S7). It carries what passed, for the audit row, and when, so a caller that
/// holds it too long must gate again ([`GatePass::check`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatePass {
    vm_id: String,
    image_version: String,
    connector: String,
    at_unix: u64,
}

/// How long a [`GatePass`] stands before its caller must gate again: long
/// enough for an unseal (Touch ID, [`crate::bridge::config::CredsCfg`]'s
/// timeout is 60 s by default) and the dial, short enough that the live facts
/// it rests on are still the ones in force. `credential::prepare` gates again
/// (no new prompt) once its pass is past half of it, so the session's dial
/// always starts with at least 45 s left.
pub const GATE_PASS_MAX_AGE_S: u64 = 90;

impl GatePass {
    #[must_use]
    pub fn vm_id(&self) -> &str {
        &self.vm_id
    }

    #[must_use]
    pub fn image_version(&self) -> &str {
        &self.image_version
    }

    #[must_use]
    pub fn connector(&self) -> &str {
        &self.connector
    }

    #[must_use]
    pub fn at_unix(&self) -> u64 {
        self.at_unix
    }

    /// A pass for `vm_id` minted at `at_unix`, for the delivery tests only:
    /// outside tests only [`credential_gate`] mints one.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_tests(vm_id: &str, at_unix: u64) -> GatePass {
        GatePass { vm_id: vm_id.into(), image_version: "6.0".into(), connector: "nc-test".into(), at_unix }
    }

    /// Does this pass still stand for `vm_id` at `now_unix`? A pass for another
    /// VM never does, and neither does one older than [`GATE_PASS_MAX_AGE_S`]
    /// (the caller gates again; a clock that went backwards reads as expired).
    pub fn check(&self, vm_id: &str, now_unix: u64) -> Result<(), GateRefusal> {
        if self.vm_id != vm_id {
            return Err(GateRefusal::new("pass_vm", format!("the credential gate passed for {}, not for {vm_id}", self.vm_id)));
        }
        if now_unix < self.at_unix || now_unix - self.at_unix > GATE_PASS_MAX_AGE_S {
            return Err(GateRefusal::new("pass_age", format!("the credential gate passed more than {GATE_PASS_MAX_AGE_S} s ago: it is checked again")));
        }
        Ok(())
    }
}

/// Everything the credential gate can judge from what is already on this Mac,
/// with no AWS call — so `vm exec --with-credential` can refuse before any
/// Touch ID (S7): a valid `[aws].egress_connector_arn` is configured; the row's
/// egress is `vpc` (credentials never enter an `internet` VM); the row passed
/// the S5 echo gate; the row is not a `--shell` VM (whoever holds the runtime
/// key can mint a shell token for one and read the credential, so the session
/// token would stop being a second factor); a passing `ai-env egress check` is
/// recorded for the row's image, image version and that connector, no older
/// than [`MAX_RECORD_AGE_S`], with complete facts and a known build; that record
/// judged DNS by the current rule ([`DNS_RULE`]), passed the current egress
/// rule ([`EGRESS_RULE`]: both relays' cases and rows ran), asked every relay
/// the stack has now (`relays`, as [`relays_now`] read it) and its DNS
/// verdict is accepted ([`dns_verdict_ok`] with `[egress].accept_platform_dns`); and `dns_path`, the
/// newest dns-path verdict as [`newest_dns_path`] read it (the network-wide kill
/// switch), is readable, recorded and accepted too.
///
/// It names the first condition that failed and what to run; every DNS refusal
/// says what the configuration in force accepts (`EgressCfg::dns_acceptance`).
/// Passing is necessary, never sufficient: only [`credential_gate`] mints a
/// [`GatePass`].
pub fn credential_precheck(cfg: &BridgeConfig, row: &VmRow, verified: &EgressVerified, dns_path: &Result<Option<String>, String>, relays: &Result<Vec<String>, String>, now_unix: u64) -> Result<(), GateRefusal> {
    let _ = configured_connector(cfg)?;
    let record = recorded_check(cfg, row, verified, now_unix)?;
    if record.dns_rule < DNS_RULE {
        return Err(GateRefusal::new(
            "dns_rule",
            "the recorded `ai-env egress check` judged DNS by an earlier rule (example.com asked; a platform reply passed whatever its status): run `ai-env egress check`",
        ));
    }
    if record.egress_rule < EGRESS_RULE {
        return Err(GateRefusal::new(
            "egress_rule",
            format!(
                "the recorded `ai-env egress check` passed by an earlier rule ({}, now {EGRESS_RULE}): before {}: run `ai-env egress check`",
                record.egress_rule,
                match record.egress_rule {
                    0 => format!("the relay path's cases (S13: the VMs reach {RELAY_IP}:{RELAY_PORT} and nothing else of the relay), the transcript store's (S9) and the private relay's"),
                    1 => format!("the relay path's cases (S13: the VMs reach {RELAY_IP}:{RELAY_PORT} and nothing else of the relay) and the private relay's"),
                    _ => "the private relay's cases".to_string(),
                }
            ),
        ));
    }
    match relays {
        Ok(now) => {
            if let Some(new) = relay_not_asked(record, now) {
                return Err(GateRefusal::new("relays", format!("the recorded `ai-env egress check` did not ask the relay at {new}, which the stack has now: run `ai-env egress check`")));
            }
        }
        Err(e) => return Err(GateRefusal::new("relays_unknown", format!("which relays the check had to ask is not known: {e}"))),
    }
    let accepted = cfg.egress.accepted_resolvers();
    if !dns_verdict_ok(&record.dns, &accepted) {
        return Err(GateRefusal::new("dns_record", format!("the recorded `ai-env egress check` saw DNS {:?}, not accepted: {}", record.dns, cfg.egress.dns_acceptance())));
    }
    let newest = match dns_path {
        Ok(Some(v)) => v,
        Ok(None) => return Err(GateRefusal::new("dns_path_missing", "no dns-path verdict is recorded (run `ai-env lab run dns-path`)")),
        // Not "none recorded": `lab run dns-path` would fail on the same file.
        Err(e) => return Err(GateRefusal::new("dns_path_unreadable", format!("the dns-path rows cannot be read: {e}"))),
    };
    if !dns_verdict_ok(newest, &accepted) {
        return Err(GateRefusal::new("dns_path", format!("the newest dns-path verdict {newest:?} is not accepted: {} (run `ai-env lab run dns-path`)", cfg.egress.dns_acceptance())));
    }
    Ok(())
}

/// May a credential enter the VM of `row`? Everything [`credential_precheck`]
/// judges, then what only a live read can (S7 calls this after the runtime key
/// is in hand and before the credential is sent; without a current
/// `combined.env` also before the token is unsealed, so a refusal costs it no
/// Touch ID of its own): `GetMicrovm` reports the row's own image and
/// version; its egress echo is exactly the configured connector; its ingress
/// echo is exactly `HTTP_INGRESS` (never `SHELL_INGRESS`, whatever the row
/// says); the connector's facts now are the ones the recorded check verified
/// (Id, Version when answered, network protocol, subnet, security group); and
/// the image version is the same build (`created_at`).
///
/// The [`GatePass`] it mints is the only proof of this, and is what a caller
/// must hold to put a secret on the wire.
pub fn credential_gate(cfg: &BridgeConfig, row: &VmRow, live: &LiveEcho<'_>, verified: &EgressVerified, dns_path: &Result<Option<String>, String>, relays: &Result<Vec<String>, String>, now_unix: u64) -> Result<GatePass, GateRefusal> {
    credential_precheck(cfg, row, verified, dns_path, relays, now_unix)?;
    let configured = configured_connector(cfg)?;
    // The live image and version must BE the row's, and are compared before the record is looked up by the row's:
    // a row naming another image than the VM runs would otherwise be judged against the wrong recorded check.
    if live.image.0 != row.image_arn || live.image.1 != row.image_version {
        return Err(GateRefusal::new(
            "image_live",
            format!("GetMicrovm reports image {} version {}, not the {} version {} this VM was recorded with: run `ai-env vm health {}`", live.image.0, live.image.1, row.image_arn, row.image_version, row.id),
        ));
    }
    let expected = ExpectedEcho::for_plan(Egress::Vpc, &[configured.to_string()]).expect("a configured connector");
    if !expected.matches(live.connectors, live.alias) {
        let got = if live.connectors.is_empty() { "nothing".to_string() } else { live.connectors.join(", ") };
        return Err(GateRefusal::new("egress_echo", format!("GetMicrovm echoes egress {got}, not exactly {configured}")));
    }
    // Exactly the HTTP ingress: a shell ingress would let the runtime key alone open a root shell on the VM.
    let want_ingress = crate::bridge::api::managed_connector_arn("HTTP_INGRESS");
    if live.ingress.len() != 1 || live.ingress[0].trim() != want_ingress {
        let got = if live.ingress.is_empty() { "nothing".to_string() } else { live.ingress.join(", ") };
        return Err(GateRefusal::new("ingress_echo", format!("GetMicrovm echoes ingress {got}, not exactly {want_ingress}: a credential never enters a VM reachable by any other ingress")));
    }
    let record = recorded_check(cfg, row, verified, now_unix)?;
    match live.connector {
        Some(now) if now.complete() && record.connector_facts.complete() && *now == record.connector_facts => {}
        Some(_) => {
            return Err(GateRefusal::new(
                "facts",
                format!("{configured} is not the connector the recorded check verified (its Id, Version, network protocol, subnet or security group changed): run `ai-env egress check`"),
            ))
        }
        None => return Err(GateRefusal::new("facts_unread", "the connector's live facts were not read (GetNetworkConnector)")),
    }
    if record.image_created_at.is_none() || live.image_created_at != record.image_created_at {
        return Err(GateRefusal::new(
            "build",
            format!("image version {} is not the build the recorded check verified (created_at differs or unknown): run `ai-env egress check`", row.image_version),
        ));
    }
    Ok(GatePass { vm_id: row.id.clone(), image_version: row.image_version.clone(), connector: normalize_connector(configured), at_unix: now_unix })
}

/// The configured egress connector, or the refusal that names what to run.
fn configured_connector(cfg: &BridgeConfig) -> Result<&str, GateRefusal> {
    let Some(configured) = cfg.aws.egress_connector_arn.as_deref().map(str::trim).filter(|a| !a.is_empty()) else {
        return Err(GateRefusal::new("connector_unset", "[aws].egress_connector_arn is not set (run `make infra-status WRITE=1`)"));
    };
    if !is_connector_arn(configured) {
        return Err(GateRefusal::new("connector_arn", format!("[aws].egress_connector_arn {configured:?} is not a connector ARN")));
    }
    Ok(configured)
}

/// The row's own conditions and the passing check recorded for it: what both
/// halves of the gate share.
fn recorded_check<'a>(cfg: &BridgeConfig, row: &VmRow, verified: &'a EgressVerified, now_unix: u64) -> Result<&'a VerifiedRecord, GateRefusal> {
    let configured = configured_connector(cfg)?;
    if row.egress != Egress::Vpc.as_str() {
        return Err(GateRefusal::new("egress_row", format!("its egress is {:?}, not vpc: credentials never enter a VM with internet egress", row.egress)));
    }
    match row.egress_gate.as_deref() {
        Some(GATE_PASSED) => {}
        other => {
            return Err(GateRefusal::new(
                "egress_gate_row",
                format!("its egress echo gate reads {}, not {GATE_PASSED} (run `ai-env vm gc --yes`, then a fresh VM)", other.unwrap_or("nothing (a row written before S5)")),
            ))
        }
    }
    if row.shell {
        return Err(GateRefusal::new(
            "shell_row",
            "it was started with --shell: whoever holds the runtime key can mint a shell token for such a VM and read the credential, so the session token would no longer be a second factor (use a VM without --shell)",
        ));
    }
    let Some(record) = verified.find(&row.image_arn, &row.image_version, configured) else {
        return Err(GateRefusal::new(
            "no_record",
            format!("no passing `ai-env egress check` is recorded for image version {} with {configured} (run `ai-env egress check`)", row.image_version),
        ));
    };
    let Some(at) = crate::wire::time::parse_rfc3339_utc(&record.at) else {
        return Err(GateRefusal::new("record_time", format!("the recorded `ai-env egress check` has no readable time ({:?}): run `ai-env egress check`", record.at)));
    };
    if now_unix > at && now_unix - at > MAX_RECORD_AGE_S {
        return Err(GateRefusal::new(
            "record_age",
            format!("the passing `ai-env egress check` was recorded {}, more than {} days ago (run `ai-env egress check`)", record.at, MAX_RECORD_AGE_S / (24 * 60 * 60)),
        ));
    }
    // A record dated after `now` (the Mac's clock went back) is taken as fresh: refusing it would block every
    // credential until the clock caught up, and the file is ai-env's own (0600, written only by a passing check).
    Ok(record)
}

// ---- go-live W1: the record as this Mac's files tell it -----------------------------------------------------------

/// The pass recorded for the image version a new VM runs, as this Mac's files alone tell it ([`local_pass`]):
/// `ai-env egress check --if-due` and `relay status`'s egress row read it with no AWS call and no Touch ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPass {
    /// The image version, resolved as [`local_pass`] says.
    pub version: String,
    pub record: VerifiedRecord,
    /// Unix seconds: when the credential gate stops taking it, its `at` and [`MAX_RECORD_AGE_S`].
    pub until: u64,
}

/// The pass recorded for the image version a new VM runs, judged from files alone (pure; go-live W1). `want` is
/// `[aws].image_version`: `active` is the latest active version `state` records for `image_arn` (the provisional
/// reading the credential gate's precheck and the prewarm take too), `N.M` itself, `N` as `N` or `N.0`. Its record with
/// `connector` must be judged by the current DNS and egress rules ([`DNS_RULE`], [`EGRESS_RULE`]), have asked every relay
/// `state` has ([`relays_to_ask`]), be bound to a build and to the connector's facts (that they are this very build's and the connector's live ones, only `--if-needed` reads,
/// as the operator) and dated; it is returned however old. Why there is none, otherwise.
pub fn local_pass(image_arn: &str, want: &str, connector: &str, state: Option<&InfraState>, verified: &EgressVerified) -> Result<LocalPass, String> {
    let want = want.trim();
    let versions = if want == "active" {
        let recorded = state.filter(|s| s.image_arn.trim() == image_arn).and_then(|s| s.latest_active_image_version.as_deref()).map(str::trim).filter(|v| !v.is_empty());
        vec![recorded.ok_or("state/infra.toml records no active version of [aws].image_arn (make infra-status WRITE=1)")?.to_string()]
    } else if want.contains('.') {
        vec![want.to_string()]
    } else {
        vec![want.to_string(), format!("{want}.0")]
    };
    let found = versions.iter().find_map(|v| verified.find(image_arn, v, connector).map(|r| (v.clone(), r.clone())));
    let Some((version, record)) = found else {
        return Err(format!("no passing `ai-env egress check` is recorded for image version {} with [aws].egress_connector_arn", versions.join(" or ")));
    };
    if record.dns_rule < DNS_RULE || record.egress_rule < EGRESS_RULE {
        return Err(format!("image version {version}'s pass was judged by an earlier rule (DNS rule {}, now {DNS_RULE}; egress rule {}, now {EGRESS_RULE})", record.dns_rule, record.egress_rule));
    }
    if let Some(new) = relay_not_asked(&record, &relays_to_ask(state)?) {
        return Err(format!("image version {version}'s pass did not ask the relay at {new}, which the stack has now"));
    }
    if record.image_created_at.is_none() || !record.connector_facts.complete() {
        return Err(format!("image version {version}'s pass is bound to no build or to no connector facts"));
    }
    let at = crate::wire::time::parse_rfc3339_utc(&record.at).ok_or_else(|| format!("image version {version}'s pass has no readable time ({:?})", record.at))?;
    Ok(LocalPass { version, until: at + MAX_RECORD_AGE_S, record })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONN: &str = "arn:aws:lambda:eu-central-1:123456789012:network-connector:ai-env-egress";

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn the_constants_match_infra_egress_config_json() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/egress-config.json");
        let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let obj = doc.as_object().unwrap();
        for (k, want) in EGRESS_CONSTS {
            let v = obj.get(k).unwrap_or_else(|| panic!("{k} missing from {}", path.display()));
            let got = match v {
                serde_json::Value::String(s) => s.clone(),
                serde_json::Value::Array(a) => a.iter().map(|x| x.as_str().unwrap().to_string()).collect::<Vec<_>>().join(","),
                other => other.to_string(),
            };
            assert_eq!(got, want, "{k}");
        }
        assert_eq!(obj.len(), EGRESS_CONSTS.len(), "every key of egress-config.json has a Rust constant");
        assert_eq!(EGRESS_CONSTS.len(), 35, "S5's 22, S13's seven relay keys, the private relay's six");
        assert_eq!(RESOLVERS.join(","), EGRESS_CONSTS.iter().find(|(k, _)| *k == "resolvers").unwrap().1);
        assert_eq!(PROXY_PORT.to_string(), "3128");
        assert_eq!(RELAY_PORT.to_string(), "7443");
        assert_eq!(RELAY_RESOLVERS6.join(","), EGRESS_CONSTS.iter().find(|(k, _)| *k == "relayResolvers6").unwrap().1);
        assert!(RELAY_RESOLVERS6.iter().all(|r| r.parse::<Ipv6Addr>().is_ok_and(is_global_ipv6)) && RELAY_RESOLVERS6[0] != RELAY_RESOLVERS6[1]);
        assert!(matches!(VM_NETWORK, "DualStack" | "IPv4") && VMS_HAVE_IPV6 == (VM_NETWORK == "DualStack"));
        let of = |key: &str| EGRESS_CONSTS.iter().find(|(k, _)| *k == key).unwrap().1;
        assert_eq!((of("relaySecurityGroupName"), of("privateRelaySecurityGroupName")), (RELAY_GROUP, PRIVATE_RELAY_GROUP));
        let spec = std::fs::read_to_string(path.with_file_name("egress-spec.ts")).unwrap();
        assert!(spec.contains(&format!("\nexport const MESSENGER_PORT = {MESSENGER_PORT};\n")), "the messenger's port is the program's");
        assert_eq!(relay_param_name("workers"), "/ai-env/relay/workers");
        // One scalar key per line: the Makefile reads it with sed.
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text.lines().filter(|l| l.trim_start().starts_with('"')).count(), EGRESS_CONSTS.len());
        assert_eq!(param_name("allow"), "/ai-env/proxy/allow");
    }

    /// `infra/proxy/documents/*.json` (S8 operators), which Pulumi turns into
    /// the proxy's three SSM documents: one `aws:runShellScript` step each,
    /// named for the document, with the execution timeout the CLI waits out
    /// and exactly the script the CLI expects; reload alone has a parameter,
    /// `mode`, which can only be one of [`RELOAD_MODES`]. Readers compare the
    /// parsed form, so whitespace never matters.
    #[test]
    fn the_proxy_documents_are_what_the_cli_sends() {
        use ops::{PATCH_EXEC_S, RELOAD, RELOAD_EXEC_S, STATUS_EXEC_S};
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/proxy/documents");
        let keys = |v: &serde_json::Value| -> Vec<String> {
            let mut k: Vec<String> = v.as_object().unwrap_or_else(|| panic!("not an object: {v}")).keys().cloned().collect();
            k.sort();
            k
        };
        let strings = |v: &serde_json::Value| -> Vec<String> { v.as_array().unwrap_or_else(|| panic!("not an array: {v}")).iter().map(|x| x.as_str().unwrap().to_string()).collect() };
        let reload = vec![
            format!("case '{{{{ {RELOAD_MODE_PARAMETER} }}}}' in"),
            format!("  {}) exec {RELOAD} ;;", RELOAD_MODES[0]),
            format!("  {}) exec {RELOAD} --if-changed ;;", RELOAD_MODES[1]),
            "  *) echo 'ai-env-proxy-reload: unknown mode; nothing changed' >&2; exit 1 ;;".to_string(),
            "esac".to_string(),
        ];
        let status = vec!["rpm -q squid || true".to_string(), format!("{RELOAD} --status")];
        let patch: Vec<String> = cli::PATCH_SCRIPT.iter().map(|l| (*l).to_string()).collect();
        for (file, step, exec_s, script) in [("reload.json", "reload", RELOAD_EXEC_S, reload), ("status.json", "status", STATUS_EXEC_S, status), ("patch.json", "patch", PATCH_EXEC_S, patch)] {
            let text = std::fs::read_to_string(dir.join(file)).unwrap_or_else(|e| panic!("{file}: {e}"));
            assert!(text.ends_with("}\n"), "{file}: one final newline");
            let doc: serde_json::Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{file}: {e}"));
            let mut want = vec!["description", "mainSteps", "schemaVersion"];
            if step == "reload" {
                want.push("parameters");
            }
            want.sort_unstable();
            assert_eq!(keys(&doc), want, "{file}: its top-level keys");
            assert_eq!(doc["schemaVersion"], "2.2", "{file}");
            assert!(doc["description"].as_str().is_some_and(|d| d.starts_with("ai-env egress proxy: ")), "{file}: {}", doc["description"]);
            let steps = doc["mainSteps"].as_array().unwrap_or_else(|| panic!("{file}: mainSteps"));
            assert_eq!(steps.len(), 1, "{file}: one step");
            assert_eq!(keys(&steps[0]), ["action", "inputs", "name"], "{file}: the step's keys");
            assert_eq!((steps[0]["action"].as_str(), steps[0]["name"].as_str()), (Some("aws:runShellScript"), Some(step)), "{file}");
            let inputs = &steps[0]["inputs"];
            assert_eq!(keys(inputs), ["runCommand", "timeoutSeconds"], "{file}: the step's inputs");
            assert_eq!(inputs["timeoutSeconds"].as_str(), Some(exec_s.to_string().as_str()), "{file}: the execution timeout the CLI waits out");
            assert_eq!(strings(&inputs["runCommand"]), script, "{file}: the script");
            if step == "reload" {
                let params = &doc["parameters"];
                assert_eq!(keys(params), [RELOAD_MODE_PARAMETER], "{file}: one parameter");
                let mode = &params[RELOAD_MODE_PARAMETER];
                assert_eq!(keys(mode), ["allowedValues", "default", "description", "type"], "{file}: the parameter's keys");
                assert_eq!(mode["type"], "String", "{file}");
                assert_eq!(strings(&mode["allowedValues"]), RELOAD_MODES, "{file}: only the modes the CLI sends");
                assert_eq!(mode["default"].as_str(), Some(RELOAD_MODES[0]), "{file}: the default mode");
            }
        }
        assert_eq!((RELOAD_DOCUMENT, STATUS_DOCUMENT, PATCH_DOCUMENT), ("ai-env-proxy-reload", "ai-env-proxy-status", "ai-env-proxy-patch"));
        assert_eq!(DOCUMENT_VERSION, "$DEFAULT", "the literal argument");
    }

    #[test]
    fn normalisation_drops_only_a_trailing_version() {
        assert_eq!(normalize_connector(&format!("{CONN}:3")), CONN);
        assert_eq!(normalize_connector(&format!(" {CONN} ")), CONN);
        assert_eq!(normalize_connector(CONN), CONN);
        let numeric = "arn:aws:lambda:eu-central-1:123456789012:network-connector:123";
        assert_eq!(normalize_connector(numeric), numeric, "a name of digits is a name");
        assert_eq!(normalize_connector(&internet_egress_arn()), internet_egress_arn());
        assert_eq!(normalize_connector(&format!("{}:1", internet_egress_arn())), internet_egress_arn());
        assert_eq!(normalize_connector(&format!("{CONN}:v2")), format!("{CONN}:v2"), "only digits are a version");
    }

    #[test]
    fn the_echo_must_be_exactly_the_expected_connectors() {
        let vpc = ExpectedEcho::for_plan(Egress::Vpc, &s(&[CONN])).unwrap();
        assert!(vpc.matches(&s(&[CONN]), None));
        assert!(vpc.matches(&s(&[&format!("{CONN}:7")]), None), ":N stripped");
        assert!(vpc.matches(&s(&[CONN, &format!("{CONN}:1")]), None), "the same connector twice");
        assert!(!vpc.matches(&[internet_egress_arn()], None), "INTERNET_EGRESS instead");
        assert!(!vpc.matches(&s(&[CONN, &internet_egress_arn()]), None), "an extra connector");
        assert!(!vpc.matches(&[], None), "an empty echo never matches");
        assert!(!vpc.matches(&s(&["arn:aws:lambda:eu-central-1:123456789012:network-connector:other"]), None));
        let internet = ExpectedEcho::for_plan(Egress::Internet, &[]).unwrap();
        assert_eq!(internet.connectors(), [internet_egress_arn()]);
        assert!(internet.matches(&[internet_egress_arn()], None));
        assert!(!internet.matches(&s(&[CONN]), None));
        assert!(!internet.matches(&[internet_egress_arn(), CONN.to_string()], None));
        assert!(ExpectedEcho::for_plan(Egress::Vpc, &[]).is_none(), "vpc without a connector fails closed");
        assert_eq!(expected_echo(Egress::Vpc, &s(&[CONN])), Some(vpc.clone()));
        assert!(echo_matches(&vpc, &s(&[CONN]), None));
    }

    #[test]
    fn the_id_form_counts_only_through_a_matching_alias() {
        let vpc = ExpectedEcho::for_plan(Egress::Vpc, &s(&[CONN])).unwrap();
        let id_arn = "arn:aws:lambda:eu-central-1:123456789012:network-connector:nc-0a1b2c3d";
        assert!(!vpc.matches(&s(&[id_arn]), None), "no alias: the Id form is another connector");
        let mut state = InfraState { connector_arn: Some(format!("{CONN}:2")), connector_id: Some("nc-0a1b2c3d".into()), ..InfraState::default() };
        let alias = ConnectorAlias::from_state(&state, CONN).unwrap();
        assert_eq!(alias, ConnectorAlias { arn: CONN.to_string(), id: "nc-0a1b2c3d".into() });
        assert!(vpc.matches(&s(&[id_arn]), Some(&alias)));
        assert!(vpc.matches(&s(&[&format!("{id_arn}:2")]), Some(&alias)));
        assert!(vpc.matches(&s(&["nc-0a1b2c3d"]), Some(&alias)), "the bare Id");
        assert!(!vpc.matches(&s(&["arn:aws:lambda:eu-central-1:999999999999:network-connector:nc-0a1b2c3d"]), Some(&alias)), "another account");
        state.connector_arn = Some("arn:aws:lambda:eu-central-1:123456789012:network-connector:other".into());
        assert!(ConnectorAlias::from_state(&state, CONN).is_none(), "the state is of another connector");
        state.connector_arn = Some(CONN.into());
        state.connector_id = Some("bad id".into());
        assert!(ConnectorAlias::from_state(&state, CONN).is_none());
        state.connector_id = None;
        assert!(ConnectorAlias::from_state(&state, CONN).is_none());
        for bad in ["INTERNET_EGRESS", "shell_ingress", "aws-network-connector", "ai-env-egress"] {
            state.connector_id = Some(bad.into());
            assert!(ConnectorAlias::from_state(&state, CONN).is_none(), "{bad}: a managed name or our own name is never an alias");
        }
    }

    #[test]
    fn rows_expect_by_egress_and_legacy_vpc_rows_fail_closed() {
        let internet = VmRow { egress: "internet".into(), ..VmRow::default() };
        assert_eq!(ExpectedEcho::for_row(&internet).unwrap().connectors(), [internet_egress_arn()]);
        let vpc = VmRow { egress: "vpc".into(), egress_connectors: s(&[CONN]), ..VmRow::default() };
        assert_eq!(ExpectedEcho::for_row(&vpc).unwrap().connectors(), [CONN]);
        let legacy = VmRow { egress: "vpc".into(), ..VmRow::default() };
        assert!(ExpectedEcho::for_row(&legacy).is_none());
        assert!(ExpectedEcho::for_row(&VmRow::default()).is_none(), "no egress recorded");
    }

    #[test]
    fn proxy_env_has_both_spellings() {
        let env = proxy_env(PROXY_IP, PROXY_PORT);
        let get = |k: &str| env.iter().find(|(n, _)| *n == k).map(|(_, v)| v.as_str());
        for k in ["https_proxy", "HTTPS_PROXY", "http_proxy", "HTTP_PROXY"] {
            assert_eq!(get(k), Some("http://10.42.0.10:3128"), "{k}");
        }
        assert_eq!(get("no_proxy"), Some(NO_PROXY));
        assert_eq!(get("NO_PROXY"), Some(NO_PROXY));
        let state = InfraState { proxy_private_ip: Some("10.42.0.11".into()), ..InfraState::default() };
        assert_eq!(effective_proxy_ip(None, None), (PROXY_IP, "the default"));
        assert_eq!(effective_proxy_ip(None, Some(&state)), ("10.42.0.11", "state/infra.toml"));
        assert_eq!(effective_proxy_ip(Some(" 192.168.1.5 "), Some(&state)), ("192.168.1.5", "[aws].proxy_private_ip"));
        let public = InfraState { proxy_private_ip: Some("8.8.8.8".into()), ..InfraState::default() };
        assert_eq!(effective_proxy_ip(Some("8.8.4.4"), Some(&public)), (PROXY_IP, "the default"), "never a public address");
    }

    /// S13 (I-T27): `no_proxy` is loopback, then both relays' addresses and their name (a VM
    /// reaches them directly, never through squid); `tls` is the relay's one
    /// secret parameter, fetched last, `access` (R-147) right before it.
    #[test]
    fn no_proxy_is_loopback_then_the_relays() {
        assert_eq!(NO_PROXY, format!("localhost,127.0.0.1,::1,{RELAY_IP},{PRIVATE_RELAY_IP},{RELAY_NAME}"));
        assert_eq!(RELAY_PARAMETERS.iter().filter(|p| **p == "tls").count(), 1);
        assert_eq!(RELAY_PARAMETERS.last(), Some(&"tls"));
        assert_eq!(RELAY_PARAMETERS[RELAY_PARAMETERS.len() - 3..], ["agent-revoked", "access", "tls"]);
        assert_eq!(relay_param_name("tls"), format!("{RELAY_PARAMETER_PREFIX}/tls"));
        assert_eq!(relay_param_name("peers"), "/ai-env/relay/peers");
        assert_eq!(relay_param_name("access"), "/ai-env/relay/access");
        assert_eq!(RELAY_PARAMETERS[4..6].iter().map(|p| relay_param_name(p)).collect::<Vec<_>>(), [ai_env_worker::agent_lists::AGENT_KEY, ai_env_worker::agent_lists::AGENT_REVOKED]);
    }

    #[test]
    fn hostnames() {
        for good in ["api.anthropic.com", "static.crates.io", "a.b", "xn--bcher-kva.example", "a-b.c1.io", &format!("{}.com", "a".repeat(63))] {
            assert!(is_valid_host(good), "{good}");
        }
        for bad in [
            "",
            "localhost",
            "1.2.3.4",
            "10.42.0.10",
            "0x7f.1",
            "example.123",
            "*.example.com",
            ".example.com",
            "example.com.",
            "example.com:443",
            "https://example.com",
            "example.com/x",
            "a_b.example.com",
            "-a.example.com",
            "a-.example.com",
            "Example.com",
            "a..b",
            "[::1]",
            &format!("{}.com", "a".repeat(64)),
            &format!("{}com", "a.".repeat(126)),
        ] {
            assert!(!is_valid_host(bad), "{bad}");
        }
        assert_eq!(normalize_host(" GitHub.COM. ").unwrap(), "github.com");
        assert!(normalize_host("bücher.example").unwrap_err().contains("punycode"));
        assert!(normalize_host("1.2.3.4").is_err());
        assert!(normalize_host("example.com..").is_err());
        assert!(normalize_host("example.com\u{a0}").is_err(), "no Unicode trimming");
        for good in ["ai-env", "a.b_c-1", &"x".repeat(64)] {
            assert!(is_valid_slug(good), "{good}");
        }
        for bad in ["", ".", "..", "a/b", "a b", "a,b", &"x".repeat(65)] {
            assert!(!is_valid_slug(bad), "{bad}");
        }
    }

    /// The hosts where a VM's own IMDS credentials would work (S7 D2): every
    /// AWS service domain, the MicroVM endpoints among them, and nothing that
    /// merely looks like one.
    #[test]
    fn aws_service_hosts_are_told_apart() {
        for aws in [
            "amazonaws.com",
            "lambda.eu-central-1.amazonaws.com",
            "sts.amazonaws.com",
            "s3.eu-central-1.amazonaws.com",
            "amazonaws.com.cn",
            "ec2.cn-north-1.amazonaws.com.cn",
            "api.aws",
            "on.aws",
            "lambda.eu-central-1.api.aws",
            &format!("{}{}", uuid::Uuid::now_v7(), crate::bridge::api::ENDPOINT_SUFFIX),
            " Lambda.EU-Central-1.AmazonAWS.com. ",
        ] {
            assert!(is_aws_service_host(aws), "{aws}");
        }
        for other in ["api.anthropic.com", "platform.claude.com", "index.crates.io", "github.com", "notamazonaws.com", "amazonaws.com.evil.test", "aws.amazon.com", "awsometrics.io", "my-aws.example.com", ""] {
            assert!(!is_aws_service_host(other), "{other}");
        }
        // The base allowlist the stack ships carries none.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/proxy/allow.txt");
        let base = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        for host in parse_hosts(&base).unwrap() {
            assert!(!is_aws_service_host(&host), "infra/proxy/allow.txt lists {host}");
        }
    }

    #[test]
    fn parameter_lines() {
        assert_eq!(parse_hosts("# base\napi.anthropic.com\n\n  static.crates.io  \n").unwrap(), s(&["api.anthropic.com", "static.crates.io"]));
        assert!(parse_hosts("api.anthropic.com\n1.2.3.4\n").unwrap_err().starts_with("line 2:"));
        // The same bytes the reload script refuses: a NUL, a non-ASCII space (no Unicode trimming).
        for bad in ["api.anthrop\0ic.com\n", "api.anthropic.com\u{a0}\n", "api.anthropic.com\u{85}\n", "\u{2003}api.anthropic.com\n"] {
            assert!(parse_hosts(bad).is_err(), "{bad:?}");
        }
        assert_eq!(parse_hosts(" api.anthropic.com\t\r\n").unwrap(), s(&["api.anthropic.com"]), "spaces, TABs and CRLF are trimmed");
        for bad in ["# caf\u{e9}\napi.anthropic.com\n", "api.anthropic.com\x0c\n", "api.anthropic.com\x0b\n", "#\0\n"] {
            assert!(parse_hosts(bad).unwrap_err().ends_with("a byte outside printable ASCII, TAB, CR and LF"), "{bad:?}: as the reload script, comments included");
            assert!(parse_extras(bad).is_err(), "{bad:?}");
        }
        let ex = parse_extras("github.com\tai-env,other\n# c\nobjects.githubusercontent.com\tai-env\n").unwrap();
        assert_eq!(ex.len(), 2);
        assert_eq!(ex[0].slugs.iter().cloned().collect::<Vec<_>>(), s(&["ai-env", "other"]));
        for bad in ["github.com\n", "github.com\t\n", "github.com\tbad/slug\n", "x\tai-env\n", "github.com\ta\ngithub.com\tb\n", "github.com\ta,,b\n"] {
            let e = parse_extras(bad).unwrap_err();
            assert!(e.starts_with("line ") && !e.contains("github") && !e.contains("slug\"") && !e.contains("bad/"), "no value in the error: {e}");
        }
        assert!(!parse_hosts("evil.example\n1.2.3.4\n").unwrap_err().contains("1.2.3.4"));
        let rendered = render_extras(&[
            Extra { host: "z.example".into(), slugs: ["b".to_string(), "a".to_string()].into() },
            Extra { host: "gone.example".into(), slugs: BTreeSet::new() },
            Extra { host: "a.example".into(), slugs: ["w".to_string()].into() },
        ]);
        assert_eq!(rendered, format!("{EXTRAS_HEADER}a.example\tw\nz.example\ta,b\n"));
        assert_eq!(parse_extras(&rendered).unwrap().len(), 2, "round trip");
        assert_eq!(render_extras(&[]), EXTRAS_HEADER, "never an empty value (SSM refuses one)");
        assert!(parse_extras(EXTRAS_HEADER).unwrap().is_empty());
        assert_eq!(render_hosts(&s(&["b.io", "a.io", "b.io"])), "a.io\nb.io\n");
        assert_eq!(render_suspended(&[]), SUSPENDED_HEADER);
        assert_eq!(parse_hosts(&render_suspended(&s(&["x.io"]))).unwrap(), s(&["x.io"]));
        // The same bytes `infra/egress.ts` creates the parameters with: removing the last entry restores them.
        let ts = std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/egress.ts")).unwrap();
        for header in [EXTRAS_HEADER, SUSPENDED_HEADER] {
            let literal = format!("\"{}\\n\"", header.trim_end_matches('\n'));
            assert!(ts.contains(&literal), "infra/egress.ts does not create a parameter with {literal}");
        }
        assert!(fits_parameter(&"x".repeat(PARAM_MAX_BYTES)));
        assert!(!fits_parameter(&"x".repeat(PARAM_MAX_BYTES + 1)));
    }

    /// What squid serves: the base list and the extras, less every suspended host — wherever it is listed.
    #[test]
    fn the_effective_allowlist_honours_suspended() {
        let set = |v: BTreeSet<String>| v.into_iter().collect::<Vec<_>>();
        let allow = s(&["api.anthropic.com", "static.crates.io"]);
        let extras = parse_extras("github.com\tai-env\nexample.org\tai-env,other\nstatic.crates.io\tai-env\n").unwrap();
        assert_eq!(set(effective_hosts(&allow, &extras, &BTreeSet::new())), ["api.anthropic.com", "example.org", "github.com", "static.crates.io"], "a host in both lists once");
        let suspended: BTreeSet<String> = ["github.com".to_string(), "static.crates.io".to_string(), "absent.example".to_string()].into();
        assert_eq!(set(effective_hosts(&allow, &extras, &suspended)), ["api.anthropic.com", "example.org"], "suspended wins over the base list and the extras");
        assert!(effective_hosts(&[], &[], &BTreeSet::new()).is_empty());
        assert_eq!(set(effective_hosts(&[], &extras, &["example.org".to_string()].into())), ["github.com", "static.crates.io"]);
    }

    #[test]
    fn squid_lines() {
        let l = parse_squid_line("aienv 1790000000.123     42 10.42.1.17 TCP_TUNNEL/200 3456 CONNECT api.anthropic.com:443").unwrap();
        assert_eq!(
            l,
            SquidLine {
                ts: "1790000000.123".into(),
                elapsed_ms: 42,
                client: "10.42.1.17".into(),
                code: "TCP_TUNNEL".into(),
                status: 200,
                bytes: 3456,
                method: "CONNECT".into(),
                host: "api.anthropic.com".into(),
                port: Some(443)
            }
        );
        let denied = parse_squid_line("2026-10-01T10:00:00.000Z i-0abc aienv 1790000000.001 0 10.42.1.17 TCP_DENIED/403 3900 CONNECT example.com:443").unwrap();
        assert_eq!((denied.code.as_str(), denied.status, denied.host.as_str()), ("TCP_DENIED", 403, "example.com"));
        let get = parse_squid_line("aienv 1790000000.001 0 10.42.1.17 TCP_DENIED/403 3900 GET example.com:8080").unwrap();
        assert_eq!((get.method.as_str(), get.port), ("GET", Some(8080)));
        let v6 = parse_squid_line("aienv 1.000 0 10.42.1.17 TCP_DENIED/403 0 CONNECT [2606:4700::1111]:443").unwrap();
        assert_eq!((v6.host.as_str(), v6.port), ("[2606:4700::1111]", Some(443)));
        let none = parse_squid_line("aienv 1.000 0 10.42.1.17 NONE_NONE/400 0 NONE -").unwrap();
        assert_eq!((none.host.as_str(), none.port), ("-", None));
        for bad in ["", "noise", "xaienv 1.0 0 a B/1 0 C d:1", "aienv 1.0 0 a TCP_TUNNEL 0 CONNECT h:443", "aienv 1.0 x a T/200 0 CONNECT h:443", "aienv 1.0 0 a T/200 0 CONNECT h:443 extra"] {
            assert!(parse_squid_line(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn golden_hashes_and_the_status_line() {
        for (value, first8) in GOLDEN {
            let sha = value_sha256(value);
            assert_eq!((sha.len(), &sha[..8]), (64, first8), "{value:?}");
        }
        let st = parse_reload_status("squid=active allowed=4 extras=1 suspended=0 sha256_squid.conf=ab sha256_allow=cd sha256_extras=ef sha256_suspended=01 parse=ok").unwrap();
        assert_eq!(st["squid"], "active");
        assert_eq!(st["sha256_squid.conf"], "ab");
        assert_eq!(st.len(), 9);
        for bad in ["", "squid", "a=1 a=2", "Bad=1", "=x"] {
            assert!(parse_reload_status(bad).is_err(), "{bad:?}");
        }
    }

    fn facts() -> ConnectorFacts {
        ConnectorFacts { id: "nc-1".into(), version: "1".into(), network_protocol: "IPv4".into(), subnet_ids: s(&["subnet-0aaa1111bbbb2222c"]), security_group_ids: s(&["sg-0ddd3333eeee4444f"]) }
    }

    fn rec(version: &str, connector: &str) -> VerifiedRecord {
        VerifiedRecord {
            image_arn: crate::bridge::api::FAKE_IMAGE_ARN.into(),
            image_version: version.into(),
            connector: connector.into(),
            vm_id: "microvm-1".into(),
            at: "2026-10-01T10:00:00Z".into(),
            dns: DNS_NONE.into(),
            dns_rule: DNS_RULE,
            egress_rule: EGRESS_RULE,
            relays: s(&[RELAY_IP]),
            connector_facts: facts(),
            image_created_at: Some(1_790_000_000),
            ..VerifiedRecord::default()
        }
    }

    #[test]
    fn connector_facts_from_the_golden_answer() {
        let doc: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/egress/lambda-core.get-network-connector.json")).unwrap()).unwrap();
        let f = ConnectorFacts::from_get(&doc).unwrap();
        assert_eq!(f, ConnectorFacts { id: "nc-0a1b2c3d4e5f60718".into(), version: "1".into(), network_protocol: "IPv4".into(), subnet_ids: s(&["subnet-0aaa1111bbbb2222c"]), security_group_ids: s(&["sg-0ddd3333eeee4444f"]) });
        assert!(f.complete());
        let mut broken = doc.clone();
        broken["Configuration"]["VpcEgressConfiguration"]["SubnetIds"] = serde_json::json!([]);
        assert!(ConnectorFacts::from_get(&broken).is_none(), "no subnet");
        let mut no_id = doc.clone();
        no_id["Id"] = serde_json::json!("");
        assert!(ConnectorFacts::from_get(&no_id).is_none());
        for (k, v) in [("NetworkProtocol", serde_json::json!("")), ("NetworkProtocol", serde_json::json!(4)), ("NetworkProtocol", serde_json::Value::Null)] {
            let mut bad = doc.clone();
            bad["Configuration"]["VpcEgressConfiguration"][k] = v.clone();
            assert!(ConnectorFacts::from_get(&bad).is_none(), "{k}={v}");
        }
        let mut text_version = doc.clone();
        text_version["Version"] = serde_json::json!("7");
        assert_eq!(ConnectorFacts::from_get(&text_version).unwrap().version, "7");
        let mut odd_version = doc.clone();
        odd_version["Version"] = serde_json::json!({"n": 1});
        assert!(ConnectorFacts::from_get(&odd_version).is_none(), "a Version that is neither a number nor text");
        // Only an ACTIVE connector whose last update (if any) succeeded: the configuration answered is the one in force.
        for (k, v) in [("State", serde_json::json!("PENDING")), ("State", serde_json::json!("FAILED")), ("State", serde_json::Value::Null), ("LastUpdateStatus", serde_json::json!("InProgress")), ("LastUpdateStatus", serde_json::json!("Failed"))] {
            let mut not_in_force = doc.clone();
            not_in_force[k] = v.clone();
            assert!(ConnectorFacts::from_get(&not_in_force).is_none(), "{k}={v}");
        }
        let mut no_update = doc.clone();
        no_update.as_object_mut().unwrap().remove("LastUpdateStatus");
        assert!(ConnectorFacts::from_get(&no_update).is_some(), "no update yet");
        // As measured live (1 Oct 2026): no Version at all, the ARN in the Id form; a null one reads the same.
        let mut live = doc;
        live.as_object_mut().unwrap().remove("Version");
        live["Arn"] = serde_json::json!("arn:aws:lambda:eu-central-1:123456789012:network-connector:nc-0a1b2c3d4e5f60718");
        let f = ConnectorFacts::from_get(&live).unwrap();
        assert_eq!((f.version.as_str(), f.network_protocol.as_str(), f.complete()), ("", "IPv4", true));
        live["Version"] = serde_json::Value::Null;
        assert_eq!(ConnectorFacts::from_get(&live).unwrap(), f);
    }

    #[test]
    fn verified_records_round_trip_and_key_on_image_version_and_connector() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_root_and_env(dir.path().join("bridge"), None);
        assert_eq!(EgressVerified::load(&paths).unwrap(), EgressVerified::default());
        let mut v = EgressVerified::default();
        assert!(v.record(rec("2.0", &format!("{CONN}:1")), 100));
        assert!(v.record(rec("2.0", CONN), 100));
        assert_eq!(v.records.len(), 1, "the same key replaces");
        v.save(&paths).unwrap();
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(paths.egress_verified()).unwrap().permissions().mode() & 0o777, 0o600);
        let back = EgressVerified::load(&paths).unwrap();
        assert_eq!(back, v);
        assert!(back.find(crate::bridge::api::FAKE_IMAGE_ARN, "2.0", &format!("{CONN}:4")).is_some());
        assert!(back.find(crate::bridge::api::FAKE_IMAGE_ARN, "3.0", CONN).is_none(), "a new image version needs a new check");
        assert!(back.find(crate::bridge::api::FAKE_IMAGE_ARN, "2.0", "arn:aws:lambda:eu-central-1:123456789012:network-connector:other").is_none());
        std::fs::write(paths.egress_verified(), "records = 3").unwrap();
        assert!(EgressVerified::load(&paths).is_err());
        let mut v = EgressVerified::default();
        v.record(rec("2.0", CONN), 100);
        v.record(rec("3.0", &format!("{CONN}:2")), 100);
        v.record(rec("3.0", "arn:aws:lambda:eu-central-1:123456789012:network-connector:other"), 100);
        assert_eq!(v.revoke_connector(&format!("{CONN}:9"), 200), 2, "every image of the connector");
        assert_eq!(v.records.len(), 1);
        assert_eq!(v.revoke_connector(CONN, 150), 0);
        assert_eq!(v.revocations[CONN], 200, "the latest revocation is kept");
        assert!(!v.record(rec("2.0", CONN), 199), "a check that started before the revocation records nothing");
        assert!(!v.record(rec("2.0", CONN), 200));
        assert!(v.record(rec("2.0", CONN), 201));
    }

    #[test]
    fn locked_updates_never_undo_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_root_and_env(dir.path().join("bridge"), None);
        EgressVerified::update(&paths, |v| v.record(rec("1.0", CONN), 100)).unwrap();
        std::thread::scope(|sc| {
            for i in 0..8u64 {
                let paths = &paths;
                sc.spawn(move || {
                    EgressVerified::update(paths, |v| {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        v.record(rec(&format!("{}.0", i + 2), CONN), 100)
                    })
                    .unwrap();
                });
            }
        });
        assert_eq!(EgressVerified::load(&paths).unwrap().records.len(), 9, "every writer's record survives");
        assert_eq!(EgressVerified::update(&paths, |v| v.revoke_connector(CONN, 300)).unwrap(), 9);
        assert!(EgressVerified::load(&paths).unwrap().records.is_empty());
    }

    fn ip(s: &str) -> std::net::IpAddr {
        s.parse().unwrap()
    }

    /// A newest dns-path verdict as [`newest_dns_path`] reads it.
    fn at(v: &str) -> Result<Option<String>, String> {
        Ok(Some(v.to_string()))
    }

    #[test]
    fn dns_verdicts() {
        let pin = [ip("fd00:ec2::253")];
        // no-dns needs no acceptance; the pinned resolver in any spelling IpAddr reads, a duplicate included.
        for v in ["no-dns", "platform-dns:fd00:ec2::253", "platform-dns:fd00:0ec2::0253", "platform-dns:FD00:EC2::253", "platform-dns:fd00:ec2::253,fd00:ec2::253"] {
            assert!(dns_verdict_ok(v, &pin), "{v}");
        }
        assert!(dns_verdict_ok("no-dns", &[]));
        for v in [
            // Another platform address than the one tested (the old "any platform address").
            "platform-dns:169.254.169.253",
            // Every entry must be accepted, not any.
            "platform-dns:fd00:ec2::253,10.42.1.2",
            "platform-dns:10.42.1.2,fd00:ec2::253",
            // The never-accepted classes (a `starts_with("platform-dns")` would take the first two).
            "platform-dns-answered:fd00:ec2::253",
            "platform-dns-resolves:fd00:ec2::253",
            "open-dns:fd00:ec2::253",
            "open-dns:1.1.1.1",
            // Malformed lists.
            "platform-dns:",
            "platform-dns:fd00:ec2::253,",
            "platform-dns:,fd00:ec2::253",
            "platform-dns: fd00:ec2::253",
            "platform-dns:fd00:ec2::253%eth0",
            "platform-dns:[fd00:ec2::253]",
            "platform-dns:fd00:ec2::253 ",
            "unknown (no DNS server was asked)",
            "",
        ] {
            assert!(!dns_verdict_ok(v, &pin), "{v}");
        }
        assert!(!dns_verdict_ok("platform-dns:fd00:ec2::253", &[]), "an empty pin accepts no platform resolver");
        // A public address can never pass, even forced into the accepted list: the platform check stays inside.
        assert!(!dns_verdict_ok("platform-dns:8.8.8.8", &[ip("8.8.8.8")]));
        assert!(!dns_verdict_ok("platform-dns:8.8.8.8,fd00:ec2::253", &[ip("8.8.8.8"), ip("fd00:ec2::253")]));
        let two = [ip("169.254.169.253"), ip("fd00:ec2::253")];
        assert!(dns_verdict_ok("platform-dns:fd00:ec2::253,169.254.169.253", &two) && dns_verdict_ok("platform-dns:169.254.169.253", &two));
        // Through the configuration: `true` accepts nothing, the pin its resolver.
        let cfg = |v: &str| BridgeConfig::parse(&format!("[egress]\naccept_platform_dns = {v}\n")).unwrap().egress;
        assert!(!dns_accepted("platform-dns:fd00:ec2::253", &cfg("true")) && dns_accepted("no-dns", &cfg("true")));
        assert!(dns_accepted("platform-dns:fd00:ec2::253", &cfg("\"fd00:ec2::253\"")));
        assert!(!dns_accepted("platform-dns:fd00:ec2::253", &cfg("[\"fd00:ec2::253\", \"8.8.8.8\"]")), "an invalid list accepts nothing");
        assert_eq!(acceptance_line("platform-dns:fd00:ec2::253", &cfg("\"fd00:ec2::253\"")), "the credential gate accepts platform-dns:fd00:ec2::253 ([egress].accept_platform_dns accepts only fd00:ec2::253)");
        assert_eq!(acceptance_line("platform-dns:fd00:ec2::253", &EgressCfg::default()), "the credential gate does NOT accept platform-dns:fd00:ec2::253 ([egress].accept_platform_dns accepts no platform resolver (only no-dns passes))");
        // The newest dns-path row: none without a file, else the newest row of that probe.
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::from_root_and_env(dir.path().to_path_buf(), None);
        assert_eq!(newest_dns_path(&paths), Ok(None), "no file");
        std::fs::create_dir_all(paths.probes().parent().unwrap()).unwrap();
        let row = |probe: &str, v: &str| format!("{{\"probe\":\"{probe}\",\"stage\":\"S5\",\"ext\":null,\"sdk\":null,\"verdict\":\"{v}\",\"expected\":\"no-dns\",\"ts\":\"2026-10-01T10:00:00Z\"}}\n");
        std::fs::write(paths.probes(), row("connector-pending", "accepted")).unwrap();
        assert_eq!(newest_dns_path(&paths), Ok(None), "no row of that probe");
        std::fs::write(paths.probes(), format!("{}{}{}", row("dns-path", "platform-dns:10.42.1.2"), row("dns-path", "no-dns"), row("connector-pending", "accepted"))).unwrap();
        assert_eq!(newest_dns_path(&paths), at("no-dns"), "the newest row of the probe decides");
        std::fs::write(paths.probes(), format!("{}{}", row("dns-path", "no-dns"), row("dns-path", "platform-dns:fd00:ec2::253"))).unwrap();
        assert_eq!(newest_dns_path(&paths), at("platform-dns:fd00:ec2::253"));
        assert_eq!(newest_dns_path_row(&paths), Ok(Some(("platform-dns:fd00:ec2::253".to_string(), "2026-10-01T10:00:00Z".to_string()))), "with when it was recorded");
        // A row the transcript knob wrote (debug builds: a file stood in for the VM's shell) never decides: the newest
        // live row does, and with none there is none.
        let knob = |v: &str, note: &str| row("dns-path", v).replace(",\"ts\"", &format!(",\"note\":\"{note}\",\"ts\""));
        let knob_note = format!("resolves=no; asked d5eed5eed5eed5eed.example.com A, and example.com A of each server that replied (microvm-1); {}", check::FAKE_SHELL_NOTE);
        std::fs::write(paths.probes(), format!("{}{}", row("dns-path", "open-dns:1.1.1.1"), knob("platform-dns:fd00:ec2::253", &knob_note))).unwrap();
        assert_eq!(newest_dns_path(&paths), at("open-dns:1.1.1.1"), "the knob's row is skipped");
        std::fs::write(paths.probes(), knob("platform-dns:fd00:ec2::253", &knob_note)).unwrap();
        assert_eq!(newest_dns_path(&paths), Ok(None), "only a knob row: none");
        std::fs::write(paths.probes(), knob("platform-dns:fd00:ec2::253", "resolves=no; asked d5eed5eed5eed5eed.example.com A (microvm-1)")).unwrap();
        assert_eq!(newest_dns_path(&paths), at("platform-dns:fd00:ec2::253"), "a live row's note decides nothing");
        // An unreadable file is said as such, never as no row.
        std::fs::remove_file(paths.probes()).unwrap();
        std::fs::create_dir(paths.probes()).unwrap();
        let e = newest_dns_path(&paths).unwrap_err();
        assert!(e.starts_with(&paths.probes().display().to_string()), "{e}");
        // The line to write instead of `true`: the resolvers of the newest platform-dns verdict, nothing else.
        assert_eq!(pin_suggestion(Some("platform-dns:fd00:ec2::253")), "accept_platform_dns = \"fd00:ec2::253\"");
        assert_eq!(pin_suggestion(Some("platform-dns:169.254.169.253,fd00:0ec2::0253,169.254.169.253")), "accept_platform_dns = [\"169.254.169.253\", \"fd00:ec2::253\"]");
        assert_eq!(pin_suggestion(Some("no-dns")), "remove the line");
        for other in [None, Some("platform-dns-answered:fd00:ec2::253"), Some("platform-dns-resolves:10.42.1.2"), Some("open-dns:1.1.1.1"), Some("platform-dns:8.8.8.8"), Some("platform-dns:"), Some("platform-dns:fd00:ec2::253,")] {
            assert_eq!(pin_suggestion(other), "accept_platform_dns = \"<the resolver you tested>\"", "{other:?}");
        }
    }

    /// The time the fixtures' recorded check carries (1_790_848_800), and a `now` one day after it.
    const REC_AT: &str = "2026-10-01T10:00:00Z";
    const NOW: u64 = 1_790_848_800 + 24 * 60 * 60;

    fn vpc_row() -> VmRow {
        VmRow {
            id: "microvm-1".into(),
            egress: "vpc".into(),
            egress_connectors: s(&[CONN]),
            egress_gate: Some(GATE_PASSED.to_string()),
            image_arn: crate::bridge::api::FAKE_IMAGE_ARN.into(),
            image_version: "2.0".into(),
            ..VmRow::default()
        }
    }

    fn http_ingress() -> Vec<String> {
        vec![crate::bridge::api::managed_connector_arn("HTTP_INGRESS")]
    }

    /// The live reads of a VM that passes, built around `row`.
    fn live_of<'a>(echo: &'a [String], ingress: &'a [String], facts: &'a ConnectorFacts, row: &'a VmRow) -> LiveEcho<'a> {
        LiveEcho { connectors: echo, ingress, image: (&row.image_arn, &row.image_version), alias: None, connector: Some(facts), image_created_at: Some(1_790_000_000) }
    }

    /// The gate's two halves on a stack with the old relay alone: every condition but the relays' own.
    fn credential_precheck(cfg: &BridgeConfig, row: &VmRow, verified: &EgressVerified, dns_path: &Result<Option<String>, String>, now: u64) -> Result<(), GateRefusal> {
        super::credential_precheck(cfg, row, verified, dns_path, &relays_to_ask(None), now)
    }

    fn credential_gate(cfg: &BridgeConfig, row: &VmRow, live: &LiveEcho<'_>, verified: &EgressVerified, dns_path: &Result<Option<String>, String>, now: u64) -> Result<GatePass, GateRefusal> {
        super::credential_gate(cfg, row, live, verified, dns_path, &relays_to_ask(None), now)
    }

    /// Which relays a pass must name, by the state's word; then one record on its way through the stack's stages: a pass
    /// from before the private relay's server stops counting the day that exists, one that asked both stands through the
    /// VMs' move, the closing and the old one's end. An unknown word or a missing address refuses; it never passes.
    #[test]
    fn a_pass_counts_only_for_the_relays_it_asked() {
        use crate::bridge::infra::relays;
        let private = if VMS_HAVE_IPV6 { relays::ADDRESS } else { PRIVATE_RELAY_IP };
        let asks = |e: Entrances| relays_to_ask(Some(&relays::state(e))).unwrap();
        assert_eq!(relays_to_ask(None).unwrap(), [RELAY_IP]);
        assert_eq!(asks(Entrances::Public), [RELAY_IP]);
        for e in [Entrances::Both, Entrances::Moved, Entrances::Private] {
            assert_eq!(asks(e), [RELAY_IP, private], "{e:?}");
        }
        assert_eq!(asks(Entrances::Done), [private]);

        let cfg = BridgeConfig::parse(&format!("[aws]\negress_connector_arn = \"{CONN}:1\"\n")).unwrap();
        let row = vpc_row();
        let (echo, ingress, facts) = (s(&[CONN]), http_ingress(), facts());
        let live = live_of(&echo, &ingress, &facts, &row);
        for (asked, stands) in [(vec![RELAY_IP], &[Entrances::Public][..]), (vec![RELAY_IP, private], &Entrances::ALL[..]), (vec![private], &[Entrances::Done][..]), (vec![], &[][..])] {
            let mut verified = EgressVerified::default();
            verified.record(VerifiedRecord { at: REC_AT.into(), relays: s(&asked), ..rec("2.0", CONN) }, 100);
            for e in Entrances::ALL {
                let state = relays::state(e);
                let now = relays_to_ask(Some(&state));
                let pre = super::credential_precheck(&cfg, &row, &verified, &at(DNS_NONE), &now, NOW);
                let gate = super::credential_gate(&cfg, &row, &live, &verified, &at(DNS_NONE), &now, NOW);
                let local = local_pass(&row.image_arn, "2.0", CONN, Some(&state), &verified);
                if stands.contains(&e) {
                    assert!(pre.is_ok() && gate.is_ok() && local.is_ok(), "{asked:?}, {e:?}: {pre:?}");
                } else {
                    let (pre, gate, local) = (pre.unwrap_err(), gate.unwrap_err(), local.unwrap_err());
                    assert!(pre.condition == "relays" && gate.condition == "relays" && pre.why.ends_with("which the stack has now: run `ai-env egress check`"), "{asked:?}, {e:?}: {pre:?}");
                    assert!(local.contains("did not ask the relay at "), "{asked:?}, {e:?}: {local}");
                }
            }
        }
        let mut verified = EgressVerified::default();
        verified.record(VerifiedRecord { at: REC_AT.into(), relays: s(&[RELAY_IP, private]), ..rec("2.0", CONN) }, 100);
        let unknown = InfraState { relay_entrances: Some("sealed".into()), ..relays::state(Entrances::Done) };
        let r = super::credential_precheck(&cfg, &row, &verified, &at(DNS_NONE), &relays_to_ask(Some(&unknown)), NOW).unwrap_err();
        assert!(r.condition == "relays_unknown" && r.why.contains("\"sealed\""), "{r:?}");
        assert!(local_pass(&row.image_arn, "2.0", CONN, Some(&unknown), &verified).unwrap_err().contains("\"sealed\""));
        for bad in [None, Some("fe80::20"), Some("10.42.2.20")] {
            let state = InfraState { relay_address: bad.map(str::to_string), ..relays::state(Entrances::Done) };
            assert_eq!(private_relay(Some(&state)).unwrap_err(), "state/infra.toml has no address of the private relay (relay_address): make infra-status WRITE=1", "{bad:?}");
        }
        // The file, read with the gate.
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::from_root_and_env(d.path().join("b"), None);
        std::fs::create_dir_all(paths.infra_state().parent().unwrap()).unwrap();
        assert_eq!(relays_now(&paths).unwrap(), [RELAY_IP], "no file");
        std::fs::write(paths.infra_state(), relays::state(Entrances::Moved).render().unwrap()).unwrap();
        assert_eq!(relays_now(&paths).unwrap(), [RELAY_IP, private]);
        std::fs::write(paths.infra_state(), "relay_entrances = [").unwrap();
        assert!(relays_now(&paths).is_err());
        // A record written before the field reads as one that asked none.
        let old: VerifiedRecord = toml::from_str("image_arn = \"x\"\negress_rule = 2\n").unwrap();
        assert!(old.relays.is_empty());
    }

    /// The VPC's block as the stack divides it: the VMs' network, the relay's and the relay's address, and what no /56 of
    /// Amazon's is.
    #[test]
    fn the_ipv6_plan_is_the_stacks() {
        let ip = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        assert_eq!(Ipv6Plan::of("2001:db8:1234:1a00::/56"), Some(Ipv6Plan { vms: ip("2001:db8:1234:1a01::"), relay: ip("2001:db8:1234:1a02::"), address: ip("2001:db8:1234:1a02::20") }));
        assert_eq!(Ipv6Plan::of("2001:db8::/56").map(|p| p.address), Some(ip("2001:db8:0:2::20")));
        for bad in ["", "2001:db8:1234:1a00::", "2001:db8:1234:1a00::/64", "2001:db8:1234:1a00::/48", "2001:db8:1234:1a01::/56", "2001:db8:1234:1a00::1/56", "fd00:1234:5678::/56", "fe80::/56", "10.42.0.0/16", "x/56"] {
            assert_eq!(Ipv6Plan::of(bad), None, "{bad}");
        }
        assert!(is_global_ipv6(ip("2000::1")) && is_global_ipv6(ip("3fff::1")) && !is_global_ipv6(ip("4000::1")) && !is_global_ipv6(ip("::1")) && !is_global_ipv6(ip("fd00::1")));
        let block = ip("2001:db8:1234:1a00::");
        assert!(in_ipv6_network(ip("2001:db8:1234:1aff::1"), block, 56) && !in_ipv6_network(ip("2001:db8:1234:1b00::1"), block, 56) && !in_ipv6_network(ip("2001:db8:1234:1900::1"), block, 56));
        assert!(in_ipv6_network(ip("::1"), block, 0) && in_ipv6_network(block, block, 128) && !in_ipv6_network(ip("2001:db8:1234:1a00::1"), block, 128));
    }

    /// Both halves of the gate, and the conditions each refuses by (S7).
    #[test]
    fn the_credential_gate_needs_every_condition() {
        let cfg = BridgeConfig::parse(&format!("[aws]\negress_connector_arn = \"{CONN}:1\"\n")).unwrap();
        let row = vpc_row();
        let mut verified = EgressVerified::default();
        verified.record(VerifiedRecord { at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        let (echo, ingress, now) = (s(&[CONN]), http_ingress(), facts());
        let live = live_of(&echo, &ingress, &now, &row);
        // The green path: the precheck passes with no AWS call, and the gate mints a pass for this VM.
        credential_precheck(&cfg, &row, &verified, &at(DNS_NONE), NOW).unwrap();
        let pass = credential_gate(&cfg, &row, &live, &verified, &at(DNS_NONE), NOW).unwrap();
        assert_eq!((pass.vm_id(), pass.image_version(), pass.connector(), pass.at_unix()), ("microvm-1", "2.0", CONN, NOW));
        // A pass stands for its own VM, briefly.
        pass.check("microvm-1", NOW).unwrap();
        pass.check("microvm-1", NOW + GATE_PASS_MAX_AGE_S).unwrap();
        assert_eq!(pass.check("microvm-2", NOW).unwrap_err().condition, "pass_vm");
        assert_eq!(pass.check("microvm-1", NOW + GATE_PASS_MAX_AGE_S + 1).unwrap_err().condition, "pass_age");
        assert_eq!(pass.check("microvm-1", NOW - 1).unwrap_err().condition, "pass_age", "a clock that went backwards is not freshness");

        let pre = |c: &BridgeConfig, r: &VmRow, v: &EgressVerified, d: &Result<Option<String>, String>, n: u64| credential_precheck(c, r, v, d, n).unwrap_err();
        let gate = |c: &BridgeConfig, r: &VmRow, l: &LiveEcho<'_>, v: &EgressVerified, d: &Result<Option<String>, String>| credential_gate(c, r, l, v, d, NOW).unwrap_err();

        // ---- what the precheck alone refuses: no AWS call, so no Touch ID is spent ----
        assert_eq!(pre(&BridgeConfig::default(), &row, &verified, &at(DNS_NONE), NOW).condition, "connector_unset");
        let bad_cfg = BridgeConfig::parse("[aws]\negress_connector_arn = \"arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS\"\n").unwrap();
        assert_eq!(pre(&bad_cfg, &row, &verified, &at(DNS_NONE), NOW).condition, "connector_arn");
        let internet = VmRow { egress: "internet".into(), ..row.clone() };
        let r = pre(&cfg, &internet, &verified, &at(DNS_NONE), NOW);
        assert!(r.condition == "egress_row" && r.why.contains("never enter a VM with internet egress"), "{r:?}");
        for gate_state in [None, Some(crate::bridge::vm::registry::GATE_PENDING), Some(crate::bridge::vm::registry::GATE_MISMATCH)] {
            let ungated = VmRow { egress_gate: gate_state.map(str::to_string), ..row.clone() };
            assert_eq!(pre(&cfg, &ungated, &verified, &at(DNS_NONE), NOW).condition, "egress_gate_row", "{gate_state:?}");
        }
        // A --shell VM, never: the runtime key alone mints a shell token for one (S7, F4).
        let shell = VmRow { shell: true, ..row.clone() };
        let r = pre(&cfg, &shell, &verified, &at(DNS_NONE), NOW);
        assert!(r.condition == "shell_row" && r.why.contains("--shell") && r.why.contains("second factor"), "{r:?}");
        assert_eq!(pre(&cfg, &row, &EgressVerified::default(), &at(DNS_NONE), NOW).condition, "no_record");
        let newer = VmRow { image_version: "3.0".into(), ..row.clone() };
        assert_eq!(pre(&cfg, &newer, &verified, &at(DNS_NONE), NOW).condition, "no_record", "a record is per image version");
        // The record's age (S7 D7): at the bound it still passes, past it never.
        let rec_at = crate::wire::time::parse_rfc3339_utc(REC_AT).unwrap();
        credential_precheck(&cfg, &row, &verified, &at(DNS_NONE), rec_at + MAX_RECORD_AGE_S).unwrap();
        assert_eq!(rec_at + 24 * 60 * 60, NOW, "the fixture's now is one day after its record");
        let old = pre(&cfg, &row, &verified, &at(DNS_NONE), rec_at + MAX_RECORD_AGE_S + 1);
        assert!(old.condition == "record_age" && old.why.contains(&format!("was recorded {REC_AT}, more than 7 days ago")), "{old:?}");
        // A record dated after now (a clock that went back) is taken as fresh, by design.
        credential_precheck(&cfg, &row, &verified, &at(DNS_NONE), rec_at - 60).unwrap();
        let mut undated = EgressVerified::default();
        undated.record(VerifiedRecord { at: "whenever".into(), ..rec("2.0", CONN) }, 100);
        assert_eq!(pre(&cfg, &row, &undated, &at(DNS_NONE), NOW).condition, "record_time");
        // DNS, in the record and in the newest dns-path row.
        let mut old_rule = EgressVerified::default();
        old_rule.record(VerifiedRecord { dns_rule: 0, at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        assert_eq!(pre(&cfg, &row, &old_rule, &at(DNS_NONE), NOW).condition, "dns_rule");
        // S9: a pass from before the transcript store's cases (a record without the field reads as rule 0) never
        // counts, whatever its DNS; S13 (I-T26): nor does one of S9's rule 1, before the relay's cases, nor one of rule 2,
        // before the private relay's; the current rule's does.
        assert_eq!(EGRESS_RULE, 3);
        let mut pre_s9 = EgressVerified::default();
        pre_s9.record(VerifiedRecord { egress_rule: 0, at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        let r = pre(&cfg, &row, &pre_s9, &at(DNS_NONE), NOW);
        assert!(r.condition == "egress_rule" && r.why.contains("(0, now 3)") && r.why.contains("transcript store") && r.why.contains("run `ai-env egress check`"), "{r:?}");
        assert_eq!(gate(&cfg, &row, &live, &pre_s9, &at(DNS_NONE)).condition, "egress_rule", "the gate's too");
        let mut pre_s13 = EgressVerified::default();
        pre_s13.record(VerifiedRecord { egress_rule: 1, at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        let r = pre(&cfg, &row, &pre_s13, &at(DNS_NONE), NOW);
        assert!(r.condition == "egress_rule" && r.why.contains("(1, now 3)") && r.why.contains("10.42.0.20:7443") && !r.why.contains("transcript store"), "{r:?}");
        assert_eq!(gate(&cfg, &row, &live, &pre_s13, &at(DNS_NONE)).condition, "egress_rule", "a rule-1 pass is refused by the gate too");
        let mut one_relay = EgressVerified::default();
        one_relay.record(VerifiedRecord { egress_rule: 2, at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        let r = pre(&cfg, &row, &one_relay, &at(DNS_NONE), NOW);
        assert!(r.condition == "egress_rule" && r.why.contains("(2, now 3): before the private relay's cases: run `ai-env egress check`"), "{r:?}");
        assert_eq!(rec("2.0", CONN).egress_rule, EGRESS_RULE);
        credential_precheck(&cfg, &row, &verified, &at(DNS_NONE), NOW).unwrap();
        let mut leaky = EgressVerified::default();
        leaky.record(VerifiedRecord { dns: "platform-dns:9.9.9.9".into(), at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        let r = pre(&cfg, &row, &leaky, &at(DNS_NONE), NOW);
        assert!(r.condition == "dns_record" && r.why.contains("saw DNS"), "{r:?}");
        assert_eq!(pre(&cfg, &row, &verified, &Ok(None), NOW).condition, "dns_path_missing");
        let unreadable = pre(&cfg, &row, &verified, &Err("lab/probes.jsonl: Permission denied (os error 13)".into()), NOW);
        assert!(unreadable.condition == "dns_path_unreadable" && !unreadable.why.contains("is recorded"), "{unreadable:?}");
        let fd00 = "platform-dns:fd00:ec2::253";
        assert_eq!(pre(&cfg, &row, &verified, &at(fd00), NOW).condition, "dns_path");
        // Every precheck refusal is also the gate's: it runs the precheck first.
        assert_eq!(gate(&cfg, &shell, &live, &verified, &at(DNS_NONE)).condition, "shell_row");
        assert_eq!(gate(&cfg, &internet, &live, &verified, &at(DNS_NONE)).condition, "egress_row");

        // ---- what only the live read decides ----
        let other_image = s(&["arn:aws:lambda:eu-central-1:123456789012:microvm-image:other"]);
        assert_eq!(gate(&cfg, &row, &LiveEcho { image: (&other_image[0], "2.0"), ..live }, &verified, &at(DNS_NONE)).condition, "image_live");
        assert_eq!(gate(&cfg, &row, &LiveEcho { image: (&row.image_arn, "3.0"), ..live }, &verified, &at(DNS_NONE)).condition, "image_live");
        let open = [internet_egress_arn()];
        assert_eq!(gate(&cfg, &row, &LiveEcho { connectors: &open, ..live }, &verified, &at(DNS_NONE)).condition, "egress_echo");
        let both = [internet_egress_arn(), CONN.to_string()];
        assert_eq!(gate(&cfg, &row, &LiveEcho { connectors: &both, ..live }, &verified, &at(DNS_NONE)).condition, "egress_echo");
        let r = gate(&cfg, &row, &LiveEcho { connectors: &[], ..live }, &verified, &at(DNS_NONE));
        assert!(r.condition == "egress_echo" && r.why.contains("echoes egress nothing"), "{r:?}");
        // The ingress echo: exactly HTTP_INGRESS, whatever the row said.
        let shell_ingress = vec![crate::bridge::api::managed_connector_arn("HTTP_INGRESS"), crate::bridge::api::managed_connector_arn("SHELL_INGRESS")];
        let only_shell = vec![crate::bridge::api::managed_connector_arn("SHELL_INGRESS")];
        for (what, echoed) in [("both", &shell_ingress), ("shell only", &only_shell), ("none", &vec![])] {
            let r = gate(&cfg, &row, &LiveEcho { ingress: echoed, ..live }, &verified, &at(DNS_NONE));
            assert!(r.condition == "ingress_echo", "{what}: {r:?}");
        }
        // Bound to the connector's live facts: a recreated connector, an update, dual stack, another subnet or group.
        for changed in [
            ConnectorFacts { id: "nc-2".into(), ..facts() },
            ConnectorFacts { version: "2".into(), ..facts() },
            ConnectorFacts { version: String::new(), ..facts() },
            ConnectorFacts { network_protocol: "DualStack".into(), ..facts() },
            ConnectorFacts { subnet_ids: s(&["subnet-0bbb"]), ..facts() },
            ConnectorFacts { security_group_ids: s(&["sg-0bbb", "sg-0ddd3333eeee4444f"]), ..facts() },
            ConnectorFacts::default(),
        ] {
            assert_eq!(gate(&cfg, &row, &LiveEcho { connector: Some(&changed), ..live }, &verified, &at(DNS_NONE)).condition, "facts", "{changed:?}");
        }
        assert_eq!(gate(&cfg, &row, &LiveEcho { connector: None, ..live }, &verified, &at(DNS_NONE)).condition, "facts_unread");
        let mut unbound = EgressVerified::default();
        unbound.record(VerifiedRecord { connector_facts: ConnectorFacts::default(), at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        assert_eq!(gate(&cfg, &row, &live, &unbound, &at(DNS_NONE)).condition, "facts", "a record without facts binds nothing");
        // Bound to the image build: a rebuilt version of the same number, or an unknown created_at.
        assert_eq!(gate(&cfg, &row, &LiveEcho { image_created_at: Some(1_790_000_001), ..live }, &verified, &at(DNS_NONE)).condition, "build");
        assert_eq!(gate(&cfg, &row, &LiveEcho { image_created_at: None, ..live }, &verified, &at(DNS_NONE)).condition, "build");
        let mut no_build = EgressVerified::default();
        no_build.record(VerifiedRecord { image_created_at: None, at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        assert_eq!(gate(&cfg, &row, &LiveEcho { image_created_at: None, ..live }, &no_build, &at(DNS_NONE)).condition, "build");
        // The Id form counts only through a matching alias.
        let id_echo = s(&["arn:aws:lambda:eu-central-1:123456789012:network-connector:nc-1"]);
        let alias = ConnectorAlias { arn: CONN.into(), id: "nc-1".into() };
        credential_gate(&cfg, &row, &LiveEcho { connectors: &id_echo, alias: Some(&alias), ..live }, &verified, &at(DNS_NONE), NOW).unwrap();
        assert_eq!(gate(&cfg, &row, &LiveEcho { connectors: &id_echo, alias: None, ..live }, &verified, &at(DNS_NONE)).condition, "egress_echo");

        // Every refusal reads as a policy refusal naming the VM (exit 9).
        let e = gate(&cfg, &shell, &live, &verified, &at(DNS_NONE)).policy(&row.id);
        assert!(matches!(&e, BridgeError::Policy(m) if m.starts_with("no credential for microvm-1: ")), "{e}");
        assert_eq!(crate::errors::CliError::from(e).exit_code(), 9);
        assert!(matches!(GateRefusal::new("x", "y").policy(""), BridgeError::Policy(m) if m.starts_with("no credential for this VM: ")));
    }

    /// The pin and the DNS acceptance, in the record and in the newest dns-path
    /// row, through both halves (S5's rules, unchanged by the S7 split).
    #[test]
    fn the_credential_gate_honours_the_dns_acceptance_in_force() {
        let row = vpc_row();
        let (echo, ingress, now) = (s(&[CONN]), http_ingress(), facts());
        let live = live_of(&echo, &ingress, &now, &row);
        let fd00 = "platform-dns:fd00:ec2::253";
        let cfg = BridgeConfig::parse(&format!("[aws]\negress_connector_arn = \"{CONN}:1\"\n")).unwrap();
        let pinned = BridgeConfig::parse(&format!("[aws]\negress_connector_arn = \"{CONN}:1\"\n[egress]\naccept_platform_dns = \"fd00:ec2::253\"\n")).unwrap();
        let mut no_dns = EgressVerified::default();
        no_dns.record(VerifiedRecord { at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        let mut platform = EgressVerified::default();
        platform.record(VerifiedRecord { dns: fd00.into(), at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
        // With the pin, the tested resolver passes in either position.
        for (v, d) in [(&platform, at(fd00)), (&no_dns, at(fd00)), (&platform, at(DNS_NONE))] {
            credential_gate(&pinned, &row, &live, v, &d, NOW).unwrap();
        }
        // Without it, and with the legacy `true`, the same evidence is refused, and each refusal says what is accepted.
        let legacy = BridgeConfig::parse(&format!("[aws]\negress_connector_arn = \"{CONN}:1\"\n[egress]\naccept_platform_dns = true\n")).unwrap();
        for (c, says) in [(&cfg, "accepts no platform resolver (only no-dns passes)"), (&legacy, "= true accepts no resolver (it names none): name the one you tested, accept_platform_dns = \"<ip>\"")] {
            let in_record = credential_precheck(c, &row, &platform, &at(DNS_NONE), NOW).unwrap_err();
            assert!(in_record.condition == "dns_record" && in_record.why.contains(says) && !in_record.why.contains("is false"), "{in_record:?}");
            let in_path = credential_precheck(c, &row, &no_dns, &at(fd00), NOW).unwrap_err();
            assert!(in_path.condition == "dns_path" && in_path.why.contains(says) && in_path.why.ends_with("(run `ai-env lab run dns-path`)"), "{in_path:?}");
        }
        // Another pinned address accepts only itself.
        let other = BridgeConfig::parse(&format!("[aws]\negress_connector_arn = \"{CONN}:1\"\n[egress]\naccept_platform_dns = \"169.254.169.253\"\n")).unwrap();
        assert!(credential_precheck(&other, &row, &no_dns, &at(fd00), NOW).unwrap_err().why.contains("accepts only 169.254.169.253"));
        assert!(credential_precheck(&other, &row, &platform, &at(DNS_NONE), NOW).unwrap_err().why.contains("accepts only 169.254.169.253"));
        // The classes never accepted, in either position, whatever the pin.
        for never in ["platform-dns-answered:fd00:ec2::253", "platform-dns-resolves:fd00:ec2::253", "open-dns:fd00:ec2::253", "open-dns:1.1.1.1", "platform-dns:fd00:ec2::253,10.42.1.2"] {
            let mut rec_never = EgressVerified::default();
            rec_never.record(VerifiedRecord { dns: never.into(), at: REC_AT.into(), ..rec("2.0", CONN) }, 100);
            assert_eq!(credential_precheck(&pinned, &row, &rec_never, &at(fd00), NOW).unwrap_err().condition, "dns_record", "{never}");
            assert_eq!(credential_precheck(&pinned, &row, &platform, &at(never), NOW).unwrap_err().condition, "dns_path", "{never}");
        }
        let parsed_old: EgressVerified = toml::from_str("[[records]]\nimage_arn = \"x\"\ndns = \"no-dns\"\n").unwrap();
        assert_eq!(parsed_old.records[0].dns_rule, 0, "a record written before the field reads as rule 0");
        // As measured live (1 Oct 2026): the connector's ARN is in the Id form and its answer carries no Version.
        let id_conn = &format!("arn:aws:lambda:eu-central-1:123456789012:network-connector:nc-{}", crate::temp_values::random_uuid());
        let id_cfg = BridgeConfig::parse(&format!("[aws]\negress_connector_arn = \"{id_conn}\"\n")).unwrap();
        let id_row = VmRow { egress_connectors: s(&[id_conn]), ..vpc_row() };
        let no_version = ConnectorFacts { version: String::new(), ..facts() };
        let mut measured = EgressVerified::default();
        measured.record(VerifiedRecord { connector_facts: no_version.clone(), at: REC_AT.into(), ..rec("2.0", id_conn) }, 100);
        let id_live = s(&[id_conn]);
        credential_gate(&id_cfg, &id_row, &LiveEcho { connectors: &id_live, connector: Some(&no_version), ..live }, &measured, &at(DNS_NONE), NOW).unwrap();
    }

    /// go-live W1: the pass of the image version a new VM runs, from files alone. `active` is the version
    /// `state/infra.toml` records for that image (none recorded, or another image's: why); `N.M` itself; `N` as `N` or
    /// `N.0`; the connector compared normalised; a pass of an earlier DNS or egress rule, one bound to no build or no
    /// connector facts, and one with no readable time are none; an old one is returned with its end, `at` plus 7 days.
    #[test]
    fn local_pass_reads_the_pass_of_the_version_a_new_vm_runs_from_files_alone() {
        let image = crate::bridge::api::FAKE_IMAGE_ARN;
        let state = |version: Option<&str>| InfraState { image_arn: image.into(), latest_active_image_version: version.map(str::to_string), ..InfraState::default() };
        let mut verified = EgressVerified::default();
        verified.record(rec("2.0", CONN), 100);
        let rec_at = crate::wire::time::parse_rfc3339_utc("2026-10-01T10:00:00Z").unwrap();
        let p = local_pass(image, "active", &format!("{CONN}:1"), Some(&state(Some("2.0"))), &verified).unwrap();
        assert_eq!((p.version.as_str(), p.record.vm_id.as_str(), p.until), ("2.0", "microvm-1", rec_at + MAX_RECORD_AGE_S), "the connector compared normalised");
        assert_eq!(local_pass(image, "2.0", CONN, None, &verified).map(|p| p.version), Ok("2.0".to_string()), "N.M needs no state");
        assert_eq!(local_pass(image, "2", CONN, None, &verified).map(|p| p.version), Ok("2.0".to_string()), "N reads as N or N.0");
        let why = |want: &str, st: Option<&InfraState>, v: &EgressVerified| local_pass(image, want, CONN, st, v).unwrap_err();
        assert!(why("active", None, &verified).contains("records no active version of [aws].image_arn (make infra-status WRITE=1)"));
        assert!(why("active", Some(&state(None)), &verified).contains("records no active version"));
        let other_image = InfraState { image_arn: "arn:aws:lambda:eu-central-1:123456789012:microvm-image:another".into(), ..state(Some("2.0")) };
        assert!(why("active", Some(&other_image), &verified).contains("records no active version"), "another image's version is not this one's");
        assert!(why("active", Some(&state(Some("3.0"))), &verified).contains("no passing `ai-env egress check` is recorded for image version 3.0"));
        assert!(why("3", None, &verified).contains("for image version 3 or 3.0"));
        assert!(why("2.0", None, &EgressVerified::default()).contains("no passing"));
        let only = |r: VerifiedRecord| {
            let mut v = EgressVerified::default();
            v.record(r, 100);
            v
        };
        for (r, says) in [
            (VerifiedRecord { dns_rule: 0, ..rec("2.0", CONN) }, "an earlier rule (DNS rule 0, now 1; egress rule 3, now 3)"),
            (VerifiedRecord { egress_rule: 1, ..rec("2.0", CONN) }, "an earlier rule (DNS rule 1, now 1; egress rule 1, now 3)"),
            (VerifiedRecord { image_created_at: None, ..rec("2.0", CONN) }, "bound to no build or to no connector facts"),
            (VerifiedRecord { connector_facts: ConnectorFacts::default(), ..rec("2.0", CONN) }, "bound to no build or to no connector facts"),
            (VerifiedRecord { at: "whenever".into(), ..rec("2.0", CONN) }, "has no readable time (\"whenever\")"),
        ] {
            let w = why("2.0", None, &only(r));
            assert!(w.starts_with("image version 2.0's pass ") && w.contains(says), "{w}");
        }
        let old = local_pass(image, "2.0", CONN, None, &only(VerifiedRecord { at: "2020-01-01T00:00:00Z".into(), ..rec("2.0", CONN) })).unwrap();
        assert_eq!(old.until, crate::wire::time::parse_rfc3339_utc("2020-01-08T00:00:00Z").unwrap(), "an old pass is returned, with its end");
    }
}
