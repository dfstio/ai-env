//! `ai-env egress …` and `ai-env proxy …` (S5): the operator commands over
//! the shared proxy. Every AWS call is the aws CLI as the operator
//! (`bridge::awscli`, region and endpoint pinned), never the runtime key;
//! the stack's ids come from `state/infra.toml` only (`make infra-status
//! WRITE=1` writes it), never from Pulumi. `ai-env egress check` lives in
//! `egress::check`.
//!
//! Every command but `egress env` loads `bridge.toml` (the S5 keys
//! validated) and `state/infra.toml`, then checks, before its first other
//! aws call, that the CLI's credentials belong to the account of
//! `[aws].egress_connector_arn` (exit 1 otherwise). No SDK. The operator is
//! `bridge::identity`'s: the key of the `ai-env as` runner, else the sealed
//! ops key (one Touch ID per process), never the shell's own AWS settings.
//!
//! - `egress status`: one row per check (ok | DRIFT | unknown) of the
//!   connector, its ENIs, the VM subnet's effective route table and network
//!   ACL, the security groups (the VM's, the proxy's, the relays' and the
//!   default), the VPC (its IPv6 block, DNS attributes, the DNS
//!   Firewall in `firewall` mode, DHCP servers, endpoints, peering, NAT), the
//!   proxy instance, its SSM agent, squid, the parameter hashes
//!   `ai-env-proxy-reload --status` prints, and `squid.conf`/`allow` against
//!   what the stack rendered. Drift is exit 1; anything that could not be
//!   verified (and no drift) is exit 7; only a stopped proxy's skipped
//!   checks are neither. S13 (plans/s13-contracts.md §I-infra.4.8): the
//!   relay's rows, `relay-sg` and `relay-endpoint` (who answers on its
//!   address), and the VM group's and NACL's relay rules, all by
//!   [`RelayState`]: a state without the relay keeps S12's expectations and
//!   skips the relay rows (shown unknown, so `egress check` cannot pass on
//!   it); a partial record expects the relay's VM rules and leaves its rows
//!   unknown. With the messenger recorded ([`MessengerState`]) the private
//!   relay's group and the VMs' rules to it have its port and
//!   `vpc-endpoints` its endpoint for DynamoDB; without it both are drift.
//!   What the network around the relays has to look like goes by the state's
//!   `relay_entrances` ([`Network`]). Before the private relay's network
//!   nothing of the VPC has IPv6. With it: one block of Amazon's; one way
//!   out over IPv6, from the relay's own route table to an egress-only
//!   gateway, beside the one to the bastion (`ipv6-routes`,
//!   `relay-routes`); the relay's group and the VMs' rules to its one
//!   address (`relay-sg`, `ipv6-sgs`); the relay's one address and no public
//!   IPv4 address (`relay-endpoint`). While the old relay exists beside it,
//!   that has two rows of its own (`old-relay-sg`, `old-relay-endpoint`). An
//!   IPv6 way out of a VM to anywhere else would go around the web proxy, so
//!   any other IPv6 is drift. The subnets' own blocks are not read
//!   (ai-env-ops may not describe subnets): one that somebody gives the
//!   proxy's subnet is seen by what it takes to use it, an interface's
//!   address, a route, a rule or a network ACL entry.
//! - `egress allow|suspend` edit the `extras`/`suspended` parameters under
//!   `state/egress.lock`: the three lists are read in one call (a value that
//!   does not parse is never overwritten), the effective set ((allow ∪
//!   extras) − suspended) decides what is said, a value over 4 KB is refused
//!   before any write, the put must advance the version by exactly one
//!   (else the parameter's history says which hosts the overwrite allowed
//!   again), then the proxy reloads; after a removal or a suspension its
//!   `--status` must show the written value applied before anything is
//!   claimed about the proxy. Any failure there prints [`STILL_ALLOWED`]
//!   (when the host left the effective set, or an overwrite allowed hosts
//!   again) and exits 7.
//! - `egress reload` (under the same lock), `egress env` (no AWS call).
//! - `proxy stop` (refused while a registry row may run a vpc VM, unless
//!   `--yes`: exit 9; then waits for `stopped`), `proxy start` (waits for
//!   running, SSM Online and squid serving the current parameters), `proxy
//!   patch` (`dnf -y upgrade --security --releasever=latest` through SSM —
//!   the AMI's locked release alone sees no update —, bounded inside the
//!   document's timeout, its output logged on the proxy and only its tail in
//!   the invocation's output, which the CLI does not print; the release and
//!   squid printed before and after (squid's package from the status run
//!   when SSM cut the after line), a squid restart, then the same proof).
//! - A proxy id that is terminated or unknown to EC2 (the stack replaces the
//!   instance on any user-data change) means `state/infra.toml` is stale:
//!   every command says so and names `make infra-status WRITE=1`.
use super::ops::{self, arr, text, Invocation, Param, ProxyDoc, Wait};
use super::{
    effective_hosts, fits_parameter, is_aws_service_host, is_valid_slug, normalize_connector, normalize_host, param_name, parse_extras, parse_hosts, parse_reload_status, proxy_env, render_extras, render_suspended, value_sha256, Extra,
    in_ipv6_network, is_global_ipv6, Ipv6Plan, MESSENGER_PORT, PARAMETER_PREFIX, PARAMS, PARAM_MAX_BYTES, PRIVATE_RELAY_GROUP, PRIVATE_RELAY_IP, PROXY_PORT, RELAY_GROUP, RELAY_IP, RELAY_PORT, RELAY_RESOLVERS6, RESOLVERS, VMS_HAVE_IPV6,
};
use crate::bridge::audit::{self, AuditRow};
use crate::bridge::awscli::require_operator_account;
use crate::bridge::config::{is_rfc1918, BridgeConfig, Paths};
use crate::bridge::infra::{read_infra_state, Entrances, InfraState};
use crate::bridge::registry::read_regular_file;
use crate::bridge::vm::lock::lock_exclusive;
use crate::bridge::vm::registry::{list_rows, RowStatus, VmRow};
use crate::cli::{EgressCmd, ProxyCmd};
use crate::errors::{CliError, Result};
use crate::outln;
use crate::store::Keystore;
use super::{PATCH_DOCUMENT, RELOAD_DOCUMENT, STATUS_DOCUMENT};
use crate::bridge::identity::{self, labelled, Operator, Role};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::net::Ipv6Addr;
use std::path::PathBuf;
use std::time::Duration;

/// `ai-env egress …`.
pub fn main(store: &Keystore, cmd: EgressCmd) -> Result<()> {
    match cmd {
        EgressCmd::Status { json } => status(json),
        EgressCmd::Allow { slug, host, remove } => allow(&slug, &host, remove),
        EgressCmd::Suspend { host, restore } => suspend(&host, restore),
        EgressCmd::Reload { if_changed } => reload(if_changed),
        EgressCmd::Env { shell } => env(shell),
        EgressCmd::Check { vm, keep, json, if_needed, if_due } => super::check::cmd_check(store, vm.as_deref(), keep, json, if_needed, if_due),
    }
}

/// `ai-env proxy …`.
pub fn proxy_main(cmd: ProxyCmd) -> Result<()> {
    match cmd {
        ProxyCmd::Stop { yes } => proxy_stop(yes),
        ProxyCmd::Start => proxy_start(),
        ProxyCmd::Patch => proxy_patch(),
    }
}

/// The line a failed removal or suspension prints on stderr, alone: the
/// proxy may still serve the host.
pub const STILL_ALLOWED: &str = "STILL ALLOWED on the proxy; `make proxy-stop` to fail closed";

/// The line any other reload prints on stderr, alone, when what the proxy
/// serves is unknown (exit 3: the install and its rollback failed; a
/// timeout; an exit outside the script's).
pub const PROXY_STATE_UNKNOWN: &str = "the proxy's state is unknown: `make proxy-stop` to fail closed";

/// How long `allow`, `suspend` and `reload` wait for `state/egress.lock`
/// (its holder may be waiting for a reload on the proxy).
const LOCK_BUDGET: Duration = Duration::from_secs(1200);

const HINT: &str = "run `make infra-status WRITE=1`";

/// The lists `egress allow|suspend` read together: what decides whether a host is served.
const LISTS: [&str; 3] = ["allow", "extras", "suspended"];

// ---- context ----------------------------------------------------------------------------

/// What an operator command works from.
struct Ctx {
    paths: Paths,
    cfg: BridgeConfig,
    state: InfraState,
    /// `[aws].egress_connector_arn`: the operator's account is its account.
    connector: String,
    /// `AI_ENV_BRIDGE_LAB_BACKOFF_MS` (debug builds): polls in milliseconds.
    backoff_ms: Option<u64>,
}

impl Ctx {
    /// `bridge.toml` (must exist; the S5 keys valid; the connector set) and
    /// `state/infra.toml` (must exist): exit 1 with the hint otherwise.
    fn load() -> Result<Ctx> {
        let paths = Paths::resolve()?;
        let cfg = BridgeConfig::load(&paths)?.ok_or_else(|| CliError::Msg(format!("{} not found: {HINT} (it writes [aws])", paths.config.display())))?;
        cfg.aws.validate_egress()?;
        let connector = cfg.aws.egress_connector_arn.as_deref().map(str::trim).filter(|a| !a.is_empty()).map(str::to_string);
        let connector = connector.ok_or_else(|| CliError::Msg(format!("[aws].egress_connector_arn is not set in {}: {HINT} (the operator's account is the connector's)", paths.config.display())))?;
        let state = read_infra_state(&paths)?
            .ok_or_else(|| CliError::Msg(format!("{} not found: {HINT} (the egress and proxy commands read the stack's ids from it, never from Pulumi)", paths.infra_state().display())))?;
        let backoff_ms = crate::bridge::lab::vm_knobs().backoff_ms;
        if backoff_ms.is_some() {
            note("LAB KNOB ACTIVE (AI_ENV_BRIDGE_LAB_BACKOFF_MS): polls scaled to milliseconds (debug build)");
        }
        Ok(Ctx { paths, cfg, state, connector, backoff_ms })
    }

    /// The S5 field `name` of `state/infra.toml`; with a `prefix` it must be
    /// an AWS id of that kind (`i-`, `sg-`, …: never anything the aws CLI
    /// could read as an option).
    fn need<'a>(&self, name: &str, value: &'a Option<String>, prefix: &str) -> Result<&'a str> {
        let path = self.paths.infra_state();
        let v = value.as_deref().map(str::trim).filter(|v| !v.is_empty()).ok_or_else(|| CliError::Msg(format!("{} has no {name} (written before S5?): {HINT}", path.display())))?;
        if !prefix.is_empty() && !is_aws_id(v, prefix) {
            return Err(CliError::Msg(format!("{} {name} = {v:?} is not a {prefix}… id: {HINT}", path.display())));
        }
        Ok(v)
    }

    fn instance(&self) -> Result<&str> {
        self.need("proxy_instance_id", &self.state.proxy_instance_id, "i-")
    }

    /// The parameters this build edits are `PARAMETER_PREFIX/…`: the stack's
    /// prefix must be the same.
    fn check_prefix(&self) -> Result<()> {
        let p = self.need("parameter_prefix", &self.state.parameter_prefix, "")?;
        if p == PARAMETER_PREFIX {
            Ok(())
        } else {
            Err(CliError::Msg(format!("{} parameter_prefix = {p:?}, but this ai-env manages {PARAMETER_PREFIX}: {HINT}, or update ai-env", self.paths.infra_state().display())))
        }
    }

    /// The proxy documents `state/infra.toml` names are the ones this ai-env
    /// sends ([`check_documents_of`]), before the identity is resolved.
    fn check_documents(&self) -> Result<()> {
        check_documents_of(&self.paths, &self.state)
    }

    /// The operator identity (S8 operators: the runner's key, else
    /// `credentials/ops.env` and its one Touch ID, else exit 5), then its
    /// account check, before any other aws call: the identity's refusals keep
    /// their class, another account is exit 1.
    fn operator(&self, what: &str) -> Result<()> {
        identity::operator().map_err(|e| labelled(what, e))?;
        require_operator_account(&self.connector).map(|_| ()).map_err(|e| labelled(what, e))
    }

    fn wait(&self, w: Wait) -> Wait {
        w.scaled(self.backoff_ms)
    }

    /// The bridge's private `state/` directory (the put-parameter temp file goes there).
    fn state_dir(&self) -> PathBuf {
        self.paths.egress_lock().parent().map_or_else(|| self.paths.root.join("state"), std::path::Path::to_path_buf)
    }
}

/// The proxy documents (S8 operators): when `state` (`state/infra.toml` at
/// `paths`) names any of the three, each one named must be the document this
/// ai-env sends, else exit 1 naming both sets (an absent one shows as `-`);
/// absent names pass (a post-deploy reload runs before the state is
/// refreshed). Document names never come from `bridge.toml`.
pub(crate) fn check_documents_of(paths: &Paths, state: &InfraState) -> Result<()> {
    let named = [state.proxy_reload_document.as_deref(), state.proxy_status_document.as_deref(), state.proxy_patch_document.as_deref()];
    let sent = [RELOAD_DOCUMENT, STATUS_DOCUMENT, PATCH_DOCUMENT];
    if named.iter().zip(sent).all(|(name, want)| name.is_none_or(|n| n == want)) {
        return Ok(());
    }
    let shown: Vec<&str> = named.iter().map(|n| n.unwrap_or("-")).collect();
    Err(CliError::Msg(format!(
        "{} names the proxy documents {}; this ai-env sends {}: update ai-env, or make infra-status WRITE=1",
        paths.infra_state().display(),
        shown.join(", "),
        sent.join(", ")
    )))
}

/// Whether `egress allow` (add or `--remove`) is refused before any unseal or
/// AWS call (S8 operators, O3): `extras` widens what every vpc VM may reach
/// and only ai-env-deployer writes it, so no marker (the resolver would pick
/// `credentials/ops.env`) or a valid `ops:` marker is refused; the deployer,
/// root and ambient markers pass (IAM decides for them), and a marker the
/// resolver refuses is left to its own refusal.
fn allow_refused(declared: Option<&std::result::Result<Operator, String>>) -> bool {
    match declared {
        None => true,
        Some(Ok(op)) => op.role() == Some(Role::Ops),
        Some(Err(_)) => false,
    }
}

/// The text of [`allow_refused`] (exit 9): the command to run instead, as is.
fn allow_refusal(slug: &str, host: &str, remove: bool) -> String {
    let (what, flag) = if remove { ("egress allow --remove", " --remove") } else { ("egress allow", "") };
    format!(
        "{what}: {} widens what every vpc VM may reach and only ai-env-deployer writes it: run ai-env as deployer -- ai-env egress allow {slug} {host}{flag} (ai-env egress suspend {host} stops serving a host as ai-env-ops)",
        param_name("extras")
    )
}

/// `prefix` followed by 8 or 17 lowercase hex digits (`i-0123456789abcdef0`).
fn is_aws_id(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|h| matches!(h.len(), 8 | 17) && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
}

/// 64 lowercase hex digits.
fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

/// The proxy's address: `[aws].proxy_private_ip`, else the state's
/// `proxy_private_ip`, else [`PROXY_IP`] (RFC 1918 values only).
fn proxy_ip(cfg: &BridgeConfig, state: Option<&InfraState>) -> String {
    super::effective_proxy_ip(cfg.aws.proxy_private_ip.as_deref(), state).0.to_string()
}

/// One `ai-env: …` line on stderr (never a panic on a closed pipe).
fn note(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "ai-env: {line}");
}

/// One line on stdout, best effort: unlike `outln!`, a closed pipe never
/// ends a command early, so a reload still runs after the parameter write
/// and the exit code still says what happened (drift, a failed reload).
fn say(line: &str) {
    let _ = writeln!(std::io::stdout().lock(), "{line}");
}

/// One line on stderr, alone (the fail-closed lines).
fn alone(line: &str) {
    let _ = writeln!(std::io::stderr().lock(), "{line}");
}

/// One audit row (its actor `AuditRow::new`'s, S11); a failure to write is a
/// warning (what it records already happened). Never a parameter value.
fn audit(paths: &Paths, event: &str, pairs: &[(&str, String)]) {
    if let Err(e) = audit::append(&paths.audit(), &AuditRow::new(event, None, audit::detail(pairs))) {
        note(&format!("warning: audit row {event} not written: {e}"));
    }
}

/// An aws failure of `what`: exit 7.
fn aws(what: &str) -> impl Fn(String) -> CliError + '_ {
    move |e| CliError::Aws(format!("{what}: {e}"))
}

/// Hold `state/egress.lock` around `f`: every read-modify-write of the
/// proxy's parameters and every reload, so two operators never lose each
/// other's edit.
fn locked<T>(paths: &Paths, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().map_err(|e| CliError::Msg(format!("cannot start the async runtime: {e}")))?;
    let guard = rt.block_on(lock_exclusive(&paths.egress_lock(), LOCK_BUDGET, "the egress lock"))?;
    let out = f();
    drop(guard);
    out
}

// ---- the proxy instance -----------------------------------------------------------------

/// What `state/infra.toml`'s proxy id names now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ProxyState {
    /// `pending`, `running`, `stopping`, `stopped`.
    Live(String),
    /// Terminated, shutting down, or unknown to EC2: the stack replaced it
    /// (any user-data change does) and the state file is stale.
    Gone,
}

/// The proxy's state; `Err` when it could not be read.
pub(super) fn proxy_state(instance: &str) -> std::result::Result<ProxyState, String> {
    match ops::instance_state(instance) {
        Ok(s) if matches!(s.as_str(), "terminated" | "shutting-down") => Ok(ProxyState::Gone),
        Ok(s) => Ok(ProxyState::Live(s)),
        Err(e) if e.contains("InvalidInstanceID.NotFound") => Ok(ProxyState::Gone),
        Err(e) => Err(e),
    }
}

/// What a command says about a proxy id that no longer exists.
pub(super) fn proxy_gone(instance: &str) -> String {
    format!("state/infra.toml names a proxy that no longer exists ({instance}): {HINT} (the stack's current proxy may still serve the old list)")
}

/// The proxy's state for `proxy stop|start|patch`: a gone proxy is exit 1
/// (the state file is stale), an unreadable one exit 7.
fn live_proxy(what: &str, instance: &str) -> Result<String> {
    match proxy_state(instance) {
        Ok(ProxyState::Live(s)) => Ok(s),
        Ok(ProxyState::Gone) => Err(CliError::Msg(format!("{what}: {}", proxy_gone(instance)))),
        Err(e) => Err(CliError::Aws(format!("{what}: {e}"))),
    }
}

// ---- the reload on the proxy ------------------------------------------------------------

/// What asking the proxy to reload came to.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Reload {
    /// SSM `Success` and exit 0: applied, or (`--if-changed`) nothing changed
    /// since the last apply.
    Applied { unchanged: bool, line: String },
    /// The instance is stopped (or stopping, unless the change must stop a
    /// host being served): the boot reload applies the parameters.
    Stopped(String),
    /// `Failed`, exit 1: the old config keeps serving.
    Refused(String),
    /// `Failed`, exit 2: the proxy could not read its parameters; nothing changed.
    FetchFailed(String),
    /// Exit 3 (the install and its rollback failed), a timeout, a cancel,
    /// any other exit: what squid serves is unknown.
    StateUnknown(String),
    /// `state/infra.toml` names a proxy that no longer exists.
    Gone(String),
    /// Not run (the instance starting, SSM unreachable).
    Failed(String),
}

impl Reload {
    /// The audit `result`.
    fn result(&self) -> &'static str {
        match self {
            Reload::Applied { unchanged: false, .. } => "applied",
            Reload::Applied { unchanged: true, .. } => "unchanged",
            Reload::Stopped(_) => "proxy-stopped",
            Reload::Refused(_) => "refused",
            Reload::FetchFailed(_) => "fetch-failed",
            Reload::StateUnknown(_) => "state-unknown",
            Reload::Gone(_) => "proxy-gone",
            Reload::Failed(_) => "failed",
        }
    }

    /// Why it failed, `None` when it did not.
    fn failure(&self) -> Option<&str> {
        match self {
            Reload::Refused(m) | Reload::FetchFailed(m) | Reload::StateUnknown(m) | Reload::Gone(m) | Reload::Failed(m) => Some(m),
            Reload::Applied { .. } | Reload::Stopped(_) => None,
        }
    }
}

/// The stderr line of a failed reload, alone, before the error: [`STILL_ALLOWED`]
/// when the host must stop being served (`still_allowed`), else
/// [`PROXY_STATE_UNKNOWN`] when what the proxy serves is unknown.
fn fail_closed_line(reload: &Reload, still_allowed: bool) {
    if reload.failure().is_none() {
        return;
    }
    if still_allowed {
        alone(STILL_ALLOWED);
    } else if matches!(reload, Reload::StateUnknown(_)) {
        alone(PROXY_STATE_UNKNOWN);
    }
}

/// `ai-env-proxy-reload [--if-changed]` on the proxy through SSM (the
/// reload document, `ProxyDoc::Reload`) when the instance runs (its
/// `--status` is a command of its own: [`status_line`]).
/// `deny`: the change must stop a host being served, so a `stopping` proxy
/// (still serving) is a failure, not a stop.
fn reload_proxy(ctx: &Ctx, instance: &str, if_changed: bool, comment: &str, deny: bool) -> Reload {
    let state = match proxy_state(instance) {
        Ok(ProxyState::Live(s)) => s,
        Ok(ProxyState::Gone) => return Reload::Gone(proxy_gone(instance)),
        Err(e) => return Reload::Failed(e),
    };
    match state.as_str() {
        "running" => {}
        "stopped" => return Reload::Stopped(state),
        "stopping" if !deny => return Reload::Stopped(state),
        other => return Reload::Failed(format!("the proxy {instance} is {other}: not reloaded (`ai-env egress reload` once it runs or has stopped)")),
    }
    let inv = match ops::run_document(instance, ProxyDoc::Reload { if_changed }, comment, ctx.wait(Wait::RELOAD)) {
        Ok(inv) => inv,
        Err(e) => return Reload::Failed(e),
    };
    let last = inv.last_line().to_string();
    match (inv.status.as_str(), inv.code) {
        ("Success", 0) => Reload::Applied { unchanged: if_changed && inv.stderr.contains("unchanged since the last apply"), line: last },
        ("Failed", 1) => Reload::Refused(format!("the reload was refused (exit 1): the proxy kept its old config ({last})")),
        ("Failed", 2) => Reload::FetchFailed(format!("the proxy could not fetch its parameters (exit 2): nothing changed ({last})")),
        (_, 3) => Reload::StateUnknown(format!("the install failed and its rollback too (exit 3): what squid serves is unknown ({last})")),
        (s, c) => Reload::StateUnknown(format!("the reload ended {s} (exit {c}): what squid serves is unknown ({last})")),
    }
}

/// After a removal or a suspension: the proxy's `--status`, taken after the
/// reload, must show the new value applied (`applied=yes`, and
/// `sha256_<param>` the hash of the value written).
fn verify_applied(status: Option<&BTreeMap<String, String>>, param: &str, value: &str) -> std::result::Result<(), String> {
    let Some(st) = status else { return Err("the proxy printed no --status line after it".into()) };
    let applied = st.get("applied").map(String::as_str);
    if applied != Some("yes") {
        return Err(format!("the proxy's --status says applied={}", applied.unwrap_or("(none)")));
    }
    match st.get(&format!("sha256_{param}")) {
        Some(h) if *h == value_sha256(value) => Ok(()),
        Some(_) => Err(format!("the proxy's --status shows another {param} than the one written")),
        None => Err(format!("the proxy's --status has no sha256_{param}")),
    }
}

// ---- egress allow / suspend / reload / env ----------------------------------------------

/// `allow`, `extras` and `suspended` as SSM holds them now.
struct Lists {
    allow: Vec<String>,
    extras: Vec<Extra>,
    suspended: BTreeSet<String>,
    /// The exact values and their versions.
    raw: BTreeMap<&'static str, Param>,
}

impl Lists {
    fn raw(&self, param: &str) -> &Param {
        &self.raw[param]
    }

    /// The hosts the proxy serves ([`effective_hosts`]), with `param`
    /// (`extras` or `suspended`) holding `value` instead of what was read.
    fn effective_with(&self, param: &str, value: &str) -> std::result::Result<BTreeSet<String>, String> {
        let extras = if param == "extras" { parse_extras(value)? } else { self.extras.clone() };
        let suspended: BTreeSet<String> = if param == "suspended" { parse_hosts(value)?.into_iter().collect() } else { self.suspended.clone() };
        Ok(effective_hosts(&self.allow, &extras, &suspended))
    }
}

/// The proxy's effective allowlist as SSM holds the three lists now (the read
/// `egress allow|suspend` make, without their lock): `check::live_allowlist`,
/// for the live tests. Nothing here proves the proxy serves it (no `--status`).
pub(super) fn read_effective(what: &str) -> Result<BTreeSet<String>> {
    let l = read_lists(what)?;
    Ok(effective_hosts(&l.allow, &l.extras, &l.suspended))
}

/// The three lists in one `get-parameters`; any of them that does not parse
/// is exit 1 (nothing is written), a missing one exit 7.
fn read_lists(what: &str) -> Result<Lists> {
    let names: Vec<String> = LISTS.iter().map(|p| param_name(p)).collect();
    let (mut got, missing) = ops::get_parameters(&names).map_err(aws(what))?;
    if !missing.is_empty() {
        return Err(CliError::Aws(format!("{what}: SSM has no {} (is the S5 stack deployed? make deploy)", missing.join(", "))));
    }
    let mut raw = BTreeMap::new();
    for p in LISTS {
        let v = got.remove(&param_name(p)).ok_or_else(|| CliError::Aws(format!("{what}: {} is not in the get-parameters answer", param_name(p))))?;
        raw.insert(p, v);
    }
    let bad = |p: &str, e: String| CliError::Msg(format!("{what}: {} does not parse ({e}); nothing was written: correct it first (aws ssm put-parameter)", param_name(p)));
    let allow = parse_hosts(&raw["allow"].value).map_err(|e| bad("allow", e))?;
    let extras = parse_extras(&raw["extras"].value).map_err(|e| bad("extras", e))?;
    let suspended = parse_hosts(&raw["suspended"].value).map_err(|e| bad("suspended", e))?.into_iter().collect();
    Ok(Lists { allow, extras, suspended, raw })
}

/// One edit of `extras` or `suspended`.
struct Edit<'a> {
    what: &'a str,
    /// The lists as read (the version check's diff needs them).
    lists: &'a Lists,
    param: &'static str,
    /// What the parameter holds after the edit (the value read when unchanged).
    value: String,
    changed: bool,
    /// A removal or a suspension: the host must stop being served.
    deny: bool,
    /// After the edit the host is outside (allow ∪ extras) − suspended.
    gone: bool,
    /// What the lists say now, printed once written (or found unchanged).
    message: String,
    /// What the proxy does now, printed only after the reload is proved.
    claim: Option<String>,
    /// The audit row of the write.
    event: &'static str,
    pairs: Vec<(&'static str, String)>,
}

/// After a put answered `version`, not one more than the version read:
/// the hosts this overwrite allowed again — served with the value read and
/// with the value written, but not with the version it replaced (another
/// writer's newest, from the parameter's history), so the other writer had
/// removed or suspended them. A host this edit itself adds is not one.
fn reallowed(lists: &Lists, param: &str, name: &str, written: &str, version: u64) -> std::result::Result<Vec<String>, String> {
    let history = ops::parameter_history(name)?;
    let (_, replaced) = history.range(..version).next_back().ok_or_else(|| format!("{name} has no version before {version}"))?;
    let read = lists.effective_with(param, &lists.raw(param).value)?;
    let ours = lists.effective_with(param, written)?;
    let theirs = lists.effective_with(param, replaced)?;
    Ok(ours.intersection(&read).filter(|h| !theirs.contains(*h)).cloned().collect())
}

/// Write the edit (4 KB cap first, then the version check), reload the
/// proxy, and for a removal or a suspension prove with its `--status` that
/// it serves the written value. Exit 7 on any failure after the cap, with
/// [`STILL_ALLOWED`] when the host left the effective set, or when an
/// overwrite of another writer's version allowed hosts again.
fn apply_edit(ctx: &Ctx, instance: &str, e: Edit<'_>) -> Result<()> {
    let name = param_name(e.param);
    let still = e.deny && e.gone;
    if e.changed {
        if !fits_parameter(&e.value) {
            let hint = if e.param == "extras" { " (remove unused entries first: ai-env egress allow SLUG HOST --remove)" } else { "" };
            return Err(CliError::Msg(format!("{}: {name} would be {} bytes, over the {PARAM_MAX_BYTES}-byte standard tier; nothing was written{hint}", e.what, e.value.len())));
        }
        let version = match ops::put_parameter(&ctx.state_dir(), &name, &e.value) {
            Ok(v) => v,
            Err(err) => {
                // A timeout may have landed the write; either way the proxy was not reloaded.
                if still {
                    alone(STILL_ALLOWED);
                }
                return Err(CliError::Aws(format!("{}: {err}", e.what)));
            }
        };
        audit(&ctx.paths, e.event, &e.pairs);
        let read = e.lists.raw(e.param).version;
        if version != read + 1 {
            let detail = match reallowed(e.lists, e.param, &name, &e.value, version) {
                Ok(hosts) if hosts.is_empty() => {
                    if still {
                        alone(STILL_ALLOWED);
                    }
                    String::new()
                }
                Ok(hosts) => {
                    alone(STILL_ALLOWED);
                    for h in &hosts {
                        note(&format!("{h}: allowed again by this overwrite (the other writer had removed or suspended it)"));
                    }
                    format!("; it allowed again {}", hosts.join(", "))
                }
                Err(err) => {
                    alone(STILL_ALLOWED);
                    format!("; what it allowed again is unknown ({err})")
                }
            };
            return Err(CliError::Aws(format!("{}: another writer changed {name} at the same time (version {read} became {version}, not {}){detail}: re-run", e.what, read + 1)));
        }
    }
    say(&e.message);
    let r = reload_proxy(ctx, instance, false, e.what, e.deny);
    audit(&ctx.paths, crate::bridge::audit::event::EGRESS_RELOAD, &[("result", r.result().to_string())]);
    let held = if e.changed { format!("{name} is written") } else { format!("{name} already holds it") };
    match &r {
        Reload::Applied { line, .. } => {
            if e.deny {
                let proof = match status_line(ctx, instance, e.what) {
                    Ok((_, st)) => verify_applied(st.as_ref().map(|(_, pairs)| pairs), e.param, &e.value),
                    Err(err) => Err(format!("its --status could not be read ({err})")),
                };
                if let Err(why) = proof {
                    if still {
                        alone(STILL_ALLOWED);
                    }
                    return Err(CliError::Aws(format!("{}: {held} and the reload exited 0, but {why}; `ai-env egress reload` retries", e.what)));
                }
                say(&format!("proxy: reloaded and verified ({line})"));
            } else {
                say(&format!("proxy: reloaded ({line})"));
            }
            if let Some(claim) = e.claim.as_deref().filter(|_| e.deny) {
                say(claim);
            }
            Ok(())
        }
        Reload::Stopped(state) => {
            say(&format!("the proxy is {state}: the change applies at its next start (`ai-env proxy start`)"));
            Ok(())
        }
        _ => {
            fail_closed_line(&r, still);
            Err(CliError::Aws(format!("{}: {held}, but {}; `ai-env egress reload` retries", e.what, r.failure().unwrap_or("the reload failed"))))
        }
    }
}

/// Add (or remove) `slug` on `host`'s line; a host without a slug is
/// dropped. `true` when the list changed.
fn edit_extras(extras: &mut Vec<Extra>, slug: &str, host: &str, remove: bool) -> bool {
    let at = extras.iter().position(|e| e.host == host);
    match (at, remove) {
        (Some(i), false) => extras[i].slugs.insert(slug.to_string()),
        (None, false) => {
            extras.push(Extra { host: host.to_string(), slugs: BTreeSet::from([slug.to_string()]) });
            true
        }
        (Some(i), true) => {
            let removed = extras[i].slugs.remove(slug);
            if extras[i].slugs.is_empty() {
                extras.remove(i);
            }
            removed
        }
        (None, true) => false,
    }
}

fn allow(slug: &str, host: &str, remove: bool) -> Result<()> {
    if !is_valid_slug(slug) {
        return Err(CliError::Usage(format!("egress allow: {slug:?} is not a workspace slug (1–64 of A-Z a-z 0-9 . _ -)")));
    }
    let host = normalize_host(host).map_err(|e| CliError::Usage(format!("egress allow: {e}")))?;
    // S7 D2: a VM's own IMDS credentials (the logs-only execution role, measured in S6 part B) work at an AWS
    // endpoint and nowhere else, so this is the one class the allowlist never carries. `--remove` still works.
    if !remove && is_aws_service_host(&host) {
        return Err(CliError::Policy(format!(
            "egress allow: {host} is an AWS service host, which the allowlist never carries: a VM reaches IMDS, whose credentials (the logs-only execution role) authenticate there and nowhere else (plan S7 D2, v6 §9). Use `--remove` to take one off."
        )));
    }
    let ctx = Ctx::load()?;
    ctx.check_prefix()?;
    ctx.check_documents()?;
    let instance = ctx.instance()?;
    let what = if remove { "egress allow --remove" } else { "egress allow" };
    if allow_refused(identity::declared().as_ref()) {
        return Err(CliError::Policy(allow_refusal(slug, &host, remove)));
    }
    ctx.operator(what)?;
    locked(&ctx.paths, || {
        let l = read_lists(what)?;
        let mut extras = l.extras.clone();
        let changed = edit_extras(&mut extras, slug, &host, remove);
        let name = param_name("extras");
        let in_base = l.allow.contains(&host);
        let suspended = l.suspended.contains(&host);
        let listed_by: Vec<String> = extras.iter().find(|e| e.host == host).map(|e| e.slugs.iter().cloned().collect()).unwrap_or_default();
        let effective = (in_base || !listed_by.is_empty()) && !suspended;
        let mut message = match (remove, changed) {
            (false, true) => format!("allowed {host} for {slug} ({} extra host(s) in {name})", extras.len()),
            (false, false) => format!("{host} is already allowed for {slug}; nothing written"),
            (true, true) => format!("removed {host} for {slug}"),
            (true, false) => format!("{host} is not listed for {slug}; nothing written"),
        };
        if remove && effective {
            let why: Vec<String> = [in_base.then(|| "in the base allowlist".to_string()), (!listed_by.is_empty()).then(|| format!("still listed by {}", listed_by.join(", ")))].into_iter().flatten().collect();
            message.push_str(&format!("; it stays allowed: {}", why.join(", ")));
        } else if remove {
            message.push_str(if suspended { "; it is suspended" } else { "; no workspace lists it any more" });
        } else if suspended {
            message.push_str(&format!("; it stays denied: suspended (ai-env egress suspend {host} --restore)"));
        } else if in_base {
            message.push_str("; it is in the base allowlist too");
        }
        let value = if changed { render_extras(&extras) } else { l.raw("extras").value.clone() };
        let claim = (remove && !effective).then(|| format!("the proxy denies {host} now"));
        let pairs = vec![("slug", slug.to_string()), ("host", host.clone()), ("action", (if remove { "remove" } else { "add" }).to_string())];
        apply_edit(&ctx, instance, Edit { what, lists: &l, param: "extras", value, changed, deny: remove, gone: !effective, message, claim, event: crate::bridge::audit::event::EGRESS_ALLOW, pairs })
    })
}

fn suspend(host: &str, restore: bool) -> Result<()> {
    let host = normalize_host(host).map_err(|e| CliError::Usage(format!("egress suspend: {e}")))?;
    let ctx = Ctx::load()?;
    ctx.check_prefix()?;
    ctx.check_documents()?;
    let instance = ctx.instance()?;
    let what = if restore { "egress suspend --restore" } else { "egress suspend" };
    ctx.operator(what)?;
    locked(&ctx.paths, || {
        let l = read_lists(what)?;
        let mut hosts = l.suspended.clone();
        let changed = if restore { hosts.remove(&host) } else { hosts.insert(host.clone()) };
        let name = param_name("suspended");
        let listed = l.allow.contains(&host) || l.extras.iter().any(|e| e.host == host);
        let message = match (restore, changed) {
            (false, true) => format!("suspended {host} ({} host(s) in {name})", hosts.len()),
            (false, false) => format!("{host} is already suspended; nothing written"),
            (true, true) if listed => format!("restored {host}: an allowlist lists it"),
            (true, true) => format!("restored {host}; it is in no allowlist"),
            (true, false) => format!("{host} is not suspended; nothing written"),
        };
        let value = if changed { render_suspended(&hosts.iter().cloned().collect::<Vec<_>>()) } else { l.raw("suspended").value.clone() };
        let claim = (!restore).then(|| format!("the proxy denies {host} now"));
        let pairs = vec![("host", host.clone()), ("action", (if restore { "restore" } else { "suspend" }).to_string())];
        apply_edit(&ctx, instance, Edit { what, lists: &l, param: "suspended", value, changed, deny: !restore, gone: !restore, message, claim, event: crate::bridge::audit::event::EGRESS_SUSPEND, pairs })
    })
}

fn reload(if_changed: bool) -> Result<()> {
    let ctx = Ctx::load()?;
    ctx.check_documents()?;
    let instance = ctx.instance()?;
    ctx.operator("egress reload")?;
    locked(&ctx.paths, || {
        let r = reload_proxy(&ctx, instance, if_changed, "ai-env egress reload", false);
        audit(&ctx.paths, crate::bridge::audit::event::EGRESS_RELOAD, &[("result", r.result().to_string())]);
        match &r {
            Reload::Applied { unchanged, line } => say(&format!("proxy {instance}: {} ({line})", if *unchanged { "unchanged since the last apply" } else { "applied" })),
            Reload::Stopped(state) => say(&format!("the proxy is {state}: it reads its parameters when it starts (`ai-env proxy start`)")),
            Reload::Refused(m) | Reload::FetchFailed(m) | Reload::StateUnknown(m) | Reload::Gone(m) | Reload::Failed(m) => {
                fail_closed_line(&r, false);
                return Err(CliError::Aws(format!("egress reload: {m}")));
            }
        }
        Ok(())
    })
}

fn env(shell: bool) -> Result<()> {
    let paths = Paths::resolve()?;
    let cfg = BridgeConfig::load(&paths)?.unwrap_or_default();
    cfg.aws.validate_egress()?;
    let state = read_infra_state(&paths)?;
    for (k, v) in proxy_env(&proxy_ip(&cfg, state.as_ref()), PROXY_PORT) {
        if shell {
            outln!("export {k}='{v}'");
        } else {
            outln!("{k}={v}");
        }
    }
    Ok(())
}

// ---- proxy stop / start / patch ---------------------------------------------------------

/// Every row of `state/vms` that may still run a VM with VPC egress: its
/// egress is not `internet` and it is not terminated (a row past its wall
/// counts too: the registry may lag the service), and every row file that
/// cannot be read. Named by file stem; no AWS call.
fn vpc_vms(paths: &Paths) -> Result<Vec<String>> {
    let dir = paths.vms();
    let entries = match std::fs::read_dir(&dir) {
        Ok(it) => it,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(CliError::Msg(format!("cannot list {}: {e}", dir.display()))),
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(stem) = name.to_str().and_then(|n| n.strip_suffix(".toml")).filter(|s| !s.starts_with('.')) else { continue };
        match read_regular_file(&dir.join(&name)) {
            Ok(None) => {}
            Ok(Some(text)) => match toml::from_str::<VmRow>(&text) {
                Ok(row) if row.egress == "internet" || row.status == RowStatus::Terminated => {}
                Ok(_) => out.push(stem.to_string()),
                Err(_) => out.push(format!("{stem} (unreadable)")),
            },
            Err(_) => out.push(format!("{stem} (unreadable)")),
        }
    }
    out.sort();
    Ok(out)
}

/// A registry row of a live VM with VPC egress (not terminated, its wall
/// not passed; a pending row counts): its stem, the first one found. While
/// one runs, the connector must have ENIs.
fn live_vpc_vm(paths: &Paths) -> std::result::Result<Option<String>, String> {
    let now = crate::wire::time::unix_now();
    let rows = list_rows(paths).map_err(|e| format!("state/vms: {e}"))?;
    Ok(rows.into_iter().find(|r| r.egress == "vpc" && r.status != RowStatus::Terminated && r.wall_left(now).is_none_or(|l| l > 0)).map(|r| r.stem()))
}

fn proxy_stop(yes: bool) -> Result<()> {
    let ctx = Ctx::load()?;
    let instance = ctx.instance()?;
    let vms = vpc_vms(&ctx.paths)?;
    if !vms.is_empty() && !yes {
        return Err(CliError::Policy(format!(
            "proxy stop: {} row(s) of state/vms may still run a VM with VPC egress, which would lose every egress: {}; terminate them (ai-env vm terminate ID, ai-env vm gc --yes) or pass --yes",
            vms.len(),
            vms.join(", ")
        )));
    }
    ctx.operator("proxy stop")?;
    live_proxy("proxy stop", instance)?;
    let now = ops::stop_instance(instance).map_err(aws("proxy stop"))?;
    audit(&ctx.paths, crate::bridge::audit::event::PROXY_STOP, &[("instance", instance.to_string()), ("vpc_vms", vms.len().to_string())]);
    note(&format!("proxy {instance}: {now}; waiting for stopped"));
    wait_state(instance, "stopped", ctx.wait(Wait::INSTANCE)).map_err(aws("proxy stop"))?;
    say(&format!("proxy {instance}: stopped; vpc VMs have no egress until `ai-env proxy start`"));
    Ok(())
}

/// Wait until `instance` is in `want` (`running`, `stopped`).
fn wait_state(instance: &str, want: &str, wait: Wait) -> std::result::Result<(), String> {
    let mut last = String::new();
    for n in 0..wait.tries.max(1) {
        if n > 0 {
            std::thread::sleep(wait.step);
        }
        let state = ops::instance_state(instance)?;
        if state == want {
            return Ok(());
        }
        if matches!(state.as_str(), "shutting-down" | "terminated") {
            return Err(format!("{instance} is {state}"));
        }
        last = state;
    }
    Err(format!("{instance} is not {want} after {} s (last state {last})", wait.budget().as_secs()))
}

/// Wait until the SSM agent of `instance` reports Online.
fn wait_online(instance: &str, wait: Wait) -> std::result::Result<(), String> {
    let mut last = String::from("not registered");
    for n in 0..wait.tries.max(1) {
        if n > 0 {
            std::thread::sleep(wait.step);
        }
        match ops::ssm_ping(instance)? {
            Some(p) if p == "Online" => return Ok(()),
            Some(p) => last = p,
            None => {}
        }
    }
    Err(format!("the SSM agent of {instance} is not Online after {} s ({last})", wait.budget().as_secs()))
}

/// A `--status` line and its pairs.
type StatusLine = (String, BTreeMap<String, String>);

/// One run of the status document (`rpm -q squid`, then
/// `ai-env-proxy-reload --status`): its `rpm -q squid` line (S10, F6:
/// `proxy patch`'s after line when SSM cut the patch's output), and the
/// `--status` line (the last `squid=` line) with its pairs, each `None` when
/// it printed none (no status line: it could not fetch the parameters).
fn status_line(ctx: &Ctx, instance: &str, comment: &str) -> std::result::Result<(Option<String>, Option<StatusLine>), String> {
    let inv = ops::run_document(instance, ProxyDoc::Status, comment, ctx.wait(Wait::STATUS))?;
    let (rpm, line) = split_status_output(&inv.stdout);
    let status = line.map(|l| parse_reload_status(l).map(|pairs| (l.to_string(), pairs))).transpose()?;
    Ok((rpm.map(str::to_string), status))
}

/// squid serves the current parameters: active, they parse, and they are
/// the set it was last configured with.
fn serving(st: &BTreeMap<String, String>) -> bool {
    let get = |k: &str| st.get(k).map(String::as_str);
    get("squid") == Some("active") && get("parse") == Some("ok") && get("applied") == Some("yes")
}

/// Wait until `--status` says squid serves the current parameters: the
/// status line. SSM refusing the command right after a start
/// (`InvalidInstanceId`) and a status run that printed nothing are retried.
fn wait_serving(ctx: &Ctx, instance: &str, wait: Wait) -> std::result::Result<String, String> {
    let mut last = String::new();
    for n in 0..wait.tries.max(1) {
        if n > 0 {
            std::thread::sleep(wait.step);
        }
        match status_line(ctx, instance, "ai-env proxy start") {
            Ok((_, Some((line, pairs)))) if serving(&pairs) => return Ok(line),
            Ok((_, Some((line, _)))) => last = line,
            Ok((_, None)) => last = "no status line (the parameters could not be fetched)".into(),
            Err(e) if e.contains("InvalidInstanceId") => last = e,
            Err(e) => return Err(e),
        }
    }
    Err(format!("squid does not serve the current parameters after {} s ({last}); a reload refused at boot leaves it stopped (fail closed): ai-env egress status", wait.budget().as_secs()))
}

fn proxy_start() -> Result<()> {
    let ctx = Ctx::load()?;
    ctx.check_documents()?;
    let instance = ctx.instance()?;
    ctx.operator("proxy start")?;
    live_proxy("proxy start", instance)?;
    let now = ops::start_instance(instance).map_err(aws("proxy start"))?;
    audit(&ctx.paths, crate::bridge::audit::event::PROXY_START, &[("instance", instance.to_string())]);
    note(&format!("proxy {instance}: {now}; waiting for running, SSM Online, then squid"));
    wait_state(instance, "running", ctx.wait(Wait::INSTANCE)).map_err(aws("proxy start"))?;
    wait_online(instance, ctx.wait(Wait::SSM_ONLINE)).map_err(aws("proxy start"))?;
    let line = wait_serving(&ctx, instance, ctx.wait(Wait::SQUID)).map_err(aws("proxy start"))?;
    say(&format!("proxy {instance}: running, SSM Online"));
    say(&line);
    Ok(())
}

/// The patch: AL2023 locks dnf to the release of the instance's AMI
/// (deterministic upgrades; the stack never replaces the proxy for a newer
/// AMI), so `--security` alone sees no newer package: `--releasever=latest`
/// takes the security updates of the newest release. The release package
/// and squid are printed before and after; squid restarts only when the
/// upgrade succeeded. S8 operators: `infra/proxy/documents/patch.json`'s
/// `runCommand` is exactly these lines (`the_proxy_documents_are_what_the_cli_sends`).
/// S10 (F6): SSM keeps only the first 24,000 characters of the output, which
/// dnf's alone could pass, cutting the after line: dnf writes to
/// [`PATCH_LOG`] on the proxy and only its last 20 lines are printed (on
/// stderr when it fails, its error the last line, and its exit status kept).
/// dnf runs under `timeout` (TERM after 1740 s, KILL 30 s later), inside the
/// document's [`ops::PATCH_EXEC_S`], so a hung upgrade still prints its tail
/// (exit 124; 137 after the KILL, which the kernel's out-of-memory kill of
/// dnf also gives, and `proxy patch` names both) before SSM would end the script: no
/// operator can read the log (ai-env-ops and ai-env-deployer send the three
/// proxy documents only, never `AWS-RunShellScript`, nor a session).
pub const PATCH_SCRIPT: [&str; 7] = [
    "set -e",
    r#"echo "before: $(rpm -q system-release) $(rpm -q squid)""#,
    "log=/var/log/ai-env-proxy-patch.log",
    r#"timeout -k 30 1740 dnf -y upgrade --security --releasever=latest >"$log" 2>&1 || { rc=$?; tail -n 20 "$log" >&2; exit "$rc"; }"#,
    r#"tail -n 20 "$log""#,
    r#"echo "after: $(rpm -q system-release) $(rpm -q squid)""#,
    "systemctl restart squid",
];

/// The proxy's log of the patch's last dnf run (S10, F6), which
/// [`PATCH_SCRIPT`] names on its `log=` line.
pub const PATCH_LOG: &str = "/var/log/ai-env-proxy-patch.log";

/// `proxy patch`'s after line when the patch's output has none (SSM cut it:
/// the patch document before S10 printed all of dnf's output): squid's
/// package from the status run that follows the patch (`rpm` is that run's
/// `rpm -q squid` line), else the patch's last line (S10, F6). Said before a
/// failed status run's error too: the patch itself succeeded.
fn cut_after_line(instance: &str, rpm: Option<&str>, last: &str) -> String {
    match rpm.map(str::trim).filter(|r| r.starts_with("squid-")) {
        Some(squid) => format!("after:  {squid} (from the status run; SSM cut the patch's output)"),
        None => format!("patched {instance} (no after line: {last})"),
    }
}

/// The patch's `before:` and `after:` lines (what follows each marker), the
/// first of each in its output.
fn patch_lines(stdout: &str) -> (Option<String>, Option<String>) {
    let marked = |m: &str| stdout.lines().map(str::trim).find_map(|l| l.strip_prefix(m)).map(str::to_string);
    (marked("before: "), marked("after: "))
}

fn proxy_patch() -> Result<()> {
    let ctx = Ctx::load()?;
    ctx.check_documents()?;
    let instance = ctx.instance()?;
    ctx.operator("proxy patch")?;
    let state = live_proxy("proxy patch", instance)?;
    if state != "running" {
        return Err(CliError::Aws(format!("proxy patch: the proxy {instance} is {state}: `ai-env proxy start` first")));
    }
    note(&format!("patching {instance} through SSM: dnf -y upgrade --security --releasever=latest (its output in {PATCH_LOG}), then systemctl restart squid"));
    let inv: Invocation = ops::run_document(instance, ProxyDoc::Patch, "ai-env proxy patch", ctx.wait(Wait::PATCH)).map_err(aws("proxy patch"))?;
    let ok = inv.succeeded();
    audit(&ctx.paths, crate::bridge::audit::event::PROXY_PATCH, &[("instance", instance.to_string()), ("result", if ok { "ok".to_string() } else { format!("{} exit {}", inv.status, inv.code) })]);
    patch_report(instance, &inv, || status_line(&ctx, instance, "ai-env proxy patch"), say)
}

/// What `proxy patch` says once the patch document ran, each line to `out`:
/// the before line; then, when the patch succeeded, its after line, the
/// status run (`status_run`: the status document after the restart), the
/// after line from that run when SSM cut the patch's ([`cut_after_line`],
/// S10, F6), and the status line, which must say squid serves the current
/// parameters. Apart from SSM and stdout, so a unit test runs it.
fn patch_report(instance: &str, inv: &Invocation, status_run: impl FnOnce() -> std::result::Result<(Option<String>, Option<StatusLine>), String>, mut out: impl FnMut(&str)) -> Result<()> {
    let (before, after) = patch_lines(&inv.stdout);
    if let Some(b) = &before {
        out(&format!("before: {b}"));
    }
    if !inv.succeeded() {
        // PATCH_SCRIPT runs dnf under `timeout -k 30 1740`: 124 is that bound for certain; 137 is a KILL, timeout's 30 s
        // past it or the kernel's (out of memory on the proxy's 512 MiB).
        let why = match inv.code {
            124 => " (dnf did not finish within the patch's 1740 s bound: timeout ended it)",
            137 => " (dnf was killed: timeout's KILL 30 s past the patch's 1740 s bound, or the kernel's, e.g. out of memory)",
            _ => "",
        };
        return Err(CliError::Aws(format!("proxy patch: the patch ended {} (exit {}){why}: {}", inv.status, inv.code, inv.last_line())));
    }
    if let Some(a) = &after {
        out(&format!("after:  {a}{}", if before.as_ref() == Some(a) { " (the release and squid unchanged)" } else { "" }));
    }
    let run = status_run();
    if after.is_none() {
        out(&cut_after_line(instance, run.as_ref().ok().and_then(|(rpm, _)| rpm.as_deref()), inv.last_line()));
    }
    let (_, status) = run.map_err(aws("proxy patch"))?;
    match status {
        Some((line, pairs)) => {
            out(&line);
            if !serving(&pairs) {
                return Err(CliError::Aws(format!("proxy patch: squid does not serve the current parameters after the restart ({line}): ai-env egress status")));
            }
            Ok(())
        }
        None => Err(CliError::Aws("proxy patch: `ai-env-proxy-reload --status` printed no line after the restart (the parameters could not be fetched): ai-env egress status".into())),
    }
}

// ---- egress status ----------------------------------------------------------------------

/// One check's verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Ok,
    Drift,
    /// Not verified (a call failed, an answer was incomplete): exit 7 unless something drifted.
    Unknown,
    /// Not checked because the proxy is stopped: shown as unknown, never a failure.
    Skipped,
}

impl Verdict {
    fn label(self) -> &'static str {
        match self {
            Verdict::Ok => "ok",
            Verdict::Drift => "DRIFT",
            Verdict::Unknown | Verdict::Skipped => "unknown",
        }
    }
}

type Judged = (Verdict, String);

fn ok(detail: impl Into<String>) -> Judged {
    (Verdict::Ok, detail.into())
}

fn unknown(detail: impl Into<String>) -> Judged {
    (Verdict::Unknown, detail.into())
}

/// `Ok(detail)` when `problems` is empty, else drift naming them all.
fn verdict(problems: &[String], detail: impl Into<String>) -> Judged {
    if problems.is_empty() {
        ok(detail)
    } else {
        (Verdict::Drift, problems.join("; "))
    }
}

struct Row {
    check: &'static str,
    verdict: Verdict,
    detail: String,
}

#[derive(Default)]
struct Report {
    rows: Vec<Row>,
    /// The facts of the `get-network-connector` answer the `connector` row
    /// judged ok (what `egress check` binds a pass to); `None` otherwise.
    connector_facts: Option<super::ConnectorFacts>,
    /// What squid serves ([`judge_served_parameters`]): the effective
    /// allowlist `egress check` judges `proxy-github` by; `None` unless the
    /// `parameters` row was ok against a status line saying squid serves
    /// them ([`serving`]: active, parse ok, `applied=yes`).
    allowlist: Option<BTreeSet<String>>,
}

impl Report {
    fn push(&mut self, check: &'static str, (verdict, detail): Judged) {
        self.rows.push(Row { check, verdict, detail });
    }

    /// `judge` over the answer, or unknown with the call's error.
    fn call<T>(&mut self, check: &'static str, r: std::result::Result<T, String>, judge: impl FnOnce(T) -> Judged) {
        match r {
            Ok(v) => self.push(check, judge(v)),
            Err(e) => self.push(check, unknown(e)),
        }
    }

    fn named(&self, f: impl Fn(Verdict) -> bool) -> Vec<&'static str> {
        self.rows.iter().filter(|r| f(r.verdict)).map(|r| r.check).collect()
    }
}

fn strs(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

fn list(v: &[String]) -> String {
    format!("[{}]", v.join(", "))
}

/// The connector: ACTIVE, its last update successful (or none), and its
/// VPC egress configuration exactly the stack's VM subnet and security
/// group, `[MicroVm]`, and `protocol` ([`Network::protocol`]).
fn judge_connector(doc: &Value, configured: &str, recorded: Option<&str>, subnet: &str, vm_sg: &str, protocol: &str) -> Judged {
    let mut p = Vec::new();
    let reason = |code: &str, why: &str| {
        let r = [text(doc, code), text(doc, why)].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(": ");
        if r.is_empty() {
            String::new()
        } else {
            format!(" ({r})")
        }
    };
    let state = text(doc, "State");
    if state != "ACTIVE" {
        p.push(format!("State {}{}", if state.is_empty() { "?" } else { state }, reason("StateReasonCode", "StateReason")));
    }
    match text(doc, "LastUpdateStatus") {
        "" | "Successful" => {}
        s => p.push(format!("LastUpdateStatus {s}{}", reason("LastUpdateStatusReasonCode", "LastUpdateStatusReason"))),
    }
    let arn = text(doc, "Arn");
    if normalize_connector(arn) != normalize_connector(configured) {
        p.push(format!("Arn {arn:?} is not [aws].egress_connector_arn {configured}"));
    }
    if let Some(r) = recorded.filter(|r| normalize_connector(r) != normalize_connector(configured)) {
        p.push(format!("state/infra.toml records connector_arn {r}: {HINT}"));
    }
    match doc.get("Configuration").and_then(|c| c.get("VpcEgressConfiguration")) {
        None => p.push("no Configuration.VpcEgressConfiguration".into()),
        Some(c) => {
            for (key, want) in [("SubnetIds", vec![subnet.to_string()]), ("SecurityGroupIds", vec![vm_sg.to_string()]), ("AssociatedComputeResourceTypes", vec!["MicroVm".to_string()])] {
                let got = strs(c.get(key));
                if got != want {
                    p.push(format!("{key} {}, not exactly {}", list(&got), list(&want)));
                }
            }
            if text(c, "NetworkProtocol") != protocol {
                p.push(format!("NetworkProtocol {:?}, not {protocol}", text(c, "NetworkProtocol")));
            }
        }
    }
    verdict(&p, format!("ACTIVE, {subnet}, {vm_sg}, {protocol}, [MicroVm]"))
}

/// The ENIs in the VM subnet (the connector's): each exactly in the VM
/// security group, without a public address, and without IPv6 but at most
/// one address of the VMs' own network `ipv6` (its /64, once they have it),
/// whenever there are any. None at all is drift only while a registry row says a vpc VM runs
/// (`live_vm`) with the connector ACTIVE: the ENIs may exist only while one
/// runs (unmeasured; T5.1 measures it), so an idle stack's empty subnet is
/// skipped, never drift.
fn judge_enis(doc: &Value, vm_sg: &str, connector_active: bool, live_vm: &std::result::Result<Option<String>, String>, ipv6: Option<Ipv6Addr>) -> Judged {
    let listed = doc.get("NetworkInterfaces").and_then(Value::as_array);
    let enis = listed.map_or(&[][..], Vec::as_slice);
    if enis.is_empty() {
        let why = if listed.is_none() { "the answer lists no NetworkInterfaces" } else { "no ENI in the VM subnet" };
        return match (connector_active, live_vm) {
            (false, _) => unknown(format!("{why} (the connector is not ACTIVE)")),
            (true, Ok(Some(vm))) => (Verdict::Drift, format!("{why}, but the connector is ACTIVE and the vpc VM {vm} runs")),
            (true, Ok(None)) if listed.is_some() => (Verdict::Skipped, "no connector ENI (they may exist only while a vpc VM runs; T5.1 measures it)".into()),
            (true, Ok(None)) => unknown(why),
            (true, Err(e)) => unknown(format!("{why}; whether a vpc VM runs is unknown ({e})")),
        };
    }
    let mut p = Vec::new();
    let mut ips = Vec::new();
    for e in enis {
        let id = text(e, "NetworkInterfaceId");
        let mut groups: Vec<String> = arr(e, "Groups").iter().map(|g| text(g, "GroupId").to_string()).collect();
        groups.sort();
        if groups != [vm_sg] {
            p.push(format!("{id} has groups {}, not exactly [{vm_sg}]", list(&groups)));
        }
        let on = ipv6_on(e);
        let of_the_vms = |a: &String| ipv6.is_some_and(|first| a.parse().is_ok_and(|ip| in_ipv6_network(ip, first, 64)));
        if !(on.is_empty() || matches!(&on[..], [one] if of_the_vms(one))) {
            p.push(format!("{id} has the IPv6 addresses {}, {}", list(&on), ipv6.map_or_else(|| "and the VMs have none".to_string(), |first| format!("not at most one of the VMs' {first}/64"))));
        }
        if let Some(public) = e.get("Association").map(|a| text(a, "PublicIp")).filter(|ip| !ip.is_empty()) {
            p.push(format!("{id} has the public address {public}"));
        }
        let mut own: Vec<&str> = arr(e, "PrivateIpAddresses").iter().map(|a| text(a, "PrivateIpAddress")).filter(|ip| !ip.is_empty()).collect();
        if own.is_empty() && !text(e, "PrivateIpAddress").is_empty() {
            own.push(text(e, "PrivateIpAddress"));
        }
        ips.extend(own.into_iter().map(str::to_string));
    }
    verdict(&p, format!("{} ENI(s), {}, groups [{vm_sg}]", enis.len(), ips.join(", ")))
}

/// The IPv6 addresses of an interface, and the prefixes delegated to it.
fn ipv6_on(interface: &Value) -> Vec<String> {
    let texts = |list: &str, key: &str| arr(interface, list).iter().map(|a| text(a, key).to_string()).collect::<Vec<_>>();
    [texts("Ipv6Addresses", "Ipv6Address"), texts("Ipv6Prefixes", "Ipv6Prefix")].concat()
}

/// An IPv6 network as AWS writes one: its address and its prefix length.
fn ipv6_net(cidr: &str) -> Option<(Ipv6Addr, u8)> {
    let (address, length) = cidr.split_once('/')?;
    Some((address.parse().ok()?, length.parse().ok()?))
}

/// The IPv6 blocks that a VPC or a subnet has or is getting, and the state of each.
fn ipv6_blocks(of: &Value) -> Vec<(&str, &str)> {
    arr(of, "Ipv6CidrBlockAssociationSet")
        .iter()
        .map(|a| (text(a, "Ipv6CidrBlock"), a.get("Ipv6CidrBlockState").map(|s| text(s, "State")).unwrap_or("")))
        .filter(|(_, state)| !matches!(*state, "disassociated" | "failed"))
        .collect()
}

/// Whether the VPC has the IPv6 block that the state records (its first address), a /56 of Amazon's, and no other; none
/// recorded: no block at all. `Err` says what the VPC has instead.
fn vpc_ipv6(vpc: &Value, recorded: Option<Ipv6Addr>) -> std::result::Result<(), String> {
    let blocks = ipv6_blocks(vpc);
    let amazons = |block: &str| arr(vpc, "Ipv6CidrBlockAssociationSet").iter().any(|a| text(a, "Ipv6CidrBlock") == block && text(a, "Ipv6Pool") == "Amazon");
    let has = list(&blocks.iter().map(|(block, state)| format!("{block} ({state})")).collect::<Vec<_>>());
    match (recorded, &blocks[..]) {
        (None, []) => Ok(()),
        (None, _) => Err(format!("IPv6 blocks {has}, and state/infra.toml records none: {HINT}")),
        (Some(first), [(block, "associated")]) if amazons(block) && ipv6_net(block) == Some((first, 56)) => Ok(()),
        (Some(first), _) => Err(format!("IPv6 blocks {has}, not exactly Amazon's {first}/56 (state/infra.toml's vpc_ipv6_block)")),
    }
}

/// Every field a route can send traffic to.
const ROUTE_TARGETS: [&str; 10] =
    ["GatewayId", "NatGatewayId", "TransitGatewayId", "VpcPeeringConnectionId", "NetworkInterfaceId", "InstanceId", "EgressOnlyInternetGatewayId", "LocalGatewayId", "CarrierGatewayId", "CoreNetworkArn"];

/// Where a route goes (every target field set, joined).
fn route_target(r: &Value) -> String {
    let t: Vec<&str> = ROUTE_TARGETS.iter().map(|k| text(r, k)).filter(|t| !t.is_empty()).collect();
    if t.is_empty() {
        "?".to_string()
    } else {
        t.join("+")
    }
}

fn route_destination(r: &Value) -> String {
    ["DestinationCidrBlock", "DestinationIpv6CidrBlock", "DestinationPrefixListId"].iter().map(|k| text(r, k)).filter(|t| !t.is_empty()).collect::<Vec<_>>().join("+")
}

/// A `local` route of the VPC: its only target is `local` and its only
/// destination one of the VPC's CIDRs. AWS adds the one of the VPC's IPv6
/// block to every route table, the VMs' too; it leads nowhere from a subnet
/// without IPv6.
fn is_local_route(r: &Value, cidrs: &[String]) -> bool {
    let to = route_destination(r);
    route_target(r) == "local" && cidrs.iter().any(|c| *c == to || ipv6_net(c).is_some_and(|block| ipv6_net(&to) == Some(block)))
}

/// The CIDRs of the VPC (its primary block and every associated one, IPv6 too).
fn vpc_cidrs(doc: &Value, vpc: &str) -> Vec<String> {
    let Some(v) = arr(doc, "Vpcs").iter().find(|v| text(v, "VpcId") == vpc) else { return Vec::new() };
    let mut out: Vec<String> = std::iter::once(text(v, "CidrBlock"))
        .chain(arr(v, "CidrBlockAssociationSet").iter().filter(|a| a.get("CidrBlockState").is_none_or(|s| text(s, "State") == "associated")).map(|a| text(a, "CidrBlock")))
        .chain(ipv6_blocks(v).into_iter().filter(|(_, state)| *state == "associated").map(|(block, _)| block))
        .filter(|c| !c.is_empty())
        .map(str::to_string)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The VM subnet's effective route table (its explicit association, else
/// the VPC's main table) has `local` routes of the VPC's CIDRs only and no
/// route propagation.
fn judge_route_table(doc: &Value, subnet: &str, cidrs: &[String]) -> Judged {
    let tables = arr(doc, "RouteTables");
    let associated = |t: &Value, pick: &dyn Fn(&Value) -> bool| arr(t, "Associations").iter().any(|a| pick(a) && a.get("AssociationState").is_none_or(|s| text(s, "State") == "associated"));
    let explicit = tables.iter().find(|t| associated(t, &|a| text(a, "SubnetId") == subnet));
    let (table, how) = match explicit {
        Some(t) => (t, "explicit"),
        None => match tables.iter().find(|t| associated(t, &|a| a.get("Main").and_then(Value::as_bool) == Some(true))) {
            Some(t) => (t, "the VPC's main table"),
            None => return (Verdict::Drift, format!("no route table of the VPC applies to {subnet}")),
        },
    };
    let id = text(table, "RouteTableId");
    let routes = arr(table, "Routes");
    let mut p: Vec<String> = routes.iter().filter(|r| !is_local_route(r, cidrs)).map(|r| format!("{id} ({how}) routes {} → {}", route_destination(r), route_target(r))).collect();
    if !arr(table, "PropagatingVgws").is_empty() {
        p.push(format!("{id} ({how}) propagates routes from a virtual private gateway"));
    }
    verdict(&p, format!("{id} ({how}): local only ({})", routes.iter().map(route_destination).collect::<Vec<_>>().join(", ")))
}

/// The routes of a table but the VPC's own `local` ones, each as (destination, target).
fn other_routes(table: &Value, cidrs: &[String]) -> Vec<(String, String)> {
    arr(table, "Routes").iter().filter(|r| !is_local_route(r, cidrs)).map(|r| (route_destination(r), route_target(r))).collect()
}

/// A route a table has to have: to a network, or to a service's prefix list (`pl-`, whose id no state records), by a
/// target's whole id or by its kind (`eigw-`).
struct Way {
    to: String,
    by: String,
}

impl Way {
    fn new(to: impl Into<String>, by: impl Into<String>) -> Way {
        Way { to: to.into(), by: by.into() }
    }

    fn is(&self, (to, target): &(String, String)) -> bool {
        let there = if self.to == "pl-" { to.starts_with("pl-") && !to.contains('+') } else { *to == self.to || ipv6_net(&self.to).is_some_and(|net| ipv6_net(to) == Some(net)) };
        there && (*target == self.by || (self.by.ends_with('-') && target.starts_with(&self.by) && !target.contains('+')))
    }
}

/// What of `table`'s routes is not exactly the VPC's own and `ways`, once each; a table that takes routes from a virtual
/// private gateway is not either.
fn route_problems(table: &Value, ways: &[Way], cidrs: &[String]) -> Vec<String> {
    let routes = other_routes(table, cidrs);
    let mut p: Vec<String> = routes.iter().filter(|r| !ways.iter().any(|w| w.is(r))).map(|(to, target)| format!("routes {to} → {target}")).collect();
    for w in ways {
        match routes.iter().filter(|r| w.is(r)).count() {
            1 => {}
            0 => p.push(format!("has no route {} → {}", w.to, w.by)),
            n => p.push(format!("has {n} routes {} → {}", w.to, w.by)),
        }
    }
    if !arr(table, "PropagatingVgws").is_empty() {
        p.push("propagates routes from a virtual private gateway".into());
    }
    p
}

/// The private relay's route table, by what it alone has: `::/0` to an egress-only gateway. No output names its id.
fn relay_table<'a>(doc: &'a Value, cidrs: &[String]) -> Option<&'a Value> {
    let out = Way::new("::/0", "eigw-");
    arr(doc, "RouteTables").iter().find(|t| other_routes(t, cidrs).iter().any(|r| out.is(r)))
}

/// The subnets explicitly associated with a route table.
fn subnets_of(table: &Value) -> Vec<&str> {
    arr(table, "Associations").iter().filter(|a| a.get("AssociationState").is_none_or(|s| text(s, "State") == "associated")).map(|a| text(a, "SubnetId")).filter(|s| !s.is_empty()).collect()
}

/// IPv6 leads out of the VPC from the private relay's route table alone ([`relay_table`], whose routes are the row
/// `relay-routes`), and from no table before its network exists. Every other table, the VPC's main one, the proxy's and the
/// VMs' included, has no IPv6 route but the VPC's own `local` one.
fn judge_ipv6_routes(doc: &Value, net: &Network, cidrs: &[String]) -> Judged {
    let relays = net.ipv6.and_then(|_| relay_table(doc, cidrs)).map(|t| text(t, "RouteTableId"));
    let mut p = Vec::new();
    if net.ipv6.is_some() && relays.is_none() {
        p.push("no route table has the private relay's way out, ::/0 to an egress-only gateway".to_string());
    }
    for table in arr(doc, "RouteTables").iter().filter(|t| Some(text(t, "RouteTableId")) != relays) {
        p.extend(other_routes(table, cidrs).iter().filter(|(to, _)| to.contains(':')).map(|(to, target)| format!("{} routes {to} → {target}", text(table, "RouteTableId"))));
    }
    verdict(&p, relays.map_or_else(|| "no IPv6 route but the VPC's own".to_string(), |id| format!("{id} alone, the private relay's, has IPv6 routes out of the VPC")))
}

/// The private relay's route table: `::/0` to the egress-only gateway, with the bastion one route to its address over the
/// peering, the two free endpoints' prefix lists, no IPv4 route to the internet; and it is the table of one subnet, not
/// the VMs' (`vm_subnet`), nor the proxy's table (`proxy`) nor the VPC's main one.
fn judge_relay_routes(doc: &Value, net: &Network, cidrs: &[String], vm_subnet: &str, proxy: Option<&str>, endpoints: &[&str]) -> Judged {
    let Some(table) = relay_table(doc, cidrs) else {
        return (Verdict::Drift, "no route table has the private relay's way out, ::/0 to an egress-only gateway".to_string());
    };
    let id = text(table, "RouteTableId");
    let mut ways = vec![Way::new("::/0", "eigw-")];
    ways.extend(net.bastion.map(|b| Way::new(format!("{b}/128"), "pcx-")));
    ways.extend(endpoints.iter().map(|e| Way::new("pl-", *e)));
    let mut p: Vec<String> = route_problems(table, &ways, cidrs).into_iter().map(|what| format!("{id} {what}")).collect();
    let subnets = subnets_of(table);
    if arr(table, "Associations").iter().any(|a| a.get("Main").and_then(Value::as_bool) == Some(true)) || Some(id) == proxy || subnets.contains(&vm_subnet) {
        p.push(format!("{id} is not the relay's own table"));
    }
    if subnets.len() != 1 {
        p.push(format!("{id} is the table of {} subnets, not of the relay's alone", subnets.len()));
    }
    let detail = other_routes(table, cidrs).iter().map(|(to, target)| format!("{to} → {target}")).collect::<Vec<_>>().join(", ");
    verdict(&p, format!("{id}: {detail}; no IPv4 route to the internet"))
}

/// The proxy's route table (`id`): out to the internet gateway over IPv4, the transcript store's endpoint, nothing else.
fn judge_proxy_routes(doc: &Value, id: &str, cidrs: &[String], s3: Option<&str>) -> Judged {
    let Some(table) = arr(doc, "RouteTables").iter().find(|t| text(t, "RouteTableId") == id) else {
        return (Verdict::Drift, format!("{id} is not a route table of the VPC"));
    };
    let ways: Vec<Way> = std::iter::once(Way::new("0.0.0.0/0", "igw-")).chain(s3.map(|e| Way::new("pl-", e))).collect();
    let p: Vec<String> = route_problems(table, &ways, cidrs).into_iter().map(|what| format!("{id} {what}")).collect();
    verdict(&p, format!("{id}: 0.0.0.0/0 to the internet gateway{}", if s3.is_some() { " and the S3 endpoint's prefix list" } else { "" }))
}

/// A security group's permissions, one string per (protocol, port, peer):
/// `tcp 3128 sg:sg-…`, `udp 53 cidr:1.1.1.1/32`, `all all cidr6:::/0`.
fn flat_rules(perms: &[Value]) -> Vec<String> {
    let mut out = Vec::new();
    for perm in perms {
        let proto = match text(perm, "IpProtocol") {
            "-1" => "all",
            "58" => "icmpv6",
            p => p,
        };
        let port = match (perm.get("FromPort").and_then(Value::as_i64), perm.get("ToPort").and_then(Value::as_i64)) {
            // ICMP has no ports: the two numbers are its type and its code, -1 for any.
            (Some(kind), Some(code)) if proto.starts_with("icmp") && kind >= 0 => format!("type-{kind}{}", if code >= 0 { format!("-code-{code}") } else { String::new() }),
            (Some(a), Some(b)) if a == b && a >= 0 => a.to_string(),
            (Some(a), Some(b)) if a >= 0 => format!("{a}-{b}"),
            _ => "all".to_string(),
        };
        let mut peers: Vec<String> = Vec::new();
        peers.extend(arr(perm, "IpRanges").iter().map(|r| format!("cidr:{}", text(r, "CidrIp"))));
        peers.extend(arr(perm, "Ipv6Ranges").iter().map(|r| format!("cidr6:{}", text(r, "CidrIpv6"))));
        peers.extend(arr(perm, "PrefixListIds").iter().map(|r| format!("pl:{}", text(r, "PrefixListId"))));
        peers.extend(arr(perm, "UserIdGroupPairs").iter().map(|r| format!("sg:{}", text(r, "GroupId"))));
        if peers.is_empty() {
            peers.push("no-peer".into());
        }
        out.extend(peers.into_iter().map(|peer| format!("{proto} {port} {peer}")));
    }
    out.sort();
    out
}

/// `direction: unexpected …; missing …` when `got` is not exactly `want`.
fn rule_diff(direction: &str, got: &[String], want: &[String]) -> Option<String> {
    let mut want = want.to_vec();
    want.sort();
    if got == want.as_slice() {
        return None;
    }
    let extra: Vec<&str> = got.iter().filter(|g| !want.contains(g)).map(String::as_str).collect();
    let missing: Vec<&str> = want.iter().filter(|w| !got.contains(w)).map(String::as_str).collect();
    let mut parts = Vec::new();
    if !extra.is_empty() {
        parts.push(format!("unexpected {}", extra.join(", ")));
    }
    if !missing.is_empty() {
        parts.push(format!("missing {}", missing.join(", ")));
    }
    if parts.is_empty() {
        parts.push(format!("a rule twice ({})", got.join(", ")));
    }
    Some(format!("{direction}: {}", parts.join("; ")))
}

// ---- S13: the relay (plans/s13-contracts.md §I-infra.4.8) ----

/// What `state/infra.toml` says of the network around the relays: what the rows of the VPC, the routes, the groups, the
/// network ACL, the connector and the peering expect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Network {
    entrances: Entrances,
    /// The first address of the VPC's IPv6 block and what the stack makes of the block; none in a stack from before the
    /// private relay's network, which has no IPv6 at all.
    ipv6: Option<(Ipv6Addr, Ipv6Plan)>,
    /// The bastion's private address, from the day its peering is accepted.
    bastion: Option<Ipv6Addr>,
    /// The VMs have IPv6 once the private relay's server exists ([`VMS_HAVE_IPV6`]).
    dual: bool,
}

impl Network {
    fn of(state: &InfraState, dual: bool) -> std::result::Result<Network, String> {
        let entrances = state.entrances()?;
        let ipv6 = match state.vpc_ipv6_block.as_deref() {
            None if entrances.has_private() => return Err(format!("state/infra.toml records the private relay without vpc_ipv6_block: {HINT}")),
            None => None,
            Some(block) => Some(ipv6_net(block).map(|(first, _)| first).zip(Ipv6Plan::of(block)).ok_or_else(|| format!("state/infra.toml's vpc_ipv6_block {block:?} is no /56 of the internet's addresses: {HINT}"))?),
        };
        if let (Some((_, plan)), Some(address)) = (ipv6, state.relay_address.as_deref()) {
            if address.parse() != Ok(plan.address) {
                return Err(format!("state/infra.toml's relay_address {address:?} is not {}, the relay's in vpc_ipv6_block: {HINT}", plan.address));
            }
        }
        let bastion = match state.bastion_ipv6.as_deref() {
            None => None,
            Some(b) => Some(
                b.parse()
                    .ok()
                    .filter(|ip| is_global_ipv6(*ip) && ipv6.is_some_and(|(first, _)| !in_ipv6_network(*ip, first, 56)))
                    .ok_or_else(|| format!("state/infra.toml's bastion_ipv6 {b:?} is no IPv6 address outside the VPC: {HINT}"))?,
            ),
        };
        Ok(Network { entrances, ipv6, bastion, dual })
    }

    /// The first address of the VMs' own IPv6 network, a /64, once they have one.
    fn vms(&self) -> Option<Ipv6Addr> {
        self.ipv6.filter(|_| self.dual && self.entrances.has_private()).map(|(_, plan)| plan.vms)
    }

    /// The protocol of the VMs' connector.
    fn protocol(&self) -> &'static str {
        if self.vms().is_some() { "DualStack" } else { "IPv4" }
    }

    /// The VMs' ways to the relays, each as a rule's peer and a port: the old one's private port while it exists, the
    /// private one's from the day its server does, with the messenger that one's port too. None in a stack before S13.
    fn vm_ways(&self, relay: &RelayState<'_>, messenger: &MessengerState<'_>) -> Vec<(String, u16)> {
        if *relay == RelayState::Absent {
            return Vec::new();
        }
        let mut ways = Vec::new();
        if self.entrances.has_old() {
            ways.push((format!("cidr:{RELAY_IP}/32"), RELAY_PORT));
        }
        if let Some((_, plan)) = self.ipv6.filter(|_| self.entrances.has_private()) {
            let peer = if self.dual { format!("cidr6:{}/128", plan.address) } else { format!("cidr:{PRIVATE_RELAY_IP}/32") };
            ways.push((peer.clone(), RELAY_PORT));
            if *messenger != MessengerState::Absent {
                ways.push((peer, MESSENGER_PORT));
            }
        }
        ways
    }
}

/// S13: a relay as `state/infra.toml` records it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RelayRecorded<'a> {
    pub instance: &'a str,
    pub sg: &'a str,
    /// Its fixed private address.
    pub ip: &'static str,
    /// The private relay's one IPv6 address; the old relay has none.
    pub ipv6: Option<Ipv6Addr>,
    /// The old relay's Elastic IP; the private relay may have no public address.
    pub public_ip: Option<&'a str>,
}

/// S13: what the relay rows expect.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RelayState<'a> {
    /// No relay key at all: a stack before S13 (S12's VM rules; the relay rows skipped).
    Absent,
    Recorded(RelayRecorded<'a>),
    /// A partial or malformed record, and why: the VM rules expect the relay (fail closed); the relay rows are unknown.
    Malformed(String),
}

/// The relay rows' text on a state without the relay (skipped: shown unknown, so `egress check` cannot pass on it).
const RELAY_ABSENT: &str = "no relay recorded in state/infra.toml (a stack before S13): not checked";

impl<'a> RelayState<'a> {
    /// I-R56: `Absent` when none of `relay_instance_id`, `relay_security_group_id` and `relay_private_ip` is set
    /// (trimmed, non-empty) and the state knows no `relay_entrances`; `Recorded` when all three are, the instance an `i-`
    /// id and the group an `sg-` id ([`is_aws_id`]), the private address exactly that of the relay `relay_entrances`
    /// names ([`Entrances::relay_ip`]), the private relay's IPv6 address known, and `relay_public_ip` absent or a
    /// dotted-quad IPv4 address; anything else `Malformed`.
    pub(crate) fn of(state: &'a InfraState) -> RelayState<'a> {
        let set = |v: &'a Option<String>| v.as_deref().map(str::trim).filter(|v| !v.is_empty());
        let entrances = match state.entrances() {
            Ok(e) => e,
            Err(why) => return RelayState::Malformed(why),
        };
        let ipv6 = match entrances.has_private().then(|| super::private_relay(Some(state))).transpose() {
            Ok(ip) => ip,
            Err(why) => return RelayState::Malformed(why),
        };
        let (ip, public_ip) = (entrances.relay_ip(), set(&state.relay_public_ip));
        match (set(&state.relay_instance_id), set(&state.relay_security_group_id), set(&state.relay_private_ip)) {
            (None, None, None) if state.relay_entrances.is_none() => RelayState::Absent,
            (Some(instance), Some(sg), Some(private))
                if is_aws_id(instance, "i-") && is_aws_id(sg, "sg-") && private == ip && public_ip.is_none_or(|p| p.parse::<std::net::Ipv4Addr>().is_ok()) =>
            {
                RelayState::Recorded(RelayRecorded { instance, sg, ip, ipv6, public_ip: public_ip.filter(|_| !entrances.has_private()) })
            }
            _ => RelayState::Malformed(format!(
                "state/infra.toml records the relay partially or malformed (relay_instance_id, relay_security_group_id and relay_private_ip: all three or none, the last exactly {ip}): {HINT}"
            )),
        }
    }

    /// The old relay while it exists beside the private one: its instance id and Elastic IP from the state, its group
    /// `sg` by its name from the VPC's groups. `None`: it is the recorded relay, or no longer exists.
    fn old(state: &'a InfraState, sg: Option<&'a str>) -> Option<std::result::Result<RelayRecorded<'a>, String>> {
        let entrances = state.entrances().ok()?;
        if !(entrances.has_old() && entrances.has_private()) {
            return None;
        }
        let instance = state.relay_old_instance_id.as_deref().map(str::trim).filter(|i| is_aws_id(i, "i-"));
        Some(match (instance, sg) {
            (Some(instance), Some(sg)) => Ok(RelayRecorded { instance, sg, ip: RELAY_IP, ipv6: None, public_ip: state.relay_public_ip.as_deref() }),
            (None, _) => Err(format!("state/infra.toml has no relay_old_instance_id: {HINT}")),
            (_, None) => Err(format!("which group is {RELAY_GROUP} is not known (see old-relay-sg)")),
        })
    }
}

/// The messenger's part of the network as `state/infra.toml` records it. The relay and the proxy's route table are
/// recorded by themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MessengerState<'a> {
    /// None of its three keys: a stack without `MESSENGER=on`, where its port and its endpoint are drift.
    Absent,
    /// Its gateway endpoint for DynamoDB and the canonical hash of that endpoint's policy.
    Recorded { endpoint: &'a str, policy: &'a str },
    /// A partial or malformed record, and why: the rows that depend on it are unknown.
    Malformed(String),
}

impl MessengerState<'_> {
    /// `Recorded` when `messenger_table`, `dynamodb_endpoint_id` (a `vpce-` id) and `dynamodb_endpoint_policy_sha256`
    /// (64 hex digits) are all set, `Absent` when none is, anything else `Malformed`.
    fn of(state: &InfraState) -> MessengerState<'_> {
        match (state.messenger_table.as_deref(), state.dynamodb_endpoint_id.as_deref(), state.dynamodb_endpoint_policy_sha256.as_deref()) {
            (None, None, None) => MessengerState::Absent,
            (Some(_), Some(endpoint), Some(policy)) if is_aws_id(endpoint, "vpce-") && is_sha256_hex(policy) => MessengerState::Recorded { endpoint, policy },
            _ => MessengerState::Malformed(format!(
                "state/infra.toml records the messenger partially or malformed (messenger_table, dynamodb_endpoint_id and a 64-hex dynamodb_endpoint_policy_sha256: all three or none): {HINT}"
            )),
        }
    }
}

/// S13: who answers on a relay's address (I-R59): no interface is `ok` (the
/// relay instance is gone or being replaced: doctor's row is about
/// availability, LD-I9); else exactly one, that relay instance's, holding
/// exactly the relay's group, the source/destination check on. The old relay
/// has its recorded public address (when both are known) and no IPv6; the
/// private one exactly its one IPv6 address and never a public address. With
/// `subnet` (the one of the private relay's route table) the interface is in
/// it. A malformed answer is unknown.
fn judge_relay_endpoint(doc: &Value, relay: &RelayRecorded<'_>, subnet: Option<&str>) -> Judged {
    let ip = relay.ip;
    let Some(enis) = doc.get("NetworkInterfaces").and_then(Value::as_array) else {
        return unknown("the describe-network-interfaces answer has no NetworkInterfaces list");
    };
    let Some(eni) = enis.first() else {
        return ok(format!("nothing holds {ip}: the VMs' relay port reaches no one (the relay instance is gone or being replaced: ai-env doctor)"));
    };
    fn instance_of(e: &Value) -> Option<&str> {
        e.get("Attachment").map(|a| text(a, "InstanceId")).filter(|i| !i.is_empty())
    }
    fn public_of(e: &Value) -> Option<&str> {
        e.get("Association").map(|a| text(a, "PublicIp")).filter(|p| !p.is_empty())
    }
    let mut p = Vec::new();
    if enis.len() > 1 {
        p.push(format!("{} interfaces hold {ip}", enis.len()));
    }
    for e in enis {
        let id = text(e, "NetworkInterfaceId");
        if instance_of(e) != Some(relay.instance) {
            p.push(format!("{id} holds {ip} for {}, not the relay instance {}", instance_of(e).unwrap_or("no instance"), relay.instance));
        }
        let mut groups: Vec<String> = arr(e, "Groups").iter().map(|g| text(g, "GroupId").to_string()).collect();
        groups.sort();
        if groups != [relay.sg] {
            p.push(format!("{id} has groups {}, not exactly [{}]", list(&groups), relay.sg));
        }
        let on = ipv6_on(e);
        match relay.ipv6 {
            Some(want) if !matches!(&on[..], [address] if address.parse() == Ok(want)) => p.push(format!("{id} has the IPv6 addresses {}, not exactly {want}", list(&on))),
            None if !on.is_empty() => p.push(format!("{id} has the IPv6 addresses {}, and the old relay has none", list(&on))),
            _ => {}
        }
        if e.get("SourceDestCheck").and_then(Value::as_bool) == Some(false) {
            p.push(format!("{id} forwards traffic (source/destination check off)"));
        }
        match (public_of(e), relay.public_ip) {
            (Some(got), _) if relay.ipv6.is_some() => p.push(format!("{id} has the public address {got}, and the private relay has none")),
            (Some(got), Some(want)) if got != want => p.push(format!("{id}'s public address is {got}, not the recorded {want} (workers dial {want}): {HINT}")),
            _ => {}
        }
        if let Some(subnet) = subnet.filter(|s| text(e, "SubnetId") != *s) {
            p.push(format!("{id} is in {:?}, not in {subnet}, whose routes relay-routes shows", text(e, "SubnetId")));
        }
    }
    let detail = format!(
        "{} of {}: {ip}, [{}], public {}, IPv6 {}",
        text(eni, "NetworkInterfaceId"),
        instance_of(eni).unwrap_or("no instance"),
        relay.sg,
        public_of(eni).unwrap_or("none"),
        relay.ipv6.map_or_else(|| "none".to_string(), |a| a.to_string())
    );
    verdict(&p, detail)
}

/// A network ACL's entries, one string per entry but the default denies
/// (rule 32767; 32768 for IPv6, which AWS adds in a VPC with an IPv6 block):
/// `egress allow tcp 3128 cidr:10.42.0.10/32`.
fn flat_acl_entries(entries: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = entries
        .iter()
        .filter(|e| !(matches!(e.get("RuleNumber").and_then(Value::as_i64), Some(32767 | 32768)) && text(e, "RuleAction") == "deny"))
        .map(|e| {
            let direction = if e.get("Egress").and_then(Value::as_bool) == Some(true) { "egress" } else { "ingress" };
            let proto = match text(e, "Protocol") {
                "6" | "tcp" => "tcp",
                "17" | "udp" => "udp",
                "-1" | "all" => "all",
                other => other,
            };
            let port = match e.get("PortRange").map(|p| (p.get("From").and_then(Value::as_i64), p.get("To").and_then(Value::as_i64))) {
                Some((Some(a), Some(b))) if a == b => a.to_string(),
                Some((Some(a), Some(b))) => format!("{a}-{b}"),
                _ => "all".to_string(),
            };
            let peer = match (text(e, "CidrBlock"), text(e, "Ipv6CidrBlock")) {
                (c, _) if !c.is_empty() => format!("cidr:{c}"),
                (_, c6) => format!("cidr6:{c6}"),
            };
            format!("{direction} {} {proto} {port} {peer}", text(e, "RuleAction"))
        })
        .collect();
    out.sort();
    out
}

/// The VM subnet's own network ACL (never the VPC's default one, which
/// allows everything): TCP 3128 out to the proxy, the return traffic in
/// from it, the default deny, nothing else; with the relays (`ways`,
/// [`Network::vm_ways`]) also each one's ports out to its one address and
/// its return traffic.
fn judge_nacl(doc: &Value, subnet: &str, proxy_ip: &str, ways: &[(String, u16)]) -> Judged {
    let acls = arr(doc, "NetworkAcls");
    let Some(acl) = acls.iter().find(|a| arr(a, "Associations").iter().any(|s| text(s, "SubnetId") == subnet)) else {
        return (Verdict::Drift, format!("no network ACL is associated with {subnet}"));
    };
    let id = text(acl, "NetworkAclId");
    if acl.get("IsDefault").and_then(Value::as_bool) != Some(false) {
        return (Verdict::Drift, format!("{subnet} uses the VPC's default network ACL {id} (it allows everything), not its own"));
    }
    let all: Vec<(String, u16)> = std::iter::once((format!("cidr:{proxy_ip}/32"), PROXY_PORT)).chain(ways.iter().cloned()).collect();
    let peers: BTreeSet<&String> = all.iter().map(|(peer, _)| peer).collect();
    let want: Vec<String> = all.iter().map(|(peer, port)| format!("egress allow tcp {port} {peer}")).chain(peers.iter().map(|peer| format!("ingress allow tcp 1024-65535 {peer}"))).collect();
    let p: Vec<String> = rule_diff(id, &flat_acl_entries(arr(acl, "Entries")), &want).into_iter().collect();
    verdict(&p, format!("{id}: egress {}, ingress tcp 1024-65535 from {}, default deny", ways_said(&all, "to"), if peers.len() == 1 { "it" } else { "each" }))
}

/// `tcp 3128 to 10.42.0.10/32 and tcp 7443 to 10.42.0.20/32`.
fn ways_said(ways: &[(String, u16)], to: &str) -> String {
    ways.iter().map(|(peer, port)| format!("tcp {port} {to} {}", peer.split_once(':').map_or(peer.as_str(), |(_, cidr)| cidr))).collect::<Vec<_>>().join(" and ")
}

/// The proxy's egress: TCP 443 anywhere, UDP and TCP 53 to each resolver.
fn proxy_egress_rules() -> Vec<String> {
    let mut want = vec!["tcp 443 cidr:0.0.0.0/0".to_string()];
    for r in RESOLVERS {
        for proto in ["udp", "tcp"] {
            want.push(format!("{proto} 53 cidr:{r}/32"));
        }
    }
    want
}

/// The old relay's rules, as they are live: TCP 443 in from anywhere over IPv4 until the stack closes it, TCP
/// [`RELAY_PORT`] in from the VMs' group; out as the proxy. In, out and what a row says of them.
fn old_relay_rules(vm_sg: &str, net: &Network) -> (Vec<String>, Vec<String>, String) {
    let mut ingress = vec![format!("tcp {RELAY_PORT} sg:{vm_sg}")];
    let mut said = format!("tcp {RELAY_PORT} from {vm_sg}");
    if !net.entrances.closed() {
        ingress.push("tcp 443 cidr:0.0.0.0/0".to_string());
        said = format!("tcp 443 from 0.0.0.0/0, {said}");
    }
    (ingress, proxy_egress_rules(), format!("ingress {said}; egress tcp 443 0.0.0.0/0, udp+tcp 53 to {}", RESOLVERS.join(", ")))
}

/// The private relay's rules: in from the bastion's one address (TCP 443, with the messenger [`MESSENGER_PORT`]) and from
/// the VMs' group (TCP [`RELAY_PORT`], with the messenger its port), nothing from the internet but ICMPv6's "packet too
/// big", without which large packets vanish; out TCP 443 and DNS to its two resolvers. In, out and what a row says.
fn private_relay_rules(vm_sg: &str, net: &Network, messenger: &MessengerState<'_>) -> (Vec<String>, Vec<String>, String) {
    let mut ports = vec![(443, RELAY_PORT)];
    if *messenger != MessengerState::Absent {
        ports.push((MESSENGER_PORT, MESSENGER_PORT));
    }
    let mut ingress = vec!["icmpv6 type-2 cidr6:::/0".to_string()];
    let mut said = Vec::new();
    for (bastions, vms) in ports {
        if let Some(b) = net.bastion {
            ingress.push(format!("tcp {bastions} cidr6:{b}/128"));
            said.push(format!("tcp {bastions} from {b}/128"));
        }
        ingress.push(format!("tcp {vms} sg:{vm_sg}"));
        said.push(format!("tcp {vms} from {vm_sg}"));
    }
    let dns = RELAY_RESOLVERS6.iter().flat_map(|r| ["udp", "tcp"].map(|proto| format!("{proto} 53 cidr6:{r}/128")));
    let egress = ["tcp 443 cidr:0.0.0.0/0", "tcp 443 cidr6:::/0"].map(str::to_string).into_iter().chain(dns).collect();
    (ingress, egress, format!("ingress {}, icmpv6 type 2; egress tcp 443, udp+tcp 53 to {}", said.join(", "), RELAY_RESOLVERS6.join(", ")))
}

/// The id of the VPC's security group named `name` (a name is there once).
fn group_named<'a>(doc: &'a Value, name: &str) -> Option<&'a str> {
    arr(doc, "SecurityGroups").iter().find(|g| text(g, "GroupName") == name).map(|g| text(g, "GroupId"))
}

/// The VM security group (no ingress; egress exactly TCP 3128 to the
/// proxy's address — an address, not the proxy SG: any interface holding
/// that group would be a second, unfiltered proxy, and its ways to the
/// relays, [`Network::vm_ways`]), the proxy's, the relays' (skipped without a
/// relay, unknown on a partial record) and the VPC's default one, exactly as
/// designed. `relay-sg` is the recorded relay's group. The other relay's has
/// a row too: `old-relay-sg` while the old one exists beside the private
/// one, `private-relay-sg` while the private one's network waits for its
/// server. No group but the private relay's, and the VMs' for their ways to
/// it, names an IPv6 range (`ipv6-sgs`).
fn judge_security_groups(doc: &Value, vm_sg: &str, proxy_sg: &str, proxy_ip: &str, relay: &RelayState<'_>, messenger: &MessengerState<'_>, net: &Network) -> Vec<(&'static str, Judged)> {
    let groups = arr(doc, "SecurityGroups");
    let judge = |found: Option<&Value>, what: String, ingress: Vec<String>, egress: Vec<String>, detail: String| -> Judged {
        let Some(g) = found else { return (Verdict::Drift, format!("{what} is not a security group of the VPC")) };
        let p: Vec<String> = [rule_diff("ingress", &flat_rules(arr(g, "IpPermissions")), &ingress), rule_diff("egress", &flat_rules(arr(g, "IpPermissionsEgress")), &egress)].into_iter().flatten().collect();
        verdict(&p, detail)
    };
    let by_id = |id: &str| groups.iter().find(|g| text(g, "GroupId") == id);
    let ways: Vec<(String, u16)> = std::iter::once((format!("cidr:{proxy_ip}/32"), PROXY_PORT)).chain(net.vm_ways(relay, messenger)).collect();
    let vm = judge(by_id(vm_sg), vm_sg.to_string(), vec![], ways.iter().map(|(peer, port)| format!("tcp {port} {peer}")).collect(), format!("{vm_sg}: no ingress; egress {} only", ways_said(&ways, "→")));
    // The group of one relay, by its id or by its name, with that relay's rules.
    let of_relay = |private: bool, id: Option<&str>, name: &str| -> Judged {
        if let (true, MessengerState::Malformed(why)) = (private, messenger) {
            return unknown(why.clone());
        }
        let (ingress, egress, said) = if private { private_relay_rules(vm_sg, net, messenger) } else { old_relay_rules(vm_sg, net) };
        let what = id.unwrap_or(name).to_string();
        judge(id.and_then(by_id), what.clone(), ingress, egress, format!("{what}: {said}"))
    };
    let relay_sg = match relay {
        RelayState::Absent => (Verdict::Skipped, RELAY_ABSENT.to_string()),
        RelayState::Malformed(why) => unknown(why.clone()),
        RelayState::Recorded(r) => of_relay(net.entrances.has_private(), Some(r.sg), ""),
    };
    let other = match (net.entrances.has_private(), net.entrances.has_old(), net.ipv6) {
        (true, true, _) => Some(("old-relay-sg", of_relay(false, group_named(doc, RELAY_GROUP), RELAY_GROUP))),
        (false, _, Some(_)) => Some(("private-relay-sg", of_relay(true, group_named(doc, PRIVATE_RELAY_GROUP), PRIVATE_RELAY_GROUP))),
        _ => None,
    };
    let private_sg = match relay {
        RelayState::Recorded(r) if net.entrances.has_private() => Some(r.sg),
        _ => net.ipv6.and_then(|_| group_named(doc, PRIVATE_RELAY_GROUP)),
    };
    let ipv6_sgs = if let RelayState::Malformed(why) = relay {
        unknown(why.clone())
    } else {
        let mut p = Vec::new();
        for g in groups.iter().filter(|g| Some(text(g, "GroupId")) != private_sg) {
            let vms: Vec<String> = if text(g, "GroupId") == vm_sg { ways.iter().map(|(peer, port)| format!("tcp {port} {peer}")).collect() } else { Vec::new() };
            let out = flat_rules(arr(g, "IpPermissionsEgress")).into_iter().filter(|r| !vms.contains(r));
            let ranges: Vec<String> = flat_rules(arr(g, "IpPermissions")).into_iter().chain(out).filter(|r| r.contains(" cidr6:")).collect();
            if !ranges.is_empty() {
                p.push(format!("{} names IPv6 ranges: {}", text(g, "GroupId"), ranges.join(", ")));
            }
        }
        verdict(
            &p,
            match (net.ipv6, net.vms()) {
                (None, _) => "no group names an IPv6 range",
                (Some(_), None) => "no group but the private relay's names an IPv6 range",
                (Some(_), Some(_)) => "no group but the private relay's names an IPv6 range, and the VMs' that relay's address alone",
            },
        )
    };
    let mut rows = vec![
        ("vm-sg", vm),
        (
            "proxy-sg",
            judge(
                by_id(proxy_sg),
                proxy_sg.to_string(),
                vec![format!("tcp 3128 sg:{vm_sg}")],
                proxy_egress_rules(),
                format!("{proxy_sg}: ingress tcp 3128 from {vm_sg}; egress tcp 443 0.0.0.0/0, udp+tcp 53 to {}", RESOLVERS.join(", ")),
            ),
        ),
        ("relay-sg", relay_sg),
    ];
    rows.extend(other);
    rows.extend([("default-sg", judge(groups.iter().find(|g| text(g, "GroupName") == "default"), "the default group".into(), vec![], vec![], "no rules".into())), ("ipv6-sgs", ipv6_sgs)]);
    rows
}

/// The VPC: the IPv6 block that the state records, `recorded`, or none
/// ([`vpc_ipv6`]). Also its DHCP option set id (`Err`: the AWS default or
/// none, which is drift of the DHCP row).
fn judge_vpc(doc: &Value, vpc: &str, recorded: Option<Ipv6Addr>) -> (Judged, std::result::Result<String, String>) {
    let Some(v) = arr(doc, "Vpcs").iter().find(|v| text(v, "VpcId") == vpc) else {
        return ((Verdict::Drift, format!("{vpc} not found")), Err(format!("{vpc} not found")));
    };
    let p: Vec<String> = vpc_ipv6(v, recorded).err().into_iter().collect();
    let dhcp = match text(v, "DhcpOptionsId") {
        "" | "default" => Err(format!("{vpc} uses the default DHCP options (AmazonProvidedDNS), not exactly {}", RESOLVERS.join(", "))),
        id => Ok(id.to_string()),
    };
    (verdict(&p, format!("{vpc} {}, {}", text(v, "CidrBlock"), recorded.map_or_else(|| "no IPv6".to_string(), |first| format!("IPv6 {first}/56")))), dhcp)
}

/// DNS attributes for `dns_mode`: `none` → DNS support off; `firewall` →
/// on; hostnames always off.
fn judge_dns(support: Option<bool>, hostnames: Option<bool>, mode: &str) -> Judged {
    let want = match mode {
        "none" => false,
        "firewall" => true,
        other => return (Verdict::Drift, format!("state/infra.toml dns_mode {other:?} is neither none nor firewall")),
    };
    let show = |b: Option<bool>| b.map_or_else(|| "unknown".to_string(), |b| b.to_string());
    let mut p = Vec::new();
    if support != Some(want) {
        p.push(format!("enableDnsSupport {} (dnsMode {mode} wants {want})", show(support)));
    }
    if hostnames != Some(false) {
        p.push(format!("enableDnsHostnames {} (wants false)", show(hostnames)));
    }
    verdict(&p, format!("enableDnsSupport {want}, enableDnsHostnames false (dnsMode {mode})"))
}

/// `dnsMode` firewall: the VPC's resolver must answer no name. Exactly one
/// rule group is associated, COMPLETE; it holds exactly one rule — BLOCK
/// (NXDOMAIN or NODATA) over a domain list that is exactly `*`, no query
/// type restriction, no threat-protection rule — and the firewall fails
/// closed (`FirewallFailOpen` DISABLED). `rules_of` and `domains_of` fetch
/// a rule group's rules and a domain list's domains.
fn judge_firewall(
    assocs: &Value,
    config: &Value,
    rules_of: impl Fn(&str) -> std::result::Result<Value, String>,
    domains_of: impl Fn(&str) -> std::result::Result<Value, String>,
) -> std::result::Result<Judged, String> {
    let mut p = Vec::new();
    let fail_open = config.get("FirewallConfig").map(|c| text(c, "FirewallFailOpen")).unwrap_or("");
    if fail_open != "DISABLED" {
        p.push(format!("FirewallFailOpen {}, not DISABLED (an unreachable firewall would let every name resolve)", if fail_open.is_empty() { "unset" } else { fail_open }));
    }
    match arr(assocs, "FirewallRuleGroupAssociations") {
        [] => p.push("no DNS Firewall rule group is associated with the VPC: its resolver answers every name".into()),
        [a] => {
            if text(a, "Status") != "COMPLETE" {
                p.push(format!("the association {} is {}, not COMPLETE", text(a, "Id"), text(a, "Status")));
            }
            let rules_doc = rules_of(text(a, "FirewallRuleGroupId"))?;
            match arr(&rules_doc, "FirewallRules") {
                [rule] => {
                    if text(rule, "Action") != "BLOCK" {
                        p.push(format!("the rule's action is {:?}, not BLOCK", text(rule, "Action")));
                    }
                    if !matches!(text(rule, "BlockResponse"), "NXDOMAIN" | "NODATA") {
                        p.push(format!("the rule answers {:?}, not NXDOMAIN or NODATA", text(rule, "BlockResponse")));
                    }
                    if !text(rule, "Qtype").is_empty() {
                        p.push(format!("the rule blocks only query type {}", text(rule, "Qtype")));
                    }
                    if !text(rule, "FirewallThreatProtectionId").is_empty() {
                        p.push("the rule is a threat-protection rule, not a domain list".into());
                    }
                    match text(rule, "FirewallDomainListId") {
                        "" => p.push("the rule has no domain list".into()),
                        list_id => {
                            let domains = strs(domains_of(list_id)?.get("Domains"));
                            if !(domains == ["*"] || domains == ["*."]) {
                                p.push(format!("its domain list {list_id} holds {} domain(s), not exactly *", domains.len()));
                            }
                        }
                    }
                }
                rules => p.push(format!("the rule group holds {} rules, not exactly one BLOCK rule (another may allow names first)", rules.len())),
            }
        }
        many => p.push(format!(
            "{} rule groups are associated ({}): another may allow names before the block",
            many.len(),
            many.iter().map(|a| text(a, "FirewallRuleGroupId")).collect::<Vec<_>>().join(", ")
        )),
    }
    Ok(verdict(&p, "one rule group: BLOCK * (no query type), fail-open DISABLED"))
}

fn check_firewall(vpc: &str) -> std::result::Result<Judged, String> {
    let assocs = ops::firewall_associations(vpc)?;
    let config = ops::firewall_config(vpc)?;
    judge_firewall(&assocs, &config, ops::firewall_rules, ops::firewall_domains)
}

/// The DHCP option set's `domain-name-servers` are exactly [`RESOLVERS`].
fn judge_dhcp(doc: &Value, id: &str) -> Judged {
    let Some(set) = arr(doc, "DhcpOptions").iter().find(|d| text(d, "DhcpOptionsId") == id) else {
        return (Verdict::Drift, format!("{id} not found"));
    };
    let servers: Vec<String> = arr(set, "DhcpConfigurations").iter().filter(|c| text(c, "Key") == "domain-name-servers").flat_map(|c| arr(c, "Values")).map(|v| text(v, "Value").to_string()).collect();
    let mut got = servers.clone();
    got.sort();
    let mut want: Vec<String> = RESOLVERS.iter().map(|r| (*r).to_string()).collect();
    want.sort();
    if got == want {
        ok(format!("{id}: domain-name-servers {}", servers.join(", ")))
    } else {
        (Verdict::Drift, format!("{id}: domain-name-servers {}, not exactly {}", list(&servers), list(&want)))
    }
}

/// None of `items` may exist (states in `gone` are history, not resources).
fn judge_none(items: &[Value], describe: impl Fn(&Value) -> (String, String), gone: &[&str], what: &str) -> Judged {
    let live: Vec<String> = items
        .iter()
        .map(&describe)
        .filter(|(_, state)| !gone.contains(&state.to_ascii_lowercase().as_str()))
        .map(|(name, state)| format!("{name} ({state})"))
        .collect();
    if live.is_empty() {
        ok(format!("no {what}"))
    } else {
        (Verdict::Drift, format!("{what}: {}", live.join(", ")))
    }
}

/// What `state/infra.toml` records of the S9 transcript store (plans/s9-contracts.md
/// §7.6): the bucket, its owner (the stack's account), the S3 gateway
/// endpoint, the proxy's route table and the two policies' canonical hashes.
struct S9Store<'a> {
    bucket: Option<&'a str>,
    owner: Option<&'a str>,
    endpoint_id: Option<&'a str>,
    route_table: Option<&'a str>,
    endpoint_policy: Option<&'a str>,
    bucket_policy: Option<&'a str>,
}

impl S9Store<'_> {
    /// The store `state` records; `None` for a state written before the S9
    /// deploy (none of the five keys): its network keeps S8's rules (no VPC
    /// endpoint at all, no bucket row), until `make infra-status WRITE=1`
    /// records the deploy's outputs.
    fn of(state: &InfraState) -> Option<S9Store<'_>> {
        let s = S9Store {
            bucket: state.transcripts_bucket.as_deref(),
            owner: state.account_id.as_deref(),
            endpoint_id: state.s3_endpoint_id.as_deref(),
            route_table: state.proxy_route_table_id.as_deref(),
            endpoint_policy: state.s3_endpoint_policy_sha256.as_deref(),
            bucket_policy: state.transcripts_bucket_policy_sha256.as_deref(),
        };
        [s.bucket, s.endpoint_id, s.route_table, s.endpoint_policy, s.bucket_policy].iter().any(Option::is_some).then_some(s)
    }
}

/// A gateway endpoint of the stack: its service's name in the rows, that service in eu-central-1, its id, its
/// policy's canonical hash and the route tables it is on.
struct Gateway<'a> {
    name: &'static str,
    service: &'static str,
    id: &'a str,
    policy: &'a str,
    tables: Vec<&'a str>,
}

const S3_SERVICE: &str = "com.amazonaws.eu-central-1.s3";
const DYNAMODB_SERVICE: &str = "com.amazonaws.eu-central-1.dynamodb";
/// The states of an endpoint that is history, not a resource.
const ENDPOINT_GONE: [&str; 4] = ["deleted", "rejected", "failed", "expired"];

/// The VPC's endpoints. Before the S9 deploy (`store` none: S8's rule) none
/// may exist. With the S9 store recorded, exactly one, S3's, and with the
/// messenger recorded a second, DynamoDB's: each an available Gateway
/// endpoint of its service with the recorded id, its policy's canonical hash
/// the recorded one (`infra::canonical_policy_sha256`); any other endpoint,
/// or one missing, is drift. S3's is on exactly the recorded proxy route
/// table and, from the private relay's network on, that relay's; DynamoDB's
/// on the relay's alone; never one on the VM table: squid and the relays
/// stay the only ways out. `relay` is that table (`None`: a stack without
/// it; `Some(None)`: it is not found, and the row unknown). A store recorded
/// without the endpoint's id, table or hash is unknown (`make infra-status
/// WRITE=1`), and so is a partial messenger, or one without the private
/// relay.
fn judge_endpoints<'a>(doc: &Value, store: Option<&S9Store<'a>>, messenger: &MessengerState<'a>, relay: Option<Option<&'a str>>) -> Judged {
    let describe = |e: &Value| (format!("{} {}", text(e, "VpcEndpointId"), text(e, "ServiceName")), text(e, "State").to_string());
    let Some(store) = store else {
        return judge_none(arr(doc, "VpcEndpoints"), describe, &ENDPOINT_GONE, "VPC endpoints");
    };
    let (Some(id), Some(table), Some(hash)) = (store.endpoint_id, store.route_table, store.endpoint_policy.filter(|h| is_sha256_hex(h))) else {
        return unknown(format!("state/infra.toml records the transcript store without s3_endpoint_id, proxy_route_table_id or a 64-hex s3_endpoint_policy_sha256: {HINT}"));
    };
    if relay == Some(None) {
        return unknown("which route table is the private relay's is not known (see ipv6-routes)");
    }
    let relay = relay.flatten();
    let mut stack = vec![Gateway { name: "S3", service: S3_SERVICE, id, policy: hash, tables: std::iter::once(table).chain(relay).collect() }];
    match (messenger, relay) {
        (MessengerState::Absent, _) => {}
        (MessengerState::Recorded { endpoint, policy }, Some(relay)) => stack.push(Gateway { name: "DynamoDB", service: DYNAMODB_SERVICE, id: endpoint, policy, tables: vec![relay] }),
        (MessengerState::Recorded { .. }, None) => return unknown(format!("state/infra.toml records the messenger without the private relay, which alone has it: {HINT}")),
        (MessengerState::Malformed(why), _) => return unknown(why.clone()),
    }
    let live: Vec<&Value> = arr(doc, "VpcEndpoints").iter().filter(|e| !ENDPOINT_GONE.contains(&text(e, "State").to_ascii_lowercase().as_str())).collect();
    let names = stack.iter().map(|g| format!("{} endpoint {}", g.name, g.id)).collect::<Vec<_>>().join(" or ");
    let mut p: Vec<String> = live
        .iter()
        .filter(|e| stack.iter().all(|g| text(e, "VpcEndpointId") != g.id))
        .map(|e| format!("{} {} ({}) is not the stack's {names}", text(e, "VpcEndpointId"), text(e, "ServiceName"), text(e, "State")))
        .collect();
    for g in &stack {
        match live.iter().find(|e| text(e, "VpcEndpointId") == g.id) {
            Some(e) => p.extend(gateway_problems(e, g)),
            None => p.push(format!("the {} gateway endpoint {} does not exist", g.name, g.id)),
        }
    }
    verdict(&p, stack.iter().map(|g| format!("{}: the one {} gateway endpoint, on {} only, its policy the stack's", g.id, g.name, g.tables.join(" and "))).collect::<Vec<_>>().join("; "))
}

/// What of the live endpoint `e` is not the stack's `g` on exactly its route tables.
fn gateway_problems(e: &Value, g: &Gateway<'_>) -> Vec<String> {
    let Gateway { service, id, policy, tables: want, .. } = g;
    let mut p = Vec::new();
    if text(e, "VpcEndpointType") != "Gateway" || text(e, "ServiceName") != *service {
        p.push(format!("{id} is a {} endpoint of {}, not a Gateway endpoint of {service}", text(e, "VpcEndpointType"), text(e, "ServiceName")));
    }
    if !text(e, "State").eq_ignore_ascii_case("available") {
        p.push(format!("{id} is {}, not available", text(e, "State")));
    }
    let (mut tables, mut sorted) = (strs(e.get("RouteTableIds")), want.iter().map(|t| (*t).to_string()).collect::<Vec<_>>());
    tables.sort();
    sorted.sort();
    if tables != sorted {
        p.push(format!("{id} is on the route tables {}, not exactly {} (the VM table never)", list(&tables), list(&sorted)));
    }
    match e.get("PolicyDocument").and_then(Value::as_str).map(crate::bridge::infra::canonical_policy_sha256) {
        Some(Ok(got)) if got == *policy => {}
        Some(Ok(got)) => p.push(format!("{id}'s policy is not the stack's (canonical sha256 {}…, recorded {}…)", &got[..12], &policy[..12])),
        Some(Err(why)) => p.push(format!("{id}'s policy: {why}")),
        None => p.push(format!("{id} carries no policy document")),
    }
    p
}

/// The transcripts bucket (S9), from its five reads (`ops::bucket_reads`:
/// versioning, encryption, ownership controls, public access block,
/// policy): versioning enabled, exactly one default encryption rule of
/// SSE-S3 (`AES256`), object ownership `BucketOwnerEnforced` only, the four
/// public access blocks on, the bucket policy's canonical hash the recorded
/// `transcripts_bucket_policy_sha256`. A read that failed is unknown.
fn judge_bucket(bucket: &str, reads: [std::result::Result<Value, String>; 5], policy_hash: Option<&str>) -> Judged {
    let mut docs = Vec::with_capacity(5);
    for r in reads {
        match r {
            Ok(v) => docs.push(v),
            Err(e) => return unknown(e),
        }
    }
    let Some(hash) = policy_hash.filter(|h| is_sha256_hex(h)) else {
        return unknown(format!("state/infra.toml records no 64-hex transcripts_bucket_policy_sha256: {HINT}"));
    };
    let mut p = Vec::new();
    if text(&docs[0], "Status") != "Enabled" {
        p.push(format!("versioning {:?}, not Enabled", text(&docs[0], "Status")));
    }
    let rules = docs[1].get("ServerSideEncryptionConfiguration").map(|c| arr(c, "Rules")).unwrap_or_default();
    let sse: Vec<&str> = rules.iter().map(|r| r.get("ApplyServerSideEncryptionByDefault").map_or("", |d| text(d, "SSEAlgorithm"))).collect();
    if sse != ["AES256"] || rules.iter().any(|r| r.get("ApplyServerSideEncryptionByDefault").is_some_and(|d| d.get("KMSMasterKeyID").is_some())) {
        p.push(format!("default encryption {}, not exactly one SSE-S3 (AES256) rule", list(&sse.iter().map(|s| (*s).to_string()).collect::<Vec<_>>())));
    }
    let ownership: Vec<String> = docs[2].get("OwnershipControls").map(|c| arr(c, "Rules")).unwrap_or_default().iter().map(|r| text(r, "ObjectOwnership").to_string()).collect();
    if ownership != ["BucketOwnerEnforced"] {
        p.push(format!("object ownership {}, not exactly [BucketOwnerEnforced]", list(&ownership)));
    }
    let block = docs[3].get("PublicAccessBlockConfiguration");
    let off: Vec<&str> = ["BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"].into_iter().filter(|k| block.and_then(|b| b.get(*k)).and_then(Value::as_bool) != Some(true)).collect();
    if !off.is_empty() {
        p.push(format!("the public access block leaves {} off", off.join(", ")));
    }
    match docs[4].get("Policy").and_then(Value::as_str).map(crate::bridge::infra::canonical_policy_sha256) {
        Some(Ok(got)) if got == hash => {}
        Some(Ok(got)) => p.push(format!("the bucket policy is not the stack's (canonical sha256 {}…, recorded {}…)", &got[..12], &hash[..12])),
        Some(Err(why)) => p.push(format!("the bucket policy: {why}")),
        None => p.push("no bucket policy".into()),
    }
    verdict(&p, format!("{bucket}: versioned, SSE-S3, owner-enforced, public access blocked, its policy the stack's"))
}

fn judge_nat(doc: &Value) -> Judged {
    judge_none(arr(doc, "NatGateways"), |n| (text(n, "NatGatewayId").to_string(), text(n, "State").to_string()), &["deleted", "failed"], "NAT gateways")
}

/// The VPC's peering connections: none, or with a bastion exactly the one to its VPC, active, which that side asked for and
/// the relay's route to the bastion takes (`route`: that route's target, when the tables were read). Its other side holds
/// the bastion's address, where AWS names that side's IPv6 blocks. One that waits for its acceptance carries nothing, and
/// anybody who knows the VPC's id can ask for one: it is named and is no drift, unless the bastion's is missing.
fn judge_peering(doc: &Value, vpc: &str, bastion: Option<Ipv6Addr>, route: Option<&str>) -> Judged {
    let mine: Vec<Value> = arr(doc, "VpcPeeringConnections")
        .iter()
        .filter(|c| ["RequesterVpcInfo", "AccepterVpcInfo"].iter().any(|side| c.get(side).is_some_and(|i| text(i, "VpcId") == vpc)))
        .cloned()
        .collect();
    const GONE: [&str; 4] = ["deleted", "rejected", "failed", "expired"];
    let code = |c: &Value| c.get("Status").map(|s| text(s, "Code")).unwrap_or("").to_string();
    let describe = |c: &Value| (text(c, "VpcPeeringConnectionId").to_string(), code(c));
    let (waiting, mine): (Vec<Value>, Vec<Value>) = mine.into_iter().filter(|c| !GONE.contains(&code(c).as_str())).partition(|c| ["initiating-request", "pending-acceptance"].contains(&code(c).as_str()));
    let waits = if waiting.is_empty() { String::new() } else { format!("; not accepted, so nothing goes through: {}", waiting.iter().map(&describe).map(|(id, code)| format!("{id} ({code})")).collect::<Vec<_>>().join(", ")) };
    let Some(bastion) = bastion else {
        let (verdict, text) = judge_none(&mine, describe, &GONE, "peering connections");
        return (verdict, format!("{text}{waits}"));
    };
    let live: Vec<&Value> = if mine.is_empty() { &waiting } else { &mine }.iter().collect();
    let [one] = live[..] else {
        return (Verdict::Drift, format!("peering connections {}, not exactly the bastion's", list(&live.iter().map(|c| describe(c)).map(|(id, code)| format!("{id} ({code})")).collect::<Vec<_>>())));
    };
    let (id, state) = describe(one);
    let mut p = Vec::new();
    if state != "active" {
        p.push(format!("{id} is {state}, not active"));
    }
    if one.get("AccepterVpcInfo").is_none_or(|i| text(i, "VpcId") != vpc) {
        p.push(format!("{id} was asked for from this VPC, not from the bastion's"));
    }
    if let Some(route) = route.filter(|r| *r != id) {
        p.push(format!("the relay's route to the bastion takes {route}, not {id}"));
    }
    let blocks: Vec<String> = one.get("RequesterVpcInfo").map(|i| arr(i, "Ipv6CidrBlockSet")).unwrap_or_default().iter().map(|b| text(b, "Ipv6CidrBlock").to_string()).collect();
    if !blocks.is_empty() && !blocks.iter().filter_map(|b| ipv6_net(b)).any(|(first, length)| in_ipv6_network(bastion, first, length)) {
        p.push(format!("the bastion's {bastion} is not in the other side's {}", list(&blocks)));
    }
    verdict(&p, format!("{id}: active, the bastion's{waits}"))
}

/// The proxy instance: its state (stopped is a legitimate, closed state),
/// exactly the proxy security group, the stack's proxy address (which a set
/// `[aws].proxy_private_ip`, what the VMs are told, must equal), no IPv6
/// address. The state is returned.
fn judge_instance(inst: &Value, proxy_sg: &str, proxy_ip: &str, configured_ip: Option<&str>) -> (Judged, String) {
    let state = inst.get("State").map(|s| text(s, "Name")).unwrap_or("").to_string();
    let mut groups: Vec<String> = arr(inst, "SecurityGroups").iter().map(|g| text(g, "GroupId").to_string()).collect();
    groups.sort();
    let mut p = Vec::new();
    if groups != [proxy_sg] {
        p.push(format!("security groups {}, not exactly [{proxy_sg}]", list(&groups)));
    }
    let ip = text(inst, "PrivateIpAddress");
    if ip != proxy_ip {
        p.push(format!("private address {ip:?}, not {proxy_ip}"));
    }
    if let Some(c) = configured_ip.map(str::trim).filter(|c| !c.is_empty() && *c != proxy_ip) {
        p.push(format!("[aws].proxy_private_ip {c} is not the stack's {proxy_ip}: {HINT}"));
    }
    let ipv6: Vec<String> = arr(inst, "NetworkInterfaces").iter().flat_map(ipv6_on).collect();
    if !ipv6.is_empty() {
        p.push(format!("IPv6 addresses {}", list(&ipv6)));
    }
    let judged = match state.as_str() {
        "running" => verdict(&p, format!("running, {proxy_ip}, [{proxy_sg}]")),
        "stopped" => verdict(&p, "stopped: vpc VMs have no egress until `ai-env proxy start`"),
        "shutting-down" | "terminated" => (Verdict::Drift, format!("{state}: {}", proxy_gone(text(inst, "InstanceId")))),
        other => unknown(format!("{other} (retry once it runs or has stopped)")),
    };
    (judged, state)
}

/// The `rpm -q squid` line and the `--status` line of the status command's output.
fn split_status_output(out: &str) -> (Option<&str>, Option<&str>) {
    let lines: Vec<&str> = out.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    (lines.iter().find(|l| !l.starts_with("squid=")).copied(), lines.iter().rev().find(|l| l.starts_with("squid=")).copied())
}

fn judge_rpm(rpm: Option<&str>) -> Judged {
    match rpm {
        Some(v) if v.starts_with("squid-") => ok(v),
        Some(other) => (Verdict::Drift, format!("rpm -q squid: {other}")),
        None => (Verdict::Drift, "rpm -q squid printed nothing".into()),
    }
}

/// squid active, the current parameters parse, and they are what squid
/// was last configured with (`applied=yes`).
fn judge_proxy_config(st: &BTreeMap<String, String>) -> Judged {
    let get = |k: &str| st.get(k).map(String::as_str);
    let mut p = Vec::new();
    if get("squid") != Some("active") {
        p.push(format!("squid is {} on the proxy", get("squid").unwrap_or("unknown")));
    }
    if get("parse") != Some("ok") {
        p.push("the current parameters fail `squid -k parse`: the next reload will be refused (correct them, then ai-env egress reload)".into());
    }
    match get("applied") {
        Some("yes") => {}
        Some("no") => p.push("the proxy serves an older config: ai-env egress reload".into()),
        _ => p.push("the status line has no applied=yes|no (an ai-env-proxy-reload older than contract 4: make deploy)".into()),
    }
    let counts = ["allowed", "extras", "suspended"].iter().map(|k| format!("{k}={}", get(k).unwrap_or("?"))).collect::<Vec<_>>().join(" ");
    verdict(&p, format!("squid active, parse ok, applied yes ({counts})"))
}

/// The four parameters exist and parse; with a status line, each
/// `sha256_<param>` the proxy printed (64 hex digits) equals the hash of
/// the value SSM holds. S7 D2: no AWS service host in `allow` or `extras`,
/// but in `allow` exactly the recorded transcripts bucket's host
/// (`wire::s3::bucket_host` of `bucket`, S9: the one AWS host squid serves,
/// confined by the gateway endpoint's policy); that host in `extras`, or
/// without a recorded bucket, stays drift.
fn judge_parameters(st: Option<&BTreeMap<String, String>>, values: &BTreeMap<String, Param>, missing: &[String], bucket: Option<&str>) -> Judged {
    let exempt = bucket.filter(|b| crate::wire::s3::is_bucket_name(b)).map(crate::wire::s3::bucket_host);
    let mut p = Vec::new();
    if !missing.is_empty() {
        p.push(format!("missing {}", missing.join(", ")));
    }
    for param in PARAMS {
        let Some(v) = values.get(&param_name(param)).map(|v| v.value.as_str()) else {
            if missing.is_empty() {
                p.push(format!("{} not in the answer", param_name(param)));
            }
            continue;
        };
        let grammar = match param {
            "allow" | "suspended" => parse_hosts(v).err(),
            "extras" => parse_extras(v).err(),
            _ => None,
        };
        if let Some(e) = grammar {
            p.push(format!("{param}: {e}"));
        }
        // S7 D2: `egress allow` refuses an AWS service host, so one in a list the proxy serves was put there another
        // way (the shipped base allowlist, or SSM by hand). A suspended one is already denied, so it is no drift.
        let aws: Vec<String> = match param {
            "allow" => parse_hosts(v).unwrap_or_default().into_iter().filter(|h| is_aws_service_host(h) && exempt.as_deref() != Some(h.as_str())).collect(),
            "extras" => parse_extras(v).unwrap_or_default().into_iter().map(|e| e.host).filter(|h| is_aws_service_host(h)).collect(),
            _ => Vec::new(),
        };
        if !aws.is_empty() {
            let fix = if param == "extras" { "ai-env egress allow <slug> <host> --remove" } else { "remove the line from infra/proxy/allow.txt and redeploy" };
            p.push(format!("{param}: AWS service host(s) {}, where a VM's own IMDS credentials work ({fix})", aws.join(", ")));
        }
        if !fits_parameter(v) {
            p.push(format!("{param}: {} bytes, over {PARAM_MAX_BYTES}", v.len()));
        }
        if let Some(st) = st {
            let want = value_sha256(v);
            match st.get(&format!("sha256_{param}")) {
                Some(got) if !is_sha256_hex(got) => p.push(format!("{param}: the status line's sha256_{param} is not 64 hex digits")),
                Some(got) if *got == want => {}
                Some(got) => p.push(format!("{param}: the proxy reads sha256 {}…, SSM holds {}… (another prefix, or a write in between: retry)", &got[..12], &want[..12])),
                None => p.push(format!("{param}: the status line has no sha256_{param}")),
            }
        }
    }
    let how = if st.is_some() { "hashes equal to the proxy's" } else { "hashes not compared: the proxy does not run" };
    verdict(&p, format!("{} parameters under {PARAMETER_PREFIX}, valid, {how}", PARAMS.len()))
}

/// The `parameters` row against the proxy's status line `st`, and what squid
/// serves: (allow ∪ extras) − suspended ([`effective_hosts`]) of the very
/// values that row judged — only when it is ok (the proxy fetched exactly
/// these values for its `--status`) and `st` says squid serves them
/// ([`serving`]: active, they parse, `applied=yes` — squid runs exactly
/// them); else `None`, and `egress check` judges every case strictly.
fn judge_served_parameters(st: &BTreeMap<String, String>, values: &BTreeMap<String, Param>, missing: &[String], bucket: Option<&str>) -> (Judged, Option<BTreeSet<String>>) {
    let judged = judge_parameters(Some(st), values, missing, bucket);
    let served = (judged.0 == Verdict::Ok && serving(st)).then(|| effective_of(values)).flatten();
    (judged, served)
}

/// [`effective_hosts`] of the `allow`, `extras` and `suspended` values of a
/// `get-parameters` answer; `None` when one is missing or does not parse.
fn effective_of(values: &BTreeMap<String, Param>) -> Option<BTreeSet<String>> {
    let list = |p: &str| values.get(&param_name(p)).map(|v| v.value.as_str());
    let allow = parse_hosts(list("allow")?).ok()?;
    let extras = parse_extras(list("extras")?).ok()?;
    let suspended: BTreeSet<String> = parse_hosts(list("suspended")?).ok()?.into_iter().collect();
    Some(effective_hosts(&allow, &extras, &suspended))
}

/// `squid.conf` and `allow` as SSM holds them are what the stack rendered
/// (`squid_conf_sha256`, `allow_sha256` of `state/infra.toml`); without
/// those hashes the content cannot be verified.
fn judge_stack_params(values: &BTreeMap<String, Param>, state: &InfraState) -> Judged {
    let mut p = Vec::new();
    let mut unverified = Vec::new();
    for (param, field, want) in [("squid.conf", "squid_conf_sha256", state.squid_conf_sha256.as_deref()), ("allow", "allow_sha256", state.allow_sha256.as_deref())] {
        let want = want.map(|w| w.trim().to_ascii_lowercase()).filter(|w| is_sha256_hex(w));
        match (want, values.get(&param_name(param))) {
            (None, _) => unverified.push(format!("state/infra.toml has no valid {field}")),
            (Some(_), None) => unverified.push(format!("{} could not be read", param_name(param))),
            (Some(w), Some(v)) if value_sha256(&v.value) == w => {}
            (Some(_), Some(_)) => p.push(format!("{param} differs from what the stack rendered ({} was changed outside `make deploy`)", param_name(param))),
        }
    }
    if !p.is_empty() {
        return (Verdict::Drift, p.into_iter().chain(unverified).collect::<Vec<_>>().join("; "));
    }
    if !unverified.is_empty() {
        return unknown(format!("{}: {HINT}", unverified.join("; ")));
    }
    ok("squid.conf and allow are what the stack rendered")
}

/// One row of the network verification, for `ai-env egress check`: the check, its status (`ok` | `DRIFT` | `unknown`; a stopped proxy's skipped checks are `unknown`) and the detail.
pub(crate) struct NetworkRow {
    pub check: &'static str,
    pub status: &'static str,
    pub detail: String,
}

/// What `ai-env egress check` takes from the network verification.
pub(crate) struct NetworkVerification {
    /// Every row; the check requires each `ok`.
    pub rows: Vec<NetworkRow>,
    /// The facts of the connector answer the `connector` row judged ok, which a pass is bound to (the configuration
    /// verified, not a later read).
    pub connector_facts: Option<super::ConnectorFacts>,
    /// What squid serves, from the parameter values the `parameters` row proved against the proxy's status line
    /// ([`judge_served_parameters`]) — whatever the other rows say; `None` unless that row was ok against a status line
    /// saying squid serves them ([`serving`]: active, parse ok, `applied=yes`).
    pub allowlist: Option<BTreeSet<String>>,
}

/// Every check of `ai-env egress status` (the operator-account check first, the same calls, no output), for `ai-env egress check`.
pub(crate) fn network_verification() -> Result<NetworkVerification> {
    let ctx = Ctx::load()?;
    let (_, r) = verify(&ctx, "egress check")?;
    let rows = r.rows.into_iter().map(|row| NetworkRow { check: row.check, status: row.verdict.label(), detail: row.detail }).collect();
    Ok(NetworkVerification { rows, connector_facts: r.connector_facts, allowlist: r.allowlist })
}

fn status(json: bool) -> Result<()> {
    let ctx = Ctx::load()?;
    let (instance, r) = verify(&ctx, "egress status")?;
    let instance = instance.as_str();
    let drift = r.named(|v| v == Verdict::Drift);
    let unverified = r.named(|v| v == Verdict::Unknown);
    if json {
        let rows: Vec<Value> = r.rows.iter().map(|row| serde_json::json!({ "check": row.check, "status": row.verdict.label().to_ascii_lowercase(), "detail": row.detail })).collect();
        let doc = serde_json::json!({
            "connector": ctx.connector, "proxy_instance": instance, "ok": drift.is_empty() && unverified.is_empty(), "drift": drift,
            "unknown": r.named(|v| matches!(v, Verdict::Unknown | Verdict::Skipped)), "unverified": unverified, "rows": rows
        });
        say(&serde_json::to_string_pretty(&doc).map_err(|e| CliError::Msg(format!("cannot render JSON: {e}")))?);
    } else {
        for row in &r.rows {
            say(&format!("{:<7}  {:<15} {}", row.verdict.label(), row.check, row.detail));
        }
    }
    if !drift.is_empty() {
        return Err(CliError::Msg(format!("egress status: drift in {}", drift.join(", "))));
    }
    if !unverified.is_empty() {
        return Err(CliError::Aws(format!("egress status: {} could not be verified (see the rows)", unverified.join(", "))));
    }
    Ok(())
}

/// The checks of `egress status` (`what` names the command in the operator-account refusal): the proxy instance id and the rows.
fn verify(ctx: &Ctx, what: &str) -> Result<(String, Report)> {
    let vpc = ctx.need("egress_vpc_id", &ctx.state.egress_vpc_id, "vpc-")?;
    let subnet = ctx.need("vm_subnet_id", &ctx.state.vm_subnet_id, "subnet-")?;
    let vm_sg = ctx.need("vm_egress_security_group_id", &ctx.state.vm_egress_security_group_id, "sg-")?;
    let proxy_sg = ctx.need("proxy_security_group_id", &ctx.state.proxy_security_group_id, "sg-")?;
    let instance = ctx.instance()?;
    let dns_mode = ctx.need("dns_mode", &ctx.state.dns_mode, "")?;
    ctx.check_prefix()?;
    ctx.check_documents()?;
    // The stack's proxy address: the VM SG and the VM subnet's NACL name it.
    let proxy_addr = ctx.need("proxy_private_ip", &ctx.state.proxy_private_ip, "")?;
    if !is_rfc1918(proxy_addr) {
        return Err(CliError::Msg(format!("{} proxy_private_ip = {proxy_addr:?} is not an RFC 1918 address: {HINT}", ctx.paths.infra_state().display())));
    }
    // S13: what the relay rows and the VM rules expect, from the state alone.
    let relay = RelayState::of(&ctx.state);
    let messenger = MessengerState::of(&ctx.state);
    let net = Network::of(&ctx.state, VMS_HAVE_IPV6);
    let with_net = |judge: &dyn Fn(&Network) -> Judged| match &net {
        Ok(net) => judge(net),
        Err(why) => unknown(why.clone()),
    };
    ctx.operator(what)?;

    let mut r = Report::default();
    let connector = ops::get_connector(&ctx.connector);
    let active = connector.as_ref().is_ok_and(|d| text(d, "State") == "ACTIVE");
    match connector {
        Ok(doc) => {
            let judged = with_net(&|net| judge_connector(&doc, &ctx.connector, ctx.state.connector_arn.as_deref(), subnet, vm_sg, net.protocol()));
            if judged.0 == Verdict::Ok {
                r.connector_facts = super::ConnectorFacts::from_get(&doc);
            }
            r.push("connector", judged);
        }
        Err(e) => r.push("connector", unknown(e)),
    }
    let live_vm = live_vpc_vm(&ctx.paths);
    r.call("connector-enis", ops::subnet_enis(subnet), |doc| with_net(&|net| judge_enis(&doc, vm_sg, active, &live_vm, net.vms())));
    let vpc_doc = ops::vpc(vpc);
    let cidrs = vpc_doc.as_ref().ok().map(|d| vpc_cidrs(d, vpc)).filter(|c| !c.is_empty());
    let tables = ops::route_tables(vpc);
    let store = S9Store::of(&ctx.state);
    let proxy_table = store.as_ref().and_then(|s| s.route_table);
    // The private relay's route table, once its network exists; `Some(None)`: not found, which `ipv6-routes` says.
    let relays: Option<Option<&Value>> = net.as_ref().ok().filter(|n| n.ipv6.is_some()).map(|_| tables.as_ref().ok().zip(cidrs.as_ref()).and_then(|(d, c)| relay_table(d, c)));
    let to_bastion: Option<String> = relays.flatten().zip(net.as_ref().ok().and_then(|n| n.bastion)).and_then(|(t, b)| {
        let way = Way::new(format!("{b}/128"), "pcx-");
        other_routes(t, cidrs.as_deref().unwrap_or_default()).into_iter().find(|r| way.is(r)).map(|(_, target)| target)
    });
    r.call("vm-route-table", tables.clone(), |doc| match &cidrs {
        Some(c) => judge_route_table(&doc, subnet, c),
        None => unknown("the VPC's CIDRs could not be read"),
    });
    let with_cidrs = |judge: &dyn Fn(&Network, &[String]) -> Judged| match &cidrs {
        Some(c) => with_net(&|net| judge(net, c)),
        None => unknown("the VPC's CIDRs could not be read"),
    };
    if let Some(id) = proxy_table {
        r.call("proxy-routes", tables.clone(), |doc| with_cidrs(&|_, c| judge_proxy_routes(&doc, id, c, store.as_ref().and_then(|s| s.endpoint_id))));
    }
    r.call("ipv6-routes", tables.clone(), |doc| with_cidrs(&|net, c| judge_ipv6_routes(&doc, net, c)));
    if relays.is_some() {
        let dynamodb = if let MessengerState::Recorded { endpoint, .. } = &messenger { Some(*endpoint) } else { None };
        let endpoints: Vec<&str> = store.as_ref().and_then(|s| s.endpoint_id).into_iter().chain(dynamodb).collect();
        r.call("relay-routes", tables.clone(), |doc| match &messenger {
            MessengerState::Malformed(why) => unknown(why.clone()),
            _ => with_cidrs(&|net, c| judge_relay_routes(&doc, net, c, subnet, proxy_table, &endpoints)),
        });
    }
    r.call("vm-nacl", ops::subnet_network_acls(subnet), |doc| with_net(&|net| judge_nacl(&doc, subnet, proxy_addr, &net.vm_ways(&relay, &messenger))));
    let groups = ops::security_groups(vpc);
    match (groups.clone(), &net) {
        (Ok(doc), Ok(net)) => {
            for (check, judged) in judge_security_groups(&doc, vm_sg, proxy_sg, proxy_addr, &relay, &messenger, net) {
                r.push(check, judged);
            }
        }
        (Ok(_), Err(e)) => {
            for check in ["vm-sg", "proxy-sg", "relay-sg", "default-sg", "ipv6-sgs"] {
                r.push(check, unknown(e.clone()));
            }
        }
        (Err(e), _) => {
            for check in ["vm-sg", "proxy-sg", "relay-sg", "default-sg", "ipv6-sgs"] {
                r.push(check, unknown(e.clone()));
            }
        }
    }
    let dhcp = match vpc_doc {
        Ok(doc) => {
            let (judged, dhcp) = judge_vpc(&doc, vpc, net.as_ref().ok().and_then(|n| n.ipv6).map(|(first, _)| first));
            r.push("vpc", with_net(&|_| judged.clone()));
            Some(dhcp)
        }
        Err(e) => {
            r.push("vpc", unknown(e));
            None
        }
    };
    match ops::vpc_attribute(vpc, "enableDnsSupport").and_then(|s| ops::vpc_attribute(vpc, "enableDnsHostnames").map(|h| (s, h))) {
        Ok((support, hostnames)) => r.push("vpc-dns", judge_dns(support, hostnames, dns_mode)),
        Err(e) => r.push("vpc-dns", unknown(e)),
    }
    if dns_mode == "firewall" {
        r.call("dns-firewall", check_firewall(vpc), |judged| judged);
    }
    match dhcp {
        Some(Ok(id)) => r.call("dhcp-options", ops::dhcp_options(&id), |doc| judge_dhcp(&doc, &id)),
        Some(Err(why)) => r.push("dhcp-options", (Verdict::Drift, why)),
        None => r.push("dhcp-options", unknown("the VPC could not be read")),
    }
    // S9: once state/infra.toml records the transcript store, its endpoint is expected and its bucket gets a row.
    let relays_id = relays.map(|table| table.map(|t| text(t, "RouteTableId")));
    r.call("vpc-endpoints", ops::vpc_endpoints(vpc), |doc| with_net(&|_| judge_endpoints(&doc, store.as_ref(), &messenger, relays_id)));
    if let Some(s) = &store {
        let judged = match (s.bucket.filter(|b| crate::wire::s3::is_bucket_name(b)), s.owner.filter(|o| crate::wire::s3::is_account_id(o))) {
            (Some(bucket), Some(owner)) => judge_bucket(bucket, ops::bucket_reads(bucket, owner), s.bucket_policy),
            _ => unknown(format!("state/infra.toml records the transcript store without a transcripts bucket (ai-env-transcripts-<acct>) or its account_id: {HINT}")),
        };
        r.push("transcripts-bucket", judged);
    }
    let bucket = store.as_ref().and_then(|s| s.bucket);
    r.call("vpc-peering", ops::peering_connections(), |doc| with_net(&|net| judge_peering(&doc, vpc, net.bastion, to_bastion.as_deref())));
    r.call("nat-gateways", ops::nat_gateways(vpc), |doc| judge_nat(&doc));
    // S13: who answers on the relay's address (one call, for a recorded relay only), and on the old one's beside it.
    let relays_subnet = relays.flatten().and_then(|t| if let [one] = subnets_of(t)[..] { Some(one) } else { None });
    match &relay {
        RelayState::Absent => r.push("relay-endpoint", (Verdict::Skipped, RELAY_ABSENT.to_string())),
        RelayState::Malformed(why) => r.push("relay-endpoint", unknown(why.clone())),
        RelayState::Recorded(rec) => r.call("relay-endpoint", ops::enis_holding(vpc, rec.ip), |doc| judge_relay_endpoint(&doc, rec, relays_subnet.filter(|_| rec.ipv6.is_some()))),
    }
    match RelayState::old(&ctx.state, groups.as_ref().ok().and_then(|d| group_named(d, RELAY_GROUP))) {
        None => {}
        Some(Err(why)) => r.push("old-relay-endpoint", unknown(why)),
        Some(Ok(old)) => r.call("old-relay-endpoint", ops::enis_holding(vpc, old.ip), |doc| judge_relay_endpoint(&doc, &old, None)),
    }
    let state = match ops::instance(instance) {
        Ok(doc) => {
            let (judged, state) = judge_instance(&doc, proxy_sg, proxy_addr, ctx.cfg.aws.proxy_private_ip.as_deref());
            r.push("proxy-instance", judged);
            Some(state)
        }
        Err(e) if e.contains("InvalidInstanceID.NotFound") => {
            r.push("proxy-instance", (Verdict::Drift, proxy_gone(instance)));
            Some("gone".to_string())
        }
        Err(e) => {
            r.push("proxy-instance", unknown(e));
            None
        }
    };
    let names: Vec<String> = PARAMS.iter().map(|p| param_name(p)).collect();
    let params = ops::get_parameters(&names);
    if state.as_deref() == Some("running") {
        let online = match ops::ssm_ping(instance) {
            Ok(Some(p)) if p == "Online" => {
                r.push("proxy-ssm", ok("Online"));
                true
            }
            Ok(Some(p)) => {
                r.push("proxy-ssm", (Verdict::Drift, format!("PingStatus {p}: SSM cannot reach the proxy (reload, patch and status need it)")));
                false
            }
            Ok(None) => {
                r.push("proxy-ssm", (Verdict::Drift, format!("{instance} is not registered with SSM")));
                false
            }
            Err(e) => {
                r.push("proxy-ssm", unknown(e));
                false
            }
        };
        if online {
            match ops::run_document(instance, ProxyDoc::Status, "ai-env egress status", ctx.wait(Wait::STATUS)) {
                Ok(inv) => {
                    let (rpm, line) = split_status_output(&inv.stdout);
                    r.push("squid-rpm", judge_rpm(rpm));
                    match line.map(parse_reload_status) {
                        Some(Ok(st)) => {
                            r.push("proxy-config", judge_proxy_config(&st));
                            match params.clone() {
                                Ok((values, missing)) => {
                                    let (judged, served) = judge_served_parameters(&st, &values, &missing, bucket);
                                    r.allowlist = served;
                                    r.push("parameters", judged);
                                }
                                Err(e) => r.push("parameters", unknown(e)),
                            }
                        }
                        Some(Err(e)) => {
                            r.push("proxy-config", unknown(e));
                            r.push("parameters", unknown("no status line to compare with"));
                        }
                        None => {
                            r.push("proxy-config", unknown(format!("`ai-env-proxy-reload --status` printed no status line (exit {}: {}): the proxy could not fetch its parameters", inv.code, inv.last_line())));
                            r.push("parameters", unknown("no status line to compare with"));
                        }
                    }
                }
                Err(e) => {
                    for check in ["squid-rpm", "proxy-config", "parameters"] {
                        r.push(check, unknown(e.clone()));
                    }
                }
            }
        } else {
            for check in ["squid-rpm", "proxy-config", "parameters"] {
                r.push(check, unknown("SSM cannot reach the proxy"));
            }
        }
    } else {
        // A stopped proxy serves nothing: its checks are skipped, not failed. Any other state is not verifiable now.
        let (v, why) = match state.as_deref() {
            Some("stopped") => (Verdict::Skipped, "the proxy is stopped: not checked".to_string()),
            Some(s) => (Verdict::Unknown, format!("the proxy is {s}")),
            None => (Verdict::Unknown, "the proxy's state is unknown".to_string()),
        };
        for check in ["proxy-ssm", "squid-rpm", "proxy-config"] {
            r.push(check, (v, why.clone()));
        }
        r.call("parameters", params.clone(), |(values, missing)| judge_parameters(None, &values, &missing, bucket));
    }
    r.call("stack-params", params, |(values, _)| judge_stack_params(&values, &ctx.state));
    Ok((instance.to_string(), r))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::egress::PROXY_IP;
    use crate::bridge::infra::relays;
    use serde_json::json;

    const SUBNET: &str = "subnet-0aaa1111bbbb2222c";
    const VM_SG: &str = "sg-0ddd3333eeee4444f";
    const PROXY_SG: &str = "sg-0fff5555aaaa6666b";
    const CONN: &str = "arn:aws:lambda:eu-central-1:123456789012:network-connector:ai-env-egress";
    /// S13: the old relay's instance, security group, interface and Elastic IP (documentation range) as the fixtures hold them.
    const RELAY_INSTANCE: &str = "i-0123456789abcdef1";
    const RELAY_SG: &str = "sg-0ccc9999dddd0000e";
    const RELAY_ENI: &str = "eni-0bbb00000000000b1";
    const RELAY_EIP: &str = "203.0.113.20";

    const VPC: &str = "vpc-0123456789abcdef0";
    /// The first addresses of the private fixtures' IPv6 block (documentation range) and of the VMs' network in it.
    const IPV6_FIRST: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 0x1a00, 0, 0, 0, 0);
    const VMS6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0x1234, 0x1a01, 0, 0, 0, 0);
    /// The private relay's group and route table there, and the hash of the messenger's policy in its stages' state.
    const PRIVATE_SG: &str = "sg-0ccc9999dddd0000f";
    const RELAY_RTB: &str = "rtb-0a1b2c3d4e5f60004";
    const RELAY_SUBNET: &str = "subnet-0eee4444ffff5555a";

    fn golden() -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/egress/lambda-core.get-network-connector.json");
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn fixture(dir: &str, what: &str) -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/egress/{dir}/ec2.describe-{what}.json"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    /// `ec2 describe-<what>` of a stack without drift, from before the private relay's network.
    fn described(what: &str) -> Value {
        fixture("ops", what)
    }

    /// The same of the stack in stage `e` with its network made and peered, the messenger on from `both` on, its VMs with
    /// IPv6 (`dual`) or without.
    fn at(what: &str, e: Entrances, dual: bool) -> Value {
        let mut d = fixture("private", what);
        let retain = |list: &mut Value, keep: &dyn Fn(&Value) -> bool| list.as_array_mut().unwrap().retain(|v| keep(v));
        // The VMs' rules and entries for the private relay, by which its address they are.
        let to_vms = |list: &mut Value| {
            for rule in list.as_array_mut().unwrap() {
                let of_relay = rule["Ipv6CidrBlock"] == "2001:db8:1234:1a02::20/128" || rule["Ipv6Ranges"][0]["CidrIpv6"] == "2001:db8:1234:1a02::20/128";
                if of_relay && !dual {
                    if rule["Ipv6CidrBlock"].is_string() {
                        rule.as_object_mut().unwrap().remove("Ipv6CidrBlock");
                        rule["CidrBlock"] = json!("10.42.2.20/32");
                    } else {
                        rule["Ipv6Ranges"] = json!([]);
                        rule["IpRanges"] = json!([{"CidrIp": "10.42.2.20/32"}]);
                    }
                }
            }
        };
        match what {
            "route-tables" if !e.has_private() => retain(&mut d["RouteTables"][3]["Routes"], &|r| r["GatewayId"] != "vpce-0123456789abcdef1"),
            "network-acls" => {
                let entries = &mut d["NetworkAcls"][0]["Entries"];
                retain(entries, &|r| (e.has_private() || !(120..200).contains(&r["RuleNumber"].as_i64().unwrap())) && (e.has_old() || r["RuleNumber"] != 110));
                to_vms(entries);
            }
            "security-groups" => {
                let groups = &mut d["SecurityGroups"];
                let vms = &mut groups[0]["IpPermissionsEgress"];
                to_vms(vms);
                retain(vms, &|r| r["FromPort"] == 3128 || if r["IpRanges"][0]["CidrIp"] == "10.42.0.20/32" { e.has_old() } else { e.has_private() });
                if !e.has_private() {
                    retain(&mut groups[4]["IpPermissions"], &|r| r["FromPort"] != 8443);
                }
                if e.closed() {
                    retain(&mut groups[3]["IpPermissions"], &|r| r["FromPort"] != 443);
                }
                if !e.has_old() {
                    groups.as_array_mut().unwrap().remove(3);
                }
            }
            _ => {}
        }
        d
    }

    /// What the rows of stage `e` expect.
    fn net(e: Entrances, dual: bool) -> Network {
        Network::of(&relays::state(e), dual).unwrap()
    }

    /// What the rows of the live stack expect: `public`, before the private relay's network.
    fn live() -> Network {
        Network::of(&InfraState::default(), true).unwrap()
    }

    /// The live stack's ways of the VMs to the relays, and the ways of a stack before S13.
    fn live_ways() -> Vec<(String, u16)> {
        live().vm_ways(&recorded(), &MessengerState::Absent)
    }

    /// The CIDRs of the VPC with the private relay's network.
    fn dual_cidrs() -> Vec<String> {
        vpc_cidrs(&fixture("private", "vpcs"), VPC)
    }

    fn drifts(judged: &Judged, what: &str) {
        assert!(judged.0 == Verdict::Drift && judged.1.contains(what), "{what}: {judged:?}");
    }

    /// The VPC has the one IPv6 block the state records, a /56 of Amazon's, and it is in place; none, once none is recorded:
    /// the live stack before the private relay's network.
    #[test]
    fn the_vpc_has_the_recorded_ipv6_block_or_none() {
        let (without, green) = (described("vpcs"), fixture("private", "vpcs"));
        assert_eq!(judge_vpc(&without, VPC, None).0, (Verdict::Ok, format!("{VPC} 10.42.0.0/16, no IPv6")));
        assert_eq!(judge_vpc(&green, VPC, Some(IPV6_FIRST)).0, (Verdict::Ok, format!("{VPC} 10.42.0.0/16, IPv6 2001:db8:1234:1a00::/56")));
        drifts(&judge_vpc(&green, VPC, None).0, "IPv6 blocks [2001:db8:1234:1a00::/56 (associated)], and state/infra.toml records none: run");
        drifts(&judge_vpc(&without, VPC, Some(IPV6_FIRST)).0, "IPv6 blocks [], not exactly Amazon's 2001:db8:1234:1a00::/56 (state/infra.toml's vpc_ipv6_block)");
        let with = |f: &dyn Fn(&mut Value)| {
            let mut d = green.clone();
            f(&mut d["Vpcs"][0]["Ipv6CidrBlockAssociationSet"]);
            judge_vpc(&d, VPC, Some(IPV6_FIRST)).0
        };
        drifts(&with(&|set| *set = Value::Null), "IPv6 blocks []");
        let second = json!({"Ipv6CidrBlock": "2001:db8:5678:1a00::/56", "Ipv6CidrBlockState": {"State": "associated"}, "Ipv6Pool": "Amazon"});
        drifts(&with(&|set| *set = json!([second])), "IPv6 blocks [2001:db8:5678:1a00::/56 (associated)], not exactly");
        drifts(&with(&|set| set.as_array_mut().unwrap().push(second.clone())), "IPv6 blocks [2001:db8:1234:1a00::/56 (associated), 2001:db8:5678:1a00::/56 (associated)]");
        drifts(&with(&|set| set[0]["Ipv6Pool"] = json!("ipv6pool-ec2-0123456789abcdef0")), "not exactly Amazon's");
        drifts(&with(&|set| set[0]["Ipv6CidrBlock"] = json!("2001:db8:1234:1a00::/60")), "2001:db8:1234:1a00::/60 (associated)");
        drifts(&with(&|set| set[0]["Ipv6CidrBlockState"]["State"] = json!("associating")), "2001:db8:1234:1a00::/56 (associating)");
        let mut gone = second.clone();
        gone["Ipv6CidrBlockState"]["State"] = json!("disassociated");
        assert_eq!(with(&|set| set.as_array_mut().unwrap().push(gone.clone())).0, Verdict::Ok, "a block given back is no block");
    }

    /// What the state says of the network: nothing in a file from before it, both ways of the VMs in one after; a private
    /// relay without its block, or addresses that do not fit it, are no network to judge by.
    #[test]
    fn the_network_is_the_states() {
        assert_eq!(live(), Network { entrances: Entrances::Public, ipv6: None, bastion: None, dual: true });
        for e in Entrances::ALL {
            for dual in [true, false] {
                let n = net(e, dual);
                assert_eq!((n.entrances, n.bastion.unwrap().to_string()), (e, relays::BASTION.to_string()));
                assert_eq!((n.ipv6.unwrap().0, n.ipv6.unwrap().1.address.to_string()), (IPV6_FIRST, relays::ADDRESS.to_string()));
                let has = dual && e.has_private();
                assert_eq!((n.vms(), n.protocol()), (has.then_some(VMS6), if has { "DualStack" } else { "IPv4" }), "{e:?}: the VMs get IPv6 with the private relay's server");
            }
        }
        let state = || relays::state(Entrances::Both);
        for (bad, want) in [
            (InfraState { vpc_ipv6_block: None, relay_address: None, bastion_ipv6: None, ..state() }, "records the private relay without vpc_ipv6_block"),
            (InfraState { vpc_ipv6_block: Some("2001:db8:1234:1a00::/64".into()), ..state() }, "vpc_ipv6_block \"2001:db8:1234:1a00::/64\" is no /56"),
            (InfraState { relay_address: Some("2001:db8:1234:1a00::20".into()), ..state() }, "relay_address \"2001:db8:1234:1a00::20\" is not 2001:db8:1234:1a02::20"),
            (InfraState { bastion_ipv6: Some("fd00:77::10".into()), ..state() }, "bastion_ipv6 \"fd00:77::10\" is no IPv6 address outside the VPC"),
            (InfraState { bastion_ipv6: Some("2001:db8:1234:1a03::10".into()), ..state() }, "is no IPv6 address outside the VPC"),
            (InfraState { bastion_ipv6: Some("198.51.100.7".into()), ..state() }, "is no IPv6 address outside the VPC"),
            (InfraState { relay_entrances: Some("open".into()), ..state() }, "relay_entrances \"open\" is none of"),
        ] {
            let why = Network::of(&bad, true).unwrap_err();
            assert!(why.contains(want) && (why.contains(HINT) || want.contains("none of")), "{want}: {why}");
        }
    }

    /// A route of IPv6 to `to`, by the target `key`.
    fn route6(to: &str, key: &str, target: &str) -> Value {
        json!({"DestinationIpv6CidrBlock": to, key: target, "Origin": "CreateRoute", "State": "active"})
    }

    /// Before the private relay's network no table has an IPv6 route; after it that relay's alone has: AWS's own `local`
    /// one of the VPC's block is none.
    #[test]
    fn ipv6_leads_out_of_the_relays_table_alone() {
        let v4 = vpc_cidrs(&described("vpcs"), VPC);
        assert_eq!((v4.clone(), dual_cidrs()), (vec!["10.42.0.0/16".to_string()], vec!["10.42.0.0/16".to_string(), "2001:db8:1234:1a00::/56".to_string()]));
        let before = described("route-tables");
        assert_eq!(judge_ipv6_routes(&before, &live(), &v4), (Verdict::Ok, "no IPv6 route but the VPC's own".to_string()));
        assert_eq!(judge_route_table(&before, SUBNET, &v4), (Verdict::Ok, format!("{VM_RTB} (explicit): local only (10.42.0.0/16)")));
        for e in Entrances::ALL {
            let green = at("route-tables", e, true);
            assert_eq!(judge_ipv6_routes(&green, &net(e, true), &dual_cidrs()), (Verdict::Ok, format!("{RELAY_RTB} alone, the private relay's, has IPv6 routes out of the VPC")));
            assert_eq!(judge_route_table(&green, SUBNET, &dual_cidrs()), (Verdict::Ok, format!("{VM_RTB} (explicit): local only (10.42.0.0/16, 2001:db8:1234:1a00::/56)")));
        }
        // The main table (0), the proxy's (1), the VMs' (2), the relay's (3).
        let with = |table: usize, r: Value| {
            let mut d = at("route-tables", Entrances::Moved, true);
            d["RouteTables"][table]["Routes"].as_array_mut().unwrap().push(r);
            d
        };
        let judge = |d: &Value| judge_ipv6_routes(d, &net(Entrances::Moved, true), &dual_cidrs());
        for (table, id) in [(0, "rtb-0a1b2c3d4e5f60001"), (1, PROXY_RTB), (2, VM_RTB)] {
            drifts(&judge(&with(table, route6("::/0", "GatewayId", "igw-0123456789abcdef0"))), &format!("{id} routes ::/0 → igw-0123456789abcdef0"));
            drifts(&judge(&with(table, route6("2001:db8:77::10/128", "VpcPeeringConnectionId", "pcx-0123456789abcdef0"))), &format!("{id} routes 2001:db8:77::10/128 → pcx-0123456789abcdef0"));
            drifts(&judge(&with(table, route6("2001:db8:5678:1a00::/56", "GatewayId", "local"))), &format!("{id} routes 2001:db8:5678:1a00::/56 → local"));
        }
        drifts(&judge_route_table(&with(2, route6("::/0", "EgressOnlyInternetGatewayId", "eigw-0123456789abcdef0")), SUBNET, &dual_cidrs()), "::/0 → eigw-0123456789abcdef0");
        // Without the relay's way out no table is the relay's; and before its network, one that has it is drift.
        let mut none = at("route-tables", Entrances::Moved, true);
        none["RouteTables"][3]["Routes"].as_array_mut().unwrap().retain(|r| r["DestinationIpv6CidrBlock"] != "::/0");
        drifts(&judge(&none), "no route table has the private relay's way out, ::/0 to an egress-only gateway");
        drifts(&judge_ipv6_routes(&at("route-tables", Entrances::Moved, true), &live(), &v4), &format!("{RELAY_RTB} routes ::/0 → eigw-0123456789abcdef0"));
    }

    /// The private relay's own route table: out by the egress-only gateway, one route to the bastion's one address, the two
    /// free endpoints; no internet gateway, no NAT, no IPv4 way out, no other subnet.
    #[test]
    fn the_relays_route_table_has_its_ways_and_no_other() {
        const S3: &str = "vpce-0123456789abcdef0";
        const DYNAMODB: &str = "vpce-0123456789abcdef1";
        let judge = |d: &Value, e: Entrances, endpoints: &[&str]| judge_relay_routes(d, &net(e, true), &dual_cidrs(), SUBNET, Some(PROXY_RTB), endpoints);
        for e in Entrances::ALL {
            let endpoints = if e.has_private() { vec![S3, DYNAMODB] } else { vec![S3] };
            let (v, d) = judge(&at("route-tables", e, true), e, &endpoints);
            assert_eq!(v, Verdict::Ok, "{e:?}: {d}");
            assert!(d.starts_with(&format!("{RELAY_RTB}: ::/0 → eigw-0123456789abcdef0, 2001:db8:77::10/128 → pcx-0123456789abcdef0, pl-0aaa1111bbbb2222c → {S3}")) && d.ends_with("; no IPv4 route to the internet"), "{d}");
        }
        let e = Entrances::Moved;
        let with = |f: &dyn Fn(&mut Value)| {
            let mut d = at("route-tables", e, true);
            f(&mut d["RouteTables"][3]);
            judge(&d, e, &[S3, DYNAMODB])
        };
        let add = |r: Value| with(&|t| t["Routes"].as_array_mut().unwrap().push(r.clone()));
        // The routes: the VPC's two, then ::/0 (2), the bastion's (3), S3's (4), DynamoDB's (5).
        let without = |i: usize| with(&|t| drop(t["Routes"].as_array_mut().unwrap().remove(i)));
        drifts(&add(json!({"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0123456789abcdef0"})), &format!("{RELAY_RTB} routes 0.0.0.0/0 → igw-0123456789abcdef0"));
        drifts(&add(json!({"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-0123456789abcdef0"})), "0.0.0.0/0 → nat-0123456789abcdef0");
        drifts(&add(route6("2001:db8:77::/56", "VpcPeeringConnectionId", "pcx-0123456789abcdef0")), "routes 2001:db8:77::/56 → pcx-0123456789abcdef0");
        drifts(&add(route6("2001:db8:77::11/128", "VpcPeeringConnectionId", "pcx-0123456789abcdef0")), "routes 2001:db8:77::11/128 → pcx-");
        drifts(&with(&|t| t["Routes"][3] = route6("2001:db8:77::/56", "VpcPeeringConnectionId", "pcx-0123456789abcdef0")), "has no route 2001:db8:77::10/128 → pcx-");
        drifts(&without(2), "no route table has the private relay's way out");
        drifts(&without(3), &format!("{RELAY_RTB} has no route 2001:db8:77::10/128 → pcx-"));
        drifts(&without(4), &format!("{RELAY_RTB} has no route pl- → {S3}"));
        drifts(&without(5), &format!("{RELAY_RTB} has no route pl- → {DYNAMODB}"));
        drifts(&add(json!({"DestinationPrefixListId": "pl-0ccc3333dddd4444e", "GatewayId": "vpce-0123456789abcdef2"})), "routes pl-0ccc3333dddd4444e → vpce-0123456789abcdef2");
        drifts(&with(&|t| t["Routes"][2]["NetworkInterfaceId"] = json!("eni-0123456789abcdef0")), "no route table has");
        drifts(&with(&|t| t["PropagatingVgws"] = json!([{"GatewayId": "vgw-0123456789abcdef0"}])), "propagates routes from a virtual private gateway");
        drifts(&with(&|t| t["Associations"].as_array_mut().unwrap().push(json!({"Main": false, "SubnetId": "subnet-0ccc2222dddd3333e"}))), &format!("{RELAY_RTB} is the table of 2 subnets, not of the relay's alone"));
        drifts(&with(&|t| t["Associations"] = json!([])), "is the table of 0 subnets");
        drifts(&with(&|t| t["Associations"][0]["SubnetId"] = json!(SUBNET)), &format!("{RELAY_RTB} is not the relay's own table"));
        drifts(&with(&|t| t["Associations"][0]["Main"] = json!(true)), &format!("{RELAY_RTB} is not the relay's own table"));
        drifts(&with(&|t| t["RouteTableId"] = json!(PROXY_RTB)), &format!("{PROXY_RTB} is not the relay's own table"));
        // Without a bastion (a finished stack may lack it) its route is drift.
        let alone = Network { bastion: None, ..net(Entrances::Done, true) };
        let judged = |d: &Value| judge_relay_routes(d, &alone, &dual_cidrs(), SUBNET, Some(PROXY_RTB), &[S3, DYNAMODB]);
        let mut d = at("route-tables", Entrances::Done, true);
        drifts(&judged(&d), "routes 2001:db8:77::10/128 → pcx-0123456789abcdef0");
        d["RouteTables"][3]["Routes"].as_array_mut().unwrap().remove(3);
        assert_eq!(judged(&d).0, Verdict::Ok);
    }

    /// The proxy's own route table: the internet gateway over IPv4 and the S3 endpoint, no IPv6 in any stage.
    #[test]
    fn the_proxys_route_table_has_no_ipv6() {
        let s3 = Some("vpce-0123456789abcdef0");
        let v4 = vpc_cidrs(&described("vpcs"), VPC);
        assert_eq!(judge_proxy_routes(&described("route-tables"), PROXY_RTB, &v4, None), (Verdict::Ok, format!("{PROXY_RTB}: 0.0.0.0/0 to the internet gateway")));
        for e in Entrances::ALL {
            assert_eq!(judge_proxy_routes(&at("route-tables", e, true), PROXY_RTB, &dual_cidrs(), s3), (Verdict::Ok, format!("{PROXY_RTB}: 0.0.0.0/0 to the internet gateway and the S3 endpoint's prefix list")));
        }
        let with = |f: &dyn Fn(&mut Value)| {
            let mut d = at("route-tables", Entrances::Both, true);
            f(&mut d["RouteTables"][1]["Routes"]);
            judge_proxy_routes(&d, PROXY_RTB, &dual_cidrs(), s3)
        };
        drifts(&with(&|r| r.as_array_mut().unwrap().push(route6("::/0", "GatewayId", "igw-0123456789abcdef0"))), &format!("{PROXY_RTB} routes ::/0 → igw-0123456789abcdef0"));
        drifts(&with(&|r| r.as_array_mut().unwrap().push(json!({"DestinationPrefixListId": "pl-0bbb2222cccc3333d", "GatewayId": "vpce-0123456789abcdef1"}))), "routes pl-0bbb2222cccc3333d → vpce-0123456789abcdef1");
        drifts(&with(&|r| drop(r.as_array_mut().unwrap().remove(1))), &format!("{PROXY_RTB} has no route 0.0.0.0/0 → igw-"));
        drifts(&with(&|r| r[1] = json!({"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-0123456789abcdef0"})), "routes 0.0.0.0/0 → nat-0123456789abcdef0");
        drifts(&judge_proxy_routes(&described("route-tables"), "rtb-00000000000000001", &v4, None), "rtb-00000000000000001 is not a route table of the VPC");
    }

    #[test]
    fn the_connector_must_be_active_updated_and_exactly_the_stack_config() {
        let doc = golden();
        assert_eq!(judge_connector(&doc, CONN, Some(&format!("{CONN}:1")), SUBNET, VM_SG, "IPv4").0, Verdict::Ok);
        let mut pending = doc.clone();
        pending["State"] = json!("PENDING");
        pending["StateReason"] = json!("creating ENIs");
        let (v, d) = judge_connector(&pending, CONN, None, SUBNET, VM_SG, "IPv4");
        assert_eq!(v, Verdict::Drift);
        assert!(d.contains("State PENDING (creating ENIs)"), "{d}");
        let mut updating = doc.clone();
        updating["LastUpdateStatus"] = json!("InProgress");
        assert!(judge_connector(&updating, CONN, None, SUBNET, VM_SG, "IPv4").1.contains("LastUpdateStatus InProgress"));
        let mut no_update = doc.clone();
        no_update.as_object_mut().unwrap().remove("LastUpdateStatus");
        assert_eq!(judge_connector(&no_update, CONN, None, SUBNET, VM_SG, "IPv4").0, Verdict::Ok, "never updated");
        let mut extra = doc.clone();
        extra["Configuration"]["VpcEgressConfiguration"]["SecurityGroupIds"] = json!([VM_SG, "sg-0123456789abcdef0"]);
        assert!(judge_connector(&extra, CONN, None, SUBNET, VM_SG, "IPv4").1.contains("SecurityGroupIds"));
        assert!(judge_connector(&doc, CONN, None, "subnet-0123456789abcdef0", VM_SG, "IPv4").1.contains("SubnetIds"));
        assert!(judge_connector(&doc, "arn:aws:lambda:eu-central-1:123456789012:network-connector:other", None, SUBNET, VM_SG, "IPv4").1.contains("is not [aws].egress_connector_arn"));
        assert!(judge_connector(&doc, CONN, Some("arn:aws:lambda:eu-central-1:123456789012:network-connector:old"), SUBNET, VM_SG, "IPv4").1.contains("make infra-status WRITE=1"));
        // The VMs' protocol goes by the stage: IPv4 until the private relay's server exists, DualStack from then on.
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/egress/private/lambda-core.get-network-connector.json");
        let v6: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for (n, right, wrong) in [(live(), &doc, &v6), (net(Entrances::Public, true), &doc, &v6), (net(Entrances::Both, true), &v6, &doc), (net(Entrances::Done, true), &v6, &doc), (net(Entrances::Done, false), &doc, &v6)] {
            let (v, d) = judge_connector(right, CONN, None, SUBNET, VM_SG, n.protocol());
            assert!(v == Verdict::Ok && d == format!("ACTIVE, {SUBNET}, {VM_SG}, {}, [MicroVm]", n.protocol()), "{d}");
            drifts(&judge_connector(wrong, CONN, None, SUBNET, VM_SG, n.protocol()), &format!("NetworkProtocol {:?}, not {}", text(&wrong["Configuration"]["VpcEgressConfiguration"], "NetworkProtocol"), n.protocol()));
        }
    }


    #[test]
    fn the_effective_route_table_must_be_local_only() {
        let cidrs = vec!["10.42.0.0/16".to_string()];
        let local = json!({"DestinationCidrBlock": "10.42.0.0/16", "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"});
        let main_local = json!({"RouteTableId": "rtb-0000000000000000a", "Associations": [{"Main": true, "RouteTableId": "rtb-0000000000000000a"}], "Routes": [local], "PropagatingVgws": []});
        let mut main = main_local.clone();
        main["Routes"].as_array_mut().unwrap().push(json!({"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0123"}));
        let vms = json!({"RouteTableId": "rtb-0000000000000000b", "Associations": [{"Main": false, "SubnetId": SUBNET, "AssociationState": {"State": "associated"}}], "Routes": [local], "PropagatingVgws": []});
        let (v, d) = judge_route_table(&json!({"RouteTables": [main.clone(), vms.clone()]}), SUBNET, &cidrs);
        assert_eq!(v, Verdict::Ok, "{d}");
        assert!(d.contains("rtb-0000000000000000b (explicit)"));
        // Without its explicit association the subnet falls back to the main table: fine when local only, drift when it routes out.
        let (v, d) = judge_route_table(&json!({"RouteTables": [main_local]}), SUBNET, &cidrs);
        assert!(v == Verdict::Ok && d.contains("main table"), "{d}");
        let (v, d) = judge_route_table(&json!({"RouteTables": [main]}), SUBNET, &cidrs);
        assert_eq!(v, Verdict::Drift);
        assert!(d.contains("main table") && d.contains("0.0.0.0/0 → igw-0123"), "{d}");
        let with = |route: Value| {
            let mut t = vms.clone();
            t["Routes"].as_array_mut().unwrap().push(route);
            judge_route_table(&json!({"RouteTables": [t]}), SUBNET, &cidrs)
        };
        assert!(with(json!({"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-0abc"})).1.contains("0.0.0.0/0 → nat-0abc"));
        assert!(with(json!({"DestinationCidrBlock": "10.43.0.0/16", "GatewayId": "local"})).1.contains("10.43.0.0/16 → local"), "local, but not a VPC CIDR");
        assert!(with(json!({"DestinationCidrBlock": "10.42.0.0/16", "GatewayId": "local", "NetworkInterfaceId": "eni-0abc"})).1.contains("local+eni-0abc"), "a local route sent to an ENI");
        assert!(with(json!({"DestinationIpv6CidrBlock": "::/0", "GatewayId": "local"})).1.contains("::/0 → local"));
        let mut vgw = vms;
        vgw["PropagatingVgws"] = json!([{"GatewayId": "vgw-0123"}]);
        let (v, d) = judge_route_table(&json!({"RouteTables": [vgw]}), SUBNET, &cidrs);
        assert!(v == Verdict::Drift && d.contains("virtual private gateway"), "{d}");
        assert_eq!(judge_route_table(&json!({"RouteTables": []}), SUBNET, &cidrs).0, Verdict::Drift);
        let vpc = json!({"Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.42.0.0/16", "CidrBlockAssociationSet": [{"CidrBlock": "10.42.0.0/16", "CidrBlockState": {"State": "associated"}}, {"CidrBlock": "10.99.0.0/16", "CidrBlockState": {"State": "disassociated"}}]}]});
        assert_eq!(vpc_cidrs(&vpc, "vpc-1"), cidrs);
    }

    fn sg(id: &str, name: &str, ingress: Value, egress: Value) -> Value {
        json!({"GroupId": id, "GroupName": name, "IpPermissions": ingress, "IpPermissionsEgress": egress})
    }

    fn green_sgs() -> Value {
        let pair = |g: &str| json!([{"GroupId": g, "UserId": "123456789012"}]);
        json!({"SecurityGroups": [
            sg(VM_SG, "ai-env-vm-egress", json!([]), json!([{"IpProtocol": "tcp", "FromPort": 3128, "ToPort": 3128, "UserIdGroupPairs": [], "IpRanges": [{"CidrIp": "10.42.0.10/32"}], "Ipv6Ranges": [], "PrefixListIds": []}])),
            sg(PROXY_SG, "ai-env-proxy", json!([{"IpProtocol": "tcp", "FromPort": 3128, "ToPort": 3128, "UserIdGroupPairs": pair(VM_SG), "IpRanges": []}]), json!([
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "udp", "FromPort": 53, "ToPort": 53, "IpRanges": [{"CidrIp": "1.1.1.1/32"}, {"CidrIp": "9.9.9.9/32"}]},
                {"IpProtocol": "tcp", "FromPort": 53, "ToPort": 53, "IpRanges": [{"CidrIp": "9.9.9.9/32"}, {"CidrIp": "1.1.1.1/32"}]}
            ])),
            sg("sg-0bbb7777cccc8888d", "default", json!([]), json!([]))
        ]})
    }

    /// S13: the answer once the relay is deployed: the VM group's second rule (TCP 7443 to the relay's address) and
    /// the relay's group, before the default one.
    fn green_s13_sgs() -> Value {
        let mut d = green_sgs();
        d["SecurityGroups"][0]["IpPermissionsEgress"].as_array_mut().unwrap().push(json!({"IpProtocol": "tcp", "FromPort": 7443, "ToPort": 7443, "IpRanges": [{"CidrIp": "10.42.0.20/32"}]}));
        let relay = sg(
            RELAY_SG,
            "ai-env-relay",
            json!([
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "tcp", "FromPort": 7443, "ToPort": 7443, "UserIdGroupPairs": [{"GroupId": VM_SG, "UserId": "123456789012"}], "IpRanges": []}
            ]),
            json!([
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
                {"IpProtocol": "udp", "FromPort": 53, "ToPort": 53, "IpRanges": [{"CidrIp": "1.1.1.1/32"}, {"CidrIp": "9.9.9.9/32"}]},
                {"IpProtocol": "tcp", "FromPort": 53, "ToPort": 53, "IpRanges": [{"CidrIp": "1.1.1.1/32"}, {"CidrIp": "9.9.9.9/32"}]}
            ]),
        );
        d["SecurityGroups"].as_array_mut().unwrap().insert(2, relay);
        d
    }

    fn recorded() -> RelayState<'static> {
        RelayState::Recorded(RelayRecorded { instance: RELAY_INSTANCE, sg: RELAY_SG, ip: "10.42.0.20", ipv6: None, public_ip: Some(RELAY_EIP) })
    }

    #[test]
    fn security_groups_are_exactly_as_designed() {
        // S12's rows on a state without the relay (the relay row skipped): the S5 cases below.
        let doc = green_sgs();
        for (check, (v, d)) in judge_security_groups(&doc, VM_SG, PROXY_SG, PROXY_IP, &RelayState::Absent, &MessengerState::Absent, &live()) {
            assert!(v == Verdict::Ok || (check == "relay-sg" && v == Verdict::Skipped), "{check}: {d}");
        }
        let flip = |f: &dyn Fn(&mut Value)| {
            let mut d = green_sgs();
            f(&mut d);
            judge_security_groups(&d, VM_SG, PROXY_SG, PROXY_IP, &RelayState::Absent, &MessengerState::Absent, &live()).into_iter().filter(|(_, (v, _))| *v == Verdict::Drift).map(|(c, (_, d))| format!("{c}: {d}")).collect::<Vec<_>>()
        };
        let cidr = flip(&|d| d["SecurityGroups"][0]["IpPermissionsEgress"][0]["IpRanges"] = json!([{"CidrIp": "10.42.0.10/32"}, {"CidrIp": "0.0.0.0/0"}]));
        assert_eq!(cidr.len(), 1);
        assert!(cidr[0].starts_with("vm-sg: egress: unexpected tcp 3128 cidr:0.0.0.0/0"), "{cidr:?}");
        // The proxy SG as the target (the design before the W1 review): any interface holding it would be a second proxy.
        let by_group = flip(&|d| {
            d["SecurityGroups"][0]["IpPermissionsEgress"][0]["IpRanges"] = json!([]);
            d["SecurityGroups"][0]["IpPermissionsEgress"][0]["UserIdGroupPairs"] = json!([{"GroupId": PROXY_SG}]);
        });
        assert!(by_group[0].contains(&format!("unexpected tcp 3128 sg:{PROXY_SG}; missing tcp 3128 cidr:10.42.0.10/32")), "{by_group:?}");
        let pl = flip(&|d| d["SecurityGroups"][0]["IpPermissionsEgress"][0]["PrefixListIds"] = json!([{"PrefixListId": "pl-6ea54007"}]));
        assert!(pl[0].contains("unexpected tcp 3128 pl:pl-6ea54007"), "{pl:?}");
        let extra = flip(&|d| d["SecurityGroups"][0]["IpPermissionsEgress"].as_array_mut().unwrap().push(json!({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]})));
        assert!(extra[0].contains("unexpected all all cidr:0.0.0.0/0"), "{extra:?}");
        let ingress = flip(&|d| d["SecurityGroups"][0]["IpPermissions"] = json!([{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]));
        assert!(ingress[0].contains("ingress: unexpected tcp 22 cidr:10.0.0.0/8"), "{ingress:?}");
        let v6 = flip(&|d| d["SecurityGroups"][1]["IpPermissionsEgress"][0]["Ipv6Ranges"] = json!([{"CidrIpv6": "::/0"}]));
        assert!(v6[0].starts_with("proxy-sg: egress: unexpected tcp 443 cidr6:::/0"), "{v6:?}");
        let resolver = flip(&|d| d["SecurityGroups"][1]["IpPermissionsEgress"][1]["IpRanges"] = json!([{"CidrIp": "1.1.1.1/32"}]));
        assert!(resolver[0].contains("missing udp 53 cidr:9.9.9.9/32"), "{resolver:?}");
        let default = flip(&|d| d["SecurityGroups"][2]["IpPermissions"] = json!([{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-0bbb7777cccc8888d"}]}]));
        assert!(default[0].starts_with("default-sg: ingress: unexpected all all sg:sg-0bbb7777cccc8888d"), "{default:?}");
        let gone = flip(&|d| d["SecurityGroups"].as_array_mut().unwrap().remove(1).as_object().map(|_| ()).unwrap());
        assert!(gone[0].contains("is not a security group of the VPC"), "{gone:?}");

        // S13 (I-T28): with a recorded relay the deployed answer is green on all five rows, in order.
        let rows = judge_security_groups(&green_s13_sgs(), VM_SG, PROXY_SG, PROXY_IP, &recorded(), &MessengerState::Absent, &live());
        assert_eq!(rows.iter().map(|(c, _)| *c).collect::<Vec<_>>(), ["vm-sg", "proxy-sg", "relay-sg", "default-sg", "ipv6-sgs"]);
        for (check, (v, d)) in &rows {
            assert_eq!(*v, Verdict::Ok, "{check}: {d}");
        }
        assert_eq!(rows[0].1 .1, format!("{VM_SG}: no ingress; egress tcp 3128 → 10.42.0.10/32 and tcp 7443 → 10.42.0.20/32 only"));
        assert_eq!(rows[2].1 .1, format!("{RELAY_SG}: ingress tcp 443 from 0.0.0.0/0, tcp 7443 from {VM_SG}; egress tcp 443 0.0.0.0/0, udp+tcp 53 to 1.1.1.1, 9.9.9.9"));
        assert_eq!(rows[4].1 .1, "no group names an IPv6 range");
        let flip13 = |f: &dyn Fn(&mut Value)| {
            let mut d = green_s13_sgs();
            f(&mut d);
            judge_security_groups(&d, VM_SG, PROXY_SG, PROXY_IP, &recorded(), &MessengerState::Absent, &live()).into_iter().filter(|(_, (v, _))| *v == Verdict::Drift).map(|(c, (_, d))| format!("{c}: {d}")).collect::<Vec<_>>()
        };
        let wide = flip13(&|d| d["SecurityGroups"][0]["IpPermissionsEgress"][1]["IpRanges"] = json!([{"CidrIp": "10.42.0.0/24"}]));
        assert!(wide.len() == 1 && wide[0].starts_with("vm-sg: egress: unexpected tcp 7443 cidr:10.42.0.0/24; missing tcp 7443 cidr:10.42.0.20/32"), "{wide:?}");
        let face = flip13(&|d| d["SecurityGroups"][0]["IpPermissionsEgress"].as_array_mut().unwrap().push(json!({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.42.0.20/32"}]})));
        assert!(face.len() == 1 && face[0].starts_with("vm-sg: egress: unexpected tcp 443 cidr:10.42.0.20/32"), "the relay's internet face from a VM: {face:?}");
        let open = flip13(&|d| d["SecurityGroups"][2]["IpPermissions"][1] = json!({"IpProtocol": "tcp", "FromPort": 7443, "ToPort": 7443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}));
        assert!(open.len() == 1 && open[0] == format!("relay-sg: ingress: unexpected tcp 7443 cidr:0.0.0.0/0; missing tcp 7443 sg:{VM_SG}"), "{open:?}");
        let all = flip13(&|d| d["SecurityGroups"][2]["IpPermissionsEgress"].as_array_mut().unwrap().push(json!({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]})));
        assert!(all.len() == 1 && all[0] == "relay-sg: egress: unexpected all all cidr:0.0.0.0/0", "{all:?}");
        let missing = flip13(&|d| {
            d["SecurityGroups"].as_array_mut().unwrap().remove(2);
        });
        assert_eq!(missing, [format!("relay-sg: {RELAY_SG} is not a security group of the VPC")]);
        // No group names a range of IPv6, the relay's neither.
        for (rule, port) in [(0, 443), (1, 7443)] {
            let v6 = flip13(&|d| d["SecurityGroups"][2]["IpPermissions"][rule]["Ipv6Ranges"] = json!([{"CidrIpv6": "::/0"}]));
            assert_eq!(v6, [format!("relay-sg: ingress: unexpected tcp {port} cidr6:::/0"), format!("ipv6-sgs: {RELAY_SG} names IPv6 ranges: tcp {port} cidr6:::/0")]);
        }
        let vms = flip13(&|d| d["SecurityGroups"][0]["IpPermissionsEgress"][0]["Ipv6Ranges"] = json!([{"CidrIpv6": "2001:db8::/32"}]));
        assert_eq!(vms, ["vm-sg: egress: unexpected tcp 3128 cidr6:2001:db8::/32".to_string(), format!("ipv6-sgs: {VM_SG} names IPv6 ranges: tcp 3128 cidr6:2001:db8::/32")]);
        let other = flip13(&|d| d["SecurityGroups"].as_array_mut().unwrap().push(sg("sg-0123456789abcdef0", "other", json!([]), json!([{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]))));
        assert_eq!(other, ["ipv6-sgs: sg-0123456789abcdef0 names IPv6 ranges: all all cidr6:::/0"]);
        // Absent (a stack before S13): S12's answer is green with S12's text and the relay row skipped; S13's answer
        // is drift in vm-sg (its relay rule unexpected).
        let absent = judge_security_groups(&green_sgs(), VM_SG, PROXY_SG, PROXY_IP, &RelayState::Absent, &MessengerState::Absent, &live());
        assert_eq!(absent[0].1, (Verdict::Ok, format!("{VM_SG}: no ingress; egress tcp 3128 → 10.42.0.10/32 only")));
        assert_eq!(absent[2], ("relay-sg", (Verdict::Skipped, RELAY_ABSENT.to_string())));
        let early = judge_security_groups(&green_s13_sgs(), VM_SG, PROXY_SG, PROXY_IP, &RelayState::Absent, &MessengerState::Absent, &live());
        assert!(early[0].1 .0 == Verdict::Drift && early[0].1 .1.contains("unexpected tcp 7443 cidr:10.42.0.20/32"), "{early:?}");
        // Malformed: the relay row unknown, the VM group judged with the relay's rule (fail closed).
        let partial = RelayState::Malformed("partial record".into());
        let m = judge_security_groups(&green_s13_sgs(), VM_SG, PROXY_SG, PROXY_IP, &partial, &MessengerState::Absent, &live());
        assert_eq!((m[0].1 .0, m[2].1.clone()), (Verdict::Ok, (Verdict::Unknown, "partial record".to_string())));
        assert_eq!(m[4].1, (Verdict::Unknown, "partial record".to_string()), "which group is the relay's is not known");
        assert_eq!(judge_security_groups(&green_sgs(), VM_SG, PROXY_SG, PROXY_IP, &partial, &MessengerState::Absent, &live())[0].1 .0, Verdict::Drift, "a partial record still expects the VM group's relay rule");
    }

    /// The messenger's gateway endpoint for DynamoDB and the hash of its policy, as the state records them.
    const DYNAMODB_VPCE: &str = "vpce-0fedcba9876543210";
    fn messenger(policy: &str) -> MessengerState<'_> {
        MessengerState::Recorded { endpoint: DYNAMODB_VPCE, policy }
    }

    /// The rows of the groups in stage `e`, by the state's own record.
    fn groups_at(e: Entrances, dual: bool, messenger: Option<&MessengerState<'_>>, f: &dyn Fn(&mut Value)) -> Vec<(&'static str, Judged)> {
        let state = relays::state(e);
        let mut d = at("security-groups", e, dual);
        f(&mut d["SecurityGroups"]);
        judge_security_groups(&d, VM_SG, PROXY_SG, PROXY_IP, &RelayState::of(&state), messenger.unwrap_or(&MessengerState::of(&state)), &net(e, dual))
    }

    /// The names and texts of the rows that drift.
    fn drifted(rows: &[(&'static str, Judged)]) -> Vec<String> {
        rows.iter().filter(|(_, (v, _))| *v == Verdict::Drift).map(|(c, (_, d))| format!("{c}: {d}")).collect()
    }

    /// Every stage's groups, as the stack makes them: the old relay's is what it was until its 443 closes, and the private
    /// one's is open to the bastion's one address and the VMs, never to the internet.
    #[test]
    fn the_groups_go_by_the_stacks_stage() {
        let bastion = relays::BASTION;
        for dual in [true, false] {
            let to = if dual { "2001:db8:1234:1a02::20/128" } else { "10.42.2.20/32" };
            for e in Entrances::ALL {
                let rows = groups_at(e, dual, None, &|_| {});
                assert!(rows.iter().all(|(_, (v, _))| *v == Verdict::Ok), "{e:?} {dual}: {:?}", drifted(&rows));
                let other: &[&str] = match e {
                    Entrances::Public => &["private-relay-sg"],
                    Entrances::Done => &[],
                    _ => &["old-relay-sg"],
                };
                assert_eq!(rows.iter().map(|(c, _)| *c).collect::<Vec<_>>(), [&["vm-sg", "proxy-sg", "relay-sg"], other, &["default-sg", "ipv6-sgs"]].concat(), "{e:?}");
                let row = |name: &str| rows.iter().find(|(c, _)| *c == name).map(|(_, (_, d))| d.clone());
                let (old, private) = if e == Entrances::Public { ("relay-sg", "private-relay-sg") } else { ("old-relay-sg", "relay-sg") };
                let messenger = if e.has_private() { format!(", tcp 8443 from {bastion}/128, tcp 8443 from {VM_SG}") } else { String::new() };
                assert_eq!(row(private).unwrap(), format!("{PRIVATE_SG}: ingress tcp 443 from {bastion}/128, tcp 7443 from {VM_SG}{messenger}, icmpv6 type 2; egress tcp 443, udp+tcp 53 to 2606:4700:4700::1111, 2620:fe::fe"));
                let face = if e.closed() { "" } else { "tcp 443 from 0.0.0.0/0, " };
                assert_eq!(row(old), e.has_old().then(|| format!("{RELAY_SG}: ingress {face}tcp 7443 from {VM_SG}; egress tcp 443 0.0.0.0/0, udp+tcp 53 to 1.1.1.1, 9.9.9.9")));
                let ways: Vec<String> = [(e.has_old(), " and tcp 7443 → 10.42.0.20/32".to_string()), (e.has_private(), format!(" and tcp 7443 → {to} and tcp 8443 → {to}"))].into_iter().filter(|(has, _)| *has).map(|(_, w)| w).collect();
                assert_eq!(row("vm-sg").unwrap(), format!("{VM_SG}: no ingress; egress tcp 3128 → 10.42.0.10/32{} only", ways.concat()));
                let said = if dual && e.has_private() { ", and the VMs' that relay's address alone" } else { "" };
                assert_eq!(row("ipv6-sgs").unwrap(), format!("no group but the private relay's names an IPv6 range{said}"));
            }
        }
        // One stage's groups are drift in the next one's eyes.
        for (made, e, want) in [
            (Entrances::Public, Entrances::Both, vec!["vm-sg", "relay-sg"]),
            (Entrances::Moved, Entrances::Private, vec!["old-relay-sg"]),
            (Entrances::Private, Entrances::Moved, vec!["old-relay-sg"]),
            (Entrances::Private, Entrances::Done, vec!["vm-sg"]),
        ] {
            let state = relays::state(e);
            let rows = judge_security_groups(&at("security-groups", made, true), VM_SG, PROXY_SG, PROXY_IP, &RelayState::of(&state), &MessengerState::of(&state), &net(e, true));
            assert_eq!(rows.iter().filter(|(_, (v, _))| *v == Verdict::Drift).map(|(c, _)| *c).collect::<Vec<_>>(), want, "{made:?} judged as {e:?}: {:?}", drifted(&rows));
        }
        assert_eq!(drifted(&groups_at(Entrances::Both, false, None, &|g| *g = at("security-groups", Entrances::Both, true)["SecurityGroups"].clone())).len(), 2, "the VMs' rules by IPv6 in a stack without it");
    }

    /// One change at a time to the groups of the stage `moved`, and the rows that say it.
    #[test]
    fn nothing_but_the_bastion_and_the_vms_reaches_the_private_relay() {
        let e = Entrances::Moved;
        let drift = |f: &dyn Fn(&mut Value)| drifted(&groups_at(e, true, None, f));
        // The groups: the VMs' (0), the old relay's (3), the private one's (4) with 443, 7443, 8443 and ICMPv6 in.
        for (rule, port) in [(0, 443), (1, 7443), (2, 8443)] {
            let to_all = drift(&|g| g[4]["IpPermissions"][rule]["IpRanges"] = json!([{"CidrIp": "0.0.0.0/0"}]));
            assert_eq!(to_all, [format!("relay-sg: ingress: unexpected tcp {port} cidr:0.0.0.0/0")]);
            let to_all6 = drift(&|g| g[4]["IpPermissions"][rule]["Ipv6Ranges"] = json!([{"CidrIpv6": "::/0"}]));
            assert!(to_all6.len() == 1 && to_all6[0].starts_with(&format!("relay-sg: ingress: unexpected tcp {port} cidr6:::/0")), "{to_all6:?}");
        }
        let network = drift(&|g| g[4]["IpPermissions"][0]["Ipv6Ranges"][0]["CidrIpv6"] = json!("2001:db8:77::/56"));
        assert_eq!(network, ["relay-sg: ingress: unexpected tcp 443 cidr6:2001:db8:77::/56; missing tcp 443 cidr6:2001:db8:77::10/128"]);
        let vms = drift(&|g| g[4]["IpPermissions"][0]["UserIdGroupPairs"] = json!([{"GroupId": VM_SG}]));
        assert_eq!(vms, [format!("relay-sg: ingress: unexpected tcp 443 sg:{VM_SG}")], "the bastion's port to the VMs");
        let ssh = drift(&|g| g[4]["IpPermissions"].as_array_mut().unwrap().push(json!({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "2001:db8:77::10/128"}]})));
        assert_eq!(ssh, ["relay-sg: ingress: unexpected tcp 22 cidr6:2001:db8:77::10/128"]);
        let icmp = drift(&|g| g[4]["IpPermissions"][3] = json!({"IpProtocol": "icmpv6", "FromPort": -1, "ToPort": -1, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}));
        assert_eq!(icmp, ["relay-sg: ingress: unexpected icmpv6 all cidr6:::/0; missing icmpv6 type-2 cidr6:::/0"]);
        assert_eq!(drift(&|g| drop(g[4]["IpPermissions"].as_array_mut().unwrap().pop())), ["relay-sg: ingress: missing icmpv6 type-2 cidr6:::/0"], "large packets vanish without it");
        assert!(drift(&|g| g[4]["IpPermissions"][3]["IpProtocol"] = json!("58")).is_empty(), "AWS writes ICMPv6 by its name or its number");
        let out = drift(&|g| g[4]["IpPermissionsEgress"].as_array_mut().unwrap().push(json!({"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]})));
        assert_eq!(out, ["relay-sg: egress: unexpected all all cidr6:::/0"]);
        let dns = drift(&|g| g[4]["IpPermissionsEgress"][1]["Ipv6Ranges"][0]["CidrIpv6"] = json!("2001:db8:53::53/128"));
        assert_eq!(dns, ["relay-sg: egress: unexpected udp 53 cidr6:2001:db8:53::53/128; missing udp 53 cidr6:2606:4700:4700::1111/128"]);
        // The VMs: never the bastion's port of the relay, never a wider network of it.
        let bastions = drift(&|g| g[0]["IpPermissionsEgress"].as_array_mut().unwrap().push(json!({"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "Ipv6Ranges": [{"CidrIpv6": "2001:db8:1234:1a02::20/128"}]})));
        assert_eq!(bastions, ["vm-sg: egress: unexpected tcp 443 cidr6:2001:db8:1234:1a02::20/128".to_string(), format!("ipv6-sgs: {VM_SG} names IPv6 ranges: tcp 443 cidr6:2001:db8:1234:1a02::20/128")]);
        let wide = drift(&|g| g[0]["IpPermissionsEgress"][2]["Ipv6Ranges"][0]["CidrIpv6"] = json!("2001:db8:1234:1a02::/64"));
        assert!(wide.len() == 2 && wide[0] == "vm-sg: egress: unexpected tcp 7443 cidr6:2001:db8:1234:1a02::/64; missing tcp 7443 cidr6:2001:db8:1234:1a02::20/128", "{wide:?}");
        // The old relay gets no IPv6, and the private one's group is there once it is recorded.
        let old = drift(&|g| g[3]["IpPermissions"][0]["Ipv6Ranges"] = json!([{"CidrIpv6": "::/0"}]));
        assert_eq!(old, ["old-relay-sg: ingress: unexpected tcp 443 cidr6:::/0".to_string(), format!("ipv6-sgs: {RELAY_SG} names IPv6 ranges: tcp 443 cidr6:::/0")]);
        assert_eq!(drift(&|g| drop(g.as_array_mut().unwrap().remove(4))), [format!("relay-sg: {PRIVATE_SG} is not a security group of the VPC")]);
        assert_eq!(drift(&|g| g[3]["GroupName"] = json!("renamed"))[0], "old-relay-sg: ai-env-relay is not a security group of the VPC");
        assert_eq!(drifted(&groups_at(Entrances::Public, true, None, &|g| drop(g.as_array_mut().unwrap().remove(4)))), ["private-relay-sg: ai-env-private-relay is not a security group of the VPC"]);
        // Without a bastion its port has no source at all.
        let state = InfraState { bastion_ipv6: None, ..relays::state(Entrances::Done) };
        let alone = Network::of(&state, true).unwrap();
        let mut d = at("security-groups", Entrances::Done, true);
        let judge = |d: &Value| drifted(&judge_security_groups(d, VM_SG, PROXY_SG, PROXY_IP, &RelayState::of(&state), &MessengerState::of(&state), &alone));
        assert_eq!(judge(&d), ["relay-sg: ingress: unexpected tcp 443 cidr6:2001:db8:77::10/128, tcp 8443 cidr6:2001:db8:77::10/128"]);
        let rules = &mut d["SecurityGroups"][3]["IpPermissions"];
        rules[2]["Ipv6Ranges"] = json!([]);
        rules.as_array_mut().unwrap().remove(0);
        assert_eq!(judge(&d), Vec::<String>::new());
    }

    /// The messenger's port is the private relay's alone, in from the bastion and the VMs and out of the VMs' group; without
    /// the record it drifts, and with a partial one that relay's row is unknown.
    #[test]
    fn the_private_relay_has_the_messengers_port_when_it_is_recorded() {
        let e = Entrances::Moved;
        let absent = drifted(&groups_at(e, true, Some(&MessengerState::Absent), &|_| {}));
        let to = "tcp 8443 cidr6:2001:db8:1234:1a02::20/128";
        assert_eq!(absent, [format!("vm-sg: egress: unexpected {to}"), format!("relay-sg: ingress: unexpected tcp 8443 cidr6:2001:db8:77::10/128, tcp 8443 sg:{VM_SG}"), format!("ipv6-sgs: {VM_SG} names IPv6 ranges: {to}")]);
        let missing = drifted(&groups_at(e, true, None, &|g| {
            drop(g[4]["IpPermissions"].as_array_mut().unwrap().remove(2));
            drop(g[0]["IpPermissionsEgress"].as_array_mut().unwrap().pop());
        }));
        assert_eq!(missing, [format!("vm-sg: egress: missing {to}"), format!("relay-sg: ingress: missing tcp 8443 cidr6:2001:db8:77::10/128, tcp 8443 sg:{VM_SG}")]);
        let old = drifted(&groups_at(e, true, None, &|g| g[3]["IpPermissions"].as_array_mut().unwrap().push(json!({"IpProtocol": "tcp", "FromPort": 8443, "ToPort": 8443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}))));
        assert_eq!(old, ["old-relay-sg: ingress: unexpected tcp 8443 cidr:0.0.0.0/0"], "the old relay has no messenger");
        let partial = groups_at(e, true, Some(&MessengerState::Malformed("partial record".into())), &|_| {});
        let unknown: Vec<_> = partial.iter().filter(|(_, (v, _))| *v == Verdict::Unknown).map(|(c, (_, d))| (*c, d.as_str())).collect();
        assert_eq!((unknown, drifted(&partial)), (vec![("relay-sg", "partial record")], Vec::new()));
    }

    /// The messenger's three keys are all recorded, or none.
    #[test]
    fn the_messengers_record_is_all_three_keys_or_none() {
        let policy = "a".repeat(64);
        let state = |table: Option<&str>, endpoint: Option<&str>, policy: Option<&str>| InfraState {
            messenger_table: table.map(str::to_string),
            dynamodb_endpoint_id: endpoint.map(str::to_string),
            dynamodb_endpoint_policy_sha256: policy.map(str::to_string),
            ..InfraState::default()
        };
        let (table, id) = (Some("ai-env-messenger"), Some(DYNAMODB_VPCE));
        assert_eq!(MessengerState::of(&InfraState::default()), MessengerState::Absent);
        assert_eq!(MessengerState::of(&state(table, id, Some(&policy))), messenger(&policy));
        let why = format!("state/infra.toml records the messenger partially or malformed (messenger_table, dynamodb_endpoint_id and a 64-hex dynamodb_endpoint_policy_sha256: all three or none): {HINT}");
        for bad in [
            state(table, None, None),
            state(None, id, Some(&policy)),
            state(table, None, Some(&policy)),
            state(table, id, None),
            state(table, Some("rtb-0a1b2c3d4e5f60002"), Some(&policy)),
            state(table, id, Some("a")),
        ] {
            assert_eq!(MessengerState::of(&bad), MessengerState::Malformed(why.clone()), "{bad:?}");
        }
    }

    /// S13 (I-T30): the relay's three keys are all recorded, or none.
    #[test]
    fn the_relay_record_is_all_three_keys_or_none() {
        let state = |instance: Option<&str>, sg: Option<&str>, private: Option<&str>, public: Option<&str>| InfraState {
            relay_instance_id: instance.map(str::to_string),
            relay_security_group_id: sg.map(str::to_string),
            relay_private_ip: private.map(str::to_string),
            relay_public_ip: public.map(str::to_string),
            ..InfraState::default()
        };
        assert_eq!(RelayState::of(&InfraState::default()), RelayState::Absent);
        assert_eq!(RelayState::of(&state(Some(" "), Some(""), None, Some(RELAY_EIP))), RelayState::Absent, "blank keys are none; a public address alone records nothing");
        let full = state(Some(RELAY_INSTANCE), Some(RELAY_SG), Some("10.42.0.20"), Some(RELAY_EIP));
        assert_eq!(RelayState::of(&full), recorded());
        let no_public = state(Some(RELAY_INSTANCE), Some(RELAY_SG), Some("10.42.0.20"), None);
        assert_eq!(RelayState::of(&no_public), RelayState::Recorded(RelayRecorded { instance: RELAY_INSTANCE, sg: RELAY_SG, ip: "10.42.0.20", ipv6: None, public_ip: None }));
        let why = format!("state/infra.toml records the relay partially or malformed (relay_instance_id, relay_security_group_id and relay_private_ip: all three or none, the last exactly 10.42.0.20): {HINT}");
        for bad in [
            state(Some(RELAY_INSTANCE), None, None, None),
            state(None, Some(RELAY_SG), Some("10.42.0.20"), None),
            state(Some(RELAY_INSTANCE), Some(RELAY_SG), None, Some(RELAY_EIP)),
            state(Some("vol-0123456789abcdef1"), Some(RELAY_SG), Some("10.42.0.20"), None),
            state(Some(RELAY_INSTANCE), Some("vpc-0ccc9999dddd0000e"), Some("10.42.0.20"), None),
            state(Some(RELAY_INSTANCE), Some(RELAY_SG), Some("10.42.0.21"), None),
            state(Some(RELAY_INSTANCE), Some(RELAY_SG), Some("10.42.0.20"), Some("203.0.113")),
            state(Some(RELAY_INSTANCE), Some(RELAY_SG), Some("10.42.0.20"), Some("--endpoint-url")),
        ] {
            assert_eq!(RelayState::of(&bad), RelayState::Malformed(why.clone()), "{bad:?}");
        }
    }

    /// The recorded relay by the stage: the old one until the private one's server exists, then that one, at its two
    /// addresses and with no public one; and the old one beside it until it is gone.
    #[test]
    fn the_recorded_relay_goes_by_the_stage() {
        for e in Entrances::ALL {
            let state = relays::state(e);
            let private = RelayRecorded { instance: relays::PRIVATE, sg: PRIVATE_SG, ip: "10.42.2.20", ipv6: relays::ADDRESS.parse().ok(), public_ip: None };
            let old = RelayRecorded { instance: relays::OLD, sg: RELAY_SG, ip: "10.42.0.20", ipv6: None, public_ip: Some(RELAY_EIP) };
            assert_eq!(RelayState::of(&state), RelayState::Recorded(if e.has_private() { private } else { old }), "{e:?}");
            assert_eq!(RelayState::old(&state, Some(RELAY_SG)), (e.has_private() && e.has_old()).then_some(Ok(old)), "{e:?}");
        }
        let both = || relays::state(Entrances::Both);
        assert!(RelayState::old(&both(), None).unwrap().unwrap_err().contains("which group is ai-env-relay is not known"));
        assert!(RelayState::old(&InfraState { relay_old_instance_id: None, ..both() }, Some(RELAY_SG)).unwrap().unwrap_err().contains("no relay_old_instance_id"));
        for (bad, want) in [
            (InfraState { relay_private_ip: Some("10.42.0.20".into()), ..both() }, "the last exactly 10.42.2.20"),
            (InfraState { relay_private_ip: Some("10.42.2.20".into()), ..relays::state(Entrances::Public) }, "the last exactly 10.42.0.20"),
            (InfraState { relay_address: None, ..both() }, "relay_address"),
            (InfraState { relay_entrances: Some("open".into()), ..both() }, "\"open\" is none of"),
            (InfraState { relay_instance_id: None, relay_security_group_id: None, relay_private_ip: None, ..relays::state(Entrances::Done) }, "partially or malformed"),
        ] {
            assert!(matches!(RelayState::of(&bad), RelayState::Malformed(why) if why.contains(want)), "{want}: {:?}", RelayState::of(&bad));
        }
    }

    /// The old relay's interface as `describe-network-interfaces` answers it.
    fn relay_eni() -> Value {
        described("network-interfaces.2")["NetworkInterfaces"][0].clone()
    }

    /// S13 (I-T31): who answers on the old relay's address is that relay instance's interface alone, or nothing.
    #[test]
    fn the_relay_endpoint_is_the_relay_instance_alone() {
        let RelayState::Recorded(rec) = recorded() else { panic!() };
        let judge = |enis: Vec<Value>| judge_relay_endpoint(&json!({"NetworkInterfaces": enis}), &rec, None);
        assert_eq!(judge(vec![relay_eni()]), (Verdict::Ok, format!("{RELAY_ENI} of {RELAY_INSTANCE}: 10.42.0.20, [{RELAY_SG}], public {RELAY_EIP}, IPv6 none")));
        let (v, d) = judge(vec![]);
        assert!(v == Verdict::Ok && d.starts_with("nothing holds 10.42.0.20: "), "a relay being replaced is availability, not drift: {d}");
        let with = |f: &dyn Fn(&mut Value)| {
            let mut e = relay_eni();
            f(&mut e);
            judge(vec![e])
        };
        let drift = |j: Judged, what: &str| assert!(j.0 == Verdict::Drift && j.1.contains(what), "{what}: {j:?}");
        drift(with(&|e| e["Attachment"]["InstanceId"] = json!("i-0123456789abcdef0")), &format!("{RELAY_ENI} holds 10.42.0.20 for i-0123456789abcdef0, not the relay instance {RELAY_INSTANCE}"));
        drift(with(&|e| e.as_object_mut().unwrap().remove("Attachment").map(|_| ()).unwrap()), &format!("{RELAY_ENI} holds 10.42.0.20 for no instance, not the relay instance {RELAY_INSTANCE}"));
        drift(with(&|e| e["Groups"] = json!([{"GroupId": VM_SG}, {"GroupId": RELAY_SG}])), &format!("{RELAY_ENI} has groups [{RELAY_SG}, {VM_SG}], not exactly [{RELAY_SG}]"));
        drift(with(&|e| e["Ipv6Addresses"] = json!([{"Ipv6Address": "2001:db8:1234:1a00::20"}])), &format!("{RELAY_ENI} has the IPv6 addresses [2001:db8:1234:1a00::20], and the old relay has none"));
        drift(with(&|e| e["Ipv6Prefixes"] = json!([{"Ipv6Prefix": "2001:db8:1234:1a00:1::/80"}])), "[2001:db8:1234:1a00:1::/80], and the old relay has none");
        drift(with(&|e| e["SourceDestCheck"] = json!(false)), &format!("{RELAY_ENI} forwards traffic (source/destination check off)"));
        drift(with(&|e| e["Association"]["PublicIp"] = json!("198.51.100.7")), &format!("{RELAY_ENI}'s public address is 198.51.100.7, not the recorded {RELAY_EIP} (workers dial {RELAY_EIP}): {HINT}"));
        let mut other = relay_eni();
        other["NetworkInterfaceId"] = json!("eni-0bbb00000000000b2");
        drift(judge(vec![relay_eni(), other]), "2 interfaces hold 10.42.0.20");
        // Without a recorded public address, the interface's is not compared; a malformed answer never passes.
        let unrecorded = RelayRecorded { public_ip: None, ..rec };
        let mut moved = relay_eni();
        moved["Association"]["PublicIp"] = json!("198.51.100.7");
        assert_eq!(judge_relay_endpoint(&json!({"NetworkInterfaces": [moved]}), &unrecorded, None).0, Verdict::Ok);
        assert_eq!(judge_relay_endpoint(&json!({}), &rec, None).0, Verdict::Unknown);
    }

    /// The private relay's interface: its instance's, in its own group and subnet, with exactly its one IPv6 address and
    /// never a public one, in every stage that has it.
    #[test]
    fn the_private_relays_endpoint_has_its_ipv6_address_and_no_public_one() {
        let green = fixture("private", "network-interfaces.2")["NetworkInterfaces"][0].clone();
        let eni = "eni-0bbb00000000000b2";
        for e in [Entrances::Both, Entrances::Moved, Entrances::Private, Entrances::Done] {
            let state = relays::state(e);
            let RelayState::Recorded(rec) = RelayState::of(&state) else { panic!("{e:?}") };
            let judge = |f: &dyn Fn(&mut Value)| {
                let mut d = green.clone();
                f(&mut d);
                judge_relay_endpoint(&json!({"NetworkInterfaces": [d]}), &rec, Some(RELAY_SUBNET))
            };
            assert_eq!(judge(&|_| {}), (Verdict::Ok, format!("{eni} of {}: 10.42.2.20, [{PRIVATE_SG}], public none, IPv6 {}", relays::PRIVATE, relays::ADDRESS)));
            drifts(&judge(&|d| d["Association"] = json!({"PublicIp": "198.51.100.9"})), &format!("{eni} has the public address 198.51.100.9, and the private relay has none"));
            drifts(&judge(&|d| d["Ipv6Addresses"] = json!([])), &format!("{eni} has the IPv6 addresses [], not exactly {}", relays::ADDRESS));
            for other in ["2001:db8:1234:1a02::21", "2001:db8:1234:1a01::20", "2001:db8:5678:1a02::20"] {
                drifts(&judge(&|d| d["Ipv6Addresses"][0]["Ipv6Address"] = json!(other)), &format!("[{other}], not exactly {}", relays::ADDRESS));
                drifts(&judge(&|d| d["Ipv6Addresses"].as_array_mut().unwrap().push(json!({"Ipv6Address": other}))), &format!("[{}, {other}], not exactly", relays::ADDRESS));
            }
            assert_eq!(judge(&|d| d["Ipv6Addresses"][0]["Ipv6Address"] = json!("2001:DB8:1234:1A02:0:0:0:20")).0, Verdict::Ok, "the address, not its text");
            drifts(&judge(&|d| d["SubnetId"] = json!("subnet-0ccc2222dddd3333e")), &format!("{eni} is in \"subnet-0ccc2222dddd3333e\", not in {RELAY_SUBNET}, whose routes relay-routes shows"));
            drifts(&judge(&|d| d["Attachment"]["InstanceId"] = json!(relays::OLD)), &format!("holds 10.42.2.20 for {}, not the relay instance {}", relays::OLD, relays::PRIVATE));
            drifts(&judge(&|d| d["Groups"][0]["GroupId"] = json!(RELAY_SG)), &format!("has groups [{RELAY_SG}], not exactly [{PRIVATE_SG}]"));
        }
    }

    #[test]
    fn enis_vpc_dns_dhcp_and_absent_resources() {
        let eni = |groups: Value| json!({"NetworkInterfaces": [{"NetworkInterfaceId": "eni-01", "Groups": groups, "PrivateIpAddresses": [{"PrivateIpAddress": "10.42.1.17", "Primary": true}], "Ipv6Addresses": []}]});
        let (idle, running): (std::result::Result<Option<String>, String>, _) = (Ok(None), Ok(Some("microvm-1".to_string())));
        let (v, d) = judge_enis(&eni(json!([{"GroupId": VM_SG}])), VM_SG, true, &idle, None);
        assert_eq!(v, Verdict::Ok);
        assert!(d.contains("10.42.1.17"), "{d}");
        assert_eq!(judge_enis(&eni(json!([{"GroupId": VM_SG}, {"GroupId": PROXY_SG}])), VM_SG, true, &idle, None).0, Verdict::Drift, "groups are strict whenever ENIs exist");
        for (key, on) in [("Ipv6Addresses", json!([{"Ipv6Address": "2001:db8:1234:1a01::17"}])), ("Ipv6Prefixes", json!([{"Ipv6Prefix": "2001:db8:1234:1a01:1::/80"}]))] {
            let mut v6 = eni(json!([{"GroupId": VM_SG}]));
            v6["NetworkInterfaces"][0][key] = on;
            drifts(&judge_enis(&v6, VM_SG, true, &idle, None), "eni-01 has the IPv6 addresses [2001:db8:1234:1a01:");
        }
        // The VMs' interfaces: none has IPv6 until their own network has it, then each at most one address of it.
        let (v4, v6) = (described("network-interfaces"), fixture("private", "network-interfaces"));
        assert_eq!((judge_enis(&v4, VM_SG, true, &idle, None).0, judge_enis(&v4, VM_SG, true, &idle, Some(VMS6)).0, judge_enis(&v6, VM_SG, true, &idle, Some(VMS6)).0), (Verdict::Ok, Verdict::Ok, Verdict::Ok));
        drifts(&judge_enis(&v6, VM_SG, true, &idle, None), "eni-0aaa00000000000a1 has the IPv6 addresses [2001:db8:1234:1a01::17], and the VMs have none");
        for bad in [json!([{"Ipv6Address": "2001:db8:1234:1a02::17"}]), json!([{"Ipv6Address": "2001:db8:1234:1a01::17"}, {"Ipv6Address": "2001:db8:1234:1a01::18"}])] {
            let mut d = v6.clone();
            d["NetworkInterfaces"][0]["Ipv6Addresses"] = bad;
            drifts(&judge_enis(&d, VM_SG, true, &idle, Some(VMS6)), "not at most one of the VMs' 2001:db8:1234:1a01::/64");
        }
        let mut public = v6;
        public["NetworkInterfaces"][1]["Association"] = json!({"PublicIp": "198.51.100.9"});
        drifts(&judge_enis(&public, VM_SG, true, &idle, Some(VMS6)), "eni-0aaa00000000000a2 has the public address 198.51.100.9");
        let none = json!({"NetworkInterfaces": []});
        let (v, d) = judge_enis(&none, VM_SG, true, &running, None);
        assert!(v == Verdict::Drift && d.contains("the vpc VM microvm-1 runs"), "{d}");
        let (v, d) = judge_enis(&none, VM_SG, true, &idle, None);
        assert!(v == Verdict::Skipped && d.contains("T5.1"), "an idle stack is never drift: {d}");
        assert_eq!(judge_enis(&none, VM_SG, true, &Err("state/vms: unreadable".into()), None).0, Verdict::Unknown);
        assert_eq!(judge_enis(&json!({}), VM_SG, true, &running, None).0, Verdict::Drift);
        assert_eq!(judge_enis(&json!({}), VM_SG, true, &idle, None).0, Verdict::Unknown, "a malformed answer never passes");
        assert_eq!(judge_enis(&none, VM_SG, false, &running, None).0, Verdict::Unknown);
        let mut vpc = described("vpcs");
        let ((v, _), dhcp) = judge_vpc(&vpc, "vpc-0123456789abcdef0", None);
        assert_eq!((v, dhcp), (Verdict::Ok, Ok("dopt-0123456789abcdef0".to_string())));
        vpc["Vpcs"][0]["DhcpOptionsId"] = json!("default");
        assert!(judge_vpc(&vpc, "vpc-0123456789abcdef0", None).1.is_err());
        assert_eq!(judge_dns(Some(false), Some(false), "none").0, Verdict::Ok);
        assert!(judge_dns(Some(true), Some(false), "none").1.contains("enableDnsSupport true (dnsMode none wants false)"));
        assert_eq!(judge_dns(Some(true), Some(false), "firewall").0, Verdict::Ok);
        assert_eq!(judge_dns(Some(true), Some(true), "firewall").0, Verdict::Drift);
        assert_eq!(judge_dns(None, Some(false), "none").0, Verdict::Drift);
        assert_eq!(judge_dns(Some(false), Some(false), "both").0, Verdict::Drift);
        let dhcp = |servers: Value| json!({"DhcpOptions": [{"DhcpOptionsId": "dopt-1", "DhcpConfigurations": [{"Key": "domain-name-servers", "Values": servers}]}]});
        assert_eq!(judge_dhcp(&dhcp(json!([{"Value": "1.1.1.1"}, {"Value": "9.9.9.9"}])), "dopt-1").0, Verdict::Ok);
        assert_eq!(judge_dhcp(&dhcp(json!([{"Value": "AmazonProvidedDNS"}])), "dopt-1").0, Verdict::Drift);
        assert_eq!(judge_dhcp(&dhcp(json!([{"Value": "1.1.1.1"}, {"Value": "9.9.9.9"}, {"Value": "8.8.8.8"}])), "dopt-1").0, Verdict::Drift);
        assert_eq!(judge_endpoints(&json!({"VpcEndpoints": [{"VpcEndpointId": "vpce-1", "ServiceName": "com.amazonaws.eu-central-1.s3", "State": "deleted"}]}), None, &MessengerState::Absent, None).0, Verdict::Ok);
        assert!(judge_endpoints(&json!({"VpcEndpoints": [{"VpcEndpointId": "vpce-1", "ServiceName": "com.amazonaws.eu-central-1.s3", "State": "available"}]}), None, &MessengerState::Absent, None).1.contains("vpce-1 com.amazonaws.eu-central-1.s3 (available)"));
        assert_eq!(judge_nat(&json!({"NatGateways": [{"NatGatewayId": "nat-1", "State": "available"}]})).0, Verdict::Drift);
        let peer = json!({"VpcPeeringConnections": [{"VpcPeeringConnectionId": "pcx-1", "AccepterVpcInfo": {"VpcId": "vpc-0123456789abcdef0"}, "RequesterVpcInfo": {"VpcId": "vpc-9"}, "Status": {"Code": "active"}}, {"VpcPeeringConnectionId": "pcx-2", "AccepterVpcInfo": {"VpcId": "vpc-7"}, "RequesterVpcInfo": {"VpcId": "vpc-8"}, "Status": {"Code": "active"}}]});
        let (v, d) = judge_peering(&peer, "vpc-0123456789abcdef0", None, None);
        assert!(v == Verdict::Drift && d.contains("pcx-1 (active)") && !d.contains("pcx-2"), "{d}");
        assert_eq!(judge_peering(&peer, "vpc-0000000000000000f", None, None).0, Verdict::Ok);
    }

    /// With a bastion the VPC has the one peering to its VPC, active, asked for by that side and taken by the relay's route.
    #[test]
    fn the_peering_is_the_bastions_alone() {
        let green = fixture("private", "vpc-peering-connections");
        let (id, bastion) = ("pcx-0123456789abcdef0", net(Entrances::Moved, true).bastion);
        let with = |f: &dyn Fn(&mut Value)| {
            let mut d = green.clone();
            f(&mut d["VpcPeeringConnections"]);
            judge_peering(&d, VPC, bastion, Some(id))
        };
        assert_eq!(with(&|_| {}), (Verdict::Ok, format!("{id}: active, the bastion's")));
        assert_eq!(judge_peering(&described("vpc-peering-connections"), VPC, None, None).0, Verdict::Ok);
        drifts(&judge_peering(&green, VPC, None, None), &format!("{id} (active)"));
        drifts(&with(&|c| *c = json!([])), "peering connections [], not exactly the bastion's");
        drifts(&with(&|c| c[0]["Status"]["Code"] = json!("deleted")), "peering connections [], not exactly the bastion's");
        drifts(&with(&|c| c[0]["Status"]["Code"] = json!("pending-acceptance")), &format!("{id} is pending-acceptance, not active"));
        // One that nobody accepted, beside the bastion's or without a bastion: anybody can ask for it, and it carries nothing.
        for state in ["pending-acceptance", "initiating-request"] {
            let strangers = |c: &mut Value| {
                let mut second = c[0].clone();
                (second["VpcPeeringConnectionId"], second["Status"]["Code"]) = (json!("pcx-0fedcba9876543210"), json!(state));
                c.as_array_mut().unwrap().insert(0, second);
            };
            assert_eq!(with(&strangers), (Verdict::Ok, format!("{id}: active, the bastion's; not accepted, so nothing goes through: pcx-0fedcba9876543210 ({state})")));
            let asked = json!({"VpcPeeringConnections": [{"VpcPeeringConnectionId": "pcx-0fedcba9876543210", "AccepterVpcInfo": {"VpcId": VPC}, "RequesterVpcInfo": {"VpcId": "vpc-9"}, "Status": {"Code": state}}]});
            assert_eq!(judge_peering(&asked, VPC, None, None), (Verdict::Ok, format!("no peering connections; not accepted, so nothing goes through: pcx-0fedcba9876543210 ({state})")));
        }
        drifts(
            &with(&|c| {
                let mut second = c[0].clone();
                second["VpcPeeringConnectionId"] = json!("pcx-0fedcba9876543210");
                c.as_array_mut().unwrap().push(second);
                for one in c.as_array_mut().unwrap() {
                    one["Status"]["Code"] = json!("pending-acceptance");
                }
            }),
            &format!("peering connections [{id} (pending-acceptance), pcx-0fedcba9876543210 (pending-acceptance)], not exactly the bastion's"),
        );
        drifts(
            &with(&|c| {
                let mut second = c[0].clone();
                second["VpcPeeringConnectionId"] = json!("pcx-0fedcba9876543210");
                c.as_array_mut().unwrap().push(second);
            }),
            &format!("peering connections [{id} (active), pcx-0fedcba9876543210 (active)], not exactly the bastion's"),
        );
        drifts(
            &with(&|c| {
                let (a, r) = (c[0]["AccepterVpcInfo"].clone(), c[0]["RequesterVpcInfo"].clone());
                (c[0]["AccepterVpcInfo"], c[0]["RequesterVpcInfo"]) = (r, a);
            }),
            &format!("{id} was asked for from this VPC, not from the bastion's"),
        );
        drifts(&with(&|c| c[0]["RequesterVpcInfo"]["Ipv6CidrBlockSet"] = json!([{"Ipv6CidrBlock": "2001:db8:78::/56"}])), "the bastion's 2001:db8:77::10 is not in the other side's [2001:db8:78::/56]");
        assert_eq!(with(&|c| c[0]["RequesterVpcInfo"]["Ipv6CidrBlockSet"] = Value::Null).0, Verdict::Ok, "AWS names no block of the other side");
        drifts(&judge_peering(&green, VPC, bastion, Some("pcx-0fedcba9876543210")), &format!("the relay's route to the bastion takes pcx-0fedcba9876543210, not {id}"));
        assert_eq!(judge_peering(&green, VPC, bastion, None).0, Verdict::Ok, "the route's own row says that it is missing");
    }

    #[test]
    fn the_instance_rows() {
        let inst = |state: &str| json!({"InstanceId": "i-0123456789abcdef0", "State": {"Name": state}, "PrivateIpAddress": PROXY_IP, "SecurityGroups": [{"GroupId": PROXY_SG}]});
        assert_eq!(judge_instance(&inst("running"), PROXY_SG, PROXY_IP, Some(PROXY_IP)).0 .0, Verdict::Ok);
        let ((v, d), state) = judge_instance(&inst("stopped"), PROXY_SG, PROXY_IP, None);
        assert!(v == Verdict::Ok && state == "stopped" && d.contains("ai-env proxy start"), "{d}");
        let ((v, d), _) = judge_instance(&inst("terminated"), PROXY_SG, PROXY_IP, None);
        assert!(v == Verdict::Drift && d.contains("names a proxy that no longer exists (i-0123456789abcdef0)") && d.contains("make infra-status WRITE=1") && !d.contains("make deploy"), "{d}");
        assert_eq!(judge_instance(&inst("pending"), PROXY_SG, PROXY_IP, None).0 .0, Verdict::Unknown);
        assert_eq!(judge_instance(&inst("stopping"), PROXY_SG, PROXY_IP, None).0 .0, Verdict::Unknown, "still serving");
        let mut widened = inst("running");
        widened["SecurityGroups"].as_array_mut().unwrap().push(json!({"GroupId": "sg-0123456789abcdef0"}));
        assert_eq!(judge_instance(&widened, PROXY_SG, PROXY_IP, None).0 .0, Verdict::Drift);
        assert_eq!(judge_instance(&inst("running"), PROXY_SG, "10.42.0.11", None).0 .0, Verdict::Drift);
        for state in ["running", "stopped"] {
            let mut v6 = inst(state);
            v6["NetworkInterfaces"] = json!([{"Ipv6Addresses": []}, {"Ipv6Addresses": [{"Ipv6Address": "2001:db8:1234:1a00::10"}]}]);
            drifts(&judge_instance(&v6, PROXY_SG, PROXY_IP, None).0, "IPv6 addresses [2001:db8:1234:1a00::10]");
        }
        assert!(judge_instance(&inst("running"), PROXY_SG, PROXY_IP, Some("10.42.0.99")).0 .1.contains("[aws].proxy_private_ip 10.42.0.99"));
    }

    fn green_nacl() -> Value {
        let entry = |n: i64, egress: bool, proto: &str, action: &str, cidr: &str, ports: Option<(i64, i64)>| {
            let mut e = json!({"RuleNumber": n, "Egress": egress, "Protocol": proto, "RuleAction": action, "CidrBlock": cidr});
            if let Some((a, b)) = ports {
                e["PortRange"] = json!({"From": a, "To": b});
            }
            e
        };
        json!({"NetworkAcls": [{"NetworkAclId": "acl-0123456789abcdef0", "IsDefault": false, "VpcId": "vpc-0123456789abcdef0",
            "Associations": [{"NetworkAclAssociationId": "aclassoc-01", "NetworkAclId": "acl-0123456789abcdef0", "SubnetId": SUBNET}],
            "Entries": [
                entry(100, true, "6", "allow", "10.42.0.10/32", Some((3128, 3128))),
                entry(32767, true, "-1", "deny", "0.0.0.0/0", None),
                entry(100, false, "6", "allow", "10.42.0.10/32", Some((1024, 65535))),
                entry(32767, false, "-1", "deny", "0.0.0.0/0", None)
            ]}]})
    }

    /// S13: the NACL once the relay is deployed: its two entries (rule 110), put first to show the order never matters.
    fn green_s13_nacl() -> Value {
        let mut d = green_nacl();
        let entries = d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap();
        entries.insert(0, json!({"RuleNumber": 110, "Egress": false, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "10.42.0.20/32", "PortRange": {"From": 1024, "To": 65535}}));
        entries.insert(0, json!({"RuleNumber": 110, "Egress": true, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "10.42.0.20/32", "PortRange": {"From": 7443, "To": 7443}}));
        d
    }

    #[test]
    fn the_vm_subnet_has_its_own_nacl_with_exactly_the_proxy_path() {
        let (v, d) = judge_nacl(&green_nacl(), SUBNET, PROXY_IP, &[]);
        assert_eq!(v, Verdict::Ok, "{d}");
        let flip = |f: &dyn Fn(&mut Value)| {
            let mut d = green_nacl();
            f(&mut d);
            judge_nacl(&d, SUBNET, PROXY_IP, &[])
        };
        let (v, d) = flip(&|d| d["NetworkAcls"][0]["IsDefault"] = json!(true));
        assert!(v == Verdict::Drift && d.contains("default network ACL"), "{d}");
        let (v, d) = flip(&|d| d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().push(json!({"RuleNumber": 90, "Egress": true, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0"})));
        assert!(v == Verdict::Drift && d.contains("unexpected egress allow all all cidr:0.0.0.0/0"), "{d}");
        let (_, d) = flip(&|d| d["NetworkAcls"][0]["Entries"][2]["PortRange"] = json!({"From": 0, "To": 65535}));
        assert!(d.contains("unexpected ingress allow tcp 0-65535") && d.contains("missing ingress allow tcp 1024-65535"), "{d}");
        let (_, d) = flip(&|d| d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().push(json!({"RuleNumber": 110, "Egress": true, "Protocol": "6", "RuleAction": "allow", "Ipv6CidrBlock": "::/0", "PortRange": {"From": 443, "To": 443}})));
        assert!(d.contains("unexpected egress allow tcp 443 cidr6:::/0"), "{d}");
        let (_, d) = flip(&|d| d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().remove(0).as_object().map(|_| ()).unwrap());
        assert!(d.contains("missing egress allow tcp 3128 cidr:10.42.0.10/32"), "{d}");
        assert_eq!(judge_nacl(&json!({"NetworkAcls": []}), SUBNET, PROXY_IP, &[]).0, Verdict::Drift);

        // S13 (I-T29): with the relay, the four entries in any order are ok; one missing, a wider relay CIDR or an extra
        // entry is drift; without the relay S12's answer is ok and S13's is drift.
        let (v, d) = judge_nacl(&green_s13_nacl(), SUBNET, PROXY_IP, &live_ways());
        assert_eq!((v, d.as_str()), (Verdict::Ok, "acl-0123456789abcdef0: egress tcp 3128 to 10.42.0.10/32 and tcp 7443 to 10.42.0.20/32, ingress tcp 1024-65535 from each, default deny"));
        let mut reversed = green_s13_nacl();
        reversed["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().reverse();
        assert_eq!(judge_nacl(&reversed, SUBNET, PROXY_IP, &live_ways()).0, Verdict::Ok, "the order never matters");
        // AWS's own IPv6 default deny (rule 32768) is no entry; any other IPv6 entry is one, a deny too.
        let deployed = at("network-acls", Entrances::Public, true);
        assert_eq!(judge_nacl(&described("network-acls"), SUBNET, PROXY_IP, &live_ways()).0, Verdict::Ok);
        assert_eq!(deployed["NetworkAcls"][0]["Entries"].as_array().unwrap().iter().filter(|e| e["RuleNumber"] == 32768 && e["Ipv6CidrBlock"] == "::/0").count(), 2);
        assert_eq!(judge_nacl(&deployed, SUBNET, PROXY_IP, &live_ways()).0, Verdict::Ok);
        for (rule, action) in [(120, "allow"), (120, "deny"), (32768, "allow")] {
            let mut d = deployed.clone();
            d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().push(json!({"RuleNumber": rule, "Egress": true, "Protocol": "-1", "RuleAction": action, "Ipv6CidrBlock": "::/0"}));
            drifts(&judge_nacl(&d, SUBNET, PROXY_IP, &live_ways()), &format!("unexpected egress {action} all all cidr6:::/0"));
        }
        let flip13 = |f: &dyn Fn(&mut Value)| {
            let mut d = green_s13_nacl();
            f(&mut d);
            judge_nacl(&d, SUBNET, PROXY_IP, &live_ways())
        };
        let (v, d) = flip13(&|d| d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().remove(1).as_object().map(|_| ()).unwrap());
        assert!(v == Verdict::Drift && d.contains("missing ingress allow tcp 1024-65535 cidr:10.42.0.20/32"), "{d}");
        let (v, d) = flip13(&|d| d["NetworkAcls"][0]["Entries"][0]["CidrBlock"] = json!("10.42.0.0/16"));
        assert!(v == Verdict::Drift && d.contains("unexpected egress allow tcp 7443 cidr:10.42.0.0/16") && d.contains("missing egress allow tcp 7443 cidr:10.42.0.20/32"), "{d}");
        let (v, d) = flip13(&|d| d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().push(json!({"RuleNumber": 120, "Egress": true, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "10.42.0.20/32", "PortRange": {"From": 443, "To": 443}})));
        assert!(v == Verdict::Drift && d.contains("unexpected egress allow tcp 443 cidr:10.42.0.20/32"), "{d}");
        assert_eq!(judge_nacl(&green_nacl(), SUBNET, PROXY_IP, &live_ways()).0, Verdict::Drift, "a relay recorded but its entries missing");
        let (v, d) = judge_nacl(&green_s13_nacl(), SUBNET, PROXY_IP, &[]);
        assert!(v == Verdict::Drift && d.contains("unexpected egress allow tcp 7443 cidr:10.42.0.20/32"), "S13's entries on a state without the relay: {d}");
    }

    /// Every stage's network ACL: the private relay's two ports out to its one address and its return traffic, from the day
    /// its server exists; the old relay's entries go with it.
    #[test]
    fn the_nacl_goes_by_the_stacks_stage() {
        for dual in [true, false] {
            let (to, peer) = if dual { ("2001:db8:1234:1a02::20/128", "cidr6:2001:db8:1234:1a02::20/128") } else { ("10.42.2.20/32", "cidr:10.42.2.20/32") };
            for e in Entrances::ALL {
                let state = relays::state(e);
                let ways = net(e, dual).vm_ways(&RelayState::of(&state), &MessengerState::of(&state));
                let judge = |f: &dyn Fn(&mut Vec<Value>)| {
                    let mut d = at("network-acls", e, dual);
                    f(d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap());
                    judge_nacl(&d, SUBNET, PROXY_IP, &ways)
                };
                let old = if e.has_old() { " and tcp 7443 to 10.42.0.20/32" } else { "" };
                let private = if e.has_private() { format!(" and tcp 7443 to {to} and tcp 8443 to {to}") } else { String::new() };
                assert_eq!(judge(&|_| {}), (Verdict::Ok, format!("acl-0123456789abcdef0: egress tcp 3128 to 10.42.0.10/32{old}{private}, ingress tcp 1024-65535 from each, default deny")), "{e:?} {dual}");
                if !e.has_private() {
                    continue;
                }
                let without = |rule: i64, egress: bool| judge(&|d| d.retain(|r| !(r["RuleNumber"] == rule && r["Egress"] == egress)));
                drifts(&without(120, true), &format!("missing egress allow tcp 7443 {peer}"));
                drifts(&without(121, true), &format!("missing egress allow tcp 8443 {peer}"));
                drifts(&without(120, false), &format!("missing ingress allow tcp 1024-65535 {peer}"));
                let bastions = json!({"RuleNumber": 122, "Egress": true, "Protocol": "6", "RuleAction": "allow", "Ipv6CidrBlock": "2001:db8:1234:1a02::20/128", "PortRange": {"From": 443, "To": 443}});
                drifts(&judge(&|d| d.push(bastions.clone())), "unexpected egress allow tcp 443 cidr6:2001:db8:1234:1a02::20/128");
                let next = json!({"RuleNumber": 122, "Egress": true, "Protocol": "6", "RuleAction": "allow", "Ipv6CidrBlock": "2001:db8:1234:1a02::/64", "PortRange": {"From": 7443, "To": 7443}});
                drifts(&judge(&|d| d.push(next.clone())), "unexpected egress allow tcp 7443 cidr6:2001:db8:1234:1a02::/64");
            }
            // The entries of the last stage but one in the finished stack.
            let state = relays::state(Entrances::Done);
            let ways = net(Entrances::Done, dual).vm_ways(&RelayState::of(&state), &MessengerState::of(&state));
            drifts(&judge_nacl(&at("network-acls", Entrances::Private, dual), SUBNET, PROXY_IP, &ways), "unexpected egress allow tcp 7443 cidr:10.42.0.20/32, ingress allow tcp 1024-65535 cidr:10.42.0.20/32");
        }
        assert_eq!(net(Entrances::Both, true).vm_ways(&RelayState::Absent, &MessengerState::Absent), Vec::new(), "a stack before S13 has the proxy alone");
    }

    fn firewall(assocs: Value, config: Value, rules: Value, domains: Value) -> Judged {
        judge_firewall(&assocs, &config, |g| if g == "rslvr-frg-1" { Ok(rules.clone()) } else { Err(format!("unexpected group {g}")) }, |l| if l == "rslvr-fdl-1" { Ok(domains.clone()) } else { Err(format!("unexpected list {l}")) })
            .unwrap()
    }

    #[test]
    fn the_dns_firewall_blocks_every_name_and_fails_closed() {
        let assoc = json!({"FirewallRuleGroupAssociations": [{"Id": "rslvr-frgassoc-1", "FirewallRuleGroupId": "rslvr-frg-1", "VpcId": "vpc-1", "Priority": 101, "Status": "COMPLETE"}]});
        let config = json!({"FirewallConfig": {"Id": "rslvr-fc-1", "ResourceId": "vpc-1", "FirewallFailOpen": "DISABLED"}});
        let rule = json!({"FirewallRuleGroupId": "rslvr-frg-1", "FirewallDomainListId": "rslvr-fdl-1", "Name": "ai-env-egress-block-all", "Priority": 100, "Action": "BLOCK", "BlockResponse": "NXDOMAIN"});
        let rules = json!({"FirewallRules": [rule.clone()]});
        let all = json!({"Domains": ["*"]});
        assert_eq!(firewall(assoc.clone(), config.clone(), rules.clone(), all.clone()).0, Verdict::Ok);
        assert_eq!(firewall(assoc.clone(), config.clone(), rules.clone(), json!({"Domains": ["*."]})).0, Verdict::Ok);
        let drift = |j: Judged, what: &str| assert!(j.0 == Verdict::Drift && j.1.contains(what), "{what}: {j:?}");
        drift(firewall(assoc.clone(), json!({"FirewallConfig": {"FirewallFailOpen": "ENABLED"}}), rules.clone(), all.clone()), "FirewallFailOpen ENABLED");
        drift(firewall(json!({"FirewallRuleGroupAssociations": []}), config.clone(), rules.clone(), all.clone()), "no DNS Firewall rule group");
        let mut two = assoc.clone();
        two["FirewallRuleGroupAssociations"].as_array_mut().unwrap().push(json!({"Id": "rslvr-frgassoc-2", "FirewallRuleGroupId": "rslvr-frg-2", "Status": "COMPLETE"}));
        drift(firewall(two, config.clone(), rules.clone(), all.clone()), "2 rule groups are associated");
        let mut updating = assoc.clone();
        updating["FirewallRuleGroupAssociations"][0]["Status"] = json!("UPDATING");
        drift(firewall(updating, config.clone(), rules.clone(), all.clone()), "UPDATING, not COMPLETE");
        let with = |k: &str, v: Value| {
            let mut r = rule.clone();
            r[k] = v;
            json!({"FirewallRules": [r]})
        };
        drift(firewall(assoc.clone(), config.clone(), with("Action", json!("ALLOW")), all.clone()), "not BLOCK");
        drift(firewall(assoc.clone(), config.clone(), with("Qtype", json!("A")), all.clone()), "query type A");
        drift(firewall(assoc.clone(), config.clone(), with("BlockResponse", json!("OVERRIDE")), all.clone()), "not NXDOMAIN or NODATA");
        drift(firewall(assoc.clone(), config.clone(), json!({"FirewallRules": [with("Priority", json!(50))["FirewallRules"][0].clone(), rule.clone()]}), all.clone()), "holds 2 rules");
        drift(firewall(assoc.clone(), config.clone(), rules.clone(), json!({"Domains": ["example.com."]})), "not exactly *");
        drift(firewall(assoc.clone(), config, rules, json!({"Domains": ["*", "example.com."]})), "2 domain(s)");
    }

    fn param(v: &str) -> Param {
        Param { value: v.to_string(), version: 1 }
    }

    fn values() -> BTreeMap<String, Param> {
        [("squid.conf", "http_port 10.42.0.10:3128\n"), ("allow", "api.anthropic.com\n"), ("extras", super::super::EXTRAS_HEADER), ("suspended", super::super::SUSPENDED_HEADER)].iter().map(|(p, v)| (param_name(p), param(v))).collect()
    }

    fn status_of(values: &BTreeMap<String, Param>, applied: &str) -> String {
        let sums: Vec<String> = PARAMS.iter().map(|p| format!("sha256_{p}={}", value_sha256(&values[&param_name(p)].value))).collect();
        format!("squid=active allowed=1 extras=0 suspended=0 {} parse=ok{applied}", sums.join(" "))
    }

    #[test]
    fn the_status_line_against_the_parameters() {
        let vals = values();
        let line = status_of(&vals, " applied=yes");
        let out = format!("squid-6.13-1.amzn2023.0.1.aarch64\n{line}\n");
        let (rpm, l) = split_status_output(&out);
        assert_eq!((rpm, l), (Some("squid-6.13-1.amzn2023.0.1.aarch64"), Some(line.as_str())));
        assert_eq!(judge_rpm(rpm).0, Verdict::Ok);
        assert_eq!(judge_rpm(Some("package squid is not installed")).0, Verdict::Drift);
        let st = parse_reload_status(&line).unwrap();
        assert_eq!(judge_proxy_config(&st).0, Verdict::Ok);
        assert!(serving(&st));
        assert_eq!(judge_parameters(Some(&st), &vals, &[], None).0, Verdict::Ok);
        let old = parse_reload_status(&status_of(&vals, " applied=no")).unwrap();
        assert!(judge_proxy_config(&old).1.contains("the proxy serves an older config: ai-env egress reload"));
        assert!(!serving(&old));
        let none = parse_reload_status(&status_of(&vals, "")).unwrap();
        assert_eq!(judge_proxy_config(&none).0, Verdict::Drift, "no applied= is not a pass");
        let inactive = parse_reload_status(&status_of(&vals, " applied=yes").replace("squid=active", "squid=inactive").replace("parse=ok", "parse=failed")).unwrap();
        let (_, d) = judge_proxy_config(&inactive);
        assert!(d.contains("squid is inactive") && d.contains("squid -k parse"), "{d}");
        let mut changed = vals.clone();
        changed.insert(param_name("extras"), param(&format!("{}github.com\tai-env\n", super::super::EXTRAS_HEADER)));
        let (v, d) = judge_parameters(Some(&st), &changed, &[], None);
        assert!(v == Verdict::Drift && d.starts_with("extras: the proxy reads sha256"), "{d}");
        // Odd bytes in a hash never panic: drift naming the key.
        for odd in ["zz", "é", &"A".repeat(64), &"0".repeat(63)] {
            let bad = parse_reload_status(&status_of(&vals, " applied=yes").replace(&format!("sha256_extras={}", value_sha256(super::super::EXTRAS_HEADER)), &format!("sha256_extras={odd}"))).unwrap();
            let (v, d) = judge_parameters(Some(&bad), &vals, &[], None);
            assert!(v == Verdict::Drift && d.contains("sha256_extras is not 64 hex digits"), "{odd}: {d}");
        }
        let mut bad = vals.clone();
        bad.insert(param_name("allow"), param("1.2.3.4\n"));
        assert!(judge_parameters(None, &bad, &[], None).1.contains("allow: line 1"));
        assert!(judge_parameters(None, &vals, &[param_name("suspended")], None).1.contains("missing /ai-env/proxy/suspended"));
        assert_eq!(judge_parameters(None, &vals, &[], None).0, Verdict::Ok);
        // S7 D2: an AWS service host in a list the proxy serves is drift, with the remedy for the list it sits in. A
        // suspended one is already denied, so it is none.
        let mut base = vals.clone();
        base.insert(param_name("allow"), param("api.anthropic.com\nsts.amazonaws.com\n"));
        let (v, d) = judge_parameters(None, &base, &[], None);
        assert!(v == Verdict::Drift && d.contains("allow: AWS service host(s) sts.amazonaws.com, where a VM's own IMDS credentials work (remove the line from infra/proxy/allow.txt and redeploy)"), "{d}");
        let mut extra = vals.clone();
        extra.insert(param_name("extras"), param(&format!("{}lambda.eu-central-1.amazonaws.com\tai-env\n", super::super::EXTRAS_HEADER)));
        let (v, d) = judge_parameters(None, &extra, &[], None);
        assert!(v == Verdict::Drift && d.contains("extras: AWS service host(s) lambda.eu-central-1.amazonaws.com, where a VM's own IMDS credentials work (ai-env egress allow <slug> <host> --remove)"), "{d}");
        let mut only_suspended = vals.clone();
        only_suspended.insert(param_name("suspended"), param(&format!("{}sts.amazonaws.com\n", super::super::SUSPENDED_HEADER)));
        assert_eq!(judge_parameters(None, &only_suspended, &[], None).0, Verdict::Ok, "a suspended AWS host is already denied");
    }

    /// `egress check` judges `proxy-github` by what squid serves: (allow ∪ extras) − suspended of the very values the
    /// `parameters` row proved against the proxy's status line — only when that row is ok and the line says squid serves
    /// them (`serving`: active, parse ok, `applied=yes`); otherwise nothing is known, and every case is judged strictly.
    #[test]
    fn the_served_allowlist_needs_the_parameters_row_ok_and_squid_serving_them() {
        let names = |l: Option<BTreeSet<String>>| l.map(|l| l.into_iter().collect::<Vec<_>>());
        let served = |vals: &BTreeMap<String, Param>, line: &str, missing: &[String]| judge_served_parameters(&parse_reload_status(line).unwrap(), vals, missing, None);
        let mut vals = values();
        vals.insert(param_name("extras"), param(&format!("{}github.com\tsome-ws\n", super::super::EXTRAS_HEADER)));
        let (judged, list) = served(&vals, &status_of(&vals, " applied=yes"), &[]);
        assert_eq!((judged.0, names(list)), (Verdict::Ok, Some(vec!["api.anthropic.com".to_string(), "github.com".to_string()])));
        assert_eq!(judged.1, judge_parameters(Some(&parse_reload_status(&status_of(&vals, " applied=yes")).unwrap()), &vals, &[], None).1, "the row itself is unchanged");
        // A suspended host is not served, wherever it is listed.
        let mut suspended = vals.clone();
        suspended.insert(param_name("suspended"), param(&format!("{}github.com\napi.anthropic.com\n", super::super::SUSPENDED_HEADER)));
        assert_eq!(names(served(&suspended, &status_of(&suspended, " applied=yes"), &[]).1), Some(vec![]));
        // The proxy read other values (a hash differs), or a parameter is missing: the row is not ok, nothing is known.
        let (judged, list) = served(&vals, &status_of(&values(), " applied=yes"), &[]);
        assert!(judged.0 == Verdict::Drift && list.is_none(), "{judged:?}");
        let (judged, list) = served(&vals, &status_of(&vals, " applied=yes"), &[param_name("suspended")]);
        assert!(judged.0 == Verdict::Drift && list.is_none(), "{judged:?}");
        // squid does not run them (applied=no, or no applied= at all): nothing is known either, equal hashes or not.
        for applied in [" applied=no", ""] {
            let (judged, list) = served(&vals, &status_of(&vals, applied), &[]);
            assert!(judged.0 == Verdict::Ok && list.is_none(), "{applied:?}: {judged:?}");
        }
        // Nor while squid is not active, or the values fail `squid -k parse`, whatever `applied=` says (`--status` asks
        // squid's state twice, for squid= and for applied=, so a race can print `squid=inactive … applied=yes`).
        for (from, to) in [("squid=active", "squid=inactive"), ("parse=ok", "parse=failed")] {
            let line = status_of(&vals, " applied=yes").replacen(from, to, 1);
            assert!(line.contains(to) && line.ends_with(" applied=yes"), "{line}");
            let (judged, list) = served(&vals, &line, &[]);
            assert!(judged.0 == Verdict::Ok && list.is_none(), "{to}: {judged:?}");
        }
        assert_eq!(names(effective_of(&values())), Some(vec!["api.anthropic.com".to_string()]));
        let mut broken = values();
        broken.remove(&param_name("extras"));
        assert_eq!(effective_of(&broken), None, "a list missing from the answer");
    }

    #[test]
    fn squid_conf_and_allow_must_be_what_the_stack_rendered() {
        let vals = values();
        let state = InfraState { squid_conf_sha256: Some(value_sha256("http_port 10.42.0.10:3128\n")), allow_sha256: Some(value_sha256("api.anthropic.com\n").to_ascii_uppercase()), ..InfraState::default() };
        assert_eq!(judge_stack_params(&vals, &state).0, Verdict::Ok);
        let mut edited = vals.clone();
        edited.insert(param_name("squid.conf"), param("http_port 10.42.0.10:3128\nhttp_access allow all\n"));
        let (v, d) = judge_stack_params(&edited, &state);
        assert!(v == Verdict::Drift && d.contains("squid.conf differs from what the stack rendered"), "{d}");
        let (v, d) = judge_stack_params(&vals, &InfraState { allow_sha256: None, ..state.clone() });
        assert!(v == Verdict::Unknown && d.contains("no valid allow_sha256") && d.contains("make infra-status WRITE=1"), "{d}");
        assert_eq!(judge_stack_params(&vals, &InfraState { squid_conf_sha256: Some("abc".into()), ..state }).0, Verdict::Unknown);
    }

    #[test]
    fn a_removal_is_proved_by_the_status_taken_with_the_reload() {
        let value = format!("{}github.com\tother\n", super::super::EXTRAS_HEADER);
        let st = |applied: &str, extras: &str| -> BTreeMap<String, String> { [("applied".to_string(), applied.to_string()), ("sha256_extras".to_string(), value_sha256(extras))].into() };
        verify_applied(Some(&st("yes", &value)), "extras", &value).unwrap();
        assert!(verify_applied(Some(&st("no", &value)), "extras", &value).unwrap_err().contains("applied=no"));
        assert!(verify_applied(Some(&st("yes", "other")), "extras", &value).unwrap_err().contains("another extras"));
        assert!(verify_applied(None, "extras", &value).unwrap_err().contains("no --status line"));
        assert!(verify_applied(Some(&st("yes", &value)), "suspended", &value).unwrap_err().contains("no sha256_suspended"));
    }

    #[test]
    fn the_effective_set_with_another_value() {
        let l = Lists {
            allow: vec!["api.anthropic.com".into()],
            extras: parse_extras("github.com\tai-env\nexample.org\tai-env\n").unwrap(),
            suspended: ["example.org".to_string()].into(),
            raw: BTreeMap::new(),
        };
        let set = |v: BTreeSet<String>| v.into_iter().collect::<Vec<_>>();
        assert_eq!(set(l.effective_with("extras", &format!("{}github.com\tai-env\n", super::super::EXTRAS_HEADER)).unwrap()), ["api.anthropic.com", "github.com"]);
        assert_eq!(set(l.effective_with("suspended", super::super::SUSPENDED_HEADER).unwrap()), ["api.anthropic.com", "example.org", "github.com"]);
        assert_eq!(set(l.effective_with("suspended", "github.com\napi.anthropic.com\n").unwrap()), ["example.org"]);
        assert!(l.effective_with("extras", "github.com\n").is_err());
    }

    /// S8 operators: `proxy patch` sends the patch document, whose
    /// `runCommand` is `PATCH_SCRIPT` (`the_proxy_documents_are_what_the_cli_sends`
    /// holds infra/proxy/documents/patch.json to it), with no parameter. S10
    /// (F6): dnf's output goes to [`PATCH_LOG`], its tail printed before the
    /// after line; dnf's bound and the KILL's grace after it end 20 s or more
    /// before the document's timeout (the before line's two rpm runs and the
    /// tail fit in the rest), so even a hung dnf's tail is printed.
    #[test]
    fn the_patch_takes_the_newest_release_and_shows_before_and_after() {
        let at = |s: &str| PATCH_SCRIPT.iter().position(|c| c.contains(s)).unwrap();
        assert!(PATCH_SCRIPT[at("dnf -y")].starts_with(r#"timeout -k 30 1740 dnf -y upgrade --security --releasever=latest >"$log" 2>&1 || "#), "{}", PATCH_SCRIPT[at("dnf -y")]);
        let (grace, bound): (u32, u32) = match PATCH_SCRIPT[at("dnf -y")].split_whitespace().collect::<Vec<_>>()[..] {
            ["timeout", "-k", k, d, "dnf", ..] => (k.parse().unwrap(), d.parse().unwrap()),
            _ => panic!("dnf runs under timeout -k: {}", PATCH_SCRIPT[at("dnf -y")]),
        };
        assert!(bound + grace + 20 <= ops::PATCH_EXEC_S, "dnf's {bound} s and the KILL's {grace} s against the document's {} s", ops::PATCH_EXEC_S);
        assert!(PATCH_SCRIPT[0] == "set -e" && at("before:") < at("dnf -y") && at("dnf -y") < at("after:") && at("after:") < at("systemctl restart squid"));
        assert!(PATCH_SCRIPT[at("before:")].contains("rpm -q system-release") && PATCH_SCRIPT[at("after:")].contains("rpm -q squid"));
        assert_eq!(PATCH_SCRIPT[at("log=")], format!("log={PATCH_LOG}"));
        assert!(at("log=") < at("dnf -y") && PATCH_SCRIPT[at("dnf -y") + 1] == r#"tail -n 20 "$log""# && at("dnf -y") + 2 == at("after:"), "the tail right before the after line: {PATCH_SCRIPT:#?}");
        assert_eq!((ProxyDoc::Patch.name(), ProxyDoc::Patch.parameters(), ProxyDoc::Patch.exec_s()), (super::super::PATCH_DOCUMENT, None, ops::PATCH_EXEC_S));
    }

    /// What SSM's `get-command-invocation` keeps of a command's stdout
    /// (`StandardOutputContent`): its first 24,000 characters.
    const SSM_STDOUT_KEPT: usize = 24_000;

    /// S10 (F6): the patch document is [`PATCH_SCRIPT`]; run here under
    /// /bin/sh with stand-ins for dnf (5000 lines of output, far past what
    /// SSM keeps), timeout, rpm and systemctl, and its log in a temp dir.
    /// dnf's output lands in the log and only its last 20 lines are printed,
    /// so the before and the after line both fit in what SSM keeps, and squid
    /// restarts after the after line. A failed upgrade prints the tail on
    /// stderr (dnf's error is then `proxy patch`'s last line), exits with
    /// dnf's status, and prints no after line and restarts nothing; so does a
    /// hung one that timeout ended (its exit 124). With dnf's output on
    /// stdout (the document before S10) the after line is past the cut.
    #[test]
    fn the_patch_logs_dnf_and_prints_its_tail_so_both_lines_fit() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let bin = t.path().join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        let fake = |name: &str, body: &str| {
            let path = bin.join(name);
            std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        fake(
            "dnf",
            r#"awk 'BEGIN { for (i = 0; i < 5000; i++) printf "  Upgrading        : pkg-%04d-1.0-1.amzn2023.aarch64      %d/5000\n", i, i + 1 }'
if [ -n "$FAKE_DNF_FAIL" ]; then echo "Error: Failed to download metadata for repo 'amazonlinux'" >&2; exit 1; fi
echo "Complete!""#,
        );
        // GNU timeout's stand-in (macOS has none): its arguments, then the command. FAKE_DNF_HANG plays a dnf that hung
        // after two lines, which timeout ended (exit 124).
        fake(
            "timeout",
            r#"if [ "$1" = -k ]; then shift 2; fi
shift
if [ -n "$FAKE_DNF_HANG" ]; then printf 'Dependencies resolved.\n  Running scriptlet: pkg-0042-1.0-1.amzn2023.aarch64\n'; exit 124; fi
exec "$@""#,
        );
        fake("rpm", r#"case "$2" in system-release) echo system-release-2023.9.20251001-0.amzn2023.noarch ;; squid) echo squid-6.13-1.amzn2023.0.1.aarch64 ;; *) exit 1 ;; esac"#);
        fake("systemctl", r#"echo "systemctl $*" >> "$FAKE_SYSTEMCTL_LOG""#);
        let log = t.path().join("patch.log");
        let systemctl = t.path().join("systemctl.log");
        let on_the_proxy = format!("log={PATCH_LOG}");
        let script = |lines: &[&str]| lines.iter().map(|l| if *l == on_the_proxy { format!("log={}", log.display()) } else { (*l).to_string() }).collect::<Vec<_>>().join("\n");
        let run = |script: &str, envs: &[(&str, &str)]| {
            let mut cmd = std::process::Command::new("/bin/sh");
            cmd.arg("-c").arg(script).env_clear().env("PATH", format!("{}:/usr/bin:/bin", bin.display())).env("FAKE_SYSTEMCTL_LOG", &systemctl).envs(envs.iter().copied());
            let out = cmd.output().unwrap();
            (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
        };
        let ours = script(&PATCH_SCRIPT);
        assert!(ours.contains(&format!("log={}\n", log.display())), "the log line moved to the temp dir: {ours}");

        let (code, stdout, stderr) = run(&ours, &[]);
        assert_eq!(code, Some(0), "{stderr}");
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 1 + 20 + 1, "before, the tail, after: {stdout}");
        assert_eq!(lines[0], "before: system-release-2023.9.20251001-0.amzn2023.noarch squid-6.13-1.amzn2023.0.1.aarch64");
        assert_eq!((lines[1], lines[20]), ("  Upgrading        : pkg-4981-1.0-1.amzn2023.aarch64      4982/5000", "Complete!"), "dnf's last 20 lines");
        assert!(lines[21].starts_with("after: system-release-") && lines[21].ends_with(" squid-6.13-1.amzn2023.0.1.aarch64"), "{stdout}");
        assert!(stdout.len() < SSM_STDOUT_KEPT, "{} characters", stdout.len());
        let kept: String = stdout.chars().take(SSM_STDOUT_KEPT).collect();
        assert_eq!(patch_lines(&kept), (Some(lines[0]["before: ".len()..].to_string()), Some(lines[21]["after: ".len()..].to_string())), "both lines in what SSM keeps");
        assert_eq!(std::fs::read_to_string(&log).unwrap().lines().count(), 5001, "the whole output in the log");
        assert_eq!(std::fs::read_to_string(&systemctl).unwrap(), "systemctl restart squid\n");

        std::fs::remove_file(&systemctl).unwrap();
        let (code, stdout, stderr) = run(&ours, &[("FAKE_DNF_FAIL", "1")]);
        assert_eq!(code, Some(1), "dnf's status: {stderr}");
        assert_eq!(stdout.lines().collect::<Vec<_>>(), [lines[0]], "the before line alone: {stdout}");
        assert_eq!(stderr.lines().count(), 20, "dnf's tail on stderr: {stderr}");
        let inv = Invocation { status: "Failed".into(), code: 1, stdout, stderr };
        assert_eq!(inv.last_line(), "Error: Failed to download metadata for repo 'amazonlinux'", "proxy patch names dnf's error");
        assert!(!systemctl.exists(), "squid restarted after a failed upgrade");

        // A hung upgrade, ended by timeout inside the document's own timeout: its tail is still printed (no operator
        // can read the log on the proxy), on stderr, with timeout's status.
        let (code, stdout, stderr) = run(&ours, &[("FAKE_DNF_HANG", "1")]);
        assert_eq!(code, Some(124), "timeout's status: {stderr}");
        assert_eq!(stdout.lines().collect::<Vec<_>>(), [lines[0]], "the before line alone: {stdout}");
        assert_eq!(stderr, "Dependencies resolved.\n  Running scriptlet: pkg-0042-1.0-1.amzn2023.aarch64\n", "the hung dnf's last lines on stderr");
        assert!(!systemctl.exists(), "squid restarted after a hung upgrade");
        // What proxy patch says of it: the bound named (no operator can read the log), dnf's last line still last.
        assert!(PATCH_SCRIPT[3].starts_with("timeout -k 30 1740 dnf "), "the bound proxy patch names: {}", PATCH_SCRIPT[3]);
        let ended = |code: i64| {
            let inv = Invocation { status: "Failed".into(), code, stdout: stdout.clone(), stderr: stderr.clone() };
            let said = std::cell::RefCell::new(Vec::new());
            let e = patch_report("i-0123456789abcdef0", &inv, || Err("never run".to_string()), |l: &str| said.borrow_mut().push(l.to_string())).unwrap_err().to_string();
            assert_eq!(said.into_inner(), [lines[0]], "the before line alone");
            assert!(e.ends_with(": Running scriptlet: pkg-0042-1.0-1.amzn2023.aarch64"), "{e}");
            e
        };
        let timed_out = ended(124);
        assert!(timed_out.contains("the patch ended Failed (exit 124) (dnf did not finish within the patch's 1740 s bound: timeout ended it)"), "{timed_out}");
        let killed = ended(137);
        assert!(killed.contains("(exit 137) (dnf was killed: timeout's KILL 30 s past the patch's 1740 s bound, or the kernel's, e.g. out of memory)"), "{killed}");
        assert!(!ended(1).contains("1740"), "another exit names no bound");

        // The document before S10: dnf printed it all, unbounded, and SSM's cut takes the after line.
        let old = ours.replace("timeout -k 30 1740 ", "").replace(r#" >"$log" 2>&1 || { rc=$?; tail -n 20 "$log" >&2; exit "$rc"; }"#, "").replace("\ntail -n 20 \"$log\"\n", "\n");
        assert!(!old.contains("tail") && !old.contains("timeout"), "{old}");
        let (code, stdout, _) = run(&old, &[]);
        assert!(code == Some(0) && stdout.len() > SSM_STDOUT_KEPT, "{} characters", stdout.len());
        let kept: String = stdout.chars().take(SSM_STDOUT_KEPT).collect();
        assert!(patch_lines(&kept).0.is_some() && patch_lines(&kept).1.is_none(), "the after line is past the cut");
    }

    /// S10 (F6): when SSM cut the patch's output before its after line (the
    /// document before S10, or any output past 24,000 characters), `proxy
    /// patch` takes squid's package from the status run that proves squid
    /// serves after the restart, and says where it came from; with no such
    /// line, the patch's last line, as before. [`patch_report`] says it once
    /// that run is back (before a failed run's error too); a whole output's
    /// after line comes before the run, and no other.
    #[test]
    fn a_cut_patch_output_takes_squid_from_the_status_run() {
        let i = "i-0123456789abcdef0";
        let before = "before: system-release-2023.6.20241010-0.amzn2023.noarch squid-6.10-1.amzn2023.0.1.aarch64";
        let dnf: String = (0..2000).map(|n| format!("  Upgrading        : pkg-{n:04}-1.0-1.amzn2023.aarch64\n")).collect();
        let cut: String = format!("{before}\n{dnf}Complete!\nafter: system-release-2023.9.20251001-0.amzn2023.noarch squid-6.13-1.amzn2023.0.1.aarch64\n").chars().take(SSM_STDOUT_KEPT).collect();
        let (b, a) = patch_lines(&cut);
        assert_eq!((b.as_deref(), a), (Some(&before["before: ".len()..]), None), "SSM kept the before line and cut the after line");
        let status = "squid-6.13-1.amzn2023.0.1.aarch64\nsquid=active allowed=4 extras=0 suspended=0 parse=ok applied=yes\n";
        let (rpm, line) = split_status_output(status);
        assert!(line.is_some_and(|l| l.starts_with("squid=active ")), "{status}");
        assert_eq!(cut_after_line(i, rpm, "Complete!"), "after:  squid-6.13-1.amzn2023.0.1.aarch64 (from the status run; SSM cut the patch's output)");
        // No package line from the status run: the patch's last line, as before S10.
        for rpm in [None, Some("package squid is not installed"), Some("  ")] {
            assert_eq!(cut_after_line(i, rpm, "Complete!"), format!("patched {i} (no after line: Complete!)"), "{rpm:?}");
        }
        // A whole output keeps its own after line, compared with the before line.
        let whole = "before: a squid-1\n  Upgrading : x\nafter: b squid-2\n";
        assert_eq!(patch_lines(whole), (Some("a squid-1".to_string()), Some("b squid-2".to_string())));

        // What proxy patch says (patch_report), the status run marked where it is made.
        let report = |stdout: &str, run: std::result::Result<(Option<String>, Option<StatusLine>), String>| {
            let said = std::cell::RefCell::new(Vec::new());
            let inv = Invocation { status: "Success".into(), code: 0, stdout: stdout.into(), stderr: String::new() };
            let r = patch_report(
                i,
                &inv,
                || {
                    said.borrow_mut().push("(the status run)".to_string());
                    run
                },
                |l: &str| said.borrow_mut().push(l.to_string()),
            );
            (r.is_ok(), said.into_inner())
        };
        let serves = line.map(|l| (l.to_string(), parse_reload_status(l).unwrap()));
        let (b, s, run) = (before.to_string(), line.unwrap().to_string(), "(the status run)".to_string());
        let squid = "after:  squid-6.13-1.amzn2023.0.1.aarch64 (from the status run; SSM cut the patch's output)".to_string();
        assert_eq!(report(&cut, Ok((rpm.map(str::to_string), serves.clone()))), (true, vec![b.clone(), run.clone(), squid, s.clone()]));
        let short = format!("{before}\nComplete!\n");
        let patched = format!("patched {i} (no after line: Complete!)");
        assert_eq!(report(&short, Ok((None, serves.clone()))), (true, vec![b.clone(), run.clone(), patched.clone(), s.clone()]));
        assert_eq!(report(&short, Err("throttled".into())), (false, vec![b, run.clone(), patched]), "said before the failed run's error");
        assert_eq!(report(whole, Ok((rpm.map(str::to_string), serves))), (true, vec!["before: a squid-1".to_string(), "after:  b squid-2".to_string(), run, s]));
    }

    #[test]
    fn extras_editing_keeps_a_host_while_any_slug_lists_it() {
        let mut ex = parse_extras("github.com\tai-env,other\n").unwrap();
        assert!(!edit_extras(&mut ex, "ai-env", "github.com", false), "already listed");
        assert!(edit_extras(&mut ex, "third", "static.rust-lang.org", false));
        assert!(edit_extras(&mut ex, "ai-env", "github.com", true));
        assert_eq!(ex.iter().find(|e| e.host == "github.com").unwrap().slugs.iter().cloned().collect::<Vec<_>>(), ["other"]);
        assert!(edit_extras(&mut ex, "other", "github.com", true));
        assert!(ex.iter().all(|e| e.host != "github.com"), "the last slug takes the host");
        assert!(!edit_extras(&mut ex, "other", "github.com", true));
        assert_eq!(render_extras(&ex), format!("{}static.rust-lang.org\tthird\n", super::super::EXTRAS_HEADER));
    }

    #[test]
    fn ids_and_the_proxy_address() {
        assert!(is_aws_id("i-0123456789abcdef0", "i-") && is_aws_id("sg-0123abcd", "sg-"));
        for bad in ["i-", "i-0123456789ABCDEF0", "--instance-ids", "i-0123456789abcdef0 x", "sg-0123456789abcdef0", "i-0123456789abcdef"] {
            assert!(!is_aws_id(bad, "i-"), "{bad}");
        }
        let cfg = BridgeConfig::default();
        assert_eq!(proxy_ip(&cfg, None), PROXY_IP);
        let state = InfraState { proxy_private_ip: Some("10.42.0.11".into()), ..InfraState::default() };
        assert_eq!(proxy_ip(&cfg, Some(&state)), "10.42.0.11");
        let set = BridgeConfig::parse("[aws]\nproxy_private_ip = \"192.168.1.5\"\n").unwrap();
        assert_eq!(proxy_ip(&set, Some(&state)), "192.168.1.5");
        let public = InfraState { proxy_private_ip: Some("8.8.8.8".into()), ..InfraState::default() };
        assert_eq!(proxy_ip(&cfg, Some(&public)), PROXY_IP, "never a public address");
    }

    /// S8 operators: the proxy documents the state names must be the three
    /// this ai-env sends; an absent name passes (a reload right after a
    /// deploy, before the state is refreshed) and shows as `-`.
    #[test]
    fn the_state_must_name_the_documents_this_ai_env_sends() {
        let paths = Paths::from_root_and_env(PathBuf::from("/r"), None);
        let named = |r: Option<&str>, s: Option<&str>, p: Option<&str>| InfraState {
            proxy_reload_document: r.map(str::to_string),
            proxy_status_document: s.map(str::to_string),
            proxy_patch_document: p.map(str::to_string),
            ..InfraState::default()
        };
        for ok in [named(None, None, None), named(Some(RELOAD_DOCUMENT), Some(STATUS_DOCUMENT), Some(PATCH_DOCUMENT)), named(Some(RELOAD_DOCUMENT), None, None), named(None, None, Some(PATCH_DOCUMENT))] {
            check_documents_of(&paths, &ok).unwrap();
        }
        let e = check_documents_of(&paths, &named(Some("ai-env-proxy-reload-v2"), None, Some(PATCH_DOCUMENT))).unwrap_err();
        assert_eq!(
            (e.exit_code(), e.to_string()),
            (1, "/r/state/infra.toml names the proxy documents ai-env-proxy-reload-v2, -, ai-env-proxy-patch; this ai-env sends ai-env-proxy-reload, ai-env-proxy-status, ai-env-proxy-patch: update ai-env, or make infra-status WRITE=1".to_string())
        );
        assert!(check_documents_of(&paths, &named(None, Some("AWS-RunShellScript"), None)).is_err());
    }

    /// S8 operators (O3): `egress allow` is refused to ai-env-ops (its marker,
    /// or none: the resolver would unseal ops.env) before any unseal or call,
    /// naming the exact command to run as the deployer; the deployer, root
    /// and ambient pass, and a marker the resolver refuses keeps its own text.
    #[test]
    fn allow_is_refused_to_ai_env_ops_from_the_marker_alone() {
        let runner = |role| Ok(Operator::Runner { role, tail: "9002".into() });
        assert!(allow_refused(None), "no marker: the resolver would pick credentials/ops.env");
        assert!(allow_refused(Some(&runner(Role::Ops))));
        for passes in [runner(Role::Deployer), Ok(Operator::Ambient { root: true }), Ok(Operator::Ambient { root: false }), Err("AI_ENV_BRIDGE_AS=x is not one ai-env sets".to_string())] {
            assert!(!allow_refused(Some(&passes)), "{passes:?}");
        }
        assert_eq!(
            allow_refusal("ai-env", "github.com", false),
            "egress allow: /ai-env/proxy/extras widens what every vpc VM may reach and only ai-env-deployer writes it: run ai-env as deployer -- ai-env egress allow ai-env github.com (ai-env egress suspend github.com stops serving a host as ai-env-ops)"
        );
        assert_eq!(
            allow_refusal("ws.2", "example.com", true),
            "egress allow --remove: /ai-env/proxy/extras widens what every vpc VM may reach and only ai-env-deployer writes it: run ai-env as deployer -- ai-env egress allow ws.2 example.com --remove (ai-env egress suspend example.com stops serving a host as ai-env-ops)"
        );
    }

    // ---- S9: the S3 gateway endpoint, the transcripts bucket, the bucket host's exemption ----

    const BUCKET: &str = "ai-env-transcripts-123456789012";
    const VPCE: &str = "vpce-0123456789abcdef0";
    const PROXY_RTB: &str = "rtb-0a1b2c3d4e5f60002";
    const VM_RTB: &str = "rtb-0a1b2c3d4e5f60003";
    /// plans/s9-contracts.md §7.3's endpoint policy for the example account (the stack's literal JSON).
    const ENDPOINT_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Sid":"TranscriptsOfTheRuntimeUser","Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:GetObjectVersion","s3:PutObject"],"Resource":["arn:aws:s3:::ai-env-transcripts-123456789012/v1/*"],"Condition":{"ArnEquals":{"aws:PrincipalArn":"arn:aws:iam::123456789012:user/ai-env-runtime"},"StringEquals":{"s3:ResourceAccount":"123456789012"}}},{"Sid":"Al2023Repos","Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::al2023-repos-eu-central-1-de612dc2/*"]}]}"#;

    fn hash(doc: &str) -> String {
        crate::bridge::infra::canonical_policy_sha256(doc).unwrap()
    }

    /// The state of an S9 stack: every key of the store recorded.
    fn s9_state(endpoint_hash: &str) -> InfraState {
        InfraState {
            account_id: Some("123456789012".into()),
            transcripts_bucket: Some(BUCKET.into()),
            s3_endpoint_id: Some(VPCE.into()),
            proxy_route_table_id: Some(PROXY_RTB.into()),
            s3_endpoint_policy_sha256: Some(endpoint_hash.into()),
            transcripts_bucket_policy_sha256: Some("b".repeat(64)),
            ..InfraState::default()
        }
    }

    /// The gateway endpoint as `describe-vpc-endpoints` lists it, AWS's normalised policy text included.
    fn endpoint() -> Value {
        let aws_text = serde_json::to_string_pretty(&serde_json::from_str::<Value>(&ENDPOINT_POLICY.replace(r#"["s3:GetObject"]"#, r#""s3:GetObject""#)).unwrap()).unwrap();
        json!({"VpcEndpointId": VPCE, "VpcEndpointType": "Gateway", "VpcId": "vpc-0123456789abcdef0", "ServiceName": "com.amazonaws.eu-central-1.s3", "State": "available", "PolicyDocument": aws_text, "RouteTableIds": [PROXY_RTB], "SubnetIds": [], "Groups": []})
    }

    /// `egress status`'s `vpc-endpoints` (S9): with the store recorded, exactly
    /// one available Gateway S3 endpoint with the recorded id, on exactly the
    /// proxy's route table, its policy's canonical hash the recorded one (AWS's
    /// normalised text compares equal); a missing endpoint, a second one, the
    /// VM table or another table beside the proxy's, a widened policy, an
    /// Interface endpoint, another service and a pending state each drift; a
    /// store recorded without the endpoint's id, table or hash is unknown. A
    /// state written before the S9 deploy keeps S8's rule (no endpoint at all).
    #[test]
    fn judge_endpoints_holds_the_one_gateway_endpoint() {
        let state = s9_state(&hash(ENDPOINT_POLICY));
        let store = S9Store::of(&state);
        let judge = |eps: Vec<Value>| judge_endpoints(&json!({"VpcEndpoints": eps}), store.as_ref(), &MessengerState::Absent, None);
        let (v, d) = judge(vec![endpoint()]);
        assert_eq!(v, Verdict::Ok, "{d}");
        assert!(d.contains("the one S3 gateway endpoint"), "{d}");
        let drift = |eps: Vec<Value>, want: &str| {
            let (v, d) = judge(eps);
            assert!(v == Verdict::Drift && d.contains(want), "{want}: {d}");
        };
        drift(vec![], "does not exist");
        let mut gone = endpoint();
        gone["State"] = json!("deleted");
        drift(vec![gone], "does not exist");
        let mut second = endpoint();
        second["VpcEndpointId"] = json!("vpce-0fedcba9876543210");
        drift(vec![endpoint(), second], "vpce-0fedcba9876543210 com.amazonaws.eu-central-1.s3 (available) is not the stack's S3 endpoint");
        let mut vm_table = endpoint();
        vm_table["RouteTableIds"] = json!([VM_RTB]);
        drift(vec![vm_table], &format!("not exactly [{PROXY_RTB}] (the VM table never)"));
        let mut both = endpoint();
        both["RouteTableIds"] = json!([PROXY_RTB, VM_RTB]);
        drift(vec![both], &format!("not exactly [{PROXY_RTB}] (the VM table never)"));
        let mut widened = endpoint();
        widened["PolicyDocument"] = json!(ENDPOINT_POLICY.replace("ai-env-transcripts-123456789012/v1/*", "*"));
        drift(vec![widened], "policy is not the stack's");
        let mut open = endpoint();
        open["PolicyDocument"] = Value::Null;
        drift(vec![open], "carries no policy document");
        let mut interface = endpoint();
        interface["VpcEndpointType"] = json!("Interface");
        drift(vec![interface], "not a Gateway endpoint");
        let mut other = endpoint();
        other["ServiceName"] = json!("com.amazonaws.eu-central-1.dynamodb");
        drift(vec![other], "not a Gateway endpoint of com.amazonaws.eu-central-1.s3");
        let mut pending = endpoint();
        pending["State"] = json!("pending");
        drift(vec![pending], "is pending, not available");
        // The recorded hash is the stack's; a state recording another one drifts on the very same endpoint.
        let other_hash = s9_state(&"c".repeat(64));
        assert_eq!(judge_endpoints(&json!({"VpcEndpoints": [endpoint()]}), S9Store::of(&other_hash).as_ref(), &MessengerState::Absent, None).0, Verdict::Drift);
        // The store half recorded: unknown, naming make infra-status WRITE=1.
        let half = InfraState { s3_endpoint_id: None, ..s9_state(&hash(ENDPOINT_POLICY)) };
        let (v, d) = judge_endpoints(&json!({"VpcEndpoints": [endpoint()]}), S9Store::of(&half).as_ref(), &MessengerState::Absent, None);
        assert!(v == Verdict::Unknown && d.contains(HINT), "{d}");
        // Before the S9 deploy: S8's rule.
        assert!(S9Store::of(&InfraState::default()).is_none());
        assert_eq!(judge_endpoints(&json!({"VpcEndpoints": []}), None, &MessengerState::Absent, None).0, Verdict::Ok);
        assert_eq!(judge_endpoints(&json!({"VpcEndpoints": [endpoint()]}), None, &MessengerState::Absent, None).0, Verdict::Drift);
    }

    /// With the messenger recorded `vpc-endpoints` holds two endpoints, S3's and DynamoDB's, and the second to all that
    /// the first is held to; without the record the second drifts. S3's is on the proxy's table and the private relay's,
    /// DynamoDB's on that one alone. A partial record is unknown, and so is the row without that relay's table.
    #[test]
    fn judge_endpoints_holds_the_messengers_endpoint_when_it_is_recorded() {
        let policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["dynamodb:GetItem"],"Resource":["arn:aws:dynamodb:eu-central-1:123456789012:table/ai-env-messenger"]}]}"#;
        let policy_hash = hash(policy);
        let state = s9_state(&hash(ENDPOINT_POLICY));
        let store = S9Store::of(&state);
        let judge = |eps: Vec<Value>, messenger: &MessengerState<'_>| judge_endpoints(&json!({"VpcEndpoints": eps}), store.as_ref(), messenger, Some(Some(RELAY_RTB)));
        let s3 = |tables: Value| {
            let mut e = endpoint();
            e["RouteTableIds"] = tables;
            e
        };
        let endpoint = || s3(json!([RELAY_RTB, PROXY_RTB]));
        let dynamodb = |key: &str, value: Value| {
            let mut e = s3(Value::Null);
            e["VpcEndpointId"] = json!(DYNAMODB_VPCE);
            e["ServiceName"] = json!("com.amazonaws.eu-central-1.dynamodb");
            e["PolicyDocument"] = json!(policy);
            e["RouteTableIds"] = json!([RELAY_RTB]);
            e[key] = value;
            e
        };
        let live = || dynamodb("VpcEndpointType", json!("Gateway"));
        let (v, d) = judge(vec![endpoint(), live()], &messenger(&policy_hash));
        assert_eq!((v, d), (Verdict::Ok, format!("{VPCE}: the one S3 gateway endpoint, on {PROXY_RTB} and {RELAY_RTB} only, its policy the stack's; {DYNAMODB_VPCE}: the one DynamoDB gateway endpoint, on {RELAY_RTB} only, its policy the stack's")));

        let (v, d) = judge(vec![endpoint(), live()], &MessengerState::Absent);
        assert_eq!((v, d), (Verdict::Drift, format!("{DYNAMODB_VPCE} com.amazonaws.eu-central-1.dynamodb (available) is not the stack's S3 endpoint {VPCE}")));
        let mut third = live();
        third["VpcEndpointId"] = json!("vpce-00000000000000001");
        for (eps, want) in [
            (vec![endpoint()], format!("the DynamoDB gateway endpoint {DYNAMODB_VPCE} does not exist")),
            (vec![endpoint(), dynamodb("State", json!("deleted"))], format!("the DynamoDB gateway endpoint {DYNAMODB_VPCE} does not exist")),
            (vec![live()], format!("the S3 gateway endpoint {VPCE} does not exist")),
            (vec![endpoint(), live(), third], format!("vpce-00000000000000001 com.amazonaws.eu-central-1.dynamodb (available) is not the stack's S3 endpoint {VPCE} or DynamoDB endpoint {DYNAMODB_VPCE}")),
            (vec![endpoint(), dynamodb("RouteTableIds", json!([PROXY_RTB]))], format!("{DYNAMODB_VPCE} is on the route tables [{PROXY_RTB}], not exactly [{RELAY_RTB}] (the VM table never)")),
            (vec![endpoint(), dynamodb("RouteTableIds", json!([RELAY_RTB, PROXY_RTB]))], format!("{DYNAMODB_VPCE} is on the route tables [{PROXY_RTB}, {RELAY_RTB}], not exactly [{RELAY_RTB}] (the VM table never)")),
            (vec![s3(json!([PROXY_RTB])), live()], format!("{VPCE} is on the route tables [{PROXY_RTB}], not exactly [{PROXY_RTB}, {RELAY_RTB}] (the VM table never)")),
            (vec![s3(json!([PROXY_RTB, VM_RTB, RELAY_RTB])), live()], format!("{VPCE} is on the route tables [{PROXY_RTB}, {VM_RTB}, {RELAY_RTB}], not exactly [{PROXY_RTB}, {RELAY_RTB}] (the VM table never)")),
            (vec![endpoint(), dynamodb("PolicyDocument", json!(ENDPOINT_POLICY))], format!("{DYNAMODB_VPCE}'s policy is not the stack's (canonical sha256 {}…, recorded {}…)", &hash(ENDPOINT_POLICY)[..12], &policy_hash[..12])),
            (vec![endpoint(), dynamodb("ServiceName", json!(S3_SERVICE))], format!("{DYNAMODB_VPCE} is a Gateway endpoint of {S3_SERVICE}, not a Gateway endpoint of com.amazonaws.eu-central-1.dynamodb")),
            (vec![endpoint(), dynamodb("State", json!("pending"))], format!("{DYNAMODB_VPCE} is pending, not available")),
        ] {
            assert_eq!(judge(eps, &messenger(&policy_hash)), (Verdict::Drift, want));
        }
        assert_eq!(judge(vec![endpoint(), live()], &MessengerState::Malformed("partial record".into())), (Verdict::Unknown, "partial record".to_string()));
        assert_eq!(judge(vec![endpoint()], &MessengerState::Absent).0, Verdict::Ok, "the relay's network before the messenger");
        let doc = json!({"VpcEndpoints": [endpoint(), live()]});
        let (v, d) = judge_endpoints(&doc, store.as_ref(), &messenger(&policy_hash), Some(None));
        assert!(v == Verdict::Unknown && d.contains("which route table is the private relay's is not known"), "{d}");
        let (v, d) = judge_endpoints(&doc, store.as_ref(), &messenger(&policy_hash), None);
        assert!(v == Verdict::Unknown && d.contains("records the messenger without the private relay"), "{d}");
    }

    /// The transcripts bucket's row: versioning enabled, one SSE-S3 rule,
    /// `BucketOwnerEnforced`, the four public access blocks, the bucket
    /// policy's canonical hash the recorded one; each departure drifts, a
    /// failed read is unknown, a state without the policy's hash unknown.
    #[test]
    fn judge_bucket_holds_its_settings_and_policy() {
        let policy = r#"{"Version":"2012-10-17","Statement":[{"Sid":"DenyWithoutTls","Effect":"Deny","Principal":"*","Action":["s3:*"],"Resource":["arn:aws:s3:::ai-env-transcripts-123456789012","arn:aws:s3:::ai-env-transcripts-123456789012/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}"#;
        let reads = || -> [std::result::Result<Value, String>; 5] {
            [
                Ok(json!({"Status": "Enabled"})),
                Ok(json!({"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": false}]}})),
                Ok(json!({"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}})),
                Ok(json!({"PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}})),
                Ok(json!({"Policy": policy})),
            ]
        };
        let h = hash(policy);
        let (v, d) = judge_bucket(BUCKET, reads(), Some(&h));
        assert_eq!(v, Verdict::Ok, "{d}");
        let drift = |i: usize, doc: Value, want: &str| {
            let mut r = reads();
            r[i] = Ok(doc);
            let (v, d) = judge_bucket(BUCKET, r, Some(&h));
            assert!(v == Verdict::Drift && d.contains(want), "{want}: {d}");
        };
        drift(0, json!({"Status": "Suspended"}), "versioning \"Suspended\"");
        drift(0, json!({}), "versioning \"\"");
        drift(1, json!({"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "k"}}]}}), "not exactly one SSE-S3");
        drift(2, json!({"OwnershipControls": {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}}), "not exactly [BucketOwnerEnforced]");
        drift(3, json!({"PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": false, "RestrictPublicBuckets": true}}), "leaves BlockPublicPolicy off");
        drift(4, json!({"Policy": policy.replace("\"Deny\"", "\"Allow\"")}), "the bucket policy is not the stack's");
        drift(4, json!({}), "no bucket policy");
        let mut failed = reads();
        failed[4] = Err("aws s3api get-bucket-policy: An error occurred (AccessDenied)".into());
        assert_eq!(judge_bucket(BUCKET, failed, Some(&h)).0, Verdict::Unknown);
        assert_eq!(judge_bucket(BUCKET, reads(), None).0, Verdict::Unknown, "no recorded hash: not verifiable");
    }

    /// S7 D2 with S9's one exception: exactly the recorded bucket's host may be
    /// in `allow`; `sts.amazonaws.com` beside it, the bucket's host in
    /// `extras`, another account's bucket host, and the host without a
    /// recorded bucket all stay drift.
    #[test]
    fn judge_parameters_exempts_only_the_recorded_buckets_host() {
        let host = crate::wire::s3::bucket_host(BUCKET);
        let mut vals = values();
        vals.insert(param_name("allow"), param(&format!("api.anthropic.com\n{host}\n")));
        assert_eq!(judge_parameters(None, &vals, &[], Some(BUCKET)).0, Verdict::Ok, "the recorded bucket's host");
        let (v, d) = judge_parameters(None, &vals, &[], None);
        assert!(v == Verdict::Drift && d.contains(&format!("allow: AWS service host(s) {host}")), "no recorded bucket: {d}");
        let mut sts = vals.clone();
        sts.insert(param_name("allow"), param(&format!("api.anthropic.com\n{host}\nsts.amazonaws.com\n")));
        let (v, d) = judge_parameters(None, &sts, &[], Some(BUCKET));
        assert!(v == Verdict::Drift && d.contains("allow: AWS service host(s) sts.amazonaws.com,") && !d.contains(&host), "{d}");
        let mut extras = values();
        extras.insert(param_name("extras"), param(&format!("{}{host}\tai-env\n", super::super::EXTRAS_HEADER)));
        let (v, d) = judge_parameters(None, &extras, &[], Some(BUCKET));
        assert!(v == Verdict::Drift && d.contains(&format!("extras: AWS service host(s) {host}")), "{d}");
        let mut another = values();
        another.insert(param_name("allow"), param(&format!("{}\n", crate::wire::s3::bucket_host("ai-env-transcripts-999999999999"))));
        assert_eq!(judge_parameters(None, &another, &[], Some(BUCKET)).0, Verdict::Drift, "another account's bucket");
        assert_eq!(judge_parameters(None, &vals, &[], Some("not-a-transcripts-bucket")).0, Verdict::Drift, "a recorded name that is no transcripts bucket exempts nothing");
    }
}
