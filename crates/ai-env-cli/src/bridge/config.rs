//! `~/.config/ai-env/bridge/bridge.toml` — the bridge's operator configuration
//! (§2.4 of the plan). The AWS region is pinned in code: a differing value in
//! the file is an error and the environment is never consulted.
use crate::bridge::errors::BridgeError;
use ai_env_worker::ai_env_source::scope::{DbEntry, LogsEntry, Scope, UrlEntry};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// The only region the MicroVM API is available in for this account (eu-west-3
/// answers 403). Pinned in code; `AWS_REGION` is ignored on purpose.
pub const REGION: &str = "eu-central-1";

/// State root and config file location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    pub root: PathBuf,
    pub config: PathBuf,
}

impl Paths {
    /// `AI_ENV_BRIDGE_DIR` | `$HOME/.config/ai-env/bridge`; config from
    /// `AI_ENV_BRIDGE_CONFIG` | `<root>/bridge.toml`.
    pub fn resolve() -> Result<Paths, BridgeError> {
        // Set-but-empty counts as unset, as the Makefile's `${AI_ENV_BRIDGE_DIR:-…}`
        // reads it: an empty root would put the state under the working directory.
        let root = match std::env::var_os("AI_ENV_BRIDGE_DIR").filter(|d| !d.is_empty()) {
            Some(d) => PathBuf::from(d),
            None => {
                let home = std::env::var_os("HOME").ok_or_else(|| BridgeError::Config("HOME is not set".into()))?;
                PathBuf::from(home).join(".config").join("ai-env").join("bridge")
            }
        };
        Ok(Self::from_root_and_env(root, std::env::var_os("AI_ENV_BRIDGE_CONFIG").filter(|c| !c.is_empty()).map(PathBuf::from)))
    }

    #[must_use]
    pub fn from_root_and_env(root: PathBuf, config_override: Option<PathBuf>) -> Paths {
        let config = config_override.unwrap_or_else(|| root.join("bridge.toml"));
        Paths { root, config }
    }

    #[must_use]
    pub fn logs(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// The invocation census (one JSON line per wrapper invocation).
    #[must_use]
    pub fn census(&self) -> PathBuf {
        self.logs().join("census.jsonl")
    }

    /// Version-stamped probe verdicts.
    #[must_use]
    pub fn probes(&self) -> PathBuf {
        self.root.join("lab").join("probes.jsonl")
    }

    /// The wrapper's own log (the S2 pump is its first writer).
    #[must_use]
    pub fn wrapper_log(&self) -> PathBuf {
        self.logs().join("wrapper.log")
    }

    /// `state/sessions`: one `<uuid>.toml` per session the wrapper registered.
    #[must_use]
    pub fn sessions(&self) -> PathBuf {
        self.root.join("state").join("sessions")
    }

    /// `state/sessions/<sid>.migrate.json` (S10 §6.5, 0600, created `O_EXCL`
    /// with `O_NOFOLLOW`): `session migrate`'s request to the session's live
    /// wrapper, taken on `registry::MIGRATE_SIGNAL`. `sid` must already be a
    /// session id; `registry::list` reads only `<uuid>.toml`.
    #[must_use]
    pub fn session_migrate_request(&self, sid: &str) -> PathBuf {
        self.sessions().join(format!("{sid}.migrate.json"))
    }

    /// `state/gc.lock` (S10, 0600): a non-blocking flock around a wrapper's gc reconcile.
    #[must_use]
    pub fn gc_lock(&self) -> PathBuf {
        self.root.join("state").join("gc.lock")
    }

    /// `state/sessions.lock` (R-154, 0600): held for microseconds around each session row's write
    /// (`registry::write`, which keeps a chat's sole mark) and `registry::mark_sole`'s.
    #[must_use]
    pub fn sessions_lock(&self) -> PathBuf {
        self.root.join("state").join("sessions.lock")
    }

    /// `state/gc.stamp` (S10, 0600): the last gc reconcile's unix seconds.
    #[must_use]
    pub fn gc_stamp(&self) -> PathBuf {
        self.root.join("state").join("gc.stamp")
    }

    /// `state/scratch`: per-session scratch `CLAUDE_CONFIG_DIR`s (`local-scratch` mode).
    #[must_use]
    pub fn scratch(&self) -> PathBuf {
        self.root.join("state").join("scratch")
    }

    /// `audit.jsonl`: one JSON line per audited event, fsync'ed per line.
    #[must_use]
    pub fn audit(&self) -> PathBuf {
        self.root.join("audit.jsonl")
    }

    /// `credentials/`: ai-env containers sealed to the `[creds].key` keystore key.
    #[must_use]
    pub fn credentials(&self) -> PathBuf {
        self.root.join("credentials")
    }

    /// `credentials/aws.env`: the runtime principal's access key (S3 `make runtime-key`).
    #[must_use]
    pub fn aws_env(&self) -> PathBuf {
        self.credentials().join("aws.env")
    }

    /// `credentials/ops.env`: the `ai-env-ops` operator's access key (S8
    /// operators: `make ops-key`), unsealed by `ai-env as ops` and by an
    /// operator command that runs under no `ai-env as` (`bridge::identity`).
    #[must_use]
    pub fn ops_env(&self) -> PathBuf {
        self.credentials().join("ops.env")
    }

    /// `credentials/setup-token.env`: the Claude setup-token (S7 `creds setup-token`).
    #[must_use]
    pub fn setup_token_env(&self) -> PathBuf {
        self.credentials().join("setup-token.env")
    }

    /// `credentials/combined.env`: both of the above in one container (S7 D4,
    /// container mode only), so a credentialed command costs one Touch ID.
    /// Derived: rebuilt by `creds setup-token` and `creds aws-set`, used only
    /// while the source hashes it records match.
    #[must_use]
    pub fn combined_env(&self) -> PathBuf {
        self.credentials().join("combined.env")
    }

    /// `credentials/accounts` (A1, 0700): the Claude accounts' sealed
    /// setup-tokens, their derived combined containers and their backups. The
    /// active account's two are installed by byte copy as
    /// [`Paths::setup_token_env`] and [`Paths::combined_env`] (`bridge::accounts`).
    #[must_use]
    pub fn accounts_dir(&self) -> PathBuf {
        self.credentials().join("accounts")
    }

    /// `credentials/accounts/<name>.env` (A1): Claude account `name`'s sealed
    /// setup-token. `name` must already be an account name
    /// (`accounts::valid_name`: never a `.` or a `/`).
    #[must_use]
    pub fn account_env(&self, name: &str) -> PathBuf {
        self.accounts_dir().join(format!("{name}.env"))
    }

    /// `credentials/accounts/<name>.combined.env` (A1): the runtime key with
    /// account `name`'s token in one container; derived (built by `make
    /// runtime-key` and the account's sealing), never backed up.
    #[must_use]
    pub fn account_combined_env(&self, name: &str) -> PathBuf {
        self.accounts_dir().join(format!("{name}.combined.env"))
    }

    /// `state/infra.toml`: what `ai-env infra status --write` learned from the stack
    /// (image state and versions, zip hash, bucket, log group) for doctor.
    #[must_use]
    pub fn infra_state(&self) -> PathBuf {
        self.root.join("state").join("infra.toml")
    }

    /// `state/vms`: one `<microvm id>.toml` per VM `ai-env vm` started, plus
    /// `pending-<client_token>.toml` rows written before `RunMicrovm` (S4).
    #[must_use]
    pub fn vms(&self) -> PathBuf {
        self.root.join("state").join("vms")
    }

    /// `state/vms.lock`: held while counting VMs against `[vm].max_concurrent`
    /// and writing the pending row, so the limit holds across workspaces.
    #[must_use]
    pub fn placement_lock(&self) -> PathBuf {
        self.root.join("state").join("vms.lock")
    }

    /// `state/workspaces`: the per-workspace locks (S4) and rows (S8).
    #[must_use]
    pub fn workspaces(&self) -> PathBuf {
        self.root.join("state").join("workspaces")
    }

    /// `state/workspaces/<slug>.lock`, held from SELECT_VM until the VM is
    /// RUNNING. `slug` must already be a project dir name (`[A-Za-z0-9-]`).
    #[must_use]
    pub fn workspace_lock(&self, slug: &str) -> PathBuf {
        self.workspaces().join(format!("{slug}.lock"))
    }

    /// `state/workspaces/<slug>.toml` (S8): the workspace's row, a map keyed
    /// by canonical cwd (the slug is lossy): root, VM path, branch, the last
    /// fetch and, per VM, what was seeded. Written under [`Paths::workspaces_rows_lock`].
    #[must_use]
    pub fn workspace_row(&self, slug: &str) -> PathBuf {
        self.workspaces().join(format!("{slug}.toml"))
    }

    /// `state/workspaces/<slug>.seed.lock` (S8): held while a seed of the
    /// workspace runs; never together with [`Paths::workspace_lock`].
    #[must_use]
    pub fn workspace_seed_lock(&self, slug: &str) -> PathBuf {
        self.workspaces().join(format!("{slug}.seed.lock"))
    }

    /// `state/workspaces/<slug>.fetch.lock` (S8): held while a code-out
    /// fetch of the workspace writes `refs/remotes/box/*`.
    #[must_use]
    pub fn workspace_fetch_lock(&self, slug: &str) -> PathBuf {
        self.workspaces().join(format!("{slug}.fetch.lock"))
    }

    /// `state/workspaces/<slug>.active` (S8): a shared lock every remote
    /// wrapper and `vm warm` of the workspace holds for its life; a close
    /// suspends the VM only when it can take it alone.
    #[must_use]
    pub fn workspace_active(&self, slug: &str) -> PathBuf {
        self.workspaces().join(format!("{slug}.active"))
    }

    /// `state/workspaces/<slug>.warm.lock` (S8): taken without waiting by the
    /// `auth status` prewarm, held by its detached `vm warm --prewarm`.
    #[must_use]
    pub fn workspace_warm_lock(&self, slug: &str) -> PathBuf {
        self.workspaces().join(format!("{slug}.warm.lock"))
    }

    /// `state/workspaces/.rows.lock` (S8): held around every read-modify-write
    /// of a workspace row (never S4's placement lock).
    #[must_use]
    pub fn workspaces_rows_lock(&self) -> PathBuf {
        self.workspaces().join(".rows.lock")
    }

    /// `state/unseal.lock` (S8): serialises the Touch ID dialogs of every
    /// wrapper, `vm warm` and credentialed `vm exec`.
    #[must_use]
    pub fn unseal_lock(&self) -> PathBuf {
        self.root.join("state").join("unseal.lock")
    }

    /// `state/tmp` (S8): scratch repositories and packs of a seed or a
    /// code-out (0700, removed on every path).
    #[must_use]
    pub fn tmp(&self) -> PathBuf {
        self.root.join("state").join("tmp")
    }

    /// `state/scan-cache` (S8): object ids a complete scan found clean, per
    /// digest of the scan rules.
    #[must_use]
    pub fn scan_cache(&self) -> PathBuf {
        self.root.join("state").join("scan-cache")
    }

    /// `quarantine/` (S8): what a session's VM left that is reviewed before
    /// it goes anywhere (its settings captures).
    #[must_use]
    pub fn quarantine(&self) -> PathBuf {
        self.root.join("quarantine")
    }

    /// `quarantine/<uuid>` (S8): one session's captures (`settings/start.json`,
    /// `latest.json`, `latest-<VM id>.json`, `diff.json`). `uuid` must already
    /// be a session id.
    #[must_use]
    pub fn quarantine_session(&self, uuid: &str) -> PathBuf {
        self.quarantine().join(uuid)
    }

    /// `logs/ai-env.log`: the operator CLI's own log (`ai-env vm|lab`).
    #[must_use]
    pub fn cli_log(&self) -> PathBuf {
        self.logs().join("ai-env.log")
    }

    /// `state/egress.lock`: held by `ai-env egress allow|suspend|reload` around
    /// every read-modify-write of the proxy's SSM parameters (S5).
    #[must_use]
    pub fn egress_lock(&self) -> PathBuf {
        self.root.join("state").join("egress.lock")
    }

    /// `credentials/relay-worker.env` (S13, LD-WM1): this Mac's relay keys, its worker key and its session key, and
    /// R-155's sole key once `ai-env relay keygen --sole` adds it, in one container (`ai-env relay keygen`; one unseal,
    /// one Touch ID, for `ai-env relay agent`).
    #[must_use]
    pub fn relay_worker_env(&self) -> PathBuf {
        self.credentials().join("relay-worker.env")
    }

    /// `state/relay-agent.sock` (S13, WM-R38): `ai-env relay agent`'s socket (0600), where workers on this Mac
    /// get their handshakes signed and the remote spawns their session tokens minted.
    #[must_use]
    pub fn relay_agent_socket(&self) -> PathBuf {
        self.root.join("state").join(ai_env_worker::agent::AGENT_SOCKET_FILE)
    }

    /// `state/relay-agent.lock` (S13): taken without waiting by `ai-env relay agent`, held for its life: one agent at a time.
    #[must_use]
    pub fn relay_agent_lock(&self) -> PathBuf {
        self.root.join("state").join("relay-agent.lock")
    }

    /// `logs/relay-agent.log` (go-live W1, 0600): where `ai-env relay agent --detach` starts its agent's stdout and
    /// stderr (ids and fingerprints only), moved to `relay-agent.log.1` past 1 MiB.
    #[must_use]
    pub fn relay_agent_log(&self) -> PathBuf {
        self.logs().join("relay-agent.log")
    }

    /// `state/relay.lock` (S13, WM-R42): held by `ai-env relay allow|revoke|grant` around every read-modify-write
    /// of the relay's lists.
    #[must_use]
    pub fn relay_lock(&self) -> PathBuf {
        self.root.join("state").join("relay.lock")
    }

    /// `state/relay-access.json` (R-152, 0600): the access list as `ai-env relay access` and `relay status` last read
    /// it, for the panel to show; the relay alone is the gate.
    #[must_use]
    pub fn relay_access_cache(&self) -> PathBuf {
        self.root.join("state").join("relay-access.json")
    }

    /// `state/relay-tokens.json` (0600): the agent tokens this Mac minted, without their text, and the relay's list of
    /// revoked ones as a command last read it (`relay::token`).
    #[must_use]
    pub fn relay_tokens(&self) -> PathBuf {
        self.root.join("state").join("relay-tokens.json")
    }

    /// `state/creds.toml`: what is known against sealed credential containers
    /// (S7: a setup-token Anthropic refused, by seal id).
    #[must_use]
    pub fn creds_state(&self) -> PathBuf {
        self.root.join("state").join("creds.toml")
    }

    /// `state/accounts.toml` (A1): the Claude accounts by seal id, the active
    /// one and what was observed of their usage; written under
    /// `state/accounts.toml.lock` (`bridge::accounts`).
    #[must_use]
    pub fn accounts_state(&self) -> PathBuf {
        self.root.join("state").join("accounts.toml")
    }

    /// `state/egress-verified.toml`: the passing `ai-env egress check` runs, one
    /// per (image, image version, connector); `egress::credential_gate` reads it (S5).
    #[must_use]
    pub fn egress_verified(&self) -> PathBuf {
        self.root.join("state").join("egress-verified.toml")
    }

    /// `state/transcripts` (S9, 0700): what this Mac keeps of the transcript
    /// store, one directory per session. Each function below takes a session
    /// id `registry::is_uuid` already accepted: they only join.
    #[must_use]
    pub fn transcripts(&self) -> PathBuf {
        self.root.join("state").join("transcripts")
    }

    /// `state/transcripts/<sid>` (0700).
    #[must_use]
    pub fn transcript_dir(&self, sid: &str) -> PathBuf {
        self.transcripts().join(sid)
    }

    /// `state/transcripts/<sid>/manifest.toml` (0600): what S3 holds of the session (`s3::manifest`).
    #[must_use]
    pub fn transcript_manifest(&self, sid: &str) -> PathBuf {
        self.transcript_dir(sid).join("manifest.toml")
    }

    /// `state/transcripts/<sid>/stage.toml` (0600): a multipart upload under way (`s3::stage`).
    #[must_use]
    pub fn transcript_stage(&self, sid: &str) -> PathBuf {
        self.transcript_dir(sid).join("stage.toml")
    }

    /// `state/transcripts/<sid>/origin` (0700): a Mac-begun chat's `<sid>.jsonl` and `<sid>/` subtree, moved here.
    #[must_use]
    pub fn transcript_origin(&self, sid: &str) -> PathBuf {
        self.transcript_dir(sid).join("origin")
    }

    /// `state/transcripts/<sid>.lock` (0600): one writer of the manifest at a time (flock).
    #[must_use]
    pub fn transcript_lock(&self, sid: &str) -> PathBuf {
        self.transcripts().join(format!("{sid}.lock"))
    }

    /// `state/transcripts/<sid>/spool` (S11, a real 0700 directory): the stage's gzip spool files
    /// (`<n>.gz`, `n` the file's index in the chat's files, 0 the main).
    #[must_use]
    pub fn transcript_spool(&self, sid: &str) -> PathBuf {
        self.transcript_dir(sid).join("spool")
    }

    /// `state/claude` (S11, 0700): this Mac's record of each Claude Code version (`bridge::claude`).
    /// Each function below takes a version `wire::pin::is_version` already accepted: they only join.
    #[must_use]
    pub fn claude_dir(&self) -> PathBuf {
        self.root.join("state").join("claude")
    }

    /// `state/claude/<v>.toml` (0600): the version's record (seen, signed, admitted, staged, …).
    #[must_use]
    pub fn claude_record(&self, version: &str) -> PathBuf {
        self.claude_dir().join(format!("{version}.toml"))
    }

    /// `state/claude/<v>` (0700): the version's Linux binary, its verified manifest and signature.
    #[must_use]
    pub fn claude_bin_dir(&self, version: &str) -> PathBuf {
        self.claude_dir().join(version)
    }

    /// `state/claude/<v>/claude` (0755: the container's uid 1000 runs it through the bind mount).
    #[must_use]
    pub fn claude_bin(&self, version: &str) -> PathBuf {
        self.claude_bin_dir(version).join("claude")
    }

    /// `state/claude/<v>.lock` (0600): a non-blocking flock held by every command that admits or stages
    /// the version; its `finished_at=` and `outcome=` lines are the automatic admission's last attempt.
    #[must_use]
    pub fn claude_lock(&self, version: &str) -> PathBuf {
        self.claude_dir().join(format!("{version}.lock"))
    }

    /// `state/claude/records.lock` (0600): held for a record's read, change and write.
    #[must_use]
    pub fn claude_records_lock(&self) -> PathBuf {
        self.claude_dir().join("records.lock")
    }

    /// `state/argv-dropped/<claude>/<flag>` (0600 in 0700 directories, empty): `argv_dropped` was audited
    /// for this flag and claude version on this Mac.
    #[must_use]
    pub fn argv_dropped_marker(&self, claude: &str, flag: &str) -> PathBuf {
        self.root.join("state").join("argv-dropped").join(claude).join(flag)
    }

    /// `state/test-runs` (S12 C1, 0700): the live tests' cost rows, one miniature root
    /// `<YYYYMMDDTHHMMSSZ>-<test>-<pid>/` each (`bridge::testruns`); written only by a live test's guard
    /// (tests/aws.rs `Live`), read only by `ai-env cost` and the panel's cost page.
    #[must_use]
    pub fn test_runs(&self) -> PathBuf {
        self.root.join("state").join("test-runs")
    }
}

/// `arn:aws:lambda:eu-central-1:<12 digits>:network-connector:<name>[:<N>]`,
/// `<name>` 1–64 of `[A-Za-z0-9_-]`, `<N>` a version of digits: a customer
/// connector in the pinned region. The managed connectors (account `aws`)
/// never match.
#[must_use]
pub fn is_connector_arn(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(&format!("arn:aws:lambda:{REGION}:")) else { return false };
    let Some((account, tail)) = rest.split_once(":network-connector:") else { return false };
    let (name, version) = match tail.split_once(':') {
        Some((n, v)) => (n, Some(v)),
        None => (tail, None),
    };
    let digits = |v: &str| !v.is_empty() && v.bytes().all(|c| c.is_ascii_digit());
    account.len() == 12
        && digits(account)
        && (1..=64).contains(&name.len())
        && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        && version.is_none_or(|v| digits(v) && v.len() <= 10)
}

/// Is `ip` an IPv4 address in RFC 1918 space (10/8, 172.16/12, 192.168/16)?
#[must_use]
pub fn is_rfc1918(ip: &str) -> bool {
    // `Ipv4Addr` refuses octets with leading zeros (no octal ambiguity).
    ip.parse::<std::net::Ipv4Addr>().is_ok_and(|a| a.is_private())
}

/// Is `ip` an address the platform's own resolver can have: a private (RFC
/// 1918) or link-local IPv4, or an IPv6 address in the VPC's `fd00:ec2::/32`
/// (`fd00:ec2::253`)? The address class only, never an acceptance: a public
/// resolver that answers a `vpc` VM is open DNS. No zone (`%eth0`), no
/// brackets, no surrounding spaces, no IPv4 leading zeros: exactly what
/// `IpAddr` parses (zero-padded IPv6 groups, `fd00:0ec2::0253`, are fine).
#[must_use]
pub fn is_platform_address(ip: &str) -> bool {
    ip.parse::<std::net::IpAddr>().is_ok_and(|a| is_platform_ip(&a))
}

fn is_platform_ip(a: &std::net::IpAddr) -> bool {
    match a {
        std::net::IpAddr::V4(a) => a.is_private() || a.is_link_local(),
        std::net::IpAddr::V6(a) => a.segments()[0] == 0xfd00 && a.segments()[1] == 0x0ec2,
    }
}

impl AwsCfg {
    /// The S5 keys `ai-env vm|lab|egress|proxy` and doctor rely on: a set
    /// `egress_connector_arn` must be [`is_connector_arn`], a set
    /// `proxy_private_ip` must be [`is_rfc1918`]. Checked by those commands
    /// only, never by [`BridgeConfig::parse`] (the wrapper routes on a file
    /// S1–S4 already accepted). A violation is exit 1 naming the key.
    pub fn validate_egress(&self) -> Result<(), BridgeError> {
        if let Some(arn) = self.egress_connector_arn.as_deref().filter(|a| !a.trim().is_empty()) {
            if !is_connector_arn(arn) {
                return Err(BridgeError::Config(format!(
                    "[aws].egress_connector_arn = {arn:?}: expected arn:aws:lambda:{REGION}:<12-digit account>:network-connector:<name>[:<version>] (run `make infra-status WRITE=1`)"
                )));
            }
        }
        if let Some(ip) = self.proxy_private_ip.as_deref().filter(|a| !a.trim().is_empty()) {
            if !is_rfc1918(ip) {
                return Err(BridgeError::Config(format!("[aws].proxy_private_ip = {ip:?}: expected an RFC 1918 IPv4 address (10/8, 172.16/12, 192.168/16)")));
            }
        }
        Ok(())
    }
}

/// Where `ai-env vm` gets the runtime principal's AWS credentials
/// (`[aws].credentials`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialsSource {
    /// `credentials/aws.env`, an ai-env container sealed to `[creds].key`,
    /// unsealed in-process (one Touch ID per command).
    Container,
    /// Exactly this profile of `~/.aws/{config,credentials}`.
    Profile(String),
}

impl CredentialsSource {
    /// `"container"` or `"profile:<name>"` (`<name>` of `[A-Za-z0-9_.-]`);
    /// anything else is a config error naming the key.
    pub fn parse(value: &str) -> Result<CredentialsSource, BridgeError> {
        if value == "container" {
            return Ok(CredentialsSource::Container);
        }
        match value.strip_prefix("profile:") {
            Some(name) if !name.is_empty() && name.len() <= 128 && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-')) => {
                Ok(CredentialsSource::Profile(name.to_string()))
            }
            _ => Err(BridgeError::Config(format!("[aws].credentials = {value:?}: expected \"container\" or \"profile:<name>\""))),
        }
    }
}

impl VmCfg {
    /// The ranges `ai-env vm`/`lab` need (plan §2.8 timing budgets). Checked by
    /// those commands only, never by [`BridgeConfig::parse`]: the wrapper
    /// routes on a file S1–S3 already accepted.
    pub fn validate(&self) -> Result<(), BridgeError> {
        let bad = |key: &str, why: &str| Err(BridgeError::Config(format!("[vm].{key}: {why}")));
        if self.max_concurrent == 0 {
            return bad("max_concurrent", "must be at least 1");
        }
        if !(1..=28_800).contains(&self.max_duration_s) {
            return bad("max_duration_s", "must be 1..=28800 (the service maximum, 8 h)");
        }
        if !(300..=28_800).contains(&self.max_idle_s) {
            return bad("max_idle_s", "must be 300..=28800 (plan §2.8: suspending sooner costs more than it saves)");
        }
        if self.suspended_s.is_some_and(|s| s == 0 || s > 28_800) {
            return bad("suspended_s", "must be 1..=28800");
        }
        if self.memory_mib == 0 {
            return bad("memory_mib", "must be positive");
        }
        // S10: the continuity keys' ranges; their warnings are P0's to log.
        self.validate_continuity()?;
        self.prewarm_mode().map(|_| ())
    }

    /// S10 (§5): the ranges of `max_readdress` (0..=10), `park_after_s`
    /// (30..=3600 when set) and `migrate_before_wall_s` (1 to 59 refused:
    /// 0 turns migration off, a value at or past `max_duration_s` too, see
    /// [`VmCfg::migrate_margin`]): `Config` (exit 1) naming the key. The
    /// warnings: a margin above half of `max_duration_s` and below it (a
    /// wall migration then waits for half of the wall:
    /// [`VmCfg::wall_migration_margin`]).
    pub fn validate_continuity(&self) -> Result<Vec<String>, BridgeError> {
        let bad = |key: &str, why: String| Err(BridgeError::Config(format!("[vm].{key}: {why}")));
        if self.max_readdress > MAX_READDRESS {
            return bad("max_readdress", format!("{} is outside 0..={MAX_READDRESS}", self.max_readdress));
        }
        if let Some(s) = self.park_after_s.filter(|s| !PARK_AFTER_S.contains(s)) {
            return bad("park_after_s", format!("{s} is outside {}..={} (unset: [vm].max_idle_s)", PARK_AFTER_S.start(), PARK_AFTER_S.end()));
        }
        let margin = self.migrate_before_wall_s;
        if (1..MIGRATE_MARGIN_MIN_S).contains(&margin) {
            return bad("migrate_before_wall_s", format!("{margin} is under {MIGRATE_MARGIN_MIN_S} s: 0 turns migration off, else at least {MIGRATE_MARGIN_MIN_S}"));
        }
        let mut warnings = Vec::new();
        if margin > self.max_duration_s / 2 && margin < self.max_duration_s {
            warnings.push(format!("[vm].migrate_before_wall_s {margin} s is over half of [vm].max_duration_s {} s: a wall migration then waits for half of it", self.max_duration_s));
        }
        Ok(warnings)
    }

    /// S10 M5: how long a chat stays quiet before it parks: `park_after_s`,
    /// else `max_idle_s`.
    #[must_use]
    pub fn park_after(&self) -> std::time::Duration {
        std::time::Duration::from_secs(u64::from(self.park_after_s.unwrap_or(self.max_idle_s)))
    }

    /// S10 L6: the wall migration's margin, `None` when there is no
    /// migration: `migrate_before_wall_s` 0, or at least `max_duration_s` (as
    /// the default 1200 with a wall of 1200 s or less). The wall's
    /// re-address then stands.
    #[must_use]
    pub fn migrate_margin(&self) -> Option<u32> {
        let margin = self.migrate_before_wall_s;
        (margin != 0 && margin < self.max_duration_s).then_some(margin)
    }

    /// S10 L6 (§14, phase 4b): when a live chat's wall migration is due: the
    /// margin ([`VmCfg::migrate_margin`]) at most half of `max_duration_s`
    /// (never under the 60 s floor), so every VM serves at least half its
    /// wall before a wall migration moves a chat off it: a margin close to
    /// the wall would otherwise migrate after every turn, each a Touch ID, a
    /// RunMicrovm and a terminate. A reopen's carry and `reuse_candidate`
    /// keep the margin itself.
    #[must_use]
    pub fn wall_migration_margin(&self) -> Option<u32> {
        self.migrate_margin().map(|m| m.min((self.max_duration_s / 2).max(MIGRATE_MARGIN_MIN_S)))
    }

    /// `prewarm_on_auth_status` as a mode, or exit 1 naming the key.
    pub fn prewarm_mode(&self) -> Result<PrewarmMode, BridgeError> {
        PrewarmMode::parse(&self.prewarm_on_auth_status)
            .ok_or_else(|| BridgeError::Config(format!("[vm].prewarm_on_auth_status = {:?}: must be \"auto\", \"always\" or \"never\"", self.prewarm_on_auth_status)))
    }
}

/// `[vm].prewarm_on_auth_status` (S8): whether the wrapper, run for exactly
/// `auth status --json` under the roots in remote mode, starts a detached
/// `ai-env vm warm --prewarm` for the workspace (one Touch ID of its own).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrewarmMode {
    /// Only when no reusable VM row exists for the workspace (a cold start; the default).
    Auto,
    /// Whenever the other conditions hold.
    Always,
    /// Never.
    Never,
}

impl PrewarmMode {
    /// `auto`, `always` or `never`; anything else is `None`.
    #[must_use]
    pub fn parse(value: &str) -> Option<PrewarmMode> {
        match value {
            "auto" => Some(PrewarmMode::Auto),
            "always" => Some(PrewarmMode::Always),
            "never" => Some(PrewarmMode::Never),
            _ => None,
        }
    }

    /// The spelling in bridge.toml.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            PrewarmMode::Auto => "auto",
            PrewarmMode::Always => "always",
            PrewarmMode::Never => "never",
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AwsCfg {
    pub region: Option<String>,
    pub credentials: String,
    pub image_arn: Option<String>,
    pub image_version: String,
    pub execution_role_arn: Option<String>,
    pub egress_connector_arn: Option<String>,
    pub proxy_private_ip: Option<String>,
    pub budget_name: Option<String>,
}

impl Default for AwsCfg {
    fn default() -> Self {
        AwsCfg {
            region: None,
            credentials: "container".into(),
            image_arn: None,
            image_version: "active".into(),
            execution_role_arn: None,
            egress_connector_arn: None,
            proxy_private_ip: None,
            budget_name: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct VmCfg {
    pub memory_mib: u32,
    pub max_duration_s: u32,
    pub max_idle_s: u32,
    pub suspended_s: Option<u32>,
    pub auto_resume: bool,
    pub reuse_per_workspace: bool,
    pub suspend_on_close: bool,
    pub max_concurrent: u32,
    pub migrate_before_wall_s: u32,
    pub prewarm_on_auth_status: String,
    pub auto_gc: bool,
    /// S10 L6: moves after a lost link per wrapper process (re-addresses and respawns; migrations are
    /// unlimited); 0 keeps S9's exit 8. 0..=10.
    pub max_readdress: u32,
    /// S10 M2: an idle chat parks. After [`VmCfg::park_after`] of quiet (no line either way, its claude's
    /// stdio quiet, the code-out trigger idle) the wrapper's session asks the VM's shim to park its claude
    /// (`park_v1`) and goes silent: no ping, no keep-alive, so the platform suspends the VM `max_idle_s`
    /// later; the next input resumes it, with no Touch ID. `false` keeps S8's keep-alive: the VM never idles
    /// while the chat is open, and a suspend under it waits `[transport].suspend_wait_s`, then exit 8.
    pub park: bool,
    /// S10 M5: seconds of quiet before a park; `None`: `max_idle_s` (a parked chat's VM then runs at most
    /// `park_after_s + max_idle_s` after its last activity). 30..=3600 when set.
    pub park_after_s: Option<u32>,
}

/// The most `[vm].max_readdress` takes (S10 §5).
const MAX_READDRESS: u32 = 10;
/// `[vm].park_after_s`'s range when set (S10 §5).
const PARK_AFTER_S: std::ops::RangeInclusive<u32> = 30..=3600;
/// The least `[vm].migrate_before_wall_s` other than 0 (S10 L6's floor).
const MIGRATE_MARGIN_MIN_S: u32 = 60;

impl Default for VmCfg {
    fn default() -> Self {
        VmCfg {
            memory_mib: 2048,
            max_duration_s: 28_800,
            max_idle_s: 300,
            suspended_s: None,
            auto_resume: true,
            reuse_per_workspace: true,
            suspend_on_close: true,
            max_concurrent: 3,
            migrate_before_wall_s: 1200,
            prewarm_on_auth_status: "auto".into(),
            auto_gc: false,
            max_readdress: 3,
            park: true,
            park_after_s: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct WrapperCfg {
    pub local_fallback: bool,
    pub strip_add_dir: bool,
    pub strip_debug: bool,
    pub env_forward: Vec<String>,
    pub env_extra: Vec<String>,
    pub initial_permission_mode: String,
    /// S8 (L1): `passthrough` (the default) or `remote`, see [`WrapperMode`];
    /// `AI_ENV_BRIDGE_MODE` overrides it. Read through [`WrapperCfg::wrapper_mode`].
    pub mode: String,
}

impl Default for WrapperCfg {
    fn default() -> Self {
        WrapperCfg {
            local_fallback: true,
            strip_add_dir: true,
            strip_debug: true,
            env_forward: [
                "CLAUDE_CODE_ENTRYPOINT",
                "CLAUDE_AGENT_SDK_VERSION",
                "CLAUDE_CODE_ENABLE_SDK_FILE_CHECKPOINTING",
                "MCP_CONNECTION_NONBLOCKING",
                "CLAUDE_CODE_ENABLE_TASKS",
                // S12 (R2): the question tool's preview format and the SDK's session-state frames, as the extension sets them.
                "CLAUDE_CODE_QUESTION_PREVIEW_FORMAT",
                "CLAUDE_CODE_SDK_READS_SESSION_STATE",
                // S13 (A6): a UserPromptSubmit hook's hook_started and hook_response frames, as extension 2.1.312 sets it.
                "CLAUDE_CODE_EMIT_USER_PROMPT_SUBMIT_HOOK_EVENTS",
                "LANG",
                "TERM",
            ]
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
            env_extra: Vec::new(),
            initial_permission_mode: "default".into(),
            mode: WrapperMode::Passthrough.name().into(),
        }
    }
}

impl WrapperCfg {
    /// `mode` as a [`WrapperMode`], or exit 1 naming the key. Checked where
    /// it is acted on (the wrapper, `wrapper install --mode`, doctor), never
    /// by [`BridgeConfig::parse`]: the wrapper routes on the file, and a bad
    /// value must not make the whole file unreadable.
    pub fn wrapper_mode(&self) -> Result<WrapperMode, BridgeError> {
        WrapperMode::parse(&self.mode).ok_or_else(|| BridgeError::Config(format!("[wrapper].mode = {:?}: must be \"passthrough\" or \"remote\"", self.mode)))
    }

    /// The `[wrapper]` values S8 acts on (`mode`); a violation is exit 1 naming the key.
    pub fn validate(&self) -> Result<(), BridgeError> {
        self.wrapper_mode().map(|_| ())
    }
}

/// `[wrapper].mode` (S8, L1): what the wrapper does with a stream-json
/// session under the roots. Everything else (subcommands, sessions outside
/// the roots) execs locally either way; the two local pump modes stay
/// `AI_ENV_BRIDGE_MODE`-only lab tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapperMode {
    /// Exec the real binary on this Mac (S1; the default).
    Passthrough,
    /// Run the session in the workspace's MicroVM; under the roots it fails
    /// closed (an exit and one line), never a silent local run.
    Remote,
}

impl WrapperMode {
    /// `passthrough` or `remote`; anything else is `None`.
    #[must_use]
    pub fn parse(value: &str) -> Option<WrapperMode> {
        match value {
            "passthrough" => Some(WrapperMode::Passthrough),
            "remote" => Some(WrapperMode::Remote),
            _ => None,
        }
    }

    /// The spelling in bridge.toml and of `wrapper install --mode`.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            WrapperMode::Passthrough => "passthrough",
            WrapperMode::Remote => "remote",
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct WorkspacesCfg {
    pub roots: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct WorkspaceCfg {
    pub path: PathBuf,
    pub branch: Option<String>,
    pub memory_mib: Option<u32>,
    pub egress_allow: Vec<String>,
    /// Deprecated by S8 D2 (the seed carries the uncommitted changes): parsed
    /// so a file that sets it still loads, never acted on; a set value earns
    /// [`WorkspaceCfg::deprecation`]'s note. [`WorkspaceCfg::seed_wip`] replaces it.
    pub seed_allow_dirty: Option<bool>,
    pub trust_repo_settings: bool,
    /// S8 D2: the seed carries the uncommitted changes (tracked, and
    /// untracked files that are not ignored) as one scanned WIP commit the
    /// VM checks out uncommitted (default true); `box seed --no-wip`
    /// overrides it for one seed.
    pub seed_wip: bool,
    /// S13 (WM-R46): the grant a remote chat's relay session token names in this workspace, over
    /// `[relay].grant`; `""` gives its chats no token. Never a `[relay].restricted` one ([`BridgeConfig::validate_relay`]).
    pub relay_grant: Option<String>,
    /// R-154: each chat of this workspace runs alone, on a VM placed for it (`VmRow.sole`, its access id), the only
    /// VMs a `[relay].restricted` grant reaches. Each chat costs a VM of its own, which counts toward
    /// `[vm].max_concurrent`, and no prewarm warms one.
    pub sole_vm: bool,
}

impl Default for WorkspaceCfg {
    fn default() -> Self {
        WorkspaceCfg {
            path: PathBuf::new(),
            branch: None,
            memory_mib: None,
            egress_allow: Vec::new(),
            seed_allow_dirty: None,
            trust_repo_settings: false,
            seed_wip: true,
            relay_grant: None,
            sole_vm: false,
        }
    }
}

impl WorkspaceCfg {
    /// The one note a workspace that still sets `seed_allow_dirty` earns
    /// (either value: S8 D2 changed what a dirty tree means), `None` otherwise.
    #[must_use]
    pub fn deprecation(&self) -> Option<String> {
        self.seed_allow_dirty.map(|_| {
            format!(
                "[[workspace]] {}: seed_allow_dirty is deprecated and ignored (S8 D2: the seed carries the uncommitted changes; seed_wip = false or box seed --no-wip leaves them on the Mac)",
                self.path.display()
            )
        })
    }
}

/// `[seed]` (S8): the caps of what a seed and a code-out carry (plan §5,
/// §7). Checked by the commands that act on them ([`SeedCfg::validate`]),
/// never by [`BridgeConfig::parse`]: the wrapper routes on the file.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct SeedCfg {
    /// The most the wrapper's own seed sends, in MiB: it runs inside Cursor's
    /// 60 s initialize window (64 MiB is about 16 s at 4 MB/s); a larger seed
    /// is left to `box seed` and the prewarm.
    pub wrapper_inline_mib: u32,
    /// The most `box seed`, `vm warm` and the prewarm send, in MiB.
    pub max_mib: u32,
    /// The largest object a seed carries, in MiB: a larger blob is a finding.
    pub max_blob_mib: u32,
    /// The most new bytes the uncommitted changes add, in MiB: more is refused
    /// (exit 9) naming the five largest files.
    pub max_wip_mib: u32,
    /// The most untracked files the uncommitted changes carry.
    pub max_untracked_files: u32,
    /// The most one code-out fetch receives, in MiB.
    pub max_fetch_mib: u32,
    /// How many `refs/wip/*` snapshots the VM, and how many
    /// `refs/remotes/box/wip/*` refs the Mac, keep (the newest); at most
    /// [`SeedCfg::KEEP_WIP_REFS_MAX`].
    pub keep_wip_refs: u32,
}

impl Default for SeedCfg {
    fn default() -> Self {
        SeedCfg { wrapper_inline_mib: 64, max_mib: 512, max_blob_mib: 64, max_wip_mib: 64, max_untracked_files: 5000, max_fetch_mib: 256, keep_wip_refs: 64 }
    }
}

impl SeedCfg {
    /// The largest value a MiB cap may take: the shim takes a seed body of at most 1 GiB.
    pub const MIB_MAX: u32 = 1024;
    /// The most `keep_wip_refs`: a code-out names at most
    /// `wire::workspace::HAVES_MAX` object ids as the Mac's, the box tips
    /// among them, with room left for the Mac's HEAD, the seeded head and a
    /// few branches.
    pub const KEEP_WIP_REFS_MAX: u32 = crate::wire::workspace::HAVES_MAX as u32 - 8;

    /// Every cap within its range, and the wrapper's and the WIP's within
    /// `max_mib`; a violation is exit 1 naming the key.
    pub fn validate(&self) -> Result<(), BridgeError> {
        let bad = |key: &str, why: String| Err(BridgeError::Config(format!("[seed].{key}: {why}")));
        let ranges: [(&str, u32, std::ops::RangeInclusive<u32>); 7] = [
            ("wrapper_inline_mib", self.wrapper_inline_mib, 1..=Self::MIB_MAX),
            ("max_mib", self.max_mib, 1..=Self::MIB_MAX),
            ("max_blob_mib", self.max_blob_mib, 1..=Self::MIB_MAX),
            ("max_wip_mib", self.max_wip_mib, 1..=Self::MIB_MAX),
            ("max_untracked_files", self.max_untracked_files, 1..=100_000),
            ("max_fetch_mib", self.max_fetch_mib, 1..=Self::MIB_MAX),
            ("keep_wip_refs", self.keep_wip_refs, 1..=Self::KEEP_WIP_REFS_MAX),
        ];
        for (key, value, range) in ranges {
            if !range.contains(&value) {
                return bad(key, format!("{value} is outside {}..={}", range.start(), range.end()));
            }
        }
        for (key, value) in [("wrapper_inline_mib", self.wrapper_inline_mib), ("max_wip_mib", self.max_wip_mib)] {
            if value > self.max_mib {
                return bad(key, format!("{value} is more than [seed].max_mib ({})", self.max_mib));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct CredsCfg {
    pub mode: String,
    pub deliver: String,
    pub key: String,
    /// How long one Touch ID may take before the unseal gives up (S7;
    /// `bridge::unseal`). The default is
    /// [`DEFAULT_UNSEAL_TIMEOUT_S`](crate::bridge::unseal::DEFAULT_UNSEAL_TIMEOUT_S).
    pub unseal_timeout_s: u64,
}

impl Default for CredsCfg {
    fn default() -> Self {
        CredsCfg { mode: "setup-token".into(), deliver: "fd".into(), key: "ai-env-bridge".into(), unseal_timeout_s: crate::bridge::unseal::DEFAULT_UNSEAL_TIMEOUT_S }
    }
}

impl CredsCfg {
    /// The values S7 acts on, checked by the credential path before anything
    /// is unsealed, and shown by `ai-env doctor` — never by `Ctx::load`, so a
    /// `[creds]` value never blocks a command that carries no credential (the
    /// audit's finding). Only the Tier-A mode is built (Tier B is a policy
    /// refusal, exit 9, as plan S7 says), only the two delivery shapes exist,
    /// and the Touch ID budget is within
    /// [`UNSEAL_TIMEOUT_RANGE`](crate::bridge::unseal::UNSEAL_TIMEOUT_RANGE).
    pub fn validate(&self) -> Result<(), BridgeError> {
        let bad = |key: &str, why: String| Err(BridgeError::Config(format!("[creds].{key}: {why}")));
        match self.mode.as_str() {
            "setup-token" => {}
            "reverse-refresh" => return Err(BridgeError::Policy("[creds].mode \"reverse-refresh\" (Tier B) is not built: use \"setup-token\"".into())),
            other => return bad("mode", format!("{other:?} is not a credential mode (setup-token)")),
        }
        if !matches!(self.deliver.as_str(), "fd" | "env") {
            return bad("deliver", format!("{:?} is neither \"fd\" nor \"env\"", self.deliver));
        }
        if self.key.trim().is_empty() {
            return bad("key", "names no keystore key".into());
        }
        let range = crate::bridge::unseal::UNSEAL_TIMEOUT_RANGE;
        if !range.contains(&self.unseal_timeout_s) {
            return bad("unseal_timeout_s", format!("{} is outside {}..={}", self.unseal_timeout_s, range.start(), range.end()));
        }
        Ok(())
    }

    /// The Touch ID budget as a duration.
    #[must_use]
    pub fn unseal_budget(&self) -> std::time::Duration {
        std::time::Duration::from_secs(self.unseal_timeout_s)
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct EgressCfg {
    pub require: bool,
    pub disable_nonessential: bool,
    /// The operator's recorded acceptance of the platform resolvers they
    /// tested (S5): `egress::credential_gate` passes a `platform-dns:<ip>[,…]`
    /// verdict only when it names these and nothing else; without a resolver
    /// named only `no-dns` passes ([`EgressCfg::accepted_resolvers`]).
    pub accept_platform_dns: AcceptPlatformDns,
}

impl Default for EgressCfg {
    fn default() -> Self {
        EgressCfg { require: true, disable_nonessential: true, accept_platform_dns: AcceptPlatformDns::default() }
    }
}

/// `[egress].accept_platform_dns`: `false` (or absent), the resolver tested
/// (`"fd00:ec2::253"`), or a list of them. `true` (S5's first form) still
/// parses — the wrapper routes on bridge.toml, so the value already written
/// must keep parsing (an older binary cannot read the string form: install
/// before editing) — but names no resolver and so accepts nothing; doctor and
/// every `vm`/`lab`/`egress check` command say so with the line to write. Any
/// other type is a parse error naming the forms.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(untagged, expecting = "a platform resolver address (\"fd00:ec2::253\"), a list of them, or false")]
pub enum AcceptPlatformDns {
    Flag(bool),
    One(String),
    Many(Vec<String>),
}

impl Default for AcceptPlatformDns {
    fn default() -> Self {
        AcceptPlatformDns::Flag(false)
    }
}

/// What the legacy `accept_platform_dns = true` means now, as every message
/// about it starts.
pub const TRUE_ACCEPTS_NOTHING: &str = "[egress].accept_platform_dns = true accepts no resolver (it names none)";

impl EgressCfg {
    /// The entries of `accept_platform_dns` as written (none for either flag).
    fn pinned_entries(&self) -> &[String] {
        match &self.accept_platform_dns {
            AcceptPlatformDns::Flag(_) => &[],
            AcceptPlatformDns::One(s) => std::slice::from_ref(s),
            AcceptPlatformDns::Many(v) => v,
        }
    }

    /// The first entry that is not a platform resolver's address, with why.
    fn bad_entry(&self) -> Option<(&str, &'static str)> {
        self.pinned_entries().iter().find_map(|e| match e.parse::<std::net::IpAddr>() {
            Err(_) => Some((e.as_str(), "not an IP address (name the platform resolver you tested by its address, as `ai-env lab run dns-path` prints it: \"fd00:ec2::253\")")),
            Ok(ip) if !is_platform_ip(&ip) => Some((e.as_str(), "not a platform resolver (a private or link-local IPv4, or fd00:ec2::/32; a public resolver that answers is open DNS, never acceptable)")),
            Ok(_) => None,
        })
    }

    /// The platform resolvers the operator named, parsed (so `FD00:0EC2::0253`
    /// is `fd00:ec2::253`): empty for `false` and for `true`, and empty when
    /// any entry is invalid — a half-applied list must never widen anything.
    #[must_use]
    pub fn accepted_resolvers(&self) -> Vec<std::net::IpAddr> {
        if self.bad_entry().is_some() {
            return Vec::new();
        }
        let mut out: Vec<std::net::IpAddr> = Vec::new();
        for ip in self.pinned_entries().iter().filter_map(|e| e.parse::<std::net::IpAddr>().ok()) {
            if !out.contains(&ip) {
                out.push(ip);
            }
        }
        out
    }

    /// Every entry an IP address of the platform's class
    /// ([`is_platform_address`]). Checked by `ai-env vm|lab|egress check`
    /// (`vm::cmd::Ctx::load`) and doctor, never by [`BridgeConfig::parse`]: the
    /// wrapper routes on the file. A violation is exit 1 naming the key.
    pub fn validate(&self) -> Result<(), BridgeError> {
        match (self.bad_entry(), &self.accept_platform_dns) {
            (None, _) => Ok(()),
            (Some((e, why)), AcceptPlatformDns::Many(_)) => Err(BridgeError::Config(format!("[egress].accept_platform_dns lists {e:?}: {why}"))),
            (Some((e, why)), _) => Err(BridgeError::Config(format!("[egress].accept_platform_dns = {e:?}: {why}"))),
        }
    }

    /// The legacy `accept_platform_dns = true`: it parses, and accepts nothing.
    #[must_use]
    pub fn names_no_resolver(&self) -> bool {
        self.accept_platform_dns == AcceptPlatformDns::Flag(true)
    }

    /// What the configuration in force accepts, for every message that
    /// explains an acceptance or a refusal (the credential gate, `egress
    /// check` and its `--if-needed` note, `lab run dns-path`, doctor).
    #[must_use]
    pub fn dns_acceptance(&self) -> String {
        if let Some((e, why)) = self.bad_entry() {
            return format!("[egress].accept_platform_dns is invalid and accepts nothing ({e:?}: {why})");
        }
        if self.names_no_resolver() {
            return format!("{TRUE_ACCEPTS_NOTHING}: name the one you tested, accept_platform_dns = \"<ip>\"");
        }
        let accepted = self.accepted_resolvers();
        if accepted.is_empty() {
            return "[egress].accept_platform_dns accepts no platform resolver (only no-dns passes)".to_string();
        }
        format!("[egress].accept_platform_dns accepts only {}", accepted.iter().map(ToString::to_string).collect::<Vec<_>>().join(", "))
    }
}

/// `[review] tripwires settings_policy` — the two scan lists `box review`,
/// seed and `make image-zip` read. Both default to files under the bridge
/// root, so an empty table is the documented setup.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ReviewCfg {
    pub tripwires: Option<PathBuf>,
    pub settings_policy: Option<PathBuf>,
}

impl ReviewCfg {
    /// `[review].tripwires` | `<root>/tripwires.txt`.
    #[must_use]
    pub fn tripwires_path(&self, paths: &Paths) -> PathBuf {
        self.tripwires.clone().unwrap_or_else(|| paths.root.join("tripwires.txt"))
    }

    /// `[review].settings_policy` | `<root>/settings-policy.txt`.
    #[must_use]
    pub fn settings_policy_path(&self, paths: &Paths) -> PathBuf {
        self.settings_policy.clone().unwrap_or_else(|| paths.root.join("settings-policy.txt"))
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct PanelCfg {
    pub port: u16,
    pub enabled: bool,
}

impl Default for PanelCfg {
    fn default() -> Self {
        PanelCfg { port: 7391, enabled: false }
    }
}

/// `[transport]` (S6): how `vm exec` and `vm attach` keep their `/agent` socket.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TransportCfg {
    /// `proactive` (default): 10 min before the endpoint token expires, mint
    /// and open a second socket, then close the first; `lazy`: a new token
    /// only at the next reconnect (safe when probe e1 recorded `survives`).
    pub rotation: Rotation,
    /// `http` (default): a bearer-less `GET /health` every max_idle/3 while a
    /// spawn is attached and unfinished keeps the VM from idling into
    /// suspend; `frames`: pings only (when probe e5 shows frames count).
    pub keepalive: Keepalive,
    /// After the VM was suspended under a client (`event hook_suspend`), how
    /// long `vm exec`, `vm attach` and a wrapper session with `[vm].park =
    /// false` wait for someone to resume the VM — they never resume one
    /// themselves — before exit 8 (10..=3600). S10: a parking wrapper session
    /// never gives up on it: it waits with no socket for its next input,
    /// which resumes the VM (or, when the shim had not parked its spawn, for
    /// the VM running again).
    pub suspend_wait_s: u32,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Rotation {
    #[default]
    Proactive,
    Lazy,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Keepalive {
    #[default]
    Http,
    Frames,
}

impl Default for TransportCfg {
    fn default() -> Self {
        TransportCfg { rotation: Rotation::Proactive, keepalive: Keepalive::Http, suspend_wait_s: 600 }
    }
}

impl TransportCfg {
    pub fn validate(&self) -> Result<(), BridgeError> {
        if !(10..=3600).contains(&self.suspend_wait_s) {
            return Err(BridgeError::Config(format!("[transport].suspend_wait_s = {} is outside 10..=3600", self.suspend_wait_s)));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct BridgeConfig {
    pub aws: AwsCfg,
    pub vm: VmCfg,
    pub wrapper: WrapperCfg,
    pub workspaces: WorkspacesCfg,
    #[serde(rename = "workspace")]
    pub workspace_overrides: Vec<WorkspaceCfg>,
    pub creds: CredsCfg,
    pub egress: EgressCfg,
    pub review: ReviewCfg,
    pub panel: PanelCfg,
    pub transport: TransportCfg,
    pub seed: SeedCfg,
    /// S9: `[transcript]`, a remote chat's view on this Mac.
    pub transcript: TranscriptCfg,
    /// S11: `[claude]`, how this Mac follows the Claude Code versions Cursor installs.
    pub claude: ClaudeCfg,
    /// S13: `[relay]`, this Mac's side of the relay.
    pub relay: RelayCfg,
    /// `[agent_scope.NAME]`: what an agent token of that name may read ([`BridgeConfig::agent_scope`] checks one).
    pub agent_scope: std::collections::BTreeMap<String, AgentScopeCfg>,
}

/// `[agent_scope.NAME]`: the sources, ops and limits of a token that `ai-env relay token mint NAME` signs, in the three
/// classes of `ai_env_source::scope`. The rules of all of them together are what `ai-env relay token-key publish` lets this
/// Mac's signing key open. Its grammar is checked where a scope is used, never by [`BridgeConfig::parse`]: a slip in one
/// must not stop the chats.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct AgentScopeCfg {
    /// SQL sources: `{ source = "shop-db", ops = ["query"], tables = ["shop.orders"] }`.
    pub db: Vec<DbEntry>,
    /// Log sources: `{ source = "app-logs", ops = ["read"], units = ["app.service"], lookback_s = 3600, lines = 200 }`.
    pub logs: Vec<LogsEntry>,
    /// Every other kind: `{ source = "shop-api", ops = ["get"], paths = ["/v1/orders"] }`.
    pub url: Vec<UrlEntry>,
}

/// `[relay]` (S13): this Mac's side of the relay. Checked by [`BridgeConfig::validate_relay`] where it is used (`ai-env
/// relay keygen|pubkey|agent|access`, the panel; the spawn's token checks its two ids), never by
/// [`BridgeConfig::parse`], as [`TranscriptCfg`] is (WM-R46). An older build refuses a file that sets a key it does
/// not know (`restricted`, R-153; `[[workspace]].sole_vm`, R-154).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct RelayCfg {
    /// This Mac's id: its worker's id in /ai-env/relay/workers, its token signer's id, its tokens' caller_id.
    pub worker_id: String,
    /// The grant a remote chat's session token names unless its [[workspace]] names relay_grant; empty: no token, and no
    /// call of the chat reaches a source. With one, what opens a source is an agent token (`[agent_scope]`), not the grant.
    pub grant: String,
    /// relay agent's life in hours, 1 to 24.
    pub agent_hours: u32,
    /// The grants the panel offers each remote chat, and the only ones `ai-env relay access --allow` takes (R-149):
    /// at most [`RelayCfg::OFFER_MAX`] ids, none holding a `.` (a panel form's value refuses one), none twice.
    pub offer: Vec<String>,
    /// The relay this Mac's tokens are for, their `aud`: the relay's own `AI_ENV_RELAY_ID` (R-137).
    pub relay_id: String,
    /// R-153: the offered grants a chat reaches only from a VM placed for it alone (`[[workspace]].sole_vm`), through
    /// this Mac's second token signer, [`RelayCfg::sole_id`]: each in `offer`, none twice, never `grant` nor a
    /// `[[workspace]].relay_grant` (a token's own grant is every chat's of its workspace). The sources that their rules name
    /// open to an agent token only in a chat that is approved one: the relay learns those rules from `ai-env relay token-key
    /// publish`, which a change here needs again.
    pub restricted: Vec<String>,
}

impl Default for RelayCfg {
    fn default() -> Self {
        RelayCfg { worker_id: "mac".into(), grant: String::new(), agent_hours: 12, offer: Vec::new(), relay_id: ai_env_worker::session::SESSION_AUD.into(), restricted: Vec::new() }
    }
}

impl RelayCfg {
    /// The longest life `ai-env relay agent` takes (LD-WM13: an unsealed key should not outlive a working day).
    pub const AGENT_HOURS_MAX: u32 = 24;
    /// The most grants `offer` names (R-149): as many as an access entry holds.
    pub const OFFER_MAX: usize = ai_env_worker::policy::ACCESS_GRANTS_MAX;
    /// R-153: what [`RelayCfg::sole_id`] adds to `worker_id`.
    pub const SOLE_SUFFIX: &'static str = "-sole";
    /// R-153: the longest `worker_id` (59): one that leaves room for [`RelayCfg::SOLE_SUFFIX`] in an id of 64 characters.
    pub const WORKER_ID_MAX: usize = ai_env_worker::ai_env_source::names::NAME_MAX - Self::SOLE_SUFFIX.len();

    /// R-153: the id of this Mac's second token signer, `<worker_id>-sole`: the only one bound to the `restricted`
    /// grants, which the relay agent signs with only for a chat on a VM placed for it alone.
    #[must_use]
    pub fn sole_id(&self) -> String {
        Self::sole_id_of(&self.worker_id)
    }

    /// R-155: [`RelayCfg::sole_id`] of the worker id `worker_id` (the one a container's notes or an agent's keys name).
    #[must_use]
    pub fn sole_id_of(worker_id: &str) -> String {
        format!("{worker_id}{}", Self::SOLE_SUFFIX)
    }

    /// `worker_id` and `relay_id` ids, `grant` empty or an id (WM-R1: 1 to 64 of `[a-z0-9._-]`, starting with `[a-z0-9]`),
    /// `agent_hours` 1 to 24, `offer` at most 16 ids with no `.`, none twice (R-149); R-153: `worker_id` at most 59
    /// characters (its sole signer's id is an id too), and each `restricted` grant in `offer`, never twice, never `grant`;
    /// else `Config` naming the key (exit 1). [`BridgeConfig::validate_relay`] adds the workspaces' own grants.
    pub fn validate(&self) -> Result<(), BridgeError> {
        use ai_env_worker::globs::valid_id;
        let rule = ai_env_worker::ai_env_source::names::NAME_RULE;
        if !valid_id(&self.worker_id) {
            return Err(BridgeError::Config(format!("[relay].worker_id = {:?} is not an id ({rule})", crate::wire::redact::scrub(&self.worker_id))));
        }
        if self.worker_id.len() > Self::WORKER_ID_MAX {
            return Err(BridgeError::Config(format!(
                "[relay].worker_id = {:?} leaves no room for its sole signer's id {:?}: at most {} characters",
                crate::wire::redact::scrub(&self.worker_id),
                crate::wire::redact::scrub(&self.sole_id()),
                Self::WORKER_ID_MAX
            )));
        }
        if !self.grant.is_empty() && !valid_id(&self.grant) {
            return Err(BridgeError::Config(format!("[relay].grant = {:?} is not an id ({rule}; empty: no token)", crate::wire::redact::scrub(&self.grant))));
        }
        if !(1..=Self::AGENT_HOURS_MAX).contains(&self.agent_hours) {
            return Err(BridgeError::Config(format!("[relay].agent_hours = {} is outside 1..={}", self.agent_hours, Self::AGENT_HOURS_MAX)));
        }
        if !valid_id(&self.relay_id) {
            return Err(BridgeError::Config(format!("[relay].relay_id = {:?} is not an id ({rule})", crate::wire::redact::scrub(&self.relay_id))));
        }
        if self.offer.len() > Self::OFFER_MAX {
            return Err(BridgeError::Config(format!("[relay].offer names {} grants, over {}", self.offer.len(), Self::OFFER_MAX)));
        }
        for (i, grant) in self.offer.iter().enumerate() {
            let shown = crate::wire::redact::scrub(grant);
            if !valid_id(grant) {
                return Err(BridgeError::Config(format!("[relay].offer[{i}] = {shown:?} is not an id ({rule})")));
            }
            if grant.contains('.') {
                return Err(BridgeError::Config(format!("[relay].offer[{i}] = {shown:?} holds a `.`, which a panel form refuses: name a grant without one")));
            }
            if self.offer[..i].contains(grant) {
                return Err(BridgeError::Config(format!("[relay].offer[{i}] = {shown:?} is named twice")));
            }
        }
        for (i, grant) in self.restricted.iter().enumerate() {
            let shown = crate::wire::redact::scrub(grant);
            if !self.offer.contains(grant) {
                return Err(BridgeError::Config(format!("[relay].restricted[{i}] = {shown:?} is not in [relay].offer: a restricted grant is one the chats' approvals name")));
            }
            if self.restricted[..i].contains(grant) {
                return Err(BridgeError::Config(format!("[relay].restricted[{i}] = {shown:?} is named twice")));
            }
            if *grant == self.grant {
                return Err(BridgeError::Config(format!("[relay].restricted[{i}] = {shown:?} is [relay].grant, which every chat's token names: a restricted grant reaches a chat only through its approval")));
            }
        }
        Ok(())
    }

    /// R-153: whether `grant` is one of `restricted`.
    #[must_use]
    pub fn is_restricted(&self, grant: &str) -> bool {
        self.restricted.iter().any(|g| g == grant)
    }
}

/// `[claude]` (S11): how this Mac follows the Claude Code versions Cursor installs.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct ClaudeCfg {
    /// D5: a wrapper that sees an unadmitted version starts its admission detached (`ai-env claude admit <v>
    /// --auto`), which runs only when Docker answers; `false`: only `ai-env claude admit` or `update` admits.
    pub auto_admit: bool,
}

impl Default for ClaudeCfg {
    fn default() -> Self {
        ClaudeCfg { auto_admit: true }
    }
}

/// `[transcript]` (S9): what this Mac keeps of a remote chat whose
/// transcript is kept in S3. The inline cap of a chat begun on this Mac is
/// the constant `wire::s3::INLINE_MAX`, not a key.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TranscriptCfg {
    /// Messages in a remote chat's view on the Mac (a user prompt, or one assistant reply collapsed): 1 to 50.
    pub view_messages: u32,
}

impl Default for TranscriptCfg {
    fn default() -> Self {
        TranscriptCfg { view_messages: crate::wire::view::VIEW_MESSAGES_DEFAULT }
    }
}

impl TranscriptCfg {
    /// `view_messages` from 1 to `wire::view::VIEW_MESSAGES_MAX`, else
    /// `Config` naming the key (exit 1). Run where the view is built, never
    /// by `BridgeConfig::parse`: a bad value must not make the wrapper's
    /// file unreadable.
    pub fn validate(&self) -> Result<(), BridgeError> {
        let max = crate::wire::view::VIEW_MESSAGES_MAX;
        if !(1..=max).contains(&self.view_messages) {
            return Err(BridgeError::Config(format!("[transcript].view_messages = {} is outside 1..={max}", self.view_messages)));
        }
        Ok(())
    }
}

impl BridgeConfig {
    pub fn parse(text: &str) -> Result<Self, BridgeError> {
        let cfg: BridgeConfig = toml::from_str(text).map_err(|e| BridgeError::Config(format!("bridge.toml: {e}")))?;
        if let Some(r) = &cfg.aws.region {
            if r != REGION {
                return Err(BridgeError::Config(format!(
                    "[aws].region = {r:?} but the MicroVM bridge is pinned to {REGION} (eu-west-3 is not supported)"
                )));
            }
        }
        Ok(cfg)
    }

    /// `Ok(None)` when the file does not exist.
    pub fn load(paths: &Paths) -> Result<Option<Self>, BridgeError> {
        match std::fs::read_to_string(&paths.config) {
            Ok(text) => Self::parse(&text).map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(BridgeError::Config(format!("cannot read {}: {e}", paths.config.display()))),
        }
    }

    /// Every approved workspace root: `[workspaces].roots` followed by each
    /// `[[workspace]].path`, without duplicates, in file order. The pinned
    /// region lives in `bridge::api::region` (the only SDK-typed value), so
    /// this module stays SDK-free for the wrapper binary.
    #[must_use]
    pub fn roots(&self) -> Vec<&Path> {
        let mut out: Vec<&Path> = Vec::new();
        for r in self.workspaces.roots.iter().chain(self.workspace_overrides.iter().map(|w| &w.path)) {
            if !r.as_os_str().is_empty() && !out.contains(&r.as_path()) {
                out.push(r.as_path());
            }
        }
        out
    }

    /// One budget covers running + suspended unless overridden.
    #[must_use]
    pub fn suspended_s(&self) -> u32 {
        self.vm.suspended_s.unwrap_or(self.vm.max_duration_s)
    }

    /// Is `path` under one of the approved workspace roots?
    #[must_use]
    pub fn under_roots(&self, path: &Path) -> bool {
        self.workspaces.roots.iter().any(|r| path.starts_with(r))
    }

    /// R-153: `[relay]` as [`RelayCfg::validate`] checks it, and no `[[workspace]].relay_grant` that is
    /// `[relay].restricted` (a workspace's own grant is the one every token of its chats names, on any VM);
    /// else `Config` naming the key, the workspace by its path (exit 1). Every user of `[relay]` checks it this way
    /// (`ai-env relay keygen|pubkey|agent|access`, the panel), never [`BridgeConfig::parse`].
    pub fn validate_relay(&self) -> Result<(), BridgeError> {
        self.relay.validate()?;
        for w in &self.workspace_overrides {
            if let Some(grant) = w.relay_grant.as_deref().filter(|g| self.relay.is_restricted(g)) {
                return Err(BridgeError::Config(format!(
                    "[[workspace]] {}: relay_grant = {:?} is in [relay].restricted: a restricted grant is never a token's own, it reaches a chat only through its approval",
                    w.path.display(),
                    crate::wire::redact::scrub(grant)
                )));
            }
        }
        Ok(())
    }

    /// The scope `[agent_scope.<name>]`, checked: its name an id without a `.` (it becomes a variable's name), then
    /// `Scope::check`; else `Config` naming the table and the field, never a value of it.
    pub fn agent_scope(&self, name: &str) -> Result<Scope, BridgeError> {
        let shown = crate::wire::redact::scrub(name);
        let Some(cfg) = self.agent_scope.get(name) else {
            let known: Vec<&str> = self.agent_scope.keys().map(String::as_str).collect();
            let known = if known.is_empty() { "no [agent_scope] table".to_string() } else { format!("[agent_scope] of {}", known.join(", ")) };
            return Err(BridgeError::Config(format!("no [agent_scope.{shown}] in bridge.toml, which has {known}")));
        };
        if !ai_env_worker::globs::valid_id(name) || name.contains('.') {
            return Err(BridgeError::Config(format!("[agent_scope.{shown}]: its name is not an id without a `.` ({})", ai_env_worker::ai_env_source::names::NAME_RULE)));
        }
        let scope = Scope { db: cfg.db.clone(), logs: cfg.logs.clone(), url: cfg.url.clone() };
        scope.check().map_err(|why| BridgeError::Config(format!("[agent_scope.{shown}]: {why}")))?;
        Ok(scope)
    }

    /// The `source/op` rules of every `[agent_scope]` table, sorted, each once: what this Mac's signing key must be allowed.
    pub fn agent_ceiling(&self) -> Result<Vec<String>, BridgeError> {
        let mut rules = std::collections::BTreeSet::new();
        for name in self.agent_scope.keys() {
            rules.extend(self.agent_scope(name)?.rules());
        }
        Ok(rules.into_iter().collect())
    }

    /// R-155: the grants this Mac's sole signer ([`RelayCfg::sole_id`]) is bound to, sorted, each once, as `ai-env relay
    /// allow --grants` writes them: `[relay].grant` and every `sole_vm` workspace's own `relay_grant` (a sole-signed token
    /// names one of these, and the relay refuses a token whose own grant its signer does not hold, R-135), and every
    /// `[relay].offer` id, the restricted ones among them (what an approval adds, R-145). A name that is no id mints
    /// nothing and is left out. `ai-env relay keygen` prints them in the sole signer's command.
    #[must_use]
    pub fn sole_signer_grants(&self) -> Vec<String> {
        let own = self.workspace_overrides.iter().filter(|w| w.sole_vm).filter_map(|w| w.relay_grant.as_deref());
        let named: std::collections::BTreeSet<&str> = std::iter::once(self.relay.grant.as_str()).chain(own).chain(self.relay.offer.iter().map(String::as_str)).filter(|g| ai_env_worker::globs::valid_id(g)).collect();
        named.into_iter().map(str::to_string).collect()
    }

    /// R-157: [`BridgeConfig::sole_signer_grants`]' twin for this Mac's session key's signer (`[relay].worker_id`), sorted,
    /// each once: `[relay].grant` and every workspace's own `relay_grant` (its tokens name one of these on any VM a chat
    /// shares), and every `[relay].offer` id but the restricted ones, which it must never reach. A name that is no id is
    /// left out. `ai-env relay allow --token-signer` names them in its refusal of a set that reaches a restricted grant.
    #[must_use]
    pub fn session_signer_grants(&self) -> Vec<String> {
        let own = self.workspace_overrides.iter().filter_map(|w| w.relay_grant.as_deref());
        let offered = self.relay.offer.iter().map(String::as_str).filter(|g| !self.relay.is_restricted(g));
        let named: std::collections::BTreeSet<&str> = std::iter::once(self.relay.grant.as_str()).chain(own).chain(offered).filter(|g| ai_env_worker::globs::valid_id(g)).collect();
        named.into_iter().map(str::to_string).collect()
    }
}

/// A note when `AWS_REGION`/`AWS_DEFAULT_REGION` disagree with the pin.
#[must_use]
pub fn env_region_warning() -> Option<String> {
    for var in ["AWS_REGION", "AWS_DEFAULT_REGION"] {
        if let Ok(v) = std::env::var(var) {
            if !v.is_empty() && v != REGION {
                return Some(format!("env {var}={v} ignored (region pinned to {REGION})"));
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_derive_state_dirs() {
        let p = Paths::from_root_and_env(PathBuf::from("/r"), None);
        assert_eq!(p.config, PathBuf::from("/r/bridge.toml"));
        assert_eq!(p.census(), PathBuf::from("/r/logs/census.jsonl"));
        assert_eq!(p.wrapper_log(), PathBuf::from("/r/logs/wrapper.log"));
        assert_eq!(p.sessions(), PathBuf::from("/r/state/sessions"));
        assert_eq!(p.scratch(), PathBuf::from("/r/state/scratch"));
        assert_eq!(p.audit(), PathBuf::from("/r/audit.jsonl"));
        assert_eq!(p.probes(), PathBuf::from("/r/lab/probes.jsonl"));
        assert_eq!(p.credentials(), PathBuf::from("/r/credentials"));
        assert_eq!(p.aws_env(), PathBuf::from("/r/credentials/aws.env"));
        assert_eq!(p.ops_env(), PathBuf::from("/r/credentials/ops.env"));
        assert_eq!(p.infra_state(), PathBuf::from("/r/state/infra.toml"));
        assert_eq!(p.egress_lock(), PathBuf::from("/r/state/egress.lock"));
        assert_eq!(p.egress_verified(), PathBuf::from("/r/state/egress-verified.toml"));
        let sid = "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
        assert_eq!(p.transcripts(), PathBuf::from("/r/state/transcripts"));
        assert_eq!(p.transcript_dir(sid), PathBuf::from(format!("/r/state/transcripts/{sid}")));
        assert_eq!(p.transcript_manifest(sid), PathBuf::from(format!("/r/state/transcripts/{sid}/manifest.toml")));
        assert_eq!(p.transcript_stage(sid), PathBuf::from(format!("/r/state/transcripts/{sid}/stage.toml")));
        assert_eq!(p.transcript_origin(sid), PathBuf::from(format!("/r/state/transcripts/{sid}/origin")));
        assert_eq!(p.transcript_lock(sid), PathBuf::from(format!("/r/state/transcripts/{sid}.lock")));
        // S10 (§6.5): `session migrate`'s request beside the session's row, the reconcile's lock and stamp.
        assert_eq!(p.session_migrate_request(sid), PathBuf::from(format!("/r/state/sessions/{sid}.migrate.json")));
        assert_eq!(p.gc_lock(), PathBuf::from("/r/state/gc.lock"));
        assert_eq!(p.gc_stamp(), PathBuf::from("/r/state/gc.stamp"));
        // R-154: beside the session rows, never among them (a row's name is its uuid).
        assert_eq!(p.sessions_lock(), PathBuf::from("/r/state/sessions.lock"));
        // S11: the gzip spool (part C), the claude records and binaries, the argv markers (part A).
        assert_eq!(p.transcript_spool(sid), PathBuf::from(format!("/r/state/transcripts/{sid}/spool")));
        assert_eq!(p.claude_dir(), PathBuf::from("/r/state/claude"));
        assert_eq!(p.claude_record("2.1.308"), PathBuf::from("/r/state/claude/2.1.308.toml"));
        assert_eq!(p.claude_bin_dir("2.1.308"), PathBuf::from("/r/state/claude/2.1.308"));
        assert_eq!(p.claude_bin("2.1.308"), PathBuf::from("/r/state/claude/2.1.308/claude"));
        assert_eq!(p.claude_lock("2.1.308"), PathBuf::from("/r/state/claude/2.1.308.lock"));
        assert_eq!(p.claude_records_lock(), PathBuf::from("/r/state/claude/records.lock"));
        assert_eq!(p.argv_dropped_marker("2.1.308", "--x"), PathBuf::from("/r/state/argv-dropped/2.1.308/--x"));
        // S12 (C1): the live tests' cost rows.
        assert_eq!(p.test_runs(), PathBuf::from("/r/state/test-runs"));
    }

    /// S11 (A §6.1): `[claude]` holds `auto_admit` alone, true by default (no table needed); any other key
    /// is refused, as an S10 build refuses the table.
    #[test]
    fn the_claude_table_and_its_default() {
        assert!(BridgeConfig::parse("").unwrap().claude.auto_admit);
        assert_eq!(ClaudeCfg::default(), ClaudeCfg { auto_admit: true });
        assert!(!BridgeConfig::parse("[claude]\nauto_admit = false\n").unwrap().claude.auto_admit);
        assert!(BridgeConfig::parse("[claude]\n").unwrap().claude.auto_admit, "an empty table keeps the default");
        assert!(BridgeConfig::parse("[claude]\nkeep = 3\n").is_err(), "the keep counts are constants, not keys");
        assert!(BridgeConfig::parse("[claude]\nauto_admit = \"yes\"\n").is_err());
    }

    /// `[agent_scope.NAME]` is parsed as it stands and checked where it is used: a slip in one stops neither the file nor the
    /// other scopes, and its text names the table and the field, never a value.
    #[test]
    fn an_agent_scope_is_checked_where_it_is_used() {
        let text = "[agent_scope.app-logs]\nlogs = [{ source = \"app-logs\", ops = [\"tail\"], units = [\"example.service\"], lookback_s = 3600, lines = 200 }]\n\
            [agent_scope.shop]\ndb = [{ source = \"shop-*\", ops = [\"query\"], tables = [\"shop.orders\"] }]\nurl = [{ source = \"shop-api\", ops = [\"get\"], paths = [\"/v1/orders\"] }]\n";
        let cfg = BridgeConfig::parse(text).unwrap();
        assert_eq!(cfg.agent_scope("shop").unwrap().rules(), ["shop-*/query", "shop-api/get"]);
        assert_eq!(cfg.agent_ceiling().unwrap(), ["app-logs/tail", "shop-*/query", "shop-api/get"]);
        assert_eq!(BridgeConfig::default().agent_ceiling().unwrap(), Vec::<String>::new());
        assert_eq!(cfg.agent_scope("other").unwrap_err().to_string(), "config: no [agent_scope.other] in bridge.toml, which has [agent_scope] of app-logs, shop");
        for (table, why) in [
            ("[agent_scope.x]\n", "[agent_scope.x]: no entry in db, logs and url"),
            ("[agent_scope.x]\ndb = [{ source = \"Shop DB\", ops = [\"query\"] }]\n", "[agent_scope.x]: db[0]"),
            ("[agent_scope.\"x.y\"]\ndb = [{ source = \"shop\", ops = [\"query\"] }]\n", "[agent_scope.x.y]: its name is not an id without a `.`"),
        ] {
            let cfg = BridgeConfig::parse(&format!("{text}{table}")).unwrap();
            let name = if table.contains("x.y") { "x.y" } else { "x" };
            let e = cfg.agent_scope(name).unwrap_err().to_string();
            assert!(e.contains(why) && !e.contains("Shop DB"), "{e}");
            assert!(cfg.agent_scope("shop").is_ok() && cfg.agent_ceiling().is_err());
        }
        assert!(BridgeConfig::parse("[agent_scope.x]\ntables = []\n").is_err(), "an unknown key is a slip in the file");
    }

    /// S13 (WM-T34, WM-R46): `[relay]` defaults to the worker id `mac`, no grant and a 12 h agent, with no table;
    /// its keys and a workspace's `relay_grant` read back; an unknown `[relay]` key refuses the file; `validate`,
    /// never the parse, refuses a worker id or a grant that is not an id and hours outside 1 to 24, naming the
    /// key; the four paths sit under the root.
    #[test]
    fn the_relay_section_parses_and_validates() {
        let d = BridgeConfig::parse("").unwrap().relay;
        assert_eq!((d.worker_id.as_str(), d.grant.as_str(), d.agent_hours), ("mac", "", 12));
        assert_eq!(d.relay_id, "ai-env-relay", "R-137: the relay's own default");
        assert_eq!(BridgeConfig::parse("[relay]\nrelay_id = \"relay-b\"\n").unwrap().relay.relay_id, "relay-b");
        assert_eq!(d, RelayCfg::default());
        d.validate().unwrap();
        let cfg = BridgeConfig::parse("[relay]\nworker_id = \"mac-b\"\ngrant = \"default\"\n\n[[workspace]]\npath = \"/w\"\nrelay_grant = \"\"\n").unwrap();
        assert_eq!((cfg.relay.worker_id.as_str(), cfg.relay.grant.as_str(), cfg.relay.agent_hours), ("mac-b", "default", 12));
        assert_eq!(cfg.workspace_overrides[0].relay_grant.as_deref(), Some(""), "a workspace's own empty grant: no token");
        cfg.relay.validate().unwrap();
        assert_eq!(BridgeConfig::parse("[[workspace]]\npath = \"/w\"\n").unwrap().workspace_overrides[0].relay_grant, None);
        assert!(BridgeConfig::parse("[relay]\nworker = \"mac\"\n").is_err(), "an unknown [relay] key");
        for (body, key) in [("worker_id = \"A\"", "[relay].worker_id"), ("grant = \"a b\"", "[relay].grant"), ("agent_hours = 0", "[relay].agent_hours"), ("agent_hours = 25", "[relay].agent_hours"), ("relay_id = \"Relay B\"", "[relay].relay_id"), ("relay_id = \"\"", "[relay].relay_id")] {
            let r = BridgeConfig::parse(&format!("[relay]\n{body}\n")).unwrap_or_else(|e| panic!("{body}: the parse never validates [relay]: {e}")).relay;
            let e = r.validate().unwrap_err();
            assert!(matches!(&e, BridgeError::Config(m) if m.starts_with(key)), "{body}: {e}");
            assert_eq!(crate::errors::CliError::from(e).exit_code(), 1, "{body}");
        }
        for ok in ["agent_hours = 1", "agent_hours = 24", "grant = \"example-grant\"", "worker_id = \"w1\"", "relay_id = \"relay-b\"", "offer = []", "offer = [\"g-a\", \"g_b\"]", "grant = \"no-grant\""] {
            BridgeConfig::parse(&format!("[relay]\n{ok}\n")).unwrap().relay.validate().unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        // R-149: `offer` defaults to none and names at most 16 ids, each once, none with a `.`.
        assert!(d.offer.is_empty(), "no grant offered by default");
        assert_eq!(BridgeConfig::parse("[relay]\noffer = [\"g-a\", \"g-b\"]\n").unwrap().relay.offer, ["g-a", "g-b"]);
        let of = |n: usize| (0..n).map(|i| format!("\"g-{i}\"")).collect::<Vec<_>>().join(", ");
        BridgeConfig::parse(&format!("[relay]\noffer = [{}]\n", of(16))).unwrap().relay.validate().unwrap();
        for (body, want) in [
            (format!("offer = [{}]", of(17)), "[relay].offer names 17 grants, over 16".to_string()),
            ("offer = [\"G\"]".to_string(), format!("[relay].offer[0] = \"G\" is not an id ({})", ai_env_worker::ai_env_source::names::NAME_RULE)),
            ("offer = [\"g-a\", \"g.b\"]".to_string(), "[relay].offer[1] = \"g.b\" holds a `.`, which a panel form refuses: name a grant without one".to_string()),
            ("offer = [\"g-a\", \"g-a\"]".to_string(), "[relay].offer[1] = \"g-a\" is named twice".to_string()),
        ] {
            let e = BridgeConfig::parse(&format!("[relay]\n{body}\n")).unwrap_or_else(|e| panic!("{body}: {e}")).relay.validate().unwrap_err();
            assert!(matches!(&e, BridgeError::Config(m) if *m == want), "{body}: {e}");
        }
        let p = Paths::from_root_and_env(PathBuf::from("/r"), None);
        assert_eq!(p.relay_access_cache(), PathBuf::from("/r/state/relay-access.json"));
        assert_eq!(p.relay_worker_env(), PathBuf::from("/r/credentials/relay-worker.env"));
        assert_eq!(p.relay_agent_socket(), PathBuf::from("/r/state/relay-agent.sock"));
        assert_eq!(p.relay_agent_lock(), PathBuf::from("/r/state/relay-agent.lock"));
        assert_eq!(p.relay_lock(), PathBuf::from("/r/state/relay.lock"));
    }

    /// R-153: `[relay].restricted` names none by default and reads back; `validate` (and
    /// `validate_relay` with it) refuses a restricted grant not in `offer`, one named twice, one that is
    /// `[relay].grant`, and a worker id over 59 characters (no room for its sole signer's id), each naming the key
    /// (exit 1); `[[workspace]].sole_vm` is off by default; `validate_relay` also refuses a workspace's own grant that
    /// is restricted, naming the workspace's path (exit 1), and passes a restricted grant no token names.
    #[test]
    fn restricted_grants_are_offered_ones_never_a_tokens_own() {
        let d = BridgeConfig::parse("").unwrap();
        assert!(d.relay.restricted.is_empty() && !d.relay.is_restricted("g-a"));
        assert_eq!((d.relay.sole_id(), RelayCfg::WORKER_ID_MAX), ("mac-sole".to_string(), 59));
        d.validate_relay().unwrap();
        assert!(!BridgeConfig::parse("[[workspace]]\npath = \"/w\"\n").unwrap().workspace_overrides[0].sole_vm, "off by default");
        assert!(!WorkspaceCfg::default().sole_vm);
        let ok = BridgeConfig::parse("[relay]\ngrant = \"no-grant\"\noffer = [\"g-a\", \"g-b\"]\nrestricted = [\"g-b\"]\n\n[[workspace]]\npath = \"/w\"\nsole_vm = true\nrelay_grant = \"g-a\"\n").unwrap();
        assert_eq!(ok.relay.restricted, ["g-b"]);
        assert!(ok.relay.is_restricted("g-b") && !ok.relay.is_restricted("g-a") && ok.workspace_overrides[0].sole_vm);
        ok.validate_relay().unwrap();
        assert!(BridgeConfig::parse("[relay]\nrestricted = \"g-b\"\n").is_err(), "a list of ids");
        assert!(BridgeConfig::parse("[[workspace]]\npath = \"/w\"\nsole_vm = \"yes\"\n").is_err());
        let id = |n: usize| "w".repeat(n);
        BridgeConfig::parse(&format!("[relay]\nworker_id = {:?}\n", id(59))).unwrap().validate_relay().unwrap();
        for (body, want) in [
            (format!("worker_id = {:?}", id(60)), format!("[relay].worker_id = {:?} leaves no room for its sole signer's id {:?}: at most 59 characters", id(60), format!("{}-sole", id(60)))),
            ("offer = [\"g-a\"]\nrestricted = [\"g-b\"]".to_string(), "[relay].restricted[0] = \"g-b\" is not in [relay].offer: a restricted grant is one the chats' approvals name".to_string()),
            ("offer = [\"g-a\", \"g-b\"]\nrestricted = [\"g-b\", \"g-b\"]".to_string(), "[relay].restricted[1] = \"g-b\" is named twice".to_string()),
            (
                "grant = \"g-a\"\noffer = [\"g-a\"]\nrestricted = [\"g-a\"]".to_string(),
                "[relay].restricted[0] = \"g-a\" is [relay].grant, which every chat's token names: a restricted grant reaches a chat only through its approval".to_string(),
            ),
        ] {
            let cfg = BridgeConfig::parse(&format!("[relay]\n{body}\n")).unwrap_or_else(|e| panic!("{body}: the parse never validates [relay]: {e}"));
            for e in [cfg.relay.validate().unwrap_err(), cfg.validate_relay().unwrap_err()] {
                assert!(matches!(&e, BridgeError::Config(m) if *m == want), "{body}: {e}");
                assert_eq!(crate::errors::CliError::from(e).exit_code(), 1, "{body}");
            }
        }
        // A workspace's own grant is every one of its chats' token's: never a restricted one, named by its path.
        let text = "[relay]\noffer = [\"g-a\", \"g-b\"]\nrestricted = [\"g-b\"]\n\n[[workspace]]\npath = \"/w/a\"\nrelay_grant = \"g-a\"\n\n[[workspace]]\npath = \"/w/b\"\nsole_vm = true\nrelay_grant = \"g-b\"\n";
        let cfg = BridgeConfig::parse(text).unwrap();
        cfg.relay.validate().unwrap();
        let e = cfg.validate_relay().unwrap_err();
        assert!(matches!(&e, BridgeError::Config(m) if m == "[[workspace]] /w/b: relay_grant = \"g-b\" is in [relay].restricted: a restricted grant is never a token's own, it reaches a chat only through its approval"), "{e}");
        assert_eq!(crate::errors::CliError::from(e).exit_code(), 1);
        // `[relay]`'s own refusal comes first.
        let bad = BridgeConfig::parse("[relay]\nagent_hours = 0\noffer = [\"g-b\"]\nrestricted = [\"g-b\"]\n\n[[workspace]]\npath = \"/w\"\nrelay_grant = \"g-b\"\n").unwrap();
        assert!(bad.validate_relay().unwrap_err().to_string().contains("[relay].agent_hours = 0"));
    }

    /// R-155: the sole signer's id is `<worker_id>-sole`, and its grants, sorted and each once, are `[relay].grant`, the
    /// own grant of each `sole_vm` workspace (never another's, and `""` none) and every offered id, the restricted ones
    /// among them; a name that is no id is left out, and with none of them the set is empty. R-157: the session key's
    /// signer's are `[relay].grant`, every workspace's own grant and the offered ids but the restricted ones.
    #[test]
    fn the_sole_signer_reaches_the_sole_workspaces_and_the_offered_grants() {
        assert_eq!((RelayCfg::sole_id_of("mac-b"), BridgeConfig::default().relay.sole_id()), ("mac-b-sole".to_string(), "mac-sole".to_string()));
        assert!(BridgeConfig::default().sole_signer_grants().is_empty(), "nothing named");
        let text = "[relay]\ngrant = \"no-grant\"\noffer = [\"g-o\", \"g-r\", \"g-a\"]\nrestricted = [\"g-r\"]\n\n[[workspace]]\npath = \"/w/shared\"\nrelay_grant = \"g-shared\"\n\n[[workspace]]\npath = \"/w/sole\"\nsole_vm = true\nrelay_grant = \"g-w\"\n\n[[workspace]]\npath = \"/w/off\"\nsole_vm = true\nrelay_grant = \"\"\n\n[[workspace]]\npath = \"/w/again\"\nsole_vm = true\nrelay_grant = \"g-o\"\n";
        let cfg = BridgeConfig::parse(text).unwrap();
        cfg.validate_relay().unwrap();
        assert_eq!(cfg.sole_signer_grants(), ["g-a", "g-o", "g-r", "g-w", "no-grant"]);
        // R-157: the session key's signer, its twin: every workspace's own grant, the shared one's too, and never a
        // restricted id.
        assert_eq!(cfg.session_signer_grants(), ["g-a", "g-o", "g-shared", "g-w", "no-grant"]);
        let cfg = BridgeConfig::parse("[relay]\ngrant = \"Not An Id\"\n\n[[workspace]]\npath = \"/w\"\nsole_vm = true\n").unwrap();
        assert!(cfg.sole_signer_grants().is_empty(), "{:?}", cfg.sole_signer_grants());
        assert!(cfg.session_signer_grants().is_empty(), "{:?}", cfg.session_signer_grants());
    }

    /// S10 (§5): `max_readdress` (3), `park` (on) and `park_after_s` (unset:
    /// `max_idle_s`) by default, and their ranges, refused through
    /// `VmCfg::validate` too, naming the key; `migrate_before_wall_s` 1 to 59
    /// refused, 0 and a margin at or past `max_duration_s` no migration and no
    /// error; a margin over half the wall a warning only.
    #[test]
    fn the_s10_vm_keys_and_their_ranges() {
        let d = BridgeConfig::parse("").unwrap().vm;
        assert_eq!((d.max_readdress, d.park, d.park_after_s), (3, true, None));
        assert_eq!(d.park_after(), std::time::Duration::from_secs(300), "unset: max_idle_s");
        assert_eq!((d.validate_continuity().unwrap(), d.migrate_margin()), (Vec::<String>::new(), Some(1200)));
        d.validate().unwrap();
        let of = |body: &str| BridgeConfig::parse(&format!("[vm]\n{body}")).unwrap().vm;
        let set = of("max_readdress = 0\npark = false\npark_after_s = 60\n");
        assert_eq!((set.max_readdress, set.park, set.park_after()), (0, false, std::time::Duration::from_secs(60)));
        set.validate().unwrap();
        for ok in ["max_readdress = 10", "park_after_s = 30", "park_after_s = 3600", "migrate_before_wall_s = 0", "migrate_before_wall_s = 60"] {
            of(&format!("{ok}\n")).validate().unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for (body, key) in [
            ("max_readdress = 11", "[vm].max_readdress: 11 is outside 0..=10"),
            ("park_after_s = 29", "[vm].park_after_s: 29 is outside 30..=3600"),
            ("park_after_s = 3601", "[vm].park_after_s: 3601 is outside 30..=3600"),
            ("migrate_before_wall_s = 1", "[vm].migrate_before_wall_s: 1 is under 60 s"),
            ("migrate_before_wall_s = 59", "[vm].migrate_before_wall_s: 59 is under 60 s"),
        ] {
            let vm = of(&format!("{body}\n"));
            let e = vm.validate_continuity().unwrap_err();
            assert!(matches!(&e, BridgeError::Config(m) if m.contains(key)), "{body}: {e}");
            let through = vm.validate().unwrap_err().to_string();
            assert!(through.contains(key), "VmCfg::validate refuses it too: {body}: {through}");
            assert_eq!(crate::errors::CliError::from(e).exit_code(), 1);
        }
        // No migration: 0, or a margin at or past the wall (the default 1200 with a wall of 1200 s or less).
        assert_eq!(of("migrate_before_wall_s = 0\n").migrate_margin(), None);
        let short = of("max_duration_s = 900\n");
        assert_eq!((short.migrate_margin(), short.validate_continuity().unwrap()), (None, Vec::<String>::new()), "S9's 900 s wall with the default margin");
        short.validate().unwrap();
        assert_eq!(of("max_duration_s = 1200\n").migrate_margin(), None);
        assert_eq!(of("max_duration_s = 1201\n").migrate_margin(), Some(1200));
        // A live chat's wall migration waits for half the wall (the floor kept); a reopen's carry keeps the margin.
        assert_eq!((d.wall_migration_margin(), of("max_duration_s = 1201\n").wall_migration_margin()), (Some(1200), Some(600)));
        assert_eq!((of("max_duration_s = 1800\n").wall_migration_margin(), of("max_duration_s = 100\nmigrate_before_wall_s = 60\n").wall_migration_margin()), (Some(900), Some(60)));
        assert_eq!((of("migrate_before_wall_s = 0\n").wall_migration_margin(), short.wall_migration_margin()), (None, None), "no migration: none");
        // Over half the wall and under it: a warning, no error.
        let early = of("max_duration_s = 2000\nmigrate_before_wall_s = 1200\n");
        let warnings = early.validate_continuity().unwrap();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains("[vm].migrate_before_wall_s 1200 s is over half of [vm].max_duration_s 2000 s: a wall migration then waits for half of it"), "{warnings:?}");
        assert_eq!((early.migrate_margin(), early.wall_migration_margin()), (Some(1200), Some(1000)));
        early.validate().unwrap();
        assert!(of("max_duration_s = 2400\nmigrate_before_wall_s = 1200\n").validate_continuity().unwrap().is_empty(), "half exactly: no warning");
        assert!(BridgeConfig::parse("[vm]\npark_after = 60\n").is_err(), "an unknown key is still refused");
    }

    /// S9: `[transcript]` takes `view_messages` alone (10 unless set); a
    /// value out of 1..=50 still parses (the wrapper reads its file) and is
    /// refused where the view is built.
    #[test]
    fn the_transcript_table_takes_view_messages_and_validates_it_apart() {
        assert_eq!(BridgeConfig::default().transcript.view_messages, 10);
        assert_eq!(BridgeConfig::parse("[transcript]\nview_messages = 20\n").unwrap().transcript.view_messages, 20);
        let zero = BridgeConfig::parse("[transcript]\nview_messages = 0\n").unwrap();
        assert!(zero.transcript.validate().unwrap_err().to_string().contains("[transcript].view_messages = 0 is outside 1..=50"));
        assert!(TranscriptCfg { view_messages: 51 }.validate().is_err() && TranscriptCfg { view_messages: 50 }.validate().is_ok());
        assert!(BridgeConfig::parse("[transcript]\ninline_mib = 64\n").unwrap_err().to_string().contains("inline_mib"), "the inline cap is no key");
    }

    #[test]
    fn connector_arns_of_the_pinned_region_only() {
        for good in [
            "arn:aws:lambda:eu-central-1:123456789012:network-connector:ai-env-egress",
            "arn:aws:lambda:eu-central-1:123456789012:network-connector:ai-env-egress:3",
            "arn:aws:lambda:eu-central-1:123456789012:network-connector:A_b-9",
            &format!("arn:aws:lambda:eu-central-1:123456789012:network-connector:{}", "n".repeat(64)),
        ] {
            assert!(is_connector_arn(good), "{good}");
        }
        for bad in [
            "",
            "arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS",
            "arn:aws:lambda:eu-west-3:123456789012:network-connector:ai-env-egress",
            "arn:aws:lambda:eu-central-1:12345678901:network-connector:x",
            "arn:aws:lambda:eu-central-1:123456789012:network-connector:",
            "arn:aws:lambda:eu-central-1:123456789012:network-connector:a.b",
            "arn:aws:lambda:eu-central-1:123456789012:network-connector:x:",
            "arn:aws:lambda:eu-central-1:123456789012:network-connector:x:v1",
            "arn:aws:lambda:eu-central-1:123456789012:network-connector:x:1:2",
            "arn:aws:lambda:eu-central-1:123456789012:microvm-image:ai-env-agent",
            &format!("arn:aws:lambda:eu-central-1:123456789012:network-connector:{}", "n".repeat(65)),
            " arn:aws:lambda:eu-central-1:123456789012:network-connector:x",
        ] {
            assert!(!is_connector_arn(bad), "{bad}");
        }
    }

    #[test]
    fn egress_keys_are_validated_only_on_request() {
        let ok = BridgeConfig::parse("[aws]\negress_connector_arn = \"arn:aws:lambda:eu-central-1:123456789012:network-connector:ai-env-egress:1\"\nproxy_private_ip = \"10.42.0.10\"\n").unwrap();
        ok.aws.validate_egress().unwrap();
        BridgeConfig::parse("[aws]\negress_connector_arn = \"\"\n").unwrap().aws.validate_egress().unwrap();
        let managed = BridgeConfig::parse("[aws]\negress_connector_arn = \"arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS\"\n").unwrap();
        let e = managed.aws.validate_egress().unwrap_err();
        assert!(e.to_string().contains("[aws].egress_connector_arn"), "{e}");
        for ip in ["8.8.8.8", "169.254.169.254", "10.42.0", "010.42.0.10", "fd00::1", "172.32.0.1"] {
            let c = BridgeConfig::parse(&format!("[aws]\nproxy_private_ip = \"{ip}\"\n")).unwrap();
            let e = c.aws.validate_egress().unwrap_err();
            assert!(e.to_string().contains("[aws].proxy_private_ip"), "{ip}: {e}");
        }
        for ip in ["10.0.0.1", "172.16.5.4", "192.168.1.1"] {
            assert!(is_rfc1918(ip), "{ip}");
        }
    }

    /// `[egress].accept_platform_dns`: every form parses (the wrapper routes on the file), only a named platform
    /// resolver is accepted, compared parsed; `true` accepts nothing and says so; an invalid entry is refused only
    /// where it is validated, naming the key, and accepts nothing in the meantime.
    #[test]
    fn the_dns_acceptance_names_the_tested_resolver() {
        let egress = |v: &str| BridgeConfig::parse(&format!("[egress]\naccept_platform_dns = {v}\n")).unwrap().egress;
        let fd00: std::net::IpAddr = "fd00:ec2::253".parse().unwrap();
        // The legacy `true`: parses and validates, accepts nothing, and says what to write instead.
        let legacy = egress("true");
        legacy.validate().unwrap();
        assert!(legacy.names_no_resolver() && legacy.accepted_resolvers().is_empty());
        assert_eq!(legacy.dns_acceptance(), "[egress].accept_platform_dns = true accepts no resolver (it names none): name the one you tested, accept_platform_dns = \"<ip>\"");
        // Absent and false: nothing.
        for cfg in [BridgeConfig::default().egress, BridgeConfig::parse("").unwrap().egress, egress("false"), egress("[]")] {
            cfg.validate().unwrap();
            assert!(!cfg.names_no_resolver() && cfg.accepted_resolvers().is_empty(), "{cfg:?}");
            assert_eq!(cfg.dns_acceptance(), "[egress].accept_platform_dns accepts no platform resolver (only no-dns passes)");
        }
        assert_eq!(BridgeConfig::default().egress.accept_platform_dns, AcceptPlatformDns::Flag(false));
        // The tested resolver, in any spelling IpAddr reads.
        for v in ["\"fd00:ec2::253\"", "\"FD00:0EC2::0253\"", "[\"fd00:ec2::253\"]", "[\"fd00:ec2::253\", \"fd00:0ec2::253\"]"] {
            let cfg = egress(v);
            cfg.validate().unwrap();
            assert_eq!(cfg.accepted_resolvers(), [fd00], "{v}");
            assert_eq!(cfg.dns_acceptance(), "[egress].accept_platform_dns accepts only fd00:ec2::253", "{v}");
        }
        let two = egress("[\"169.254.169.253\", \"fd00:ec2::253\"]");
        two.validate().unwrap();
        assert_eq!(two.accepted_resolvers(), ["169.254.169.253".parse::<std::net::IpAddr>().unwrap(), fd00]);
        assert_eq!(two.dns_acceptance(), "[egress].accept_platform_dns accepts only 169.254.169.253, fd00:ec2::253");
        // Not a platform resolver, not an address, one bad entry in a list: refused naming the key, and nothing accepted.
        for (v, why) in [
            ("\"8.8.8.8\"", "[egress].accept_platform_dns = \"8.8.8.8\": not a platform resolver"),
            ("\"resolver\"", "[egress].accept_platform_dns = \"resolver\": not an IP address"),
            ("\"\"", "[egress].accept_platform_dns = \"\": not an IP address"),
            ("\" fd00:ec2::253\"", "not an IP address"),
            ("\"fd00:ec2::253%eth0\"", "not an IP address"),
            ("[\"fd00:ec2::253\", \"1.1.1.1\"]", "[egress].accept_platform_dns lists \"1.1.1.1\": not a platform resolver"),
        ] {
            let cfg = egress(v);
            let e = cfg.validate().unwrap_err().to_string();
            assert!(e.contains(why) && e.contains("[egress].accept_platform_dns"), "{v}: {e}");
            assert!(cfg.accepted_resolvers().is_empty() && !cfg.names_no_resolver(), "{v}: an invalid pin accepts nothing");
            assert!(cfg.dns_acceptance().starts_with("[egress].accept_platform_dns is invalid and accepts nothing ("), "{v}: {}", cfg.dns_acceptance());
        }
        // A wrong type is a parse error, as for every key, naming the forms.
        for v in ["3", "[1]", "{ ip = \"fd00:ec2::253\" }", "[\"fd00:ec2::253\", true]"] {
            let e = BridgeConfig::parse(&format!("[egress]\naccept_platform_dns = {v}\n")).unwrap_err().to_string();
            assert!(e.contains("a platform resolver address (\"fd00:ec2::253\"), a list of them, or false"), "{v}: {e}");
        }
    }

    #[test]
    fn platform_addresses_are_the_platform_resolvers_class_only() {
        for ip in ["10.42.1.2", "10.42.0.2", "172.16.0.2", "192.168.0.2", "169.254.169.253", "fd00:ec2::253", "FD00:0EC2::0253"] {
            assert!(is_platform_address(ip), "{ip}");
        }
        for ip in ["127.0.0.2", "1.1.1.1", "8.8.8.8", "::1", "fd00:ec3::253", "fd01:ec2::253", "fe80::1", "100.64.0.2", "", "x", "fd00:ec2::253%eth0", "[fd00:ec2::253]", " 10.42.1.2", "010.42.1.2"] {
            assert!(!is_platform_address(ip), "{ip}");
        }
    }

    #[test]
    fn defaults_from_empty() {
        let c = BridgeConfig::parse("").unwrap();
        assert_eq!(c.vm.memory_mib, 2048);
        assert_eq!(c.vm.max_duration_s, 28_800);
        assert_eq!(c.suspended_s(), 28_800);
        assert_eq!(c.creds.key, "ai-env-bridge");
        assert!(c.egress.require);
        assert_eq!(crate::bridge::api::region(&c).as_ref(), "eu-central-1");
    }

    /// `[creds]`, which S7 acts on: the defaults pass, and every value the
    /// credential path would act on is refused before anything is unsealed.
    #[test]
    fn creds_settings_are_checked() {
        let c = BridgeConfig::parse("").unwrap();
        assert_eq!((c.creds.mode.as_str(), c.creds.deliver.as_str(), c.creds.unseal_timeout_s), ("setup-token", "fd", 60));
        assert_eq!(c.creds.unseal_budget(), std::time::Duration::from_secs(60));
        c.creds.validate().unwrap();
        let of = |body: &str| BridgeConfig::parse(&format!("[creds]\n{body}")).unwrap().creds;
        of("deliver = \"env\"\n").validate().unwrap();
        of("unseal_timeout_s = 10\n").validate().unwrap();
        of("unseal_timeout_s = 600\n").validate().unwrap();
        let why = |body: &str| of(body).validate().unwrap_err().to_string();
        let tier_b = of("mode = \"reverse-refresh\"\n").validate().unwrap_err();
        assert!(matches!(&tier_b, BridgeError::Policy(m) if m.contains("Tier B) is not built")), "{tier_b}");
        assert_eq!(crate::errors::CliError::from(tier_b).exit_code(), 9, "plan S7: Tier B is a policy refusal");
        assert!(why("mode = \"whatever\"\n").contains("is not a credential mode"));
        assert!(why("deliver = \"stdin\"\n").contains("neither \"fd\" nor \"env\""));
        assert!(why("key = \" \"\n").contains("names no keystore key"));
        for out in ["0", "9", "601", "100000"] {
            assert!(why(&format!("unseal_timeout_s = {out}\n")).contains("outside 10..=600"), "{out}");
        }
        // An unknown key is still refused by the section's own deny_unknown_fields.
        assert!(BridgeConfig::parse("[creds]\ncache = false\n").is_err());
    }

    #[test]
    fn region_mismatch_is_error() {
        let e = BridgeConfig::parse("[aws]\nregion = \"eu-west-3\"\n").unwrap_err();
        assert!(e.to_string().contains("pinned to eu-central-1"), "{e}");
        assert!(BridgeConfig::parse("[aws]\nregion = \"eu-central-1\"\n").is_ok());
    }

    #[test]
    fn unknown_key_is_error() {
        assert!(BridgeConfig::parse("[vm]\nmemroy_mib = 4096\n").is_err());
    }

    #[test]
    fn suspended_override_and_workspaces() {
        let c = BridgeConfig::parse(
            "[vm]\nsuspended_s = 600\n[workspaces]\nroots = [\"/Users/mike/Documents/DeFi\"]\n[[workspace]]\npath = \"/Users/mike/Documents/DeFi/ai-env\"\negress_allow = [\"github.com\"]\n",
        )
        .unwrap();
        assert_eq!(c.suspended_s(), 600);
        assert!(c.under_roots(Path::new("/Users/mike/Documents/DeFi/ai-env")));
        assert!(!c.under_roots(Path::new("/tmp/x")));
        assert_eq!(c.workspace_overrides[0].egress_allow, vec!["github.com".to_string()]);
        assert_eq!(c.roots(), vec![Path::new("/Users/mike/Documents/DeFi"), Path::new("/Users/mike/Documents/DeFi/ai-env")], "[[workspace]].path counts as a root");
        let d = BridgeConfig::parse("[workspaces]\nroots = [\"/a\", \"/b\"]\n[[workspace]]\npath = \"/a\"\n[[workspace]]\npath = \"\"\n").unwrap();
        assert_eq!(d.roots(), vec![Path::new("/a"), Path::new("/b")], "deduped, empty path ignored, order kept");
        assert!(BridgeConfig::default().roots().is_empty());
    }

    #[test]
    fn paths_default_and_override() {
        let p = Paths::from_root_and_env(PathBuf::from("/r"), None);
        assert_eq!(p.config, PathBuf::from("/r/bridge.toml"));
        let q = Paths::from_root_and_env(PathBuf::from("/r"), Some(PathBuf::from("/x/b.toml")));
        assert_eq!(q.config, PathBuf::from("/x/b.toml"));
        assert_eq!(q.logs(), PathBuf::from("/r/logs"));
    }

    #[test]
    fn review_paths_override_and_default() {
        let p = Paths::from_root_and_env(PathBuf::from("/r"), None);
        let c = BridgeConfig::parse("[review]\ntripwires = \"/x/t.txt\"\n").unwrap();
        assert_eq!(c.review.tripwires, Some(PathBuf::from("/x/t.txt")));
        assert_eq!(c.review.tripwires_path(&p), PathBuf::from("/x/t.txt"));
        assert_eq!(c.review.settings_policy, None);
        assert_eq!(c.review.settings_policy_path(&p), PathBuf::from("/r/settings-policy.txt"));
        let d = BridgeConfig::parse("").unwrap();
        assert_eq!(d.review, ReviewCfg::default());
        assert_eq!(d.review.tripwires_path(&p), PathBuf::from("/r/tripwires.txt"));
        assert_eq!(d.review.settings_policy_path(&p), PathBuf::from("/r/settings-policy.txt"));
        let e = BridgeConfig::parse("[review]\nsettings_policy = \"/x/p.toml\"\n").unwrap();
        assert_eq!(e.review.settings_policy_path(&p), PathBuf::from("/x/p.toml"));
    }

    #[test]
    fn review_pre_push_hook_is_unknown() {
        let e = BridgeConfig::parse("[review]\npre_push_hook = true\n").unwrap_err();
        assert!(e.to_string().contains("pre_push_hook"), "{e}");
    }

    /// S8's state (plan §12): the workspace rows and their locks, the scratch
    /// and scan-cache directories, the quarantine, the unseal lock.
    #[test]
    fn the_s8_state_paths() {
        let p = Paths::from_root_and_env(PathBuf::from("/r"), None);
        let slug = "-Users-mike-Documents-DeFi-ai-env";
        assert_eq!(p.workspace_row(slug), PathBuf::from(format!("/r/state/workspaces/{slug}.toml")));
        assert_eq!(p.workspace_seed_lock(slug), PathBuf::from(format!("/r/state/workspaces/{slug}.seed.lock")));
        assert_eq!(p.workspace_fetch_lock(slug), PathBuf::from(format!("/r/state/workspaces/{slug}.fetch.lock")));
        assert_eq!(p.workspace_active(slug), PathBuf::from(format!("/r/state/workspaces/{slug}.active")));
        assert_eq!(p.workspace_warm_lock(slug), PathBuf::from(format!("/r/state/workspaces/{slug}.warm.lock")));
        assert_eq!(p.workspaces_rows_lock(), PathBuf::from("/r/state/workspaces/.rows.lock"));
        assert_eq!(p.unseal_lock(), PathBuf::from("/r/state/unseal.lock"));
        assert_eq!(p.tmp(), PathBuf::from("/r/state/tmp"));
        assert_eq!(p.scan_cache(), PathBuf::from("/r/state/scan-cache"));
        assert_eq!(p.quarantine(), PathBuf::from("/r/quarantine"));
        let uuid = "01926f2e-0000-7000-8000-0000000000aa";
        assert_eq!(p.quarantine_session(uuid), PathBuf::from(format!("/r/quarantine/{uuid}")));
        assert_eq!(p.workspace_lock(slug).parent(), p.workspace_row(slug).parent(), "beside S4's lock");
    }

    /// `[wrapper].mode` (S8 L1): passthrough by default; any value parses (the
    /// wrapper routes on the file), only the two names validate.
    #[test]
    fn wrapper_mode_defaults_to_passthrough_and_is_checked_where_used() {
        let c = BridgeConfig::parse("").unwrap();
        assert_eq!(c.wrapper.mode, "passthrough");
        assert_eq!(c.wrapper.wrapper_mode().unwrap(), WrapperMode::Passthrough);
        c.wrapper.validate().unwrap();
        let of = |v: &str| BridgeConfig::parse(&format!("[wrapper]\nmode = {v:?}\n")).unwrap().wrapper;
        assert_eq!(of("remote").wrapper_mode().unwrap(), WrapperMode::Remote);
        assert_eq!(of("passthrough").wrapper_mode().unwrap(), WrapperMode::Passthrough);
        for bad in ["Remote", "local-child", "local-scratch", "", " remote"] {
            let w = of(bad);
            let e = w.validate().unwrap_err().to_string();
            assert!(e.contains("[wrapper].mode") && e.contains("\"passthrough\" or \"remote\""), "{bad:?}: {e}");
            assert!(w.wrapper_mode().is_err(), "{bad:?}");
        }
        for m in [WrapperMode::Passthrough, WrapperMode::Remote] {
            assert_eq!(WrapperMode::parse(m.name()), Some(m));
        }
    }

    /// `[vm].prewarm_on_auth_status` (S8): auto, always or never, checked with the other `[vm]` ranges.
    #[test]
    fn prewarm_on_auth_status_is_auto_always_or_never() {
        let c = BridgeConfig::parse("").unwrap();
        assert_eq!(c.vm.prewarm_mode().unwrap(), PrewarmMode::Auto);
        for m in [PrewarmMode::Auto, PrewarmMode::Always, PrewarmMode::Never] {
            let vm = BridgeConfig::parse(&format!("[vm]\nprewarm_on_auth_status = {:?}\n", m.name())).unwrap().vm;
            vm.validate().unwrap();
            assert_eq!(vm.prewarm_mode().unwrap(), m);
        }
        let vm = BridgeConfig::parse("[vm]\nprewarm_on_auth_status = \"sometimes\"\n").unwrap().vm;
        let e = vm.validate().unwrap_err().to_string();
        assert!(e.contains("[vm].prewarm_on_auth_status") && e.contains("\"auto\", \"always\" or \"never\""), "{e}");
        assert!(vm.prewarm_mode().is_err());
    }

    /// `[seed]` (S8 plan §12): its defaults, every cap's range, the wrapper's
    /// and the WIP's caps within `max_mib`, no unknown key.
    #[test]
    fn the_seed_table_has_its_defaults_and_ranges() {
        let d = BridgeConfig::parse("").unwrap().seed;
        assert_eq!(d, SeedCfg { wrapper_inline_mib: 64, max_mib: 512, max_blob_mib: 64, max_wip_mib: 64, max_untracked_files: 5000, max_fetch_mib: 256, keep_wip_refs: 64 });
        d.validate().unwrap();
        let of = |body: &str| BridgeConfig::parse(&format!("[seed]\n{body}")).unwrap().seed;
        assert_eq!(of("max_mib = 1024\nkeep_wip_refs = 8\n").max_mib, 1024);
        of("max_mib = 1024\nkeep_wip_refs = 8\n").validate().unwrap();
        // The newest box/wip/* tips go out as a code-out's haves, at most HAVES_MAX of them with the heads.
        assert_eq!(SeedCfg::KEEP_WIP_REFS_MAX, 248);
        of("keep_wip_refs = 248\n").validate().unwrap();
        for (body, why) in [
            ("max_mib = 0\n", "[seed].max_mib: 0 is outside 1..=1024"),
            ("max_mib = 1025\n", "[seed].max_mib: 1025 is outside 1..=1024"),
            ("max_blob_mib = 0\n", "[seed].max_blob_mib: 0 is outside"),
            ("max_untracked_files = 100001\n", "[seed].max_untracked_files: 100001 is outside 1..=100000"),
            ("max_fetch_mib = 2048\n", "[seed].max_fetch_mib"),
            ("keep_wip_refs = 0\n", "[seed].keep_wip_refs"),
            ("keep_wip_refs = 249\n", "[seed].keep_wip_refs: 249 is outside 1..=248"),
            ("max_mib = 32\n", "[seed].wrapper_inline_mib: 64 is more than [seed].max_mib (32)"),
            ("max_wip_mib = 600\n", "[seed].max_wip_mib: 600 is more than [seed].max_mib (512)"),
        ] {
            let e = of(body).validate().unwrap_err().to_string();
            assert!(e.contains(why), "{body:?}: {e}");
        }
        assert!(BridgeConfig::parse("[seed]\nmax_bundle_mib = 64\n").is_err(), "an unknown key is refused");
    }

    /// `[[workspace]]` (S8 D2): `seed_wip` is on by default; the deprecated
    /// `seed_allow_dirty` still parses, does nothing, and earns one note.
    #[test]
    fn seed_wip_defaults_on_and_seed_allow_dirty_is_deprecated() {
        let c = BridgeConfig::parse("[[workspace]]\npath = \"/a\"\n").unwrap();
        let w = &c.workspace_overrides[0];
        assert!(w.seed_wip && w.seed_allow_dirty.is_none() && w.deprecation().is_none(), "{w:?}");
        assert!(WorkspaceCfg::default().seed_wip);
        let c = BridgeConfig::parse("[[workspace]]\npath = \"/a\"\nseed_wip = false\n").unwrap();
        assert!(!c.workspace_overrides[0].seed_wip);
        for v in ["true", "false"] {
            let c = BridgeConfig::parse(&format!("[[workspace]]\npath = \"/a\"\nseed_allow_dirty = {v}\n")).unwrap();
            let note = c.workspace_overrides[0].deprecation().unwrap_or_default();
            assert!(note.starts_with("[[workspace]] /a: seed_allow_dirty is deprecated and ignored"), "{v}: {note}");
        }
    }

    #[test]
    fn load_missing_is_none() {
        let d = tempfile::tempdir().unwrap();
        let p = Paths::from_root_and_env(d.path().to_path_buf(), None);
        assert_eq!(BridgeConfig::load(&p).unwrap(), None);
        std::fs::write(&p.config, "[panel]\nport = 1\n").unwrap();
        assert_eq!(BridgeConfig::load(&p).unwrap().unwrap().panel.port, 1);
    }
}
