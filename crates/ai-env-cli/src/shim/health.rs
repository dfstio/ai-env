//! `GET /health` — the public summary the Mac polls after `run_microvm` — and
//! the state every listener shares: options, the claude probe, the `/run`
//! record, the booting/draining flags, (S6) the spawn manager, the agent
//! registry and what the peer guard saw, and (S8) the VM's one workspace.
//! `GET /health/detail` (bearer only) adds the guard, the sockets, the
//! spawns, the listeners and the workspace. The app router puts the peer
//! guard first, then the bearer (every path but `/health` and `/agent`),
//! and answers any other path 404 behind them.
//!
//! S8's app-port routes (`wire::workspace`), each run by the agent's helper
//! (`asagent`) and served only by a shim that has one (it then names
//! `CAP_WORKSPACE_V1`; without one they answer 404, as an older shim's do):
//! `GET /transcript?rel=` (a `TranscriptStat`) and `GET /settings?path=` (a
//! `SettingsCapture`). S9's transfer routes (`shim::s3xfer`: push, pull,
//! view, tail) are mounted beside them, and `CAP_TRANSCRIPT_S3_V1` named,
//! once `s3xfer::SERVED` holds; the code port's git routes name
//! `CAP_GIT_HTTP_V1` once `gitcgi::SERVED` holds. S8's `PUT /transcript`
//! (the Mac's mirror sent up at a resume) went at the S3 cut-over: a chat's
//! transcript reaches the VM from S3 (`POST /transcript/pull`). S11's claude
//! routes (`shim::claudebin`: `POST`/`GET /claude/stage`, `POST
//! /claude/relay`) are mounted, and `CAP_CLAUDE_STAGE_V1` named, once
//! `claudebin::SERVED` holds and the cache has a store.
use crate::shim::agent::AgentRegistry;
use crate::shim::asagent::{self, AgentCmd, WorkspaceSlot};
use crate::shim::hooks::HookSource;
use crate::shim::peer::AgentGuard;
use crate::shim::spawn::{SpawnManager, SpawnOpts};
use crate::shim::state::RunState;
use crate::shim::sys::{ClockMode, RealSys, SysOps};
use crate::wire::frame::{Health, HealthDetail, HealthStatus, HookPeerSeen, CAP_CREDENTIAL_CACHE, CAP_GIT_HTTP_V1, CAP_PARK_V1, CAP_TRANSCRIPT_S3_V1, CAP_WORKSPACE_V1, STDOUT_WINDOW_BYTES, WIRE_VERSION};
use crate::wire::frame::{CAP_CLAUDE_STAGE_V1, CAP_CODEOUT_MANIFEST_V1, CAP_RELAY_V1, CAP_RELAY_V2, CAP_TRANSCRIPT_GZIP_V1, CAP_VIEW_PARENT_V1};
use crate::wire::workspace::{budget, refusal, vm_path_check, PathQuery, SettingsCapture, TranscriptStat, WsRefusal, SETTINGS_ROUTE, TRANSCRIPT_ROUTE};
use crate::wire::workspace::{TRANSCRIPT_PULL_ROUTE, TRANSCRIPT_PUSH_ROUTE, TRANSCRIPT_TAIL_ROUTE, TRANSCRIPT_VIEW_ROUTE};
use crate::wire::workspace::{CLAUDE_RELAY_ROUTE, CLAUDE_STAGE_ROUTE};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::routing::{any, get, post};
use axum::{Json, Router};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::OnceCell;

/// The one budget for `claude --version`, wherever it runs: the readiness
/// probe, `/validate`, and the Dockerfile's gate (`timeout 30`).
pub const CLAUDE_PROBE_TIMEOUT: Duration = Duration::from_secs(30);

/// PATH of the probe child (the environment is otherwise cleared).
const PROBE_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// Why a `--version` probe printed no line ([`ShimState::probe_claude`]):
/// what the binary did of itself, or what kept it from running. S11's
/// cache refuses a fetched binary as `version_mismatch` (which fails its
/// version on the Mac for good) only for the first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// It ran and judged itself: an exit status other than 0, a fault of
    /// its own ([`ended_of_itself`]), no line on stdout, or no executable
    /// at all (`ENOEXEC`).
    Ran(String),
    /// It never ran, or was stopped from outside: the throwaway HOME or its
    /// chown, the spawn's errno (but `ENOEXEC`), the timeout, any other
    /// signal (a kill, an abort). `enospc`: the disk was full.
    NotRun { why: String, enospc: bool },
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ProbeError::Ran(why) | ProbeError::NotRun { why, .. } => f.write_str(why),
        }
    }
}

/// Whether a probe's end is the binary's own doing: an exit status, or a
/// fault signal of its own (SIGSEGV, SIGILL, SIGBUS, SIGFPE, SIGTRAP,
/// SIGSYS). A kill, a termination or an abort may come from outside (the
/// OOM killer, a chat's own `pkill claude`, memory short): not judged.
pub(crate) fn ended_of_itself(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    status.signal().is_none_or(|sig| [libc::SIGSEGV, libc::SIGILL, libc::SIGBUS, libc::SIGFPE, libc::SIGTRAP, libc::SIGSYS].contains(&sig))
}

/// Who the claude probe runs as. `None` = unchanged (the shim is not root:
/// native tests on the Mac).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProbeSpec {
    pub uid: Option<u32>,
    pub gid: Option<u32>,
}

impl ProbeSpec {
    /// Drop to `uid:gid` only when we are root (PID 1 in the VM).
    #[must_use]
    pub fn for_agent(uid: u32, gid: u32) -> Self {
        if nix::unistd::geteuid().is_root() {
            ProbeSpec { uid: Some(uid), gid: Some(gid) }
        } else {
            ProbeSpec::default()
        }
    }
}

/// The cold-start warm (S10, the hidden `--cold-warm`; B0's numbers choose
/// it, plans/s10-contracts.md §13). The image's ENTRYPOINT passes no flag:
/// off.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum ColdWarm {
    /// No warm (S9's start)
    #[default]
    Off,
    /// A background read of the claude binary right after the first accepted /run (ShimState::cold_warm)
    Read,
    /// A fuller warm before /ready (not built: B0 chose no warm)
    Run,
}

impl ColdWarm {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            ColdWarm::Off => "off",
            ColdWarm::Read => "read",
            ColdWarm::Run => "run",
        }
    }
}

/// The `ai-env shim` options the handlers read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShimOpts {
    pub hook_source: HookSource,
    /// The peer guard on the app and code ports (S6).
    pub agent_guard: AgentGuard,
    pub clock: ClockMode,
    pub delay_run: u64,
    /// Prefix for every path `/validate` checks (native tests).
    pub fs_root: Option<PathBuf>,
    pub home: PathBuf,
    pub uid: u32,
    pub gid: u32,
    /// stdout window per spawn (hidden `--agent-window-bytes`).
    pub window_bytes: u64,
    /// The program the agent's workspace helper runs as `<helper> shim-io
    /// <op>` (S8 §6; W3 starts it): the shim's own binary, resolved at
    /// startup, or the hidden `--helper`. `None` (an in-process test that
    /// names none): the workspace routes cannot start a helper.
    pub helper: Option<PathBuf>,
    /// The git the helper runs (hidden `--git`, default [`GIT_DEFAULT`]).
    pub git: PathBuf,
    /// The curl the transcript transfers run (S9; hidden `--curl`, default [`CURL_DEFAULT`]).
    pub curl: PathBuf,
    /// Who curl runs as when the shim is root ([`NET_UID`], [`NET_GID`]:
    /// `ai-env-net`; the shim's own uid otherwise, the native tests).
    pub net_uid: u32,
    pub net_gid: u32,
    /// S13: the relay client (`--relay-client`, default `wire::relay::CLIENT_BIN`) and the MCP config claude gets
    /// (`--relay-mcp-config`, default `wire::relay::MCP_CONFIG`); host paths, never under `--fs-root`, as `curl`.
    pub relay_client: PathBuf,
    pub relay_mcp_config: PathBuf,
    /// The cold-start warm (S10, hidden `--cold-warm`): `read` reads the claude binary once in the background after the first accepted /run
    /// (`ShimState::cold_warm`); `run` is not built and says so. B0 chose no warm: the image passes no flag.
    pub cold_warm: ColdWarm,
}

/// The image's git, the helper's unless `--git` names another.
pub const GIT_DEFAULT: &str = "/usr/bin/git";
/// The image's curl, the transfers' unless `--curl` names another (S9).
pub const CURL_DEFAULT: &str = "/usr/bin/curl";
/// The image's `ai-env-net` user (uid and gid 999): curl runs as it, so the
/// agent (uid 1000) can read none of its descriptors, the presigned URL's.
pub const NET_UID: u32 = 999;
pub const NET_GID: u32 = 999;

impl Default for ShimOpts {
    fn default() -> Self {
        ShimOpts {
            hook_source: HookSource::Log,
            agent_guard: AgentGuard::Off,
            clock: ClockMode::Measure,
            delay_run: 0,
            fs_root: None,
            home: PathBuf::from("/Users/mike"),
            uid: 1000,
            gid: 1000,
            window_bytes: STDOUT_WINDOW_BYTES,
            helper: None,
            git: PathBuf::from(GIT_DEFAULT),
            curl: PathBuf::from(CURL_DEFAULT),
            net_uid: NET_UID,
            net_gid: NET_GID,
            relay_client: PathBuf::from(crate::wire::relay::CLIENT_BIN),
            relay_mcp_config: PathBuf::from(crate::wire::relay::MCP_CONFIG),
            cold_warm: ColdWarm::Off,
        }
    }
}

/// The ports the worker actually bound (`--*-port 0` picks a free one).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BoundPorts {
    pub hooks: u16,
    pub app: u16,
    pub code: u16,
}

pub struct ShimState {
    started: Instant,
    claude: PathBuf,
    probe: ProbeSpec,
    /// The full `--version` line of the first SUCCESSFUL probe.
    claude_line: OnceCell<String>,
    bound: AtomicBool,
    draining: AtomicBool,
    pub run: RunState,
    pub opts: ShimOpts,
    pub sys: Arc<dyn SysOps>,
    /// Held while one `/validate` runs (single flight).
    pub validating: tokio::sync::Mutex<()>,
    /// The processes `/agent` started (S6).
    pub spawns: SpawnManager,
    /// The open `/agent` sockets (S6).
    pub agents: AgentRegistry,
    /// `AWS_LAMBDA_MICROVM_IMAGE_VERSION` at worker start (`None` outside a VM).
    pub image_version: Option<String>,
    /// The last peer the guard let through, per runtime hook.
    pub hook_peers: Mutex<BTreeMap<String, HookPeerSeen>>,
    /// The last refused peer, per runtime hook.
    pub hook_refusals: Mutex<BTreeMap<String, HookPeerSeen>>,
    /// Guard refusals by port.
    pub refused: Mutex<BTreeMap<String, u64>>,
    /// The last clock report (`/run`, `/resume`), as logged.
    pub last_clock: Mutex<Option<serde_json::Value>>,
    /// Set once by [`Self::set_ports`].
    pub ports: OnceLock<BoundPorts>,
    /// The VM's one workspace (S8): the last seed's record, the lock of seed,
    /// code-out and snapshot.
    pub workspace: WorkspaceSlot,
    /// The transcript store's transfers (S9): the runs under way, the tails waiting for a hook.
    pub transfers: crate::shim::s3xfer::Transfers,
    /// S10: the guest's `MemTotal` in MiB, read once at start (`/health`).
    mem_total_mib: Option<u32>,
    /// S11: the VM's claude cache (`shim::claudebin`): disabled without a store (no root, no `--fs-root`).
    pub claude_cache: crate::shim::claudebin::ClaudeCache,
    /// S11 (LD-24): what first used this VM (a spawn, a credential frame): it is no longer fresh, and relays no
    /// claude ([`Self::fresh`]).
    used: Mutex<Option<&'static str>>,
}

impl ShimState {
    /// Listeners already bound, default options, the real machine: what the
    /// S0 `/health` tests and the in-process router tests start from.
    #[must_use]
    pub fn new(claude: PathBuf) -> Self {
        let s = Self::with(claude, ShimOpts::default(), ProbeSpec::default(), Arc::new(RealSys));
        s.set_bound();
        s
    }

    /// The binary's state: `booting` until [`Self::set_bound`].
    #[must_use]
    pub fn with(claude: PathBuf, opts: ShimOpts, probe: ProbeSpec, sys: Arc<dyn SysOps>) -> Self {
        let spawns = SpawnManager::new(SpawnOpts {
            claude: claude.clone(),
            home: opts.home.clone(),
            uid: probe.uid,
            gid: probe.gid,
            agent_uid: opts.uid,
            window_bytes: opts.window_bytes,
            sweep: cfg!(target_os = "linux") && probe.uid.is_some(),
            fs_root: opts.fs_root.clone(),
            relay: crate::shim::relay::opts_for(&opts),
        });
        // S10 (W3 #2): the last seed's record survives a shim restart.
        let workspace = WorkspaceSlot::persisted(asagent::RecordStore::for_shim(&opts));
        let mem_total_mib = sys.meminfo().and_then(|text| crate::shim::sys::parse_meminfo(&text).0).map(|kb| u32::try_from(kb / 1024).unwrap_or(u32::MAX));
        let claude_cache = crate::shim::claudebin::ClaudeCache::for_shim(&opts);
        ShimState {
            started: Instant::now(),
            claude,
            probe,
            claude_line: OnceCell::new(),
            bound: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            run: RunState::default(),
            opts,
            sys,
            validating: tokio::sync::Mutex::new(()),
            spawns,
            agents: AgentRegistry::new(),
            image_version: std::env::var("AWS_LAMBDA_MICROVM_IMAGE_VERSION").ok().filter(|v| !v.is_empty() && v.len() <= 32 && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'.')),
            hook_peers: Mutex::new(BTreeMap::new()),
            hook_refusals: Mutex::new(BTreeMap::new()),
            refused: Mutex::new(BTreeMap::new()),
            last_clock: Mutex::new(None),
            ports: OnceLock::new(),
            workspace,
            transfers: crate::shim::s3xfer::Transfers::default(),
            mem_total_mib,
            claude_cache,
            used: Mutex::new(None),
        }
    }

    /// Record the ports the worker bound (once).
    pub fn set_ports(&self, ports: BoundPorts) {
        let _ = self.ports.set(ports);
    }

    pub fn set_bound(&self) {
        self.bound.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_bound(&self) -> bool {
        self.bound.load(Ordering::SeqCst)
    }

    pub fn set_draining(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.draining.load(Ordering::SeqCst)
    }

    /// `path` (absolute, as in the VM) under `--fs-root` when set.
    #[must_use]
    pub fn at(&self, path: &Path) -> PathBuf {
        match &self.opts.fs_root {
            Some(root) => root.join(path.strip_prefix("/").unwrap_or(path)),
            None => path.to_path_buf(),
        }
    }

    /// Whether this shim serves the workspace routes (S8): it has a helper
    /// program to run them as the agent (the shim's own binary, or the
    /// hidden `--helper`). Without one it neither names
    /// [`CAP_WORKSPACE_V1`] nor serves them (404, as an older shim).
    #[must_use]
    pub fn serves_workspace(&self) -> bool {
        self.opts.helper.is_some()
    }

    /// What this shim can do beyond wire v1's core: `hello_ok.caps` and
    /// `/health`'s, in this order, each once: `credential_cache`; then, with
    /// a helper, `workspace_v1`, `git_http_v1` once the git routes are built
    /// (`gitcgi::SERVED`) and `transcript_s3_v1` once the transfers are
    /// (`s3xfer::SERVED`, S9): a route is mounted exactly when its cap is
    /// named. Then `park_v1` once the park is built (`agent::PARK_SERVED`,
    /// S10), with or without a helper. Then S11's, each under its served
    /// flag (each served since wave 1: part C's three since C1, part A's
    /// since A1): with a helper,
    /// `codeout_manifest_v1` (`code::MANIFEST_SERVED`), `view_parent_v1` and
    /// `transcript_gzip_v1` (`s3xfer::SERVED` and `s3xfer::VIEW_PARENT_SERVED`,
    /// `s3xfer::GZIP_SERVED`); then, with or without a helper,
    /// `claude_stage_v1` (`claudebin::SERVED` and a cache with a store). An
    /// S10 shim's list is a prefix of an S11 one's. Last, with or without a
    /// helper, `relay_v1` (`relay::SERVED` and its two files at start, S13),
    /// and with it `relay_v2`: this image's client takes an IPv6 address too.
    /// An S12 shim's list is a prefix of an S13 one's, that one's of this.
    #[must_use]
    pub fn caps(&self) -> Vec<String> {
        let mut caps = vec![CAP_CREDENTIAL_CACHE.to_string()];
        if self.serves_workspace() {
            caps.push(CAP_WORKSPACE_V1.to_string());
            if crate::shim::gitcgi::SERVED {
                caps.push(CAP_GIT_HTTP_V1.to_string());
            }
            if crate::shim::s3xfer::SERVED {
                caps.push(CAP_TRANSCRIPT_S3_V1.to_string());
            }
        }
        if crate::shim::agent::PARK_SERVED {
            caps.push(CAP_PARK_V1.to_string());
        }
        if self.serves_workspace() {
            if crate::shim::code::MANIFEST_SERVED {
                caps.push(CAP_CODEOUT_MANIFEST_V1.to_string());
            }
            if crate::shim::s3xfer::SERVED && crate::shim::s3xfer::VIEW_PARENT_SERVED {
                caps.push(CAP_VIEW_PARENT_V1.to_string());
            }
            if crate::shim::s3xfer::SERVED && crate::shim::s3xfer::GZIP_SERVED {
                caps.push(CAP_TRANSCRIPT_GZIP_V1.to_string());
            }
        }
        if self.serves_claude() {
            caps.push(CAP_CLAUDE_STAGE_V1.to_string());
        }
        if self.serves_relay() {
            caps.push(CAP_RELAY_V1.to_string());
            caps.push(CAP_RELAY_V2.to_string());
        }
        caps
    }

    /// Whether this shim serves S11's claude routes and runs a spawn's refs
    /// (`claudebin::SERVED` and a cache with a store): it names
    /// `claude_stage_v1` and mounts the routes exactly then.
    #[must_use]
    fn serves_claude(&self) -> bool {
        crate::shim::claudebin::SERVED && self.claude_cache.enabled()
    }

    /// S13: whether this shim runs relay sessions (`SpawnOpts.relay` is set): it names `relay_v1` and `relay_v2` exactly then.
    #[must_use]
    pub fn serves_relay(&self) -> bool {
        self.spawns.opts().relay.is_some()
    }

    /// S11 (LD-24): `what` used this VM (`spawn`: a spawn frame, before it
    /// starts; `credential`: a credential frame): from now on it is not
    /// [`Self::fresh`]. The first use is kept.
    pub fn mark_used(&self, what: &'static str) {
        let mut used = self.used.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if used.is_none() {
            *used = Some(what);
        }
    }

    /// S11 (LD-24): no spawn ran, no credential came, and the workspace
    /// holds no seed record: only such a VM relays a claude
    /// (`POST /claude/relay`, `not_fresh` otherwise).
    #[must_use]
    pub fn fresh(&self) -> bool {
        self.used.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_none() && self.workspace.record().is_none()
    }

    /// `/ready`: the three listeners are bound and one probe succeeded.
    /// `Err` lists what is still awaited.
    pub fn ready(&self) -> Result<(), Vec<&'static str>> {
        let mut waiting = Vec::new();
        if !self.is_bound() {
            waiting.push("listeners");
        }
        if self.claude_line.get().is_none() {
            waiting.push("claude");
        }
        if waiting.is_empty() { Ok(()) } else { Err(waiting) }
    }

    /// The version token of the cached probe (`2.1.283` of
    /// `2.1.283 (Claude Code)`).
    #[must_use]
    pub fn claude_version(&self) -> Option<String> {
        self.claude_line.get().and_then(|l| l.split_whitespace().next()).map(str::to_string)
    }

    /// Probe once; cache the line on success. A failure (the binary is
    /// still being unpacked at boot, say) is NOT cached: the caller retries.
    pub async fn probe_once(&self) -> Result<String, String> {
        if let Some(line) = self.claude_line.get() {
            return Ok(line.clone());
        }
        let line = self.probe_fresh().await?;
        Ok(self.claude_line.get_or_init(|| async { line }).await.clone())
    }

    /// `<claude> --version` now, never cached: [`Self::probe_version`] of
    /// the image's claude (`--claude`).
    pub async fn probe_fresh(&self) -> Result<String, String> {
        self.probe_version(&self.claude).await
    }

    /// `<path> --version` now (S11: the image's claude, and a fetched one
    /// before the cache indexes it, `shim::claudebin`): a cleared environment
    /// (a throwaway `HOME`, a fixed `PATH`), as `uid:gid` when root, stdin
    /// closed, killed after [`CLAUDE_PROBE_TIMEOUT`]. Returns the first
    /// stdout line. An EPERM from the chown or the dropped spawn names the
    /// capabilities the effective set lacks. Counted as a workspace helper
    /// while it runs (`SpawnManager::hold_helper`): the idle sweep a spawn's
    /// end starts never kills the probe, which runs as the agent too.
    pub async fn probe_version(&self, path: &Path) -> Result<String, String> {
        self.probe_claude(path).await.map_err(|e| e.to_string())
    }

    /// [`Self::probe_version`], its failure classed ([`ProbeError`]): the
    /// cache judges a fetched binary only by what the binary did itself.
    pub async fn probe_claude(&self, path: &Path) -> Result<String, ProbeError> {
        let not_run = |why: String, e: Option<&std::io::Error>| ProbeError::NotRun { why, enospc: e.is_some_and(|e| e.raw_os_error() == Some(libc::ENOSPC)) };
        let _hold = self.spawns.hold_helper(true).await;
        let home = tempfile::Builder::new().prefix("ai-env-probe-").tempdir().map_err(|e| not_run(format!("probe HOME: {e}"), Some(&e)))?;
        let dropping = self.probe.uid.is_some() || self.probe.gid.is_some();
        let hint = |e: &std::io::Error| if dropping { crate::shim::sys::eperm_hint(e, self.sys.cap_eff()) } else { String::new() };
        if dropping {
            std::os::unix::fs::chown(home.path(), self.probe.uid, self.probe.gid).map_err(|e| not_run(format!("probe HOME chown: {e}{}", hint(&e)), Some(&e)))?;
        }
        let mut cmd = tokio::process::Command::new(path);
        cmd.arg("--version")
            .env_clear()
            .env("HOME", home.path())
            .env("PATH", PROBE_PATH)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        if let Some(gid) = self.probe.gid {
            cmd.gid(gid);
        }
        if let Some(uid) = self.probe.uid {
            cmd.uid(uid);
        }
        let out = match tokio::time::timeout(CLAUDE_PROBE_TIMEOUT, cmd.output()).await {
            Err(_) => return Err(not_run(format!("timed out after {} s", CLAUDE_PROBE_TIMEOUT.as_secs()), None)),
            Ok(Err(e)) => {
                let why = format!("cannot run {}: {e}{}", path.display(), hint(&e));
                return Err(if e.raw_os_error() == Some(libc::ENOEXEC) { ProbeError::Ran(why) } else { not_run(why, Some(&e)) });
            }
            Ok(Ok(out)) => out,
        };
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let first = err.lines().next().unwrap_or("").chars().take(200).collect::<String>();
            let why = format!("{} (stderr: {})", out.status, crate::wire::redact::scrub(&first));
            return Err(if ended_of_itself(out.status) { ProbeError::Ran(why) } else { not_run(why, None) });
        }
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .next()
            .map(|l| l.trim().to_string())
            .filter(|l| !l.is_empty())
            .ok_or_else(|| ProbeError::Ran("empty --version output".into()))
    }

    pub async fn health(&self) -> Health {
        let run = self.run.view();
        let status = if self.is_draining() {
            HealthStatus::Draining
        } else if !self.is_bound() {
            HealthStatus::Booting
        } else {
            HealthStatus::Ok
        };
        let since = if run.seen { run.at.unwrap_or(self.started) } else { self.started };
        Health {
            status,
            shim_version: env!("CARGO_PKG_VERSION").to_string(),
            claude_version: self.claude_version(),
            microvm_id: run.microvm_id,
            owner: run.owner,
            created: run.created,
            boot_nonce: run.boot_nonce,
            run_hook_seen: run.seen,
            uptime_s: since.elapsed().as_secs(),
            wire: Some(WIRE_VERSION),
            caps: self.caps(),
            // S10: the guest's MemTotal, read once at start (none where /proc/meminfo is not).
            mem_total_mib: self.mem_total_mib,
        }
    }

    /// The cold-start warm (S10, `--cold-warm`; plans/s10-contracts.md
    /// §13), right after the first `/run` it accepted and never waited for:
    /// `read` reads the claude binary through once in the background (beside
    /// the Mac's seed and restore), so its pages are in memory when the
    /// first spawn starts it; `run`, the fuller warm, is not built (B0 did
    /// not point there) and says so; `off` does nothing.
    pub fn cold_warm(&self) {
        match self.opts.cold_warm {
            ColdWarm::Off => {}
            ColdWarm::Read => {
                let claude = self.claude.clone();
                drop(tokio::task::spawn_blocking(move || {
                    let started = Instant::now();
                    match read_through(&claude) {
                        Ok(bytes) => errln!("ai-env: cold-warm read {bytes} bytes of {} in {} ms", claude.display(), started.elapsed().as_millis()),
                        Err(e) => errln!("ai-env: cold-warm read of {} failed: {e}", claude.display()),
                    }
                }));
            }
            ColdWarm::Run => errln!("ai-env: cold-warm run is not built (B0 chose no fuller warm): nothing warmed"),
        }
    }

    /// `GET /health/detail`: [`Self::health`] plus the guard's counters and
    /// last hook peers, the sockets, the spawns, the last clock report and
    /// the LISTEN inventory (read now, bounded: `peer::bounded`).
    pub async fn detail(&self) -> HealthDetail {
        let (open, authenticated) = self.agents.counts();
        let (listeners, listeners_omitted) = crate::shim::peer::bounded(crate::shim::peer::listeners(), self.opts.uid);
        HealthDetail {
            health: self.health().await,
            image_version: self.image_version.clone(),
            hook_source: self.opts.hook_source.name().to_string(),
            agent_guard: self.opts.agent_guard.name().to_string(),
            refused_peers: self.refused.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone(),
            hook_peers: self.hook_peers.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone(),
            hook_refusals: self.hook_refusals.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone(),
            sockets_open: open,
            sockets_authenticated: authenticated,
            spawns: self.spawns.detail(),
            has_credentials: self.spawns.credential().has(),
            credential: self.spawns.credential_view(),
            clock: self.last_clock.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone(),
            listeners,
            listeners_omitted,
            workspace: self.serves_workspace().then(|| self.workspace.view(self.spawns.helpers())),
            claude_cache: self.claude_cache.view(),
        }
    }
}

/// Read `path` to its end, dropping the bytes (the cold-start warm): how many there were.
fn read_through(path: &Path) -> std::io::Result<u64> {
    std::io::copy(&mut std::fs::File::open(path)?, &mut std::io::sink())
}

async fn health(State(state): State<Arc<ShimState>>) -> Json<Health> {
    Json(state.health().await)
}

async fn detail(State(state): State<Arc<ShimState>>) -> Json<HealthDetail> {
    Json(state.detail().await)
}

/// 405 for a method a route does not serve (axum adds `Allow`), after
/// draining the request body like every other refusal.
pub(crate) async fn method_not_allowed(req: Request) -> StatusCode {
    crate::shim::peer::drain(req).await;
    StatusCode::METHOD_NOT_ALLOWED
}

/// The app-port router (http1 only): the public `/health` and the `/agent`
/// upgrade (which checks its method itself, after the 503s), the bearer-only
/// `/health/detail`, and 404 for the rest. Serve it with
/// `into_make_service_with_connect_info::<peer::Peer>()`.
pub fn router(state: Arc<ShimState>) -> Router {
    let mut routes = Router::new()
        .route("/health", get(health).fallback(method_not_allowed))
        .route("/health/detail", get(detail).fallback(method_not_allowed))
        .route("/agent", any(crate::shim::agent::upgrade));
    if state.serves_workspace() {
        routes = routes
            .route(TRANSCRIPT_ROUTE, get(get_transcript).fallback(method_not_allowed))
            .route(SETTINGS_ROUTE, get(get_settings).fallback(method_not_allowed));
    }
    // S9: the transcript store's transfers, as their cap is named (`caps`).
    if state.serves_workspace() && crate::shim::s3xfer::SERVED {
        use crate::shim::s3xfer;
        routes = routes
            .route(TRANSCRIPT_PUSH_ROUTE, post(s3xfer::push).fallback(method_not_allowed))
            .route(TRANSCRIPT_PULL_ROUTE, post(s3xfer::pull).fallback(method_not_allowed))
            .route(TRANSCRIPT_VIEW_ROUTE, get(s3xfer::view).fallback(method_not_allowed))
            .route(TRANSCRIPT_TAIL_ROUTE, post(s3xfer::tail).fallback(method_not_allowed));
    }
    // S11: the claude cache's routes, as their cap is named (`caps`), helper or not.
    if state.serves_claude() {
        use crate::shim::claudebin;
        routes = routes
            .route(CLAUDE_STAGE_ROUTE, post(claudebin::stage).get(claudebin::stage_state).fallback(method_not_allowed))
            .route(CLAUDE_RELAY_ROUTE, post(claudebin::relay).fallback(method_not_allowed));
    }
    // The last layer runs first: the guard, then the bearer.
    routes
        .fallback(crate::shim::auth::not_implemented)
        .layer(from_fn_with_state(state.clone(), crate::shim::auth::app_bearer))
        .layer(from_fn_with_state(state.clone(), crate::shim::peer::guard))
        .with_state(state)
}

// ---- S8: the transcript and settings routes -------------------------------------------------

/// The agent's projects directory, where its claude keeps its transcripts
/// (`CLAUDE_CONFIG_DIR` is `<home>/.claude`: `spawn`); S9's transfers
/// (`s3xfer`) run their helper ops in it too.
pub(crate) fn projects(state: &ShimState) -> std::path::PathBuf {
    state.opts.home.join(".claude").join("projects")
}

/// `GET /transcript?rel=`: the VM's copy, as the agent's projects directory
/// holds it. S9's extended stat (`?rel=&from=&fp=&subtree=`, a
/// `wire::workspace::StatQuery`): with `from`, the delta's sha256, the
/// fingerprints and the inode instead of the whole file's sha256; with
/// `subtree`, the session's files, which the helper answers in the payload
/// form (`s3xfer::run_payload`; past its caps 413 `too_large`). Without them,
/// S8's stat.
async fn get_transcript(State(state): State<Arc<ShimState>>, req: Request) -> axum::response::Response {
    let (op, started) = ("transcript-stat", Instant::now());
    let q: crate::wire::workspace::StatQuery = match crate::shim::code::query(&req) {
        Ok(q) => q,
        Err(r) => return asagent::refuse(op, started, &r),
    };
    if let Err(e) = q.check() {
        let message = if e.starts_with("the ") { e } else { format!("the stat query {e}") };
        return asagent::refuse(op, started, &WsRefusal::new(refusal::BAD_REQUEST, &message));
    }
    if state.is_draining() {
        return asagent::refuse(op, started, &asagent::AgentProcError::Draining.refusal(op));
    }
    let mut args = vec![asagent::flag("projects", projects(&state)), asagent::flag("rel", &q.rel)];
    if let Some(from) = q.from {
        args.push(asagent::flag("from", from.to_string()));
    }
    if let Some(fp) = &q.fp {
        args.push(asagent::flag("fp", fp));
    }
    if q.subtree {
        args.push("--subtree".into());
    }
    let cmd = AgentCmd { op, args, budget: budget::TRANSCRIPT, stdin: false, during_stop: false };
    if q.subtree {
        return match crate::shim::s3xfer::run_payload::<TranscriptStat>(&state, cmd).await {
            Ok(stat) => {
                asagent::log(op, 200, None, started);
                asagent::answered(200, &stat)
            }
            Err(r) => asagent::refuse(op, started, &r),
        };
    }
    let out = asagent::run_op::<TranscriptStat>(&state, cmd, None).await;
    asagent::respond(op, started, out, |_| 200)
}

/// `GET /settings?path=`: the VM claude's settings for the workspace (T8.7).
async fn get_settings(State(state): State<Arc<ShimState>>, req: Request) -> axum::response::Response {
    let (op, started) = ("settings", Instant::now());
    let q: PathQuery = match crate::shim::code::query(&req) {
        Ok(q) => q,
        Err(r) => return asagent::refuse(op, started, &r),
    };
    if let Err(e) = vm_path_check(&q.path) {
        return asagent::refuse(op, started, &WsRefusal::new(refusal::BAD_REQUEST, &format!("the workspace path {e}")));
    }
    if state.is_draining() {
        return asagent::refuse(op, started, &asagent::AgentProcError::Draining.refusal(op));
    }
    let cmd = AgentCmd { op, args: vec![asagent::flag("path", &q.path)], budget: budget::SETTINGS, stdin: false, during_stop: false };
    let out = asagent::run_op::<SettingsCapture>(&state, cmd, None).await;
    asagent::respond(op, started, out, |_| 200)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// A `claude` whose FIRST `--version` exits 1 (the marker file is created
    /// on that run) and which answers `2.1.283 (Claude Code)` on every later
    /// run — the VM-boot race the cache must survive.
    fn flaky_claude(dir: &Path) -> PathBuf {
        let marker = dir.join("probed");
        let script = dir.join("claude");
        std::fs::write(
            &script,
            format!(
                "#!/bin/sh\nif [ -e '{m}' ]; then echo '2.1.283 (Claude Code)'; exit 0; fi\n: > '{m}'\necho 'first run fails' >&2\nexit 1\n",
                m = marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        script
    }

    #[tokio::test]
    async fn failed_probe_is_not_cached_and_success_is() {
        let dir = tempfile::tempdir().unwrap();
        let state = ShimState::new(flaky_claude(dir.path()));
        let e = state.probe_once().await.unwrap_err();
        assert!(e.contains("first run fails"), "{e}");
        assert_eq!(state.claude_version(), None, "a failure is not cached");
        assert_eq!(state.ready(), Err(vec!["claude"]));
        assert_eq!(state.probe_once().await.unwrap(), "2.1.283 (Claude Code)");
        std::fs::remove_file(dir.path().join("claude")).unwrap();
        assert_eq!(state.probe_once().await.unwrap(), "2.1.283 (Claude Code)", "cached: not probed again");
        assert_eq!(state.claude_version().as_deref(), Some("2.1.283"));
        assert_eq!(state.ready(), Ok(()));
        assert!(state.probe_fresh().await.is_err(), "a fresh probe is never served from the cache");
    }

    /// The probe runs as the agent, as a workspace helper does: while it
    /// runs it is counted as one, so a spawn's end never sweeps it away.
    #[tokio::test]
    async fn the_probe_holds_off_the_idle_sweep_while_it_runs() {
        let dir = tempfile::tempdir().unwrap();
        let (script, started) = (dir.path().join("claude"), dir.path().join("started"));
        std::fs::write(&script, format!("#!/bin/sh\n: > '{}'\nsleep 1\necho '2.1.283 (Claude Code)'\n", started.display())).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let state = Arc::new(ShimState::new(script));
        assert_eq!(state.spawns.helpers(), 0);
        let probe = tokio::spawn({
            let state = Arc::clone(&state);
            async move { state.probe_fresh().await }
        });
        let until = std::time::Instant::now() + Duration::from_secs(10);
        while !started.exists() && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(state.spawns.helpers(), 1, "the running probe is counted");
        assert_eq!(probe.await.unwrap().unwrap(), "2.1.283 (Claude Code)");
        assert_eq!(state.spawns.helpers(), 0, "and let go once it ended");
    }

    #[tokio::test]
    async fn the_probe_sees_a_cleared_environment() {
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("claude");
        // CARGO_MANIFEST_DIR is in every `cargo test` process's environment.
        assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some(), "precondition: cargo sets it for tests");
        std::fs::write(&script, "#!/bin/sh\necho \"$HOME|$PATH|${CARGO_MANIFEST_DIR:-none}\"\n").unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let state = ShimState::new(script);
        let line = state.probe_fresh().await.unwrap();
        let parts: Vec<&str> = line.split('|').collect();
        assert!(parts[0].contains("ai-env-probe-"), "throwaway HOME: {line}");
        assert!(!Path::new(parts[0]).exists(), "the throwaway HOME is removed: {line}");
        assert_eq!(parts[1], PROBE_PATH);
        assert_eq!(parts[2], "none", "the shim's environment does not reach claude");
    }

    #[tokio::test]
    async fn missing_claude_is_null_and_status_follows_the_flags() {
        let state = ShimState::with(PathBuf::from("/nonexistent/claude"), ShimOpts::default(), ProbeSpec::default(), Arc::new(RealSys));
        assert_eq!(state.health().await.status, HealthStatus::Booting);
        assert_eq!(state.ready(), Err(vec!["listeners", "claude"]));
        assert!(state.probe_once().await.unwrap_err().contains("cannot run"));
        state.set_bound();
        let h = state.health().await;
        assert_eq!(h.status, HealthStatus::Ok, "a missing claude does not fail /health");
        assert_eq!(h.claude_version, None);
        state.set_draining();
        assert_eq!(state.health().await.status, HealthStatus::Draining);
    }

    /// D16: `uptime_s` counts from process start until `/run` has returned,
    /// then from `/run`; a replay does not restart the clock.
    #[tokio::test]
    async fn uptime_counts_from_run_once_it_ran() {
        use crate::shim::state::{Claim, RunRecord};
        let mut state = ShimState::with(PathBuf::from("c"), ShimOpts::default(), ProbeSpec::default(), Arc::new(RealSys));
        state.started = Instant::now().checked_sub(Duration::from_secs(100)).unwrap();
        assert!(state.health().await.uptime_s >= 100, "before /run: from process start");
        let at = Instant::now().checked_sub(Duration::from_secs(10)).unwrap();
        let record = || RunRecord { microvm_id: None, payload: None, body_sha256: [1; 32], at, boot_nonce: "0".repeat(32) };
        assert_eq!(state.run.claim(&[1; 32], record), Claim::First);
        assert!(state.health().await.uptime_s >= 100, "claimed but not returned: still from process start");
        state.run.mark_seen();
        let u = state.health().await.uptime_s;
        assert!((10..100).contains(&u), "once /run ran: from /run ({u})");
        assert_eq!(state.run.claim(&[1; 32], || unreachable!("a replay stores nothing")), Claim::Replay);
        assert_eq!(state.run.claim(&[2; 32], || unreachable!("a conflict stores nothing")), Claim::Conflict);
        assert_eq!(state.run.view().at, Some(at), "neither a replay nor a conflict restarts the clock");
        assert!((10..100).contains(&state.health().await.uptime_s));
    }

    /// A machine whose only fact is its capability mask.
    struct Caps(u64);

    impl SysOps for Caps {
        fn now(&self) -> (u64, u128) {
            (1, 1)
        }
        fn rtc(&self) -> Option<u64> {
            None
        }
        fn kernel_random(&self) -> [u8; 32] {
            [0; 32]
        }
        fn mix(&self, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn reseed(&self) -> Result<(), String> {
            Ok(())
        }
        fn cap_eff(&self) -> Option<u64> {
            Some(self.0)
        }
        fn set_clock(&self, _: u64) -> Result<(), String> {
            Err("never".into())
        }
    }

    /// Not root: a chown of the probe HOME to someone else fails with EPERM,
    /// as it does in a VM whose effective set lacks CAP_CHOWN.
    #[tokio::test]
    async fn a_refused_privilege_drop_names_the_missing_capabilities() {
        let euid = nix::unistd::geteuid().as_raw();
        if euid == 0 {
            eprintln!("root may chown to anyone: the EPERM path needs a non-root run");
            return;
        }
        let drop_to = ProbeSpec { uid: Some(euid + 1), gid: None };
        let lacking = ShimState::with(PathBuf::from("/nonexistent/claude"), ShimOpts::default(), drop_to, Arc::new(Caps(0xa804_25fb & !1)));
        let e = lacking.probe_fresh().await.unwrap_err();
        assert!(e.starts_with("probe HOME chown: ") && e.ends_with("(the effective capabilities lack CAP_CHOWN)"), "{e}");
        let full = ShimState::with(PathBuf::from("/nonexistent/claude"), ShimOpts::default(), drop_to, Arc::new(Caps(0xa804_25fb)));
        let e = full.probe_fresh().await.unwrap_err();
        assert!(e.starts_with("probe HOME chown: ") && !e.contains("capabilities"), "every drop cap present: no hint: {e}");
        let e = ShimState::with(PathBuf::from("/nonexistent/claude"), ShimOpts::default(), ProbeSpec::default(), Arc::new(Caps(0))).probe_fresh().await.unwrap_err();
        assert!(e.starts_with("cannot run ") && !e.contains("capabilities"), "no drop, no hint: {e}");
    }

    /// S11 (the index §1, C §X.1): S10's caps first (`park_v1` exactly when
    /// the park is built, helper or not), then, with a helper, part C's three
    /// in order, each under its served flag, and last `claude_stage_v1` under
    /// `claudebin::SERVED` and a cache with a store, helper or not. While
    /// every S11 flag is false (phase 0) the lists are S10's.
    #[test]
    fn the_s11_caps_follow_park_v1_each_under_its_flag() {
        use crate::shim::{claudebin, code, s3xfer};
        let on = |flag: bool, cap: &'static str| if flag { vec![cap] } else { Vec::new() };
        let park = on(crate::shim::agent::PARK_SERVED, CAP_PARK_V1);
        let claude = |s: &ShimState| on(claudebin::SERVED && s.claude_cache.enabled(), CAP_CLAUDE_STAGE_V1);
        let part_c = [on(code::MANIFEST_SERVED, CAP_CODEOUT_MANIFEST_V1), on(s3xfer::SERVED && s3xfer::VIEW_PARENT_SERVED, CAP_VIEW_PARENT_V1), on(s3xfer::SERVED && s3xfer::GZIP_SERVED, CAP_TRANSCRIPT_GZIP_V1)].concat();
        let bare = ShimState::with(PathBuf::from("c"), ShimOpts::default(), ProbeSpec::default(), Arc::new(RealSys));
        assert_eq!(bare.caps(), [vec![CAP_CREDENTIAL_CACHE], park.clone(), claude(&bare)].concat());
        let s9 = vec![CAP_CREDENTIAL_CACHE, CAP_WORKSPACE_V1, CAP_GIT_HTTP_V1, CAP_TRANSCRIPT_S3_V1];
        let root = tempfile::tempdir().unwrap();
        for fs_root in [None, Some(root.path().to_path_buf())] {
            let opts = ShimOpts { helper: Some(PathBuf::from("/nonexistent/helper")), fs_root, ..ShimOpts::default() };
            let helper = ShimState::with(PathBuf::from("c"), opts, ProbeSpec::default(), Arc::new(RealSys));
            let caps = helper.caps();
            assert_eq!(caps, [s9.clone(), park.clone(), part_c.clone(), claude(&helper)].concat());
            let mut unique = caps.clone();
            unique.sort();
            unique.dedup();
            assert_eq!(unique.len(), caps.len(), "each once: {caps:?}");
            if [code::MANIFEST_SERVED, s3xfer::VIEW_PARENT_SERVED, s3xfer::GZIP_SERVED, claudebin::SERVED].iter().all(|served| !served) {
                assert_eq!(caps, [s9.clone(), park.clone()].concat(), "phase 0: S10's list");
            }
        }
    }

    /// S13 (V-R6): with `--fs-root` and both relay files planted as regular files, `caps()` is the S11 list then
    /// `relay_v1` and `relay_v2`; with either missing, or a directory in its place, the S11 list alone; without `--fs-root`
    /// (and not root) the S11 list alone; `serves_relay()` agrees each time.
    #[test]
    fn both_relay_caps_are_named_last_with_its_programs_present() {
        let root = tempfile::tempdir().unwrap();
        let (client, config) = (root.path().join("ai-env-relay-client"), root.path().join("relay-mcp.json"));
        std::fs::write(&client, "#!/bin/sh\n").unwrap();
        std::fs::write(&config, crate::wire::relay::MCP_CONFIG_JSON).unwrap();
        let state = |fs_root: Option<&Path>, client: &Path, config: &Path| {
            let opts = ShimOpts { fs_root: fs_root.map(Path::to_path_buf), relay_client: client.to_path_buf(), relay_mcp_config: config.to_path_buf(), ..ShimOpts::default() };
            ShimState::with(PathBuf::from("c"), opts, ProbeSpec::default(), Arc::new(RealSys))
        };
        let s11 = |s: &ShimState| {
            let mut caps = s.caps();
            caps.retain(|c| c != CAP_RELAY_V1 && c != CAP_RELAY_V2);
            caps
        };
        let both = state(Some(root.path()), &client, &config);
        let caps = both.caps();
        assert_eq!(caps[caps.len() - 2..], [CAP_RELAY_V1, CAP_RELAY_V2], "relay_v2 last: {caps:?}");
        assert_eq!(caps[..caps.len() - 2], s11(&both)[..], "the S11 list first");
        assert!(both.serves_relay());
        let missing = root.path().join("missing");
        let dir = root.path().join("a-dir");
        std::fs::create_dir(&dir).unwrap();
        for (c, f) in [(&missing, &config), (&client, &missing), (&dir, &config), (&client, &dir)] {
            let s = state(Some(root.path()), c, f);
            assert!(!s.caps().iter().any(|c| c.starts_with("relay_")) && !s.serves_relay(), "{c:?} {f:?}");
            assert_eq!(s.caps(), s11(&both), "the S11 list alone");
        }
        if !nix::unistd::geteuid().is_root() {
            let native = state(None, &client, &config);
            assert!(!native.serves_relay() && !native.caps().iter().any(|c| c.starts_with("relay_")), "not root and no fs root");
        }
    }

    /// S10: the hidden `--cold-warm` takes off, read or run; off is the
    /// default (the image's ENTRYPOINT passes no flag) and what the options
    /// default to.
    #[test]
    fn the_cold_warm_flag_is_hidden_and_off_by_default() {
        use clap::{CommandFactory as _, Parser, ValueEnum as _};
        #[derive(Parser)]
        struct Args {
            #[command(flatten)]
            shim: crate::shim::ShimArgs,
        }
        assert_eq!(ShimOpts::default().cold_warm, ColdWarm::Off);
        assert_eq!(ColdWarm::value_variants().iter().map(|w| w.name()).collect::<Vec<_>>(), ["off", "read", "run"]);
        let parse = |extra: &[&str]| Args::try_parse_from(["shim", "--claude", "/usr/local/bin/claude"].iter().chain(extra)).map(|a| a.shim.cold_warm);
        assert_eq!(parse(&[]).unwrap(), ColdWarm::Off);
        for w in ColdWarm::value_variants() {
            assert_eq!(parse(&["--cold-warm", w.name()]).unwrap(), *w);
        }
        assert!(parse(&["--cold-warm", "fast"]).is_err());
        let cmd = Args::command();
        assert!(cmd.get_arguments().any(|a| a.get_id() == "cold_warm" && a.is_hide_set()), "hidden");
    }

    #[test]
    fn fs_root_prefixes_absolute_paths() {
        let mut opts = ShimOpts::default();
        let plain = ShimState::with(PathBuf::from("c"), opts.clone(), ProbeSpec::default(), Arc::new(RealSys));
        assert_eq!(plain.at(Path::new("/etc/machine-id")), PathBuf::from("/etc/machine-id"));
        opts.fs_root = Some(PathBuf::from("/tmp/root"));
        let rooted = ShimState::with(PathBuf::from("c"), opts, ProbeSpec::default(), Arc::new(RealSys));
        assert_eq!(rooted.at(Path::new("/etc/machine-id")), PathBuf::from("/tmp/root/etc/machine-id"));
    }
}
