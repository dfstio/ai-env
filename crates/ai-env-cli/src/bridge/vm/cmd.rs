//! `ai-env vm …` and `ai-env lab …` (plan S4 §6): load and validate the
//! config, pick the backend — the real SDK client and HTTPS endpoint behind
//! the sealed runtime key (one Touch ID per command), or, in debug builds
//! with the lab knob, the file-backed fake — run one command on a
//! current-thread runtime, print and audit.
//!
//! Output: human lines on stdout, or one JSON document with `--json` (step
//! lines then go to stderr); diagnostics `ai-env: …` on stderr. No output
//! ever carries a session token; an endpoint token is printed only by
//! `vm token --reveal`, alone on stdout. Flags are validated before the
//! runtime key is unsealed, so a usage error never costs a Touch ID.
use crate::bridge::api::{EndpointClient, MicrovmApi, VmInfo, VmState};
use crate::bridge::audit::{self, AuditRow};
use crate::bridge::awscli;
use crate::bridge::config::{BridgeConfig, CredentialsSource, Paths, REGION, TRUE_ACCEPTS_NOTHING};
use crate::bridge::egress::ExpectedEcho;
use crate::bridge::errors::BridgeError;
use crate::bridge::lab::{vm_knobs, VmKnobs};
use crate::bridge::probes;
use crate::bridge::transport::ShellAuth;
use crate::bridge::vm::fake_file::FileFakeMicrovmApi;
use crate::bridge::vm::registry::{self, RowStatus, VmRow};
use crate::bridge::vm::{client, gc, health, lab, owner, run, shell, token};
use crate::cli::{EgressArg, LabCmd, ShellAuthArg, VmCmd};
use crate::errors::{CliError, Result};
use crate::outln;
use crate::store::Keystore;
use crate::wire::time::{rfc3339_utc, unix_now};
use std::time::Instant;

/// What every `vm`/`lab` command works from.
pub struct Ctx {
    pub paths: Paths,
    pub cfg: BridgeConfig,
    pub knobs: VmKnobs,
}

impl Ctx {
    /// `bridge.toml` must exist and pass the `vm` checks (`[vm]` ranges,
    /// the S5 egress keys and `[egress].accept_platform_dns`,
    /// `[aws].credentials`); the legacy `accept_platform_dns = true` is said
    /// (it accepts nothing) with the line to write; the lab knobs are read and, when active,
    /// announced; the CLI log is opened (best effort).
    pub fn load() -> Result<Ctx> {
        let paths = Paths::resolve()?;
        let cfg = BridgeConfig::load(&paths)?.ok_or_else(|| CliError::Msg(format!("{} not found: run `make infra-status WRITE=1` (it writes [aws])", paths.config.display())))?;
        let knobs = Ctx::checked(&paths, &cfg)?;
        let _ = crate::bridge::logging::init(&crate::bridge::logging::LogOpts { path: paths.cli_log(), rust_log: std::env::var("RUST_LOG").ok() });
        Ok(Ctx { paths, cfg, knobs })
    }

    /// The remote wrapper's context (S8 P0): `bridge.toml` as the wrapper
    /// loaded it, through [`Ctx::load`]'s checks, its notes and warnings
    /// through the voice (the wrapper's log), the lab knobs read; no CLI log
    /// is opened (the wrapper logs to its own).
    pub fn for_wrapper(paths: &Paths, cfg: &BridgeConfig) -> Result<Ctx> {
        let knobs = Ctx::checked(paths, cfg)?;
        Ok(Ctx { paths: paths.clone(), cfg: cfg.clone(), knobs })
    }

    /// The `vm` checks of `cfg` ([`Ctx::load`]'s, [`config_checks`]) and the lab knobs, announced when active.
    fn checked(paths: &Paths, cfg: &BridgeConfig) -> Result<VmKnobs> {
        config_checks(cfg, || {
            if cfg.egress.names_no_resolver() {
                // Reported, never refused: S5's first form still parses, and only the credential gate depends on it.
                let newest = crate::bridge::egress::newest_dns_path(paths);
                let fix = crate::bridge::egress::pin_suggestion(newest.as_ref().ok().and_then(Option::as_deref));
                // Without the rows the suggestion can only be the placeholder: say why.
                let unread = newest.err().map(|e| format!(" (the dns-path rows cannot be read: {e})")).unwrap_or_default();
                crate::bridge::voice::warn(&format!("{TRUE_ACCEPTS_NOTHING}; only no-dns passes the credential gate: in {}: {fix}{unread}", paths.config.display()));
            }
        })?;
        let knobs = vm_knobs();
        knobs.agent_addr().map_err(CliError::Usage)?;
        announce(&knobs);
        Ok(knobs)
    }

    /// `[aws].image_arn`, or exit 1 naming the command that writes it.
    pub fn image_arn(&self) -> Result<String> {
        self.cfg.aws.image_arn.clone().ok_or_else(|| CliError::Msg(format!("[aws].image_arn is not set in {}: run `make infra-status WRITE=1`", self.paths.config.display())))
    }

    /// Stamped into every `--json` record: `fake` (the file-backed fake),
    /// `sdk+knobs` (the real service with a lab knob such as scaled polls),
    /// or `sdk` — the only value `make s4-smoke` accepts.
    #[must_use]
    pub fn backend_name(&self) -> &'static str {
        if self.knobs.fake_api.is_some() {
            "fake"
        } else if !self.knobs.active().is_empty() {
            "sdk+knobs"
        } else {
            "sdk"
        }
    }

    /// `p` scaled by the lab's backoff knob.
    pub(crate) fn poll(&self, p: run::Poll) -> run::Poll {
        p.scaled(self.knobs.backoff_ms)
    }

    /// The `/health` backoff, scaled by the lab's backoff knob.
    pub(crate) fn backoff(&self) -> health::Backoff {
        health::Backoff::HEALTH.scaled(self.knobs.backoff_ms)
    }
}

/// The checks of `cfg` that [`Ctx::checked`] runs before a `vm`/`lab` command
/// or a remote session (S8 P0, after `[wrapper]` and `[seed]`) does anything,
/// in its order: `[vm]`'s ranges, the S5 egress keys of `[aws]`, `[egress]`,
/// `[aws].credentials`, `[transport]`; the first that fails is the error
/// (exit 1 naming the key). Pure: nothing is read or printed here, and
/// `egress_checked` runs once the egress keys pass, before the rest (where
/// `Ctx::checked` reports the legacy `accept_platform_dns = true`; `ai-env
/// wrapper status` gives nothing).
pub(crate) fn config_checks(cfg: &BridgeConfig, egress_checked: impl FnOnce()) -> std::result::Result<(), BridgeError> {
    cfg.vm.validate()?;
    cfg.aws.validate_egress()?;
    cfg.egress.validate()?;
    egress_checked();
    CredentialsSource::parse(&cfg.aws.credentials)?;
    cfg.transport.validate()
}

fn announce(knobs: &VmKnobs) {
    let active = knobs.active();
    if !active.is_empty() {
        crate::bridge::voice::note(&format!("LAB KNOBS ACTIVE ({}): not the real service (debug build)", active.join(", ")));
    }
}

/// The control plane and the endpoint a command talks to. The SDK's halves
/// are shared (S8: the remote session's task and its code-out trigger hold
/// them past the pipeline that made them).
pub enum Backend {
    Sdk(std::sync::Arc<client::SdkMicrovmApi>, std::sync::Arc<health::HttpsEndpoint>),
    Fake(FileFakeMicrovmApi),
}

/// Unseal the runtime key (one Touch ID) and connect — or open the fake.
pub async fn backend(store: &Keystore, ctx: &Ctx) -> Result<Backend> {
    if let Some(path) = &ctx.knobs.fake_api {
        if ctx.knobs.fake_api_unseal {
            let creds = client::runtime_credentials(store, &ctx.paths, &ctx.cfg)?;
            crate::bridge::voice::note(&format!("{} (unsealed; the fake API does not use it)", creds.describe()));
        }
        return Ok(Backend::Fake(FileFakeMicrovmApi::open(path)?));
    }
    let creds = client::runtime_credentials(store, &ctx.paths, &ctx.cfg)?;
    crate::bridge::voice::note(&creds.describe());
    let api = client::connect(&creds).await;
    let ep = health::HttpsEndpoint::new()?;
    Ok(Backend::Sdk(std::sync::Arc::new(api), std::sync::Arc::new(ep)))
}

/// Run `$body` with `$api`/`$ep` bound to the backend's control plane and
/// endpoint (the same object for the fake).
macro_rules! with_backend {
    ($b:expr, |$api:ident, $ep:ident| $body:expr) => {
        match $b {
            $crate::bridge::vm::cmd::Backend::Sdk(a, e) => {
                let ($api, $ep) = (&**a, &**e);
                $body
            }
            $crate::bridge::vm::cmd::Backend::Fake(f) => {
                let ($api, $ep) = (f, f);
                $body
            }
        }
    };
}
pub(crate) use with_backend;

/// The current-thread runtime every `vm`/`lab`/`egress check` command runs on.
pub(crate) fn runtime() -> Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| CliError::Msg(format!("cannot start the async runtime: {e}")))
}

/// One audit row (with the process's purpose, S8: see [`set_audit_purpose`],
/// when `pairs` name none; S11: its actor is `AuditRow::new`'s); a failure to write is a
/// warning through the voice, never fatal, and never a panic: a command may
/// audit after a stop that closed its terminal.
pub fn audit_event(paths: &Paths, event: &str, pairs: &[(&str, String)]) {
    let mut d = audit::detail(pairs);
    if let Some(purpose) = audit_purpose() {
        d.entry("purpose".into()).or_insert_with(|| purpose.into());
    }
    if let Err(e) = audit::append(&paths.audit(), &AuditRow::new(event, None, d)) {
        crate::bridge::voice::warn(&format!("audit row {event} not written: {e}"));
    }
}

/// The purpose this process's S4–S7 audit rows carry (S8 plan §12).
static AUDIT_PURPOSE: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// Mark every audit row this process writes from now on (`vm_run`,
/// `vm_reuse`, `credential_*`, `agent_*`, `endpoint_429`, …) with `purpose`,
/// one of `remote::PURPOSES` (`session` for the remote wrapper, `prewarm`
/// for `vm warm --prewarm`), unless a row names its own; picked once,
/// `false` when one was picked already.
pub fn set_audit_purpose(purpose: &'static str) -> bool {
    AUDIT_PURPOSE.set(purpose).is_ok()
}

/// The purpose [`set_audit_purpose`] picked, if any.
pub(crate) fn audit_purpose() -> Option<&'static str> {
    AUDIT_PURPOSE.get().copied()
}

fn json_out(v: &serde_json::Value) -> Result<()> {
    outln!("{}", serde_json::to_string_pretty(v).map_err(|e| CliError::Msg(format!("cannot render JSON: {e}")))?);
    Ok(())
}

/// `3m12s`, `1h04m`, `-` for negative.
#[must_use]
pub fn fmt_secs(secs: i64) -> String {
    if secs < 0 {
        return "-".into();
    }
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    if h > 0 {
        format!("{h}h{m:02}m")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

/// The `vm list` WALL-LEFT cell: `-` for a VM that is gone or going (its
/// row's deadline still counts down, but nothing is left to run).
fn wall_left_cell(state: &str, row: Option<&registry::VmRow>, now: u64) -> String {
    let ended = matches!(state, "TERMINATED" | "TERMINATING") || row.is_some_and(|r| r.status == RowStatus::Terminated);
    if ended {
        return "-".into();
    }
    row.and_then(|r| r.wall_left(now)).map_or_else(|| "-".into(), fmt_secs)
}

fn ms_s(ms: u64) -> String {
    format!("{:.1} s", ms as f64 / 1000.0)
}

/// Refresh the row of `vm` (when there is one) from a `GetMicrovm` answer (S11: `vm::ops` too); a change of
/// its recorded `state_seen` is audited `vm_observed` with `via` (B §B2.7).
pub(crate) fn refresh_row(paths: &Paths, vm: &VmInfo, via: crate::bridge::vm::ops::Via) {
    let mut was: Option<String> = None;
    let result = registry::update_row(paths, &vm.id, |row| {
        was = row.state_seen.clone().filter(|w| w != vm.state.as_str());
        row.state_seen = Some(vm.state.as_str().to_string());
        row.state_seen_at = Some(unix_now());
        row.state_reason.clone_from(&vm.state_reason);
        if row.status != RowStatus::Terminated {
            row.status = run::status_of(&vm.state);
            if row.status == RowStatus::Terminated {
                row.terminated_at = vm.terminated_at_unix.and_then(|t| u64::try_from(t).ok()).or(Some(unix_now()));
                row.terminated_by.get_or_insert_with(|| "platform".into());
            }
        }
    });
    match result {
        Ok(Some(_)) => {
            if let Some(w) = was {
                crate::bridge::vm::ops::audit_observed(paths, &vm.id, &w, vm.state.as_str(), via);
            }
        }
        Ok(None) => {}
        Err(e) => eprintln!("ai-env: warning: cannot update the row of {}: {e}", vm.id),
    }
}

/// The plan's warnings: on stderr for the CLI, to the log for a prewarm (`bridge::voice`).
fn warn_plan(plan: &run::RunPlan) {
    for w in &plan.warnings {
        crate::bridge::voice::warn(w);
    }
}

fn gc_hint(items: std::result::Result<Vec<gc::GcItem>, BridgeError>) {
    if let Some(line) = items.ok().as_deref().and_then(gc::hint_line) {
        eprintln!("ai-env: {line}");
    }
}

// ---- `ai-env vm …` ------------------------------------------------------------------------

/// `ai-env vm …`.
pub fn main(store: &Keystore, cmd: VmCmd) -> Result<()> {
    main_with(store, cmd, None).map(drop)
}

/// [`main`]; and for `vm warm`, given `chat` (`session stage --warm`, S9
/// R5-AWS-1), that chat restored from S3 into the VM the warm made ready, on
/// the warm's own backend (no Touch ID of its own): what the restore did.
pub(crate) fn main_with(store: &Keystore, cmd: VmCmd, chat: Option<crate::bridge::s3::stage::ChatRestore>) -> Result<Option<crate::bridge::s3::stage::WarmRestore>> {
    // S8: the prewarm the wrapper started is quiet (its notes go to the log) and audited as such; it records
    // itself in the warm lock it inherits on fd 3 until it ends.
    let _record = match &cmd {
        VmCmd::Warm { workspace, prewarm: true, .. } => {
            crate::bridge::voice::set(crate::bridge::voice::Voice::Wrapper);
            set_audit_purpose("prewarm");
            Paths::resolve().ok().and_then(|paths| WarmRecord::adopt(&paths, workspace))
        }
        _ => None,
    };
    // Before anything could listen: a signal ignored when ai-env started stays ignored (`signals`).
    crate::bridge::signals::note_dispositions();
    let ctx = Ctx::load()?;
    // Everything that can be refused without AWS is refused before the Touch ID.
    let mut pre = Pre::check(&ctx, &cmd, chat.is_some())?;
    if let Pre::Warm(w) = &mut pre {
        // S11 (L5): a gzip-staged chat goes only to a VM that decodes it (`RunPlan.caps_required`).
        if let Some(chat) = &chat {
            w.plan.caps_required = crate::bridge::s3::manifest::caps_required(&ctx.paths, &chat.session);
            // R-154: the VM the chat's reopen takes.
            let sole = warm_sole(&ctx, w, &chat.session);
            w.plan.sole = sole;
        }
        w.chat = chat;
    }
    // `vm warm --dry-run` (S8): the plan, said; no AWS call, no Touch ID.
    if let (VmCmd::Warm { dry_run: true, json, .. }, Pre::Warm(warm)) = (&cmd, &pre) {
        return warm_dry_run(&ctx, warm, *json).map(|()| None);
    }
    // Only `vm exec` knows that the setup-token's own prompt is one `vm warm` could have taken ahead of time.
    let token_prompt = matches!(&pre, Pre::Exec(plan) if plan.credential.as_ref().is_some_and(|c| c.file.is_none()));
    let rt = runtime()?;
    let result = rt.block_on(async {
        // S7: a credentialed exec may get the token with the runtime key (one Touch ID, D4). A credentialed
        // command listens for its stop signals from here to its end (`signals`): once an unseal has listened,
        // a signal with nobody listening would be lost, never the end of the process.
        let (b, supply) = match &pre {
            Pre::Exec(plan) if plan.credential.is_some() => {
                let cred = plan.credential.as_ref().expect("checked above");
                crate::bridge::signals::Stops::take()?.keep();
                let (b, token) = crate::bridge::agent::credential::backend_for_credential(store, &ctx, cred).await?;
                (b, Some(crate::bridge::agent::credential::CredentialSupply { store, token }))
            }
            Pre::Warm(_) | Pre::Smoke(_, Some(_)) => {
                let cred = pre.sealed_token().ok_or_else(|| CliError::Msg("internal: no credential plan".into()))?;
                crate::bridge::signals::Stops::take()?.keep();
                let (b, token) = crate::bridge::agent::credential::backend_for_credential(store, &ctx, cred).await?;
                (b, Some(crate::bridge::agent::credential::CredentialSupply { store, token }))
            }
            _ => (backend(store, &ctx).await?, None),
        };
        // `vm warm` holds the control plane shared (S8: the seed's endpoint tokens are minted with it).
        if let (VmCmd::Warm { json, prewarm, .. }, Pre::Warm(w)) = (&cmd, &pre) {
            return match &b {
                Backend::Sdk(api, ep) => warm(&ctx, std::sync::Arc::clone(api), &**ep, w, *json, *prewarm, supply).await,
                Backend::Fake(f) => warm(&ctx, std::sync::Arc::new(f.clone()), f, w, *json, *prewarm, supply).await,
            };
        }
        with_backend!(&b, |api, ep| dispatch(&ctx, api, ep, cmd, pre, supply).await).map(|()| None).map_err(|e| {
            if token_prompt && crate::bridge::unseal::is_deadline(&e) {
                crate::bridge::creds::with_note(e, "nothing was started; `ai-env vm warm <workspace>` delivers the token to that workspace's VM ahead of time, so a command there needs no Touch ID for it")
            } else {
                e
            }
        })
    });
    // `vm shell` leaves a blocking stdin read on the pool after the remote
    // closed; dropping the runtime would wait for the next key press.
    rt.shutdown_background();
    result
}

/// What `main` validated before the backend existed.
enum Pre {
    None,
    Run(Box<run::RunPlan>),
    Gc(gc::GcOpts),
    Exec(Box<crate::bridge::agent::exec::ExecPlan>),
    Attach(Box<crate::bridge::agent::exec::AttachPlan>),
    /// `vm health --detail`: the row whose session token is the bearer.
    Detail(Box<VmRow>),
    /// `vm warm` (S7, S8): the workspace's run plan, the setup-token's seal, the workspace to seed.
    Warm(Box<Warm>),
    /// `vm smoke`: its run plan, and the setup-token's seal with `--with-credential` (S7).
    Smoke(Box<run::RunPlan>, Option<crate::bridge::agent::credential::CredentialPlan>),
}

impl Pre {
    /// The sealed setup-token's plan of `vm warm` and `vm smoke --with-credential`.
    fn sealed_token(&self) -> Option<&crate::bridge::agent::credential::CredentialPlan> {
        match self {
            Pre::Warm(w) => Some(&w.cred),
            Pre::Smoke(_, cred) => cred.as_ref(),
            _ => None,
        }
    }

    /// `chat`: a warm that restores a chat (`session stage --warm`), whose VM is the one that chat's reopen takes.
    fn check(ctx: &Ctx, cmd: &VmCmd, chat: bool) -> Result<Pre> {
        Ok(match cmd {
            VmCmd::Run { image, version, max_duration, idle, suspended, no_auto_resume, egress, workspace, new, label, shell, no_execution_role, no_wait, .. } => {
                let flags = run::RunFlags {
                    image: image.clone(),
                    version: version.clone(),
                    max_duration_s: *max_duration,
                    idle_s: *idle,
                    suspended_s: *suspended,
                    no_auto_resume: *no_auto_resume,
                    egress: egress.map(EgressArg::egress),
                    workspace: workspace.clone(),
                    new: *new,
                    label: label.clone(),
                    shell: *shell,
                    no_execution_role: *no_execution_role,
                    wait: !*no_wait,
                    purpose: "operator",
                    imply_internet: false,
                    allow_out_of_range_idle: false,
                };
                if let Some(l) = label {
                    if l.chars().count() > 64 || l.chars().any(char::is_control) {
                        return Err(CliError::Usage("--label: at most 64 printable characters".into()));
                    }
                }
                Pre::Run(Box::new(run::RunPlan::from_cfg(&ctx.cfg, &flags)?))
            }
            VmCmd::Smoke { max_duration, no_execution_role, egress, with_credential, .. } => {
                let egress = match (egress.map(EgressArg::egress), *with_credential) {
                    (Some(run::Egress::Internet), true) => return Err(BridgeError::Policy("vm smoke --with-credential: a credential never enters a VM with internet egress (use --egress vpc)".into()).into()),
                    (None, true) => Some(run::Egress::Vpc),
                    (e, _) => e,
                };
                let mut plan = run::RunPlan::from_cfg(&ctx.cfg, &smoke_flags(*max_duration, *no_execution_role, egress))?;
                // The smoke's own client token: its failure paths terminate exactly this run's VM.
                plan.client_token = Some(uuid::Uuid::now_v7().to_string());
                let cred = if *with_credential { Some(sealed_token_plan(ctx)?) } else { None };
                if cred.is_some() {
                    provisional_gate(ctx, &plan)?;
                }
                Pre::Smoke(Box::new(plan), cred)
            }
            VmCmd::Terminate { id: Some(id), all: false, yes, .. } => {
                crate::bridge::vm::ops::terminate_check(ctx, id, *yes)?;
                Pre::None
            }
            VmCmd::Token { port, .. } => {
                token::check_port(*port)?;
                Pre::None
            }
            VmCmd::Gc { yes, include_orphans, .. } => {
                let include_orphans = match include_orphans {
                    Some(a) => Some(gc::parse_age(a).map_err(|e| CliError::Usage(format!("--include-orphans: {e}")))?),
                    None => None,
                };
                Pre::Gc(gc::GcOpts { yes: *yes, include_orphans, probe_health: true })
            }
            VmCmd::Images { managed: false, .. } | VmCmd::List { .. } | VmCmd::Terminate { all: true, .. } => {
                ctx.image_arn()?;
                Pre::None
            }
            VmCmd::Exec { id, cwd, env, detach_grace, with_credential, deliver, credential_file, argv } => {
                let cred = crate::bridge::agent::credential::CredentialFlags { with_credential: *with_credential, deliver: deliver.map(crate::cli::DeliverArg::deliver), file: credential_file.clone() };
                Pre::Exec(Box::new(crate::bridge::agent::exec::check_exec(ctx, id, cwd.clone(), env, *detach_grace, argv.clone(), &cred)?))
            }
            VmCmd::Attach { id, spawn, from_seq } => Pre::Attach(Box::new(crate::bridge::agent::exec::check_attach(ctx, id, spawn, *from_seq)?)),
            VmCmd::Warm { workspace, prewarm, claude_version, .. } => {
                let warm = warm_check(ctx, workspace, *prewarm, claude_version.as_deref(), chat);
                if let (true, Err(e)) = (*prewarm, &warm) {
                    // The prewarm's stderr is /dev/null (S8 §11): why nothing was warmed goes to its log.
                    crate::bridge::voice::note(&format!("no prewarm: {e}"));
                }
                Pre::Warm(Box::new(warm?))
            }
            VmCmd::Health { id, detail: true, .. } => Pre::Detail(Box::new(crate::bridge::agent::exec::check_detail(ctx, id)?)),
            _ => Pre::None,
        })
    }
}

/// What a command that will deliver the sealed setup-token to a VM it has
/// not chosen yet (`vm warm`, `vm smoke --with-credential`) can check before
/// the Touch ID about the token: `[creds]`, a sealed token, its seal not
/// refused, and (A1) the Claude account it is (`credential::read_installed`:
/// a label, never a failure of the store). The gate's local half follows
/// ([`provisional_gate`]); the chosen VM's own row is checked once it is
/// chosen (`credential::check`).
pub(crate) fn sealed_token_plan(ctx: &Ctx) -> Result<crate::bridge::agent::credential::CredentialPlan> {
    ctx.cfg.creds.validate()?;
    let installed = crate::bridge::agent::credential::read_installed(&ctx.paths)?;
    let deliver = if ctx.cfg.creds.deliver == "env" { crate::wire::frame::Deliver::Env } else { crate::wire::frame::Deliver::Fd };
    Ok(crate::bridge::agent::credential::CredentialPlan { deliver, file: None, tag: installed.seal.tag, account: installed.seal.account })
}

/// The gate's local half before the Touch ID of a command that chooses its
/// VM after it (`vm warm`, `vm smoke --with-credential`, and `lab run`'s
/// credential probes on the VM they would start), as the doctor's
/// credential gate row judges it: `credential_precheck` on the row `plan`
/// would make (vpc, its echo gate passed, no `--shell`, the configured
/// execution role) for the image version it would run. A pinned `N.M` is
/// that version and `N` is `N` or `N.0`, as `vm run` reads them. `active` is
/// resolved live only after the Touch ID, so it is the active version
/// `state/infra.toml` records for this image, the one the doctor's row
/// judges. When that file records none, any version a passing check is
/// recorded for will do, and the live gate judges the VM's own. Refused
/// (exit 9, audited `half=local`) when no candidate passes: what it refuses
/// the live gate would refuse too, unless `state/infra.toml` lags a deploy,
/// which the refusal says. The refusal it reports (and audits) is that of
/// the candidate that got furthest ([`precheck_stage`]), the later one on a
/// tie (F4): `N`, which has a record only when the service lists `N` itself,
/// never hides what stops `N.0` (the version the doctor's row judges), and
/// the fallback names the most recently recorded version, never the oldest.
/// `credential::check` judges the chosen VM's own row afterwards.
pub(crate) fn provisional_gate(ctx: &Ctx, plan: &run::RunPlan) -> Result<()> {
    use crate::bridge::egress::{credential_precheck, newest_dns_path, normalize_connector, relays_now, EgressVerified};
    let verified = EgressVerified::load(&ctx.paths)?;
    let (dns, relays) = (newest_dns_path(&ctx.paths), relays_now(&ctx.paths));
    let want = plan.want_version.trim();
    let mut versions = Vec::new();
    // `active` judged on the version state/infra.toml records (a refusal then says how to update that file).
    let mut recorded_active = false;
    if want == "active" {
        let state = crate::bridge::infra::read_infra_state(&ctx.paths).ok().flatten().filter(|s| s.image_arn.trim() == plan.image_arn);
        match state.and_then(|s| s.latest_active_image_version).map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
            Some(v) => {
                versions.push(v);
                recorded_active = true;
            }
            None => {
                // Records hold the connector normalised (a `:N` qualifier dropped), as the gate compares it.
                let configured = normalize_connector(ctx.cfg.aws.egress_connector_arn.as_deref().unwrap_or_default());
                versions.extend(verified.records.iter().filter(|r| r.image_arn == plan.image_arn && r.connector == configured).map(|r| r.image_version.clone()));
            }
        }
    } else if want.contains('.') {
        versions.push(want.to_string());
    } else {
        versions.extend([want.to_string(), format!("{want}.0")]);
    }
    let mut seen = std::collections::BTreeSet::new();
    versions.retain(|v| seen.insert(v.clone()));
    if versions.is_empty() {
        // `active` with nothing recorded anywhere: the refusal says no check is recorded.
        versions.push(want.to_string());
    }
    let now = unix_now();
    let mut refused: Option<(String, crate::bridge::egress::GateRefusal)> = None;
    for version in versions {
        let row = VmRow {
            image_arn: plan.image_arn.clone(),
            image_version: version.clone(),
            egress: run::Egress::Vpc.as_str().to_string(),
            egress_gate: Some(registry::GATE_PASSED.to_string()),
            egress_connectors: plan.egress_connectors.clone(),
            shell: false,
            execution_role: plan.execution_role_arn.clone(),
            ..VmRow::default()
        };
        match credential_precheck(&ctx.cfg, &row, &verified, &dns, &relays, now) {
            Ok(()) => return Ok(()),
            Err(r) => {
                if refused.as_ref().is_none_or(|(_, kept)| precheck_stage(r.condition) >= precheck_stage(kept.condition)) {
                    refused = Some((version, r));
                }
            }
        }
    }
    let (version, r) = refused.expect("one version at least");
    audit_event(&ctx.paths, crate::bridge::audit::event::CREDENTIAL_GATE, &[("id", "-".into()), ("result", "refused".into()), ("condition", r.condition.into()), ("half", "local".into()), ("image_version", version.clone())]);
    let whose = if recorded_active {
        " (the active version state/infra.toml records; after a deploy, `make infra-status WRITE=1` records the new one)"
    } else if want == "active" {
        " (state/infra.toml records no active version of this image: `make infra-status WRITE=1` records it)"
    } else {
        ""
    };
    // The reason before the note on the version: the remote wrapper's line keeps 160 characters of this text.
    Err(BridgeError::Policy(format!("no credential for a vpc VM of image version {version}: {}{whose} (nothing was unsealed or started)", r.why)).into())
}

/// How far `credential_precheck` got before it refused with `condition`, in
/// its own order: no record for the version, then the record's time and
/// age, then its DNS rule, its egress rule (S9), the relays it asked and its
/// DNS verdict, then the newest dns-path verdict, which every version shares. What it judges
/// before the record (the configuration, the row) is alike for every
/// candidate.
fn precheck_stage(condition: &str) -> u8 {
    match condition {
        "no_record" => 0,
        "record_time" | "record_age" => 1,
        "dns_rule" | "egress_rule" | "relays" | "dns_record" => 2,
        _ => 3,
    }
}

/// `vm smoke`: `--egress` as given; without it a configured connector means
/// `vpc`, else the (audited) internet egress.
fn smoke_flags(max_duration: u32, no_execution_role: bool, egress: Option<run::Egress>) -> run::RunFlags {
    run::RunFlags { max_duration_s: Some(max_duration), label: Some("smoke".into()), no_execution_role, egress, wait: true, purpose: "smoke", imply_internet: true, ..run::RunFlags::default() }
}

async fn dispatch<A: MicrovmApi + crate::bridge::s3::S3Sign, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, cmd: VmCmd, pre: Pre, supply: Option<crate::bridge::agent::credential::CredentialSupply<'_>>) -> Result<()> {
    match (cmd, pre) {
        (VmCmd::Images { json, managed }, _) => images(ctx, api, json, managed).await,
        (VmCmd::Run { json, .. }, Pre::Run(plan)) => run_cmd(ctx, api, &plan, json).await,
        (VmCmd::List { all, json }, _) => list(ctx, api, all, json).await,
        (VmCmd::Status { id, json }, _) => status(ctx, api, &id, json).await,
        (VmCmd::Health { id, detail: true, json }, Pre::Detail(row)) => crate::bridge::agent::exec::health_detail(ctx, api, ep, &id, &row, json).await,
        (VmCmd::Health { id, detail: false, json }, _) => health_cmd(ctx, api, ep, &id, json).await,
        (VmCmd::Exec { .. }, Pre::Exec(plan)) => crate::bridge::agent::exec::run_exec(ctx, api, ep, *plan, supply).await,
        (VmCmd::Attach { .. }, Pre::Attach(plan)) => crate::bridge::agent::exec::run_attach(ctx, api, ep, *plan).await,
        (VmCmd::Token { id, port, minutes, reveal }, _) => token_cmd(ctx, api, &id, port, minutes, reveal).await,
        (VmCmd::Suspend { id, no_wait }, _) => suspend_resume(ctx, api, &id, true, no_wait).await,
        (VmCmd::Resume { id, no_wait }, _) => suspend_resume(ctx, api, &id, false, no_wait).await,
        (VmCmd::Terminate { id, all, yes, no_wait }, _) => terminate(ctx, api, ep, id.as_deref(), all, yes, no_wait).await,
        (VmCmd::Gc { json, .. }, Pre::Gc(opts)) => gc_cmd(ctx, api, ep, &opts, json).await,
        (VmCmd::Shell { id, minutes, auth }, _) => {
            let auth = match auth {
                ShellAuthArg::Header => ShellAuth::Header,
                ShellAuthArg::Subprotocol => ShellAuth::Subprotocol,
            };
            shell::shell(api, &id, minutes, auth).await?;
            Ok(())
        }
        (VmCmd::Smoke { keep, json, exec, .. }, Pre::Smoke(plan, _)) => smoke(ctx, api, ep, &plan, keep, json, exec, supply).await,
        _ => Err(CliError::Msg("internal: command/validation mismatch".into())),
    }
}

async fn images<A: MicrovmApi>(ctx: &Ctx, api: &A, json: bool, managed: bool) -> Result<()> {
    if managed {
        let imgs = api.list_managed_images().await?;
        if json {
            return json_out(&serde_json::json!({ "backend": ctx.backend_name(), "managed": imgs.iter().map(|i| i.arn.clone()).collect::<Vec<_>>() }));
        }
        for i in &imgs {
            outln!("{}", i.arn);
        }
        return Ok(());
    }
    let arn = ctx.image_arn()?;
    let img = api.get_image(&arn).await?;
    let mut versions = api.list_image_versions(&arn).await?;
    versions.sort_by_key(|v| std::cmp::Reverse(crate::bridge::doctor::image_version_key(&v.version)));
    let selected = run::resolve_image_version(api, &arn, &ctx.cfg.aws.image_version).await;
    let chosen = selected.as_ref().ok().map(|(v, _)| v.version.clone());
    if let Ok((v, _)) = &selected {
        if let Some(w) = run::memory_warning(ctx.cfg.vm.memory_mib, v) {
            eprintln!("ai-env: warning: {w}");
        }
    }
    if json {
        return json_out(&serde_json::json!({
            "backend": ctx.backend_name(), "image": img, "versions": versions, "selected": chosen,
            "selected_error": selected.as_ref().err().map(ToString::to_string), "note": selected.as_ref().ok().and_then(|(_, n)| n.clone()),
        }));
    }
    outln!("image {}  {}  latest active {}  latest failed {}", img.name, img.state, img.latest_active.as_deref().unwrap_or("-"), img.latest_failed.as_deref().unwrap_or("-"));
    for v in &versions {
        let mark = if chosen.as_deref() == Some(v.version.as_str()) { "  ← vm run" } else { "" };
        let created = v.created_at_unix.and_then(|t| u64::try_from(t).ok()).map_or_else(|| "-".to_string(), rfc3339_utc);
        outln!("  {:<6} {:<11} {:<8} {:>5} MiB  {}{mark}", v.version, v.state, v.status, v.memory_mib.map_or_else(|| "?".into(), |m| m.to_string()), created);
    }
    match &selected {
        Ok((_, Some(note))) => eprintln!("ai-env: {note}"),
        Err(e) => eprintln!("ai-env: warning: [aws].image_version = {:?} does not resolve: {e}", ctx.cfg.aws.image_version),
        _ => {}
    }
    Ok(())
}

fn started_line(row: &VmRow, vm: &VmInfo, run_ms: u64, running_ms: u64) -> String {
    let idle = row.idle.map_or_else(|| "-".into(), |i| format!("{}/{}/{}", i.max_idle_s, i.suspended_s, if i.auto_resume { "auto" } else { "manual" }));
    let wall = row.wall_deadline.map_or_else(|| "-".into(), rfc3339_utc);
    format!(
        "{} {} in {}  endpoint {}  image {}:{}  wall {wall} ({} s)  idle {idle}  egress {}  ingress {}  row state/vms/{}.toml  (run_microvm {} ms)",
        vm.id,
        vm.state.as_str(),
        ms_s(running_ms),
        if vm.endpoint.is_empty() { "-" } else { &vm.endpoint },
        vm.image_arn.rsplit(':').next().unwrap_or(&vm.image_arn),
        vm.image_version,
        vm.max_duration_s,
        row.egress,
        if vm.ingress.is_empty() { "-".to_string() } else { vm.ingress.join(",") },
        vm.id,
        run_ms
    )
}

/// `vm run --egress vpc` (S5): RunMicrovm needs an ACTIVE connector. One
/// line from `state/infra.toml` (the live state `ai-env infra status`
/// records), never a failure: `Some((true, warning))` naming any state but
/// ACTIVE, `None` for ACTIVE, `Some((false, hint))` when no state is
/// recorded for the configured connector (no file, no `connector_state`, the
/// state of another connector, an unreadable file).
fn connector_state_line(paths: &Paths, configured: Option<&str>) -> Option<(bool, String)> {
    let hint = |why: String| Some((false, format!("connector state unknown ({why}): run `make infra-status WRITE=1` to record it (RunMicrovm needs an ACTIVE connector)")));
    let state = match crate::bridge::infra::read_infra_state(paths) {
        Ok(Some(s)) => s,
        Ok(None) => return hint("no state/infra.toml".into()),
        Err(e) => return hint(e.to_string()),
    };
    let norm = crate::bridge::egress::normalize_connector;
    if let (Some(recorded), Some(configured)) = (state.connector_arn.as_deref(), configured) {
        if norm(recorded) != norm(configured) {
            return hint(format!("state/infra.toml records the connector {recorded}, not [aws].egress_connector_arn"));
        }
    }
    match state.connector_state.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        None => hint("state/infra.toml has no connector_state".into()),
        Some(s) if s.eq_ignore_ascii_case("ACTIVE") => None,
        Some(s) => Some((true, format!("the egress connector is {s} (state/infra.toml): RunMicrovm needs an ACTIVE connector; make connector-status"))),
    }
}

/// `vm run` (and S8's remote session): a VM the S5 egress gate rejected but
/// could not terminate gets one more TerminateMicrovm (by `policy`;
/// TERMINATED waited for, best effort) before the command exits 9. Accepted,
/// the failure says terminated and names no VM to terminate; refused again,
/// it is left as it is (the row says `mismatch`: `ai-env vm gc --yes`
/// terminates it). Its lines go through the voice.
pub(crate) async fn retry_gate_terminate<A: MicrovmApi>(ctx: &Ctx, api: &A, mut f: run::SelectFailure) -> run::SelectFailure {
    use crate::bridge::voice::{note, warn};
    let alive = match &f.error {
        BridgeError::EgressMismatch(m) if !m.terminated => (**m).clone(),
        _ => return f,
    };
    match run::request_terminate(api, &ctx.paths, &alive.id, "policy").await {
        Ok(recorded) => {
            if let Err(e) = recorded {
                warn(&format!("vm row {}: terminated, but the row was not updated: {e}", alive.id));
            }
            if let Err(e) = run::wait_for_state(api, &alive.id, &VmState::Terminated, ctx.poll(run::Poll::SETTLE)).await {
                warn(&format!("{} not seen TERMINATED: {e}", alive.id));
            }
            note(&format!("terminated {} on the second try", alive.id));
            f.error = BridgeError::egress_mismatch(&alive.id, alive.expected, alive.echoed, true);
            f.started = None;
        }
        Err(e) => warn(&format!("terminating {} failed again: {e} (its row says egress mismatch: `ai-env vm gc --yes` terminates it)", alive.id)),
    }
    f
}

/// SELECT_VM for `vm run` and `vm warm`, a failure carrying what to do
/// about a VM it may have left (terminate it, or `vm gc` a kept pending row).
async fn select<A: MicrovmApi>(ctx: &Ctx, api: &A, plan: &run::RunPlan) -> Result<run::Selected> {
    let selected = match run::select_vm_detailed(api, &ctx.paths, plan, ctx.poll(run::Poll::RUNNING)).await {
        Ok(s) => Ok(s),
        Err(f) => Err(retry_gate_terminate(ctx, api, f).await),
    };
    selected.map_err(|f| {
        let hint = match (&f.started, &f.kept_pending) {
            (Some(id), _) => format!("{id} may still be running: ai-env vm terminate {id}"),
            (None, Some(p)) => format!("the pending row {} is kept: ai-env vm gc", p.stem()),
            (None, None) => String::new(),
        };
        let e: CliError = f.error.into();
        if hint.is_empty() {
            e
        } else {
            crate::bridge::creds::with_note(e, &hint)
        }
    })
}

/// `vm warm`'s plan, checked before any Touch ID (S7, S8): the workspace's
/// run plan, the setup-token's seal, and the workspace to seed (S8), or why
/// there is none, with the seed's snapshot and scans (`prepared`, taken once
/// by the warm or its dry run).
struct Warm {
    plan: run::RunPlan,
    cred: crate::bridge::agent::credential::CredentialPlan,
    seed: std::result::Result<crate::bridge::workspace::WorkspaceRef, String>,
    prepared: std::cell::Cell<Option<crate::bridge::workspace::PreparedSeed>>,
    /// `session stage --warm`'s chat (S9), restored into the VM once warm ([`main_with`]).
    chat: Option<crate::bridge::s3::stage::ChatRestore>,
    /// S11 (A.4, LD-9): the claude version the warm fetches into the VM: `--claude-version`'s (a prewarm passes
    /// the wrapper's), else the installed Cursor bundle's; `None` without either.
    claude: Option<String>,
}

/// `vm warm`'s prechecks (S7, S8), all before the Touch ID: the run plan;
/// then, as the session's P0 orders them, the workspace ([`warm_seed`]: the
/// prewarm refuses one no remote session takes; R-154: a warm with no `chat`
/// refuses a `sole_vm` workspace, [`sole_warm_refused`]), the setup-token's
/// seal and the gate's local half; then the seed's snapshot and every scan
/// (`workspace::prepare` with the CLI's caps, as `box seed` takes them): a
/// finding or uncommitted changes over a `[seed]` cap are exit 9 here,
/// nothing unsealed or started.
fn warm_check(ctx: &Ctx, workspace: &std::path::Path, prewarm: bool, claude_version: Option<&str>, chat: bool) -> Result<Warm> {
    let purpose = if prewarm { "prewarm" } else { "operator" };
    let flags = run::RunFlags { workspace: Some(workspace.to_path_buf()), egress: Some(run::Egress::Vpc), purpose, wait: true, ..run::RunFlags::default() };
    let mut plan = run::RunPlan::from_cfg(&ctx.cfg, &flags)?;
    // Its own client token, as the smoke's: a stop while `select` runs still finds the VM it started.
    plan.client_token = Some(uuid::Uuid::now_v7().to_string());
    let seed = warm_seed(ctx, workspace, prewarm)?;
    if let (false, Ok(ws)) = (chat, &seed) {
        sole_warm_refused(&ctx.cfg, ws)?;
    }
    let cred = sealed_token_plan(ctx)?;
    provisional_gate(ctx, &plan)?;
    let prepared = match &seed {
        Ok(ws) => Some(crate::bridge::workspace::prepare(&ctx.paths, &ctx.cfg, ws, &crate::bridge::workspace::SeedLimits::cli(&ctx.cfg, None))?),
        Err(_) => None,
    };
    // A seed goes only to a VM that serves the workspace routes (L5).
    plan.workspace_cap = seed.is_ok();
    // S9: and the transcript store's (a session's restore pulls its chat from S3 there).
    plan.transcript_cap = seed.is_ok();
    Ok(Warm { plan, cred, seed, prepared: std::cell::Cell::new(prepared), chat: None, claude: warm_claude_version(claude_version) })
}

/// R-154: a warm with no chat of a workspace whose chats run alone (its `[[workspace]]` says `sole_vm`, as P0's
/// `workspace::sole_of` reads it) is refused (`Policy`, exit 9) before any Touch ID: each chat there takes only a VM
/// placed for it alone, so a VM warmed without one is taken by none, while it counts toward `[vm].max_concurrent` until
/// it idles out (the prewarm skips such a workspace too, `sole_vm`). The line names `session stage UUID --warm`, which
/// warms a chat's own.
fn sole_warm_refused(cfg: &BridgeConfig, ws: &crate::bridge::workspace::WorkspaceRef) -> Result<()> {
    if !crate::bridge::workspace::workspace_cfg(cfg, ws).is_some_and(|w| w.sole_vm) {
        return Ok(());
    }
    Err(CliError::Policy(format!(
        "vm warm: {} is in a [[workspace]] with sole_vm = true, where each chat runs on a VM placed for it alone: a VM warmed with no chat is one none of them takes, though it counts toward [vm].max_concurrent; ai-env session stage UUID --warm warms a chat's own (nothing was started)",
        ws.cwd.display()
    )))
}

/// R-154: the chat a warm with a chat (`session stage --warm`) makes ready runs on the VM its reopen takes: a VM of
/// its own when it runs alone (`workspace::chat_sole`, by its row's access id: its workspace `sole_vm`, or its row
/// marked sole); a shared one otherwise, and for a warm with no seed (its workspace unresolved: no chat reopens
/// there). A chat with no access id yet gets one at its first remote start, so its own VM is that start's.
fn warm_sole(ctx: &Ctx, w: &Warm, session: &str) -> Option<String> {
    let ws = w.seed.as_ref().ok()?;
    let row = crate::bridge::registry::read(&ctx.paths, session).ok().flatten();
    crate::bridge::workspace::chat_sole(&ctx.cfg, ws, row.as_ref().and_then(crate::bridge::registry::SessionRow::access), row.as_ref())
}

/// `vm warm`'s claude version (S11, LD-9): `flag`, else the installed Cursor bundle's (`doctor::pick_bundle` of
/// `~/.cursor/extensions`, as `infra pin --bundle-version` reads it), `N.N.N` only.
fn warm_claude_version(flag: Option<&str>) -> Option<String> {
    if let Some(v) = flag {
        return Some(v.to_string());
    }
    let dir = std::path::PathBuf::from(std::env::var_os("HOME")?).join(".cursor").join("extensions");
    crate::bridge::doctor::pick_bundle(&crate::bridge::doctor::installed_extension_names(&dir)).map(|(v, _)| v).filter(|v| crate::wire::pin::is_version(v))
}

/// The workspace `vm warm` seeds (S8 §11): `workspace::resolve`'s. One the
/// seed cannot carry (no git repository, an unsupported repository) is
/// warmed without a seed by hand, which is said: `vm exec` there still wants
/// the token. The prewarm (`prewarm`) refuses it instead, as a remote
/// session's P0 does (D6: exit 9, nothing leaves the Mac; an unsupported
/// repository: exit 1): no chat there could use the VM. Its refusal is
/// audited as the data plane audits the seed's other refusals
/// (`workspace::audit`: `seed_refused`, step `resolve`, the actor the
/// process's voice, `wrapper` for a prewarm), with purpose `prewarm`. Any
/// other refusal (outside the roots) is the warm's.
fn warm_seed(ctx: &Ctx, workspace: &std::path::Path, prewarm: bool) -> Result<std::result::Result<crate::bridge::workspace::WorkspaceRef, String>> {
    use crate::bridge::workspace::code;
    match crate::bridge::workspace::resolve(&ctx.cfg, workspace, None) {
        Ok(ws) => Ok(Ok(ws)),
        Err(e @ (BridgeError::WorkspaceRefused { code: code::NOT_A_GIT_REPO, .. } | BridgeError::WorkspaceFailed { code: code::UNSUPPORTED_REPO, .. })) if !prewarm => Ok(Err(e.to_string())),
        Err(e @ (BridgeError::WorkspaceRefused { code: code::NOT_A_GIT_REPO, .. } | BridgeError::WorkspaceFailed { code: code::UNSUPPORTED_REPO, .. })) => {
            let why = if matches!(e, BridgeError::WorkspaceRefused { .. }) { code::NOT_A_GIT_REPO } else { code::UNSUPPORTED_REPO };
            crate::bridge::workspace::audit(&ctx.paths, crate::bridge::remote::audit_event::SEED_REFUSED, &[("workspace", workspace.display().to_string()), ("code", why.to_string()), ("step", "resolve".to_string()), ("purpose", "prewarm".to_string())]);
            Err(e.into())
        }
        Err(e) => Err(e.into()),
    }
}

/// `vm warm --dry-run` (S8): what a warm would do, said and nothing done
/// (no AWS call, no Touch ID; nothing written but the scans' clean-object
/// cache): the workspace and its seed, what the seed carries and its scans
/// (the prechecks took them: a finding was exit 9 there), the VM the
/// registry would offer for reuse (SELECT_VM's own filter,
/// `run::reuse_candidate`, when the plan reuses at all; the image version is
/// resolved live, so offline only an `N.M` one filters, and the line says
/// when the reuse hangs on it; GetMicrovm decides at the warm itself) or a
/// new one, the token's seal.
fn warm_dry_run(ctx: &Ctx, w: &Warm, json: bool) -> Result<()> {
    let now = unix_now();
    let key = w.plan.workspace.as_ref().map(|(p, _)| run::workspace_key(p));
    let version = w.plan.want_version.contains('.').then_some(w.plan.want_version.as_str());
    let wanted = ExpectedEcho::for_plan(w.plan.egress, &w.plan.egress_connectors);
    let rows = registry::list_rows(&ctx.paths)?;
    let reusable = match (&key, &wanted) {
        (Some(key), Some(wanted)) if w.plan.reuse => rows.iter().find(|r| run::reuse_candidate(r, &w.plan, wanted, key, version, None, now)),
        _ => None,
    };
    let carries = w.prepared.take().map(|p| p.summary());
    let seed = match &w.seed {
        Ok(ws) => serde_json::json!({ "cwd": ws.cwd, "root": ws.root, "vm_path": ws.vm_cwd, "branch": ws.head.branch(), "head": ws.head.sha(), "prepared": carries }),
        Err(why) => serde_json::json!({ "none": why }),
    };
    if json {
        return json_out(&serde_json::json!({
            "backend": ctx.backend_name(), "dry_run": true, "workspace": key, "seed": seed,
            "reuse": reusable.map(|r| r.id.clone()), "image_version": w.plan.want_version, "tag": w.cred.tag, "account": w.cred.account,
        }));
    }
    match &w.seed {
        Ok(ws) => outln!("the seed: {} at {} ({}), checked out at {} in the VM", ws.root.display(), ws.head.sha(), ws.head.branch().unwrap_or("a detached HEAD"), ws.vm_cwd),
        Err(why) => outln!("no seed: {why}"),
    }
    if let Some(s) = &carries {
        use crate::bridge::workspace::snapshot::human_bytes;
        match &s.wip {
            Some(wip) => outln!("  uncommitted: {} path(s) changed, {} untracked file(s), {} new", wip.changed, wip.untracked, human_bytes(wip.new_bytes)),
            None => outln!("  uncommitted: none carried"),
        }
        let trust = if s.trust_repo_settings { " (trust_repo_settings: the repo mode is off)" } else { "" };
        outln!("  scan: {} object(s), {} from the clean cache, {} settings file(s): clean{trust}", s.objects, s.cached, s.settings_files);
        for note in &s.notes {
            crate::bridge::voice::note(note);
        }
    }
    match reusable {
        Some(r) if version.is_some() => outln!("the VM: {} (its row says {}; GetMicrovm decides at the warm)", r.id, r.status.as_str()),
        Some(r) => outln!("the VM: {} (its row says {} at image version {}: reused if `{}` is still that version; GetMicrovm decides at the warm)", r.id, r.status.as_str(), r.image_version, w.plan.want_version),
        None if !w.plan.reuse => outln!("the VM: a new one with vpc egress (image version {}; [vm].reuse_per_workspace is off)", w.plan.want_version),
        None => outln!("the VM: a new one with vpc egress (image version {})", w.plan.want_version),
    }
    let account = w.cred.account.as_ref().map(|a| format!(" (Claude account {a})")).unwrap_or_default();
    outln!("the setup-token: seal {}{account}, delivered unless the VM holds it; nothing was started: no AWS call, no Touch ID", w.cred.tag);
    Ok(())
}

/// What `vm warm` did for the workspace's checkout (S8).
enum Seeded {
    /// `workspace::ensure_workspace`'s outcome.
    Done(crate::bridge::workspace::EnsureOutcome),
    /// No seed, and why.
    None(String),
}

/// The seed of `vm warm` (S8 §11): `workspace::ensure_workspace` with the
/// CLI's caps, through the data plane on `api`
/// (`remote::pipeline::data_plane`), of `prepared`, the WIP snapshot and the
/// scans the prechecks took before the Touch ID (`ensure_workspace` takes
/// them itself when there is none). A VM whose shim does not serve the
/// workspace routes (`caps`, as its `/health` just showed them) is warmed
/// without a seed, which is said (`make deploy`).
async fn seed_on<A: MicrovmApi + 'static>(ctx: &Ctx, api: &std::sync::Arc<A>, row: &VmRow, vm: &VmInfo, caps: &[String], seed: &std::result::Result<crate::bridge::workspace::WorkspaceRef, String>, prepared: Option<crate::bridge::workspace::PreparedSeed>) -> Result<Seeded> {
    use crate::bridge::workspace::{self as ws_mod, EnsureCtx, SeedLimits, SeedWant};
    let ws = match seed {
        Ok(ws) => ws,
        Err(why) => return Ok(Seeded::None(why.clone())),
    };
    if !caps.iter().any(|c| c == crate::wire::frame::CAP_WORKSPACE_V1) {
        return Ok(Seeded::None(format!("{} runs an image older than S8 (no {}): make deploy", vm.id, crate::wire::frame::CAP_WORKSPACE_V1)));
    }
    let lim = SeedLimits::cli(&ctx.cfg, None);
    let mut target_row = row.clone();
    if !vm.endpoint.is_empty() {
        target_row.endpoint = Some(vm.endpoint.clone());
    }
    let target = crate::bridge::agent::AgentTarget::from_row(&target_row)?;
    let (dp, tokens) = crate::bridge::remote::pipeline::data_plane(ctx, api, &vm.id, true)?;
    // Each step to the log (a send reports many times); the outcome is the warm's line.
    let progress = |p: ws_mod::SeedProgress| tracing::info!("seed: {p:?}");
    let ectx = EnsureCtx { api: &**api, dp: &*dp, tokens: &*tokens, paths: &ctx.paths, cfg: &ctx.cfg, target: &target, caps, ws, lim, deadline: None, progress: &progress };
    Ok(Seeded::Done(ws_mod::ensure_workspace(&ectx, prepared, SeedWant::Auto).await?))
}

/// `vm warm --prewarm`'s record in the warm lock it inherits on fd 3 (S8
/// §11): `pid=` and `started_at=` when it starts, `finished_at=` when it
/// ends; the wrapper's next prewarm reads `finished_at` for its cool-down.
/// Only a fd 3 that is this workspace's warm lock file is adopted (a `vm
/// warm --prewarm` typed by hand has none). Holding it keeps the lock: it
/// goes when this process does, never with a child (fd 3 is made
/// close-on-exec first: no git or age of the prewarm inherits it).
struct WarmRecord(std::fs::File);

impl WarmRecord {
    /// fd 3, when it is the warm lock of `workspace` (the same file as
    /// `state/workspaces/<slug>.warm.lock`), stamped with this process: the
    /// record written anew from its first byte (the wrapper read the last
    /// one through this open file, so its offset may be past the end; a
    /// write there would leave a hole of NULs before it, which the next
    /// read's 4 KiB would come to hold alone).
    fn adopt(paths: &Paths, workspace: &std::path::Path) -> Option<WarmRecord> {
        use std::io::{Seek as _, Write as _};
        use std::os::fd::FromRawFd as _;
        use std::os::unix::fs::MetadataExt as _;
        // SAFETY: an all-zero `struct stat` is a valid value of it.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat(2) on fd 3 into `st`; it only reads the descriptor, which nothing owns yet.
        if unsafe { libc::fstat(3, &raw mut st) } != 0 {
            return None;
        }
        // Whatever fd 3 is, no child of the prewarm gets it (the wrapper's dup2 cleared the flag for this exec only).
        // SAFETY: fcntl(2) F_SETFD on the open descriptor 3; the flag is the descriptor's, the lock the open file's.
        unsafe {
            libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        let slug = crate::wire::slug::project_dir_name(workspace).ok()?;
        let lock = std::fs::symlink_metadata(paths.workspace_warm_lock(&slug)).ok().filter(std::fs::Metadata::is_file)?;
        if u64::try_from(st.st_dev).ok()? != lock.dev() || st.st_ino != lock.ino() {
            return None;
        }
        // SAFETY: fd 3 is open (fstat above) and is the warm lock's file; this process owns it from here on.
        let mut file = unsafe { std::fs::File::from_raw_fd(3) };
        let _ = file.set_len(0);
        let _ = file.seek(std::io::SeekFrom::Start(0));
        let _ = write!(file, "pid={}\nstarted_at={}\n", std::process::id(), unix_now());
        Some(WarmRecord(file))
    }
}

impl Drop for WarmRecord {
    fn drop(&mut self) {
        use std::io::{Seek as _, Write as _};
        let _ = self.0.seek(std::io::SeekFrom::End(0));
        let _ = writeln!(self.0, "finished_at={}", unix_now());
    }
}

/// `vm warm <workspace>` (S7, S8): the workspace's VM (started with vpc
/// egress when it has none), its `/health` (which records the shim's caps;
/// S9: for a workspace the seed carries, one without `transcript_s3_v1` is
/// exit 7, nothing seeded or delivered: no chat takes it), then, in
/// parallel, the seed (S8: `workspace::ensure_workspace` with the
/// CLI's caps, of the snapshot the prechecks scanned before the Touch ID;
/// none for a workspace the seed cannot carry, said) and the
/// credential's local and live gate with its token; then the setup-token
/// delivered with no spawn (`credential::deliver_only`), unless the VM holds
/// it already. It holds the workspace's `.active` lock, shared, while it
/// runs (a closing session never suspends the VM under it). `--prewarm`
/// (the wrapper's, S8 §11) prints nothing on stdout.
///
/// A stop signal (`signals`) ends it at once, the delivery included: 130
/// after SIGINT, 143 after SIGTERM or SIGHUP, an unseal's dialog closed, and
/// a VM it started named (it keeps running, and the next warm reuses it):
/// one that a RunMicrovm in flight at the stop made is adopted first, as the
/// smoke adopts its own, after a line that says it is looked for and for how
/// long (a second stop gives that up; [`warm_stopped`]). Before the
/// delivery nothing was delivered. A delivery under way is given up where it
/// stands; the delivery names the VM in its row before its `credential`
/// frame leaves, so the row then says whether the VM may hold the token, as
/// `creds status` does: any delivery the row records, of this seal or an
/// earlier one, is named with `ai-env vm terminate`.
///
/// Given `session stage --warm`'s chat (`w.chat`, S9 R5-AWS-1), last, once
/// the warm's lines are out: that chat restored from S3 into this VM with
/// no deadline (`s3::stage::restore_into`, on this warm's API: no Touch ID
/// of its own), so the next reopen there keeps it within Cursor's window;
/// what it did is the result. A stop gives the restore up where it stands
/// (the VM renames a pulled file into place only once every part checked).
#[allow(clippy::too_many_arguments)]
async fn warm<A: MicrovmApi + crate::bridge::s3::S3Sign + 'static, E: EndpointClient>(ctx: &Ctx, api: std::sync::Arc<A>, ep: &E, w: &Warm, json: bool, prewarm: bool, supply: Option<crate::bridge::agent::credential::CredentialSupply<'_>>) -> Result<Option<crate::bridge::s3::stage::WarmRestore>> {
    use crate::bridge::agent::credential::{self, CredentialFlags, Warmed};
    use crate::bridge::signals::{say, stoppable, Stops};
    let supply = supply.ok_or_else(|| CliError::Msg("internal: vm warm without its keystore".into()))?;
    let plan = &w.plan;
    warn_plan(plan);
    let _active = plan.workspace.as_ref().and_then(|(_, slug)| match crate::bridge::vm::lock::lock_shared_blocking(&ctx.paths.workspace_active(slug), crate::bridge::remote::pipeline::ACTIVE_WAIT) {
        Ok(guard) => Some(guard),
        Err(e) => {
            crate::bridge::voice::warn(&format!("the workspace's .active lock: {e}; warming without it"));
            None
        }
    });
    // How far back the adoption sweep after a stop looks for the VM this warm's RunMicrovm made.
    let t0_unix = unix_now();
    let mut stops = Stops::take()?;
    // The VM `select` started for this warm, once known: every failure and every stop names it.
    let started = std::cell::RefCell::new(None::<String>);
    let kept = warm_kept;
    let started_note = |e: CliError| match started.borrow().as_deref() {
        Some(id) => crate::bridge::creds::with_note(e, &kept(id)),
        None => e,
    };
    let ready = async {
        let (row, vm, reused) = match select(ctx, &*api, plan).await? {
            run::Selected::Started { row, vm, .. } => {
                *started.borrow_mut() = Some(vm.id.clone());
                (row, vm, false)
            }
            run::Selected::Reused { row, vm, .. } => (row, vm, true),
        };
        let (health, _) = health::read_health(&*api, ep, &ctx.paths, &vm.id, ctx.backoff()).await?;
        // S9: a VM without the transcript store is one no chat takes (SELECT_VM passes it over, and a session
        // refuses one it starts: `remote::pipeline::workspace_caps`), so nothing is seeded or delivered there. Its
        // image predates the store yet holds an egress pass (a publish that failed after the S9 deploy, a rollback).
        let cap = crate::wire::frame::CAP_TRANSCRIPT_S3_V1;
        if plan.transcript_cap && !health.caps.iter().any(|c| c == cap) {
            let e: CliError = BridgeError::NoCapability { cap, message: format!("{} (image version {}) does not serve the transcript store", vm.id, vm.image_version) }.into();
            // Not `warm_kept`'s note (a warm again reuses it): no chat or warm takes this one.
            return Err(match started.borrow_mut().take() {
                Some(id) => crate::bridge::creds::with_note(e, &format!("{id} was started for this workspace and keeps running, but no chat or warm takes it: `ai-env vm terminate {id}` ends it")),
                None => e,
            });
        }
        let row = registry::read_row(&ctx.paths, &vm.id)?.unwrap_or(row);
        let flags = CredentialFlags { with_credential: true, ..CredentialFlags::default() };
        let cred = credential::check(&ctx.cfg, &ctx.paths, &row, &[], &flags)?.ok_or_else(|| CliError::Msg("internal: no credential plan".into()))?;
        // The seed beside the gate and the token (S8): neither waits for the other.
        let (seeded, prepared) = tokio::try_join!(seed_on(ctx, &api, &row, &vm, &health.caps, &w.seed, w.prepared.take()), credential::prepare(ctx, &*api, ep, &row, &vm, &cred, supply))?;
        let env = crate::bridge::agent::exec::agent_env(ctx, &*api, ep, &row, Some(&vm))?;
        Ok::<_, CliError>((row, health.caps, vm, reused, cred, env, prepared.delivery, seeded))
    };
    let (row, caps, vm, reused, cred, env, delivery, seeded) = match stoppable(&mut stops, ready).await {
        Ok(r) => r.map_err(started_note)?,
        Err(stop) => {
            let known = started.borrow().clone();
            return Err(warm_stopped(ctx, &*api, ep, plan, known, t0_unix, stop, stops.next()).await);
        }
    };
    // The dial, the hello and the frame's answer can each take tens of seconds: a stop drops the delivery where
    // it stands. One that came before the frame left sends nothing; for one after, the row already names the VM.
    let warmed = match stoppable(&mut stops, credential::deliver_only(&env, delivery)).await {
        Ok(r) => r.map_err(|e| started_note(e.into()))?,
        Err(stop) => {
            // As `creds status` reads the row (F14): any delivery it records, whatever its seal, may be held; a row
            // that cannot be read may be too. Only a row that names this seal can say this run sent it.
            let what = match registry::read_row(&ctx.paths, &vm.id) {
                Ok(Some(r)) if r.credential_at.is_some() && r.credential_tag.as_deref() == Some(cred.tag.as_str()) => {
                    format!("{} may hold the setup-token (seal {}), as its row records: `ai-env vm terminate {}` clears it", vm.id, cred.tag, vm.id)
                }
                Ok(Some(r)) if r.credential_at.is_some() => format!(
                    "nothing was delivered by this run, but {} may hold a token sent to it earlier (seal {}, as its row records): `ai-env vm terminate {}` clears it",
                    vm.id,
                    r.credential_tag.as_deref().unwrap_or("unknown"),
                    vm.id
                ),
                Ok(_) => "nothing was delivered".to_string(),
                Err(e) => format!("{}'s row cannot be read ({e}), so it may hold a token sent to it earlier: `ai-env vm terminate {}` clears it", vm.id, vm.id),
            };
            say(&format!("ai-env: {} ({}) while the setup-token was being delivered to {}: the delivery was given up; {what}", stop.word(), stop.name(), vm.id));
            if let Some(id) = started.borrow().as_deref() {
                say(&format!("ai-env: {}", kept(id)));
            }
            return Err(CliError::Exit(stop.status()));
        }
    };
    let word = match warmed {
        Warmed::Delivered => "delivered",
        Warmed::AlreadyHeld => "already_held",
    };
    let (seed_word, seed_note) = match &seeded {
        Seeded::Done(outcome) => (Some(outcome.word()), match outcome {
            crate::bridge::workspace::EnsureOutcome::Kept { note, .. } => Some(note.clone()),
            _ => None,
        }),
        Seeded::None(why) => (None, Some(why.clone())),
    };
    if let Some(note) = &seed_note {
        crate::bridge::voice::note(&format!("seed: {note}"));
    }
    // The delivery's lines before the claude step, so a stop during it leaves them said.
    if !json && !prewarm {
        let how = if warmed == Warmed::Delivered { "now holds" } else { "already held" };
        let account = cred.account.as_ref().map(|a| format!(", Claude account {a}")).unwrap_or_default();
        outln!("{} {how} the setup-token (seal {}{account}): credentialed commands there need no Touch ID for it until the VM is suspended", vm.id, cred.tag);
        if let Some(word) = seed_word {
            outln!("{}: the workspace's checkout {word}", vm.id);
        }
    }
    // S11 (A.4, LD-8, LD-9): V into the VM's claude cache ahead of a chat, staged first when admitted and not
    // staged; the workspace's `.active` stays held. A failure to stage or fetch is a line, never the warm's exit.
    // A stop gives up the fetch's wait at once (the VM goes on fetching); a staging runs to its end (its stager VM
    // is ended by it), and a stop that came meanwhile ends the warm right after it, before the fetch. Either exits
    // with the stop's status.
    let v = w.claude.as_deref().unwrap_or("unknown");
    let claude_stopped = |stop: crate::bridge::signals::Stop, what: String| -> CliError {
        say(&format!("ai-env: {} ({}) while claude {v} {what}", stop.word(), stop.name()));
        if let Some(id) = started.borrow().as_deref() {
            say(&format!("ai-env: {}", kept(id)));
        }
        CliError::Exit(stop.status())
    };
    let staging = w.claude.as_deref().is_some_and(|v| caps.iter().any(|c| c == crate::wire::frame::CAP_CLAUDE_STAGE_V1) && crate::bridge::claude::needs_staging(&ctx.paths, v));
    let fetched = |stop: crate::bridge::signals::Stop| claude_stopped(stop, format!("was being fetched into {0}: {0} goes on fetching it", vm.id));
    let claude = if staging {
        let staged = crate::bridge::claude::fetch::warm_stage(ctx, &api, ep, &vm, &caps, w.claude.as_deref()).await;
        if let Some(stop) = stops.pending().await {
            if let Err(said) = &staged {
                if let Some(line) = &said.line {
                    say(&format!("ai-env: {line}"));
                }
            }
            return Err(claude_stopped(stop, format!("was being staged and fetched into {}: the warm stopped once the staging was over", vm.id)));
        }
        match staged {
            Ok(staged) => match stoppable(&mut stops, crate::bridge::claude::fetch::warm_fetch(ctx, &api, &row, &vm, staged, prewarm)).await {
                Ok(claude) => claude,
                Err(stop) => return Err(fetched(stop)),
            },
            Err(said) => said,
        }
    } else {
        match stoppable(&mut stops, crate::bridge::claude::fetch::warm_claude(ctx, &api, ep, &row, &vm, &caps, w.claude.as_deref(), prewarm)).await {
            Ok(claude) => claude,
            Err(stop) => return Err(fetched(stop)),
        }
    };
    if prewarm {
        tracing::info!(vm = %vm.id, warmed = word, seed = seed_word.unwrap_or("none"), "prewarmed");
        return Ok(None);
    }
    if json {
        let mut doc = serde_json::json!({ "backend": ctx.backend_name(), "id": vm.id, "reused": reused, "warmed": word, "tag": cred.tag, "account": cred.account, "seed": seed_word, "seed_note": seed_note });
        // S11: the claude step's field, left out while it says nothing (null).
        if let (false, Some(obj)) = (claude.json.is_null(), doc.as_object_mut()) {
            obj.insert("claude".into(), claude.json.clone());
        }
        json_out(&doc)?;
    } else if let Some(line) = &claude.line {
        outln!("{line}");
    }
    let Some(chat) = &w.chat else { return Ok(None) };
    let ws = w.seed.as_ref().map_err(|why| CliError::Msg(format!("{} was not restored into {}: {why}", chat.session, vm.id)))?;
    match stoppable(&mut stops, crate::bridge::s3::stage::restore_into(ctx, &api, &row, &vm, &caps, ws, chat)).await {
        Ok(r) => r.map(Some).map_err(|e| started_note(e.into())),
        Err(stop) => {
            say(&format!("ai-env: {} ({}) while {} was being restored into {}: the restore was given up; run it again", stop.word(), stop.name(), chat.session, vm.id));
            if let Some(id) = started.borrow().as_deref() {
                say(&format!("ai-env: {}", kept(id)));
            }
            Err(CliError::Exit(stop.status()))
        }
    }
}

async fn run_cmd<A: MicrovmApi + crate::bridge::s3::S3Sign>(ctx: &Ctx, api: &A, plan: &run::RunPlan, json: bool) -> Result<()> {
    warn_plan(plan);
    if plan.egress == run::Egress::Vpc {
        match connector_state_line(&ctx.paths, plan.egress_connectors.first().map(String::as_str)) {
            Some((true, w)) => eprintln!("ai-env: warning: {w}"),
            Some((false, h)) => eprintln!("ai-env: {h}"),
            None => {}
        }
    }
    let selected = select(ctx, api, plan).await?;
    let (row, vm, reused, resumed, run_ms, running_ms) = match selected {
        run::Selected::Started { row, vm, run_ms, running_ms } => (row, vm, false, false, run_ms, running_ms),
        run::Selected::Reused { row, vm, resumed } => (row, vm, true, resumed, 0, 0),
    };
    if json {
        json_out(&serde_json::json!({
            "backend": ctx.backend_name(), "id": vm.id, "state": vm.state.as_str(), "endpoint": vm.endpoint, "image_version": vm.image_version,
            "reused": reused, "resumed": resumed, "run_ms": run_ms, "running_ms": running_ms, "ingress": vm.ingress, "egress": vm.egress, "row": registry::view(&row),
        }))?;
    } else if reused {
        let left = row.wall_left(unix_now()).map_or_else(|| "-".into(), fmt_secs);
        outln!("reusing {} ({}{}, wall left {left})", vm.id, vm.state.as_str(), if resumed { ", resumed" } else { "" });
    } else {
        outln!("{}", started_line(&row, &vm, run_ms, running_ms));
    }
    let items = gc::reconcile_applied(api, &ctx.paths, &plan.image_arn).await;
    if ctx.cfg.vm.auto_gc {
        auto_gc(ctx, api, items.as_deref().unwrap_or_default(), &vm.id).await;
    } else {
        gc_hint(items);
    }
    Ok(())
}

/// `[vm].auto_gc = true` (plan S4 D17): after a `vm run`, terminate the
/// registry VMs whose wall passed or is under a minute away — never the VM
/// this run just started or reused, never an orphan, never another owner's.
/// Each running one is synced first, as `vm terminate` and `vm gc` sync
/// theirs (S9 plan §5: the transcripts its sessions keep in S3, best
/// effort, bounded; a failure is a warning; a suspended one is not woken).
async fn auto_gc<A: MicrovmApi + crate::bridge::s3::S3Sign>(ctx: &Ctx, api: &A, items: &[gc::GcItem], just_selected: &str) {
    for id in items.iter().filter(|i| i.class == gc::GcClass::RegistryExpired).filter_map(|i| i.id.as_deref()).filter(|id| *id != just_selected) {
        for w in crate::bridge::s3::commands::sync_before_terminate(ctx, api, id).await {
            eprintln!("ai-env: warning: {w}");
        }
        match run::terminate_and_record(api, &ctx.paths, id, "gc-expired", None).await {
            Ok(_) => eprintln!("ai-env: auto_gc: terminated {id} (its wall passed or is under a minute away)"),
            Err(e) => eprintln!("ai-env: auto_gc: could not terminate {id}: {e}"),
        }
    }
}

async fn list<A: MicrovmApi>(ctx: &Ctx, api: &A, all: bool, json: bool) -> Result<()> {
    // S11: the survey is `vm::ops`' (the panel's too); `--json` runs no reconcile, as before.
    let survey = crate::bridge::vm::ops::survey(ctx, api, all, !json).await?;
    if json {
        return json_out(&crate::bridge::vm::ops::survey_json(&survey));
    }
    for line in list_lines(&survey, all) {
        outln!("{line}");
    }
    if let Some(line) = &survey.hint {
        eprintln!("ai-env: {line}");
    }
    Ok(())
}

/// The stdout lines `vm list` prints for `survey` (the panel's `vm-refresh`
/// result too, B §B5.8): the `ID STATE AGE WALL-LEFT …` header and one row
/// per VM, or the `no VMs…` line; the hint is not among them (stderr).
pub(crate) fn list_lines(survey: &crate::bridge::vm::ops::Survey, all: bool) -> Vec<String> {
    let now = survey.now;
    if survey.items.is_empty() {
        return vec![format!("no VMs{}", if all { "" } else { " (TERMINATED hidden; --all shows them)" })];
    }
    let mut lines = vec![format!("{:<46} {:<12} {:>7} {:>9} {:>7} {:>8}  {:<24} SOURCE", "ID", "STATE", "AGE", "WALL-LEFT", "RUN", "COST", "WHERE")];
    for item in &survey.items {
        let (id, state, source) = (&item.id, &item.state, item.source);
        let age = item.started_at.map_or_else(|| "-".into(), |t| fmt_secs(i64::try_from(now.saturating_sub(t)).unwrap_or(i64::MAX)));
        let left = wall_left_cell(state, item.row.as_ref(), now);
        let place = item.row.as_ref().and_then(|r| r.workspace.clone().or_else(|| r.label.clone())).unwrap_or_else(|| "-".into());
        // S11 (B §B3.6): RUN and COST over the VM's life to now, `-` without a cell.
        let run = item.cost.as_ref().map_or_else(|| "-".into(), |c| fmt_secs(i64::try_from(c.running_s).unwrap_or(i64::MAX)));
        let cost = item.cost.as_ref().map_or_else(|| "-".into(), |c| format!("${:.3}", c.usd));
        lines.push(format!("{id:<46} {state:<12} {age:>7} {left:>9} {run:>7} {cost:>8}  {place:<24} {source}"));
    }
    lines
}

async fn status<A: MicrovmApi>(ctx: &Ctx, api: &A, id: &str, json: bool) -> Result<()> {
    let vm = api.get(id).await?;
    refresh_row(&ctx.paths, &vm, crate::bridge::vm::ops::Via::Status);
    if json {
        let row = registry::read_row(&ctx.paths, id).ok().flatten();
        return json_out(&serde_json::json!({ "backend": ctx.backend_name(), "vm": vm, "row": row.as_ref().map(registry::view) }));
    }
    let started = vm.started_at_unix.and_then(|t| u64::try_from(t).ok());
    outln!("{}  {}{}", vm.id, vm.state.as_str(), vm.state_reason.as_deref().map(|r| format!(" ({r})")).unwrap_or_default());
    outln!("  endpoint   {}", if vm.endpoint.is_empty() { "-" } else { &vm.endpoint });
    outln!("  image      {} version {}", vm.image_arn, vm.image_version);
    outln!("  started    {}  max duration {} s", started.map_or_else(|| "-".into(), rfc3339_utc), vm.max_duration_s);
    outln!("  idle       {}", vm.idle.map_or_else(|| "(not echoed)".into(), |i| format!("max idle {} s, suspended {} s, auto-resume {}", i.max_idle_s, i.suspended_s, i.auto_resume)));
    outln!("  ingress    {}", if vm.ingress.is_empty() { "-".into() } else { vm.ingress.join(", ") });
    outln!("  egress     {}", if vm.egress.is_empty() { "-".into() } else { vm.egress.join(", ") });
    outln!("  role       {}", vm.execution_role_arn.as_deref().unwrap_or("-"));
    if let Some(t) = vm.terminated_at_unix.and_then(|t| u64::try_from(t).ok()) {
        outln!("  terminated {}", rfc3339_utc(t));
    }
    Ok(())
}

async fn health_cmd<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, id: &str, json: bool) -> Result<()> {
    let (h, stats) = health::read_health(api, ep, &ctx.paths, id, ctx.backoff()).await?;
    if stats.resumed_note {
        eprintln!("ai-env: note: {id} was SUSPENDED; this request resumed it");
    }
    if json {
        return json_out(&serde_json::json!({ "backend": ctx.backend_name(), "id": id, "health": h, "attempts": stats.attempts, "elapsed_ms": stats.elapsed_ms, "reminted": stats.reminted }));
    }
    outln!(
        "ok shim {} claude {} run_hook_seen {} owner {} created {} boot_nonce {} uptime {} s (HTTP 200, {} ms, {} attempt{})",
        h.shim_version,
        h.claude_version.as_deref().unwrap_or("-"),
        if h.run_hook_seen { "yes" } else { "no" },
        h.owner.as_deref().unwrap_or("-"),
        h.created.as_deref().unwrap_or("-"),
        h.boot_nonce.as_deref().unwrap_or("-"),
        h.uptime_s,
        stats.elapsed_ms,
        stats.attempts,
        if stats.attempts == 1 { "" } else { "s" }
    );
    Ok(())
}

async fn token_cmd<A: MicrovmApi>(ctx: &Ctx, api: &A, id: &str, port: u16, minutes: u16, reveal: bool) -> Result<()> {
    let tok = token::mint(api, &ctx.paths, id, port, minutes).await?;
    audit_event(&ctx.paths, crate::bridge::audit::event::VM_TOKEN, &[("id", id.to_string()), ("port", port.to_string()), ("minutes", minutes.to_string()), ("revealed", reveal.to_string())]);
    if reveal {
        eprintln!("ai-env: warning: this token opens port {port} of {id} until {}; it is printed alone on stdout — do not paste it anywhere else", rfc3339_utc(tok.expires_at_unix));
        outln!("{}", tok.value()?.expose());
    } else {
        outln!("Port({port}) token for {id} expires {}; value hidden (--reveal prints it alone on stdout)", rfc3339_utc(tok.expires_at_unix));
    }
    Ok(())
}

async fn suspend_resume<A: MicrovmApi>(ctx: &Ctx, api: &A, id: &str, suspend: bool, no_wait: bool) -> Result<()> {
    let done = crate::bridge::vm::ops::suspend_resume(ctx, api, id, suspend, no_wait).await?;
    outln!("{}", done.line());
    Ok(())
}

async fn terminate<A: MicrovmApi + crate::bridge::s3::S3Sign, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, id: Option<&str>, all: bool, yes: bool, no_wait: bool) -> Result<()> {
    let wait = (!no_wait).then(|| ctx.poll(run::Poll::SETTLE));
    if all {
        let arn = ctx.image_arn()?;
        let items = gc::terminate_all_plan(api, ep, &ctx.paths, &arn).await?;
        for i in items.iter().filter(|i| i.action == gc::GcAction::Keep) {
            eprintln!("ai-env: skipping {} ({}: {})", i.id.as_deref().unwrap_or("-"), i.class.name(), i.detail);
        }
        let targets: Vec<String> = items.iter().filter(|i| i.action == gc::GcAction::Terminate).filter_map(|i| i.id.clone()).collect();
        if targets.is_empty() {
            outln!("nothing to terminate");
            return Ok(());
        }
        for t in &targets {
            outln!("{t}");
        }
        if !yes {
            return Err(CliError::Msg(format!("nothing terminated: add --yes to terminate these {} VM(s)", targets.len())));
        }
        // Every target is tried; the failures are named at the end.
        let mut failed = Vec::new();
        for t in &targets {
            let start = Instant::now();
            // S9: a running VM's sessions' transcripts to S3 first (best effort; its tails go up at /terminate; a suspended one is not woken: its /suspend pushed them, once).
            for w in crate::bridge::s3::commands::sync_before_terminate(ctx, api, t).await {
                eprintln!("ai-env: warning: {w}");
            }
            match run::terminate_and_record(api, &ctx.paths, t, "operator", wait).await {
                Ok(_) if wait.is_none() => outln!("{t} terminate requested"),
                Ok(_) => outln!("{t} terminated ({})", ms_s(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))),
                Err(e) => {
                    eprintln!("ai-env: {t}: {e}");
                    failed.push(t.clone());
                }
            }
        }
        if !failed.is_empty() {
            return Err(CliError::Aws(format!("{} of {} VM(s) not confirmed terminated: {}", failed.len(), targets.len(), failed.join(", "))));
        }
        return Ok(());
    }
    let id = id.ok_or_else(|| CliError::Usage("vm terminate needs an id or --all".into()))?;
    // S11: the one-id terminate is `vm::ops`' (the panel's too).
    let done = crate::bridge::vm::ops::terminate_one(ctx, api, id, no_wait).await?;
    for w in &done.warnings {
        eprintln!("ai-env: warning: {w}");
    }
    outln!("{}", done.line());
    Ok(())
}

async fn gc_cmd<A: MicrovmApi + crate::bridge::s3::S3Sign, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, opts: &gc::GcOpts, json: bool) -> Result<()> {
    let arn = ctx.image_arn()?;
    // S9: each running VM gc terminates has its sessions' transcripts synced to S3 first (best effort; a suspended one is not woken).
    let sync_first = |id: String| async move { crate::bridge::s3::commands::sync_before_terminate(ctx, api, &id).await };
    let report = gc::gc_syncing(api, ep, &ctx.paths, &arn, opts, sync_first).await?;
    for e in &report.errors {
        tracing::warn!("vm gc: {e}");
    }
    if json {
        let items: Vec<serde_json::Value> = report
            .items
            .iter()
            .map(|i| serde_json::json!({ "class": i.class.name(), "id": i.id, "stem": i.stem, "age_s": i.age_s, "detail": i.detail, "action": i.action.name() }))
            .collect();
        let (n, usd) = expired_running(ctx, &report.items);
        json_out(&serde_json::json!({
            "backend": ctx.backend_name(), "yes": opts.yes, "items": items, "terminated": report.terminated, "adopted": report.adopted,
            "removed": report.removed, "marked": report.marked, "errors": report.errors, "egress_mismatches": report.mismatches,
            "expired_running": n, "expired_usd_per_hour": usd,
        }))?;
    } else {
        for i in &report.items {
            let who = i.id.clone().or_else(|| i.stem.clone()).unwrap_or_else(|| "-".into());
            let age = i.age_s.map_or_else(|| "-".into(), |a| fmt_secs(i64::try_from(a).unwrap_or(i64::MAX)));
            outln!("{:<16} {who:<46} {age:>7}  {} → {}", i.class.name(), i.detail, i.action.name());
        }
        // S11 (B §B3.8): what the expired VMs still running cost an hour, while a dry run leaves them.
        let (n, usd) = expired_running(ctx, &report.items);
        if n > 0 && !opts.yes {
            outln!("{n} expired VM(s) still run: ${usd:.3} an hour now");
        }
        let acted = report.terminated + report.adopted + report.removed + report.marked;
        // What `--yes` would act on, and your own orphans (only with --include-orphans AGE).
        let actionable = report.items.iter().filter(|i| matches!(i.class, gc::GcClass::RegistryExpired | gc::GcClass::RegistryGone | gc::GcClass::Adopt | gc::GcClass::PendingStale | gc::GcClass::TerminatedOld)).count();
        let orphans = report.items.iter().filter(|i| i.class == gc::GcClass::OrphanMine).count();
        if !opts.yes && actionable == 0 && orphans == 0 {
            outln!("nothing to terminate");
        } else if !opts.yes {
            outln!("dry run: {actionable} item(s) for --yes; {orphans} own orphan(s) for --yes --include-orphans AGE");
        } else if acted == 0 && report.errors.is_empty() {
            outln!("nothing to terminate");
        } else {
            outln!("terminated {}, adopted {}, marked terminated {}, removed {}", report.terminated, report.adopted, report.marked, report.removed);
        }
    }
    if report.errors.is_empty() {
        Ok(())
    } else {
        for e in &report.errors {
            eprintln!("ai-env: vm gc: {e}");
        }
        if report.mismatches > 0 {
            // A VM that failed the S5 egress gate is a policy finding (exit 9), whatever else failed.
            return Err(CliError::Policy(format!("vm gc: {} VM(s) failed the egress gate; {} action(s) failed", report.mismatches, report.errors.len())));
        }
        Err(CliError::Aws(format!("vm gc: {} action(s) failed", report.errors.len())))
    }
}

/// The `registry:expired` items gc's listing shows RUNNING, and what they cost an hour at their baseline (1 vCPU
/// and the memory their `vm_run` row names, else `[vm].memory_mib`; B §B3.8).
fn expired_running(ctx: &Ctx, items: &[gc::GcItem]) -> (usize, f64) {
    let ids: Vec<&str> = items.iter().filter(|i| i.class == gc::GcClass::RegistryExpired && i.detail.starts_with("RUNNING ")).filter_map(|i| i.id.as_deref()).collect();
    if ids.is_empty() {
        return (0, 0.0);
    }
    let now = crate::bridge::lab::now();
    let t = crate::bridge::cost::timeline_for(&ctx.paths, 0, now).ok();
    let usd: f64 = ids
        .iter()
        .map(|id| {
            let memory = t.as_ref().and_then(|t| t.vms.iter().find(|v| v.vm == *id)).map_or(ctx.cfg.vm.memory_mib, |v| v.memory_mib);
            crate::bridge::cost::usd_per_hour(memory)
        })
        .sum();
    (ids.len(), crate::bridge::cost::usd(usd))
}

// ---- smoke ----------------------------------------------------------------------------------

/// The T4.1 budgets.
const RUNNING_BUDGET_MS: u64 = 10_000;
const HEALTH_BUDGET_MS: u64 = 5_000;
const TERMINATED_BUDGET_MS: u64 = 30_000;

struct Steps {
    json: bool,
}

impl Steps {
    fn say(&self, line: &str) -> Result<()> {
        if self.json {
            eprintln!("smoke: {line}");
        } else {
            outln!("smoke: {line}");
        }
        Ok(())
    }
}

fn ms_since(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[allow(clippy::too_many_arguments)]
async fn smoke<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, plan: &run::RunPlan, keep: bool, json: bool, exec: bool, supply: Option<crate::bridge::agent::credential::CredentialSupply<'_>>) -> Result<()> {
    warn_plan(plan);
    let steps = Steps { json };
    let t0_unix = unix_now();
    steps.say(&format!(
        "image {} ({}), max duration {} s, idle {}/{}/{}, egress {}",
        plan.image_arn.rsplit(':').next().unwrap_or(&plan.image_arn),
        plan.want_version,
        plan.max_duration_s,
        plan.idle.max_idle_s,
        plan.idle.suspended_s,
        if plan.idle.auto_resume { "auto" } else { "manual" },
        plan.egress
    ))?;
    // A stop signal (`signals`) drops the flow (an unseal it waits on closes its dialog as it goes); the VM it
    // started is ended below. Ctrl-C is the smoke's cancel (exit 3); SIGTERM or SIGHUP end it the same way, then 143.
    let mut stops = crate::bridge::signals::Stops::take()?;
    let flow = smoke_flow(ctx, api, ep, plan, &steps, exec, supply);
    let outcome = match crate::bridge::signals::stoppable(&mut stops, flow).await {
        Ok(r) => r,
        Err(stop) => {
            let error = if stop == crate::bridge::signals::Stop::Int {
                CliError::Cancelled
            } else {
                crate::bridge::signals::say(&format!("ai-env: {} ({}): ending the smoke and its VM", stop.word(), stop.name()));
                CliError::Exit(stop.status())
            };
            Err(SmokeFail { id: None, kept_pending: None, gate: false, error })
        }
    };
    // The rows this smoke may have written carry its own client token, never another run's.
    let own_token = plan.client_token.as_deref().unwrap_or_default();
    let (id, record) = match outcome {
        Ok(ok) => (ok.0, Some(ok.1)),
        Err(fail) => {
            // Terminate whatever this smoke started (plan S4 D26), then report the failure. These lines may come
            // after a caught SIGHUP, with the terminal gone: `say`, never a panic that would cost the exit (F3).
            use crate::bridge::signals::say;
            let id = match (fail.id.clone(), &fail.kept_pending) {
                (Some(id), _) => Some((id, fail.gate)),
                (None, Some(pending)) => adopt(ctx, api, ep, pending, t0_unix, SMOKE_SWEEP).await,
                (None, None) => sweep_own(ctx, api, ep, own_token, t0_unix, SMOKE_SWEEP).await,
            };
            match id {
                // A VM that failed the S5 egress gate is never kept, --keep or not.
                Some((id, true)) => match run::terminate_and_record(api, &ctx.paths, &id, "policy", Some(ctx.poll(run::Poll::SETTLE))).await {
                    Ok(_) => say(&format!("smoke: terminated {id}: it failed the egress gate{}", if keep { " (--keep never keeps such a VM)" } else { "" })),
                    Err(e) => say(&format!("smoke: could not terminate {id}, which failed the egress gate: {e} — run: ai-env vm terminate {id} (or ai-env vm gc --yes)")),
                },
                Some((id, false)) if keep => say(&format!("smoke: --keep: {id} left running (ai-env vm terminate {id})")),
                Some((id, false)) => match run::terminate_and_record(api, &ctx.paths, &id, "smoke", Some(ctx.poll(run::Poll::SETTLE))).await {
                    Ok(_) => say(&format!("smoke: terminated {id} after the failure")),
                    Err(e) => say(&format!("smoke: could not terminate {id}: {e} — run: ai-env vm terminate {id}")),
                },
                None => {}
            }
            return Err(fail.error);
        }
    };
    let mut record = record.unwrap_or_default();
    if keep {
        steps.say(&format!("--keep: {id} left running (ai-env vm terminate {id})"))?;
    } else {
        let t = Instant::now();
        run::terminate_and_record(api, &ctx.paths, &id, "smoke", Some(ctx.poll(run::Poll::SETTLE))).await?;
        let ms = ms_since(t);
        steps.say(&format!("terminate → TERMINATED after {}", ms_s(ms)))?;
        record.insert("terminate_to_terminated_ms".into(), ms.into());
    }
    // The T4.1 budgets are wall-clock facts of the real service: with a lab
    // knob (the file fake, scaled polls) they are not judged.
    let verdict = Verdict::of(&mut record, ctx.knobs.active().is_empty());
    let summary = format!(
        "run→RUNNING {}, RUNNING→/health {}, terminate→TERMINATED {}",
        record.get("run_to_running_ms").and_then(serde_json::Value::as_u64).map_or_else(|| "-".into(), ms_s),
        record.get("running_to_health_ms").and_then(serde_json::Value::as_u64).map_or_else(|| "-".into(), ms_s),
        record.get("terminate_to_terminated_ms").and_then(serde_json::Value::as_u64).map_or_else(|| "-".into(), ms_s)
    );
    if json {
        outln!("{}", serde_json::Value::Object(record).to_string());
    } else {
        outln!("smoke {}: {summary}", verdict.word());
    }
    gc_hint(gc::reconcile_applied(api, &ctx.paths, &plan.image_arn).await);
    verdict.result(&summary)
}

/// What a smoke's finished record says: within the T4.1 budgets (when
/// `judged`), and `--exec`'s steps that ran but did not print what was
/// expected (`exec_ok` false), which fail the smoke once the record is out.
struct Verdict {
    within: bool,
    exec_problems: Option<Vec<String>>,
}

impl Verdict {
    /// Judge `record`, and write the verdict into it: `within_budget` (null
    /// when not `judged`) and `ok`.
    fn of(record: &mut serde_json::Map<String, serde_json::Value>, judged: bool) -> Verdict {
        let within = !judged
            || (record.get("run_to_running_ms").and_then(serde_json::Value::as_u64).is_some_and(|m| m <= RUNNING_BUDGET_MS)
                && record.get("running_to_health_ms").and_then(serde_json::Value::as_u64).is_some_and(|m| m <= HEALTH_BUDGET_MS)
                && record.get("terminate_to_terminated_ms").and_then(serde_json::Value::as_u64).is_none_or(|m| m <= TERMINATED_BUDGET_MS));
        record.insert("within_budget".into(), if judged { within.into() } else { serde_json::Value::Null });
        let exec_problems: Option<Vec<String>> = record.get("exec_ok").filter(|ok| ok.as_bool() == Some(false)).map(|_| {
            record.get("exec_problems").and_then(serde_json::Value::as_array).map(|l| l.iter().filter_map(|p| p.as_str().map(str::to_string)).collect()).unwrap_or_default()
        });
        record.insert("ok".into(), (within && exec_problems.is_none()).into());
        Verdict { within, exec_problems }
    }

    /// The summary line's word.
    fn word(&self) -> &'static str {
        if !self.within {
            "OVER BUDGET"
        } else if self.exec_problems.is_some() {
            "FAILED (exec)"
        } else {
            "ok"
        }
    }

    /// The command's result: `Ok` (exit 0), or exit 1 naming the failure.
    fn result(self, summary: &str) -> Result<()> {
        if !self.within {
            return Err(CliError::Msg(format!("smoke over budget (RUNNING ≤ 10 s, /health ≤ 5 s, TERMINATED ≤ 30 s): {summary}")));
        }
        match self.exec_problems {
            Some(p) => Err(CliError::Msg(format!("smoke --exec: {}", p.join("; ")))),
            None => Ok(()),
        }
    }
}

/// Why the smoke flow stopped, and what it may have left running.
struct SmokeFail {
    /// The VM this smoke started (terminate it).
    id: Option<String>,
    /// The pending row kept after two ambiguous RunMicrovm failures (adopt, then terminate).
    kept_pending: Option<Box<VmRow>>,
    /// The VM failed the S5 egress gate: terminated (`policy`) whatever `--keep` says.
    gate: bool,
    error: CliError,
}

impl From<BridgeError> for SmokeFail {
    fn from(e: BridgeError) -> Self {
        SmokeFail { id: None, kept_pending: None, gate: false, error: e.into() }
    }
}

fn fail_with(id: &str) -> impl FnOnce(BridgeError) -> SmokeFail + '_ {
    move |e| SmokeFail { id: Some(id.to_string()), kept_pending: None, gate: false, error: e.into() }
}

/// run → RUNNING → /health, with every assertion of T4.1; returns the VM id
/// and the timing record (termination is the caller's). The RUNNING answer's
/// egress is asserted first, before any request reaches the VM: anything but
/// exactly what the egress requires goes through the gate's reject path
/// (audit `vm_egress_mismatch` via `run`, terminated by `policy`, exit 9).
/// `--exec` (S6) then runs the `/agent` steps of `exec::smoke_exec`; their
/// verdict is in the record (`exec_ok`), which the caller judges once it is out.
async fn smoke_flow<A: MicrovmApi, E: EndpointClient>(
    ctx: &Ctx,
    api: &A,
    ep: &E,
    plan: &run::RunPlan,
    steps: &Steps,
    exec: bool,
    supply: Option<crate::bridge::agent::credential::CredentialSupply<'_>>,
) -> std::result::Result<(String, serde_json::Map<String, serde_json::Value>), SmokeFail> {
    let selected = run::select_vm_detailed(api, &ctx.paths, plan, ctx.poll(run::Poll::RUNNING)).await.map_err(|f| {
        let gate = matches!(f.error, BridgeError::EgressMismatch(_));
        SmokeFail { id: f.started, kept_pending: f.kept_pending, gate, error: f.error.into() }
    })?;
    let run::Selected::Started { row, vm, run_ms, running_ms } = selected else {
        return Err(SmokeFail { id: None, kept_pending: None, gate: false, error: CliError::Msg("smoke reused a VM (internal)".into()) });
    };
    let id = vm.id.clone();
    let say = |l: String| steps.say(&l).map_err(|e| SmokeFail { id: Some(id.clone()), kept_pending: None, gate: false, error: e });
    say(format!("run_microvm → {id} ({} ms); RUNNING after {}", run_ms, ms_s(running_ms)))?;
    // The S5 echo gate passed at RunMicrovm; the RUNNING answer must still echo exactly the same.
    let expected = ExpectedEcho::for_plan(plan.egress, &plan.egress_connectors);
    let egress_expected: Vec<String> = expected.as_ref().map(|e| e.connectors().to_vec()).unwrap_or_default();
    let egress_ok = expected.as_ref().is_some_and(|e| e.matches(&vm.egress, run::echo_alias(&ctx.paths, plan.egress, &plan.egress_connectors).as_ref()));
    let shown = |l: &[String]| if l.is_empty() { "(none echoed)".to_string() } else { l.join(", ") };
    say(format!("egress {} ({} egress: {})", shown(&vm.egress), plan.egress, if egress_ok { "exactly as required".to_string() } else { format!("NOT exactly {}", shown(&egress_expected)) }))?;
    if !egress_ok {
        let e = run::reject_echo(api, &ctx.paths, &id, expected.as_ref(), &vm.egress, "run", plan.purpose).await;
        let alive = matches!(&e, BridgeError::EgressMismatch(m) if !m.terminated);
        return Err(SmokeFail { id: alive.then(|| id.clone()), kept_pending: None, gate: true, error: e.into() });
    }
    let mut problems = Vec::new();
    if vm.max_duration_s != plan.max_duration_s as i32 {
        problems.push(format!("max duration echoed {} (sent {})", vm.max_duration_s, plan.max_duration_s));
    }
    match vm.idle {
        Some(i) if i == plan.idle => {}
        Some(i) => problems.push(format!("idle policy echoed {i:?} (sent {:?})", plan.idle)),
        None => problems.push("idle policy not echoed".into()),
    }
    let t = Instant::now();
    let (h, stats) = health::read_health(api, ep, &ctx.paths, &id, ctx.backoff()).await.map_err(fail_with(&id))?;
    let health_ms = ms_since(t);
    say(format!(
        "/health 200 after {} ({} attempt{}): claude {}, shim {}, owner {}, run_hook_seen {}",
        ms_s(health_ms),
        stats.attempts,
        if stats.attempts == 1 { "" } else { "s" },
        h.claude_version.as_deref().unwrap_or("-"),
        h.shim_version,
        h.owner.as_deref().unwrap_or("-"),
        if h.run_hook_seen { "yes" } else { "no" }
    ))?;
    if !h.run_hook_seen {
        problems.push("run_hook_seen is false".into());
    }
    if h.owner.as_deref() != Some(row.owner.as_str()) || row.owner != owner() {
        problems.push(format!("owner {:?} (expected {})", h.owner, owner()));
    }
    if h.created.as_deref() != Some(row.created.as_str()) {
        problems.push(format!("created {:?} (the payload said {})", h.created, row.created));
    }
    if h.boot_nonce.as_deref().is_none_or(str::is_empty) {
        problems.push("no boot_nonce".into());
    }
    if h.microvm_id.as_deref() != Some(id.as_str()) {
        problems.push(format!("microvm_id {:?} (expected {id})", h.microvm_id));
    }
    let expected_claude = crate::bridge::infra::read_infra_state(&ctx.paths).ok().flatten().and_then(|s| s.claude_version);
    match (&expected_claude, &h.claude_version) {
        (Some(want), Some(got)) if want != got => problems.push(format!("claude {got} (the image lock says {want})")),
        (_, None) => problems.push("/health reports no claude version (the /ready probe never succeeded)".into()),
        (None, Some(_)) => eprintln!("smoke: warning: state/infra.toml has no claude version to compare (make infra-status WRITE=1)"),
        _ => {}
    }
    say(format!("ingress {}", if vm.ingress.is_empty() { "(none echoed)".to_string() } else { vm.ingress.join(", ") }))?;
    if !problems.is_empty() {
        return Err(SmokeFail { id: Some(id.clone()), kept_pending: None, gate: false, error: CliError::Msg(format!("smoke assertions failed: {}", problems.join("; "))) });
    }
    let mut rec = serde_json::Map::new();
    rec.insert("backend".into(), ctx.backend_name().into());
    rec.insert("ts".into(), rfc3339_utc(unix_now()).into());
    rec.insert("id".into(), id.clone().into());
    rec.insert("image_version".into(), vm.image_version.clone().into());
    rec.insert("endpoint".into(), vm.endpoint.clone().into());
    rec.insert("owner".into(), row.owner.clone().into());
    rec.insert("created".into(), row.created.clone().into());
    rec.insert("max_duration_s".into(), vm.max_duration_s.into());
    rec.insert("idle".into(), serde_json::to_value(vm.idle).unwrap_or_default());
    rec.insert("ingress".into(), vm.ingress.clone().into());
    rec.insert("egress".into(), vm.egress.clone().into());
    rec.insert("egress_expected".into(), egress_expected.into());
    rec.insert("egress_ok".into(), egress_ok.into());
    rec.insert("execution_role".into(), vm.execution_role_arn.is_some().into());
    rec.insert("run_call_ms".into(), run_ms.into());
    rec.insert("run_to_running_ms".into(), running_ms.into());
    rec.insert("running_to_health_ms".into(), health_ms.into());
    rec.insert("health_attempts".into(), stats.attempts.into());
    rec.insert("health".into(), serde_json::to_value(&h).unwrap_or_default());
    if exec {
        let ran = crate::bridge::agent::exec::smoke_exec(ctx, api, ep, &row, expected_claude.as_deref()).await;
        for step in &ran.steps {
            say(step.line.clone())?;
        }
        ran.record(&mut rec);
        // S7: the credentialed step, on the row `/health` just gave its caps.
        if let Some(supply) = supply {
            let row = registry::read_row(&ctx.paths, &id).ok().flatten().unwrap_or(row);
            let cred = crate::bridge::agent::exec::smoke_credential(ctx, api, ep, &row, &vm, supply).await;
            say(cred.line.clone())?;
            cred.record(&mut rec);
        }
    }
    Ok((id, rec))
}

/// Who looks for its own VM after a failure or a stop ([`sweep_own`]): the
/// start of its lines, what made the VM it looks for, the purpose its
/// adoption's egress audit names, and, for an operator waiting on a stop,
/// how a second one gives the sweep up (said with how long the sweep may
/// poll, before it does; the smoke says nothing then).
#[derive(Debug, Clone, Copy)]
struct Sweeper {
    says: &'static str,
    run: &'static str,
    purpose: &'static str,
    skip: &'static str,
}

/// The smoke's sweep (plan S4 D26).
const SMOKE_SWEEP: Sweeper = Sweeper { says: "smoke:", run: "the ambiguous RunMicrovm", purpose: "smoke", skip: "" };

/// `vm warm`'s, after a stop that came while its `select` ran (F20).
const WARM_SWEEP: Sweeper = Sweeper {
    says: "ai-env:",
    run: "the RunMicrovm in flight at the stop",
    purpose: "operator",
    skip: "a second Ctrl-C or stop signal gives the search up and keeps its pending row for `ai-env vm gc`",
};

/// The VM a kept pending row stands for, by the adoption sweep, and whether
/// it failed the S5 egress gate: `Adopted` is terminated by the caller (the
/// smoke; `vm warm` names it), and so is a VM the sweep's egress gate
/// rejected but could not terminate (by `policy`, `--keep` or not);
/// `NoMatch` and `Unresolved` leave the row for `ai-env vm gc` and never
/// terminate anything (the VMs may be another run's). Its lines may come
/// after SIGHUP, with the terminal gone: `say`, never a panic (F3).
async fn adopt<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, pending: &VmRow, since_unix: u64, who: Sweeper) -> Option<(String, bool)> {
    use crate::bridge::signals::say;
    let (says, ran) = (who.says, who.run);
    match run::adopt_after_ambiguous_for(api, ep, &ctx.paths, pending, since_unix, ctx.poll(run::Poll::RUNNING), who.purpose).await {
        Ok(run::Adoption::Adopted(id)) => {
            say(&format!("{says} {ran} started {id} (adopted)"));
            Some((id, false))
        }
        Err(BridgeError::EgressMismatch(m)) if !m.terminated => {
            say(&format!("{says} {ran} started {}, which failed the egress gate and is not confirmed terminated", m.id));
            Some((m.id.clone(), true))
        }
        Err(e @ BridgeError::EgressMismatch(_)) => {
            say(&format!("{says} {ran}'s VM failed the egress gate: {e}"));
            None
        }
        Ok(run::Adoption::NoMatch) => {
            say(&format!("{says} no VM of this run is visible; the pending row {} is kept for `ai-env vm gc`", pending.stem()));
            None
        }
        Ok(run::Adoption::Unresolved(ids)) => {
            say(&format!("{says} VMs that may be this run's could not be asked ({}); nothing terminated — run `ai-env vm gc` later", ids.join(", ")));
            None
        }
        Err(e) => {
            say(&format!("{says} the adoption sweep failed: {e}; run `ai-env vm gc`"));
            None
        }
    }
}

/// After a failure without a VM id or kept row, and after Ctrl-C: the VM of
/// THIS smoke (or stopped `vm warm`), found only through the rows carrying
/// its own client token (an id row → that VM, failed the egress gate when
/// its row says `mismatch`; a pending row → the adoption sweep). Another
/// run's rows never match, and a failure before the pending row was written
/// (MaxConcurrent, a busy lock) finds nothing.
async fn sweep_own<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, client_token: &str, since_unix: u64, who: Sweeper) -> Option<(String, bool)> {
    if client_token.is_empty() {
        return None;
    }
    let rows = registry::list_rows(&ctx.paths).ok()?;
    let mine: Vec<&VmRow> = rows.iter().filter(|r| r.client_token == client_token).collect();
    if let Some(r) = mine.iter().find(|r| !r.is_pending_row() && r.status != RowStatus::Terminated) {
        return Some((r.id.clone(), r.egress_gate.as_deref() == Some(registry::GATE_MISMATCH)));
    }
    match mine.iter().find(|r| r.is_pending_row()) {
        Some(p) => {
            // The sweep may poll for up to RunMicrovm's own budget: an operator waiting on a stop is told so first.
            if !who.skip.is_empty() {
                let budget = ctx.poll(run::Poll::RUNNING).budget;
                let budget = if budget >= std::time::Duration::from_secs(1) { format!("{} s", budget.as_secs()) } else { format!("{} ms", budget.as_millis()) };
                crate::bridge::signals::say(&format!("{} looking for the VM {} may have started, for up to {budget} ({})", who.says, who.run, who.skip));
            }
            adopt(ctx, api, ep, p, since_unix, who).await
        }
        None => None,
    }
}

/// After a stop of `vm warm` before its `select` returned: the VM that
/// `select` may have started, found as the smoke finds its own
/// ([`sweep_own`]). Once RunMicrovm made it, its id row names it; while that
/// call was in flight only its pending row does, and the adoption sweep
/// adopts and records the VM (F20), so the next warm reuses it instead of
/// starting a second; the sweep says first that it looks, for how long, and
/// how to give it up. A second stop (`again`) gives the sweep up, saying the
/// pending row is kept for `ai-env vm gc`.
async fn warm_own_vm<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, client_token: &str, since_unix: u64, again: impl std::future::Future<Output = crate::bridge::signals::Stop>) -> Option<(String, bool)> {
    tokio::select! {
        biased;
        stop = again => {
            crate::bridge::signals::say(&format!(
                "ai-env: {} ({}) again: the search for the VM a RunMicrovm in flight may have started is given up; its pending row is kept: `ai-env vm gc` adopts the VM while it runs",
                stop.word(),
                stop.name()
            ));
            None
        }
        found = sweep_own(ctx, api, ep, client_token, since_unix, WARM_SWEEP) => found,
    }
}

/// What `vm warm` says of a VM it started, which keeps running.
fn warm_kept(id: &str) -> String {
    format!("{id} was started for this workspace and keeps running: `ai-env vm warm` again reuses it, `ai-env vm terminate {id}` ends it")
}

/// `vm warm` stopped by `stop` before its delivery: says nothing was
/// delivered, then names the VM this warm started, which keeps running:
/// `started`, once `select` returned it; else what a stop inside `select`
/// leaves under the warm's client token, the id row of a VM it started or,
/// while RunMicrovm was in flight, only its pending row, whose VM is
/// adopted ([`warm_own_vm`], which `again`, a second stop, cuts short). All
/// warm's stop does there; the error it exits with.
#[allow(clippy::too_many_arguments)]
async fn warm_stopped<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, plan: &run::RunPlan, started: Option<String>, since_unix: u64, stop: crate::bridge::signals::Stop, again: impl std::future::Future<Output = crate::bridge::signals::Stop>) -> CliError {
    use crate::bridge::signals::say;
    say(&format!("ai-env: {} ({}) before the setup-token was sent: nothing was delivered", stop.word(), stop.name()));
    let own = match started {
        Some(id) => Some((id, false)),
        None => warm_own_vm(ctx, api, ep, plan.client_token.as_deref().unwrap_or_default(), since_unix, again).await,
    };
    match own {
        Some((id, false)) => say(&format!("ai-env: {}", warm_kept(&id))),
        Some((id, true)) => say(&format!("ai-env: {id} was started for this workspace and failed the egress gate: `ai-env vm terminate {id}` (or `ai-env vm gc --yes`) ends it")),
        None => {}
    }
    CliError::Exit(stop.status())
}

// ---- `ai-env lab …` -------------------------------------------------------------------------

/// `ai-env lab …`.
pub fn lab_main(store: &Keystore, cmd: LabCmd) -> Result<()> {
    // Before anything could listen: a signal ignored when ai-env started stays ignored (`signals`).
    crate::bridge::signals::note_dispositions();
    match cmd {
        LabCmd::List { json } => probes::cmd_list(json),
        LabCmd::Show { probe, json } => probes::cmd_show(&probe, json),
        LabCmd::Run { probe, id, log, manual, note } => lab_run(store, &probe, id.as_deref(), log.as_deref(), manual.as_deref(), note),
    }
}

/// The log probes read at most this much of a `make logs` capture.
const MAX_LOG_BYTES: u64 = 64 * 1024 * 1024;

fn read_log(path: &std::path::Path) -> Result<String> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| CliError::Msg(format!("cannot read {}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    f.take(MAX_LOG_BYTES).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn with_note(derived: String, user: Option<&String>) -> Option<String> {
    Some(match user {
        Some(u) => format!("{derived}; {u}"),
        None => derived,
    })
}

fn lab_run(store: &Keystore, name: &str, id: Option<&str>, log: Option<&std::path::Path>, manual: Option<&str>, note: Option<String>) -> Result<()> {
    let spec = probes::spec(name).ok_or_else(|| CliError::Usage(format!("unknown probe {name:?} (ai-env lab list)")))?;
    // Only the probes `lab run` records: the S1 census, the S3 deploy, S7's setup-token-prefix (recorded
    // by `creds setup-token`) and S8's init-wrapper (the census) are refused, naming their recorder; so is a
    // probe of what Cursor showed (S8's dup probes) without the verdict observed there.
    if !spec.recorded_by.starts_with("ai-env lab run") || (spec.source == probes::Source::Cursor && manual.is_none()) {
        return Err(CliError::Usage(format!("{name} is a {} probe, recorded by: {}", spec.stage, spec.recorded_by)));
    }
    let paths = Paths::resolve()?;
    let _ = crate::bridge::logging::init(&crate::bridge::logging::LogOpts { path: paths.cli_log(), rust_log: std::env::var("RUST_LOG").ok() });
    // Refuse arguments a probe does not take before anything (a Touch ID, a VM) happens.
    let takes_log = matches!(name, "hooks-port" | "hooks-source-ip" | "runtime-env" | "disk-budget" | "snapshot-uniqueness" | "cloudtrail-payload");
    if log.is_some() && !takes_log {
        return Err(CliError::Usage(format!("{name} does not read a log (--log is for hooks-port, hooks-source-ip, runtime-env, disk-budget, snapshot-uniqueness and cloudtrail-payload)")));
    }
    if id.is_some() && !matches!(name, "cloudtrail-payload" | "connector-pending") {
        return Err(CliError::Usage(format!("{name} takes no positional argument (cloudtrail-payload takes a VM id, connector-pending a connector ARN)")));
    }
    if name == "connector-pending" && manual.is_none() {
        let Some(arn) = id else {
            return Err(CliError::Usage("connector-pending needs the ARN of a connector that is not ACTIVE yet (make connector-probe CONFIRM=create-probe-connector creates one and runs this)".into()));
        };
        if !crate::bridge::config::is_connector_arn(arn) {
            return Err(CliError::Usage(format!("connector-pending: {arn:?} is not arn:aws:lambda:{REGION}:<account>:network-connector:<name>[:<version>]")));
        }
    }
    if manual.is_some() && name == "dns-path" {
        // The credential gate trusts the newest dns-path row: only the live probe writes one. The operator's
        // acceptance is a separate, recorded act: naming the platform resolver they tested in [egress].
        return Err(CliError::Usage("dns-path is recorded only by the live probe (accept a platform resolver you tested by naming it: [egress].accept_platform_dns = \"<ip>\")".into()));
    }
    let knob_note = crate::bridge::egress::check::FAKE_SHELL_NOTE;
    if name == "dns-path" && note.as_deref().is_some_and(|n| n.contains(knob_note)) {
        // That text marks a row the transcript knob wrote, which the readers of the newest verdict skip: a live row
        // carrying it would be skipped too.
        return Err(CliError::Usage(format!("--note may not contain {knob_note:?}: it marks a dns-path row of the transcript knob, which the credential gate skips")));
    }
    if let Some(v) = manual {
        if v.trim().is_empty() || v.len() > 200 || v.chars().any(char::is_control) {
            return Err(CliError::Usage("--manual: 1–200 printable characters".into()));
        }
        if spec.source == probes::Source::Cursor {
            // S8's dup probes: what Cursor showed, recorded only with the census evidence of the remote resume it
            // showed it after (T8.5), which the row's note carries.
            let evidence = probes::cursor_evidence(&paths, name, v.trim())?;
            return probes::record(&paths, &probes::stamped(&paths, spec, v.trim(), with_note(evidence, note.as_ref())));
        }
        return probes::record(&paths, &probes::stamped(&paths, spec, v.trim(), Some(note.unwrap_or_else(|| "recorded by hand".into()))));
    }
    let log_probe = matches!(name, "hooks-port" | "hooks-source-ip" | "runtime-env" | "disk-budget");
    if log_probe || (name == "snapshot-uniqueness" && log.is_some()) {
        let Some(file) = log else {
            return Err(CliError::Usage(format!("{name} reads the runtime log: make logs SINCE=30m > FILE; ai-env lab run {name} --log FILE")));
        };
        if BridgeConfig::load(&paths).ok().flatten().is_some_and(|c| c.aws.execution_role_arn.is_none()) {
            eprintln!("ai-env: warning: [aws].execution_role_arn is not set: VMs started without it write no runtime logs");
        }
        let text = read_log(file)?;
        let src = format!("from {}", file.display());
        let verdict = match name {
            "hooks-port" => probes::verdict_hooks_port(&probes::parse_hook_lines(&text)),
            "hooks-source-ip" => probes::verdict_hooks_source(&probes::parse_hook_lines(&text)),
            "runtime-env" => probes::verdict_runtime_env(&probes::parse_run_reports(&text)),
            "disk-budget" => probes::verdict_disk_budget(&probes::parse_run_reports(&text)),
            _ => return snapshot_log_pass(&paths, spec, &text, &src, note.as_ref()),
        };
        let (v, derived) = verdict.map_err(|e| CliError::Msg(format!("{name}: {e}; nothing recorded")))?;
        return probes::record(&paths, &probes::stamped(&paths, spec, &v, with_note(format!("{derived} ({src})"), note.as_ref())));
    }
    if name == "cloudtrail-payload" {
        let id = id.ok_or_else(|| CliError::Usage("cloudtrail-payload needs the id of a VM this ai-env started".into()))?;
        return cloudtrail(&paths, spec, id, log, note.as_ref());
    }
    // S7's Mac probes: no VM, no AWS call, no runtime key.
    if spec.source == probes::Source::Mac {
        let cfg = BridgeConfig::load(&paths)?.unwrap_or_default();
        let (verdict, derived) = match name {
            "touchid-gui" => crate::bridge::vm::lab_mac::touchid_gui(store, &cfg)?,
            "oauth-t1" => crate::bridge::vm::lab_mac::oauth_t1(store, &paths, &cfg)?,
            other => return Err(CliError::Msg(format!("{other} is not a Mac probe this build runs (internal)"))),
        };
        return probes::record(&paths, &probes::stamped(&paths, spec, &verdict, with_note(derived, note.as_ref())));
    }
    // The live probes: their own VMs, the runtime key; the credential probes (S7's, S8's fresh-claude-json) also
    // the setup-token (one Touch ID for both with a current combined.env).
    let ctx = Ctx::load()?;
    // S8's fresh-claude-json seeds the current directory's workspace into its VM and starts claude there as Cursor
    // starts a chat: both made before any Touch ID (a refusal is exit 9, as a session's P0).
    let fresh = if name == "fresh-claude-json" { Some((fresh_workspace(&ctx)?, lab::CursorChat::new(&ctx.cfg)?)) } else { None };
    // S9's protocol-v2 (G8) seeds the current directory's workspace into its VM as well, resolved before any Touch ID;
    // chunked-put needs none (its VM is never seeded).
    let smart = if name == "protocol-v2" { Some(protocol_v2_workspace(&ctx)?) } else { None };
    // S8 operators: connector-pending reads the throw-away connector as the operator. Its identity and account
    // answer come first (its Touch ID before the runtime key's, never on a runtime thread), its refusals keep
    // their class, and an operator of another account than the connector's is refused here, before the runtime
    // key is unsealed (the probe checks it again).
    if name == "connector-pending" {
        let label = |e| crate::bridge::identity::labelled("lab run connector-pending", e);
        crate::bridge::identity::verified().map_err(label)?;
        if let Some(arn) = id {
            awscli::require_operator_account(arn).map_err(label)?;
        }
    }
    let rt = runtime()?;
    let credentialed = matches!(name, "fd-delivery" | "init-budget" | "fresh-claude-json");
    let outcome = rt.block_on(async {
        if credentialed {
            let cred = sealed_token_plan(&ctx)?;
            // The gate's local half on the VM the probe would start, before any Touch ID, as `vm warm` judges its own.
            provisional_gate(&ctx, &lab::cred_plan(&ctx, name)?)?;
            // The command listens for its stop signals from here to its end, as `vm main`'s credentialed commands do.
            crate::bridge::signals::Stops::take()?.keep();
            let (b, token) = crate::bridge::agent::credential::backend_for_credential(store, &ctx, &cred).await?;
            let supply = crate::bridge::agent::credential::CredentialSupply { store, token };
            if let Some((ws, chat)) = &fresh {
                // The seed's data plane holds the API past a borrow (as `vm warm`'s does).
                return match &b {
                    Backend::Sdk(api, ep) => lab::run_fresh_claude_json(&ctx, std::sync::Arc::clone(api), &**ep, supply, ws, chat).await,
                    Backend::Fake(f) => lab::run_fresh_claude_json(&ctx, std::sync::Arc::new(f.clone()), f, supply, ws, chat).await,
                }
                .map_err(CliError::from);
            }
            return with_backend!(&b, |api, ep| lab::run_probe_with(&ctx, api, ep, name, id, Some(supply)).await.map_err(CliError::from));
        }
        let b = backend(store, &ctx).await?;
        if let Some(ws) = &smart {
            // protocol-v2's seed holds the API past a borrow, as fresh-claude-json's does.
            return match &b {
                Backend::Sdk(api, ep) => lab::run_protocol_v2(&ctx, std::sync::Arc::clone(api), &**ep, ws).await,
                Backend::Fake(f) => lab::run_protocol_v2(&ctx, std::sync::Arc::new(f.clone()), f, ws).await,
            }
            .map_err(CliError::from);
        }
        with_backend!(&b, |api, ep| lab::run_probe(&ctx, api, ep, name, id).await.map_err(CliError::from))
    })?;
    let mut row = probes::stamped(&ctx.paths, spec, &outcome.verdict, with_note(outcome.note, note.as_ref()));
    if outcome.claude.is_some() {
        row.claude = outcome.claude.clone();
        row.ext = outcome.claude;
    }
    row.shim = outcome.shim.or(row.shim);
    row.image_version = outcome.image_version.or(row.image_version);
    if name == "dns-path" {
        // Said before the row is recorded: `record` fails the command (exit 1) on any verdict but the expected
        // no-dns, and the operator needs to know whether the gate takes this one.
        outln!("dns-path: {}", crate::bridge::egress::acceptance_line(&row.verdict, &ctx.cfg.egress));
    }
    probes::record(&ctx.paths, &row)
}

/// The workspace `lab run fresh-claude-json` seeds into its VM (S8, L7): the
/// current directory's, as `workspace::resolve` takes a session's, before any
/// Touch ID or AWS call; a refusal names the probe (exit 9 for a directory
/// outside the roots or no git repository, as a session's).
fn fresh_workspace(ctx: &Ctx) -> Result<crate::bridge::workspace::WorkspaceRef> {
    use crate::bridge::workspace::code;
    const WHAT: &str = "lab run fresh-claude-json seeds the current directory's workspace into its fresh VM, as a session's is";
    let cwd = std::env::current_dir().map_err(|e| CliError::Msg(format!("{WHAT}: the current directory: {e}")))?;
    crate::bridge::workspace::resolve(&ctx.cfg, &cwd, None).map_err(|e| {
        CliError::from(match e {
            BridgeError::WorkspaceRefused { code: code::NOT_A_GIT_REPO, .. } => BridgeError::WorkspaceRefused { code: code::NOT_A_GIT_REPO, message: format!("{WHAT}: {} is no git repository; run it from a git workspace under the roots", cwd.display()) },
            BridgeError::WorkspaceRefused { code, message } => BridgeError::WorkspaceRefused { code, message: format!("{WHAT}: {message}") },
            other => other,
        })
    })
}

/// The workspace `lab run protocol-v2` seeds into its VM (S9, G8): the
/// current directory's, as [`fresh_workspace`] takes it, before any Touch ID
/// or AWS call; a refusal names the probe (exit 9 outside the roots or for a
/// directory that is no git repository).
fn protocol_v2_workspace(ctx: &Ctx) -> Result<crate::bridge::workspace::WorkspaceRef> {
    use crate::bridge::workspace::code;
    const WHAT: &str = "lab run protocol-v2 seeds the current directory's workspace into its fresh VM, then asks its git advertisement";
    let cwd = std::env::current_dir().map_err(|e| CliError::Msg(format!("{WHAT}: the current directory: {e}")))?;
    crate::bridge::workspace::resolve(&ctx.cfg, &cwd, None).map_err(|e| {
        CliError::from(match e {
            BridgeError::WorkspaceRefused { code: code::NOT_A_GIT_REPO, .. } => BridgeError::WorkspaceRefused { code: code::NOT_A_GIT_REPO, message: format!("{WHAT}: {} is no git repository; run it from a git workspace under the roots", cwd.display()) },
            BridgeError::WorkspaceRefused { code, message } => BridgeError::WorkspaceRefused { code, message: format!("{WHAT}: {message}") },
            other => other,
        })
    })
}

fn snapshot_log_pass(paths: &Paths, spec: &probes::ProbeSpec, text: &str, src: &str, note: Option<&String>) -> Result<()> {
    // The newest row whose note names the live pass's VMs (a log pass keeps them too, so it can be re-run).
    let ids_of = |r: &serde_json::Value| -> Vec<String> {
        r.get("note").and_then(|n| n.as_str()).unwrap_or("").split_whitespace().find_map(|w| w.strip_prefix("ids=")).map(|l| l.split(',').filter(|s| !s.is_empty()).map(str::to_string).collect()).unwrap_or_default()
    };
    let rows = crate::bridge::census::read_rows(&paths.probes(), None)?;
    let live = rows.iter().rev().filter(|r| r.get("probe").and_then(|p| p.as_str()) == Some(spec.name)).find(|r| ids_of(r).len() >= 2);
    let Some(live) = live else {
        return Err(CliError::Msg("run `ai-env lab run snapshot-uniqueness` first (the live pass records the two VM ids as ids=a,b)".into()));
    };
    let ids = ids_of(live);
    let id_refs: Vec<&str> = ids.iter().map(String::as_str).collect();
    let verdict = live.get("verdict").and_then(|v| v.as_str()).unwrap_or("?").to_string();
    let (same, pairs) = probes::boot_ids(&probes::parse_run_reports(text), &id_refs).map_err(|e| CliError::Msg(format!("snapshot-uniqueness: {e}; nothing recorded")))?;
    probes::record(paths, &probes::stamped(paths, spec, &verdict, with_note(format!("ids={} boot_ids {same} across snapshot clones: {pairs} ({src})", ids.join(",")), note)))
}

/// A bound on `list-channels` pages (the CLI does not paginate that call).
const MAX_CHANNEL_PAGES: usize = 50;

/// Where RunMicrovm records of this account may be kept.
enum Keeper {
    /// A trail (its own, a multi-region trail homed elsewhere, or an organization trail): its S3 destination and,
    /// when it forwards to CloudWatch Logs, that log group's ARN and (Region, name).
    Trail { arn: String, bucket: String, prefix: String, log_group_arn: Option<String>, log_group: Option<(String, String)>, org: bool },
    /// A service-linked channel whose selectors take RunMicrovm or cannot be read (CloudWatch's CloudTrail ingestion,
    /// Security Lake, …).
    Channel(probes::ChannelView),
}

/// What the operator's CloudTrail shows from eu-central-1: trails and channels. Not visible from here: CloudTrail
/// Lake event data stores (not checked: Lake is closed to new customers since 31 May 2026, and organization stores
/// are invisible to member accounts), channels homed in other Regions, and organization-level CloudWatch or
/// Security Lake configuration.
struct DataEventCoverage {
    trails: usize,
    channels: usize,
    /// Event data stores seen as destinations of Lake integration channels (Lake is in use).
    stores_seen: Vec<String>,
    keepers: Vec<Keeper>,
    unreadable: Vec<String>,
}

/// Every channel ARN, following `NextToken`; a repeated token, too many pages or an entry without an ARN is an error.
fn list_channel_arns() -> std::result::Result<Vec<String>, String> {
    let (mut arns, mut seen, mut token) = (Vec::new(), std::collections::BTreeSet::new(), None::<String>);
    for _ in 0..MAX_CHANNEL_PAGES {
        let page = match &token {
            Some(t) => awscli::aws_json("cloudtrail", &["list-channels", "--next-token", t])?,
            None => awscli::aws_json("cloudtrail", &["list-channels"])?,
        };
        for c in page.get("Channels").and_then(|l| l.as_array()).map(Vec::as_slice).unwrap_or_default() {
            let arn = c.get("ChannelArn").and_then(|a| a.as_str()).ok_or_else(|| "aws cloudtrail list-channels: a channel without ChannelArn".to_string())?;
            arns.push(arn.to_string());
        }
        match page.get("NextToken").and_then(|t| t.as_str()).filter(|t| !t.is_empty()) {
            None => return Ok(arns),
            Some(t) if !seen.insert(t.to_string()) => return Err("aws cloudtrail list-channels: a repeated NextToken".into()),
            Some(t) => token = Some(t.to_string()),
        }
    }
    Err(format!("aws cloudtrail list-channels: more than {MAX_CHANNEL_PAGES} pages"))
}

fn microvm_data_event_coverage() -> std::result::Result<DataEventCoverage, String> {
    let mut cov = DataEventCoverage { trails: 0, channels: 0, stores_seen: Vec::new(), keepers: Vec::new(), unreadable: Vec::new() };
    let trails = awscli::aws_json("cloudtrail", &["describe-trails"])?;
    for t in trails.get("trailList").and_then(|l| l.as_array()).map(Vec::as_slice).unwrap_or_default() {
        let Some(arn) = t.get("TrailARN").and_then(|a| a.as_str()) else {
            cov.unreadable.push("a trail without TrailARN".into());
            continue;
        };
        cov.trails += 1;
        let s = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
        match awscli::aws_json("cloudtrail", &["get-event-selectors", "--trail-name", arn]) {
            Ok(doc) if probes::selectors_log_microvm_data(&doc) => {
                let log_group_arn = t.get("CloudWatchLogsLogGroupArn").and_then(|v| v.as_str()).map(str::to_string);
                let log_group = log_group_arn.as_deref().and_then(probes::log_group_from_arn);
                let org = t.get("IsOrganizationTrail").and_then(serde_json::Value::as_bool) == Some(true);
                cov.keepers.push(Keeper::Trail { arn: arn.to_string(), bucket: s("S3BucketName"), prefix: s("S3KeyPrefix"), log_group_arn, log_group, org });
            }
            Ok(_) => {}
            Err(e) => cov.unreadable.push(format!("trail {arn} (home region {}): {e}", t.get("HomeRegion").and_then(|r| r.as_str()).unwrap_or("?"))),
        }
    }
    for arn in list_channel_arns()? {
        cov.channels += 1;
        match awscli::aws_json("cloudtrail", &["get-channel", "--channel", &arn]) {
            Ok(doc) => {
                let view = probes::channel_cover(&doc);
                match view.cover {
                    probes::ChannelCover::Logs | probes::ChannelCover::Maybe => cov.keepers.push(Keeper::Channel(view)),
                    probes::ChannelCover::External => cov.stores_seen.extend(view.destinations.iter().filter(|(t, _)| t == "EVENT_DATA_STORE").map(|(_, l)| l.clone())),
                    probes::ChannelCover::No => {}
                }
            }
            Err(e) => cov.unreadable.push(format!("channel {arn}: {e}")),
        }
    }
    Ok(cov)
}

/// The log classes `describe-log-groups --log-group-class` takes; only STANDARD supports `filter-log-events`.
const LOG_CLASSES: [&str; 3] = ["STANDARD", "INFREQUENT_ACCESS", "DELIVERY"];

/// CloudWatch Logs groups in eu-central-1 whose name contains `cloudtrail` (`aws/cloudtrail…` of CloudWatch's
/// ingestion, `/aws/cloudtrail…`, `aws-cloudtrail-logs-…` of the console's trails), with their log class. A
/// pattern query answers names only (no `logGroupClass`), so the class comes from one query per class; a name
/// none of them returned is of an `unknown` class.
fn cloudtrail_log_groups() -> std::result::Result<Vec<(String, String)>, String> {
    let names = |class: Option<&str>| -> std::result::Result<Vec<String>, String> {
        let mut args = vec!["describe-log-groups", "--log-group-name-pattern", "cloudtrail"];
        if let Some(c) = class {
            args.extend(["--log-group-class", c]);
        }
        let doc = awscli::aws_json("logs", &args)?;
        Ok(doc.get("logGroups").and_then(|l| l.as_array()).map(Vec::as_slice).unwrap_or_default().iter().filter_map(|g| g.get("logGroupName").and_then(|v| v.as_str()).map(str::to_string)).collect())
    };
    let mut out: Vec<(String, String)> = Vec::new();
    for class in LOG_CLASSES {
        out.extend(names(Some(class))?.into_iter().map(|n| (n, class.to_string())));
    }
    for n in names(None)? {
        if !out.iter().any(|(g, _)| *g == n) {
            out.push((n, "unknown".to_string()));
        }
    }
    Ok(out)
}

/// Where the search for the RunMicrovm record starts (ms, as `filter-log-events --start-time` takes it): 5 min
/// before the payload's `created` (written before RunMicrovm), else 15 min before the start, else the oldest a row
/// can be.
fn search_start_ms(row: &VmRow) -> u64 {
    let s = run::created_unix(row).map(|c| c.saturating_sub(300)).or_else(|| row.started_at.map(|t| t.saturating_sub(900))).unwrap_or_else(|| unix_now().saturating_sub(registry::TERMINATED_KEEP_S + 86_400));
    s * 1000
}

/// The UTC day (`YYYY-MM-DD`) of the VM's start, whose CloudTrail log folder holds its RunMicrovm; today when the
/// row has no start.
fn s3_day(row: &VmRow) -> String {
    rfc3339_utc(row.started_at.unwrap_or_else(unix_now))[..10].to_string()
}

/// One `filter-log-events` command per log group, each into its own file (a later empty group must not overwrite
/// a hit), then the probe over that file. Group names were checked to be shell-safe; the id is `[A-Za-z0-9-]`.
/// S8 operators: `runner` starts it. A group of the probe's account is read under the runner of the identity the
/// probe ran as ([`Operator::writer_runner`](crate::bridge::identity::Operator::writer_runner)): the deployer's
/// (`ai-env as deployer -- `) for the ops key or a runner's, as reading the account's API record unmasked is the
/// deployer's, never the daily ops key's (contracts A11), and the shell's own aws CLI has no credentials of the
/// account once root's key is retired; the account root's or the ambient one's when the probe ran as that (another
/// account's own credentials, where the stack's deployer does not exist). An organization trail's group is the
/// owning account's, read with credentials of that account: `""`, the plain `aws`.
fn filter_command(group: &str, id: &str, n: usize, start_ms: u64, runner: &str) -> String {
    format!(
        "{runner}aws logs filter-log-events --region {REGION} --endpoint-url {} --log-group-name '{group}' --filter-pattern '\"{id}\"' --start-time {start_ms} --unmask --output json > ~/ct-{id}-{n}.json && ai-env lab run cloudtrail-payload {id} --log ~/ct-{id}-{n}.json",
        awscli::LOGS_URL
    )
}

/// How to get the RunMicrovm record of `id` out of each keeper, one line each. Never a command for another Region.
/// `runner` starts every `filter-log-events` of the probe's own account, the commands and the prose alike
/// ([`filter_command`]).
fn keeper_hints(keepers: &[Keeper], groups: &[(String, String)], id: &str, day: &str, start_ms: u64, runner: &str) -> Vec<String> {
    let mut n = 0;
    let mut out = Vec::new();
    for k in keepers {
        match k {
            Keeper::Trail { arn, bucket, prefix, log_group_arn, log_group, org } => {
                let prefix = if prefix.is_empty() { String::new() } else { format!("{prefix}/") };
                // An organization trail is owned by the management account: its bucket and log group are there.
                let owner_acct = arn.split(':').nth(4).unwrap_or("?");
                let owner = if *org { format!(" (an organization trail owned by account {owner_acct}: its files and log group are in that account)") } else { String::new() };
                // The S3 route is always printed: CloudTrail leaves events over 256 KB out of CloudWatch Logs, and the
                // group's retention may be shorter than the 7 days a row lives.
                out.push(format!(
                    "trail {arn} logs MicroVM data events to s3://{bucket}/{prefix}AWSLogs/{owner}: take the log file under …/CloudTrail/{REGION}/{}/ that holds {id} (zgrep -l {id}; delivered within ~15 min), gunzip it, then: ai-env lab run cloudtrail-payload {id} --log FILE",
                    day.replace('-', "/")
                ));
                match (log_group, log_group_arn) {
                    (Some((r, g)), _) if r == REGION => {
                        n += 1;
                        let run_as = if *org { format!(" (run it with credentials of account {owner_acct}, which owns the group)") } else { String::new() };
                        out.push(format!("trail {arn} also forwards to the CloudWatch Logs group {g}{run_as}: {}", filter_command(g, id, n, start_ms, if *org { "" } else { runner })));
                    }
                    (Some((r, g)), _) => out.push(format!("trail {arn} also forwards to the CloudWatch Logs group {g} in {r}, outside the {REGION} pin (no command)")),
                    (None, Some(raw)) => out.push(format!("trail {arn} also forwards to {raw}, which is not a log group name this probe prints")),
                    (None, None) => {}
                }
            }
            Keeper::Channel(v) if v.kind == "cloudwatch" => {
                if groups.is_empty() {
                    out.push(format!("channel {} (CloudWatch's CloudTrail ingestion) may keep RunMicrovm, but no CloudWatch Logs group with cloudtrail in its name was found in {REGION}: find its log group (CloudWatch → Log groups) and fetch the record with {runner}aws logs filter-log-events --unmask, then: ai-env lab run cloudtrail-payload {id} --log FILE", v.name));
                }
                for (g, class) in groups {
                    if !probes::is_safe_log_group_name(g) {
                        out.push(format!("channel {} (CloudWatch) may have written it to the log group {g:?}, a name this probe does not print into a command: fetch the record with {runner}aws logs filter-log-events --unmask, then --log FILE", v.name));
                    } else if class == "INFREQUENT_ACCESS" {
                        out.push(format!("channel {} (CloudWatch) may have written it to {g} (log class INFREQUENT_ACCESS: filter-log-events is not supported; search it with CloudWatch Logs Insights and record the verdict with --manual)", v.name));
                    } else if class != "STANDARD" {
                        out.push(format!("channel {} (CloudWatch) may have written it to {g} (log class {class}: not searchable with filter-log-events; record what it holds with --manual)", v.name));
                    } else {
                        n += 1;
                        out.push(format!("channel {} (CloudWatch) may have written it to {g}: {}", v.name, filter_command(g, id, n, start_ms, runner)));
                    }
                }
            }
            Keeper::Channel(v) => {
                let why = if v.cover == probes::ChannelCover::Maybe { "its selectors cannot be read" } else { "its selectors take RunMicrovm" };
                let dests = v.destinations.iter().map(|(t, l)| format!("{t} {l}")).collect::<Vec<_>>().join(", ");
                out.push(format!("service-linked channel {} ({why}) delivers to {dests}: read the RunMicrovm record of {id} there, then record the verdict: ai-env lab run cloudtrail-payload {id} --manual VERDICT --note TEXT", v.name));
            }
        }
    }
    out
}

/// cloudtrail-payload (plan S4 §8, corrected in part B): RunMicrovm is a
/// CloudTrail data event, which event history never holds. With `--log FILE`
/// the payload verdict is read from the RunMicrovm records in FILE (a trail's
/// log file or `aws logs filter-log-events` output). Without it the probe
/// looks for a trail or a service-linked channel (CloudWatch's CloudTrail
/// ingestion, Security Lake, …) that takes the event: found → how to fetch
/// its record; none → it still cannot record `not-logged` itself (CloudTrail
/// Lake stores, channels homed elsewhere and organization-level configuration
/// are invisible from here), so it prints the `--manual` command to run once
/// the operator has confirmed there are none. Fails closed: never a verdict
/// for what it could not see.
fn cloudtrail(paths: &Paths, spec: &probes::ProbeSpec, id: &str, log: Option<&std::path::Path>, note: Option<&String>) -> Result<()> {
    let row = registry::read_row(paths, id)?.ok_or_else(|| CliError::Msg(format!("no row for {id} in state/vms (rows live 7 days after termination): the probe needs the client token and the session token of a VM this ai-env started")))?;
    if let Some(file) = log {
        let text = read_log(file)?;
        return match probes::verdict_cloudtrail(&text, id, &row.client_token, row.session_token.as_deref(), &row.commit) {
            Ok(Some((v, derived))) => probes::record(paths, &probes::stamped(paths, spec, &v, with_note(format!("{derived} (from {})", file.display()), note))),
            Ok(None) => Err(CliError::Msg(format!("no RunMicrovm record for {id} in {}; nothing recorded", file.display()))),
            Err(e) => Err(CliError::Msg(format!("cloudtrail-payload: {e}; nothing recorded"))),
        };
    }
    // S8 operators: the reads below run as the operator identity, resolved first (its one Touch ID); the commands
    // printed for a group of this account start with the runner that can read it unmasked (its writer_runner).
    let op = crate::bridge::identity::operator().map_err(|e| crate::bridge::identity::labelled("lab run cloudtrail-payload", e))?;
    let cov = microvm_data_event_coverage().map_err(|e| CliError::Aws(format!("cloudtrail-payload: {e}; nothing recorded")))?;
    if !cov.unreadable.is_empty() {
        return Err(CliError::Aws(format!("cloudtrail-payload: could not read what {} logs; nothing recorded", cov.unreadable.join("; "))));
    }
    if !cov.keepers.is_empty() {
        let wants_groups = cov.keepers.iter().any(|k| matches!(k, Keeper::Channel(v) if v.kind == "cloudwatch"));
        let groups = if wants_groups { cloudtrail_log_groups().map_err(|e| CliError::Aws(format!("cloudtrail-payload: {e}; nothing recorded")))? } else { Vec::new() };
        let hints = keeper_hints(&cov.keepers, &groups, id, &s3_day(&row), search_start_ms(&row), op.writer_runner());
        return Err(CliError::Msg(format!("cloudtrail-payload: RunMicrovm records are not in event history; where they may be kept:\n  {}\nnothing recorded", hints.join("\n  "))));
    }
    let stores = if cov.stores_seen.is_empty() {
        String::new()
    } else {
        format!(" CloudTrail Lake is in use: integration channels deliver to the event data store(s) {} — check what they keep.", cov.stores_seen.join(", "))
    };
    let manual_note = format!(
        "RunMicrovm is a CloudTrail data event ({}), off by default; no trail ({} checked) and no channel ({} checked) in {REGION} takes it, and by hand no CloudTrail Lake event data store, no channel homed in another Region and no organization-level CloudWatch or Security Lake ingestion, so AWS keeps nothing of the run-hook payload",
        probes::MICROVM_DATA_RESOURCE, cov.trails, cov.channels
    );
    Err(CliError::Msg(format!(
        "cloudtrail-payload: no trail ({} checked, multi-region and organization trails included) and no channel ({} checked: CloudWatch's CloudTrail ingestion, Security Lake, …) in {REGION} takes RunMicrovm, a CloudTrail data event that is off by default.{stores} Not visible from here: CloudTrail Lake event data stores (not checked; organization stores are invisible to member accounts), channels homed in other Regions, and organization-level CloudWatch or Security Lake configuration. If there are none, record it: ai-env lab run cloudtrail-payload {id} --manual not-logged --note \"{manual_note}\"; nothing recorded",
        cov.trails, cov.channels
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_names_the_fake_the_knobs_and_the_real_service() {
        let ctx = |knobs: VmKnobs| Ctx { paths: Paths::from_root_and_env("/r".into(), None), cfg: BridgeConfig::default(), knobs };
        assert_eq!(ctx(VmKnobs::default()).backend_name(), "sdk");
        assert_eq!(ctx(crate::bridge::lab::parse_vm_knobs(None, None, Some("5"))).backend_name(), "sdk+knobs");
        assert_eq!(ctx(crate::bridge::lab::parse_vm_knobs(None, Some("1"), None)).backend_name(), "sdk+knobs");
        assert_eq!(ctx(crate::bridge::lab::parse_vm_knobs(Some("/f.json"), None, Some("5"))).backend_name(), "fake");
    }

    /// The gate's local half ranks a refusal by how far the precheck got:
    /// S9's `egress_rule` is the record's own, beside its DNS rule and
    /// verdict, past its age and before the dns-path verdict every version
    /// shares (a stale pass of one version never hides another's old rule).
    #[test]
    fn the_egress_rule_ranks_with_the_records_own_rules() {
        assert_eq!(precheck_stage("egress_rule"), precheck_stage("dns_rule"));
        assert_eq!((precheck_stage("relays"), precheck_stage("relays_unknown")), (precheck_stage("egress_rule"), precheck_stage("dns_path_missing")), "the record's own, and what every version shares");
        assert!(precheck_stage("record_age") < precheck_stage("egress_rule") && precheck_stage("egress_rule") < precheck_stage("dns_path_missing"));
        assert!(precheck_stage("no_record") < precheck_stage("record_time"));
    }

    #[test]
    fn fmt_secs_shapes() {
        assert_eq!(fmt_secs(-1), "-");
        assert_eq!(fmt_secs(59), "59s");
        assert_eq!(fmt_secs(61), "1m01s");
        assert_eq!(fmt_secs(3_660), "1h01m");
    }

    #[test]
    fn search_start_falls_back_from_created_to_started_at_to_the_row_lifetime() {
        let created = registry::VmRow { created: "2026-09-30T13:06:43.060Z".into(), started_at: Some(1_790_000_000), ..Default::default() };
        assert_eq!(search_start_ms(&created), (run::created_unix(&created).unwrap() - 300) * 1000, "5 min before the payload's created");
        let started = registry::VmRow { created: "not a time".into(), started_at: Some(1_700_000_000), ..Default::default() };
        assert_eq!(search_start_ms(&started), (1_700_000_000 - 900) * 1000, "15 min before the start");
        assert_eq!(s3_day(&started), "2023-11-14", "the day of the start, not of the probe");
        let neither = registry::VmRow::default();
        let oldest = (unix_now() - registry::TERMINATED_KEEP_S - 86_400) * 1000;
        assert!(search_start_ms(&neither).abs_diff(oldest) < 5_000, "the oldest a row can be");
    }

    #[test]
    fn trail_hints_keep_the_s3_route_and_name_the_owner_of_an_organization_trail() {
        let trail = |org: bool, group: Option<(&str, &str)>| Keeper::Trail {
            arn: "arn:aws:cloudtrail:eu-central-1:123456789012:trail/t".into(),
            bucket: "b".into(),
            prefix: String::new(),
            log_group_arn: group.map(|(r, g)| format!("arn:aws:logs:{r}:123456789012:log-group:{g}:*")),
            log_group: group.map(|(r, g)| (r.to_string(), g.to_string())),
            org,
        };
        const AS_D: &str = "ai-env as deployer -- ";
        let hints = keeper_hints(&[trail(false, Some(("eu-central-1", "g1")))], &[], "microvm-x", "2026-09-30", 1_000, AS_D);
        assert_eq!(hints.len(), 2, "{hints:?}");
        assert!(hints[0].contains("s3://b/AWSLogs/") && hints[0].contains("CloudTrail/eu-central-1/2026/09/30/"), "the day of the VM's start: {hints:?}");
        assert!(hints[1].contains("--log-group-name 'g1'") && hints[1].contains("--start-time 1000 ") && hints[1].contains("~/ct-microvm-x-1.json"), "{hints:?}");
        // S8 operators: this account's group is read as ai-env-deployer (A11); the shell's own aws CLI has no key of it.
        let command = |runner: &str| format!(": {runner}aws logs filter-log-events --region eu-central-1 --endpoint-url https://logs.eu-central-1.amazonaws.com --log-group-name 'g1' --filter-pattern '\"microvm-x\"' --start-time 1000 --unmask --output json > ~/ct-microvm-x-1.json && ai-env lab run cloudtrail-payload microvm-x --log ~/ct-microvm-x-1.json");
        assert!(hints[1].ends_with(&command(AS_D)), "{hints:?}");
        // Under the runner the probe ran as when that is not the deployer's (gap-a): an ambient one reads another
        // account, where the stack's deployer does not exist; the account root's, its own.
        for runner in ["ai-env as ambient -- ", "ai-env as root -- "] {
            let hints = keeper_hints(&[trail(false, Some(("eu-central-1", "g1")))], &[], "microvm-x", "2026-09-30", 1_000, runner);
            assert!(hints[1].ends_with(&command(runner)) && !hints[1].contains(AS_D), "{hints:?}");
        }
        let org = keeper_hints(&[trail(true, Some(("eu-central-1", "g2")))], &[], "microvm-x", "2026-09-30", 1_000, AS_D);
        assert!(org[0].contains("owned by account 123456789012") && org[1].contains("run it with credentials of account 123456789012"), "{org:?}");
        assert!(org[1].contains("): aws logs filter-log-events ") && !org[1].contains("ai-env as "), "the owner account's credentials, never a key of this stack: {org:?}");
        let far = keeper_hints(&[trail(false, Some(("us-east-1", "g3")))], &[], "microvm-x", "2026-09-30", 1_000, AS_D);
        assert!(far[1].contains("g3 in us-east-1") && !far.iter().any(|h| h.contains("filter-log-events")), "{far:?}");
        assert_eq!(keeper_hints(&[trail(false, None)], &[], "microvm-x", "2026-09-30", 1_000, AS_D).len(), 1, "S3 only");
        // CloudWatch's ingestion channel: the prose routes name the same runner as the commands.
        let cw = Keeper::Channel(probes::ChannelView {
            name: "aws-service-channel/cloudwatch/x".into(),
            arn: "arn:aws:cloudtrail:eu-central-1:123456789012:channel/cw".into(),
            cover: probes::ChannelCover::Logs,
            kind: "cloudwatch".into(),
            destinations: vec![("AWS_SERVICE".into(), "cloudwatch".into())],
        });
        let ambient = "ai-env as ambient -- ";
        let none = keeper_hints(std::slice::from_ref(&cw), &[], "microvm-x", "2026-09-30", 1_000, ambient);
        assert!(none[0].contains("fetch the record with ai-env as ambient -- aws logs filter-log-events --unmask, then:") && !none[0].contains(AS_D), "{none:?}");
        let groups = [("odd'name".to_string(), "STANDARD".to_string()), ("aws/cloudtrail/data".to_string(), "STANDARD".to_string())];
        let named = keeper_hints(std::slice::from_ref(&cw), &groups, "microvm-x", "2026-09-30", 1_000, ambient);
        assert!(named[0].contains("fetch the record with ai-env as ambient -- aws logs filter-log-events --unmask, then --log FILE"), "{named:?}");
        assert!(named[1].contains(": ai-env as ambient -- aws logs filter-log-events --region eu-central-1 ") && named[1].contains("--log-group-name 'aws/cloudtrail/data'"), "{named:?}");
        assert!(!named.iter().any(|h| h.contains(AS_D)), "{named:?}");
    }

    /// `vm smoke --exec`'s verdict on its record: steps that all passed
    /// (`SmokeExec::record`) within the budgets make `"ok":true` next to
    /// `"exec_ok":true` (what `make s6-smoke` greps) and exit 0; a step that
    /// failed makes `"ok":false` and exit 1 naming it; so do the budgets,
    /// which a lab knob leaves unjudged; a smoke without `--exec` has no step.
    #[test]
    fn a_smoke_whose_exec_steps_passed_is_ok_and_exits_0() {
        use crate::bridge::agent::exec::{SmokeExec, SmokeStep};
        let step = |field, ok| SmokeStep { field, got: Some("x".into()), ok, line: format!("exec {field}: {}", if ok { "ok" } else { "MISMATCH" }) };
        let record = |steps: Option<Vec<SmokeStep>>, health_ms: u64| {
            let mut rec = serde_json::Map::new();
            rec.insert("backend".into(), "sdk".into());
            rec.insert("egress_ok".into(), true.into());
            rec.insert("run_to_running_ms".into(), 4_000.into());
            rec.insert("running_to_health_ms".into(), health_ms.into());
            rec.insert("terminate_to_terminated_ms".into(), 3_000.into());
            if let Some(steps) = steps {
                SmokeExec { steps, ms: 30 }.record(&mut rec);
            }
            rec
        };
        let passed = || Some(["exec_claude", "exec_uid", "exec_curl", "exec_proxy_vars"].into_iter().map(|f| step(f, true)).collect::<Vec<_>>());
        let mut rec = record(passed(), 900);
        let v = Verdict::of(&mut rec, true);
        assert_eq!(v.word(), "ok");
        let line = serde_json::Value::Object(rec).to_string();
        for want in [r#""backend":"sdk""#, r#""egress_ok":true"#, r#""exec_ok":true"#, r#""exec_problems":[]"#, r#""within_budget":true"#, r#""ok":true"#] {
            assert!(line.contains(want), "{want}: {line}");
        }
        assert!(v.result("timings").is_ok(), "exit 0");

        let mut rec = record(Some(vec![step("exec_claude", true), step("exec_uid", false)]), 900);
        let v = Verdict::of(&mut rec, true);
        assert_eq!((v.word(), rec["ok"].as_bool(), rec["within_budget"].as_bool()), ("FAILED (exec)", Some(false), Some(true)));
        let e = v.result("timings").unwrap_err();
        assert_eq!((e.exit_code(), e.to_string()), (1, "smoke --exec: exec exec_uid: MISMATCH".to_string()));

        let mut rec = record(passed(), 6_000);
        let v = Verdict::of(&mut rec, true);
        assert_eq!((v.word(), rec["ok"].as_bool(), rec["within_budget"].as_bool()), ("OVER BUDGET", Some(false), Some(false)));
        assert!(v.result("timings").unwrap_err().to_string().starts_with("smoke over budget"));
        let mut rec = record(passed(), 6_000);
        let v = Verdict::of(&mut rec, false);
        assert_eq!((v.word(), rec["ok"].as_bool(), rec["within_budget"].is_null()), ("ok", Some(true), true), "a lab knob: the budgets are not judged");
        assert!(v.result("timings").is_ok());

        let mut rec = record(None, 900);
        let v = Verdict::of(&mut rec, true);
        assert_eq!((v.word(), rec["ok"].as_bool(), rec.contains_key("exec_ok")), ("ok", Some(true), false));
        assert!(v.result("timings").is_ok());
    }

    #[test]
    fn wall_left_is_a_dash_once_the_vm_is_gone() {
        let live = registry::VmRow { status: RowStatus::Running, wall_deadline: Some(1_000), ..Default::default() };
        assert_eq!(wall_left_cell("RUNNING", Some(&live), 900), "1m40s");
        assert_eq!(wall_left_cell("TERMINATED", Some(&live), 900), "-", "listed TERMINATED while the row still counts down (live 30 Sep 2026)");
        assert_eq!(wall_left_cell("TERMINATING", Some(&live), 900), "-");
        let gone = registry::VmRow { status: RowStatus::Terminated, ..live.clone() };
        assert_eq!(wall_left_cell("(terminated)", Some(&gone), 900), "-");
        assert_eq!(wall_left_cell("RUNNING", None, 900), "-");
    }

    /// The in-memory fake, but its first RunMicrovm makes the VM and then
    /// never answers: a stop comes while the call is in flight (`made` says
    /// when the VM exists).
    struct InFlight {
        inner: crate::bridge::api::FakeMicrovmApi,
        armed: std::sync::atomic::AtomicBool,
        made: tokio::sync::Notify,
    }

    impl MicrovmApi for InFlight {
        async fn run(&self, spec: &crate::bridge::api::RunSpec) -> std::result::Result<VmInfo, BridgeError> {
            if self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
                self.inner.run(spec).await?;
                self.made.notify_one();
                std::future::pending::<()>().await;
            }
            self.inner.run(spec).await
        }

        async fn get(&self, id: &str) -> std::result::Result<VmInfo, BridgeError> {
            self.inner.get(id).await
        }

        async fn suspend(&self, id: &str) -> std::result::Result<(), BridgeError> {
            self.inner.suspend(id).await
        }

        async fn resume(&self, id: &str) -> std::result::Result<(), BridgeError> {
            self.inner.resume(id).await
        }

        async fn terminate(&self, id: &str) -> std::result::Result<(), BridgeError> {
            self.inner.terminate(id).await
        }

        async fn list(&self, image_arn: Option<&str>) -> std::result::Result<Vec<crate::bridge::api::VmSummary>, BridgeError> {
            self.inner.list(image_arn).await
        }

        async fn create_auth_token(&self, id: &str, minutes: u16, port: u16) -> std::result::Result<crate::bridge::api::AuthToken, BridgeError> {
            self.inner.create_auth_token(id, minutes, port).await
        }

        async fn create_shell_token(&self, id: &str, minutes: u16) -> std::result::Result<crate::bridge::api::AuthToken, BridgeError> {
            self.inner.create_shell_token(id, minutes).await
        }

        async fn get_image(&self, arn: &str) -> std::result::Result<crate::bridge::api::ImageInfo, BridgeError> {
            self.inner.get_image(arn).await
        }

        async fn list_image_versions(&self, arn: &str) -> std::result::Result<Vec<crate::bridge::api::ImageVersion>, BridgeError> {
            self.inner.list_image_versions(arn).await
        }

        async fn list_managed_images(&self) -> std::result::Result<Vec<crate::bridge::api::ManagedImage>, BridgeError> {
            self.inner.list_managed_images().await
        }
    }

    impl EndpointClient for InFlight {
        async fn get_health(&self, endpoint: &str, token: &crate::bridge::api::AuthToken, port_header: u16) -> std::result::Result<crate::bridge::api::HealthReply, BridgeError> {
            self.inner.get_health(endpoint, token, port_header).await
        }
    }

    /// The context of a warm in `dir` (its `work/ws` workspace created), the
    /// lab backoff knob as given.
    fn warm_ctx(dir: &std::path::Path, backoff: Option<&str>) -> Ctx {
        std::fs::create_dir_all(dir.join("work").join("ws")).unwrap();
        let text = format!("[aws]\nimage_arn = \"{}\"\n[workspaces]\nroots = [{:?}]\n", crate::bridge::api::FAKE_IMAGE_ARN, dir.join("work"));
        Ctx { paths: Paths::from_root_and_env(dir.join("bridge"), None), cfg: BridgeConfig::parse(&text).unwrap(), knobs: crate::bridge::lab::parse_vm_knobs(None, None, backoff) }
    }

    /// The plan `vm warm` makes for the workspace in `dir`: reuse, wait, a
    /// client token of its own (a new one on each call).
    fn warm_plan(ctx: &Ctx, dir: &std::path::Path) -> run::RunPlan {
        let flags = run::RunFlags { workspace: Some(dir.join("work").join("ws")), egress: Some(run::Egress::Internet), max_duration_s: Some(3600), purpose: "operator", wait: true, ..run::RunFlags::default() };
        let mut plan = run::RunPlan::from_cfg(&ctx.cfg, &flags).unwrap_or_else(|e| panic!("plan: {e}"));
        plan.client_token = Some(uuid::Uuid::now_v7().to_string());
        plan
    }

    /// R-154: a warm with a chat (`session stage --warm`) plans the VM the chat's reopen takes: its own, by its row's
    /// access id, in a `sole_vm` workspace or once the row is marked sole (wherever it is); a shared one for a chat
    /// with no row or no access id, outside a `sole_vm` workspace, and for a warm with no seed. A warm with no chat
    /// refuses a `sole_vm` workspace, whose chats take none but their own.
    #[test]
    fn a_warm_with_a_chat_plans_the_vm_its_reopen_takes() {
        use crate::bridge::workspace::{Head, WorkspaceRef, WsKind};
        const SID: &str = "0199a1b2-0000-7000-8000-0000000012a9";
        const CHAT: &str = "0199a1b2-0000-7000-8000-0000000012aa";
        let d = tempfile::tempdir().unwrap();
        let mut ctx = warm_ctx(d.path(), None);
        let cwd = std::fs::canonicalize(d.path().join("work").join("ws")).unwrap();
        let ws = WorkspaceRef {
            cwd: cwd.clone(),
            root: cwd.clone(),
            vm_cwd: cwd.display().to_string(),
            vm_root: cwd.display().to_string(),
            slug: "-ws".into(),
            kind: WsKind::Git { git_dir: cwd.join(".git"), common_dir: cwd.join(".git"), object_format: crate::wire::workspace::ObjectFormat::Sha1 },
            head: Head::Detached { sha: "a".repeat(40) },
            seed_branch: None,
        };
        let cred = crate::bridge::agent::credential::CredentialPlan { deliver: crate::wire::frame::Deliver::Fd, file: None, tag: "0".repeat(16), account: None };
        let plan = warm_plan(&ctx, d.path());
        let warm = |seed: std::result::Result<WorkspaceRef, String>| Warm { plan: plan.clone(), cred: cred.clone(), seed, prepared: std::cell::Cell::new(None), chat: None, claude: None };
        let row = crate::bridge::registry::SessionRow { session_id: SID.into(), mode: "remote".into(), access_id: Some(CHAT.into()), ..Default::default() };
        assert_eq!(warm_sole(&ctx, &warm(Ok(ws.clone())), SID), None, "no row: no access id yet");
        crate::bridge::registry::write(&ctx.paths, &row).unwrap();
        assert_eq!(warm_sole(&ctx, &warm(Ok(ws.clone())), SID), None, "not sole_vm: a shared VM");
        ctx.cfg.workspace_overrides.push(crate::bridge::config::WorkspaceCfg { path: cwd.clone(), sole_vm: true, ..Default::default() });
        assert_eq!(warm_sole(&ctx, &warm(Ok(ws.clone())), SID).as_deref(), Some(CHAT), "sole_vm: its own");
        assert_eq!(warm_sole(&ctx, &warm(Err("no seed".into())), SID), None, "no seed: no chat reopens there");
        ctx.cfg.workspace_overrides.clear();
        crate::bridge::registry::mark_sole(&ctx.paths, SID).unwrap();
        assert_eq!(warm_sole(&ctx, &warm(Ok(ws.clone())), SID).as_deref(), Some(CHAT), "marked: its own wherever it is");
        // R-154: a warm with no chat refuses a sole_vm workspace (exit 9, naming the warm of a chat's own), and only one.
        assert!(sole_warm_refused(&ctx.cfg, &ws).is_ok(), "no sole_vm");
        ctx.cfg.workspace_overrides.push(crate::bridge::config::WorkspaceCfg { path: cwd.clone(), sole_vm: true, ..Default::default() });
        let e = sole_warm_refused(&ctx.cfg, &ws).unwrap_err();
        assert_eq!(e.exit_code(), 9, "{e}");
        assert_eq!(
            e.to_string(),
            format!("vm warm: {} is in a [[workspace]] with sole_vm = true, where each chat runs on a VM placed for it alone: a VM warmed with no chat is one none of them takes, though it counts toward [vm].max_concurrent; ai-env session stage UUID --warm warms a chat's own (nothing was started)", cwd.display())
        );
        ctx.cfg.workspace_overrides[0].sole_vm = false;
        assert!(sole_warm_refused(&ctx.cfg, &ws).is_ok(), "sole_vm off");
    }

    /// `select` for `plan` until its RunMicrovm made the VM, then dropped as
    /// `stoppable` drops it on a stop: only the pending row of the plan's
    /// client token records the VM. Its id.
    async fn in_flight(api: &InFlight, ctx: &Ctx, plan: &run::RunPlan) -> String {
        tokio::select! {
            biased;
            () = api.made.notified() => {}
            r = run::select_vm_detailed(api, &ctx.paths, plan, ctx.poll(run::Poll::RUNNING)) => panic!("select ended before the stop (ok: {})", r.is_ok()),
        }
        let token = plan.client_token.clone().unwrap_or_default();
        let mine: Vec<VmRow> = registry::list_rows(&ctx.paths).unwrap().into_iter().filter(|r| r.client_token == token).collect();
        assert!(mine.len() == 1 && mine[0].is_pending_row(), "only the pending row records the VM the call made: {mine:?}");
        let made: Vec<String> = api.inner.state().vms.values().filter(|v| !v.state.is_terminal()).map(|v| v.id.clone()).collect();
        assert_eq!(made.len(), 1, "RunMicrovm made the VM");
        made[0].clone()
    }

    /// Set only in the environment of the F20 test's child half.
    const WARM_STOP_CHILD: &str = "AI_ENV_TEST_WARM_STOP";

    /// F20: `vm warm` stopped while its RunMicrovm is in flight (the call made
    /// the VM; only the pending row of the warm's own client token records
    /// it). Its stop ([`warm_stopped`], all that warm's stop arm does) says
    /// nothing was delivered, then that it looks for the VM and for how long,
    /// adopts it as the smoke adopts its own and records it, and names it as
    /// kept: the next warm of the workspace reuses it instead of starting a
    /// second; exit 130. A second stop while it looks gives the search up,
    /// saying so, and keeps the pending row for `ai-env vm gc`; the exit is
    /// the first stop's (143 after SIGHUP). The test runs itself again as its
    /// child half, which makes the stops (a dropped `select`, as `stoppable`
    /// drops it, with no signal: other tests of a process listen for them)
    /// and checks the rows; this half reads the `ai-env:` lines the child
    /// said on its stderr.
    #[test]
    fn a_warm_stopped_while_run_microvm_is_in_flight_adopts_the_vm_it_made() {
        if std::env::var_os(WARM_STOP_CHILD).is_some() {
            warm_stopped_in_flight();
            return;
        }
        let d = tempfile::tempdir().unwrap();
        let (out_path, err_path) = (d.path().join("child.out"), d.path().join("child.err"));
        let name = format!("{}::a_warm_stopped_while_run_microvm_is_in_flight_adopts_the_vm_it_made", module_path!().split_once("::").map_or("", |(_, m)| m));
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name.as_str(), "--test-threads=1"])
            .env(WARM_STOP_CHILD, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::fs::File::create(&out_path).unwrap())
            .stderr(std::fs::File::create(&err_path).unwrap())
            .spawn()
            .unwrap();
        let t = std::time::Instant::now();
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if t.elapsed() > std::time::Duration::from_secs(60) {
                let _ = child.kill();
                let _ = child.wait();
                panic!("the child half ran past 60 s");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        let (out, err) = (std::fs::read_to_string(&out_path).unwrap_or_default(), std::fs::read_to_string(&err_path).unwrap_or_default());
        assert!(status.success() && out.contains("1 passed"), "the child half failed ({status}): {out}\n{err}");
        let said: Vec<&str> = err.lines().filter(|l| l.starts_with("ai-env:")).collect();
        let id = said.iter().find_map(|l| l.strip_prefix("ai-env: the RunMicrovm in flight at the stop started ")?.strip_suffix(" (adopted)")).unwrap_or_else(|| panic!("no adoption said: {said:?}"));
        let looking = |budget: &str| format!("ai-env: looking for the VM the RunMicrovm in flight at the stop may have started, for up to {budget} (a second Ctrl-C or stop signal gives the search up and keeps its pending row for `ai-env vm gc`)");
        assert_eq!(
            said,
            [
                "ai-env: interrupted (SIGINT) before the setup-token was sent: nothing was delivered".to_string(),
                looking("60 ms"),
                format!("ai-env: the RunMicrovm in flight at the stop started {id} (adopted)"),
                format!("ai-env: {id} was started for this workspace and keeps running: `ai-env vm warm` again reuses it, `ai-env vm terminate {id}` ends it"),
                "ai-env: terminated (SIGHUP) before the setup-token was sent: nothing was delivered".to_string(),
                looking("60 s"),
                "ai-env: interrupted (SIGINT) again: the search for the VM a RunMicrovm in flight may have started is given up; its pending row is kept: `ai-env vm gc` adopts the VM while it runs".to_string(),
            ]
        );
    }

    /// The F20 test's child half: two warms stopped while their RunMicrovm
    /// is in flight, the second stopped again while its VM is looked for.
    fn warm_stopped_in_flight() {
        use crate::bridge::signals::Stop;
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            // One stop: the VM is looked for (60 ms, the lab backoff's scale), adopted, recorded and named.
            let dir = tempfile::tempdir().unwrap();
            let ctx = warm_ctx(dir.path(), Some("1"));
            let api = InFlight { inner: crate::bridge::api::FakeMicrovmApi::new(), armed: true.into(), made: tokio::sync::Notify::new() };
            api.inner.set_auto_advance(true);
            let first = warm_plan(&ctx, dir.path());
            let t0 = unix_now();
            let made = in_flight(&api, &ctx, &first).await;
            let e = warm_stopped(&ctx, &api, &api, &first, None, t0, Stop::Int, std::future::pending::<Stop>()).await;
            assert!(matches!(e, CliError::Exit(130)), "{e}");
            let row = registry::read_row(&ctx.paths, &made).unwrap().expect("adopted: its id row is written");
            assert_eq!(Some(row.client_token), first.client_token, "under this warm's client token");
            assert!(registry::list_rows(&ctx.paths).unwrap().iter().all(|r| !r.is_pending_row()), "no pending row is left");
            let next = run::select_vm_detailed(&api, &ctx.paths, &warm_plan(&ctx, dir.path()), ctx.poll(run::Poll::RUNNING)).await.unwrap_or_else(|f| panic!("the next warm: {}", f.error));
            assert!(matches!(&next, run::Selected::Reused { vm, .. } if vm.id == made), "the next warm reuses it: {next:?}");
            let live: Vec<String> = api.inner.state().vms.values().filter(|v| !v.state.is_terminal()).map(|v| v.id.clone()).collect();
            assert_eq!(live, [made], "no second VM");
            // A stop, and a second while the VM (which stays PENDING) is looked for, for up to 60 s: given up.
            let dir = tempfile::tempdir().unwrap();
            let ctx = warm_ctx(dir.path(), None);
            let api = InFlight { inner: crate::bridge::api::FakeMicrovmApi::new(), armed: true.into(), made: tokio::sync::Notify::new() };
            api.inner.set_auto_advance(false);
            let first = warm_plan(&ctx, dir.path());
            let t0 = unix_now();
            let made = in_flight(&api, &ctx, &first).await;
            let again = async {
                tokio::time::sleep(std::time::Duration::from_millis(300)).await;
                Stop::Int
            };
            let e = warm_stopped(&ctx, &api, &api, &first, None, t0, Stop::Hup, again).await;
            assert!(matches!(e, CliError::Exit(143)), "{e}");
            let rows = registry::list_rows(&ctx.paths).unwrap();
            assert!(rows.len() == 1 && rows[0].is_pending_row() && registry::read_row(&ctx.paths, &made).unwrap().is_none(), "the pending row is kept, nothing adopted: {rows:?}");
        });
    }
}
