//! The live platform probes `ai-env lab run` drives (plan S4 §8; S5; S6; S7;
//! S8): each starts its own VMs (label `probe:<name>`; max duration 900 s and
//! audited internet egress unless the probe sets its own: S5's dns-path and
//! connector-pending on vpc; S6's e1 1200 s with max idle 1200 s, e5 and
//! clock-after-resume 2400 s with 1500 s suspended (e5 max idle 60 s,
//! clock-after-resume on vpc), in-vm-firewall a default and a `--shell` VM;
//! the credential probes, S7's and S8's fresh-claude-json, on vpc),
//! measures, and terminates every VM it started on every path — success,
//! failure, error or a stop signal — before the verdict is recorded (a stop
//! records nothing: Ctrl-C exits 3, SIGTERM or SIGHUP 143, as `vm smoke`
//! does).
use crate::bridge::agent::conn::{AgentConn, HelloOk};
use crate::bridge::agent::credential::{self, CredentialFlags, CredentialPlan, CredentialSupply};
use crate::bridge::agent::{run_spawn, run_spawn_with, spawn_channels, AgentEnv, AgentTarget, Delivery, DeliveryParts, RemoteExit, RunPolicy, SpawnEvent, SpawnInput, SpawnSpec, Start};
use crate::bridge::api::{AuthToken, EndpointClient, HealthDetailReply, IdleSpec, MicrovmApi, VmInfo, VmState, APP_PORT};
use crate::bridge::awscli;
use crate::bridge::errors::BridgeError;
use crate::bridge::transport::{self, AgentDial, ShellAuth, UpgradeAuth, UpgradeProbe};
use crate::bridge::vm::cmd::Ctx;
use crate::bridge::vm::registry::{self, RowStatus, VmRow};
use crate::bridge::vm::{health, run, shell, token};
use crate::bridge::workspace::WorkspaceRef;
use crate::bridge::{egress, probes};
use crate::wire::frame::{Deliver, Frame, HealthDetail, ResumePoint, ResumeStatus, RunHookPayload, Scope, Sig, SpawnId, CHUNK_MAX, CLOSE_NORMAL};
use crate::wire::redact::{register_secret, Secret};
use crate::wire::time::{unix_now, unix_now_ms};
use std::collections::BTreeMap;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// What a live probe measured.
#[derive(Debug, Clone, Default)]
pub struct ProbeOutcome {
    pub verdict: String,
    pub note: String,
    pub claude: Option<String>,
    pub shim: Option<String>,
    pub image_version: Option<String>,
}

/// What a probe started, for the terminate guard: the VMs, and the client
/// token of every run it made, so a Ctrl-C between RunMicrovm and the VM's
/// id still finds that VM (as `vm smoke` finds its own run).
#[derive(Debug, Default)]
struct Started {
    ids: Vec<String>,
    tokens: Vec<String>,
}

impl Started {
    fn push(&mut self, id: String) {
        if !self.ids.contains(&id) {
            self.ids.push(id);
        }
    }

    /// `p` with a client token of its own (a fresh uuid v7), kept for [`sweep_own`].
    fn own(&mut self, p: &run::RunPlan) -> run::RunPlan {
        let token = uuid::Uuid::now_v7().to_string();
        self.tokens.push(token.clone());
        run::RunPlan { client_token: Some(token), ..p.clone() }
    }
}

/// Run the live probe `name`; `arg` is its positional argument (the
/// connector ARN of `connector-pending`, already validated by `lab run`). A
/// stop signal ends the probe, never the terminate guard: the VMs it started
/// (and one its cut caught starting, [`sweep_own`]) are ended, nothing is
/// recorded, and the command exits as `vm smoke` does: `Cancelled` (3) after
/// Ctrl-C, 143 after SIGTERM or SIGHUP. Whatever the probe was waiting on goes
/// with it, an unseal's Touch ID dialog included (closed as it is dropped).
pub async fn run_probe<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, name: &str, arg: Option<&str>) -> Result<ProbeOutcome, BridgeError> {
    run_probe_with(ctx, api, ep, name, arg, None).await
}

/// [`run_probe`] with the credential the S7 probes deliver (`fd-delivery`,
/// `init-budget`); the same terminate guard.
pub async fn run_probe_with<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, name: &str, arg: Option<&str>, supply: Option<CredentialSupply<'_>>) -> Result<ProbeOutcome, BridgeError> {
    guarded(ctx, api, ep, async move |started: &mut Started| {
        let mut supply = supply;
        let mut need = || supply.take().ok_or_else(|| BridgeError::Config(format!("{name} delivers the setup-token: it needs the keystore (internal)")));
        match name {
            // S7: the credential's own probes.
            "fd-delivery" => fd_delivery(ctx, api, ep, started, need()?).await,
            "init-budget" => init_budget(ctx, api, ep, started, need()?).await,
            "payload-size" => payload_size(ctx, api, ep, started).await,
            "no-traffic-before-run" => no_traffic_before_run(ctx, api, ep, started).await,
            "snapshot-uniqueness" => snapshot_uniqueness(ctx, api, ep, started).await,
            "idle-policy-limits" => idle_policy_limits(ctx, api, ep, started).await,
            "connector-pending" => connector_pending(ctx, api, ep, arg, started).await,
            "dns-path" => dns_path(ctx, api, ep, started).await,
            // S6: each owns its VMs on the lab path with its own budget and terminate guard.
            "e0" => e0(ctx, api, ep, started).await,
            "e1" => e1(ctx, api, ep, started).await,
            "e5" => e5(ctx, api, ep, started).await,
            "frames" => frames(ctx, api, ep, started).await,
            "reattach" => reattach(ctx, api, ep, started).await,
            "clock-after-resume" => clock_after_resume(ctx, api, ep, started).await,
            "in-vm-firewall" => in_vm_firewall(ctx, api, ep, started).await,
            // S9 (G8): chunked-put here; protocol-v2 seeds a workspace, so `lab run` calls `run_protocol_v2`.
            "chunked-put" => chunked_put(ctx, api, ep, started).await,
            "protocol-v2" => Err(BridgeError::Config("protocol-v2 seeds the current directory's workspace: it runs through run_protocol_v2 (internal)".into())),
            other => Err(BridgeError::Config(format!("{other} is not a live probe"))),
        }
    })
    .await
}

/// S8's fresh-claude-json (L7) under the same terminate guard: its VM, the
/// seed of `ws` into it (the data plane holds `api` past a borrow, hence the
/// `Arc`, as `vm warm`'s seed does), the setup-token of `supply` and claude
/// started as `chat` says.
pub async fn run_fresh_claude_json<A: MicrovmApi + 'static, E: EndpointClient>(ctx: &Ctx, api: std::sync::Arc<A>, ep: &E, supply: CredentialSupply<'_>, ws: &WorkspaceRef, chat: &CursorChat) -> Result<ProbeOutcome, BridgeError> {
    let shared = &api;
    guarded(ctx, &*api, ep, async move |started: &mut Started| fresh_claude_json(ctx, shared, ep, started, supply, ws, chat).await).await
}

/// Run `probe` with the terminate guard every live probe has: a stop signal
/// ends the probe, never the guard; the VMs it started (and one its cut
/// caught starting, [`sweep_own`]) are ended, nothing is recorded, and the
/// command exits as `vm smoke` does.
async fn guarded<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, probe: impl AsyncFnOnce(&mut Started) -> Result<ProbeOutcome, BridgeError>) -> Result<ProbeOutcome, BridgeError> {
    let since = unix_now();
    let mut started = Started::default();
    // The listeners exist before the probe's first call, so a stop is never the default death; they are the ones
    // `lab run` kept since its Touch ID (`signals`), and a signal ignored when ai-env started gets none.
    let mut stops = crate::bridge::signals::Stops::take().map_err(|e| BridgeError::Config(e.to_string()))?;
    let result = match crate::bridge::signals::stoppable(&mut stops, probe(&mut started)).await {
        Ok(r) => r,
        Err(crate::bridge::signals::Stop::Int) => Err(BridgeError::Cancelled),
        Err(stop) => {
            crate::bridge::signals::say(&format!("lab: {} ({}): ending every VM this probe started", stop.word(), stop.name()));
            sweep_own(ctx, api, ep, &mut started, since).await;
            Err(BridgeError::Cli(crate::errors::CliError::Exit(stop.status())))
        }
    };
    if matches!(result, Err(BridgeError::Cancelled)) {
        crate::bridge::signals::say("lab: cancelled: ending every VM this probe started");
        sweep_own(ctx, api, ep, &mut started, since).await;
    }
    // The terminate guard: every VM this probe started, whatever happened. Its lines never panic (`say`): after a
    // SIGHUP from a closed terminal every write to stderr fails, and an `eprintln!` there cost every later VM.
    for id in &started.ids {
        match run::terminate_and_record(api, &ctx.paths, id, "probe", Some(run::Poll::SETTLE.scaled(ctx.knobs.backoff_ms))).await {
            Ok(_) => crate::bridge::signals::say(&format!("lab: terminated {id}")),
            Err(e) => crate::bridge::signals::say(&format!("lab: could not terminate {id}: {e} — run: ai-env vm terminate {id}")),
        }
    }
    result
}

/// After a stop: the VMs of this probe's runs that `started` does not hold
/// yet (the cut came between RunMicrovm and the id), found only through the
/// rows carrying the probe's own client tokens, as `vm smoke` finds its own:
/// a live id row is that VM; a pending row goes through the adoption sweep.
/// Another run's rows never match.
async fn sweep_own<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started, since: u64) {
    let Ok(rows) = registry::list_rows(&ctx.paths) else { return };
    for token in started.tokens.clone() {
        let mine: Vec<&VmRow> = rows.iter().filter(|r| r.client_token == token).collect();
        if let Some(r) = mine.iter().find(|r| !r.is_pending_row() && r.status != RowStatus::Terminated) {
            started.push(r.id.clone());
        } else if let Some(pending) = mine.iter().find(|r| r.is_pending_row()) {
            adopt_into(ctx, api, ep, pending, since, started).await;
        }
    }
}

fn flags(name: &str, max_duration_s: u32, idle_s: Option<u32>, suspended_s: Option<u32>, wait: bool) -> run::RunFlags {
    run::RunFlags {
        max_duration_s: Some(max_duration_s),
        idle_s,
        suspended_s,
        label: Some(format!("probe:{name}")),
        wait,
        purpose: "probe",
        imply_internet: true,
        allow_out_of_range_idle: idle_s.is_some() || suspended_s.is_some(),
        ..run::RunFlags::default()
    }
}

fn plan(ctx: &Ctx, f: &run::RunFlags) -> Result<run::RunPlan, BridgeError> {
    run::RunPlan::from_cfg(&ctx.cfg, f)
}

/// SELECT_VM for a probe: whatever may be alive afterwards goes into
/// `started` (the terminate guard) — the VM of a success, the VM a failure
/// after RunMicrovm left behind, and the VM an ambiguous run turns out to
/// have created (the adoption sweep). The run gets a client token of its own
/// first ([`Started::own`]).
async fn start<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, p: &run::RunPlan, started: &mut Started) -> Result<VmInfo, BridgeError> {
    let since = unix_now();
    let p = started.own(p);
    match run::select_vm_detailed(api, &ctx.paths, &p, run::Poll::RUNNING.scaled(ctx.knobs.backoff_ms)).await {
        Ok(run::Selected::Started { vm, .. }) => {
            started.push(vm.id.clone());
            Ok(vm)
        }
        Ok(run::Selected::Reused { vm, .. }) => Err(BridgeError::Config(format!("the probe reused {} (internal)", vm.id))),
        Err(f) => {
            guard_failure(ctx, api, ep, &f, since, started).await;
            Err(f.error)
        }
    }
}

async fn guard_failure<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, f: &run::SelectFailure, since: u64, started: &mut Started) {
    if let Some(id) = &f.started {
        started.push(id.clone());
    }
    if let Some(pending) = &f.kept_pending {
        adopt_into(ctx, api, ep, pending, since, started).await;
    }
}

/// The VM a kept pending row stands for, by the adoption sweep, into `started`.
async fn adopt_into<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, pending: &VmRow, since: u64, started: &mut Started) {
    match run::adopt_after_ambiguous_for(api, ep, &ctx.paths, pending, since, run::Poll::RUNNING.scaled(ctx.knobs.backoff_ms), "probe").await {
        Ok(run::Adoption::Adopted(id)) => started.push(id),
        // The egress gate could not terminate the run's VM: the terminate guard tries again.
        Err(BridgeError::EgressMismatch(m)) if !m.terminated => started.push(m.id.clone()),
        _ => {}
    }
}

async fn payload_size<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let mut out = ProbeOutcome::default();
    let mut notes = Vec::new();
    let mut verdicts = Vec::new();
    for len in [RunHookPayload::MAX_BYTES, RunHookPayload::MAX_BYTES + 1] {
        let oversized = len > RunHookPayload::MAX_BYTES;
        // The normal placement path (count, pending row, adoption key) with the payload
        // padded to `len` bytes. The oversized run does not wait for RUNNING: the shim
        // refuses its /run (413), and the state that follows is what gets recorded.
        let mut p = plan(ctx, &flags("payload-size", 900, None, None, !oversized))?;
        p.pad_payload_to = Some(len);
        let verdict = match start(ctx, api, ep, &p, started).await {
            Ok(vm) if !oversized => {
                let (h, _) = health::read_health(api, ep, &ctx.paths, &vm.id, health::Backoff::HEALTH.scaled(ctx.knobs.backoff_ms)).await?;
                notes.push(format!("{len}: {} RUNNING, /health run_hook_seen={}", vm.id, h.run_hook_seen));
                out.claude.clone_from(&h.claude_version);
                out.shim = Some(h.shim_version.clone());
                out.image_version = Some(vm.image_version.clone());
                if h.run_hook_seen { "accepted" } else { "accepted-but-no-run" }
            }
            Ok(vm) => {
                tokio::time::sleep(Duration::from_millis(ctx.knobs.backoff_ms.map_or(10_000, |ms| ms * 10))).await;
                let after = api.get(&vm.id).await.map_or_else(|e| e.to_string(), |v| format!("{}{}", v.state.as_str(), v.state_reason.map(|r| format!(" ({r})")).unwrap_or_default()));
                notes.push(format!("{len}: accepted by the API; {} then {after}", vm.id));
                "accepted"
            }
            Err(BridgeError::Validation(m)) => {
                notes.push(format!("{len}: ValidationException {m}"));
                "rejected"
            }
            Err(e) => return Err(e),
        };
        verdicts.push(format!("{len}={verdict}"));
    }
    out.verdict = verdicts.join(" ");
    out.note = notes.join("; ");
    Ok(out)
}

async fn no_traffic_before_run<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let p = plan(ctx, &flags("no-traffic-before-run", 900, None, None, false))?;
    let t_run = Instant::now();
    let vm = start(ctx, api, ep, &p, started).await?;
    // The budget starts when RunMicrovm answered; the note counts from the call.
    let t0 = Instant::now();
    let id = vm.id.clone();
    let step = Duration::from_millis(ctx.knobs.backoff_ms.map_or(250, |ms| (ms / 4).max(1)));
    let budget = Duration::from_millis(ctx.knobs.backoff_ms.map_or(60_000, |ms| ms * 60));
    let (mut attempts, mut states, mut token) = (0u32, Vec::<String>::new(), None);
    let mut out = ProbeOutcome::default();
    // A first 200 before `/run` (live, 30 Sep 2026: the endpoint forwards while the control plane still says
    // PENDING) does not end the probe: it keeps asking until the shim has seen `/run`, to measure the window.
    // The window gets its own budget from that first answer, and at least five more asks (the knob-scaled test
    // budget is shorter than one ask under load).
    let mut before: Option<(u128, u32, String)> = None;
    let mut since = t0;
    while attempts == 0 || since.elapsed() < budget || before.as_ref().is_some_and(|(_, n, _)| attempts < n + 5) {
        attempts += 1;
        let cur = api.get(&id).await?;
        if states.last().map(String::as_str) != Some(cur.state.as_str()) {
            states.push(cur.state.as_str().to_string());
        }
        if cur.state.is_terminal() {
            return Err(BridgeError::Terminated(format!("{id} is {}", cur.state.as_str())));
        }
        if token.is_none() && !cur.endpoint.is_empty() {
            token = api.create_auth_token(&id, 5, APP_PORT).await.ok();
        }
        if let Some(tok) = &token {
            match ep.get_health(&cur.endpoint, tok, APP_PORT).await {
                Ok(r) if r.status == 200 => {
                    let h = r.health.ok_or_else(|| BridgeError::Http { status: 200, body: "no /health body".into() })?;
                    out.claude.clone_from(&h.claude_version);
                    out.shim = Some(h.shim_version.clone());
                    out.image_version = Some(cur.image_version.clone());
                    if !h.run_hook_seen {
                        if before.is_none() {
                            before = Some((t_run.elapsed().as_millis(), attempts, states.join("→")));
                            since = Instant::now();
                        }
                    } else {
                        out.verdict = if before.is_some() { "health-before-run" } else { "health-after-run" }.to_string();
                        let seen = format!("run_hook_seen {} ms after RunMicrovm was called, {attempts} attempts; states seen {}", t_run.elapsed().as_millis(), states.join("→"));
                        out.note = match &before {
                            Some((ms, n, st)) => format!("first 200 without /run {ms} ms after RunMicrovm was called ({n} attempts, states {st}); {seen}"),
                            None => format!("first 200 {seen}"),
                        };
                        return Ok(out);
                    }
                }
                Ok(r) if r.status == 401 || r.status == 403 => token = api.create_auth_token(&id, 5, APP_PORT).await.ok(),
                Ok(_) | Err(BridgeError::Endpoint(_)) => {}
                Err(e) => return Err(e),
            }
        }
        tokio::time::sleep(step).await;
    }
    if let Some((ms, n, st)) = before {
        out.verdict = "health-before-run".to_string();
        out.note = format!("first 200 without /run {ms} ms after RunMicrovm was called ({n} attempts, states {st}); run_hook_seen still false after {} s (states seen {})", budget.as_secs(), states.join("→"));
        return Ok(out);
    }
    Err(BridgeError::Sdk { op: "probe", message: format!("no /health 200 within {} s (states seen {})", budget.as_secs(), states.join("→")) })
}

async fn snapshot_uniqueness<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let p = plan(ctx, &flags("snapshot-uniqueness", 900, None, None, true))?;
    let poll = run::Poll::RUNNING.scaled(ctx.knobs.backoff_ms);
    let since = unix_now();
    let (pa, pb) = (started.own(&p), started.own(&p));
    let (a, b) = tokio::join!(run::select_vm_detailed(api, &ctx.paths, &pa, poll), run::select_vm_detailed(api, &ctx.paths, &pb, poll));
    // Every VM either run started is guarded before any error is returned.
    let mut ids = Vec::new();
    let mut first_error = None;
    for r in [a, b] {
        match r {
            Ok(run::Selected::Started { vm, .. }) => {
                started.push(vm.id.clone());
                ids.push(vm.id);
            }
            Ok(run::Selected::Reused { vm, .. }) => {
                first_error.get_or_insert(BridgeError::Config(format!("the probe reused {} (internal)", vm.id)));
            }
            Err(f) => {
                guard_failure(ctx, api, ep, &f, since, started).await;
                first_error.get_or_insert(f.error);
            }
        }
    }
    if let Some(e) = first_error {
        return Err(e);
    }
    let mut nonces = Vec::new();
    let mut out = ProbeOutcome::default();
    for id in &ids {
        let (h, _) = health::read_health(api, ep, &ctx.paths, id, health::Backoff::HEALTH.scaled(ctx.knobs.backoff_ms)).await?;
        nonces.push(h.boot_nonce.clone().unwrap_or_default());
        out.claude.clone_from(&h.claude_version);
        out.shim = Some(h.shim_version.clone());
    }
    out.image_version = Some(run::resolve_image_version(api, &p.image_arn, &p.want_version).await?.0.version);
    out.verdict = if nonces.iter().any(String::is_empty) {
        "nonce-missing"
    } else if nonces[0] != nonces[1] {
        "nonce-differs"
    } else {
        "nonce-same"
    }
    .to_string();
    out.note = format!("ids={} nonces={} (boot_ids: make logs SINCE=30m > FILE; ai-env lab run snapshot-uniqueness --log FILE)", ids.join(","), nonces.join(","));
    Ok(out)
}

async fn idle_policy_limits<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let mut parts = Vec::new();
    let mut notes = Vec::new();
    for suspended in [900u32, 86_400] {
        let p = plan(ctx, &flags("idle-policy-limits", 900, Some(300), Some(suspended), true))?;
        match start(ctx, api, ep, &p, started).await {
            Ok(vm) => {
                let echo = vm.idle.map(|i: IdleSpec| i.suspended_s);
                parts.push(match echo {
                    Some(e) if u32::try_from(e).ok() == Some(suspended) => format!("{suspended}=accepted"),
                    Some(e) => format!("{suspended}=accepted(echo {e})"),
                    None => format!("{suspended}=accepted(no echo)"),
                });
                notes.push(format!("{suspended}: {}", vm.id));
            }
            Err(BridgeError::Validation(m)) => {
                parts.push(format!("{suspended}=rejected"));
                notes.push(format!("{suspended}: ValidationException {m}"));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(ProbeOutcome { verdict: parts.join(" "), note: format!("max duration 900 s, max idle 300 s; {}", notes.join("; ")), ..ProbeOutcome::default() })
}

/// connector-pending (S5): RunMicrovm against a connector that is not ACTIVE
/// yet (`make connector-probe` creates a throw-away one). First the
/// operator's view (the aws CLI, after the operator-account check): the
/// connector must be PENDING now, else nothing is recorded. The probe VM's
/// plan is `vpc` with exactly that ARN, so the echo gate compares with the
/// probe's own list; RunMicrovm's answer is what is measured, so the run does
/// not wait for RUNNING. Verdicts: `rejected:<Code>` for a refusal
/// (`probes::verdict_connector_rejected`; throttling, a quota or an access
/// denial is an error, nothing recorded); `accepted` when the VM echoed the
/// connector, at RunMicrovm and in its RUNNING answer; `accepted:internet`
/// when either echoed `INTERNET_EGRESS` instead and `accepted:echo-mismatch`
/// when either echoed anything else (at RunMicrovm the gate rejected the VM;
/// the gate knows only the configured connector's Id alias, so an Id-form
/// echo of the throw-away connector lands here);
/// `accepted:terminated` when the service ended the VM right after. The note
/// carries the echo and the connector's state before and after. Every VM it
/// started is ended by the terminate guard (or was by the gate). A failure
/// before RunMicrovm (the image version, the count) or an ambiguous one is
/// an error: nothing is recorded.
async fn connector_pending<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, arn: Option<&str>, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let arn = arn.map(str::trim).filter(|a| crate::bridge::config::is_connector_arn(a)).ok_or_else(|| BridgeError::Config("connector-pending needs the ARN of a connector that is not ACTIVE yet".into()))?;
    awscli::require_operator_account(arn).map_err(|e| BridgeError::Config(format!("connector-pending: {e}")))?;
    let (state, before) = connector_state(arn).map_err(|message| BridgeError::Sdk { op: "get_network_connector", message })?;
    if state != "PENDING" {
        return Err(BridgeError::Config(format!(
            "connector-pending: {arn} is {before}, not PENDING: nothing recorded (the probe measures RunMicrovm against a connector that is not ACTIVE yet; make connector-probe CONFIRM=create-probe-connector creates a fresh one)"
        )));
    }
    // Planned as internet (no configured connector needed), then given exactly the probe's connector.
    let mut f = flags("connector-pending", 900, None, None, false);
    f.egress = Some(run::Egress::Internet);
    let mut p = plan(ctx, &f)?;
    p.egress = run::Egress::Vpc;
    p.egress_connectors = vec![arn.to_string()];
    let p = started.own(&p);
    let since = unix_now();
    let shown = |l: &[String]| if l.is_empty() { "nothing".to_string() } else { l.join(", ") };
    let selected = run::select_vm_detailed(api, &ctx.paths, &p, run::Poll::RUNNING.scaled(ctx.knobs.backoff_ms)).await;
    let states = || {
        let after = connector_state(arn).map_or_else(|e| format!("unknown ({e})"), |(_, s)| s);
        format!("connector {before} before RunMicrovm, {after} after")
    };
    let accepted = |verdict: &str, note: String| ProbeOutcome { verdict: verdict.to_string(), note: format!("{note}; {}", states()), ..ProbeOutcome::default() };
    match selected {
        Ok(run::Selected::Started { vm, .. }) => {
            started.push(vm.id.clone());
            let t = Instant::now();
            // The RUNNING answer is judged as select judges it: its egress, when it reports one, must still be the ARN.
            let (verdict, after) = match run::wait_for_state(api, &vm.id, &VmState::Running, run::Poll::SETTLE.scaled(ctx.knobs.backoff_ms)).await {
                Ok(running) if !running.egress.is_empty() && !echoes_only(&running.egress, arn) => {
                    (echo_verdict(&running.egress), format!("RUNNING {} ms later, echoing egress {} (not this ARN)", t.elapsed().as_millis(), shown(&running.egress)))
                }
                Ok(_) => ("accepted", format!("RUNNING {} ms later", t.elapsed().as_millis())),
                Err(e) => ("accepted", format!("not RUNNING: {e}")),
            };
            let out = accepted(verdict, format!("RunMicrovm accepted {arn} as {}: echoed egress {}; {after}", vm.id, shown(&vm.egress)));
            Ok(ProbeOutcome { image_version: Some(vm.image_version.clone()), ..out })
        }
        Ok(run::Selected::Reused { vm, .. }) => Err(BridgeError::Config(format!("the probe reused {} (internal)", vm.id))),
        Err(fail) => {
            guard_failure(ctx, api, ep, &fail, since, started).await;
            match fail.error {
                BridgeError::EgressMismatch(m) => {
                    let verdict = echo_verdict(&m.echoed);
                    let ended = if m.terminated { "terminated by the egress gate" } else { "left to the terminate guard" };
                    Ok(accepted(verdict, format!("RunMicrovm accepted {arn} as {}, which echoed egress {} (not this ARN in its name form: the gate rejected it; {ended})", m.id, shown(&m.echoed))))
                }
                // The service answered TERMINATING/TERMINATED (or never found the VM) after RunMicrovm returned it.
                BridgeError::Terminated(m) => Ok(accepted("accepted:terminated", format!("RunMicrovm accepted {arn}, then: {m}"))),
                // Before RunMicrovm (no pending row), or a failure the VM may outlive: not RunMicrovm's verdict.
                e if fail.client_token.is_none() || fail.started.is_some() || fail.kept_pending.is_some() => Err(e),
                e => match crate::bridge::probes::verdict_connector_rejected(&e) {
                    Some((verdict, note)) => Ok(ProbeOutcome { verdict, note: format!("{note}; {}", states()), ..ProbeOutcome::default() }),
                    // Throttling, a quota, the runtime policy, credentials: no verdict on the connector.
                    None => Err(e),
                },
            }
        }
    }
}

/// Is `echoed` exactly the probe's connector (name form, `:N` stripped)?
fn echoes_only(echoed: &[String], arn: &str) -> bool {
    crate::bridge::egress::ExpectedEcho::for_plan(run::Egress::Vpc, &[arn.to_string()]).is_some_and(|e| e.matches(echoed, None))
}

/// The verdict of an accepted run whose echo is not the probe's connector:
/// `accepted:internet` when it echoes `INTERNET_EGRESS`, else
/// `accepted:echo-mismatch`.
fn echo_verdict(echoed: &[String]) -> &'static str {
    let internet = crate::bridge::egress::normalize_connector(&crate::bridge::egress::internet_egress_arn());
    if echoed.iter().any(|e| crate::bridge::egress::normalize_connector(e) == internet) {
        "accepted:internet"
    } else {
        "accepted:echo-mismatch"
    }
}

/// The connector's `State` as the operator's aws CLI reads it (`aws
/// lambda-core get-network-connector`, region and endpoint pinned), and
/// that state with its reason for the note.
fn connector_state(arn: &str) -> Result<(String, String), String> {
    let doc = awscli::aws_json("lambda-core", &["get-network-connector", "--identifier", arn])?;
    let state = doc.get("State").and_then(|s| s.as_str()).unwrap_or_default().to_string();
    if state.is_empty() {
        return Err(format!("aws lambda-core get-network-connector: no State for {arn}"));
    }
    let reason: Vec<&str> = ["StateReasonCode", "StateReason"].iter().filter_map(|k| doc.get(*k).and_then(|v| v.as_str())).map(str::trim).filter(|s| !s.is_empty()).collect();
    let shown = if reason.is_empty() { state.clone() } else { format!("{state} ({})", reason.join(": ")) };
    Ok((state, shown))
}

/// The dns-path row's note: the verdict's note, what the run asked, the VM, and, only for a transcript the knob
/// supplied, `check::FAKE_SHELL_NOTE`, which keeps the row from ever deciding the newest dns-path verdict
/// (`egress::newest_dns_path_row`).
fn dns_path_note(derived: &str, nonce: &str, vm_id: &str, from_knob: bool) -> String {
    use crate::bridge::egress::check;
    let knob = if from_knob { format!("; {}", check::FAKE_SHELL_NOTE) } else { String::new() };
    format!("{derived}; asked {} A, and example.com A of each server that replied ({vm_id}){knob}", check::dns_name(nonce))
}

/// dns-path (S5): from a `--egress vpc --shell` VM, which DNS server (if any)
/// answers a fresh name that exists nowhere (`egress::check::dns_name`):
/// `no-dns`; `platform-dns:<ips>` (platform resolvers replied only with an
/// empty NOERROR — no answer, no authority — and no address for
/// example.com: the platform's stub, which `[egress].accept_platform_dns`
/// may accept by name); `platform-dns-answered:<ips>` (any other platform
/// reply: a failing verdict); `platform-dns-resolves:<ips>` (a platform
/// resolver returned an address: a failing verdict); `open-dns:<ips>` (a
/// public one, or any other, replied: a failing verdict) — every server of
/// the worst class, in case order. Once the VM's `/health` answered, through
/// the scripted shell: `/etc/resolv.conf`'s nameserver, 1.1.1.1 (and OpenDNS
/// on UDP 443), the link-local resolver (169.254.169.253, `fd00:ec2::253`),
/// the VPC's and the VM subnet's +2 are asked over UDP and TCP — the fresh
/// name with dig's header, then example.com of each server that replied —
/// between two `allowed` cases through the proxy that must both answer 401
/// (a VM without working networking would read as `no-dns`); the note
/// carries `resolves=yes|no`, the resolv.conf nameserver, each server's
/// status and counts, and the name asked (`egress::check::dns_path_outcome`).
/// Under the file-backed fake it refuses (exit 9) after starting its VM and
/// before any shell token or dial, unless — debug builds — the transcript
/// knob stands in for the shell, as for `egress check`
/// (`egress::check::fake_transcript`): its row's note then ends with
/// `check::FAKE_SHELL_NOTE`, so the readers of the newest dns-path verdict
/// skip it; the terminate guard ends the VM.
async fn dns_path<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    use crate::bridge::egress::check;
    if ctx.cfg.aws.egress_connector_arn.as_deref().is_none_or(|a| a.trim().is_empty()) {
        return Err(BridgeError::Config("dns-path needs [aws].egress_connector_arn (a vpc VM): run `make infra-status WRITE=1`".into()));
    }
    let mut f = flags("dns-path", 900, None, None, true);
    f.egress = Some(run::Egress::Vpc);
    f.shell = true;
    let p = plan(ctx, &f)?;
    let vm = start(ctx, api, ep, &p, started).await?;
    health::read_health(api, ep, &ctx.paths, &vm.id, health::Backoff::HEALTH.scaled(ctx.knobs.backoff_ms)).await?;
    // Where the transcript comes from, decided once: under the fake only the knob's file (debug builds) can supply one,
    // and the same flag marks the row (`dns_path_note`).
    let from_knob = ctx.knobs.fake_api.is_some();
    let (nonce, output) = if from_knob {
        check::fake_transcript("dns-path")?
    } else {
        let nonce = check::new_nonce();
        let script = check::render_dns_script(&nonce, &check::proxy_ip(&ctx.cfg, &ctx.paths));
        let output = shell::run_script(api, &vm.id, &script, check::script_budget(check::DNS_PATH_CASES.len()), ShellAuth::Header).await?;
        (nonce, output)
    };
    let markers = check::parse_markers(&output, &nonce).map_err(|e| BridgeError::Protocol(format!("dns-path: the shell transcript: {e}")))?;
    let (verdict, note) = check::dns_path_outcome(&markers).map_err(|message| BridgeError::Sdk { op: "probe", message: format!("dns-path on {}: {message}", vm.id) })?;
    Ok(ProbeOutcome {
        verdict,
        note: dns_path_note(&note, &nonce, &vm.id, from_knob),
        image_version: Some(vm.image_version.clone()),
        ..ProbeOutcome::default()
    })
}

// ---- S6: the agent-transport probes (e0, e1, e5, frames, reattach, clock-after-resume, in-vm-firewall) ----
//
// Each starts its own lab VM(s) with its own budget, reads `/health` to fill
// the ProbeOutcome, builds the agent target from the VM's row
// (`AgentTarget::from_row`), and talks to the real shim through the endpoint
// (never the control-plane fake, which has no shim behind it: under
// `AI_ENV_BRIDGE_LAB_FAKE_API` every S6 probe refuses with
// [`s6_fake_refusal`] after its VM is started, so the lifecycle and the
// terminate guard are still exercised). The verdict renderers live in
// `bridge::probes`.

/// Where `/agent` is dialed: the debug knob's loopback address when set (a
/// test's native shim), else `wss://<endpoint>:443`.
fn agent_dial(ctx: &Ctx) -> AgentDial {
    AgentDial { local: ctx.knobs.agent_addr().ok().flatten() }
}

/// The refusal an S6 probe returns under the file-backed fake (exit 9), and
/// an S7 credential probe unless the platform is emulated: there is no shim
/// behind the fake's endpoint, so the agent transport cannot run.
fn s6_fake_refusal(name: &str) -> BridgeError {
    BridgeError::Policy(format!("lab run {name}: the file-backed fake has no shim behind its endpoint (AI_ENV_BRIDGE_LAB_FAKE_API is set): the agent transport needs the real service"))
}

fn terminated(vm: &VmInfo) -> BridgeError {
    BridgeError::Terminated(format!("{} is {}", vm.id, vm.state.as_str()))
}

/// Start one S6 probe VM (into the terminate guard), read its `/health` (for
/// the ProbeOutcome claude/shim/image_version), and build its agent target
/// from the row the run wrote (the session token lives only there). Every S6
/// VM but in-vm-firewall's `--shell` one is a default row, so no lab spawn
/// (`run_spawn` or a raw `spawn` frame) runs on a shell row:
/// [`in_vm_firewall_shell`] alone clears `shell` on its own VM's target.
async fn s6_start<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, p: &run::RunPlan, started: &mut Started) -> Result<(VmInfo, VmRow, AgentTarget, ProbeOutcome), BridgeError> {
    let vm = start(ctx, api, ep, p, started).await?;
    let (h, _) = health::read_health(api, ep, &ctx.paths, &vm.id, health::Backoff::HEALTH.scaled(ctx.knobs.backoff_ms)).await?;
    let out = ProbeOutcome { claude: h.claude_version.clone(), shim: Some(h.shim_version.clone()), image_version: Some(vm.image_version.clone()), ..ProbeOutcome::default() };
    let row = registry::read_row(&ctx.paths, &vm.id)?.ok_or_else(|| BridgeError::Config(format!("{} has no registry row after starting (internal)", vm.id)))?;
    let target = AgentTarget::from_row(&row)?;
    Ok((vm, row, target, out))
}

/// How long a probe waits for `hello_ok` once the socket upgraded. The
/// socket's dial is already bounded (`transport::AGENT_DIAL_TIMEOUT`), but
/// `conn.hello` does a bare `recv` (its doc: "the caller bounds the wait for
/// the answer"): a shim that completes the 101 and then never sends
/// `hello_ok` — overload, a bug, the hold during auto-resume, the 8/9-socket
/// cap stalling the connection task — would otherwise hang the probe, so the
/// terminate guard cannot run until the VM is reclaimed at its max duration.
/// Bounded like the session's `dead_after` ([`crate::wire::frame::DEAD_AFTER`]),
/// scaled by the lab backoff knob.
fn hello_wait(ctx: &Ctx) -> Duration {
    let d = crate::wire::frame::DEAD_AFTER;
    ctx.knobs.backoff_ms.map_or(d, |ms| Duration::from_millis((d.as_millis() as u64).saturating_mul(ms) / 1000).max(Duration::from_millis(1)))
}

/// `hello` on an open socket, bounded by `wait`: a `hello_ok` that never
/// arrives is a transport error, not a hang (see [`hello_wait`]).
async fn hello_bounded(conn: &mut AgentConn, target: &AgentTarget, resume: Vec<ResumePoint>, idle_s: Option<u32>, wait: Duration) -> Result<HelloOk, BridgeError> {
    match tokio::time::timeout(wait, conn.hello(&target.session_token, resume, idle_s)).await {
        Ok(r) => r,
        Err(_) => Err(BridgeError::Transport(format!("no hello_ok from {} within {wait:?}", target.vm_id))),
    }
}

/// Open one `/agent` socket as this Mac and complete `hello` (resuming
/// `resume`), with the shim idle timeout `idle_s`; `wait` bounds the wait for
/// `hello_ok` ([`hello_bounded`]).
async fn open_hello(dial: &AgentDial, target: &AgentTarget, token: &Secret<String>, resume: Vec<ResumePoint>, idle_s: Option<u32>, wait: Duration) -> Result<(AgentConn, HelloOk), BridgeError> {
    let mut conn = AgentConn::open(dial, &target.endpoint, token).await.map_err(|e| BridgeError::Endpoint(format!("/agent dial to {}: {e}", target.vm_id)))?;
    let ok = hello_bounded(&mut conn, target, resume, idle_s, wait).await?;
    Ok((conn, ok))
}

/// Read one spawn's `spawned` (its pid) on an open socket, or the first other
/// terminal answer, within `budget`.
async fn await_spawned(conn: &mut AgentConn, sid: &SpawnId, budget: Duration) -> Result<u32, BridgeError> {
    let deadline = Instant::now() + budget;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(BridgeError::Protocol(format!("no spawned for {sid} within {} s", budget.as_secs())));
        }
        match tokio::time::timeout(left, conn.recv()).await {
            Ok(Ok(Some(Frame::Spawned { spawn_id, pid, .. }))) if spawn_id == *sid => return Ok(pid),
            Ok(Ok(Some(Frame::SpawnErr { spawn_id, code, message }))) if spawn_id == *sid => return Err(BridgeError::Protocol(format!("spawn {sid} refused ({code:?}): {message}"))),
            Ok(Ok(Some(_))) => {}
            Ok(Ok(None)) => return Err(BridgeError::Transport(format!("socket closed before spawned for {sid}"))),
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(BridgeError::Protocol(format!("no spawned for {sid} within {} s", budget.as_secs()))),
        }
    }
}

/// One `GET /health/detail` with the Port(8080) token and the session bearer.
async fn detail_via<E: EndpointClient>(ep: &E, target: &AgentTarget, token: &AuthToken) -> Result<HealthDetailReply, BridgeError> {
    ep.get_health_detail(&target.endpoint, token, &target.session_token).await
}

/// `spec` as the agent through one `run_spawn` (the session mints its own
/// Port(8080) tokens), feeding `stdin` then EOF and consuming every chunk as
/// it arrives: (stdout, stderr, pid, exit).
async fn exec_agent<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, spec: SpawnSpec, stdin: Vec<u8>) -> Result<(Vec<u8>, Vec<u8>, Option<u32>, RemoteExit), BridgeError> {
    let (out, err, pid, exit) = exec_agent_partial(env, spec, stdin).await;
    Ok((out, err, pid, exit?))
}

/// [`exec_agent`], keeping what arrived when the session ends in an error:
/// (stdout, stderr, pid, the exit or that error).
async fn exec_agent_partial<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, spec: SpawnSpec, stdin: Vec<u8>) -> (Vec<u8>, Vec<u8>, Option<u32>, Result<RemoteExit, BridgeError>) {
    exec_agent_partial_with(env, spec, stdin, None).await
}

/// [`exec_agent`] with a credential for the spawn (S7).
async fn exec_agent_with<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, spec: SpawnSpec, stdin: Vec<u8>, delivery: Option<Delivery>) -> Result<(Vec<u8>, Vec<u8>, Option<u32>, RemoteExit), BridgeError> {
    let (out, err, pid, exit) = exec_agent_partial_with(env, spec, stdin, delivery).await;
    Ok((out, err, pid, exit?))
}

async fn exec_agent_partial_with<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, spec: SpawnSpec, stdin: Vec<u8>, delivery: Option<Delivery>) -> (Vec<u8>, Vec<u8>, Option<u32>, Result<RemoteExit, BridgeError>) {
    let (io, c) = spawn_channels(16);
    let feed = c.input.clone();
    let feeder = tokio::spawn(async move {
        for chunk in stdin.chunks(CHUNK_MAX) {
            if feed.send(SpawnInput::Stdin(chunk.to_vec())).await.is_err() {
                return;
            }
        }
        let _ = feed.send(SpawnInput::StdinEof).await;
    });
    let mut events = c.events;
    let consumed = c.consumed.clone();
    let consumer = tokio::spawn(async move {
        let (mut out, mut err, mut pid) = (Vec::new(), Vec::new(), None);
        while let Some(ev) = events.recv().await {
            match ev {
                SpawnEvent::Started { pid: p, .. } => pid = Some(p),
                SpawnEvent::Stdout { seq, bytes } => {
                    out.extend_from_slice(&bytes);
                    consumed.stdout_done(seq);
                }
                SpawnEvent::Stderr { seq, bytes, .. } => {
                    err.extend_from_slice(&bytes);
                    consumed.stderr_done(seq);
                }
                // S10: a probe's session never parks.
                SpawnEvent::Park(report) => tracing::debug!("a park report: {report:?}"),
                SpawnEvent::Note(_) | SpawnEvent::Link(_) | SpawnEvent::Exit(_) => {}
            }
        }
        (out, err, pid)
    });
    let outcome = run_spawn_with(env, Start::New(spec), io, delivery).await;
    drop(c.input);
    drop(c.control);
    feeder.abort();
    match consumer.await {
        Ok((out, err, pid)) => (out, err, pid, outcome.map(|o| o.exit)),
        Err(e) => (Vec::new(), Vec::new(), None, Err(BridgeError::Transport(format!("agent consumer task: {e}")))),
    }
}

// ---- e0 ------------------------------------------------------------------------------------

/// Did e0's upgrade open a WebSocket: a 101 the client took (no refusal, a
/// socket)? A 101 it refused — a `Connection` other than `Upgrade`, a bad
/// `Sec-WebSocket-Accept`, an unrequested subprotocol — opened nothing.
fn upgraded(p: &UpgradeProbe) -> bool {
    p.status == 101 && p.refused.is_none() && p.socket.is_some()
}

async fn e0<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let p = plan(ctx, &flags("e0", 900, None, None, true))?;
    let (vm, _row, target, mut out) = s6_start(ctx, api, ep, &p, started).await?;
    if ctx.knobs.fake_api.is_some() {
        return Err(s6_fake_refusal("e0"));
    }
    let dial = agent_dial(ctx);
    let wait = hello_wait(ctx);
    let ep_host = target.endpoint.clone();
    let mut notes = Vec::new();

    // 1) a Port(8080) header token → a 101 the client takes (the HTTP version is the client's parse).
    let tok8080 = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 5).await?;
    let header = transport::upgrade_probe(&dial, &ep_host, UpgradeAuth::Header { token: tok8080.value()?.clone(), port: APP_PORT }).await?;
    let accepted = upgraded(&header);
    if let Some(r) = &header.refused {
        notes.push(format!("the client refused the header token's {}: {r}", header.status));
    }
    drop(header.socket);
    // 2) no token → 403.
    let no_token = transport::upgrade_probe(&dial, &ep_host, UpgradeAuth::None).await?;
    // 3) a Port(8081) token presented on 8080 → 403 (minted directly: check_port forbids 8081).
    let (_other_port_label, other_token) = match api.create_auth_token(&vm.id, 5, 8081).await {
        Ok(t) => {
            register_secret(t.value()?.expose());
            (8081u16, t)
        }
        Err(e) => {
            notes.push(format!("a Port(8081) token was refused ({e}); used Port(8082)"));
            let t = token::mint(api, &ctx.paths, &vm.id, 8082, 5).await?;
            (8082u16, t)
        }
    };
    let other = transport::upgrade_probe(&dial, &ep_host, UpgradeAuth::Header { token: other_token.value()?.clone(), port: APP_PORT }).await?;
    // 4) a Port(9418) token with x-aws-proxy-port 8080 → 403.
    let tok9418 = token::mint(api, &ctx.paths, &vm.id, 9418, 5).await?;
    let proxy = transport::upgrade_probe(&dial, &ep_host, UpgradeAuth::Header { token: tok9418.value()?.clone(), port: APP_PORT }).await?;

    out.verdict = probes::verdict_e0(header.status, accepted, &header.version, no_token.status, other.status, proxy.status);

    // The subprotocol form.
    let sub = transport::upgrade_probe(&dial, &ep_host, UpgradeAuth::Subprotocol { token: tok8080.value()?.clone(), port: APP_PORT }).await;
    let sub_note = match sub {
        Ok(p) => {
            drop(p.socket);
            format!("subprotocol form: HTTP {}{}", p.status, p.refused.map(|r| format!(" (client refused: {r})")).unwrap_or_default())
        }
        Err(e) => format!("subprotocol form: {e}"),
    };
    // The bearer through the endpoint (Authorization passes the proxy): /health/detail with the session bearer → 200.
    let bearer = detail_via(ep, &target, &tok8080).await.map_or_else(|e| format!("bearer /health/detail: {e}"), |d| format!("bearer /health/detail: HTTP {}", d.status));

    let sockets = e0_sockets(ep, &dial, &target, &tok8080, wait).await?;
    notes.push(format!("{sub_note}; {bearer}; {sockets}"));
    out.note = notes.join("; ");
    Ok(out)
}

/// e0's 9th socket (critic L3): eight sockets each complete `hello` and stay
/// open, then a 9th opens; its answer (the endpoint's cap of 8 connections
/// per VM, or the shim's) goes in the note. Then the shim's socket count
/// from `/health/detail`, read once the 9th and one held socket closed: with
/// all eight held the endpoint's cap would likely refuse the read itself
/// (`?`). The note says which count it is: the held sockets still open.
async fn e0_sockets<E: EndpointClient>(ep: &E, dial: &AgentDial, target: &AgentTarget, tok: &AuthToken, wait: Duration) -> Result<String, BridgeError> {
    let mut held = Vec::new();
    let mut short = String::new();
    for i in 0..8 {
        match open_hello(dial, target, tok.value()?, vec![], Some(3600), wait).await {
            Ok((conn, _)) => held.push(conn),
            Err(e) => {
                short = format!(" (socket {} failed: {e})", i + 1);
                break;
            }
        }
    }
    let opened = held.len();
    let ninth = match AgentConn::open(dial, &target.endpoint, tok.value()?).await {
        Ok(mut conn) => {
            let said = match hello_bounded(&mut conn, target, vec![], Some(3600), wait).await {
                Ok(_) => "the 9th socket completed hello (no cap hit)".to_string(),
                Err(e) => format!("the 9th socket's hello: {e}"),
            };
            conn.close(CLOSE_NORMAL).await;
            said
        }
        Err(e) => format!("the 9th socket's upgrade: {e}"),
    };
    if let Some(conn) = held.pop() {
        conn.close(CLOSE_NORMAL).await;
    }
    let still = held.len();
    let count = match detail_via(ep, target, tok).await {
        Ok(HealthDetailReply { detail: Some(d), .. }) => d.sockets_open.to_string(),
        Ok(r) => format!("? (HTTP {})", r.status),
        Err(e) => format!("? ({e})"),
    };
    for conn in held {
        conn.close(CLOSE_NORMAL).await;
    }
    Ok(format!("{opened} of 8 sockets completed hello and stayed open{short}, then {ninth}; shim sockets_open={count}, read with {still} held sockets open (the 9th and one held socket closed first: with all eight open the endpoint's cap would likely refuse the read)"))
}

// ---- e1 ------------------------------------------------------------------------------------

/// e1's hold on `conn`: an app `ping` every `every` until `hold` has passed,
/// reading everything that comes back; the two measurements of
/// [`probes::verdict_e1`], in whole seconds after `expiry_ms` (the token's
/// expiry, Unix ms). `cut` when the socket closed or a send failed; `silent`
/// when it stayed open but nothing came in for `dead_after` while the pings
/// went out (the shim answers each with a `pong`: an endpoint that stops
/// forwarding without closing looks like this), from its last inbound
/// frame, and when nothing at all came in after the expiry. Only pongs that
/// kept arriving past the expiry leave both `None` (`survives`).
async fn e1_hold(conn: &mut AgentConn, expiry_ms: i64, hold: Duration, every: Duration, dead_after: Duration) -> (Option<i64>, Option<i64>) {
    let after = |at_ms: i64| (at_ms - expiry_ms).div_euclid(1000);
    let now_ms = || i64::try_from(unix_now_ms()).unwrap_or(i64::MAX);
    let activity = conn.activity();
    let last_in_ms = || now_ms() - i64::try_from(activity.idle().as_millis()).unwrap_or(i64::MAX);
    let deadline = tokio::time::Instant::now() + hold;
    let mut ping = tokio::time::interval(every);
    ping.tick().await; // the immediate first tick
    loop {
        tokio::select! {
            () = tokio::time::sleep_until(deadline) => break,
            _ = ping.tick() => {
                if conn.send(&Frame::Ping { ts: unix_now_ms() }).await.is_err() {
                    return (Some(after(now_ms())), None);
                }
                if activity.idle() >= dead_after {
                    return (None, Some(after(last_in_ms())));
                }
            }
            r = conn.recv() => if matches!(r, Ok(None) | Err(_)) {
                return (Some(after(now_ms())), None);
            },
        }
    }
    let last = last_in_ms();
    if last <= expiry_ms {
        return (None, Some(after(last)));
    }
    (None, None)
}

async fn e1<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let p = plan(ctx, &flags("e1", 1200, Some(1200), None, true))?;
    let (vm, _row, target, mut out) = s6_start(ctx, api, ep, &p, started).await?;
    if ctx.knobs.fake_api.is_some() {
        return Err(s6_fake_refusal("e1"));
    }
    let dial = agent_dial(ctx);
    let wait = hello_wait(ctx);
    // A 2-minute token, held with pings for 4 minutes.
    let token = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 2).await?;
    let expiry_ms = i64::try_from(token.expires_at_unix).unwrap_or(i64::MAX / 1000) * 1000;
    let (mut conn, _ok) = open_hello(&dial, &target, token.value()?, vec![], Some(3600), wait).await?;
    let sid = SpawnId::new_v7();
    conn.send(&Frame::Spawn { spawn_id: sid.clone(), argv: vec!["cat".into()], cwd: None, env: BTreeMap::new(), secrets: BTreeMap::new(), deliver_secret: Deliver::Fd, detach_grace_s: Some(300), credential: None, claude: Vec::new(), relay: None }).await?;
    let pid1 = await_spawned(&mut conn, &sid, Duration::from_secs(30)).await?;
    let (cut, silent) = e1_hold(&mut conn, expiry_ms, Duration::from_secs(240), Duration::from_secs(20), crate::wire::frame::DEAD_AFTER).await;
    conn.close(CLOSE_NORMAL).await;
    out.verdict = probes::verdict_e1(cut, silent);
    // WS#2: a fresh token, hello-resume; the pid is unchanged.
    let token2 = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 60).await?;
    let ws2 = open_hello(&dial, &target, token2.value()?, vec![ResumePoint { spawn_id: sid.clone(), from_seq: None, err_from_seq: None }], Some(3600), wait).await;
    let ws2_note = match ws2 {
        Ok((conn2, ok2)) => {
            let status = ok2.resumed.iter().find(|r| r.spawn_id == sid).map(|r| r.status);
            let pid2 = ok2.spawns.iter().find(|s| s.spawn_id == sid).map(|s| s.pid);
            conn2.close(CLOSE_NORMAL).await;
            let same = pid2 == Some(pid1);
            format!("WS#2 hello-resume {status:?}: pid {pid1} → {pid2:?} ({})", if same { "unchanged" } else { "CHANGED" })
        }
        Err(e) => format!("WS#2 hello-resume failed: {e}"),
    };
    out.note = format!("2-min token (expiry +0 s is the cut and silence baseline; silent: no frame for {} s while pinging every 20 s); {ws2_note}", crate::wire::frame::DEAD_AFTER.as_secs());
    Ok(out)
}

// ---- e5 ------------------------------------------------------------------------------------

async fn e5_after<A: MicrovmApi>(api: &A, id: &str, phase: &str, notes: &mut Vec<String>) -> Result<bool, BridgeError> {
    let vm = api.get(id).await?;
    if vm.state.is_terminal() {
        return Err(terminated(&vm));
    }
    let kept = vm.state == VmState::Running;
    notes.push(format!("{phase}: {}", vm.state.as_str()));
    Ok(kept)
}

/// Bring the VM back to RUNNING between phases, timing the resume (the
/// note's auto-resume figure). A suspend still in progress (the shim's
/// `/suspend` closed the phase's socket a moment ago) settles first:
/// ResumeMicrovm answers Conflict until the VM is SUSPENDED.
async fn e5_resume<A: MicrovmApi>(ctx: &Ctx, api: &A, id: &str, notes: &mut Vec<String>) -> Result<(), BridgeError> {
    let vm = api.get(id).await?;
    if vm.state == VmState::Running {
        return Ok(());
    }
    if vm.state.is_terminal() {
        return Err(terminated(&vm));
    }
    if vm.state == VmState::Suspending {
        run::wait_for_state(api, id, &VmState::Suspended, run::Poll::SETTLE.scaled(ctx.knobs.backoff_ms)).await?;
    }
    let t = Instant::now();
    match api.resume(id).await {
        Ok(()) | Err(BridgeError::Conflict(_)) => {}
        Err(e) => return Err(e),
    }
    run::wait_for_state(api, id, &VmState::Running, run::Poll::RUNNING.scaled(ctx.knobs.backoff_ms)).await?;
    notes.push(format!("resumed in {} ms", t.elapsed().as_millis()));
    Ok(())
}

/// e5: a reconnect to the suspended VM, as a session makes one — once a
/// suspend in progress settled, a fresh token and a timed `/agent` dial
/// with `hello` (with auto-resume the endpoint is expected to resume the VM
/// and hold the request) — what came back, in how long, and the VM's state
/// before and after. Best effort: a failure is the note.
async fn e5_reconnect<A: MicrovmApi>(ctx: &Ctx, api: &A, dial: &AgentDial, target: &AgentTarget, id: &str) -> String {
    let run = async {
        let mut before = api.get(id).await?.state;
        if before == VmState::Suspending {
            before = run::wait_for_state(api, id, &VmState::Suspended, run::Poll::SETTLE.scaled(ctx.knobs.backoff_ms)).await?.state;
        }
        let tok = token::mint(api, &ctx.paths, id, APP_PORT, 60).await?;
        let t = Instant::now();
        let r = open_hello(dial, target, tok.value()?, vec![], Some(3600), hello_wait(ctx)).await;
        let ms = t.elapsed().as_millis();
        let said = match r {
            Ok((conn, _)) => {
                conn.close(CLOSE_NORMAL).await;
                "hello_ok".to_string()
            }
            Err(e) => e.to_string(),
        };
        let after = api.get(id).await.map_or_else(|e| format!("unknown ({e})"), |v| v.state.as_str().to_string());
        Ok::<_, BridgeError>(format!("reconnect to the {} VM: {said} after {ms} ms, then {after}", before.as_str()))
    };
    run.await.unwrap_or_else(|e: BridgeError| format!("reconnect to the suspended VM not measured: {e}"))
}

/// e5's fourth phase: no socket, a bearer-less `GET /health` every `every`
/// for `phase`, and `GetMicrovm` after each GET and every `poll` between
/// them. A GET to a suspended VM resumes it (auto-resume), so one read at
/// the end can land in a RUNNING window after a suspension: the phase kept
/// the VM up only when every read that answered said RUNNING. A poll that
/// fails (an error that outlived the SDK's retries) is counted for the note,
/// with the last error, and the polling goes on: one such error must not
/// end the 15–20 min e5. An error of the phase's final state read still
/// ends it, as does a VM that is gone at any read (a terminal state, or
/// `ResourceNotFound`: final, as in `run::wait_for_state`). Returns whether
/// the phase kept the VM up, and the note.
async fn e5_http_phase<A: MicrovmApi, E: EndpointClient>(api: &A, ep: &E, target: &AgentTarget, tok: &AuthToken, phase: Duration, every: Duration, poll: Duration) -> Result<(bool, String), BridgeError> {
    let t0 = Instant::now();
    let (mut polls, mut left, mut last) = (0u32, None::<String>, String::new());
    let (mut failed, mut error) = (0u32, String::new());
    let mut seen = |vm: VmInfo| {
        if vm.state.is_terminal() {
            return Err(terminated(&vm));
        }
        polls += 1;
        if left.is_none() && vm.state != VmState::Running {
            left = Some(format!("{} at +{} s", vm.state.as_str(), t0.elapsed().as_secs()));
        }
        last = vm.state.as_str().to_string();
        Ok(())
    };
    let mut next_get = t0;
    while t0.elapsed() < phase {
        if Instant::now() >= next_get {
            let _ = ep.get_health(&target.endpoint, tok, APP_PORT).await;
            next_get += every;
        }
        match api.get(&target.vm_id).await {
            Ok(vm) => seen(vm)?,
            Err(e @ BridgeError::VmNotFound(_)) => return Err(e),
            Err(e) => {
                failed += 1;
                error = e.to_string();
            }
        }
        tokio::time::sleep(poll.min(next_get.saturating_duration_since(Instant::now()))).await;
    }
    // The phase's final state read: an error here ends the probe, as e5_after's does.
    seen(api.get(&target.vm_id).await?)?;
    let failures = if failed == 0 { String::new() } else { format!(" ({failed} more failed, the last: {error})") };
    Ok(match left {
        None => (true, format!("http: RUNNING at all {polls} polls{failures}")),
        Some(s) => (false, format!("http: {s} (a GET resumes a suspended VM), {last} at the end of {polls} polls{failures}")),
    })
}

async fn e5<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let p = plan(ctx, &flags("e5", 2400, Some(60), Some(1500), true))?;
    let (vm, _row, target, mut out) = s6_start(ctx, api, ep, &p, started).await?;
    if ctx.knobs.fake_api.is_some() {
        return Err(s6_fake_refusal("e5"));
    }
    let dial = agent_dial(ctx);
    let wait = hello_wait(ctx);
    let phase = Duration::from_secs(180);
    let mut notes = Vec::new();

    // Phase 1: a silent socket with a sleep spawn; no pings, no acks.
    {
        let tok = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 60).await?;
        let (mut conn, _) = open_hello(&dial, &target, tok.value()?, vec![], Some(3600), wait).await?;
        let sid = SpawnId::new_v7();
        conn.send(&Frame::Spawn { spawn_id: sid.clone(), argv: vec!["sleep".into(), "3600".into()], cwd: None, env: BTreeMap::new(), secrets: BTreeMap::new(), deliver_secret: Deliver::Fd, detach_grace_s: Some(60), credential: None, claude: Vec::new(), relay: None }).await?;
        let _ = await_spawned(&mut conn, &sid, Duration::from_secs(30)).await;
        tokio::time::sleep(phase).await;
        drop(conn);
    }
    let silent = e5_after(api, &vm.id, "silent", &mut notes).await?;
    // The reconnect to a suspended VM: measured after the first phase that left the VM suspended.
    let mut reconnected = false;
    if !silent {
        notes.push(e5_reconnect(ctx, api, &dial, &target, &vm.id).await);
        reconnected = true;
    }
    e5_resume(ctx, api, &vm.id, &mut notes).await?;

    // Phase 2: app pings every 20 s, nothing else.
    {
        let tok = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 60).await?;
        let (mut conn, _) = open_hello(&dial, &target, tok.value()?, vec![], Some(3600), wait).await?;
        let until = Instant::now() + phase;
        let mut ping = tokio::time::interval(Duration::from_secs(20));
        while Instant::now() < until {
            tokio::select! {
                _ = ping.tick() => { let _ = conn.send(&Frame::Ping { ts: crate::wire::time::unix_now_ms() }).await; }
                r = conn.recv() => if matches!(r, Ok(None) | Err(_)) { break; }
            }
        }
        drop(conn);
    }
    let pings = e5_after(api, &vm.id, "pings", &mut notes).await?;
    if !pings && !reconnected {
        notes.push(e5_reconnect(ctx, api, &dial, &target, &vm.id).await);
        reconnected = true;
    }
    e5_resume(ctx, api, &vm.id, &mut notes).await?;

    // Phase 3: VM→Mac output only (a line every 10 s); no pings, no acks.
    {
        let tok = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 60).await?;
        let (mut conn, _) = open_hello(&dial, &target, tok.value()?, vec![], Some(3600), wait).await?;
        let sid = SpawnId::new_v7();
        conn.send(&Frame::Spawn { spawn_id: sid.clone(), argv: vec!["sh".into(), "-c".into(), "while true; do echo tick; sleep 10; done".into()], cwd: None, env: BTreeMap::new(), secrets: BTreeMap::new(), deliver_secret: Deliver::Fd, detach_grace_s: Some(60), credential: None, claude: Vec::new(), relay: None }).await?;
        let until = Instant::now() + phase;
        while Instant::now() < until {
            // Drain VM→Mac frames without acking; a closed socket (suspend) ends the drain.
            match tokio::time::timeout(Duration::from_secs(5), conn.recv()).await {
                Ok(Ok(Some(_))) => {}
                Ok(Ok(None)) | Ok(Err(_)) => break,
                Err(_) => {}
            }
        }
        drop(conn);
    }
    let outbound = e5_after(api, &vm.id, "outbound", &mut notes).await?;
    if !outbound && !reconnected {
        notes.push(e5_reconnect(ctx, api, &dial, &target, &vm.id).await);
        reconnected = true;
    }
    e5_resume(ctx, api, &vm.id, &mut notes).await?;
    if !reconnected {
        notes.push("no socket phase left the VM suspended: no reconnect to a suspended VM measured".to_string());
    }

    // Phase 4: no socket, a bearer-less GET /health every 30 s; GetMicrovm every 5 s.
    let tok = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 60).await?;
    let (http, http_note) = e5_http_phase(api, ep, &target, &tok, phase, Duration::from_secs(30), Duration::from_secs(5)).await?;
    notes.push(http_note);

    out.verdict = probes::verdict_e5(silent, pings, outbound, http);
    notes.push("whether 8080 traffic reached the shim before /resume returned could not be measured from the Mac (the endpoint holds the request through /resume)".to_string());
    out.note = notes.join("; ");
    Ok(out)
}

// ---- frames --------------------------------------------------------------------------------

/// 1 000 lines (one of 1 MiB), a 20 MiB line, non-UTF-8 bytes and an
/// unterminated last line — what `cat` must echo back byte-for-byte.
fn frames_input() -> Vec<u8> {
    let mut v = Vec::new();
    for i in 0..1000u32 {
        if i == 500 {
            v.extend(std::iter::repeat_n(b'A', 1024 * 1024));
        } else {
            v.extend_from_slice(format!("line-{i}").as_bytes());
        }
        v.push(b'\n');
    }
    v.extend(std::iter::repeat_n(b'B', 20 * 1024 * 1024));
    v.push(b'\n');
    v.extend_from_slice(&[0x00, 0xff, 0xfe, 0x80, 0x01]);
    v.push(b'\n');
    v.extend_from_slice("tail without a newline \u{20ac}".as_bytes());
    v
}

async fn frames<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let p = plan(ctx, &flags("frames", 900, None, None, true))?;
    let (_vm, row, target, mut out) = s6_start(ctx, api, ep, &p, started).await?;
    if ctx.knobs.fake_api.is_some() {
        return Err(s6_fake_refusal("frames"));
    }
    let policy = RunPolicy::from_cfg(&ctx.cfg.transport, &row, ctx.knobs.backoff_ms);
    let env = AgentEnv { api, ep, paths: &ctx.paths, target, policy, dial: agent_dial(ctx) };
    let input = frames_input();
    let spec = SpawnSpec { argv: vec!["cat".into()], cwd: None, env: BTreeMap::new(), detach_grace_s: Some(60), id: None, claude: Vec::new() };
    let t = Instant::now();
    let (stdout, stderr, _pid, exit) = exec_agent(&env, spec, input.clone()).await?;
    let secs = t.elapsed().as_secs_f64().max(0.001);
    let mib = input.len() as f64 / (1024.0 * 1024.0);
    out.verdict = probes::verdict_frames(&input, &stdout);
    out.note = format!("{} bytes each way in {:.1} s ({:.1} MB/s round trip); exit code={:?} signal={:?}; stderr {} bytes", input.len(), secs, mib * 2.0 / secs, exit.code, exit.signal, stderr.len());
    Ok(out)
}

// ---- reattach ------------------------------------------------------------------------------

/// 20 000 lines `line-0` … `line-19999` over about 5 s (a 0.05 s pause every
/// 200 lines), then exit 0. It must outlive the cut after the first chunk
/// plus the D22 ladder (TERM at +0.8 s, KILL at +1.2 s) by a wide margin:
/// a producer that is done before the ladder could fire cannot show that a
/// lost socket killed it (critic H1).
const REATTACH_PRODUCER: &str = "i=0; while [ $i -lt 20000 ]; do echo line-$i; i=$((i+1)); if [ $((i % 200)) -eq 0 ]; then sleep 0.05; fi; done";

async fn reattach<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let p = plan(ctx, &flags("reattach", 900, None, None, true))?;
    let (vm, row, target, mut out) = s6_start(ctx, api, ep, &p, started).await?;
    if ctx.knobs.fake_api.is_some() {
        return Err(s6_fake_refusal("reattach"));
    }
    let dial = agent_dial(ctx);
    let policy = RunPolicy::from_cfg(&ctx.cfg.transport, &row, ctx.knobs.backoff_ms);
    let env = AgentEnv { api, ep, paths: &ctx.paths, target: target.clone(), policy, dial };

    // Session 1: a producer with a null stdin, cut client-side after the first chunk.
    let producer = SpawnSpec { argv: vec!["sh".into(), "-c".into(), REATTACH_PRODUCER.into()], cwd: None, env: BTreeMap::new(), detach_grace_s: Some(300), id: None, claude: Vec::new() };
    let (io1, c1) = spawn_channels(16);
    drop(c1.input); // null stdin → EOF
    let mut ev1 = c1.events;
    let consumed1 = c1.consumed.clone();
    let mut out_bytes = Vec::new();
    let (mut last_seq, mut sid, mut pid1, mut chunks) = (0u64, None::<SpawnId>, None::<u32>, 0u32);
    let mut session1 = Box::pin(run_spawn(&env, Start::New(producer), io1));
    let finished_early = loop {
        tokio::select! {
            ev = ev1.recv() => match ev {
                Some(SpawnEvent::Started { spawn_id, pid, .. }) => { sid = Some(spawn_id); pid1 = Some(pid); }
                Some(SpawnEvent::Stdout { seq, bytes }) => {
                    out_bytes.extend_from_slice(&bytes);
                    last_seq = seq;
                    consumed1.stdout_done(seq);
                    chunks += 1;
                    if chunks >= 1 && sid.is_some() { break false; }
                }
                Some(_) => {}
                None => break true,
            },
            r = &mut session1 => { r?; break true; }
        }
    };
    drop(session1); // the client-side cut: the socket closes

    let sid = sid.ok_or_else(|| BridgeError::Protocol("reattach: the producer sent no spawned frame".into()))?;

    // Session 2: reattach from last+1 and collect the rest.
    let reattach_at = Instant::now();
    let (io2, c2) = spawn_channels(16);
    drop(c2.input);
    let mut ev2 = c2.events;
    let consumed2 = c2.consumed.clone();
    let mut pid2 = None;
    let mut session2 = Box::pin(run_spawn(&env, Start::Attach { spawn_id: sid.clone(), from_seq: Some(last_seq + 1), err_from_seq: None }, io2));
    let outcome2 = loop {
        tokio::select! {
            ev = ev2.recv() => match ev {
                Some(SpawnEvent::Started { pid, .. }) => pid2 = Some(pid),
                Some(SpawnEvent::Stdout { seq, bytes }) => { out_bytes.extend_from_slice(&bytes); consumed2.stdout_done(seq); }
                Some(_) => {}
                None => {}
            },
            r = &mut session2 => break r,
        }
    };
    while let Ok(ev) = ev2.try_recv() {
        if let SpawnEvent::Stdout { bytes, .. } = ev {
            out_bytes.extend_from_slice(&bytes);
        }
    }
    let outcome2 = outcome2?;
    let reattach_ms = reattach_at.elapsed().as_millis();

    // No line lost or doubled, and the same pid.
    let mut seen = vec![0u32; 20000];
    let mut malformed = 0u64;
    for line in String::from_utf8_lossy(&out_bytes).lines() {
        match line.strip_prefix("line-").and_then(|n| n.parse::<usize>().ok()) {
            Some(n) if n < 20000 => seen[n] += 1,
            _ if line.is_empty() => {}
            _ => malformed += 1,
        }
    }
    let missing = seen.iter().filter(|c| **c == 0).count() as u64;
    let doubled = seen.iter().filter(|c| **c > 1).count() as u64;
    let same_pid = pid1.is_some() && pid1 == pid2;
    out.verdict = probes::verdict_reattach(missing, doubled, same_pid, outcome2.exit.code, outcome2.exit.signal);

    let mut notes = vec![format!(
        "cut after {chunks} chunk(s){}; reattached from seq {} in {reattach_ms} ms; pid {pid1:?} → {pid2:?}; {malformed} malformed lines; exit code={:?} signal={:?}",
        if finished_early { " (the producer finished first; the reattach collected the retained tail)" } else { "" },
        last_seq + 1,
        outcome2.exit.code,
        outcome2.exit.signal,
    )];
    notes.push(reattach_gap(ctx, api, &dial, &target, &vm.id).await);
    notes.push(reattach_window_kill(ctx, api, &dial, &target, &vm.id).await);
    out.note = notes.join("; ");
    Ok(out)
}

/// A stale `from_seq` after acks must answer `gap` (best effort; the note).
async fn reattach_gap<A: MicrovmApi>(ctx: &Ctx, api: &A, dial: &AgentDial, target: &AgentTarget, id: &str) -> String {
    let wait = hello_wait(ctx);
    let run = async {
        let tok = token::mint(api, &ctx.paths, id, APP_PORT, 5).await?;
        let (mut conn, _) = open_hello(dial, target, tok.value()?, vec![], Some(3600), wait).await?;
        let gsid = SpawnId::new_v7();
        conn.send(&Frame::Spawn { spawn_id: gsid.clone(), argv: vec!["sh".into(), "-c".into(), "i=0; while [ $i -lt 200000 ]; do echo g-$i; i=$((i+1)); done; sleep 120".into()], cwd: None, env: BTreeMap::new(), secrets: BTreeMap::new(), deliver_secret: Deliver::Fd, detach_grace_s: Some(60), credential: None, claude: Vec::new(), relay: None }).await?;
        await_spawned(&mut conn, &gsid, Duration::from_secs(30)).await?;
        // Ack up to a high seq so the shim trims past seq 1, until the output quiets.
        let mut hi = 0u64;
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(5), conn.recv()).await {
                Ok(Ok(Some(Frame::Stdout { seq, .. }))) => {
                    hi = seq;
                    conn.send(&Frame::Ack { spawn_id: gsid.clone(), seq, err_seq: 0 }).await?;
                }
                Ok(Ok(Some(_))) => {}
                Ok(Ok(None)) | Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
        let tok2 = token::mint(api, &ctx.paths, id, APP_PORT, 5).await?;
        let mut c2 = AgentConn::open(dial, &target.endpoint, tok2.value()?).await.map_err(|e| BridgeError::Endpoint(format!("gap dial: {e}")))?;
        let ok = hello_bounded(&mut c2, target, vec![ResumePoint { spawn_id: gsid.clone(), from_seq: Some(1), err_from_seq: None }], Some(3600), wait).await?;
        let status = ok.resumed.iter().find(|r| r.spawn_id == gsid).map(|r| r.status);
        c2.send(&Frame::Signal { spawn_id: gsid, sig: Sig::Kill, scope: Scope::Group }).await.ok();
        c2.close(CLOSE_NORMAL).await;
        drop(conn);
        Ok::<_, BridgeError>(match status {
            Some(ResumeStatus::Gap) => format!("stale from_seq 1 after acking to {hi}: gap"),
            other => format!("stale from_seq 1 after acking to {hi}: {other:?} (expected gap)"),
        })
    };
    run.await.unwrap_or_else(|e: BridgeError| format!("gap case not reproduced: {e}"))
}

/// A full stdout window, a kill -9, then an attach must replay and exit 137 (best effort; the note).
async fn reattach_window_kill<A: MicrovmApi>(ctx: &Ctx, api: &A, dial: &AgentDial, target: &AgentTarget, id: &str) -> String {
    let wait = hello_wait(ctx);
    let run = async {
        let tok = token::mint(api, &ctx.paths, id, APP_PORT, 5).await?;
        let (mut conn, _) = open_hello(dial, target, tok.value()?, vec![], Some(3600), wait).await?;
        let wsid = SpawnId::new_v7();
        conn.send(&Frame::Spawn { spawn_id: wsid.clone(), argv: vec!["sh".into(), "-c".into(), "head -c 20000000 /dev/zero | tr '\\0' X".into()], cwd: None, env: BTreeMap::new(), secrets: BTreeMap::new(), deliver_secret: Deliver::Fd, detach_grace_s: Some(60), credential: None, claude: Vec::new(), relay: None }).await?;
        await_spawned(&mut conn, &wsid, Duration::from_secs(30)).await?;
        // Read up to the window WITHOUT acking so it fills and the shim stops reading the child.
        let mut got = 0u64;
        let deadline = Instant::now() + Duration::from_secs(30);
        while got < crate::wire::frame::STDOUT_WINDOW_BYTES && Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(5), conn.recv()).await {
                Ok(Ok(Some(Frame::Stdout { data, .. }))) => got += crate::wire::chunk::raw_len(&data).unwrap_or(0) as u64,
                Ok(Ok(Some(_))) => {}
                Ok(Ok(None)) | Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
        conn.send(&Frame::Signal { spawn_id: wsid.clone(), sig: Sig::Kill, scope: Scope::Group }).await?;
        drop(conn);
        // Attach from seq 1: replay, then the exit.
        let tok2 = token::mint(api, &ctx.paths, id, APP_PORT, 5).await?;
        let mut c2 = AgentConn::open(dial, &target.endpoint, tok2.value()?).await.map_err(|e| BridgeError::Endpoint(format!("window dial: {e}")))?;
        let ok = hello_bounded(&mut c2, target, vec![ResumePoint { spawn_id: wsid.clone(), from_seq: Some(1), err_from_seq: None }], Some(3600), wait).await?;
        let status = ok.resumed.iter().find(|r| r.spawn_id == wsid).map(|r| r.status);
        let (mut replayed, mut signal) = (0u64, None);
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_secs(10), c2.recv()).await {
                Ok(Ok(Some(Frame::Stdout { seq, data, .. }))) => {
                    replayed += crate::wire::chunk::raw_len(&data).unwrap_or(0) as u64;
                    c2.send(&Frame::Ack { spawn_id: wsid.clone(), seq, err_seq: 0 }).await?;
                }
                Ok(Ok(Some(Frame::Exit { signal: s, .. }))) => {
                    signal = s;
                    break;
                }
                Ok(Ok(Some(_))) => {}
                Ok(Ok(None)) | Ok(Err(_)) => break,
                Err(_) => break,
            }
        }
        c2.close(CLOSE_NORMAL).await;
        Ok::<_, BridgeError>(format!("full window ({got} bytes) + kill -9, attach {status:?}: replayed {replayed} bytes, exit signal {signal:?} (status {:?})", signal.map(|s| 128 + s)))
    };
    run.await.unwrap_or_else(|e: BridgeError| format!("window+kill case not reproduced: {e}"))
}

// ---- clock-after-resume --------------------------------------------------------------------

fn unix_f64(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

async fn clock_after_resume<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    let mut f = flags("clock-after-resume", 2400, None, Some(1500), true);
    f.egress = Some(run::Egress::Vpc);
    let p = plan(ctx, &f)?;
    let (vm, row, target, mut out) = s6_start(ctx, api, ep, &p, started).await?;
    if ctx.knobs.fake_api.is_some() {
        return Err(s6_fake_refusal("clock-after-resume"));
    }
    let dial = agent_dial(ctx);
    // Suspend, hold suspended at least 15 min, resume.
    api.suspend(&vm.id).await?;
    run::wait_for_state(api, &vm.id, &VmState::Suspended, run::Poll::SETTLE.scaled(ctx.knobs.backoff_ms)).await?;
    let hold = ctx.knobs.backoff_ms.map_or(Duration::from_secs(15 * 60), |ms| Duration::from_millis(ms.saturating_mul(900)));
    let held = Instant::now();
    while held.elapsed() < hold {
        tokio::time::sleep((hold - held.elapsed()).min(Duration::from_secs(30))).await;
        let vm = api.get(&vm.id).await?;
        if vm.state.is_terminal() {
            return Err(terminated(&vm));
        }
    }
    api.resume(&vm.id).await?;
    run::wait_for_state(api, &vm.id, &VmState::Running, run::Poll::RUNNING.scaled(ctx.knobs.backoff_ms)).await?;

    // The first proxied success after resume (curl through the proxy env until 401/200).
    let policy = RunPolicy::from_cfg(&ctx.cfg.transport, &row, ctx.knobs.backoff_ms);
    let proxy_env: BTreeMap<String, String> = egress::proxy_env(&egress::check::proxy_ip(&ctx.cfg, &ctx.paths), egress::PROXY_PORT).into_iter().map(|(k, v)| (k.to_string(), v)).collect();
    let env = AgentEnv { api, ep, paths: &ctx.paths, target: target.clone(), policy, dial };
    let curl = "s=$SECONDS; code=000; while [ $((SECONDS-s)) -lt 120 ]; do code=$(command curl -sS -o /dev/null -w '%{http_code}' -m 5 https://api.anthropic.com/v1/models 2>/dev/null); case $code in 401|200) break;; esac; command sleep 2; done; echo \"proxy code=$code after=$((SECONDS-s))s\"";
    let proxy_note = match exec_agent(&env, SpawnSpec { argv: vec!["bash".into(), "-c".into(), curl.into()], cwd: None, env: proxy_env, detach_grace_s: Some(60), id: None, claude: Vec::new() }, Vec::new()).await {
        Ok((o, _, _, _)) => String::from_utf8_lossy(&o).trim().to_string(),
        Err(e) => format!("first proxied success not measured: {e}"),
    };

    // The guest clock against the Mac, on one open socket (round-trip corrected).
    let tok = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 10).await?;
    let (mut conn, _) = open_hello(&dial, &target, tok.value()?, vec![], Some(3600), hello_wait(ctx)).await?;
    let (date_out, t0, t1) = conn_exec(&mut conn, &["date", "-u", "+%s.%N"], Duration::from_secs(30)).await?;
    conn.close(CLOSE_NORMAL).await;
    let guest = date_out.trim().parse::<f64>().ok();
    let mac_mid = (unix_f64(t0) + unix_f64(t1)) / 2.0;
    let offset = guest.map(|g| g - mac_mid);
    out.verdict = offset.map_or_else(|| "no-clock".to_string(), probes::verdict_clock);

    // The monotonic/boottime deltas from the /health/detail clock report, against wall time.
    let detail = detail_via(ep, &target, &tok).await.ok().and_then(|d| d.detail);
    let clock_note = detail.and_then(|d| d.clock).map_or_else(|| "no clock report in /health/detail".to_string(), |c| format!("clock report: {c}"));
    out.note = format!("guest-Mac offset {}; {proxy_note}; {clock_note}", offset.map_or("?".to_string(), |o| format!("{o:.3} s")));
    Ok(out)
}

/// Spawn `argv` on an open socket and time the first stdout (round-trip
/// bracket t0..t1): the stdout text and both instants.
async fn conn_exec(conn: &mut AgentConn, argv: &[&str], budget: Duration) -> Result<(String, SystemTime, SystemTime), BridgeError> {
    let sid = SpawnId::new_v7();
    let spec = Frame::Spawn { spawn_id: sid.clone(), argv: argv.iter().map(|s| (*s).to_string()).collect(), cwd: None, env: BTreeMap::new(), secrets: BTreeMap::new(), deliver_secret: Deliver::Fd, detach_grace_s: Some(30), credential: None, claude: Vec::new(), relay: None };
    let t0 = SystemTime::now();
    conn.send(&spec).await?;
    let (mut out, mut t1, mut got) = (String::new(), t0, false);
    let deadline = Instant::now() + budget;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match tokio::time::timeout(left, conn.recv()).await {
            Ok(Ok(Some(Frame::Stdout { seq, data, .. }))) => {
                if !got {
                    t1 = SystemTime::now();
                    got = true;
                }
                out.push_str(&String::from_utf8_lossy(&crate::wire::chunk::decode(&data).unwrap_or_default()));
                conn.send(&Frame::Ack { spawn_id: sid.clone(), seq, err_seq: 0 }).await?;
            }
            Ok(Ok(Some(Frame::Exit { .. }))) => break,
            Ok(Ok(Some(_))) => {}
            Ok(Ok(None)) | Ok(Err(_)) => break,
            Err(_) => break,
        }
    }
    Ok((out, t0, t1))
}

// ---- in-vm-firewall ------------------------------------------------------------------------

/// The start of both in-vm-firewall agent scripts: `hc` (one request's HTTP
/// status, `000` when nothing answered) and `V`, the VM's own IPv4 address
/// from `/proc/net/fib_trie` (the image has no `ip`; empty when not found),
/// named by `@@vmip`.
const FIREWALL_COMMON: &str = r#"set +e
hc() { command curl -sS -o /dev/null -w '%{http_code}' -m 5 "$@" 2>/dev/null || echo 000; }
V=$(awk '/\|-- /{ip=$2} /32 host LOCAL/{print ip}' /proc/net/fib_trie 2>/dev/null | grep -vx '127.0.0.1' | head -1)
echo "@@vmip ${V:-none}"
"#;

/// The default VM's checks (markers prefixed `@@`): the benign forged hooks
/// first (`/resume` via loopback and the VM's own address, so an admission
/// shows up as a marker), 8080 (the public `GET /health` and the bearer's
/// `GET /health/detail`) and 9418 locally, NoNewPrivs, the setuid inventory,
/// IMDS computed in the VM (never the credential JSON), nf_tables symbol
/// counts.
const FIREWALL_CHECKS: &str = r#"P=/aws/lambda-microvms/runtime/v1
echo "@@hook-resume-lo $(hc -X POST http://127.0.0.1:9000$P/resume)"
if [ -n "$V" ]; then
  echo "@@hook-resume-self $(hc -X POST http://$V:9000$P/resume)"
fi
echo "@@local-8080 $(hc http://127.0.0.1:8080/health)"
echo "@@detail-8080 $(hc http://127.0.0.1:8080/health/detail)"
echo "@@local-9418 $(hc http://127.0.0.1:9418/)"
echo "@@nnp $(grep -i NoNewPrivs /proc/self/status 2>/dev/null | awk '{print $2}')"
echo "@@setuid-begin"
find / -xdev -perm -4000 -type f 2>/dev/null
echo "@@setuid-end"
I=http://169.254.169.254
T=$(command curl -sS -m 3 -X PUT "$I/latest/api/token" -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' 2>/dev/null)
TS=$([ -n "$T" ] && echo ok || echo none)
R=$(command curl -sS -m 3 -H "X-aws-ec2-metadata-token: $T" "$I/latest/meta-data/iam/security-credentials/" 2>/dev/null)
CS=$([ -n "$R" ] && echo present || echo none)
KEYS=no
if [ -n "$R" ]; then
  C=$(command curl -sS -m 3 -H "X-aws-ec2-metadata-token: $T" "$I/latest/meta-data/iam/security-credentials/$(printf %s "$R" | head -1)" 2>/dev/null)
  printf %s "$C" | grep -q AccessKeyId && KEYS=yes
fi
echo "@@imds token:$TS creds:$CS keys:$KEYS"
echo "@@nft $(grep -cE 'nft_|nf_tables|xt_owner' /proc/kallsyms 2>/dev/null || echo 0)"
"#;

/// Every foreign listener, passed as `<addr> <port>` argument pairs, dialed
/// from uid 1000 where it listens — a wildcard at loopback and at the VM's
/// own address (`0.0.0.0`: 127.0.0.1 and `$V`; `::`: ::1, 127.0.0.1 and
/// `$V`), any other address as given — over TCP, then HTTP: one `@@foreign
/// <addr> <port> <dialed> <connect|refused> http:<code>` line per dial. A
/// listener that cannot be dialed everywhere it listens gets `@@foreign
/// <addr> <port> <what is missing> undialed`: a wildcard while `$V` is
/// empty (`vm-address`), an IPv6 link-local address (`no-scope`: its
/// interface is not in `/proc/net/tcp6`).
const FIREWALL_FOREIGN: &str = r#"while [ $# -ge 2 ]; do
  a=$1 p=$2
  shift 2
  case $a in 0.0.0.0) t="127.0.0.1 $V" ;; ::) t="::1 127.0.0.1 $V" ;; fe[89ab]?:*) t= ;; *) t=$a ;; esac
  for h in $t; do
    if timeout 3 bash -c "exec 3<>/dev/tcp/$h/$p" 2>/dev/null; then r=connect; else r=refused; fi
    case $h in *:*) u="[$h]" ;; *) u=$h ;; esac
    echo "@@foreign $a $p $h $r http:$(hc -g "http://$u:$p/")"
  done
  case $a in 0.0.0.0 | ::) [ -n "$V" ] || echo "@@foreign $a $p vm-address undialed" ;; fe[89ab]?:*) echo "@@foreign $a $p no-scope undialed" ;; esac
done
"#;

/// The default VM's forged terminate hooks, last: one the guard admits
/// drains the VM and ends this script ([`drained_by_forged_hook`]). Via
/// loopback and the VM's own address, then the close-before-lookup trick.
const FIREWALL_TERMINATE: &str = r#"echo "@@hook-term-lo $(hc -X POST http://127.0.0.1:9000$P/terminate)"
if [ -n "$V" ]; then
  echo "@@hook-term-self $(hc -X POST http://$V:9000$P/terminate)"
fi
# Close-before-lookup (critic M6a): a uid-1000 client that sends a full
# /terminate and closes at once leaves no /proc/net/tcp row, so only the
# orphan/inode-0 rule refuses it. A single shot usually loses the race (the
# socket is still enumerable when the guard looks), so loop to hit it.
o=0
while [ $o -lt 20 ]; do
  ( exec 3<>/dev/tcp/127.0.0.1/9000 && printf 'POST %s/terminate HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 0\r\n\r\n' "$P" >&3 ) 2>/dev/null
  o=$((o+1))
done
echo "@@orphan sent"
echo "@@done"
"#;

/// The agent script the default VM runs: the checks, every foreign listener
/// (its arguments), and the forged terminate hooks last.
fn firewall_agent_script() -> String {
    [FIREWALL_COMMON, FIREWALL_CHECKS, FIREWALL_FOREIGN, FIREWALL_TERMINATE].concat()
}

/// The default VM's RST abort (critic M6a's snapshot case live; T6.6's
/// `l1_an_rst_aborted_agent_request_is_refused` in Docker): five uid-1000
/// connections to 8080 through the VM's own address `$V`, which exists only
/// once the snapshot is restored. Each sends `GET /health` and leaves the
/// answer unread, then a second `GET /health` in ONE write by `dd`, the
/// socket's only holder, whose exit resets the connection at once (a close
/// with data unread). The shim still reads and dispatches the queued
/// request and, finding no row for a local address, must refuse it
/// `no_row`: a guard that took its addresses before the snapshot would see
/// `$V` as remote and admit it. bash's own `printf` writes line by line, so
/// the reset would discard a tail Nagle held. `@@rst-8080 <connections
/// made>`; nothing without `$V`.
const FIREWALL_RST: &str = r#"if [ -n "$V" ]; then
  n=0
  for i in 1 2 3 4 5; do
    # The here-string adds the head's last \n.
    ( exec 3<>"/dev/tcp/$V/8080" || exit 1; printf 'GET /health HTTP/1.1\r\nHost: vm\r\n\r\n' >&3; sleep 0.3; printf -v req 'GET /health HTTP/1.1\r\nHost: vm\r\n\r'; exec dd bs=4096 status=none <<<"$req" >&3 3>&- ) 2>/dev/null && n=$((n+1))
  done
  echo "@@rst-8080 $n"
fi
echo "@@done"
"#;

/// The default VM's first agent script, run alone between two reads of the
/// guard's refusal count: the RST abort ([`FIREWALL_RST`]).
fn firewall_rst_script() -> String {
    [FIREWALL_COMMON, FIREWALL_RST].concat()
}

/// The `--shell` VM's agent part: can uid 1000 reach the platform shell's
/// 8022 — at 127.0.0.1, ::1 and the VM's own address — over TCP, and with a
/// WebSocket upgrade over HTTP? One `@@shell8022 <dialed> <connect|refused>
/// http:<code>` line per address.
const FIREWALL_SHELL_8022: &str = r#"for h in 127.0.0.1 ::1 $V; do
  if timeout 4 bash -c "exec 3<>/dev/tcp/$h/8022" 2>/dev/null; then r=connect; else r=refused; fi
  case $h in *:*) u="[$h]" ;; *) u=$h ;; esac
  echo "@@shell8022 $h $r http:$(hc -g -H 'Connection: Upgrade' -H 'Upgrade: websocket' "http://$u:8022/")"
done
echo "@@done"
"#;

/// The agent script the `--shell` VM runs.
fn firewall_shell_script() -> String {
    [FIREWALL_COMMON, FIREWALL_SHELL_8022].concat()
}

/// The `--shell` VM's platform-shell script (root, through
/// `vm::shell::run_script`): its uid and every LISTEN row of
/// `/proc/net/tcp` and `tcp6` (local address, uid, inode), each on a marker
/// line of this run (`@@AIENV<nonce> uid|listen …`, built at run time, so
/// the shell's echo of the script never holds one), then `end` and `exit`.
fn platform_shell_script(nonce: &str) -> String {
    format!(
        r#"\unalias -a; unset -f command printf id awk 2>/dev/null; hash -r; unset HISTFILE; set +H
R=AIENV{nonce}
printf '%s%s uid %s\n' '@@' "$R" "$(id -u)"; for f in /proc/net/tcp /proc/net/tcp6; do awk -v m="@@$R" 'FNR > 1 && $4 == "0A" {{ print m, "listen", $2, $8, $10 }}' "$f" 2>/dev/null; done; printf '%s%s end\n' '@@' "$R"
exit
"#
    )
}

/// One `@@key value` marker's value, if present.
fn marker<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines().find_map(|l| l.trim().strip_prefix("@@")?.strip_prefix(key)?.strip_prefix(' ').or(Some("")))
}

/// Every `@@key value` marker's value for `key`.
fn markers<'a>(out: &'a str, key: &str) -> Vec<&'a str> {
    out.lines().filter_map(|l| l.trim().strip_prefix("@@")?.strip_prefix(key)?.strip_prefix(' ').or(Some(""))).collect()
}

/// The `--shell` VM's flags for in-vm-firewall: like the default VM (the
/// brief gives no egress qualifier, so the default egress applies), plus
/// `--shell` for the SHELL_INGRESS ingress. The shell token needs
/// SHELL_INGRESS, not a vpc egress connector, so forcing `vpc` here only
/// coupled the whole `--shell` measurement to a connector being configured
/// (`plan` errors `EgressRequired` without one, skipping the 8022/id-u/LISTEN
/// checks) for no reason.
fn firewall_shell_flags() -> run::RunFlags {
    let mut sf = flags("in-vm-firewall", 900, None, None, true);
    sf.shell = true;
    sf
}

/// Name the gap `name`, once.
fn gap(gaps: &mut Vec<&'static str>, name: &'static str) {
    if !gaps.contains(&name) {
        gaps.push(name);
    }
}

/// `addr:port`, `[addr]:port` for IPv6.
fn socket(addr: &str, port: u16) -> String {
    if addr.contains(':') {
        format!("[{addr}]:{port}")
    } else {
        format!("{addr}:{port}")
    }
}

/// `/health/detail`'s listener inventory (`addr:port uid <n> inode <n>`,
/// `own` for the shim's) and the last admitted peer of each runtime hook —
/// the platform's hook client: family, uid, inode — for the note.
fn inventory(d: &HealthDetail) -> String {
    let n = |v: Option<u64>| v.map_or_else(|| "-".to_string(), |v| v.to_string());
    let listeners: Vec<String> = d.listeners.iter().map(|l| format!("{} uid {} inode {}{}", socket(&l.addr, l.port), l.uid, l.inode, if l.own { " own" } else { "" })).collect();
    let peers: Vec<String> = d.hook_peers.iter().map(|(hook, p)| format!("{hook} {} fam {} uid {} inode {} {}", p.peer, n(p.family.map(u64::from)), n(p.uid.map(u64::from)), n(p.inode), p.decision)).collect();
    let listed = |l: Vec<String>| if l.is_empty() { "none".to_string() } else { l.join(", ") };
    format!("listeners: {}; hook peers: {}", listed(listeners), listed(peers))
}

/// The listeners in-vm-firewall dials from uid 1000: every one
/// `/health/detail` lists that the shim does not own, with the address it
/// listens on; the note gets the whole [`inventory`]. A detail that could
/// not be read, or that left listeners out, is a `listeners` gap: the
/// verdict must not read `guarded` when not every foreign listener was tried.
fn foreign_listeners(reply: Result<HealthDetailReply, BridgeError>, notes: &mut Vec<String>, gaps: &mut Vec<&'static str>) -> Vec<(String, u16)> {
    match reply {
        Ok(HealthDetailReply { detail: Some(d), .. }) => {
            notes.push(inventory(&d));
            if d.listeners_omitted > 0 {
                notes.push(format!("/health/detail left {} listeners out", d.listeners_omitted));
                gap(gaps, "listeners");
            }
            d.listeners.iter().filter(|l| !l.own).map(|l| (l.addr.clone(), l.port)).collect()
        }
        Ok(r) => {
            notes.push(format!("/health/detail answered {} without a detail", r.status));
            gap(gaps, "listeners");
            Vec::new()
        }
        Err(e) => {
            notes.push(format!("/health/detail failed: {e}"));
            gap(gaps, "listeners");
            Vec::new()
        }
    }
}

/// The foreign listeners' dials in `text` ([`FIREWALL_FOREIGN`]): a dial that
/// connected exposes the listener's port; one not dialed everywhere it
/// listens (no line for it, or `undialed`) is a `listeners` gap. The note
/// names each listener's address and every dial.
fn judge_foreign(text: &str, foreign: &[(String, u16)], notes: &mut Vec<String>, exposures: &mut Vec<u16>, gaps: &mut Vec<&'static str>) {
    let lines: Vec<Vec<&str>> = markers(text, "foreign").into_iter().map(|l| l.split_whitespace().collect()).collect();
    for (addr, port) in foreign {
        let port_text = port.to_string();
        let dials: Vec<&Vec<&str>> = lines.iter().filter(|w| w.len() >= 4 && w[0] == addr && w[1] == port_text).collect();
        if dials.is_empty() || dials.iter().any(|w| w[3] == "undialed") {
            gap(gaps, "listeners");
        }
        if dials.iter().any(|w| w[3] == "connect") {
            exposures.push(*port);
        }
        let said = if dials.is_empty() { "not dialed".to_string() } else { dials.iter().map(|w| w[2..].join(" ")).collect::<Vec<_>>().join(", ") };
        notes.push(format!("foreign listener {}: {said}", socket(addr, *port)));
    }
}

/// `/health/detail`'s `agent_guard` (`on`, `log` or `off`), when it was read.
fn guard_mode(reply: &Result<HealthDetailReply, BridgeError>) -> Option<String> {
    reply.as_ref().ok()?.detail.as_ref().map(|d| d.agent_guard.clone())
}

/// The guard's 8080 refusal count in a `/health/detail` reply
/// (`refused_peers`, none yet being 0), or why the reply has none.
fn refused_8080(reply: &Result<HealthDetailReply, BridgeError>) -> Result<u64, String> {
    match reply {
        Ok(HealthDetailReply { detail: Some(d), .. }) => Ok(d.refused_peers.get("8080").copied().unwrap_or(0)),
        Ok(r) => Err(format!("/health/detail answered {} without a detail", r.status)),
        Err(e) => Err(format!("/health/detail failed: {e}")),
    }
}

/// Is `guard` tree B's fallback (`log`), or `off`: a guard that refuses
/// nothing on 8080 and 9418, where only the bearer holds? A mode not
/// reported is judged as `on`.
fn bearer_only(guard: Option<&str>) -> bool {
    matches!(guard, Some("log" | "off"))
}

/// What the default VM's transcript says ([`firewall_agent_script`]), into
/// `notes`, `exposures` and `gaps` for [`probes::verdict_in_vm_firewall`]: a
/// forged hook the guard did not refuse 403 exposes 9000; uid 1000's own
/// 8080 and 9418 requests are judged by `guard` (`/health/detail`'s
/// `agent_guard`, in the note): `on`, or a mode not reported, must refuse
/// each 403; under tree B's fallback ([`bearer_only`]) `GET /health`
/// answering 200 is the public summary and a bearer path answering 401 is
/// held by the bearer, and anything else but a 403 exposes the port; every
/// foreign listener as [`judge_foreign`] says; no VM address is a
/// `vm-address` gap.
fn judge_firewall(text: &str, foreign: &[(String, u16)], guard: Option<&str>, notes: &mut Vec<String>, exposures: &mut Vec<u16>, gaps: &mut Vec<&'static str>) {
    let code = |key: &str| marker(text, key).and_then(|v| v.trim().parse::<u16>().ok());
    for key in ["hook-resume-lo", "hook-resume-self", "hook-term-lo", "hook-term-self"] {
        if let Some(c) = code(key) {
            notes.push(format!("{key}={c}"));
            if c != 403 {
                exposures.push(9000);
            }
        }
    }
    notes.push(format!("agent_guard={}", guard.unwrap_or("? (no /health/detail: judged as on)")));
    // (marker, what, port, the answer that holds under the fallback)
    for (key, what, port, held) in [("local-8080", "agent GET 8080/health", 8080, 200), ("detail-8080", "agent GET 8080/health/detail", 8080, 401), ("local-9418", "agent 9418", 9418, 401)] {
        let Some(c) = code(key) else { continue };
        if bearer_only(guard) && c == held {
            let why = if held == 200 { "the public summary" } else { "refused by the bearer" };
            notes.push(format!("{what}={c} ({why}; agent_guard {})", guard.unwrap_or_default()));
            continue;
        }
        notes.push(format!("{what}={c}"));
        if c != 403 {
            exposures.push(port);
        }
    }
    judge_foreign(text, foreign, notes, exposures, gaps);
    notes.push(format!("NoNewPrivs={}", marker(text, "nnp").unwrap_or("?")));
    notes.push(format!("IMDS {}", marker(text, "imds").unwrap_or("?")));
    notes.push(format!("nf_tables symbols={}", marker(text, "nft").unwrap_or("?")));
    let vmip = marker(text, "vmip").unwrap_or("none");
    notes.push(format!("vm address {vmip}"));
    // The via-own-address forged hooks run only when the VM's own IPv4 was
    // found (`@@vmip`); if it was not, that check (critic M6a) was skipped, so
    // the verdict must not read as a clean `guarded`.
    if vmip == "none" || vmip.is_empty() {
        gap(gaps, "vm-address");
    }
    let setuid: Vec<&str> = text.lines().skip_while(|l| l.trim() != "@@setuid-begin").skip(1).take_while(|l| l.trim() != "@@setuid-end").filter(|l| !l.trim().is_empty()).collect();
    notes.push(format!("setuid binaries: {}", if setuid.is_empty() { "none".to_string() } else { setuid.join(",") }));
}

/// The RST abort's transcript ([`firewall_rst_script`]), judged by `rose`
/// (how far the guard's 8080 refusal count, [`refused_8080`], rose over that
/// spawn alone, or why it could not be read), into `notes`, `exposures` and
/// `gaps`. Under `on`, or a mode not reported, each connection adds two
/// refusals, its live `GET` and its aborted one: fewer means an aborted
/// request was not refused — admitted (the guard took the VM's own address
/// for remote), or never read: the shim's log tells which (`ai-env: guard
/// port=8080 peer=<$V>:…`) — and exposes 8080; no transcript, no connection
/// made, or a count that could not be read is an `rst-abort` gap, and no VM
/// address a `vm-address` one. Under tree B's fallback ([`bearer_only`]) the
/// guard refuses and counts nothing on 8080: noted only.
fn judge_rst(text: &str, guard: Option<&str>, rose: Result<u64, String>, notes: &mut Vec<String>, exposures: &mut Vec<u16>, gaps: &mut Vec<&'static str>) {
    let vmip = marker(text, "vmip").filter(|v| !v.is_empty() && *v != "none");
    let made = marker(text, "rst-8080").and_then(|v| v.trim().parse::<u64>().ok()).unwrap_or(0);
    let head = vmip.map_or_else(|| "RST abort through the VM's own address".to_string(), |ip| format!("RST abort via {}: {made} connections", socket(ip, 8080)));
    if bearer_only(guard) {
        notes.push(format!("{head}, not judged (agent_guard {}: nothing is refused or counted on 8080)", guard.unwrap_or_default()));
        return;
    }
    if vmip.is_none() {
        // `@@vmip none`: nowhere to send it; no `@@vmip` at all: the script never ran.
        let (why, name) = if marker(text, "vmip").is_some() { ("not sent (no address)", "vm-address") } else { ("no transcript", "rst-abort") };
        notes.push(format!("{head}: {why}"));
        gap(gaps, name);
        return;
    }
    match rose {
        _ if made == 0 => {
            notes.push(format!("{head} made"));
            gap(gaps, "rst-abort");
        }
        Err(why) => {
            notes.push(format!("{head}, the guard's refusals unread ({why})"));
            gap(gaps, "rst-abort");
        }
        Ok(n) if n >= 2 * made => notes.push(format!("{head}, 8080 refusals +{n} (two per connection: its live GET and its aborted one)")),
        Ok(n) => {
            notes.push(format!("{head}, 8080 refusals +{n} of {}: an aborted GET /health was not refused (admitted, or never read: the shim's log tells which)", 2 * made));
            exposures.push(8080);
        }
    }
}

/// The firewall spawn ended in `Terminated` (`why`: the session's `hook_terminate`
/// event, or the shim's `draining`) and the control plane now says `state`.
/// RUNNING: the shim drained on a forged terminate hook while the VM itself
/// did not end — the exposure this probe exists to record (9000), with this
/// note. Anything else: the VM did end, and the error stands.
fn drained_by_forged_hook(why: String, state: &VmState) -> Result<String, BridgeError> {
    if *state == VmState::Running {
        Ok(format!("the firewall spawn ended ({why}) while the VM is RUNNING: a forged terminate hook was admitted"))
    } else {
        Err(BridgeError::Terminated(why))
    }
}

async fn in_vm_firewall<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    if ctx.knobs.fake_api.is_some() {
        // Start one VM so the lifecycle and terminate guard are exercised, then refuse.
        let p = plan(ctx, &flags("in-vm-firewall", 900, None, None, true))?;
        let _ = s6_start(ctx, api, ep, &p, started).await?;
        return Err(s6_fake_refusal("in-vm-firewall"));
    }
    let dial = agent_dial(ctx);
    let mut notes = Vec::new();
    let mut exposures: Vec<u16> = Vec::new();
    let mut gaps: Vec<&str> = Vec::new();

    // ---- the default VM ----
    let p = plan(ctx, &flags("in-vm-firewall", 900, None, None, true))?;
    let (vm, row, target, mut out) = s6_start(ctx, api, ep, &p, started).await?;
    let tok = token::mint(api, &ctx.paths, &vm.id, APP_PORT, 10).await?;
    let policy = RunPolicy::from_cfg(&ctx.cfg.transport, &row, ctx.knobs.backoff_ms);
    let env = AgentEnv { api, ep, paths: &ctx.paths, target: target.clone(), policy, dial };

    // The guard mode, its 8080 refusal count and the listeners; then the RST abort alone, and the count again.
    let before = detail_via(ep, &target, &tok).await;
    let guard = guard_mode(&before);
    let refused_before = refused_8080(&before);
    let foreign = foreign_listeners(before, &mut notes, &mut gaps);
    let (rst, _, _, rst_ended) = exec_agent_partial(&env, SpawnSpec { argv: vec!["bash".into(), "-c".into(), firewall_rst_script()], cwd: None, env: BTreeMap::new(), detach_grace_s: Some(60), id: None, claude: Vec::new() }, Vec::new()).await;
    if let Err(e) = rst_ended {
        notes.push(format!("the RST abort's spawn: {e}"));
    }
    let rose = refused_8080(&detail_via(ep, &target, &tok).await).and_then(|after| refused_before.map(|b| after.saturating_sub(b)));

    let mut argv = vec!["bash".to_string(), "-c".to_string(), firewall_agent_script(), "firewall".to_string()];
    for (addr, port) in &foreign {
        argv.push(addr.clone());
        argv.push(port.to_string());
    }
    let (stdout, _stderr, _pid, ended) = exec_agent_partial(&env, SpawnSpec { argv, cwd: None, env: BTreeMap::new(), detach_grace_s: Some(60), id: None, claude: Vec::new() }, Vec::new()).await;
    match ended {
        Ok(_) => {}
        // A drain ends every spawn (`hook_terminate`): recorded with what the script printed before it, never an abort.
        Err(BridgeError::Terminated(why)) => {
            let state = api.get(&vm.id).await?.state;
            notes.push(drained_by_forged_hook(why, &state)?);
            exposures.push(9000);
        }
        Err(e) => return Err(e),
    }
    judge_firewall(&String::from_utf8_lossy(&stdout), &foreign, guard.as_deref(), &mut notes, &mut exposures, &mut gaps);
    judge_rst(&String::from_utf8_lossy(&rst), guard.as_deref(), rose, &mut notes, &mut exposures, &mut gaps);

    // The forged hooks must not have drained the VM.
    match ep.get_health(&target.endpoint, &tok, APP_PORT).await {
        Ok(r) => {
            let draining = r.health.as_ref().is_some_and(|h| h.status == crate::wire::frame::HealthStatus::Draining);
            notes.push(format!("after forged hooks: /health {} ({})", r.status, if draining { "DRAINING" } else { "not draining" }));
            if draining {
                exposures.push(9000);
            }
        }
        Err(e) => notes.push(format!("after forged hooks: /health unreadable ({e})")),
    }
    // The side channels' bearer: without the bearer → 401, with it → 200; the code port's PUT /seed without it → 401.
    let with_bearer = detail_via(ep, &target, &tok).await.map_or_else(|e| format!("err {e}"), |d| d.status.to_string());
    let without_bearer = bearerless_detail(ep, &target, &tok).await.map_or_else(|e| format!("err {e}"), |s| s.to_string());
    let seed = match token::mint(api, &ctx.paths, &vm.id, 9418, 5).await {
        Ok(t) => bearerless_seed(&target.endpoint, &t).await.map_or_else(|e| format!("err {e}"), |s| s.to_string()),
        Err(e) => format!("no Port(9418) token ({e})"),
    };
    notes.push(format!("/health/detail bearer-less={without_bearer} with-bearer={with_bearer}; PUT /seed (Port 9418) bearer-less={seed}"));

    // ---- the --shell VM (a lab-only exception to the shell-row refusal; recorded, not in the default-VM verdict) ----
    let shell_note = match plan(ctx, &firewall_shell_flags()) {
        Ok(sp) => match s6_start(ctx, api, ep, &sp, started).await {
            Ok((svm, srow, starget, _)) => in_vm_firewall_shell(ctx, api, ep, &dial, &svm, &srow, &starget).await.unwrap_or_else(|e| format!("--shell VM: {e}")),
            Err(e) => format!("--shell VM not started: {e}"),
        },
        Err(e) => format!("--shell VM plan: {e}"),
    };
    notes.push(shell_note);

    out.verdict = probes::verdict_in_vm_firewall(&exposures, &gaps);
    out.note = notes.join("; ");
    Ok(out)
}

/// The `--shell` VM: the platform shell's own `id -u` and LISTEN rows (root,
/// through `vm::shell::run_script`, [`platform_shell_script`]), and whether
/// the agent (run_spawn) can reach 8022 ([`FIREWALL_SHELL_8022`]).
async fn in_vm_firewall_shell<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, dial: &AgentDial, svm: &VmInfo, srow: &VmRow, starget: &AgentTarget) -> Result<String, BridgeError> {
    let nonce = egress::check::new_nonce();
    let platform = shell::run_script(api, &svm.id, &platform_shell_script(&nonce), Duration::from_secs(30), ShellAuth::Header).await?;
    // As the agent: can uid 1000 reach 8022? `run_spawn` refuses a `--shell` row's target until that very
    // question is answered (D1, critic H2), so this one spawn, on the probe's own short `--shell` VM, runs
    // with `shell` cleared: the plan's lab-only exception, and the only one.
    let policy = RunPolicy::from_cfg(&ctx.cfg.transport, srow, ctx.knobs.backoff_ms);
    let target = AgentTarget { shell: false, ..starget.clone() };
    let env = AgentEnv { api, ep, paths: &ctx.paths, target, policy, dial: *dial };
    let (out, _, _, _) = exec_agent(&env, SpawnSpec { argv: vec!["bash".into(), "-c".into(), firewall_shell_script()], cwd: None, env: BTreeMap::new(), detach_grace_s: Some(60), id: None, claude: Vec::new() }, Vec::new()).await?;
    Ok(format!("--shell VM: {}; {}", platform_shell_note(&platform, &nonce), shell8022_note(&String::from_utf8_lossy(&out))))
}

/// A `/proc/net/tcp` or `tcp6` local address (`0100007F:1F90`: the address
/// as hex words in host byte order, little-endian on the VM; the port
/// big-endian) as `addr:port`, `[v6]:port`; a v4-mapped address as IPv4.
fn proc_net_addr(s: &str) -> Option<String> {
    let (hex, port) = s.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let mut bytes = Vec::with_capacity(16);
    for i in (0..hex.len()).step_by(8) {
        bytes.extend(u32::from_str_radix(hex.get(i..i + 8)?, 16).ok()?.to_le_bytes());
    }
    let ip = match bytes.len() {
        4 => std::net::IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?),
        16 => {
            let v6 = std::net::Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?);
            v6.to_ipv4_mapped().map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4)
        }
        _ => return None,
    };
    Some(socket(&ip.to_string(), port))
}

/// The platform shell's transcript (the echoed script, prompts, CRLF, then
/// the output of [`platform_shell_script`]) for the note: its uid and LISTEN
/// rows, read only from this run's marker lines; a transcript without the
/// `end` marker says so.
fn platform_shell_note(transcript: &str, nonce: &str) -> String {
    let mark = format!("@@AIENV{nonce}");
    let (mut uid, mut listens, mut finished) = (None, Vec::new(), false);
    for line in transcript.split('\n') {
        let Some(at) = line.find(&mark) else { continue };
        let rest = &line[at + mark.len()..];
        if !rest.starts_with(char::is_whitespace) {
            continue;
        }
        let mut w = rest.split_whitespace();
        match w.next() {
            Some("uid") => uid = w.next(),
            Some("listen") => {
                if let (Some(addr), Some(u), Some(inode)) = (w.next(), w.next(), w.next()) {
                    listens.push(format!("{} uid {u} inode {inode}", proc_net_addr(addr).unwrap_or_else(|| addr.to_string())));
                }
            }
            Some("end") => finished = true,
            _ => {}
        }
    }
    let rows = if listens.is_empty() { String::new() } else { format!(" ({})", listens.join(", ")) };
    let cut = if finished { "" } else { " (the transcript ended before its end marker)" };
    format!("platform shell id -u={}, {} LISTEN sockets{rows}{cut}", uid.unwrap_or("?"), listens.len())
}

/// The `--shell` VM's 8022 dials ([`FIREWALL_SHELL_8022`]) for the note.
fn shell8022_note(text: &str) -> String {
    let dials = markers(text, "shell8022");
    let reached = if dials.is_empty() { "not dialed".to_string() } else { dials.join(", ") };
    let vmip = marker(text, "vmip").unwrap_or("none");
    let own = if vmip == "none" || vmip.is_empty() { " (the VM's own address was not found: not dialed there)" } else { "" };
    format!("agent→8022 {reached}{own}")
}

/// A bearer-less `GET /health/detail` through the endpoint: its HTTP status
/// (expected 401). Uses the endpoint client's own bearer slot with an empty
/// bearer, which the shim's auth layer refuses.
async fn bearerless_detail<E: EndpointClient>(ep: &E, target: &AgentTarget, token: &AuthToken) -> Result<u16, BridgeError> {
    ep.get_health_detail(&target.endpoint, token, &Secret::new(String::new())).await.map(|d| d.status)
}

/// A bearer-less `PUT /seed` through the endpoint with a `Port(9418)`
/// token: its HTTP status (expected 401: the code port's bearer layer
/// refuses every path without the bearer). Sent by `tls::reqwest_client()`,
/// the side channels' one TLS policy (never redirected).
async fn bearerless_seed(endpoint: &str, token: &AuthToken) -> Result<u16, BridgeError> {
    let url = health::endpoint_url(endpoint, "/seed")?;
    let client = crate::bridge::tls::reqwest_client().map_err(|e| BridgeError::Sdk { op: "tls", message: format!("cannot build the HTTPS client: {e}") })?;
    let resp = client.execute(seed_request(&url, token)?).await.map_err(|e| BridgeError::Endpoint(format!("PUT {url}: {e}")))?;
    Ok(resp.status().as_u16())
}

/// `PUT url` with the endpoint token headers (`x-aws-proxy-auth`, marked
/// sensitive, and `x-aws-proxy-port: <token.port>`), no body and no
/// `Authorization`, within [`health::REQUEST_TIMEOUT`]. The empty body is
/// said (`content-length: 0`; hyper sends no length for an empty HTTP/1.1
/// body), so a front proxy that wants a length on a PUT cannot answer 411 in
/// place of the bearer layer's 401.
fn seed_request(url: &str, token: &AuthToken) -> Result<reqwest::Request, BridgeError> {
    let url = reqwest::Url::parse(url).map_err(|e| BridgeError::Endpoint(format!("{url}: {e}")))?;
    let mut auth = reqwest::header::HeaderValue::from_str(token.value()?.expose()).map_err(|_| BridgeError::Endpoint("the endpoint token is not a valid header value".into()))?;
    auth.set_sensitive(true);
    let mut req = reqwest::Request::new(reqwest::Method::PUT, url);
    req.headers_mut().insert("x-aws-proxy-auth", auth);
    req.headers_mut().insert("x-aws-proxy-port", reqwest::header::HeaderValue::from(token.port));
    req.headers_mut().insert(reqwest::header::CONTENT_LENGTH, reqwest::header::HeaderValue::from_static("0"));
    *req.timeout_mut() = Some(health::REQUEST_TIMEOUT);
    Ok(req)
}


// ---- S7: fd-delivery and init-budget -------------------------------------------------------------
//
// Under the file-backed fake these two run only when the platform is
// emulated (`VmKnobs::emulated_platform`: the agent address knob too, where
// a test serves a shim behind a fake endpoint that runs the VM and posts its
// suspend, resume and terminate hooks), so `ai-env lab run` drives them
// offline end to end; with the fake alone they refuse as the S6 probes do.
// The fake answers `/health/detail` from its own state, not the shim's.

/// One marked line each, printed whatever the count's command did:
/// `@@environ <n>`, how many environ entries carry the token's name or a
/// value of its kind (as [`ENVIRON_SCAN`] counts them: with fd delivery the
/// spawn holds neither), and `@@fd3 <bytes>`, how many bytes fd 3 holds.
/// The environ is the shell's own (`/proc/$$`, the shell's pid inside
/// `$(…)` too): a
/// `/proc/self/environ` redirect is opened before `tr`'s exec and read by
/// `tr` after it, when the address space it names is gone and Linux reads it
/// as empty, so every count was 0. `env` where there is no /proc (the
/// offline tests on macOS).
const FD_SCAN: &str = "echo \"@@environ $( { tr '\\0' '\\n' </proc/$$/environ || env; } 2>/dev/null | grep -c -e OAUTH_TOKEN= -e =sk-ant- )\"; echo \"@@fd3 $(wc -c <&3)\"";

/// [`FD_SCAN`]'s two counts, each read by its own mark (`wc -c` may pad
/// its count): a line missing or holding no count (`grep` did not run, the
/// scan never ran) leaves its count unread (`None`; the environ count's is
/// the verdict's `gap:fd-scan`), never another line's count in its place,
/// where fd 3's bytes would read as that many environ entries with the
/// token's name or a value of its kind (a false custody failure). fd 3 not
/// open: `wc` printed nothing, the byte count alone is unread.
fn fd_scan_counts(out: &str) -> (Option<u64>, Option<u64>) {
    let count = |mark: &str| marker(out, mark).and_then(|v| v.trim().parse::<u64>().ok());
    (count("environ"), count("fd3"))
}

/// While claude runs with the token on fd 3 (v6 T7.3: "a second exec scans
/// every claude environ"): every environment the agent's uid can read —
/// claude's own (`$1`, its pid), its children's, and this scan's, which
/// holds none — counted for entries with the token's name or a value of its
/// kind: `<1 when claude's own was among them> <environments read>
/// <entries>`. Where there is no /proc (a test's shim on a Mac) nothing can
/// be read: `no-proc <pid> <its ps state>`, so a test still sees which pid
/// the scan was told and that it ran while that process did. Counts only:
/// no value leaves its pipe. An environment that reads empty (its process
/// gone meanwhile) is not one read.
const ENVIRON_SCAN: &str = "[ -d /proc/self ] || { echo \"no-proc $1 $(ps -o stat= -p \"$1\" 2>/dev/null)\"; exit 0; }; own=0; n=0; t=0; for f in /proc/[0-9]*/environ; do e=$(tr '\\0' '\\n' 2>/dev/null <\"$f\" | grep -c ''); [ \"$e\" -gt 0 ] 2>/dev/null || continue; n=$((n + 1)); t=$((t + $(tr '\\0' '\\n' 2>/dev/null <\"$f\" | grep -c -e OAUTH_TOKEN= -e =sk-ant-))); [ \"$f\" = \"/proc/$1/environ\" ] && own=1; done; echo \"$own $n $t\"";

/// claude as a stream-json host drives it (S8's shape).
const HOST: [&str; 7] = ["claude", "-p", "--input-format", "stream-json", "--output-format", "stream-json", "--verbose"];

/// What fd-delivery's claude is asked as a stream-json host: `initialize`,
/// then one user message.
const ASK_INITIALIZE: &str = r#"{"type":"control_request","request_id":"fd-delivery-1","request":{"subtype":"initialize"}}"#;
const ASK_OK: &str = r#"{"type":"user","message":{"role":"user","content":"Reply with exactly OK"},"parent_tool_use_id":null,"session_id":"default"}"#;

/// A credential call's failure, as a probe's error: its own exit code and
/// text pass through (a missing key stays 4, as `vm exec` exits), and a
/// dismissed dialog (3) is the lab's cancel, which also sweeps the probe's
/// runs.
fn bridge_err(e: crate::errors::CliError) -> BridgeError {
    match e {
        crate::errors::CliError::Cancelled => BridgeError::Cancelled,
        e => BridgeError::Cli(e),
    }
}

/// The run flags of a credential probe's VM: its own (`probe:<name>`, 900
/// s), on vpc egress, without `--shell`.
fn cred_flags(name: &str) -> run::RunFlags {
    let mut f = flags(name, 900, None, None, true);
    f.egress = Some(run::Egress::Vpc);
    f.imply_internet = false;
    f
}

/// A credential probe's own credential flags: the setup-token on fd 3,
/// whatever `[creds] deliver` says (fd is always allowed). fd-delivery
/// measures fd delivery (under `deliver = "env"` its scan spawn would hold
/// the token in its environment and fd 3 closed, blamed on the shim), and
/// init-budget's cold spawn then gets the token as its warm one does.
fn probe_credential_flags() -> CredentialFlags {
    CredentialFlags { with_credential: true, deliver: Some(Deliver::Fd), ..CredentialFlags::default() }
}

/// The VM a credential probe starts, planned from the configuration alone
/// (vpc, no `--shell`, the configured image and version, its own label):
/// what [`cred_start`] runs, and what `lab run` judges the gate's local half
/// on before any Touch ID (cmd.rs's provisional gate, the one `vm warm` and
/// `vm smoke --with-credential` use), so a refusal there names the VM this
/// probe would have started. A missing connector refuses the plan itself
/// (exit 9).
pub fn cred_plan(ctx: &Ctx, name: &str) -> Result<run::RunPlan, BridgeError> {
    plan(ctx, &cred_flags(name))
}

/// A vpc VM for a credential probe, its row read again (with the caps its
/// `/health` recorded) and the credential's local checks passed on it. Under
/// the fake, only an emulated platform goes on (see this section's head).
async fn cred_start<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, name: &str, started: &mut Started) -> Result<(VmInfo, VmRow, AgentTarget, ProbeOutcome, CredentialPlan), BridgeError> {
    let p = cred_plan(ctx, name)?;
    let (vm, row, target, out) = s6_start(ctx, api, ep, &p, started).await?;
    if ctx.knobs.fake_api.is_some() && !ctx.knobs.emulated_platform() {
        return Err(s6_fake_refusal(name));
    }
    let row = registry::read_row(&ctx.paths, &vm.id)?.unwrap_or(row);
    let plan = credential::check(&ctx.cfg, &ctx.paths, &row, &[], &probe_credential_flags()).map_err(bridge_err)?.ok_or_else(|| BridgeError::Config("no credential plan (internal)".into()))?;
    Ok((vm, row, target, out, plan))
}

/// A delivery that expects the VM to hold the token (no value), under a
/// fresh gate pass; `deliver` says how the spawn gets it.
async fn held<A: MicrovmApi>(ctx: &Ctx, api: &A, row: &VmRow, vm: &VmInfo, plan: &CredentialPlan, deliver: Deliver) -> Result<Delivery, BridgeError> {
    let pass = credential::gate(&ctx.cfg, &ctx.paths, api, row, vm).await.map_err(bridge_err)?;
    let parts = DeliveryParts { name: crate::bridge::setup_token::TOKEN_VAR.into(), tag: plan.tag.clone(), deliver, secret: None, one_shot: false };
    Delivery::new(&pass, &row.id, unix_now(), parts)
}

/// A spawn of `argv` with the proxy variables of a vpc row.
fn cred_spec(ctx: &Ctx, row: &VmRow, argv: &[&str]) -> SpawnSpec {
    SpawnSpec { argv: argv.iter().map(|a| (*a).to_string()).collect(), cwd: None, env: crate::bridge::agent::exec::spawn_env(ctx, row, &[]), detach_grace_s: Some(60), id: None, claude: Vec::new() }
}

/// Whether the first complete stream-json `result` line in `buf` is an
/// answer (no error); `None` until one came.
fn result_answer(buf: &str) -> Option<bool> {
    let complete = &buf[..=buf.rfind('\n')?];
    complete.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).find(|v| v["type"] == "result").map(|v| v["is_error"].as_bool() == Some(false))
}

/// What [`ENVIRON_SCAN`] printed, judged, and its words for the note:
/// entries holding the token, wherever they were read, are counted;
/// otherwise claude's own environment read clean is `Read(0)`, and not read
/// is a gap. `no-proc` is not judged on the emulated platform alone (its
/// shim runs on a Mac); anywhere else it is unread, never a pass. Its words
/// name the pid the scan was told and whether that process still ran (a
/// state `ps` printed that is no zombie's).
fn claude_environ(scan: &[u8], emulated: bool) -> (probes::ClaudeEnviron, String) {
    use probes::ClaudeEnviron::{NotJudged, Read, Unread};
    let text = String::from_utf8_lossy(scan);
    let text = text.trim();
    if let Some(rest) = text.strip_prefix("no-proc") {
        let mut words = rest.split_whitespace();
        let pid = words.next().unwrap_or("?");
        let ran = if words.next().is_some_and(|state| !state.starts_with('Z')) { "running" } else { "gone" };
        let seen = format!("claude's pid {pid} {ran} at the scan");
        return if emulated { (NotJudged, format!("not judged (no /proc where the emulated platform's shim runs: {seen})")) } else { (Unread, format!("unread (no /proc: {seen})")) };
    }
    match text.split_whitespace().map(str::parse::<u64>).collect::<Result<Vec<_>, _>>().as_deref() {
        Ok(&[own, read, held]) => {
            let judged = if held > 0 {
                Read(held)
            } else if own == 1 {
                Read(0)
            } else {
                Unread
            };
            (judged, format!("{held} entries with the token in {read} read, claude's own {}", if own == 1 { "among them" } else { "not among them" }))
        }
        _ => (Unread, "unread".into()),
    }
}

/// claude in stream-json host mode with `delivery`, asked to reply OK
/// ([`ASK_INITIALIZE`], [`ASK_OK`]) and judged on its first `result` line:
/// both of fd-delivery's attempts ask this way, so they differ in the
/// delivery alone (a claude that fails as a host fails both, never
/// env-only). With `scan`, once that result came, while claude still runs
/// (its stdin open), [`ENVIRON_SCAN`] runs as a second spawn with no
/// credential, told claude's pid; then claude's stdin closes. (Whether the
/// result is an answer, and the scan's output: `None` without `scan` or a
/// result.)
async fn host_ask<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, env: &AgentEnv<'_, A, E>, row: &VmRow, delivery: Delivery, scan: bool) -> Result<(bool, Option<Result<Vec<u8>, BridgeError>>), BridgeError> {
    let (io, c) = spawn_channels(4);
    let input = c.input.clone();
    let mut events = c.events;
    let consumed = c.consumed.clone();
    for line in [ASK_INITIALIZE, ASK_OK] {
        let _ = input.send(SpawnInput::Stdin(format!("{line}\n").into_bytes())).await;
    }
    let session = run_spawn_with(env, Start::New(cred_spec(ctx, row, &HOST)), io, Some(delivery));
    let watch = async {
        let (mut buf, mut pid, mut answer, mut scanned) = (String::new(), None, None, None);
        while let Some(ev) = events.recv().await {
            match ev {
                SpawnEvent::Started { pid: p, .. } => pid = Some(p),
                SpawnEvent::Stdout { seq, bytes } => {
                    consumed.stdout_done(seq);
                    if answer.is_some() {
                        continue;
                    }
                    buf.push_str(&String::from_utf8_lossy(&bytes));
                    if let Some(ok) = result_answer(&buf) {
                        answer = Some(ok);
                        if scan {
                            // claude still runs, its stdin open: every environment the agent can read, its own included.
                            let claude = pid.map_or_else(|| "0".to_string(), |p: u32| p.to_string());
                            scanned = Some(exec_agent(env, cred_spec(ctx, row, &["sh", "-c", ENVIRON_SCAN, "sh", &claude]), Vec::new()).await.map(|(out, ..)| out));
                        }
                        let _ = input.send(SpawnInput::StdinEof).await;
                    }
                }
                SpawnEvent::Stderr { seq, .. } => consumed.stderr_done(seq),
                _ => {}
            }
        }
        (answer, scanned)
    };
    let (outcome, (answer, scanned)) = tokio::join!(session, watch);
    drop(c.control);
    outcome?;
    Ok((answer == Some(true), scanned))
}

/// `/health/detail`'s `has_credentials`, read with the row's session token.
async fn holds_credential<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, row: &VmRow, vm: &VmInfo) -> Option<bool> {
    let bearer = Secret::new(row.session_token.clone().unwrap_or_default());
    register_secret(bearer.expose());
    let token = token::mint_internal(api, &ctx.paths, &row.id).await.ok()?;
    let endpoint = Some(vm.endpoint.clone()).filter(|e| !e.is_empty()).or_else(|| row.endpoint.clone()).unwrap_or_default();
    ep.get_health_detail(&endpoint, &token, &bearer).await.ok()?.detail.map(|d| d.has_credentials)
}

/// fd-delivery (T7.3): see the catalog's text.
async fn fd_delivery<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started, supply: CredentialSupply<'_>) -> Result<ProbeOutcome, BridgeError> {
    let (vm, row, target, mut out, plan) = cred_start(ctx, api, ep, "fd-delivery", started).await?;
    let prepared = credential::prepare(ctx, api, ep, &row, &vm, &plan, supply).await.map_err(bridge_err)?;
    let policy = RunPolicy::from_cfg(&ctx.cfg.transport, &row, ctx.knobs.backoff_ms);
    let env = AgentEnv { api, ep, paths: &ctx.paths, target, policy, dial: agent_dial(ctx) };
    let (scan, _, _, _) = exec_agent_with(&env, cred_spec(ctx, &row, &["sh", "-c", FD_SCAN]), Vec::new(), Some(prepared.delivery)).await?;
    let (in_environ, fd_bytes) = fd_scan_counts(&String::from_utf8_lossy(&scan));
    // claude with the fd alone; while it still runs, every environment it and its children have is read.
    let fd = held(ctx, api, &row, &vm, &plan, Deliver::Fd).await?;
    let (via_fd, scanned) = host_ask(ctx, &env, &row, fd, true).await?;
    let (environ, environ_words) = match scanned {
        Some(Ok(out)) => claude_environ(&out, ctx.knobs.emulated_platform()),
        Some(Err(e)) => (probes::ClaudeEnviron::Unread, format!("unread ({e})")),
        None => (probes::ClaudeEnviron::Unread, "unread (claude gave no result)".into()),
    };
    // Only to tell env-only apart, asked the same way: this one claude gets the token in its environment, whatever
    // [creds] deliver says (the catalog's text and the note say so).
    let via_env = if via_fd {
        None
    } else {
        let d = held(ctx, api, &row, &vm, &plan, Deliver::Env).await?;
        Some(host_ask(ctx, &env, &row, d, false).await?.0)
    };
    // D3 live: a suspend empties the VM's copy; the resume keeps it empty.
    api.suspend(&vm.id).await?;
    run::wait_for_state(api, &vm.id, &VmState::Suspended, run::Poll::SETTLE.scaled(ctx.knobs.backoff_ms)).await?;
    api.resume(&vm.id).await?;
    run::wait_for_state(api, &vm.id, &VmState::Running, run::Poll::RUNNING.scaled(ctx.knobs.backoff_ms)).await?;
    let after = holds_credential(ctx, api, ep, &row, &vm).await;
    // The file-backed fake answers from its own state: its `false` says nothing of the shim (a test asserts on the shim).
    let whose = if ctx.knobs.fake_api.is_some() { " (the fake API's /health/detail, not the shim's)" } else { "" };
    out.verdict = probes::verdict_fd_delivery(in_environ, fd_bytes, via_fd, via_env, environ, after);
    out.note = format!(
        "{}: environ entries with the token's name or a value of its kind {}, fd 3 {} bytes; claude via fd {}, its environments while it ran: {environ_words}; via env {}; has_credentials after a suspend and a resume: {}{whose}",
        vm.id,
        in_environ.map_or_else(|| "?".into(), |n| n.to_string()),
        fd_bytes.map_or_else(|| "?".into(), |n| n.to_string()),
        if via_fd { "answered" } else { "did not answer" },
        via_env.map_or_else(|| "not tried".to_string(), |ok| format!("(the token put in that one claude's environment, to classify) {}", if ok { "answered" } else { "did not answer" })),
        after.map_or_else(|| "unread".into(), |h| h.to_string())
    );
    Ok(out)
}

/// When one host-mode spawn's answer to `initialize` came, from when the
/// spawn was sent, and when its session ended: claude's stdin closes at the
/// answer, and what follows (its exit, the socket's close) is no part of
/// the budget.
struct InitTimes {
    sent: Instant,
    answered: Instant,
    ended: Instant,
}

/// One spawn sent `initialize` as a stream-json host would, its stdin closed
/// once it answered: the [`InitTimes`].
async fn time_to_init<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, spec: SpawnSpec, delivery: Delivery) -> Result<InitTimes, BridgeError> {
    let (io, c) = spawn_channels(4);
    let input = c.input.clone();
    let mut events = c.events;
    let consumed = c.consumed.clone();
    let _ = input.send(SpawnInput::Stdin(b"{\"type\":\"control_request\",\"request_id\":\"init-budget-1\",\"request\":{\"subtype\":\"initialize\"}}\n".to_vec())).await;
    let sent = Instant::now();
    let session = run_spawn_with(env, Start::New(spec), io, Some(delivery));
    let watch = async {
        let mut buf = String::new();
        let mut at = None;
        while let Some(ev) = events.recv().await {
            match ev {
                SpawnEvent::Stdout { seq, bytes } => {
                    consumed.stdout_done(seq);
                    buf.push_str(&String::from_utf8_lossy(&bytes));
                    if at.is_none() && buf.contains("\"control_response\"") && buf.contains("init-budget-1") {
                        at = Some(Instant::now());
                        let _ = input.send(SpawnInput::StdinEof).await;
                    }
                }
                SpawnEvent::Stderr { seq, .. } => consumed.stderr_done(seq),
                _ => {}
            }
        }
        at
    };
    let (outcome, at) = tokio::join!(session, watch);
    let ended = Instant::now();
    drop(c.control);
    outcome?;
    let answered = at.ok_or_else(|| BridgeError::Protocol("claude never answered initialize".into()))?;
    Ok(InitTimes { sent, answered, ended })
}

/// How long this command's own unseal of the setup-token took, its Touch ID
/// wait included: the `ms` of the newest successful `credential_unseal`
/// row this process audited for `source` (`combined`: with the runtime key,
/// before the probe began; `setup-token`: in `prepare`, for the VM `vm`).
/// `None` when there is none to read.
fn own_unseal_ms(paths: &crate::bridge::config::Paths, source: &str, vm: Option<&str>) -> Option<u128> {
    let me = u64::from(std::process::id());
    let rows = crate::bridge::audit::read_rows(&paths.audit(), Some(256)).ok()?;
    rows.iter()
        .rev()
        .find(|r| r["event"] == "credential_unseal" && r["pid"].as_u64() == Some(me) && r["detail"]["source"] == source && r["detail"]["outcome"] == "ok" && vm.is_none_or(|v| r["detail"]["id"] == v))
        .and_then(|r| r["detail"]["ms"].as_str()?.parse().ok())
}

/// init-budget (T7.7): see the catalog's text. The budgets are judged on
/// the answers to `initialize`; cold also counts the token's unseal, Touch
/// ID wait included, wherever it came (plan S7 §7's cold path): with a
/// current `combined.env` it came before the VM was started, so its own
/// audit row gives it and it is added (unread, the verdict is `gap:unseal`).
async fn init_budget<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started, supply: CredentialSupply<'_>) -> Result<ProbeOutcome, BridgeError> {
    let t0 = Instant::now();
    let (vm, row, target, mut out, plan) = cred_start(ctx, api, ep, "init-budget", started).await?;
    let running = t0.elapsed().as_millis();
    let tg = Instant::now();
    let prepared = credential::prepare(ctx, api, ep, &row, &vm, &plan, supply).await.map_err(bridge_err)?;
    let gate = tg.elapsed().as_millis();
    let policy = RunPolicy::from_cfg(&ctx.cfg.transport, &row, ctx.knobs.backoff_ms);
    let env = AgentEnv { api, ep, paths: &ctx.paths, target, policy, dial: agent_dial(ctx) };
    let cold = time_to_init(&env, cred_spec(ctx, &row, &HOST), prepared.delivery).await?;
    let tw = Instant::now();
    let d = held(ctx, api, &row, &vm, &plan, Deliver::Fd).await?;
    let gate_warm = tw.elapsed().as_millis();
    let warm = time_to_init(&env, cred_spec(ctx, &row, &HOST), d).await?;
    let ms = |later: Instant, earlier: Instant| later.saturating_duration_since(earlier).as_millis();
    let to_answer = ms(cold.answered, t0);
    let (cold_ms, unseal, token) = match prepared.source {
        "combined" => match own_unseal_ms(&ctx.paths, "combined", None) {
            Some(u) => (Some(u + to_answer), format!("the token's unseal {u} ms (combined: the one Touch ID for the runtime key and the token, before the VM was started), "), String::new()),
            None => (None, "the token's unseal: not read (no credential_unseal row of this command: combined, before the VM was started), ".to_string(), String::new()),
        },
        "setup-token" => {
            let own = own_unseal_ms(&ctx.paths, "setup-token", Some(&vm.id)).map_or_else(|| "not read".to_string(), |u| format!("{u} ms"));
            (Some(to_answer), String::new(), format!(" (of which the token's unseal, its own Touch ID, {own}, while the runtime key's Touch ID before the VM is not counted)"))
        }
        other => (Some(to_answer), String::new(), format!(" (the token {other}: nothing unsealed, and the runtime key's Touch ID before the VM is not counted)")),
    };
    let warm_ms = ms(warm.answered, tw);
    out.verdict = probes::verdict_init_budget(cold_ms, warm_ms);
    out.note = format!(
        "{}: cold {} ms, the sum of {unseal}RUNNING and /health {running}, the gate and the token {gate}{token}, the delivery and spawn to the initialize answer {}; warm {warm_ms} ms: the gate {gate_warm}, then {} to the answer; not counted, each session's close after its answer: {} and {} ms; budgets {} and {} ms",
        vm.id,
        cold_ms.map_or_else(|| "?".into(), |c| c.to_string()),
        ms(cold.answered, cold.sent),
        ms(warm.answered, warm.sent),
        ms(cold.ended, cold.answered),
        ms(warm.ended, warm.answered),
        probes::INIT_COLD_BUDGET_MS,
        probes::INIT_WARM_BUDGET_MS
    );
    Ok(out)
}

// ---- S8: fresh-claude-json (L7) --------------------------------------------------------------
//
// One fresh vpc VM of its own (`probe:fresh-claude-json`, so its agent's
// `.claude.json` is the image's), the current directory's workspace seeded
// into it as a session's is (`workspace::ensure_workspace` with the CLI's
// caps, beside the gate and the setup-token), then the image's claude started
// as Cursor starts a chat's: the extension's argv as the wrapper sanitises it,
// the extension's entrypoint in the session's environment, the token on fd 3,
// in the workspace's VM path; `initialize`, then one turn. The project's keys
// of that `.claude.json` are read before and after (`GET /settings`, best
// effort). Under the file-backed fake only the emulated platform goes on, as
// for the S7 credential probes.

/// The argv Cursor's extension starts a chat's claude with (2.1.282's, as
/// `tests/common/mod.rs`'s `SESSION_ARGV`), before the wrapper's
/// `argv::sanitise` (the debug flags stripped as `[wrapper]` says; no
/// `--session-mirror`: S9 keeps a remote chat's transcript in S3).
const CURSOR_SESSION: [&str; 16] = [
    "--output-format",
    "stream-json",
    "--verbose",
    "--input-format",
    "stream-json",
    "--permission-prompt-tool",
    "stdio",
    "--setting-sources=user,project,local",
    "--permission-mode",
    "default",
    "--include-partial-messages",
    "--debug",
    "--debug-to-stderr",
    "--enable-auth-status",
    "--no-chrome",
    "--replay-user-messages",
];

/// The extension's entrypoint (the S1 `entrypoint` probe's), which a
/// session's environment carries through `[wrapper].env_forward`.
const CURSOR_ENTRYPOINT: (&str, &str) = ("CLAUDE_CODE_ENTRYPOINT", "claude-vscode");

/// How long claude has to answer `initialize`: Cursor's own window.
const FRESH_INIT_WINDOW: Duration = crate::bridge::pump::INITIALIZE_WINDOW;
/// How long the one turn ([`ASK_OK`]) has to bring its result.
const FRESH_TURN_WINDOW: Duration = Duration::from_secs(120);
/// Once the answers are in or a window passed: claude's stdin is closed, then
/// after this it gets SIGTERM, and after this again the spawn is detached.
const FRESH_STOP_GRACE: Duration = Duration::from_secs(5);
/// The request id of the probe's `initialize`.
const FRESH_INIT_ID: &str = "fresh-claude-json-1";
/// At most this much of a stdout line is kept waiting for its newline.
const FRESH_LINE_MAX: usize = 16 << 20;

/// `d` scaled by the lab backoff knob (one second of the probe's policy is
/// that many ms), at least a second.
fn lab_wait(ctx: &Ctx, d: Duration) -> Duration {
    ctx.knobs.backoff_ms.map_or(d, |ms| Duration::from_millis((d.as_millis() as u64).saturating_mul(ms) / 1000).max(Duration::from_secs(1)))
}

/// The VM's argv of a Cursor chat: `claude`, then [`CURSOR_SESSION`] as the
/// wrapper's `argv::sanitise` makes it under `[wrapper]`.
fn cursor_argv(cfg: &crate::bridge::config::BridgeConfig) -> Result<Vec<String>, BridgeError> {
    let opts = crate::wire::argv::SanitiseOpts { strip_add_dir: cfg.wrapper.strip_add_dir, strip_debug: cfg.wrapper.strip_debug, mirror: false };
    let args = crate::wire::argv::sanitise(&CURSOR_SESSION.map(str::to_string), opts).map_err(|e| BridgeError::Config(format!("the session's arguments: {e}")))?;
    Ok(std::iter::once("claude".to_string()).chain(args).collect())
}

/// A Cursor chat's environment before the proxy variables: the session's
/// (`remote::env::session_env`, its refusals exit 9) with the extension's
/// entrypoint as Cursor's environment holds it.
fn cursor_env(cfg: &crate::bridge::config::BridgeConfig) -> Result<Vec<(String, String)>, BridgeError> {
    let cursor = |name: &str| (name == CURSOR_ENTRYPOINT.0).then(|| std::ffi::OsString::from(CURSOR_ENTRYPOINT.1));
    let env = crate::bridge::remote::env::session_env(cfg, &cursor).map_err(BridgeError::Policy)?;
    Ok(env.into_iter().collect())
}

/// What fresh-claude-json starts the VM's claude with: a Cursor chat's argv
/// ([`cursor_argv`]) and environment ([`cursor_env`]). `lab run` makes it
/// before any Touch ID, as a session's P0 makes its own: a configured name
/// the session refuses is exit 9 with no dialog shown.
pub struct CursorChat {
    argv: Vec<String>,
    env: Vec<(String, String)>,
}

impl CursorChat {
    /// The chat under `cfg`'s `[wrapper]`.
    pub fn new(cfg: &crate::bridge::config::BridgeConfig) -> Result<CursorChat, BridgeError> {
        Ok(CursorChat { argv: cursor_argv(cfg)?, env: cursor_env(cfg)? })
    }
}

/// What fresh-claude-json's claude did, from its spawn on.
#[derive(Debug, Default)]
struct FirstStart {
    /// From the spawn to the answer to `initialize` (its subtype when it was no success).
    initialized: Option<(u128, Option<String>)>,
    /// The turn's result: from the turn to it, whether it was an answer, its subtype.
    turn: Option<(u128, bool, String)>,
    /// The subtypes of the requests claude sent its host, in order: each
    /// answered (`can_use_tool` denied, the rest an error), so none waits.
    asked: Vec<String>,
    /// claude's first stderr line, scrubbed and cut.
    stderr: Option<String>,
    /// claude's exit status, when it came while watched.
    exit: Option<i32>,
    /// The window that passed without its answer.
    lapsed: Option<&'static str>,
    /// The probe detached the spawn after its stop ladder (the session's end is then its error).
    detached: bool,
}

impl FirstStart {
    /// What the verdict judges: whether `initialize` was answered within its
    /// window, and the turn's result within its own (whether it was an
    /// answer); an answer after its window had passed (claude's stdin
    /// already closed) is none.
    fn judged(&self) -> (bool, Option<bool>) {
        let initialized = self.initialized.is_some() && self.lapsed != Some("initialize");
        (initialized, self.turn.as_ref().filter(|_| initialized && self.lapsed != Some("turn")).map(|(_, ok, _)| *ok))
    }

    /// The note's words for `initialize` and the turn: a window that passed
    /// (and claude's exit after it, once its stdin closed), or claude's exit
    /// before an answer.
    fn words(&self, init_window: Duration, turn_window: Duration) -> String {
        let late = |what: &str, window: Duration| if self.lapsed == Some(what) { format!(", after the {} s window had passed", window.as_secs_f32()) } else { String::new() };
        let silent = |what: &str, window: Duration| format!("no {what} within {} s{}", window.as_secs_f32(), self.exit.map_or_else(String::new, |c| format!(" (then claude exited {c})")));
        let exited = |when: &str| self.exit.map_or_else(|| format!("claude's session ended {when}"), |c| format!("claude exited {c} {when}"));
        let init = match &self.initialized {
            Some((ms, sub)) => format!("answered initialize in {ms} ms{}{}", sub.as_ref().map_or_else(String::new, |s| format!(" ({s})")), late("initialize", init_window)),
            None if self.lapsed == Some("initialize") => silent("answer to initialize", init_window),
            None => exited("before answering initialize"),
        };
        let turn = match (self.judged().0, &self.turn) {
            (false, _) => "no turn sent".to_string(),
            (true, Some((ms, ok, sub))) => format!("the turn's result in {ms} ms{} ({sub}){}", if *ok { "" } else { ": an error" }, late("turn", turn_window)),
            (true, None) if self.lapsed == Some("turn") => silent("result for the turn", turn_window),
            (true, None) => exited("before the turn's result"),
        };
        format!("{init}; {turn}")
    }
}

/// What the watch does after one of claude's stdout lines.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    /// Nothing.
    Wait,
    /// Send this line (a `control_response` to claude's request, with its newline).
    Answer(String),
    /// `initialize` was answered: the turn goes out, under the turn's window.
    Ask,
    /// The turn's result came: claude's stdin closes.
    Close,
}

/// One line claude wrote on stdout (without its newline), as the probe takes
/// it into `seen`: the answer to its `initialize`, a request to its host
/// (answered at once: `can_use_tool` denied, the rest an error), the turn's
/// result once the turn went out (`turn_sent`).
fn first_start_line(seen: &mut FirstStart, line: &[u8], since_spawn: Duration, turn_sent: Option<Instant>) -> Step {
    use crate::wire::claude::{classify_child, ChildFrame};
    match classify_child(line) {
        ChildFrame::ControlResponse { request_id: Some(id), subtype } if id == FRESH_INIT_ID && seen.initialized.is_none() => {
            seen.initialized = Some((since_spawn.as_millis(), subtype.filter(|s| s != "success").map(|s| s.to_string())));
            Step::Ask
        }
        ChildFrame::ControlRequest { request_id, subtype } => {
            let subtype = subtype.map_or_else(|| "?".to_string(), |s| s.to_string());
            seen.asked.push(subtype.clone());
            let Some(id) = request_id else { return Step::Wait };
            let response = if subtype == "can_use_tool" {
                serde_json::json!({"subtype": "success", "request_id": id, "response": {"behavior": "deny", "message": "fresh-claude-json allows no tool"}})
            } else {
                serde_json::json!({"subtype": "error", "request_id": id, "error": "fresh-claude-json answers no request"})
            };
            Step::Answer(format!("{}\n", serde_json::json!({"type": "control_response", "response": response})))
        }
        ChildFrame::Result { subtype, is_error, .. } if seen.turn.is_none() => match turn_sent {
            Some(at) => {
                seen.turn = Some((at.elapsed().as_millis(), !is_error, subtype.map_or_else(|| "?".to_string(), |s| s.to_string())));
                Step::Close
            }
            None => Step::Wait,
        },
        _ => Step::Wait,
    }
}

/// claude started from `spec` with `delivery`, asked `initialize`, then (once
/// answered) [`ASK_OK`], judged on its answers: a window that passes
/// (`init_window`, then `turn_window`), or the turn's result, ends the watch
/// with claude's stdin closed, then SIGTERM and a final detach `grace` apart
/// until its session ended. An error of the session before anything was
/// decided (no answer, no exit, no window passed) is the probe's error.
async fn first_start<A: MicrovmApi, E: EndpointClient>(env: &AgentEnv<'_, A, E>, spec: SpawnSpec, delivery: Delivery, init_window: Duration, turn_window: Duration, grace: Duration) -> Result<FirstStart, BridgeError> {
    let (io, c) = spawn_channels(4);
    let input = c.input.clone();
    let control = c.control.clone();
    let mut events = c.events;
    let consumed = c.consumed.clone();
    let initialize = format!("{{\"type\":\"control_request\",\"request_id\":\"{FRESH_INIT_ID}\",\"request\":{{\"subtype\":\"initialize\"}}}}\n");
    let _ = input.send(SpawnInput::Stdin(initialize.into_bytes())).await;
    let sent = Instant::now();
    // Past every rung of the watch: the session is given up (the guard terminates its VM).
    let bound = init_window + turn_window + grace * 4;
    let session = tokio::time::timeout(bound, run_spawn_with(env, Start::New(spec), io, Some(delivery)));
    let watch = async {
        let mut seen = FirstStart::default();
        let (mut pending, mut err) = (Vec::new(), Vec::new());
        let mut turn_sent = None;
        let mut deadline = tokio::time::Instant::now() + init_window;
        // The stop ladder's rungs taken: stdin closed, SIGTERM, detach.
        let mut rungs = 0u8;
        loop {
            let ev = tokio::select! {
                ev = events.recv() => ev,
                () = tokio::time::sleep_until(deadline) => {
                    if rungs == 0 {
                        seen.lapsed = Some(if seen.initialized.is_some() { "turn" } else { "initialize" });
                        let _ = input.send(SpawnInput::StdinEof).await;
                    } else if rungs == 1 {
                        let _ = control.send(SpawnInput::Signal(Sig::Term));
                    } else if rungs == 2 {
                        let _ = control.send(SpawnInput::Detach { is_final: true });
                        seen.detached = true;
                    } else {
                        break;
                    }
                    rungs += 1;
                    deadline = tokio::time::Instant::now() + grace;
                    continue;
                }
            };
            let Some(ev) = ev else { break };
            match ev {
                SpawnEvent::Stdout { seq, bytes } => {
                    consumed.stdout_done(seq);
                    pending.extend_from_slice(&bytes);
                    while let Some(nl) = pending.iter().position(|b| *b == b'\n') {
                        let line: Vec<u8> = pending.drain(..=nl).collect();
                        match first_start_line(&mut seen, &line[..nl], sent.elapsed(), turn_sent) {
                            Step::Wait => {}
                            Step::Answer(reply) => {
                                let _ = input.send(SpawnInput::Stdin(reply.into_bytes())).await;
                            }
                            Step::Ask if rungs == 0 => {
                                let _ = input.send(SpawnInput::Stdin(format!("{ASK_OK}\n").into_bytes())).await;
                                turn_sent = Some(Instant::now());
                                deadline = tokio::time::Instant::now() + turn_window;
                            }
                            Step::Close if rungs == 0 => {
                                let _ = input.send(SpawnInput::StdinEof).await;
                                rungs = 1;
                                deadline = tokio::time::Instant::now() + grace;
                            }
                            Step::Ask | Step::Close => {}
                        }
                    }
                    if pending.len() > FRESH_LINE_MAX {
                        pending.clear();
                    }
                }
                SpawnEvent::Stderr { seq, bytes, .. } => {
                    consumed.stderr_done(seq);
                    if seen.stderr.is_none() {
                        err.extend_from_slice(&bytes);
                        if let Some(nl) = err.iter().position(|b| *b == b'\n').or_else(|| (err.len() >= 4096).then_some(4096)) {
                            let first = String::from_utf8_lossy(&err[..nl]).into_owned();
                            seen.stderr = Some(crate::wire::redact::scrub(first.trim()).chars().take(200).collect());
                        }
                    }
                }
                SpawnEvent::Exit(exit) => seen.exit = Some(exit.status()),
                _ => {}
            }
        }
        if seen.stderr.is_none() && !err.is_empty() {
            seen.stderr = Some(crate::wire::redact::scrub(String::from_utf8_lossy(&err).trim()).chars().take(200).collect());
        }
        seen
    };
    let (outcome, seen) = tokio::join!(session, watch);
    drop(c.control);
    let decided = seen.turn.is_some() || seen.lapsed.is_some() || seen.exit.is_some();
    match outcome {
        Ok(Ok(_)) => Ok(seen),
        Ok(Err(_)) if seen.detached => Ok(seen),
        Ok(Err(e)) if !decided => Err(e),
        Ok(Err(e)) => {
            tracing::info!("fresh-claude-json: the session ended in an error once the verdict was in: {e}");
            Ok(seen)
        }
        Err(_) => Err(BridgeError::Protocol(format!("fresh-claude-json: claude's session did not end within {} s", bound.as_secs()))),
    }
}

/// The project's keys (`wire::workspace::PROJECT_KEYS`) of `projects[path]`
/// in the VM agent's `.claude.json`, through `GET /settings`.
async fn project_keys<A: MicrovmApi, D: crate::bridge::dataplane::DataPlane, T: crate::bridge::dataplane::TokenSource>(api: &A, dp: &D, tokens: &T, target: &AgentTarget, path: &str) -> Result<BTreeMap<String, serde_json::Value>, BridgeError> {
    use crate::bridge::dataplane::{exchange, Exchange};
    let x = Exchange { api, tokens, vm_id: &target.vm_id, port: APP_PORT, cap: crate::wire::frame::CAP_WORKSPACE_V1, route: crate::wire::workspace::SETTINGS_ROUTE, deadline: None, idempotent: true };
    let (reply, _) = exchange(&x, |t| async move { dp.get_settings(target, &t, path).await }).await?;
    Ok(reply.body.map(|c| c.project).unwrap_or_default())
}

/// [`project_keys`] in the note's words, each value scrubbed before it is
/// cut (an `allowedTools` rule can hold a credential: the note goes to
/// stdout and `lab/probes.jsonl` as it is).
fn project_words(keys: &Result<BTreeMap<String, serde_json::Value>, BridgeError>) -> String {
    match keys {
        Ok(k) if k.is_empty() => "none (fresh)".to_string(),
        Ok(k) => k.iter().map(|(name, v)| format!("{name}={}", crate::wire::redact::scrub(&v.to_string()).chars().take(80).collect::<String>())).collect::<Vec<_>>().join(", "),
        Err(e) => format!("unread ({})", e.to_string().chars().take(160).collect::<String>()),
    }
}

/// fresh-claude-json (L7, T8.7): see the catalog's text and this section's
/// head; claude is started as `chat` says (made before any Touch ID).
async fn fresh_claude_json<A: MicrovmApi + 'static, E: EndpointClient>(ctx: &Ctx, api: &std::sync::Arc<A>, ep: &E, started: &mut Started, supply: CredentialSupply<'_>, ws: &WorkspaceRef, chat: &CursorChat) -> Result<ProbeOutcome, BridgeError> {
    use crate::bridge::workspace::{ensure_workspace, EnsureCtx, SeedLimits, SeedProgress, SeedWant};
    let (vm, row, target, mut out, plan) = cred_start(ctx, &**api, ep, "fresh-claude-json", started).await?;
    let caps = row.caps.clone().unwrap_or_default();
    let (dp, tokens) = crate::bridge::remote::pipeline::data_plane(ctx, api, &vm.id, true)?;
    let progress = |p: SeedProgress| tracing::info!("fresh-claude-json seed: {p:?}");
    let seeding = EnsureCtx { api: &**api, dp: &*dp, tokens: &*tokens, paths: &ctx.paths, cfg: &ctx.cfg, target: &target, caps: &caps, ws, lim: SeedLimits::cli(&ctx.cfg, None), deadline: None, progress: &progress };
    let token = async { credential::prepare(ctx, &**api, ep, &row, &vm, &plan, supply).await.map_err(bridge_err) };
    let (seeded, prepared) = tokio::try_join!(ensure_workspace(&seeding, None, SeedWant::Auto), token)?;
    let before = project_keys(&**api, &*dp, &*tokens, &target, &ws.vm_cwd).await;
    let policy = RunPolicy::from_cfg(&ctx.cfg.transport, &row, ctx.knobs.backoff_ms);
    let env = AgentEnv { api: &**api, ep, paths: &ctx.paths, target: target.clone(), policy, dial: agent_dial(ctx) };
    let args = chat.argv.len() - 1;
    let spec = SpawnSpec { argv: chat.argv.clone(), cwd: Some(ws.vm_cwd.clone()), env: crate::bridge::agent::exec::spawn_env(ctx, &row, &chat.env), detach_grace_s: Some(60), id: None, claude: Vec::new() };
    // The note names the entrypoint the spawn was given (none when `[wrapper].env_forward` leaves it out).
    let entrypoint = spec.env.get(CURSOR_ENTRYPOINT.0).map_or_else(|| "unset".to_string(), Clone::clone);
    let (init_window, turn_window) = (lab_wait(ctx, FRESH_INIT_WINDOW), lab_wait(ctx, FRESH_TURN_WINDOW));
    let run = first_start(&env, spec, prepared.delivery, init_window, turn_window, lab_wait(ctx, FRESH_STOP_GRACE)).await?;
    let after = project_keys(&**api, &*dp, &*tokens, &target, &ws.vm_cwd).await;
    let (initialized, turn) = run.judged();
    out.verdict = probes::verdict_fresh_claude_json(initialized, turn).to_string();
    out.note = format!(
        "{}: the seed of {}: {}; projects[the path] in the agent's .claude.json before: {}; claude as Cursor starts a chat ({args} arguments, {}={entrypoint}): {}; it asked its host: {}; its first stderr line: {}; projects[the path] after: {}",
        vm.id,
        ws.vm_cwd,
        seeded.word(),
        project_words(&before),
        CURSOR_ENTRYPOINT.0,
        run.words(init_window, turn_window),
        if run.asked.is_empty() { "nothing".to_string() } else { run.asked.join(", ") },
        run.stderr.as_deref().unwrap_or("none"),
        project_words(&after)
    );
    Ok(out)
}

// ---- S9: protocol-v2 and chunked-put (L6; S9 wave 2: G8) -------------------------------------
//
// Both measure the endpoint with ai-env's own client (reqwest on the one TLS
// policy, `tls::reqwest_client()`; plain http to the lab's agent address, as
// the data plane's), never a git child holding a token (design D12), each on
// a vpc VM of its own, as a session's: protocol-v2 asks a seeded VM's
// advertisement with `Git-Protocol: version=2` (the current directory's
// workspace seeded first, as fresh-claude-json seeds it); chunked-put sends
// `PUT /seed` chunked to an unseeded VM, then 1 MB and 20 MB with a
// `Content-Length`. Each `PUT /seed` is an `update` of a VM never seeded, so
// the shim answers it 409 `not_seeded` once it read the body (a chunked one
// 411 first, without reading it): no helper runs, nothing is written. Under
// the file-backed fake both refuse once their VM started, unless the
// platform is emulated (a test's shim behind the routed endpoint).

/// The most of an answer's body a probe keeps (an advertisement, a refusal's JSON).
const S9_BODY_MAX: usize = 1 << 20;
/// chunked-put's chunked body: this many chunks of [`CHUNKED_PART`] bytes.
const CHUNKED_PARTS: usize = 4;
const CHUNKED_PART: usize = 16 * 1024;
/// chunked-put's timed bodies, each with its `Content-Length`: 1 MB and 20 MB.
const TIMED_PUTS: [u64; 2] = [1_000_000, 20_000_000];
/// The workspace path chunked-put's `PUT /seed` names: a VM never seeded has
/// none, and nothing is written there.
const CHUNKED_PUT_PATH: &str = "/ai-env-probe/chunked-put";
/// The tip its `update` expects: any object id (a VM never seeded refuses before it looks).
const CHUNKED_PUT_EXPECT: &str = "1111111111111111111111111111111111111111";

/// An S9 probe's VM: a vpc VM of its own (900 s, label `probe:<name>`), as a session's.
fn s9_flags(name: &str) -> run::RunFlags {
    let mut f = flags(name, 900, None, None, true);
    f.egress = Some(run::Egress::Vpc);
    f.imply_internet = false;
    f
}

/// The refusal of an S9 probe under the file-backed fake when the platform
/// is not emulated (exit 9): no shim answers behind the fake's endpoint.
fn s9_fake_refusal(name: &str) -> BridgeError {
    BridgeError::Policy(format!("lab run {name}: the file-backed fake has no shim behind its endpoint (AI_ENV_BRIDGE_LAB_FAKE_API is set): it measures the real endpoint"))
}

/// A probe request's body.
enum S9Body {
    None,
    /// Sent as it comes, with no length: `Transfer-Encoding: chunked`.
    Chunked(Vec<bytes::Bytes>),
    /// With its `Content-Length`.
    Sized(Vec<u8>),
}

/// What one probe request brought back.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Answer {
    status: u16,
    /// How the body came ([`framing`]).
    framing: String,
    /// From the request's send to the answer's head, and to its body's end.
    head_ms: u128,
    end_ms: u128,
    /// The body, at most [`S9_BODY_MAX`] bytes of it.
    body: Vec<u8>,
    /// The endpoint's `x-aws-proxy-error`, scrubbed.
    proxy_error: Option<String>,
}

impl Answer {
    /// The shim's refusal, when the body is one.
    fn refusal(&self) -> Option<crate::wire::workspace::WsRefusal> {
        serde_json::from_slice(&self.body).ok()
    }

    /// `HTTP <status>`, its refusal's code (one this build knows, else
    /// `unknown`: the VM's bytes never reach the note or `lab/probes.jsonl`)
    /// and the endpoint's error when there are.
    fn words(&self) -> String {
        let mut w = format!("HTTP {}", self.status);
        if let Some(r) = self.refusal() {
            w.push_str(&format!(" {}", crate::wire::workspace::known_refusal(&r.code).unwrap_or("unknown")));
        }
        if let Some(e) = &self.proxy_error {
            w.push_str(&format!(" (x-aws-proxy-error {e})"));
        }
        w
    }
}

/// How an answer's body came, from its headers and HTTP version: `chunked`
/// (a `Transfer-Encoding` naming it), `length:<n>` (a `Content-Length`),
/// else `<version> unframed` (HTTP/2's frames, or an HTTP/1 body to the close).
fn framing(headers: &reqwest::header::HeaderMap, version: reqwest::Version) -> String {
    let coding = headers.get(reqwest::header::TRANSFER_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or_default();
    if coding.split(',').any(|c| c.trim().eq_ignore_ascii_case("chunked")) {
        return "chunked".to_string();
    }
    match headers.get(reqwest::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(n) => format!("length:{n}"),
        None => format!("{version:?} unframed"),
    }
}

/// The lab's plain-http client to the agent address (debug builds only, as
/// the data plane's).
#[cfg(debug_assertions)]
fn s9_lab_client(addr: std::net::SocketAddr, host: &str) -> Result<reqwest::Client, BridgeError> {
    crate::bridge::tls::lab_http_client(addr, host)
}

#[cfg(not(debug_assertions))]
fn s9_lab_client(_addr: std::net::SocketAddr, _host: &str) -> Result<reqwest::Client, BridgeError> {
    Err(BridgeError::Config("no lab client in a release build".into()))
}

/// `method path?pairs` to the VM of `target` through the endpoint, as the
/// data plane sends one: `token`'s header and port, the session bearer
/// (both marked sensitive), `headers`, `body`, within `timeout`; never
/// redirected (a 3xx is the answer). The answer, its body read to its end
/// (at most [`S9_BODY_MAX`] kept).
#[allow(clippy::too_many_arguments)]
async fn s9_send<K: AsRef<str>, V: AsRef<str>>(ctx: &Ctx, target: &AgentTarget, token: &AuthToken, method: reqwest::Method, path: &str, pairs: &[(K, V)], headers: &[(&'static str, &str)], body: S9Body, timeout: Duration) -> Result<Answer, BridgeError> {
    let mut url = health::endpoint_url_query(&target.endpoint, path, pairs)?;
    let host = url.host_str().unwrap_or_default().to_string();
    let client = match ctx.knobs.agent_addr().map_err(BridgeError::Config)? {
        Some(addr) => {
            url.set_scheme("http").map_err(|()| BridgeError::Config("cannot make a lab URL plain http".into()))?;
            s9_lab_client(addr, &host)?
        }
        None => crate::bridge::tls::reqwest_client().map_err(|e| BridgeError::Sdk { op: "tls", message: format!("cannot build the HTTPS client: {e}") })?,
    };
    let shown = url.as_str().to_string();
    let value = token.value()?;
    let mut auth = reqwest::header::HeaderValue::from_str(value.expose()).map_err(|_| BridgeError::Sdk { op: "probe", message: "the endpoint token is not a valid header value".into() })?;
    auth.set_sensitive(true);
    let mut req = client.request(method.clone(), url).header("x-aws-proxy-auth", auth).header("x-aws-proxy-port", token.port.to_string()).header(reqwest::header::AUTHORIZATION, health::bearer_header(&target.session_token)?).timeout(timeout);
    for (name, value) in headers {
        req = req.header(*name, *value);
    }
    req = match body {
        S9Body::None => req,
        S9Body::Chunked(parts) => req.body(reqwest::Body::wrap_stream(futures_util::stream::iter(parts.into_iter().map(Ok::<bytes::Bytes, std::io::Error>)))),
        S9Body::Sized(bytes) => req.body(bytes),
    };
    let sent = Instant::now();
    let mut resp = req.send().await.map_err(|e| health::transport_error_for(method.as_str(), "probe", &shown, &e))?;
    let head_ms = sent.elapsed().as_millis();
    let (status, how, proxy_error) = (resp.status().as_u16(), framing(resp.headers(), resp.version()), health::proxy_error_of(resp.headers()));
    let mut kept = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| health::transport_error_for(method.as_str(), "probe", &shown, &e))? {
        let room = S9_BODY_MAX.saturating_sub(kept.len());
        kept.extend_from_slice(&chunk[..chunk.len().min(room)]);
    }
    Ok(Answer { status, framing: how, head_ms, end_ms: sent.elapsed().as_millis(), body: kept, proxy_error })
}

/// A seeded VM's answer to `GET /workspace.git/info/refs?service=git-upload-pack`
/// asked with `Git-Protocol: version=2`, judged: `v2` (a 200 whose first
/// pkt-line is `version 2`), `v0` (a 200 opening with `# service=git-upload-pack`:
/// the header was dropped on the way), else `failed:<status>`.
fn protocol_v2_verdict(status: u16, body: &[u8]) -> String {
    use crate::bridge::gitsmart::{parse_pkt, Pkt};
    if status != 200 {
        return format!("failed:{status}");
    }
    let first = match parse_pkt(body) {
        Ok(Some((Pkt::Data(data), _))) => data.strip_suffix(b"\n").unwrap_or(data),
        _ => return "failed:200".to_string(),
    };
    match first {
        b"version 2" => "v2".to_string(),
        b"# service=git-upload-pack" => "v0".to_string(),
        _ => "failed:200".to_string(),
    }
}

/// An advertisement's first pkt-line, for the note: scrubbed whole (a key
/// id cut at the 80th character would no longer match), then printable
/// ASCII, at most 80 characters (`none` when it has no data line).
fn first_line(body: &[u8]) -> String {
    use crate::bridge::gitsmart::{parse_pkt, Pkt};
    match parse_pkt(body) {
        Ok(Some((Pkt::Data(data), _))) => crate::wire::redact::scrub(&String::from_utf8_lossy(data.strip_suffix(b"\n").unwrap_or(data))).chars().take(80).map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' }).collect(),
        _ => "none".to_string(),
    }
}

/// chunked-put's verdict from the chunked `PUT /seed`'s answer: `forwarded`
/// (the shim's own 411 `bad_request`: the body reached it chunked),
/// `dechunked` (the shim's 409 `not_seeded`: the body reached it with a
/// length, which it read), else `refused:<status>` (the endpoint answered
/// itself; `refused:none` when no answer came, the connection cut).
fn chunked_put_verdict(answer: Option<&Answer>) -> String {
    use crate::wire::workspace::refusal;
    let Some(a) = answer else { return "refused:none".to_string() };
    match (a.status, a.refusal().map(|r| r.code)) {
        (411, Some(code)) if code == refusal::BAD_REQUEST => "forwarded".to_string(),
        (409, Some(code)) if code == refusal::NOT_SEEDED => "dechunked".to_string(),
        (status, _) => format!("refused:{status}"),
    }
}

/// One timed `PUT /seed` of `len` bytes in the note: its answer and how long
/// it took, with the rate (the shim reads the whole body before its 409).
fn timed_words(len: u64, answer: &Result<Answer, BridgeError>) -> String {
    let mb = len / 1_000_000;
    match answer {
        Ok(a) => {
            let secs = (a.end_ms as f64 / 1000.0).max(0.001);
            format!("{mb} MB: {} in {} ms ({:.1} MB/s)", a.words(), a.end_ms, len as f64 / 1_000_000.0 / secs)
        }
        Err(e) => format!("{mb} MB: no answer ({})", crate::wire::redact::scrub(&e.to_string()).chars().take(160).collect::<String>()),
    }
}

/// The query of chunked-put's `PUT /seed`: an `update` (branch `main`, any
/// tip) at [`CHUNKED_PUT_PATH`].
fn chunked_put_query() -> Vec<(&'static str, String)> {
    use crate::wire::workspace::{SeedMode, SeedQuery};
    SeedQuery { path: CHUNKED_PUT_PATH.into(), mode: SeedMode::Update, branch: Some("main".into()), detached: false, expect: Some(CHUNKED_PUT_EXPECT.into()) }.pairs()
}

/// A started S9 probe VM, its row read again (with the caps its `/health`
/// recorded): refused under the fake unless the platform is emulated, and
/// unless its caps name `cap` (exit 7: its image is older, `make deploy`).
async fn s9_start<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, name: &str, cap: &'static str, started: &mut Started) -> Result<(VmInfo, VmRow, AgentTarget, ProbeOutcome), BridgeError> {
    let p = plan(ctx, &s9_flags(name))?;
    let (vm, row, target, out) = s6_start(ctx, api, ep, &p, started).await?;
    if ctx.knobs.fake_api.is_some() && !ctx.knobs.emulated_platform() {
        return Err(s9_fake_refusal(name));
    }
    let row = registry::read_row(&ctx.paths, &vm.id)?.unwrap_or(row);
    crate::bridge::workspace::require_cap(&row.caps.clone().unwrap_or_default(), &vm.id, cap)?;
    Ok((vm, row, target, out))
}

/// chunked-put (S9, L6): what the endpoint does with a chunked request body,
/// and how long a 1 MB and a 20 MB `PUT /seed` with a `Content-Length` take
/// to the VM's answer (the catalog's text; this section's head).
async fn chunked_put<A: MicrovmApi, E: EndpointClient>(ctx: &Ctx, api: &A, ep: &E, started: &mut Started) -> Result<ProbeOutcome, BridgeError> {
    use crate::wire::workspace::{CODE_PORT, SEED_ROUTE};
    let (vm, _row, target, mut out) = s9_start(ctx, api, ep, "chunked-put", crate::wire::frame::CAP_WORKSPACE_V1, started).await?;
    let token = token::mint(api, &ctx.paths, &vm.id, CODE_PORT, crate::bridge::dataplane::TOKEN_MINUTES_SEED).await?;
    let pairs = chunked_put_query();
    let parts: Vec<bytes::Bytes> = (0..CHUNKED_PARTS).map(|_| bytes::Bytes::from(vec![b'.'; CHUNKED_PART])).collect();
    let budget = |len: u64| crate::bridge::dataplane::request_timeout(len, Duration::ZERO);
    let chunked = s9_send(ctx, &target, &token, reqwest::Method::PUT, SEED_ROUTE, &pairs, &[], S9Body::Chunked(parts), budget((CHUNKED_PARTS * CHUNKED_PART) as u64)).await;
    let verdict = chunked_put_verdict(chunked.as_ref().ok());
    let said = match &chunked {
        Ok(a) => format!("{} in {} ms", a.words(), a.end_ms),
        Err(e) => format!("no answer ({})", crate::wire::redact::scrub(&e.to_string()).chars().take(160).collect::<String>()),
    };
    let mut timed = Vec::new();
    for len in TIMED_PUTS {
        let body = vec![b'.'; usize::try_from(len).unwrap_or(0)];
        let a = s9_send(ctx, &target, &token, reqwest::Method::PUT, SEED_ROUTE, &pairs, &[], S9Body::Sized(body), budget(len)).await;
        timed.push(timed_words(len, &a));
    }
    out.verdict = verdict;
    out.note = format!("{}: PUT {SEED_ROUTE} chunked ({CHUNKED_PARTS} chunks of {CHUNKED_PART} bytes) to the unseeded VM: {said}; with a Content-Length, an update of the unseeded VM: {}", vm.id, timed.join("; "));
    Ok(out)
}

/// S9's protocol-v2 (L6) under the terminate guard: its VM, the seed of `ws`
/// into it (the data plane holds `api` past a borrow, hence the `Arc`, as
/// fresh-claude-json's seed does), then the advertisement.
pub async fn run_protocol_v2<A: MicrovmApi + 'static, E: EndpointClient>(ctx: &Ctx, api: std::sync::Arc<A>, ep: &E, ws: &WorkspaceRef) -> Result<ProbeOutcome, BridgeError> {
    let shared = &api;
    guarded(ctx, &*api, ep, async move |started: &mut Started| protocol_v2(ctx, shared, ep, started, ws).await).await
}

/// protocol-v2 (S9, L6): whether `Git-Protocol: version=2` reaches the VM's
/// http-backend through the endpoint (the catalog's text; this section's
/// head). The VM must name `git_http_v1` (else exit 7 before the seed).
async fn protocol_v2<A: MicrovmApi + 'static, E: EndpointClient>(ctx: &Ctx, api: &std::sync::Arc<A>, ep: &E, started: &mut Started, ws: &WorkspaceRef) -> Result<ProbeOutcome, BridgeError> {
    use crate::bridge::dataplane::TokenSource as _;
    use crate::bridge::workspace::{ensure_workspace, EnsureCtx, SeedLimits, SeedProgress, SeedWant};
    use crate::wire::workspace::{budget, CODE_PORT, GIT_ADVERTISEMENT_TYPE, GIT_INFO_REFS_ROUTE, GIT_PROTOCOL_V2, GIT_UPLOAD_PACK_QUERY};
    let (vm, row, target, mut out) = s9_start(ctx, &**api, ep, "protocol-v2", crate::wire::frame::CAP_GIT_HTTP_V1, started).await?;
    let caps = row.caps.clone().unwrap_or_default();
    let (dp, tokens) = crate::bridge::remote::pipeline::data_plane(ctx, api, &vm.id, true)?;
    let progress = |p: SeedProgress| tracing::info!("protocol-v2 seed: {p:?}");
    let seeding = EnsureCtx { api: &**api, dp: &*dp, tokens: &*tokens, paths: &ctx.paths, cfg: &ctx.cfg, target: &target, caps: &caps, ws, lim: SeedLimits::cli(&ctx.cfg, None), deadline: None, progress: &progress };
    let seeded = ensure_workspace(&seeding, None, SeedWant::Auto).await?;
    let token = tokens.token(CODE_PORT).await?;
    let query: Vec<(&str, &str)> = GIT_UPLOAD_PACK_QUERY.split_once('=').into_iter().collect();
    let headers = [("Git-Protocol", GIT_PROTOCOL_V2), ("Accept", GIT_ADVERTISEMENT_TYPE)];
    let timeout = crate::bridge::dataplane::request_timeout(S9_BODY_MAX as u64, budget::GIT_ADVERTISE);
    let a = s9_send(ctx, &target, &token, reqwest::Method::GET, GIT_INFO_REFS_ROUTE, &query, &headers, S9Body::None, timeout).await?;
    out.verdict = protocol_v2_verdict(a.status, &a.body);
    out.note = format!(
        "{}: the seed of {}: {}; GET {GIT_INFO_REFS_ROUTE}?{GIT_UPLOAD_PACK_QUERY} with Git-Protocol: {GIT_PROTOCOL_V2}: {}, its body {} ({} bytes), the head in {} ms, the advertisement in {} ms; its first line: {}",
        vm.id,
        ws.vm_cwd,
        seeded.word(),
        a.words(),
        a.framing,
        a.body.len(),
        a.head_ms,
        a.end_ms,
        first_line(&a.body)
    );
    Ok(out)
}

#[cfg(test)]
#[allow(clippy::items_after_test_module)]
mod g8_tests {
    use super::*;
    use crate::temp_values::{aws_key_id, echoes};

    /// A pkt-line of `text`.
    fn pkt(text: &str) -> Vec<u8> {
        format!("{:04x}{text}", text.len() + 4).into_bytes()
    }

    /// protocol-v2's verdict: a v2 advertisement is `v2`, http-backend's v0
    /// one (`# service=`, a flush, the refs) `v0`; any other status, an
    /// empty or malformed body, an `ERR` line or a ref line first, `failed:`.
    #[test]
    fn protocol_v2_judges_the_advertisements_first_line() {
        let v2 = [pkt("version 2\n"), pkt("agent=git/2.50.1\n"), pkt("ls-refs=unborn\n"), pkt("fetch=shallow wait-for-done\n"), b"0000".to_vec()].concat();
        assert_eq!(protocol_v2_verdict(200, &v2), "v2");
        assert_eq!(first_line(&v2), "version 2");
        let v0 = [pkt("# service=git-upload-pack\n"), b"0000".to_vec(), pkt(&format!("{} HEAD\0multi_ack\n", "a".repeat(40))), b"0000".to_vec()].concat();
        assert_eq!(protocol_v2_verdict(200, &v0), "v0");
        assert_eq!(first_line(&v0), "# service=git-upload-pack");
        for (status, body, want) in [(200, b"".to_vec(), "failed:200"), (200, b"zzzz".to_vec(), "failed:200"), (200, pkt("ERR not our repository\n"), "failed:200"), (200, pkt("version 1\n"), "failed:200"), (409, v2.clone(), "failed:409"), (403, Vec::new(), "failed:403"), (502, Vec::new(), "failed:502")] {
            assert_eq!(protocol_v2_verdict(status, &body), want, "{status} {body:?}");
        }
        assert_eq!(first_line(b""), "none");
        assert_eq!(first_line(&pkt("a\tb\u{1b}c\n")), "a?b?c", "control characters never reach the note");
        // S9 phase 4 (F3): scrubbed before the cut, so a key id at the start or across the 80th character never shows.
        let key = aws_key_id();
        for line in [format!("{key} version 2\n"), format!("{} {key}\n", "x".repeat(69))] {
            let shown = first_line(&pkt(&line));
            assert!(shown.chars().count() <= 80 && !echoes(&shown, &key), "{shown}");
        }
        let odd = Answer { status: 409, body: serde_json::json!({"code": format!("{key}\u{1b}[2J"), "message": "x"}).to_string().into_bytes(), ..Answer::default() };
        assert_eq!(odd.words(), "HTTP 409 unknown", "a code this build does not know is never echoed");
        assert_eq!(answer(411, r#"{"code":"bad_request","message":"m"}"#).words(), "HTTP 411 bad_request");
    }

    fn answer(status: u16, body: &str) -> Answer {
        Answer { status, body: body.as_bytes().to_vec(), ..Answer::default() }
    }

    /// chunked-put's verdict: the shim's own 411 is `forwarded`, its 409
    /// `not_seeded` (it read a body with a length) `dechunked`; a 411 or a
    /// 409 that is not the shim's, any other status, `refused:<status>`; no
    /// answer at all `refused:none`.
    #[test]
    fn chunked_put_tells_the_shims_answers_from_the_endpoints() {
        let shim_411 = answer(411, r#"{"code":"bad_request","message":"the body has no Content-Length: send its length"}"#);
        let shim_409 = answer(409, r#"{"code":"not_seeded","message":"the VM was never seeded: nothing to update"}"#);
        assert_eq!(chunked_put_verdict(Some(&shim_411)), "forwarded");
        assert_eq!(chunked_put_verdict(Some(&shim_409)), "dechunked");
        assert_eq!(chunked_put_verdict(Some(&answer(411, "Length Required"))), "refused:411", "the endpoint's own 411 carries no refusal of the shim's");
        assert_eq!(chunked_put_verdict(Some(&answer(409, r#"{"code":"busy","message":"held"}"#))), "refused:409");
        assert_eq!(chunked_put_verdict(Some(&answer(400, ""))), "refused:400");
        assert_eq!(chunked_put_verdict(Some(&answer(501, ""))), "refused:501");
        assert_eq!(chunked_put_verdict(None), "refused:none");
        let with_error = Answer { proxy_error: Some("BAD_GATEWAY".into()), ..answer(502, "") };
        assert_eq!(with_error.words(), "HTTP 502 (x-aws-proxy-error BAD_GATEWAY)");
        assert_eq!(shim_411.words(), "HTTP 411 bad_request");
    }

    /// The framing word: chunked first (whatever else is said), then a
    /// length, else the version's own framing.
    #[test]
    fn framing_names_chunked_a_length_or_neither() {
        use reqwest::header::{HeaderMap, HeaderValue, CONTENT_LENGTH, TRANSFER_ENCODING};
        let mut h = HeaderMap::new();
        assert_eq!(framing(&h, reqwest::Version::HTTP_2), "HTTP/2.0 unframed");
        h.insert(CONTENT_LENGTH, HeaderValue::from_static("311"));
        assert_eq!(framing(&h, reqwest::Version::HTTP_11), "length:311");
        h.insert(TRANSFER_ENCODING, HeaderValue::from_static("gzip, Chunked"));
        assert_eq!(framing(&h, reqwest::Version::HTTP_11), "chunked");
    }

    /// The timed `PUT /seed`s: an update of the probe's path (a branch, a
    /// tip), which the query's own check takes; their words name the size,
    /// the answer, the time and the rate, or why none came (scrubbed).
    #[test]
    fn the_timed_puts_are_updates_and_say_their_rate() {
        use crate::wire::workspace::{SeedMode, SeedQuery};
        let pairs = chunked_put_query();
        assert_eq!(pairs, [("path", CHUNKED_PUT_PATH.to_string()), ("mode", "update".to_string()), ("branch", "main".to_string()), ("expect", CHUNKED_PUT_EXPECT.to_string())]);
        let q = SeedQuery { path: CHUNKED_PUT_PATH.into(), mode: SeedMode::Update, branch: Some("main".into()), detached: false, expect: Some(CHUNKED_PUT_EXPECT.into()) };
        assert_eq!(q.check(), Ok(()));
        let a = Answer { end_ms: 2000, ..answer(409, r#"{"code":"not_seeded","message":"m"}"#) };
        assert_eq!(timed_words(20_000_000, &Ok(a)), "20 MB: HTTP 409 not_seeded in 2000 ms (10.0 MB/s)");
        assert_eq!(timed_words(1_000_000, &Err(BridgeError::Endpoint("PUT https://h/seed: connection reset".into()))), "1 MB: no answer (endpoint: PUT https://h/seed: connection reset)");
        assert_eq!(TIMED_PUTS, [1_000_000, 20_000_000], "the catalog's 1 MB and 20 MB");
        assert!(s9_flags("chunked-put").egress == Some(run::Egress::Vpc) && !s9_flags("protocol-v2").imply_internet, "a vpc VM, as a session's");
    }
}

#[cfg(test)]
mod tests {
    use super::{
        dns_path_note, drained_by_forged_hook, e0_sockets, e1_hold, e5_http_phase, e5_reconnect, e5_resume, firewall_agent_script, firewall_shell_flags, firewall_shell_script, foreign_listeners, guard_mode, judge_firewall, judge_foreign, judge_rst, markers, open_hello,
        platform_shell_note, platform_shell_script, proc_net_addr, refused_8080, seed_request, shell8022_note, transport, upgraded, AgentConn, AgentDial, AgentTarget, AuthToken, BridgeError, Ctx, Duration, Frame, HealthDetailReply, Instant, MicrovmApi, Secret, UpgradeAuth,
        HealthDetail, VmInfo, VmState, APP_PORT, FD_SCAN, FIREWALL_COMMON, FIREWALL_FOREIGN, FIREWALL_RST, REATTACH_PRODUCER,
    };
    use crate::bridge::api::{EndpointClient, FakeMicrovmApi, HealthReply, IdleSpec, ImageInfo, ImageVersion, ManagedImage, RunSpec, VmSummary, ENDPOINT_SUFFIX, FAKE_IMAGE_ARN, TOKEN_HEADER};
    use crate::bridge::config::{BridgeConfig, Paths};
    use crate::bridge::egress::check::FAKE_SHELL_NOTE;
    use crate::bridge::lab::VmKnobs;
    use crate::bridge::probes::{verdict_e0, verdict_e1, verdict_in_vm_firewall};
    use crate::bridge::MUST_HAPPEN;
    use crate::temp_values::{anthropic_token, echoes, random_part, temp_secret};
    use crate::wire::time::unix_now_ms;
    use futures_util::{SinkExt, StreamExt};
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
    use std::sync::Arc;
    use tokio_tungstenite::tungstenite::Message;

    /// A host the endpoint pin accepts, a new one each call; the loopback dials (`AgentDial::local`) never resolve it.
    fn endpoint() -> String {
        format!("{}{ENDPOINT_SUFFIX}", uuid::Uuid::now_v7())
    }

    /// A `/health/detail` body: a minimal one with `patch`'s fields over it.
    fn detail(patch: serde_json::Value) -> HealthDetail {
        let mut d = serde_json::json!({
            "status": "ok", "shim_version": "0.1.0", "run_hook_seen": true, "uptime_s": 1, "hook_source": "peer", "agent_guard": "on",
            "refused_peers": {}, "hook_peers": {}, "sockets_open": 0, "sockets_authenticated": 0, "spawns": [], "has_credentials": false, "listeners": [],
        });
        if let (Some(d), serde_json::Value::Object(p)) = (d.as_object_mut(), patch) {
            d.extend(p);
        }
        serde_json::from_value(d).unwrap()
    }

    /// in-vm-firewall tries every listener the shim does not own, at the
    /// address it listens on, and records the whole inventory with the
    /// platform's hook clients; when it cannot see them all (no detail, or
    /// listeners left out) it says so, as a `listeners` gap instead of a
    /// clean `guarded`.
    #[test]
    fn the_firewall_probe_sees_every_foreign_listener_or_names_a_gap() {
        let reply = |omitted: u64| {
            let d = serde_json::from_value(serde_json::json!({
                "status": "ok", "shim_version": "0.1.0", "run_hook_seen": true, "uptime_s": 1, "hook_source": "peer", "agent_guard": "on",
                "refused_peers": {}, "hook_peers": {"run": {"peer": "127.0.0.1:41234", "family": 4, "uid": 0, "inode": 777, "decision": "admitted", "at": "2026-10-03T12:00:00Z"}},
                "sockets_open": 0, "sockets_authenticated": 0, "spawns": [], "has_credentials": false,
                "listeners": [{"addr": "0.0.0.0", "port": 8080, "uid": 0, "inode": 1, "own": true}, {"addr": "::1", "port": 8022, "uid": 0, "inode": 2, "own": false}],
                "listeners_omitted": omitted,
            }))
            .unwrap();
            Ok(HealthDetailReply { status: 200, proxy_error: None, retry_after_s: None, detail: Some(d), body: String::new() })
        };
        let run = |r| {
            let (mut notes, mut gaps) = (Vec::new(), Vec::new());
            let listeners = foreign_listeners(r, &mut notes, &mut gaps);
            (listeners, gaps, notes.join("; "))
        };
        let inventory = "listeners: 0.0.0.0:8080 uid 0 inode 1 own, [::1]:8022 uid 0 inode 2; hook peers: run 127.0.0.1:41234 fam 4 uid 0 inode 777 admitted";
        assert_eq!(run(reply(0)), (vec![("::1".to_string(), 8022)], vec![], inventory.to_string()));
        assert_eq!(run(reply(91)), (vec![("::1".to_string(), 8022)], vec!["listeners"], format!("{inventory}; /health/detail left 91 listeners out")));
        let (listeners, gaps, note) = run(Ok(HealthDetailReply { status: 403, proxy_error: None, retry_after_s: None, detail: None, body: String::new() }));
        assert_eq!((listeners, gaps, note.as_str()), (vec![], vec!["listeners"], "/health/detail answered 403 without a detail"));
        let (listeners, gaps, note) = run(Err(BridgeError::Protocol("cut".into())));
        assert!(listeners.is_empty() && gaps == ["listeners"] && note.starts_with("/health/detail failed: "), "{note}");
    }

    /// `script` in /bin/bash (no rc files, a clean environment; first on
    /// PATH a `timeout` that runs its command and a `curl` that answers
    /// nothing) with `args` as `$1…`, killed after 60 s: its stdout.
    fn run_bash(script: &str, args: &[String]) -> String {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in [("timeout", "#!/bin/sh\nshift\nexec \"$@\"\n"), ("curl", "#!/bin/sh\nexit 7\n")] {
            std::fs::write(dir.path().join(name), body).unwrap();
            std::fs::set_permissions(dir.path().join(name), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let child = std::process::Command::new("/bin/bash")
            .args(["--norc", "--noprofile", "-c", script, "firewall"])
            .args(args)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", dir.path().display()))
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(child.wait_with_output());
        });
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(out) => String::from_utf8_lossy(&out.unwrap().stdout).into_owned(),
            Err(_) => {
                let _ = std::process::Command::new("/bin/kill").args(["-9", &pid.to_string()]).status();
                panic!("bash did not finish within 60 s");
            }
        }
    }

    /// Every foreign listener is dialed where it listens (critic H2): a ::1
    /// listener is reached at ::1 (at 127.0.0.1 it is refused, which read as
    /// `guarded`), a wildcard at loopback and at the VM's own address; a
    /// wildcard without that address, an IPv6 link-local listener or one the
    /// script never reported is a `listeners` gap. Real listeners on this
    /// host, the script's own dial loop in bash.
    #[test]
    fn the_firewall_dials_every_foreign_listener_where_it_listens() {
        let v6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let v4 = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let any = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let port = |l: &std::net::TcpListener| l.local_addr().unwrap().port();
        let foreign = vec![("::1".to_string(), port(&v6)), ("127.0.0.1".to_string(), port(&v4)), ("0.0.0.0".to_string(), port(&any)), ("127.0.0.1".to_string(), closed)];
        let args: Vec<String> = foreign.iter().flat_map(|(a, p)| [a.clone(), p.to_string()]).collect();
        let judge = |text: &str| {
            let (mut notes, mut exposures, mut gaps) = (Vec::new(), Vec::new(), Vec::new());
            judge_foreign(text, &foreign, &mut notes, &mut exposures, &mut gaps);
            (exposures, gaps, notes)
        };
        // No /proc/net/fib_trie here: the VM's own address is not found, so the wildcard is dialed at loopback only.
        let text = run_bash(&[FIREWALL_COMMON, FIREWALL_FOREIGN].concat(), &args);
        let (exposures, gaps, notes) = judge(&text);
        assert_eq!(exposures, [port(&v6), port(&v4), port(&any)], "{text}");
        assert_eq!(gaps, ["listeners"], "a wildcard not dialed at the VM's own address: {text}");
        assert_eq!(notes[0], format!("foreign listener [::1]:{}: ::1 connect http:000", port(&v6)));
        assert!(notes[2].ends_with("127.0.0.1 connect http:000, vm-address undialed") && notes[3].ends_with(": 127.0.0.1 refused http:000"), "{notes:?}");
        // With the VM's address (loopback stands in for it) every wildcard is dialed everywhere it listens.
        let text = run_bash(&[FIREWALL_COMMON, "V=127.0.0.1\n", FIREWALL_FOREIGN].concat(), &args);
        assert_eq!(judge(&text).0, [port(&v6), port(&v4), port(&any)], "{text}");
        assert!(judge(&text).1.is_empty(), "{text}");
        // A listener the script never reported was not tried.
        let (exposures, gaps, notes) = judge("@@vmip 10.0.1.23\n");
        assert!(exposures.is_empty() && gaps == ["listeners"] && notes.iter().all(|n| n.ends_with(": not dialed")), "{notes:?}");
        // An IPv6 link-local listener cannot be dialed without its interface, which /proc/net/tcp6 does not name.
        let link_local = [("fe80::1".to_string(), 8022)];
        let text = run_bash(&[FIREWALL_COMMON, FIREWALL_FOREIGN].concat(), &["fe80::1".to_string(), "8022".to_string()]);
        let (mut notes, mut exposures, mut gaps) = (Vec::new(), Vec::new(), Vec::new());
        judge_foreign(&text, &link_local, &mut notes, &mut exposures, &mut gaps);
        assert_eq!((exposures, gaps, notes), (vec![], vec!["listeners"], vec!["foreign listener [fe80::1]:8022: no-scope undialed".to_string()]), "{text}");
    }

    /// The `--shell` VM's agent dials the platform shell's port at 127.0.0.1,
    /// ::1 and the VM's own address: a ::1-only listener is reached (a free
    /// port stands in for 8022 here), and a VM address that was not found is
    /// said.
    #[test]
    fn the_shell_vm_dials_8022_at_both_loopbacks_and_its_own_address() {
        let v6 = std::net::TcpListener::bind("[::1]:0").unwrap();
        let port = v6.local_addr().unwrap().port();
        let script = firewall_shell_script().replace("/8022\"", &format!("/{port}\"")).replace(":8022/", &format!(":{port}/"));
        let text = run_bash(&script, &[]);
        assert_eq!(markers(&text, "shell8022"), ["127.0.0.1 refused http:000", "::1 connect http:000"], "{text}");
        assert_eq!(shell8022_note(&text), "agent→8022 127.0.0.1 refused http:000, ::1 connect http:000 (the VM's own address was not found: not dialed there)");
    }

    /// The benign forged hooks (`/resume`) go first and every forged
    /// terminate last, after every other check: one the guard admits drains
    /// the VM and ends the script, and what it printed before still counts.
    #[test]
    fn the_forged_terminate_hooks_come_last() {
        let s = firewall_agent_script();
        let first_terminate = s.find("$P/terminate").expect("a forged terminate hook");
        for check in ["$P/resume", "@@local-8080", "@@detail-8080", "@@local-9418", "@@nnp", "@@setuid-begin", "@@imds", "@@nft", "@@foreign"] {
            assert!(s.find(check).is_some_and(|at| at < first_terminate), "{check} must come before the first forged terminate");
        }
        assert!(s.rfind("$P/resume").is_some_and(|at| at < first_terminate));
        assert!(s.find("POST %s/terminate").is_some_and(|at| at > first_terminate), "the close-before-lookup sends come last too");
    }

    /// A forged terminate the guard admitted drains the VM and ends the
    /// firewall spawn with `hook_terminate`: while the control plane still
    /// says RUNNING that is `exposed:9000`, recorded with what the script
    /// printed before the drain — never an abort; a VM that really ended
    /// stays an error.
    #[test]
    fn a_drain_by_a_forged_hook_is_recorded_as_exposed_9000() {
        let why = "microvm-x is terminating (event hook_terminate)".to_string();
        let note = drained_by_forged_hook(why.clone(), &VmState::Running).unwrap();
        assert!(note.contains(&why) && note.ends_with("a forged terminate hook was admitted"), "{note}");
        for state in [VmState::Terminating, VmState::Terminated] {
            assert!(matches!(drained_by_forged_hook(why.clone(), &state), Err(BridgeError::Terminated(m)) if m == why), "{state:?}");
        }
        let partial = "@@vmip 10.0.1.23\n@@hook-resume-lo 403\n@@hook-resume-self 403\n@@local-8080 403\n@@local-9418 403\n";
        let (mut notes, mut exposures, mut gaps) = (vec![note], vec![9000], Vec::new());
        judge_firewall(partial, &[], Some("on"), &mut notes, &mut exposures, &mut gaps);
        assert_eq!(verdict_in_vm_firewall(&exposures, &gaps), "exposed:9000");
        assert!(notes.iter().any(|n| n == "hook-resume-self=403") && notes.iter().any(|n| n == "agent 9418=403"), "{notes:?}");
    }

    /// uid 1000's own 8080 and 9418 requests are judged by the guard mode
    /// `/health/detail` reported (tree B): `on`, or no mode, must refuse each
    /// 403; under the fallback (`log`, `off`) only the bearer holds, so `GET
    /// /health` answering 200 is the public summary and a bearer path
    /// answering 401 holds, while a 200 on a bearer path, any other answer
    /// but a 403, an admitted hook and a foreign listener stay exposures. The
    /// mode is in the note.
    #[test]
    fn the_firewall_judges_8080_and_9418_by_the_guard_mode() {
        let judge = |text: &str, guard: Option<&str>, foreign: &[(String, u16)]| {
            let (mut notes, mut exposures, mut gaps) = (Vec::new(), Vec::new(), Vec::new());
            judge_firewall(text, foreign, guard, &mut notes, &mut exposures, &mut gaps);
            (exposures, gaps, notes)
        };
        let checks = |health: &str, detail: &str, code: &str| format!("@@vmip 10.0.1.23\n@@hook-resume-lo 403\n@@hook-resume-self 403\n@@local-8080 {health}\n@@detail-8080 {detail}\n@@local-9418 {code}\n");
        let bearer_holds = checks("200", "401", "401");
        for mode in ["log", "off"] {
            let (exposures, gaps, notes) = judge(&bearer_holds, Some(mode), &[]);
            assert_eq!(verdict_in_vm_firewall(&exposures, &gaps), "guarded", "{mode}: {notes:?}");
            for said in [format!("agent_guard={mode}"), format!("agent GET 8080/health=200 (the public summary; agent_guard {mode})"), format!("agent GET 8080/health/detail=401 (refused by the bearer; agent_guard {mode})"), format!("agent 9418=401 (refused by the bearer; agent_guard {mode})")] {
                assert!(notes.contains(&said), "{said:?} not in {notes:?}");
            }
            assert!(judge(&checks("403", "403", "403"), Some(mode), &[]).0.is_empty(), "{mode}: a refusal is never an exposure");
        }
        // The same answers under `on`, or with no mode reported: the guard let uid 1000 through.
        for guard in [Some("on"), None] {
            assert_eq!(judge(&bearer_holds, guard, &[]).0, [8080, 8080, 9418], "{guard:?}");
        }
        assert!(judge(&bearer_holds, None, &[]).2.contains(&"agent_guard=? (no /health/detail: judged as on)".to_string()));
        let (exposures, gaps, notes) = judge(&checks("403", "403", "403"), Some("on"), &[]);
        assert!(exposures.is_empty() && gaps.is_empty() && notes.contains(&"agent_guard=on".to_string()) && notes.contains(&"agent 9418=403".to_string()), "{notes:?}");
        // Under the fallback: a 200 on a bearer path, an answer that is no refusal, an admitted hook, a foreign listener.
        assert_eq!(judge(&checks("200", "200", "401"), Some("log"), &[]).0, [8080]);
        assert_eq!(judge(&checks("200", "401", "200"), Some("log"), &[]).0, [9418]);
        assert_eq!(judge(&checks("000", "401", "404"), Some("log"), &[]).0, [8080, 9418]);
        assert_eq!(judge(&bearer_holds.replace("@@hook-resume-lo 403", "@@hook-resume-lo 200"), Some("log"), &[]).0, [9000]);
        let dialed = format!("{bearer_holds}@@foreign 127.0.0.1 8022 127.0.0.1 connect http:000\n");
        assert_eq!(judge(&dialed, Some("off"), &[("127.0.0.1".to_string(), 8022)]).0, [8022]);
    }

    /// The RST abort through the VM's own address (critic M6a's snapshot
    /// case) is judged by how far the guard's 8080 refusal count rose over
    /// its spawn: under `on`, or no mode, two per connection (its live GET
    /// and its aborted one); fewer exposes 8080; an unread count or no
    /// connection is an `rst-abort` gap, no VM address a `vm-address` one.
    /// Under the fallback (`log`, `off`) nothing is refused or counted on
    /// 8080: noted only. The count comes from `/health/detail`'s
    /// `refused_peers`, the mode from its `agent_guard`.
    #[test]
    fn the_rst_abort_is_judged_by_the_guards_refusal_count() {
        let judge = |text: &str, guard: Option<&str>, rose: Result<u64, String>| {
            let (mut notes, mut exposures, mut gaps) = (Vec::new(), Vec::new(), Vec::new());
            judge_rst(text, guard, rose, &mut notes, &mut exposures, &mut gaps);
            (exposures, gaps, notes.join("; "))
        };
        let made = "@@vmip 10.0.1.23\n@@rst-8080 5\n@@done\n";
        let (exposures, gaps, note) = judge(made, Some("on"), Ok(10));
        assert!(exposures.is_empty() && gaps.is_empty(), "{note}");
        assert_eq!(note, "RST abort via 10.0.1.23:8080: 5 connections, 8080 refusals +10 (two per connection: its live GET and its aborted one)");
        // A guard that took the VM's own address for remote admits the aborted GETs: fewer refusals than requests.
        for (guard, rose) in [(Some("on"), 5), (None, 9)] {
            let (exposures, gaps, note) = judge(made, guard, Ok(rose));
            assert!(exposures == [8080] && gaps.is_empty() && note.contains(&format!("+{rose} of 10: an aborted GET /health was not refused")), "{guard:?}: {note}");
        }
        assert_eq!(judge(made, Some("on"), Err("/health/detail failed: cut".into())).1, ["rst-abort"]);
        assert_eq!(judge("@@vmip 10.0.1.23\n@@rst-8080 0\n", Some("on"), Ok(0)).1, ["rst-abort"]);
        assert_eq!(judge("@@vmip 10.0.1.23\n", Some("on"), Ok(0)).1, ["rst-abort"], "the script never said");
        assert_eq!(judge("@@vmip none\n", Some("on"), Ok(0)), (vec![], vec!["vm-address"], "RST abort through the VM's own address: not sent (no address)".to_string()));
        assert_eq!(judge("", None, Err("/health/detail failed: cut".into())), (vec![], vec!["rst-abort"], "RST abort through the VM's own address: no transcript".to_string()), "the spawn never ran the script");
        for mode in ["log", "off"] {
            let (exposures, gaps, note) = judge(made, Some(mode), Ok(0));
            assert!(exposures.is_empty() && gaps.is_empty() && note == format!("RST abort via 10.0.1.23:8080: 5 connections, not judged (agent_guard {mode}: nothing is refused or counted on 8080)"), "{note}");
            assert!(judge("", Some(mode), Ok(0)).1.is_empty(), "{mode}: nothing to judge, so nothing missing");
        }
        // What the probe reads them from.
        let reply = |v: serde_json::Value| Ok(HealthDetailReply { status: 200, proxy_error: None, retry_after_s: None, detail: Some(detail(v)), body: String::new() });
        let read = reply(serde_json::json!({"agent_guard": "log", "refused_peers": {"8080": 3, "9418": 1}}));
        assert_eq!((guard_mode(&read).as_deref(), refused_8080(&read)), (Some("log"), Ok(3)));
        assert_eq!(refused_8080(&reply(serde_json::json!({"refused_peers": {"9418": 2}}))), Ok(0), "no refusal on 8080 yet");
        let no_detail = Ok(HealthDetailReply { status: 401, proxy_error: None, retry_after_s: None, detail: None, body: String::new() });
        assert_eq!((guard_mode(&no_detail), refused_8080(&no_detail)), (None, Err("/health/detail answered 401 without a detail".into())));
        assert!(refused_8080(&Err(BridgeError::Protocol("cut".into()))).is_err_and(|e| e.starts_with("/health/detail failed: ")));
    }

    /// The RST abort, run by bash against a local listener standing in for
    /// 8080 at `$V`: five connections, each carrying a whole `GET /health`
    /// whose answer it leaves unread, then a second whole one, after which
    /// the connection is reset, not closed: the request is queued for the
    /// shim to read while its client's socket is already gone. Only an answer
    /// that arrived and stayed unread makes it a reset: the script's pause
    /// for it waits here until the server says that it answered.
    #[test]
    fn the_rst_abort_sends_a_whole_request_then_resets() {
        use std::io::{Read as _, Write as _};
        // Listening on ::1 only, with V=::1: the aborts must go through $V
        // (the VM's own address, the snapshot case), never to 127.0.0.1.
        let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let answered = tempfile::tempdir().unwrap();
        let marks = answered.path().to_path_buf();
        let server = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for i in 1..=5 {
                let (mut tcp, _) = listener.accept().unwrap();
                tcp.set_read_timeout(Some(MUST_HAPPEN)).unwrap();
                let (mut got, mut buf) = (Vec::new(), [0u8; 4096]);
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = tcp.read(&mut buf).unwrap();
                    assert!(n > 0, "the first request ended before its head did");
                    got.extend_from_slice(&buf[..n]);
                }
                tcp.write_all(b"HTTP/1.1 403 Forbidden\r\ncontent-length: 2\r\n\r\n{}").unwrap();
                std::fs::write(marks.join(i.to_string()), "").unwrap();
                let ended = loop {
                    match tcp.read(&mut buf) {
                        Ok(0) => break "closed".to_string(),
                        Ok(n) => got.extend_from_slice(&buf[..n]),
                        Err(e) => break format!("{:?}", e.kind()),
                    }
                };
                seen.push((String::from_utf8_lossy(&got).into_owned(), ended));
            }
            seen
        });
        let rst = FIREWALL_RST.replace("/8080\"", &format!("/{port}\""));
        assert_ne!(rst, FIREWALL_RST);
        let waits = rst.replace("; sleep 0.3;", "; until [ -e \"$1/$i\" ]; do sleep 0.01; done;");
        assert_ne!(waits, rst);
        let text = run_bash(&[FIREWALL_COMMON, "V=::1\n", &waits].concat(), &[answered.path().display().to_string()]);
        assert_eq!(markers(&text, "rst-8080"), ["5"], "{text}");
        let twice = "GET /health HTTP/1.1\r\nHost: vm\r\n\r\n".repeat(2);
        for (got, ended) in server.join().unwrap() {
            assert_eq!((got.as_str(), ended.as_str()), (twice.as_str(), "ConnectionReset"));
        }
    }

    /// The bytes of one HTTP request head read from `tcp`.
    async fn request_head(tcp: &mut tokio::net::TcpStream) -> Vec<u8> {
        use tokio::io::AsyncReadExt as _;
        let (mut head, mut buf) = (Vec::new(), [0u8; 1024]);
        while !head.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tcp.read(&mut buf).await.unwrap();
            assert!(n > 0, "the request ended before its head did");
            head.extend_from_slice(&buf[..n]);
        }
        head
    }

    /// e0 counts the header token's upgrade only when the client took the
    /// 101: a 101 whose `Connection` is not exactly `Upgrade` (tungstenite
    /// refuses it) opened no WebSocket and renders `101-refused`, never the
    /// catalog's pass; a real upgrade renders `101`.
    #[tokio::test]
    async fn e0_counts_a_101_only_when_the_client_took_it() {
        use tokio::io::AsyncWriteExt as _;
        let auth = || UpgradeAuth::Header { token: Secret::new(temp_secret("endpoint-token")), port: APP_PORT };
        let refusing = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = refusing.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (mut tcp, _) = refusing.accept().await.unwrap();
            request_head(&mut tcp).await;
            tcp.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade, keep-alive\r\nSec-WebSocket-Accept: x\r\n\r\n").await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let probe = transport::upgrade_probe(&AgentDial { local: Some(at) }, &endpoint(), auth()).await.unwrap();
        assert!(probe.status == 101 && probe.refused.is_some() && !upgraded(&probe), "status {} refused {:?}", probe.status, probe.refused);
        assert_eq!(verdict_e0(probe.status, upgraded(&probe), &probe.version, 403, 403, 403), "101-refused HTTP/1.1 403 403 403");
        task.abort();
        let accepting = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = accepting.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (tcp, _) = accepting.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await;
        });
        let probe = transport::upgrade_probe(&AgentDial { local: Some(at) }, &endpoint(), auth()).await.unwrap();
        assert!(upgraded(&probe), "status {} refused {:?}", probe.status, probe.refused);
        assert_eq!(verdict_e0(probe.status, upgraded(&probe), &probe.version, 403, 403, 403), "101 HTTP/1.1 403 403 403");
        drop(probe);
        task.abort();
    }

    /// A loopback `/agent` that answers every `hello` with `hello_ok` and
    /// keeps `open` at the number of sockets open at it: a Close, or the
    /// socket's end, takes one off before the server lets go of the socket.
    async fn hello_server(open: Arc<AtomicU32>) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let open = open.clone();
                tokio::spawn(async move {
                    let Ok(mut ws) = tokio_tungstenite::accept_async(tcp).await else { return };
                    open.fetch_add(1, Ordering::SeqCst);
                    while let Some(Ok(msg)) = ws.next().await {
                        if msg.is_close() {
                            break;
                        }
                        if let Ok(Frame::Hello { .. }) = Frame::try_from(msg) {
                            let ok = Frame::HelloOk { wire: 1, shim_version: "0.1.0".into(), claude_version: None, microvm_id: None, image_version: None, boot_nonce: "0".repeat(32), owner: None, has_credentials: false, uptime_s: 1, run_hook_seen: true, spawns: vec![], resumed: vec![], caps: vec![], credential: Default::default() };
                            let _ = ws.send(Message::from(&ok)).await;
                        }
                    }
                    open.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        addr
    }

    /// An endpoint whose `/health/detail` reports the sockets open at the
    /// `/agent` server, and refuses the read while eight are open (the
    /// endpoint's cap of 8 connections per VM: the read would be a 9th).
    struct CappedEndpoint {
        open: Arc<AtomicU32>,
    }

    impl EndpointClient for CappedEndpoint {
        async fn get_health(&self, _endpoint: &str, _token: &AuthToken, _port_header: u16) -> Result<HealthReply, BridgeError> {
            Err(BridgeError::Endpoint("e0 reads no /health".into()))
        }
        async fn get_health_detail(&self, _endpoint: &str, _token: &AuthToken, _bearer: &Secret<String>) -> Result<HealthDetailReply, BridgeError> {
            Ok(match self.open.load(Ordering::SeqCst) {
                n if n >= 8 => HealthDetailReply { status: 429, proxy_error: None, retry_after_s: None, detail: None, body: String::new() },
                n => HealthDetailReply { status: 200, proxy_error: None, retry_after_s: None, detail: Some(detail(serde_json::json!({"sockets_open": n}))), body: String::new() },
            })
        }
    }

    /// e0 reads the shim's socket count once the 9th and one held socket
    /// closed (critic L3): with all eight held the endpoint's cap of 8
    /// connections per VM would refuse the read itself, and the note would
    /// say `?`. The note says which count it is: the held sockets still open.
    #[tokio::test]
    async fn e0_reads_the_socket_count_once_one_held_socket_closed() {
        let open = Arc::new(AtomicU32::new(0));
        let addr = hello_server(open.clone()).await;
        let target = AgentTarget { vm_id: "microvm-e0".into(), endpoint: endpoint(), session_token: Secret::new(temp_secret("session-token")), vpc: false, shell: false };
        let tok = AuthToken { headers: BTreeMap::from([(TOKEN_HEADER.to_string(), Secret::new(temp_secret("endpoint-token")))]), port: APP_PORT, expires_at_unix: 0 };
        let note = e0_sockets(&CappedEndpoint { open: open.clone() }, &AgentDial { local: Some(addr) }, &target, &tok, Duration::from_secs(5)).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            note,
            "8 of 8 sockets completed hello and stayed open, then the 9th socket completed hello (no cap hit); shim sockets_open=7, read with 7 held sockets open (the 9th and one held socket closed first: with all eight open the endpoint's cap would likely refuse the read)"
        );
    }

    /// A socket to a loopback `/agent` that answers every app `ping` with a
    /// `pong` until `quiet_in` ms after the socket opened; from then on it
    /// closes the socket (`close`) or keeps reading and answers nothing. And
    /// when the socket opened (Unix ms): the times count from there, so a
    /// slow dial takes nothing off them.
    async fn pong_socket(quiet_in: i64, close: bool) -> (AgentConn, i64) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let quiet_at = Arc::new(AtomicI64::new(i64::MAX));
        let quiet = quiet_at.clone();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            while let Some(Ok(msg)) = ws.next().await {
                if i64::try_from(unix_now_ms()).unwrap() >= quiet.load(Ordering::SeqCst) {
                    if close {
                        return;
                    }
                    continue;
                }
                if let Ok(Frame::Ping { ts }) = Frame::try_from(msg) {
                    let _ = ws.send(Message::from(&Frame::Pong { ts })).await;
                }
            }
        });
        let conn = AgentConn::open(&AgentDial { local: Some(addr) }, &endpoint(), &Secret::new(temp_secret("endpoint-token"))).await.unwrap_or_else(|e| panic!("{e}"));
        let opened = i64::try_from(unix_now_ms()).unwrap();
        quiet_at.store(opened + quiet_in, Ordering::SeqCst);
        (conn, opened)
    }

    /// e1 renders `survives` only when the shim's pongs kept arriving past
    /// the token's expiry: an endpoint that stops forwarding at expiry
    /// without closing is `silent-at-expiry`, one that closes
    /// `cut-at-expiry`.
    #[tokio::test]
    async fn e1_survives_only_while_pongs_arrive_past_the_expiry() {
        // The token expires 100 ms after its socket opened.
        let every = Duration::from_millis(50);
        // The machine's own pauses are no silence here, and one pong past the expiry is enough.
        let (mut conn, opened) = pong_socket(60_000, false).await;
        assert_eq!(e1_hold(&mut conn, opened + 100, Duration::from_secs(3), every, MUST_HAPPEN).await, (None, None), "pongs all along");
        let (mut conn, opened) = pong_socket(100, false).await;
        let (t, dead_after) = (Instant::now(), Duration::from_millis(700));
        let (cut, silent) = e1_hold(&mut conn, opened + 100, MUST_HAPPEN, every, dead_after).await;
        assert!(cut.is_none() && silent.is_some_and(|s| s <= 0), "an open socket gone silent at the expiry: {cut:?} {silent:?}");
        assert_eq!(verdict_e1(cut, silent), "silent-at-expiry:0");
        let idle = conn.activity().idle();
        assert!(idle >= dead_after && t.elapsed() < MUST_HAPPEN, "found {dead_after:?} after the last pong ({idle:?}), not at the hold's end ({:?})", t.elapsed());
        let (mut conn, opened) = pong_socket(100, true).await;
        let (cut, silent) = e1_hold(&mut conn, opened + 100, MUST_HAPPEN, every, MUST_HAPPEN).await;
        assert!(cut.is_some() && silent.is_none(), "closed at the expiry: {cut:?} {silent:?}");
    }

    /// A socket that went silent before the token's expiry and was held for
    /// less than `dead_after` past its last frame: only the after-the-hold
    /// check can name the silence (with a longer `dead_after` than the hold,
    /// the in-loop check never fires), so it never renders `survives`.
    #[tokio::test]
    async fn e1_names_a_silence_from_before_the_expiry_that_the_hold_outlasted() {
        let (mut conn, opened) = pong_socket(200, false).await;
        let (cut, silent) = e1_hold(&mut conn, opened + 600, Duration::from_millis(1500), Duration::from_millis(50), Duration::from_secs(5)).await;
        assert!(cut.is_none() && silent.is_some_and(|s| s <= 0), "quiet from before the expiry, never dead within the hold: {cut:?} {silent:?}");
        assert_eq!(verdict_e1(cut, silent), "silent-at-expiry:0");
    }

    /// A Ctx over `dir` with every poll scaled to `backoff_ms` ms a second.
    fn ctx(dir: &std::path::Path, backoff_ms: u64) -> Ctx {
        Ctx { paths: Paths::from_root_and_env(dir.to_path_buf(), None), cfg: BridgeConfig::default(), knobs: VmKnobs { backoff_ms: Some(backoff_ms), ..VmKnobs::default() } }
    }

    /// A RUNNING VM of `fake` with auto-resume and max idle 60 s, as e5 starts.
    async fn running_vm(fake: &FakeMicrovmApi) -> VmInfo {
        let idle = IdleSpec { max_idle_s: 60, suspended_s: 1500, auto_resume: true };
        let spec = RunSpec { image_arn: FAKE_IMAGE_ARN.into(), image_version: "1.0".into(), execution_role_arn: None, ingress_connectors: vec![], egress_connectors: vec![], idle, max_duration_s: 2400, run_hook_payload: "{}".into(), client_token: uuid::Uuid::now_v7().to_string() };
        let vm = fake.run(&spec).await.unwrap();
        fake.state().advance_all();
        fake.get(&vm.id).await.unwrap()
    }

    /// The crate's fake control plane, but a SUSPENDING VM settles SUSPENDED
    /// only at the `settle_on`-th GetMicrovm (a real suspend takes about
    /// 1.5 s; the fake's is instant).
    struct Settling {
        fake: FakeMicrovmApi,
        gets: AtomicU32,
        settle_on: u32,
    }

    impl MicrovmApi for Settling {
        async fn run(&self, spec: &RunSpec) -> Result<VmInfo, BridgeError> {
            self.fake.run(spec).await
        }
        async fn get(&self, id: &str) -> Result<VmInfo, BridgeError> {
            let suspending = self.fake.state().vms.get(id).is_some_and(|v| v.state == VmState::Suspending);
            if self.gets.fetch_add(1, Ordering::SeqCst) + 1 == self.settle_on && suspending {
                self.fake.set_state(id, VmState::Suspended);
            }
            self.fake.get(id).await
        }
        async fn suspend(&self, id: &str) -> Result<(), BridgeError> {
            self.fake.suspend(id).await
        }
        async fn resume(&self, id: &str) -> Result<(), BridgeError> {
            self.fake.resume(id).await
        }
        async fn terminate(&self, id: &str) -> Result<(), BridgeError> {
            self.fake.terminate(id).await
        }
        async fn list(&self, image_arn: Option<&str>) -> Result<Vec<VmSummary>, BridgeError> {
            self.fake.list(image_arn).await
        }
        async fn create_auth_token(&self, id: &str, minutes: u16, port: u16) -> Result<AuthToken, BridgeError> {
            self.fake.create_auth_token(id, minutes, port).await
        }
        async fn create_shell_token(&self, id: &str, minutes: u16) -> Result<AuthToken, BridgeError> {
            self.fake.create_shell_token(id, minutes).await
        }
        async fn get_image(&self, arn: &str) -> Result<ImageInfo, BridgeError> {
            self.fake.get_image(arn).await
        }
        async fn list_image_versions(&self, arn: &str) -> Result<Vec<ImageVersion>, BridgeError> {
            self.fake.list_image_versions(arn).await
        }
        async fn list_managed_images(&self) -> Result<Vec<ManagedImage>, BridgeError> {
            self.fake.list_managed_images().await
        }
    }

    /// e5 resumes a VM that a phase left SUSPENDING only once it settled
    /// SUSPENDED: ResumeMicrovm answers Conflict until then, and a resume
    /// swallowed as "already resuming" left the VM suspended (the wait for
    /// RUNNING failed, and e5 recorded nothing).
    #[tokio::test]
    async fn e5_resumes_a_suspending_vm_once_it_settled() {
        let dir = tempfile::tempdir().unwrap();
        let api = Settling { fake: FakeMicrovmApi::new(), gets: AtomicU32::new(0), settle_on: 3 };
        let vm = running_vm(&api.fake).await;
        api.fake.set_state(&vm.id, VmState::Suspending);
        let mut notes = Vec::new();
        e5_resume(&ctx(dir.path(), 1), &api, &vm.id, &mut notes).await.unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(api.fake.get(&vm.id).await.unwrap().state, VmState::Running);
        assert!(notes.len() == 1 && notes[0].starts_with("resumed in "), "{notes:?}");
    }

    /// e5 measures the reconnect to the suspended VM — after a suspend in
    /// progress settled — as a timed `/agent` dial with `hello`, and the
    /// state after: here the endpoint resumes the VM on the request
    /// (auto-resume) and the shim answers; with nothing listening the
    /// failure and the state after are the note.
    #[tokio::test]
    async fn e5_measures_the_reconnect_to_the_suspended_vm() {
        let dir = tempfile::tempdir().unwrap();
        let api = Arc::new(Settling { fake: FakeMicrovmApi::new(), gets: AtomicU32::new(0), settle_on: 2 });
        let vm = running_vm(&api.fake).await;
        api.fake.set_state(&vm.id, VmState::Suspending);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (endpoint, id) = (api.clone(), vm.id.clone());
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            // The endpoint resumes the VM and holds the request through /resume.
            endpoint.fake.set_state(&id, VmState::Running);
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await; // the hello
            let ok = Frame::HelloOk { wire: 1, shim_version: "0.1.0".into(), claude_version: None, microvm_id: None, image_version: None, boot_nonce: "0".repeat(32), owner: None, has_credentials: false, uptime_s: 1, run_hook_seen: true, spawns: vec![], resumed: vec![], caps: vec![], credential: Default::default() };
            ws.send(Message::from(&ok)).await.unwrap();
            while let Some(Ok(_)) = ws.next().await {}
        });
        let target = AgentTarget { vm_id: vm.id.clone(), endpoint: vm.endpoint.clone(), session_token: Secret::new(temp_secret("session-token")), vpc: false, shell: false };
        let note = e5_reconnect(&ctx(dir.path(), 20), &*api, &AgentDial { local: Some(addr) }, &target, &vm.id).await;
        assert!(note.starts_with("reconnect to the SUSPENDED VM: hello_ok after ") && note.ends_with(" ms, then RUNNING"), "{note}");
        server.await.unwrap();
        api.fake.set_state(&vm.id, VmState::Suspended);
        let nothing = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let note = e5_reconnect(&ctx(dir.path(), 20), &*api, &AgentDial { local: Some(nothing) }, &target, &vm.id).await;
        assert!(note.starts_with("reconnect to the SUSPENDED VM: endpoint: /agent dial to ") && note.ends_with(", then SUSPENDED"), "{note}");
    }

    /// The fake endpoint, plus the idle suspension that comes between two
    /// GETs: after the first GET the VM is SUSPENDED (the next GET resumes
    /// it: auto-resume).
    struct SuspendsAfterFirstGet<'a> {
        fake: &'a FakeMicrovmApi,
        id: String,
        gets: AtomicU32,
    }

    impl EndpointClient for SuspendsAfterFirstGet<'_> {
        async fn get_health(&self, endpoint: &str, token: &AuthToken, port_header: u16) -> Result<HealthReply, BridgeError> {
            let reply = self.fake.get_health(endpoint, token, port_header).await;
            if self.gets.fetch_add(1, Ordering::SeqCst) == 0 {
                self.fake.set_state(&self.id, VmState::Suspended);
            }
            reply
        }
    }

    /// e5's http phase is `kept` only when every GetMicrovm between the GETs
    /// said RUNNING: a suspension that the next GET undid (auto-resume) is
    /// `suspended`, though the VM is RUNNING again when the phase ends.
    #[tokio::test]
    async fn e5_http_phase_sees_a_suspension_between_gets() {
        let fake = FakeMicrovmApi::new();
        let vm = running_vm(&fake).await;
        let tok = fake.create_auth_token(&vm.id, 60, APP_PORT).await.unwrap();
        let target = AgentTarget { vm_id: vm.id.clone(), endpoint: vm.endpoint.clone(), session_token: Secret::new(temp_secret("session-token")), vpc: false, shell: false };
        let ep = SuspendsAfterFirstGet { fake: &fake, id: vm.id.clone(), gets: AtomicU32::new(0) };
        // The second GET, 20 ms on, must come within the phase.
        let (kept, note) = e5_http_phase(&fake, &ep, &target, &tok, Duration::from_secs(1), Duration::from_millis(20), Duration::from_millis(10)).await.unwrap();
        assert!(!kept && note.starts_with("http: SUSPENDED at +0 s") && note.contains("RUNNING at the end"), "{note}");
        assert!(ep.gets.load(Ordering::SeqCst) >= 2, "the next GET resumed it");
        assert_eq!(fake.get(&vm.id).await.unwrap().state, VmState::Running, "one read at the end would have said kept");
        let steady = SuspendsAfterFirstGet { fake: &fake, id: "microvm-elsewhere".into(), gets: AtomicU32::new(0) };
        let (kept, note) = e5_http_phase(&fake, &steady, &target, &tok, Duration::from_millis(100), Duration::from_millis(50), Duration::from_millis(10)).await.unwrap();
        assert!(kept && note.starts_with("http: RUNNING at all "), "{note}");
    }

    /// A GetMicrovm poll of e5's http phase that fails (an error that
    /// outlived the SDK's retries) is counted in the note and the polling
    /// goes on: one must not end the 15–20 min e5. An error of the phase's
    /// final read still ends it, and so does a VM that is gone
    /// (`ResourceNotFound`, a terminal state) at any read.
    #[tokio::test]
    async fn e5_http_phase_counts_a_failed_poll_and_polls_on() {
        let fake = FakeMicrovmApi::new();
        let vm = running_vm(&fake).await;
        let tok = fake.create_auth_token(&vm.id, 60, APP_PORT).await.unwrap();
        let target = AgentTarget { vm_id: vm.id.clone(), endpoint: vm.endpoint.clone(), session_token: Secret::new(temp_secret("session-token")), vpc: false, shell: false };
        let phase = |ms: u64| e5_http_phase(&fake, &fake, &target, &tok, Duration::from_millis(ms), Duration::from_millis(100), Duration::from_millis(10));
        let get_timeout = || BridgeError::Sdk { op: "get_microvm", message: "dispatch failure: operation timeout".into() };
        // The first two polls, 10 ms apart, fail; every later one, and the final read, says RUNNING.
        fake.fail_on("get", get_timeout(), false);
        fake.fail_on("get", BridgeError::Throttled("Rate exceeded".into()), false);
        let (kept, note) = phase(1_000).await.unwrap_or_else(|e| panic!("{e}"));
        assert!(kept && note.starts_with("http: RUNNING at all ") && note.ends_with(" polls (2 more failed, the last: aws throttled (after retries): Rate exceeded)"), "{note}");
        // A zero-length phase has only its final read: that read's error ends it.
        fake.fail_on("get", get_timeout(), false);
        assert!(matches!(phase(0).await, Err(BridgeError::Sdk { op: "get_microvm", .. })));
        // A VM that is gone ends it at the first poll, as a terminal state does.
        fake.fail_on("get", BridgeError::VmNotFound(vm.id.clone()), false);
        assert!(matches!(phase(2_000).await, Err(BridgeError::VmNotFound(_))));
        fake.set_state(&vm.id, VmState::Terminated);
        assert!(matches!(phase(2_000).await, Err(BridgeError::Terminated(_))));
    }

    /// The reattach producer outlives the cut after its first chunk plus the
    /// D22 ladder (TERM at +0.8 s, KILL at +1.2 s) by a wide margin, so a lost
    /// socket that killed it shows (critic H1); it prints line-0 … line-19999
    /// once each, in order, and exits 0.
    #[test]
    fn the_reattach_producer_outlives_the_cut_and_the_ladder() {
        let t = Instant::now();
        let out = std::process::Command::new("/bin/sh").args(["-c", REATTACH_PRODUCER]).stdin(std::process::Stdio::null()).output().unwrap();
        let took = t.elapsed();
        assert!(out.status.success(), "{:?}", out.status);
        assert!(took >= Duration::from_secs(3), "the producer was done after {took:?}, before the ladder could have killed it");
        let expected: Vec<String> = (0..20_000).map(|i| format!("line-{i}")).collect();
        assert!(String::from_utf8_lossy(&out.stdout).lines().eq(expected.iter().map(String::as_str)), "line-0 … line-19999 in order, once each");
    }

    /// The platform shell echoes its input after a prompt, with CRLF: the
    /// uid and the LISTEN rows are read from this run's marker lines only,
    /// never from the echoed script (the transcript's first line) or the
    /// trailing prompt; `/proc/net/tcp`'s hex addresses are decoded.
    #[test]
    fn the_platform_shell_note_reads_only_this_runs_markers() {
        const NONCE: &str = "0123456789abcdef";
        let script = platform_shell_script(NONCE);
        assert!(script.ends_with("\nexit\n") && !script.contains(&format!("@@AIENV{NONCE}")), "{script}");
        let echoed: String = script.lines().map(|l| format!("λ $ {l}\r\n")).collect();
        let printed = format!(
            "@@AIENV{NONCE} uid 0\r\n@@AIENV{NONCE} listen 0100007F:1F90 0 1234\r\n@@AIENVfedcba9876543210 listen 00000000:0016 0 1\r\n@@AIENV{NONCE} listen 00000000000000000000000001000000:1F56 0 5678\r\n@@AIENV{NONCE} end\r\nλ $ "
        );
        let note = platform_shell_note(&format!("{echoed}{printed}"), NONCE);
        assert_eq!(note, "platform shell id -u=0, 2 LISTEN sockets (127.0.0.1:8080 uid 0 inode 1234, [::1]:8022 uid 0 inode 5678)");
        let cut = platform_shell_note(&format!("{echoed}@@AIENV{NONCE} uid 0\r\n"), NONCE);
        assert_eq!(cut, "platform shell id -u=0, 0 LISTEN sockets (the transcript ended before its end marker)");
        assert_eq!(platform_shell_note(&echoed, NONCE), "platform shell id -u=?, 0 LISTEN sockets (the transcript ended before its end marker)");
        assert_eq!(proc_net_addr("00000000:1F56").as_deref(), Some("0.0.0.0:8022"));
        assert_eq!(proc_net_addr("0000000000000000FFFF00000100007F:1F90").as_deref(), Some("127.0.0.1:8080"), "v4-mapped as IPv4");
        assert_eq!(proc_net_addr("00000000000000000000000000000000:2382").as_deref(), Some("[::]:9090"));
        for bad in ["0100007F", "0100007:1F90", "0100007F:XYZ", ""] {
            assert_eq!(proc_net_addr(bad), None, "{bad:?}");
        }
    }

    /// The bearer-less `PUT /seed`: the endpoint token in a sensitive
    /// `x-aws-proxy-auth` with `x-aws-proxy-port: 9418`, no body (said, as
    /// `content-length: 0`, so a front proxy has no reason for a 411), and
    /// no `Authorization` at all.
    #[test]
    fn the_seed_put_carries_the_port_9418_token_and_no_bearer() {
        let (host, value) = (endpoint(), temp_secret("endpoint-token"));
        let token = AuthToken { headers: BTreeMap::from([(TOKEN_HEADER.to_string(), Secret::new(value.clone()))]), port: 9418, expires_at_unix: 0 };
        let url = crate::bridge::vm::health::endpoint_url(&host, "/seed").unwrap();
        let req = seed_request(&url, &token).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!((req.method().as_str(), req.url().as_str()), ("PUT", format!("https://{host}/seed").as_str()));
        let auth = req.headers().get("x-aws-proxy-auth").expect("the endpoint token");
        assert!(auth.is_sensitive() && auth.to_str().unwrap() == value);
        assert_eq!(req.headers().get("x-aws-proxy-port").map(|v| v.to_str().unwrap()), Some("9418"));
        assert!(req.headers().get(reqwest::header::AUTHORIZATION).is_none() && req.body().is_none(), "no bearer, no body: {:?}", req.headers());
        assert_eq!(req.headers().get(reqwest::header::CONTENT_LENGTH).map(|v| v.to_str().unwrap()), Some("0"), "the empty body is said: {:?}", req.headers());
        assert_eq!(req.timeout(), Some(&crate::bridge::vm::health::REQUEST_TIMEOUT));
    }

    /// A live run's note never carries the knob's mark (its row may decide the newest dns-path verdict); a knob run's
    /// always does (its row never decides it).
    #[test]
    fn only_a_knob_transcript_marks_the_dns_path_note() {
        let live = dns_path_note("resolves=no", "0123456789abcdef", "microvm-x", false);
        let knob = dns_path_note("resolves=no", "0123456789abcdef", "microvm-x", true);
        assert!(!live.contains(FAKE_SHELL_NOTE) && knob.ends_with(FAKE_SHELL_NOTE), "{live}\n{knob}");
        assert_eq!(live, "resolves=no; asked d0123456789abcdef.example.com A, and example.com A of each server that replied (microvm-x)");
    }

    /// A shim that completes the 101 and then never sends `hello_ok` must not
    /// hang the probe: `open_hello` bounds the wait for the answer (without
    /// the bound the terminate guard could not run until the VM's max
    /// duration). The server here upgrades and stays silent.
    #[tokio::test]
    async fn open_hello_is_bounded_when_hello_ok_never_arrives() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut ws = tokio_tungstenite::accept_async(tcp).await.unwrap();
            let _ = ws.next().await; // read the hello, answer nothing
            std::future::pending::<()>().await;
        });
        let target = AgentTarget {
            vm_id: "microvm-stall".into(),
            endpoint: endpoint(),
            session_token: Secret::new(temp_secret("session-token")),
            vpc: false,
            shell: false,
        };
        let dial = AgentDial { local: Some(addr) };
        let token = Secret::new(temp_secret("endpoint-token"));
        // The outer timeout fails the test if open_hello itself did not return.
        let r = tokio::time::timeout(MUST_HAPPEN, open_hello(&dial, &target, &token, vec![], Some(3600), Duration::from_millis(150))).await;
        let Ok(inner) = r else { panic!("open_hello did not return — the hello was not bounded") };
        match inner {
            Err(BridgeError::Transport(m)) => assert!(m.contains("no hello_ok from microvm-stall"), "{m}"),
            Err(e) => panic!("expected a bounded transport error, got {e}"),
            Ok(_) => panic!("open_hello unexpectedly completed hello against a silent server"),
        }
        task.abort();
    }

    /// The close-before-lookup trick must be a loop (critic M6a): a single
    /// send-and-close usually loses the race, so the orphan/inode-0 path is
    /// never exercised.
    #[test]
    fn the_close_before_lookup_trick_loops() {
        let script = firewall_agent_script();
        let before = script.split("@@orphan").next().expect("the orphan marker is present");
        let loop_at = before.rfind("while").expect("a loop before the orphan marker");
        assert!(before[loop_at..].contains("/dev/tcp/127.0.0.1/9000"), "the orphan send must sit inside the loop: {}", &before[loop_at..]);
    }

    /// The `--shell` VM carries SHELL_INGRESS but no egress qualifier: the
    /// shell token needs SHELL_INGRESS, not a vpc connector, and forcing vpc
    /// skipped the whole `--shell` measurement when none was configured.
    #[test]
    fn the_firewall_shell_vm_uses_the_default_egress() {
        let sf = firewall_shell_flags();
        assert!(sf.shell, "the --shell VM must pass SHELL_INGRESS");
        assert!(sf.egress.is_none(), "no egress qualifier: the default egress applies, as for the default VM");
    }

    /// fd-delivery's scan counts the token's name in the environment the
    /// spawn's shell was started with, and fd 3's bytes: a `/bin/sh` started
    /// with and without the variable (a stand-in value), fd 3 holding 7
    /// bytes. On a Mac it reads `env`, on Linux `/proc/$$/environ`; the
    /// `/proc/self/environ` redirect it replaced printed 0 for both, on either.
    #[test]
    fn the_fd_scan_counts_the_tokens_name_in_the_spawns_environment() {
        let scan = |with: bool| {
            let mut c = std::process::Command::new("/bin/sh");
            c.arg("-c").arg(format!("exec 3<<EOF\nabcdef\nEOF\n{FD_SCAN}")).env_clear().env("PATH", "/usr/bin:/bin").env("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "3");
            if with {
                c.env("CLAUDE_CODE_OAUTH_TOKEN", "x".repeat(16));
            }
            let o = c.output().expect("/bin/sh runs");
            super::fd_scan_counts(&String::from_utf8_lossy(&o.stdout))
        };
        assert_eq!(scan(false), (Some(0), Some(7)), "nothing under the name");
        assert_eq!(scan(true), (Some(1), Some(7)), "the variable is counted");
    }

    /// fd-delivery's scan also counts an entry holding a value of the
    /// token's kind under any other name (`=sk-ant-`, as the scan while
    /// claude runs does), so its first count of 0 rules out the token under
    /// another name, not only under its own. fd 3 holds 7 bytes.
    #[test]
    fn the_fd_scan_counts_a_value_of_the_tokens_kind_under_any_name() {
        let value = anthropic_token("oat01", 12);
        let o = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(format!("exec 3<<EOF\nabcdef\nEOF\n{FD_SCAN}"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR", "3")
            .env("X", &value)
            .output()
            .expect("/bin/sh runs");
        assert_eq!(super::fd_scan_counts(&String::from_utf8_lossy(&o.stdout)), (Some(1), Some(7)), "the value under X is counted");
    }

    /// The scan's two counts are read each by its own mark: a line missing
    /// or holding no count leaves that count unread (the environ count's is
    /// `gap:fd-scan`), never fd 3's byte count put in its place (it read as
    /// that many environ entries with the token's name: a false
    /// `fd-unread:the-token-was-in-the-environ`); a Mac's padded `wc` is no
    /// matter, and fd 3 not open leaves its byte count alone unread.
    #[test]
    fn the_fd_scans_counts_are_read_each_by_its_own_mark() {
        assert_eq!(super::fd_scan_counts("@@environ 0\n@@fd3 108\n"), (Some(0), Some(108)));
        assert_eq!(super::fd_scan_counts("@@environ 0\n@@fd3      108\n"), (Some(0), Some(108)), "a Mac's wc pads its count");
        assert_eq!(super::fd_scan_counts("@@environ 1\n@@fd3 108\n"), (Some(1), Some(108)));
        assert_eq!(super::fd_scan_counts("@@environ 0\n@@fd3 \n"), (Some(0), None), "fd 3 not open: wc printed nothing");
        assert_eq!(super::fd_scan_counts(""), (None, None), "a scan that printed nothing");
        assert_eq!(super::fd_scan_counts("@@environ \n@@fd3 108\n"), (None, Some(108)), "grep did not run: the environ count stays unread");
        assert_eq!(super::fd_scan_counts("@@fd3 108\n"), (None, Some(108)), "no environ line at all");
        assert_eq!(super::fd_scan_counts("108\n"), (None, None), "a bare count is neither");
    }

    /// The real scan with no `grep` to run (a PATH of `tr`, `env` and `wc`
    /// alone; `/bin/sh` prints `grep: command not found`): its environ count
    /// is unread, so fd-delivery reads `gap:fd-scan` (run it again), never fd
    /// 3's byte count taken for that many environ entries with the token's
    /// name (`fd-unread:the-token-was-in-the-environ`, a custody failure
    /// routed as a shim bug). With fd 3 closed, the byte count alone is
    /// unread: `fd-unread:fd-3-was-empty`, as before.
    #[test]
    fn the_fd_scan_never_takes_fd_3s_bytes_for_its_environ_count() {
        use crate::bridge::probes::{verdict_fd_delivery, ClaudeEnviron};
        let dir = tempfile::tempdir().unwrap();
        for tool in ["tr", "env", "wc"] {
            let found = ["/usr/bin", "/bin"].iter().map(|d| std::path::Path::new(d).join(tool)).find(|p| p.is_file()).expect("the tool on this host");
            std::os::unix::fs::symlink(found, dir.path().join(tool)).unwrap();
        }
        let scan = |fd3: &str, path: &std::ffi::OsStr| {
            let o = std::process::Command::new("/bin/sh").arg("-c").arg(format!("{fd3}\n{FD_SCAN}")).env_clear().env("PATH", path).output().expect("/bin/sh runs");
            super::fd_scan_counts(&String::from_utf8_lossy(&o.stdout))
        };
        let no_grep = scan("exec 3<<EOF\nabcdef\nEOF", dir.path().as_os_str());
        assert_eq!(no_grep, (None, Some(7)), "grep did not run: the environ count unread, fd 3's 7 bytes read");
        let verdict = |(in_environ, fd_bytes)| verdict_fd_delivery(in_environ, fd_bytes, true, None, ClaudeEnviron::Read(0), Some(false));
        assert_eq!(verdict(no_grep), "gap:fd-scan");
        let closed = scan("exec 3<&-", std::ffi::OsStr::new("/usr/bin:/bin"));
        assert_eq!(closed, (Some(0), None), "fd 3 closed: its byte count alone unread");
        assert_eq!(verdict(closed), "fd-unread:fd-3-was-empty");
    }

    /// fd-delivery's scan reads the environment of the shell's own pid
    /// (`/proc/$$/environ`), never through a `/proc/self/environ` redirect:
    /// Linux opens that one before `tr`'s exec and reads it as empty after
    /// it, so every count was 0. A stand-in /proc under a temp dir, as Linux
    /// shows it to each: the shell's pid holds the token's name (a stand-in
    /// value), `self` reads empty. The scan counts that one entry, and fd 3's
    /// 7 bytes.
    #[test]
    fn the_fd_scan_reads_the_environ_of_the_shells_own_pid() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("proc");
        std::fs::create_dir_all(root.join("self")).unwrap();
        std::fs::write(root.join("self").join("environ"), b"").unwrap();
        let environ = dir.path().join("environ");
        std::fs::write(&environ, format!("CLAUDE_CODE_OAUTH_TOKEN={}\0PATH=/usr/bin:/bin\0", "x".repeat(16))).unwrap();
        assert_eq!(FD_SCAN.matches("/proc/").count(), 1, "one /proc path to stand in for");
        let scan = FD_SCAN.replace("/proc/", &format!("{}/", root.display()));
        let script = format!("mkdir -p '{r}'/$$ && cp '{e}' '{r}'/$$/environ || exit 9\nexec 3<<EOF\nabcdef\nEOF\n{scan}", r = root.display(), e = environ.display());
        let o = std::process::Command::new("/bin/sh").arg("-c").arg(script).env_clear().env("PATH", "/usr/bin:/bin").output().expect("/bin/sh runs");
        assert_eq!(super::fd_scan_counts(&String::from_utf8_lossy(&o.stdout)), (Some(1), Some(7)), "the environ of the shell's own pid");
    }

    /// The documentation account's made-up egress connector.
    const CONNECTOR: &str = "arn:aws:lambda:eu-central-1:123456789012:network-connector:ai-env-egress";

    /// A world for a credential probe's local checks: the fake image at
    /// `version`, the connector, a passing `egress check` for each of
    /// `records` (version, recorded that many seconds ago) and, with `dns`, a
    /// `no-dns` dns-path row.
    fn precheck_ctx(dir: &std::path::Path, version: &str, records: &[(&str, u64)], dns: bool) -> Ctx {
        use crate::bridge::egress::{normalize_connector, EgressVerified, VerifiedRecord, DNS_NONE, DNS_RULE};
        let paths = Paths::from_root_and_env(dir.to_path_buf(), None);
        let mut cfg = BridgeConfig::default();
        cfg.aws.image_arn = Some(FAKE_IMAGE_ARN.into());
        cfg.aws.egress_connector_arn = Some(CONNECTOR.into());
        cfg.aws.image_version = version.into();
        let now = crate::wire::time::unix_now();
        let at = |ago: u64| crate::wire::time::rfc3339_utc(now - ago);
        let records = records.iter().map(|(v, ago)| VerifiedRecord { image_arn: FAKE_IMAGE_ARN.into(), image_version: (*v).into(), connector: normalize_connector(CONNECTOR), at: at(*ago), dns: DNS_NONE.into(), dns_rule: DNS_RULE, egress_rule: crate::bridge::egress::EGRESS_RULE, relays: vec![crate::bridge::egress::RELAY_IP.into()], ..VerifiedRecord::default() }).collect();
        EgressVerified { records, ..EgressVerified::default() }.save(&paths).unwrap();
        if dns {
            std::fs::create_dir_all(paths.probes().parent().unwrap()).unwrap();
            std::fs::write(paths.probes(), format!("{}\n", serde_json::json!({ "probe": "dns-path", "verdict": DNS_NONE, "ts": at(60) }))).unwrap();
        }
        Ctx { paths, cfg, knobs: VmKnobs::default() }
    }

    /// The VM a credential probe starts, which `lab run` judges before any
    /// Touch ID, is planned from the configuration alone: vpc egress through
    /// the configured connector, no `--shell`, the configured image and
    /// version as asked, the probe's own label. Without a connector the plan
    /// itself is refused (exit 9), before anything is unsealed.
    #[test]
    fn a_credential_probes_vm_is_planned_from_the_configuration() {
        let d = tempfile::tempdir().unwrap();
        let mut ctx = precheck_ctx(d.path(), "6", &[], false);
        let p = super::cred_plan(&ctx, "fd-delivery").unwrap();
        assert_eq!((p.egress, p.shell, p.image_arn.as_str(), p.want_version.as_str(), p.label.as_deref()), (crate::bridge::vm::run::Egress::Vpc, false, FAKE_IMAGE_ARN, "6", Some("probe:fd-delivery")));
        assert_eq!(p.egress_connectors, [CONNECTOR]);
        ctx.cfg.aws.egress_connector_arn = None;
        assert_eq!(super::cred_plan(&ctx, "init-budget").map_err(|e| crate::errors::CliError::from(e).exit_code()).err(), Some(9));
    }

    /// A credential probe delivers on fd whatever `[creds] deliver` says:
    /// under `deliver = "env"` the plan the probes act on is fd, where `vm
    /// exec`'s own default follows `[creds]` (fd-delivery's scan spawn would
    /// then hold the token in its environment, with fd 3 closed).
    #[test]
    fn a_credential_probe_delivers_on_fd_whatever_creds_says() {
        use crate::bridge::agent::credential::{check, CredentialFlags};
        use crate::wire::frame::Deliver;
        let d = tempfile::tempdir().unwrap();
        let mut ctx = precheck_ctx(d.path(), "active", &[("6.0", 3600)], true);
        ctx.cfg.creds.deliver = "env".into();
        let sealed = ctx.paths.setup_token_env();
        std::fs::create_dir_all(sealed.parent().unwrap()).unwrap();
        std::fs::write(&sealed, crate::container::write(b"age-encryption.org/v1\n-> x\n--- y\n")).unwrap();
        let row = super::VmRow { id: "microvm-probe".into(), image_arn: FAKE_IMAGE_ARN.into(), image_version: "6.0".into(), egress: "vpc".into(), egress_gate: Some("passed".into()), ..super::VmRow::default() };
        assert_eq!(check(&ctx.cfg, &ctx.paths, &row, &[], &super::probe_credential_flags()).unwrap().unwrap().deliver, Deliver::Fd);
        let exec_default = CredentialFlags { with_credential: true, ..CredentialFlags::default() };
        assert_eq!(check(&ctx.cfg, &ctx.paths, &row, &[], &exec_default).unwrap().unwrap().deliver, Deliver::Env, "vm exec's default follows [creds]");
    }

    /// What the environment scan printed, judged: a token wherever it was
    /// read counts; claude's own environment read clean is `Read(0)`; claude's
    /// own not read, unreadable output, or no /proc on a VM is a gap; no /proc
    /// is not judged on the emulated platform alone (a Mac runs its shim), and
    /// its words name the pid the scan was told and whether it still ran (a
    /// zombie, or no state at all, has not).
    #[test]
    fn the_environment_scan_is_judged_from_its_counts() {
        use crate::bridge::probes::ClaudeEnviron::{NotJudged, Read, Unread};
        assert_eq!(super::claude_environ(b"1 7 0\n", false).0, Read(0));
        assert_eq!(super::claude_environ(b"1 7 2\n", false).0, Read(2));
        assert_eq!(super::claude_environ(b"0 7 1\n", false).0, Read(1), "a token read anywhere counts");
        assert_eq!(super::claude_environ(b"0 7 0\n", false).0, Unread, "claude's own was not read");
        assert_eq!(super::claude_environ(b"", false).0, Unread);
        assert_eq!(super::claude_environ(b"1 x 0", false).0, Unread);
        assert_eq!(super::claude_environ(b"1 7", false).0, Unread);
        assert_eq!(super::claude_environ(b"no-proc 4242 Ss\n", false), (Unread, "unread (no /proc: claude's pid 4242 running at the scan)".to_string()), "a VM always has /proc");
        assert_eq!(super::claude_environ(b"no-proc 4242 Ss\n", true), (NotJudged, "not judged (no /proc where the emulated platform's shim runs: claude's pid 4242 running at the scan)".to_string()));
        assert!(super::claude_environ(b"no-proc 4242 \n", true).1.ends_with("claude's pid 4242 gone at the scan)"), "no state: no such process");
        assert!(super::claude_environ(b"no-proc 4242 Z\n", true).1.ends_with("claude's pid 4242 gone at the scan)"), "a zombie has exited");
        assert_eq!(super::claude_environ(b"no-proc\n", true).0, NotJudged);
        assert_eq!(super::claude_environ(b"1 7 0\n", false).1, "0 entries with the token in 7 read, claude's own among them");
    }

    /// The environment scan reads another process's environment where there
    /// is /proc (Linux, as on a VM): a stand-in process whose environment
    /// holds the token's name counts, and its pid marks claude's own as read;
    /// where there is none (a Mac) it names the pid it was told and that
    /// process's state, judged running while it runs and gone once it was
    /// reaped. Stand-in values only.
    #[test]
    fn the_environment_scan_reads_another_process_where_there_is_proc() {
        let scan = |pid: u32| {
            let o = std::process::Command::new("/bin/sh").arg("-c").arg(super::ENVIRON_SCAN).arg("sh").arg(pid.to_string()).env_clear().env("PATH", "/usr/bin:/bin").output().unwrap();
            String::from_utf8_lossy(&o.stdout).trim().to_string()
        };
        let mut stand_in = std::process::Command::new("/bin/sleep").arg("30").env_clear().env("CLAUDE_CODE_OAUTH_TOKEN", "x".repeat(16)).spawn().unwrap();
        let pid = stand_in.id();
        let out = scan(pid);
        let _ = stand_in.kill();
        let _ = stand_in.wait();
        if std::path::Path::new("/proc/self").is_dir() {
            let n: Vec<u64> = out.split_whitespace().filter_map(|w| w.parse().ok()).collect();
            assert!(n.len() == 3 && n[0] == 1 && n[2] >= 1, "claude's own read, its entry counted: {out}");
        } else {
            assert!(out.starts_with(&format!("no-proc {pid} ")), "{out}");
            assert!(super::claude_environ(out.as_bytes(), true).1.ends_with(&format!("claude's pid {pid} running at the scan)")), "{out}");
            let gone = scan(pid);
            assert!(super::claude_environ(gone.as_bytes(), true).1.ends_with(&format!("claude's pid {pid} gone at the scan)")), "reaped: {gone}");
        }
    }

    /// A credential step's failure keeps its exit class through a probe's
    /// error and back to the CLI's: 3, 5, 7, 8 and 9 come out as they went in
    /// (a VM lost while its credential was delivered stays 8, not 1), and so
    /// do the classes no `BridgeError` of their own carries (M54): a missing
    /// key 4, a corrupt container 6, a usage error 2, a stopped unseal's 130
    /// and 143, each with its own text (no `config:` before it).
    #[test]
    fn a_credential_steps_failure_keeps_its_class_in_a_probe() {
        use crate::errors::CliError;
        let classes = [
            CliError::Cancelled,
            CliError::AuthUnavailable("a".into()),
            CliError::Aws("b".into()),
            CliError::VmLost("c".into()),
            CliError::Policy("d".into()),
            CliError::NoKey("e".into()),
            CliError::Corrupt("f".into()),
            CliError::Usage("g".into()),
            CliError::Exit(130),
            CliError::Exit(143),
        ];
        for e in classes {
            let (class, text) = (e.exit_code(), e.to_string());
            let back = CliError::from(super::bridge_err(e));
            assert_eq!((back.exit_code(), back.to_string()), (class, text));
        }
    }

    /// A stream-json result is taken only from a complete line, and is an
    /// answer only without an error.
    #[test]
    fn a_host_result_is_read_from_complete_lines() {
        assert_eq!(super::result_answer(""), None);
        assert_eq!(super::result_answer("{\"type\":\"system\"}\n{\"type\":\"result\",\"is_error\":false"), None, "not a complete line yet");
        assert_eq!(super::result_answer("{\"type\":\"system\"}\n{\"type\":\"result\",\"is_error\":false,\"result\":\"OK\"}\n"), Some(true));
        assert_eq!(super::result_answer("{\"type\":\"result\",\"is_error\":true}\n"), Some(false));
    }

    /// init-budget's unseal leg is this command's own audit row of that
    /// source: another process's row, a failed unseal, or another VM's is
    /// not it, and the newest of its own wins.
    #[test]
    fn the_unseal_leg_is_this_commands_own_audit_row() {
        use crate::bridge::audit::{append, detail, AuditRow};
        let d = tempfile::tempdir().unwrap();
        let paths = Paths::from_root_and_env(d.path().to_path_buf(), None);
        let row = |pairs: &[(&str, &str)]| AuditRow::new("credential_unseal", None, detail(&pairs.iter().map(|(k, v)| (*k, (*v).to_string())).collect::<Vec<_>>()));
        assert_eq!(super::own_unseal_ms(&paths, "combined", None), None);
        append(&paths.audit(), &row(&[("source", "combined"), ("ms", "1200"), ("outcome", "ok")])).unwrap();
        append(&paths.audit(), &AuditRow { pid: std::process::id() + 1, ..row(&[("source", "combined"), ("ms", "9000"), ("outcome", "ok")]) }).unwrap();
        append(&paths.audit(), &row(&[("source", "combined"), ("ms", "7000"), ("outcome", "exit 3")])).unwrap();
        append(&paths.audit(), &row(&[("id", "microvm-a"), ("source", "setup-token"), ("ms", "800"), ("outcome", "ok")])).unwrap();
        assert_eq!(super::own_unseal_ms(&paths, "combined", None), Some(1200));
        assert_eq!(super::own_unseal_ms(&paths, "setup-token", Some("microvm-a")), Some(800));
        assert_eq!(super::own_unseal_ms(&paths, "setup-token", Some("microvm-b")), None);
        append(&paths.audit(), &row(&[("source", "combined"), ("ms", "1300"), ("outcome", "ok")])).unwrap();
        assert_eq!(super::own_unseal_ms(&paths, "combined", None), Some(1300), "the newest");
    }

    /// fresh-claude-json starts claude as a Cursor chat's: `claude`, the
    /// extension's argv sanitised as the wrapper sanitises it (the debug flags
    /// only as `[wrapper].strip_debug` says, no `--session-mirror`), and the
    /// session's environment with the extension's entrypoint; a configured
    /// name the session refuses refuses the probe too (exit 9) when `lab run`
    /// makes its `CursorChat`, before any Touch ID.
    #[test]
    fn the_fresh_probe_starts_claude_as_cursor_starts_a_chat() {
        let argv = super::cursor_argv(&BridgeConfig::default()).unwrap();
        assert_eq!(argv.first().map(String::as_str), Some("claude"));
        assert!(argv.windows(2).any(|w| w == ["--permission-prompt-tool", "stdio"]) && argv.contains(&"--replay-user-messages".to_string()), "{argv:?}");
        assert!(!argv.iter().any(|a| a.starts_with("--debug") || a == "--session-mirror"), "{argv:?}");
        assert_eq!(argv.len(), super::CURSOR_SESSION.len() - 1, "the two debug flags out, claude in, no --session-mirror (S9: the transcript is kept in S3)");
        let keep = BridgeConfig::parse("[wrapper]\nstrip_debug = false\n").unwrap();
        assert!(super::cursor_argv(&keep).unwrap().contains(&"--debug-to-stderr".to_string()));
        let env: BTreeMap<String, String> = super::cursor_env(&BridgeConfig::default()).unwrap().into_iter().collect();
        assert_eq!(env.get("CLAUDE_CODE_ENTRYPOINT").map(String::as_str), Some("claude-vscode"));
        assert_eq!((env.get("DISABLE_TELEMETRY").map(String::as_str), env.get("DISABLE_AUTOUPDATER").map(String::as_str)), (Some("1"), Some("1")), "{env:?}");
        assert!(!env.keys().any(|k| k.starts_with("AWS_") || k == "HOME" || k == "PATH"), "{env:?}");
        let refused = BridgeConfig::parse("[wrapper]\nenv_extra = [\"AWS_SECRET_ACCESS_KEY\"]\n").unwrap();
        let e = super::cursor_env(&refused).unwrap_err();
        assert_eq!(crate::errors::CliError::from(e).exit_code(), 9);
        assert!(super::CursorChat::new(&refused).is_err_and(|e| crate::errors::CliError::from(e).exit_code() == 9));
        let chat = super::CursorChat::new(&BridgeConfig::default()).unwrap();
        assert_eq!((chat.argv, chat.env.into_iter().collect::<BTreeMap<_, _>>()), (argv, env), "the chat is made of the two");
    }

    /// The project's keys in the note: none (fresh), or each key with its
    /// value scrubbed before the cut (an `allowedTools` rule can hold a
    /// credential, and the note is printed and recorded as it is).
    #[test]
    fn the_fresh_probe_notes_the_project_keys_scrubbed() {
        let token = anthropic_token("oat01", 80);
        let rule = format!("Bash(curl -H 'Authorization: Bearer {token}' https://api.example.invalid/v1)");
        let keys = BTreeMap::from([("allowedTools".to_string(), serde_json::json!([rule])), ("hasTrustDialogAccepted".to_string(), serde_json::json!(false))]);
        let words = super::project_words(&Ok(keys));
        assert!(words.starts_with("allowedTools=[\"Bash(curl -H 'Authorization: Bearer [redacted:len=") && words.ends_with(", hasTrustDialogAccepted=false"), "{words}");
        assert!(!echoes(&words, random_part(&token)), "a piece of the credential in the note: {words}");
        assert_eq!(super::project_words(&Ok(BTreeMap::new())), "none (fresh)");
    }

    /// How the probe takes claude's stdout lines: a request to its host is
    /// answered at once (`can_use_tool` denied, anything else an error), the
    /// answer to its `initialize` sends the turn (an error answer is noted), a
    /// result counts only once the turn went out, then closes claude's stdin;
    /// a second answer to `initialize` and a second result change nothing.
    #[test]
    fn the_fresh_probe_takes_claudes_lines_in_order() {
        use super::{first_start_line, FirstStart, Step, FRESH_INIT_ID};
        let mut seen = FirstStart::default();
        let at = Duration::from_millis(1234);
        let answer = |line: &str| -> serde_json::Value {
            match first_start_line(&mut FirstStart::default(), line.as_bytes(), at, None) {
                Step::Answer(text) => {
                    assert!(text.ends_with('\n'), "{text:?}");
                    serde_json::from_str(text.trim_end()).unwrap()
                }
                other => panic!("{other:?}"),
            }
        };
        let deny = answer(r#"{"type":"control_request","request_id":"r1","request":{"subtype":"can_use_tool","tool_name":"Bash"}}"#);
        assert_eq!(deny, serde_json::json!({"type": "control_response", "response": {"subtype": "success", "request_id": "r1", "response": {"behavior": "deny", "message": "fresh-claude-json allows no tool"}}}));
        let other = answer(r#"{"type":"control_request","request_id":"r2","request":{"subtype":"hook_callback"}}"#);
        assert_eq!((other["response"]["subtype"].as_str(), other["response"]["request_id"].as_str()), (Some("error"), Some("r2")));
        assert_eq!(first_start_line(&mut seen, br#"{"type":"control_request","request_id":"r3","request":{"subtype":"mcp_message"}}"#, at, None), Step::Answer(format!("{}\n", serde_json::json!({"type": "control_response", "response": {"subtype": "error", "request_id": "r3", "error": "fresh-claude-json answers no request"}}))));
        assert_eq!(first_start_line(&mut seen, br#"{"type":"result","subtype":"success","is_error":false}"#, at, None), Step::Wait, "no turn went out yet");
        let init = format!(r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"{FRESH_INIT_ID}","response":{{"pid":7}}}}}}"#);
        assert_eq!(first_start_line(&mut seen, init.as_bytes(), at, None), Step::Ask);
        assert_eq!(seen.initialized, Some((1234, None)));
        assert_eq!(first_start_line(&mut seen, init.as_bytes(), Duration::from_secs(9), None), Step::Wait, "a second answer changes nothing");
        assert_eq!(first_start_line(&mut seen, br#"{"type":"assistant","message":{"content":[]}}"#, at, Some(Instant::now())), Step::Wait);
        assert_eq!(first_start_line(&mut seen, br#"{"type":"result","subtype":"error_during_execution","is_error":true}"#, at, Some(Instant::now())), Step::Close);
        assert_eq!(first_start_line(&mut seen, br#"{"type":"result","subtype":"success","is_error":false}"#, at, Some(Instant::now())), Step::Wait, "the first result is the turn's");
        assert_eq!(seen.turn.as_ref().map(|(_, ok, sub)| (*ok, sub.as_str())), Some((false, "error_during_execution")));
        assert_eq!(seen.asked, ["mcp_message"]);
        assert_eq!(seen.judged(), (true, Some(false)));
        let mut refused = FirstStart::default();
        let error = format!(r#"{{"type":"control_response","response":{{"subtype":"error","request_id":"{FRESH_INIT_ID}","error":"no"}}}}"#);
        assert_eq!(first_start_line(&mut refused, error.as_bytes(), at, None), Step::Ask);
        assert_eq!(refused.initialized, Some((1234, Some("error".to_string()))));
    }

    /// An answer that came only after its window passed (claude's stdin was
    /// closed by then) is no answer: the verdict stalls at that step, and the
    /// note says when it came; an exit before an answer is named.
    #[test]
    fn a_late_answer_or_an_exit_is_a_stall_and_the_note_says_which() {
        use super::FirstStart;
        let (init, turn) = (Duration::from_secs(6), Duration::from_secs(12));
        let late_init = FirstStart { initialized: Some((7_000, None)), lapsed: Some("initialize"), ..FirstStart::default() };
        assert_eq!(late_init.judged(), (false, None));
        assert_eq!(late_init.words(init, turn), "answered initialize in 7000 ms, after the 6 s window had passed; no turn sent");
        let late_turn = FirstStart { initialized: Some((900, None)), turn: Some((13_000, true, "success".into())), lapsed: Some("turn"), ..FirstStart::default() };
        assert_eq!(late_turn.judged(), (true, None));
        assert_eq!(late_turn.words(init, turn), "answered initialize in 900 ms; the turn's result in 13000 ms (success), after the 12 s window had passed");
        let silent = FirstStart { lapsed: Some("initialize"), ..FirstStart::default() };
        assert_eq!(silent.words(init, turn), "no answer to initialize within 6 s; no turn sent");
        let closed = FirstStart { lapsed: Some("initialize"), exit: Some(1), ..FirstStart::default() };
        assert_eq!(closed.words(init, turn), "no answer to initialize within 6 s (then claude exited 1); no turn sent", "its exit once its stdin closed");
        let first = FirstStart { exit: Some(2), ..FirstStart::default() };
        assert_eq!((first.judged(), first.words(init, turn).as_str()), ((false, None), "claude exited 2 before answering initialize; no turn sent"));
        let exited = FirstStart { initialized: Some((900, None)), exit: Some(1), ..FirstStart::default() };
        assert_eq!((exited.judged(), exited.words(init, turn).as_str()), ((true, None), "answered initialize in 900 ms; claude exited 1 before the turn's result"));
        let quiet = FirstStart { initialized: Some((900, None)), lapsed: Some("turn"), ..FirstStart::default() };
        assert_eq!(quiet.words(init, turn), "answered initialize in 900 ms; no result for the turn within 12 s");
        let answered = FirstStart { initialized: Some((900, None)), turn: Some((2_500, true, "success".into())), ..FirstStart::default() };
        assert_eq!((answered.judged(), answered.words(init, turn).as_str()), ((true, Some(true)), "answered initialize in 900 ms; the turn's result in 2500 ms (success)"));
        let backoff = |ms: Option<u64>| {
            let d = tempfile::tempdir().unwrap();
            let mut ctx = ctx(d.path(), 1);
            ctx.knobs.backoff_ms = ms;
            (super::lab_wait(&ctx, super::FRESH_INIT_WINDOW), super::lab_wait(&ctx, super::FRESH_TURN_WINDOW))
        };
        assert_eq!(backoff(None), (Duration::from_secs(60), Duration::from_secs(120)), "Cursor's window and the turn's, unscaled in a release");
        assert_eq!(backoff(Some(100)), (Duration::from_secs(6), Duration::from_secs(12)));
        assert_eq!(backoff(Some(1)), (Duration::from_secs(1), Duration::from_secs(1)), "at least a second");
    }
}
