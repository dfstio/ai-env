//! clap tree and dispatch for the `ai-env` bin: the classic Touch ID
//! commands plus, behind features, the bridge operator commands and the VM
//! `shim` mode. Moved verbatim from the old `src/main.rs`.

use crate::errors::Result;
use crate::store::Keystore;
use crate::{age_cmd, ceremony, commands, edit, rotate};
use clap::{Parser, Subcommand};
use std::path::PathBuf;

fn default_file() -> PathBuf {
    PathBuf::from(".env")
}

#[derive(Parser)]
#[command(
    name = "ai-env",
    version,
    about = "Protect .env files from misconfigured AI agents: the file stays a valid .env, \
             but the secrets are age-encrypted to a Secure Enclave key behind Touch ID",
    after_help = "Encryption never prompts (public-key only). Decryption asks for Touch ID.\n\
        Exit codes: 0 ok, 1 error, 2 usage, 3 cancelled, 4 no/wrong key,\n\
        5 auth unavailable, 6 corrupt file, 7 AWS/infra, 8 VM lost, 9 policy.\n\
        Broken pipes exit 0."
)]
pub struct Cli {
    /// Keystore directory (default: ~/.config/ai-env)
    #[arg(long, global = true, env = "AI_ENV_DIR", value_name = "DIR")]
    key_dir: Option<PathBuf>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
pub enum Cmd {
    /// Create a named post-quantum key: Secure Enclave identity + recovery
    /// identity ceremony (needs macOS 26)
    Keygen {
        /// Key name, e.g. myproject-devnet (lowercase, digits, dashes)
        name: String,
        /// Authentication required to use the key
        #[arg(long, default_value = "any-biometry-or-passcode")]
        access_control: String,
        /// Name for the Strongbox entry shown during the ceremony
        #[arg(long, value_name = "TEXT")]
        strongbox_entry: Option<String>,
        /// Skip the recovery identity (files die with this Mac — testing only)
        #[arg(long)]
        no_recovery: bool,
    },
    /// Encrypt a .env file IN PLACE (no Touch ID prompt)
    Encrypt {
        /// File to encrypt (default: .env; "-" reads stdin with --stdout implied)
        #[arg(default_value = ".env")]
        file: PathBuf,
        /// Key to encrypt with (default: .ai-env.toml rule, then the default key)
        #[arg(short, long, value_name = "NAME")]
        key: Option<String>,
        /// Write the container to stdout instead of replacing FILE
        #[arg(long)]
        stdout: bool,
        /// Encrypt even with a --no-recovery key
        #[arg(long)]
        force: bool,
    },
    /// Decrypt and print to stdout (ONE Touch ID prompt)
    Show {
        #[arg(default_value = ".env")]
        file: PathBuf,
        /// Key override (normally auto-detected from the file's recipient tag)
        #[arg(short, long, value_name = "NAME")]
        key: Option<String>,
        /// Recovery: decrypt with an age identity FILE instead of the enclave
        #[arg(short = 'i', long, value_name = "FILE")]
        identity: Option<PathBuf>,
    },
    /// Decrypt to a file or back to plaintext in place (Touch ID prompt)
    Decrypt {
        #[arg(default_value = ".env")]
        file: PathBuf,
        /// Output path (default: restore FILE in place, which requires --force)
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
        #[arg(short, long, value_name = "NAME")]
        key: Option<String>,
        /// Recovery: decrypt with an age identity FILE instead of the enclave
        #[arg(short = 'i', long, value_name = "FILE")]
        identity: Option<PathBuf>,
        /// Confirm in-place plaintext restore / overwrite existing output
        #[arg(long)]
        force: bool,
    },
    /// Run a command with the decrypted variables injected (ONE Touch ID prompt)
    ///
    /// Secrets travel only in the child's environment — never argv, never disk.
    Run {
        /// Encrypted env file (default: .env)
        #[arg(long, short = 'f', value_name = "FILE", default_value = ".env")]
        file: PathBuf,
        #[arg(short, long, value_name = "NAME")]
        key: Option<String>,
        #[arg(short = 'i', long, value_name = "FILE")]
        identity: Option<PathBuf>,
        /// The command to run (everything after --)
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required = true)]
        command: Vec<String>,
    },
    /// Edit an encrypted .env in a secure form (ONE Touch ID prompt);
    /// values stay sealed in memory, at most one revealed at a time
    Edit {
        #[arg(default_value = ".env")]
        file: PathBuf,
        /// Key override (normally auto-detected from the file's recipient tag)
        #[arg(short, long, value_name = "NAME")]
        key: Option<String>,
        /// Recovery: open with an age identity FILE instead of the enclave
        #[arg(short = 'i', long, value_name = "FILE")]
        identity: Option<PathBuf>,
        /// Allow running inside tmux/screen (their servers keep a copy of the screen)
        #[arg(long)]
        insecure_terminal: bool,
    },
    /// Which key opens this file? (no prompt, no decryption)
    Which {
        #[arg(default_value = ".env")]
        file: PathBuf,
    },
    /// Inspect an encrypted file's header (no prompt)
    Info {
        #[arg(default_value = ".env")]
        file: PathBuf,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Manage keys
    Keys {
        #[command(subcommand)]
        cmd: KeysCmd,
    },
    /// Re-encrypt every ai-env container under DIR to its key's current recipients
    Rekey {
        #[arg(default_value = ".")]
        dir: PathBuf,
        /// List what would be re-encrypted, change nothing
        #[arg(long)]
        dry_run: bool,
        /// Proceed even for more than 10 files (one Touch ID prompt each)
        #[arg(long)]
        yes: bool,
        /// Take over the files still sealed to the key that `ai-env keys
        /// rotate NAME` replaced, and no others
        #[arg(long, value_name = "NAME")]
        to: Option<String>,
    },
    /// Quarterly drill: prove the Strongbox recovery identity still works
    VerifyRecovery {
        /// Key name
        name: String,
    },
    /// Check age, the plugin, the keystore, and the current directory's .env
    /// (exit 1 when any row is [NO ], 5 when AWS refuses the key of the identity ai-env as declared)
    Doctor {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// Only this: which key exchange each AWS endpoint agrees to, by a TLS handshake alone (it dials out; no credential, no Touch ID)
        #[cfg(feature = "bridge")]
        #[arg(long)]
        tls: bool,
    },
    /// Run the G1–G8 pre-code gates of the MicroVM bridge and write plans/gates.md
    #[cfg(feature = "bridge")]
    Gates {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// Write the table to FILE instead of <repo>/plans/gates.md
        #[arg(long, value_name = "FILE")]
        out: Option<PathBuf>,
        /// Run only these gates (comma-separated, e.g. G1,G3); the file is not rewritten
        #[arg(long, value_delimiter = ',')]
        only: Vec<String>,
    },
    /// Cursor wrapper: install or uninstall the claudeProcessWrapper setting, show its status, inspect the invocation census, promote a session's approved settings
    #[cfg(feature = "bridge")]
    Wrapper {
        #[command(subcommand)]
        cmd: WrapperCmd,
    },
    /// Sessions the wrapper registered (state/sessions/*.toml): list, show, forget, drop-transport; a remote chat's transcript in S3 (S9): stage, sync, gc --remote, migrate-s9; a remote chat to a new VM now (S10): migrate; credentials for Docker work into a remote chat's .env: env
    #[cfg(feature = "bridge")]
    Session {
        #[command(subcommand)]
        cmd: SessionCmd,
    },
    /// MicroVM infrastructure: image scan, claude pin, stack outputs → bridge.toml, base image, version diffs
    #[cfg(feature = "bridge")]
    Infra {
        #[command(subcommand)]
        cmd: InfraCmd,
    },
    /// Claude Code versions for the VMs (S11): the installed Cursor bundle's and the live windows', their admission (the release signature and the Docker tests) and their staging in S3; VMs follow them with no deploy
    #[cfg(feature = "bridge")]
    Claude {
        #[command(subcommand)]
        cmd: ClaudeCmd,
    },
    /// The audit log (audit.jsonl, schema v2): tail it, follow it, grep it; no AWS call, no Touch ID
    #[cfg(feature = "bridge")]
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// What the MicroVMs and the egress proxy cost over a window, rebuilt from the audit at S10 B5 (d)'s rates, the live tests' VMs counted and labelled (S12; --no-tests leaves them out): an estimate with a range; no AWS call, no Touch ID; --compare FILE judges it against Cost Explorer's
    #[cfg(feature = "bridge")]
    Cost {
        /// The window's start (default 24h): 90s, 30m, 1h, 2d before now; an RFC 3339 UTC time; a UTC date YYYY-MM-DD
        #[arg(long, value_name = "WHEN")]
        since: Option<String>,
        /// The window's end (default now), in the same forms
        #[arg(long, value_name = "WHEN")]
        until: Option<String>,
        /// Split the window at UTC midnights
        #[arg(long, value_enum, value_name = "UNIT")]
        by: Option<CostBy>,
        /// One JSON document
        #[arg(long)]
        json: bool,
        /// Cost Explorer's figures to judge the estimate against: the JSON of aws ce get-cost-and-usage … --group-by Type=DIMENSION,Key=USAGE_TYPE, or the console's CSV of costs by usage type, daily; over the file's days, or only those within --since/--until; the MicroVM total sets the exit, while the proxy's lines and (from the JSON's quantities) the billed rates are evidence only (S12)
        #[arg(long, value_name = "FILE")]
        compare: Option<PathBuf>,
        /// Leave out the live tests' VMs (each live test keeps its VMs' rows under state/test-runs; merged by default)
        #[arg(long)]
        no_tests: bool,
    },
    /// A local control panel on 127.0.0.1: sessions, VMs, the audit, settings diffs and cost; suspend, resume, migrate, terminate and refresh (one Touch ID each)
    #[cfg(feature = "bridge")]
    Panel {
        #[command(subcommand)]
        cmd: PanelCmd,
    },
    /// Bridge credentials sealed under the bridge keystore key (credentials/*.env)
    #[cfg(feature = "bridge")]
    Creds {
        #[command(subcommand)]
        cmd: CredsCmd,
    },
    /// MicroVMs of the ai-env image: images, run, list, status, health, token, suspend, resume, terminate, gc, shell, smoke
    #[cfg(feature = "bridge")]
    Vm {
        #[command(subcommand)]
        cmd: VmCmd,
    },
    /// The workspace a VM works in (S8): seed it into the VM, fetch the VM's commits into refs/remotes/box/*; review what a push would carry, and install the pre-push hook that reviews every push (S9)
    #[cfg(feature = "bridge")]
    Box {
        #[command(subcommand)]
        cmd: BoxCmd,
    },
    /// Platform probes (lab/probes.jsonl): list, show, run
    #[cfg(feature = "bridge")]
    Lab {
        #[command(subcommand)]
        cmd: LabCmd,
    },
    /// The S5 egress allowlist on the shared proxy: status, allow, suspend, reload, env, check (as ai-env-ops: the key of ai-env as …, else credentials/ops.env; allow as ai-env-deployer)
    #[cfg(feature = "bridge")]
    Egress {
        #[command(subcommand)]
        cmd: EgressCmd,
    },
    /// The S5 egress proxy instance: stop, start, patch (as ai-env-ops: the key of ai-env as …, else credentials/ops.env)
    #[cfg(feature = "bridge")]
    Proxy {
        #[command(subcommand)]
        cmd: ProxyCmd,
    },
    /// The S13 relay: this Mac's keys and signing agent (keygen, pubkey, agent), agent tokens, which open the info sources to an agent, and the keys that sign them (token, token-key), the whitelist, the public face's allowlist, grants and TLS (allow, revoke, allow-ip, revoke-ip, grant, tls: as ai-env-deployer), the relay CA's certificate (ca), the relay instance and each chat's access (status, start, stop, access: as ai-env-ops: the key of ai-env as …, else credentials/ops.env)
    #[cfg(feature = "bridge")]
    Relay {
        #[command(subcommand)]
        cmd: RelayCmd,
    },
    /// Workers on your own servers: a worker's config sealed on this Mac (import, edit: Touch ID), pushed to its SecureString /ai-env/workers/ID/env (push: as ai-env-ops, the key of ai-env as …, else credentials/ops.env; never as root or ambient), its last push and token expiries (status) and its server's settings (server-config: no AWS, no Touch ID)
    #[cfg(feature = "bridge")]
    Worker {
        #[command(subcommand)]
        cmd: WorkerCmd,
    },
    /// The messenger, through which agents write to each other: who may write to whom, from ~/.config/ai-env/messenger/agents.toml, signed as one token for each agent (tokens: one Touch ID), its switch and blocks (on, off, revoke, release, unpause) and what it does (status, log), as ai-env-ops: the key of ai-env as …, else credentials/ops.env; and whether its three copies agree (compare)
    #[cfg(feature = "bridge")]
    Messenger {
        #[command(subcommand)]
        cmd: MessengerCmd,
    },
    /// The messenger for an agent whose program runs on this computer: send, read, get, status, wait until a message comes, and the same as a tool server (mcp). It uses the token that `ai-env messenger tokens` made for NAME: no AWS call, no Touch ID
    #[cfg(feature = "bridge")]
    Msg {
        /// The agent's own name
        #[arg(long = "as", global = true, env = "AI_ENV_MESSENGER_NAME", value_name = "NAME")]
        name: Option<String>,
        #[command(subcommand)]
        cmd: MsgCmd,
    },
    /// Run CMD as one AWS operator identity: deployer (its key pasted from Strongbox), ops (credentials/ops.env, one Touch ID), root (the bootstrap and break-glass only) or ambient (the aws CLI's own credentials, never the root)
    #[cfg(feature = "bridge")]
    As {
        /// Who runs it: deployer, ops, root or ambient
        #[arg(value_enum)]
        identity: crate::bridge::identity::Identity,
        /// The stack's 12-digit account when neither state/infra.toml nor bridge.toml [aws] names it
        #[arg(long, value_name = "ACCOUNT")]
        account: Option<String>,
        /// Only check that this process already runs as IDENTITY (the make guard): exit 0 silently, else 9; nothing runs
        #[arg(long, conflicts_with = "command")]
        check: bool,
        /// The command to run (after --); it replaces ai-env and keeps its own exit status
        #[arg(trailing_var_arg = true, allow_hyphen_values = true, required_unless_present = "check")]
        command: Vec<String>,
    },
    /// VM mode: the MicroVM image entrypoint (PID 1); also runs natively for tests
    #[cfg(feature = "shim")]
    Shim(crate::shim::ShimArgs),
    /// The agent's workspace helper the shim starts (S8): one seed, code-out, transcript or settings operation
    #[cfg(feature = "shim")]
    #[command(hide = true)]
    ShimIo(crate::shim::wshelper::ShimIoArgs),
}

/// `--egress` of `ai-env vm run`.
#[cfg(feature = "bridge")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum EgressArg {
    /// The platform default (INTERNET_EGRESS); audited. Only for VMs that never receive a credential
    Internet,
    /// [aws].egress_connector_arn (S5); exit 9 when none is configured
    Vpc,
}

#[cfg(feature = "bridge")]
impl EgressArg {
    /// The run's egress.
    #[must_use]
    pub fn egress(self) -> crate::bridge::vm::run::Egress {
        match self {
            EgressArg::Internet => crate::bridge::vm::run::Egress::Internet,
            EgressArg::Vpc => crate::bridge::vm::run::Egress::Vpc,
        }
    }
}

/// `--deliver` of `ai-env vm exec` (S7).
#[cfg(feature = "bridge")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum DeliverArg {
    /// On fd 3, with CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3 (claude reads it once)
    Fd,
    /// As CLAUDE_CODE_OAUTH_TOKEN in the command's environment; needs [creds] deliver = "env", which also makes it the default
    Env,
}

#[cfg(feature = "bridge")]
impl DeliverArg {
    /// The wire's delivery.
    #[must_use]
    pub fn deliver(self) -> crate::wire::frame::Deliver {
        match self {
            DeliverArg::Fd => crate::wire::frame::Deliver::Fd,
            DeliverArg::Env => crate::wire::frame::Deliver::Env,
        }
    }
}

/// `--mode` of `ai-env wrapper install` (S8, L1): the `[wrapper].mode` to write.
#[cfg(feature = "bridge")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum WrapperModeArg {
    /// Cursor's chats run on this Mac
    Passthrough,
    /// Cursor's chats under [workspaces].roots run in the workspace's MicroVM
    Remote,
}

#[cfg(feature = "bridge")]
impl WrapperModeArg {
    /// The config's mode.
    #[must_use]
    pub fn mode(self) -> crate::bridge::config::WrapperMode {
        match self {
            WrapperModeArg::Passthrough => crate::bridge::config::WrapperMode::Passthrough,
            WrapperModeArg::Remote => crate::bridge::config::WrapperMode::Remote,
        }
    }
}

/// `--auth` of `ai-env vm shell`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum ShellAuthArg {
    /// x-aws-proxy-auth + x-aws-proxy-port headers (default)
    Header,
    /// The documented subprotocol form (fails when the proxy echoes no subprotocol)
    Subprotocol,
}

/// `ai-env vm …` (feature `bridge`): the MicroVM lifecycle (plan S4 §6). Every
/// command unseals the runtime key (one Touch ID) once its flags passed.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum VmCmd {
    /// The image, its versions (state, status, memory) and the one `vm run` uses
    Images {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// List the managed base images instead
        #[arg(long)]
        managed: bool,
    },
    /// Start a MicroVM (or reuse the workspace's), wait until RUNNING, record it in state/vms
    Run {
        /// Image ARN (default: [aws].image_arn)
        #[arg(long, value_name = "ARN")]
        image: Option<String>,
        /// Image version: N, N.M or active (default: [aws].image_version)
        #[arg(long, value_name = "V")]
        version: Option<String>,
        /// Maximum duration in seconds, running + suspended (default: [vm].max_duration_s)
        #[arg(long, value_name = "S", value_parser = clap::value_parser!(u32).range(1..=28_800))]
        max_duration: Option<u32>,
        /// Suspend after this many idle seconds (>= 300; default: [vm].max_idle_s)
        #[arg(long, value_name = "S")]
        idle: Option<u32>,
        /// Terminate after this many seconds suspended (<= max duration; default: min([vm].suspended_s, max duration))
        #[arg(long, value_name = "S")]
        suspended: Option<u32>,
        /// Do not resume automatically on the next request
        #[arg(long)]
        no_auto_resume: bool,
        /// Egress: internet (audited) or vpc (default: vpc when [aws].egress_connector_arn is set)
        #[arg(long, value_enum)]
        egress: Option<EgressArg>,
        /// Workspace directory (under [workspaces].roots): locks it and reuses its VM
        #[arg(long, value_name = "PATH")]
        workspace: Option<PathBuf>,
        /// Start a new VM even when the workspace has one
        #[arg(long, requires = "workspace")]
        new: bool,
        /// A label stored in the row
        #[arg(long, value_name = "TEXT")]
        label: Option<String>,
        /// Also attach the SHELL_INGRESS connector (for `vm shell`)
        #[arg(long)]
        shell: bool,
        /// Do not pass [aws].execution_role_arn (no runtime logs)
        #[arg(long)]
        no_execution_role: bool,
        /// Return once RunMicrovm answered (do not wait for RUNNING)
        #[arg(long)]
        no_wait: bool,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// VMs of the image (ListMicrovms) joined with state/vms; TERMINATED hidden without --all; then, without --json, the registry reconciled locally (S10): a row whose VM the platform ended marked terminated, old terminated rows removed, a session row whose VM is gone and whose wrapper is dead closed (never a terminate, no Touch ID of its own)
    List {
        /// Include TERMINATED VMs and terminated rows
        #[arg(long)]
        all: bool,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// GetMicrovm of one VM (state, reason, idle policy, connectors); refreshes its row
    Status {
        /// MicroVM id
        id: String,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// GET /health through the endpoint (a 5-minute Port(8080) token); --detail reads /health/detail with the session bearer
    Health {
        /// MicroVM id
        id: String,
        /// GET /health/detail (guard, sockets, spawns, listeners; needs the row's session token)
        #[arg(long)]
        detail: bool,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Run a command in the VM as the agent (uid 1000) over /agent; stdio is byte-exact, the exit status is the command's
    Exec {
        /// MicroVM id (a VM `vm run` started: its row holds the session token)
        id: String,
        /// Working directory in the VM (absolute; created as the agent; default its HOME)
        #[arg(long, value_name = "PATH")]
        cwd: Option<String>,
        /// An environment variable for the command (repeatable; never AWS_*, CLAUDECODE, NODE_OPTIONS or a TOKEN/KEY/SECRET/PASSWORD name)
        #[arg(long = "env", value_name = "K=V")]
        env: Vec<String>,
        /// Seconds the command survives a lost connection before it is stopped (default 60)
        #[arg(long, value_name = "S", value_parser = clap::value_parser!(u32).range(1..=86_400))]
        detach_grace: Option<u32>,
        /// Give the command the sealed setup-token (CLAUDE_CODE_OAUTH_TOKEN); the VM keeps a copy until it is suspended or terminated
        #[arg(long, conflicts_with = "credential_file")]
        with_credential: bool,
        /// How the credential reaches the command: fd or env; the default is [creds] deliver ("fd" unless set to "env"), and env needs [creds] deliver = "env"
        #[arg(long, value_enum, value_name = "HOW")]
        deliver: Option<DeliverArg>,
        /// Give this one command the token sealed in this container (never kept on the VM)
        #[arg(long, value_name = "PATH")]
        credential_file: Option<PathBuf>,
        /// The command and its arguments (after --)
        #[arg(last = true, required = true, value_name = "ARGV")]
        argv: Vec<String>,
    },
    /// Start or reuse the workspace's VM (vpc egress), seed it (HEAD and the uncommitted changes, scanned before the Touch ID: a finding is exit 9; none for a workspace that is no git repository or an unsupported one) and deliver the sealed setup-token ahead of time: later credentialed commands there need no Touch ID for it until the VM is suspended
    Warm {
        /// Workspace directory (under [workspaces].roots)
        workspace: PathBuf,
        /// One JSON document
        #[arg(long)]
        json: bool,
        /// Say what it would do (the VM it would use, what the seed carries and its scans: a finding is exit 9) and do nothing: no AWS call, no Touch ID
        #[arg(long, conflicts_with = "prewarm")]
        dry_run: bool,
        /// Started by the wrapper on `auth status` (S8 prewarm): quiet, audited as purpose prewarm
        #[arg(long, hide = true)]
        prewarm: bool,
        /// S11: the Claude Code version to fetch into the VM (the prewarm passes the wrapper's); default the installed Cursor bundle's
        #[arg(long, hide = true, value_name = "VERSION", value_parser = claude_version)]
        claude_version: Option<String>,
    },
    /// Reattach to a running command (the newest attachment wins; the previous client exits 8). A terminal's input feeds the command's stdin (Ctrl-D closes it for good); any other stdin is not read, and the command's stdin is left as it is
    Attach {
        /// MicroVM id
        id: String,
        /// The spawn's id (printed by vm exec on stderr)
        #[arg(long, value_name = "UUID")]
        spawn: String,
        /// Replay stdout from this seq (default: the oldest the VM still holds; a seq past the end shows what the command prints from then on)
        #[arg(long, value_name = "N")]
        from_seq: Option<u64>,
    },
    /// Mint an endpoint token for one port; the value is printed only with --reveal
    Token {
        /// MicroVM id
        id: String,
        /// Port the token is scoped to: 8080, 8082 or 9418
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Lifetime in minutes
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u16).range(1..=60))]
        minutes: u16,
        /// Print the token value (alone, on stdout)
        #[arg(long)]
        reveal: bool,
    },
    /// Suspend a RUNNING VM and wait until SUSPENDED
    Suspend {
        /// MicroVM id
        id: String,
        /// Do not wait
        #[arg(long)]
        no_wait: bool,
    },
    /// Resume a SUSPENDED VM and wait until RUNNING
    Resume {
        /// MicroVM id
        id: String,
        /// Do not wait
        #[arg(long)]
        no_wait: bool,
    },
    /// Terminate one VM, or --all of yours (rows + own orphans); the remote chats a running one holds are synced to S3 first (a suspended one is never woken: its /suspend pushed their tails once) (S9)
    Terminate {
        /// MicroVM id
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        /// Every VM you started (registry rows and your own orphans; never another owner's)
        #[arg(long)]
        all: bool,
        /// Confirm (needed for --all and for a VM without a row)
        #[arg(long)]
        yes: bool,
        /// Do not wait for TERMINATED
        #[arg(long)]
        no_wait: bool,
    },
    /// Reconcile ListMicrovms with state/vms: report (default), --yes acts on registry VMs, --include-orphans also on your own orphans
    Gc {
        /// Act (terminate expired registry VMs, the remote chats each running one holds synced to S3 first (S9); adopt, clear stale rows)
        #[arg(long)]
        yes: bool,
        /// Also terminate your own orphans older than AGE (90s, 30m, 1h, 2d)
        #[arg(long, value_name = "AGE", requires = "yes")]
        include_orphans: Option<String>,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Interactive shell in the VM host (experimental; the VM needs `vm run --shell`)
    Shell {
        /// MicroVM id
        id: String,
        /// Shell token lifetime in minutes
        #[arg(long, default_value_t = 15, value_parser = clap::value_parser!(u16).range(1..=60))]
        minutes: u16,
        /// How the token is presented
        #[arg(long, value_enum, default_value_t = ShellAuthArg::Header)]
        auth: ShellAuthArg,
    },
    /// T4.1: run → RUNNING → token → /health → terminate → TERMINATED, with timings
    Smoke {
        /// Maximum duration of the smoke VM in seconds
        #[arg(long, default_value_t = 900, value_parser = clap::value_parser!(u32).range(60..=28_800))]
        max_duration: u32,
        /// Egress: internet (audited) or vpc (default: vpc when [aws].egress_connector_arn is set, else internet); the VM must echo exactly that
        #[arg(long, value_enum)]
        egress: Option<EgressArg>,
        /// Do not pass [aws].execution_role_arn
        #[arg(long)]
        no_execution_role: bool,
        /// Leave the VM running
        #[arg(long)]
        keep: bool,
        /// Also run `claude --version` and `id -u` over /agent (S6) and check them
        #[arg(long)]
        exec: bool,
        /// With --exec: also deliver the sealed setup-token and run `claude -p 'Reply OK'` with it (vpc egress; S7)
        #[arg(long, requires = "exec")]
        with_credential: bool,
        /// One JSON record on stdout (the step lines go to stderr)
        #[arg(long)]
        json: bool,
    },
}

/// `ai-env box …` (feature `bridge`, S8): the workspace a VM works in. A seed
/// carries HEAD's commit and tree and a scanned snapshot of the uncommitted
/// changes (never the history); a fetch brings the VM's commits and
/// snapshots back into `refs/remotes/box/*`, never into your branches. S9: a
/// review of what a push would carry, and the pre-push hook that runs it on
/// every push.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum BoxCmd {
    /// Seed the workspace's VM at the identical path: HEAD's commit and tree plus the scanned uncommitted changes (a shallow clone, no origin); a VM seeded before is fast-forwarded when its checkout is clean, on the same branch and its tip an ancestor of the commit seeded (HEAD, or --branch's), else kept (ai-env box fetch shows what changed)
    Seed {
        /// Workspace directory (under [workspaces].roots; default: the current directory)
        workspace: Option<PathBuf>,
        /// Seed this branch instead of the one checked out (its committed state only)
        #[arg(long, value_name = "B")]
        branch: Option<String>,
        /// Committed refs only: the uncommitted changes stay on this Mac (default: [[workspace]].seed_wip)
        #[arg(long)]
        no_wip: bool,
        /// Replace the VM's checkout (only while it is unchanged since its seed)
        #[arg(long)]
        replace: bool,
        /// Resolve, snapshot, pack and scan, then print the plan: no AWS call, no Touch ID
        #[arg(long)]
        dry_run: bool,
        /// The largest pack in MiB (default: [seed].max_mib)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=1024))]
        max_mib: Option<u32>,
        /// One JSON document
        #[arg(long)]
        json: bool,
    },
    /// Fetch the VM's commits into refs/remotes/box/* (a ref with a scan finding into refs/remotes/box-quarantine/*); your branches and working tree are never touched
    Fetch {
        /// A session id or a workspace directory (default: the current directory)
        target: Option<String>,
        /// Also snapshot the VM's uncommitted changes into a refs/wip/* ref and fetch it (refs/remotes/box/wip/*)
        #[arg(long)]
        wip: bool,
        /// Read the VM's refs and print what would move: nothing is transferred
        #[arg(long)]
        dry_run: bool,
        /// The largest code-out in MiB (default: [seed].max_fetch_mib)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..=1024))]
        max_mib: Option<u32>,
        /// Fetch through git smart-HTTP (upload-pack, protocol v2) instead of POST /codeout; the VM must name git_http_v1
        #[arg(long, conflicts_with = "wip")]
        smart_http: bool,
        /// One JSON document
        #[arg(long)]
        json: bool,
    },
    /// Review what a push would carry: the tripwires, the settings policy, the dotenv rule, the Cargo.lock checks and the pre-push hook's own path (a file behind a link included) over REV's commits that BASES lack; a finding is exit 9 (no AWS call, no Touch ID)
    Review {
        /// The commit to review (a branch, a tag, a sha)
        #[arg(required_unless_present = "pre_push", conflicts_with = "pre_push")]
        rev: Option<String>,
        /// Where the range starts (repeatable; default: every remote-tracking ref but refs/remotes/box/* and box-quarantine/*)
        #[arg(long = "base", value_name = "REV", conflicts_with = "pre_push")]
        base: Vec<String>,
        /// The repository (default: the current directory's)
        #[arg(long, value_name = "DIR")]
        repo: Option<PathBuf>,
        /// One JSON document
        #[arg(long)]
        json: bool,
        /// The pre-push hook's call: REMOTE and URL as git passes them, the pushed refs on stdin
        #[arg(long, num_args = 2, value_names = ["REMOTE", "URL"], hide = true)]
        pre_push: Option<Vec<String>>,
    },
    /// Install the pre-push review hook in REPO (where git runs hooks: core.hooksPath honoured): every push is then reviewed first, and refused while the ai-env it names is missing; never over another hook
    HookInstall {
        /// The repository (default: the current directory's)
        repo: Option<PathBuf>,
        /// Print the hook's path and body; write nothing
        #[arg(long)]
        dry_run: bool,
        /// One JSON document
        #[arg(long)]
        json: bool,
    },
}

/// `ai-env lab …` (feature `bridge`): the probe records (plan §7, S4 §8).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum LabCmd {
    /// Every probe with its expectation and last recorded verdict
    List {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// The recorded rows of one probe
    Show {
        /// Probe name (ai-env lab list)
        probe: String,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Run a probe and append its verdict to lab/probes.jsonl (exit 1 after writing when it misses the expectation)
    Run {
        /// Probe name (ai-env lab list)
        probe: String,
        /// MicroVM id (cloudtrail-payload), or the ARN of a connector that is not ACTIVE yet (connector-pending)
        id: Option<String>,
        /// Derive the verdict from this runtime log (`make logs SINCE=30m > FILE`), or for cloudtrail-payload from a trail's gunzipped log file or `aws logs filter-log-events` output
        #[arg(long, value_name = "FILE")]
        log: Option<PathBuf>,
        /// Record this verdict by hand (what you observed)
        #[arg(long, value_name = "VERDICT", conflicts_with = "log")]
        manual: Option<String>,
        /// A note stored with the row
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
}

/// `ai-env egress …` (feature `bridge`): the S5 allowlist on the shared proxy.
/// Every AWS call runs as the operator identity (S8: the key `ai-env as …`
/// left, else `credentials/ops.env`, one Touch ID; `allow` only as
/// ai-env-deployer), of the account of `[aws].egress_connector_arn`, never
/// the runtime key.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum EgressCmd {
    /// Connector, VPC, routes, security groups, proxy and parameters against the stack (exit 1 on any drift)
    Status {
        /// Machine-readable output
        #[arg(long)]
        json: bool,
    },
    /// Allow HOST for workspace SLUG (global: the host stays allowed while any workspace lists it)
    Allow {
        /// Workspace slug (its project dir name)
        slug: String,
        /// An exact host name (no wildcard, IP literal, port, scheme or path)
        host: String,
        /// Remove SLUG's entry instead
        #[arg(long)]
        remove: bool,
    },
    /// Deny HOST on the proxy even when it is allowed (--restore lifts it)
    Suspend {
        /// An exact host name
        host: String,
        /// Lift the suspension
        #[arg(long)]
        restore: bool,
    },
    /// Make the proxy re-read its parameters (squid -k parse first; on any error the old config keeps serving)
    Reload {
        /// Only when a parameter changed since the proxy's last reload
        #[arg(long)]
        if_changed: bool,
    },
    /// Print the proxy environment a vpc VM needs (https_proxy, http_proxy, no_proxy, both spellings)
    Env {
        /// `export NAME=value` lines for a shell
        #[arg(long)]
        shell: bool,
    },
    /// From a vpc VM: direct egress and DNS closed, the allowlist working, S3 reached through the proxy for the transcripts bucket alone (S9); a pass is recorded in state/egress-verified.toml
    Check {
        /// A running VM started with `vm run --egress vpc --shell` (default: start one and terminate it after)
        #[arg(long, value_name = "ID")]
        vm: Option<String>,
        /// Leave the VM this check started running
        #[arg(long)]
        keep: bool,
        /// Machine-readable output
        #[arg(long)]
        json: bool,
        /// Start nothing when the image version a new VM runs ([aws].image_version resolved live, as RunMicrovm does) already has a passing check with [aws].egress_connector_arn bound to that very build (createdAt) and to the connector's live facts, at most 7 days old and judged by the current DNS and egress rules (a pass recorded before DNS rule 1, or before S9's S3 cases, never counts: the check runs again and says why); an unaccepted DNS verdict is named (run it after every deploy)
        #[arg(long, conflicts_with_all = ["vm", "keep"])]
        if_needed: bool,
        /// --if-needed, decided first from this Mac's files alone, before any Touch ID: while the pass recorded for the image version a new VM runs (state/infra.toml's active one) stays good for more than HOURS (1 to 167) of its 7 days, one line saying until when, and nothing else; otherwise --if-needed's path, which then checks again a pass with HOURS or less left too (make start: --if-due 24)
        #[arg(long, value_name = "HOURS", conflicts_with_all = ["vm", "keep", "if_needed"])]
        if_due: Option<u32>,
    },
}

/// `ai-env proxy …` (feature `bridge`): the S5 proxy instance, as the
/// operator identity (S8: the key `ai-env as …` left, else
/// `credentials/ops.env`).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum ProxyCmd {
    /// Stop the proxy instance (refused while vpc VMs run, unless --yes); every vpc VM loses egress
    Stop {
        /// Stop even while vpc VMs run
        #[arg(long)]
        yes: bool,
    },
    /// Start it and wait until squid serves (instance running, SSM online, reload --status)
    Start,
    /// Security updates through SSM (dnf upgrade --security), then restart squid
    Patch,
}

/// `ai-env relay …` (feature `bridge`).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum RelayCmd {
    /// Make this Mac's relay keys (its worker key and its session key, and with --sole its sole key) and seal them into credentials/relay-worker.env (no Touch ID); prints the public keys only
    Keygen {
        /// Replace the keys sealed there, all three when it holds a sole key (the old container is kept as a .bak)
        #[arg(long)]
        force: bool,
        /// Also make the sole key, which signs as <worker_id>-sole, the only token signer bound to [relay].restricted, for a chat on a VM of its own; added to keys sealed there, it keeps them (one Touch ID)
        #[arg(long)]
        sole: bool,
        /// Make the worker key an ML-DSA-65 key; on a container of sealed keys it replaces the worker key alone and keeps the others (one Touch ID). The relay must be relay-v0.3.0 or later
        #[arg(long, conflicts_with = "sole")]
        pq_worker: bool,
    },
    /// Print this Mac's relay public keys from the sealed container's notes (no Touch ID; --verify checks them: one Touch ID)
    Pubkey {
        /// Only the worker key's text
        #[arg(long, conflicts_with_all = ["session", "sole"])]
        worker: bool,
        /// Only the session key's text
        #[arg(long, conflicts_with = "sole")]
        session: bool,
        /// Only the sole key's text (ai-env relay keygen --sole)
        #[arg(long)]
        sole: bool,
        /// Unseal the keys (one Touch ID) and check the recorded public keys against them
        #[arg(long)]
        verify: bool,
    },
    /// Allow a worker, or with --token-signer a Mac's session key, in the relay's lists (as ai-env-deployer)
    Allow {
        /// The worker's id (with --token-signer: the token signer's)
        id: String,
        /// Its public key, ed25519:<base64> or mldsa65:<64 hex>, as keygen printed it
        #[arg(long, value_name = "KEY")]
        key: String,
        /// The source names it may register: globs (`*` any run), comma-separated or repeated
        #[arg(long, value_delimiter = ',', required_unless_present = "token_signer", conflicts_with = "token_signer")]
        sources: Vec<String>,
        /// A signer of VM session tokens, not a worker
        #[arg(long)]
        token_signer: bool,
        /// The last valid day, UTC (default: a year from today; at most two years ahead)
        #[arg(long, value_name = "YYYY-MM-DD")]
        not_after: Option<String>,
        /// Issue the worker a client certificate for this P-256 point, p256:<base64>, as tls-keygen printed it (one Touch ID: the relay CA)
        #[arg(long, value_name = "P256", conflicts_with = "token_signer")]
        tls_key: Option<String>,
        /// The grant ids this token signer may mint tokens for: globs (default: the entry's own set, or every grant for a new one; <worker_id>-sole needs a set with no glob of * alone, and while [relay].restricted names a grant no other signer may reach one: exit 9)
        #[arg(long, value_name = "GLOB", value_delimiter = ',', requires = "token_signer", conflicts_with = "sources")]
        grants: Vec<String>,
    },
    /// Remove a worker (or with --token-signer a token signer) from the relay's lists (as ai-env-deployer)
    Revoke {
        /// The worker's id (with --token-signer: the token signer's)
        id: String,
        /// Remove a token signer, not a worker
        #[arg(long)]
        token_signer: bool,
    },
    /// Set a grant's rules, <source-glob>/<op-glob> (as ai-env-deployer); --remove deletes the grant. A grant opens no source: an agent token does (ai-env relay token mint)
    Grant {
        /// The grant's id, as [relay].grant or a workspace's relay_grant names it
        grant_id: String,
        /// Its rules, <source-glob>/<op-glob>, 1 to 32 (they replace the grant's whole set). Of a [relay].restricted grant they are the sources that need an approval too: publish the key again (ai-env relay token-key publish)
        #[arg(required_unless_present = "remove", conflicts_with = "remove")]
        rules: Vec<String>,
        /// Delete the grant
        #[arg(long)]
        remove: bool,
    },
    /// Allow a network on the relay's public face (as ai-env-deployer); --mine allows this Mac's current address
    AllowIp {
        /// The network, a.b.c.d (read as /32) or a.b.c.d/n, n 0 to 32: IPv4 only
        #[arg(value_name = "CIDR", required_unless_present = "mine", conflicts_with = "mine")]
        cidr: Option<String>,
        /// The entry's id: what the network is (an entry with this label is replaced)
        #[arg(long, value_name = "ID", required_unless_present = "mine", conflicts_with = "mine")]
        label: Option<String>,
        /// The last valid day, UTC (default: a year from today; at most two years ahead)
        #[arg(long, value_name = "YYYY-MM-DD", conflicts_with = "mine")]
        not_after: Option<String>,
        /// A network wider than /16 (a prefix 0 to 15) is meant: it admits much of the internet
        #[arg(long, conflicts_with = "mine")]
        wide: bool,
        /// This Mac's current address, as checkip.amazonaws.com answers it, as a /32 labelled mac (again: refreshed)
        #[arg(long)]
        mine: bool,
        /// How long --mine's entry lasts, 1 to 168 (default 24)
        // clap lets `requires` go when a present argument conflicts with what it requires, so the two are named too.
        #[arg(long, value_name = "N", requires = "mine", conflicts_with_all = ["cidr", "label"])]
        hours: Option<u32>,
    },
    /// Remove a network from the relay's public face (as ai-env-deployer)
    RevokeIp {
        /// The network, a.b.c.d (read as /32) or a.b.c.d/n, or an IPv6 address (read as /128) or network
        #[arg(value_name = "CIDR", required_unless_present = "label", conflicts_with = "label")]
        cidr: Option<String>,
        /// The entry's label, in place of its network
        #[arg(long, value_name = "ID")]
        label: Option<String>,
    },
    /// Approve a remote chat for a grant, or take it back, in /ai-env/relay/access (as ai-env-ops): what a [relay].restricted source needs beside an agent token. The relay applies it within about 70 s, with no restart
    Access {
        /// The chat's session id, as ai-env session list shows it
        #[arg(value_name = "SESSION", required_unless_present = "list", conflicts_with = "list")]
        session: Option<String>,
        /// The grant to allow this chat, one of [relay].offer; a [relay].restricted one only to a chat of a [[workspace]] with sole_vm = true, which from then on runs alone wherever it reopens
        #[arg(long, value_name = "G", required_unless_present_any = ["remove", "list"], conflicts_with_all = ["remove", "list"])]
        allow: Option<String>,
        /// The grant to take from this chat
        #[arg(long, value_name = "G", conflicts_with = "list")]
        remove: Option<String>,
        /// The entry's last valid day, this many days from today, UTC, 1 to 90 (default 30), for a [relay].restricted grant 1 to 30 (default 7); one end covers all its grants, the later of the old and the new, but a restricted grant's approval sets it, and no other moves the end of an entry holding one
        // clap lets `requires` go when a present argument conflicts with what it requires, so the two are named too.
        #[arg(long, value_name = "N", requires = "allow", conflicts_with_all = ["remove", "list"])]
        days: Option<u32>,
        /// Show the list, each chat with the sessions on this Mac that hold it
        #[arg(long)]
        list: bool,
        /// One JSON object: the list's version and its entries (with --list)
        #[arg(long, requires = "list", conflicts_with_all = ["session", "allow", "remove"])]
        json: bool,
        /// The panel's child: its audit rows say `panel`
        #[arg(long, hide = true)]
        from_panel: bool,
    },
    /// The relay instance, its lists, and this Mac's keys and agent (AWS reads as ai-env-ops)
    Status {
        /// One JSON object: the instance, the lists and this Mac's keys (each key as its fingerprint) and agent, and the verdict with its rows as printed
        #[arg(long)]
        json: bool,
        /// This Mac's keys and agent only: no AWS call, no Touch ID
        #[arg(long)]
        local: bool,
    },
    /// Start the relay instance and wait until it runs with SSM online (as ai-env-ops)
    Start,
    /// Stop the relay instance (as ai-env-ops): VM relay calls answer unavailable and workers keep dialing until ai-env relay start
    Stop,
    /// Unseal this Mac's relay keys (one Touch ID), then sign worker handshakes and mint VM session tokens over a 0600 socket until Ctrl-C or --hours; --detach runs it detached (make start), --stop stops it (make stop)
    Agent {
        /// Hours until the agent drops its keys and exits, 1 to 24 (default [relay].agent_hours, 12)
        #[arg(long)]
        hours: Option<u32>,
        /// Start the agent detached from this terminal (a session of its own, its output in logs/relay-agent.log) and wait until it answers: an agent with 4 h or more left is kept, one with less is stopped and started again; needs the newest touchid-gui verdict prompted
        #[arg(long)]
        detach: bool,
        /// Stop the agent that answers on this Mac (SIGTERM to the pid its own status names) and wait up to 10 s for it to end; none answering is exit 0 (no Touch ID)
        #[arg(long, conflicts_with_all = ["hours", "detach", "detached_child"])]
        stop: bool,
        /// The agent --detach started: its start line and its audit rows say so
        #[arg(long, hide = true, conflicts_with = "detach")]
        detached_child: bool,
    },
    /// The relay's TLS (as ai-env-deployer): make the relay CA and the relay's certificate, or a new certificate
    Tls {
        #[command(subcommand)]
        cmd: RelayTlsCmd,
    },
    /// Agent tokens, which open the info sources (logs, databases, HTTP APIs) to an agent: mint them (one Touch ID), list the ones this Mac minted, revoke them (as ai-env-ops)
    Token {
        #[command(subcommand)]
        cmd: RelayTokenCmd,
    },
    /// The keys that sign agent tokens, in this Mac's Secure Enclave: make them, show them, and give the relay the public half (publish and promote as ai-env-deployer)
    TokenKey {
        #[command(subcommand)]
        cmd: RelayTokenKeyCmd,
    },
    /// Print the relay CA's certificate (public), for a worker's relay_ca file (no AWS call, no Touch ID)
    Ca {
        /// Its DER in standard base64 rather than PEM
        #[arg(long)]
        der: bool,
    },
    /// This Mac's tunnel to a relay without a public address, through the bastion: its key, start, stop and status
    Way {
        #[command(subcommand)]
        cmd: crate::bridge::relay::way::WayCmd,
    },
}

/// `ai-env relay tls …` (feature `bridge`).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum RelayTlsCmd {
    /// Make the relay CA (its key sealed into credentials/relay-ca.env) and the relay's certificate, written to /ai-env/relay/tls
    Init {
        /// Replace an existing CA: every worker's relay_ca file and client certificate must then be replaced
        #[arg(long)]
        force: bool,
    },
    /// Issue a new certificate for the relay under the sealed CA (one Touch ID) and write /ai-env/relay/tls
    Rotate,
}

/// `ai-env relay token …` (feature `bridge`).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum RelayTokenCmd {
    /// Mint one token for each [agent_scope.NAME] of bridge.toml named, and for each agent, all with one Touch ID, and print a .env line for each on stdout (AI_ENV_JWT_NAME=TOKEN)
    Mint {
        /// The scopes, 1 to 32, each an [agent_scope.NAME] table of bridge.toml
        #[arg(value_name = "SCOPE", required = true)]
        scopes: Vec<String>,
        /// The agent the tokens are for: a label of your choice (an id), which the logs show and token revoke --agent takes. Give it more than once for several agents, with --out-dir: at most 32 tokens at once
        #[arg(long, value_name = "LABEL", required = true)]
        agent: Vec<String>,
        /// How long they last
        #[arg(long, value_enum)]
        ttl: TokenTtl,
        /// Write the lines into the .env of this chat's checkout in its VM instead: stdout then holds no token
        #[arg(long, value_name = "UUID")]
        chat: Option<String>,
        /// Write each agent's lines to DIR/LABEL.env (0600, replaced when there) instead: stdout then holds no token. DIR is made when missing, and must be yours alone (0700)
        #[arg(long, value_name = "DIR", conflicts_with = "chat")]
        out_dir: Option<PathBuf>,
    },
    /// The tokens this Mac minted, never their text: id, agent, scope, end and state (no AWS call, no Touch ID)
    List {
        /// One JSON object
        #[arg(long)]
        json: bool,
    },
    /// Stop tokens at the relay before their end (as ai-env-ops), in /ai-env/relay/agent-revoked: by id, by agent, or every token of a key; the relay applies it within about 70 s
    Revoke {
        /// The tokens' ids (jti), as token list shows them
        #[arg(value_name = "JTI", required_unless_present_any = ["agent", "kid"], conflicts_with_all = ["agent", "kid"])]
        jtis: Vec<String>,
        /// Every token of this agent that this Mac minted and that has not ended
        #[arg(long, value_name = "LABEL", conflicts_with = "kid")]
        agent: Option<String>,
        /// Every token signed with this key, as token-key show names it
        #[arg(long, value_name = "KID", allow_hyphen_values = true)]
        kid: Option<String>,
    },
}

/// `ai-env messenger …` (feature `bridge`).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum MessengerCmd {
    /// Sign a token of 7 days for each agent of agents.toml, all with one Touch ID, after showing what changes, and show them to the relay, which ends the older ones; a run that was cut is finished by the next one
    Tokens {
        /// These agents only
        #[arg(long, value_name = "NAME", num_args = 1..)]
        only: Vec<String>,
        /// Do not ask before the Touch ID
        #[arg(long)]
        yes: bool,
    },
    /// Block an agent at once (as ai-env-ops): its token is refused and its connection ends, until release
    Revoke {
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Let a revoked agent in again (as ai-env-ops); it then needs a new token
    Release {
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Switch the messenger on, for all agents (as ai-env-ops)
    On,
    /// Switch the messenger off, for all agents (as ai-env-ops): what waits stays
    Off,
    /// Lift the pause after too many messages from one agent to another (as ai-env-ops)
    Unpause {
        /// Who wrote too much
        #[arg(value_name = "FROM")]
        from: String,
        /// To whom
        #[arg(value_name = "TO")]
        to: String,
    },
    /// Show how the messenger is (as ai-env-ops, after what this Mac knows alone): the tokens of agents.toml, the switch, the blocked agents, the relay's side, what waits for each agent and the pauses
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Show what happened (as ai-env-ops): every message with the beginning of its text, every step of it, and what you changed, the oldest first
    Log {
        /// Only what has to do with these agents (repeatable)
        #[arg(long, value_name = "NAME")]
        name: Vec<String>,
        /// How far back: 30m, 24h, 7d; at most 30d
        #[arg(long, value_name = "TIME", default_value = "1h", value_parser = since)]
        since: u64,
        /// Go on with what happens now, until Ctrl-C
        #[arg(long)]
        follow: bool,
        /// The entries as they are, one JSON object a line
        #[arg(long)]
        json: bool,
    },
    /// Compare the three copies of every message, the table and the log with the record in S3, as ai-env-deployer, who alone may read all of them (ai-env as deployer -- ai-env messenger compare); exit 1 with a difference
    Compare {
        /// How far back: 30m, 24h, 7d; at most 30d, and more than the last 2 minutes, which are not compared
        #[arg(long, value_name = "TIME", default_value = "24h", value_parser = since)]
        since: u64,
        /// Read every file from S3 too and compute its SHA-256 here
        #[arg(long)]
        files: bool,
    },
}

/// `30m`, `24h` or `7d` in seconds, at most the 30 days that the messenger keeps anything.
#[cfg(feature = "bridge")]
fn since(text: &str) -> std::result::Result<u64, String> {
    let (number, unit) = text.split_at_checked(text.len().saturating_sub(1)).unwrap_or_default();
    let unit = match unit {
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => 0,
    };
    let seconds = number.parse::<u32>().ok().filter(|_| number.bytes().all(|b| b.is_ascii_digit())).map(|n| u64::from(n) * unit);
    seconds.filter(|s| (1..=ai_env_messenger::limits::KEEP_S).contains(s)).ok_or_else(|| "a time such as 30m, 24h or 7d, at most 30d".to_string())
}

/// `ai-env msg --as NAME …` (feature `bridge`). Each prints one JSON object; exit 0, 1 for a refusal, 2 for wrong arguments.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum MsgCmd {
    /// Send a message to other agents, with files if needed
    Send {
        /// A receiver; once for each
        #[arg(long, value_name = "NAME", required_unless_present = "again")]
        to: Vec<String>,
        /// What the text is (default: text)
        #[arg(long, value_parser = ["text", "markdown", "json"])]
        kind: Option<String>,
        /// A file that goes with it, from the project folder or the messenger's download folder; once for each
        #[arg(long, value_name = "PATH")]
        file: Vec<PathBuf>,
        /// The number of the message that this one answers
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        reply_to: Option<u64>,
        /// Repeat a send of which it was not known whether the message was stored; its answer named the ID
        #[arg(long, value_name = "ID", conflicts_with_all = ["to", "kind", "file", "reply_to", "text"])]
        again: Option<String>,
        /// The text; - reads it from standard input
        #[arg(value_name = "TEXT")]
        text: Option<String>,
    },
    /// The messages that wait, the oldest first, or message N
    Read {
        #[arg(value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        number: Option<u64>,
        /// First report that the work on message N has ended; once for each
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        done: Vec<u64>,
        /// First report that message N could not be done; once for each
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        failed: Vec<u64>,
    },
    /// Save the files of message N, or file K alone, and its text in ~/.ai-env-messages/NAME/N/
    Get {
        #[arg(value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        number: u64,
        #[arg(value_name = "K", value_parser = clap::value_parser!(u64).range(1..))]
        file: Option<u64>,
    },
    /// Where the sent message N stands at each receiver; without N, this agent's name, whom it may write to and when its token ends
    Status {
        #[arg(value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        number: Option<u64>,
    },
    /// Wait until a message comes, print it and end: for hours, without a word; exit 3 when another program listens for NAME
    Wait {
        /// First report that the work on message N has ended; once for each
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        done: Vec<u64>,
        /// First report that message N could not be done; once for each
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
        failed: Vec<u64>,
        /// End without a message after so many seconds
        #[arg(long, value_name = "SECONDS")]
        timeout: Option<u64>,
    },
    /// The tools as a tool server (MCP) on standard input and output
    Mcp,
}

/// An agent token's four lifetimes.
#[cfg(feature = "bridge")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum TokenTtl {
    #[value(name = "1h")]
    H1,
    #[value(name = "8h")]
    H8,
    #[value(name = "24h")]
    H24,
    #[value(name = "7d")]
    D7,
}

/// `ai-env relay token-key …` (feature `bridge`).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum RelayTokenKeyCmd {
    /// Make the keys that are missing, an active and a standby one, in this Mac's Secure Enclave (no Touch ID, no AWS call)
    Init,
    /// Write the active key's public half to /ai-env/relay/agent-key, with the rules of every [agent_scope] table and those of the [relay].restricted grants (as ai-env-deployer): again after each change of them
    Publish {
        /// The last day a token of it may end, UTC (default: a year from today; at most 731 days after the key was made)
        #[arg(long, value_name = "YYYY-MM-DD")]
        not_after: Option<String>,
        /// Let a source open with a token alone that needs the chat's approval today, because [relay].restricted no longer names its grant
        #[arg(long)]
        unrestrict: bool,
    },
    /// Make the standby key the active one and publish it (as ai-env-deployer): the relay then refuses every token of the old key
    Promote {
        /// Let a source open with a token alone that needs the chat's approval today, because [relay].restricted no longer names its grant
        #[arg(long)]
        unrestrict: bool,
    },
    /// This Mac's keys and what is published (no AWS call, no Touch ID)
    Show {
        /// The file every worker's host needs: both public keys as JSON
        #[arg(long, conflicts_with = "json")]
        ring: bool,
        /// One JSON object
        #[arg(long)]
        json: bool,
    },
}

/// `ai-env worker …` (feature `bridge`, microvm61b): a worker's config, sealed on this Mac and pushed to its SecureString.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum WorkerCmd {
    /// Seal a worker's config from the files its map names into credentials/workers/ID.env (a plaintext .env or standard input: no Touch ID; an ai-env container: one each); prints each name, where it came from and what it is, never a value
    Import {
        /// The worker's id, as ai-env relay allow names it
        id: String,
        /// The map: per line <TARGET> <FILE> <SOURCE> required|optional, or <TARGET> const:<VALUE> required|optional; FILE relative to the map's directory, or - for standard input (a dotenv text piped in, read once, at most 64 KiB, never a terminal: ssh SERVER "grep -E '^(export +)?NAME=' PATH" | ai-env worker import …); the first line of a target that gives a value wins
        #[arg(long, value_name = "FILE")]
        map: PathBuf,
        /// Only these targets, comma-separated or repeated (with --update: the rest stay as sealed)
        #[arg(long, value_name = "NAMES", value_delimiter = ',', requires = "update")]
        only: Vec<String>,
        /// Replace the names the map gives in the sealed config (one Touch ID) and keep the rest; the old container becomes ID.env.prev, still sealed, when it was the one last pushed (else ID.env.prev keeps that one)
        #[arg(long)]
        update: bool,
        /// Then push it, as ai-env worker push does, from the text in hand (no second unseal)
        #[arg(long)]
        push: bool,
    },
    /// Edit a worker's sealed config in the secure form (one Touch ID): a save that breaks its rules is refused, naming the variable and the rule; the container before the session becomes ID.env.prev when it was the one last pushed
    Edit {
        /// The worker's id
        id: String,
        /// Allow running inside tmux/screen (their servers keep a copy of the screen)
        #[arg(long)]
        insecure_terminal: bool,
    },
    /// Push a worker's sealed config (one Touch ID) to its SecureString /ai-env/workers/ID/env on the aws CLI's stdin, as ai-env-ops (the key of ai-env as …, else credentials/ops.env: one more Touch ID); refused under ai-env as root or ambient
    Push {
        /// The worker's id
        id: String,
        /// Unseal and check it, print its names, sizes and classes, and stop: no AWS call
        #[arg(long, conflicts_with = "if_changed")]
        check: bool,
        /// Push only when the container changed since the last push (state/workers/ID.toml), and never the container a --prev push rolled back from until it changes: otherwise no Touch ID and no AWS call
        #[arg(long)]
        if_changed: bool,
        /// Push ID.env.prev (the config last pushed before the container changed; before any push, the one the last change replaced): a config rollback, which --if-changed keeps until the container changes
        #[arg(long)]
        prev: bool,
    },
    /// Each worker's last push, whether its container changed since, and its tokens' days left ([warn] under 7, [NO ] expired: exit 1); no AWS call, no Touch ID
    Status {
        /// Only this worker
        id: Option<String>,
    },
    /// A worker's server settings, KEY=VALUE lines from state/infra.toml: the relay's address and name, the region, the Roles Anywhere ARNs and the parameter; no AWS call, no Touch ID
    ServerConfig {
        /// The worker's id
        id: String,
    },
}

/// `ai-env infra …` (feature `bridge`): the S3 infrastructure helpers the Makefile drives.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum InfraCmd {
    /// Scan a directory (the staged image tree) for secrets and unsafe Claude settings; exit 9 on any finding
    Scan {
        /// Directory to scan
        dir: PathBuf,
        /// Rule profile: image (tripwires + the baked-settings rules) or repo (tripwires only)
        #[arg(long, value_enum, default_value_t = crate::bridge::scan::Profile::Image)]
        profile: crate::bridge::scan::Profile,
        /// Extra tripwire patterns, one per line (default: [review].tripwires when that file exists)
        #[arg(long, value_name = "FILE")]
        tripwires: Option<PathBuf>,
        /// Allowed settings.json permission entries, one `allow <entry>` per line (default: [review].settings_policy when that file exists)
        #[arg(long, value_name = "FILE")]
        settings_policy: Option<PathBuf>,
        /// Machine-readable findings
        #[arg(long)]
        json: bool,
    },
    /// Write image/claude.lock from a release manifest.json, print it, compare it with the installed Cursor bundle, or print the bundle's version
    Pin {
        /// Release manifest.json to pin from (downloaded and signature-checked by `make claude-pin`)
        #[arg(long, value_name = "FILE", conflicts_with_all = ["check_bundle", "bundle_version"])]
        manifest: Option<PathBuf>,
        /// The lock file to write or read
        #[arg(long, value_name = "FILE", default_value = "image/claude.lock")]
        lock: PathBuf,
        /// Compare the lock's version with the installed Cursor bundle's: exit 0 when equal; 3 when they differ (a note: the lock is only the image's fallback, VMs follow the bundle: ai-env claude status); 1 without a readable lock or a bundle
        #[arg(long, conflicts_with = "bundle_version")]
        check_bundle: bool,
        /// Print the installed Cursor extension bundle's Claude Code version (the one VMs follow) and nothing else; exit 1 without a bundle
        #[arg(long)]
        bundle_version: bool,
        /// With --manifest: refuse a manifest whose version is not this one (lock not written)
        #[arg(long, value_name = "V", requires = "manifest", conflicts_with_all = ["check_bundle", "bundle_version"])]
        expect_version: Option<String>,
    },
    /// Read the Pulumi stack outputs plus live read-only get-microvm-image and (S5) get-network-connector, and show (or --write) the bridge.toml [aws] table and state/infra.toml
    Status {
        /// Edit bridge.toml [aws] in place (backup first) and write state/infra.toml
        #[arg(long)]
        write: bool,
        /// Read the outputs from FILE instead of `pulumi stack output --json` (tests; the live get-microvm-image and get-network-connector reads still run, so tests put a fake aws first on PATH)
        #[arg(long, value_name = "FILE", hide = true)]
        json_in: Option<PathBuf>,
        /// Pulumi stack
        #[arg(long, default_value = "dev")]
        stack: String,
        /// Pulumi project directory
        #[arg(long, value_name = "DIR", default_value = "infra")]
        cwd: PathBuf,
    },
    /// Check that the pinned managed base image version is AVAILABLE (exit 1 otherwise)
    BaseImage {
        /// Managed base image name
        #[arg(long, default_value = "al2023-1")]
        name: String,
        /// Pinned version
        #[arg(long, default_value = "1")]
        version: String,
        /// Read `list-managed-microvm-image-versions` JSON from FILE instead of calling AWS (tests)
        #[arg(long, value_name = "FILE", hide = true)]
        json_in: Option<PathBuf>,
    },
    /// Compare two `list-microvm-image-versions` snapshots taken around a deploy
    VersionsDiff {
        /// Snapshot taken before the deploy
        #[arg(long, value_name = "FILE")]
        before: PathBuf,
        /// Snapshot taken after the deploy
        #[arg(long, value_name = "FILE")]
        after: PathBuf,
        /// Append the image-version-delete probe verdict to lab/probes.jsonl
        #[arg(long)]
        record_probe: bool,
    },
}

/// `ai-env creds …` (feature `bridge`): credentials the bridge holds, sealed to the bridge keystore key.
/// A Claude Code version, `N.N.N` (`wire::pin::is_version`); anything else is a usage error (exit 2) before anything runs.
#[cfg(feature = "bridge")]
fn claude_version(v: &str) -> std::result::Result<String, String> {
    if crate::wire::pin::is_version(v) {
        Ok(v.to_string())
    } else {
        Err(format!("{v:?} is no Claude Code version (N.N.N)"))
    }
}

/// `ai-env claude …` (feature `bridge`, S11 part A): the Claude Code versions the VMs follow.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum ClaudeCmd {
    /// Each known version's phase (seen, signed, admitted, failed, staged, stale), which the bundle and the live windows run, the image's fallback; local reads only, no Touch ID
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Admit VERSION (default: the installed Cursor bundle's): the release manifest's signature (gpgv, the release key under its pinned fingerprint), the Linux binary's size and SHA-256, its markers, the Docker tests on it (make claude-admit-docker); no Touch ID; needs Docker and this checkout
    Admit {
        #[arg(value_parser = claude_version)]
        version: Option<String>,
        /// Admit again a version already admitted or failed, whatever its Docker failures
        #[arg(long)]
        redo: bool,
        /// Started by the wrapper (D5): quiet, its lock on fd 3; skips when Docker, the checkout or the local image is missing; admits again a version whose Docker tests failed while fewer than 3 Docker failures are recorded, 15 minutes after the last
        #[arg(long, hide = true)]
        auto: bool,
        #[arg(long)]
        json: bool,
    },
    /// Stage an admitted VERSION (default: the installed bundle's) in S3 through a credential-less internet VM (one Touch ID)
    Stage {
        #[arg(value_parser = claude_version)]
        version: Option<String>,
        /// Stage again: the object deleted first
        #[arg(long)]
        force: bool,
        #[arg(long)]
        json: bool,
    },
    /// Admit VERSION (default: the installed Cursor bundle's) if it is not admitted yet, then stage it in S3 (one Touch ID): admit's exits, then stage's; no deploy
    Update {
        #[arg(value_parser = claude_version)]
        version: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Forget VERSION: its S3 object (one Touch ID; none with --local), its binary on this Mac and its record
    Forget {
        #[arg(value_parser = claude_version)]
        version: String,
        /// This Mac only
        #[arg(long)]
        local: bool,
        /// Even a version a live Cursor window runs
        #[arg(long)]
        force: bool,
    },
    /// Keep the 3 newest staged versions, the bundle's and every live window's in S3, 2 binaries on this Mac: shows what goes; --yes deletes (one Touch ID)
    Gc {
        #[arg(long)]
        yes: bool,
        #[arg(long)]
        json: bool,
    },
    /// The verified release manifest of VERSION into DIR (make claude-pin)
    #[command(hide = true)]
    Manifest {
        #[arg(value_parser = claude_version)]
        version: String,
        #[arg(long, value_name = "DIR")]
        out: PathBuf,
    },
}

/// `ai-env audit …` (feature `bridge`, S11 part B).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum AuditCmd {
    /// The last N rows (default 20) that pass the filters; -f then follows new rows (Ctrl-C ends it, exit 0)
    Tail {
        /// How many rows
        #[arg(short = 'n', long = "lines", value_name = "N", default_value_t = 20, value_parser = clap::value_parser!(u32).range(1..=100_000))]
        n: u32,
        /// Keep printing rows as they are written
        #[arg(short = 'f', long)]
        follow: bool,
        #[command(flatten)]
        filter: AuditFilterArgs,
        /// Each row as stored, one JSON line each
        #[arg(long)]
        json: bool,
    },
    /// The rows whose one-line form holds PATTERN (a fixed string, not a regex) and that pass the filters; exit 1 when none
    Grep {
        /// The fixed string
        pattern: String,
        /// Ignore ASCII case
        #[arg(short = 'i', long = "ignore-case")]
        ignore_case: bool,
        #[command(flatten)]
        filter: AuditFilterArgs,
        /// Each matching row as stored, one JSON line each
        #[arg(long)]
        json: bool,
    },
}

/// The filters `audit tail` and `audit grep` share (all must hold).
#[cfg(feature = "bridge")]
#[derive(clap::Args, Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditFilterArgs {
    /// A session's rows, and its VMs' rows within each generation's span
    #[arg(long, value_name = "UUID")]
    pub session: Option<String>,
    /// Rows naming this VM
    #[arg(long, value_name = "ID")]
    pub vm: Option<String>,
    /// Only these events (comma-separated)
    #[arg(long, value_name = "EVENT", value_delimiter = ',')]
    pub event: Vec<String>,
    /// Only rows this actor wrote
    #[arg(long, value_enum, value_name = "WHO")]
    pub actor: Option<ActorArg>,
    /// Only rows written since WHEN (90s, 30m, 1h, 2d; an RFC 3339 UTC time; a UTC date YYYY-MM-DD)
    #[arg(long, value_name = "WHEN")]
    pub since: Option<String>,
    /// Only rows whose detail key K holds exactly V (repeatable)
    #[arg(long = "where", value_name = "K=V")]
    pub wheres: Vec<String>,
}

/// `--actor` of `ai-env audit` (the audit's `detail.actor` words).
#[cfg(feature = "bridge")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum ActorArg {
    Cli,
    Wrapper,
    Panel,
}

/// `--by` of `ai-env cost`.
#[cfg(feature = "bridge")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum CostBy {
    Day,
}

/// `ai-env panel …` (feature `bridge`, S11 part B).
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum PanelCmd {
    /// Serve the panel in the foreground until Ctrl-C; prints its URL once (it holds this run's bearer: do not share it); [panel] enabled = true in bridge.toml turns it on
    Serve {
        /// Port (default [panel].port, 7391; 0 picks a free one)
        #[arg(long, value_name = "N")]
        port: Option<u16>,
        /// The address to listen on: 127.0.0.1 only (anything else exits 2)
        #[arg(long, value_name = "ADDR")]
        bind: Option<String>,
    },
}

#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum CredsCmd {
    /// Seal the JSON of `aws iam create-access-key` (read from stdin): ai-env-runtime's key into credentials/aws.env, ai-env-ops' into credentials/ops.env
    AwsSet {
        /// IAM user the access key must belong to: ai-env-runtime (credentials/aws.env) or ai-env-ops (credentials/ops.env); the deployer's key is never stored here (creds deployer-key)
        #[arg(long, default_value = "ai-env-runtime")]
        user: String,
        /// Preflight only: keystore key, recovery recipient, age, writable target, fewer than two existing keys
        #[arg(long)]
        check: bool,
        /// Seal even when the keystore key has no recovery recipient
        #[arg(long)]
        force: bool,
    },
    /// Check a sealed AWS key (one Touch ID): aws sts get-caller-identity with that key alone must answer as its user, retried while IAM propagates; `id` and `arn` lines on stdout when it is not a terminal
    AwsVerify {
        /// ai-env-runtime (credentials/aws.env) or ai-env-ops (credentials/ops.env)
        #[arg(long, default_value = "ai-env-runtime")]
        user: String,
    },
    /// Hand a new ai-env-deployer key over to its Strongbox entry: pipe in the JSON of `aws iam create-access-key --user-name ai-env-deployer --output json`; this Mac's clipboard (concealed) carries it, it is pasted back, then checked with sts; it is never stored here
    DeployerKey {
        /// The stack's 12-digit account when neither state/infra.toml nor bridge.toml [aws] names it
        #[arg(long, value_name = "ACCOUNT", conflicts_with = "clipboard_check")]
        account: Option<String>,
        /// Only check the clipboard: a harmless marker goes on it as the key would (this Mac only, concealed); it must not paste on another Apple device
        #[arg(long)]
        clipboard_check: bool,
    },
    /// Seal the active Claude account's setup-token anew (what `claude setup-token` prints, logged in as that account) into credentials/accounts/NAME.env and install it as credentials/setup-token.env (default with no account); asks for it hidden
    SetupToken {
        /// Read one line from stdin (a pipe; a terminal is refused) instead of asking
        #[arg(long, conflicts_with = "from_env")]
        stdin: bool,
        /// Read CLAUDE_CODE_OAUTH_TOKEN from the environment instead of asking
        #[arg(long)]
        from_env: bool,
        /// Do not rebuild credentials/combined.env (a credentialed command then asks for Touch ID twice)
        #[arg(long)]
        no_combined: bool,
        /// Seal even when the keystore key has no recovery recipient
        #[arg(long)]
        force: bool,
    },
    /// What is sealed under credentials/, the Claude accounts among it, without Touch ID (unless --unseal)
    Status {
        /// One JSON document
        #[arg(long)]
        json: bool,
        /// Unseal the setup-token once (one Touch ID) and time it
        #[arg(long)]
        unseal: bool,
    },
    /// Delete the sealed setup-token, combined.env, every Claude account and their backups (a dry run without --yes); with --ops only credentials/ops.env and its backups
    Forget {
        /// Delete (default: list what would be deleted)
        #[arg(long)]
        yes: bool,
        /// The ops key instead: credentials/ops.env and its backups, nothing else (its key is then deleted in IAM: the commands are printed)
        #[arg(long)]
        ops: bool,
    },
    /// Claude accounts, each a sealed setup-token: add, use, list, forget, check; the active one is what new chats, moves and credentialed commands use
    Account {
        #[command(subcommand)]
        cmd: AccountCmd,
    },
}

/// `ai-env creds account …` (A1): several Claude accounts, one active.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum AccountCmd {
    /// Seal a Claude account's setup-token (what `claude setup-token` prints, logged in as that account) into credentials/accounts/NAME.env, and its combined.env (one Touch ID); asks for it hidden
    Add {
        /// The account's name: 1-32 of a-z 0-9 _ -, the first a letter or a digit
        name: String,
        /// Read one line from stdin (a pipe; a terminal is refused) instead of asking
        #[arg(long, conflicts_with = "from_env")]
        stdin: bool,
        /// Read CLAUDE_CODE_OAUTH_TOKEN from the environment instead of asking
        #[arg(long)]
        from_env: bool,
        /// Make it the active account too (a first account always is)
        #[arg(long = "use")]
        activate: bool,
        /// Seal even when the keystore key has no recovery recipient
        #[arg(long)]
        force: bool,
        /// A note kept with it (free text, 1-120 characters, never a credential), shown only by `creds account list` and `creds status`
        #[arg(long, value_name = "TEXT")]
        note: Option<String>,
    },
    /// Rename a Claude account (no Touch ID): its sealed files, its row, its usage and note, the active mark; the seal is unchanged
    Rename {
        /// The account's name now
        old: String,
        /// Its new name: 1-32 of a-z 0-9 _ -, the first a letter or a digit
        new: String,
    },
    /// Set a Claude account's note, or clear it with no TEXT (no Touch ID): free text, 1-120 characters, never a credential; only `creds account list` and `creds status` show it
    Note {
        /// The account's name
        name: String,
        /// The note (omit to clear it)
        text: Option<String>,
    },
    /// Make NAME the account every new chat, move and credentialed command uses (no Touch ID); running chats keep theirs until their next start
    Use {
        /// The account's name (ai-env creds account list names them)
        name: String,
    },
    /// The Claude accounts, the active one marked: no Touch ID
    List {
        /// One JSON document
        #[arg(long)]
        json: bool,
    },
    /// Delete one account's sealed token, its combined.env and backups (dry run without --yes)
    Forget {
        /// The account's name
        name: String,
        /// Delete (default: list what would be deleted)
        #[arg(long)]
        yes: bool,
    },
    /// One tiny turn per account on this Mac's claude (one Touch ID each): its 5-hour and weekly usage, with their reset times
    Check {
        /// The accounts to check (default: every one, the active one first)
        #[arg(value_name = "NAME")]
        names: Vec<String>,
        /// One JSON document (with each run's rate_limit_event and result lines, scrubbed)
        #[arg(long)]
        json: bool,
        /// The model of the turn
        #[arg(long, value_name = "M", default_value = "haiku")]
        model: String,
    },
}

/// The parse checks of the S8 operators' creds commands (`aws-set --user`,
/// `aws-verify`, `deployer-key`, `forget --ops`) and A1's `creds account`.
#[cfg(all(test, feature = "bridge"))]
#[allow(clippy::items_after_test_module)]
mod creds_cmd_tests {
    use super::{AccountCmd, Cli, Cmd, CredsCmd};
    use clap::{CommandFactory as _, Parser as _};

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(["ai-env", "creds"].into_iter().chain(args.iter().copied()))
    }

    fn creds(args: &[&str]) -> CredsCmd {
        match parse(args).unwrap_or_else(|e| panic!("{args:?}: {e}")).cmd {
            Cmd::Creds { cmd } => cmd,
            _ => panic!("{args:?}: not creds"),
        }
    }

    #[test]
    fn the_operator_key_commands_parse() {
        let CredsCmd::AwsSet { user, check: true, force: false } = creds(&["aws-set", "--user", "ai-env-ops", "--check"]) else { panic!("aws-set --user --check") };
        assert_eq!(user, "ai-env-ops");
        let CredsCmd::AwsVerify { user } = creds(&["aws-verify"]) else { panic!("aws-verify") };
        assert_eq!(user, "ai-env-runtime", "the default user");
        let CredsCmd::AwsVerify { user } = creds(&["aws-verify", "--user", "ai-env-ops"]) else { panic!("aws-verify --user") };
        assert_eq!(user, "ai-env-ops");
        let CredsCmd::DeployerKey { account: None, clipboard_check: false } = creds(&["deployer-key"]) else { panic!("deployer-key") };
        let CredsCmd::DeployerKey { account, clipboard_check: false } = creds(&["deployer-key", "--account", "123456789012"]) else { panic!("deployer-key --account") };
        assert_eq!(account.as_deref(), Some("123456789012"));
        let CredsCmd::DeployerKey { account: None, clipboard_check: true } = creds(&["deployer-key", "--clipboard-check"]) else { panic!("deployer-key --clipboard-check") };
        let CredsCmd::Forget { yes: true, ops: true } = creds(&["forget", "--ops", "--yes"]) else { panic!("forget --ops --yes") };
        let CredsCmd::Forget { yes: false, ops: false } = creds(&["forget"]) else { panic!("forget") };
        for bad in [&["deployer-key", "--clipboard-check", "--account", "123456789012"][..], &["deployer-key", "--account"], &["aws-verify", "--user"], &["aws-verify", "extra"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // Listed in `creds --help`, each with its one-line about.
        let mut cli = Cli::command();
        let help = cli.find_subcommand_mut("creds").expect("creds").render_help().to_string();
        for sub in ["aws-set", "aws-verify", "deployer-key", "setup-token", "status", "forget", "account"] {
            assert!(help.contains(sub), "{sub}: {help}");
        }
    }

    fn account(args: &[&str]) -> AccountCmd {
        match creds(&[&["account"][..], args].concat()) {
            CredsCmd::Account { cmd } => cmd,
            _ => panic!("{args:?}: not creds account"),
        }
    }

    /// A1: `creds account add|use|list|forget|check` parse with their
    /// flags (`--use` is the add's `activate`; check's names are optional,
    /// its model haiku by default), bad forms refuse, and `creds account
    /// --help` lists the seven.
    #[test]
    fn the_account_commands_parse() {
        let AccountCmd::Add { name, stdin: true, from_env: false, activate: true, force: false, note: None } = account(&["add", "work", "--stdin", "--use"]) else { panic!("add --stdin --use") };
        assert_eq!(name, "work");
        let AccountCmd::Add { stdin: false, from_env: true, activate: false, force: true, .. } = account(&["add", "spare", "--from-env", "--force"]) else { panic!("add --from-env --force") };
        let AccountCmd::Add { note: Some(note), .. } = account(&["add", "spare", "--note", "second seat"]) else { panic!("add --note") };
        assert_eq!(note, "second seat");
        let AccountCmd::Rename { old, new } = account(&["rename", "default", "team"]) else { panic!("rename") };
        assert_eq!((old.as_str(), new.as_str()), ("default", "team"));
        let AccountCmd::Note { name, text: Some(text) } = account(&["note", "team", "a seat"]) else { panic!("note NAME TEXT") };
        assert_eq!((name.as_str(), text.as_str()), ("team", "a seat"));
        let AccountCmd::Note { text: None, .. } = account(&["note", "team"]) else { panic!("note NAME") };
        assert!(parse(&["account", "rename", "default"]).is_err(), "rename needs NEW");
        let AccountCmd::Use { name } = account(&["use", "spare"]) else { panic!("use") };
        assert_eq!(name, "spare");
        let AccountCmd::List { json: true } = account(&["list", "--json"]) else { panic!("list --json") };
        let AccountCmd::List { json: false } = account(&["list"]) else { panic!("list") };
        let AccountCmd::Forget { name, yes: true } = account(&["forget", "old", "--yes"]) else { panic!("forget --yes") };
        assert_eq!(name, "old");
        let AccountCmd::Forget { yes: false, .. } = account(&["forget", "old"]) else { panic!("forget") };
        let AccountCmd::Check { names, json: false, model } = account(&["check"]) else { panic!("check") };
        assert!(names.is_empty() && model == "haiku", "{names:?} {model}");
        let AccountCmd::Check { names, json: true, model } = account(&["check", "work", "spare", "--json", "--model", "sonnet"]) else { panic!("check NAME… --json --model") };
        assert_eq!((names, model.as_str()), (vec!["work".to_string(), "spare".to_string()], "sonnet"));
        for bad in [&["account", "add"][..], &["account", "add", "w", "--stdin", "--from-env"], &["account", "use"], &["account", "use", "a", "b"], &["account", "forget"], &["account", "list", "x"], &["account", "check", "--model"], &["account"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let mut cli = Cli::command();
        let creds = cli.find_subcommand_mut("creds").expect("creds");
        let help = creds.find_subcommand_mut("account").expect("account").render_help().to_string();
        for sub in ["add", "rename", "note", "use", "list", "forget", "check"] {
            assert!(help.contains(sub), "{sub}: {help}");
        }
    }
}

/// `ai-env wrapper …` (feature `bridge`): the two S1 operator commands, S8's
/// settings sync, and the setting's status and uninstall.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum WrapperCmd {
    /// Point Cursor's claudeCode.claudeProcessWrapper at the sibling ai-env-claude (dry run unless --write; backs up settings.json)
    Install {
        /// Edit settings.json (default: a dry run that prints the snippet)
        #[arg(long)]
        write: bool,
        /// claudeCode.initialPermissionMode to write: default, manual, acceptEdits, plan or bypassPermissions
        /// (default: [wrapper].initial_permission_mode from bridge.toml, else default)
        #[arg(long, value_name = "M")]
        permission_mode: Option<String>,
        /// Also set [wrapper].mode in bridge.toml (backup first): remote runs Cursor's chats under the roots in a MicroVM, passthrough on this Mac
        #[arg(long, value_enum, value_name = "MODE")]
        mode: Option<WrapperModeArg>,
    },
    /// Take claudeCode.claudeProcessWrapper out of Cursor's settings: what Cursor starts afterwards is its bundled claude (dry run unless --write; backs up settings.json; initialPermissionMode and bridge.toml stay); it warns first while remote chats keep only their view on this Mac, which Cursor would then resume here (S9)
    Uninstall {
        /// Edit settings.json (default: a dry run that shows what would be removed)
        #[arg(long)]
        write: bool,
    },
    /// Promote the permission rules a session approved in its VMs into the image's settings (dry run unless --write; never a broad allow, a repo-scan finding or defaultMode)
    SettingsSync {
        /// Session id (a uuid)
        session: String,
        /// Promote this rule (repeatable): an entry the session added to permissions.allow, deny or ask
        #[arg(long = "rule", value_name = "R")]
        rule: Vec<String>,
        /// Promote every rule the session added that is safe
        #[arg(long)]
        all_safe: bool,
        /// Write image/claude/settings.json and the settings policy (backups first), then re-scan (default: a dry run)
        #[arg(long)]
        write: bool,
        /// The image directory (default: image/ under the git toplevel of the current directory; it must hold MANIFEST)
        #[arg(long, value_name = "DIR")]
        image_dir: Option<PathBuf>,
    },
    /// Print the invocation census (logs/census.jsonl); --record-probes writes the entrypoint and stock-ext-oauth verdicts and, once remote end rows exist, init-wrapper to lab/probes.jsonl
    Census {
        /// Only the last N rows
        #[arg(long, value_name = "N")]
        last: Option<usize>,
        /// Raw JSON lines instead of the text table
        #[arg(long)]
        json: bool,
        /// Derive the S1 verdicts (entrypoint, stock-ext-oauth) from the newest session row and, once the census
        /// holds remote end rows, S8's init-wrapper from the newest cold and warm ones (gap:cold or gap:warm while
        /// either is missing), and append them to lab/probes.jsonl (exit 1 when a verdict differs from its
        /// expectation, a gap included; the rows are written first)
        #[arg(long)]
        record_probes: bool,
    },
    /// Show whether Cursor's claudeProcessWrapper is set, which ai-env-claude it runs, the effective wrapper mode and roots, whether bridge.toml passes a remote session's start checks, which extension Cursor last ran, and which one each open Cursor window runs (read-only: no AWS, no Touch ID)
    Status {
        /// Machine-readable output (doctor --json's shape)
        #[arg(long)]
        json: bool,
    },
}

/// `ai-env session …` (feature `bridge`): the session registry the S2 pump
/// writes, and (S9) the store in S3 of a remote chat's transcript.
#[cfg(feature = "bridge")]
#[derive(Subcommand)]
pub enum SessionCmd {
    /// List registered sessions, newest first, each with its chat name last
    List {
        /// Pretty JSON array instead of text
        #[arg(long)]
        json: bool,
        /// Only the chats whose name (as Cursor shows it) holds TEXT, case-insensitive, its runs of spaces as one; names only, never ids (none: a line saying so, exit 0)
        #[arg(long, value_name = "TEXT")]
        title: Option<String>,
    },
    /// Show one session: its row (the chat's name on the second line), its generations, moves, timeline and cost
    Show {
        /// Session id (a uuid)
        uuid: String,
        /// Pretty JSON instead of text
        #[arg(long)]
        json: bool,
        /// The settings the session's claude changed in its VMs: the rules added in any VM's last capture, then each VM's other changes against the start, per scope (env values masked); written to quarantine/UUID/settings/diff.json
        #[arg(long)]
        settings_diff: bool,
    },
    /// Delete each session's row, its scratch config dir and its quarantine (the settings captures, diff.json and settings-sync's backups); every id is checked first, and one a wrapper still serves (active, detached, parked or migrating), session migrate is moving, or (without --purge) a chat approved a [relay].restricted grant refuses them all, nothing removed
    Forget {
        /// Session ids (uuids): every one is checked before any is removed
        #[arg(required = true, num_args = 1.., value_name = "UUID")]
        uuids: Vec<String>,
        /// Also delete their S3 transcripts, their manifests, the originals kept under state/transcripts and the views: one Touch ID for all of them, none when this Mac records none of them in S3
        #[arg(long)]
        purge: bool,
    },
    /// Move a remote chat to a new VM now: its running wrapper moves it between turns (one Touch ID there), or, with no wrapper, this command moves it (one Touch ID)
    Migrate {
        /// Session id (a uuid) of a remote chat (one on this Mac is refused, exit 9, before any Touch ID)
        uuid: String,
        /// One JSON document: session, outcome, how (live or offline), from_vm, to_vm, ms and code
        #[arg(long)]
        json: bool,
    },
    /// Put credentials for Docker work into the .env of a remote chat's project in its VM: their lines on stdin (pbpaste | ai-env session env UUID), each AI_DOCKER_REGISTRY_NAME="host user token", AI_DOCKER_GIT_NAME="repo token" or AI_DOCKER_SECRET_NAME="value", all of them or none; one Touch ID; prints their names
    Env {
        /// Session id (a uuid) of a remote chat
        uuid: String,
    },
    /// Close a remote session's socket from the wrapper's side; the session reattaches (T8.6)
    DropTransport {
        /// Session id (a uuid)
        uuid: String,
    },
    /// Upload a chat that began on this Mac to S3 (scanned first, resumable), then leave its view in place of the file: a chat over 64 MiB needs this, with --warm, before it reopens remote; refused (exit 9) when the cwd its transcript records is outside bridge.toml's roots or in no git repository, where it could never reopen
    Stage {
        /// Session id (a uuid)
        uuid: String,
        /// Then start or resume the VM of the chat's workspace now (ai-env vm warm of the cwd the chat began in, as its transcript records it, or as a remote chat's row does; it must lie in a git repository under bridge.toml's roots) and restore the chat from S3 into that VM, whatever its size: a reopen there keeps it, where a reopen pulls at most 64 MiB inside Cursor's window; a reopen takes that VM only with [vm].reuse_per_workspace on and no AI_ENV_BRIDGE_VM pin to another VM
        #[arg(long)]
        warm: bool,
        /// One JSON document
        #[arg(long)]
        json: bool,
    },
    /// Push a remote session's transcript from its VM to S3 now and rewrite its view
    Sync {
        /// Session id (a uuid)
        uuid: String,
        /// One JSON document
        #[arg(long)]
        json: bool,
    },
    /// Remove the S3 transcripts of sessions closed more than DAYS ago (a dry run without --yes)
    Gc {
        /// The store in S3 (required)
        #[arg(long, required = true)]
        remote: bool,
        /// Days since the session's last activity
        #[arg(long, value_name = "DAYS", default_value_t = 90, value_parser = clap::value_parser!(u32).range(1..=3650))]
        older_than: u32,
        /// Remove them (without it: list them)
        #[arg(long)]
        yes: bool,
        /// One JSON document
        #[arg(long)]
        json: bool,
    },
    /// Move S8's mirrored transcripts of remote chats into S3 and leave their views (a dry run without --yes)
    #[command(name = "migrate-s9")]
    MigrateS9 {
        /// Migrate them (without it: list them)
        #[arg(long)]
        yes: bool,
        /// One JSON document
        #[arg(long)]
        json: bool,
    },
}

/// S10's help texts (wave 2, D; plans/s10-contracts.md §6.1, §7.1, §7.2,
/// §2.7's reconcile): `session forget --help` says every id is checked
/// first and what refuses them all (a wrapper still serving one, whatever
/// its status, or a `session migrate` moving it), and that the purge asks
/// one Touch ID for all; `session migrate --help` names a local chat's
/// refusal and the keys of its `--json` document; `vm list --help` says it
/// then reconciles the registry locally (not with `--json`, which returns
/// before the reconcile) and never terminates; the `session` group's line
/// names S10's `migrate` beside S9's `migrate-s9`.
#[cfg(all(test, feature = "bridge"))]
#[allow(clippy::items_after_test_module)]
mod d_tests {
    use super::*;
    use clap::CommandFactory as _;

    /// `ai-env <cmd> <sub> --help`.
    fn long_help(cmd: &str, sub: &str) -> String {
        let mut cli = Cli::command();
        cli.find_subcommand_mut(cmd).and_then(|c| c.find_subcommand_mut(sub)).unwrap_or_else(|| panic!("{cmd} {sub}")).render_long_help().to_string()
    }

    #[test]
    fn the_s10_helps_say_what_forget_migrate_and_vm_list_do() {
        let (forget, migrate, list) = (long_help("session", "forget"), long_help("session", "migrate"), long_help("vm", "list"));
        let wants = [
            (&forget, "Delete each session's row, its scratch config dir and its quarantine"),
            (&forget, "every id is checked first, and one a wrapper still serves (active, detached, parked or migrating), session migrate is moving, or (without --purge) a chat approved a [relay].restricted grant refuses them all, nothing removed"),
            (&forget, "Also delete their S3 transcripts, their manifests, the originals kept under state/transcripts and the views: one Touch ID for all of them, none when this Mac records none of them in S3"),
            (&migrate, "Session id (a uuid) of a remote chat (one on this Mac is refused, exit 9, before any Touch ID)"),
            (&migrate, "One JSON document: session, outcome, how (live or offline), from_vm, to_vm, ms and code"),
            (&list, "TERMINATED hidden without --all; then, without --json, the registry reconciled locally (S10)"),
            (&list, "a session row whose VM is gone and whose wrapper is dead closed (never a terminate, no Touch ID of its own)"),
        ];
        let missing: Vec<&str> = wants.iter().filter(|(help, want)| !help.contains(want)).map(|(_, want)| *want).collect();
        assert!(missing.is_empty(), "missing {missing:?}:\n{forget}\n{migrate}\n{list}");
        assert!(!forget.contains("refused while the session is active"), "S9's text: a detached, parked or migrating chat's live wrapper refuses it too\n{forget}");
    }

    /// `ai-env --help` lists the `session` group with this line, and
    /// `session --help` opens with it.
    #[test]
    fn the_session_groups_line_names_migrate_beside_migrate_s9() {
        let want = "a remote chat's transcript in S3 (S9): stage, sync, gc --remote, migrate-s9; a remote chat to a new VM now (S10): migrate";
        let mut cli = Cli::command();
        let top = cli.render_long_help().to_string();
        let session = cli.find_subcommand_mut("session").expect("session").render_long_help().to_string();
        for help in [&top, &session] {
            assert!(help.contains(want), "{help}");
        }
    }
}

#[derive(Subcommand)]
pub enum KeysCmd {
    /// List keys with kind, policy and recovery status
    List,
    /// Show one key's details and public recipients
    Show { name: String },
    /// Set the default key
    Default { name: String },
    /// Add a public recipient (e.g. a server's age key) to a named key
    AddRecipient {
        /// Key name
        name: String,
        /// The PUBLIC recipient (age1…, from `age-keygen -y`) — never the
        /// AGE-SECRET-KEY private half. A post-quantum key takes age1pq1… and
        /// age1tagpq1… recipients, a classic one the others
        recipient: String,
        /// Note stored beside the recipient in recipients.txt
        #[arg(long, value_name = "TEXT")]
        label: Option<String>,
        /// Also re-encrypt this key's existing containers under DIR
        /// (one Touch ID prompt per file)
        #[arg(long, value_name = "DIR")]
        rekey: Option<PathBuf>,
        /// Skip the >10-files confirmation for --rekey
        #[arg(long)]
        yes: bool,
    },
    /// Recreate a key from its Strongbox recovery identity (new SE key of that
    /// identity's kind; optionally re-encrypt existing files to it)
    Restore {
        /// Key name (may reuse a forgotten key's name)
        name: String,
        /// Authentication required to use the new key
        #[arg(long, default_value = "any-biometry-or-passcode")]
        access_control: String,
        /// Name of the Strongbox entry (informational)
        #[arg(long, value_name = "TEXT")]
        strongbox_entry: Option<String>,
        /// After restoring, re-encrypt every container under DIR that the
        /// pasted identity opens (no Touch ID prompts). If the key already
        /// exists, only this sweep runs — no new key is created — and the
        /// identity may be one the key had before --new-recovery
        #[arg(long, value_name = "DIR")]
        rekey: Option<PathBuf>,
        /// Generate a FRESH recovery identity (full ceremony) instead of
        /// keeping the pasted one — for suspected-compromise restores. The
        /// new key is post-quantum, whatever the old one was
        #[arg(long)]
        new_recovery: bool,
    },
    /// Replace a classic key by a post-quantum pair of the same name, and
    /// re-encrypt its files under each DIR to it. Asks for the key's recovery
    /// identity, for the new one to be saved and pasted back, and for one Touch
    /// ID; the old key stays as NAME-classic. A rotation that was stopped goes
    /// on when the same command is run again
    Rotate {
        /// Key name
        name: String,
        /// Folder whose files of this key are re-encrypted (repeat it for more)
        #[arg(long, value_name = "DIR", required = true)]
        rekey: Vec<PathBuf>,
        /// File with further post-quantum recipients, one a line (age1pq1… or
        /// age1tagpq1…), for everything sealed to the new key
        #[arg(long, value_name = "PATH")]
        recipient_file: Vec<PathBuf>,
        /// Note stored beside those recipients in recipients.txt
        #[arg(long, value_name = "TEXT", requires = "recipient_file")]
        label: Option<String>,
    },
    /// Remove a key's LOCAL files (the enclave key is orphaned forever)
    Forget {
        name: String,
        /// Confirm
        #[arg(long)]
        yes: bool,
    },
}

pub fn run(cli: Cli) -> Result<()> {
    // The VM entrypoint runs as PID 1 with a bare environment: it must never
    // depend on `HOME` or a keystore directory.
    #[cfg(feature = "shim")]
    if let Cmd::Shim(args) = cli.cmd {
        return crate::shim::run(args);
    }
    // The agent's helper in the VM (S8) runs with the environment the shim gives it: no keystore either.
    #[cfg(feature = "shim")]
    if let Cmd::ShimIo(args) = cli.cmd {
        return crate::shim::wshelper::run(args);
    }
    let store = Keystore::resolve(cli.key_dir)?;
    #[cfg(feature = "bridge")]
    crate::bridge::identity::init(&store);
    let r = match cli.cmd {
        Cmd::Keygen { name, access_control, strongbox_entry, no_recovery } => {
            let age = age_cmd::AgeTool::probe()?;
            ceremony::keygen(
                &store,
                &age,
                &ceremony::KeygenOpts { name, access_control, strongbox_entry, no_recovery },
            )
        }
        Cmd::Encrypt { file, key, stdout, force } => {
            let age = age_cmd::AgeTool::probe()?;
            let stdout = stdout || file == std::path::Path::new("-");
            commands::encrypt(&store, &age, &commands::EncryptOpts { file, key, stdout, force })
        }
        Cmd::Show { file, key, identity } => {
            let age = age_cmd::AgeTool::probe()?;
            commands::show(
                &store,
                &age,
                &commands::DecryptOpts { file, output: None, key, identity, force: false },
            )
        }
        Cmd::Decrypt { file, output, key, identity, force } => {
            let age = age_cmd::AgeTool::probe()?;
            commands::decrypt(
                &store,
                &age,
                &commands::DecryptOpts { file, output, key, identity, force },
            )
        }
        Cmd::Run { file, key, identity, command } => {
            let age = age_cmd::AgeTool::probe()?;
            commands::run(&store, &age, &commands::RunOpts { file, key, identity, command })
        }
        Cmd::Edit { file, key, identity, insecure_terminal } => {
            let age = age_cmd::AgeTool::probe()?;
            edit::run_edit(&store, &age, &edit::EditOpts { file, key, identity, insecure_terminal })
        }
        Cmd::Which { file } => commands::which(&store, &file),
        Cmd::Info { file, json } => commands::info(&store, &file, json),
        Cmd::Keys { cmd } => match cmd {
            KeysCmd::List => commands::keys_list(&store),
            KeysCmd::Show { name } => commands::keys_show(&store, &name),
            KeysCmd::Default { name } => commands::keys_default(&store, &name),
            KeysCmd::AddRecipient { name, recipient, label, rekey, yes } => {
                let age = age_cmd::AgeTool::probe()?;
                commands::keys_add_recipient(
                    &store,
                    &age,
                    &name,
                    &recipient,
                    label.as_deref(),
                    rekey.as_deref(),
                    yes,
                )
            }
            KeysCmd::Restore { name, access_control, strongbox_entry, rekey, new_recovery } => {
                let age = age_cmd::AgeTool::probe()?;
                ceremony::restore(
                    &store,
                    &age,
                    &ceremony::RestoreOpts { name, access_control, strongbox_entry, rekey, new_recovery },
                )
            }
            KeysCmd::Rotate { name, rekey, recipient_file, label } => {
                let age = age_cmd::AgeTool::probe()?;
                rotate::rotate(
                    &store,
                    &age,
                    &rotate::RotateOpts { name, dirs: rekey, recipient_files: recipient_file, label },
                )
            }
            KeysCmd::Forget { name, yes } => commands::keys_forget(&store, &name, yes),
        },
        Cmd::Rekey { dir, dry_run, yes, to } => {
            let age = age_cmd::AgeTool::probe()?;
            match to {
                Some(to) => rotate::rekey_to(&store, &age, &dir, &to, dry_run, yes),
                None => commands::rekey(&store, &age, &dir, dry_run, yes),
            }
        }
        Cmd::VerifyRecovery { name } => {
            let age = age_cmd::AgeTool::probe()?;
            commands::verify_recovery(&store, &age, &name)
        }
        #[cfg(feature = "bridge")]
        Cmd::Doctor { json, tls: true } => commands::doctor_report_under("ai-env doctor --tls", &crate::bridge::tlsprobe::rows(), json, false),
        Cmd::Doctor { json, .. } => doctor(&store, &default_file(), json),
        #[cfg(feature = "bridge")]
        Cmd::Gates { json, out, only } => crate::bridge::gates::main(json, out, only),
        #[cfg(feature = "bridge")]
        Cmd::Wrapper { cmd } => match cmd {
            WrapperCmd::Install { write, permission_mode, mode: None } => crate::bridge::wrapper::install(write, permission_mode),
            WrapperCmd::Install { write, permission_mode, mode: Some(mode) } => crate::bridge::wrapper::install_mode(write, permission_mode, mode.mode()),
            WrapperCmd::Uninstall { write } => crate::bridge::wrapper::uninstall(write),
            WrapperCmd::Census { last, json, record_probes } => crate::bridge::wrapper::census(last, json, record_probes),
            WrapperCmd::SettingsSync { session, rule, all_safe, write, image_dir } => crate::bridge::wrapper::settings_sync(&session, &rule, all_safe, write, image_dir.as_deref()),
            WrapperCmd::Status { json } => crate::bridge::wrapper_status::status(json),
        },
        #[cfg(feature = "bridge")]
        Cmd::Session { cmd } => match cmd {
            SessionCmd::List { json, title } => crate::bridge::registry::cmd_list(json, title.as_deref()),
            SessionCmd::Show { uuid, json, settings_diff: false } => crate::bridge::registry::cmd_show(&uuid, json),
            SessionCmd::Show { uuid, json, settings_diff: true } => crate::bridge::settings_capture::cmd_settings_diff(&uuid, json),
            SessionCmd::Forget { uuids, purge } => crate::bridge::registry::cmd_forget(&store, &uuids, purge),
            SessionCmd::Migrate { uuid, json } => crate::bridge::migrate::cmd_migrate(&store, &uuid, json),
            SessionCmd::Env { uuid } => crate::bridge::relay::session_env::cmd_env(&store, &uuid),
            SessionCmd::DropTransport { uuid } => crate::bridge::registry::cmd_drop_transport(&uuid),
            SessionCmd::Stage { uuid, warm, json } => crate::bridge::s3::stage::cmd_stage(&store, &uuid, warm, json),
            SessionCmd::Sync { uuid, json } => crate::bridge::s3::cmd_sync(&store, &uuid, json),
            SessionCmd::Gc { remote: _, older_than, yes, json } => crate::bridge::s3::cmd_gc(&store, older_than, yes, json),
            SessionCmd::MigrateS9 { yes, json } => crate::bridge::s3::cmd_migrate_s9(&store, yes, json),
        },
        #[cfg(feature = "bridge")]
        Cmd::Infra { cmd } => match cmd {
            InfraCmd::Scan { dir, profile, tripwires, settings_policy, json } => {
                crate::bridge::scan::cmd_scan(&dir, profile, tripwires.as_deref(), settings_policy.as_deref(), json)
            }
            InfraCmd::Pin { manifest, lock, check_bundle, bundle_version, expect_version } => crate::bridge::imagepin::cmd_pin(manifest.as_deref(), &lock, check_bundle, bundle_version, expect_version.as_deref()),
            InfraCmd::Status { write, json_in, stack, cwd } => crate::bridge::infra::cmd_status(write, json_in.as_deref(), &stack, &cwd),
            InfraCmd::BaseImage { name, version, json_in } => crate::bridge::infra::cmd_base_image(&name, &version, json_in.as_deref()),
            InfraCmd::VersionsDiff { before, after, record_probe } => crate::bridge::infra::cmd_versions_diff(&before, &after, record_probe),
        },
        #[cfg(feature = "bridge")]
        Cmd::Claude { cmd } => match cmd {
            ClaudeCmd::Status { json } => crate::bridge::claude::cmd_status(json),
            ClaudeCmd::Admit { version, redo, auto, json } => crate::bridge::claude::admit::cmd_admit(version.as_deref(), redo, auto, json),
            ClaudeCmd::Stage { version, force, json } => crate::bridge::claude::stage::cmd_stage(&store, version.as_deref(), force, json),
            ClaudeCmd::Update { version, json } => crate::bridge::claude::stage::cmd_update(&store, version.as_deref(), json),
            ClaudeCmd::Forget { version, local, force } => crate::bridge::claude::gc::cmd_forget(&store, &version, local, force),
            ClaudeCmd::Gc { yes, json } => crate::bridge::claude::gc::cmd_gc(&store, yes, json),
            ClaudeCmd::Manifest { version, out } => crate::bridge::claude::release::cmd_manifest(&version, &out),
        },
        #[cfg(feature = "bridge")]
        Cmd::Audit { cmd } => match cmd {
            AuditCmd::Tail { n, follow, filter, json } => crate::bridge::audit::read::cmd_tail(n, follow, &filter, json),
            AuditCmd::Grep { pattern, ignore_case, filter, json } => crate::bridge::audit::read::cmd_grep(&pattern, ignore_case, &filter, json),
        },
        #[cfg(feature = "bridge")]
        Cmd::Cost { since, until, by, json, compare, no_tests } => crate::bridge::cost::cmd_cost(since.as_deref(), until.as_deref(), by.is_some(), json, compare.as_deref(), if no_tests { crate::bridge::cost::Tests::Exclude } else { crate::bridge::cost::Tests::Merge }),
        #[cfg(feature = "bridge")]
        Cmd::Panel { cmd: PanelCmd::Serve { port, bind } } => crate::bridge::panel::cmd_serve(&store, port, bind.as_deref()),
        #[cfg(feature = "bridge")]
        Cmd::Creds { cmd } => match cmd {
            CredsCmd::AwsSet { user, check, force } => crate::bridge::creds::cmd_aws_set(&store, &user, check, force),
            CredsCmd::AwsVerify { user } => crate::bridge::creds::cmd_aws_verify(&store, &user),
            CredsCmd::DeployerKey { account, clipboard_check } => crate::bridge::handover::cmd_deployer_key(&store, account.as_deref(), clipboard_check),
            CredsCmd::SetupToken { stdin, from_env, no_combined, force } => {
                crate::bridge::setup_token::cmd_setup_token(&store, crate::bridge::setup_token::SetupTokenOpts { stdin, from_env, no_combined, force })
            }
            CredsCmd::Status { json, unseal } => crate::bridge::setup_token::cmd_status(&store, json, unseal),
            CredsCmd::Forget { yes, ops: false } => crate::bridge::setup_token::cmd_forget(yes),
            CredsCmd::Forget { yes, ops: true } => crate::bridge::setup_token::cmd_forget_ops(yes),
            CredsCmd::Account { cmd } => crate::bridge::accounts::cmd::main(&store, cmd),
        },
        #[cfg(feature = "bridge")]
        Cmd::Vm { cmd } => crate::bridge::vm::cmd::main(&store, cmd),
        #[cfg(feature = "bridge")]
        Cmd::Box { cmd } => crate::bridge::boxcmd::main(&store, cmd),
        #[cfg(feature = "bridge")]
        Cmd::Lab { cmd } => crate::bridge::vm::cmd::lab_main(&store, cmd),
        #[cfg(feature = "bridge")]
        Cmd::Egress { cmd } => crate::bridge::egress::cli::main(&store, cmd),
        #[cfg(feature = "bridge")]
        Cmd::Proxy { cmd } => crate::bridge::egress::cli::proxy_main(cmd),
        #[cfg(feature = "bridge")]
        Cmd::Relay { cmd } => crate::bridge::relay::cli::main(&store, cmd),
        #[cfg(feature = "bridge")]
        Cmd::Messenger { cmd } => crate::bridge::messenger::main(&store, cmd),
        #[cfg(feature = "bridge")]
        Cmd::Msg { name, cmd } => crate::bridge::messenger::msg::main(&store, name.as_deref(), cmd),
        #[cfg(feature = "bridge")]
        Cmd::Worker { cmd } => crate::bridge::workers::main(&store, cmd),
        #[cfg(feature = "bridge")]
        Cmd::As { identity, account, check, command } => crate::bridge::identity::cmd_as(&store, identity, account.as_deref(), check, &command),
        #[cfg(feature = "shim")]
        Cmd::Shim(_) => unreachable!("shim is dispatched before the keystore is resolved"),
        #[cfg(feature = "shim")]
        Cmd::ShimIo(_) => unreachable!("shim-io is dispatched before the keystore is resolved"),
    };
    #[cfg(feature = "bridge")]
    crate::bridge::identity::forget();
    r
}

/// `ai-env doctor`: the classic rows, plus the bridge rows when built with
/// the `bridge` feature. Exit 1 on any `[NO ]`, 5 when AWS refuses the key
/// of the identity `ai-env as` declared (S8 operators: the only case, §8.2),
/// else 0.
fn doctor(store: &Keystore, file: &std::path::Path, json: bool) -> Result<()> {
    #[allow(unused_mut)]
    let mut lines = commands::doctor_lines(store, file)?;
    let auth_unavailable = {
        #[cfg(feature = "bridge")]
        {
            let bridge = crate::bridge::doctor::rows(store);
            lines.extend(bridge.lines);
            bridge.auth_unavailable
        }
        #[cfg(not(feature = "bridge"))]
        {
            false
        }
    };
    commands::doctor_report(&lines, json, auth_unavailable)
}

#[cfg(all(test, feature = "bridge"))]
mod tests {
    use super::{since, BoxCmd, Cli, Cmd, EgressCmd, MessengerCmd, MsgCmd, RelayCmd, RelayTlsCmd, RelayTokenCmd, RelayTokenKeyCmd, SessionCmd, TokenTtl, VmCmd, WorkerCmd, WrapperCmd, WrapperModeArg};
    use clap::{CommandFactory as _, Parser as _};

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("ai-env").chain(args.iter().copied()))
    }

    fn cmd(args: &[&str]) -> Cmd {
        parse(args).unwrap_or_else(|e| panic!("{args:?}: {e}")).cmd
    }

    #[test]
    fn the_messengers_times_are_minutes_hours_or_days_up_to_30() {
        for (text, seconds) in [("30m", 1_800), ("24h", 86_400), ("7d", 604_800), ("30d", 2_592_000), ("720h", 2_592_000), ("1m", 60)] {
            assert_eq!(since(text), Ok(seconds), "{text}");
        }
        for bad in ["", "h", "5", "5s", "0m", "31d", "721h", "-1h", "+1h", " 1h", "1.5h", "1 h", "4294967295d", "99999999999d", "1\u{e9}", "\u{e9}"] {
            assert_eq!(since(bad), Err("a time such as 30m, 24h or 7d, at most 30d".to_string()), "{bad:?}");
        }
    }

    /// S8's commands and flags (C8) parse with their values; what clap
    /// bounds is refused (a cap of 0 MiB, a mode the config cannot hold,
    /// `vm warm --dry-run` with the prewarm's flag).
    #[test]
    fn the_s8_commands_parse_with_their_flags() {
        let Cmd::Box { cmd: BoxCmd::Seed { workspace, branch, no_wip: true, replace: true, dry_run: true, max_mib: Some(64), json: true } } = cmd(&["box", "seed", "/w", "--branch", "dev", "--no-wip", "--replace", "--dry-run", "--max-mib", "64", "--json"]) else {
            panic!("box seed")
        };
        assert_eq!((workspace, branch.as_deref()), (Some(std::path::PathBuf::from("/w")), Some("dev")));
        let Cmd::Box { cmd: BoxCmd::Seed { workspace: None, branch: None, no_wip: false, replace: false, dry_run: false, max_mib: None, json: false } } = cmd(&["box", "seed"]) else {
            panic!("box seed, every default")
        };
        let Cmd::Box { cmd: BoxCmd::Fetch { target, wip: true, dry_run: true, max_mib: Some(256), smart_http: false, json: true } } = cmd(&["box", "fetch", "ws", "--wip", "--dry-run", "--max-mib", "256", "--json"]) else {
            panic!("box fetch")
        };
        assert_eq!(target.as_deref(), Some("ws"));
        let Cmd::Vm { cmd: VmCmd::Warm { dry_run: true, prewarm: false, .. } } = cmd(&["vm", "warm", "/w", "--dry-run"]) else { panic!("vm warm --dry-run") };
        let Cmd::Vm { cmd: VmCmd::Warm { dry_run: false, prewarm: true, .. } } = cmd(&["vm", "warm", "/w", "--prewarm"]) else { panic!("vm warm --prewarm") };
        let Cmd::Session { cmd: SessionCmd::Show { settings_diff: true, json: true, .. } } = cmd(&["session", "show", "u", "--settings-diff", "--json"]) else { panic!("session show --settings-diff") };
        let Cmd::Session { cmd: SessionCmd::DropTransport { uuid } } = cmd(&["session", "drop-transport", "u"]) else { panic!("session drop-transport") };
        assert_eq!(uuid, "u");
        let Cmd::Session { cmd: SessionCmd::Env { uuid } } = cmd(&["session", "env", "u"]) else { panic!("session env") };
        assert_eq!(uuid, "u");
        let Cmd::Wrapper { cmd: WrapperCmd::SettingsSync { session, rule, all_safe: true, write: true, image_dir } } =
            cmd(&["wrapper", "settings-sync", "u", "--rule", "Bash(git status)", "--rule", "Read", "--all-safe", "--write", "--image-dir", "/i"])
        else {
            panic!("wrapper settings-sync")
        };
        assert_eq!((session.as_str(), rule, image_dir), ("u", vec!["Bash(git status)".to_string(), "Read".to_string()], Some(std::path::PathBuf::from("/i"))));
        let Cmd::Wrapper { cmd: WrapperCmd::Install { mode: Some(WrapperModeArg::Remote), write: true, .. } } = cmd(&["wrapper", "install", "--write", "--mode", "remote"]) else { panic!("wrapper install --mode") };
        let Cmd::Wrapper { cmd: WrapperCmd::Install { mode: None, .. } } = cmd(&["wrapper", "install"]) else { panic!("wrapper install") };
        let Cmd::Wrapper { cmd: WrapperCmd::Uninstall { write: true } } = cmd(&["wrapper", "uninstall", "--write"]) else { panic!("wrapper uninstall --write") };
        let Cmd::Wrapper { cmd: WrapperCmd::Uninstall { write: false } } = cmd(&["wrapper", "uninstall"]) else { panic!("wrapper uninstall") };
        assert_eq!(WrapperModeArg::Passthrough.mode().name(), "passthrough");
        assert_eq!(WrapperModeArg::Remote.mode().name(), "remote");
        for bad in [
            &["box", "seed", "--max-mib", "0"][..],
            &["box", "fetch", "--max-mib", "1025"],
            &["wrapper", "install", "--mode", "local-child"],
            // uninstall leaves bridge.toml and initialPermissionMode alone: no --mode, no --permission-mode.
            &["wrapper", "uninstall", "--mode", "remote"],
            &["wrapper", "uninstall", "--permission-mode", "plan"],
            &["vm", "warm", "/w", "--dry-run", "--prewarm"],
            &["vm", "warm", "--dry-run"],
            &["session", "drop-transport"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // The prewarm's flag stays out of the help; box is listed.
        let mut cli = Cli::command();
        let warm = cli.find_subcommand_mut("vm").and_then(|vm| vm.find_subcommand_mut("warm")).expect("vm warm").render_help().to_string();
        assert!(warm.contains("--dry-run") && !warm.contains("--prewarm"), "{warm}");
        assert!(Cli::command().render_help().to_string().contains("box"));
    }

    /// S9's `box` commands (plans/s9-contracts.md §4.1 to §4.3): `review`
    /// takes REV or the hook's hidden `--pre-push REMOTE URL`, never both,
    /// and `--base` only with REV; `hook-install` its repository;
    /// `fetch --smart-http` never with `--wip` (the snapshot is `/codeout`'s).
    #[test]
    fn box_review_hook_install_and_smart_http_parse() {
        let Cmd::Box { cmd: BoxCmd::Review { rev: Some(rev), base, repo: None, json: false, pre_push: None } } = cmd(&["box", "review", "HEAD"]) else { panic!("box review HEAD") };
        assert_eq!((rev.as_str(), base.len()), ("HEAD", 0));
        let Cmd::Box { cmd: BoxCmd::Review { rev: Some(rev), base, repo: Some(repo), json: true, pre_push: None } } = cmd(&["box", "review", "dev", "--base", "origin/main", "--base", "origin/dev", "--repo", "/r", "--json"]) else {
            panic!("box review with bases")
        };
        assert_eq!((rev.as_str(), base, repo), ("dev", vec!["origin/main".to_string(), "origin/dev".to_string()], std::path::PathBuf::from("/r")));
        let Cmd::Box { cmd: BoxCmd::Review { rev: None, pre_push: Some(pushed), .. } } = cmd(&["box", "review", "--pre-push", "origin", "git@example.invalid:o/r.git"]) else { panic!("box review --pre-push") };
        assert_eq!(pushed, ["origin", "git@example.invalid:o/r.git"]);
        let Cmd::Box { cmd: BoxCmd::HookInstall { repo: None, dry_run: false, json: false } } = cmd(&["box", "hook-install"]) else { panic!("box hook-install") };
        let Cmd::Box { cmd: BoxCmd::HookInstall { repo: Some(repo), dry_run: true, json: true } } = cmd(&["box", "hook-install", "/r", "--dry-run", "--json"]) else { panic!("box hook-install /r") };
        assert_eq!(repo, std::path::PathBuf::from("/r"));
        let Cmd::Box { cmd: BoxCmd::Fetch { smart_http: true, wip: false, dry_run: true, .. } } = cmd(&["box", "fetch", "--smart-http", "--dry-run"]) else { panic!("box fetch --smart-http") };
        for bad in [
            &["box", "review"][..],
            &["box", "review", "HEAD", "--pre-push", "origin", "u"],
            &["box", "review", "--pre-push", "origin"],
            &["box", "review", "--base", "x", "--pre-push", "origin", "u"],
            &["box", "hook-install", "/r", "/s"],
            &["box", "fetch", "--smart-http", "--wip"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let review = long_help("box", "review");
        assert!(!review.contains("--pre-push") && review.contains("--base"), "the hook's flag stays out of the help:\n{review}");
    }

    /// S9's `session` commands (§4.4): `stage`, `sync`, `gc --remote` (90
    /// days unless told, 1 to 3650), `migrate-s9`, and `forget --purge`.
    #[test]
    fn session_s9_commands_parse() {
        let id = "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b";
        let Cmd::Session { cmd: SessionCmd::Stage { uuid, warm: true, json: true } } = cmd(&["session", "stage", id, "--warm", "--json"]) else { panic!("session stage") };
        assert_eq!(uuid, id);
        let Cmd::Session { cmd: SessionCmd::Stage { warm: false, json: false, .. } } = cmd(&["session", "stage", id]) else { panic!("session stage, every default") };
        let Cmd::Session { cmd: SessionCmd::Sync { uuid, json: false } } = cmd(&["session", "sync", id]) else { panic!("session sync") };
        assert_eq!(uuid, id);
        let Cmd::Session { cmd: SessionCmd::Gc { remote: true, older_than: 90, yes: false, json: false } } = cmd(&["session", "gc", "--remote"]) else { panic!("session gc --remote") };
        let Cmd::Session { cmd: SessionCmd::Gc { remote: true, older_than: 30, yes: true, json: true } } = cmd(&["session", "gc", "--remote", "--older-than", "30", "--yes", "--json"]) else { panic!("session gc, every flag") };
        let Cmd::Session { cmd: SessionCmd::MigrateS9 { yes: true, json: false } } = cmd(&["session", "migrate-s9", "--yes"]) else { panic!("session migrate-s9") };
        let Cmd::Session { cmd: SessionCmd::Forget { uuids, purge: true } } = cmd(&["session", "forget", id, "--purge"]) else { panic!("session forget --purge") };
        assert_eq!(uuids, [id]);
        let Cmd::Session { cmd: SessionCmd::Forget { purge: false, .. } } = cmd(&["session", "forget", id]) else { panic!("session forget") };
        for bad in [
            &["session", "gc"][..],
            &["session", "gc", "--remote", "--older-than", "0"],
            &["session", "gc", "--remote", "--older-than", "3651"],
            &["session", "stage"],
            &["session", "sync"],
            &["session", "migrate_s9"],
            &["session", "migrate-s9", id],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// S10's `session` commands (plans/s10-contracts.md §7.1, §7.2):
    /// `migrate` with and without `--json`; `forget` of several ids, with
    /// `--purge`; `forget` of none refused; `migrate` takes one id.
    #[test]
    fn session_s10_commands_parse() {
        let (a, b, c) = ("0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b", "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c", "0199a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5d");
        let Cmd::Session { cmd: SessionCmd::Migrate { uuid, json: false } } = cmd(&["session", "migrate", a]) else { panic!("session migrate") };
        assert_eq!(uuid, a);
        let Cmd::Session { cmd: SessionCmd::Migrate { uuid, json: true } } = cmd(&["session", "migrate", a, "--json"]) else { panic!("session migrate --json") };
        assert_eq!(uuid, a);
        let Cmd::Session { cmd: SessionCmd::Forget { uuids, purge: true } } = cmd(&["session", "forget", a, b, c, "--purge"]) else { panic!("session forget of three ids --purge") };
        assert_eq!(uuids, [a, b, c], "in their order");
        let Cmd::Session { cmd: SessionCmd::Forget { uuids, purge: false } } = cmd(&["session", "forget", a, b]) else { panic!("session forget of two ids") };
        assert_eq!(uuids, [a, b]);
        for bad in [&["session", "forget"][..], &["session", "forget", "--purge"], &["session", "migrate"], &["session", "migrate", a, b], &["session", "migrate", a, "--purge"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let migrate = long_help("session", "migrate");
        assert!(migrate.contains("Move a remote chat to a new VM now: its running wrapper moves it between turns (one Touch ID there), or, with no wrapper, this command moves it (one Touch ID)"), "{migrate}");
    }

    /// `session stage --help` says what `--warm` does (S9, R5-AWS-1): it
    /// starts or resumes the VM of the chat's workspace now (the cwd the
    /// chat began in, in a git repository under the roots) and restores the
    /// chat from S3 into that VM, whatever its size, since a reopen pulls
    /// at most 64 MiB inside Cursor's window; a chat over 64 MiB needs it. A
    /// reopen takes that VM only with reuse on and no pin to another.
    #[test]
    fn session_stage_help_says_what_warm_does() {
        let stage = long_help("session", "stage");
        let want = "Then start or resume the VM of the chat's workspace now (ai-env vm warm of the cwd the chat began in, as its transcript records it, or as a remote chat's row does; it must lie in a git repository under bridge.toml's roots) and restore the chat from S3 into that VM, whatever its size: a reopen there keeps it, where a reopen pulls at most 64 MiB inside Cursor's window; a reopen takes that VM only with [vm].reuse_per_workspace on and no AI_ENV_BRIDGE_VM pin to another VM";
        assert!(stage.contains(want) && stage.contains("a chat over 64 MiB needs this, with --warm, before it reopens remote"), "{stage}");
    }

    /// `vm terminate --help` and `vm gc --help` say whose chats are synced
    /// first (S9): a running VM's; a suspended one is never woken, its
    /// `/suspend` having pushed the tails once.
    #[test]
    fn vm_terminate_and_gc_helps_say_a_suspended_vm_is_never_woken() {
        let terminate = long_help("vm", "terminate");
        assert!(terminate.contains("the remote chats a running one holds are synced to S3 first (a suspended one is never woken: its /suspend pushed their tails once) (S9)"), "{terminate}");
        let gc = long_help("vm", "gc");
        assert!(gc.contains("the remote chats each running one holds synced to S3 first (S9)"), "{gc}");
    }

    /// Without the shim feature there is no `shim-io` (the bridge-only build).
    #[cfg(not(feature = "shim"))]
    #[test]
    fn shim_io_needs_the_shim_feature() {
        assert!(Cli::command().find_subcommand("shim-io").is_none());
        assert!(parse(&["shim-io", "seed-state", "--path", "/w"]).is_err());
    }

    /// `vm exec --deliver`'s help names the real default (S7):
    /// `[creds] deliver = "env"` makes env the default delivery, not only an
    /// allowed one, so the help never calls fd the default outright.
    #[test]
    fn vm_exec_deliver_help_names_the_configured_default() {
        let mut cli = Cli::command();
        let exec = cli.find_subcommand_mut("vm").and_then(|vm| vm.find_subcommand_mut("exec")).expect("vm exec");
        let help = exec.get_arguments().find(|a| a.get_id() == "deliver").and_then(clap::Arg::get_help).map(ToString::to_string).expect("--deliver has a help line");
        assert!(help.contains("the default is [creds] deliver") && !help.contains("fd (default)"), "{help}");
    }

    /// `ai-env <cmd> <sub> --help`.
    fn long_help(cmd: &str, sub: &str) -> String {
        let mut cli = Cli::command();
        cli.find_subcommand_mut(cmd).and_then(|c| c.find_subcommand_mut(sub)).unwrap_or_else(|| panic!("{cmd} {sub}")).render_long_help().to_string()
    }

    /// `wrapper census --help` names every probe `--record-probes` records
    /// (the catalog's: S8's init-wrapper too), and the gaps that fail it
    /// until both a cold and a warm remote row exist.
    #[test]
    fn wrapper_census_help_names_every_probe_record_probes_writes() {
        let census = long_help("wrapper", "census");
        let recorded: Vec<&str> = crate::bridge::probes::CATALOG.iter().filter(|p| p.recorded_by == "ai-env wrapper census --record-probes").map(|p| p.name).collect();
        assert_eq!(recorded, ["entrypoint", "stock-ext-oauth", "init-wrapper"]);
        let missing: Vec<&&str> = recorded.iter().chain(&["gap:cold", "gap:warm"]).filter(|w| !census.contains(**w)).collect();
        assert!(missing.is_empty(), "census --help does not name {missing:?}:\n{census}");
    }

    /// `session forget --help` names the quarantine it also removes (the
    /// settings captures and settings-sync's backups); `box seed --help`
    /// D3's whole rule, not only a clean checkout.
    #[test]
    fn session_forget_and_box_seed_helps_say_what_they_do() {
        let (forget, seed) = (long_help("session", "forget"), long_help("box", "seed"));
        let wants = [
            (&forget, "its quarantine (the settings captures, diff.json and settings-sync's backups)"),
            (&seed, "fast-forwarded when its checkout is clean, on the same branch and its tip an ancestor of the commit seeded"),
        ];
        let missing: Vec<&str> = wants.iter().filter(|(help, want)| !help.contains(want)).map(|(_, want)| *want).collect();
        assert!(missing.is_empty(), "missing {missing:?}:\n{forget}\n{seed}");
    }

    /// S8 operators: `egress` and `proxy` say who their AWS calls run as (the
    /// operator identity, never the shell's own aws CLI), and `doctor` what
    /// its exit 5 means now: the declared identity's key refused.
    #[test]
    fn the_operator_commands_name_their_identity_in_the_help() {
        let cli = Cli::command();
        let about = |name: &str| cli.find_subcommand(name).and_then(clap::Command::get_about).map(ToString::to_string).unwrap_or_else(|| panic!("{name} has an about"));
        for name in ["egress", "proxy"] {
            let text = about(name);
            assert!(text.contains("(as ai-env-ops: the key of ai-env as …, else credentials/ops.env") && !text.contains("aws CLI"), "{name}: {text}");
        }
        assert!(about("egress").ends_with("; allow as ai-env-deployer)"), "{}", about("egress"));
        // S13 (WM-T42): the relay's writers are the deployer's, its instance commands ops'.
        let relay = about("relay");
        assert!(relay.contains("as ai-env-deployer") && relay.contains("as ai-env-ops: the key of ai-env as …, else credentials/ops.env") && !relay.contains("aws CLI"), "{relay}");
        let doctor = about("doctor");
        assert!(doctor.ends_with("(exit 1 when any row is [NO ], 5 when AWS refuses the key of the identity ai-env as declared)") && !doctor.contains("credentials are unavailable"), "{doctor}");
    }

    /// `messenger`: `tokens` for all or for the names after `--only`; the others take what they are about and nothing else.
    #[test]
    fn messenger_commands_parse() {
        let of = |args: &[&str]| match cmd(&[&["messenger"], args].concat()) {
            Cmd::Messenger { cmd } => cmd,
            _ => panic!("{args:?}: not messenger"),
        };
        let MessengerCmd::Tokens { only, yes: false } = of(&["tokens"]) else { panic!("tokens") };
        assert!(only.is_empty());
        let MessengerCmd::Tokens { only, yes: true } = of(&["tokens", "--only", "a", "b", "--yes"]) else { panic!("tokens --only") };
        assert_eq!(only, ["a", "b"]);
        let (MessengerCmd::On, MessengerCmd::Off) = (of(&["on"]), of(&["off"])) else { panic!("on, off") };
        let MessengerCmd::Revoke { name } = of(&["revoke", "vm-1"]) else { panic!("revoke") };
        assert_eq!(name, "vm-1");
        let MessengerCmd::Release { name } = of(&["release", "vm-1"]) else { panic!("release") };
        assert_eq!(name, "vm-1");
        let MessengerCmd::Unpause { from, to } = of(&["unpause", "lead", "vm-1"]) else { panic!("unpause") };
        assert_eq!((from.as_str(), to.as_str()), ("lead", "vm-1"));
        for bad in [&["messenger"][..], &["messenger", "tokens", "--only"], &["messenger", "tokens", "a"], &["messenger", "on", "a"], &["messenger", "revoke"], &["messenger", "release", "a", "b"], &["messenger", "unpause", "a"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// `msg`: the name before or after the command, the numbers from 1 on, and nothing beside `--again`.
    #[test]
    fn msg_commands_parse() {
        let of = |args: &[&str]| match cmd(&[&["msg"], args].concat()) {
            Cmd::Msg { name, cmd } => (name, cmd),
            _ => panic!("{args:?}: not msg"),
        };
        for args in [&["--as", "lead", "mcp"][..], &["mcp", "--as", "lead"]] {
            assert!(matches!(of(args), (Some(name), MsgCmd::Mcp) if name == "lead"), "{args:?}");
        }
        let (_, MsgCmd::Send { to, kind, file, reply_to, again: None, text }) = of(&["send", "--to", "a", "--to", "b", "--kind", "json", "--file", "x", "--file", "y", "--reply-to", "3", "-"]) else { panic!("send") };
        assert_eq!((to, kind.as_deref(), file.len(), reply_to, text.as_deref()), (vec!["a".to_string(), "b".to_string()], Some("json"), 2, Some(3), Some("-")));
        let (_, MsgCmd::Send { again: Some(id), .. }) = of(&["send", "--again", "id"]) else { panic!("send --again") };
        assert_eq!(id, "id");
        let (_, MsgCmd::Read { number: None, done, failed }) = of(&["read", "--done", "1", "--done", "2", "--failed", "3"]) else { panic!("read") };
        assert_eq!((done, failed), (vec![1, 2], vec![3]));
        assert!(matches!(of(&["read", "4"]).1, MsgCmd::Read { number: Some(4), .. }) && matches!(of(&["get", "4", "2"]).1, MsgCmd::Get { number: 4, file: Some(2) }));
        assert!(matches!(of(&["status"]).1, MsgCmd::Status { number: None }) && matches!(of(&["status", "9"]).1, MsgCmd::Status { number: Some(9) }));
        assert!(matches!(of(&["wait", "--done", "5", "--timeout", "60"]).1, MsgCmd::Wait { done, timeout: Some(60), .. } if done == [5]));
        for bad in [
            &["msg"][..],
            &["msg", "send", "x"],
            &["msg", "send", "--to", "a", "--kind", "html", "x"],
            &["msg", "send", "--again", "id", "--to", "a"],
            &["msg", "send", "--again", "id", "x"],
            &["msg", "send", "--to", "a", "--reply-to", "0", "x"],
            &["msg", "read", "0"],
            &["msg", "read", "--done"],
            &["msg", "get"],
            &["msg", "get", "1", "0"],
            &["msg", "status", "-1"],
            &["msg", "wait", "5"],
            &["msg", "wait", "--timeout", "soon"],
            &["msg", "mcp", "x"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    /// `relay token` and `relay token-key`: `mint` takes 1 or more scopes, 1 or more labels and one of four lifetimes, none of them by
    /// default, and one of `--chat` and `--out-dir`; `revoke` one of ids, `--agent` and `--kid`; `show` one of `--ring` and `--json`. No command names a token.
    #[test]
    fn relay_token_commands_parse() {
        let relay = |args: &[&str]| -> RelayCmd {
            let all: Vec<&str> = std::iter::once("relay").chain(args.iter().copied()).collect();
            match cmd(&all) {
                Cmd::Relay { cmd } => cmd,
                _ => panic!("{args:?}: not relay"),
            }
        };
        let token = |args: &[&str]| match relay(&[&["token"], args].concat()) {
            RelayCmd::Token { cmd } => cmd,
            _ => panic!("{args:?}: not token"),
        };
        let key = |args: &[&str]| match relay(&[&["token-key"], args].concat()) {
            RelayCmd::TokenKey { cmd } => cmd,
            _ => panic!("{args:?}: not token-key"),
        };
        for (text, ttl) in [("1h", TokenTtl::H1), ("8h", TokenTtl::H8), ("24h", TokenTtl::H24), ("7d", TokenTtl::D7)] {
            let RelayTokenCmd::Mint { scopes, agent, ttl: parsed, chat: None, out_dir: None } = token(&["mint", "shop", "logs", "--agent", "review", "--ttl", text]) else { panic!("mint --ttl {text}") };
            assert_eq!((scopes, agent, parsed), (vec!["shop".to_string(), "logs".to_string()], vec!["review".to_string()], ttl));
        }
        let RelayTokenCmd::Mint { scopes, agent, out_dir: Some(dir), .. } = token(&["mint", "--agent", "a", "shop", "--agent", "b", "logs", "--ttl", "7d", "--out-dir", "tokens"]) else { panic!("mint --out-dir") };
        assert_eq!((scopes, agent, dir), (vec!["shop".to_string(), "logs".to_string()], vec!["a".to_string(), "b".to_string()], std::path::PathBuf::from("tokens")), "a label a flag");
        let RelayTokenCmd::Mint { chat: Some(chat), .. } = token(&["mint", "shop", "--agent", "review", "--ttl", "8h", "--chat", "0199a1b2-0000-7000-8000-0000000012a1"]) else { panic!("mint --chat") };
        assert_eq!(chat, "0199a1b2-0000-7000-8000-0000000012a1");
        let RelayTokenCmd::List { json: false } = token(&["list"]) else { panic!("list") };
        let RelayTokenCmd::List { json: true } = token(&["list", "--json"]) else { panic!("list --json") };
        let RelayTokenCmd::Revoke { jtis, agent: None, kid: None } = token(&["revoke", "a", "b"]) else { panic!("revoke") };
        assert_eq!(jtis, ["a", "b"], "the ids' check is the command's");
        let RelayTokenCmd::Revoke { agent: Some(agent), kid: None, .. } = token(&["revoke", "--agent", "review"]) else { panic!("revoke --agent") };
        assert_eq!(agent, "review");
        let RelayTokenCmd::Revoke { agent: None, kid: Some(kid), .. } = token(&["revoke", "--kid", "-a_kid"]) else { panic!("revoke --kid") };
        assert_eq!(kid, "-a_kid", "a key id may begin with a hyphen");
        let RelayTokenKeyCmd::Init = key(&["init"]) else { panic!("init") };
        let RelayTokenKeyCmd::Publish { not_after: None, unrestrict: false } = key(&["publish"]) else { panic!("publish") };
        let RelayTokenKeyCmd::Publish { not_after: Some(day), unrestrict: false } = key(&["publish", "--not-after", "2027-10-29"]) else { panic!("publish --not-after") };
        assert_eq!(day, "2027-10-29");
        let RelayTokenKeyCmd::Promote { unrestrict: false } = key(&["promote"]) else { panic!("promote") };
        let RelayTokenKeyCmd::Promote { unrestrict: true } = key(&["promote", "--unrestrict"]) else { panic!("promote --unrestrict") };
        let RelayTokenKeyCmd::Show { ring: false, json: false } = key(&["show"]) else { panic!("show") };
        let RelayTokenKeyCmd::Show { ring: true, json: false } = key(&["show", "--ring"]) else { panic!("show --ring") };
        let RelayTokenKeyCmd::Show { ring: false, json: true } = key(&["show", "--json"]) else { panic!("show --json") };
        for bad in [
            &["relay", "token", "mint", "--agent", "review", "--ttl", "8h"][..],
            &["relay", "token", "mint", "shop", "--ttl", "8h"],
            &["relay", "token", "mint", "shop", "--agent", "review"],
            &["relay", "token", "mint", "shop", "--agent", "review", "--ttl", "2h"],
            &["relay", "token", "mint", "shop", "--agent", "review", "--ttl", "7"],
            &["relay", "token", "mint", "shop", "--agent", "review", "--ttl", "8h", "--out-dir", ""],
            &["relay", "token", "mint", "shop", "--agent", "review", "--ttl", "8h", "--out-dir", "tokens", "--chat", "0199a1b2-0000-7000-8000-0000000012a1"],
            &["relay", "token", "revoke"],
            &["relay", "token", "revoke", "a", "--agent", "review"],
            &["relay", "token", "revoke", "a", "--kid", "k"],
            &["relay", "token", "revoke", "--agent", "review", "--kid", "k"],
            &["relay", "token-key", "show", "--ring", "--json"],
            &["relay", "token-key", "publish", "shop"],
        ] {
            assert!(Cli::try_parse_from(std::iter::once("ai-env").chain(bad.iter().copied())).is_err(), "{bad:?} parses");
        }
    }

    /// S13 (WM-T42): each `relay` command parses with its flags: `--sources a,b --sources c` is three globs;
    /// `allow` takes exactly one of `--sources` and `--token-signer` (both, or neither, is a usage error, exit 2),
    /// `grant` its rules or `--remove`, `pubkey` at most one of `--worker`, `--session` and `--sole` (R-155: `keygen
    /// --sole`, with `--force` too); `agent --hours 0` parses (the range is the command's: exit 2 there). `relay` comes
    /// right after `proxy`. §RS.4.1: `allow
    /// --tls-key` conflicts with `--token-signer`; `allow-ip` takes a network and `--label`, or `--mine` (`--hours`
    /// with it alone, `--not-after` and `--wide` with the network alone); `revoke-ip` exactly one of a network and
    /// `--label`. go-live W1: `agent --detach` takes `--hours`, `--stop` stands alone (with `--hours`, `--detach` or the
    /// hidden `--detached-child`: exit 2), and `--detached-child` never comes with `--detach`.
    #[test]
    fn relay_commands_parse() {
        let relay = |args: &[&str]| -> RelayCmd {
            let all: Vec<&str> = std::iter::once("relay").chain(args.iter().copied()).collect();
            match cmd(&all) {
                Cmd::Relay { cmd } => cmd,
                _ => panic!("{args:?}: not relay"),
            }
        };
        let RelayCmd::Keygen { force: false, sole: false, pq_worker: false } = relay(&["keygen"]) else { panic!("keygen") };
        let RelayCmd::Keygen { force: true, sole: false, pq_worker: false } = relay(&["keygen", "--force"]) else { panic!("keygen --force") };
        let RelayCmd::Keygen { force: false, sole: true, pq_worker: false } = relay(&["keygen", "--sole"]) else { panic!("keygen --sole") };
        let RelayCmd::Keygen { force: true, sole: true, pq_worker: false } = relay(&["keygen", "--force", "--sole"]) else { panic!("keygen --force --sole") };
        let RelayCmd::Pubkey { worker: false, session: false, sole: false, verify: false } = relay(&["pubkey"]) else { panic!("pubkey") };
        let RelayCmd::Pubkey { worker: true, session: false, sole: false, verify: true } = relay(&["pubkey", "--worker", "--verify"]) else { panic!("pubkey --worker --verify") };
        let RelayCmd::Pubkey { worker: false, session: true, sole: false, verify: false } = relay(&["pubkey", "--session"]) else { panic!("pubkey --session") };
        let RelayCmd::Pubkey { worker: false, session: false, sole: true, verify: true } = relay(&["pubkey", "--sole", "--verify"]) else { panic!("pubkey --sole --verify") };
        let RelayCmd::Allow { id, key, sources, token_signer: false, not_after, tls_key: None, grants } = relay(&["allow", "worker-a", "--key", "ed25519:K", "--sources", "a,b", "--sources", "c", "--not-after", "2027-10-29"]) else {
            panic!("allow --sources")
        };
        assert!(grants.is_empty());
        assert_eq!((id.as_str(), key.as_str(), not_after.as_deref()), ("worker-a", "ed25519:K", Some("2027-10-29")));
        assert_eq!(sources, ["a", "b", "c"], "comma-separated and repeated: three globs");
        let RelayCmd::Allow { id, sources, token_signer: true, not_after: None, tls_key: None, grants, .. } = relay(&["allow", "mac", "--token-signer", "--key", "ed25519:K"]) else { panic!("allow --token-signer") };
        assert!(id == "mac" && sources.is_empty() && grants.is_empty());
        // §RS.4.1: --grants, comma-separated or repeated; the globs' check is the command's.
        let RelayCmd::Allow { token_signer: true, grants, .. } = relay(&["allow", "mac", "--token-signer", "--key", "ed25519:K", "--grants", "g-a,g-b", "--grants", "*"]) else { panic!("allow --grants") };
        assert_eq!(grants, ["g-a", "g-b", "*"], "comma-separated and repeated: three globs");
        let RelayCmd::Allow { tls_key: Some(point), .. } = relay(&["allow", "worker-a", "--key", "ed25519:K", "--sources", "a", "--tls-key", "p256:P"]) else { panic!("allow --tls-key") };
        assert_eq!(point, "p256:P", "the text's check is the command's");
        // §RS.4.1: allow-ip and revoke-ip.
        let RelayCmd::AllowIp { cidr: Some(cidr), label: Some(label), not_after: None, wide: false, mine: false, hours: None } = relay(&["allow-ip", "198.51.100.7/24", "--label", "office"]) else { panic!("allow-ip") };
        assert_eq!((cidr.as_str(), label.as_str()), ("198.51.100.7/24", "office"));
        let RelayCmd::AllowIp { not_after: Some(day), wide: true, mine: false, .. } = relay(&["allow-ip", "198.51.100.0/8", "--label", "wide", "--wide", "--not-after", "2027-10-29"]) else { panic!("allow-ip --wide") };
        assert_eq!(day, "2027-10-29");
        let RelayCmd::AllowIp { cidr: None, label: None, not_after: None, wide: false, mine: true, hours: None } = relay(&["allow-ip", "--mine"]) else { panic!("allow-ip --mine") };
        let RelayCmd::AllowIp { mine: true, hours: Some(0), .. } = relay(&["allow-ip", "--mine", "--hours", "0"]) else { panic!("--hours 0 parses: the range is the command's") };
        let RelayCmd::RevokeIp { cidr: Some(cidr), label: None } = relay(&["revoke-ip", "198.51.100.0/24"]) else { panic!("revoke-ip") };
        assert_eq!(cidr, "198.51.100.0/24");
        let RelayCmd::RevokeIp { cidr: None, label: Some(label) } = relay(&["revoke-ip", "--label", "office"]) else { panic!("revoke-ip --label") };
        assert_eq!(label, "office");
        let RelayCmd::Revoke { id, token_signer: false } = relay(&["revoke", "worker-a"]) else { panic!("revoke") };
        assert_eq!(id, "worker-a");
        let RelayCmd::Revoke { token_signer: true, .. } = relay(&["revoke", "mac", "--token-signer"]) else { panic!("revoke --token-signer") };
        let RelayCmd::Grant { grant_id, rules, remove: false } = relay(&["grant", "default", "example-*/get", "example-*/list"]) else { panic!("grant") };
        assert_eq!((grant_id.as_str(), rules), ("default", vec!["example-*/get".to_string(), "example-*/list".to_string()]));
        let RelayCmd::Grant { rules, remove: true, .. } = relay(&["grant", "default", "--remove"]) else { panic!("grant --remove") };
        assert!(rules.is_empty());
        // R-150: a session and one of --allow or --remove, or --list; --days with --allow alone, --json with --list alone.
        let RelayCmd::Access { session: Some(session), allow: Some(allow), remove: None, days: None, list: false, json: false, from_panel: false } = relay(&["access", "0199a1b2-0000-7000-8000-0000000012a1", "--allow", "g-a"]) else { panic!("access --allow") };
        assert_eq!((session.as_str(), allow.as_str()), ("0199a1b2-0000-7000-8000-0000000012a1", "g-a"));
        let RelayCmd::Access { days: Some(0), .. } = relay(&["access", "0199a1b2-0000-7000-8000-0000000012a1", "--allow", "g-a", "--days", "0"]) else { panic!("--days 0 parses: the range is the command's") };
        let RelayCmd::Access { remove: Some(remove), allow: None, from_panel: true, .. } = relay(&["access", "0199a1b2-0000-7000-8000-0000000012a1", "--remove", "g-a", "--from-panel"]) else { panic!("access --remove --from-panel") };
        assert_eq!(remove, "g-a");
        let RelayCmd::Access { session: None, list: true, json: false, .. } = relay(&["access", "--list"]) else { panic!("access --list") };
        let RelayCmd::Access { list: true, json: true, .. } = relay(&["access", "--list", "--json"]) else { panic!("access --list --json") };
        let RelayCmd::Status { json: false, local: false } = relay(&["status"]) else { panic!("status") };
        let RelayCmd::Status { json: true, local: true } = relay(&["status", "--json", "--local"]) else { panic!("status --json --local") };
        let RelayCmd::Start = relay(&["start"]) else { panic!("start") };
        let RelayCmd::Stop = relay(&["stop"]) else { panic!("stop") };
        let RelayCmd::Agent { hours: None, detach: false, stop: false, detached_child: false } = relay(&["agent"]) else { panic!("agent") };
        let RelayCmd::Agent { hours: Some(0), .. } = relay(&["agent", "--hours", "0"]) else { panic!("agent --hours 0 parses: the range is the command's") };
        // go-live W1: --detach with --hours (make start), --stop alone (make stop), and the hidden --detached-child.
        let RelayCmd::Agent { hours: Some(24), detach: true, stop: false, detached_child: false } = relay(&["agent", "--detach", "--hours", "24"]) else { panic!("agent --detach --hours 24") };
        let RelayCmd::Agent { hours: None, detach: false, stop: true, detached_child: false } = relay(&["agent", "--stop"]) else { panic!("agent --stop") };
        let RelayCmd::Agent { hours: Some(24), detach: false, stop: false, detached_child: true } = relay(&["agent", "--hours", "24", "--detached-child"]) else { panic!("agent --detached-child") };
        let RelayCmd::Tls { cmd: RelayTlsCmd::Init { force: false } } = relay(&["tls", "init"]) else { panic!("tls init") };
        let RelayCmd::Tls { cmd: RelayTlsCmd::Init { force: true } } = relay(&["tls", "init", "--force"]) else { panic!("tls init --force") };
        let RelayCmd::Tls { cmd: RelayTlsCmd::Rotate } = relay(&["tls", "rotate"]) else { panic!("tls rotate") };
        let RelayCmd::Ca { der: false } = relay(&["ca"]) else { panic!("ca") };
        let RelayCmd::Ca { der: true } = relay(&["ca", "--der"]) else { panic!("ca --der") };
        for bad in [
            &["relay", "allow", "w", "--key", "ed25519:K", "--sources", "a", "--token-signer"][..],
            &["relay", "allow", "w", "--key", "ed25519:K"],
            &["relay", "allow", "w", "--sources", "a"],
            &["relay", "allow", "w", "--key", "ed25519:K", "--token-signer", "--tls-key", "p256:P"],
            &["relay", "allow", "w", "--key", "ed25519:K", "--sources", "a", "--grants", "g-a"],
            &["relay", "allow", "w", "--key", "ed25519:K", "--grants", "g-a"],
            &["relay", "allow", "w", "--key", "ed25519:K", "--token-signer", "--grants"],
            &["relay", "allow-ip"],
            &["relay", "allow-ip", "198.51.100.0/24"],
            &["relay", "allow-ip", "--label", "office"],
            &["relay", "allow-ip", "198.51.100.0/24", "--label", "office", "--mine"],
            &["relay", "allow-ip", "198.51.100.0/24", "--mine"],
            &["relay", "allow-ip", "--label", "office", "--mine"],
            &["relay", "allow-ip", "--mine", "--not-after", "2027-10-29"],
            &["relay", "allow-ip", "--mine", "--wide"],
            &["relay", "allow-ip", "198.51.100.0/24", "--label", "office", "--hours", "1"],
            &["relay", "allow-ip", "--hours", "1"],
            &["relay", "allow-ip", "--label", "office", "--hours", "1"],
            &["relay", "allow-ip", "--mine", "--hours", "x"],
            &["relay", "revoke-ip"],
            &["relay", "revoke-ip", "198.51.100.0/24", "--label", "office"],
            &["relay", "access"],
            &["relay", "access", "0199a1b2-0000-7000-8000-0000000012a1"],
            &["relay", "access", "--allow", "g-a"],
            &["relay", "access", "0199a1b2-0000-7000-8000-0000000012a1", "--allow", "g-a", "--remove", "g-a"],
            &["relay", "access", "0199a1b2-0000-7000-8000-0000000012a1", "--remove", "g-a", "--days", "1"],
            &["relay", "access", "0199a1b2-0000-7000-8000-0000000012a1", "--list"],
            &["relay", "access", "--list", "--allow", "g-a"],
            &["relay", "access", "--list", "--days", "1"],
            &["relay", "access", "0199a1b2-0000-7000-8000-0000000012a1", "--allow", "g-a", "--json"],
            &["relay", "grant", "g"],
            &["relay", "grant", "g", "a/b", "--remove"],
            &["relay", "pubkey", "--worker", "--session"],
            &["relay", "pubkey", "--worker", "--sole"],
            &["relay", "pubkey", "--session", "--sole"],
            &["relay", "keygen", "--sole", "g-a"],
            &["relay", "tls"],
            &["relay", "agent", "--hours", "x"],
            &["relay", "agent", "--stop", "--detach"],
            &["relay", "agent", "--stop", "--hours", "1"],
            &["relay", "agent", "--stop", "--detached-child"],
            &["relay", "agent", "--detach", "--detached-child"],
            &["relay", "start", "now"],
        ] {
            let e = parse(bad).err().unwrap_or_else(|| panic!("{bad:?} parsed"));
            assert_eq!(e.exit_code(), 2, "{bad:?}: a usage error");
        }
        let names: Vec<String> = Cli::command().get_subcommands().map(|c| c.get_name().to_string()).collect();
        let proxy = names.iter().position(|n| n == "proxy").expect("proxy");
        assert_eq!(names.get(proxy + 1).map(String::as_str), Some("relay"), "{names:?}");
    }

    /// `relay keygen --pq-worker` parses, with `--force` too; with `--sole` it is a usage error (exit 2). Its help names the
    /// relay its key needs, the same as the command's messages do.
    #[test]
    fn relay_keygen_pq_worker_parses_without_sole() {
        for (args, forced) in [(&["relay", "keygen", "--pq-worker"][..], false), (&["relay", "keygen", "--force", "--pq-worker"], true)] {
            let Cmd::Relay { cmd: RelayCmd::Keygen { force, sole: false, pq_worker: true } } = cmd(args) else { panic!("{args:?}") };
            assert_eq!(force, forced, "{args:?}");
        }
        for bad in [&["relay", "keygen", "--pq-worker", "--sole"][..], &["relay", "keygen", "--force", "--sole", "--pq-worker"]] {
            let e = parse(bad).err().unwrap_or_else(|| panic!("{bad:?} parsed"));
            assert_eq!(e.exit_code(), 2, "{bad:?}: a usage error");
        }
        let help = long_help("relay", "keygen").split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(help.contains(&format!("The relay must be {} or later", crate::bridge::relay::keys::PQ_RELAY)), "{help}");
    }

    /// go-live W1: `egress check --if-due HOURS` takes its hours (their range is the command's: `0` parses) and comes
    /// with `--json` alone: with `--if-needed`, `--vm` or `--keep`, or without its hours, it is a usage error (exit 2).
    #[test]
    fn egress_check_if_due_parses_alone() {
        let Cmd::Egress { cmd: EgressCmd::Check { vm: None, keep: false, json: false, if_needed: false, if_due: Some(24) } } = cmd(&["egress", "check", "--if-due", "24"]) else { panic!("check --if-due 24") };
        let Cmd::Egress { cmd: EgressCmd::Check { json: true, if_due: Some(0), .. } } = cmd(&["egress", "check", "--if-due", "0", "--json"]) else { panic!("check --if-due 0 --json") };
        let Cmd::Egress { cmd: EgressCmd::Check { if_needed: true, if_due: None, .. } } = cmd(&["egress", "check", "--if-needed"]) else { panic!("check --if-needed") };
        for bad in [
            &["egress", "check", "--if-due", "24", "--if-needed"][..],
            &["egress", "check", "--if-due", "24", "--vm", "microvm-x"],
            &["egress", "check", "--if-due", "24", "--keep"],
            &["egress", "check", "--if-due"],
            &["egress", "check", "--if-due", "x"],
        ] {
            let e = parse(bad).err().unwrap_or_else(|| panic!("{bad:?} parsed"));
            assert_eq!(e.exit_code(), 2, "{bad:?}: a usage error");
        }
    }

    /// microvm61b: each `worker` command parses with its flags (`--only` comma-separated or repeated); `--only`
    /// needs `--update`, `--check` excludes `--if-changed`, and a missing id is a usage error (exit 2); `worker` comes
    /// right after `relay`, and `push`'s help says who it runs as.
    #[test]
    fn worker_commands_parse() {
        let worker = |args: &[&str]| -> WorkerCmd {
            let all: Vec<&str> = std::iter::once("worker").chain(args.iter().copied()).collect();
            match cmd(&all) {
                Cmd::Worker { cmd } => cmd,
                _ => panic!("{args:?}: not worker"),
            }
        };
        let WorkerCmd::Import { id, map, only, update: false, push: false } = worker(&["import", "worker-a", "--map", "import.example"]) else { panic!("import") };
        assert_eq!((id.as_str(), map.as_path(), only.len()), ("worker-a", std::path::Path::new("import.example"), 0));
        let WorkerCmd::Import { only, update: true, push: true, .. } = worker(&["import", "worker-a", "--map", "m", "--only", "A,B", "--only", "C", "--update", "--push"]) else {
            panic!("import --only --update --push")
        };
        assert_eq!(only, ["A", "B", "C"], "comma-separated and repeated");
        let WorkerCmd::Edit { id, insecure_terminal: false } = worker(&["edit", "worker-a"]) else { panic!("edit") };
        assert_eq!(id, "worker-a");
        let WorkerCmd::Push { check: false, if_changed: false, prev: false, .. } = worker(&["push", "worker-a"]) else { panic!("push") };
        let WorkerCmd::Push { check: true, if_changed: false, prev: true, .. } = worker(&["push", "worker-a", "--check", "--prev"]) else { panic!("push --check --prev") };
        let WorkerCmd::Push { check: false, if_changed: true, prev: false, .. } = worker(&["push", "worker-a", "--if-changed"]) else { panic!("push --if-changed") };
        let WorkerCmd::Status { id: None } = worker(&["status"]) else { panic!("status") };
        let WorkerCmd::Status { id: Some(id) } = worker(&["status", "worker-a"]) else { panic!("status ID") };
        assert_eq!(id, "worker-a");
        let WorkerCmd::ServerConfig { id } = worker(&["server-config", "worker-a"]) else { panic!("server-config") };
        assert_eq!(id, "worker-a");
        for bad in [
            &["worker", "import", "worker-a"][..],
            &["worker", "import", "--map", "m"],
            &["worker", "import", "worker-a", "--map", "m", "--only", "A"],
            &["worker", "edit"],
            &["worker", "push"],
            &["worker", "push", "worker-a", "--check", "--if-changed"],
            &["worker", "server-config"],
            &["worker", "status", "a", "b"],
            &["worker"],
        ] {
            let e = parse(bad).err().unwrap_or_else(|| panic!("{bad:?} parsed"));
            assert_eq!(e.exit_code(), 2, "{bad:?}: a usage error");
        }
        let names: Vec<String> = Cli::command().get_subcommands().map(|c| c.get_name().to_string()).collect();
        let relay = names.iter().position(|n| n == "relay").expect("relay");
        assert_eq!(names.get(relay + 1).map(String::as_str), Some("worker"), "{names:?}");
        let help = long_help("worker", "push");
        assert!(help.contains("as ai-env-ops") && help.contains("refused under ai-env as root or ambient") && help.contains("no AWS call"), "{help}");
    }

    /// `wrapper status` parses with and without `--json`, takes nothing else
    /// (it writes nothing: no `--write`), and its help says it is read-only.
    #[test]
    fn wrapper_status_parses_with_its_json_flag() {
        let Cmd::Wrapper { cmd: WrapperCmd::Status { json: false } } = cmd(&["wrapper", "status"]) else { panic!("wrapper status") };
        let Cmd::Wrapper { cmd: WrapperCmd::Status { json: true } } = cmd(&["wrapper", "status", "--json"]) else { panic!("wrapper status --json") };
        for bad in [&["wrapper", "status", "--write"][..], &["wrapper", "status", "--mode", "remote"], &["wrapper", "status", "now"]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let help = long_help("wrapper", "status");
        assert!(help.contains("(read-only: no AWS, no Touch ID)") && help.contains("--json"), "{help}");
    }
}

#[cfg(all(test, feature = "shim"))]
mod shim_io_tests {
    use super::{Cli, Cmd};
    use clap::{CommandFactory as _, Parser as _};

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(["ai-env", "shim-io"].into_iter().chain(args.iter().copied()))
    }

    /// `shim-io` (S8 C8): hidden from the help, its subcommands are exactly
    /// `wshelper::OPS` with their flags (W3 added the shim's `--record` to
    /// `seed-state` and `seed-apply`). The ops themselves run in
    /// `shim::wshelper`'s tests and `tests/shim_local.rs`.
    #[test]
    fn shim_io_is_hidden_and_parses_its_ops() {
        let cli = Cli::command();
        let io = cli.find_subcommand("shim-io").expect("shim-io");
        assert!(io.is_hide_set());
        let names: Vec<&str> = io.get_subcommands().map(clap::Command::get_name).collect();
        assert_eq!(names, crate::shim::wshelper::OPS);
        let help = Cli::command().render_help().to_string();
        assert!(!help.contains("shim-io"), "{help}");
        for args in [
            &["seed-state", "--path", "/Users/mike/w"][..],
            &["seed-state", "--path", "/Users/mike/w", "--record", "{}"],
            &["seed-apply", "--path", "/Users/mike/w", "--mode", "clone", "--branch", "main", "--len", "3"],
            &["seed-apply", "--path", "/h/w", "--mode", "replace", "--branch", "main", "--expect", "abc", "--len", "3", "--record", "{}"],
            &["--home", "/h", "seed-apply", "--path", "/h/w", "--mode", "update", "--detached", "--expect", "abc", "--len", "3"],
            &["codeout", "--path", "/Users/mike/w", "--wip", "--max-bytes", "1024"],
            &["snapshot", "--path", "/Users/mike/w"],
            &["transcript-stat", "--projects", "/p", "--rel", "s/u.jsonl"],
            &["settings", "--path", "/Users/mike/w", "--git", "/usr/bin/git", "--fs-root", "/tmp/vm"],
            // S9 (plans/s9-contracts.md §3.5).
            &["transcript-stat", "--projects", "/p", "--rel", "s/u.jsonl", "--from", "9", "--fp", "ab", "--subtree"],
            &["transcript-read", "--projects", "/p", "--rel", "s/u.jsonl", "--from", "0", "--len", "9"],
            &["transcript-write", "--projects", "/p", "--rel", "s/u.jsonl", "--len", "9", "--sha256", "ab"],
            &["transcript-view", "--projects", "/p", "--rel", "s/u.jsonl", "--n", "10"],
            &["git-cgi", "--path", "/Users/mike/w", "--method", "GET", "--path-info", "/info/refs", "--query", "service=git-upload-pack", "--remote-addr", "10.0.0.1"],
            &[
                "git-cgi",
                "--path",
                "/Users/mike/w",
                "--method",
                "POST",
                "--path-info",
                "/git-upload-pack",
                "--content-type",
                "application/x-git-upload-pack-request",
                "--content-length",
                "9",
                "--git-protocol",
                "version=2",
                "--remote-addr",
                "10.0.0.1",
            ],
        ] {
            let parsed = parse(args).unwrap_or_else(|e| panic!("{args:?}: {e}"));
            let Cmd::ShimIo(io) = &parsed.cmd else { panic!("{args:?}") };
            let op = io.op.name();
            assert_eq!(args.iter().find(|a| crate::shim::wshelper::OPS.contains(*a)), Some(&op), "{args:?}");
        }
        // Refused by clap: a mode it does not know, both or neither of --branch and --detached; S9's method, a
        // fingerprint without its offset, a missing length; S8's transcript-put, gone at the S3 cut-over.
        for args in [
            &["seed-apply", "--path", "/w", "--mode", "merge", "--branch", "main", "--len", "1"][..],
            &["seed-apply", "--path", "/w", "--mode", "clone", "--branch", "main", "--detached", "--len", "1"],
            &["seed-apply", "--path", "/w", "--mode", "clone", "--len", "1"],
            &["git-cgi", "--path", "/Users/mike/w", "--method", "PUT", "--path-info", "/info/refs", "--remote-addr", "10.0.0.1"],
            &["git-cgi", "--path", "/Users/mike/w", "--method", "GET", "--path-info", "/HEAD", "--remote-addr", "10.0.0.1"],
            &["transcript-stat", "--projects", "/p", "--rel", "s/u.jsonl", "--fp", "ab"],
            &["transcript-read", "--projects", "/p", "--rel", "s/u.jsonl", "--from", "0"],
            &["transcript-put", "--projects", "/p", "--rel", "s/u.jsonl", "--len", "9"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }
    }
}

#[cfg(all(test, feature = "bridge"))]
mod as_tests {
    use super::{Cli, Cmd};
    use crate::bridge::identity::Identity;
    use clap::{CommandFactory as _, Parser as _};

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(["ai-env", "as"].into_iter().chain(args.iter().copied()))
    }

    /// `ai-env as` (S8 operators §3.2): the identity, `--account`, `--check`
    /// and the command after `--`, whose own flags stay its own; `--check`
    /// takes no command and a run needs one; the help says what each
    /// identity is.
    #[test]
    fn as_parses_identity_account_check_and_the_command() {
        let Cmd::As { identity: Identity::Deployer, account: None, check: false, command } = parse(&["deployer", "--", "make", "deploy", "-n"]).unwrap().cmd else { panic!("as deployer") };
        assert_eq!(command, ["make", "deploy", "-n"]);
        let Cmd::As { identity: Identity::Deployer, account: Some(account), command, .. } = parse(&["--account", "123456789012", "deployer", "--", "true"]).unwrap().cmd else { panic!("--account") };
        assert_eq!((account.as_str(), command), ("123456789012", vec!["true".to_string()]));
        let Cmd::As { identity: Identity::Ops, command, .. } = parse(&["ops", "aws", "sts", "get-caller-identity", "--region", "eu-central-1"]).unwrap().cmd else { panic!("without --") };
        assert_eq!(command, ["aws", "sts", "get-caller-identity", "--region", "eu-central-1"]);
        for (word, want) in [("ops", Identity::Ops), ("root", Identity::Root), ("ambient", Identity::Ambient), ("deployer", Identity::Deployer)] {
            let Cmd::As { identity, check: true, command, account: None } = parse(&["--check", word]).unwrap().cmd else { panic!("--check {word}") };
            assert_eq!((identity, command.is_empty()), (want, true));
        }
        for bad in [&["admin", "--", "true"][..], &["deployer"], &["--check", "ops", "--", "true"], &["--check"], &[]] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // Right after the identity a flag is `as`'s own (`--help` is its help, never a command); once the command
        // starts, every word is the command's.
        assert_eq!(parse(&["deployer", "--help"]).err().map(|e| e.kind()), Some(clap::error::ErrorKind::DisplayHelp));
        let Cmd::As { identity: Identity::Ops, check: true, .. } = parse(&["ops", "--check"]).unwrap().cmd else { panic!("ops --check") };
        let Cmd::As { command, check: false, .. } = parse(&["ops", "make", "--help", "--check"]).unwrap().cmd else { panic!("the command's flags") };
        assert_eq!(command, ["make", "--help", "--check"]);
        let help = Cli::command().find_subcommand_mut("as").expect("as").render_help().to_string();
        let words = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(words.contains("Run CMD as one AWS operator identity: deployer (its key pasted from Strongbox), ops (credentials/ops.env, one Touch ID), root (the bootstrap and break-glass only) or ambient (the aws CLI's own credentials, never the root)"), "{help}");
        assert!(help.contains("--account") && help.contains("--check"), "{help}");
    }
}

/// S11's commands (phase 0): `ai-env claude`, `audit`, `cost` and `panel`, and `vm warm --claude-version`.
#[cfg(all(test, feature = "bridge"))]
mod s11_tests {
    use super::{ActorArg, AuditCmd, AuditFilterArgs, ClaudeCmd, Cli, Cmd, CostBy, PanelCmd, VmCmd};
    use clap::{CommandFactory as _, Parser as _};

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("ai-env").chain(args.iter().copied()))
    }

    fn cmd(args: &[&str]) -> Cmd {
        parse(args).unwrap_or_else(|e| panic!("{args:?}: {e}")).cmd
    }

    /// The help of `ai-env <path…>`.
    fn help(path: &[&str]) -> String {
        let mut c = Cli::command();
        let mut at = &mut c;
        for p in path {
            at = at.find_subcommand_mut(p).unwrap_or_else(|| panic!("{path:?}"));
        }
        at.render_help().to_string()
    }

    /// A §7.1 and §7.2: each subcommand and flag; a version that is not N.N.N is refused; `--auto` and
    /// `manifest` hidden; `vm warm --claude-version` hidden.
    #[test]
    fn claude_commands_parse() {
        let Cmd::Claude { cmd: ClaudeCmd::Status { json: true } } = cmd(&["claude", "status", "--json"]) else { panic!("claude status") };
        let Cmd::Claude { cmd: ClaudeCmd::Status { json: false } } = cmd(&["claude", "status"]) else { panic!("claude status") };
        let Cmd::Claude { cmd: ClaudeCmd::Admit { version: Some(v), redo: true, auto: true, json: true } } = cmd(&["claude", "admit", "2.1.308", "--redo", "--auto", "--json"]) else { panic!("claude admit") };
        assert_eq!(v, "2.1.308");
        let Cmd::Claude { cmd: ClaudeCmd::Admit { version: None, redo: false, auto: false, json: false } } = cmd(&["claude", "admit"]) else { panic!("claude admit, the bundle's") };
        let Cmd::Claude { cmd: ClaudeCmd::Stage { version: Some(v), force: true, json: true } } = cmd(&["claude", "stage", "2.1.308", "--force", "--json"]) else { panic!("claude stage") };
        assert_eq!(v, "2.1.308");
        let Cmd::Claude { cmd: ClaudeCmd::Stage { version: None, force: false, json: false } } = cmd(&["claude", "stage"]) else { panic!("claude stage, the bundle's") };
        let Cmd::Claude { cmd: ClaudeCmd::Update { version: Some(_), json: true } } = cmd(&["claude", "update", "2.1.308", "--json"]) else { panic!("claude update") };
        let Cmd::Claude { cmd: ClaudeCmd::Update { version: None, json: false } } = cmd(&["claude", "update"]) else { panic!("claude update, the bundle's") };
        let Cmd::Claude { cmd: ClaudeCmd::Forget { version, local: true, force: true } } = cmd(&["claude", "forget", "2.1.305", "--local", "--force"]) else { panic!("claude forget") };
        assert_eq!(version, "2.1.305");
        let Cmd::Claude { cmd: ClaudeCmd::Gc { yes: true, json: true } } = cmd(&["claude", "gc", "--yes", "--json"]) else { panic!("claude gc") };
        let Cmd::Claude { cmd: ClaudeCmd::Gc { yes: false, json: false } } = cmd(&["claude", "gc"]) else { panic!("claude gc, a dry run") };
        let Cmd::Claude { cmd: ClaudeCmd::Manifest { version, out } } = cmd(&["claude", "manifest", "2.1.308", "--out", "/o"]) else { panic!("claude manifest") };
        assert_eq!((version.as_str(), out), ("2.1.308", std::path::PathBuf::from("/o")));
        let Cmd::Vm { cmd: VmCmd::Warm { claude_version: Some(v), prewarm: true, .. } } = cmd(&["vm", "warm", "/w", "--prewarm", "--claude-version", "2.1.308"]) else { panic!("vm warm --claude-version") };
        assert_eq!(v, "2.1.308");
        let Cmd::Vm { cmd: VmCmd::Warm { claude_version: None, .. } } = cmd(&["vm", "warm", "/w"]) else { panic!("vm warm") };
        for bad in [
            &["claude", "admit", "2.1"][..],
            &["claude", "stage", "2.1.308-beta"],
            &["claude", "update", "latest"],
            &["claude", "forget"],
            &["claude", "forget", "../x"],
            &["claude", "manifest", "2.1.308"],
            &["claude", "manifest", "v2.1.308", "--out", "/o"],
            &["claude", "gc", "2.1.308"],
            &["vm", "warm", "/w", "--claude-version", "2.1"],
            &["vm", "warm", "/w", "--claude-version"],
        ] {
            let e = parse(bad).err().unwrap_or_else(|| panic!("{bad:?} parsed"));
            assert_eq!(e.exit_code(), 2, "{bad:?}");
        }
        let claude = help(&["claude"]);
        let listed = |name: &str| claude.lines().any(|l| l.trim_start().starts_with(&format!("{name} ")));
        assert!(listed("status") && listed("admit") && listed("gc") && !listed("manifest"), "manifest is hidden:\n{claude}");
        let admit = help(&["claude", "admit"]);
        assert!(admit.contains("--redo") && !admit.contains("--auto"), "--auto is hidden:\n{admit}");
        let warm = help(&["vm", "warm"]);
        assert!(!warm.contains("--claude-version"), "{warm}");
        assert!(help(&[]).contains("claude"), "ai-env --help lists claude");
    }

    /// B §B6.4: `audit tail` with every flag, `audit grep`, `cost` and `panel serve`; clap's refusals.
    #[test]
    fn audit_cost_panel_commands_parse() {
        let sid = "11111111-2222-4333-8444-555555555555";
        let Cmd::Audit { cmd: AuditCmd::Tail { n, follow: true, filter, json: true } } = cmd(&[
            "audit", "tail", "-n", "50", "-f", "--session", sid, "--vm", "microvm-a", "--event", "vm_run,vm_terminate", "--event", "seed", "--actor", "panel", "--since", "1h", "--where", "by=gc-expired", "--where", "purpose=session", "--json",
        ]) else {
            panic!("audit tail, every flag")
        };
        assert_eq!(n, 50);
        assert_eq!(
            filter,
            AuditFilterArgs {
                session: Some(sid.into()),
                vm: Some("microvm-a".into()),
                event: vec!["vm_run".into(), "vm_terminate".into(), "seed".into()],
                actor: Some(ActorArg::Panel),
                since: Some("1h".into()),
                wheres: vec!["by=gc-expired".into(), "purpose=session".into()],
            }
        );
        let Cmd::Audit { cmd: AuditCmd::Tail { n: 20, follow: false, filter, json: false } } = cmd(&["audit", "tail"]) else { panic!("audit tail's defaults") };
        assert_eq!(filter, AuditFilterArgs::default());
        let Cmd::Audit { cmd: AuditCmd::Tail { n: 7, follow: true, .. } } = cmd(&["audit", "tail", "--lines", "7", "--follow"]) else { panic!("audit tail's long flags") };
        let Cmd::Audit { cmd: AuditCmd::Grep { pattern, ignore_case: true, json: true, filter } } = cmd(&["audit", "grep", "x", "-i", "--json"]) else { panic!("audit grep") };
        assert_eq!((pattern.as_str(), filter), ("x", AuditFilterArgs::default()));
        let Cmd::Audit { cmd: AuditCmd::Grep { ignore_case: true, filter, .. } } = cmd(&["audit", "grep", "vm_run", "--ignore-case", "--actor", "wrapper"]) else { panic!("audit grep --ignore-case") };
        assert_eq!(filter.actor, Some(ActorArg::Wrapper));
        let Cmd::Cost { since, until, by: Some(CostBy::Day), json: true, compare: None, no_tests: false } = cmd(&["cost", "--since", "7d", "--until", "2026-10-23", "--by", "day", "--json"]) else { panic!("cost") };
        assert_eq!((since.as_deref(), until.as_deref()), (Some("7d"), Some("2026-10-23")));
        let Cmd::Cost { since: None, until: None, by: None, json: false, compare: Some(file), no_tests: false } = cmd(&["cost", "--compare", "ce.json"]) else { panic!("cost --compare") };
        assert_eq!(file, std::path::PathBuf::from("ce.json"));
        // --since/--until narrow a --compare file to their days (one day of a longer console CSV).
        let Cmd::Cost { since: Some(s), until: Some(u), compare: Some(_), .. } = cmd(&["cost", "--compare", "costs.csv", "--since", "2026-10-22", "--until", "2026-10-23"]) else { panic!("cost --compare --since --until") };
        assert_eq!((s.as_str(), u.as_str()), ("2026-10-22", "2026-10-23"));
        let Cmd::Cost { no_tests: true, .. } = cmd(&["cost", "--no-tests"]) else { panic!("cost --no-tests") };
        let Cmd::Panel { cmd: PanelCmd::Serve { port: Some(0), bind: Some(bind) } } = cmd(&["panel", "serve", "--port", "0", "--bind", "127.0.0.1"]) else { panic!("panel serve") };
        assert_eq!(bind, "127.0.0.1");
        let Cmd::Panel { cmd: PanelCmd::Serve { port: None, bind: None } } = cmd(&["panel", "serve"]) else { panic!("panel serve's defaults") };
        for bad in [
            &["audit", "grep"][..],
            &["audit", "tail", "-n", "0"],
            &["audit", "tail", "--actor", "robot"],
            &["cost", "--by", "week"],
            &["panel", "serve", "--port", "70000"],
            &["panel"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        // X-1: claude, audit, cost and panel follow infra, in that order.
        let names: Vec<String> = Cli::command().get_subcommands().map(|c| c.get_name().to_string()).collect();
        let at = |n: &str| names.iter().position(|x| x == n).unwrap_or_else(|| panic!("{n}: {names:?}"));
        assert_eq!([at("claude"), at("audit"), at("cost"), at("panel")], [at("infra") + 1, at("infra") + 2, at("infra") + 3, at("infra") + 4], "{names:?}");
    }
}
