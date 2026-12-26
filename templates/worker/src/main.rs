//! my-worker: a worker behind the ai-env relay (from ai-env's `templates/worker`).
//!
//! `my-worker keygen --out <path>` makes its 0600 key, a post-quantum one (ML-DSA-65) with `--pq` and an Ed25519 one
//! without, and prints what the deployer allows (`ai-env relay allow`); `tls-keygen --out <path>` makes its 0600 P-256 TLS key and prints the key's
//! point, for which the deployer issues its client certificate (`ai-env relay allow … --tls-key`); `check
//! --config <path>` builds the worker and, without `--offline`, dials the relay once; `run --config <path>`
//! serves until SIGINT or SIGTERM. Every call needs an agent token, which the worker verifies with the keys in
//! `agent_ring`: no option turns that off. A process starts with its parent's signal mask, so `main` unblocks both before
//! any thread exists: one a shell blocked would never arrive. Logs go to stderr (`RUST_LOG`, default `info`);
//! nothing prints a private key.

pub mod config;
pub mod sources;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use ai_env_worker::certs;
use ai_env_worker::keys::{self, SigningKey};
use ai_env_worker::mldsa::MlDsa65Key;
use ai_env_worker::signer::{AgentSigner, FileSigner, Signer};
use ai_env_worker::{AgentRing, RelayEndpoint, Worker};
use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use nix::sys::signal::{SigSet, Signal};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::CertificateDer;
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(name = "my-worker", version, about = "A worker behind the ai-env relay")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Make the worker's key (a new 0600 file); prints only what `ai-env relay allow --key` takes
    Keygen {
        /// The key file to make
        #[arg(long)]
        out: PathBuf,
        /// A post-quantum key (ML-DSA-65), which a relay before relay-v0.3.0 does not take; else Ed25519
        #[arg(long)]
        pq: bool,
        /// Replace an existing key file
        #[arg(long)]
        force: bool,
    },
    /// Make the worker's P-256 TLS key (a new 0600 file) for its relay client certificate; prints only its public point
    TlsKeygen {
        /// The key file to make
        #[arg(long)]
        out: PathBuf,
        /// Replace an existing key file
        #[arg(long)]
        force: bool,
    },
    /// Print what `keygen` printed of a key file
    Pubkey {
        #[arg(long)]
        key: PathBuf,
    },
    /// Build the worker from its config; without --offline, dial the relay once and report what it said
    Check {
        #[arg(long)]
        config: PathBuf,
        /// Stop once the worker is built: no network
        #[arg(long)]
        offline: bool,
    },
    /// Serve the sources until SIGINT or SIGTERM
    Run {
        #[arg(long)]
        config: PathBuf,
    },
}

/// How the ring file is read.
pub type ReadRing = fn(&Path) -> Result<AgentRing>;

fn main() -> ExitCode {
    ExitCode::from(start(std::env::args_os().collect(), |path| Ok(AgentRing::read(path)?)))
}

/// All of `main`, and its exit code. The tests start it with a reader of their own, because the binary's takes only a file
/// of root's, which they cannot make; the binary has no other.
pub fn start(args: Vec<OsString>, read_ring: ReadRing) -> u8 {
    // First, while this is the only thread: each thread starts with the mask of the one that made it, the runtime's
    // too, so a signal the parent left blocked would stay blocked in all of them and never reach `shutdown`.
    let unblocked = stop_signals().thread_unblock();
    // rustls's process default (reqwest's rustls has no provider of its own): aws-lc-rs, so no ring is built.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).with_writer(std::io::stderr).init();
    if let Err(e) = unblocked {
        tracing::warn!("SIGINT and SIGTERM could not be unblocked ({e}): one the parent blocked cannot stop the worker");
    }
    match run(Cli::parse_from(args), read_ring) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("my-worker: {e:#}");
            1
        }
    }
}

fn run(cli: Cli, read_ring: ReadRing) -> Result<()> {
    match cli.cmd {
        Cmd::Keygen { out, pq: true, force } => {
            let key = MlDsa65Key::generate()?;
            let pem = Zeroizing::new(certs::pem("PRIVATE KEY", &key.to_pkcs8_der()?));
            keys::write_private_pem(&out, pem.as_bytes(), force)?;
            println!("{}", key.public_key().text());
            Ok(())
        }
        Cmd::Keygen { out, pq: false, force } => {
            let key = SigningKey::generate()?;
            keys::write_key_file(&out, &key, force)?;
            println!("{}", key.public_key().text());
            Ok(())
        }
        Cmd::TlsKeygen { out, force } => {
            let key = certs::client_key()?;
            let point = certs::client_point(&key)?.text();
            let pem = Zeroizing::new(certs::pem("PRIVATE KEY", &key));
            keys::write_private_pem(&out, pem.as_bytes(), force)?;
            println!("{point}");
            println!("next, on the Mac: ai-env as deployer -- ai-env relay allow <worker-id> --key <its key> --sources <its globs> --tls-key {point}; the certificate it prints goes to relay_client_cert");
            Ok(())
        }
        Cmd::Pubkey { key } => {
            println!("{}", keys::read_key_file(&key)?.public_key().text());
            Ok(())
        }
        Cmd::Check { config, offline } => tokio::runtime::Runtime::new()?.block_on(check(&config, offline, read_ring)),
        Cmd::Run { config } => tokio::runtime::Runtime::new()?.block_on(async {
            let worker = build(&config::Config::load(&config)?, read_ring).await?;
            tracing::info!(worker_id = worker.worker_id(), key_fp = %worker.public_key().fingerprint(), "serving");
            worker.run_until(shutdown()).await?;
            Ok(())
        }),
    }
}

async fn check(path: &Path, offline: bool, read_ring: ReadRing) -> Result<()> {
    let cfg = config::Config::load(path)?;
    let worker = build(&cfg, read_ring).await?;
    if offline {
        // The certificate in the file, as `ai-env relay status` shows its cert fp (RO-4): a running worker keeps the one it
        // started with, so this says what its next start presents.
        let cert = match &cfg.relay_client_cert {
            Some(file) => {
                let der = CertificateDer::from_pem_file(file).with_context(|| format!("relay_client_cert {}", file.display()))?;
                format!(", cert fp {}", certs::fingerprint(&der))
            }
            None => String::new(),
        };
        println!("config ok: worker {}, {} source(s), key fp {}{cert}", worker.worker_id(), cfg.sources.len(), worker.public_key().fingerprint());
        return Ok(());
    }
    let r = worker.check().await?;
    println!("ok: relay {} (protocol {}), tunnel {}, whitelist {:016x}, {} source(s)", r.relay_id, r.protocol, r.tunnel_id, r.whitelist_version, r.sources);
    Ok(())
}

/// The worker of a config: the relay pinned to its CA and its id, the client certificate it presents, the signer, the
/// sources, and the ring that agent tokens are verified with.
async fn build(cfg: &config::Config, read_ring: ReadRing) -> Result<Worker> {
    let ca = std::fs::read(&cfg.relay_ca).with_context(|| format!("relay_ca {}", cfg.relay_ca.display()))?;
    let mut endpoint = RelayEndpoint::new(&cfg.relay)?.ca_pem(&ca)?.expect_relay_id(&cfg.expect_relay_id)?;
    if let Some(name) = &cfg.server_name {
        endpoint = endpoint.server_name(name)?;
    }
    if let (Some(cert), Some(key)) = (&cfg.relay_client_cert, &cfg.relay_client_key) {
        let cert_pem = std::fs::read(cert).with_context(|| format!("relay_client_cert {}", cert.display()))?;
        // The key file is read as the worker key is: 0600, the worker user's own.
        let key_pem = keys::read_private_pem(key)?;
        endpoint = endpoint.client_identity(&cert_pem, &key_pem)?;
    }
    let signer: Arc<dyn Signer> = match cfg.signer {
        config::Signer::File => Arc::new(FileSigner::open(cfg.key_file.as_ref().context("signer = \"file\" needs key_file")?)?),
        config::Signer::Agent => Arc::new(AgentSigner::connect(cfg.agent_socket.clone()).await?),
    };
    let mut builder = Worker::builder().worker_id(cfg.worker_id.clone()).relay(endpoint).signer(signer);
    if let Some(n) = cfg.max_in_flight {
        builder = builder.max_in_flight(n);
    }
    for source in sources::build_sources(&cfg.sources)? {
        builder = builder.source(source);
    }
    Ok(builder.agent_ring(read_ring(&cfg.agent_ring)?).build()?)
}

/// The signals `shutdown` waits for, which `main` unblocks first.
fn stop_signals() -> SigSet {
    [Signal::SIGINT, Signal::SIGTERM].into_iter().collect()
}

/// SIGINT or SIGTERM.
async fn shutdown() {
    let mut term = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
        Ok(s) => s,
        Err(_) => return std::future::pending().await,
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    tracing::info!("stopping");
}
