//! S13 (plans/s13-contracts.md §WM-worker-mac.6): the Mac side of the relay, an info bridge in AWS that VMs
//! reach privately and workers dial from the internet.
//!
//! - `keys` (WM-R36, WM-R37, R-155): this Mac's relay keys, its worker key, its session key and, once `keygen --sole`
//!   adds it, its sole key, sealed into one container, `credentials/relay-worker.env` (`ai-env relay keygen`, no Touch
//!   ID; `ai-env relay pubkey`).
//! - `agent` (WM-R38 to WM-R40): `ai-env relay agent` unseals them once (one Touch ID) and, over a 0600 Unix
//!   socket and for at most a working day, signs worker handshakes and mints VM session tokens.
//! - `signer`, `token_key`, `token`: agent tokens, which alone open a source. The keys that sign them, in this Mac's Secure
//!   Enclave behind the Swift helper `ai-env-agent-signer`, and `/ai-env/relay/agent-key`, which only ai-env-deployer writes
//!   (`ai-env relay token-key`); the tokens the owner mints with a touch, this Mac's record of them, and
//!   `/ai-env/relay/agent-revoked`, which ai-env-ops writes (`ai-env relay token`).
//! - `vm_env`: the agent tokens in the `.env` of a chat's checkout in its VM, and the credentials for Docker work beside them,
//!   which the Mac reads, sets and brings along when the chat gets another VM; `session_env` sets such credentials from a
//!   terminal (`ai-env session env`).
//! - `params` (WM-R41 to WM-R45): the relay's five other lists, `/ai-env/relay/{workers,token-signers,grants,peers,access}`,
//!   the first four written as ai-env-deployer only (`ai-env relay allow|revoke|allow-ip|revoke-ip|grant`), the access
//!   list by ai-env-ops too (`ai-env relay access`, R-150).
//! - `tls` (WM-R59 to WM-R62): the relay CA, its key sealed on this Mac, and the relay's certificate in the
//!   SecureString `/ai-env/relay/tls` (`ai-env relay tls init|rotate`, as ai-env-deployer; `ai-env relay ca`).
//! - `ops` (WM-R47 to WM-R49): the relay instance as ai-env-ops (`ai-env relay status|start|stop`).
//! - `way`: this Mac's tunnel through the bastion to a relay without a public address (`ai-env relay way`).
//! - `mint` (WM-R50 to WM-R53): the VM session token each remote spawn asks the agent for, which rides the
//!   spawn's credential delivery to its own VM only.
//! - `way`: this Mac's tunnel through the bastion to a relay without a public address (`ai-env relay way`).
//!
//! The shared formats (ids, keys, session tokens, the lists, the agent's protocol, the certificates) are
//! `ai-env-worker`'s, taken without its runtime. Values, keys and tokens never reach an argument list, a log,
//! an audit row or stdout, but for the agent tokens that `ai-env relay token mint` prints for their owner, or writes into
//! the folder that `--out-dir` names: audit values are ids, words, numbers and 16-hex fingerprints (WM-R57).
pub mod agent;
pub mod cli;
pub mod keys;
pub mod mint;
pub mod ops;
pub mod params;
pub mod session_env;
pub(crate) mod signer;
pub mod tls;
pub mod token;
pub mod token_key;
pub mod vm_env;
pub mod way;
