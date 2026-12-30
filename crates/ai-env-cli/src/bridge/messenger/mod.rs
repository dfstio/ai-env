//! The messenger on the owner's Mac: agents write to each other through the relay, each with a token that the owner signs
//! here with a touch (`ai_env_messenger::token`).
//!
//! - [`agents`]: `agents.toml`, the owner's file, which says who may write to whom.
//! - [`tokens`]: `ai-env messenger tokens`, which signs what that file says and shows it to the relay.
//! - [`control`]: `ai-env messenger on|off|revoke|release|unpause`, one entry each in the messenger's table, as ops.
//! - [`status`]: `ai-env messenger status`, and its rows in `ai-env relay status` and in the doctor.
//! - [`log`]: `ai-env messenger log`, what happened, from CloudWatch.
//! - [`compare`]: `ai-env messenger compare`, the table and the log against the record in the bucket.
//! - [`aws`]: the requests of these commands.
//! - [`client`]: what an agent's program asks the relay.
//! - [`tools`], [`mcp`]: what an agent can do with it, as a tool server too; [`envelope`]: a message as an agent gets it.
//! - [`place`]: where an agent's files are, and which of them may be sent; [`here`]: those on this computer; [`vm_place`]:
//!   those in the VM of its chat.
//! - [`msg`]: `ai-env msg`, the tools as commands and as a tool server, and `wait`.
//! - [`chat`]: a chat in a VM as an agent.
//! - [`paths`]: the folder where all of it is.
pub mod agents;
mod aws;
pub mod chat;
pub mod client;
pub mod compare;
pub mod control;
pub mod envelope;
pub mod here;
pub mod log;
pub mod mcp;
pub mod msg;
pub mod paths;
pub mod place;
#[cfg(test)]
pub(crate) mod stand_in;
#[cfg(test)]
mod stand_in_aws;
pub mod status;
pub mod tokens;
pub mod tools;
pub mod vm_place;

use crate::bridge::relay::cli::{RelayCtx, HINT};
use crate::cli::MessengerCmd;
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use control::Change;

/// `ai-env messenger …`.
pub fn main(store: &Keystore, cmd: MessengerCmd) -> Result<()> {
    match cmd {
        MessengerCmd::Tokens { only, yes } => tokens::cmd_tokens(store, &only, yes),
        MessengerCmd::On => control::cmd_change(store, &Change::Switch(true)),
        MessengerCmd::Off => control::cmd_change(store, &Change::Switch(false)),
        MessengerCmd::Revoke { name } => control::cmd_change(store, &Change::Revoke(name)),
        MessengerCmd::Release { name } => control::cmd_change(store, &Change::Release(name)),
        MessengerCmd::Unpause { from, to } => control::cmd_change(store, &Change::Unpause(from, to)),
        MessengerCmd::Status { json } => status::cmd_status(store, json),
        MessengerCmd::Log { name, since, follow, json } => log::cmd_log(&name, since, follow, json),
        MessengerCmd::Compare { since, files } => compare::cmd_compare(since, files),
    }
}

/// What this Mac knows of the stack, and the messenger's table in it; exit 1 when the stack has no messenger. No AWS call,
/// no Touch ID.
fn stack(what: &str) -> Result<(RelayCtx, String)> {
    let ctx = RelayCtx::load()?;
    let table = ctx.state.messenger_table.as_deref().map(str::trim).filter(|t| !t.is_empty()).map(str::to_string);
    let table = table.ok_or_else(|| CliError::Msg(format!("{what}: this stack has no messenger ({} names no messenger_table; after it was deployed: {HINT})", ctx.paths.infra_state().display())))?;
    Ok((ctx, table))
}

/// `name` as an agent's name, or exit 2.
fn agent_name<'a>(what: &str, name: &'a str) -> Result<&'a str> {
    use ai_env_messenger::names::{valid_name, NAME_RULE};
    if valid_name(name) { Ok(name) } else { Err(CliError::Usage(format!("{what}: {name:?} is not an agent's name ({NAME_RULE})"))) }
}

/// `names` in backticks, for a line that a person reads.
fn listed<S: AsRef<str>>(names: impl IntoIterator<Item = S>) -> String {
    names.into_iter().map(|n| format!("`{}`", n.as_ref())).collect::<Vec<_>>().join(", ")
}
