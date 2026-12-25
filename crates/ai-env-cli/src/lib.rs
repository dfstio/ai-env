//! ai-env library: the classic Touch ID `.env` tool (eleven modules moved
//! verbatim from the old `src/main.rs`), the network-free wire protocol
//! (`wire`), the git runner both sides of the S8 workspace data plane share
//! (`gitrun`), and the feature-gated halves — `bridge` (Mac operator CLI +
//! the `ai-env-claude` wrapper) and `shim` (VM PID 1).
//!
//! Feature matrix: `default = ["bridge", "shim"]`; the VM image is built with
//! `--no-default-features --features shim`. Gating happens by module, clap
//! variant and doctor row only — never `cfg(feature)` inside function bodies.

// S12 (I1): the default world's unit-test binary outgrew ld's 16 MB `__eh_frame` limit for the DWARF offsets of the
// compact unwind table once S12's six slices met (16.8 MB; phase 0's gate printed no such warning). ld then warns
// that a panic's unwinding may be slower; the tests run as before. The lint that forwards the linker's messages is
// allowed for the lib's unit-test link on macOS alone (`cfg(test)`), so `make test` prints no warning line; every
// other build keeps it.
#![cfg_attr(all(test, target_os = "macos"), allow(linker_messages))]

pub mod age_cmd;
pub mod ceremony;
pub mod commands;
pub mod config;
pub mod container;
pub mod dotenv;
pub mod edit;
pub mod errors;
pub mod git;
pub mod select;
pub mod store;

pub mod cli;
pub mod gitrun;
pub mod wire;
#[cfg(feature = "bridge")]
pub mod bridge;
#[cfg(feature = "shim")]
pub mod shim;

/// Test-only age material made at run time (stand-in recipients and
/// identities), shared with tests/cli.rs: no key or recipient is committed.
#[cfg(test)]
#[path = "../tests/common/age_material.rs"]
mod age_material;

/// Test-only credential shapes made at run time (tokens, keys, passwords),
/// shared with the integration tests: none is committed.
#[cfg(test)]
#[path = "../tests/common/temp_values.rs"]
mod temp_values;

/// Test-only serialisation of two operations the macOS kernel races: a
/// fork in one thread (the shim's spawns use `pre_exec`, which forces fork
/// over posix_spawn) can undo another thread's concurrent `mprotect`, and
/// the prekey's guarded page then faults (SIGBUS, seen in S6 when the spawn
/// tests ran beside `edit::cells`). Forks share the lock; a prekey's
/// protection window takes it alone. Production code never forks while a
/// prekey exists, so nothing outside `cfg(test)` holds it.
#[cfg(test)]
pub(crate) mod test_locks {
    use std::sync::{PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

    static FORK_VS_MPROTECT: RwLock<()> = RwLock::new(());

    /// Held across a fork (only the shim forks).
    #[cfg_attr(not(feature = "shim"), allow(dead_code))]
    pub(crate) fn forking() -> RwLockReadGuard<'static, ()> {
        FORK_VS_MPROTECT.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Held across an mprotect window of guarded memory.
    pub(crate) fn mprotecting() -> RwLockWriteGuard<'static, ()> {
        FORK_VS_MPROTECT.write().unwrap_or_else(PoisonError::into_inner)
    }
}
