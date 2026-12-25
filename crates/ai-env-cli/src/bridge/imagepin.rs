//! `ai-env infra pin` (S3 step 9, plan D2): `image/claude.lock` from a
//! release `manifest.json`, and the lock-versus-bundle check.
//!
//! The image bakes the Linux build of the same Claude Code version the Mac's
//! Cursor extension bundles, so a session behaves the same on both sides. The
//! lock is the one place that version lives: `make claude-pin` has `ai-env
//! claude manifest` fetch the 2 KB manifest and verify its signature
//! (gpgv, the release key under its pinned fingerprint, fail-closed), then hands it to
//! `--manifest`, which extracts the `linux-arm64` entry, validates every
//! value through `wire::pin` (the shim's `/validate` parses the same file)
//! and rewrites the lock atomically. `--check-bundle` is the part B
//! preflight (P10): the lock against the version of the highest installed
//! `anthropic.claude-code-<v>-darwin-arm64` bundle. S11 (A.7): VMs follow
//! the bundle's claude with no deploy (`ai-env claude status`), so the lock
//! is only the image's fallback: a skew is a note and exit 3, never an
//! error; a live Cursor window still on another extension (S9, the
//! census's) earns a note, never another verdict. `--bundle-version` prints
//! that bundle's version alone. Nothing here downloads anything.
use crate::bridge::doctor::{installed_extension_names, pick_bundle};
use crate::bridge::infra::write_atomic_mode;
use crate::errors::{CliError, Result};
use crate::outln;
use crate::wire::pin::{parse_lock, render_lock, ClaudePin, PLATFORM};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// The lock is a committed file: world-readable, like the rest of `image/`.
const LOCK_MODE: u32 = 0o644;

/// The part of a release manifest the pin needs; every other key
/// (`commit`, `sdkCompat`, `manifestSignatureEnforcement`, …) is ignored.
#[derive(Debug, Deserialize)]
struct Manifest {
    version: String,
    #[serde(rename = "buildDate")]
    build_date: String,
    platforms: BTreeMap<String, PlatformEntry>,
}

#[derive(Debug, Deserialize)]
struct PlatformEntry {
    binary: String,
    checksum: String,
    size: u64,
}

/// The pin for `platform` from a release manifest
/// (`{"version", "buildDate", "platforms": {"<platform>": {"binary", "checksum", "size"}}}`).
/// The binary must be named `claude` (the download URL is built from that
/// name) and the result must pass [`ClaudePin::validate`], so a value a
/// shell could expand, an uppercase or short checksum, a zero size or a
/// non-UTC build date never reaches the lock; a `platform` other than
/// [`PLATFORM`] is refused by the same check.
pub fn pin_from_manifest(json: &str, platform: &str) -> std::result::Result<ClaudePin, String> {
    let m: Manifest = serde_json::from_str(json).map_err(|e| format!("manifest: {e}"))?;
    let Some(entry) = m.platforms.get(platform) else {
        let known: Vec<&str> = m.platforms.keys().map(String::as_str).collect();
        return Err(format!("manifest has no platform {platform} (it lists: {})", known.join(", ")));
    };
    if entry.binary != "claude" {
        return Err(format!("manifest platforms.{platform}.binary is {:?}, expected \"claude\"", entry.binary));
    }
    let pin = ClaudePin { version: m.version, platform: platform.to_string(), sha256: entry.checksum.clone(), size: entry.size, build_date: m.build_date };
    pin.validate().map_err(|e| format!("manifest: {e}"))?;
    Ok(pin)
}

/// `$HOME/.cursor/extensions`, where Cursor unpacks the Claude extension.
fn extensions_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").ok_or_else(|| CliError::Msg("HOME is not set".into()))?;
    Ok(PathBuf::from(home).join(".cursor").join("extensions"))
}

/// The lock at `lock`, parsed; exit 1 when it is missing or invalid.
fn read_lock(lock: &Path) -> Result<ClaudePin> {
    let text = std::fs::read_to_string(lock).map_err(|e| CliError::Msg(format!("cannot read {}: {e}  <- make claude-pin CLAUDE_VERSION=<version>", lock.display())))?;
    parse_lock(&text).map_err(|e| CliError::Msg(format!("{}: {e}", lock.display())))
}

fn print_pin(pin: &ClaudePin) -> Result<()> {
    outln!("claude {} ({})", pin.version, pin.platform);
    outln!("  size    {}", pin.size);
    outln!("  sha256  {}", pin.sha256);
    outln!("  built   {}", pin.build_date);
    outln!("  url     {}", pin.download_url());
    Ok(())
}

/// The version of the highest installed Cursor extension bundle (a real
/// directory, not listed in `.obsolete`); exit 1 naming the directory when
/// there is none.
fn installed_bundle() -> Result<String> {
    let dir = extensions_dir()?;
    pick_bundle(&installed_extension_names(&dir))
        .map(|(bundle, _)| bundle)
        .ok_or_else(|| CliError::Msg(format!("pin: no anthropic.claude-code-<version>-darwin-arm64 bundle under {} (is the Cursor Claude extension installed?)", dir.display())))
}

/// `ai-env infra pin [--manifest FILE | --check-bundle | --bundle-version] [--lock FILE]`:
/// write the lock from a manifest, compare it with the installed Cursor
/// bundle, print the bundle's version, or (no flag) print the lock. clap
/// keeps the three exclusive.
pub fn cmd_pin(manifest: Option<&Path>, lock: &Path, check_bundle: bool, bundle_version: bool, expect_version: Option<&str>) -> Result<()> {
    if bundle_version {
        outln!("{}", installed_bundle()?);
        return Ok(());
    }
    if let Some(path) = manifest {
        let json = std::fs::read_to_string(path).map_err(|e| CliError::Msg(format!("cannot read {}: {e}", path.display())))?;
        let pin = pin_from_manifest(&json, PLATFORM).map_err(|e| CliError::Msg(format!("{}: {e}", path.display())))?;
        // `make claude-pin` downloads <base>/<v>/manifest.json: a manifest of
        // another version (a validly signed older one, say) is not this pin.
        if let Some(want) = expect_version {
            if pin.version != want {
                return Err(CliError::Msg(format!("{}: the manifest is for version {}, not {want}; lock not written", path.display(), pin.version)));
            }
        }
        let text = render_lock(&pin).map_err(CliError::Msg)?;
        let previous = std::fs::read_to_string(lock).ok().and_then(|t| parse_lock(&t).ok());
        write_atomic_mode(lock, text.as_bytes(), LOCK_MODE)?;
        print_pin(&pin)?;
        match previous {
            Some(p) if p == pin => outln!("unchanged: {} already pinned {}", lock.display(), p.version),
            Some(p) => outln!("previous: {}", p.version),
            None => {}
        }
        outln!("wrote {}", lock.display());
        return Ok(());
    }
    let pin = read_lock(lock)?;
    if !check_bundle {
        return print_pin(&pin);
    }
    let bundle = installed_bundle()?;
    let (verdict, notes) = bundle_check(&pin, lock, &bundle, &crate::bridge::doctor::running_windows());
    // The notes first: P10 (`make gates`) shows the last line, the verdict's.
    for note in notes {
        outln!("{note}");
    }
    match verdict {
        Ok(line) => {
            outln!("{line}");
            Ok(())
        }
        // S11: a skew is no error: VMs follow the bundle; P10 shows it as a note ([-  ], exit 3).
        Err(line) => {
            outln!("{line}");
            Err(CliError::Exit(SKEW_EXIT))
        }
    }
}

/// `--check-bundle`'s exit when the lock and the bundle differ (S11): a note, no failure (P10's `[-  ]`).
pub const SKEW_EXIT: i32 = 3;

/// `--check-bundle`'s verdict (pure): the lock (`pin`, read from `lock`)
/// against the newest installed bundle (`bundle`): `Ok` with the line that
/// says they are equal, `Err` with the skew's note (S11: no error, exit 3:
/// the lock is the image's fallback, VMs follow the bundle). Then (S9) a
/// note per live Cursor window on another extension than `bundle`
/// (`running`: `census::running_extensions`), which never changes the
/// verdict: a reload brings the window to the bundle.
pub fn bundle_check(pin: &ClaudePin, lock: &Path, bundle: &str, running: &[crate::bridge::census::RunningExtension]) -> (std::result::Result<String, String>, Vec<String>) {
    let notes = running
        .iter()
        .filter(|w| w.ext != bundle)
        .map(|w| format!("note: {}; {bundle} is installed  <- reload that window", crate::bridge::doctor::running_window_text(w)))
        .collect();
    let verdict = if bundle == pin.version {
        Ok(format!("pin: lock {} equals the Cursor bundle", pin.version))
    } else {
        let _ = lock;
        Err(format!("pin: lock {} is the image's fallback; Cursor bundle {bundle}: VMs follow it (ai-env claude status)", pin.version))
    };
    (verdict, notes)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A manifest shaped like the real one (extra keys, several platforms);
    /// the checksums are built at runtime.
    fn manifest(version: &str, checksum: &str, size: u64, date: &str) -> String {
        serde_json::json!({
            "version": version,
            "manifestSignatureEnforcement": "warn",
            "commit": "0".repeat(8),
            "buildDate": date,
            "platforms": {
                "darwin-arm64": {"binary": "claude", "checksum": "cd".repeat(32), "size": 7},
                "linux-arm64": {"binary": "claude", "checksum": checksum, "size": size},
                "win32-x64": {"binary": "claude.exe", "checksum": "ef".repeat(32), "size": 9}
            },
            "sdkCompat": {"testedWrapperVersions": [], "harnessSchema": 1}
        })
        .to_string()
    }

    #[test]
    fn the_linux_arm64_entry_becomes_the_pin() {
        let sum = "ab".repeat(32);
        let pin = pin_from_manifest(&manifest("2.1.283", &sum, 240_902_136, "2026-09-25T01:39:37Z"), PLATFORM).unwrap();
        assert_eq!(pin, ClaudePin { version: "2.1.283".into(), platform: PLATFORM.into(), sha256: sum, size: 240_902_136, build_date: "2026-09-25T01:39:37Z".into() });
        assert_eq!(parse_lock(&render_lock(&pin).unwrap()).unwrap(), pin);
    }

    /// S9: `--check-bundle`'s verdict stays the lock against the newest
    /// installed bundle (S11: the version VMs follow; the lock is only the
    /// image's fallback); a live Cursor window on another extension adds a
    /// note naming it, the installed bundle and the reload (doctor's
    /// wording), whatever the verdict, and a window on the bundle adds none.
    #[test]
    fn check_bundle_notes_a_window_on_another_extension() {
        use crate::bridge::census::RunningExtension;
        let lock = Path::new("/r/image/claude.lock");
        let started = crate::wire::time::parse_rfc3339_utc("2026-10-17T09:00:00Z").unwrap();
        let on = |host: u32, ext: &str| RunningExtension { host, ext: ext.into(), started, seen: (started + 60) * 1000 };
        let pin = |v: &str| ClaudePin { version: v.into(), platform: PLATFORM.into(), sha256: "ab".repeat(32), size: 1, build_date: "2026-09-25T01:39:37Z".into() };
        let windows = [on(5101, "2.1.301"), on(5102, "2.1.302")];
        let note = "note: a Cursor window runs extension 2.1.301 (host pid 5101, since 2026-10-17T09:00:00Z); 2.1.302 is installed  <- reload that window".to_string();
        let (verdict, notes) = bundle_check(&pin("2.1.302"), lock, "2.1.302", &windows);
        assert_eq!((verdict, notes), (Ok("pin: lock 2.1.302 equals the Cursor bundle".to_string()), vec![note.clone()]), "the lock equals the bundle: the window does not change the verdict");
        let (verdict, notes) = bundle_check(&pin("2.1.301"), lock, "2.1.302", &windows);
        assert_eq!(verdict, Err("pin: lock 2.1.301 is the image's fallback; Cursor bundle 2.1.302: VMs follow it (ai-env claude status)".to_string()), "the lock against the bundle, never the window's version");
        assert_eq!(notes, vec![note]);
        assert_eq!(bundle_check(&pin("2.1.302"), lock, "2.1.302", &windows[1..]).1, Vec::<String>::new(), "a window on the bundle");
        assert_eq!(bundle_check(&pin("2.1.302"), lock, "2.1.302", &[]), (Ok("pin: lock 2.1.302 equals the Cursor bundle".to_string()), Vec::new()));
    }

    #[test]
    fn unsafe_or_malformed_values_are_refused() {
        let sum = "ab".repeat(32);
        let date = "2026-09-25T01:39:37Z";
        let cases = [
            (manifest("2.1.283;id", &sum, 1, date), "CLAUDE_VERSION"),
            (manifest("$(id)", &sum, 1, date), "CLAUDE_VERSION"),
            (manifest("2.1.283", &"AB".repeat(32), 1, date), "CLAUDE_SHA256"),
            (manifest("2.1.283", &format!("{}`id`", "ab".repeat(29)), 1, date), "CLAUDE_SHA256"),
            (manifest("2.1.283", &sum, 0, date), "CLAUDE_SIZE"),
            (manifest("2.1.283", &sum, 1, "2026-09-25 01:39:37"), "CLAUDE_BUILD_DATE"),
        ];
        for (json, key) in cases {
            let e = pin_from_manifest(&json, PLATFORM).unwrap_err();
            assert!(e.contains(key), "{key}: {e}");
        }
        let e = pin_from_manifest(&manifest("2.1.283", &sum, 1, date), "linux-x64").unwrap_err();
        assert!(e.contains("no platform linux-x64") && e.contains("linux-arm64"), "{e}");
        let e = pin_from_manifest(&manifest("2.1.283", &sum, 1, date), "win32-x64").unwrap_err();
        assert!(e.contains("binary is \"claude.exe\""), "{e}");
        assert!(pin_from_manifest("{}", PLATFORM).unwrap_err().starts_with("manifest: "));
        assert!(pin_from_manifest("not json", PLATFORM).is_err());
        let negative = manifest("2.1.283", &sum, 1, date).replace("\"size\":1", "\"size\":-1");
        assert!(pin_from_manifest(&negative, PLATFORM).is_err(), "a negative size is not a byte count");
    }
}
