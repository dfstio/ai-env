//! Keystore: N named keys under `$AI_ENV_DIR` (default `~/.config/ai-env`).
//!
//! ```text
//! ~/.config/ai-env/                 (0700)
//! ├── default                       # name of the default key
//! └── keys/<name>/                  (0700)
//!     ├── identity.txt              (0600)  AGE-PLUGIN-SE-1…  (device-bound)
//!     ├── recipients.txt            (0644)  age1tagpq1… + recovery age1pq1… (public)
//!     └── meta.toml
//! ```
//!
//! A key made before post-quantum keys is classic, `age1tag1…` + recovery
//! `age1…` ([`KeyKind`]), and works as it did; every new key is post-quantum.
//!
//! There is deliberately NO code path that serialises a recovery PRIVATE key:
//! recovery identities exist only in Strongbox and on paper.
//! `write_atomic` and `check_clobber` are carried verbatim from menv v1.
use crate::bail;
use crate::errors::{CliError, Result};
use ai_env_age::{decode_recipient, Recipient};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyMeta {
    pub created: String,
    pub access_control: String,
    #[serde(default)]
    pub recovery_recipient: Option<String>,
    #[serde(default)]
    pub strongbox_entry: Option<String>,
    #[serde(default)]
    pub recovery_verified: Option<String>,
    /// The recovery recipient of the pair this one replaced (`keys restore
    /// --new-recovery --rekey`): its identity still opens every file that was
    /// not re-encrypted, and a later sweep takes it for that.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replaced_recovery: Option<String>,
}

/// What a key's files are sealed with. age seals no file to both kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    /// ML-KEM-768 beside the elliptic curve (`age1tagpq1…`, `age1pq1…`):
    /// every new key.
    PostQuantum,
    /// The elliptic curve alone (`age1tag1…`, `age1se1…`, `age1…`).
    Classic,
}

impl KeyKind {
    #[must_use]
    pub fn of(recipient: &Recipient) -> Self {
        match recipient {
            Recipient::TagPq(_) | Recipient::Pq(_) => KeyKind::PostQuantum,
            Recipient::Tag(_) | Recipient::Se(_) | Recipient::X25519(_) => KeyKind::Classic,
        }
    }
}

impl std::fmt::Display for KeyKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.pad(match self {
            KeyKind::PostQuantum => "post-quantum",
            KeyKind::Classic => "classic",
        })
    }
}

/// How age-plugin-se writes an enclave key's recipients into its identity
/// file: the classic one always, the second line for a post-quantum key only.
pub const PUBLIC_KEY: &str = "# public key: ";
pub const PQ_PUBLIC_KEY: &str = "# public key (post-quantum): ";

fn is_enclave(recipient: &Recipient) -> bool {
    matches!(recipient, Recipient::Tag(_) | Recipient::Se(_) | Recipient::TagPq(_))
}

/// The recipient lines of a recipients.txt's text (comments stripped).
fn recipient_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// The identity.txt beside this recipients.txt; empty without one.
fn identity_at(recipients_file: &Path) -> String {
    fs::read_to_string(recipients_file.with_file_name("identity.txt")).unwrap_or_default()
}

/// The key's enclave recipient, as age-plugin-se recorded it in this
/// identity.txt's text: the post-quantum one of a post-quantum key. `None` when
/// it names none.
fn enclave_recipient_in(identity: &str) -> Option<Recipient> {
    let named = |prefix: &str| identity.lines().find_map(|l| l.strip_prefix(prefix));
    decode_recipient(named(PQ_PUBLIC_KEY).or_else(|| named(PUBLIC_KEY))?.trim()).ok()
}

/// The kind of the key this recipients.txt belongs to, `None` when nothing
/// tells. Its enclave key decides, as the identity.txt beside it records it
/// (a line lost from or added to recipients.txt changes no key's kind), else
/// the file's first enclave recipient, else its first one.
#[must_use]
pub fn kind_at(recipients_file: &Path) -> Option<KeyKind> {
    let identity = identity_at(recipients_file);
    if identity.lines().any(|l| l.starts_with(PQ_PUBLIC_KEY)) {
        return Some(KeyKind::PostQuantum);
    }
    if let Some(recipient) = enclave_recipient_in(&identity) {
        return Some(KeyKind::of(&recipient));
    }
    let text = fs::read_to_string(recipients_file).unwrap_or_default();
    let recipients: Vec<Recipient> =
        recipient_lines(&text).filter_map(|l| decode_recipient(l).ok()).collect();
    recipients.iter().find(|r| is_enclave(r)).or(recipients.first()).map(KeyKind::of)
}

/// The key a keystore's `keys/NAME/recipients.txt` belongs to.
#[must_use]
pub fn key_at(recipients_file: &Path) -> Option<&str> {
    let dir = recipients_file.parent()?;
    let keys = dir.parent()?.file_name()?;
    dir.file_name()?.to_str().filter(|_| keys == "keys")
}

/// Why age seals nothing to this recipients.txt: it lists a recipient of the
/// other kind than its key. `None` when it does not. Asked before a Touch ID
/// is spent on a file that could not be sealed again, and when age refuses.
#[must_use]
pub fn mixed_kinds(recipients_file: &Path) -> Option<String> {
    let kind = kind_at(recipients_file)?;
    let text = fs::read_to_string(recipients_file).ok()?;
    let (other, stray) = recipient_lines(&text)
        .filter_map(|l| Some((KeyKind::of(&decode_recipient(l).ok()?), l)))
        .find(|(other, _)| *other != kind)?;
    Some(format!(
        "this key is {kind}, but {} lists a {other} recipient ({}): age seals no file to both \
         kinds, so nothing is sealed with it until that line is taken out",
        recipients_file.display(),
        shown(stray)
    ))
}

/// Why ai-env seals nothing to this recipients.txt of a keystore's key: one of
/// the key's own two recipients is not in it (its enclave key's, which
/// identity.txt records, or its recovery identity's, which meta.toml does), so
/// Touch ID or the recovery identity would open nothing sealed now, and a
/// sweep would take that way in from the files that have it. `None` when both
/// are there, when those files name none, and for any other recipients file.
#[must_use]
pub fn lacks_own(recipients_file: &Path) -> Option<String> {
    let name = key_at(recipients_file)?;
    let file = recipients_file.display();
    let Ok(text) = fs::read_to_string(recipients_file) else {
        let begun = !recipients_file.with_file_name("meta.toml").exists();
        return Some(if begun {
            format!(
                "key {name:?} has no {file} and no meta.toml, so nothing is sealed with it. If its \
                 making was interrupted, no file needs it: ai-env keys forget {name} --yes. If its \
                 folder was copied here in part, copy the rest"
            )
        } else {
            format!(
                "key {name:?} has no {file}, so nothing is sealed with it. Its files still open. \
                 Write that file again, one recipient a line: the last `# public key` of \
                 identity.txt and the recovery_recipient of meta.toml, both beside it"
            )
        });
    };
    let listed: Vec<Recipient> =
        recipient_lines(&text).filter_map(|l| decode_recipient(l).ok()).collect();
    let lost = |whose: &str, opener: &str, from: &str| {
        Some(format!(
            "{file} does not list the recipient of key {name:?}'s own {whose}, so {opener} would \
             open nothing sealed with it: nothing is, until that line is back (it is {from} beside \
             that file)"
        ))
    };
    if let Some(enclave) = enclave_recipient_in(&identity_at(recipients_file)) {
        // A classic one has two spellings: `age1tag1…` and `age1se1…`.
        let classic = |r: &Recipient| KeyKind::of(r) == KeyKind::Classic && r.p256_point().is_some();
        let own = |r: &Recipient| {
            *r == enclave
                || (classic(r) && classic(&enclave) && r.p256_point() == enclave.p256_point())
        };
        if !listed.iter().any(own) {
            return lost("Secure Enclave key", "Touch ID", "the last `# public key` in identity.txt");
        }
    }
    let recovery = meta_at(&recipients_file.with_file_name("meta.toml"))?.recovery_recipient?;
    let recovery = decode_recipient(recovery.trim()).ok()?;
    if listed.contains(&recovery) {
        return None;
    }
    lost("recovery identity", "that identity", "recovery_recipient in meta.toml")
}

fn meta_at(path: &Path) -> Option<KeyMeta> {
    toml::from_str(&fs::read_to_string(path).ok()?).ok()
}

/// A recipient as messages show it: a post-quantum one has about 2,000
/// characters, so only its two ends (`ai-env keys show` prints it whole).
#[must_use]
pub fn shown(recipient: &str) -> String {
    let n = recipient.chars().count();
    if n <= 100 {
        return recipient.to_string();
    }
    let start: String = recipient.chars().take(24).collect();
    let end: String = recipient.chars().skip(n - 8).collect();
    format!("{start}…{end}")
}

pub struct Keystore {
    root: PathBuf,
}

impl Keystore {
    pub fn resolve(explicit: Option<PathBuf>) -> Result<Self> {
        let root = match explicit {
            Some(d) => d,
            None => {
                let home = std::env::var_os("HOME")
                    .ok_or_else(|| CliError::Msg("HOME is not set".into()))?;
                PathBuf::from(home).join(".config").join("ai-env")
            }
        };
        Ok(Self { root })
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn key_dir(&self, name: &str) -> PathBuf {
        self.root.join("keys").join(name)
    }
    pub fn identity_path(&self, name: &str) -> PathBuf {
        self.key_dir(name).join("identity.txt")
    }
    pub fn recipients_path(&self, name: &str) -> PathBuf {
        self.key_dir(name).join("recipients.txt")
    }
    pub fn meta_path(&self, name: &str) -> PathBuf {
        self.key_dir(name).join("meta.toml")
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        for dir in [self.root.clone(), self.root.join("keys")] {
            fs::create_dir_all(&dir)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            }
        }
        Ok(())
    }

    pub fn key_exists(&self, name: &str) -> bool {
        self.identity_path(name).is_file()
    }

    /// All keys that have an identity file, sorted by name. A missing or
    /// unparsable meta.toml does NOT hide the key (that would make files look
    /// unopenable); it degrades to placeholder metadata that `doctor` flags.
    /// No prompts, no subprocesses — safe for `keys list`, `which`, `doctor`.
    pub fn keys(&self) -> Vec<(String, KeyMeta)> {
        let mut out: Vec<(String, KeyMeta)> = Vec::new();
        let Ok(entries) = fs::read_dir(self.root.join("keys")) else {
            return out;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !self.key_exists(&name) {
                continue;
            }
            let meta = self.load_meta(&name).unwrap_or_else(|| KeyMeta {
                created: "unknown".into(),
                access_control: "unknown (meta.toml missing or damaged)".into(),
                recovery_recipient: None,
                strongbox_entry: None,
                recovery_verified: None,
                replaced_recovery: None,
            });
            out.push((name, meta));
        }
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    pub fn load_meta(&self, name: &str) -> Option<KeyMeta> {
        meta_at(&self.meta_path(name))
    }

    pub fn save_meta(&self, name: &str, meta: &KeyMeta) -> Result<()> {
        let text = toml::to_string_pretty(meta)
            .map_err(|e| CliError::Msg(format!("cannot serialize meta: {e}")))?;
        write_atomic(&self.meta_path(name), text.as_bytes())
    }

    /// Public recipient lines from recipients.txt (comments stripped).
    pub fn recipients_of(&self, name: &str) -> Result<Vec<String>> {
        let path = self.recipients_path(name);
        let text = fs::read_to_string(&path).map_err(|_| {
            CliError::NoKey(lacks_own(&path).unwrap_or_else(|| {
                format!("key {name:?} has no recipients.txt — keystore is damaged")
            }))
        })?;
        Ok(recipient_lines(&text).map(str::to_owned).collect())
    }

    /// The key's tagged (enclave) recipient, classic or post-quantum: what the
    /// decrypt-side tag matcher works on. The one its identity file records,
    /// whatever became of recipients.txt, else the first one listed there.
    pub fn tag_recipient_of(&self, name: &str) -> Result<Option<Recipient>> {
        let identity = identity_at(&self.recipients_path(name));
        let recorded = enclave_recipient_in(&identity).filter(is_enclave);
        if recorded.is_some() {
            return Ok(recorded);
        }
        let lines = self.recipients_of(name)?;
        Ok(lines.iter().filter_map(|l| decode_recipient(l).ok()).find(is_enclave))
    }

    /// The key's own recovery recipient (`age1pq1…`, a classic key's `age1…`),
    /// if any: the one its meta names, not a server's or a teammate's that was
    /// added. Without a readable meta, the first of that form listed.
    pub fn recovery_recipient_of(&self, name: &str) -> Result<Option<String>> {
        if let Some(meta) = self.load_meta(name) {
            return Ok(meta.recovery_recipient);
        }
        let lines = self.recipients_of(name)?;
        Ok(lines
            .into_iter()
            .find(|l| matches!(decode_recipient(l), Ok(Recipient::Pq(_) | Recipient::X25519(_)))))
    }

    /// The key's kind, `None` when its files do not tell ([`kind_at`]).
    #[must_use]
    pub fn kind_of(&self, name: &str) -> Option<KeyKind> {
        kind_at(&self.recipients_path(name))
    }

    /// Refuses a key age seals nothing to ([`mixed_kinds`]).
    pub fn check_one_kind(&self, name: &str) -> Result<()> {
        mixed_kinds(&self.recipients_path(name)).map_or(Ok(()), |why| Err(CliError::Msg(why)))
    }

    /// Refuses a key nothing may be sealed with, before a paste or a Touch ID
    /// is spent on it: one of [`Self::check_one_kind`], and one whose own
    /// recipients are not both listed ([`lacks_own`]).
    pub fn check_own_recipients(&self, name: &str) -> Result<()> {
        self.check_one_kind(name)?;
        lacks_own(&self.recipients_path(name)).map_or(Ok(()), |why| Err(CliError::Msg(why)))
    }

    pub fn default_key(&self) -> Option<String> {
        fs::read_to_string(self.root.join("default"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    }

    pub fn set_default(&self, name: &str) -> Result<()> {
        write_atomic(&self.root.join("default"), name.as_bytes())
    }
}

/// Key names: lowercase alphanumerics and dashes, 1..=64 chars.
pub fn validate_key_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        && !name.starts_with('-');
    if !ok {
        bail!("invalid key name {name:?} (use lowercase letters, digits, dashes)");
    }
    Ok(())
}

/// The plugin identity file must contain exactly one SE identity and zero
/// software secrets (a software identity here would silently bypass Touch ID
/// — age sorts native identities first).
pub fn validate_identity_file(path: &Path) -> Result<String> {
    let text = fs::read_to_string(path)
        .map_err(|e| CliError::Msg(format!("cannot read {}: {e}", path.display())))?;
    let se_lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("AGE-PLUGIN-SE-1"))
        .collect();
    if se_lines.len() != 1 {
        bail!(
            "{} must contain exactly one AGE-PLUGIN-SE identity (found {})",
            path.display(),
            se_lines.len()
        );
    }
    // Classic (`AGE-SECRET-KEY-1…`) or post-quantum (`AGE-SECRET-KEY-PQ-1…`).
    if text.lines().any(|l| l.trim().starts_with("AGE-SECRET-KEY-")) {
        bail!(
            "{} contains a software AGE-SECRET-KEY — refusing: it would silently bypass \
             Touch ID (age tries native identities first)",
            path.display()
        );
    }
    Ok(se_lines[0].to_string())
}

/// Write a file atomically: exclusive temp file (0600 on unix) in the same
/// directory, fsync, rename over the target, fsync the directory.
/// (Carried verbatim from menv v1.)
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    write_atomic_as(path, data, 0o600)
}

/// [`write_atomic`] for a file that has the permissions `mode`.
pub fn write_atomic_as(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    // Refuse symlinked targets: rename() would replace the LINK, not the
    // target — for `encrypt .env` that silently leaves the plaintext intact
    // at wherever the link pointed while the link itself becomes ciphertext.
    if std::fs::symlink_metadata(path).map(|m| m.file_type().is_symlink()).unwrap_or(false) {
        bail!(
            "{} is a symlink — refusing to replace it (the real file it points to would \
             keep the old content); operate on the target directly",
            path.display()
        );
    }
    let dir = path.parent().ok_or_else(|| CliError::Msg("invalid path".into()))?;
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| CliError::Msg("invalid file name".into()))?;
    let tmp = dir.join(format!(".{name}.tmp"));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            CliError::Msg(format!(
                "{} exists — another ai-env process may be running (delete it if not)",
                tmp.display()
            ))
        } else {
            CliError::Msg(format!("cannot create {}: {e}", tmp.display()))
        }
    })?;
    let result = (|| -> Result<()> {
        file.write_all(data)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(mode))?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        if let Ok(d) = fs::File::open(dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Refuse to overwrite an existing file unless `force`.
/// (Carried verbatim from menv v1.)
pub fn check_clobber(path: &Path, force: bool) -> Result<()> {
    if !force && path.exists() {
        bail!("{} already exists (use --force to overwrite)", path.display());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::age_material::{
        hybrid_identity, keystore_identity, stand_in_hybrid, stand_in_identity, tag_recipient,
    };

    /// An identity.txt holds one enclave identity and no software one, which
    /// age would try first, without Touch ID: classic or post-quantum, before
    /// or after the enclave's, it is refused, and no message holds it.
    #[test]
    fn an_identity_file_holds_one_enclave_identity_and_no_software_one() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("identity.txt");
        let check = |text: &str| {
            fs::write(&path, text).unwrap();
            validate_identity_file(&path).map_err(|e| e.to_string())
        };
        let (key, point) = stand_in_hybrid();
        for text in [keystore_identity(&tag_recipient(&point)), hybrid_identity(&key, &point)] {
            let enclave = text.lines().last().unwrap();
            assert_eq!(check(&text).as_deref(), Ok(enclave));
            for (kind, software) in [("classic", stand_in_identity("AGE-SECRET-KEY-1")), ("post-quantum", stand_in_identity("AGE-SECRET-KEY-PQ-1"))] {
                for both in [format!("{text}{software}\n"), format!("  {software}\n{text}")] {
                    let why = check(&both).unwrap_err();
                    assert!(why.contains("contains a software AGE-SECRET-KEY — refusing"), "{kind}: {why}");
                    assert!(!why.contains(&software), "{kind}: the message holds the identity");
                }
            }
            let two = check(&format!("{text}{enclave}\n")).unwrap_err();
            assert!(two.contains("exactly one AGE-PLUGIN-SE identity (found 2)"), "{two}");
        }
        let none = check("# no identity\n").unwrap_err();
        assert!(none.contains("exactly one AGE-PLUGIN-SE identity (found 0)"), "{none}");
    }

    /// Key `k` in the keystore `root`: the identity file, recipients.txt of
    /// `lines` (`None`: none) and a meta with `recovery` (`None`: no meta).
    fn key(root: &Path, identity: &str, lines: Option<&[&str]>, recovery: Option<&str>) -> Keystore {
        let store = Keystore::resolve(Some(root.to_path_buf())).unwrap();
        let _ = fs::remove_dir_all(store.key_dir("k"));
        fs::create_dir_all(store.key_dir("k")).unwrap();
        fs::write(store.identity_path("k"), identity).unwrap();
        if let Some(lines) = lines {
            fs::write(store.recipients_path("k"), format!("# key k\n{}\n", lines.join("\n"))).unwrap();
        }
        if let Some(recovery) = recovery {
            let named = if recovery.is_empty() { String::new() } else { format!("recovery_recipient = \"{recovery}\"\n") };
            fs::write(store.meta_path("k"), format!("created = \"\"\naccess_control = \"none\"\n{named}")).unwrap();
        }
        store
    }

    /// Nothing is sealed with a key whose recipients.txt lost one of the key's
    /// own two: the message names which, and where it is recorded. Others may
    /// be listed beside them, and the enclave's in either classic spelling.
    #[test]
    fn a_key_whose_own_recipient_is_not_listed_is_refused() {
        use crate::age_material::{
            bech32, hybrid_recipient, pq_recipient, stand_in_point, tagpq_recipient, x25519_recipient,
        };
        let d = tempfile::tempdir().unwrap();
        let (hybrid, point) = stand_in_hybrid();
        let (tag, se, tagpq) = (tag_recipient(&point), bech32("age1se", &point), hybrid_recipient(&hybrid));
        let (x, pq, server) = (x25519_recipient(), pq_recipient(), pq_recipient());
        let (new, old) = (hybrid_identity(&hybrid, &point), keystore_identity(&tag));
        let mut other = hybrid.clone();
        other[0] ^= 1; // the same P-256 half: Touch ID opens nothing sealed to it
        let (other, elsewhere) = (hybrid_recipient(&other), tag_recipient(&stand_in_point()));
        let (enclave, recovery) = ("own Secure Enclave key, so Touch ID", "own recovery identity, so that identity");
        for (identity, lines, meta, lost) in [
            (&new, vec![&tagpq, &pq], Some(pq.as_str()), None),
            (&new, vec![&server, &tagpq, &pq], Some(&pq), None),
            (&new, vec![&tagpq], Some(""), None), // --no-recovery
            (&new, vec![&tagpq], None, None),     // its meta is lost: nothing tells
            (&old, vec![&tag, &x], Some(&x), None),
            (&old, vec![&se, &x], Some(&x), None),
            (&new, vec![&tagpq], Some(&pq), Some(recovery)),
            (&new, vec![&tagpq, &server], Some(&pq), Some(recovery)),
            (&new, vec![&pq], Some(&pq), Some(enclave)),
            (&new, vec![&other, &pq], Some(&pq), Some(enclave)),
            (&new, vec![&tagpq, &pq], Some(&tagpq_recipient()), Some(recovery)),
            (&old, vec![&elsewhere, &x], Some(&x), Some(enclave)),
            (&old, vec![&tag], Some(&x), Some(recovery)),
            (&old, vec![], Some(&x), Some(enclave)),
        ] {
            let lines: Vec<&str> = lines.into_iter().map(String::as_str).collect();
            let store = key(d.path(), identity, Some(&lines), meta);
            let said = store.check_own_recipients("k").map_err(|e| e.to_string());
            match lost {
                None => assert_eq!(said, Ok(()), "{} lines", lines.len()),
                Some(lost) => {
                    let why = said.expect_err(lost);
                    assert!(why.contains(lost) && why.contains("nothing is, until that line is back"), "{why}");
                    assert!(why.len() < 600, "no whole post-quantum recipient: {why}");
                }
            }
        }
        // Not a key's: a file of recipients somewhere else is taken as it is.
        let path = d.path().join("recipients.txt");
        fs::write(d.path().join("identity.txt"), &new).unwrap();
        fs::write(&path, format!("{server}\n")).unwrap();
        assert_eq!(lacks_own(&path), None);
    }

    /// A key without a recipients.txt seals nothing. One that was never
    /// finished may go; one that lost the file must not: its enclave key still
    /// opens its files, which ai-env finds by the identity file.
    #[test]
    fn a_key_without_recipients_is_named_with_its_remedy() {
        let d = tempfile::tempdir().unwrap();
        let (hybrid, point) = stand_in_hybrid();
        let recovery = crate::age_material::pq_recipient();
        for (meta, says, not) in [
            (None, "If its making was interrupted, no file needs it: ai-env keys forget k --yes. If its folder was copied here in part, copy the rest", "Write that file again"),
            (Some(recovery.as_str()), "Its files still open. Write that file again", "keys forget"),
        ] {
            let store = key(d.path(), &hybrid_identity(&hybrid, &point), None, meta);
            for said in [store.check_own_recipients("k").unwrap_err(), store.recipients_of("k").unwrap_err()] {
                let said = said.to_string();
                assert!(said.contains(says) && !said.contains(not), "{said}");
            }
            let found = store.tag_recipient_of("k").unwrap().and_then(|r| r.p256_point());
            assert_eq!(found, Some(point), "its files are found all the same");
        }
    }

    /// The recovery recipient is the one the key's meta names: a server's or a
    /// teammate's beside it is no way back for its owner.
    #[test]
    fn an_added_recipient_is_no_recovery_identity() {
        use crate::age_material::{hybrid_recipient, pq_recipient};
        let d = tempfile::tempdir().unwrap();
        let (hybrid, point) = stand_in_hybrid();
        let (own, server, tagpq) = (pq_recipient(), pq_recipient(), hybrid_recipient(&hybrid));
        for (lines, meta, want) in [
            (vec![&tagpq, &server], Some(""), None),
            (vec![&tagpq, &server, &own], Some(own.as_str()), Some(&own)),
            (vec![&tagpq, &own], None, Some(&own)), // nothing else tells
        ] {
            let lines: Vec<&str> = lines.into_iter().map(String::as_str).collect();
            let store = key(d.path(), &hybrid_identity(&hybrid, &point), Some(&lines), meta);
            assert_eq!(store.recovery_recipient_of("k").unwrap().as_ref(), want);
        }
    }
}
