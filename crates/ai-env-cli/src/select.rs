//! Key resolution.
//!
//! Decrypt side: parse the container's age header and TAG-MATCH against every
//! keystore key's public recipient — automatic, offline, prompt-free (the
//! whole point of `p256tag`). Encrypt side: explicit flag, then the existing
//! container's tag, then `.ai-env.toml`, then the keystore default.
use crate::config;
use crate::container::Container;
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use ai_env_age::{match_recipients, parse, Header, MatchResult, Recipient, StanzaKind};
use std::path::Path;

/// Which key opens this container? Exit 4 (`NoKey`) when none — decided here,
/// with no prompt and no age process.
pub fn resolve_for_decrypt(
    store: &Keystore,
    explicit: Option<&str>,
    container: &Container,
) -> Result<String> {
    if let Some(name) = explicit {
        if !store.key_exists(name) {
            return Err(CliError::NoKey(format!(
                "key {name:?} does not exist (ai-env keys list)"
            )));
        }
        return Ok(name.to_string());
    }
    let header = parse(&container.data)?;
    let keys = store.keys();
    let mut recipients: Vec<Recipient> = Vec::new();
    let mut names: Vec<&str> = Vec::new();
    // A damaged key stops no other key's file from opening.
    let mut unread: Vec<String> = Vec::new();
    for (name, _) in &keys {
        match store.tag_recipient_of(name) {
            Ok(Some(recipient)) => {
                recipients.push(recipient);
                names.push(name);
            }
            Ok(None) => {}
            Err(e) => unread.push(format!(" ({e}: whether it opens this file is not known)")),
        }
    }
    match match_recipients(&header, &recipients) {
        MatchResult::One(i) => Ok(names[i].to_string()),
        MatchResult::None => {
            Err(CliError::NoKey(no_key_advice(&header) + &unread.concat()))
        }
        MatchResult::Ambiguous(indices) => {
            let list: Vec<&str> = indices.iter().map(|&i| names[i]).collect();
            Err(CliError::Msg(format!(
                "multiple keys match this file ({}) — pass -k to choose",
                list.join(", ")
            )))
        }
    }
}

/// Every key of the keystore whose enclave key opens this container, by its
/// tags alone: no prompt and no age process.
pub fn keys_of_file(store: &Keystore, container: &Container) -> Result<Vec<String>> {
    let header = parse(&container.data)?;
    let (names, recipients): (Vec<String>, Vec<Recipient>) = store
        .keys()
        .into_iter()
        .filter_map(|(name, _)| Some((store.tag_recipient_of(&name).ok()??, name)))
        .map(|(recipient, name)| (name, recipient))
        .unzip();
    let matched = match match_recipients(&header, &recipients) {
        MatchResult::One(i) => vec![i],
        MatchResult::None => vec![],
        MatchResult::Ambiguous(indices) => indices,
    };
    Ok(matched.into_iter().map(|i| names[i].clone()).collect())
}

/// Exit 4's advice for a header no key matched. A file with an enclave stanza,
/// classic or post-quantum, gets the recovery advice, and so does one whose
/// stanzas are all untagged (`X25519`, `mlkem768x25519`, `scrypt`). Otherwise
/// the stanza types no key can match are named, as a restore would not help:
/// age's SSH ones (the file opens with `-i` and that SSH private key) and
/// unknown ones (a newer age or age-plugin-se may write them for a key that is
/// here, and a re-encrypt with that same age would write them again).
fn no_key_advice(header: &Header) -> String {
    // The distinct type names of the stanzas `pick` takes, in header order.
    let named = |pick: fn(StanzaKind) -> bool| {
        let mut types: Vec<&str> = Vec::new();
        for s in header.stanzas.iter().filter(|s| pick(s.kind)) {
            if !types.contains(&s.type_name.as_str()) {
                types.push(&s.type_name);
            }
        }
        types.join(", ")
    };
    let enclave = header.stanzas.iter().any(|s| {
        matches!(
            s.kind,
            StanzaKind::P256Tag
                | StanzaKind::P256TagV2
                | StanzaKind::PivP256
                | StanzaKind::MlKem768P256Tag
                | StanzaKind::MlKem768P256TagV2
        )
    });
    let ssh = named(|k| matches!(k, StanzaKind::SshEd25519 | StanzaKind::SshRsa));
    let unknown = named(|k| k == StanzaKind::Other);
    if enclave || (ssh.is_empty() && unknown.is_empty()) {
        return "no key in your keystore can open this file — if you have the recovery \
                identity it was sealed with (Strongbox; for a file from before a \
                --new-recovery or a rotation of the key that is the OLD one), run: ai-env keys \
                restore NAME --rekey . (re-encrypts the files to the key, creating it only if \
                missing), or decrypt directly: \
                ai-env decrypt -i IDENTITY_FILE (or the stock recovery one-liner in the \
                file header)"
            .into();
    }
    let mut why = Vec::new();
    if !ssh.is_empty() {
        why.push(format!(
            "it is sealed to an SSH key ({ssh}), so it opens with -i and that SSH private key"
        ));
    }
    if !unknown.is_empty() {
        why.push(format!(
            "this ai-env does not know its stanza types ({unknown}), which a newer age or \
             age-plugin-se may write (ai-env doctor compares the installed ones with the \
             releases ai-env was checked against) — if one of your keys opens it, pass -k NAME"
        ));
    }
    format!(
        "no key in your keystore can open this file: {} — or decrypt directly with the \
         identity that opens it: ai-env decrypt -i IDENTITY_FILE",
        why.join("; ")
    )
}

/// Which key should encrypt this (new or re-encrypted) file?
pub fn resolve_for_encrypt(
    store: &Keystore,
    explicit: Option<&str>,
    file: &Path,
    existing: Option<&Container>,
) -> Result<String> {
    if let Some(name) = explicit {
        if !store.key_exists(name) {
            return Err(CliError::NoKey(format!(
                "key {name:?} does not exist (ai-env keys list, or: ai-env keygen {name})"
            )));
        }
        return Ok(name.to_string());
    }
    if let Some(container) = existing {
        // Re-encrypt: keep the key the file is already addressed to.
        if let Ok(name) = resolve_for_decrypt(store, None, container) {
            return Ok(name);
        }
    }
    if let Some(name) = config::key_for_file(file)? {
        if !store.key_exists(&name) {
            return Err(CliError::NoKey(format!(
                ".ai-env.toml names key {name:?}, which does not exist (ai-env keygen {name})"
            )));
        }
        return Ok(name);
    }
    if let Some(name) = store.default_key() {
        if store.key_exists(&name) {
            return Ok(name);
        }
    }
    Err(CliError::NoKey(
        "no key selected — pass -k NAME, add a .ai-env.toml rule, or set a default \
         (ai-env keys default NAME). Create one with: ai-env keygen NAME"
            .into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::no_key_advice;

    /// A header-only age file of `stanzas` (each `-> TYPE ARGS` line and its
    /// body), parsed.
    fn header(stanzas: &str) -> ai_env_age::Header {
        let text = format!("{}\n{stanzas}--- {}\n", ai_env_age::MAGIC_LINE, "A".repeat(43));
        ai_env_age::parse(text.as_bytes()).unwrap()
    }

    /// Exit 4 gives the recovery advice for a file with an enclave stanza,
    /// classic or post-quantum, or with only untagged known ones, and otherwise
    /// names the stanza types no key can match, unknown ones with the `-k NAME`
    /// way round.
    #[test]
    fn exit_4_advice_names_the_stanza_types_no_key_can_match() {
        let restore = "ai-env keys restore NAME --rekey .";
        for stanzas in [
            "-> p256tagv2 AAAAAA AAAA\n\n",
            "-> X25519 AAAA\n\n",
            "-> scrypt AAAA 18\n\n",
            "-> p256tag AAAAAA AAAA\n\n-> future AAAA\n\n",
            "-> piv-p256 AAAAAA AAAA\n\n-> mlkem768x25519 AAAA\n\n",
            "-> mlkem768x25519 AAAA\n\n-> mlkem768p256tagv2 AAAAAA AAAA\n\n",
            "-> mlkem768p256tag AAAAAA AAAA\n\n-> future AAAA\n\n",
            "-> mlkem768x25519 AAAA\n\n",
        ] {
            let advice = no_key_advice(&header(stanzas));
            assert!(advice.starts_with("no key in your keystore can open this file"), "{advice}");
            assert!(advice.contains(restore) && !advice.contains("post-quantum"), "{stanzas:?}: {advice}");
        }
        let newer = no_key_advice(&header("-> X25519 AAAA\n\n-> p256tagv3 AAAAAA AAAA\n\n"));
        assert!(newer.contains("stanza types (p256tagv3)") && newer.contains("pass -k NAME"), "{newer}");
        let pq = no_key_advice(&header("-> mlkem768x25519 AAAA\n\n-> future AAAA\n\n"));
        assert!(pq.contains("stanza types (future)") && !pq.contains("mlkem768x25519"), "{pq}");
        for advice in [&newer, &pq] {
            assert!(!advice.contains(restore) && advice.ends_with("ai-env decrypt -i IDENTITY_FILE"), "{advice}");
        }
    }

    /// C1: age's own SSH stanzas are no unknown types. Exit 4 says the file
    /// is sealed to an SSH key and opens with `-i` and that SSH private key,
    /// never that a newer age may write it or `-k NAME`. A classic enclave
    /// stanza beside one still gets the restore advice, and an unknown type
    /// beside one its own.
    #[test]
    fn exit_4_advice_for_ssh_stanzas_names_the_ssh_key() {
        let ssh = no_key_advice(&header("-> X25519 AAAA\n\n-> ssh-ed25519 AAAAAA AAAA\n\n-> ssh-ed25519 AAAAAA AAAA\n\n"));
        assert_eq!(
            ssh,
            "no key in your keystore can open this file: it is sealed to an SSH key (ssh-ed25519), \
             so it opens with -i and that SSH private key — or decrypt directly with the identity \
             that opens it: ai-env decrypt -i IDENTITY_FILE"
        );
        let rsa = no_key_advice(&header("-> ssh-rsa AAAAAA\n\n"));
        assert!(rsa.contains("sealed to an SSH key (ssh-rsa)") && !rsa.contains("-k NAME") && !rsa.contains("newer age"), "{rsa}");
        let restore = no_key_advice(&header("-> p256tagv2 AAAAAA AAAA\n\n-> ssh-rsa AAAAAA\n\n"));
        assert!(restore.contains("ai-env keys restore NAME --rekey .") && !restore.contains("SSH"), "{restore}");
        let both = no_key_advice(&header("-> ssh-rsa AAAAAA\n\n-> future AAAA\n\n"));
        assert!(both.contains("SSH key (ssh-rsa)") && both.contains("stanza types (future)") && both.contains("pass -k NAME"), "{both}");
    }
}
