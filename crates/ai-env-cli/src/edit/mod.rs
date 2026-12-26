//! `ai-env edit` — orchestration: harden → decrypt (one Touch ID prompt) →
//! parse layout-preserving → seal per value → run the form → streaming save.
mod cells;
mod form;
mod harden;
mod scratch;

use crate::age_cmd::AgeTool;
use crate::container;
use crate::errors::{CliError, Result};
use crate::select;
use crate::store::{write_atomic, Keystore};
use cells::Prekey;
use form::{Action, Document, FormState, Row};
use ratatui::crossterm::event::{self, Event};
use ratatui::crossterm::{execute, terminal};
use scratch::Scratch;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

pub struct EditOpts {
    pub file: PathBuf,
    pub key: Option<String>,
    pub identity: Option<PathBuf>,
    pub insecure_terminal: bool,
}

pub fn run_edit(store: &Keystore, age: &AgeTool, opts: &EditOpts) -> Result<()> {
    harden::preflight(opts.insecure_terminal)?;

    // Symlinked targets are refused up front (write_atomic would refuse at
    // save anyway — better before the Touch ID prompt than after a session).
    if std::fs::symlink_metadata(&opts.file)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
    {
        return Err(CliError::Msg(format!(
            "{} is a symlink — refusing (operate on the target directly)",
            opts.file.display()
        )));
    }

    // Load + decrypt (container pre-flight decides 4/6 before age spawns).
    let text = std::fs::read_to_string(&opts.file)
        .map_err(|e| CliError::Msg(format!("cannot read {}: {e}", opts.file.display())))?;
    if !container::has_marker(&text) {
        return Err(CliError::Corrupt(format!(
            "{} is not an ai-env encrypted file — encrypt it first (ai-env encrypt)",
            opts.file.display()
        )));
    }
    let cont = container::read(&text)?;

    // Which key re-encrypts on save? With -i (recovery identity) there may be
    // no local key: the session is then read-only.
    let save_key = match &opts.identity {
        Some(_) => select::resolve_for_decrypt(store, opts.key.as_deref(), &cont).ok(),
        None => Some(select::resolve_for_decrypt(store, opts.key.as_deref(), &cont)?),
    };
    let identity_path = match &opts.identity {
        Some(p) => p.clone(),
        None => store.identity_path(save_key.as_deref().expect("resolved above")),
    };
    // A key nothing may be sealed with could save nothing, and what an old
    // plugin's Mac saves it opens no more: said before the Touch ID.
    if let Some(key) = &save_key {
        store.check_own_recipients(key)?;
        if let Some(why) = age.plugin_se_too_old() {
            return Err(CliError::Msg(format!("{why} (nothing was changed)")));
        }
    }

    // ONE Touch ID prompt. The full plaintext exists only inside this
    // Zeroizing buffer, and only until per-value sealing below completes.
    let plaintext = age.decrypt_to_bytes(&identity_path, &cont.data)?;
    let prekey = Prekey::new()?;
    let doc = {
        let text = std::str::from_utf8(&plaintext)
            .map_err(|_| CliError::Msg("decrypted content is not UTF-8".into()))?;
        let raw = crate::dotenv::parse_lines(text)?;
        Document::seal_from(raw, &prekey)?
    };
    drop(plaintext); // zeroized

    let read_only = save_key.is_none();
    let mut state = FormState::new(
        doc,
        opts.file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        read_only,
    );
    if read_only {
        state.status =
            "recovery session: no local key for this file — viewing/editing only, save disabled"
                .into();
    } else {
        state.status = "sealed in memory: at most one value is ever plaintext".into();
    }
    let mut scratch = Scratch::new()?;

    // Terminal session with guaranteed cleanup (panic hook clears the
    // alternate screen BEFORE leaving it, so revealed cells never persist
    // in the primary buffer or restored sessions).
    let saved_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = restore_terminal(true);
        eprintln!("ai-env edit: internal error: {info}");
    }));
    terminal::enable_raw_mode()?;
    execute!(
        std::io::stdout(),
        terminal::EnterAlternateScreen,
        event::EnableBracketedPaste
    )?;
    let mut term = ratatui::Terminal::new(ratatui::backend::CrosstermBackend::new(
        std::io::stdout(),
    ))?;

    let mut notes = Vec::new();
    let result = event_loop(&mut term, &mut state, &mut scratch, &prekey, store, age, opts, save_key.as_deref(), &mut notes);

    // Teardown: wipe secrets first, then clear + restore the terminal.
    // (An uncommittable value is force-wiped — quitting was the user's call.)
    if let Ok(false) | Err(_) = state.conceal(&mut scratch, &prekey) {
        scratch.wipe();
    }
    drop(scratch);
    drop(state); // sealed cells
    drop(prekey);
    let _ = term.clear();
    let _ = restore_terminal(false);
    std::panic::set_hook(saved_hook);
    crate::age_cmd::tell(&notes); // what age said of the saves, now that its line is not drawn over
    result
}

fn restore_terminal(clear_first: bool) -> std::io::Result<()> {
    let mut out = std::io::stdout();
    if clear_first {
        // Best-effort ANSI clear of the alternate screen from the panic path.
        let _ = out.write_all(b"\x1b[2J\x1b[H");
    }
    let _ = execute!(out, event::DisableBracketedPaste);
    execute!(out, terminal::LeaveAlternateScreen)?;
    terminal::disable_raw_mode()
}

#[allow(clippy::too_many_arguments)]
fn event_loop(
    term: &mut ratatui::Terminal<ratatui::backend::CrosstermBackend<std::io::Stdout>>,
    state: &mut FormState,
    scratch: &mut Scratch,
    prekey: &Prekey,
    store: &Keystore,
    age: &AgeTool,
    opts: &EditOpts,
    save_key: Option<&str>,
    notes: &mut Vec<String>,
) -> Result<()> {
    loop {
        term.draw(|frame| form::draw(frame, state, scratch))?;
        if event::poll(Duration::from_millis(500))? {
            match event::read()? {
                Event::Key(key) => match state.handle_key(key, scratch, prekey)? {
                    Action::Continue => {}
                    Action::Quit => return Ok(()),
                    Action::Save => {
                        let key_name = save_key.expect("save blocked in read-only mode");
                        match save(state, scratch, prekey, store, age, opts, key_name) {
                            Ok(said) => {
                                notes.extend(said);
                                state.dirty = false;
                                state.status = format!("saved (re-encrypted with key {key_name:?})");
                            }
                            Err(e) => state.status = format!("SAVE FAILED: {e}"),
                        }
                    }
                },
                Event::Paste(text) => state.handle_paste(&text, scratch)?,
                Event::Resize(..) => {}
                _ => {}
            }
        }
        state.tick(scratch, prekey)?;
    }
}

/// Streaming save: unseal one cell at a time straight into age's stdin —
/// never a whole-file plaintext buffer — then wrap and atomically replace.
/// Returns what age said of the file, to print once the form is closed.
fn save(
    state: &mut FormState,
    scratch: &mut Scratch,
    prekey: &Prekey,
    store: &Keystore,
    age: &AgeTool,
    opts: &EditOpts,
    key_name: &str,
) -> Result<Vec<String>> {
    // microvm61b: `ai-env worker edit`'s check of the entries comes first (`hook`; none outside the bridge).
    hook::before_save(&state.doc.rows, scratch, prekey)?;
    let recipients = store.recipients_path(key_name);
    let rows = &state.doc.rows;
    let trailing = state.doc.trailing_newline;
    // The key's cap `encrypt` enforces applies here too (audit fix 7):
    // count every byte before it enters the pipe.
    let limit = container::max_plaintext(&store.recipients_of(key_name)?);
    let mut written = 0usize;
    let result = age.encrypt_streaming(&recipients, |sink| {
        let mut put = |sink: &mut dyn Write, bytes: &[u8]| -> Result<()> {
            written += bytes.len();
            if written > limit {
                return Err(CliError::Msg(format!(
                    "a file sealed to key {key_name:?} holds at most {limit} bytes — split it \
                     (nothing was written)"
                )));
            }
            sink.write_all(bytes)?;
            Ok(())
        };
        let last = rows.len().saturating_sub(1);
        for (i, row) in rows.iter().enumerate() {
            match row {
                Row::Comment { text, .. } | Row::Blank { text, .. } => {
                    put(sink, text.as_bytes())?
                }
                Row::Entry(entry) => {
                    put(sink, entry.before_eq.as_bytes())?;
                    put(sink, b"=")?;
                    scratch.load_with(|buf| entry.cell.open(prekey, &entry.name, buf))?;
                    let r = put(sink, scratch.as_bytes());
                    scratch.wipe();
                    r?;
                }
            }
            if row.crlf() {
                put(sink, b"\r")?;
            }
            if i != last || trailing {
                put(sink, b"\n")?;
            }
        }
        Ok(())
    });
    // The scratch must never survive a failed save with plaintext in it
    // (audit fix 4) — wipe before propagating any error.
    scratch.wipe();
    let (ciphertext, said) = result?;
    write_atomic(&opts.file, container::write_checked(&ciphertext)?.as_bytes())?;
    Ok(said)
}

// microvm61b: the check `ai-env worker edit` runs before each save (`hook::with_check`), the bridge's alone. Gated by
// module, as the crate gates: without the bridge (the VM's build, the classic one) `before_save` is a no-op the
// compiler removes, and the lines above keep their numbers, which the VM's `image/ai-env` holds for the two `expect`s
// (a line added above them changes that binary, and with it the image a deploy makes).
#[cfg(feature = "bridge")]
pub mod hook;
#[cfg(not(feature = "bridge"))]
mod hook {
    use super::{Prekey, Row, Scratch};

    /// Without the bridge no session has a check: every save that parses is kept.
    #[inline(always)]
    pub(super) fn before_save(
        _rows: &[Row],
        _scratch: &mut Scratch,
        _prekey: &Prekey,
    ) -> crate::errors::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::age_material::{
        hybrid_identity, hybrid_recipient, keystore_identity, pq_recipient, stand_in_hybrid,
        tag_recipient, x25519_recipient,
    };
    use base64::Engine as _;
    use std::os::unix::fs::PermissionsExt as _;

    /// A save holds the file to what its key's recipients leave of docker's
    /// line, 45,870 bytes for a post-quantum pair and 46 KiB for a classic one:
    /// that much is streamed to age whole, a byte more is refused with the
    /// file as it was. What age said of it comes back, for after the form.
    #[test]
    fn a_save_holds_the_file_to_its_keys_limit() {
        let d = tempfile::tempdir().unwrap();
        let store = Keystore::resolve(Some(d.path().join("keystore"))).unwrap();
        // An age that seals by copying.
        let path = d.path().join("age");
        std::fs::write(&path, "#!/bin/sh\necho 'age: warning: a note' >&2\nexec cat\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let age = AgeTool::for_tests(path.clone(), path, (1, 4, 0));
        let prekey = Prekey::new().unwrap();
        let mut scratch = Scratch::new().unwrap();

        let (key, point) = stand_in_hybrid();
        let tag = tag_recipient(&point);
        for (name, identity, recipients, limit) in [
            ("hybrid", hybrid_identity(&key, &point), [hybrid_recipient(&key), pq_recipient()], 45_870),
            ("classic", keystore_identity(&tag), [tag, x25519_recipient()], container::MAX_PLAINTEXT),
        ] {
            std::fs::create_dir_all(store.key_dir(name)).unwrap();
            std::fs::write(store.identity_path(name), identity).unwrap();
            std::fs::write(store.recipients_path(name), recipients.join("\n")).unwrap();
            let file = d.path().join(format!("{name}.env"));
            let opts = EditOpts { file, key: None, identity: None, insecure_terminal: false };
            let mut save_text = |text: &str| {
                let doc = Document::seal_from(crate::dotenv::parse_lines(text).unwrap(), &prekey).unwrap();
                let mut state = FormState::new(doc, name.into(), false);
                save(&mut state, &mut scratch, &prekey, &store, &age, &opts, name)
            };
            let text = format!("A=1\n#{}\n", "x".repeat(limit - 6));
            assert_eq!(text.len(), limit);
            assert_eq!(save_text(&text).unwrap(), ["age: warning: a note"], "{name}");
            let saved = std::fs::read_to_string(&opts.file).unwrap();
            let data = saved.lines().find_map(|l| l.strip_prefix("AI_ENV_DATA=")).unwrap();
            let sealed = base64::engine::general_purpose::STANDARD.decode(data).unwrap();
            assert!(sealed == text.as_bytes(), "{name}: age got the whole file");

            let refused = save_text(&format!("{text}\n")).unwrap_err().to_string();
            let want = format!("a file sealed to key {name:?} holds at most {limit} bytes — split it (nothing was written)");
            assert_eq!(refused, want);
            assert!(std::fs::read_to_string(&opts.file).unwrap() == saved, "{name}: the file as it was");
        }
    }
}
