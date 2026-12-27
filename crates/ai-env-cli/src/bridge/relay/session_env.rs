//! `ai-env session env UUID`: credentials for Docker work from a terminal into the `.env` of a remote chat's project.
//!
//! Their lines come on stdin (`pbpaste | ai-env session env UUID`), so that no value is in an argument or the shell's
//! history. They are the lines a `.env` holds, read by its rule. One that is something else refuses them all, by its number:
//! its text may be a secret under a mistyped name.
use super::cli::{note, say};
use super::token::{chat_target, ChatVm};
use super::vm_env::credential::{check, holds_nothing, stands_for, valid_variable, Unfit, CREDENTIALS_MAX, VALUE_MAX};
use super::vm_env::{Place, PutCredential, SetRequest};
use crate::bridge::config::Paths;
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::redact::Secret;
use crate::wire::time::unix_now;
use ai_env_worker::agent_env;
use std::io::{IsTerminal as _, Read as _};
use zeroize::Zeroizing;

const WHAT: &str = "session env";
/// The most of stdin that is read: twice what the most credentials may take.
const INPUT_MAX: usize = 2 * CREDENTIALS_MAX * (VALUE_MAX + 128);

/// Everything that can be refused here is refused before the Touch ID for the runtime key. stdout holds the names.
pub fn cmd_env(store: &Keystore, sid: &str) -> Result<()> {
    if std::io::stdin().is_terminal() {
        return Err(CliError::Usage(format!("{WHAT}: the lines come on stdin, such as from the clipboard: pbpaste | ai-env session env {sid}")));
    }
    let mut input = Zeroizing::new(Vec::with_capacity(INPUT_MAX + 1));
    std::io::stdin().lock().take(INPUT_MAX as u64 + 1).read_to_end(&mut input).map_err(|e| CliError::Msg(format!("{WHAT}: stdin: {e}")))?;
    let credentials = lines(&input).map_err(|why| CliError::Usage(format!("{WHAT}: {why}; nothing was stored")))?;
    drop(input);
    let target = chat_target(&Paths::resolve()?, sid, unix_now(), true, WHAT, "put the lines into the .env of its project", "open the chat first")?;
    let names = ChatVm::open(store, &target)?.set(&SetRequest { credentials: &credentials, ..SetRequest::default() })?;
    for name in &names {
        say(name);
    }
    note(&format!("in the .env of the project in the VM of session {}", target.session));
    Ok(())
}

/// The credentials whose lines `input` holds, each variable once with its last value; else why not. Blank lines are skipped.
fn lines(input: &[u8]) -> std::result::Result<Vec<PutCredential>, String> {
    if input.len() > INPUT_MAX {
        return Err(format!("more than {INPUT_MAX} bytes on stdin"));
    }
    let text = std::str::from_utf8(input).map_err(|_| "stdin is no UTF-8 text".to_string())?;
    let mut out: Vec<PutCredential> = Vec::new();
    for (n, line) in (1..).zip(text.lines()).filter(|(_, line)| !line.trim().is_empty()) {
        let (name, value) = credential(line).map_err(|why| format!("line {n}: {why}"))?;
        out.retain(|c| c.name != name);
        out.push(PutCredential { name, value, place: Place::Named });
    }
    match out.len() {
        0 => Err("no line on stdin".to_string()),
        n if n > CREDENTIALS_MAX => Err(format!("{n} credentials: {}", Unfit::Many)),
        _ => Ok(out),
    }
}

/// The variable and the value of a credential's line, by the rule of the file (`ai_env_relay_client::credentials`).
fn credential(line: &str) -> std::result::Result<(String, Secret<String>), String> {
    let line = line.trim();
    let line = line.strip_prefix("export ").map_or(line, str::trim_start);
    let (name, value) = line.split_once('=').map(|(name, value)| (name.trim_end(), value.trim())).unwrap_or((line, ""));
    if name.starts_with(agent_env::PREFIX) {
        return Err("an agent token goes into a chat's .env as it is minted: ai-env relay token mint SCOPE --agent LABEL --ttl 8h --chat UUID".to_string());
    }
    if !valid_variable(name) {
        return Err("no credential: its variable is none of AI_DOCKER_REGISTRY_NAME, AI_DOCKER_GIT_NAME, AI_DOCKER_SECRET_NAME".to_string());
    }
    let quote = value.chars().next().filter(|c| matches!(c, '"' | '\''));
    let bare = match quote {
        Some(q) => value[1..].strip_suffix(q).ok_or_else(|| Unfit::Open.to_string())?,
        None => value,
    };
    if holds_nothing(bare, quote.is_some()) || stands_for(name, bare, true) {
        return Err("it holds no value".to_string());
    }
    check(bare).map_err(|why| why.to_string())?;
    Ok((name.to_string(), Secret::new(bare.to_string())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bridge::relay::vm_env::pasted::Taken;
    use crate::temp_values::{github_token, random_word, random_words};

    /// The lines of a clipboard, each variable once with its last value.
    #[test]
    fn the_lines_on_stdin_are_read_as_the_file_is() {
        let (token, [a, b]) = (github_token(), random_words());
        let input = format!("\nAI_DOCKER_GIT_A=\"example/old {a}\"\r\n  export AI_DOCKER_REGISTRY_B = 'ghcr.io someone {token}'  \n\nAI_DOCKER_SECRET_C={a}\"{b}\nAI_DOCKER_GIT_A=\"example/repo {token}\"");
        let read = lines(input.as_bytes()).unwrap();
        assert!(read.iter().all(|c| c.place == Place::Named));
        let of = |c: &PutCredential| (c.name.clone(), c.value.expose().clone());
        let want = [("AI_DOCKER_REGISTRY_B", format!("ghcr.io someone {token}")), ("AI_DOCKER_SECRET_C", format!("{a}\"{b}")), ("AI_DOCKER_GIT_A", format!("example/repo {token}"))];
        assert_eq!(read.iter().map(of).collect::<Vec<_>>(), want.map(|(name, value)| (name.to_string(), value)));
    }

    /// A line that stands alone gives one value, pasted into a chat, read from stdin or read in the VM. What cannot be told
    /// apart in a message, as a second quoted text behind the first, is the one thing a chat stores nothing of.
    #[test]
    fn a_line_alone_has_the_same_value_everywhere() {
        let [a, b] = random_words();
        let json = format!(r#"{{"username": "", "word": "{a}"}}"#);
        let values = [a.clone(), format!("{a}\"{b}"), format!("{a}\\\"{b}"), format!("\"{a}\""), format!("{a}'s {b}"), format!("$ {a}"), format!("{a} # {b}"), json.clone(), json.replace('"', "\\\"")];
        for value in &values {
            for (before, quote) in [("", "\""), ("", "'"), ("export ", "\""), ("  export ", "'"), ("", "")] {
                let line = format!("{before}AI_DOCKER_SECRET_A={quote}{value}{quote}");
                let want = if quote.is_empty() && value.starts_with('"') { a.clone() } else { value.clone() };
                let one = |found: Vec<PutCredential>| found.into_iter().map(|c| (c.name, c.value.expose().clone())).collect::<Vec<_>>();
                let message = serde_json::json!({"type": "user", "message": {"role": "user", "content": format!("add\n{line}\nand \"go\" on")}}).to_string();
                let want = vec![("AI_DOCKER_SECRET_A".to_string(), want)];
                assert_eq!(one(Taken::from_line(message.as_bytes()).expect("a credential").puts.credentials), want, "pasted: {line}");
                assert_eq!(one(lines(line.as_bytes()).unwrap()), want, "on stdin: {line}");
                assert_eq!(ai_env_relay_client::credentials::read(&line), want, "in the VM: {line}");
            }
        }
        let two = format!("AI_DOCKER_SECRET_A=\"{a}\" or \"{}\"", random_word());
        let message = serde_json::json!({"type": "user", "message": {"role": "user", "content": two}}).to_string();
        assert!(Taken::from_line(message.as_bytes()).expect("a credential").puts.is_empty());
    }

    /// One line that is none refuses them all: by its number, never by its text.
    #[test]
    fn a_line_that_is_no_credential_refuses_them_all() {
        let [good, bad] = random_words();
        for (line, why) in [
            (format!("AI_DOCKER_GITHUB_A={bad}"), "no credential"),
            (format!("AI_DOCKER_GIT_{}", bad.to_ascii_uppercase()), "it holds no value"),
            (format!("# {bad}"), "no credential"),
            (bad.clone(), "no credential"),
            (format!("AI_ENV_JWT_{}={bad}", bad.to_ascii_uppercase()), "ai-env relay token mint SCOPE --agent LABEL --ttl 8h --chat UUID"),
            ("AI_DOCKER_GIT_A=\"\"".to_string(), "it holds no value"),
            ("AI_DOCKER_GIT_A=<repo token>".to_string(), "it holds no value"),
            ("AI_DOCKER_SECRET_A=$TOKEN".to_string(), "it holds no value"),
            ("AI_DOCKER_SECRET_A=  # the npm token".to_string(), "it holds no value"),
            ("AI_DOCKER_SECRET_A=\"***\"".to_string(), "it holds no value"),
            (format!("AI_DOCKER_GIT_A=\"{bad}"), "no closing quote"),
            (format!("AI_DOCKER_GIT_A=\"{bad}' # {bad}"), "no closing quote"),
            (format!("AI_DOCKER_GIT_A=\"{bad}\t{bad}\""), "control character"),
            (format!("AI_DOCKER_GIT_A={}", bad.repeat(VALUE_MAX)), "longer than 4096 bytes"),
        ] {
            let told = lines(format!("AI_DOCKER_GIT_B=\"{good}\"\n\n{line}\n").as_bytes()).expect_err("refused");
            assert!(told.starts_with("line 3: ") && told.contains(why), "{told}");
            assert!([&good, &bad, &bad.to_ascii_uppercase()].iter().all(|v| !told.contains(v.as_str())), "{told}");
        }
        let many: String = (0..=CREDENTIALS_MAX).map(|i| format!("AI_DOCKER_SECRET_N{i}={good}\n")).collect();
        for (input, why) in [(Vec::new(), "no line on stdin"), (b" \n\t\n".to_vec(), "no line on stdin"), (many.into_bytes(), "33 credentials"), (b"AI_DOCKER_SECRET_A=\xff".to_vec(), "UTF-8"), (vec![b'\n'; INPUT_MAX + 1], "more than")] {
            let told = lines(&input).expect_err("refused");
            assert!(told.contains(why), "{told}");
        }
    }
}
