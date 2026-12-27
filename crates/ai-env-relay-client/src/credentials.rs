//! The lines of a project's `.env` that hold credentials for Docker work: `AI_DOCKER_REGISTRY_NAME="host user token"`,
//! `AI_DOCKER_GIT_NAME="repo token"` and `AI_DOCKER_SECRET_NAME="value"`. The owner or the agent puts them there and
//! ai-docker's client reads them by name; nothing here looks into a value. A line is read as a token's line is
//! (`ai_env_worker::agent_env`): an optional `export`, spaces around, one pair of quotes.
use ai_env_worker::agent_env::valid_name;

/// What a line's variable starts with; a name as a token line's follows ([`valid_name`]).
pub const PREFIXES: [&str; 3] = ["AI_DOCKER_REGISTRY_", "AI_DOCKER_GIT_", "AI_DOCKER_SECRET_"];
/// The most credential lines read out of one file.
pub const CREDENTIALS_MAX: usize = 32;
/// The longest value, in bytes.
pub const VALUE_MAX: usize = 4_096;

/// Whether `variable` names a credential line.
#[must_use]
pub fn valid_variable(variable: &str) -> bool {
    PREFIXES.iter().any(|p| variable.strip_prefix(p).is_some_and(valid_name))
}

/// Whether `value` can be a credential line's: not blank, one line for every reader of the file, no control character.
#[must_use]
pub fn valid_value(value: &str) -> bool {
    !value.trim().is_empty() && value.len() <= VALUE_MAX && !value.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}'))
}

/// The variable of a credential line, and its value.
fn credential_in(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    let line = line.strip_prefix("export ").map_or(line, str::trim_start);
    let (variable, value) = line.split_once('=')?;
    let (variable, value) = (variable.trim_end(), value.trim());
    let bare = ['"', '\''].iter().find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q)).unwrap_or(value);
    valid_variable(variable).then_some((variable, bare))
}

/// The credentials in the text of a `.env`, variable and value, in the file's order, at most [`CREDENTIALS_MAX`]. Of a
/// variable written twice the last line counts, as in a shell. A line whose value is none ([`valid_value`]) is left out.
#[must_use]
pub fn read(text: &str) -> Vec<(String, String)> {
    let mut found: Vec<(String, String)> = Vec::new();
    for (variable, value) in text.lines().filter_map(credential_in) {
        found.retain(|(v, _)| v != variable);
        if valid_value(value) {
            found.push((variable.to_string(), value.to_string()));
        }
    }
    found.truncate(CREDENTIALS_MAX);
    found
}

/// The line [`read`] reads back, without its end. In quotes, since a value may hold spaces, and in those that a shell takes
/// as they are when it would read something else out of the value.
#[must_use]
pub fn line(variable: &str, value: &str) -> String {
    let quote = if value.contains(['"', '$', '`', '\\']) && !value.contains('\'') { '\'' } else { '"' };
    format!("{variable}={quote}{value}{quote}")
}

/// `text` with `value` on the line of `variable`: its first line is replaced where it stands, its later ones go, and a new
/// one comes at the end. Every other line keeps its bytes.
#[must_use]
pub fn upsert(text: &str, variable: &str, value: &str) -> String {
    let new = line(variable, value) + "\n";
    let mut out = String::with_capacity(text.len() + new.len() + 1);
    let mut written = false;
    for raw in text.split_inclusive('\n') {
        if credential_in(raw).is_none_or(|(v, _)| v != variable) {
            out.push_str(raw);
        } else if !std::mem::replace(&mut written, true) {
            out.push_str(&new);
        }
    }
    if !written {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&new);
    }
    out
}

#[cfg(test)]
pub(crate) mod testing {
    /// A value of `words` words no other call gives, none of them like anybody's token.
    pub(crate) fn value(words: usize) -> String {
        use std::hash::{BuildHasher as _, Hasher as _};
        let word = || format!("w{:016x}", std::collections::hash_map::RandomState::new().build_hasher().finish());
        (0..words).map(|_| word()).collect::<Vec<_>>().join(" ")
    }
}

#[cfg(test)]
mod tests {
    use super::testing::value;
    use super::*;
    use ai_env_worker::agent_env::NAME_MAX;

    #[test]
    fn a_credential_line_has_one_of_three_prefixes_and_a_name() {
        for good in ["AI_DOCKER_REGISTRY_GHCR", "AI_DOCKER_GIT_1", "AI_DOCKER_SECRET_NPM_TOKEN", &format!("{}{}", PREFIXES[2], "A".repeat(NAME_MAX))] {
            assert!(valid_variable(good), "{good}");
        }
        for bad in ["", "AI_DOCKER_GIT_", "AI_DOCKER_GIT_main", "AI_DOCKER_GITHUB_TOKEN", "AI_DOCKER_OTHER_A", "XAI_DOCKER_GIT_A", "AI_ENV_JWT_A", &format!("{}{}", PREFIXES[1], "A".repeat(NAME_MAX + 1))] {
            assert!(!valid_variable(bad), "{bad}");
        }
    }

    /// The lines of a file as ai-docker's client reads them, and no other one.
    #[test]
    fn the_credential_lines_of_a_file_are_read() {
        let (a, b, c) = (value(3), value(2), value(1));
        let text = format!(
            "# notes\nOTHER={c}\nAI_DOCKER_REGISTRY_ONE=\"{a}\"\r\n  export AI_DOCKER_GIT_TWO = '{b}'  \nAI_DOCKER_SECRET_BARE={b}\n#AI_DOCKER_GIT_OFF={b}\nAI_DOCKER_GIT_low={b}\nAI_DOCKER_GIT_EMPTY=\"\"\nAI_DOCKER_SECRET_TAB=\"a\tb\"\nAI_DOCKER_GIT_NOTHING\n"
        );
        let want = |list: &[(&str, &String)]| list.iter().map(|(n, v)| ((*n).to_string(), (*v).clone())).collect::<Vec<_>>();
        assert_eq!(read(&text), want(&[("AI_DOCKER_REGISTRY_ONE", &a), ("AI_DOCKER_GIT_TWO", &b), ("AI_DOCKER_SECRET_BARE", &b)]));
        let twice = |last: &str| format!("AI_DOCKER_GIT_A=\"{a}\"\nAI_DOCKER_GIT_A={last}\n");
        assert_eq!((read(&twice(&b)), read(&twice(""))), (want(&[("AI_DOCKER_GIT_A", &b)]), Vec::new()), "the last line counts, empty or not");
        assert_eq!(read(&(0..=CREDENTIALS_MAX).map(|i| line(&format!("AI_DOCKER_GIT_{i}"), &b) + "\n").collect::<String>()).len(), CREDENTIALS_MAX);
        let long = "x".repeat(VALUE_MAX);
        assert!(valid_value(&long) && !valid_value(&(long + "x")) && !valid_value(" ") && !valid_value("a\u{2028}b") && !valid_value("a\nb"));
    }

    /// Whatever a value holds, its line gives the same value back; a shell expands nothing in it, but for a value with both a
    /// single quote and one of its own characters.
    #[test]
    fn a_line_gives_its_value_back() {
        let plain = value(2);
        assert_eq!(line("AI_DOCKER_GIT_A", &plain), format!("AI_DOCKER_GIT_A=\"{plain}\""));
        for odd in ["a\"b", "\"", "\"a\"", "'", "it's", "a'b\"c", "$HOME `x` \\n", "\\", " two  spaces ", "a=b", "\u{e9}\u{1f600}", "#x", "a # b"] {
            let text = line("AI_DOCKER_SECRET_A", odd);
            assert_eq!(read(&text), [("AI_DOCKER_SECRET_A".to_string(), odd.to_string())], "{text}");
        }
        assert_eq!(line("AI_DOCKER_SECRET_A", "$HOME"), "AI_DOCKER_SECRET_A='$HOME'");
    }

    #[test]
    fn a_credential_line_is_set_and_the_rest_keeps_its_bytes() {
        let (a, b) = (value(2), value(2));
        assert_eq!(upsert("", "AI_DOCKER_GIT_A", &a), format!("AI_DOCKER_GIT_A=\"{a}\"\n"));
        let old = format!("X = 1\r\nexport AI_DOCKER_GIT_A='old'\n\n# end\nAI_DOCKER_GIT_A=older\nAI_DOCKER_GIT_AB={b}");
        let new = upsert(&old, "AI_DOCKER_GIT_A", &a);
        assert_eq!(new, format!("X = 1\r\nAI_DOCKER_GIT_A=\"{a}\"\n\n# end\nAI_DOCKER_GIT_AB={b}"));
        assert_eq!(upsert(&new, "AI_DOCKER_GIT_A", &a), new);
        assert_eq!(upsert("X=1", "AI_DOCKER_GIT_A", &a), format!("X=1\nAI_DOCKER_GIT_A=\"{a}\"\n"));
    }
}
