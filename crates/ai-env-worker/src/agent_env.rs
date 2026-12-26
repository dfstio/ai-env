//! The lines of a project's `.env` that hold agent tokens: `AI_ENV_JWT_NAME=TOKEN`. The owner adds them, or
//! `ai-env relay token mint --chat` does; the tool in the chat's VM reads them at each call and picks one.
//!
//! Nothing here verifies: whoever holds a token may look into it, and the relay and the worker each check it.

use crate::agent_jwt::{peek, AgentClaims, TOKEN_MAX};

/// What a line's variable starts with.
pub const PREFIX: &str = "AI_ENV_JWT_";
/// The longest name after [`PREFIX`].
pub const NAME_MAX: usize = 64;
/// The most tokens read out of one file.
pub const TOKENS_MAX: usize = 32;
/// The most tokens one `ListSources` takes: as many of the longest as fit the relay's cap of a request. Whoever holds
/// more asks more than once.
pub const LIST_TOKENS_MAX: usize = 10;
/// The largest `.env` that is read, in bytes.
pub const FILE_MAX: usize = 1 << 20;

/// One line's token.
#[derive(Clone, PartialEq, Eq)]
pub struct AgentLine {
    /// The variable's name without [`PREFIX`].
    pub name: String,
    /// The token.
    pub token: String,
    /// Its claims, unverified.
    pub claims: AgentClaims,
}

/// Without the token.
impl std::fmt::Debug for AgentLine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AgentLine").field("name", &self.name).field("jti", &self.claims.jti).finish_non_exhaustive()
    }
}

/// `[A-Z0-9_]{1,64}`.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    (1..=NAME_MAX).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// The name for a scope's label: `app-logs` is `APP_LOGS`. Two labels may give one name; whoever mints several at once
/// refuses that.
#[must_use]
pub fn name_of(label: &str) -> String {
    label.chars().take(NAME_MAX).map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '_' }).collect()
}

/// The variable and the value of a line, as dotenv files write them: an optional `export`, spaces around, and one pair of
/// quotes around the value.
fn assignment(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    let line = line.strip_prefix("export ").map_or(line, str::trim_start);
    let (key, value) = line.split_once('=')?;
    let value = value.trim();
    let bare = ['"', '\''].iter().find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q)).unwrap_or(value);
    Some((key.trim_end(), bare))
}

/// The name of a token line, whatever its value is.
fn name_in(line: &str) -> Option<&str> {
    assignment(line)?.0.strip_prefix(PREFIX).filter(|name| valid_name(name))
}

/// The tokens in the text of a `.env`, in the file's order, at most [`TOKENS_MAX`]. Of a name written twice the last line
/// counts, as in a shell. A line whose value is no token's shape is left out.
#[must_use]
pub fn read(text: &str) -> Vec<AgentLine> {
    let mut found: Vec<AgentLine> = Vec::new();
    for line in text.lines() {
        let Some(name) = name_in(line) else { continue };
        found.retain(|l| l.name != name);
        let token = assignment(line).map_or("", |(_, value)| value);
        let Some(claims) = (token.len() <= TOKEN_MAX).then(|| peek(token).ok()).flatten() else { continue };
        found.push(AgentLine { name: name.to_string(), token: token.to_string(), claims });
    }
    found.truncate(TOKENS_MAX);
    found
}

/// The names of token lines whose value [`read`] left out: for a text that says a line is damaged.
#[must_use]
pub fn unreadable(text: &str) -> Vec<String> {
    let good = read(text);
    let mut names: Vec<String> = Vec::new();
    for name in text.lines().filter_map(name_in) {
        if !good.iter().any(|l| l.name == name) && !names.iter().any(|n| n == name) {
            names.push(name.to_string());
        }
    }
    names
}

/// The line [`read`] reads back, without its end.
#[must_use]
pub fn line(name: &str, token: &str) -> String {
    format!("{PREFIX}{name}={token}")
}

/// `text` with `tokens` (names and tokens) set: the first line of a name is replaced where it stands, its later ones go,
/// and a new name comes at the end. Every other line keeps its bytes.
#[must_use]
pub fn upsert(text: &str, tokens: &[(String, String)]) -> String {
    let mut written = vec![false; tokens.len()];
    let mut out = String::with_capacity(text.len() + tokens.iter().map(|(n, t)| PREFIX.len() + n.len() + t.len() + 2).sum::<usize>());
    for raw in text.split_inclusive('\n') {
        let Some(at) = name_in(raw).and_then(|name| tokens.iter().position(|(n, _)| n == name)) else {
            out.push_str(raw);
            continue;
        };
        if !std::mem::replace(&mut written[at], true) {
            out.push_str(&line(&tokens[at].0, &tokens[at].1));
            out.push('\n');
        }
    }
    for ((name, token), _) in tokens.iter().zip(&written).filter(|(_, done)| !**done) {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&line(name, token));
        out.push('\n');
    }
    out
}

/// `text` without the lines whose token ended by `now`. Every other line keeps its bytes.
#[must_use]
pub fn without_ended(text: &str, now: u64) -> String {
    let ended = |raw: &&str| name_in(raw).and_then(|_| assignment(raw)).and_then(|(_, token)| peek(token).ok()).is_some_and(|c| c.exp <= now);
    text.split_inclusive('\n').filter(|raw| !ended(raw)).collect()
}

/// What a holder of several tokens may send for a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pick<'a> {
    /// The unexpired token that names the source and op, the one that ends last.
    Token(&'a AgentLine),
    /// Only ended tokens name them; the one that ended last.
    Expired(&'a AgentLine),
    /// None names them.
    None,
}

/// Which of `lines` to send for `source` and `op` at `now` (unix seconds).
#[must_use]
pub fn pick<'a>(lines: &'a [AgentLine], source: &str, op: &str, now: u64) -> Pick<'a> {
    match lines.iter().filter(|l| l.claims.scope.names(source, op)).max_by_key(|l| l.claims.exp) {
        Some(l) if l.claims.exp > now => Pick::Token(l),
        Some(l) => Pick::Expired(l),
        None => Pick::None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent_jwt::{assemble, signing_input};
    use crate::test_keys::test_mldsa_key;
    use ai_env_source::scope::{LogsEntry, Scope};

    const NOW: u64 = 1_800_000_000;

    /// A token for `source`'s op `read` that ends `ttl` after `iat`.
    fn token(source: &str, iat: u64, ttl: u64) -> String {
        let entry = LogsEntry { source: source.into(), ops: vec!["read".into()], units: None, lookback_s: None, lines: None };
        let claims = AgentClaims {
            iss: "mac".into(),
            sub: "research".into(),
            aud: "relay-test".into(),
            iat,
            exp: iat + ttl,
            ttl,
            jti: "0199a1b2-0000-7000-8000-000000000001".into(),
            scope: Scope { logs: vec![entry], ..Scope::default() },
        };
        let key = test_mldsa_key(1);
        let input = signing_input(&key.public_key().kid(), &claims).expect("an input");
        assemble(&input, &key.sign(input.as_bytes()).expect("signs"))
    }

    /// Only token lines go, and only ended ones; what is no token's shape stays for its owner to see.
    #[test]
    fn ended_lines_go_and_no_other() {
        let (good, ended) = (token("a", NOW, 3_600), token("b", NOW - 3_600, 3_600));
        let text = format!("A=1\r\n{PREFIX}OLD={ended}\n{PREFIX}CUT=eyJ\n  export {PREFIX}OLD2='{ended}'\r\n{PREFIX}GOOD={good}\nOLD={ended}");
        assert_eq!(without_ended(&text, NOW), format!("A=1\r\n{PREFIX}CUT=eyJ\n{PREFIX}GOOD={good}\nOLD={ended}"));
        assert_eq!(without_ended(&text, NOW - 1), text);
    }

    #[test]
    fn a_label_gives_a_name() {
        assert_eq!((name_of("app-logs").as_str(), name_of("a.b_c9").as_str(), name_of("").as_str()), ("APP_LOGS", "A_B_C9", ""));
        assert!(valid_name("APP_LOGS") && valid_name(&"A".repeat(NAME_MAX)) && valid_name(&name_of(&"x-".repeat(64))));
        for bad in ["", "app", "A-B", "A B", "\u{c4}", &"A".repeat(NAME_MAX + 1)] {
            assert!(!valid_name(bad), "{bad}");
        }
    }

    #[test]
    fn the_token_lines_of_a_file_are_read_as_a_shell_reads_them() {
        let (a, b, c) = (token("a", NOW, 3_600), token("b", NOW, 3_600), token("c", NOW, 3_600));
        let text = format!(
            "# notes\nOTHER=1\n{PREFIX}ONE={a}\r\n  export {PREFIX}TWO = \"{b}\"  \n{PREFIX}THREE='{c}'\n#{PREFIX}FOUR={a}\n{PREFIX}low={a}\n{PREFIX}={a}\nX{PREFIX}FIVE={a}\n{PREFIX}SIX=eyJ\n{PREFIX}SEVEN\n"
        );
        let got = read(&text);
        assert_eq!(got.iter().map(|l| (l.name.as_str(), &l.token)).collect::<Vec<_>>(), [("ONE", &a), ("TWO", &b), ("THREE", &c)]);
        assert_eq!(got[1].claims.scope.logs[0].source, "b");
        assert_eq!(unreadable(&text), ["SIX"]);
        assert!(!format!("{got:?}").contains(&a[..40]), "Debug holds no token");

        // The last line of a name counts, damaged or not.
        let twice = format!("{}\n{}\n", line("ONE", &a), line("ONE", &b));
        assert_eq!(read(&twice).iter().map(|l| &l.token).collect::<Vec<_>>(), [&b]);
        let damaged = format!("{}\n{}\n", line("ONE", &a), line("ONE", &b[1..]));
        assert_eq!((read(&damaged).len(), unreadable(&damaged)), (0, vec!["ONE".to_string()]));

        let many = (0..=TOKENS_MAX).map(|i| line(&format!("N{i}"), &a) + "\n").collect::<String>();
        assert_eq!(read(&many).len(), TOKENS_MAX);
    }

    #[test]
    fn a_token_line_is_set_and_the_rest_keeps_its_bytes() {
        let (a, b) = (token("a", NOW, 3_600), token("b", NOW, 3_600));
        let set = |text: &str, names: &[(&str, &String)]| upsert(text, &names.iter().map(|(n, t)| ((*n).to_string(), (*t).clone())).collect::<Vec<_>>());
        assert_eq!(set("", &[("ONE", &a)]), format!("{PREFIX}ONE={a}\n"));
        assert_eq!(set("X=1", &[("ONE", &a), ("TWO", &b)]), format!("X=1\n{PREFIX}ONE={a}\n{PREFIX}TWO={b}\n"));
        let old = format!("X = 1\r\nexport {PREFIX}ONE='old'\n\n# end\n{PREFIX}ONE=older\n{PREFIX}TWO={b}");
        assert_eq!(set(&old, &[("ONE", &a)]), format!("X = 1\r\n{PREFIX}ONE={a}\n\n# end\n{PREFIX}TWO={b}"));
        assert_eq!(set(&old, &[]), old);
        let again = set(&old, &[("ONE", &a)]);
        assert_eq!(set(&again, &[("ONE", &a)]), again);
    }

    #[test]
    fn the_token_that_ends_last_is_picked_for_a_call() {
        let text = [("SHORT", token("a", NOW, 3_600)), ("LONG", token("a", NOW, 28_800)), ("GONE", token("b", NOW - 7_200, 3_600))]
            .map(|(n, t)| line(n, &t))
            .join("\n");
        let lines = read(&text);
        let ask = |source: &str, op: &str, now: u64| match pick(&lines, source, op, now) {
            Pick::Token(l) => format!("token {}", l.name),
            Pick::Expired(l) => format!("expired {}", l.name),
            Pick::None => "none".to_string(),
        };
        assert_eq!(ask("a", "read", NOW), "token LONG");
        assert_eq!(ask("a", "read", NOW + 28_800), "expired LONG");
        assert_eq!(ask("b", "read", NOW), "expired GONE");
        assert_eq!((ask("a", "write", NOW), ask("c", "read", NOW)), ("none".to_string(), "none".to_string()));
    }
}
