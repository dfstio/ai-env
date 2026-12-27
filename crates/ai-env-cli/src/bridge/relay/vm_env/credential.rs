//! Credentials for Docker work, as lines of a project's `.env`: `AI_DOCKER_REGISTRY_NAME="host user token"`,
//! `AI_DOCKER_GIT_NAME="repo token"`, `AI_DOCKER_SECRET_NAME="value"`. Which variable and which value are one
//! (`ai_env_relay_client::credentials` has the same rules in the VM), and where such assignments stand in a text.
//!
//! A credential has no shape of its own, so its assignment alone says what it is and where it ends. The two mistakes there
//! are, a part of a value left in a message and the owner's words taken with one, are weighed so: a value whose end is not
//! plain goes to the line's end and is not stored.
use super::{valid_name, Secret};
/// What a credential's variable starts with; a name as a token line's follows.
pub(crate) use crate::wire::redact::DOCKER_CREDENTIALS as PREFIXES;

/// What each of [`PREFIXES`] starts with.
pub(super) const COMMON: &str = "AI_DOCKER_";
/// The most of them in one file.
pub(crate) const CREDENTIALS_MAX: usize = 32;
/// The longest value, in bytes.
pub(crate) const VALUE_MAX: usize = 4_096;
/// The message's punctuation right behind a word.
const CLOSERS: &[char] = &['.', ',', ';', ':', '!', '?', ')', ']', '}', '>', '"', '\'', '`', '*', '|'];
/// What ends a line of a message.
const LINE_ENDS: &[char] = &['\n', '\r', '\u{2028}', '\u{2029}'];

/// Why a value is not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unfit {
    /// The quote that opens it is not closed.
    Open,
    /// More than one quote could be the one that closes it, or none is plainly; or without quotes it may be more or less than
    /// the value ([`unclear`]).
    Unclear,
    /// It holds a line end or another control character.
    Control,
    /// It is longer than [`VALUE_MAX`].
    Long,
    /// The message holds more of them than a file may.
    Many,
}

impl std::fmt::Display for Unfit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Unfit::Open => f.write_str("its value has no closing quote"),
            Unfit::Unclear => f.write_str("it is not plain where its value ends"),
            Unfit::Control => f.write_str("its value holds a line end or another control character"),
            Unfit::Long => write!(f, "its value is longer than {VALUE_MAX} bytes"),
            Unfit::Many => write!(f, "a .env holds at most {CREDENTIALS_MAX}"),
        }
    }
}

/// Whether `variable` names a credential.
pub(crate) fn valid_variable(variable: &str) -> bool {
    PREFIXES.iter().any(|p| variable.strip_prefix(p).is_some_and(valid_name))
}

/// Whether `value`, which is not blank, can stand on a line of the file.
pub(crate) fn check(value: &str) -> Result<(), Unfit> {
    if value.chars().any(|c| c.is_control() || LINE_ENDS.contains(&c)) {
        return Err(Unfit::Control);
    }
    if value.len() > VALUE_MAX { Err(Unfit::Long) } else { Ok(()) }
}

/// Whether `value` is none: blank, or without quotes a comment alone, as in `NAME=  # the npm token`.
pub(crate) fn holds_nothing(value: &str, quoted: bool) -> bool {
    value.trim().is_empty() || !quoted && value.starts_with("# ")
}

/// An assignment in a text: its bytes, `export` and quotes included, its variable, and its value when it can be stored.
pub(super) struct Found {
    pub(super) from: usize,
    pub(super) to: usize,
    pub(super) name: String,
    pub(super) value: Result<Secret<String>, Unfit>,
}

/// The credentials assigned in `text`, in its order. A blank value is none ([`holds_nothing`]), and neither is one that only
/// stands for a value ([`stands_for`]).
pub(super) fn find_in(text: &str) -> Vec<Found> {
    let heads = heads(text);
    let ends = heads.iter().skip(1).map(|h| h.from - h.wrap.map_or(0, char::len_utf8)).chain([text.len()]);
    heads.iter().zip(ends).filter_map(|(head, limit)| value_of(text, head, limit)).collect()
}

/// An assignment up to its value.
struct Head {
    /// Where it starts, with the `export` before it.
    from: usize,
    name: String,
    /// Where the value starts, blanks skipped.
    value: usize,
    /// The quote or backtick right before the whole assignment.
    wrap: Option<char>,
}

/// A blank within a line.
fn blank(c: char) -> bool {
    c.is_whitespace() && !LINE_ENDS.contains(&c)
}

/// A character of a variable's name.
fn of_name(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'
}

/// Whether `text` ends with a line end or a tab as a program's text writes one: a backslash and a letter.
fn ends_written(text: &str) -> bool {
    ["\\n", "\\r", "\\t"].iter().any(|end| text.ends_with(end))
}

fn heads(text: &str) -> Vec<Head> {
    let blanks = |s: &str| s.len() - s.trim_start_matches(blank).len();
    let head = |at: usize| {
        let (before, rest) = (&text[..at], &text[at..]);
        // `MY_AI_DOCKER_…` is another variable, `$AI_DOCKER_…` and `${AI_DOCKER_…` read one. `\n` and docker's `-e` may stand
        // right before a name.
        let other = before.ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$')) || before.ends_with("${");
        if other && !ends_written(before) && !before.ends_with("-e") {
            return None;
        }
        let name = &rest[..rest.find(|c| !of_name(c)).unwrap_or(rest.len())];
        let equals = name.len() + blanks(&rest[name.len()..]);
        let value = rest[equals..].strip_prefix('=').filter(|_| valid_variable(name))?;
        let from = before.strip_suffix("export ").map_or(at, str::len);
        let wrap = text[..from].chars().next_back().filter(|c| matches!(c, '"' | '\'' | '`'));
        Some(Head { from, name: name.to_string(), value: at + equals + 1 + blanks(value), wrap })
    };
    text.match_indices(COMMON).filter_map(|(at, _)| head(at)).collect()
}

/// The credential `head` starts; `limit`: where the next one's assignment does, or the text ends.
fn value_of(text: &str, head: &Head, limit: usize) -> Option<Found> {
    let limit = limit.max(head.value);
    let line_end = |from: usize| text[from..limit].find(LINE_ENDS).map_or(limit, |n| from + n);
    let line = line_end(head.value);
    let quote = text[head.value..line].chars().next().filter(|c| matches!(c, '"' | '\''));
    let from = head.value + usize::from(quote.is_some());
    // A key may start on a later line than its `NAME=`, or than the quote that opens it there.
    let start = limit - text[from..limit].trim_start().len();
    let below = start > line && text[start..limit].starts_with(BEGIN);
    let (from, line) = if below { (start, line_end(start)) } else { (from, line) };
    // The quote behind the `=` of `"NAME="` closes the one before it.
    if !below && quote.is_some_and(|q| head.wrap == Some(q) && ended(&text[from..limit], q)) {
        return None;
    }
    let end = match (quote, head.wrap) {
        (Some(q), wrap) => {
            // As in `NAME="…"`: the value's quote and the whole assignment's close side by side. Before that, the end of a key
            // or of a JSON text is plain, whatever quotes it holds.
            let both = || wrap.and_then(|w| text[from..line].find(&format!("{q}{w}")).filter(|n| !goes_on(&text[from + n + 2..line], w)));
            let before = text[..head.from].trim_end_matches(blank);
            let alone = before.is_empty() || before.ends_with(LINE_ENDS);
            let plain = behind_block(&text[from..limit], q).or_else(both);
            plain.map_or_else(|| closing(&head.name, &text[from..limit], q, line - from, alone), |n| Ok(Some(n)))
        }
        (None, Some(w)) => {
            let before = &text[..head.from];
            wrapping(&text[from..limit], w, line - from, before.len() - before.trim_end_matches(w).len())
        }
        (None, None) => Ok(None),
    };
    // To the end of its line, or of the last one of a key or a JSON text.
    let rest = || from + text[from..line_end(from + block_end(&text[from..limit]).unwrap_or(0))].trim_end().len();
    let (to, behind, unfit) = match end {
        Ok(Some(n)) => (from + n, usize::from(quote.is_some()), None),
        Ok(None) => (rest(), 0, None),
        Err((why, far)) => (rest().max(from + far), 0, Some(why)),
    };
    let value = &text[from..to];
    // `NAME == x` and `NAME=="x"` compare, unless a token is there.
    let compared = value.strip_prefix('=').filter(|_| quote.is_none()).map(|v| v.trim_start_matches('='));
    if compared.is_some_and(|v| v.starts_with([' ', '\t', '"', '\'']) && !like_a_token(first_word(v.trim_start()))) {
        return None;
    }
    let judged = if quote.is_some() { value } else { first_line(compared.unwrap_or(value)) };
    // A comment may hold an old token.
    if holds_nothing(judged, quote.is_some()) && !like_a_token(judged) || stands_for(&head.name, judged, quote.is_some()) {
        return None;
    }
    let fit = match unfit {
        Some(why) => Err(why),
        None if below => Err(Unfit::Control),
        None if quote.is_none() && unclear(&text[..head.from], value) => Err(Unfit::Unclear),
        None => check(value),
    };
    Some(Found { from: head.from, to: to + behind, name: head.name.clone(), value: fit.map(|()| Secret::new(value.to_string())) })
}

/// What a `value` without quotes is judged by: what stands before the first line end written in it as `\n`. Is that nothing,
/// another variable, a quote or no more follows; else it is a password that starts so.
fn first_line(value: &str) -> &str {
    let ends = |(at, rest): &(usize, &str)| *at > 0 || rest.is_empty() || rest.starts_with(['"', '\'', '`', '\\']) || variable_set(rest).is_some();
    written_ends(value).find(ends).map_or(value, |(at, _)| &value[..at])
}

/// Whether `value`, which stands without quotes behind `before` and its name, may be more or less than the credential's: a
/// comparison (`NAME==x`), a comment, a line end written as `\n` right before the name, at the value's end or before the next
/// variable, or a first word that only stands for something: nothing in the VM puts the real one there.
fn unclear(before: &str, value: &str) -> bool {
    let next = |(_, rest): (usize, &str)| assigns(rest);
    let written = ends_written(before) || ends_written(value) || written_ends(value).any(next);
    let stands_in = words(value, false).first().is_some_and(|(_, stand_in)| *stand_in);
    value.starts_with('=') || holds_nothing(value, false) || written || stands_in
}

/// Where the value of `name` ends that `text` starts with, inside an open `quote`: the quote that plainly closes it, or why
/// there is none and how far the value may go at least. `line`: where its first line ends; `alone`: nothing stands before the
/// assignment on it.
///
/// The value may hold such quotes itself, and the message behind it too. The end is plain
/// - at the first quote, when nothing stands before it, or what only stands for a value and no token in the words
///   behind it that the credential still lacks;
/// - behind as many words as a registry's or a repository's credential has, since no token holds a blank;
/// - at the first quote, when no other one of its line can close a value;
/// - at the line's last quote, when it is the only one that can, or when the line holds nothing but the assignment: so the
///   `.env` itself is read ([`crate::bridge::relay::session_env`] too), unless the first one can close a value as well.
fn closing(name: &str, text: &str, quote: char, line: usize, alone: bool) -> Result<Option<usize>, (Unfit, usize)> {
    let quotes: Vec<usize> = text.match_indices(quote).map(|(at, _)| at).collect();
    // Whether this one can close a value: the last one of its word, with no letter or digit right behind it.
    let closes = |n: &usize| {
        let behind = &text[quotes[*n] + 1..quotes.get(n + 1).copied().unwrap_or(text.len())];
        !glued(behind) && (n + 1 == quotes.len() || behind.contains(char::is_whitespace))
    };
    let on_line = quotes.partition_point(|at| *at < line);
    let here: Vec<usize> = (0..on_line).filter(closes).collect();
    let first = quotes.first().map(|at| &text[..*at]).filter(|_| closes(&0));
    if let Some(first) = first.filter(|first| first.trim().is_empty() || stands_for(name, first, true)) {
        let behind = text[first.len()..].split(LINE_ENDS).next().unwrap_or_default().trim_end();
        // Its next words may each stand in quotes of their own.
        let lacks = token_place(name).map_or(0, |place| (place + 1).saturating_sub(first.split_whitespace().count()));
        let token = !first.trim().is_empty() && behind[1..].split_whitespace().take(lacks).any(like_a_token);
        return if token { Err((Unfit::Unclear, first.len() + behind.len())) } else { Ok(Some(first.len())) };
    }
    if let Some(place) = token_place(name) {
        let whole = |n: &&usize| text[..quotes[**n]].split_whitespace().take(place + 2).count() == place + 1;
        if let Some(n) = here.iter().find(whole) {
            return Ok(Some(quotes[*n]));
        }
    }
    if first.is_some() {
        return if here.len() < 2 { Ok(Some(quotes[0])) } else { Err((Unfit::Unclear, 0)) };
    }
    // Quotes in the value. When one is still open at the line's end, the value may go on to a later quote with only pairs
    // before it.
    let later = (on_line..quotes.len()).rev().filter(|n| on_line.is_multiple_of(2) && n.is_multiple_of(2)).find(closes);
    if let Some(n) = later {
        return Err((Unfit::Unclear, quotes[n] + 1));
    }
    match here.last() {
        Some(n) if n + 1 == on_line && (here.len() == 1 || alone && text[quotes[*n] + 1..line].trim().is_empty()) => Ok(Some(quotes[*n])),
        _ => Err((if on_line == 0 { Unfit::Open } else { Unfit::Unclear }, 0)),
    }
}

/// As [`closing`], of a value without quotes whose whole assignment stands in a `quote`, as a command's argument does: the
/// first one that no backslash escapes closes both, on a later line too. `None` when the value ends with its `line`: no such
/// quote comes, or lines of other variables stand before it. The value may hold one itself ([`goes_on`]). `run`: how many of
/// them stand before the assignment; as many close it, as the end of a fence does.
fn wrapping(text: &str, quote: char, line: usize, run: usize) -> Result<Option<usize>, (Unfit, usize)> {
    if let Some(at) = behind_block(text, quote) {
        return Ok(Some(at));
    }
    let Some(at) = text.match_indices(quote).map(|(at, _)| at).find(|at| !text[..*at].ends_with('\\')) else { return Ok(None) };
    if at > line {
        let next = text[line..at].split(LINE_ENDS).map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'));
        return if next.is_none_or(assigns) { Ok(None) } else { Err((Unfit::Control, at)) };
    }
    let behind = &text[at + 1..line];
    let past = behind.trim_start_matches(quote);
    let behind = if behind.len() - past.len() + 1 == run { past } else { behind };
    if goes_on(behind, quote) { Err((Unfit::Unclear, 0)) } else { Ok(Some(at)) }
}

/// Whether the word right `behind` a `quote` goes on, or on to another one: so the first may be a part of a value. In a list
/// it is none ([`listed`]).
fn goes_on(behind: &str, quote: char) -> bool {
    let word = first_word(behind);
    glued(word) || word.contains(quote) && !listed(word, quote)
}

/// Whether nothing goes on `behind` a `quote`: a blank, the message's punctuation alone, the end or a list's next text follows.
fn ended(behind: &str, quote: char) -> bool {
    let word = first_word(behind);
    word.trim_start_matches(CLOSERS).is_empty() || listed(word, quote)
}

/// Whether `word`, right behind a `quote`, is a list's way to its next text, or out of the list: `"NAME=…","NEXT=…"],"key":`.
fn listed(word: &str, quote: char) -> bool {
    word.trim_start_matches([']', '}', ')']).starts_with(&format!(",{quote}"))
}

fn first_word(text: &str) -> &str {
    text.split(char::is_whitespace).next().unwrap_or_default()
}

/// Whether `line` sets a variable, as one of a `.env` does. In small letters it may be a line of the value: of a file with
/// credentials, or of base64 text, which ends with a `=` too.
fn assigns(line: &str) -> bool {
    variable_set(line).is_some_and(|(name, _)| name.chars().all(of_name))
}

/// The name, in letters of any size, and the value of the variable that `text` sets.
fn variable_set(text: &str) -> Option<(&str, &str)> {
    let text = text.strip_prefix("export ").unwrap_or(text);
    let name = text.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').filter(|name| *name > 0)?;
    Some((&text[..name], text[name..].strip_prefix('=')?))
}

/// Each line end that a program's text writes in `text` as `\n` or `\r`: where it stands, and what follows it.
fn written_ends(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.match_indices('\\').filter_map(|(at, _)| Some((at, text[at + 1..].strip_prefix(['n', 'r'])?)))
}

/// Where the `quote` stands that comes right behind the key or the JSON text `text` starts with, blanks aside.
fn behind_block(text: &str, quote: char) -> Option<usize> {
    let end = block_end(text)?;
    let at = text.len() - text[end..].trim_start().len();
    text[at..].starts_with(quote).then_some(at)
}

/// Whether a word goes on in what stands `behind` a quote.
fn glued(behind: &str) -> bool {
    behind.starts_with(|c: char| c.is_alphanumeric() || c == '_')
}

/// How a key starts.
const BEGIN: &str = "-----BEGIN ";

/// The end of what `text` starts with, when that is a key (from `-----BEGIN …` to `-----END …-----`) or a JSON text, which have
/// an end of their own and may take many lines. The end of `text` when it holds a part of one only.
fn block_end(text: &str) -> Option<usize> {
    const END: &str = "-----END ";
    if text.starts_with(BEGIN) {
        let mut end = 0;
        // Another one may follow at once: a key behind its parameters or its certificate.
        while text[end..].trim_start().starts_with(BEGIN) {
            let label = text[end..].find(END).map(|at| end + at + END.len());
            let Some(close) = label.and_then(|label| Some(label + text[label..].find("-----")? + "-----".len())) else { return Some(text.len()) };
            end = close;
        }
        return Some(end);
    }
    let mut json = text.starts_with(['{', '[']).then(|| serde_json::Deserializer::from_str(text).into_iter::<serde::de::IgnoredAny>())?;
    match json.next()? {
        Ok(_) => Some(json.byte_offset()),
        Err(e) if e.is_eof() => Some(text.len()),
        // No JSON (a comma too many, a comment), but one of many lines all the same: to where its brackets are balanced. When
        // they never are, one that is alone on the first line still opens such a text, to the line that starts with its end.
        Err(_) => balanced(text).or_else(|| {
            let close = if text.starts_with('{') { "\n}" } else { "\n]" };
            text[1..].trim_start_matches(blank).starts_with(LINE_ENDS).then(|| text.find(close).map_or(text.len(), |at| at + close.len()))
        }),
    }
}

/// Where the brackets that the first line of `text` leaves open are closed on a later one. A bracket in a quoted text, which
/// ends with its line at the latest, is none. Behind the first brackets a quote, a comment or the line's end shows such a text:
/// a password may start with a bracket too.
fn balanced(text: &str) -> Option<usize> {
    let inner = text.trim_start_matches(|c| matches!(c, '{' | '[') || blank(c));
    if !inner.starts_with(['"', '\'', '#', '/']) && !inner.starts_with(LINE_ENDS) {
        return None;
    }
    let (mut open, mut start) = (0_i32, 0);
    for line in text.split_inclusive(LINE_ENDS) {
        let mut quote = None;
        for (at, c) in line.char_indices() {
            match (c, quote) {
                ('"' | '\'', _) if line[..at].ends_with('\\') => {}
                ('"' | '\'', None) => quote = Some(c),
                (_, Some(q)) if c == q => quote = None,
                ('{' | '[', None) => open += 1,
                ('}' | ']', None) => open -= 1,
                _ => {}
            }
            if start > 0 && open == 0 {
                return Some(start + at + 1);
            }
        }
        if open <= 0 {
            return None;
        }
        start += line.len();
    }
    None
}

/// Which word of the credential `name` is its token, counted from 0. The value of a secret has no such words.
fn token_place(name: &str) -> Option<usize> {
    let [registry, git, _] = PREFIXES;
    if name.starts_with(registry) { Some(2) } else { name.starts_with(git).then_some(1) }
}

/// Whether `value` only stands for the credential `name`: `<…>`, `…`, `...`, `$NAME`, `${NAME}` or `$(…)`, where its token
/// belongs or for all of it, and nothing beside it is like a token.
///
/// Behind a value without quotes the message may go on, so there the first word decides too. But a registry's password may be
/// any word: a `$HOST` or `<host>` stands for the host alone with two words behind it and no more, or with a digit or a
/// password's symbol in the second of them, which is no command's `--option`. A repository's token is a GitHub one, which its characters show.
pub(crate) fn stands_for(name: &str, value: &str, quoted: bool) -> bool {
    let words = words(value, quoted);
    let place = match token_place(name) {
        None if quoted => return words.iter().all(|(_, stand_in)| *stand_in),
        place => place.unwrap_or(0),
    };
    let at_place = words.get(place).or(words.last()).is_none_or(|(_, stand_in)| *stand_in);
    let password = |word: &str| !word.starts_with('-') && word.contains(|c: char| c.is_ascii_digit() || "!@#$%^&*+=~".contains(c));
    let host_alone = || place == 2 && words.len() > 2 && !for_all(words[0].0) && words[1..3].iter().all(|(word, _)| word.contains(char::is_alphanumeric)) && (words.len() == 3 || password(words[2].0));
    let first = !quoted && words.first().is_some_and(|(_, stand_in)| *stand_in) && !host_alone();
    (at_place || first) && !words.iter().any(|(word, stand_in)| !stand_in && like_a_token(word))
}

/// Whether the stand-in `word` is one for a whole value: dots, or one of several words, as `<host user token>`.
fn for_all(word: &str) -> bool {
    word.starts_with(['.', '\u{2026}']) || word.contains(char::is_whitespace)
}

/// Whether `text` holds a run of letters and digits as tokens do and words do not. An image's digest (`sha256:…`) is none.
fn like_a_token(text: &str) -> bool {
    let mut before = "";
    text.split(|c: char| !c.is_ascii_alphanumeric()).any(|run| {
        let digest = std::mem::replace(&mut before, run) == "sha256";
        !digest && (run.len() >= 32 || run.len() >= 16 && run.contains(|c: char| c.is_ascii_digit()))
    })
}

/// The words of `value`, and which only stand for something. `<…>` and `$(…)` are one, whatever is in them, and `***` hides
/// one; behind a value without quotes comes the message's punctuation.
fn words(value: &str, quoted: bool) -> Vec<(&str, bool)> {
    let over = |rest: &str| rest.trim_start_matches(|c| !quoted && CLOSERS.contains(&c)).len();
    let ends = |rest: &str| rest[rest.len() - over(rest)..].chars().next().is_none_or(char::is_whitespace);
    let (mut out, mut rest) = (Vec::new(), value.trim());
    while !rest.is_empty() {
        let close = if rest.starts_with('<') {
            // A token between the brackets is no stand-in.
            rest.find('>').filter(|at| !rest[1..*at].contains('<') && !like_a_token(&rest[1..*at]))
        } else if rest.starts_with("$(") {
            rest.match_indices(')').map(|(at, _)| at).find(|at| ends(&rest[at + 1..]))
        } else {
            None
        };
        let group = close.map(|at| at + 1).filter(|end| ends(&rest[*end..]));
        let end = group.map_or_else(|| rest.find(char::is_whitespace).unwrap_or(rest.len()), |end| rest.len() - over(&rest[end..]));
        let word = &rest[..end];
        let hidden = word.trim_start_matches('*').is_empty();
        out.push((word, group.is_some() || hidden || ["...", "\u{2026}"].iter().any(|dots| word.strip_prefix(dots).is_some_and(|r| over(r) == 0)) || reads(word).is_some_and(|r| over(r) == 0) || over(word) == 0));
        rest = rest[end..].trim_start();
    }
    out
}

/// What follows the `$NAME` or `${NAME}` that `word` starts with.
fn reads(word: &str) -> Option<&str> {
    let (rest, close) = word.strip_prefix("${").map(|r| (r, "}")).or_else(|| word.strip_prefix('$').map(|r| (r, "")))?;
    let name = rest.find(|c| !of_name(c)).unwrap_or(rest.len());
    rest[name..].strip_prefix(close).filter(|_| name > 0)
}

/// A JSON string's text as the line holds it, between its quotes, read; and where each byte of it stands there.
pub(super) struct Text {
    pub(super) text: String,
    at: Vec<usize>,
}

impl Text {
    /// Half of a surrogate pair, a broken escape and a byte that is no UTF-8 become a control character: a value with one is
    /// not stored.
    pub(super) fn read(raw: &[u8]) -> Text {
        let (mut text, mut at, mut i) = (String::with_capacity(raw.len()), Vec::with_capacity(raw.len() + 1), 0);
        while i < raw.len() {
            let (c, len) = if raw[i] == b'\\' { escaped(&raw[i..]) } else { plain(&raw[i..]) };
            text.push(c);
            at.resize(text.len(), i);
            i += len;
        }
        at.push(raw.len());
        Text { text, at }
    }

    /// Where the byte `at` of the text, or its end, stands in the raw one.
    pub(super) fn raw(&self, at: usize) -> usize {
        self.at[at]
    }
}

fn plain(raw: &[u8]) -> (char, usize) {
    (1..=4).find_map(|n| Some((std::str::from_utf8(raw.get(..n)?).ok()?.chars().next()?, n))).unwrap_or(('\0', 1))
}

fn escaped(raw: &[u8]) -> (char, usize) {
    let unit = |from: usize| u16::from_str_radix(std::str::from_utf8(raw.get(from..from + 4)?).ok()?, 16).ok();
    let c = match raw.get(1) {
        Some(b'n') => '\n',
        Some(b'r') => '\r',
        Some(b't') => '\t',
        Some(c @ (b'"' | b'\\' | b'/')) => char::from(*c),
        Some(b'u') => {
            let pair = || raw.get(6..8).filter(|p| *p == b"\\u").and_then(|_| unit(8));
            let Some(first) = unit(2) else { return ('\0', 2) };
            return match char::decode_utf16([first].into_iter().chain(pair())).next() {
                Some(Ok(c)) => (c, if c.len_utf16() == 2 { 12 } else { 6 }),
                _ => ('\0', 6),
            };
        }
        _ => '\0',
    };
    (c, raw.len().min(2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::temp_values::{github_token, random_alnum, random_word, random_words};

    /// A credential's variable, and its value or why it is not stored.
    type Read = (String, Result<String, Unfit>);

    /// `text` with `[NAME]` in the place of each credential, and each one's value; read as it is, as JSON writes it, and with
    /// every character escaped, which must all say the same.
    #[track_caller]
    fn taken(text: &str) -> (String, Vec<Read>) {
        let written = serde_json::to_string(text).unwrap();
        let escaped: String = text.encode_utf16().map(|u| format!("\\u{u:04x}")).collect();
        let [plain, json, codes] = [text.as_bytes(), &written.as_bytes()[1..written.len() - 1], escaped.as_bytes()].map(|raw| {
            let as_text = std::ptr::eq(raw, text.as_bytes());
            let read = if as_text { Text { text: text.to_string(), at: (0..=text.len()).collect() } } else { Text::read(raw) };
            assert_eq!(read.text, text);
            let (mut left, mut done, mut out) = (Vec::new(), 0, Vec::new());
            for f in find_in(&read.text) {
                left.extend_from_slice(&raw[done..read.raw(f.from)]);
                left.extend_from_slice(format!("[{}]", f.name).as_bytes());
                done = read.raw(f.to);
                out.push((f.name, f.value.map(|v| v.expose().clone())));
            }
            left.extend_from_slice(&raw[done..]);
            let left = String::from_utf8(left).unwrap();
            (if as_text { left } else { serde_json::from_str(&format!("\"{left}\"")).unwrap() }, out)
        });
        assert_eq!((&plain, &plain), (&json, &codes));
        plain
    }

    fn good(name: &str, value: &str) -> Read {
        (name.to_string(), Ok(value.to_string()))
    }

    /// The one credential `AI_DOCKER_SECRET_A`, not stored.
    fn unfit(why: Unfit) -> Vec<Read> {
        vec![("AI_DOCKER_SECRET_A".to_string(), Err(why))]
    }

    /// Every form a credential's line is pasted in; what stands around it stays, to the byte.
    #[test]
    fn an_assignment_is_found_in_every_form() {
        let token = github_token();
        let git = format!("example/repo {token}");
        for line in [
            format!("AI_DOCKER_GIT_A=\"{git}\""),
            format!("AI_DOCKER_GIT_A='{git}'"),
            format!("AI_DOCKER_GIT_A={git}"),
            format!("export AI_DOCKER_GIT_A=\"{git}\""),
            format!("export AI_DOCKER_GIT_A \t=\u{a0} \"{git}\""),
        ] {
            assert_eq!(taken(&line), ("[AI_DOCKER_GIT_A]".to_string(), vec![good("AI_DOCKER_GIT_A", &git)]), "{}", &line[..24]);
            for (before, after) in [("", "\n"), ("use this:\n  ", " \r\nand go on\n"), ("```\n", "\n```"), ("so `", "` is it"), ("> ", "\u{2028}then"), ("\u{e9}\u{1f600} ", "\t")] {
                let want = (format!("{before}[AI_DOCKER_GIT_A]{after}"), vec![good("AI_DOCKER_GIT_A", &git)]);
                assert_eq!(taken(&format!("{before}{line}{after}")), want, "{before:?} {} {after:?}", &line[..24]);
            }
        }
        // No token holds a blank, so the quote behind it closes the value, whatever follows.
        for after in [" please", ", then", ". Then", ") and", "\u{2014}then", ": \"it\"", " it's \"so\" 'now'", " is for \"main\"", " for the 5\" disk", "&& run", "(mine)", "/", "# mine", "</b>", " \\\nrun"] {
            let want = (format!("[AI_DOCKER_GIT_A]{after}"), vec![good("AI_DOCKER_GIT_A", &git)]);
            assert_eq!(taken(&format!("AI_DOCKER_GIT_A=\"{git}\"{after}")), want, "{after:?}");
        }
        // Around the whole assignment, as a command's argument has them.
        for quote in ['"', '\''] {
            assert_eq!(taken(&format!("-e {quote}AI_DOCKER_GIT_A={git}{quote} image")), (format!("-e {quote}[AI_DOCKER_GIT_A]{quote} image"), vec![good("AI_DOCKER_GIT_A", &git)]));
        }
        // A command's next argument and the words behind have quotes of their own.
        for (text, want) in [
            (format!("run -e \"AI_DOCKER_SECRET_A={token}\" -e \"MODE=x\" image"), "run -e \"[AI_DOCKER_SECRET_A]\" -e \"MODE=x\" image"),
            (format!("-e 'AI_DOCKER_SECRET_A=\"{token}\"' for \"npm\""), "-e '[AI_DOCKER_SECRET_A]' for \"npm\""),
            (format!("`AI_DOCKER_SECRET_A=\"{token}\"` is the \"npm\" one"), "`[AI_DOCKER_SECRET_A]` is the \"npm\" one"),
        ] {
            assert_eq!(taken(&text), (want.to_string(), vec![good("AI_DOCKER_SECRET_A", &token)]));
        }
        // Right behind a written line end, a bracket or docker's `-e`; and a value that starts with a `=`.
        for (text, want) in [
            (format!("printf 'FOO=1\\nAI_DOCKER_SECRET_A=\"{token}\"\\n' >> .env"), "printf 'FOO=1\\n[AI_DOCKER_SECRET_A]\\n' >> .env"),
            (format!("env = {{AI_DOCKER_SECRET_A = \"{token}\"}}"), "env = {[AI_DOCKER_SECRET_A]}"),
            (format!("run -eAI_DOCKER_SECRET_A='{token}' image"), "run -e[AI_DOCKER_SECRET_A] image"),
            (format!("[\"AI_DOCKER_SECRET_A={token}\",\"MODE=x\"]"), "[\"[AI_DOCKER_SECRET_A]\",\"MODE=x\"]"),
        ] {
            assert_eq!(taken(&text), (want.to_string(), vec![good("AI_DOCKER_SECRET_A", &token)]));
        }
        assert_eq!(taken(&format!("AI_DOCKER_SECRET_A=={token}\nand")), ("[AI_DOCKER_SECRET_A]\nand".to_string(), unfit(Unfit::Unclear)));
        // Several, on lines of their own and on one.
        let (registry, secret) = (format!("ghcr.io someone {token}"), random_alnum(40));
        let all = vec![good("AI_DOCKER_REGISTRY_GHCR", &registry), good("AI_DOCKER_GIT_A", &git), good("AI_DOCKER_SECRET_NPM", &secret)];
        for between in ["\n", "\r\n", " ", " \n\n"] {
            let text = format!("AI_DOCKER_REGISTRY_GHCR=\"{registry}\"{between}AI_DOCKER_GIT_A={git}{between}AI_DOCKER_SECRET_NPM='{secret}'");
            assert_eq!(taken(&text), (format!("[AI_DOCKER_REGISTRY_GHCR]{between}[AI_DOCKER_GIT_A]{between}[AI_DOCKER_SECRET_NPM]"), all.clone()), "{between:?}");
        }
        let written = format!("printf 'AI_DOCKER_GIT_A=\"{git}\"\\nAI_DOCKER_SECRET_NPM=\"{secret}\"\\n'");
        assert_eq!(taken(&written), ("printf '[AI_DOCKER_GIT_A]\\n[AI_DOCKER_SECRET_NPM]\\n'".to_string(), all[1..].to_vec()));
        let doubled = format!("AI_DOCKER_GIT_A=\"{git}\"\nAI_DOCKER_GIT_A=\"{git}\"");
        assert_eq!(taken(&doubled), ("[AI_DOCKER_GIT_A]\n[AI_DOCKER_GIT_A]".to_string(), vec![good("AI_DOCKER_GIT_A", &git); 2]));
    }

    /// A value may hold quotes, backslashes and the message's own punctuation. What is stored is all of it, and nothing of it
    /// stays, wherever its line stands: where its end is not plain, all of the line comes out and nothing is stored.
    #[test]
    fn a_value_with_any_characters_in_it_comes_out_whole() {
        let [a, b, c] = random_words();
        // The odd ones have a quote that could close the value.
        let plain = ["\"", "\\\"", "'", "\\", " ", ", ", "$", "}", "=", "/", "`", "\u{e9}", "#", "\\n", "://", " \""];
        let odd = ["\" ", "\"-", "' ", "\" \"", "\": \"", "\"\", \"", "\"*\", ", "\\\", ", "' '"];
        let around = [("", ""), ("see\n", "\nand"), ("", " please"), ("(", ")."), ("", "\nand \"so\" on 'it'"), ("- ", ", \"so\""), ("", " is 5\" long, don't cut")];
        for (one, two) in plain.iter().chain(&odd).flat_map(|one| plain.iter().chain(&odd).map(move |two| (one, two))) {
            let value = format!("{a}{one}{b}{two}{c}");
            let is_plain = plain.contains(one) && plain.contains(two);
            for (quote, (before, after)) in ['"', '\''].into_iter().flat_map(|quote| around.map(|around| (quote, around))) {
                let (left, found) = taken(&format!("{before}AI_DOCKER_SECRET_A={quote}{value}{quote}{after}"));
                let what = format!("{one:?} {two:?} in {quote} before {after:?}: {:?}", found[0].1.as_ref().err());
                assert!([&a, &b, &c].iter().all(|word| !left.contains(word.as_str())), "{what}");
                match &found[0].1 {
                    Ok(stored) => assert_eq!((stored, left), (&value, format!("{before}[AI_DOCKER_SECRET_A]{after}")), "{what}"),
                    Err(why) => {
                        let same_line = after.split('\n').next().unwrap().contains(quote);
                        assert!(*why == Unfit::Unclear && (same_line || !is_plain), "{what}");
                        assert_eq!(left, format!("{before}[AI_DOCKER_SECRET_A]{}", &after[after.find('\n').unwrap_or(after.len())..]), "{what}");
                    }
                }
            }
            let want = ("see\n[AI_DOCKER_SECRET_A]\nand".to_string(), vec![good("AI_DOCKER_SECRET_A", &value)]);
            assert_eq!(taken(&format!("see\nAI_DOCKER_SECRET_A={value}\nand")), want, "{one:?} {two:?}");
        }
        // Quotes at the ends of a value.
        for value in [format!("\"{a}"), format!("{a}\""), format!("\"{a}\"")] {
            for after in ["\nand \"so\" on", " please", ""] {
                assert_eq!(taken(&format!("AI_DOCKER_SECRET_A=\"{value}\"{after}")), (format!("[AI_DOCKER_SECRET_A]{after}"), vec![good("AI_DOCKER_SECRET_A", &value)]), "{} bytes before {after:?}", value.len());
            }
        }
        // A quote in the words behind it that closes nothing.
        for (quote, after) in [('"', " (\"so"), ('\'', " and don't ask"), ('"', "&& run"), ('"', "(mine)"), ('"', "</b>"), ('"', " \\\nrun")] {
            assert_eq!(taken(&format!("AI_DOCKER_SECRET_A={quote}{a}{quote}{after}")), (format!("[AI_DOCKER_SECRET_A]{after}"), vec![good("AI_DOCKER_SECRET_A", &a)]), "{after:?}");
        }
    }

    /// A value without quotes that holds the quote or backtick its whole assignment stands in, or many lines: none of it stays,
    /// and nothing is stored. The lines of other variables in such quotes are not the value's.
    #[test]
    fn a_wrapped_value_comes_out_whole() {
        let [a, b] = random_words();
        for wrap in ['`', '"', '\''] {
            for name in ["AI_DOCKER_SECRET_A=", "AI_DOCKER_REGISTRY_A=ghcr.io someone "] {
                let variable = name.split_once('=').unwrap().0;
                let unfit = |why: Unfit| vec![(variable.to_string(), Err(why))];
                for between in ["", "!", "-?"] {
                    let text = format!("set {wrap}{name}{a}{wrap}{between}{b}{wrap} please\nand");
                    assert_eq!(taken(&text), (format!("set {wrap}[{variable}]\nand"), unfit(Unfit::Unclear)), "{wrap} {between:?}");
                }
                let lines = format!("set {wrap}{name}{a}\n{b}{wrap} please");
                assert_eq!(taken(&lines), (format!("set {wrap}[{variable}]{wrap} please"), unfit(Unfit::Control)), "{wrap}");
            }
            for next in ["\nFOO=1\nBAR=2", "\nexport FOO=1", "\n"] {
                assert_eq!(taken(&format!("{wrap}AI_DOCKER_SECRET_A={a}{next}{wrap}")), (format!("{wrap}[AI_DOCKER_SECRET_A]{next}{wrap}"), vec![good("AI_DOCKER_SECRET_A", &a)]), "{next:?}");
            }
        }
    }

    /// Without quotes a line end written as `\n` may be the value's end or a part of it: all of the line goes.
    #[test]
    fn a_written_line_end_is_no_plain_end() {
        let [a, b] = random_words();
        for (text, want, count) in [
            (format!("{{\"env\": \"FOO=1\\nAI_DOCKER_SECRET_A={a}\\nBAR=2\"}}\nand"), "{\"env\": \"FOO=1\\n[AI_DOCKER_SECRET_A]\nand", 1),
            (format!("printf \"AI_DOCKER_SECRET_A={a}\\nAI_DOCKER_SECRET_B={b}\\n\" >> .env"), "printf \"[AI_DOCKER_SECRET_A][AI_DOCKER_SECRET_B]", 2),
            (format!("echo -e \"AI_DOCKER_SECRET_A={a}\\n\" >> .env"), "echo -e \"[AI_DOCKER_SECRET_A]\" >> .env", 1),
        ] {
            let (left, found) = taken(&text);
            assert_eq!((left.as_str(), found.len(), found.iter().all(|f| f.1 == Err(Unfit::Unclear))), (want, count, true));
        }
    }

    /// A JSON text ends where it ends, whatever stands in it and behind it: a value of several lines comes out whole too, though
    /// none can be stored.
    #[test]
    fn a_json_text_comes_out_whole() {
        let word = random_word();
        for value in [
            format!(r#"{{"username": "", "word": "{word}"}}"#),
            format!(r#"{{"auths": {{"ghcr.io": {{"username": "me", "email": "", "word": "{word}"}}}}}}"#),
            format!(r#"{{"scope": "*", "token": "{word}"}}"#),
            format!(r#"{{"user": "a\"b", "word": "{word}"}}"#),
            format!(r#"["", "it's", "{word}"]"#),
            format!("{{\n  \"username\": \"\",\n  \"word\": \"{word}\"\n}}"),
        ] {
            let want = if value.contains('\n') { Err(Unfit::Control) } else { Ok(value.clone()) };
            let want = |text: &str| (text.to_string(), vec![("AI_DOCKER_SECRET_A".to_string(), want.clone())]);
            for after in ["", " please", ", \"so\"", "\nand \"so\" on", "&& run"] {
                for quote in ['"', '\''] {
                    assert_eq!(taken(&format!("use AI_DOCKER_SECRET_A={quote}{value}{quote}{after}")), want(&format!("use [AI_DOCKER_SECRET_A]{after}")));
                }
            }
            assert_eq!(taken(&format!("see\nAI_DOCKER_SECRET_A={value}\nand \"so\" on")), want("see\n[AI_DOCKER_SECRET_A]\nand \"so\" on"));
            assert_eq!(taken(&format!("-e \"AI_DOCKER_SECRET_A={value}\" -e \"MODE=x\"")), want("-e \"[AI_DOCKER_SECRET_A]\" -e \"MODE=x\""));
            assert_eq!(taken(&format!("add \"AI_DOCKER_SECRET_A=\"{value}\"\" please")), want("add \"[AI_DOCKER_SECRET_A]\" please"));
        }
        // As a shell writes one in double quotes; the line is read as the .env is, so the backslashes are the value's.
        let escaped = format!(r#"{{\"username\": \"\", \"word\": \"{word}\"}}"#);
        for (text, left) in [(format!("AI_DOCKER_SECRET_A=\"{escaped}\""), "[AI_DOCKER_SECRET_A]"), (format!("-e \"AI_DOCKER_SECRET_A={escaped}\" \"x\""), "-e \"[AI_DOCKER_SECRET_A]\" \"x\"")] {
            assert_eq!(taken(&text), (left.to_string(), vec![good("AI_DOCKER_SECRET_A", &escaped)]));
        }
    }

    /// A value no line can hold comes out all the same, to its closing quote or the line's end: nothing of it stays.
    #[test]
    fn a_value_that_cannot_be_stored_is_found_too() {
        let [a, b, c] = random_words();
        let key = crate::temp_values::pem_block(crate::temp_values::KEY_LABEL, &crate::temp_values::random_bytes(100));
        let key = key.trim_end();
        let two = format!("{}\r\n{key}", key.replace(crate::temp_values::KEY_LABEL, "EC PARAMETERS"));
        for (value, why, after) in [
            (format!("\"{key}\""), Unfit::Control, "\nand \"so\" on"),
            (format!("\"{key}"), Unfit::Open, "\nand"),
            (key.to_string(), Unfit::Control, "\nand"),
            (two.clone(), Unfit::Control, "\nand"),
            (format!("\"{two}"), Unfit::Open, "\nand"),
            (format!("\"{{\"a\": \"{a}\",\r\n\"b\": \"{b}\\n\", \"c\": 1}}\""), Unfit::Control, "\nand \"so\" on"),
            (format!("\"{a}\t{b}\""), Unfit::Control, " and"),
            (format!("{a}\u{7f}{b}"), Unfit::Control, "\nand"),
            (format!("\"{a}\u{2028}{b}\""), Unfit::Control, " and"),
            (format!("\"{a} {b}"), Unfit::Open, "\nread \"the\" docs"),
            (format!("'{a} {b}"), Unfit::Open, ""),
            (format!("\"{a}\"{b} {c}"), Unfit::Unclear, "\nand"),
            (format!("\"{a}\" is the \"{b}\" one"), Unfit::Unclear, "\nand \"so\" on"),
            (format!("\"{{\"word\": \"{a}"), Unfit::Unclear, "\nand"),
            (format!("{{\n  \"word\": \"{a}\",\n  \"user\":"), Unfit::Control, ""),
            // Texts with quotes of their own on several lines, no JSON.
            (format!("\"user: \"{a}\"\npassword: \"{b}\"\n\""), Unfit::Unclear, " and\nso on"),
            (format!("\"{{\n  \"user\": \"\",\n  \"word\": \"{b}\",\n}}\""), Unfit::Control, "\nand"),
            (format!("{{\n  \"user\": {{\n    \"word\": \"{a}\"\n  }},\n  \"word\": \"{b}\", // mine\n}}"), Unfit::Control, "\nand"),
            (format!("[ \r\n  \"{a}\",\r\n]"), Unfit::Control, "\r\nand"),
            (format!("{{\n>   \"word\": \"{b}\"\n> }}"), Unfit::Control, ""),
            (format!("\"{}\"", random_alnum(VALUE_MAX + 1)), Unfit::Long, " and"),
        ] {
            assert_eq!(taken(&format!("see AI_DOCKER_SECRET_A={value}{after}")), (format!("see [AI_DOCKER_SECRET_A]{after}"), unfit(why)), "{why:?} before {after:?}");
        }
        let longest = random_alnum(VALUE_MAX);
        assert_eq!(taken(&format!("AI_DOCKER_SECRET_A={longest}")).1, [good("AI_DOCKER_SECRET_A", &longest)]);
        // Half of a surrogate pair is no text, and neither is a byte that is no UTF-8.
        for odd in [&b"\\ud83d"[..], b"\\udE00", b"\\u12", b"\xff"] {
            let raw = [&b"AI_DOCKER_SECRET_A=x"[..], odd, b"y\\nand"].concat();
            let text = Text::read(&raw);
            let found = find_in(&text.text);
            assert_eq!((found.len(), found[0].value.as_ref().err(), &raw[text.raw(found[0].to)..]), (1, Some(&Unfit::Control), &b"\\nand"[..]), "{odd:?}");
        }
    }

    /// What only names these variables, reads them or shows their form is the owner's text.
    #[test]
    fn a_text_about_credentials_keeps_its_words() {
        for text in [
            "put AI_DOCKER_GIT_MAIN and AI_DOCKER_SECRET_NPM into the .env",
            "a line AI_DOCKER_GIT_<NAME>=\"<repo> <token>\", or AI_DOCKER_SECRET_NAME=\u{2026}",
            "AI_DOCKER_GIT_NAME=<repo token> goes there, AI_DOCKER_GIT_NAME=... too",
            "AI_DOCKER_GIT_NAME=\"example/repo <token>\" (see AI_DOCKER_REGISTRY_NAME=\"<host user token>\")",
            "AI_DOCKER_REGISTRY_GHCR=\"ghcr.io someone $GHCR_TOKEN\" or AI_DOCKER_REGISTRY_GHCR='ghcr.io someone ${GHCR_TOKEN}'",
            "export AI_DOCKER_SECRET_NPM=$NPM_TOKEN && npm ci",
            "AI_DOCKER_SECRET_NPM=$(pbpaste | tr -d ' ') npm ci",
            "AI_DOCKER_GIT_A=\"$(cat repo) $(cat token)\"",
            "is `AI_DOCKER_SECRET_NPM=<value>` right? Or \"AI_DOCKER_SECRET_NPM=<value>\"?",
            "AI_DOCKER_SECRET_NAME=\"<value>\" or \"so\", AI_DOCKER_SECRET_NPM=\"$NPM_TOKEN\" && echo \"done\"",
            "AI_DOCKER_SECRET_NPM=\"\" and \"so\"",
            "AI_DOCKER_GIT_A=$LINE docker build .",
            "AI_DOCKER_REGISTRY_A=$LINE && docker build .",
            "AI_DOCKER_REGISTRY_A=$(cat line) docker build .",
            "AI_DOCKER_REGISTRY_A=<host user token> goes right there",
            "AI_DOCKER_REGISTRY_A=... as in the example",
            "AI_DOCKER_REGISTRY_A=<value> goes into the .env, right?",
            "AI_DOCKER_REGISTRY_A=$LINE docker build .",
            "AI_DOCKER_REGISTRY_A=\"\" or \"x\"?",
            "my .env has AI_DOCKER_SECRET_A=\"***\" now",
            "AI_DOCKER_SECRET_A=  # the npm token",
            "AI_DOCKER_SECRET_NPM=\nAI_DOCKER_GIT_A=\"\"\nAI_DOCKER_GIT_B='  '\nAI_DOCKER_GIT_C=",
            "AI_DOCKER_GIT_=x, AI_DOCKER_GITHUB=x, AI_DOCKER_GIT_a=x, MY_AI_DOCKER_GIT_A=x, AI_DOCKER_OTHER_A=x",
            "if [ \"$AI_DOCKER_GIT_A\" = x ]; AI_DOCKER_GIT_A == x; ${AI_DOCKER_GIT_A=x}; AI_DOCKER_GIT_A: x; AI_DOCKER_GIT_A!=x",
        ] {
            assert_eq!(taken(text), (text.to_string(), Vec::new()));
        }
        let long_name = format!("AI_DOCKER_GIT_{}=x", "A".repeat(65));
        assert_eq!(taken(&long_name).1, []);
    }

    /// A real token beside or inside a stand-in is a token.
    #[test]
    fn a_token_beside_a_stand_in_comes_out() {
        let token = github_token();
        for text in [format!("AI_DOCKER_GIT_A={token} | the <repo>"), format!("AI_DOCKER_GIT_A=\"{token} <repo>\""), format!("AI_DOCKER_GIT_A=<repo> {token}"), format!("AI_DOCKER_GIT_A=\"<repo> {token}\""), format!("AI_DOCKER_GIT_A=\"example/repo <{token}>\""), format!("AI_DOCKER_SECRET_A=<{token}>"), format!("AI_DOCKER_SECRET_A=\"${{NPM:-{token}}}\"")] {
            let (left, found) = taken(&text);
            assert!(!left.contains(&token[8..]) && found.len() == 1, "{left}");
        }
        // A registry's password may be like any word, and its place shows it. Without quotes the words may be a command's.
        let password = random_word();
        for host in ["$HOST", "${HOST}", "<host>"] {
            let value = format!("{host} someone {password}");
            for (text, read) in [(format!("\"{value}\""), Ok(value.clone())), (value.clone(), Err(Unfit::Unclear))] {
                assert_eq!(taken(&format!("AI_DOCKER_REGISTRY_A={text}")), ("[AI_DOCKER_REGISTRY_A]".to_string(), vec![("AI_DOCKER_REGISTRY_A".to_string(), read)]));
            }
        }
    }

    /// An old value behind a `#` is none to store, but it is one.
    #[test]
    fn a_token_in_a_comment_comes_out_and_is_not_stored() {
        let token = github_token();
        for value in [format!("# {token}"), format!("  # example/repo {token} (old)")] {
            assert_eq!(taken(&format!("AI_DOCKER_SECRET_A={value}\nand")), ("[AI_DOCKER_SECRET_A]\nand".to_string(), unfit(Unfit::Unclear)));
        }
        assert_eq!(taken(&format!("so `AI_DOCKER_SECRET_A=# {token}` is it")), ("so `[AI_DOCKER_SECRET_A]` is it".to_string(), unfit(Unfit::Unclear)));
    }

    /// As many quotes as stand before an assignment close it, and so does one with a JSON list's end behind it.
    #[test]
    fn a_fence_and_a_compact_list_end_a_value() {
        let token = github_token();
        for (before, after) in [("use ```", "``` please"), ("``", "``"), ("{\"Env\":[\"", "\"],\"Image\":\"x\"}"), ("{\"args\":[\"-e\",\"", "\"],\"env\":{}}")] {
            let want = (format!("{before}[AI_DOCKER_SECRET_A]{after}"), vec![good("AI_DOCKER_SECRET_A", &token)]);
            assert_eq!(taken(&format!("{before}AI_DOCKER_SECRET_A={token}{after}")), want, "{after}");
            let text = format!("{before}AI_DOCKER_SECRET_A=$TOKEN{after}");
            assert_eq!(taken(&text), (text.clone(), Vec::new()));
        }
        // Fewer or more of them may stand in the value.
        let [a, b] = random_words();
        for run in ["`", "```"] {
            assert_eq!(taken(&format!("``AI_DOCKER_SECRET_A={a}{run}{b}`` please")), ("``[AI_DOCKER_SECRET_A]".to_string(), unfit(Unfit::Unclear)), "{run}");
        }
    }

    /// A key pasted below its `NAME=`, or below the quote that opens it, is its value.
    #[test]
    fn a_key_below_its_name_comes_out_whole() {
        let key = crate::temp_values::pem_block(crate::temp_values::KEY_LABEL, &crate::temp_values::random_bytes(100));
        for (before, after, left) in [("", "", ""), (" \r\n\n  ", "", ""), ("\"\n", "\"", ""), ("'", "' and \"so\" on", " and \"so\" on")] {
            let text = format!("see AI_DOCKER_SECRET_A={before}\n{key}{after}\nplease");
            assert_eq!(taken(&text), (format!("see [AI_DOCKER_SECRET_A]{}{left}\nplease", if after.is_empty() { "\n" } else { "" }), unfit(Unfit::Control)), "{before:?}");
        }
        // One of a single line too: its line sets nothing.
        let line = key.replace('\n', " ");
        assert_eq!(taken(&format!("AI_DOCKER_SECRET_A=\n{line}")).1, unfit(Unfit::Control));
        let text = format!("AI_DOCKER_SECRET_A=\nthen the certificate:\n{}", key.replace(crate::temp_values::KEY_LABEL, "CERTIFICATE"));
        assert_eq!(taken(&text), (text.clone(), Vec::new()));
    }

    /// A text of many lines that only looks like JSON ends where its brackets are balanced, however it starts and is indented;
    /// one that never is, but starts with a bracket alone, where a line starts with its end. A password may start with one.
    #[test]
    fn a_text_with_a_mistake_ends_where_its_brackets_are_balanced() {
        let word = random_word();
        for value in [
            format!("{{ // mine\n  \"auth\": \"{word}\"\n}}"),
            format!("{{\"auths\": {{\n  \"h\": {{\"auth\": \"{word}\"}},\n}}}}"),
            format!("{{'user': '}}me',\n 'auth': '{word}'}}"),
            format!("[{{'a': 1}}, {{\r\n'auth': '{word}'}}]"),
            format!("{{\n\"a\": {{\n\"b\": 1,\n}},\n\"auth\": \"}}{word}\"\n}}"),
            format!("{{\n  \"auth\": \"{word}\" // see [1\n}}"),
        ] {
            for quote in ["", "`"] {
                assert_eq!(taken(&format!("{quote}AI_DOCKER_SECRET_A={value}{quote}\nand {{so}} on")), (format!("{quote}[AI_DOCKER_SECRET_A]{quote}\nand {{so}} on"), unfit(Unfit::Control)), "{} bytes", value.len());
            }
        }
        for password in [format!("{{{word}"), format!("[{word}}}}}")] {
            for behind in ["\nand {so} on", "\n}\nand so on]"] {
                assert_eq!(taken(&format!("AI_DOCKER_SECRET_A={password}{behind}")), (format!("[AI_DOCKER_SECRET_A]{behind}"), vec![good("AI_DOCKER_SECRET_A", &password)]));
            }
        }
    }

    /// Behind a host that only stands in, words may be a user and a password or the owner's own: a password's characters and a
    /// token show it, but not where it ends.
    #[test]
    fn a_password_behind_a_host_that_stands_in_comes_out() {
        let ([a, b], token) = (random_words(), github_token());
        let want = ("[AI_DOCKER_REGISTRY_A]\nand".to_string(), vec![("AI_DOCKER_REGISTRY_A".to_string(), Err(Unfit::Unclear))]);
        for password in [format!("{a}!{b}"), format!("{a}$"), format!("{a}7"), token.clone()] {
            for host in ["$HOST", "<host>"] {
                assert_eq!(taken(&format!("AI_DOCKER_REGISTRY_A={host} me {password} for the build\nand")), want);
            }
        }
        for value in [format!("\"$HOST\" \"me\" \"{token}\""), format!("'<host>' me {token} please")] {
            assert_eq!(taken(&format!("AI_DOCKER_REGISTRY_A={value}\nand")), want);
        }
        for text in [format!("AI_DOCKER_REGISTRY_A=$HOST me {a} please"), format!("AI_DOCKER_REGISTRY_A=\"$HOST\" is what {a} has"), "AI_DOCKER_REGISTRY_A=$LINE && python3 run.py".to_string(), "AI_DOCKER_REGISTRY_A=$LINE ./build.sh --tag=v1 --push".to_string()] {
            assert_eq!(taken(&text), (text.clone(), Vec::new()));
        }
    }

    /// A command may follow a variable that stands for the whole credential, with a commit or an image's digest in it.
    #[test]
    fn a_command_behind_a_variable_keeps_its_words() {
        let id = random_alnum(64);
        for text in [
            format!("docker run -e AI_DOCKER_SECRET_A=\"$TOKEN\" example/app@sha256:{id} npm ci"),
            format!("docker run -e AI_DOCKER_SECRET_A=$TOKEN example/app@sha256:{id} npm ci"),
            format!("AI_DOCKER_SECRET_A=\"$TOKEN\" git checkout {id}"),
            format!("AI_DOCKER_GIT_A=\"$LINE\" git checkout {id}"),
            format!("AI_DOCKER_SECRET_A= # for example/app@sha256:{id}"),
        ] {
            assert_eq!(taken(&text), (text.clone(), Vec::new()));
        }
    }

    /// In one pair of quotes a comment belongs to the text around a value. A variable in small letters may be a line of the
    /// value, as in a file with credentials, and so may a line of base64 text, which ends with a `=` too.
    #[test]
    fn a_comment_ends_a_value_and_a_name_in_small_letters_does_not() {
        let [a, b] = random_words();
        for next in ["\n# the other one\n\n  #and this\nFOO=1", "\n# no more", "\nFOO="] {
            assert_eq!(taken(&format!("echo 'AI_DOCKER_SECRET_A={a}{next}' >> .env")), (format!("echo '[AI_DOCKER_SECRET_A]{next}' >> .env"), vec![good("AI_DOCKER_SECRET_A", &a)]), "{next:?}");
        }
        for value in [format!("{a}\n{b}"), format!("{a}\n{b}="), format!("{a}\n{b}=="), format!("[default]\nkey_id={a}\nkey={b}")] {
            assert_eq!(taken(&format!("'AI_DOCKER_SECRET_A={value}' please")), ("'[AI_DOCKER_SECRET_A]' please".to_string(), unfit(Unfit::Control)), "{} bytes", value.len());
        }
    }

    /// `NAME=="x"` compares. `NAME==x` does so too, or its value starts with a `=`: it comes out, and nothing is stored.
    #[test]
    fn a_comparison_is_not_stored() {
        for text in ["AI_DOCKER_SECRET_A==", "AI_DOCKER_SECRET_A==\nwhy", "is AI_DOCKER_SECRET_A==$TOKEN?", "`AI_DOCKER_SECRET_A==<value>`, right", "AI_DOCKER_SECRET_A=='$TOKEN' or AI_DOCKER_SECRET_A==\"\" then", "AI_DOCKER_SECRET_A === \"x\""] {
            assert_eq!(taken(text), (text.to_string(), Vec::new()));
        }
        let (word, token) = (random_word(), github_token());
        for text in [format!("if AI_DOCKER_SECRET_A==\"{word}\" then"), format!("if AI_DOCKER_SECRET_A == '{word}' then")] {
            assert_eq!(taken(&text), (text.clone(), Vec::new()));
        }
        for value in [word, format!("\"{token}\""), format!(" '{token}'")] {
            assert_eq!(taken(&format!("if AI_DOCKER_SECRET_A=={value} then\nand")), ("if [AI_DOCKER_SECRET_A]\nand".to_string(), unfit(Unfit::Unclear)));
        }
    }

    /// Behind a line end written as `\n` the next variable may stand. A stand-in before one is still a stand-in, and a password
    /// may start with one.
    #[test]
    fn a_variable_behind_a_written_line_end_is_not_the_values() {
        let [a, b] = random_words();
        for (text, left) in [
            (format!("{{\"env\": \"AI_DOCKER_SECRET_A={a}\\nFOO=1\"}}"), "{\"env\": \"[AI_DOCKER_SECRET_A]\"}"),
            (format!("AI_DOCKER_SECRET_A={a}\\r\\nexport FOO=1\nand"), "[AI_DOCKER_SECRET_A]\nand"),
            (format!("AI_DOCKER_SECRET_A=\\n{a}{b}\\n\nand"), "[AI_DOCKER_SECRET_A]\nand"),
        ] {
            assert_eq!(taken(&text), (left.to_string(), unfit(Unfit::Unclear)));
        }
        for value in ["", "<value>", "$TOKEN", "..."] {
            for after in ["\\nBAR=2\"} is the example", "\\n' >> .env", "\\r\\nbar=2"] {
                let text = format!("'FOO=1\\nAI_DOCKER_SECRET_A={value}{after}");
                assert_eq!(taken(&text), (text.clone(), Vec::new()));
            }
        }
    }

    /// The quote behind `NAME=` that closes the one before the name opens no value.
    #[test]
    fn a_name_in_quotes_has_no_value() {
        for text in ["the line \"AI_DOCKER_SECRET_A=\" goes to \"x\"", "('AI_DOCKER_SECRET_A='), not 'x'", "{\"Env\":[\"AI_DOCKER_SECRET_A=\"],\"Image\":\"x\"}", "\"AI_DOCKER_SECRET_A=\"\nor \"x\"", "it's \"AI_DOCKER_SECRET_A=\""] {
            assert_eq!(taken(text), (text.to_string(), Vec::new()));
        }
        // A shell reads both as one word.
        let word = random_word();
        assert_eq!(taken(&format!("echo 'AI_DOCKER_SECRET_A='\"{word}\" >> .env")).0, "echo '[AI_DOCKER_SECRET_A]");
    }

    /// The same rules on both sides, and the scrubber's names are these.
    #[test]
    fn the_command_in_the_vm_has_the_same_rules() {
        use ai_env_relay_client::credentials as there;
        assert_eq!((PREFIXES, CREDENTIALS_MAX, VALUE_MAX), (there::PREFIXES, there::CREDENTIALS_MAX, there::VALUE_MAX));
        for name in ["AI_DOCKER_GIT_A", "AI_DOCKER_GIT_", "AI_DOCKER_GIT_a", "AI_DOCKER_OTHER_A", "AI_ENV_JWT_A"] {
            assert_eq!(valid_variable(name), there::valid_variable(name), "{name}");
        }
        let long = "x".repeat(VALUE_MAX);
        for value in ["a b", "a\tb", "a\u{85}b", "a\u{2029}b", "\"", &long, &format!("{long}x")] {
            assert_eq!(check(value).is_ok(), there::valid_value(value), "{} bytes", value.len());
        }
    }
}
