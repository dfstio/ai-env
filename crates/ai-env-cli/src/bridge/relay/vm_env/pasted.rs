//! Agent tokens and credentials for Docker work in a host line: found, taken out, and a short text left in their place.
//!
//! The line is a JSON object of the host's (a user message, an answer, a request) and is changed as bytes: a token holds no
//! character JSON escapes, so it lies in one string and a text without such characters can replace it. A credential may hold
//! any: it is looked for in each string as JSON reads it ([`Text`]), in what the tokens leave, and the bytes it stands on are
//! replaced. Everything else of the line, its uuid first of all, keeps its bytes; the pump matches echoes, resends and
//! results by that uuid.
use super::credential::{find_in, Text, Unfit, COMMON, CREDENTIALS_MAX};
use super::{agent_env, name_from_scope, peek, valid_name, variable, Place, Put, PutCredential, Puts, Secret, Stored, PREFIX, TOKEN_MAX};
use crate::wire::claude::{classify_host, HostFrame};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::ops::Range;

/// A token's header and signature in characters: 96 and 3309 bytes in base64url.
const HEADER_CHARS: usize = 128;
const SIGNATURE_CHARS: usize = 4_412;
/// How a JWT starts.
const START: &[u8] = crate::wire::redact::JWT_START.as_bytes();
/// The most tokens stored out of one line.
const TAKEN_MAX: usize = agent_env::TOKENS_MAX;
/// After a line end or a space inside a token, this many characters at once are its next part, not the message's next word.
/// A last part may be shorter, but is exactly what the signature lacks.
const PART_MIN: usize = 16;
/// Of a token that is not whole: what may stand between two parts of it (a mail's `> `, a frame's bar), and how long a part
/// behind that is. A shorter last one stays in the message: without the rest it is nothing.
const BETWEEN_MAX: usize = 24;
const LONG_PART_MIN: usize = 40;

/// What stood between two pieces of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Out {
    /// This one of the tokens.
    Token(usize),
    /// Another token, past [`TAKEN_MAX`].
    More,
    /// A token that is not whole.
    Broken,
    /// This one of the credentials.
    Credential(usize),
    /// This one of the credentials nobody stores.
    Unfit(usize),
}

/// A host line without its tokens and credentials, and these.
#[derive(Clone, PartialEq, Eq)]
pub struct Taken {
    /// The line's bytes around what was taken out: one piece more than `at` has entries.
    pieces: Vec<Vec<u8>>,
    at: Vec<Out>,
    /// The whole tokens, each once, named by its line in the message or by its scope; the credentials that can be stored, each
    /// variable once.
    pub puts: Puts,
    /// The variables of those that cannot, and why.
    unfit: Vec<(String, Unfit)>,
}

/// Counts only: the line is the owner's message.
impl std::fmt::Debug for Taken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Taken({} tokens and {} credentials at {} places, {} bytes left)", self.puts.tokens.len(), self.puts.credentials.len(), self.at.len(), self.pieces.iter().map(Vec::len).sum::<usize>())
    }
}

/// What became of a message's tokens and credentials, as the text in the place of each says it.
#[derive(Debug, Clone, Copy)]
pub enum Said<'a> {
    /// The end of their store.
    Stored(&'a Stored),
    /// Not stored, whatever the reason.
    NotStored,
    /// A line that is no message (a request for the chat's title): only taken out.
    Hidden,
}

impl Taken {
    /// The agent tokens in `line` (a `AI_ENV_JWT_NAME=` before one, its `export` and its quotes included) and the credentials
    /// assigned in it, or `None` when it holds none. A token broken by line ends or spaces, as a terminal copies it, is still
    /// whole; one that is not whole comes out too, though nobody can use it, and so does a credential that no line can hold.
    #[must_use]
    pub fn from_line(line: &[u8]) -> Option<Taken> {
        let mut taken = Taken { pieces: Vec::new(), at: Vec::new(), puts: Puts::default(), unfit: Vec::new() };
        let mut cuts = taken.tokens_in(line);
        taken.credentials_in(line, &mut cuts);
        if cuts.is_empty() {
            return None;
        }
        cuts.sort_by_key(|(cut, _)| cut.start);
        let mut done = 0;
        for (cut, out) in cuts {
            taken.pieces.push(line[done..cut.start].to_vec());
            taken.at.push(out);
            done = cut.end;
        }
        taken.pieces.push(line[done..].to_vec());
        Some(taken)
    }

    /// Where the tokens of `line` stand, in its order; the whole ones go into `puts`.
    fn tokens_in(&mut self, line: &[u8]) -> Vec<(Range<usize>, Out)> {
        let (mut cuts, tokens) = (Vec::new(), &mut self.puts.tokens);
        // `done`: where the last one ended; `from`: where the next one is looked for.
        let (mut done, mut from) = (0, 0);
        while let Some(start) = find(line, START, from) {
            let whole = token_at(line, start);
            let Some(end) = whole.as_ref().map(|(_, end)| *end).or_else(|| broken_at(line, start)) else {
                from = start + START.len();
                continue;
            };
            let (begin, name) = assignment_before(line, start, done);
            let out = match whole {
                None => Out::Broken,
                Some((token, _)) => match tokens.iter().position(|p| p.token.expose() == token.expose()) {
                    Some(known) => Out::Token(known),
                    None if tokens.len() == TAKEN_MAX => Out::More,
                    None => {
                        let place = if name.is_some() { Place::Named } else { Place::Free };
                        tokens.push(Put { name: name.unwrap_or_else(|| name_from_scope(token.expose())), token, place });
                        Out::Token(tokens.len() - 1)
                    }
                },
            };
            done = end + quote_len(line, end, begin, start);
            cuts.push((begin..done, out));
            from = done;
        }
        cuts
    }

    /// Adds to `cuts`, the places of the tokens in `line`, those of the credentials in its texts. Of a variable assigned twice
    /// the last value that can be stored counts. A request holds a message's text once more, maybe cut: behind a value whose
    /// closing quote is not found there nothing of its text stays, since a value of many lines may go on in it.
    fn credentials_in(&mut self, line: &[u8], cuts: &mut Vec<(Range<usize>, Out)>) {
        if [COMMON, "\\u"].iter().all(|mark| find(line, mark.as_bytes(), 0).is_none()) {
            return;
        }
        let request = matches!(classify_host(line), HostFrame::ControlRequest { .. });
        let tokens: Vec<Range<usize>> = cuts.iter().map(|(cut, _)| cut.clone()).collect();
        for string in owners_words(line).into_iter().flat_map(|part| strings(line, part)) {
            let ends = tokens.iter().filter(|t| string.contains(&t.start)).flat_map(|t| [t.start, t.end]).chain([string.end]);
            let mut start = string.start;
            for (n, end) in ends.enumerate() {
                // Every second part is a token.
                let part = std::mem::replace(&mut start, end)..end;
                if n % 2 == 1 || [COMMON, "\\u"].iter().all(|mark| find(&line[part.clone()], mark.as_bytes(), 0).is_none()) {
                    continue;
                }
                let text = Text::read(&line[part.clone()]);
                for found in find_in(&text.text) {
                    let cut_short = request && matches!(found.value, Err(Unfit::Open | Unfit::Unclear));
                    let to = if cut_short { part.end } else { part.start + text.raw(found.to) };
                    cuts.push((part.start + text.raw(found.from)..to, self.credential(found.name, found.value)));
                    if cut_short {
                        break;
                    }
                }
            }
        }
    }

    fn credential(&mut self, name: String, value: Result<Secret<String>, Unfit>) -> Out {
        let credentials = &mut self.puts.credentials;
        let known = credentials.iter().position(|c| c.name == name);
        match (value, known) {
            (Ok(value), Some(at)) => {
                credentials[at].value = value;
                Out::Credential(at)
            }
            (Ok(value), None) if credentials.len() < CREDENTIALS_MAX => {
                credentials.push(PutCredential { name, value, place: Place::Named });
                Out::Credential(credentials.len() - 1)
            }
            (value, _) => {
                self.unfit.push((name, value.err().unwrap_or(Unfit::Many)));
                Out::Unfit(self.unfit.len() - 1)
            }
        }
    }

    /// The line with a text in the place of each one.
    #[must_use]
    pub fn line(&self, said: Said<'_>) -> Vec<u8> {
        let (tokens, credentials) = match said {
            Said::Stored(stored) => (stored.tokens.as_ref().ok(), stored.credentials.is_ok()),
            Said::NotStored | Said::Hidden => (None, false),
        };
        let mut out = self.pieces[0].clone();
        for (what, piece) in self.at.iter().zip(&self.pieces[1..]) {
            let text = match *what {
                Out::Token(_) | Out::More | Out::Broken if matches!(said, Said::Hidden) => "[agent token]".to_string(),
                Out::Credential(_) | Out::Unfit(_) if matches!(said, Said::Hidden) => "[credential]".to_string(),
                Out::Token(i) => match tokens {
                    Some(names) => format!("[agent token {}: stored in this project's .env]", variable(names.get(i).unwrap_or(&self.puts.tokens[i].name))),
                    None => format!("[agent token {}: taken out of this message and not in this project's .env yet]", variable(&self.puts.tokens[i].name)),
                },
                Out::More => format!("[agent token: taken out of this message, which held more than {TAKEN_MAX}]"),
                Out::Broken => "[agent token: taken out of this message, it was not whole]".to_string(),
                Out::Credential(i) if credentials => format!("[credential {}: stored in this project's .env]", self.puts.credentials[i].name),
                Out::Credential(i) => format!("[credential {}: taken out of this message and not in this project's .env yet]", self.puts.credentials[i].name),
                Out::Unfit(i) => format!("[credential {}: taken out of this message, its value cannot be stored]", self.unfit[i].0),
            };
            out.extend_from_slice(text.as_bytes());
            out.extend_from_slice(piece);
        }
        out
    }

    /// What the owner is told of the ones nobody stores.
    #[must_use]
    pub fn left_out(&self) -> Option<String> {
        let of = |what: Out| self.at.iter().filter(|o| **o == what).count();
        let mut notes = Vec::new();
        if of(Out::Broken) > 0 {
            notes.push("ai-env took an agent token out of your message that is not a whole one, so it opens nothing: copy the whole AI_ENV_JWT_ line again.".to_string());
        }
        if of(Out::More) > 0 {
            notes.push(format!("your message held more than {TAKEN_MAX} agent tokens: ai-env took them all out and stores the first {TAKEN_MAX}."));
        }
        if !self.unfit.is_empty() {
            // The same words may stand in two fields of a line: each is named once.
            let mut each: Vec<String> = Vec::new();
            for one in self.unfit.iter().map(|(name, why)| format!("{name} ({why})")) {
                if !each.contains(&one) {
                    each.push(one);
                }
            }
            notes.push(format!("ai-env took a credential out of your message and did not store it: {}. A credential is a line of its own, its value in quotes.", each.join(", ")));
        }
        (!notes.is_empty()).then(|| notes.join(" "))
    }
}

/// The parts of a host line whose texts are the owner's words: all of it, but of an answer to the CLI only the reason of a
/// refusal, the answers to questions and the comments on a plan. The rest of such an answer is what the agent asked for, such
/// as the text of a file it is about to write, and goes back as it came.
fn owners_words(line: &[u8]) -> Vec<Range<usize>> {
    #[derive(Deserialize)]
    struct Line<'a> {
        #[serde(borrow, default)]
        response: Option<Outer<'a>>,
    }
    #[derive(Deserialize)]
    struct Outer<'a> {
        #[serde(borrow, default)]
        response: Option<Answer<'a>>,
    }
    #[derive(Deserialize)]
    struct Answer<'a> {
        #[serde(borrow, default)]
        message: Option<&'a RawValue>,
        /// What the owner typed of `message`, once more.
        #[serde(borrow, default, rename = "typedFeedback")]
        typed: Option<&'a RawValue>,
        #[serde(borrow, default, rename = "updatedInput")]
        input: Option<Input<'a>>,
    }
    #[derive(Deserialize)]
    struct Input<'a> {
        #[serde(borrow, default)]
        answers: Option<&'a RawValue>,
        #[serde(borrow, default)]
        annotations: Option<&'a RawValue>,
        /// The comments on an approved plan: as one text, and each.
        #[serde(borrow, default, rename = "userFeedback")]
        feedback: Option<&'a RawValue>,
        #[serde(borrow, default, rename = "userComments")]
        comments: Option<&'a RawValue>,
    }
    let all = 0..line.len();
    if !matches!(classify_host(line), HostFrame::ControlResponse { .. }) {
        return vec![all];
    }
    let Ok(Line { response }) = serde_json::from_slice::<Line<'_>>(line) else { return vec![all] };
    let Some(answer) = response.and_then(|r| r.response) else { return Vec::new() };
    let input = answer.input.map(|i| [i.answers, i.annotations, i.feedback, i.comments]).unwrap_or_default();
    // Each is a slice of the line.
    let place = |raw: &RawValue| raw.get().as_ptr() as usize - line.as_ptr() as usize;
    [answer.message, answer.typed].into_iter().chain(input).flatten().map(|raw| place(raw)..place(raw) + raw.get().len()).collect()
}

/// The JSON strings in `part` of `line`, without their quotes. A key is left out: of an answer it is the agent's question.
fn strings(line: &[u8], part: Range<usize>) -> Vec<Range<usize>> {
    let (mut out, mut i, mut open) = (Vec::new(), part.start, None);
    while i < part.end {
        match (line[i], open) {
            (b'\\', Some(_)) => i += 1,
            (b'"', None) => open = Some(i + 1),
            (b'"', Some(start)) => {
                let key = line[i + 1..part.end].iter().find(|b| !b.is_ascii_whitespace()) == Some(&b':');
                out.extend((!key).then_some(start..i));
                open = None;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// How many characters of a token (its dots too) `rest` starts with.
fn part_len(rest: &[u8]) -> usize {
    rest.iter().take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')).count()
}

/// The length of the line ends and spaces at `line[i..]`, as they stand in a JSON string.
fn blank_len(line: &[u8], i: usize) -> usize {
    let mut end = i;
    loop {
        match line.get(end..).unwrap_or_default() {
            [b' ', ..] => end += 1,
            [b'\\', b'n' | b'r' | b't', ..] => end += 2,
            _ => return end - i,
        }
    }
}

/// The token whose first character is `line[start]`, and where it ends. Line ends and spaces inside it are left out; the words
/// or the token behind a cut one are not its next part ([`PART_MIN`]).
fn token_at(line: &[u8], start: usize) -> Option<(Secret<String>, usize)> {
    let mut token = String::with_capacity(TOKEN_MAX);
    // The lengths of the segments read so far.
    let (mut dots, mut segment) = (0, 0);
    let mut i = start;
    while i < line.len() && token.len() < TOKEN_MAX {
        match line[i] {
            b @ (b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_') => {
                token.push(char::from(b));
                segment += 1;
                i += 1;
                if dots == 2 && segment == SIGNATURE_CHARS {
                    return peek(&token).is_ok().then(|| (Secret::new(token), i));
                }
                if dots == 0 && segment > HEADER_CHARS {
                    return None;
                }
            }
            b'.' if dots < 2 && segment > 0 && (dots == 1 || segment == HEADER_CHARS) => {
                token.push('.');
                (dots, segment) = (dots + 1, 0);
                i += 1;
            }
            _ => {
                let blank = blank_len(line, i);
                let next = line.get(i + blank..).unwrap_or_default();
                let part = part_len(next);
                let fits = if dots == 2 {
                    let (part, lacks) = (next.iter().take(part).take_while(|b| **b != b'.').count(), SIGNATURE_CHARS - segment);
                    part == lacks || (PART_MIN..lacks).contains(&part)
                } else {
                    part >= PART_MIN
                };
                // Another token behind a cut one: its dots end this.
                if blank == 0 || !fits {
                    return None;
                }
                i += blank;
            }
        }
    }
    None
}

/// Where the token that starts at `line[start]` and is not whole ends: its last long part. `None` when what starts there is no
/// agent token, or only a piece of the header, which is the same in all of a key's tokens.
fn broken_at(line: &[u8], start: usize) -> Option<usize> {
    use base64::Engine as _;
    // The header's first 48 bytes are the same in every token.
    let head = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(r#"{"alg":"ML-DSA-65","typ":"ai-env-agent+jwt","kid""#.as_bytes().get(..48).unwrap_or_default());
    let (mut text, mut end) = (Vec::new(), start);
    let mut next = Some(start);
    while let Some(at) = next {
        end = at + part_len(&line[at..]);
        if text.len() < head.len() {
            text.extend_from_slice(&line[at..end]);
            let known = text.len().min(head.len());
            if text[..known] != head.as_bytes()[..known] {
                return None;
            }
        }
        next = next_part(line, end);
    }
    (text.len() >= head.len()).then_some(end)
}

/// Where the next long part of the token that breaks off before `line[i]` starts, within the same JSON string. Another token
/// is none.
fn next_part(line: &[u8], mut i: usize) -> Option<usize> {
    let (limit, payload) = (i + BETWEEN_MAX, line[i - 1] == b'.');
    while i < line.len() && i < limit {
        match line[i] {
            b'"' => return None,
            b'\\' => i += if line.get(i + 1) == Some(&b'u') { 6 } else { 2 },
            _ => match part_len(&line[i..]) {
                0 => i += 1,
                n if n >= LONG_PART_MIN => return (payload || !line[i..].starts_with(START)).then_some(i),
                n => i += n,
            },
        }
    }
    None
}

/// Where the assignment `AI_ENV_JWT_NAME=` before the token at `start` begins, at `floor` at the earliest, and its name;
/// `start` itself and no name for a bare token.
fn assignment_before(line: &[u8], start: usize, floor: usize) -> (usize, Option<String>) {
    let bare = (start, None);
    let before = &line[floor..start];
    let spaces = |s: &[u8]| s.iter().rev().take_while(|b| **b == b' ').count();
    let mut rest = before;
    rest = rest.strip_suffix(b"\\\"").or_else(|| rest.strip_suffix(b"'")).unwrap_or(rest);
    rest = &rest[..rest.len() - spaces(rest)];
    let Some(mut rest) = rest.strip_suffix(b"=") else { return bare };
    rest = &rest[..rest.len() - spaces(rest)];
    let word = rest.iter().rev().take_while(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || **b == b'_').count();
    let (head, word) = rest.split_at(rest.len() - word);
    let Some(name) = std::str::from_utf8(word).ok().and_then(|w| w.strip_prefix(PREFIX)).filter(|n| valid_name(n)) else { return bare };
    let head = head.strip_suffix(b"export ").unwrap_or(head);
    (floor + head.len(), Some(name.to_string()))
}

/// The length of the quote after a token that ends at `end`, when one like it stands right before it at `start`. `begin`:
/// where what is taken out begins (a bare token's quotes stay in the message).
fn quote_len(line: &[u8], end: usize, begin: usize, start: usize) -> usize {
    let quoted = |q: &[u8]| begin < start && line[begin..start].ends_with(q) && line[end..].starts_with(q);
    [&b"\\\""[..], b"'"].into_iter().find(|q| quoted(q)).map_or(0, <[u8]>::len)
}

/// Where `what` stands in `line` first, from `from` on.
fn find(line: &[u8], what: &[u8], from: usize) -> Option<usize> {
    line.get(from..)?.windows(what.len()).position(|w| w == what).map(|i| from + i)
}
