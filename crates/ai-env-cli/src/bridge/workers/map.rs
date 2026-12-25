//! `ai-env worker import`'s map (microvm61b): where each of a worker's variables comes from, names only.
//!
//! One entry per line; blank lines and `#` comment lines are skipped:
//!
//! ```text
//! <TARGET> <FILE> <SOURCE> required|optional
//! <TARGET> const:<VALUE> required|optional
//! ```
//!
//! `TARGET` is the worker's variable (`canon::NAME_RULE`); `FILE` a dotenv file or an ai-env container,
//! relative to the map's directory, or `-` ([`STDIN`]): standard input, a dotenv text piped in (a file named `-` is
//! `./-`); `SOURCE` a variable of that file; `const:<VALUE>` a fixed value, which must
//! keep `canon::VALUE_RULE`. A target may have several lines: the first that yields a value wins, and a target is
//! required when any of its lines says `required`.
use super::canon::{valid_name, value_fault, NAME_RULE, VALUE_RULE};
use crate::dotenv::is_valid_name;
use zeroize::Zeroizing;

/// The prefix of a fixed value.
pub const CONST_PREFIX: &str = "const:";
/// A `FILE` of exactly this is standard input ([`Origin::Stdin`]).
pub const STDIN: &str = "-";

/// Where one line takes its value from.
pub enum Origin {
    /// A variable of a file, `file` as the map wrote it.
    File { file: String, source: String },
    /// A variable of standard input's dotenv text (a `FILE` of [`STDIN`]).
    Stdin { source: String },
    Const(Zeroizing<String>),
}

/// One line of a map.
pub struct MapLine {
    /// 1-based.
    pub line: usize,
    pub origin: Origin,
    pub required: bool,
}

/// A target and its lines, in the map's order.
pub struct Target {
    pub name: String,
    pub lines: Vec<MapLine>,
}

impl Target {
    /// Required when any of its lines says so.
    #[must_use]
    pub fn required(&self) -> bool {
        self.lines.iter().any(|l| l.required)
    }
}

/// The targets of a map's text, each once in the order it first appears, with its lines in the map's order. `Err`
/// names the line and what is wrong with it, never a value (a `const:` one included).
pub fn parse(text: &str) -> std::result::Result<Vec<Target>, String> {
    let mut targets: Vec<Target> = Vec::new();
    for (i, raw) in text.split('\n').enumerate() {
        let line = i + 1;
        let t = raw.strip_suffix('\r').unwrap_or(raw).trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = t.split_whitespace().collect();
        let shape = || format!("line {line}: expected <TARGET> <FILE> <SOURCE> required|optional, or <TARGET> {CONST_PREFIX}<VALUE> required|optional");
        let (target, origin, word) = match words.as_slice() {
            [target, value, word] if value.starts_with(CONST_PREFIX) => {
                let value = &value[CONST_PREFIX.len()..];
                if let Some(fault) = value_fault(value) {
                    return Err(format!("line {line}: the {CONST_PREFIX} value of {target} {fault} (a value is {VALUE_RULE})"));
                }
                (*target, Origin::Const(Zeroizing::new(value.to_string())), *word)
            }
            [target, file, source, word] if !file.starts_with(CONST_PREFIX) => {
                if !is_valid_name(source) {
                    return Err(format!("line {line}: {source} is not a dotenv variable name (letters, digits and _, not starting with a digit)"));
                }
                let source = (*source).to_string();
                let origin = if *file == STDIN { Origin::Stdin { source } } else { Origin::File { file: (*file).to_string(), source } };
                (*target, origin, *word)
            }
            _ => return Err(shape()),
        };
        if !valid_name(target) {
            return Err(format!("line {line}: {target} is not a worker variable name ({NAME_RULE})"));
        }
        let required = match word {
            "required" => true,
            "optional" => false,
            _ => return Err(shape()),
        };
        let entry = MapLine { line, origin, required };
        match targets.iter_mut().find(|t| t.name == target) {
            Some(t) => t.lines.push(entry),
            None => targets.push(Target { name: target.to_string(), lines: vec![entry] }),
        }
    }
    if targets.is_empty() {
        return Err("it names no target".to_string());
    }
    Ok(targets)
}

/// The sources the lines of `targets` read from standard input, each once, in the map's order: none when no line
/// names [`STDIN`].
#[must_use]
pub fn stdin_sources<'a>(targets: impl IntoIterator<Item = &'a Target>) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for l in targets.into_iter().flat_map(|t| &t.lines) {
        if let Origin::Stdin { source } = &l.origin {
            if !out.contains(&source.as_str()) {
                out.push(source);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(t: &Target) -> Vec<String> {
        t.lines
            .iter()
            .map(|l| match &l.origin {
                Origin::File { file, source } => format!("{file}:{source}"),
                Origin::Stdin { source } => format!("stdin:{source}"),
                Origin::Const(_) => "const".to_string(),
            })
            .collect()
    }

    /// A `FILE` of exactly `-` is standard input, on any number of lines and targets; `./-` (or any other spelling)
    /// is a file. Its `SOURCE` keeps the dotenv name rule, and its lines the grammar.
    #[test]
    fn a_file_of_a_dash_is_standard_input_and_any_other_spelling_a_file() {
        let text = "TOKEN_TARGET - TOKEN required\nTOKEN_TARGET .env TOKEN optional\nOTHER ./- TOKEN required\nAGAIN - TOKEN optional\nTWO - SECOND optional\nDASHES -- TOKEN optional\n";
        let targets = parse(text).unwrap();
        assert_eq!(targets.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["TOKEN_TARGET", "OTHER", "AGAIN", "TWO", "DASHES"]);
        assert_eq!(files(&targets[0]), ["stdin:TOKEN", ".env:TOKEN"]);
        assert_eq!(files(&targets[1]), ["./-:TOKEN"], "./- is a file named -");
        assert_eq!(files(&targets[4]), ["--:TOKEN"], "only a lone - is standard input");
        assert_eq!(targets.iter().map(Target::required).collect::<Vec<_>>(), [true, true, false, false, false]);
        assert_eq!(stdin_sources(&targets), ["TOKEN", "SECOND"], "each source once, in the map's order");
        assert_eq!(stdin_sources(&targets[1..2]), Vec::<&str>::new(), "a file named - is never standard input");
        assert_eq!(stdin_sources(targets.iter().filter(|t| t.name == "TWO")), ["SECOND"]);
        let shape = |n: usize| format!("line {n}: expected <TARGET> <FILE> <SOURCE> required|optional, or <TARGET> const:<VALUE> required|optional");
        for (text, want) in [
            ("A - required\n", shape(1)),
            ("A - B maybe\n", shape(1)),
            ("A - B required extra\n", shape(1)),
            ("A - 1B required\n", "line 1: 1B is not a dotenv variable name (letters, digits and _, not starting with a digit)".to_string()),
            ("a - B required\n", format!("line 1: a is not a worker variable name ({NAME_RULE})")),
        ] {
            assert_eq!(parse(text).err().as_deref(), Some(want.as_str()), "{text:?}");
        }
    }

    /// Comments and blank lines are skipped; a target keeps its lines in order (the first that yields a value
    /// wins at import); required when any line says so; `const:` holds a fixed value.
    #[test]
    fn a_map_lists_each_target_once_with_its_lines_in_order() {
        let text = "# the devnet worker\n\nJWT_READER_DEVNET .env JWT_EXTERNAL required\r\nDB_URL .env.ai DB_URL optional\n  DB_URL ../other.env DATABASE_URL required  \nJWT_READER_DEVNET sealed.env JWT_EXTERNAL optional\nAI_ENV_TIDB_ACCOUNT const:shared required\nOPT const:x optional\n";
        let targets = parse(text).unwrap();
        assert_eq!(targets.iter().map(|t| t.name.as_str()).collect::<Vec<_>>(), ["JWT_READER_DEVNET", "DB_URL", "AI_ENV_TIDB_ACCOUNT", "OPT"]);
        assert_eq!(files(&targets[0]), [".env:JWT_EXTERNAL", "sealed.env:JWT_EXTERNAL"]);
        assert_eq!(files(&targets[1]), [".env.ai:DB_URL", "../other.env:DATABASE_URL"]);
        assert_eq!(targets[1].lines.iter().map(|l| l.line).collect::<Vec<_>>(), [4, 5]);
        assert_eq!(targets.iter().map(Target::required).collect::<Vec<_>>(), [true, true, true, false], "required when any line is");
        let Origin::Const(v) = &targets[2].lines[0].origin else { panic!("const") };
        assert_eq!(v.as_str(), "shared");
    }

    #[test]
    fn a_line_that_breaks_the_grammar_is_refused_naming_it() {
        let shape = |n: usize| format!("line {n}: expected <TARGET> <FILE> <SOURCE> required|optional, or <TARGET> const:<VALUE> required|optional");
        for (text, want) in [
            ("A .env B\n", shape(1)),
            ("A .env B required extra\n", shape(1)),
            ("A .env B maybe\n", shape(1)),
            ("# c\nA const:x\n", shape(2)),
            ("A const:x B required\n", shape(1)),
            ("a .env B required\n", format!("line 1: a is not a worker variable name ({NAME_RULE})")),
            ("A .env 1B required\n", "line 1: 1B is not a dotenv variable name (letters, digits and _, not starting with a digit)".to_string()),
            ("A const: required\n", format!("line 1: the const: value of A is empty (a value is {VALUE_RULE})")),
            ("A const:x$y required\n", format!("line 1: the const: value of A holds a dollar sign (a value is {VALUE_RULE})")),
            ("# nothing\n\n", "it names no target".to_string()),
        ] {
            assert_eq!(parse(text).err().as_deref(), Some(want.as_str()), "{text:?}");
        }
    }
}
