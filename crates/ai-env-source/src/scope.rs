//! What an agent token may reach (its scope), and the narrowing a source applies to one call of it.
//!
//! A [`Scope`] names sources and ops with globs, by class: `db` for SQL sources, `logs` for log sources, `url` for every
//! other kind. An entry may narrow its sources further: tables, log units and look-back, HTTP paths. A verifier asks
//! [`Scope::names`] before it looks a source up, [`Scope::grant`] once it knows the source's kind, and the source itself
//! applies the [`Narrow`] it finds in its call's context. The globs of ids and rules live here too, for every crate.

use crate::descriptor::SourceKind;
use crate::names;

/// The longest glob: [`names::NAME_MAX`].
pub const GLOB_MAX: usize = 64;
/// The most `*` in one glob, one table pattern or one path pattern.
pub const GLOB_STARS_MAX: usize = 4;
/// The most entries of one class.
pub const SCOPE_ENTRIES_MAX: usize = 8;
/// The most values of one array in an entry.
pub const SCOPE_VALUES_MAX: usize = 8;
/// The longest table pattern.
pub const TABLE_MAX: usize = 128;
/// The longest unit name.
pub const UNIT_MAX: usize = 256;
/// The longest path pattern.
pub const PATH_MAX: usize = 256;
/// The longest look-back an entry may name: a day.
pub const LOOKBACK_MAX_S: u32 = 86_400;
/// The most log lines an entry may name.
pub const LINES_MAX: u32 = 1_000;
/// The one answer to a call outside its token's scope: it never says what exists.
pub const NOT_GRANTED: &str = "not granted";

/// A character of a name: `[a-z0-9._-]`.
fn name_char(c: u8) -> bool {
    matches!(c, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-')
}

fn stars(s: &str) -> usize {
    s.bytes().filter(|&c| c == b'*').count()
}

/// 1 to 64 characters of the name alphabet plus `*`, at most 4 `*`, starting with `[a-z0-9*]`.
pub fn valid_glob(s: &str) -> bool {
    let b = s.as_bytes();
    matches!(b.first(), Some(b'a'..=b'z' | b'0'..=b'9' | b'*')) && b.len() <= GLOB_MAX && b.iter().all(|&c| name_char(c) || c == b'*') && stars(s) <= GLOB_STARS_MAX
}

/// `*` matches any run of name characters (the empty run too); the glob matches the whole name. An invalid glob, or a
/// name out of the grammar, matches nothing.
pub fn glob_match(glob: &str, name: &str) -> bool {
    valid_glob(glob) && names::check_source_name(name).is_ok() && wild(glob.as_bytes(), name.as_bytes())
}

/// The match itself: every pattern character but `*` matches itself; on a mismatch the last `*` takes one more
/// character and the rest is tried again.
fn wild(glob: &[u8], name: &[u8]) -> bool {
    let (mut g, mut n) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        if glob.get(g) == Some(&b'*') {
            star = Some((g, n));
            g += 1;
        } else if glob.get(g) == Some(&name[n]) {
            g += 1;
            n += 1;
        } else if let Some((sg, sn)) = star {
            star = Some((sg, sn + 1));
            g = sg + 1;
            n = sn + 1;
        } else {
            return false;
        }
    }
    glob[g..].iter().all(|&c| c == b'*')
}

/// `<source-glob>/<op-glob>`.
pub fn valid_rule(rule: &str) -> bool {
    rule.split_once('/').is_some_and(|(source, op)| valid_glob(source) && valid_glob(op))
}

/// Both halves of the rule match.
pub fn rule_match(rule: &str, source: &str, op: &str) -> bool {
    valid_rule(rule) && rule.split_once('/').is_some_and(|(s, o)| glob_match(s, source) && glob_match(o, op))
}

/// Whether two globs match a name in common: `meet[i][j]` says whether `a[i..]` and `b[j..]` do, from the ends back. A
/// `*` stands for nothing, or takes the other's next character (two `*` that both take one may each take one fewer, so
/// one of them standing for nothing is enough). The name's own grammar (its first character, its length) is not asked:
/// the answer errs toward yes. An invalid glob meets nothing.
pub fn globs_meet(a: &str, b: &str) -> bool {
    if !valid_glob(a) || !valid_glob(b) {
        return false;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let mut meet = vec![vec![false; b.len() + 1]; a.len() + 1];
    for i in (0..=a.len()).rev() {
        for j in (0..=b.len()).rev() {
            meet[i][j] = match (a.get(i), b.get(j)) {
                (None, None) => true,
                (Some(b'*'), _) => meet[i + 1][j] || (j < b.len() && meet[i][j + 1]),
                (_, Some(b'*')) => meet[i][j + 1] || (i < a.len() && meet[i + 1][j]),
                (Some(x), Some(y)) => x == y && meet[i + 1][j + 1],
                _ => false,
            };
        }
    }
    meet[0][0]
}

/// A log unit's name: 1 to 256 of `[A-Za-z0-9@:._-]`, no pattern character (`journalctl --unit` takes patterns), and no
/// leading `-`.
pub fn valid_unit(s: &str) -> bool {
    !s.is_empty() && s.len() <= UNIT_MAX && !s.starts_with('-') && s.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'@' | b':' | b'.' | b'_' | b'-'))
}

fn table_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'.' | b'-')
}

/// A table pattern: 1 to 128 of `[A-Za-z0-9_$.*-]`, at most 4 `*`.
fn valid_table(s: &str) -> bool {
    !s.is_empty() && s.len() <= TABLE_MAX && s.bytes().all(|c| table_char(c) || c == b'*') && stars(s) <= GLOB_STARS_MAX
}

/// A path that a URL parser takes as written: it starts with `/`, holds only printable ASCII (no blank or control
/// character) and none of `%` (a percent-encoded `..` is one), `\` (a `/` for http), `?` or `#`, and no `..`.
fn plain_path(s: &str) -> bool {
    s.starts_with('/') && s.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'%' | b'\\' | b'?' | b'#')) && !s.contains("..")
}

/// A path pattern: a plain path of 1 to 256 bytes with at most 4 `*`.
fn valid_path_pattern(s: &str) -> bool {
    s.len() <= PATH_MAX && plain_path(s) && stars(s) <= GLOB_STARS_MAX
}

/// Whether `path` is under one of `patterns`, segment by segment: `/v1/status` allows `/v1/status` and `/v1/status/x`,
/// never `/v1/statusx`. A `*` is any run within one segment, but a segment with one matches neither an empty segment nor
/// `.`. A pattern that ends in `/` allows whatever follows it.
pub fn path_allowed(patterns: &[String], path: &str) -> bool {
    plain_path(path) && patterns.iter().any(|p| valid_path_pattern(p) && under(p, path))
}

fn under(pattern: &str, path: &str) -> bool {
    let (want, have): (Vec<&str>, Vec<&str>) = (pattern.split('/').collect(), path.split('/').collect());
    want.len() <= have.len()
        && want.iter().enumerate().all(|(i, w)| match have[i] {
            _ if w.is_empty() && i + 1 == want.len() => true,
            h if w.contains('*') => !h.is_empty() && h != "." && wild(w.as_bytes(), h.as_bytes()),
            h => *w == h,
        })
}

/// What a token may reach: 0 to 8 entries a class, at least one in all.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scope {
    /// SQL sources.
    pub db: Vec<DbEntry>,
    /// Log sources.
    pub logs: Vec<LogsEntry>,
    /// Every other kind: HTTP and gRPC APIs, metrics, host stats.
    pub url: Vec<UrlEntry>,
}

/// SQL sources and ops, and the tables they may read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DbEntry {
    /// A source glob.
    pub source: String,
    /// Op globs.
    pub ops: Vec<String>,
    /// Table patterns; absent: every table the source serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tables: Option<Vec<String>>,
}

/// Log sources and ops, and how much of them they may read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogsEntry {
    /// A source glob.
    pub source: String,
    /// Op globs.
    pub ops: Vec<String>,
    /// Unit names, by equality; absent: every unit the source serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub units: Option<Vec<String>>,
    /// How far back, in seconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookback_s: Option<u32>,
    /// How many lines a call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lines: Option<u32>,
}

/// Sources of any other kind and ops, and the paths of an HTTP API they may read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UrlEntry {
    /// A source glob.
    pub source: String,
    /// Op globs.
    pub ops: Vec<String>,
    /// Path patterns, on HTTP APIs only; absent: every path the source serves.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paths: Option<Vec<String>>,
}

/// What the entry that granted a call holds it to. The default narrows nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Narrow {
    /// [`DbEntry::tables`].
    pub tables: Option<Vec<String>>,
    /// [`LogsEntry::units`].
    pub units: Option<Vec<String>>,
    /// [`LogsEntry::lookback_s`].
    pub lookback_s: Option<u32>,
    /// [`LogsEntry::lines`].
    pub lines: Option<u32>,
    /// [`UrlEntry::paths`].
    pub paths: Option<Vec<String>>,
}

/// One array of an entry: 1 to 8 values of `valid`'s grammar, none twice.
fn check_values(at: &str, field: &str, what: &str, values: &[String], valid: impl Fn(&str) -> bool) -> Result<(), String> {
    if values.is_empty() || values.len() > SCOPE_VALUES_MAX {
        return Err(format!("{at}.{field}: {} values, not 1 to {SCOPE_VALUES_MAX}", values.len()));
    }
    for (i, v) in values.iter().enumerate() {
        if !valid(v) {
            return Err(format!("{at}.{field}[{i}]: not {what}"));
        }
        if let Some(first) = values[..i].iter().position(|w| w == v) {
            return Err(format!("{at}.{field}[{i}]: repeats {field}[{first}]"));
        }
    }
    Ok(())
}

fn check_names(at: &str, source: &str, ops: &[String]) -> Result<(), String> {
    if !valid_glob(source) {
        return Err(format!("{at}.source: not a glob"));
    }
    check_values(at, "ops", "a glob", ops, valid_glob)
}

fn check_number(at: &str, field: &str, value: Option<u32>, max: u32) -> Result<(), String> {
    match value {
        Some(v) if v == 0 || v > max => Err(format!("{at}.{field}: not 1 to {max}")),
        _ => Ok(()),
    }
}

impl Scope {
    /// Every grammar and cap above, `db`, `logs` and `url` in turn; the first fault, by its field, never with a value.
    pub fn check(&self) -> Result<(), String> {
        let count = |class: &str, n: usize| if n > SCOPE_ENTRIES_MAX { Err(format!("{class}: {n} entries, over {SCOPE_ENTRIES_MAX}")) } else { Ok(()) };
        count("db", self.db.len())?;
        for (i, e) in self.db.iter().enumerate() {
            let at = format!("db[{i}]");
            check_names(&at, &e.source, &e.ops)?;
            e.tables.iter().try_for_each(|t| check_values(&at, "tables", "a table pattern", t, valid_table))?;
        }
        count("logs", self.logs.len())?;
        for (i, e) in self.logs.iter().enumerate() {
            let at = format!("logs[{i}]");
            check_names(&at, &e.source, &e.ops)?;
            e.units.iter().try_for_each(|u| check_values(&at, "units", "a unit name", u, valid_unit))?;
            check_number(&at, "lookback_s", e.lookback_s, LOOKBACK_MAX_S)?;
            check_number(&at, "lines", e.lines, LINES_MAX)?;
        }
        count("url", self.url.len())?;
        for (i, e) in self.url.iter().enumerate() {
            let at = format!("url[{i}]");
            check_names(&at, &e.source, &e.ops)?;
            e.paths.iter().try_for_each(|p| check_values(&at, "paths", "a path pattern", p, valid_path_pattern))?;
        }
        if self.db.is_empty() && self.logs.is_empty() && self.url.is_empty() {
            return Err("no entry in db, logs and url".to_string());
        }
        Ok(())
    }

    fn entries(&self) -> impl Iterator<Item = (&String, &Vec<String>)> {
        self.db.iter().map(|e| (&e.source, &e.ops)).chain(self.logs.iter().map(|e| (&e.source, &e.ops))).chain(self.url.iter().map(|e| (&e.source, &e.ops)))
    }

    /// Whether an entry of any class names `source` and `op`: asked before the source is looked up, so a refusal says
    /// nothing of what exists.
    pub fn names(&self, source: &str, op: &str) -> bool {
        self.entries().any(|(s, ops)| hits(s, ops, source, op))
    }

    /// The one source that every entry of the scope names, in full. None when there are two, or a `*`: whoever holds such a
    /// token, as a worker does that answers its call, could ask another source with it.
    pub fn one_source(&self) -> Option<&str> {
        let mut named = self.entries().map(|(source, _)| source.as_str());
        let first = named.next().filter(|source| !source.contains('*'))?;
        named.all(|source| source == first).then_some(first)
    }

    /// What the scope grants of `source`, whose kind on the wire is `kind`: the first entry of the kind's class that names
    /// `source` and `op` decides alone, so a wider entry after it widens nothing. None without one, for `paths` on
    /// anything but an HTTP API, and for a narrowing that the source does not apply (`honors_scope` false).
    pub fn grant(&self, kind: i32, honors_scope: bool, source: &str, op: &str) -> Option<Narrow> {
        let narrow = if kind == SourceKind::Sql.wire() {
            let e = self.db.iter().find(|e| hits(&e.source, &e.ops, source, op))?;
            Narrow { tables: e.tables.clone(), ..Narrow::default() }
        } else if kind == SourceKind::Logs.wire() {
            let e = self.logs.iter().find(|e| hits(&e.source, &e.ops, source, op))?;
            Narrow { units: e.units.clone(), lookback_s: e.lookback_s, lines: e.lines, ..Narrow::default() }
        } else {
            let e = self.url.iter().find(|e| hits(&e.source, &e.ops, source, op))?;
            if e.paths.is_some() && kind != SourceKind::HttpApi.wire() {
                return None;
            }
            Narrow { paths: e.paths.clone(), ..Narrow::default() }
        };
        (narrow.is_empty() || honors_scope).then_some(narrow)
    }

    /// Its `source/op` rules, sorted, each once: the ceiling a key needs to sign it.
    pub fn rules(&self) -> Vec<String> {
        let mut rules: Vec<String> = self.entries().flat_map(|(s, ops)| ops.iter().map(move |op| format!("{s}/{op}"))).collect();
        rules.sort();
        rules.dedup();
        rules
    }
}

fn hits(source_glob: &str, op_globs: &[String], source: &str, op: &str) -> bool {
    glob_match(source_glob, source) && op_globs.iter().any(|glob| glob_match(glob, op))
}

impl Narrow {
    /// Whether it narrows nothing.
    pub fn is_empty(&self) -> bool {
        *self == Narrow::default()
    }

    /// Whether the call may read the table `name`, as the source parsed it. `*` is any run, dots too: `shop.*` is one
    /// schema, `shop*` is `shop_admin.users` as well.
    pub fn table(&self, name: &str) -> bool {
        let plain = !name.is_empty() && name.bytes().all(table_char);
        self.tables.as_ref().is_none_or(|patterns| plain && patterns.iter().any(|p| valid_table(p) && wild(p.as_bytes(), name.as_bytes())))
    }

    /// Whether the call may read the unit `name`.
    pub fn unit(&self, name: &str) -> bool {
        self.units.as_ref().is_none_or(|units| units.iter().any(|u| u == name))
    }

    /// Whether the call may read `path`.
    pub fn path(&self, path: &str) -> bool {
        self.paths.as_ref().is_none_or(|patterns| path_allowed(patterns, path))
    }

    /// The look-back of a call that asked `asked` seconds; none if that is over the entry's. With nothing asked, the
    /// smaller of the source's default and the entry's.
    pub fn lookback_for(&self, asked: Option<u32>, default: u32) -> Option<u32> {
        capped(asked, default, self.lookback_s)
    }

    /// The lines of a call, as [`Narrow::lookback_for`].
    pub fn lines_for(&self, asked: Option<u32>, default: u32) -> Option<u32> {
        capped(asked, default, self.lines)
    }
}

fn capped(asked: Option<u32>, default: u32, cap: Option<u32>) -> Option<u32> {
    match (asked, cap) {
        (Some(a), Some(c)) => (a <= c).then_some(a),
        (Some(a), None) => Some(a),
        (None, c) => Some(c.map_or(default, |c| c.min(default))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    fn db(source: &str, ops: &[&str], tables: Option<&[&str]>) -> DbEntry {
        DbEntry { source: source.into(), ops: strings(ops), tables: tables.map(strings) }
    }

    fn logs(source: &str, ops: &[&str]) -> LogsEntry {
        LogsEntry { source: source.into(), ops: strings(ops), units: None, lookback_s: None, lines: None }
    }

    fn url(source: &str, ops: &[&str], paths: Option<&[&str]>) -> UrlEntry {
        UrlEntry { source: source.into(), ops: strings(ops), paths: paths.map(strings) }
    }

    const SQL: i32 = SourceKind::Sql.wire();
    const HTTP: i32 = SourceKind::HttpApi.wire();
    const GRPC: i32 = SourceKind::GrpcApi.wire();
    const LOGS: i32 = SourceKind::Logs.wire();

    /// J-T300: each cap at its limit and one over, each grammar, every text, none with a value.
    #[test]
    fn a_scope_is_held_to_its_grammar() {
        let refused = |s: Scope| s.check().expect_err("refused");
        let one = |e: DbEntry| Scope { db: vec![e], ..Scope::default() };
        assert_eq!(refused(Scope::default()), "no entry in db, logs and url");

        let many = |n: usize| (0..n).map(|i| format!("v{i}")).collect::<Vec<_>>();
        for n in [1, SCOPE_ENTRIES_MAX] {
            let entries = |n| (0..n).map(|_| db("a", &["b"], None)).collect::<Vec<_>>();
            assert_eq!(Scope { db: entries(n), ..Scope::default() }.check(), Ok(()));
        }
        assert_eq!(refused(Scope { db: (0..9).map(|_| db("a", &["b"], None)).collect(), ..Scope::default() }), "db: 9 entries, over 8");
        assert_eq!(refused(Scope { logs: (0..9).map(|_| logs("a", &["b"])).collect(), ..Scope::default() }), "logs: 9 entries, over 8");
        assert_eq!(refused(Scope { url: (0..9).map(|_| url("a", &["b"], None)).collect(), ..Scope::default() }), "url: 9 entries, over 8");
        assert_eq!(one(DbEntry { ops: many(8), ..db("a", &[], None) }).check(), Ok(()));
        assert_eq!(refused(one(DbEntry { ops: many(9), ..db("a", &[], None) })), "db[0].ops: 9 values, not 1 to 8");
        assert_eq!(refused(one(db("a", &[], None))), "db[0].ops: 0 values, not 1 to 8");
        assert_eq!(refused(one(db("Planted", &["b"], None))), "db[0].source: not a glob");
        assert_eq!(refused(one(db("a", &["b", "Planted"], None))), "db[0].ops[1]: not a glob");
        assert_eq!(refused(one(db("a", &["b", "c", "b"], None))), "db[0].ops[2]: repeats ops[0]");

        assert_eq!(one(db("a", &["b"], Some(&["Shop.order$_-*"]))).check(), Ok(()));
        assert_eq!(one(db("a", &["b"], Some(&[&"t".repeat(TABLE_MAX)]))).check(), Ok(()));
        for bad in ["", "a b", "a;b", "a`b", "*****", &"t".repeat(TABLE_MAX + 1)] {
            assert_eq!(refused(one(db("a", &["b"], Some(&[bad])))), "db[0].tables[0]: not a table pattern", "{bad:?}");
        }
        assert_eq!(refused(one(db("a", &["b"], Some(&[])))), "db[0].tables: 0 values, not 1 to 8");

        let log = |e: LogsEntry| Scope { logs: vec![e], ..Scope::default() };
        assert_eq!(log(LogsEntry { units: Some(strings(&["app@1.service", "a:b"])), lookback_s: Some(86_400), lines: Some(1_000), ..logs("a", &["b"]) }).check(), Ok(()));
        assert_eq!(log(LogsEntry { units: Some(vec!["u".repeat(UNIT_MAX)]), ..logs("a", &["b"]) }).check(), Ok(()));
        for bad in ["", "a*", "a?", "[a]", "a b", "-u", &"u".repeat(UNIT_MAX + 1)] {
            assert_eq!(refused(log(LogsEntry { units: Some(strings(&[bad])), ..logs("a", &["b"]) })), "logs[0].units[0]: not a unit name", "{bad:?}");
        }
        for bad in [0, 86_401] {
            assert_eq!(refused(log(LogsEntry { lookback_s: Some(bad), ..logs("a", &["b"]) })), "logs[0].lookback_s: not 1 to 86400");
        }
        for bad in [0, 1_001] {
            assert_eq!(refused(log(LogsEntry { lines: Some(bad), ..logs("a", &["b"]) })), "logs[0].lines: not 1 to 1000");
        }

        let web = |p: &str| Scope { url: vec![url("a", &["b"], Some(&[p]))], ..Scope::default() };
        for good in ["/", "/v1/*/x", "/v1/", &format!("/{}", "p".repeat(PATH_MAX - 1))] {
            assert_eq!(web(good).check(), Ok(()), "{good}");
        }
        for bad in ["", "v1", "/a/../b", "/a%2e", "/a?b", "/a#b", "/a\\b", "/a b", "/*/*/*/*/*", &format!("/{}", "p".repeat(PATH_MAX))] {
            assert_eq!(refused(web(bad)), "url[0].paths[0]: not a path pattern", "{bad:?}");
        }
        assert_eq!(refused(Scope { url: vec![url("a", &["b"], None), url("a", &["b"], Some(&["/a", "/a"]))], ..Scope::default() }), "url[1].paths[1]: repeats paths[0]");
    }

    /// J-T301: by name before the lookup, by kind after it; the first entry decides alone.
    #[test]
    fn a_scope_grants_by_name_then_by_kind() {
        let scope = Scope {
            db: vec![db("shop-db", &["query"], Some(&["shop.order*"])), db("shop-*", &["*"], None)],
            logs: vec![LogsEntry { lookback_s: Some(3600), ..logs("shop-logs", &["tail"]) }],
            url: vec![url("shop-api", &["get"], Some(&["/v1/orders/*"])), url("prices", &["*"], None)],
        };
        assert_eq!(scope.check(), Ok(()));
        for (source, op) in [("shop-db", "query"), ("shop-db", "exec"), ("shop-logs", "tail"), ("shop-api", "get"), ("prices", "any")] {
            assert!(scope.names(source, op), "{source}/{op}");
        }
        for (source, op) in [("other-db", "query"), ("price", "get"), ("Shop-db", "query"), ("prices", "")] {
            assert!(!scope.names(source, op), "{source}/{op}");
        }
        // The first entry that names the call decides, though the second would grant it whole.
        assert_eq!(scope.grant(SQL, true, "shop-db", "query"), Some(Narrow { tables: Some(strings(&["shop.order*"])), ..Narrow::default() }));
        assert_eq!(scope.grant(SQL, true, "shop-db", "exec"), Some(Narrow::default()));
        // A narrowing needs a source that applies it; without one there is nothing to apply.
        assert_eq!(scope.grant(SQL, false, "shop-db", "query"), None);
        assert_eq!(scope.grant(SQL, false, "shop-db", "exec"), Some(Narrow::default()));
        assert_eq!(scope.grant(LOGS, true, "shop-logs", "tail"), Some(Narrow { lookback_s: Some(3600), ..Narrow::default() }));
        assert_eq!(scope.grant(LOGS, false, "shop-logs", "tail"), None);
        assert_eq!(scope.grant(HTTP, true, "shop-api", "get"), Some(Narrow { paths: Some(strings(&["/v1/orders/*"])), ..Narrow::default() }));
        assert_eq!(scope.grant(GRPC, true, "shop-api", "get"), None, "paths on another kind");
        for kind in [HTTP, GRPC, SourceKind::Metrics.wire(), SourceKind::HostStats.wire(), SourceKind::Other.wire(), 0, 99] {
            assert_eq!(scope.grant(kind, false, "prices", "any"), Some(Narrow::default()), "kind {kind}");
        }
        for kind in [SQL, LOGS] {
            assert_eq!(scope.grant(kind, true, "prices", "any"), None, "a url entry reaches no source of kind {kind}");
        }
        assert_eq!(scope.grant(HTTP, true, "shop-db", "query"), None, "a db entry reaches no HTTP API");
        assert_eq!(scope.rules(), ["prices/*", "shop-*/*", "shop-api/get", "shop-db/query", "shop-logs/tail"]);
        assert!(scope.rules().iter().all(|r| valid_rule(r)));
    }

    #[test]
    fn a_scope_of_one_source_names_it_in_full() {
        let of = |url: Vec<UrlEntry>| Scope { url, ..Scope::default() };
        let (a, b) = (url("shop-api", &["get"], None), url("shop-api", &["list", "*"], Some(&["/v1/*"])));
        assert_eq!(of(vec![a.clone()]).one_source(), Some("shop-api"));
        assert_eq!(Scope { logs: vec![logs("shop-api", &["tail"])], ..of(vec![a.clone(), b]) }.one_source(), Some("shop-api"), "one source, however often");
        for other in ["shop-db", "shop-*", "*"] {
            assert_eq!(of(vec![a.clone(), url(other, &["get"], None)]).one_source(), None, "{other}");
            assert_eq!(Scope { db: vec![db(other, &["query"], None)], ..of(vec![a.clone()]) }.one_source(), None, "{other} of another class");
        }
        for glob in ["*", "shop-*", "shop-api*"] {
            assert_eq!(of(vec![url(glob, &["get"], None)]).one_source(), None, "{glob}");
        }
        assert_eq!(Scope::default().one_source(), None);
    }

    /// The form a token's claims hold: all three keys, an absent narrowing left out, nothing unknown.
    #[test]
    fn a_scope_has_one_json_form() {
        let scope = Scope { logs: vec![LogsEntry { lines: Some(5), ..logs("a", &["b"]) }], ..Scope::default() };
        let text = r#"{"db":[],"logs":[{"source":"a","ops":["b"],"lines":5}],"url":[]}"#;
        assert_eq!(serde_json::to_string(&scope).expect("json"), text);
        assert_eq!(serde_json::from_str::<Scope>(text).expect("parses"), scope);
        for bad in [r#"{"db":[],"logs":[]}"#, r#"{"db":[],"logs":[],"url":[],"x":[]}"#, r#"{"db":[{"source":"a","ops":["b"],"paths":["/"]}],"logs":[],"url":[]}"#] {
            assert!(serde_json::from_str::<Scope>(bad).is_err(), "{bad}");
        }
    }

    /// J-T302: without `*`, `path_allowed` is the prefix rule the worker template had before it.
    #[test]
    fn a_path_is_allowed_by_whole_segments() {
        fn before(paths: &[String], path: &str) -> bool {
            let plain = path.starts_with('/') && path.bytes().all(|b| b.is_ascii_graphic() && !matches!(b, b'%' | b'\\' | b'?' | b'#')) && !path.contains("..");
            plain && paths.iter().any(|p| path.strip_prefix(p.as_str()).is_some_and(|rest| rest.is_empty() || p.ends_with('/') || rest.starts_with('/')))
        }
        let segments = ["", "a", "ab", "."];
        let mut all = Vec::new();
        for n in 1..=4u32 {
            for mut k in 0..4usize.pow(n) {
                let mut path = String::new();
                for _ in 0..n {
                    path.push('/');
                    path.push_str(segments[k % 4]);
                    k /= 4;
                }
                all.push(path);
            }
        }
        assert_eq!(all.len(), 4 + 16 + 64 + 256);
        for pattern in &all {
            let patterns = [pattern.clone()];
            for path in &all {
                assert_eq!(path_allowed(&patterns, path), before(&patterns, path), "{pattern} {path}");
            }
        }
        let allowed = |pattern: &str, path: &str| path_allowed(&strings(&[pattern]), path);
        for (pattern, path) in [("/v1/*/items", "/v1/7/items"), ("/v1/*/items", "/v1/7/items/3"), ("/v1/o*s", "/v1/orders"), ("/*", "/x"), ("/v1/*", "/v1/a/b"), ("/", "/x/y")] {
            assert!(allowed(pattern, path), "{pattern} allows {path}");
        }
        let refused = [
            ("/v1/*/items", "/v1/7/8/items"),
            ("/v1/*", "/v1"),
            ("/v1/*", "/v1/"),
            ("/v1/*", "/v1/."),
            ("/v1/status", "/v1/statusx"),
            ("/v1", "/v1/../x"),
            ("/v1", "/v1/%2e%2e/x"),
            ("/v1", "/v1/x?y"),
            ("/v1", "v1"),
            ("", "/v1"),
        ];
        for (pattern, path) in refused {
            assert!(!allowed(pattern, path), "{pattern} refuses {path}");
        }
        assert!(path_allowed(&strings(&["/a", "/b"]), "/b/c") && !path_allowed(&[], "/b"));
    }

    /// J-T303: what a source asks its call's narrowing.
    #[test]
    fn a_narrowing_answers_tables_units_paths_and_amounts() {
        let none = Narrow::default();
        assert!(none.is_empty() && none.table("any table; at all") && none.unit("x") && none.path("not a path"));
        assert_eq!((none.lookback_for(None, 60), none.lookback_for(Some(99_999), 60)), (Some(60), Some(99_999)));

        let tables = |p: &[&str]| Narrow { tables: Some(strings(p)), ..Narrow::default() };
        assert!(!tables(&["a"]).is_empty());
        assert!(tables(&["shop*"]).table("shop_admin.users") && !tables(&["shop.*"]).table("shop_admin.users"));
        assert!(tables(&["shop.*"]).table("shop.orders") && !tables(&["shop.*"]).table("Shop.orders"));
        assert!(tables(&["a", "b"]).table("b") && !tables(&["a", "b"]).table("c"));
        for odd in ["", "shop.a b", "shop.`a`", "shop.*"] {
            assert!(!tables(&["*"]).table(odd), "{odd:?}");
        }
        assert!(!tables(&[]).table("a"), "no pattern, no table");

        let units = Narrow { units: Some(strings(&["app.service"])), ..Narrow::default() };
        assert!(units.unit("app.service") && !units.unit("app.servic") && !units.unit("App.service") && !units.unit("*"));
        let paths = Narrow { paths: Some(strings(&["/v1"])), ..Narrow::default() };
        assert!(paths.path("/v1/x") && !paths.path("/v2"));

        let held = Narrow { lookback_s: Some(3600), lines: Some(10), ..Narrow::default() };
        assert_eq!((held.lookback_for(None, 86_400), held.lookback_for(None, 60)), (Some(3600), Some(60)));
        assert_eq!((held.lookback_for(Some(3600), 1), held.lookback_for(Some(3601), 1)), (Some(3600), None));
        assert_eq!((held.lines_for(None, 1000), held.lines_for(Some(10), 1), held.lines_for(Some(11), 1)), (Some(10), Some(10), None));
    }

    /// J-T303: two globs meet when one name matches both.
    #[test]
    fn globs_meet_when_a_name_matches_both() {
        for (a, b) in [("a", "a"), ("a*", "ab"), ("a*", "*b"), ("*", "x"), ("a*c", "ab*"), ("shop-*", "*-db")] {
            assert!(globs_meet(a, b) && globs_meet(b, a), "{a} {b}");
        }
        for (a, b) in [("a", "b"), ("a*", "b*"), ("*a", "*b"), ("a*c", "ab"), ("shop-*", "prices"), ("A", "A"), ("*****", "a"), ("", "")] {
            assert!(!globs_meet(a, b) && !globs_meet(b, a), "{a} {b}");
        }
    }
}
