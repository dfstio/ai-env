//! DynamoDB: one table with the keys `pk` and `sk`, and the five calls that the messenger's role may make on it. Of the
//! expressions it knows what `contract.md` section 4 needs: conditions joined by AND, and SET and REMOVE of whole attributes.
//! Whatever it does not know it refuses and says so, so that nothing is ignored in silence.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde_json::{json, Map, Value};

use super::sign::Wrong;
use super::{Refusal, TABLE};

/// What the role may do with the table (`MESSENGER_TABLE_ACTIONS` in infra/policies.ts). A transaction needs the rights of
/// its parts and none of its own.
pub const ACTIONS: [&str; 4] = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:UpdateItem"];

const ITEM_MAX: usize = 400 * 1024;
const TRANSACTION_MAX: usize = 4 * 1024 * 1024;
const PAGE_MAX: usize = 1024 * 1024;
const ACTIONS_MAX: usize = 100;
/// How long a transaction's token is known, seconds.
const TOKEN_S: u64 = 600;

type Item = BTreeMap<String, Attr>;
type Key = (String, String);

#[derive(Debug, Clone, PartialEq)]
enum Attr {
    S(String),
    N(i128),
    Bool(bool),
    Null,
    L(Vec<Attr>),
    M(Item),
}

#[derive(Default)]
pub struct Table {
    items: BTreeMap<Key, Item>,
    /// The transactions' tokens: until when each is known, and what it stood for.
    tokens: HashMap<String, (u64, Value)>,
    /// Transactions are seen in halves from now on, and what no read sees yet.
    pub halves: bool,
    unseen: BTreeMap<Key, Item>,
}

fn refuse(code: &str, message: impl Into<String>) -> Refusal {
    Refusal::new(400, code, message)
}

fn invalid(message: impl Into<String>) -> Refusal {
    refuse("ValidationException", message)
}

/// What DynamoDB says to a request whose signature is wrong.
pub fn unsigned(wrong: Wrong) -> Refusal {
    match wrong {
        Wrong::Unsigned | Wrong::Twice | Wrong::Link(_) | Wrong::LinkOver(_) => refuse("MissingAuthenticationTokenException", "Request is missing Authentication Token"),
        Wrong::Header(what) => refuse("IncompleteSignatureException", what),
        Wrong::UnknownKey | Wrong::OtherToken => refuse("UnrecognizedClientException", "The security token included in the request is invalid."),
        Wrong::Ended => refuse("ExpiredTokenException", "The security token included in the request is expired"),
        Wrong::Skewed => refuse("InvalidSignatureException", "Signature expired or not yet current (15 min.)"),
        Wrong::LeftOut(names) => refuse("InvalidSignatureException", format!("must be a 'SignedHeader' in the AWS Authorization: {names}")),
        Wrong::Signature(canonical) => {
            refuse("InvalidSignatureException", format!("The request signature we calculated does not match the signature you provided. The Canonical String for this request should have been\n{canonical}"))
        }
        Wrong::Payload => unreachable!("only S3 is told the hash of a body"),
    }
}

/// The error as DynamoDB writes it.
pub fn error_body(refusal: &Refusal) -> String {
    let space = match refusal.code.as_str() {
        "ValidationException" => "com.amazon.coral.validate",
        "ThrottlingException" => "com.amazon.coral.availability",
        "AccessDeniedException" | "ExpiredTokenException" | "IncompleteSignatureException" | "InvalidSignatureException" | "MissingAuthenticationTokenException" | "SerializationException"
        | "UnknownOperationException" | "UnrecognizedClientException" => "com.amazon.coral.service",
        _ => "com.amazonaws.dynamodb.v20120810",
    };
    let kind = format!("{space}#{}", refusal.code);
    match &refusal.reasons {
        Some(reasons) => json!({"__type": kind, "CancellationReasons": reasons, "Message": refusal.message}),
        None => json!({"__type": kind, "message": refusal.message}),
    }
    .to_string()
}

/// A transaction that was cancelled: for each of its actions a code, `None` where nothing was wrong, and its text.
pub fn cancelled(reasons: &[(&str, &str)]) -> Refusal {
    let codes: Vec<&str> = reasons.iter().map(|(code, _)| *code).collect();
    let list = reasons.iter().map(|(code, text)| if *code == "None" { json!({"Code": code}) } else { json!({"Code": code, "Message": text}) }).collect();
    let message = format!("Transaction cancelled, please refer cancellation reasons for specific reasons [{}]", codes.join(", "));
    Refusal { reasons: Some(list), ..refuse("TransactionCanceledException", message) }
}

fn may(action: &str, request: &Value) -> Result<(), Refusal> {
    let table = request["TableName"].as_str().ok_or_else(|| invalid("The parameter 'TableName' is required but was not present in the request"))?;
    let action = format!("dynamodb:{action}");
    if ACTIONS.contains(&action.as_str()) && table == TABLE {
        return Ok(());
    }
    Err(refuse("AccessDeniedException", format!("User is not authorized to perform: {action} on resource: {table}")))
}

/// Only these members, so that a member nobody here acts on is seen.
fn members(request: &Value, known: &[&str]) -> Result<(), Refusal> {
    let object = request.as_object().ok_or_else(|| refuse("SerializationException", "not an object"))?;
    match object.keys().find(|k| !known.contains(&k.as_str())) {
        Some(other) => Err(invalid(format!("this stand-in does not know the member {other}"))),
        None => Ok(()),
    }
}

impl Attr {
    /// A value as the protocol writes it: `{"S": "text"}`.
    fn read(value: &Value) -> Result<Attr, Refusal> {
        let wrong = |what: &str| refuse("SerializationException", what);
        let object = value.as_object().ok_or_else(|| wrong("an attribute value is an object"))?;
        let mut parts = object.iter();
        let (Some((kind, value)), None) = (parts.next(), parts.next()) else {
            return Err(invalid("Supplied AttributeValue must contain exactly one of the supported datatypes"));
        };
        Ok(match (kind.as_str(), value) {
            ("S", Value::String(text)) => Attr::S(text.clone()),
            ("N", Value::String(text)) => {
                let digits = text.strip_prefix('-').unwrap_or(text);
                if digits.is_empty() || digits.len() > 38 || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(invalid("The parameter cannot be converted to a numeric value (this stand-in knows whole numbers of up to 38 digits)"));
                }
                Attr::N(text.parse().map_err(|_| invalid("Number overflow"))?)
            }
            ("N", _) => return Err(wrong("NUMBER_VALUE cannot be converted to String")),
            ("BOOL", Value::Bool(yes)) => Attr::Bool(*yes),
            ("NULL", Value::Bool(true)) => Attr::Null,
            ("L", Value::Array(list)) => Attr::L(list.iter().map(Attr::read).collect::<Result<_, _>>()?),
            ("M", map) => Attr::M(read_item(map)?),
            _ => return Err(wrong(&format!("this stand-in does not know this value of the type {kind}"))),
        })
    }

    fn write(&self) -> Value {
        match self {
            Attr::S(text) => json!({"S": text}),
            Attr::N(n) => json!({"N": n.to_string()}),
            Attr::Bool(yes) => json!({"BOOL": yes}),
            Attr::Null => json!({"NULL": true}),
            Attr::L(list) => json!({"L": list.iter().map(Attr::write).collect::<Vec<_>>()}),
            Attr::M(map) => json!({"M": write_item(map)}),
        }
    }

    fn of_plain(value: &Value) -> Attr {
        match value {
            Value::Null => Attr::Null,
            Value::Bool(yes) => Attr::Bool(*yes),
            Value::Number(n) => Attr::N(n.as_i128().expect("whole numbers only")),
            Value::String(text) => Attr::S(text.clone()),
            Value::Array(list) => Attr::L(list.iter().map(Attr::of_plain).collect()),
            Value::Object(map) => Attr::M(map.iter().map(|(n, v)| (n.clone(), Attr::of_plain(v))).collect()),
        }
    }

    fn plain(&self) -> Value {
        match self {
            Attr::S(text) => json!(text),
            Attr::N(n) => i64::try_from(*n).map_or_else(|_| json!(n.to_string()), |n| json!(n)),
            Attr::Bool(yes) => json!(yes),
            Attr::Null => Value::Null,
            Attr::L(list) => list.iter().map(Attr::plain).collect(),
            Attr::M(map) => Value::Object(map.iter().map(|(n, v)| (n.clone(), v.plain())).collect()),
        }
    }

    /// Bytes, as DynamoDB counts them.
    fn size(&self) -> usize {
        match self {
            Attr::S(text) => text.len(),
            Attr::N(n) => n.unsigned_abs().to_string().len().div_ceil(2) + 1 + usize::from(*n < 0),
            Attr::Bool(_) | Attr::Null => 1,
            Attr::L(list) => 3 + list.iter().map(|v| 1 + v.size()).sum::<usize>(),
            Attr::M(map) => 3 + map.len() + size_of(map),
        }
    }
}

fn read_item(value: &Value) -> Result<Item, Refusal> {
    let map = value.as_object().ok_or_else(|| refuse("SerializationException", "a map of attribute values is an object"))?;
    map.iter().map(|(name, value)| Ok((name.clone(), Attr::read(value)?))).collect()
}

fn write_item(item: &Item) -> Value {
    Value::Object(item.iter().map(|(name, value)| (name.clone(), value.write())).collect())
}

fn size_of(item: &Item) -> usize {
    item.iter().map(|(name, value)| name.len() + value.size()).sum()
}

/// The key among an item's attributes.
fn key_of(item: &Item) -> Result<Key, Refusal> {
    let one = |name: &str, most: usize| match item.get(name) {
        None => Err(invalid(format!("One or more parameter values were invalid: Missing the key {name} in the item"))),
        Some(Attr::S(text)) if text.is_empty() => {
            Err(invalid(format!("One or more parameter values are not valid. The AttributeValue for a key attribute cannot contain an empty string value. Key: {name}")))
        }
        Some(Attr::S(text)) if text.len() > most => Err(invalid(format!("One or more parameter values were invalid: the key {name} is longer than {most} bytes"))),
        Some(Attr::S(text)) => Ok(text.clone()),
        Some(_) => Err(invalid(format!("One or more parameter values were invalid: Type mismatch for key {name} expected: S"))),
    };
    Ok((one("pk", 2048)?, one("sk", 1024)?))
}

/// The key alone, as the calls want it that name an item.
fn whole_key(value: &Value) -> Result<Key, Refusal> {
    let item = read_item(value)?;
    if item.len() != 2 {
        return Err(invalid("The provided key element does not match the schema"));
    }
    key_of(&item)
}

fn write_key(key: &Key) -> Value {
    json!({"pk": {"S": key.0}, "sk": {"S": key.1}})
}

/// One part of a condition. All parts must hold.
enum Cond {
    Exists(String),
    Missing(String),
    Compare(Operand, String, Operand),
    Between(Operand, Operand, Operand),
    In(Operand, Vec<Operand>),
}

enum Operand {
    Name(String),
    Value(Attr),
}

impl Operand {
    fn of<'a>(&'a self, item: &'a Item) -> Option<&'a Attr> {
        match self {
            Operand::Name(name) => item.get(name),
            Operand::Value(value) => Some(value),
        }
    }
}

/// Whether the two compare so. Values of two types never do, nor does one that is not there.
fn compares(a: Option<&Attr>, sign: &str, b: Option<&Attr>) -> bool {
    let order = match (a, b) {
        (Some(a), Some(b)) if sign == "=" => return a == b,
        (Some(Attr::S(a)), Some(Attr::S(b))) => a.cmp(b),
        (Some(Attr::N(a)), Some(Attr::N(b))) => a.cmp(b),
        _ => return false,
    };
    match sign {
        "<" => order.is_lt(),
        "<=" => order.is_le(),
        ">" => order.is_gt(),
        _ => order.is_ge(),
    }
}

impl Cond {
    fn holds(&self, item: &Item) -> bool {
        match self {
            Cond::Exists(name) => item.contains_key(name),
            Cond::Missing(name) => !item.contains_key(name),
            Cond::Compare(a, sign, b) => compares(a.of(item), sign, b.of(item)),
            Cond::Between(a, low, high) => compares(a.of(item), ">=", low.of(item)) && compares(a.of(item), "<=", high.of(item)),
            Cond::In(a, list) => list.iter().any(|one| compares(a.of(item), "=", one.of(item))),
        }
    }
}

/// A request's `ExpressionAttributeNames` and `ExpressionAttributeValues`, and which of them its expressions used.
struct Aliases {
    names: BTreeMap<String, String>,
    values: BTreeMap<String, Attr>,
    used: RefCell<BTreeSet<String>>,
}

impl Aliases {
    fn of(request: &Value) -> Result<Aliases, Refusal> {
        let part = |member: &str, sigil: char| -> Result<Map<String, Value>, Refusal> {
            let Some(value) = request.get(member) else { return Ok(Map::new()) };
            let map = value.as_object().ok_or_else(|| refuse("SerializationException", format!("{member} is an object")))?;
            if map.is_empty() {
                return Err(invalid(format!("{member} must not be empty")));
            }
            if !["ConditionExpression", "UpdateExpression", "KeyConditionExpression"].iter().any(|e| request.get(e).is_some()) {
                return Err(invalid(format!("{member} can only be specified when using expressions")));
            }
            match map.keys().find(|k| k.len() < 2 || !k.starts_with(sigil) || !k[1..].bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
                Some(key) => Err(invalid(format!("{member} contains invalid key: Syntax error; key: \"{key}\""))),
                None => Ok(map.clone()),
            }
        };
        let names = part("ExpressionAttributeNames", '#')?;
        let names = names.iter().map(|(k, v)| Ok((k.clone(), v.as_str().ok_or_else(|| refuse("SerializationException", "a name is a string"))?.to_owned()))).collect::<Result<_, Refusal>>()?;
        let values = part("ExpressionAttributeValues", ':')?;
        let values = values.iter().map(|(k, v)| Ok((k.clone(), Attr::read(v)?))).collect::<Result<_, Refusal>>()?;
        Ok(Aliases { names, values, used: RefCell::default() })
    }

    /// After all expressions were read: DynamoDB refuses an alias that none of them names.
    fn all_used(&self) -> Result<(), Refusal> {
        let used = self.used.borrow();
        for (member, mut keys) in [("ExpressionAttributeNames", self.names.keys().collect::<Vec<_>>()), ("ExpressionAttributeValues", self.values.keys().collect())] {
            keys.retain(|k| !used.contains(*k));
            if let Some(key) = keys.first() {
                return Err(invalid(format!("Value provided in {member} unused in expressions: keys: {{{key}}}")));
            }
        }
        Ok(())
    }
}

/// An expression, word by word.
struct Words<'a> {
    member: &'static str,
    words: Vec<String>,
    at: usize,
    aliases: &'a Aliases,
}

impl<'a> Words<'a> {
    /// The expression in this member of the request, if it has one.
    fn of(request: &Value, member: &'static str, aliases: &'a Aliases) -> Result<Option<Words<'a>>, Refusal> {
        let Some(text) = request.get(member) else { return Ok(None) };
        let text = text.as_str().ok_or_else(|| refuse("SerializationException", format!("{member} is a string")))?;
        let mut words: Vec<String> = Vec::new();
        let mut rest = text.trim_start();
        while !rest.is_empty() {
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
            let long = match rest.chars().next() {
                Some('#' | ':') => 1 + rest[1..].find(|c| !word(c)).unwrap_or(rest.len() - 1),
                Some(c) if word(c) => rest.find(|c| !word(c)).unwrap_or(rest.len()),
                Some('<' | '>') if rest[1..].starts_with(['=', '>']) => 2,
                Some(c) => c.len_utf8(),
                None => 0,
            };
            words.push(rest[..long].to_owned());
            rest = rest[long..].trim_start();
        }
        if words.is_empty() {
            return Err(invalid(format!("Invalid {member}: The expression can not be empty;")));
        }
        Ok(Some(Words { member, words, at: 0, aliases }))
    }

    fn peek(&self) -> &str {
        self.words.get(self.at).map_or("", String::as_str)
    }

    fn next(&mut self) -> String {
        self.at += 1;
        self.words.get(self.at - 1).cloned().unwrap_or_default()
    }

    /// Takes the next word if it is this one, in any case.
    fn takes(&mut self, word: &str) -> bool {
        let yes = self.peek().eq_ignore_ascii_case(word);
        self.at += usize::from(yes);
        yes
    }

    fn wants(&mut self, word: &str) -> Result<(), Refusal> {
        if self.takes(word) {
            return Ok(());
        }
        Err(self.syntax())
    }

    fn syntax(&self) -> Refusal {
        let near = self.words[self.at.saturating_sub(1).min(self.words.len())..(self.at + 2).min(self.words.len())].join(" ");
        invalid(format!("Invalid {}: Syntax error (or a form that this stand-in does not know); near: \"{near}\"", self.member))
    }

    fn end(&self) -> Result<(), Refusal> {
        if self.at < self.words.len() {
            return Err(self.syntax());
        }
        Ok(())
    }

    /// An attribute's name, or the alias of one.
    fn name(&mut self) -> Result<String, Refusal> {
        let word = self.next();
        if word.starts_with('#') {
            self.aliases.used.borrow_mut().insert(word.clone());
            let name = self.aliases.names.get(&word).cloned();
            return name.ok_or_else(|| invalid(format!("Invalid {}: An expression attribute name used in the document path is not defined; attribute name: {word}", self.member)));
        }
        if !word.starts_with(|c: char| c.is_ascii_alphabetic()) {
            self.at -= 1;
            return Err(self.syntax());
        }
        if RESERVED.split_whitespace().any(|r| r.eq_ignore_ascii_case(&word)) {
            return Err(invalid(format!("Invalid {}: Attribute name is a reserved keyword; reserved keyword: {word}", self.member)));
        }
        Ok(word)
    }

    fn value(&mut self) -> Result<Attr, Refusal> {
        let word = self.next();
        if !word.starts_with(':') {
            self.at -= 1;
            return Err(self.syntax());
        }
        self.aliases.used.borrow_mut().insert(word.clone());
        let value = self.aliases.values.get(&word).cloned();
        value.ok_or_else(|| invalid(format!("Invalid {}: An expression attribute value used in expression is not defined; attribute value: {word}", self.member)))
    }

    fn operand(&mut self) -> Result<Operand, Refusal> {
        if self.peek().starts_with(':') {
            return self.value().map(Operand::Value);
        }
        self.name().map(Operand::Name)
    }

    /// Conditions joined by AND, each also in parentheses.
    fn conditions(&mut self) -> Result<Vec<Cond>, Refusal> {
        let mut all = Vec::new();
        loop {
            if self.takes("(") {
                all.extend(self.conditions()?);
                self.wants(")")?;
            } else if self.words.get(self.at + 1).is_some_and(|w| w == "(") {
                let function = self.next();
                self.wants("(")?;
                let name = self.name()?;
                self.wants(")")?;
                all.push(match function.as_str() {
                    "attribute_exists" => Cond::Exists(name),
                    "attribute_not_exists" => Cond::Missing(name),
                    _ => return Err(invalid(format!("Invalid {}: Invalid function name (or one that this stand-in does not know); function: {function}", self.member))),
                });
            } else {
                let left = self.operand()?;
                let sign = self.next();
                all.push(match sign.to_ascii_uppercase().as_str() {
                    "=" | "<" | "<=" | ">" | ">=" => Cond::Compare(left, sign, self.operand()?),
                    "BETWEEN" => {
                        let low = self.operand()?;
                        self.wants("AND")?;
                        let high = self.operand()?;
                        if let (Operand::Value(low), Operand::Value(high)) = (&low, &high) {
                            if !compares(Some(low), "<=", Some(high)) {
                                return Err(invalid(format!("Invalid {}: The BETWEEN operator requires upper bound to be greater than or equal to lower bound", self.member)));
                            }
                        }
                        Cond::Between(left, low, high)
                    }
                    "IN" => {
                        self.wants("(")?;
                        let mut list = vec![self.operand()?];
                        while self.takes(",") {
                            list.push(self.operand()?);
                        }
                        self.wants(")")?;
                        Cond::In(left, list)
                    }
                    _ => {
                        self.at -= 1;
                        return Err(self.syntax());
                    }
                });
            }
            if !self.takes("AND") {
                return Ok(all);
            }
        }
    }
}

/// One write, read and checked as far as that goes without the table.
struct Change {
    key: Key,
    when: Vec<Cond>,
    what: What,
}

enum What {
    Put(Item),
    Update { set: Vec<(String, Attr)>, remove: Vec<String> },
}

impl Change {
    /// `action` is `PutItem` or `UpdateItem`; the actions of a transaction look the same.
    fn read(action: &str, request: &Value) -> Result<Change, Refusal> {
        may(action, request)?;
        let own: &[&str] = if action == "PutItem" { &["Item"] } else { &["Key", "UpdateExpression"] };
        members(request, &[&["TableName", "ConditionExpression", "ExpressionAttributeNames", "ExpressionAttributeValues"], own].concat())?;
        let aliases = Aliases::of(request)?;
        let when = match Words::of(request, "ConditionExpression", &aliases)? {
            Some(mut words) => words.conditions().and_then(|all| words.end().map(|()| all))?,
            None => Vec::new(),
        };
        let (key, what) = if action == "PutItem" {
            let item = read_item(&request["Item"])?;
            (key_of(&item)?, What::Put(item))
        } else {
            (whole_key(&request["Key"])?, update(request, &aliases)?)
        };
        aliases.all_used()?;
        Ok(Change { key, when, what })
    }

    /// The item after this write, or the code and the text of why not.
    fn on(&self, old: Option<&Item>) -> Result<Item, (&'static str, &'static str)> {
        let none = Item::new();
        if !self.when.iter().all(|cond| cond.holds(old.unwrap_or(&none))) {
            return Err(("ConditionalCheckFailed", "The conditional request failed"));
        }
        let new = match &self.what {
            What::Put(item) => item.clone(),
            What::Update { set, remove } => {
                let mut item = old.cloned().unwrap_or_else(|| [("pk".to_owned(), Attr::S(self.key.0.clone())), ("sk".to_owned(), Attr::S(self.key.1.clone()))].into());
                item.extend(set.iter().cloned());
                item.retain(|name, _| !remove.contains(name));
                item
            }
        };
        if size_of(&new) > ITEM_MAX {
            return Err(("ValidationError", "Item size to update has exceeded the maximum allowed size"));
        }
        Ok(new)
    }
}

/// What an `UpdateExpression` sets and removes. Without one, an update makes at most an item that has its key alone.
fn update(request: &Value, aliases: &Aliases) -> Result<What, Refusal> {
    let (mut set, mut remove) = (Vec::new(), Vec::new());
    let Some(mut words) = Words::of(request, "UpdateExpression", aliases)? else { return Ok(What::Update { set, remove }) };
    let mut sections = BTreeSet::new();
    while words.at < words.words.len() {
        let section = words.next().to_ascii_uppercase();
        if !sections.insert(section.clone()) {
            return Err(invalid(format!("Invalid UpdateExpression: The \"{section}\" section can only be used once in an update expression;")));
        }
        loop {
            match section.as_str() {
                "SET" => {
                    let name = words.name()?;
                    words.wants("=")?;
                    set.push((name, words.value()?));
                }
                "REMOVE" => remove.push(words.name()?),
                _ => return Err(words.syntax()),
            }
            if !words.takes(",") {
                break;
            }
        }
    }
    let mut paths = BTreeSet::new();
    for name in set.iter().map(|(name, _)| name).chain(&remove) {
        if name == "pk" || name == "sk" {
            return Err(invalid(format!("One or more parameter values were invalid: Cannot update attribute {name}. This attribute is part of the key")));
        }
        if !paths.insert(name) {
            return Err(invalid(format!("Invalid UpdateExpression: Two document paths overlap with each other; must remove or rewrite one of these paths; path: [{name}]")));
        }
    }
    Ok(What::Update { set, remove })
}

impl Table {
    /// One request that is signed well. `short`: a query's page ends after so many items, as if they were a megabyte.
    pub fn call(&mut self, operation: &str, body: &[u8], now: u64, short: Option<usize>) -> Result<Value, Refusal> {
        let request: Value = serde_json::from_slice(body).map_err(|_| refuse("SerializationException", "the body is no JSON"))?;
        match operation {
            "GetItem" => {
                may(operation, &request)?;
                members(&request, &["TableName", "Key", "ConsistentRead"])?;
                let item = self.items.get(&whole_key(&request["Key"])?);
                Ok(item.map_or_else(|| json!({}), |item| json!({"Item": write_item(item)})))
            }
            "Query" => self.query(&request, short),
            "PutItem" | "UpdateItem" => {
                let change = Change::read(operation, &request)?;
                self.settle(&change.key);
                let new = change.on(self.items.get(&change.key)).map_err(|(code, text)| match code {
                    "ConditionalCheckFailed" => refuse("ConditionalCheckFailedException", text),
                    _ => invalid(text),
                })?;
                self.items.insert(change.key, new);
                Ok(json!({}))
            }
            "TransactWriteItems" => self.transact(&request, body.len(), now),
            _ => {
                may(operation, &request)?;
                Err(refuse("UnknownOperationException", ""))
            }
        }
    }

    fn query(&self, request: &Value, short: Option<usize>) -> Result<Value, Refusal> {
        may("Query", request)?;
        members(
            request,
            &["TableName", "KeyConditionExpression", "ExpressionAttributeNames", "ExpressionAttributeValues", "Limit", "ScanIndexForward", "ConsistentRead", "ExclusiveStartKey"],
        )?;
        let aliases = Aliases::of(request)?;
        let member = "KeyConditionExpression";
        let mut words = Words::of(request, member, &aliases)?.ok_or_else(|| invalid("Either the KeyConditions or KeyConditionExpression parameter must be specified in the request."))?;
        let mut conds = words.conditions()?;
        words.end()?;
        aliases.all_used()?;
        // The partition by `=`, and at most one condition on `sk`.
        let on = |cond: &Cond, key: &str| matches!(cond, Cond::Compare(Operand::Name(n), _, Operand::Value(_)) | Cond::Between(Operand::Name(n), Operand::Value(_), Operand::Value(_)) if n == key);
        let place = conds.iter().position(|c| on(c, "pk")).ok_or_else(|| invalid("Query condition missed key schema element: pk"))?;
        let Cond::Compare(_, sign, Operand::Value(Attr::S(pk))) = conds.remove(place) else { return Err(invalid("Query key condition not supported")) };
        if sign != "=" || conds.len() > 1 || conds.iter().any(|c| !on(c, "sk")) {
            return Err(invalid("Query key condition not supported"));
        }
        let empty = |o: &Operand| matches!(o, Operand::Value(Attr::S(text)) if text.is_empty());
        let empty_sk = conds.iter().any(|c| match c {
            Cond::Compare(_, _, value) => empty(value),
            Cond::Between(_, low, high) => empty(low) || empty(high),
            _ => false,
        });
        if pk.is_empty() || empty_sk {
            let key = if pk.is_empty() { "pk" } else { "sk" };
            return Err(invalid(format!("One or more parameter values are not valid. The AttributeValue for a key attribute cannot contain an empty string value. Key: {key}")));
        }
        let limit = match request.get("Limit") {
            None => usize::MAX,
            Some(n) => n.as_u64().filter(|n| *n > 0).ok_or_else(|| invalid("1 validation error detected: 'limit' must have value greater than or equal to 1"))? as usize,
        };
        let forward = request.get("ScanIndexForward").and_then(Value::as_bool).unwrap_or(true);
        let start = request.get("ExclusiveStartKey").filter(|k| !k.is_null()).map(whole_key).transpose()?;
        if start.as_ref().is_some_and(|(start_pk, sk)| *start_pk != pk || !conds.iter().all(|c| c.holds(&[("sk".to_owned(), Attr::S(sk.clone()))].into()))) {
            return Err(invalid("The provided starting key is outside query boundaries based on provided conditions"));
        }

        let mut found: Vec<(&Key, &Item)> = self.items.range((pk.clone(), String::new())..).take_while(|(k, _)| k.0 == pk).filter(|(_, item)| conds.iter().all(|c| c.holds(item))).collect();
        if !forward {
            found.reverse();
        }
        if let Some(start) = &start {
            found.retain(|(key, _)| if forward { *key > start } else { *key < start });
        }
        // A page that is full names its last item, whether another one follows or not.
        let most = limit.min(short.unwrap_or(usize::MAX));
        let (mut items, mut bytes, mut last, mut full) = (Vec::new(), 0, None, false);
        for (key, item) in found {
            bytes += size_of(item);
            full = !items.is_empty() && bytes > PAGE_MAX;
            if full {
                break;
            }
            items.push(write_item(item));
            last = Some(key);
            full = items.len() >= most;
            if full {
                break;
            }
        }
        let mut answer = json!({"Count": items.len(), "ScannedCount": items.len(), "Items": items});
        if let Some(key) = last.filter(|_| full) {
            answer["LastEvaluatedKey"] = write_key(key);
        }
        Ok(answer)
    }

    fn transact(&mut self, request: &Value, size: usize, now: u64) -> Result<Value, Refusal> {
        members(request, &["TransactItems", "ClientRequestToken"])?;
        let actions = request["TransactItems"].as_array().ok_or_else(|| invalid("1 validation error detected: 'transactItems' must not be null"))?;
        if actions.is_empty() || actions.len() > ACTIONS_MAX {
            return Err(invalid("1 validation error detected: 'transactItems' must have length less than or equal to 100 and greater than or equal to 1"));
        }
        if size > TRANSACTION_MAX {
            return Err(invalid("The total size of the request exceeds 4 MB"));
        }
        let mut changes = Vec::new();
        for action in actions {
            let one = action.as_object().filter(|a| a.len() == 1).and_then(|a| a.iter().next());
            let (kind, request) = one.ok_or_else(|| invalid("TransactItems can only contain one of Check, Put, Update or Delete"))?;
            changes.push(match kind.as_str() {
                "Put" => Change::read("PutItem", request)?,
                "Update" => Change::read("UpdateItem", request)?,
                "ConditionCheck" => return Err(may("ConditionCheckItem", request).expect_err("no right of the role")),
                "Delete" => return Err(may("DeleteItem", request).expect_err("no right of the role")),
                other => return Err(invalid(format!("this stand-in does not know the action {other}"))),
            });
        }
        let keys: BTreeSet<&Key> = changes.iter().map(|c| &c.key).collect();
        if keys.len() < changes.len() {
            return Err(invalid("Transaction request cannot include multiple operations on one item"));
        }

        let token = match request.get("ClientRequestToken") {
            None => None,
            Some(token) => Some(token.as_str().filter(|t| (1..=36).contains(&t.len())).ok_or_else(|| invalid("1 validation error detected: 'clientRequestToken' must have length 1 to 36"))?),
        };
        self.tokens.retain(|_, (until, _)| now < *until);
        match token.and_then(|t| self.tokens.get(t)) {
            Some((_, before)) if *before == request["TransactItems"] => {
                self.join();
                return Ok(json!({}));
            }
            Some(_) => return Err(refuse("IdempotentParameterMismatchException", "The request uses the same client token as a previous, but non-identical request")),
            None => {}
        }

        changes.iter().for_each(|c| self.settle(&c.key));
        let results: Vec<_> = changes.iter().map(|c| c.on(self.items.get(&c.key))).collect();
        if results.iter().any(Result::is_err) {
            return Err(cancelled(&results.iter().map(|r| r.as_ref().err().copied().unwrap_or(("None", ""))).collect::<Vec<_>>()));
        }
        let all = changes.into_iter().map(|c| c.key).zip(results.into_iter().flatten());
        let (seen, unseen): (Vec<_>, Vec<_>) = all.partition(|(key, _)| !self.halves || key.0 == "NAMES");
        self.items.extend(seen);
        self.unseen.extend(unseen);
        if let Some(token) = token {
            self.tokens.insert(token.to_owned(), (now + TOKEN_S, request["TransactItems"].clone()));
        }
        Ok(json!({}))
    }

    /// A write comes after the transaction before it, whatever a read sees.
    fn settle(&mut self, key: &Key) {
        self.items.extend(self.unseen.remove_entry(key));
    }

    /// The other halves are seen from now on.
    pub fn join(&mut self) {
        self.items.extend(std::mem::take(&mut self.unseen));
    }

    /// All items of a partition, as plain JSON without their keys.
    pub fn plain(&self, pk: &str) -> Vec<(String, Value)> {
        let rest = |item: &Item| Value::Object(item.iter().filter(|(n, _)| *n != "pk" && *n != "sk").map(|(n, v)| (n.clone(), v.plain())).collect());
        self.items.iter().filter(|(key, _)| key.0 == pk).map(|(key, item)| (key.1.clone(), rest(item))).collect()
    }

    /// Puts an item from plain JSON, whatever was there.
    pub fn place(&mut self, pk: &str, sk: &str, attributes: &Value) {
        let Attr::M(mut item) = Attr::of_plain(attributes) else { panic!("an item's attributes are an object") };
        item.extend([("pk".to_owned(), Attr::S(pk.to_owned())), ("sk".to_owned(), Attr::S(sk.to_owned()))]);
        self.items.insert((pk.to_owned(), sk.to_owned()), item);
    }
}

/// The words that no expression may use as a name, in any case (AWS's developer guide, "Reserved words in DynamoDB").
const RESERVED: &str = "
    ABORT ABSOLUTE ACTION ADD AFTER AGENT AGGREGATE ALL ALLOCATE ALTER ANALYZE AND ANY ARCHIVE ARE ARRAY AS ASC ASCII ASENSITIVE ASSERTION ASYMMETRIC AT ATOMIC ATTACH
    ATTRIBUTE AUTH AUTHORIZATION AUTHORIZE AUTO AVG BACK BACKUP BASE BATCH BEFORE BEGIN BETWEEN BIGINT BINARY BIT BLOB BLOCK BOOLEAN BOTH BREADTH BUCKET BULK BY BYTE CALL
    CALLED CALLING CAPACITY CASCADE CASCADED CASE CAST CATALOG CHAR CHARACTER CHECK CLASS CLOB CLOSE CLUSTER CLUSTERED CLUSTERING CLUSTERS COALESCE COLLATE COLLATION
    COLLECTION COLUMN COLUMNS COMBINE COMMENT COMMIT COMPACT COMPILE COMPRESS CONDITION CONFLICT CONNECT CONNECTION CONSISTENCY CONSISTENT CONSTRAINT CONSTRAINTS CONSTRUCTOR
    CONSUMED CONTINUE CONVERT COPY CORRESPONDING COUNT COUNTER CREATE CROSS CUBE CURRENT CURSOR CYCLE DATA DATABASE DATE DATETIME DAY DEALLOCATE DEC DECIMAL DECLARE DEFAULT
    DEFERRABLE DEFERRED DEFINE DEFINED DEFINITION DELETE DELIMITED DEPTH DEREF DESC DESCRIBE DESCRIPTOR DETACH DETERMINISTIC DIAGNOSTICS DIRECTORIES DISABLE DISCONNECT
    DISTINCT DISTRIBUTE DO DOMAIN DOUBLE DROP DUMP DURATION DYNAMIC EACH ELEMENT ELSE ELSEIF EMPTY ENABLE END EQUAL EQUALS ERROR ESCAPE ESCAPED EVAL EVALUATE EXCEEDED EXCEPT
    EXCEPTION EXCEPTIONS EXCLUSIVE EXEC EXECUTE EXISTS EXIT EXPLAIN EXPLODE EXPORT EXPRESSION EXTENDED EXTERNAL EXTRACT FAIL FALSE FAMILY FETCH FIELDS FILE FILTER FILTERING
    FINAL FINISH FIRST FIXED FLATTERN FLOAT FOR FORCE FOREIGN FORMAT FORWARD FOUND FREE FROM FULL FUNCTION FUNCTIONS GENERAL GENERATE GET GLOB GLOBAL GO GOTO GRANT GREATER
    GROUP GROUPING HANDLER HASH HAVE HAVING HEAP HIDDEN HOLD HOUR IDENTIFIED IDENTITY IF IGNORE IMMEDIATE IMPORT IN INCLUDING INCLUSIVE INCREMENT INCREMENTAL INDEX INDEXED
    INDEXES INDICATOR INFINITE INITIALLY INLINE INNER INNTER INOUT INPUT INSENSITIVE INSERT INSTEAD INT INTEGER INTERSECT INTERVAL INTO INVALIDATE IS ISOLATION ITEM ITEMS
    ITERATE JOIN KEY KEYS LAG LANGUAGE LARGE LAST LATERAL LEAD LEADING LEAVE LEFT LENGTH LESS LEVEL LIKE LIMIT LIMITED LINES LIST LOAD LOCAL LOCALTIME LOCALTIMESTAMP LOCATION
    LOCATOR LOCK LOCKS LOG LOGED LONG LOOP LOWER MAP MATCH MATERIALIZED MAX MAXLEN MEMBER MERGE METHOD METRICS MIN MINUS MINUTE MISSING MOD MODE MODIFIES MODIFY MODULE MONTH
    MULTI MULTISET NAME NAMES NATIONAL NATURAL NCHAR NCLOB NEW NEXT NO NONE NOT NULL NULLIF NUMBER NUMERIC OBJECT OF OFFLINE OFFSET OLD ON ONLINE ONLY OPAQUE OPEN OPERATOR
    OPTION OR ORDER ORDINALITY OTHER OTHERS OUT OUTER OUTPUT OVER OVERLAPS OVERRIDE OWNER PAD PARALLEL PARAMETER PARAMETERS PARTIAL PARTITION PARTITIONED PARTITIONS PATH
    PERCENT PERCENTILE PERMISSION PERMISSIONS PIPE PIPELINED PLAN POOL POSITION PRECISION PREPARE PRESERVE PRIMARY PRIOR PRIVATE PRIVILEGES PROCEDURE PROCESSED PROJECT
    PROJECTION PROPERTY PROVISIONING PUBLIC PUT QUERY QUIT QUORUM RAISE RANDOM RANGE RANK RAW READ READS REAL REBUILD RECORD RECURSIVE REDUCE REF REFERENCE REFERENCES
    REFERENCING REGEXP REGION REINDEX RELATIVE RELEASE REMAINDER RENAME REPEAT REPLACE REQUEST RESET RESIGNAL RESOURCE RESPONSE RESTORE RESTRICT RESULT RETURN RETURNING
    RETURNS REVERSE REVOKE RIGHT ROLE ROLES ROLLBACK ROLLUP ROUTINE ROW ROWS RULE RULES SAMPLE SATISFIES SAVE SAVEPOINT SCAN SCHEMA SCOPE SCROLL SEARCH SECOND SECTION SEGMENT
    SEGMENTS SELECT SELF SEMI SENSITIVE SEPARATE SEQUENCE SERIALIZABLE SESSION SET SETS SHARD SHARE SHARED SHORT SHOW SIGNAL SIMILAR SIZE SKEWED SMALLINT SNAPSHOT SOME SOURCE
    SPACE SPACES SPARSE SPECIFIC SPECIFICTYPE SPLIT SQL SQLCODE SQLERROR SQLEXCEPTION SQLSTATE SQLWARNING START STATE STATIC STATUS STORAGE STORE STORED STREAM STRING STRUCT
    STYLE SUB SUBMULTISET SUBPARTITION SUBSTRING SUBTYPE SUM SUPER SYMMETRIC SYNONYM SYSTEM TABLE TABLESAMPLE TEMP TEMPORARY TERMINATED TEXT THAN THEN THROUGHPUT TIME
    TIMESTAMP TIMEZONE TINYINT TO TOKEN TOTAL TOUCH TRAILING TRANSACTION TRANSFORM TRANSLATE TRANSLATION TREAT TRIGGER TRIM TRUE TRUNCATE TTL TUPLE TYPE UNDER UNDO UNION
    UNIQUE UNIT UNKNOWN UNLOGGED UNNEST UNPROCESSED UNSIGNED UNTIL UPDATE UPPER URL USAGE USE USER USERS USING UUID VACUUM VALUE VALUED VALUES VARCHAR VARIABLE VARIANCE
    VARINT VARYING VIEW VIEWS VIRTUAL VOID WAIT WHEN WHENEVER WHERE WHILE WINDOW WITH WITHIN WITHOUT WORK WRAPPED WRITE YEAR ZONE
";
