//! The table: five calls of DynamoDB's JSON protocol.

use std::collections::BTreeMap;
use std::sync::Arc;

use http::{Method, StatusCode};
use serde::de::IgnoredAny;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value as Json};

use super::{aside, refused, sha256, Ask, Fault, Inner, Passing, Reply, Service, SMALL};

/// The longest answer: a message's body is below 400 KiB, a page of 100 entries with 20 receivers each below 320.
pub const ANSWER_MAX: usize = 524_288;

/// A value of an item, which JSON holds as DynamoDB writes it: `{"S":"text"}`, `{"N":"12"}`, `{"BOOL":true}`. The messenger
/// writes no other kinds. An attribute of another kind, or a number that is no such number, was written by hand: it is
/// left out of the item that is read, and the rest of the item and of the page stays readable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub enum Value {
    /// A text.
    S(String),
    /// A whole number, never negative.
    #[serde(serialize_with = "number")]
    N(u64),
    /// Yes or no.
    #[serde(rename = "BOOL")]
    Bool(bool),
    /// A list.
    L(Vec<Value>),
    /// Named values.
    M(Item),
}

/// An item, or a part of one.
pub type Item = BTreeMap<String, Value>;

/// An item's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Key {
    /// The partition.
    pub pk: String,
    /// The place in it.
    pub sk: String,
}

/// What must be so for a write to happen. All of a write's conditions must hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum When {
    /// No item has this key.
    New,
    /// The item is there.
    There,
    /// The attribute has this value.
    Is(&'static str, Value),
    /// The item has no such attribute; also when there is no item.
    Lacks(&'static str),
}

/// One write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Write {
    /// The whole item, its key among its attributes.
    Put {
        /// `pk` and `sk` with the rest.
        item: Item,
        /// Its conditions.
        when: Vec<When>,
    },
    /// Some attributes of an item, which is made if it is not there and no condition says otherwise.
    Update {
        /// Which.
        key: Key,
        /// Set these.
        set: Vec<(&'static str, Value)>,
        /// Take these away.
        remove: Vec<&'static str>,
        /// Its conditions.
        when: Vec<When>,
    },
}

/// Why a write did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotWritten {
    /// Conditions did not hold: the places of these writes in the list. Nothing of the list was written.
    Lost(Vec<usize>),
    /// Another transaction was at one of the items: nothing was written, try again.
    Conflict,
    /// Something else. After [`Fault::Unavailable`] it may have been written after all.
    Fault(Fault),
}

/// Items of one partition, in the order of their `sk`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The partition.
    pub pk: String,
    /// The first `sk`, itself included.
    pub from: String,
    /// The last one, itself included.
    pub to: String,
    /// The highest first.
    pub backwards: bool,
    /// At most this many.
    pub limit: u32,
}

/// The answer to a [`Query`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// The items.
    pub items: Vec<Item>,
    /// There can be more behind the last one.
    pub more: bool,
}

/// The table.
#[derive(Clone)]
pub struct Table {
    inner: Arc<Inner>,
}

impl Table {
    pub(super) fn new(inner: Arc<Inner>) -> Table {
        Table { inner }
    }

    /// One item, as it is now (a consistent read).
    pub async fn get(&self, key: &Key) -> Result<Option<Item>, Fault> {
        let ask = json!({ "TableName": self.name(), "Key": key.json(), "ConsistentRead": true });
        Ok(read::<Got>(self.call("GetItem", 0, move || ask.to_string()).await?).await?.item.map(item))
    }

    /// Items of one partition, as they are now. A page of the service may end early, so this may take several.
    pub async fn query(&self, query: &Query) -> Result<Page, Fault> {
        if query.pk.is_empty() || query.from.is_empty() || query.to.is_empty() {
            // DynamoDB knows no empty keys and says so.
            return Err(refused("ValidationException"));
        }
        let mut page = Page { items: Vec::new(), more: true };
        if query.from > query.to {
            // DynamoDB refuses such a range. There is nothing in it.
            return Ok(Page { more: false, ..page });
        }
        let mut after: Option<Item> = None;
        while page.items.len() < query.limit as usize {
            let mut ask = json!({
                "TableName": self.name(),
                "ConsistentRead": true,
                "ScanIndexForward": !query.backwards,
                "Limit": query.limit as usize - page.items.len(),
                "KeyConditionExpression": "#pk = :pk AND #sk BETWEEN :from AND :to",
                "ExpressionAttributeNames": { "#pk": "pk", "#sk": "sk" },
                "ExpressionAttributeValues": { ":pk": { "S": query.pk }, ":from": { "S": query.from }, ":to": { "S": query.to } },
            });
            if let Some(key) = &after {
                ask["ExclusiveStartKey"] = json!(key);
            }
            let found: Found = read(self.call("Query", 0, move || ask.to_string()).await?).await?;
            page.items.extend(found.items.into_iter().map(item));
            let last = found.last.map(item);
            if last.is_none() {
                page.more = false;
                break;
            }
            if last == after {
                return Err(Fault::Malformed);
            }
            after = last;
        }
        Ok(page)
    }

    /// One write.
    pub async fn write(&self, write: Write) -> Result<(), NotWritten> {
        let operation = if matches!(write, Write::Put { .. }) { "PutItem" } else { "UpdateItem" };
        let table = self.name().to_string();
        let reply = self.call(operation, write.texts(), move || write.json(&table).to_string()).await.map_err(unwritten)?;
        if done(&reply)? {
            return Ok(());
        }
        if reply.doubtful {
            // An earlier try brought no answer and may be what the condition of this one met.
            return Err(NotWritten::Fault(Fault::Unavailable));
        }
        Err(match Refusal::of(&reply).name() {
            "ConditionalCheckFailedException" => NotWritten::Lost(vec![0]),
            "TransactionConflictException" => NotWritten::Conflict,
            name => NotWritten::Fault(refused(name)),
        })
    }

    /// All of up to 100 writes to different items, or none. The repeats carry one token, so they count once.
    pub async fn write_all(&self, writes: Vec<Write>) -> Result<(), NotWritten> {
        let table = self.name().to_string();
        let texts = writes.iter().map(Write::texts).sum();
        let ask = move || {
            // Each on its own: the tree of them all would take ten times the memory of the text.
            let items: Vec<String> = writes.into_iter().map(|write| json!({ write.kind(): write.json(&table) }).to_string()).collect();
            format!(r#"{{"ClientRequestToken":"{}","TransactItems":[{}]}}"#, uuid::Uuid::now_v7(), items.join(","))
        };
        let reply = self.call("TransactWriteItems", texts, ask).await.map_err(unwritten)?;
        if done(&reply)? {
            return Ok(());
        }
        // The token says that a refusal for a condition or another transaction is about this list, also at a repeat: if an
        // earlier try had written it, the answer would be yes.
        let refusal = Refusal::of(&reply);
        let lost = refusal.places("ConditionalCheckFailed");
        if !lost.is_empty() {
            return Err(NotWritten::Lost(lost));
        }
        if !refusal.places("TransactionConflict").is_empty() {
            return Err(NotWritten::Conflict);
        }
        Err(NotWritten::Fault(if reply.doubtful { Fault::Unavailable } else { refused(refusal.reason().unwrap_or(refusal.name())) }))
    }

    fn name(&self) -> &str {
        &self.inner.place.table
    }

    /// One call. `texts` is about how many bytes `ask` has to write.
    async fn call(&self, operation: &str, texts: usize, ask: impl FnOnce() -> String + Send + 'static) -> Result<Reply, Fault> {
        let written = move || {
            let body = ask();
            (hex::encode(sha256(body.as_bytes())), body)
        };
        let (hash, body) = aside(texts, written).await?;
        let ask = Ask {
            service: Service::Table,
            method: Method::POST,
            target: "/".into(),
            headers: vec![("content-type", "application/x-amz-json-1.0".into()), ("x-amz-target", format!("DynamoDB_20120810.{operation}"))],
            body: body.into(),
            hash,
            within: SMALL,
            most: ANSWER_MAX,
            pieces: false,
            passing,
        };
        self.inner.call(&ask).await
    }
}

/// A fault of a write that brought no answer to read. One that is out of its form came after the work was done.
fn unwritten(fault: Fault) -> NotWritten {
    NotWritten::Fault(if fault == Fault::Malformed { Fault::Unavailable } else { fault })
}

/// Whether an answer says that a write is done. A good status without DynamoDB's JSON proves nothing.
fn done(reply: &Reply) -> Result<bool, NotWritten> {
    if reply.status != StatusCode::OK {
        return Ok(false);
    }
    let form = serde_json::from_slice::<BTreeMap<String, IgnoredAny>>(&reply.body);
    form.map(|_| true).map_err(|_| NotWritten::Fault(Fault::Unavailable))
}

/// Whether an answer tells of something that can pass.
fn passing(reply: &Reply) -> Option<Passing> {
    if reply.status.is_server_error() {
        return Some(Passing::Doubtful);
    }
    if reply.status == StatusCode::OK {
        return None;
    }
    let refusal = Refusal::of(reply);
    match refusal.name() {
        "ThrottlingException" | "ProvisionedThroughputExceededException" | "RequestLimitExceeded" => Some(Passing::Undone),
        "TransactionCanceledException" if refusal.only_throttled() => Some(Passing::Undone),
        // An earlier try of this call, with the same token, is still at work.
        "TransactionInProgressException" => Some(Passing::Doubtful),
        _ => None,
    }
}

/// The body of a good answer, or the fault that the answer is.
async fn read<T: for<'a> Deserialize<'a> + Send + 'static>(reply: Reply) -> Result<T, Fault> {
    if reply.status != StatusCode::OK {
        return Err(refused(Refusal::of(&reply).name()));
    }
    let body = reply.body;
    aside(body.len(), move || serde_json::from_slice(&body)).await?.map_err(|_| Fault::Malformed)
}

/// The answer to GetItem.
#[derive(Deserialize)]
struct Got {
    #[serde(rename = "Item")]
    item: Option<BTreeMap<String, Attribute>>,
}

/// The answer to Query.
#[derive(Deserialize)]
struct Found {
    #[serde(rename = "Items")]
    items: Vec<BTreeMap<String, Attribute>>,
    #[serde(rename = "LastEvaluatedKey")]
    last: Option<BTreeMap<String, Attribute>>,
}

/// Every kind of value that DynamoDB has.
#[derive(Deserialize)]
enum Attribute {
    S(String),
    N(String),
    #[serde(rename = "BOOL")]
    Bool(bool),
    L(Vec<Attribute>),
    M(BTreeMap<String, Attribute>),
    #[serde(rename = "NULL", alias = "B", alias = "SS", alias = "NS", alias = "BS")]
    Other(IgnoredAny),
}

impl Attribute {
    fn value(self) -> Option<Value> {
        Some(match self {
            Attribute::S(text) => Value::S(text),
            Attribute::N(digits) => Value::N(digits.parse().ok()?),
            Attribute::Bool(yes) => Value::Bool(yes),
            Attribute::L(list) => Value::L(list.into_iter().map(Attribute::value).collect::<Option<_>>()?),
            Attribute::M(map) => Value::M(item(map)),
            Attribute::Other(_) => return None,
        })
    }
}

/// An item without what the messenger has no kind for.
fn item(attributes: BTreeMap<String, Attribute>) -> Item {
    attributes.into_iter().filter_map(|(name, attribute)| Some((name, attribute.value()?))).collect()
}

/// What a refusal says of itself, but for its text.
#[derive(Deserialize, Default)]
struct Refusal {
    #[serde(rename = "__type", default)]
    kind: String,
    /// A cancelled transaction: one for each write, in order.
    #[serde(rename = "CancellationReasons", default)]
    reasons: Vec<Reason>,
}

#[derive(Deserialize)]
struct Reason {
    #[serde(rename = "Code")]
    code: Option<String>,
}

impl Refusal {
    fn of(reply: &Reply) -> Refusal {
        serde_json::from_slice(&reply.body).unwrap_or_default()
    }

    /// Its name, without the service's prefix.
    fn name(&self) -> &str {
        self.kind.rsplit('#').next().unwrap_or_default()
    }

    /// The writes that were cancelled for this reason.
    fn places(&self, code: &str) -> Vec<usize> {
        self.reasons.iter().enumerate().filter(|(_, r)| r.code.as_deref() == Some(code)).map(|(at, _)| at).collect()
    }

    /// The first reason that is one: DynamoDB writes `None` for the other writes.
    fn reason(&self) -> Option<&str> {
        self.reasons.iter().filter_map(|r| r.code.as_deref()).find(|code| *code != "None")
    }

    fn only_throttled(&self) -> bool {
        let known = |code: &str| matches!(code, "None" | "ThrottlingError" | "ProvisionedThroughputExceeded");
        self.reason().is_some() && self.reasons.iter().all(|r| r.code.as_deref().is_none_or(known))
    }
}

impl Key {
    fn json(&self) -> Json {
        json!({ "pk": { "S": self.pk }, "sk": { "S": self.sk } })
    }
}

impl Value {
    /// About its length in JSON.
    fn texts(&self) -> usize {
        match self {
            Value::S(text) => text.len(),
            Value::N(_) | Value::Bool(_) => 0,
            Value::L(values) => values.iter().map(Value::texts).sum(),
            Value::M(item) => item.values().map(Value::texts).sum(),
        }
    }
}

impl Write {
    fn texts(&self) -> usize {
        match self {
            Write::Put { item, .. } => item.values().map(Value::texts).sum(),
            Write::Update { set, .. } => set.iter().map(|(_, value)| value.texts()).sum(),
        }
    }

    /// Its name in a transaction.
    fn kind(&self) -> &'static str {
        match self {
            Write::Put { .. } => "Put",
            Write::Update { .. } => "Update",
        }
    }

    /// The request for it alone, which is also its form in a transaction.
    fn json(&self, table: &str) -> Json {
        let mut words = Words::default();
        let mut ask = Map::from_iter([("TableName".to_string(), json!(table))]);
        let when = match self {
            Write::Put { item, when } => {
                ask.insert("Item".into(), json!(item));
                when
            }
            Write::Update { key, set, remove, when } => {
                ask.insert("Key".into(), key.json());
                let set: Vec<String> = set.iter().map(|(name, value)| format!("{} = {}", words.name(name), words.value(value))).collect();
                let remove: Vec<String> = remove.iter().map(|name| words.name(name)).collect();
                let parts = [("SET", set), ("REMOVE", remove)].into_iter().filter(|(_, list)| !list.is_empty());
                let change: Vec<String> = parts.map(|(word, list)| format!("{word} {}", list.join(", "))).collect();
                if !change.is_empty() {
                    ask.insert("UpdateExpression".into(), json!(change.join(" ")));
                }
                when
            }
        };
        let conditions: Vec<String> = when.iter().map(|when| when.expression(&mut words)).collect();
        if !conditions.is_empty() {
            ask.insert("ConditionExpression".into(), json!(conditions.join(" AND ")));
        }
        // DynamoDB refuses an empty list of either.
        if !words.names.is_empty() {
            ask.insert("ExpressionAttributeNames".into(), words.names.iter().enumerate().map(|(at, name)| (format!("#n{at}"), json!(name))).collect());
        }
        if !words.values.is_empty() {
            ask.insert("ExpressionAttributeValues".into(), words.values.into());
        }
        ask.into()
    }
}

impl When {
    fn expression(&self, words: &mut Words) -> String {
        match self {
            When::New => format!("attribute_not_exists({})", words.name("pk")),
            When::There => format!("attribute_exists({})", words.name("pk")),
            When::Is(name, value) => format!("{} = {}", words.name(name), words.value(value)),
            When::Lacks(name) => format!("attribute_not_exists({})", words.name(name)),
        }
    }
}

/// The names and values of an expression, which itself holds placeholders only: DynamoDB reserves many words, `at`, `size`
/// and `state` among them.
#[derive(Default)]
struct Words {
    names: Vec<&'static str>,
    values: Map<String, Json>,
}

impl Words {
    fn name(&mut self, name: &'static str) -> String {
        let at = self.names.iter().position(|n| *n == name).unwrap_or(self.names.len());
        if at == self.names.len() {
            self.names.push(name);
        }
        format!("#n{at}")
    }

    fn value(&mut self, value: &Value) -> String {
        let place = format!(":v{}", self.values.len());
        self.values.insert(place.clone(), json!(value));
        place
    }
}

/// DynamoDB writes a number as a text.
fn number<S: serde::Serializer>(n: &u64, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(n)
}

#[cfg(test)]
mod tests {
    use super::super::script::{say, table_error, Say, Script, TABLE};
    use super::*;

    fn text(text: &str) -> Value {
        Value::S(text.into())
    }

    fn key() -> Key {
        Key { pk: "BOX#a".into(), sk: "N#1".into() }
    }

    fn update(when: Vec<When>) -> Write {
        Write::Update { key: key(), set: vec![("state", text("handed")), ("open", Value::N(3))], remove: vec!["since", "ttl"], when }
    }

    /// A transaction that DynamoDB cancelled, with these reasons.
    fn cancelled(codes: &[&str]) -> Say {
        let reasons: Vec<Json> = codes.iter().map(|code| if *code == "None" { json!({ "Code": code }) } else { json!({ "Code": code, "Message": "Some text." }) }).collect();
        say(400, json!({ "__type": "com.amazonaws.dynamodb.v20120810#TransactionCanceledException", "CancellationReasons": reasons, "Message": "Some text." }).to_string())
    }

    #[tokio::test]
    async fn an_item_goes_there_and_comes_back_as_it_is() {
        let item: Item = [
            ("pk".to_string(), text("BOX#a")),
            ("sk".to_string(), text("N#1")),
            ("text".to_string(), text("\"\\\u{1}\u{1F600}\n")),
            ("none".to_string(), text("")),
            ("size".to_string(), Value::N(u64::MAX)),
            ("handed".to_string(), Value::Bool(false)),
            ("to".to_string(), Value::L(vec![Value::M([("n".to_string(), Value::N(0))].into()), Value::L(vec![])])),
        ]
        .into();
        let on_the_wire = json!({
            "pk": { "S": "BOX#a" }, "sk": { "S": "N#1" }, "text": { "S": "\"\\\u{1}\u{1F600}\n" }, "none": { "S": "" }, "size": { "N": "18446744073709551615" },
            "handed": { "BOOL": false }, "to": { "L": [{ "M": { "n": { "N": "0" } } }, { "L": [] }] },
        });
        let answer = json!({ "Item": on_the_wire, "ConsumedCapacity": { "TableName": TABLE } }).to_string();
        let script = Script::new(move |n, _| if n == 0 { say(200, "{}") } else { say(200, answer.clone()) }).await;
        script.aws.table().write(Write::Put { item: item.clone(), when: vec![] }).await.unwrap();
        assert_eq!(script.aws.table().get(&key()).await, Ok(Some(item)));
        let heard = script.heard();
        assert_eq!((heard[0].method.as_str(), heard[0].target.as_str(), heard[0].operation()), ("POST", "/", "PutItem"));
        assert_eq!(heard[0].headers["content-type"], "application/x-amz-json-1.0");
        assert_eq!(heard[0].json(), json!({ "TableName": TABLE, "Item": on_the_wire }));
        assert_eq!(heard[1].operation(), "GetItem");
        assert_eq!(heard[1].json(), json!({ "TableName": TABLE, "Key": { "pk": { "S": "BOX#a" }, "sk": { "S": "N#1" } }, "ConsistentRead": true }));
    }

    #[tokio::test]
    async fn every_name_and_value_of_a_write_stands_behind_a_placeholder() {
        let script = Script::new(|_, _| say(200, "{}")).await;
        let table = script.aws.table();
        table.write(update(vec![When::There, When::Is("state", text("stored")), When::Lacks("lifted")])).await.unwrap();
        table.write(Write::Put { item: [("pk".to_string(), text("A"))].into(), when: vec![When::New] }).await.unwrap();
        table.write(Write::Update { key: key(), set: vec![], remove: vec!["at"], when: vec![] }).await.unwrap();
        let heard = script.heard();
        assert_eq!(heard[0].operation(), "UpdateItem");
        let both = json!({ "pk": { "S": "BOX#a" }, "sk": { "S": "N#1" } });
        assert_eq!(
            heard[0].json(),
            json!({
                "TableName": TABLE,
                "Key": both,
                "UpdateExpression": "SET #n0 = :v0, #n1 = :v1 REMOVE #n2, #n3",
                "ConditionExpression": "attribute_exists(#n4) AND #n0 = :v2 AND attribute_not_exists(#n5)",
                "ExpressionAttributeNames": { "#n0": "state", "#n1": "open", "#n2": "since", "#n3": "ttl", "#n4": "pk", "#n5": "lifted" },
                "ExpressionAttributeValues": { ":v0": { "S": "handed" }, ":v1": { "N": "3" }, ":v2": { "S": "stored" } },
            })
        );
        assert_eq!(
            heard[1].json(),
            json!({ "TableName": TABLE, "Item": { "pk": { "S": "A" } }, "ConditionExpression": "attribute_not_exists(#n0)", "ExpressionAttributeNames": { "#n0": "pk" } })
        );
        assert_eq!(heard[2].json(), json!({ "TableName": TABLE, "Key": both, "UpdateExpression": "REMOVE #n0", "ExpressionAttributeNames": { "#n0": "at" } }));
    }

    #[tokio::test]
    async fn a_query_goes_on_until_its_limit_or_the_end() {
        fn page(numbers: std::ops::Range<u64>, more: bool) -> Say {
            let end = numbers.end;
            let items: Vec<Json> = numbers.map(|n| json!({ "n": { "N": n.to_string() } })).collect();
            let mut answer = json!({ "Items": items, "Count": items.len(), "ScannedCount": items.len() });
            if more {
                answer["LastEvaluatedKey"] = json!({ "pk": { "S": "A" }, "sk": { "S": end.to_string() } });
            }
            say(200, answer.to_string())
        }
        let numbers = |page: &Page| page.items.iter().map(|item| if let Value::N(n) = item["n"] { n } else { panic!() }).collect::<Vec<_>>();
        let ask = Query { pk: "A".into(), from: "B".into(), to: "C".into(), backwards: true, limit: 5 };
        // The service ends its pages early twice.
        let script = Script::new(|n, _| [page(0..2, true), page(2..4, true), page(4..5, true)].into_iter().nth(n).unwrap()).await;
        let found = script.aws.table().query(&ask).await.unwrap();
        assert_eq!((numbers(&found), found.more), (vec![0, 1, 2, 3, 4], true));
        let heard: Vec<Json> = script.heard().iter().map(|h| h.json()).collect();
        assert_eq!(
            heard[0],
            json!({
                "TableName": TABLE,
                "ConsistentRead": true,
                "ScanIndexForward": false,
                "Limit": 5,
                "KeyConditionExpression": "#pk = :pk AND #sk BETWEEN :from AND :to",
                "ExpressionAttributeNames": { "#pk": "pk", "#sk": "sk" },
                "ExpressionAttributeValues": { ":pk": { "S": "A" }, ":from": { "S": "B" }, ":to": { "S": "C" } },
            })
        );
        assert_eq!((&heard[1]["Limit"], &heard[1]["ExclusiveStartKey"]["sk"]["S"]), (&json!(3), &json!("2")));
        assert_eq!((&heard[2]["Limit"], &heard[2]["ExclusiveStartKey"]["pk"]["S"]), (&json!(1), &json!("A")));
        // The partition ends before the limit.
        let script = Script::new(|n, _| page(n as u64..n as u64 + 1, n == 0)).await;
        let found = script.aws.table().query(&Query { backwards: false, ..ask.clone() }).await.unwrap();
        assert_eq!((numbers(&found), found.more), (vec![0, 1], false));
        assert_eq!(script.heard()[0].json()["ScanIndexForward"], json!(true));
        // A range that holds nothing, which the service would refuse.
        let none = script.aws.table().query(&Query { from: "D".into(), ..ask.clone() }).await;
        assert_eq!((none, script.heard().len()), (Ok(Page { items: vec![], more: false }), 2));
        for (pk, from, to) in [("", "B", "C"), ("A", "", "C"), ("A", "B", "")] {
            let empty = script.aws.table().query(&Query { pk: pk.into(), from: from.into(), to: to.into(), ..ask }).await;
            assert_eq!((empty, script.heard().len()), (Err(Fault::Refused("ValidationException".into())), 2));
        }
        // A service that never moves on.
        let script = Script::new(|_, _| page(0..0, true)).await;
        assert_eq!((script.aws.table().query(&ask).await, script.heard().len()), (Err(Fault::Malformed), 2));
    }

    #[tokio::test]
    async fn a_condition_that_does_not_hold_is_lost_and_another_transaction_a_conflict() {
        for (name, expected) in [
            ("ConditionalCheckFailedException", NotWritten::Lost(vec![0])),
            ("TransactionConflictException", NotWritten::Conflict),
            ("ValidationException", NotWritten::Fault(Fault::Refused("ValidationException".into()))),
        ] {
            let script = Script::new(move |_, _| table_error(400, name)).await;
            assert_eq!(script.aws.table().write(update(vec![When::There])).await, Err(expected), "{name}");
            assert_eq!(script.heard().len(), 1, "{name}");
        }
    }

    /// The first try may have written what the second one meets.
    #[tokio::test]
    async fn a_lost_condition_after_an_answer_that_never_came_is_no_lost_condition() {
        for lost in [|| Say::Raw(vec![]), || table_error(500, "InternalServerError")] {
            let script = Script::new(move |n, _| if n == 0 { lost() } else { table_error(400, "ConditionalCheckFailedException") }).await;
            assert_eq!(script.aws.table().write(update(vec![When::There])).await, Err(NotWritten::Fault(Fault::Unavailable)));
            assert_eq!(script.heard().len(), 2);
        }
        // What was only turned away was not written.
        let script = Script::new(|n, _| table_error(400, if n == 0 { "ThrottlingException" } else { "ConditionalCheckFailedException" })).await;
        assert_eq!(script.aws.table().write(update(vec![When::There])).await, Err(NotWritten::Lost(vec![0])));
    }

    #[tokio::test]
    async fn a_transaction_is_one_list_with_one_token_also_at_its_repeats() {
        let script = Script::new(|n, _| [Say::Raw(vec![]), table_error(400, "TransactionInProgressException"), say(200, "{}"), say(200, "{}")].into_iter().nth(n).unwrap()).await;
        let writes = vec![update(vec![When::Is("open", Value::N(2))]), Write::Put { item: [("pk".to_string(), text("A"))].into(), when: vec![When::New] }];
        assert_eq!(script.aws.table().write_all(writes.clone()).await, Ok(()));
        assert_eq!(script.aws.table().write_all(writes.clone()).await, Ok(()));
        let heard = script.heard();
        assert!(heard.iter().all(|h| h.operation() == "TransactWriteItems"));
        assert!(heard[0].body == heard[1].body && heard[1].body == heard[2].body, "a repeat is the same request");
        let mut asked = heard[2].json();
        let token = asked.as_object_mut().unwrap().remove("ClientRequestToken").unwrap();
        assert_eq!(token.as_str().unwrap().len(), 36);
        assert_ne!(heard[3].json()["ClientRequestToken"], token, "another call has another one");
        assert_eq!(asked, json!({ "TransactItems": [{ "Update": writes[0].json(TABLE) }, { "Put": writes[1].json(TABLE) }] }));
    }

    #[tokio::test]
    async fn a_cancelled_transaction_names_the_conditions_that_did_not_hold() {
        let unavailable = || NotWritten::Fault(Fault::Unavailable);
        let cases: [(&[&str], NotWritten, usize); 6] = [
            (&["None", "ConditionalCheckFailed", "None", "ConditionalCheckFailed"], NotWritten::Lost(vec![1, 3]), 1),
            (&["TransactionConflict", "ConditionalCheckFailed"], NotWritten::Lost(vec![1]), 1),
            (&["None", "TransactionConflict"], NotWritten::Conflict, 1),
            (&["ThrottlingError", "TransactionConflict"], NotWritten::Conflict, 1),
            (&["None", "ThrottlingError"], unavailable(), 3),
            (&["None", "ItemCollectionSizeLimitExceeded"], NotWritten::Fault(Fault::Refused("ItemCollectionSizeLimitExceeded".into())), 1),
        ];
        for (codes, expected, tries) in cases {
            let owned: Vec<String> = codes.iter().map(|code| code.to_string()).collect();
            let script = Script::new(move |_, _| cancelled(&owned.iter().map(String::as_str).collect::<Vec<_>>())).await;
            assert_eq!(script.aws.table().write_all(vec![update(vec![])]).await, Err(expected), "{codes:?}");
            assert_eq!(script.heard().len(), tries, "{codes:?}");
        }
        // The token makes a refusal for a condition sure, whatever became of the tries before; other refusals are not.
        let script = Script::new(|n, _| if n == 0 { Say::Raw(vec![]) } else { cancelled(&["ConditionalCheckFailed"]) }).await;
        assert_eq!(script.aws.table().write_all(vec![update(vec![])]).await, Err(NotWritten::Lost(vec![0])));
        let script = Script::new(|n, _| if n == 0 { Say::Raw(vec![]) } else { table_error(400, "AccessDeniedException") }).await;
        assert_eq!(script.aws.table().write_all(vec![update(vec![])]).await, Err(unavailable()));
        // It may still be at work when the repeats end.
        let script = Script::new(|_, _| table_error(400, "TransactionInProgressException")).await;
        assert_eq!(script.aws.table().write_all(vec![update(vec![])]).await, Err(unavailable()));
        assert_eq!(script.heard().len(), 3);
    }

    #[tokio::test]
    async fn an_answer_that_is_too_long_or_not_of_its_form_is_a_fault() {
        let long = |bytes: usize| {
            let item = |text: String| json!({ "Item": { "text": { "S": text } } }).to_string();
            item("a".repeat(bytes - item(String::new()).len()))
        };
        for (what, answer, good) in [
            ("the longest one", say(200, long(ANSWER_MAX)), true),
            ("one byte more", say(200, long(ANSWER_MAX + 1)), false),
            ("more without its length", Say::Raw([b"HTTP/1.1 200 OK\r\n\r\n", long(ANSWER_MAX + 1).as_bytes()].concat()), false),
            ("a length beyond all memory", Say::Raw(b"HTTP/1.1 200 OK\r\ncontent-length: 18446744073709551000\r\n\r\n{}".to_vec()), false),
            ("no JSON", say(200, "<html>"), false),
            ("a kind of value that DynamoDB has not", say(200, r#"{"Item":{"a":{"X":"b"}}}"#), false),
            ("a text without its kind", say(200, r#"{"Item":{"a":"b"}}"#), false),
        ] {
            let answer = std::sync::Mutex::new(Some(answer));
            let script = Script::new(move |_, _| answer.lock().unwrap().take().unwrap()).await;
            let got = script.aws.table().get(&key()).await;
            assert!(if good { got.is_ok() } else { got == Err(Fault::Malformed) }, "{what}");
        }
        // Such an answer to a write may have come after the write, and is no proof of it either.
        let script = Script::new(|n, _| if n < 2 { say(200, vec![b' '; ANSWER_MAX + 1]) } else { say(200, "<html>") }).await;
        for _ in 0..2 {
            assert_eq!(script.aws.table().write(update(vec![])).await, Err(NotWritten::Fault(Fault::Unavailable)));
            assert_eq!(script.aws.table().write_all(vec![update(vec![])]).await, Err(NotWritten::Fault(Fault::Unavailable)));
        }
    }

    /// The owner's entries can be typed by hand. One of them must not hide the others.
    #[tokio::test]
    async fn an_attribute_of_another_kind_is_left_out_of_its_item() {
        let odd = json!({
            "a": { "NULL": true }, "b": { "SS": ["x"] }, "c": { "NS": ["1"] }, "d": { "B": "eA==" }, "e": { "BS": ["eA=="] }, "f": { "N": "-1" }, "g": { "N": "1.5" },
            "h": { "N": "18446744073709551616" }, "i": { "L": [{ "N": "1" }, { "N": "-1" }] }, "j": { "M": { "k": { "NULL": true }, "l": { "N": "7" } } }, "on": { "BOOL": true },
        });
        let script = Script::new(move |_, _| say(200, json!({ "Items": [odd, { "at": { "N": "5" } }] }).to_string())).await;
        let page = script.aws.table().query(&Query { pk: "CONTROL".into(), from: "A".into(), to: "Z".into(), backwards: false, limit: 9 }).await.unwrap();
        let inner = Value::M([("l".to_string(), Value::N(7))].into());
        assert_eq!(page.items, [[("j".to_string(), inner), ("on".to_string(), Value::Bool(true))].into(), Item::from([("at".to_string(), Value::N(5))])]);
    }
}
