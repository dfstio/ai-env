//! The stand-ins for S3 and DynamoDB (`tests/common/aws.rs`) against raw requests: each rule of the real services that the
//! messenger's tests lean on. The requests are signed with `aws-sigv4`, AWS's own code; the stand-ins check them with theirs.

#[path = "common/aws.rs"]
mod aws;

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

use aws::{until, Cloud, Service, Trouble, BUCKET, REGION, TABLE};
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{sign, PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SignatureLocation, SigningSettings, UriPathNormalizationMode};
use aws_sigv4::sign::v4;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde_json::{json, Value};

/// The stand-ins' time in these tests.
const NOW: u64 = 1_800_000_000;
const HOUR: u64 = 3600;

type Headers = BTreeMap<String, String>;

/// The stand-ins with one set of keys.
struct Rig {
    cloud: Cloud,
    keys: Value,
}

fn sum(bytes: &[u8]) -> String {
    STANDARD.encode(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes))
}

fn headers(of: &[(&str, &str)]) -> Headers {
    of.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
}

fn encoded(text: &str) -> String {
    text.bytes().map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { char::from(b).to_string() } else { format!("%{b:02X}") }).collect()
}

fn s3_url(path: &str) -> String {
    format!("https://{BUCKET}.s3.{REGION}.amazonaws.com/{path}")
}

fn table_url() -> String {
    format!("https://dynamodb.{REGION}.amazonaws.com/")
}

impl Rig {
    async fn new() -> Rig {
        let cloud = Cloud::start().await;
        cloud.set_now(NOW);
        let keys = serde_json::from_str(&cloud.keys_file(HOUR)).unwrap();
        Rig { cloud, keys }
    }

    /// The parts that `aws-sigv4` adds to a request: headers, or a link's parameters if it is good for `link` seconds.
    #[allow(clippy::too_many_arguments)]
    fn sign(&self, service: &str, method: &str, url: &str, with: &Headers, body: &[u8], at: u64, link: Option<u64>) -> (Headers, String) {
        let key = |name: &str| self.keys[name].as_str().unwrap().to_owned();
        let identity = Credentials::new(key("access_key_id"), key("secret_access_key"), Some(key("session_token")), None, "test").into();
        let mut settings = SigningSettings::default();
        if service == "s3" {
            settings.percent_encoding_mode = PercentEncodingMode::Single;
            settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
            settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        }
        if let Some(seconds) = link {
            settings.signature_location = SignatureLocation::QueryParams;
            settings.expires_in = Some(Duration::from_secs(seconds));
        }
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(at);
        let params = v4::SigningParams::builder().identity(&identity).region(REGION).name(service).time(time).settings(settings).build().unwrap().into();
        let body = if link.is_some() { SignableBody::UnsignedPayload } else { SignableBody::Bytes(body) };
        let request = SignableRequest::new(method, url, with.iter().map(|(n, v)| (n.as_str(), v.as_str())), body).unwrap();
        let (more, query) = sign(request, &params).unwrap().into_parts().0.into_parts();
        let mut all = with.clone();
        all.extend(more.iter().map(|h| (h.name().to_owned(), h.value().to_owned())));
        let query: String = query.iter().map(|(n, v)| format!("&{n}={}", encoded(v))).collect();
        let joint = if url.contains('?') || query.is_empty() { "" } else { "?" };
        (all, format!("{url}{joint}{}", if joint.is_empty() { &query } else { &query[1..] }))
    }

    async fn s3(&self, method: &str, path: &str, with: &[(&str, &str)], body: &[u8]) -> (u16, Headers, String) {
        let (all, url) = self.sign("s3", method, &s3_url(path), &headers(with), body, NOW, None);
        let (status, headers, body) = self.cloud.follow(method, &url, &all, body).await;
        (status, headers, String::from_utf8(body).unwrap())
    }

    /// The headers of a call to the table, unsigned.
    fn call(operation: &str) -> Headers {
        headers(&[("x-amz-target", &format!("DynamoDB_20120810.{operation}")), ("content-type", "application/x-amz-json-1.0")])
    }

    async fn table(&self, operation: &str, body: Value) -> (u16, Value) {
        let body = body.to_string();
        let (all, url) = self.sign("dynamodb", "POST", &table_url(), &Rig::call(operation), body.as_bytes(), NOW, None);
        let (status, _, answer) = self.cloud.follow("POST", &url, &all, body.as_bytes()).await;
        (status, serde_json::from_slice(&answer).unwrap_or_default())
    }

    /// The error's name of a call to the table that is refused.
    async fn refused(&self, operation: &str, body: Value) -> String {
        let (status, answer) = self.table(operation, body).await;
        assert_eq!(status, 400, "{answer}");
        answer["__type"].as_str().unwrap().rsplit('#').next().unwrap().to_owned()
    }

    fn why(&self) -> String {
        self.cloud.refused().pop().unwrap()
    }
}

fn code(xml: &str) -> &str {
    xml.split_once("<Code>").and_then(|(_, rest)| rest.split_once("</Code>")).map_or("", |(code, _)| code)
}

fn key(pk: &str, sk: &str) -> Value {
    json!({"pk": {"S": pk}, "sk": {"S": sk}})
}

#[tokio::test]
async fn an_item_goes_in_and_comes_back() {
    let rig = Rig::new().await;
    let item = json!({"pk": {"S": "A"}, "sk": {"S": "1"}, "n": {"N": "007"}, "yes": {"BOOL": true}, "l": {"L": [{"M": {"x": {"S": "é"}}}, {"NULL": true}]}});
    assert_eq!(rig.table("PutItem", json!({"TableName": TABLE, "Item": item})).await, (200, json!({})));
    let (status, answer) = rig.table("GetItem", json!({"TableName": TABLE, "Key": key("A", "1"), "ConsistentRead": true})).await;
    assert_eq!((status, &answer["Item"]["n"], &answer["Item"]["l"]), (200, &json!({"N": "7"}), &item["l"]));
    assert_eq!(rig.cloud.items("A"), vec![("1".to_owned(), json!({"n": 7, "yes": true, "l": [{"x": "é"}, null]}))]);
    assert_eq!(rig.table("GetItem", json!({"TableName": TABLE, "Key": key("A", "2")})).await, (200, json!({})));
    assert_eq!(rig.cloud.calls(), ["Table PutItem A/1", "Table GetItem A/1", "Table GetItem A/2 eventual"]);
}

#[tokio::test]
async fn an_object_goes_in_and_comes_back() {
    let rig = Rig::new().await;
    let (path, sum) = ("record/a%20b/message.json", sum(b"hello"));
    let (status, put, _) = rig.s3("PUT", path, &[("if-none-match", "*"), ("x-amz-checksum-sha256", &sum), ("content-type", "application/json")], b"hello").await;
    assert_eq!((status, &put["x-amz-checksum-sha256"]), (200, &sum));
    let (status, head, body) = rig.s3("GET", path, &[("x-amz-checksum-mode", "ENABLED")], b"").await;
    assert_eq!((status, body.as_str()), (200, "hello"));
    assert_eq!((&head["x-amz-version-id"], &head["x-amz-checksum-sha256"], &head["content-type"]), (&put["x-amz-version-id"], &sum, &"application/json".to_owned()));
    let (status, head, body) = rig.s3("HEAD", path, &[], b"").await;
    assert_eq!((status, body.as_str(), &head["content-length"], head.get("x-amz-checksum-sha256")), (200, "", &"5".to_owned(), None));
    assert_eq!(rig.cloud.object("record/a b/message.json").unwrap(), b"hello");
    assert_eq!(rig.cloud.calls()[0], "S3 PUT record/a b/message.json");
}

#[tokio::test]
async fn a_transaction_happens_whole_or_not_at_all() {
    let rig = Rig::new().await;
    let put = |sk: &str| json!({"Put": {"TableName": TABLE, "Item": key("A", sk), "ConditionExpression": "attribute_not_exists(pk)"}});
    let step = |old: &str, new: &str| {
        json!({"Update": {"TableName": TABLE, "Key": key("A", "count"), "UpdateExpression": "SET #n = :new REMOVE x", "ConditionExpression": "#n = :old AND attribute_exists(x)",
            "ExpressionAttributeNames": {"#n": "next"}, "ExpressionAttributeValues": {":old": {"N": old}, ":new": {"N": new}}}})
    };
    rig.cloud.put("A", "count", json!({"next": 1, "x": "gone"}));
    assert_eq!(rig.table("TransactWriteItems", json!({"TransactItems": [put("1"), step("1", "2")]})).await, (200, json!({})));
    assert_eq!(rig.cloud.items("A"), vec![("1".to_owned(), json!({})), ("count".to_owned(), json!({"next": 2}))]);

    let (status, answer) = rig.table("TransactWriteItems", json!({"TransactItems": [put("2"), step("1", "2"), put("1")]})).await;
    assert_eq!(status, 400);
    assert_eq!(answer["__type"], "com.amazonaws.dynamodb.v20120810#TransactionCanceledException");
    let lost = json!({"Code": "ConditionalCheckFailed", "Message": "The conditional request failed"});
    assert_eq!(answer["CancellationReasons"], json!([{"Code": "None"}, lost, lost]));
    assert_eq!(rig.cloud.items("A").len(), 2, "nothing of it was written");
}

#[tokio::test]
async fn a_query_gives_a_span_in_order_and_says_where_to_go_on() {
    let rig = Rig::new().await;
    for n in 1..=5 {
        rig.cloud.put("BOX#a", &format!("N#{n}"), json!({"n": n}));
    }
    rig.cloud.put("BOX#b", "N#3", json!({}));
    let ask = |more: Value| {
        let mut request = json!({"TableName": TABLE, "KeyConditionExpression": "pk = :p AND sk BETWEEN :from AND :to", "ConsistentRead": true,
            "ExpressionAttributeValues": {":p": {"S": "BOX#a"}, ":from": {"S": "N#2"}, ":to": {"S": "N#4"}}});
        request.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        request
    };
    let found = |answer: &Value| answer["Items"].as_array().unwrap().iter().map(|i| i["sk"]["S"].as_str().unwrap().to_owned()).collect::<Vec<_>>();
    let (status, answer) = rig.table("Query", ask(json!({}))).await;
    assert_eq!((status, found(&answer), answer.get("LastEvaluatedKey"), &answer["Count"]), (200, vec!["N#2".to_owned(), "N#3".to_owned(), "N#4".to_owned()], None, &json!(3)));
    let (_, answer) = rig.table("Query", ask(json!({"ScanIndexForward": false, "Limit": 2}))).await;
    assert_eq!((found(&answer), &answer["LastEvaluatedKey"]), (vec!["N#4".to_owned(), "N#3".to_owned()], &key("BOX#a", "N#3")));
    // The limit falls on the last item: there is a place to go on from, and nothing there.
    let (_, answer) = rig.table("Query", ask(json!({"ScanIndexForward": false, "Limit": 1, "ExclusiveStartKey": key("BOX#a", "N#3")}))).await;
    assert_eq!((found(&answer), &answer["LastEvaluatedKey"]), (vec!["N#2".to_owned()], &key("BOX#a", "N#2")));
    let (_, answer) = rig.table("Query", ask(json!({"ScanIndexForward": false, "ExclusiveStartKey": key("BOX#a", "N#2")}))).await;
    assert_eq!((found(&answer), answer.get("LastEvaluatedKey")), (vec![], None));
    // A page that ends early.
    rig.cloud.trouble(Service::Table, "Query", Trouble::ShortPage(1), 1);
    let (_, answer) = rig.table("Query", ask(json!({"Limit": 50}))).await;
    assert_eq!((found(&answer), &answer["LastEvaluatedKey"]), (vec!["N#2".to_owned()], &key("BOX#a", "N#2")));
}

#[tokio::test]
async fn the_rights_are_those_of_the_role_in_infra() {
    let policies = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../infra/policies.ts")).unwrap();
    let list = |actions: &[&str]| actions.iter().map(|a| format!("\"{a}\"")).collect::<Vec<_>>().join(", ");
    for line in [
        format!("export const MESSENGER_TABLE_ACTIONS = [{}];", list(&aws::table::ACTIONS)),
        format!("export const MESSENGER_OBJECT_ACTIONS = [{}];", list(&aws::bucket::ACTIONS)),
        format!("export const MESSENGER_UPLOAD_PREFIX = \"{}\";", aws::bucket::PREFIXES[0]),
        format!("export const MESSENGER_RECORD_PREFIX = \"{}\";", aws::bucket::PREFIXES[1]),
    ] {
        assert!(policies.contains(&line), "infra/policies.ts has no line {line}");
    }

    let rig = Rig::new().await;
    rig.s3("PUT", "record/a", &[], b"a").await;
    for (method, path, with) in [
        ("DELETE", "record/a", vec![]),
        ("GET", "", vec![]),
        ("GET", "?list-type=2&prefix=record%2F", vec![]),
        ("GET", "record/a?acl", vec![]),
        ("GET", "record/a?versions", vec![]),
        ("GET", "other/a", vec![]),
        ("PUT", "other/a", vec![]),
        ("PUT", "record/a?uploadId=1&partNumber=1", vec![]),
        ("PUT", "record/b", vec![("x-amz-object-annotation-directive", "EXCLUDE"), ("x-amz-copy-source", "another-bucket/record/a")]),
        // Nothing there: who may not list does not learn that.
        ("GET", "record/nothing", vec![]),
    ] {
        let (status, _, body) = rig.s3(method, path, &with, b"").await;
        assert_eq!((status, code(&body)), (403, "AccessDenied"), "{method} {path}: {body}");
    }
    let (status, _, body) = rig.s3("HEAD", "record/nothing", &[], b"").await;
    assert_eq!((status, body.as_str()), (403, ""));

    let one = json!({"TableName": TABLE, "Key": key("A", "1")});
    for (operation, request) in [
        ("Scan", json!({"TableName": TABLE})),
        ("DeleteItem", one.clone()),
        ("BatchGetItem", one.clone()),
        ("DescribeTable", json!({"TableName": TABLE})),
        ("GetItem", json!({"TableName": "another", "Key": key("A", "1")})),
        ("TransactWriteItems", json!({"TransactItems": [{"Delete": one}]})),
        ("TransactWriteItems", json!({"TransactItems": [{"ConditionCheck": one}]})),
        ("TransactWriteItems", json!({"TransactItems": [{"Put": {"TableName": "another", "Item": key("A", "1")}}]})),
    ] {
        assert_eq!(rig.refused(operation, request).await, "AccessDeniedException", "{operation}");
    }
}

/// A request of each service, with what a change to it leads to.
#[tokio::test]
async fn the_owner_writes_his_own_entries_and_no_others() {
    let rig = Rig::new().await;
    let put = |pk: &str, table: &str| rig.cloud.as_ops("PutItem", &json!({"TableName": table, "Item": {"pk": {"S": pk}, "sk": {"S": "SWITCH"}, "on": {"BOOL": true}}}));
    assert_eq!((put("CONTROL", TABLE), rig.cloud.items("CONTROL")), (Ok(()), vec![("SWITCH".to_string(), json!({"on": true}))]));
    let update = |sk: &str| rig.cloud.as_ops("UpdateItem", &json!({"TableName": TABLE, "Key": key("CONTROL", sk), "UpdateExpression": "SET released = :n", "ConditionExpression": "attribute_exists(pk)", "ExpressionAttributeValues": {":n": {"N": "1"}}}));
    assert_eq!((update("SWITCH"), update("NAME#a")), (Ok(()), Err("ConditionalCheckFailedException".to_string())));
    let no = || Err("AccessDeniedException".to_string());
    assert_eq!((put("BOX#a", TABLE), put("CONTROL", "another"), rig.cloud.as_ops("DeleteItem", &json!({"TableName": TABLE, "Key": key("CONTROL", "SWITCH")}))), (no(), no(), no()));
}

#[tokio::test]
async fn only_the_holder_of_the_keys_is_heard_and_only_what_he_signed() {
    let rig = Rig::new().await;
    let body = json!({"TableName": TABLE, "Key": key("A", "1")}).to_string();
    let (of_s3, of_table) = (headers(&[]), Rig::call("GetItem"));
    let send = |rig: Rig, service: &'static str, at: u64, change: fn(&mut Headers, &mut Vec<u8>)| {
        let (of_s3, of_table, body) = (of_s3.clone(), of_table.clone(), body.clone());
        async move {
            let (method, url, with) = if service == "s3" { ("PUT", s3_url("record/a"), &of_s3) } else { ("POST", table_url(), &of_table) };
            let (mut with, url) = rig.sign(service, method, &url, with, body.as_bytes(), at, None);
            let mut body = body.into_bytes();
            change(&mut with, &mut body);
            let (status, _, answer) = rig.cloud.follow(method, &url, &with, &body).await;
            let answer = String::from_utf8(answer).unwrap();
            let kind = serde_json::from_str::<Value>(&answer).ok().and_then(|v| v["__type"].as_str().map(|t| t.rsplit('#').next().unwrap().to_owned()));
            (rig, status, kind.unwrap_or_else(|| code(&answer).to_owned()))
        }
    };
    let other = |name: &str| -> String { serde_json::from_str::<Value>(&rig.cloud.keys_file(HOUR)).unwrap()[name].as_str().unwrap().to_owned() };
    let (other_token, other_secret) = (other("session_token"), other("secret_access_key"));

    type Change = fn(&mut Headers, &mut Vec<u8>);
    let changes: [(&str, Change, (u16, &str), &str); 8] = [
        ("nothing", |_, _| {}, (200, ""), ""),
        ("no signature", |h, _| drop(h.remove("authorization")), (403, "AccessDenied"), "MissingAuthenticationTokenException"),
        ("another body", |_, b| b[0] = b' ', (400, "XAmzContentSHA256Mismatch"), "InvalidSignatureException"),
        ("another time", |h, _| drop(h.insert("x-amz-date".into(), "20270115T080001Z".into())), (403, "SignatureDoesNotMatch"), "InvalidSignatureException"),
        ("a header more", |h, _| drop(h.insert("x-amz-checksum-mode".into(), "ENABLED".into())), (403, "AccessDenied"), "InvalidSignatureException"),
        ("no token", |h, _| drop(h.remove("x-amz-security-token")), (403, "InvalidAccessKeyId"), "UnrecognizedClientException"),
        ("a bent token", |h, _| h.get_mut("x-amz-security-token").unwrap().push('A'), (400, "InvalidToken"), "UnrecognizedClientException"),
        ("no time", |h, _| drop(h.remove("x-amz-date")), (400, "AuthorizationHeaderMalformed"), "IncompleteSignatureException"),
    ];
    let mut rig = rig;
    for (what, change, s3, table) in changes {
        let (back, status, code) = send(rig, "s3", NOW, change).await;
        assert_eq!((status, code.as_str()), s3, "S3, {what}: {:?}", back.cloud.refused().last());
        let (back, status, code) = send(back, "dynamodb", NOW, change).await;
        assert_eq!((status, code.as_str()), (if table.is_empty() { 200 } else { 400 }, table), "the table, {what}: {:?}", back.cloud.refused().last());
        rig = back;
    }
    // The clock of the request: fifteen minutes both ways.
    for (at, fits) in [(NOW - 900, true), (NOW + 900, true), (NOW - 901, false), (NOW + 901, false)] {
        let (back, status, code) = send(rig, "s3", at, |_, _| {}).await;
        assert_eq!((status, code.as_str()), if fits { (200, "") } else { (403, "RequestTimeTooSkewed") }, "{at}");
        let (back, status, code) = send(back, "dynamodb", at, |_, _| {}).await;
        assert_eq!((status, code.as_str()), if fits { (200, "") } else { (400, "InvalidSignatureException") }, "{at}");
        rig = back;
    }
    // Another secret, another token of ours, an unknown id; a signature for the other service.
    for (name, value, s3, table) in [
        ("secret_access_key", other_secret, (403, "SignatureDoesNotMatch"), "InvalidSignatureException"),
        ("session_token", other_token, (400, "InvalidToken"), "UnrecognizedClientException"),
        ("access_key_id", "nobody".to_owned(), (403, "InvalidAccessKeyId"), "UnrecognizedClientException"),
    ] {
        let good = rig.keys[name].take();
        rig.keys[name] = json!(value);
        let (back, status, code) = send(rig, "s3", NOW, |_, _| {}).await;
        assert_eq!((status, code.as_str()), s3, "{name}");
        let (back, status, code) = send(back, "dynamodb", NOW, |_, _| {}).await;
        assert_eq!((status, code.as_str()), (400, table), "{name}");
        rig = back;
        rig.keys[name] = good;
    }
    let (with, url) = rig.sign("dynamodb", "PUT", &s3_url("record/a"), &headers(&[]), b"", NOW, None);
    let (status, _, body) = rig.cloud.follow("PUT", &url, &with, b"").await;
    assert_eq!((status, code(&String::from_utf8(body).unwrap())), (400, "AuthorizationHeaderMalformed"));

    // The keys end, for whatever they signed.
    rig.cloud.set_now(NOW + HOUR - 1);
    let (back, status, _) = send(rig, "s3", NOW + HOUR, |_, _| {}).await;
    assert_eq!(status, 200);
    back.cloud.set_now(NOW + HOUR);
    let (back, status, code) = send(back, "s3", NOW + HOUR, |_, _| {}).await;
    assert_eq!((status, code.as_str()), (400, "ExpiredToken"));
    let (_, status, code) = send(back, "dynamodb", NOW + HOUR, |_, _| {}).await;
    assert_eq!((status, code.as_str()), (400, "ExpiredTokenException"));
}

#[tokio::test]
async fn an_upload_link_takes_one_file_once() {
    let rig = Rig::new().await;
    let file = b"exactly these bytes";
    let with = headers(&[("content-length", "19"), ("x-amz-checksum-sha256", &sum(file)), ("if-none-match", "*")]);
    let (with, url) = rig.sign("s3", "PUT", &s3_url("upload/agent-a/1"), &with, b"", NOW, Some(600));
    assert!(url.contains("X-Amz-Security-Token=") && url.contains("X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match%3Bx-amz-checksum-sha256"), "{url}");
    let without = |name: &str| with.iter().filter(|(n, _)| *n != name).map(|(n, v)| (n.clone(), v.clone())).collect::<Headers>();
    let but = |name: &str, value: &str| without(name).into_iter().chain([(name.to_owned(), value.to_owned())]).collect::<Headers>();
    let more = |name: &str, value: &str| with.clone().into_iter().chain([(name.to_owned(), value.to_owned())]).collect::<Headers>();
    let longer = sum(b"exactly these bytes and more");

    for (what, method, url, with, body, answer) in [
        ("another key", "PUT", url.replace("agent-a", "agent-b"), with.clone(), &file[..], (403, "SignatureDoesNotMatch")),
        ("another method", "GET", url.clone(), with.clone(), b"", (0, "")),
        ("a longer life", "PUT", url.replace("Expires=600", "Expires=6000"), with.clone(), file, (403, "SignatureDoesNotMatch")),
        ("another length", "PUT", url.clone(), but("content-length", "28"), b"exactly these bytes and more", (403, "SignatureDoesNotMatch")),
        ("another sum", "PUT", url.clone(), but("x-amz-checksum-sha256", &longer), file, (403, "SignatureDoesNotMatch")),
        ("no sum", "PUT", url.clone(), without("x-amz-checksum-sha256"), file, (403, "SignatureDoesNotMatch")),
        ("over what is there", "PUT", url.clone(), without("if-none-match"), file, (403, "SignatureDoesNotMatch")),
        ("a header more", "PUT", url.clone(), more("x-amz-acl", "public-read"), file, (403, "AccessDenied")),
        ("other bytes", "PUT", url.clone(), with.clone(), b"exactly those bytes", (400, "BadDigest")),
        ("raw signs in the token", "PUT", url.replace("%2B", "+"), with.clone(), file, (400, "InvalidToken")),
    ] {
        let (status, _, body) = rig.cloud.follow(method, &url, &with, body).await;
        assert_eq!((status, code(&String::from_utf8(body).unwrap())), answer, "{what}");
        assert_eq!(rig.cloud.objects("upload/"), Vec::<String>::new(), "{what}");
    }
    // Headers that are not S3's own do no harm: curl and browsers send some.
    let (status, answer, _) = rig.cloud.follow("PUT", &url, &more("user-agent", "curl"), file).await;
    assert_eq!((status, &answer["x-amz-checksum-sha256"]), (200, &sum(file)));
    let (status, _, body) = rig.cloud.follow("PUT", &url, &with, file).await;
    assert_eq!((status, code(&String::from_utf8(body).unwrap())), (412, "PreconditionFailed"));
    assert_eq!(rig.cloud.object("upload/agent-a/1").unwrap(), file);
}

#[tokio::test]
async fn a_link_ends_with_its_time_or_with_the_keys() {
    let rig = Rig::new().await;
    rig.s3("PUT", "record/a", &[], b"file").await;
    let get = |url: String| {
        let cloud = rig.cloud.clone();
        async move {
            let (status, _, body) = cloud.follow("GET", &url, &headers(&[]), b"").await;
            (status, code(&String::from_utf8(body).unwrap()).to_owned())
        }
    };
    let link = |at: u64, seconds: u64| rig.sign("s3", "GET", &s3_url("record/a"), &headers(&[]), b"", at, Some(seconds)).1;
    let forbidden = (403, "AccessDenied".to_owned());
    assert_eq!(get(link(NOW - 300, 300)).await, (200, String::new()));
    assert_eq!(get(link(NOW - 301, 300)).await, forbidden);
    assert_eq!(get(link(NOW + 901, 300)).await, forbidden);
    assert_eq!(get(link(NOW, 604_801)).await, (400, "AuthorizationQueryParametersError".to_owned()));
    let long = link(NOW, 2 * HOUR);
    assert_eq!(get(long.clone()).await.0, 200);
    let cut = long.split("&X-Amz-Expires").next().unwrap().to_owned();
    assert_eq!(get(format!("{cut}&X-Amz-Signature=0")).await, (400, "AuthorizationQueryParametersError".to_owned()));
    rig.cloud.set_now(NOW + HOUR);
    assert_eq!(get(long).await, (400, "ExpiredToken".to_owned()));
}

#[tokio::test]
async fn a_download_link_says_how_the_file_is_shown() {
    let rig = Rig::new().await;
    let (_, first, _) = rig.s3("PUT", "record/a", &[("content-type", "text/html")], b"first").await;
    let (_, second, _) = rig.s3("PUT", "record/a", &[], b"second").await;
    let (first, second) = (&first["x-amz-version-id"], &second["x-amz-version-id"]);
    assert_ne!(first, second);
    let url = s3_url(&format!("record/a?versionId={first}&response-content-disposition=attachment&response-content-type=application%2Foctet-stream"));
    let (with, url) = rig.sign("s3", "GET", &url, &headers(&[]), b"", NOW, Some(300));
    let (status, head, body) = rig.cloud.follow("GET", &url, &with, b"").await;
    assert_eq!((status, &body[..], &head["x-amz-version-id"]), (200, &b"first"[..], first));
    assert_eq!((head["content-disposition"].as_str(), head["content-type"].as_str()), ("attachment", "application/octet-stream"));
    let (status, _, _) = rig.cloud.follow("GET", &url.replace("attachment", "inline"), &with, b"").await;
    assert_eq!(status, 403);
    // Without a version it is the newest one, and the type is what the object has.
    let (_, head, body) = rig.s3("GET", "record/a", &[], b"").await;
    assert_eq!((body.as_str(), &head["x-amz-version-id"], head["content-type"].as_str()), ("second", second, "binary/octet-stream"));
    let (status, _, body) = rig.s3("GET", "record/a?versionId=unknown", &[], b"").await;
    assert_eq!((status, code(&body)), (404, "NoSuchVersion"));
}

#[tokio::test]
async fn a_put_keeps_the_buckets_rules() {
    let rig = Rig::new().await;
    let (good, other) = (sum(b"text"), sum(b"other"));
    let new = ("if-none-match", "*");
    for (path, with, answer) in [
        ("upload/a/1", vec![], (403, "AccessDenied")),
        ("upload/a/1", vec![new], (200, "")),
        ("upload/a/1", vec![new], (412, "PreconditionFailed")),
        ("record/a", vec![], (200, "")),
        ("record/a", vec![], (200, "")),
        ("record/a", vec![new], (412, "PreconditionFailed")),
        ("record/b", vec![("if-none-match", "\"etag\"")], (501, "NotImplemented")),
        ("record/b", vec![("x-amz-tagging", "a=b")], (501, "NotImplemented")),
        ("record/b", vec![("x-amz-checksum-sha256", other.as_str())], (400, "BadDigest")),
        ("record/b", vec![("x-amz-checksum-sha256", "text")], (400, "InvalidRequest")),
        ("record/b", vec![("x-amz-checksum-sha256", good.as_str()), new], (200, "")),
    ] {
        let (status, _, body) = rig.s3("PUT", path, &with, b"text").await;
        assert_eq!((status, code(&body)), answer, "{path} {with:?}");
    }
    // No length, no body.
    let (with, url) = rig.sign("s3", "PUT", &s3_url("record/c"), &headers(&[("transfer-encoding", "chunked")]), b"text", NOW, None);
    let (status, _, body) = rig.cloud.follow("PUT", &url, &with, b"4\r\ntext\r\n0\r\n\r\n").await;
    assert_eq!((status, code(&String::from_utf8(body).unwrap())), (411, "MissingContentLength"));
    assert_eq!(rig.cloud.objects("record/"), ["record/a", "record/b"]);
}

#[tokio::test]
async fn a_range_gives_a_part_and_none_of_an_empty_object() {
    let rig = Rig::new().await;
    let sum = sum(b"0123456789");
    rig.s3("PUT", "record/a", &[("x-amz-checksum-sha256", &sum)], b"0123456789").await;
    rig.s3("PUT", "record/empty", &[], b"").await;
    for (range, answer) in [
        ("bytes=0-3", (206, "0123", Some("bytes 0-3/10"))),
        ("bytes=8-99", (206, "89", Some("bytes 8-9/10"))),
        ("bytes=7-", (206, "789", Some("bytes 7-9/10"))),
        ("bytes=-2", (206, "89", Some("bytes 8-9/10"))),
        ("bytes=0-1,4-5", (200, "0123456789", None)),
    ] {
        let (status, head, body) = rig.s3("GET", "record/a", &[("range", range), ("x-amz-checksum-mode", "ENABLED")], b"").await;
        assert_eq!((status, body.as_str(), head.get("content-range").map(String::as_str)), answer, "{range}");
        assert_eq!(head.contains_key("x-amz-checksum-sha256"), status == 200, "the sum is the whole object's");
    }
    for (path, range) in [("record/a", "bytes=10-12"), ("record/empty", "bytes=0-8191")] {
        let (status, _, body) = rig.s3("GET", path, &[("range", range)], b"").await;
        assert_eq!((status, code(&body)), (416, "InvalidRange"), "{path}");
    }
    let (status, head, _) = rig.s3("HEAD", "record/a", &[("x-amz-checksum-mode", "ENABLED")], b"").await;
    assert_eq!((status, &head["x-amz-checksum-sha256"], head["content-length"].as_str()), (200, &sum, "10"));
    rig.cloud.damage("record/a");
    let (_, head, body) = rig.s3("GET", "record/a", &[("x-amz-checksum-mode", "ENABLED")], b"").await;
    assert_eq!((body.as_str(), &head["x-amz-checksum-sha256"]), ("1123456789", &sum));
}

#[tokio::test]
async fn a_copy_takes_the_version_that_is_named() {
    let rig = Rig::new().await;
    let (new, bare) = (("if-none-match", "*"), ("x-amz-object-annotation-directive", "EXCLUDE"));
    let sum = sum(b"checked");
    let (_, first, _) = rig.s3("PUT", "upload/a%20b/1", &[new, ("x-amz-checksum-sha256", &sum)], b"checked").await;
    let (_, plain, _) = rig.s3("PUT", "record/plain", &[("content-type", "text/html")], b"checked").await;
    rig.s3("PUT", "record/plain", &[], b"later").await;
    let version = &first["x-amz-version-id"];
    let from = format!("{BUCKET}/upload/a%20b/1?versionId={version}");
    let (status, head, body) = rig.s3("PUT", "record/a", &[new, bare, ("x-amz-copy-source", &from)], b"").await;
    assert_eq!((status, &head["x-amz-copy-source-version-id"]), (200, version));
    assert!(body.contains("<CopyObjectResult") && body.contains(&format!("<ChecksumSHA256>{sum}</ChecksumSHA256>")), "{body}");
    assert_ne!(&head["x-amz-version-id"], version);
    let (_, copy, body) = rig.s3("GET", "record/a", &[("x-amz-checksum-mode", "ENABLED")], b"").await;
    assert_eq!((body.as_str(), &copy["x-amz-version-id"], &copy["x-amz-checksum-sha256"]), ("checked", &head["x-amz-version-id"], &sum));

    // A sum only if the source had one, or if one is asked for.
    let plain = format!("/{BUCKET}/record/plain?versionId={}", plain["x-amz-version-id"]);
    let (_, _, body) = rig.s3("PUT", "record/b", &[bare, ("x-amz-copy-source", &plain)], b"").await;
    assert!(!body.contains("ChecksumSHA256"), "{body}");
    let (_, _, body) = rig.s3("PUT", "record/c", &[bare, ("x-amz-copy-source", &plain), ("x-amz-checksum-algorithm", "SHA256"), ("x-amz-metadata-directive", "REPLACE"), ("content-type", "text/plain")], b"").await;
    assert!(body.contains(&sum), "{body}");
    // The type is the source's, unless the request says to replace it.
    for (path, content_type) in [("record/b", "text/html"), ("record/c", "text/plain")] {
        let (_, head, body) = rig.s3("GET", path, &[], b"").await;
        assert_eq!((head["content-type"].as_str(), body.as_str()), (content_type, "checked"), "{path}");
    }

    let unknown = format!("{BUCKET}/upload/a%20b/1?versionId=unknown");
    let nothing = format!("{BUCKET}/upload/a/2");
    for (to, with, answer) in [
        ("record/a", vec![new, ("x-amz-copy-source", from.as_str())], (412, "PreconditionFailed")),
        ("record/d", vec![new, bare, ("x-amz-copy-source", &unknown)], (404, "NoSuchVersion")),
        ("record/d", vec![new, bare, ("x-amz-copy-source", &nothing)], (403, "AccessDenied")),
        // A copy takes annotations with it unless it is told not to, and for that the role has no right.
        ("record/d", vec![new, ("x-amz-copy-source", from.as_str())], (403, "AccessDenied")),
        // The policy that forces the header on uploads makes copies to there impossible.
        ("upload/a/2", vec![("x-amz-copy-source", from.as_str())], (403, "AccessDenied")),
        ("upload/a/2", vec![new, ("x-amz-copy-source", from.as_str())], (501, "NotImplemented")),
    ] {
        let (status, _, body) = rig.s3("PUT", to, &with, b"").await;
        assert_eq!((status, code(&body)), answer, "{to} {with:?}");
    }
    rig.cloud.trouble(Service::S3, "COPY", Trouble::Status(200, "InternalError"), 1);
    let (status, _, body) = rig.s3("PUT", "record/d", &[new, ("x-amz-copy-source", &from)], b"").await;
    assert_eq!((status, code(&body)), (200, "InternalError"));
    assert_eq!(rig.cloud.objects("record/"), ["record/a", "record/b", "record/c", "record/plain"]);
    assert_eq!(rig.cloud.calls().last().unwrap(), "S3 COPY record/d");
}

#[tokio::test]
async fn an_expression_is_read_as_dynamodb_reads_it() {
    let rig = Rig::new().await;
    rig.cloud.put("A", "1", json!({"state": "new", "n": 5, "word": "b"}));
    let write = |condition: &str, names: Value, values: Value| {
        let mut request = json!({"TableName": TABLE, "Key": key("A", "1"), "ConditionExpression": condition});
        for (member, map) in [("ExpressionAttributeNames", names), ("ExpressionAttributeValues", values)] {
            if !map.is_null() {
                request[member] = map;
            }
        }
        request
    };
    let none = Value::Null;
    let n = |n: u64| json!({":n": {"N": n.to_string()}});
    // Conditions that hold, and that do not.
    for (condition, names, values, holds) in [
        ("attribute_exists(pk)", none.clone(), none.clone(), true),
        ("attribute_not_exists(pk)", none.clone(), none.clone(), false),
        ("attribute_not_exists(gone) and (attribute_exists(n))", none.clone(), none.clone(), true),
        ("#s = :s AND n = :n", json!({"#s": "state"}), json!({":s": {"S": "new"}, ":n": {"N": "5"}}), true),
        ("#s = :s AND n = :n", json!({"#s": "state"}), json!({":s": {"S": "new"}, ":n": {"N": "6"}}), false),
        ("n = :n", none.clone(), json!({":n": {"S": "5"}}), false),
        ("gone = :n", none.clone(), n(5), false),
        ("n < :n", none.clone(), n(6), true),
        ("n >= :n", none.clone(), n(6), false),
        ("n > :n", none.clone(), json!({":n": {"S": "1"}}), false),
        ("word BETWEEN :a AND :b AND n <= :n", none.clone(), json!({":a": {"S": "a"}, ":b": {"S": "b"}, ":n": {"N": "5"}}), true),
        ("attribute_exists(pk) AND n IN (:a, :b)", none.clone(), json!({":a": {"N": "4"}, ":b": {"N": "5"}}), true),
        ("n IN (:a, :b)", none.clone(), json!({":a": {"N": "4"}, ":b": {"S": "5"}}), false),
        ("gone IN (:n)", none.clone(), n(5), false),
    ] {
        let (status, answer) = rig.table("UpdateItem", write(condition, names, values)).await;
        let wrong = if holds { json!({}) } else { json!({"__type": "com.amazonaws.dynamodb.v20120810#ConditionalCheckFailedException", "message": "The conditional request failed"}) };
        assert_eq!((status, answer), (if holds { 200 } else { 400 }, wrong), "{condition}");
    }
    // Faults of the expression itself.
    for (condition, names, values, says) in [
        ("state = :n", none.clone(), n(5), "reserved keyword: state"),
        ("attribute_exists(Name)", none.clone(), none.clone(), "reserved keyword: Name"),
        ("n = :m", none.clone(), n(5), "attribute value: :m"),
        ("#m = :n", none.clone(), n(5), "attribute name: #m"),
        ("n = :n", json!({"#m": "x"}), n(5), "ExpressionAttributeNames unused in expressions: keys: {#m}"),
        ("attribute_exists(n)", none.clone(), n(5), "ExpressionAttributeValues unused in expressions: keys: {:n}"),
        ("n = :n", json!({}), n(5), "ExpressionAttributeNames must not be empty"),
        ("n = :n", none.clone(), json!({"n": {"N": "5"}}), "invalid key"),
        ("", none.clone(), none.clone(), "can not be empty"),
        ("n = :n AND", none.clone(), n(5), "Syntax error"),
        ("n = :n n", none.clone(), n(5), "Syntax error"),
        ("(n = :n", none.clone(), n(5), "Syntax error"),
        ("n = :n OR n = :n", none.clone(), n(5), "Syntax error"),
        ("n <> :n", none.clone(), n(5), "Syntax error"),
        ("a.n = :n", none.clone(), n(5), "Syntax error"),
        ("size(n) = :n", none.clone(), n(5), "function: size"),
        ("n IN :n", none.clone(), n(5), "Syntax error"),
        ("n IN (:n", none.clone(), n(5), "Syntax error"),
        ("n BETWEEN :b AND :a", none.clone(), json!({":a": {"N": "1"}, ":b": {"N": "2"}}), "upper bound"),
    ] {
        assert_eq!(rig.refused("UpdateItem", write(condition, names, values)).await, "ValidationException", "{condition}");
        assert!(rig.why().contains(says), "{condition}: {}", rig.why());
    }
    let mut no_expression = write("x", none.clone(), n(5));
    no_expression.as_object_mut().unwrap().remove("ConditionExpression");
    assert_eq!(rig.refused("UpdateItem", no_expression).await, "ValidationException");
    assert!(rig.why().contains("only be specified when using expressions"), "{}", rig.why());
}

#[tokio::test]
async fn an_update_sets_and_removes_whole_attributes() {
    let rig = Rig::new().await;
    let update = |sk: &str, expression: &str, values: Value| {
        let mut request = json!({"TableName": TABLE, "Key": key("A", sk), "UpdateExpression": expression});
        if !values.is_null() {
            request["ExpressionAttributeValues"] = values;
        }
        request
    };
    let two = json!({":a": {"S": "a"}, ":b": {"L": [{"N": "1"}]}});
    // It makes the item if it is not there.
    assert_eq!(rig.table("UpdateItem", update("1", "SET a = :a, b = :b REMOVE c", two.clone())).await.0, 200);
    assert_eq!(rig.table("UpdateItem", update("1", "remove a, c", Value::Null)).await.0, 200);
    assert_eq!(rig.cloud.items("A"), vec![("1".to_owned(), json!({"b": [1]}))]);
    for (expression, values, says) in [
        ("SET a = :a SET b = :b", two.clone(), "section can only be used once"),
        ("SET a = :a, a = :b", two.clone(), "overlap"),
        ("SET a = :a, b = :b REMOVE a", two.clone(), "overlap"),
        ("SET sk = :a, b = :b", two.clone(), "part of the key"),
        ("REMOVE pk", Value::Null, "part of the key"),
        ("SET at = :a, b = :b", two.clone(), "reserved keyword: at"),
        ("SET a = b", Value::Null, "Syntax error"),
        ("SET a = :a + :b", two.clone(), "Syntax error"),
        ("ADD a :a", json!({":a": {"N": "1"}}), "Syntax error"),
    ] {
        assert_eq!(rig.refused("UpdateItem", update("1", expression, values)).await, "ValidationException", "{expression}");
        assert!(rig.why().contains(says), "{expression}: {}", rig.why());
    }
    assert_eq!(rig.cloud.items("A"), vec![("1".to_owned(), json!({"b": [1]}))]);
}

#[tokio::test]
async fn an_item_has_a_whole_key_whole_values_and_at_most_400_kb() {
    let rig = Rig::new().await;
    let put = |item: Value| json!({"TableName": TABLE, "Item": item});
    let with = |name: &str, value: Value| {
        let mut item = key("A", "1");
        item[name] = value;
        put(item)
    };
    // 400 KB with the names: pk, A, sk, 1 and x are 7 bytes.
    let text = "x".repeat(400 * 1024 - 7);
    assert_eq!(rig.table("PutItem", with("x", json!({"S": text}))).await.0, 200);
    for (request, kind, says) in [
        (with("x", json!({"S": format!("{text}x")})), "ValidationException", "maximum allowed size"),
        (with("sk", json!({"S": ""})), "ValidationException", "empty string value. Key: sk"),
        (with("sk", json!({"N": "1"})), "ValidationException", "Type mismatch"),
        (with("pk", json!({"S": "p".repeat(2049)})), "ValidationException", "longer than 2048"),
        (put(json!({"pk": {"S": "A"}})), "ValidationException", "Missing the key sk"),
        (with("n", json!({"N": 5})), "SerializationException", "cannot be converted to String"),
        (with("n", json!({"N": "five"})), "ValidationException", "numeric value"),
        (with("n", json!({"S": "a", "N": "1"})), "ValidationException", "exactly one"),
        (with("n", json!("plain")), "SerializationException", "is an object"),
        (json!({"Item": key("A", "1")}), "ValidationException", "TableName"),
        (json!({"TableName": TABLE, "Item": key("A", "1"), "ReturnValues": "ALL_OLD"}), "ValidationException", "the member ReturnValues"),
    ] {
        assert_eq!(rig.refused("PutItem", request).await, kind, "{says}");
        assert!(rig.why().contains(says), "{says}: {}", rig.why());
    }
    let mut longer = key("A", "1");
    longer["x"] = json!({"S": "a"});
    assert_eq!(rig.refused("GetItem", json!({"TableName": TABLE, "Key": longer})).await, "ValidationException");
    let grow = json!({"TableName": TABLE, "Key": key("A", "1"), "UpdateExpression": "SET y = :y", "ExpressionAttributeValues": {":y": {"S": ""}}});
    assert_eq!(rig.refused("UpdateItem", grow.clone()).await, "ValidationException");
    assert_eq!(rig.refused("TransactWriteItems", json!({"TransactItems": [{"Update": grow}]})).await, "TransactionCanceledException");
    assert!(rig.why().contains("[ValidationError]"), "{}", rig.why());
}

#[tokio::test]
async fn a_query_has_one_partition_and_ends_a_page_at_a_megabyte() {
    let rig = Rig::new().await;
    for n in 1..=4 {
        rig.cloud.put("A", &format!("{n}"), json!({"x": "x".repeat(300 * 1024)}));
    }
    let ask = |condition: &str, more: Value| {
        let mut request = json!({"TableName": TABLE, "KeyConditionExpression": condition, "ExpressionAttributeValues": {":p": {"S": "A"}, ":s": {"S": "2"}}});
        request.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        request
    };
    let (_, answer) = rig.table("Query", ask("pk = :p AND sk >= :s", json!({}))).await;
    assert_eq!((&answer["Count"], answer.get("LastEvaluatedKey")), (&json!(3), None));
    let all = json!({"TableName": TABLE, "KeyConditionExpression": "pk = :p", "ExpressionAttributeValues": {":p": {"S": "A"}}});
    let (_, answer) = rig.table("Query", all).await;
    assert_eq!((&answer["Count"], &answer["LastEvaluatedKey"]), (&json!(3), &key("A", "3")));
    for (request, says) in [
        (ask("sk = :s AND sk = :p", json!({})), "missed key schema element: pk"),
        (ask("pk = :p AND x = :s", json!({})), "not supported"),
        (ask("pk > :p AND sk = :s", json!({})), "not supported"),
        (ask("pk = :p AND sk = :s", json!({"ExpressionAttributeValues": {":p": {"S": "A"}, ":s": {"S": ""}}})), "empty string value. Key: sk"),
        (ask("pk = :p AND sk = :s", json!({"ExpressionAttributeValues": {":p": {"S": ""}, ":s": {"S": "2"}}})), "empty string value. Key: pk"),
        (ask("pk = :p AND sk = :s", json!({"Limit": 0})), "greater than or equal to 1"),
        (ask("pk = :p AND sk > :s", json!({"ExclusiveStartKey": key("A", "1")})), "outside query boundaries"),
        (ask("pk = :p AND sk > :s", json!({"ExclusiveStartKey": key("B", "3")})), "outside query boundaries"),
        (ask("pk = :p AND sk > :s", json!({"FilterExpression": "attribute_exists(x)"})), "the member FilterExpression"),
    ] {
        assert_eq!(rig.refused("Query", request).await, "ValidationException", "{says}");
        assert!(rig.why().contains(says), "{says}: {}", rig.why());
    }
}

#[tokio::test]
async fn a_transaction_has_its_limits_and_its_token_counts_once() {
    let rig = Rig::new().await;
    let put = |sk: String, x: &str| json!({"Put": {"TableName": TABLE, "Item": {"pk": {"S": "A"}, "sk": {"S": sk}, "x": {"S": x}}}});
    let many = |n: usize, x: &str| (0..n).map(|i| put(i.to_string(), x)).collect::<Vec<_>>();
    assert_eq!(rig.table("TransactWriteItems", json!({"TransactItems": many(100, "")})).await.0, 200);
    let large = "x".repeat(390 * 1024);
    for (request, says) in [
        (json!({"TransactItems": many(101, "")}), "less than or equal to 100"),
        (json!({"TransactItems": []}), "greater than or equal to 1"),
        (json!({"TransactItems": [put("1".into(), ""), put("1".into(), "b")]}), "multiple operations on one item"),
        (json!({"TransactItems": many(11, &large)}), "4 MB"),
        (json!({"TransactItems": many(1, ""), "ClientRequestToken": "t".repeat(37)}), "length 1 to 36"),
        (json!({"TransactItems": many(1, ""), "ClientRequestToken": ""}), "length 1 to 36"),
    ] {
        assert_eq!(rig.refused("TransactWriteItems", request).await, "ValidationException", "{says}");
        assert!(rig.why().contains(says), "{says}: {}", rig.why());
    }

    let step = |old: u64| {
        json!({"ClientRequestToken": "first", "TransactItems": [{"Update": {"TableName": TABLE, "Key": key("B", "n"), "UpdateExpression": "SET n = :new", "ConditionExpression": "n = :old",
            "ExpressionAttributeValues": {":old": {"N": old.to_string()}, ":new": {"N": (old + 1).to_string()}}}}]})
    };
    rig.cloud.put("B", "n", json!({"n": 1}));
    // A token that failed is free, one that was used gives the same answer again without a second change.
    assert_eq!(rig.refused("TransactWriteItems", step(2)).await, "TransactionCanceledException");
    for _ in 0..2 {
        assert_eq!(rig.table("TransactWriteItems", step(1)).await, (200, json!({})));
        assert_eq!(rig.cloud.items("B"), vec![("n".to_owned(), json!({"n": 2}))]);
    }
    assert_eq!(rig.refused("TransactWriteItems", step(2)).await, "IdempotentParameterMismatchException");
    rig.cloud.set_now(NOW + 599);
    assert_eq!(rig.table("TransactWriteItems", step(1)).await.0, 200);
    rig.cloud.set_now(NOW + 600);
    assert_eq!(rig.refused("TransactWriteItems", step(1)).await, "TransactionCanceledException");
}

#[tokio::test]
async fn each_trouble_meets_the_calls_that_it_was_asked_for() {
    let rig = Rig::new().await;
    let put = |sk: &str| json!({"TableName": TABLE, "Item": key("A", sk)});
    let keys = |rig: &Rig| rig.cloud.items("A").into_iter().map(|(sk, _)| sk).collect::<Vec<_>>();
    let table = |trouble| rig.cloud.trouble(Service::Table, "PutItem A/1", trouble, 1);
    // By a part of the name, as often as it was asked for.
    rig.cloud.trouble(Service::Table, "PutItem A/1", Trouble::Status(500, "InternalServerError"), 2);
    assert_eq!(rig.table("PutItem", put("2")).await.0, 200);
    for status in [500, 500, 200] {
        assert_eq!(rig.table("PutItem", put("1")).await.0, status);
    }
    table(Trouble::Throttle);
    let (status, answer) = rig.table("PutItem", put("1")).await;
    assert_eq!((status, &answer["__type"]), (400, &json!("com.amazon.coral.availability#ThrottlingException")));
    table(Trouble::Conflict);
    assert_eq!(rig.refused("PutItem", put("1")).await, "TransactionConflictException");
    // Reads are never in the way of a transaction.
    rig.cloud.trouble(Service::Table, "", Trouble::Conflict, 1);
    assert_eq!(rig.table("GetItem", json!({"TableName": TABLE, "Key": key("A", "1")})).await.0, 200);
    let two = json!({"TransactItems": [{"Put": put("3")}, {"Put": put("4")}]});
    let (_, answer) = rig.table("TransactWriteItems", two).await;
    assert_eq!(answer["CancellationReasons"], json!([{"Code": "TransactionConflict", "Message": "Transaction is ongoing for the item"}, {"Code": "None"}]));

    // Nothing done and no answer; done and no answer; no answer of the right form.
    for (sk, trouble) in [("5", Trouble::HangUp), ("6", Trouble::Lost)] {
        rig.cloud.trouble(Service::Table, "PutItem", trouble, 1);
        assert_eq!(rig.table("PutItem", put(sk)).await, (0, Value::Null));
    }
    assert_eq!(keys(&rig), ["1", "2", "6"]);
    rig.cloud.trouble(Service::Table, "PutItem", Trouble::Garbage, 1);
    assert_eq!(rig.table("PutItem", put("7")).await, (200, Value::Null));
    assert_eq!(keys(&rig), ["1", "2", "6"]);

    let file = vec![b'x'; 200_000];
    rig.s3("PUT", "record/a", &[], &file).await;
    rig.cloud.trouble(Service::S3, "GET", Trouble::Cut, 1);
    let (status, head, body) = rig.s3("GET", "record/a", &[], b"").await;
    assert_eq!((status, head["content-length"].as_str(), body.len()), (200, "200000", 100_000));
    rig.cloud.trouble(Service::S3, "GET", Trouble::Huge, 1);
    let (status, _, body) = rig.s3("GET", "record/a", &[], b"").await;
    assert!(status == 200 && body.len() > 64 << 20, "{}", body.len());
    rig.cloud.trouble(Service::S3, "", Trouble::Throttle, 1);
    let (status, _, body) = rig.s3("GET", "record/a", &[], b"").await;
    assert_eq!((status, code(&body)), (503, "SlowDown"));
    // It meets what is signed badly too, and calls are counted whatever becomes of them.
    assert_eq!(rig.cloud.calls().iter().filter(|c| *c == "S3 GET record/a").count(), 3);
}

#[tokio::test(start_paused = true)]
async fn a_paused_clock_stands_still_and_a_late_answer_waits_on_it() {
    let rig = std::sync::Arc::new(Rig::new().await);
    let put = |seconds: u64| {
        let (rig, put) = (rig.clone(), json!({"TableName": TABLE, "Item": key("A", "1")}));
        tokio::spawn(async move { tokio::time::timeout(Duration::from_secs(seconds), rig.table("PutItem", put)).await })
    };
    // A time limit does not run out by itself.
    let begin = tokio::time::Instant::now();
    assert_eq!(put(1).await.unwrap().unwrap().0, 200);
    assert_eq!(begin.elapsed(), Duration::ZERO);

    rig.cloud.trouble(Service::Table, "", Trouble::Late(Duration::from_secs(30)), 2);
    rig.cloud.put("A", "1", json!({"old": true}));
    let call = put(10);
    until(|| rig.cloud.calls().len() == 2).await;
    assert_eq!(rig.cloud.items("A"), vec![("1".to_owned(), json!({}))], "the work is done before the answer");
    tokio::time::advance(Duration::from_secs(10)).await;
    assert!(call.await.unwrap().is_err());

    let call = put(60);
    until(|| rig.cloud.calls().len() == 3).await;
    tokio::time::advance(Duration::from_millis(29_900)).await;
    until(|| rig.cloud.connections().0 == 1).await;
    assert!(!call.is_finished());
    tokio::time::advance(Duration::from_millis(200)).await;
    assert_eq!(call.await.unwrap().unwrap().0, 200);
}

#[tokio::test]
async fn only_the_services_names_get_a_connection_and_open_ones_are_counted() {
    let rig = Rig::new().await;
    rig.s3("PUT", "record/a", &[], b"a").await;
    // The bucket's name in the path, a port in the host's name.
    let path = format!("https://s3.{REGION}.amazonaws.com:443/{BUCKET}/record/a");
    let (with, _) = rig.sign("s3", "GET", &path.replace(":443", ""), &headers(&[]), b"", NOW, None);
    assert_eq!(rig.cloud.follow("GET", &path.replace(":443", ""), &with, b"").await.0, 200);
    assert_eq!(rig.cloud.follow("GET", &path, &with, b"").await.0, 403, "the port is a part of the signed host");
    for host in ["example.com", "s3.amazonaws.com", "another.s3.xx-test-1.amazonaws.com"] {
        assert_eq!(rig.cloud.follow("GET", &format!("https://{host}/"), &headers(&[]), b"").await.0, 0, "{host}");
    }
    let other = |port: u16| std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
    assert!(other(rig.cloud.port()));

    rig.cloud.trouble(Service::S3, "", Trouble::Late(Duration::from_millis(300)), 3);
    assert!(rig.cloud.connections().1 >= 1);
    let get = || rig.s3("GET", "record/a", &[], b"");
    tokio::join!(get(), get(), get());
    assert_eq!(rig.cloud.connections().1, 3);
    until(|| rig.cloud.connections().0 == 0).await;
    let port = rig.cloud.port();
    drop(rig);
    until(|| !other(port)).await;
}
