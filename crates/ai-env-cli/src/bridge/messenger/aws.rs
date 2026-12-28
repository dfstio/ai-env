//! What the owner's commands ask of AWS: the messenger's table, its log and its record in the bucket. Each request is signed
//! here with the key of the identity that runs the command and goes straight to the service, a page at a time, so that no
//! command holds more than it needs.
//!
//! An answer that is cut, too long or of another form is a [`Fault`], never an empty page.
use super::client::{http_date, limited, why};
use crate::bridge::config::REGION;
use crate::bridge::identity::{EnvKey, Operator};
use crate::bridge::s3::client::{error_code, xml_elements, xml_values};
use crate::bridge::s3::presign::encode;
use crate::bridge::tls;
use crate::errors::{CliError, Result};
use crate::wire::redact::scrub;
use crate::wire::s3::bucket_host;
use crate::wire::time::parse_rfc3339;
use aws_sigv4::http_request::{sign, PayloadChecksumKind, PercentEncodingMode, SignableBody, SignableRequest, SigningSettings, UriPathNormalizationMode};
use reqwest::{Method, Response};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::time::Duration;

/// A request, from its connection to the end of its answer.
const WAIT: Duration = Duration::from_secs(20);
/// The same for a file, which has up to 100 MB.
const FILE_WAIT: Duration = Duration::from_secs(900);
const CONNECT: Duration = Duration::from_secs(10);
/// How often a request is made when its answer is lost or a fault of AWS.
pub(super) const TRIES: u32 = 3;
/// The longest answer to a write, and of a refusal.
pub(super) const SMALL: usize = 65_536;
/// The longest page or object. A page of the table or of the log has 1 MiB, and JSON writes some characters longer.
pub(super) const LARGE: usize = 8 << 20;

/// Whoever asks: the connections, and the key that signs.
pub(super) struct Aws {
    pub(super) http: reqwest::Client,
    pub(super) key: EnvKey,
}

/// No answer of AWS, or one that is no success or not to be understood.
#[derive(Debug)]
pub(super) struct Fault {
    /// Its error's name, such as `AccessDeniedException`.
    pub(super) kind: String,
    pub(super) text: String,
    /// The same request can succeed a little later.
    pub(super) again: bool,
    status: u16,
}

impl Fault {
    pub(super) fn here(text: impl Into<String>) -> Fault {
        Fault { kind: String::new(), text: text.into(), again: false, status: 0 }
    }

    fn lost(e: reqwest::Error) -> Fault {
        Fault { again: true, ..Fault::here(why(e)) }
    }

    /// S3 has no such object.
    fn is_missing(&self) -> bool {
        self.status == 404 && self.kind != "NoSuchBucket"
    }
}

/// A request before its signature.
struct Ask<'a> {
    service: &'static str,
    method: Method,
    url: String,
    headers: Vec<(&'static str, String)>,
    body: &'a str,
    wait: Duration,
}

/// Makes a request again when it was lost or AWS had a fault, signed anew: a signature is good for minutes only.
async fn tried<T>(once: impl AsyncFn() -> std::result::Result<T, Fault>) -> std::result::Result<T, Fault> {
    let mut tried = 0;
    loop {
        let fault = match once().await {
            Ok(answer) => return Ok(answer),
            Err(fault) => fault,
        };
        tried += 1;
        if !fault.again || tried == TRIES {
            return Err(fault);
        }
        tokio::time::sleep(Duration::from_millis(500 * u64::from(tried))).await;
    }
}

impl Aws {
    /// With the key of `operator`; exit 9 when it has none that could sign here.
    pub(super) fn of(what: &str, operator: &Operator) -> Result<Aws> {
        let key = operator.key().ok_or_else(|| CliError::Policy(format!("{what}: {} has no key that ai-env could sign with: run it alone (credentials/ops.env, one Touch ID) or as ai-env as ops -- ai-env {what} …", operator.describe())))?;
        Ok(Aws { http: tls::aws_client(CONNECT).map_err(|e| CliError::Msg(format!("{what}: {e}")))?, key })
    }

    /// The answer to `ask` when it is a success. Its body is still to come.
    async fn send(&self, ask: &Ask<'_>) -> std::result::Result<Response, Fault> {
        let mut settings = SigningSettings::default();
        if ask.service == "s3" {
            settings.percent_encoding_mode = PercentEncodingMode::Single;
            settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
            settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        }
        let identity = aws_sdk_lambdamicrovms::config::Credentials::new(self.key.id(), self.key.expose_secret(), None, None, "ai-env").into();
        let params = aws_sigv4::sign::v4::SigningParams::builder().identity(&identity).region(REGION).name(ask.service).time(std::time::SystemTime::now()).settings(settings);
        let params = params.build().map_err(|e| Fault::here(format!("signing parameters: {e}")))?.into();
        let headers = || ask.headers.iter().map(|(name, value)| (*name, value.as_str()));
        let signable = SignableRequest::new(ask.method.as_str(), ask.url.as_str(), headers(), SignableBody::Bytes(ask.body.as_bytes())).map_err(|e| Fault::here(format!("signable request: {e}")))?;
        let (signed, _signature) = sign(signable, &params).map_err(|e| Fault::here(format!("signing: {e}")))?.into_parts();
        let mut request = self.http.request(ask.method.clone(), &ask.url).timeout(ask.wait).body(ask.body.to_string());
        for (name, value) in headers().chain(signed.headers()) {
            request = request.header(name, value);
        }
        let reply = request.send().await.map_err(Fault::lost)?;
        let status = reply.status();
        if status.is_success() {
            return Ok(reply);
        }
        let answer = whole(reply, SMALL).await?;
        let doc: Value = serde_json::from_slice(&answer).unwrap_or(Value::Null);
        let kind = doc["__type"].as_str().and_then(|t| t.rsplit('#').next()).map(str::to_string).or_else(|| error_code(&String::from_utf8_lossy(&answer))).unwrap_or_default();
        let message: String = doc["message"].as_str().or(doc["Message"].as_str()).unwrap_or_default().chars().filter(|c| !c.is_control()).take(300).collect();
        let text = format!("HTTP {} {kind} {}", status.as_u16(), scrub(&message)).trim_end().to_string();
        let again = status.is_server_error() || kind.ends_with("ThrottlingException") || kind == "ProvisionedThroughputExceededException";
        Err(Fault { kind, text, again, status: status.as_u16() })
    }

    /// One operation of a service that speaks JSON, and the time of its answer when it says it.
    async fn json(&self, service: Json, operation: &str, body: &str, max: usize) -> std::result::Result<(Value, Option<u64>), Fault> {
        let Json { name, target, form } = service;
        let headers = vec![("content-type", form.to_string()), ("x-amz-target", format!("{target}.{operation}"))];
        let ask = Ask { service: name, method: Method::POST, url: format!("https://{name}.{REGION}.amazonaws.com/"), headers, body, wait: WAIT };
        tried(async || {
            let reply = self.send(&ask).await?;
            let date = reply.headers().get(reqwest::header::DATE).and_then(|v| v.to_str().ok()).and_then(http_date);
            Ok((serde_json::from_slice(&whole(reply, max).await?).unwrap_or(Value::Null), date))
        })
        .await
    }
}

/// The body of `reply`, which must not be longer than `max`.
async fn whole(reply: Response, max: usize) -> std::result::Result<Vec<u8>, Fault> {
    limited(reply, max).await.map_err(Fault::lost)?.ok_or_else(|| Fault::here(format!("its answer is longer than {max} bytes")))
}

fn other_form() -> Fault {
    Fault::here("its answer has another form than expected, or was cut")
}

struct Json {
    name: &'static str,
    target: &'static str,
    form: &'static str,
}

const DYNAMODB: Json = Json { name: "dynamodb", target: "DynamoDB_20120810", form: "application/x-amz-json-1.0" };
const CLOUDWATCH: Json = Json { name: "logs", target: "Logs_20140328", form: "application/x-amz-json-1.1" };

/// The messenger's table.
pub(super) struct Table {
    pub(super) name: String,
    pub(super) aws: Aws,
}

/// Attributes of an entry of the table: a text, a number, a yes or no.
pub(super) fn s<'a>(item: &'a Value, name: &str) -> Option<&'a str> {
    item[name]["S"].as_str()
}

pub(super) fn n(item: &Value, name: &str) -> Option<u64> {
    item[name]["N"].as_str()?.parse().ok()
}

pub(super) fn b(item: &Value, name: &str) -> Option<bool> {
    item[name]["BOOL"].as_bool()
}

impl Table {
    /// One entry written; the time of DynamoDB's own clock, when its answer says it.
    pub(super) async fn write(&self, operation: &str, body: &Value) -> std::result::Result<Option<u64>, Fault> {
        Ok(self.aws.json(DYNAMODB, operation, &body.to_string(), SMALL).await?.1)
    }

    /// The entry `pk`, `sk`, if there is one.
    pub(super) async fn get(&self, pk: &str, sk: &str) -> std::result::Result<Option<Value>, Fault> {
        let ask = json!({"TableName": self.name, "Key": {"pk": {"S": pk}, "sk": {"S": sk}}});
        match self.aws.json(DYNAMODB, "GetItem", &ask.to_string(), LARGE).await?.0 {
            Value::Object(mut answer) => match answer.remove("Item") {
                None => Ok(None),
                Some(item) if item.is_object() => Ok(Some(item)),
                Some(_) => Err(other_form()),
            },
            _ => Err(other_form()),
        }
    }

    /// The entries under `pk`, from the `sk` `from` on or from the last one backwards, until `take` has enough of them.
    pub(super) async fn each(&self, pk: &str, from: Option<&str>, backwards: bool, mut take: impl FnMut(&Value) -> bool) -> std::result::Result<(), Fault> {
        let mut ask = json!({"TableName": self.name, "KeyConditionExpression": "pk = :pk", "ExpressionAttributeValues": {":pk": {"S": pk}}, "ScanIndexForward": !backwards});
        if let Some(from) = from {
            ask["KeyConditionExpression"] = "pk = :pk AND sk >= :from".into();
            ask["ExpressionAttributeValues"][":from"] = json!({"S": from});
        }
        loop {
            let (mut page, _) = self.aws.json(DYNAMODB, "Query", &ask.to_string(), LARGE).await?;
            let items = page["Items"].as_array().ok_or_else(other_form)?;
            if !items.iter().all(&mut take) {
                return Ok(());
            }
            match page["LastEvaluatedKey"].take() {
                Value::Null => return Ok(()),
                last if last == ask["ExclusiveStartKey"] => return Err(other_form()),
                last => ask["ExclusiveStartKey"] = last,
            }
        }
    }
}

/// CloudWatch's logs.
pub(super) struct Logs {
    pub(super) aws: Aws,
}

/// An entry of a log group.
pub(super) struct Event {
    /// Unix milliseconds.
    pub(super) at: u64,
    pub(super) line: String,
}

impl Logs {
    /// The entries that `ask` (of FilterLogEvents) finds, a page at a time and the oldest first, until `take` has enough.
    pub(super) async fn each(&self, mut ask: Value, mut take: impl FnMut(Vec<Event>) -> bool) -> std::result::Result<(), Fault> {
        loop {
            let (mut page, _) = self.aws.json(CLOUDWATCH, "FilterLogEvents", &ask.to_string(), LARGE).await?;
            let event = |e: &Value| Some(Event { at: e["timestamp"].as_u64()?, line: e["message"].as_str()?.trim_end().to_string() });
            let mut events: Vec<Event> = page["events"].as_array().and_then(|all| all.iter().map(event).collect()).ok_or_else(other_form)?;
            events.sort_by_key(|e| e.at);
            if !take(events) {
                return Ok(());
            }
            match page["nextToken"].take() {
                Value::Null => return Ok(()),
                next if next == ask["nextToken"] => return Err(other_form()),
                next => ask["nextToken"] = next,
            }
        }
    }
}

/// The messenger's bucket.
pub(super) struct Bucket {
    pub(super) name: String,
    /// Whose it has to be.
    pub(super) account: String,
    pub(super) aws: Aws,
}

/// An object as a list names it.
#[derive(Debug, Clone)]
pub(super) struct Object {
    pub(super) key: String,
    pub(super) size: u64,
    /// Unix seconds.
    pub(super) modified: u64,
}

impl Bucket {
    fn ask(&self, method: Method, rest: &str, wait: Duration) -> Ask<'static> {
        let headers = vec![("x-amz-expected-bucket-owner", self.account.clone())];
        Ask { service: "s3", method, url: format!("https://{}/{rest}", bucket_host(&self.name)), headers, body: "", wait }
    }

    /// The objects under `prefix` behind the key `after`, a page of them, and whether there are more.
    pub(super) async fn page(&self, prefix: &str, after: Option<&str>) -> std::result::Result<(Vec<Object>, bool), Fault> {
        let after_it = after.map_or_else(String::new, |after| format!("&start-after={}", encode(after)));
        let ask = self.ask(Method::GET, &format!("?list-type=2&prefix={}{after_it}", encode(prefix)), WAIT);
        let answer = tried(async || whole(self.aws.send(&ask).await?, LARGE).await).await?;
        let text = String::from_utf8(answer).map_err(|_| other_form())?;
        if !text.contains("<ListBucketResult") || !text.trim_end().ends_with("</ListBucketResult>") {
            return Err(other_form());
        }
        let one = |xml: &str, name: &str| xml_values(xml, name).into_iter().next();
        let object = |xml: &str| {
            let modified = parse_rfc3339(&one(xml, "LastModified")?).and_then(|at| at.try_into().ok())?;
            Some(Object { key: one(xml, "Key")?, size: one(xml, "Size")?.parse().ok()?, modified })
        };
        let objects: Vec<Object> = xml_elements(&text, "Contents").into_iter().map(object).collect::<Option<_>>().ok_or_else(other_form)?;
        let more = match one(&text, "IsTruncated").as_deref() {
            Some("true") if !objects.is_empty() => true,
            Some("false") => false,
            _ => return Err(other_form()),
        };
        // In the order of their keys, each once: only so do the objects of one message stand together, and only so does it end.
        let keys = after.into_iter().chain(objects.iter().map(|o| o.key.as_str()));
        if !keys.is_sorted_by(|a, b| a < b) || !objects.iter().all(|o| o.key.starts_with(prefix)) {
            return Err(other_form());
        }
        Ok((objects, more))
    }

    /// The bytes of an object of the record that is no file; `None` when it is not there.
    pub(super) async fn read(&self, key: &str) -> std::result::Result<Option<Vec<u8>>, Fault> {
        let ask = self.ask(Method::GET, key, WAIT);
        there(tried(async || whole(self.aws.send(&ask).await?, LARGE).await).await)
    }

    /// An object's size and the SHA-256 that S3 computed when it was written.
    pub(super) async fn head(&self, key: &str) -> std::result::Result<Option<(u64, Option<String>)>, Fault> {
        let mut ask = self.ask(Method::HEAD, key, WAIT);
        ask.headers.push(("x-amz-checksum-mode", "ENABLED".to_string()));
        let look = async || {
            let reply = self.aws.send(&ask).await?;
            let header = |name: &str| reply.headers().get(name).and_then(|v| v.to_str().ok());
            let size = header("content-length").and_then(|v| v.parse().ok()).ok_or_else(other_form)?;
            Ok((size, header("x-amz-checksum-sha256").and_then(hex_of)))
        };
        there(tried(look).await)
    }

    /// An object's size and SHA-256, from its bytes, of which only a piece at a time is held.
    pub(super) async fn hash(&self, key: &str) -> std::result::Result<Option<(u64, Option<String>)>, Fault> {
        let ask = self.ask(Method::GET, key, FILE_WAIT);
        let read = async || {
            let mut reply = self.aws.send(&ask).await?;
            let (mut size, mut hash) = (0, Sha256::new());
            while let Some(piece) = reply.chunk().await.map_err(Fault::lost)? {
                size += piece.len() as u64;
                hash.update(&piece);
            }
            Ok((size, Some(hex::encode(hash.finalize()))))
        };
        there(tried(read).await)
    }
}

/// An object that is not there is no fault.
fn there<T>(answer: std::result::Result<T, Fault>) -> std::result::Result<Option<T>, Fault> {
    match answer {
        Ok(answer) => Ok(Some(answer)),
        Err(fault) if fault.is_missing() => Ok(None),
        Err(fault) => Err(fault),
    }
}

/// S3's form of a SHA-256 of the whole object, in hex.
fn hex_of(checksum: &str) -> Option<String> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.decode(checksum).ok().filter(|hash| hash.len() == 32).map(hex::encode)
}

#[cfg(test)]
mod tests {
    use super::super::stand_in::cloud::{Cloud, Copies};
    use super::super::stand_in::server::Answer;
    use super::*;

    /// A page of a list with these keys.
    fn list(keys: &[&str], more: &str) -> String {
        let object = |key: &&str| format!("<Contents><Key>{key}</Key><LastModified>2026-12-28T05:00:00.000Z</LastModified><Size>5</Size></Contents>");
        format!("<ListBucketResult><IsTruncated>{more}</IsTruncated>{}</ListBucketResult>", keys.iter().map(object).collect::<String>())
    }

    #[tokio::test]
    async fn a_list_that_is_not_whole_and_in_order_is_a_fault() {
        let good = list(&["record/a/1", "record/a/2"], "true");
        let cases: Vec<(String, Option<(usize, bool)>)> = vec![
            (good.clone(), Some((2, true))),
            (list(&["record/a/1"], "false"), Some((1, false))),
            (list(&[], "false"), Some((0, false))),
            // Cut behind a whole object.
            (good[..good.find("<Contents><Key>record/a/2").unwrap()].to_string(), None),
            (good.replace("</ListBucketResult>", ""), None),
            (list(&[], "true"), None),
            (list(&["record/a/1"], ""), None),
            (good.replace("<IsTruncated>true</IsTruncated>", ""), None),
            (list(&["record/a/2", "record/a/1"], "false"), None),
            (list(&["record/a/1", "record/a/1"], "false"), None),
            // Not behind the key that was asked for: it would never end.
            (list(&["record/a/0"], "true"), None),
            (list(&["upload/a/1"], "false"), None),
            (good.replace("<Size>5</Size>", ""), None),
            (good.replace("<Size>5</Size>", "<Size>-5</Size>"), None),
            (good.replace("2026-12-28T05:00:00.000Z", "yesterday"), None),
            (good.replace("ListBucketResult", "Error"), None),
        ];
        for (xml, wanted) in cases {
            let cloud = Cloud::with(Copies::default()).await;
            let answer = xml.clone();
            cloud.odd(move |_, _| Some(Answer::Whole(200, Vec::new(), answer.clone().into_bytes())));
            let page = cloud.bucket().page("record/", Some("record/a/0")).await;
            assert_eq!(page.as_ref().ok().map(|(objects, more)| (objects.len(), *more)), wanted, "{xml}: {page:?}");
            assert_eq!(cloud.s3.lines(), ["GET /?list-type=2&prefix=record%2F&start-after=record%2Fa%2F0"]);
        }
    }

    #[tokio::test]
    async fn an_entry_that_is_not_there_is_no_fault_and_one_of_another_form_is() {
        for (body, wanted) in [("{}", Some(None)), ("{\"Item\": {\"a\": {\"N\": \"5\"}}}", Some(Some(5))), ("{\"Item\": []}", None), ("{\"Item\": null}", None), ("[]", None), ("", None), ("{\"Item\": {\"a\"", None)] {
            let cloud = Cloud::with(Copies::default()).await;
            cloud.odd(move |_, _| Some(Answer::Whole(200, Vec::new(), body.as_bytes().to_vec())));
            let item = cloud.table().get("CONTROL", "SWITCH").await;
            assert_eq!(item.as_ref().ok().map(|item| item.as_ref().and_then(|item| n(item, "a"))), wanted, "{body}: {item:?}");
        }
    }

    /// Only a 404 says that an object is not there, and not that of a bucket that is not there.
    #[tokio::test]
    async fn an_object_is_missing_only_when_s3_says_so() {
        for (status, body, is_missing) in [
            (404, "<Error><Code>NoSuchKey</Code></Error>", true),
            (404, "", true),
            (404, "<Error><Code>NoSuchBucket</Code></Error>", false),
            (403, "<Error><Code>AccessDenied</Code></Error>", false),
            (400, "<Error><Code>AuthorizationHeaderMalformed</Code></Error>", false),
        ] {
            let cloud = Cloud::with(Copies::default()).await;
            cloud.odd(move |_, _| Some(Answer::Whole(status, Vec::new(), body.as_bytes().to_vec())));
            let bucket = cloud.bucket();
            assert_eq!(matches!(bucket.read("record/a/message.json").await, Ok(None)), is_missing, "{status} {body}");
            assert_eq!(matches!(bucket.hash("record/a/file-1").await, Ok(None)), is_missing, "{status} {body}");
            assert_eq!(cloud.s3.lines().len(), 2, "asked once each: {status} {body}");
        }
    }
}
