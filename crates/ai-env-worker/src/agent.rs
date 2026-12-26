//! The Mac's signing agent: its line protocol and its client (WM-R9, WM-R10). The agent itself is M's
//! (`ai-env relay agent`).
//!
//! One request per connection: the client writes one JSON object and `\n` (at most 4096 bytes with it),
//! the agent answers one JSON object and `\n` (at most 8192) and closes. Every object carries its version,
//! `"v":1` or `"v":2`; unknown fields and any other `v` are refused (the agent answers them `bad_request`).
//!
//! Version 1 is for an Ed25519 worker key and mints the session tokens. Version 2 signs with an ML-DSA-65 worker
//! key; its status shows a key of either algorithm. An answer has its request's version.

use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

use crate::keys::{Alg, KeyRef, PublicKey, PUBLIC_KEY_LEN};

/// Names the agent's socket when set and not empty.
pub const AGENT_SOCKET_ENV: &str = "AI_ENV_RELAY_AGENT_SOCK";
/// The socket's file name under `<bridge root>/state/`.
pub const AGENT_SOCKET_FILE: &str = "relay-agent.sock";
/// The longest request line, its newline included.
pub const REQUEST_MAX: usize = 4096;
/// The longest response line, its newline included.
pub const RESPONSE_MAX: usize = 8192;
/// The connect budget.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// The whole exchange's budget.
pub const IO_TIMEOUT: Duration = Duration::from_secs(5);

/// The protocol's two versions.
const V1: u32 = 1;
const V2: u32 = 2;

/// WM-R10's path: the variable, else `$AI_ENV_BRIDGE_DIR/state/…`, else `$HOME/.config/ai-env/bridge/state/…`.
pub fn default_socket_path() -> Option<PathBuf> {
    let set = |name: &str| std::env::var_os(name).filter(|v| !v.is_empty());
    if let Some(path) = set(AGENT_SOCKET_ENV) {
        return Some(PathBuf::from(path));
    }
    if let Some(root) = set("AI_ENV_BRIDGE_DIR") {
        return Some(PathBuf::from(root).join("state").join(AGENT_SOCKET_FILE));
    }
    set("HOME").map(|home| PathBuf::from(home).join(".config/ai-env/bridge/state").join(AGENT_SOCKET_FILE))
}

/// One request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// The agent's status.
    Status,
    /// Sign a worker's handshake transcript (built by the agent itself).
    SignWorkerAuth(SignRequest),
    /// Mint a VM session token.
    MintSession(MintRequest),
}

/// The fields the agent builds a transcript from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignRequest {
    /// The worker id.
    pub worker_id: String,
    /// The relay id.
    pub relay_id: String,
    /// The challenge's nonce.
    pub nonce: Vec<u8>,
    /// The worker's key: its algorithm decides the line's version.
    pub key: crate::keys::KeyRef,
    /// `Hello.protocol`.
    pub protocol: u32,
}

/// What a token is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintRequest {
    /// The VM.
    pub vm_id: String,
    /// The spawn's id.
    pub session_id: String,
    /// The chat's access id (R-148), chosen by the Mac, never by a VM: the relay's key into the access list (R-145). The
    /// relay never forwards or logs it.
    pub chat_id: Option<String>,
    /// The grant.
    pub grant_id: String,
    /// The latest expiry asked, unix seconds.
    pub exp: u64,
}

/// One answer. Its `Debug` shows a token's and a signature's length, never their bytes (WM-R55).
#[derive(Clone, PartialEq, Eq)]
pub enum Response {
    /// The agent's status.
    Status(AgentStatus),
    /// A transcript's signature.
    Signed {
        /// The signature: 64 bytes of Ed25519, 3309 of ML-DSA-65.
        signature: Vec<u8>,
    },
    /// A minted token.
    Minted {
        /// The token.
        token: String,
        /// Its expiry, unix seconds.
        exp: u64,
    },
    /// A refusal.
    Refused {
        /// The refusal's code word.
        error: String,
        /// Its text.
        message: String,
    },
}

impl fmt::Debug for Response {
    /// `Minted { token: <n bytes>, exp: … }` and `Signed { signature: <64 bytes> }`: one `{:?}` of an answer
    /// never logs a live token (WM-R55) or a signature (WM-R39).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Response::Status(s) => f.debug_tuple("Status").field(s).finish(),
            Response::Signed { signature } => f.debug_struct("Signed").field("signature", &format_args!("<{} bytes>", signature.len())).finish(),
            Response::Minted { token, exp } => f.debug_struct("Minted").field("token", &format_args!("<{} bytes>", token.len())).field("exp", exp).finish(),
            Response::Refused { error, message } => f.debug_struct("Refused").field("error", error).field("message", message).finish(),
        }
    }
}

/// The agent's status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentStatus {
    /// Its pid.
    pub pid: u32,
    /// When it ends, unix seconds.
    pub until: u64,
    /// The worker id it signs for.
    pub worker_id: String,
    /// Its worker key.
    pub worker_key: crate::keys::PublicKey,
    /// Its session key.
    pub session_key: crate::keys::PublicKey,
    /// Signatures made.
    pub signed: u64,
    /// Tokens minted.
    pub minted: u64,
}

// The lines on the socket, field for field (WM-R9).

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusLine {
    v: u32,
    op: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignLine {
    v: u32,
    op: String,
    worker_id: String,
    relay_id: String,
    nonce: String,
    alg: String,
    public_key: String,
    protocol: u32,
}

/// Version 2's: the agent holds the key, 1952 bytes, so its `key_fp` is enough.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignLineV2 {
    v: u32,
    op: String,
    worker_id: String,
    relay_id: String,
    nonce: String,
    alg: String,
    key_fp: String,
    protocol: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MintLine {
    v: u32,
    op: String,
    vm_id: String,
    session_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    chat_id: Option<String>,
    grant_id: String,
    exp: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusAnswer {
    v: u32,
    ok: bool,
    pid: u32,
    until: u64,
    worker_id: String,
    worker_key: String,
    session_key: String,
    signed: u64,
    minted: u64,
}

/// Version 2's: `worker_key` only names an ML-DSA-65 key, so the key itself comes beside it.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusAnswerV2 {
    v: u32,
    ok: bool,
    pid: u32,
    until: u64,
    worker_id: String,
    worker_key: String,
    session_key: String,
    signed: u64,
    minted: u64,
    worker_public_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedAnswer {
    v: u32,
    ok: bool,
    signature: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MintedAnswer {
    v: u32,
    ok: bool,
    token: String,
    exp: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusedAnswer {
    v: u32,
    ok: bool,
    error: String,
    message: String,
}

const OP_STATUS: &str = "status";
const OP_SIGN: &str = "sign_worker_auth";
const OP_MINT: &str = "mint_session";

/// `value` and `\n`.
fn line_of<T: Serialize>(value: &T) -> Vec<u8> {
    let mut line = serde_json::to_vec(value).unwrap_or_default();
    line.push(b'\n');
    line
}

/// One JSON object of at most `max` bytes with its newline, `"v"` 1 or 2, and the field `key` a string; its
/// version, its fields and that string.
fn object(line: &[u8], max: usize, what: &str, key: &str) -> Result<(u32, serde_json::Value, String), AgentError> {
    let body = line.strip_suffix(b"\n").unwrap_or(line);
    if body.len() >= max {
        return Err(AgentError(format!("{what} of {} bytes, over {max}", body.len() + 1)));
    }
    let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| AgentError(format!("{what} is not one JSON object")))?;
    let v = value.get("v").and_then(serde_json::Value::as_u64);
    let v = [V1, V2].into_iter().find(|&known| v == Some(u64::from(known))).ok_or_else(|| AgentError(format!("{what} is not version 1 or 2")))?;
    let tag = match value.get(key) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Bool(b)) => b.to_string(),
        _ => return Err(AgentError(format!("{what} has no {key}"))),
    };
    Ok((v, value, tag))
}

fn typed<T: DeserializeOwned>(value: serde_json::Value, what: &str) -> Result<T, AgentError> {
    serde_json::from_value(value).map_err(|e| AgentError(format!("{what}: {e}")))
}

/// `b64` of exactly `len` bytes.
fn bytes_of(b64: &str, len: usize, what: &str) -> Result<Vec<u8>, AgentError> {
    match STANDARD.decode(b64) {
        Ok(bytes) if bytes.len() == len => Ok(bytes),
        _ => Err(AgentError(format!("{what} is not the base64 of {len} bytes"))),
    }
}

fn status_line(v: u32) -> Vec<u8> {
    line_of(&StatusLine { v, op: OP_STATUS.into() })
}

/// One JSON line, in the one version that a client writes this request in.
pub fn encode_request(r: &Request) -> Vec<u8> {
    match r {
        Request::Status => status_line(V2),
        Request::SignWorkerAuth(s) => {
            let (op, alg, nonce) = (OP_SIGN.into(), s.key.alg().as_str().into(), STANDARD.encode(&s.nonce));
            let (worker_id, relay_id, protocol) = (s.worker_id.clone(), s.relay_id.clone(), s.protocol);
            match &s.key {
                KeyRef::Ed25519(key) => line_of(&SignLine { v: V1, op, worker_id, relay_id, nonce, alg, public_key: STANDARD.encode(key), protocol }),
                KeyRef::MlDsa65(digest) => line_of(&SignLineV2 { v: V2, op, worker_id, relay_id, nonce, alg, key_fp: crate::mldsa::hex(digest), protocol }),
            }
        }
        Request::MintSession(m) => line_of(&MintLine {
            v: V1,
            op: OP_MINT.into(),
            vm_id: m.vm_id.clone(),
            session_id: m.session_id.clone(),
            chat_id: m.chat_id.clone(),
            grant_id: m.grant_id.clone(),
            exp: m.exp,
        }),
    }
}

/// One JSON line back, and its version, which the answer takes; unknown fields, any `v` but 1 and 2, and an
/// operation its version does not have are refused.
pub fn decode_request(line: &[u8]) -> Result<(u32, Request), AgentError> {
    let (v, value, op) = object(line, REQUEST_MAX, "a request", "op")?;
    let request = match (v, op.as_str()) {
        (_, OP_STATUS) => typed::<StatusLine>(value, "a status request").map(|_| Request::Status)?,
        (V1, OP_SIGN) => {
            let s: SignLine = typed(value, "a sign_worker_auth request")?;
            alg_is(&s.alg, Alg::Ed25519)?;
            let nonce = bytes_of(&s.nonce, ai_env_source::wire::NONCE_LEN, "the nonce")?;
            let key = bytes_of(&s.public_key, PUBLIC_KEY_LEN, "the public key")?;
            let key = PublicKey::from_bytes(&key).map_err(|e| AgentError(e.to_string()))?.key_ref();
            Request::SignWorkerAuth(SignRequest { worker_id: s.worker_id, relay_id: s.relay_id, nonce, key, protocol: s.protocol })
        }
        (V2, OP_SIGN) => {
            let s: SignLineV2 = typed(value, "a sign_worker_auth request")?;
            alg_is(&s.alg, Alg::MlDsa65)?;
            let nonce = bytes_of(&s.nonce, ai_env_source::wire::NONCE_LEN, "the nonce")?;
            let key = KeyRef::of_key_fp(&s.key_fp).map_err(|e| AgentError(e.to_string()))?;
            Request::SignWorkerAuth(SignRequest { worker_id: s.worker_id, relay_id: s.relay_id, nonce, key, protocol: s.protocol })
        }
        (V1, OP_MINT) => {
            let m: MintLine = typed(value, "a mint_session request")?;
            Request::MintSession(MintRequest { vm_id: m.vm_id, session_id: m.session_id, chat_id: m.chat_id, grant_id: m.grant_id, exp: m.exp })
        }
        (_, other) => return Err(AgentError(format!("unknown op {other:?}"))),
    };
    Ok((v, request))
}

/// A sign request's `alg` is the one its version signs with.
fn alg_is(text: &str, want: Alg) -> Result<(), AgentError> {
    if Alg::parse(text) == Some(want) {
        Ok(())
    } else {
        Err(AgentError(format!("alg {text:?} is not {}", want.as_str())))
    }
}

/// One JSON line of version `v`, the request's. An answer that this version cannot say is written as a refusal.
pub fn encode_response(v: u32, r: &Response) -> Vec<u8> {
    match (v, r) {
        (V1, Response::Status(s)) if s.worker_key.alg() == Alg::Ed25519 => line_of(&StatusAnswer {
            v,
            ok: true,
            pid: s.pid,
            until: s.until,
            worker_id: s.worker_id.clone(),
            worker_key: s.worker_key.text(),
            session_key: s.session_key.text(),
            signed: s.signed,
            minted: s.minted,
        }),
        (V2, Response::Status(s)) => line_of(&StatusAnswerV2 {
            v,
            ok: true,
            pid: s.pid,
            until: s.until,
            worker_id: s.worker_id.clone(),
            worker_key: s.worker_key.text(),
            session_key: s.session_key.text(),
            signed: s.signed,
            minted: s.minted,
            worker_public_key: s.worker_key.b64(),
        }),
        (_, Response::Signed { signature }) => line_of(&SignedAnswer { v, ok: true, signature: STANDARD.encode(signature) }),
        (V1, Response::Minted { token, exp }) => line_of(&MintedAnswer { v, ok: true, token: token.clone(), exp: *exp }),
        (_, Response::Refused { error, message }) => line_of(&RefusedAnswer { v, ok: false, error: error.clone(), message: message.clone() }),
        _ => line_of(&RefusedAnswer { v, ok: false, error: "unsupported".into(), message: format!("no version {v} form") }),
    }
}

/// One JSON line back, of either version.
pub fn decode_response(line: &[u8]) -> Result<Response, AgentError> {
    let (v, value, ok) = object(line, RESPONSE_MAX, "an answer", "ok")?;
    if ok != "true" {
        let r: RefusedAnswer = typed(value, "a refusal")?;
        return Ok(Response::Refused { error: r.error, message: r.message });
    }
    let has = |key: &str| value.get(key).is_some();
    if has("signature") {
        let s: SignedAnswer = typed(value, "a signature")?;
        let alg = if v == V1 { Alg::Ed25519 } else { Alg::MlDsa65 };
        Ok(Response::Signed { signature: bytes_of(&s.signature, alg.signature_len(), "the signature")? })
    } else if has("token") && v == V1 {
        let m: MintedAnswer = typed(value, "a token")?;
        Ok(Response::Minted { token: m.token, exp: m.exp })
    } else {
        status_of(v, value).map(Response::Status)
    }
}

fn status_of(v: u32, value: serde_json::Value) -> Result<AgentStatus, AgentError> {
    let key = |text: &str, what: &str| PublicKey::parse_text(text).map_err(|e| AgentError(format!("{what}: {e}")));
    if v == V1 {
        let s: StatusAnswer = typed(value, "a status")?;
        return Ok(AgentStatus {
            pid: s.pid,
            until: s.until,
            worker_key: key(&s.worker_key, "worker_key")?,
            session_key: key(&s.session_key, "session_key")?,
            worker_id: s.worker_id,
            signed: s.signed,
            minted: s.minted,
        });
    }
    let s: StatusAnswerV2 = typed(value, "a status")?;
    let name = KeyRef::parse_text(&s.worker_key).map_err(|e| AgentError(format!("worker_key: {e}")))?;
    let raw = bytes_of(&s.worker_public_key, name.alg().public_key_len(), "worker_public_key")?;
    let worker_key = PublicKey::from_raw(name.alg(), &raw).map_err(|e| AgentError(format!("worker_public_key: {e}")))?;
    if worker_key.key_ref() != name {
        return Err(AgentError("worker_public_key is not worker_key's".into()));
    }
    Ok(AgentStatus {
        pid: s.pid,
        until: s.until,
        worker_key,
        session_key: key(&s.session_key, "session_key")?,
        worker_id: s.worker_id,
        signed: s.signed,
        minted: s.minted,
    })
}

/// One request over a new connection, within `budget` (the connect within `CONNECT_TIMEOUT` too). An agent that knows
/// version 1 alone refuses version 2's status as `bad_request`: it is asked once more, in version 1, over a second
/// connection within the same budget.
pub async fn request(socket: &Path, req: &Request, budget: Duration) -> Result<Response, AgentError> {
    let asked = async {
        let answer = exchange(socket, &encode_request(req), budget).await?;
        match (req, &answer) {
            (Request::Status, Response::Refused { error, .. }) if error == "bad_request" => exchange(socket, &status_line(V1), budget).await,
            _ => Ok(answer),
        }
    };
    match tokio::time::timeout(budget, asked).await {
        Ok(answer) => answer,
        Err(_) => Err(AgentError(format!("relay agent at {}: no answer within {} ms", socket.display(), budget.as_millis()))),
    }
}

/// `line` over a new connection, and its answer; the caller holds the time.
async fn exchange(socket: &Path, line: &[u8], budget: Duration) -> Result<Response, AgentError> {
    let shown = socket.display();
    let connect = tokio::time::timeout(CONNECT_TIMEOUT.min(budget), tokio::net::UnixStream::connect(socket));
    let mut stream = match connect.await {
        Ok(Ok(stream)) => stream,
        Ok(Err(e)) => return Err(AgentError(format!("relay agent at {shown}: {e}"))),
        Err(_) => return Err(AgentError(format!("relay agent at {shown}: no connection within {} ms", CONNECT_TIMEOUT.min(budget).as_millis()))),
    };
    stream.write_all(line).await.map_err(|e| AgentError(format!("relay agent at {shown}: {e}")))?;
    let mut answer = Vec::with_capacity(1024);
    let mut reader = BufReader::new(stream).take(RESPONSE_MAX as u64);
    reader.read_until(b'\n', &mut answer).await.map_err(|e| AgentError(format!("relay agent at {shown}: {e}")))?;
    if answer.last() != Some(&b'\n') {
        return Err(AgentError(format!("relay agent at {shown}: no whole answer line within {RESPONSE_MAX} bytes")));
    }
    decode_response(&answer).map_err(|e| AgentError(format!("relay agent at {shown}: {e}")))
}

/// The agent could not be reached, or its line did not parse; it names the socket, never a key. Phase 0
/// freezes the name; W chooses its variants.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct AgentError(String);

impl AgentError {
    pub(crate) fn new(message: impl Into<String>) -> AgentError {
        AgentError(message.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_keys::{test_key, test_mldsa_key};

    /// Set (to a `;`-joined list of `NAME=value`) only in the child process the env test re-executes.
    const CHILD: &str = "AI_ENV_WORKER_AGENT_ENV_CHILD";

    fn key(seed: u8) -> PublicKey {
        test_key(seed).public_key()
    }

    fn requests() -> Vec<Request> {
        vec![
            Request::Status,
            Request::SignWorkerAuth(SignRequest {
                worker_id: "worker-a".into(),
                relay_id: "relay-test".into(),
                nonce: (0u8..32).collect(),
                key: key(1).key_ref(),
                protocol: 1,
            }),
            Request::MintSession(MintRequest {
                vm_id: "microvm-0199a1b2-0000-7000-8000-000000000001".into(),
                session_id: "0199a1b2-0000-7000-8000-000000000002".into(),
                chat_id: Some("0199a1b2-0000-4000-8000-000000000003".into()),
                grant_id: "default".into(),
                exp: 1_800_028_800,
            }),
            Request::MintSession(MintRequest {
                vm_id: "vm-0000".into(),
                session_id: "0199a1b2-0000-7000-8000-000000000002".into(),
                chat_id: None,
                grant_id: "default".into(),
                exp: 1,
            }),
        ]
    }

    /// WM-T9.
    #[test]
    fn the_agent_protocol_round_trips_and_refuses_what_it_does_not_know() {
        for r in requests() {
            let line = encode_request(&r);
            assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1, "one line");
            assert_eq!(line.last(), Some(&b'\n'));
            let v = if r == Request::Status { 2 } else { 1 };
            assert_eq!(decode_request(&line), Ok((v, r)));
        }
        let answers = vec![
            Response::Status(AgentStatus { pid: 42, until: 1_800_043_200, worker_id: "mac".into(), worker_key: key(1), session_key: key(7), signed: 1, minted: 2 }),
            Response::Signed { signature: vec![9u8; 64] },
            Response::Minted { token: "0199a1b2-0000-7000-8000-000000000001".into(), exp: 1_800_028_800 },
            Response::Refused { error: "wrong_worker".into(), message: "this agent signs for worker mac".into() },
        ];
        for r in answers {
            let line = encode_response(1, &r);
            assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1, "one line");
            assert_eq!(decode_response(&line), Ok(r));
        }
        // `Debug` shows a token's and a signature's length, never their bytes (WM-R55).
        let token = "0199a1b2-0000-7000-8000-000000000001";
        let shown = format!("{:?} {:?}", Response::Minted { token: token.into(), exp: 7 }, Response::Signed { signature: vec![9u8; 64] });
        assert_eq!(shown, "Minted { token: <36 bytes>, exp: 7 } Signed { signature: <64 bytes> }");
        assert!(!shown.contains(token));
        let status = String::from_utf8(encode_response(1, &Response::Status(AgentStatus {
            pid: 1,
            until: 2,
            worker_id: "mac".into(),
            worker_key: key(1),
            session_key: key(7),
            signed: 0,
            minted: 0,
        })))
        .expect("text");
        assert!(status.starts_with(r#"{"v":1,"ok":true,"pid":1,"until":2,"worker_id":"mac","worker_key":"ed25519:"#), "{status}");
        assert_eq!(String::from_utf8(encode_request(&Request::Status)).expect("text"), "{\"v\":2,\"op\":\"status\"}\n");

        for v in [1, 2] {
            let padded = format!("{{\"v\":{v},\"op\":\"status\"}}{}\n", " ".repeat(REQUEST_MAX - 21));
            assert_eq!(padded.len(), 4097);
            assert!(decode_request(padded.as_bytes()).is_err(), "4097 bytes");
            let fits = format!("{{\"v\":{v},\"op\":\"status\"}}{}\n", " ".repeat(REQUEST_MAX - 22));
            assert_eq!(decode_request(fits.as_bytes()), Ok((v, Request::Status)), "4096 bytes");
        }
        for bad in [
            r#"{"v":3,"op":"status"}"#.to_string(),
            r#"{"op":"status"}"#.to_string(),
            r#"{"v":1,"op":"shutdown"}"#.to_string(),
            r#"{"v":1,"op":"status","extra":true}"#.to_string(),
            String::from_utf8(encode_request(&requests()[1])).expect("text").replace(&STANDARD.encode((0u8..32).collect::<Vec<_>>()), &STANDARD.encode([0u8; 31])),
            String::from_utf8(encode_request(&requests()[1])).expect("text").replace(&key(1).b64(), &STANDARD.encode([0u8; 33])),
            String::from_utf8(encode_request(&requests()[1])).expect("text").replace("\"ed25519\"", "\"rsa\""),
            "not json".to_string(),
        ] {
            assert!(decode_request(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(decode_response(br#"{"v":1,"ok":true,"signature":"AAAA"}"#).is_err(), "a short signature");
        assert!(decode_response(br#"{"v":1,"ok":false,"error":"x","message":"y","extra":1}"#).is_err());
        assert!(decode_response(format!("{}\n", "x".repeat(RESPONSE_MAX)).as_bytes()).is_err());

        let home = "/tmp/ai-env-worker-home";
        let cases: [(&str, Option<String>); 5] = [
            (&format!("{AGENT_SOCKET_ENV}=/tmp/a.sock;AI_ENV_BRIDGE_DIR=/tmp/b;HOME={home}"), Some("/tmp/a.sock".into())),
            (&format!("{AGENT_SOCKET_ENV}=;AI_ENV_BRIDGE_DIR=/tmp/b;HOME={home}"), Some("/tmp/b/state/relay-agent.sock".into())),
            (&format!("AI_ENV_BRIDGE_DIR=;HOME={home}"), Some(format!("{home}/.config/ai-env/bridge/state/relay-agent.sock"))),
            (&format!("HOME={home}"), Some(format!("{home}/.config/ai-env/bridge/state/relay-agent.sock"))),
            ("", None),
        ];
        for (env, want) in cases {
            assert_eq!(socket_path_in_child(env), want.map(PathBuf::from), "env {env:?}");
        }
    }

    /// An ML-DSA-65 key.
    fn mldsa(seed: u8) -> PublicKey {
        PublicKey::MlDsa65(test_mldsa_key(seed).public_key().clone())
    }

    fn sign(key: &PublicKey) -> Request {
        Request::SignWorkerAuth(SignRequest { worker_id: "worker-a".into(), relay_id: "relay-test".into(), nonce: (0u8..32).collect(), key: key.key_ref(), protocol: 1 })
    }

    fn status(worker_key: &PublicKey) -> Response {
        let worker_key = worker_key.clone();
        Response::Status(AgentStatus { pid: 42, until: 1_800_043_200, worker_id: "worker-a".into(), worker_key, session_key: key(7), signed: 1, minted: 2 })
    }

    /// The lines of both versions as they stand on the socket: a peer of another build reads and writes these bytes.
    #[test]
    fn each_version_has_its_own_lines() {
        let nonce = STANDARD.encode((0u8..32).collect::<Vec<_>>());
        let (ed25519, ml_dsa) = (key(1), mldsa(1));
        let fp = ml_dsa.key_ref().key_fp().expect("a key_fp");
        let mint = |chat_id: Option<&str>| {
            Request::MintSession(MintRequest { vm_id: "vm-0000".into(), session_id: "session-1".into(), chat_id: chat_id.map(Into::into), grant_id: "default".into(), exp: 7 })
        };
        assert_eq!(status_line(1), b"{\"v\":1,\"op\":\"status\"}\n");
        assert_eq!(decode_request(&status_line(1)), Ok((1, Request::Status)));
        for (v, request, line) in [
            (2, Request::Status, r#"{"v":2,"op":"status"}"#.to_string()),
            (
                1,
                sign(&ed25519),
                format!(
                    r#"{{"v":1,"op":"sign_worker_auth","worker_id":"worker-a","relay_id":"relay-test","nonce":"{nonce}","alg":"ed25519","public_key":"{}","protocol":1}}"#,
                    ed25519.b64()
                ),
            ),
            (
                2,
                sign(&ml_dsa),
                format!(r#"{{"v":2,"op":"sign_worker_auth","worker_id":"worker-a","relay_id":"relay-test","nonce":"{nonce}","alg":"ml-dsa-65","key_fp":"{fp}","protocol":1}}"#),
            ),
            (1, mint(Some("chat-1")), r#"{"v":1,"op":"mint_session","vm_id":"vm-0000","session_id":"session-1","chat_id":"chat-1","grant_id":"default","exp":7}"#.into()),
            (1, mint(None), r#"{"v":1,"op":"mint_session","vm_id":"vm-0000","session_id":"session-1","grant_id":"default","exp":7}"#.into()),
        ] {
            assert_eq!(String::from_utf8(encode_request(&request)).expect("text"), format!("{line}\n"));
            assert_eq!(decode_request(format!("{line}\n").as_bytes()), Ok((v, request)), "{line}");
        }

        let session = key(7).text();
        let shared = |key: &PublicKey| format!(r#""ok":true,"pid":42,"until":1800043200,"worker_id":"worker-a","worker_key":"{}","session_key":"{session}","signed":1,"minted":2"#, key.text());
        let signed = |alg: Alg| Response::Signed { signature: vec![9u8; alg.signature_len()] };
        let refused = || Response::Refused { error: "wrong_worker".into(), message: "this agent signs for worker mac".into() };
        let v1_status = format!(r#"{{"v":1,{}}}"#, shared(&ed25519));
        for (v, answer, line) in [
            (1, status(&ed25519), v1_status),
            (2, status(&ed25519), format!(r#"{{"v":2,{},"worker_public_key":"{}"}}"#, shared(&ed25519), ed25519.b64())),
            (2, status(&ml_dsa), format!(r#"{{"v":2,{},"worker_public_key":"{}"}}"#, shared(&ml_dsa), ml_dsa.b64())),
            (1, signed(Alg::Ed25519), format!(r#"{{"v":1,"ok":true,"signature":"{}"}}"#, STANDARD.encode([9u8; 64]))),
            (2, signed(Alg::MlDsa65), format!(r#"{{"v":2,"ok":true,"signature":"{}"}}"#, STANDARD.encode([9u8; 3309]))),
            (1, Response::Minted { token: "a.b".into(), exp: 7 }, r#"{"v":1,"ok":true,"token":"a.b","exp":7}"#.into()),
            (1, refused(), r#"{"v":1,"ok":false,"error":"wrong_worker","message":"this agent signs for worker mac"}"#.into()),
            (2, refused(), r#"{"v":2,"ok":false,"error":"wrong_worker","message":"this agent signs for worker mac"}"#.into()),
        ] {
            assert_eq!(String::from_utf8(encode_response(v, &answer)).expect("text"), format!("{line}\n"));
            assert_eq!(decode_response(format!("{line}\n").as_bytes()), Ok(answer), "{line}");
        }
        let shown = format!("{:?}", signed(Alg::MlDsa65));
        assert_eq!(shown, "Signed { signature: <3309 bytes> }");
    }

    /// What a version does not have is refused by name, and so is a line whose parts do not fit each other.
    #[test]
    fn a_version_refuses_what_only_the_other_has() {
        let (ed25519, ml_dsa) = (key(1), mldsa(1));
        let text = |line: Vec<u8>| String::from_utf8(line).expect("text");
        let (v1_sign, v2_sign) = (text(encode_request(&sign(&ed25519))), text(encode_request(&sign(&ml_dsa))));
        let as_v = |v: u32, line: &str| {
            let (_, rest) = line.split_once(',').expect("a version first");
            format!("{{\"v\":{v},{rest}")
        };
        let fp = ml_dsa.key_ref().key_fp().expect("a key_fp");
        for (line, want) in [
            (as_v(2, &text(encode_request(&requests()[2]))), "unknown op \"mint_session\""),
            (v1_sign.replace("\"ed25519\"", "\"ml-dsa-65\""), "alg \"ml-dsa-65\" is not ed25519"),
            (v2_sign.replace("\"ml-dsa-65\"", "\"ed25519\""), "alg \"ed25519\" is not ml-dsa-65"),
            (v2_sign.replace(&fp, &fp.to_uppercase()), "a key_fp is 64 lowercase hex characters"),
            (v2_sign.replace(&STANDARD.encode((0u8..32).collect::<Vec<_>>()), &STANDARD.encode([0u8; 31])), "the nonce is not the base64 of 32 bytes"),
            (r#"{"v":0,"op":"status"}"#.into(), "a request is not version 1 or 2"),
            (r#"{"v":3,"op":"status"}"#.into(), "a request is not version 1 or 2"),
            (r#"{"v":"2","op":"status"}"#.into(), "a request is not version 1 or 2"),
            (r#"{"op":"status"}"#.into(), "a request is not version 1 or 2"),
        ] {
            assert_eq!(decode_request(line.as_bytes()).expect_err("refused").to_string(), want, "{line}");
        }
        for (line, field) in [(as_v(2, &v1_sign).replace("\"ed25519\"", "\"ml-dsa-65\""), "public_key"), (as_v(1, &v2_sign), "key_fp")] {
            let e = decode_request(line.as_bytes()).expect_err("the other version's field").to_string();
            assert!(e.starts_with(&format!("a sign_worker_auth request: unknown field `{field}`")), "{e}");
        }

        for (v, answer) in [
            (1, status(&ml_dsa)),
            (2, Response::Minted { token: "a.b".into(), exp: 7 }),
        ] {
            let line = text(encode_response(v, &answer));
            assert_eq!(line, format!("{{\"v\":{v},\"ok\":false,\"error\":\"unsupported\",\"message\":\"no version {v} form\"}}\n"));
        }

        let v2_status = |key: &PublicKey| text(encode_response(2, &status(key)));
        let v1_status = text(encode_response(1, &status(&ed25519)));
        let signature = |v: u32, len: usize| text(encode_response(v, &Response::Signed { signature: vec![9u8; len] }));
        for (line, want) in [
            (v2_status(&ml_dsa).replace(&ml_dsa.b64(), &mldsa(2).b64()), "worker_public_key is not worker_key's"),
            (v2_status(&ed25519).replace(&format!("\"{}\"", ed25519.b64()), &format!("\"{}\"", key(2).b64())), "worker_public_key is not worker_key's"),
            (v2_status(&ml_dsa).replace(&ml_dsa.b64(), &ed25519.b64()), "worker_public_key is not the base64 of 1952 bytes"),
            (v2_status(&ed25519).replace(&format!("\"{}\"", ed25519.b64()), &format!("\"{}\"", ml_dsa.b64())), "worker_public_key is not the base64 of 32 bytes"),
            (v2_status(&ml_dsa).replace(&key(7).text(), &ml_dsa.text()), "session_key: a public key's text is ed25519:<base64 of 32 bytes>"),
            (v1_status.replace(&ed25519.text(), &ml_dsa.text()), "worker_key: a public key's text is ed25519:<base64 of 32 bytes>"),
            (signature(1, 3309), "the signature is not the base64 of 64 bytes"),
            (signature(2, 64), "the signature is not the base64 of 3309 bytes"),
            (as_v(3, &v1_status), "an answer is not version 1 or 2"),
        ] {
            assert_eq!(decode_response(line.as_bytes()).expect_err("refused").to_string(), want);
        }
        for line in [as_v(2, &v1_status), as_v(1, &v2_status(&ed25519)), r#"{"v":1,"ok":true,"jti":"token-1"}"#.into(), r#"{"v":2,"ok":true,"token":"a.b","exp":7}"#.into()] {
            assert!(decode_response(line.as_bytes()).is_err(), "the other version's answer: {line}");
        }
    }

    /// The longest lines: 64-character ids and the largest numbers.
    #[test]
    fn the_longest_lines_fit() {
        assert_eq!((REQUEST_MAX, RESPONSE_MAX), (4096, 8192));
        let id = "a".repeat(64);
        let longest = |worker_key: PublicKey| {
            Response::Status(AgentStatus { pid: u32::MAX, until: u64::MAX, worker_id: id.clone(), worker_key, session_key: key(7), signed: u64::MAX, minted: u64::MAX })
        };
        let signed = |alg: Alg| Response::Signed { signature: vec![9u8; alg.signature_len()] };
        for (v, answer, len) in [
            (2, longest(key(1)), 407),
            (2, longest(mldsa(1)), 2987),
            (1, signed(Alg::Ed25519), 121),
            (2, signed(Alg::MlDsa65), 4445),
        ] {
            let line = encode_response(v, &answer);
            assert_eq!(line.len(), len);
            assert!(len <= RESPONSE_MAX);
            assert_eq!(decode_response(&line), Ok(answer));
        }
        for (key, len) in [(key(1), 333), (mldsa(1), 351)] {
            let line = encode_request(&Request::SignWorkerAuth(SignRequest { worker_id: id.clone(), relay_id: id.clone(), nonce: vec![0; 32], key: key.key_ref(), protocol: 1 }));
            assert_eq!(line.len(), len);
            assert!(len <= REQUEST_MAX && decode_request(&line).is_ok());
        }
    }

    /// `default_socket_path()` as a child process of this test binary sees it, with only `env` set: no other
    /// test sees these variables.
    fn socket_path_in_child(env: &str) -> Option<PathBuf> {
        let exe = std::env::current_exe().expect("the test binary");
        let mut cmd = std::process::Command::new(exe);
        cmd.args(["--exact", "agent::tests::default_socket_path_child", "--nocapture", "--test-threads=1"]).env_clear().env(CHILD, env);
        for pair in env.split(';').filter(|p| !p.is_empty()) {
            let (name, value) = pair.split_once('=').expect("NAME=value");
            cmd.env(name, value);
        }
        let out = cmd.output().expect("the child runs");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let stdout = String::from_utf8(out.stdout).expect("text");
        // The harness prints the test's name on the same line, before the answer.
        let line = stdout.lines().find_map(|l| l.split_once("socket-path:").map(|(_, p)| p)).expect("the child's answer");
        (line != "none").then(|| PathBuf::from(line))
    }

    /// The child half of `socket_path_in_child` (nothing in the parent).
    #[test]
    fn default_socket_path_child() {
        if std::env::var_os(CHILD).is_some() {
            match default_socket_path() {
                Some(p) => println!("socket-path:{}", p.display()),
                None => println!("socket-path:none"),
            }
        }
    }

    #[tokio::test]
    async fn a_request_names_the_socket_and_keeps_its_budget() {
        let dir = tempfile::Builder::new().prefix("aew").tempdir_in("/tmp").expect("a temp dir");
        let path = dir.path().join("agent.sock");
        let e = request(&path, &Request::Status, IO_TIMEOUT).await.expect_err("no agent");
        assert!(e.to_string().contains(&path.display().to_string()), "{e}");

        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let serve = tokio::spawn(async move {
            // The first connection: one status answer. The second: never answers.
            let (stream, _) = listener.accept().await.expect("accept");
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line).await.expect("a line");
            assert_eq!(decode_request(&line), Ok((2, Request::Status)));
            let answer = Response::Status(AgentStatus { pid: 7, until: 9, worker_id: "mac".into(), worker_key: key(1), session_key: key(7), signed: 0, minted: 0 });
            reader.get_mut().write_all(&encode_response(2, &answer)).await.expect("answer");
            let (_silent, _) = listener.accept().await.expect("accept");
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        match request(&path, &Request::Status, IO_TIMEOUT).await.expect("an answer") {
            Response::Status(s) => assert_eq!((s.pid, s.worker_id.as_str(), s.worker_key), (7, "mac", key(1))),
            other => panic!("{other:?}"),
        }
        let started = std::time::Instant::now();
        let e = request(&path, &Request::Status, Duration::from_millis(300)).await.expect_err("silent");
        assert!(started.elapsed() < IO_TIMEOUT, "its own budget, not the default one: {:?}", started.elapsed());
        assert!(e.to_string().contains("no answer within 300 ms"), "{e}");
        serve.abort();
    }

    /// The status asked again, in version 1, has what the first question left of the budget: an agent that refuses the
    /// first late and never answers the second is given up at the end of one budget. That end is due before `late`, and
    /// `biased` looks at it first: a slow machine cannot turn the two round.
    #[tokio::test]
    async fn both_questions_of_a_status_share_one_budget() {
        const BUDGET: Duration = Duration::from_secs(1);
        let dir = tempfile::Builder::new().prefix("aew").tempdir_in("/tmp").expect("a temp dir");
        let path = dir.path().join("agent.sock");
        let listener = tokio::net::UnixListener::bind(&path).expect("bind");
        let (late, over) = tokio::sync::oneshot::channel();
        let agent = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let mut reader = BufReader::new(stream);
            let mut line = Vec::new();
            reader.read_until(b'\n', &mut line).await.expect("a line");
            let asked = tokio::time::Instant::now();
            tokio::time::sleep(BUDGET / 2).await;
            let refusal = Response::Refused { error: "bad_request".into(), message: "scripted".into() };
            reader.get_mut().write_all(&encode_response(1, &refusal)).await.expect("answer");
            let (_silent, _) = listener.accept().await.expect("accept");
            tokio::time::sleep_until(asked + BUDGET * 5 / 4).await;
            let _ = late.send(());
            std::future::pending::<()>().await;
        });
        tokio::select! {
            biased;
            answer = request(&path, &Request::Status, BUDGET) => {
                let e = answer.expect_err("the second answer never comes").to_string();
                assert!(e.ends_with("within 1000 ms"), "{e}");
            }
            Ok(()) = over => panic!("the second question has a budget of its own"),
        }
        agent.abort();
    }
}
