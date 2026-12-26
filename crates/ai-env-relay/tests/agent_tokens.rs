//! Agent tokens at the relay (J-T360 to J-T369): what a call and a list answer without one, with a refused one and with a
//! good one, what of it reaches the worker, and what the logs say. The rig is `tests/common`'s; each test names the tokens
//! of its own calls.

mod common;

use std::time::Duration;

use ai_env_relay::files::{Poll, FETCHED_FILE};
use ai_env_relay::lists::{ACCESS_FILE, AGENT_KEY_FILE, AGENT_REVOKED_FILE, GRANTS_FILE};
use ai_env_relay::Limits;
use ai_env_relay_proto::v1::relay_client::RelayClient;
use ai_env_relay_proto::v1::{worker_frame, CallRequest, ListSourcesRequest, SourceDescriptor};
use ai_env_source::scope::{DbEntry, LogsEntry, Scope, UrlEntry};
use ai_env_source::SourceKind;
use ai_env_worker::agent_jwt::{self, AgentClaims, AgentFault, CLAIMS_MAX, TOKEN_MAX};
use ai_env_worker::agent_lists::{AgentKeyEntry, RevokedEntry};
use common::keys::test_mldsa_key;
use common::logs::{hear_the_relay, Written};
use common::rig::*;
use common::worker::{data, Script, TestWorker};
use tokio::time::Instant;
use tonic::Code;

const NO_TOKEN: &str = "no agent token: this source needs one";
const REFUSED: &str = "agent token refused";
const NOT_LOADED: &str = "agent tokens not loaded";

/// The rig's limits with room for every request of a test and its line, and a connection that no refused token cuts.
fn roomy() -> Limits {
    Limits { private_faults_max: 1000, log_refusals_per_min: 6000, session_burst: 10_000, session_per_min: 60_000, ..limits() }
}

/// An hour's claims for every source.
fn hour() -> AgentClaims {
    AgentClaims { ttl: 3_600, exp: T0 + 3_600, ..agent_claims(&["*/*"]) }
}

/// The token of `claims` under the rig's agent key.
fn signed(claims: &AgentClaims) -> String {
    sign_agent(&test_mldsa_key(AGENT_KEY_N), claims)
}

/// The header of a token of key `n`.
fn header(n: u8) -> String {
    format!(r#"{{"alg":"ML-DSA-65","typ":"ai-env-agent+jwt","kid":"{}"}}"#, test_mldsa_key(n).public_key().kid())
}

/// A token of any header and claims text, signed by key `n`: what `agent_jwt::signing_input` would refuse to make.
fn forge(n: u8, header: &str, claims: &str) -> String {
    let input = format!("{}.{}", b64url_encode(header.as_bytes()), b64url_encode(claims.as_bytes()));
    agent_jwt::assemble(&input, &test_mldsa_key(n).sign(input.as_bytes()).expect("signs"))
}

fn json(claims: &AgentClaims) -> String {
    serde_json::to_string(claims).expect("json")
}

/// The revocation of one token.
fn revoked(claims: &AgentClaims) -> RevokedEntry {
    RevokedEntry { jti: Some(claims.jti.clone()), exp: Some(claims.exp), kid: None }
}

/// A refused list's (code, message).
fn list_refusal(r: Result<ai_env_relay_proto::v1::ListSourcesResponse, tonic::Status>) -> (Code, String) {
    let s = r.expect_err("refused");
    (s.code(), s.message().to_string())
}

/// A source of this kind with `get`, which says whether it applies a scope's narrowing.
fn source_of(name: &str, kind: SourceKind, honors_scope: bool) -> SourceDescriptor {
    SourceDescriptor { kind: kind.wire(), honors_scope, ..source(name, &["get"]) }
}

/// The owner's rule: no call without an agent token succeeds. Whatever the session token's grant, with and without an
/// approval of its chat, and whether the source is restricted, open or unknown, the answer is the same 16, nothing reaches
/// a worker, and a list is empty. The same with a session token in the agent token's place, or an agent token in the
/// parameters; and an agent token without a session token opens nothing either.
#[tokio::test]
async fn no_call_succeeds_without_an_agent_token() {
    let rig = Rig::start_with(roomy()).await;
    let a = TestWorker::connect(&rig, "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let b = TestWorker::connect(&rig, "worker-b", 2, catalog_b()).await.serve(Script::echo("worker-b"));
    let mut client = rig.client().await;
    rig.write_access(&[access_entry(CHAT, &["g-all", "g-example"])]);
    let none = (Code::Unauthenticated, NO_TOKEN.to_string());
    let refused = (Code::Unauthenticated, REFUSED.to_string());
    let sources = [("example.alpha", "get"), ("example.alpha", "zzz"), ("example.alpha.logs", "list"), ("example.beta", "get"), ("example.zzz", "get")];
    let mut calls = 0;
    for restricted in [&[][..], &["example.beta/*"], &["*/*"]] {
        rig.write_agent_key(&[agent_entry(&["*/*"], restricted)]);
        rig.poll();
        for grant in ["g-all", "g-example", "g-alpha-get", "no-grant"] {
            for token in [rig.token(grant), rig.chat_token(grant, CHAT)] {
                assert!(list_as(&mut client, &token, &[]).await.expect("an empty list").sources.is_empty(), "{grant}");
                assert_eq!(list_refusal(list_as(&mut client, &token, std::slice::from_ref(&token)).await), refused, "{grant}: the session token as an agent token");
                for (source, op) in sources {
                    assert_eq!(refusal(call_as(&mut client, &token, "", source, op).await), none, "{grant}: {source}/{op}");
                    assert_eq!(refusal(call_as(&mut client, &token, &token, source, op).await), refused, "{grant}: {source}/{op}: the session token twice");
                    calls += 2;
                }
            }
        }
    }
    let session = rig.chat_token("g-all", CHAT);
    let params = format!("{{\"agent_token\":\"{}\"}}", agent());
    let hidden = CallRequest { agent_token: String::new(), ..request("example.alpha", "get", params.as_bytes()) };
    assert_eq!(refusal(call_with(&mut client, &session, hidden).await), none, "a token in the parameters is none");
    let alone = client.call(tonic::Request::new(request("example.alpha", "get", b"{}"))).await.map(|r| r.into_inner());
    assert_eq!(refusal(alone), (Code::Unauthenticated, "authentication failed".into()), "an agent token without a session token");
    let alone = client.list_sources(tonic::Request::new(ListSourcesRequest { agent_tokens: agent() })).await.map(|r| r.into_inner());
    assert_eq!(list_refusal(alone), (Code::Unauthenticated, "authentication failed".into()));

    assert!(a.invokes().is_empty() && b.invokes().is_empty(), "nothing reached a worker");
    let lines = rig.lines("call");
    assert_eq!(lines.len(), calls + 2);
    assert!(lines.iter().all(|l| l["outcome"] == "unauthenticated" && l["code"] == 16 && l["jti"] == ""), "{lines:?}");
}

/// J-T360, the refusals: each fault of a token, by a call and by a list. The caller hears one text for them all; relay.log
/// names the fault, and the token's id once its signature was good; the call's line has that id too. Nothing reaches the
/// worker, and the good token beside them all works.
#[tokio::test]
async fn every_fault_of_a_token_is_the_same_refusal() {
    let written = Written::default();
    let w = written.clone();
    let _guard = tracing::subscriber::set_default(ai_env_relay::reqlog::log_subscriber(Some("trace"), 60_000, move || w.clone()));
    hear_the_relay();
    let rig = Rig::start_with(roomy()).await;
    let a = TestWorker::connect(&rig, "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let mut client = rig.client().await;
    let session = rig.token("g-all");
    // The key ends 16 hours from now: a 24-hour token outlives it.
    rig.write_agent_key(&[AgentKeyEntry { not_after: "2027-01-16T00:00:00Z".into(), ..agent_entry(&["*/*"], &[]) }]);
    let taken_back = hour();
    rig.write_revoked(&[revoked(&taken_back)]);
    rig.poll();
    let good = signed(&hour());
    answered(call_as(&mut client, &session, &good, "example.alpha", "get").await).await;

    let past = AgentClaims { iat: T0 - 3_600, exp: T0, ..hour() };
    let early = AgentClaims { iat: T0 + 301, exp: T0 + 3_901, ..hour() };
    let (k, other) = (AGENT_KEY_N, AGENT_KEY_N + 1);
    let bad_life = AgentClaims { ttl: 7_200, exp: T0 + 7_200, ..hour() };
    let cases: Vec<(AgentFault, String, Option<AgentClaims>)> = vec![
        (AgentFault::Malformed, "not-a-token".into(), None),
        (AgentFault::Malformed, good[..good.len() - 1].into(), None),
        (AgentFault::Malformed, format!("{good}\n"), None),
        (AgentFault::BadHeader, forge(k, &header(k).replace("DSA-65", "DSA-44"), &json(&hour())), None),
        (AgentFault::BadClaims, forge(k, &header(k), &json(&hour()).replace("\"iat\":", "\"iat\": ")), None),
        (AgentFault::UnknownKid, sign_agent(&test_mldsa_key(other), &hour()), None),
        (AgentFault::BadSignature, forge(other, &header(k), &json(&hour())), None),
        (AgentFault::Revoked, signed(&taken_back), Some(taken_back.clone())),
        (AgentFault::BadLifetime, forge(k, &header(k), &json(&bad_life)), Some(bad_life.clone())),
        (AgentFault::BadClaim, forge(k, &header(k), &json(&AgentClaims { jti: bad_life.jti.clone(), sub: "Research".into(), ..hour() })), Some(bad_life)),
        (AgentFault::NotYetValid, signed(&early), Some(early)),
        (AgentFault::Expired, signed(&past), Some(past)),
        (AgentFault::KeyExpired, agent(), Some(agent_jwt::peek(&agent()).expect("claims"))),
    ];
    let strangers = [
        (AgentFault::BadAud, AgentClaims { aud: "relay-other".into(), ..hour() }),
        (AgentFault::BadIss, AgentClaims { iss: "mac-2".into(), ..hour() }),
    ];
    let cases = cases.into_iter().chain(strangers.into_iter().map(|(fault, claims)| (fault, signed(&claims), Some(claims))));
    for (fault, token, claims) in cases {
        hear_the_relay();
        let jti = claims.map_or(String::new(), |c| c.jti);
        let before = written.lines().len();
        assert_eq!(refusal(call_as(&mut client, &session, &token, "example.alpha", "get").await), (Code::Unauthenticated, REFUSED.into()), "{fault}");
        let line = rig.lines("call").pop().expect("a call line");
        assert_eq!((line["outcome"].as_str(), line["code"].as_i64(), line["jti"].as_str()), (Some("unauthenticated"), Some(16), Some(jti.as_str())), "{fault}");
        assert_eq!(list_refusal(list_as(&mut client, &session, &[token]).await), (Code::Unauthenticated, REFUSED.into()), "{fault}");
        let line = rig.lines("list").pop().expect("a list line");
        assert_eq!((line["outcome"].as_str(), line["code"].as_i64(), line["jti"].as_str()), (Some("unauthenticated"), Some(16), Some("")), "{fault}: a list's ids are those it was answered with");
        let said: Vec<String> = written.lines()[before..].iter().filter(|l| l.contains("an agent token was refused")).cloned().collect();
        assert_eq!(said.len(), 2, "{fault}: {said:?}");
        assert!(said.iter().all(|l| l.contains(fault.word()) && (jti.is_empty() || l.contains(&jti))), "{fault}: {said:?}");
    }
    assert_eq!(a.invokes().len(), 1, "the good token's one call");
    answered(call_as(&mut client, &session, &good, "example.alpha", "get").await).await;
}

/// J-T360, the scope: which sources a token names by their kind. A `db` entry reaches databases, a `logs` entry logs, a
/// `url` entry everything else; `paths` reach HTTP APIs alone; a narrowed entry only a source that applies it. A source
/// outside is `not granted` as one that does not exist is, live or offline, and a list shows what a call reaches.
#[tokio::test]
async fn a_scope_reaches_sources_of_its_kind() {
    let rig = Rig::start_with(roomy()).await;
    let catalog = [
        source_of("example.alpha.db", SourceKind::Sql, true),
        source_of("example.alpha.old-db", SourceKind::Sql, false),
        source_of("example.alpha.logs", SourceKind::Logs, true),
        source_of("example.alpha.http", SourceKind::HttpApi, true),
        source_of("example.alpha.grpc", SourceKind::GrpcApi, true),
    ];
    let a = TestWorker::connect(&rig, "worker-a", 1, catalog.to_vec()).await.serve(Script::echo("worker-a"));
    let mut client = rig.client().await;
    let session = rig.token("g-all");
    let glob = || "example.alpha.*".to_string();
    let any = || vec!["*".to_string()];
    let db = |tables: Option<Vec<String>>| Scope { db: vec![DbEntry { source: glob(), ops: any(), tables }], ..Scope::default() };
    let logs = |units: Option<Vec<String>>| Scope { logs: vec![LogsEntry { source: glob(), ops: any(), units, lookback_s: None, lines: None }], ..Scope::default() };
    let url = |paths: Option<Vec<String>>| Scope { url: vec![UrlEntry { source: glob(), ops: any(), paths }], ..Scope::default() };
    let cases: [(&str, Scope, &[&str]); 6] = [
        ("db", db(None), &["db", "old-db"]),
        ("db, tables", db(Some(vec!["orders".into()])), &["db"]),
        ("logs", logs(None), &["logs"]),
        ("logs, units", logs(Some(vec!["shop.service".into()])), &["logs"]),
        ("url", url(None), &["grpc", "http"]),
        ("url, paths", url(Some(vec!["/v1/*".into()])), &["http"]),
    ];
    let names_of = |source: &SourceDescriptor| source.name.strip_prefix("example.alpha.").expect("the rig's prefix").to_string();
    let denied = (Code::PermissionDenied, "not granted".to_string());
    for offline in [false, true] {
        if offline {
            a.link.as_ref().unwrap().cut();
            rig.until(Duration::from_secs(10), "A offline", |r| r.app.snapshot().sources_offline == 5).await;
        }
        for (what, scope, reached) in &cases {
            let token = signed(&AgentClaims { scope: scope.clone(), ..hour() });
            let listed: Vec<String> = listed_ops(&list_as(&mut client, &session, std::slice::from_ref(&token)).await.unwrap()).into_iter().map(|(name, _)| name).collect();
            let mut want: Vec<String> = reached.iter().map(|n| format!("example.alpha.{n}")).collect();
            want.sort();
            assert_eq!(listed, want, "{what}, offline: {offline}");
            for source in &catalog {
                let answer = call_as(&mut client, &session, &token, &source.name, "get").await;
                match (reached.contains(&names_of(source).as_str()), offline) {
                    (true, false) => answered(answer).await,
                    (true, true) => assert_eq!(refusal(answer), (Code::Unavailable, "source offline".into()), "{what}: {}", source.name),
                    (false, _) => assert_eq!(refusal(answer), denied, "{what}, offline: {offline}: {}", source.name),
                }
            }
            assert_eq!(refusal(call_as(&mut client, &session, &token, "example.alpha.zzz", "get").await), denied, "{what}: a name that is free");
        }
    }
}

/// J-T360: a call outside its token's scope is refused before the relay looks anything up. A name that is free is `denied`
/// in the owner's log, as a source's is, and a restricted source is `not granted` with no grants file to ask, where a call
/// within the scope hears of the file.
#[tokio::test]
async fn a_call_outside_its_scope_asks_nothing_more() {
    let rig = Rig::start_with(roomy()).await;
    let a = TestWorker::connect(&rig, "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let mut client = rig.client().await;
    let session = rig.token("g-all");
    rig.write_agent_key(&[agent_entry(&["*/*"], &["example.alpha/*"])]);
    rig.remove(GRANTS_FILE);
    rig.poll();
    let logs = agent_for(&["example.alpha.logs/get"]);
    for (source, op) in [("example.alpha", "get"), ("example.alpha.logs", "list"), ("example.zzz", "get")] {
        assert_eq!(refusal(call_as(&mut client, &session, &logs, source, op).await), (Code::PermissionDenied, "not granted".into()), "{source}/{op}");
        assert_eq!(rig.lines("call").pop().unwrap()["outcome"], "denied", "{source}/{op}");
    }
    answered(call_as(&mut client, &session, &logs, "example.alpha.logs", "get").await).await;
    assert_eq!(refusal(call(&mut client, &session, "example.alpha", "get", b"{}").await), (Code::Unavailable, "grants not loaded".into()));
    assert_eq!(a.invokes().len(), 1);
}

/// J-T361: the two lists a token is verified with, each absent, refused, stale and `[]`, and the access list beside them.
/// Without one of the two every token is 14 `agent tokens not loaded`, the relay's own fault; an empty key list knows no
/// key, an empty revocation list revokes nothing. Without the access list a restricted source is closed and an open one is
/// not. A good file works again at once.
#[tokio::test]
async fn the_agent_lists_fail_closed() {
    let rig = Rig::start_with(roomy()).await;
    let _a = TestWorker::connect(&rig, "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let mut client = rig.client().await;
    let session = rig.chat_token("no-grant", CHAT);
    rig.write_agent_key(&[agent_entry(&["*/*"], &["example.alpha/*"])]);
    rig.write_access(&[access_entry(CHAT, &["g-all"])]);
    rig.write_revoked(&[revoked(&hour())]);
    rig.poll();
    let not_loaded = (Code::Unavailable, NOT_LOADED.to_string());
    let refused = (Code::Unauthenticated, REFUSED.to_string());
    for (at, file) in [(6, AGENT_KEY_FILE), (7, AGENT_REVOKED_FILE), (5, ACCESS_FILE)] {
        let good = rig.read(file);
        for state in ["absent", "refused", "empty", "stale"] {
            let what = format!("{file} {state}");
            match state {
                "absent" => rig.remove(file),
                "refused" => rig.write(file, b"[{}]"),
                "empty" => rig.write(file, b"[]"),
                _ => {
                    // Loaded from a fetch 901 s old, while the others were fetched now.
                    rig.clock.set(T0 + 1000);
                    rig.write_fetched(T0 + 1000);
                    rig.remove(file);
                    rig.poll();
                    rig.write_fetched(T0 + 99);
                    rig.write(file, &good);
                }
            }
            let polled = rig.poll();
            assert!(matches!((state, &polled[at].1), ("absent", Poll::Missing) | ("refused", Poll::Refused(_)) | ("empty" | "stale", Poll::Loaded { .. })), "{what}: {polled:?}");
            let open = call(&mut client, &session, "example.alpha.logs", "get", b"{}").await;
            let restricted = call(&mut client, &session, "example.alpha", "get", b"{}").await;
            let listed = list(&mut client, &session).await;
            match (file, state) {
                (ACCESS_FILE, _) => {
                    answered(open).await;
                    assert_eq!(refusal(restricted), (Code::PermissionDenied, "not granted".into()), "{what}");
                    assert_eq!(listed_ops(&listed.unwrap()), [ops_row("example.alpha.logs", &["get", "list"])], "{what}");
                }
                (AGENT_REVOKED_FILE, "empty") => {
                    answered(open).await;
                    answered(restricted).await;
                    assert_eq!(listed.unwrap().sources.len(), 2, "{what}");
                }
                (AGENT_KEY_FILE, "empty") => {
                    assert_eq!((refusal(open), refusal(restricted), list_refusal(listed)), (refused.clone(), refused.clone(), refused.clone()), "{what}");
                }
                _ => {
                    assert_eq!((refusal(open), refusal(restricted), list_refusal(listed)), (not_loaded.clone(), not_loaded.clone(), not_loaded.clone()), "{what}");
                    assert_eq!(rig.lines("call").pop().unwrap()["outcome"], "not_ready", "{what}");
                }
            }
            // Without a token nothing changes: the lists are not asked.
            assert_eq!(refusal(call_as(&mut client, &session, "", "example.alpha.logs", "get").await), (Code::Unauthenticated, NO_TOKEN.into()), "{what}");
            assert!(list_as(&mut client, &session, &[]).await.unwrap().sources.is_empty(), "{what}");
            rig.write(file, &good);
            rig.write_fetched(rig.clock.unix());
            rig.poll();
            answered(call(&mut client, &session, "example.alpha", "get", b"{}").await).await;
            rig.clock.set(T0);
            rig.write_fetched(T0);
        }
    }
    assert_eq!(rig.read(FETCHED_FILE), format!("{T0}\n").as_bytes());
}

/// J-T363 (paused; R-105): eight forged tokens cut their connection as eight refused session tokens do, whether calls or
/// one list brings them, while what an honest chat may still hold counts nothing: twenty tokens ended, revoked, of a
/// retired key or for another relay, and twenty good ones while the lists are not loaded.
#[tokio::test(start_paused = true)]
async fn only_forged_tokens_cut_their_connection() {
    let rig = Rig::start_with(Limits { private_faults_max: 8, ..roomy() }).await;
    let _a = TestWorker::connect(&rig, "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let session = rig.token("g-all");
    let (channel, link) = rig.private_channel().await;
    let mut client = RelayClient::new(channel);
    let taken_back = hour();
    rig.write_revoked(&[revoked(&taken_back)]);
    rig.poll();
    let held = [
        signed(&AgentClaims { iat: T0 - 3_600, exp: T0, ..hour() }),
        signed(&taken_back),
        sign_agent(&test_mldsa_key(AGENT_KEY_N + 1), &hour()),
        signed(&AgentClaims { aud: "relay-other".into(), ..hour() }),
    ];
    for token in held.iter().cycle().take(20) {
        assert_eq!(refusal(call_as(&mut client, &session, token, "example.alpha", "get").await), (Code::Unauthenticated, REFUSED.into()));
    }
    let keys = rig.read(AGENT_KEY_FILE);
    rig.remove(AGENT_KEY_FILE);
    rig.poll();
    for _ in 0..20 {
        assert_eq!(refusal(call(&mut client, &session, "example.alpha", "get", b"{}").await), (Code::Unavailable, NOT_LOADED.into()));
    }
    rig.write(AGENT_KEY_FILE, &keys);
    rig.poll();
    answered(call(&mut client, &session, "example.alpha", "get", b"{}").await).await;
    assert!(link.peer_closed_at().is_none() && rig.lines("peer").is_empty());

    // Seven forged by calls, the eighth in a list, whose good token after it goes unverified.
    let forged = forge(AGENT_KEY_N + 1, &header(AGENT_KEY_N), &json(&hour()));
    for i in 0..7 {
        assert_eq!(refusal(call_as(&mut client, &session, &forged, "example.alpha", "get").await), (Code::Unauthenticated, REFUSED.into()), "{i}");
    }
    list_as(&mut client, &session, &[agent()]).await.expect("seven: not faulted yet");
    let faulted = (Code::Unauthenticated, "authentication failed".to_string());
    assert_eq!(list_refusal(list_as(&mut client, &session, &[forged.clone(), agent()]).await), faulted);
    let eighth = Instant::now();
    assert_eq!(refusal(call(&mut client, &session, "example.alpha", "get", b"{}").await), faulted, "nothing is verified on it any more");
    rig.until(Duration::from_secs(5), "the cut", |_| link.peer_closed_at().is_some()).await;
    assert_eq!(link.peer_closed_at(), Some(eighth + Duration::from_secs(1)), "cut a second after the eighth");
    let peers = rig.lines("peer");
    assert_eq!((peers.len(), peers[0]["reason"].as_str()), (1, Some("bad_tokens")), "{peers:?}");

    // One list of ten.
    let (channel, link) = rig.private_channel().await;
    let mut client = RelayClient::new(channel);
    assert_eq!(list_refusal(list_as(&mut client, &session, &vec![forged; 10]).await), faulted);
    rig.until(Duration::from_secs(5), "the cut", |_| link.peer_closed_at().is_some()).await;
}

/// J-T364: the Invoke, field by field. The worker gets the agent token as the chat sent it, so that it can verify it
/// itself, and the session's names; the session token and the chat's id stay here.
#[tokio::test]
async fn the_worker_gets_the_agent_token_and_no_other() {
    let rig = Rig::start().await;
    let a = TestWorker::connect(&rig, "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let mut client = rig.client().await;
    let claims = rig.claims("g-none");
    let session = mint(7, &ai_env_worker::session::SessionClaims { chat_id: Some(CHAT.into()), ..claims.clone() });
    let token = agent_for(&["example.alpha/get"]);
    let req = CallRequest { agent_token: token.clone(), ..request("example.alpha", "get", b"{\"n\": 1}") };
    answered(call_with(&mut client, &session, req).await).await;
    let inv = a.invoke(0).await;
    assert_eq!((inv.source.as_str(), inv.op.as_str(), inv.params_json.as_slice(), inv.agent_token.as_str()), ("example.alpha", "get", b"{\"n\": 1}".as_slice(), token.as_str()));
    let caller = inv.caller.clone().expect("a caller");
    assert_eq!(
        (caller.caller_id.as_str(), caller.session_id.as_str(), caller.grant_id.as_str(), caller.vm_id.as_str()),
        ("mac", claims.session_id.as_str(), "g-none", VM_ID)
    );
    let line = rig.lines("call").pop().expect("a call line");
    assert_eq!((line["request_id"].as_str(), line["jti"].as_str()), (Some(inv.request_id.as_str()), agent_jwt::peek(&token).ok().map(|c| c.jti).as_deref()));
    let printed = format!("{inv:?}");
    assert!(!printed.contains(&session[..60]) && !printed.contains(CHAT), "the session token or the chat's id in {printed}");
}

/// J-T366: a token taken back, by its own id or its key's, is refused at its next request after the poll; its running call
/// ends as it would have. Another token of the key goes on when only the first is revoked, and none when the key is.
#[tokio::test]
async fn a_revoked_token_is_refused_from_the_next_poll() {
    let rig = Rig::start().await;
    let c = TestWorker::connect(&rig, "worker-c", 5, catalog_c()).await.serve(Script::silent());
    let mut client = rig.client().await;
    let session = rig.token("g-all");
    let refused = (Code::Unauthenticated, REFUSED.to_string());
    let (one, two) = (hour(), hour());
    let kid = test_mldsa_key(AGENT_KEY_N).public_key().kid();
    let by_key = RevokedEntry { jti: None, exp: None, kid: Some(kid) };
    for (n, (list_now, victim, survivor)) in [(vec![revoked(&one)], &one, Some(&two)), (vec![revoked(&one), by_key], &two, None)].into_iter().enumerate() {
        let token = signed(victim);
        let running = call_as(&mut client, &session, &token, "example.gamma", "get").await;
        let inv = c.invoke(2 * n).await;
        rig.write_revoked(&list_now);
        answered_soon(&mut client, &session, &token, &c, 2 * n + 1).await;
        rig.poll();
        assert_eq!(refusal(call_as(&mut client, &session, &token, "example.gamma", "get").await), refused);
        assert_eq!(list_refusal(list_as(&mut client, &session, std::slice::from_ref(&token)).await), refused);
        c.send(worker_frame::Msg::Chunk(data(&inv.request_id, 0, b"{}".to_vec(), true))).await;
        answered(running).await;
        let other = list_as(&mut client, &session, &[signed(survivor.unwrap_or(&two))]).await;
        assert_eq!(other.is_ok(), survivor.is_some());
    }
    assert_eq!(c.invokes().len(), 4, "no refused call reached the worker");
}

/// A call that the worker's `n`th Invoke answers: until the poll, a token that was just revoked still works.
async fn answered_soon(client: &mut RelayClient<tonic::transport::Channel>, session: &str, token: &str, worker: &common::worker::Served, n: usize) {
    let call = call_as(client, session, token, "example.gamma", "get").await;
    let inv = worker.invoke(n).await;
    worker.send(worker_frame::Msg::Chunk(data(&inv.request_id, 0, b"{}".to_vec(), true))).await;
    answered(call).await;
}

/// J-T367: what the logs hold of a token is its id. A call's line has its own token's, a list's line every one it was
/// answered with, in their order; a revoked token's refusal has its id in relay.log even after a hundred pieces of garbage
/// used up the room for forged ones. No line of either log holds any part of a token.
#[tokio::test]
async fn the_logs_hold_a_tokens_id_and_nothing_else_of_it() {
    let written = Written::default();
    let w = written.clone();
    let _guard = tracing::subscriber::set_default(ai_env_relay::reqlog::log_subscriber(Some("trace"), 60_000, move || w.clone()));
    hear_the_relay();
    let rig = Rig::start_with(Limits { log_refusals_per_min: 60, ..roomy() }).await;
    let _a = TestWorker::connect(&rig, "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let mut client = rig.client().await;
    let session = rig.token("g-all");
    let (one, gone, two) = (hour(), hour(), hour());
    rig.write_revoked(&[revoked(&gone)]);
    rig.poll();
    let garbage = forge(AGENT_KEY_N + 1, &header(AGENT_KEY_N), &json(&hour()));
    for _ in 0..100 {
        refusal(call_as(&mut client, &session, &garbage, "example.alpha", "get").await);
    }
    hear_the_relay();
    let tokens = [signed(&one), signed(&gone), signed(&two)];
    list_as(&mut client, &session, &tokens).await.expect("two of three are good");
    let line = rig.lines("list").pop().expect("a list line");
    assert_eq!((line["outcome"].as_str(), line["jti"].as_str()), (Some("ok"), Some(format!("{},{}", one.jti, two.jti).as_str())));
    answered(call_as(&mut client, &session, &tokens[2], "example.alpha", "get").await).await;
    rig.until(Duration::from_secs(5), "its line", |r| r.lines("call").iter().any(|l| l["outcome"] == "ok" && l["jti"] == two.jti.as_str())).await;

    let log = written.lines();
    let said: Vec<&String> = log.iter().filter(|l| l.contains("an agent token was refused")).collect();
    assert!(said.iter().any(|l| l.contains("revoked") && l.contains(&gone.jti)), "{said:?}");
    let forged = said.iter().filter(|l| l.contains("bad_signature")).count();
    assert!((1..100).contains(&forged), "forged tokens have a bucket of their own: {forged}");
    for line in rig.sink.lines().iter().chain(&log) {
        for token in tokens.iter().chain([&garbage, &session]) {
            assert!(token.split('.').filter(|part| part.len() > 40).all(|part| !line.contains(&part[..40]) && !line.contains(&part[part.len() - 40..])), "a token in {line}");
        }
    }
}

/// J-T368: the largest token, 7273 characters, passes a call and, ten times, a list; eleven are too many for one.
#[tokio::test]
async fn the_largest_token_passes_and_ten_of_them_in_a_list() {
    let rig = Rig::start().await;
    let catalog = vec![source_of("example.alpha.db", SourceKind::Sql, true)];
    let a = TestWorker::connect(&rig, "worker-a", 1, catalog).await.serve(Script::echo("worker-a"));
    let mut client = rig.client().await;
    let session = rig.token("g-all");
    // As agent_jwt's own test builds it: two entries of eight tables, a third that takes up what is left.
    let entry = |source: &str, tables: Vec<String>| DbEntry { source: source.into(), ops: vec!["get".into()], tables: Some(tables) };
    let tables = |n: usize, len: usize| (0..n).map(|i| format!("{i}{}", "t".repeat(len - 1))).collect::<Vec<_>>();
    let db = vec![entry("example.alpha.db", tables(8, 96)), entry("example.alpha.db", tables(8, 96)), entry("a", vec!["t".into()])];
    let mut claims = AgentClaims { scope: Scope { db, ..Scope::default() }, ..hour() };
    let left = CLAIMS_MAX - json(&claims).len();
    let more = left.min(127);
    claims.scope.db[2] = entry(&"a".repeat(1 + left - more), vec!["t".repeat(1 + more)]);
    assert_eq!(json(&claims).len(), CLAIMS_MAX);
    let token = signed(&claims);
    assert_eq!(token.len(), 7_273);
    assert!(token.len() <= TOKEN_MAX);
    answered(call_as(&mut client, &session, &token, "example.alpha.db", "get").await).await;
    assert_eq!(a.invoke(0).await.agent_token, token);
    assert_eq!(list_as(&mut client, &session, &vec![token.clone(); 10]).await.expect("ten").sources.len(), 1);
    assert_eq!(list_refusal(list_as(&mut client, &session, &vec![token; 11]).await), (Code::InvalidArgument, "at most 10 agent tokens".into()));
    // As many empty ones as a request holds.
    assert_eq!(list_refusal(list_as(&mut client, &session, &vec![String::new(); 80_000]).await), (Code::InvalidArgument, "at most 10 agent tokens".into()));
    assert_eq!(rig.lines("list").pop().unwrap()["outcome"], "invalid");
}

/// Several tokens of one agent: a list shows what they name together, without the refused ones; a call has the reach of
/// the one it carries.
#[tokio::test]
async fn a_list_takes_an_agents_tokens_together_and_a_call_takes_one() {
    let rig = Rig::start().await;
    let _a = TestWorker::connect(&rig, "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let _b = TestWorker::connect(&rig, "worker-b", 2, catalog_b()).await.serve(Script::echo("worker-b"));
    let mut client = rig.client().await;
    let session = rig.token("no-grant");
    let (alpha, beta) = (agent_for(&["example.alpha/get", "example.alpha/zzz"]), agent_for(&["example.beta/*", "example.alpha/list"]));
    let ended = signed(&AgentClaims { iat: T0 - 3_600, exp: T0, ..hour() });
    let both = list_as(&mut client, &session, &[alpha.clone(), ended.clone(), beta.clone()]).await.unwrap();
    assert_eq!(listed_ops(&both), [ops_row("example.alpha", &["get", "list"]), ops_row("example.beta", &["get", "list"])]);
    assert_eq!(listed_ops(&list_as(&mut client, &session, &[alpha.clone(), ended]).await.unwrap()), [ops_row("example.alpha", &["get"])]);
    answered(call_as(&mut client, &session, &alpha, "example.alpha", "get").await).await;
    answered(call_as(&mut client, &session, &beta, "example.beta", "get").await).await;
    let denied = (Code::PermissionDenied, "not granted".to_string());
    assert_eq!(refusal(call_as(&mut client, &session, &alpha, "example.beta", "get").await), denied);
    assert_eq!(refusal(call_as(&mut client, &session, &beta, "example.alpha", "get").await), denied);
}
