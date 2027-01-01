//! `POST /v1/call`: the owner's panel looks at a data source through the messenger's port. Who may, what passes, and what
//! its answers and the relay's record say. The relay runs as in production (`common::post::World`), with workers beside it.

mod common;

use std::time::Duration;

use ai_env_messenger::limits::{CALL_ANSWER_MAX, CALL_BODY_MAX, CALL_NAME, CALL_S};
use ai_env_messenger::wire::{Code, ErrorInfo};
use ai_env_relay_proto::v1::{worker_frame, SourceDescriptor};
use ai_env_worker::agent_jwt::AgentClaims;
use ai_env_worker::agent_lists::RevokedEntry;
use common::keys::test_mldsa_key;
use common::post::{claims, Agent, World};
use common::rig::{agent_claims, agent_entry, catalog_a, sign_agent, source, AGENT_KEY_N, T0};
use common::worker::{data, failure, wf, Script, TestWorker};
use serde_json::{json, Value};
use tokio::io::AsyncReadExt as _;

/// The claims of the panel's token for these rules.
fn panel(rules: &[&str]) -> AgentClaims {
    AgentClaims { sub: CALL_NAME.into(), ..agent_claims(rules) }
}

/// Whoever holds this token.
fn holder(world: &World, token: String) -> Agent {
    world.agent("holder", &["x"]).with_token(token)
}

fn with(world: &World, claims: &AgentClaims) -> Agent {
    holder(world, sign_agent(&test_mldsa_key(AGENT_KEY_N), claims))
}

async fn call(who: &Agent, source: &str, op: &str) -> Result<Value, ErrorInfo> {
    who.post("/v1/call", &json!({"source": source, "op": op, "params": {"n": 1}})).await.value()
}

fn code(answer: Result<Value, ErrorInfo>) -> Code {
    answer.expect_err("refused").code
}

/// `example.alpha` whose op `set` changes something.
fn changing() -> Vec<SourceDescriptor> {
    let mut alpha = source("example.alpha", &["get", "set"]);
    alpha.ops[1].read_only = false;
    vec![alpha]
}

/// The panel reads what its scope names, and the worker hears who it is. The record has one line for each call, with the
/// token's id and no parameter.
#[tokio::test(start_paused = true)]
async fn the_panel_reads_a_source() {
    let world = World::new().await;
    let worker = TestWorker::connect(world.rig(), "worker-a", 1, changing()).await.serve(Script::echo("worker-a"));
    let claims = panel(&["example.alpha/*"]);
    let who = with(&world, &claims);
    for _ in 0..3 {
        assert_eq!(call(&who, "example.alpha", "get").await, Ok(json!({"worker": "worker-a", "params": {"n": 1}})));
    }
    assert!(who.connected(), "the connection stays for the next one");
    let asked = worker.invokes();
    let caller = asked[0].caller.clone().expect("a caller");
    assert_eq!((caller.caller_id.as_str(), caller.session_id, caller.grant_id.as_str(), caller.vm_id.as_str()), (CALL_NAME, claims.jti.clone(), "", ""));
    assert_eq!(asked[0].agent_token, who.token, "the worker checks it once more");
    assert!(asked[0].deadline_ms <= CALL_S as u32 * 1_000 && asked[0].limits.is_some_and(|l| l.max_bytes == CALL_ANSWER_MAX as u64));
    let lines = world.rig().lines("call");
    assert_eq!(lines.len(), 3);
    for (key, value) in [("outcome", json!("ok")), ("caller", json!(CALL_NAME)), ("jti", json!(claims.jti)), ("source", json!("example.alpha")), ("op", json!("get"))] {
        assert_eq!(lines[0][key], value, "{key}");
    }

    // What changes something is refused, although the scope names it.
    assert_eq!(code(call(&who, "example.alpha", "set").await), Code::NotAllowed);
    assert_eq!(worker.invokes().len(), 3, "the worker never heard of it");
    assert_eq!(world.rig().lines("call")[3]["outcome"], "denied");
}

/// No other token does it: an agent's for the same source, a messenger's, a forged one, an ended one, a revoked one, none.
#[tokio::test(start_paused = true)]
async fn only_the_panels_token_reads() {
    let world = World::new().await;
    let worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let refused = async |who: &Agent| {
        let answer = who.post("/v1/call", &json!({"source": "example.alpha", "op": "get"})).await;
        assert_eq!(answer.headers["connection"], "close", "such a refusal is the last answer");
        answer.error().code
    };
    for name in ["research", "panel-2"] {
        assert_eq!(refused(&with(&world, &AgentClaims { sub: name.into(), ..agent_claims(&["*/*"]) })).await, Code::NotAllowed, "{name}");
    }
    // A messenger's token of the same name, and the panel's at the messenger's own requests.
    assert_eq!(refused(&world.agent_of(claims(CALL_NAME, &["x"], world.now()))).await, Code::TokenRefused);
    assert_eq!(with(&world, &panel(&["example.alpha/*"])).present().await.expect_err("no messenger token").code, Code::TokenRefused);
    let good = panel(&["example.alpha/*"]);
    assert_eq!(refused(&holder(&world, sign_agent(&test_mldsa_key(AGENT_KEY_N + 1), &good))).await, Code::TokenRefused, "another key");
    assert_eq!(refused(&with(&world, &AgentClaims { aud: "another".into(), ..good.clone() })).await, Code::TokenRefused, "another relay");
    assert_eq!(refused(&with(&world, &AgentClaims { iat: T0 - 7_200, exp: T0 - 3_600, ttl: 3_600, ..good.clone() })).await, Code::TokenEnded);
    assert_eq!(refused(&holder(&world, String::new())).await, Code::TokenRefused);

    let who = with(&world, &good);
    call(&who, "example.alpha", "get").await.expect("good so far");
    world.rig().write_revoked(&[RevokedEntry { jti: Some(good.jti.clone()), exp: Some(good.exp), kid: None }]);
    world.rig().poll();
    assert_eq!(refused(&who).await, Code::TokenRevoked);
    assert_eq!(worker.invokes().len(), 1);
}

/// The scope, the key's ceiling and the owner's approval hold here as well. There is no chat, so a source that needs one's
/// approval stays closed.
#[tokio::test(start_paused = true)]
async fn the_scope_and_the_ceiling_hold() {
    let world = World::new().await;
    let _worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let (who, nobody) = (with(&world, &panel(&["example.alpha/get"])), with(&world, &panel(&["example.nobody/get"])));
    for (who, source, op) in [(&who, "example.alpha", "list"), (&who, "example.alpha.logs", "get"), (&nobody, "example.nobody", "get")] {
        let refused = call(who, source, op).await.expect_err("refused");
        assert_eq!((refused.code, refused.text.as_str()), (Code::NotAllowed, "not granted"), "{source}/{op}: an unknown source looks like a forbidden one");
    }
    for (allow, restricted, may) in [(&["example.alpha.logs/*"][..], &[][..], false), (&["*/*"], &["example.alpha/*"], false), (&["*/*"], &["example.alpha.logs/*"], true)] {
        world.rig().write_agent_key(&[agent_entry(allow, restricted)]);
        world.rig().poll();
        assert_eq!(call(&who, "example.alpha", "get").await.is_ok(), may, "{allow:?} {restricted:?}");
    }
}

/// The worker that answers sees the token. So a token that would open a second source is refused before any worker hears
/// of it, whatever it is asked with: a worker that somebody took over has nothing to ask another one with.
#[tokio::test(start_paused = true)]
async fn a_token_opens_one_source() {
    let world = World::new().await;
    let worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    for rules in [&["example.alpha/get", "example.alpha.logs/get"][..], &["example.alpha/*", "example.nobody/get"], &["example.alpha/*", "*/get"], &["example.*/get"], &["example.alpha*/get"], &["*/*"]] {
        let refused = call(&with(&world, &panel(rules)), "example.alpha", "get").await.expect_err("refused");
        assert_eq!((refused.code, refused.text.as_str()), (Code::NotAllowed, "a token for this call names one source in full, and no other"), "{rules:?}");
    }
    assert!(worker.invokes().is_empty() && world.rig().lines("call").iter().all(|line| line["outcome"] == "denied"));
    call(&with(&world, &panel(&["example.alpha/get", "example.alpha/list"])), "example.alpha", "get").await.expect("one source, two rules");

    // What the worker got opens nothing else.
    let seen = holder(&world, worker.invokes()[0].agent_token.clone());
    assert_eq!(code(call(&seen, "example.alpha.logs", "get").await), Code::NotAllowed);
    assert_eq!(worker.invokes().len(), 1);
}

/// The request has one form.
#[tokio::test(start_paused = true)]
async fn a_call_has_one_form() {
    let world = World::new().await;
    let _worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let who = with(&world, &panel(&["example.alpha/*"]));
    let bad = [
        json!({"source": "example.alpha"}),
        json!({"source": "example.alpha", "op": "get", "more": 1}),
        json!({"source": "example.alpha", "op": "get", "params": [1]}),
        json!({"source": "../x", "op": "get"}),
        json!({"source": "example.alpha", "op": "a b"}),
    ];
    for body in bad {
        assert_eq!(who.post("/v1/call", &body).await.error().code, Code::BadRequest, "{body}");
    }
    assert_eq!(who.post("/v1/call", &json!({"source": "x".repeat(CALL_BODY_MAX), "op": "get"})).await.error().code, Code::TooLarge);
    assert_eq!(who.get("/v1/call").await.status, 405);
    assert_eq!(who.post("/v1/call?x=1", &json!({})).await.status, 404);
    assert!(call(&who, "example.alpha", "get").await.is_ok(), "without `params` and with them");
    assert!(who.post("/v1/call", &json!({"source": "example.alpha", "op": "get"})).await.status == 200);
}

/// Whatever a source does, an answer comes in time: none at all, an error, one that is too long, one in many pieces; and a
/// server that goes away.
#[tokio::test(start_paused = true)]
async fn a_source_in_trouble_gets_an_answer_in_time() {
    let world = World::new().await;
    let sources = ["silent", "error", "long", "pieces", "leaves"].map(|name| source(&format!("example.alpha.{name}"), &["get"]));
    let worker = TestWorker::connect(world.rig(), "worker-a", 1, sources.to_vec()).await.serve(Script::with(|inv, out| {
        let id = inv.request_id.clone();
        let chunks = match inv.source.as_str() {
            "example.alpha.error" => vec![failure(&id, 0, 9, &format!("it is\u{7} off{}", "!".repeat(900)))],
            "example.alpha.long" => (0..5).map(|n| data(&id, n, vec![b'1'; 65_536], n == 4)).collect(),
            "example.alpha.pieces" => (0..4).map(|n| data(&id, n, vec![b'1'; 65_536], n == 3)).collect(),
            _ => vec![],
        };
        tokio::spawn(async move {
            for chunk in chunks {
                let _ = out.send(wf(worker_frame::Msg::Chunk(chunk))).await;
            }
        });
    }));
    let of = |name: &str| with(&world, &panel(&[&format!("example.alpha.{name}/get")]));
    let error = call(&of("error"), "example.alpha.error", "get").await.expect_err("an error");
    assert_eq!(error.code, Code::SourceFault);
    assert!(error.text.starts_with("it is off!!") && error.text.len() == 300, "{}", error.text);
    assert_eq!(code(call(&of("long"), "example.alpha.long", "get").await), Code::TooLarge);
    let whole = of("pieces").post("/v1/call", &json!({"source": "example.alpha.pieces", "op": "get"})).await;
    assert_eq!((whole.status, whole.body.len()), (200, CALL_ANSWER_MAX), "the longest one");
    let began = tokio::time::Instant::now();
    let late = call(&of("silent"), "example.alpha.silent", "get").await.expect_err("no answer");
    assert_eq!((late.code, late.text.as_str()), (Code::SourceFault, "the call's deadline passed"));
    assert!(began.elapsed() < Duration::from_secs(CALL_S + 3), "{:?}", began.elapsed());
    worker.until("the call is called off", |w| !w.cancels.is_empty()).await;
    let gone = tokio::spawn({
        let who = of("leaves");
        async move { call(&who, "example.alpha.leaves", "get").await }
    });
    worker.until("the call is there", |w| w.invokes.iter().any(|i| i.source == "example.alpha.leaves")).await;
    worker.link.as_ref().expect("its line").cut();
    assert_eq!(code(gone.await.expect("no panic")), Code::SourceFault);
    let offline = call(&of("pieces"), "example.alpha.pieces", "get").await.expect_err("nobody is there");
    assert_eq!((offline.code, offline.text.as_str()), (Code::SourceFault, "source offline"));
}

/// Who has shown the panel's token keeps its connection: newcomers that show nothing push out only each other.
#[tokio::test(start_paused = true)]
async fn newcomers_do_not_push_the_panel_out() {
    let world = World::new().await;
    let _worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::echo("worker-a"));
    let who = with(&world, &panel(&["example.alpha/*"]));
    call(&who, "example.alpha", "get").await.expect("an answer");
    let mut strangers = Vec::new();
    // The relay has room for twelve of them.
    for _ in 0..13 {
        strangers.push(who.dial().await.expect("a connection"));
    }
    let _ = strangers[0].read(&mut [0; 1]).await;
    assert!(who.connected());
}

/// The panel has four calls at once, and a fifth hears so. It takes nothing from the messenger: an agent writes meanwhile.
#[tokio::test(start_paused = true)]
async fn many_calls_at_once_leave_the_messenger_alone() {
    let world = World::new().await;
    let worker = TestWorker::connect(world.rig(), "worker-a", 1, catalog_a()).await.serve(Script::silent());
    let claims = panel(&["example.alpha/*"]);
    let (lead, vm) = (world.agent("lead", &["vm-1"]), world.agent("vm-1", &["lead"]));
    let mut ears = vm.listen().await;
    let mut running = Vec::new();
    for n in 0..4 {
        let who = with(&world, &claims);
        running.push(tokio::spawn(async move { code(call(&who, "example.alpha", "get").await) }));
        worker.invoke(n).await;
    }
    let fifth = with(&world, &claims);
    assert_eq!(code(call(&fifth, "example.alpha", "get").await), Code::Busy);
    lead.send(&common::post::new(&["vm-1"], "hello")).await.expect("stored");
    assert_eq!(ears.message().await.text, "hello");
    for one in running {
        assert_eq!(one.await.expect("no panic"), Code::SourceFault);
    }
    assert_eq!(code(call(&fifth, "example.alpha", "get").await), Code::SourceFault, "there is room again");
    assert_eq!(worker.invokes().len(), 5);
}
