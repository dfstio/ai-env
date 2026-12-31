//! Agent tokens on the Mac, through the real `ai-env` with the fake aws and a fake of the Secure Enclave helper:
//! `ai-env relay token-key init|publish|promote|show`, `ai-env relay token mint|list|revoke`, and what `relay status`,
//! `relay grant` and `relay access` say of them. [`Enclave`] answers tests/fakes/agent-signer.sh from a thread with
//! ML-DSA-65 keys made at run time; what a command signs or writes is then judged by the relay's own code
//! (`ai_env_worker::agent_jwt`, `agent_lists`).
use super::common::*;
use super::relay_mac::{code, fake, status_of, StatusWorld, Who, World};
use ai_env_worker::agent_env;
use ai_env_worker::agent_jwt::{verify, AgentFault, Trust, VerifiedAgent};
use ai_env_worker::agent_lists::{parse_agent_key, parse_agent_ring, parse_revoked, render_agent_key, render_revoked, ring_keys, key_entry, AgentKeyEntry, Revoked, RevokedEntry, ACTIVE, AGENT_KEY, AGENT_REVOKED};
use ai_env_worker::mldsa::MlDsa65Key;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const GRANTS: &str = "/ai-env/relay/grants";
const ACCESS: &str = "/ai-env/relay/access";
const CHAT_SID: &str = "0199a1b2-0000-7000-8000-0000000000c1";
const MACS_SID: &str = "0199a1b2-0000-7000-8000-0000000000c2";
const VM: &str = "microvm-0199a1b2-0000-7000-8000-000000000001";
const PUBLISH: &str = "ai-env as deployer -- ai-env relay token-key publish";
/// Two scopes, and a source of the restricted grant `vault` in neither.
const SCOPES: &str = "[agent_scope.app-logs]\nlogs = [{ source = \"app-logs\", ops = [\"tail\"], units = [\"example.service\"], lines = 200 }]\n\n[agent_scope.shop-read]\ndb = [{ source = \"shop-*\", ops = [\"query\"], tables = [\"shop.orders\"] }]\n";

/// How the fake answers `sign`.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Touch {
    #[default]
    Given,
    /// The owner cancels the dialog.
    Cancelled,
    /// Signatures of another key.
    Wrong,
}

#[derive(Default)]
struct State {
    /// Each key with its blob, in the order they were made.
    keys: Vec<(Vec<u8>, MlDsa65Key)>,
    touch: Touch,
    /// Done once while the dialog of `sign` is there.
    meanwhile: Option<Box<dyn FnOnce() + Send>>,
    /// Every request but `pubkey`, in order.
    asked: Vec<Value>,
}

/// The Secure Enclave behind the fake helper.
pub(crate) struct Enclave {
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

fn failed(word: &str, code: i32) -> (Value, i32) {
    (json!({"v": 1, "ok": false, "error": word, "message": format!("the fake says {word}")}), code)
}

fn answer(state: &mut State, ask: &Value) -> (Value, i32) {
    let op = ask["op"].as_str().unwrap_or_default().to_string();
    if op != "pubkey" {
        state.asked.push(ask.clone());
    }
    if op == "keygen" {
        let (blob, key) = (super::temp_values::random_bytes(64), MlDsa65Key::generate().unwrap());
        let out = json!({"v": 1, "ok": true, "blob": STANDARD.encode(&blob), "public_key": STANDARD.encode(key.public_key().raw())});
        state.keys.push((blob, key));
        return (out, 0);
    }
    let blob = STANDARD.decode(ask["blob"].as_str().unwrap_or_default()).unwrap_or_default();
    let Some((_, key)) = state.keys.iter().find(|(b, _)| *b == blob) else { return failed("key_invalid", 5) };
    match (op.as_str(), state.touch) {
        ("pubkey", _) => (json!({"v": 1, "ok": true, "public_key": STANDARD.encode(key.public_key().raw())}), 0),
        ("sign", Touch::Cancelled) => failed("cancelled", 3),
        ("sign", touch) => {
            if let Some(meanwhile) = state.meanwhile.take() {
                meanwhile();
            }
            let other = MlDsa65Key::generate().unwrap();
            let by = if touch == Touch::Wrong { &other } else { key };
            let signatures: Vec<String> = ask["inputs"].as_array().unwrap().iter().map(|i| STANDARD.encode(by.sign(i.as_str().unwrap().as_bytes()).unwrap())).collect();
            (json!({"v": 1, "ok": true, "signatures": signatures}), 0)
        }
        _ => failed("bad_input", 2),
    }
}

impl Enclave {
    /// The fake helper in `w`'s `bin/`, beside an `ai-env` of the world's own, and the thread that answers it.
    pub(crate) fn of(w: &World) -> Enclave {
        let (bin_dir, mailbox) = (w.root().join("bin"), w.root().join("signer"));
        fs::create_dir_all(&mailbox).unwrap();
        let helper = bin_dir.join("ai-env-agent-signer");
        fs::copy(fake("agent-signer.sh"), &helper).unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o755)).unwrap();
        // Its first start, without a limit: macOS looks at a new file then, for seconds on a busy Mac. An argument ends it at once.
        let first = std::process::Command::new(&helper).arg("first").env("FAKE_AGENT_SIGNER_DIR", &mailbox).status().unwrap();
        assert_eq!(first.code(), Some(2));
        super::program::install_built(Path::new(bin()), &bin_dir.join("ai-env"));
        let (state, stop) = (Arc::new(Mutex::new(State::default())), Arc::new(AtomicBool::new(false)));
        let thread = std::thread::spawn({
            let (state, stop) = (state.clone(), stop.clone());
            move || {
                while !stop.load(Ordering::SeqCst) {
                    let asks: Vec<PathBuf> = fs::read_dir(&mailbox).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "ask")).collect();
                    for ask in asks {
                        let doc: Value = serde_json::from_slice(&fs::read(&ask).unwrap()).unwrap();
                        let (out, code) = answer(&mut state.lock().unwrap(), &doc);
                        fs::remove_file(&ask).unwrap();
                        fs::write(ask.with_extension("code"), code.to_string()).unwrap();
                        fs::write(ask.with_extension("part"), out.to_string()).unwrap();
                        fs::rename(ask.with_extension("part"), ask.with_extension("answer")).unwrap();
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });
        Enclave { state, stop, thread: Some(thread) }
    }

    pub(crate) fn touch(&self, touch: Touch) {
        self.state.lock().unwrap().touch = touch;
    }

    /// `act` happens at the next `sign`, after everything that is checked before it.
    fn meanwhile(&self, act: impl FnOnce() + Send + 'static) {
        self.state.lock().unwrap().meanwhile = Some(Box::new(act));
    }

    /// The requests of `op` so far.
    pub(crate) fn asked(&self, op: &str) -> Vec<Value> {
        self.state.lock().unwrap().asked.iter().filter(|a| a["op"] == op).cloned().collect()
    }

    /// The ids of the keys it holds, in the order they were made.
    fn kids(&self) -> Vec<String> {
        self.state.lock().unwrap().keys.iter().map(|(_, k)| k.public_key().kid()).collect()
    }

    /// It no longer knows the key `kid`: another Mac's blob, or one from before a new system.
    fn lose(&self, kid: &str) {
        self.state.lock().unwrap().keys.retain(|(_, k)| k.public_key().kid() != kid);
    }
}

impl Drop for Enclave {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// `[relay]` with the grants `offer` and `restricted`, then [`SCOPES`].
fn config(restricted: &[&str]) -> String {
    let list = |ids: &[&str]| ids.iter().map(|i| format!("\"{i}\"")).collect::<Vec<_>>().join(", ");
    format!("[relay]\noffer = [\"logs\", \"vault\"]\nrestricted = [{}]\n\n{SCOPES}", list(restricted))
}

fn grants(list: &[(&str, &[&str])]) -> String {
    let list: Vec<ai_env_worker::policy::Grant> = list.iter().map(|(id, allow)| ai_env_worker::policy::Grant { grant_id: (*id).into(), allow: allow.iter().map(|r| (*r).to_string()).collect() }).collect();
    ai_env_worker::policy::render_grants(&list).unwrap()
}

/// A world with both keys made and the active one published, `vault` restricted.
pub(crate) fn published() -> (World, Enclave) {
    let w = World::new();
    let enclave = Enclave::of(&w);
    w.config(&config(&["vault"]));
    w.set_param(GRANTS, &grants(&[("logs", &["app-logs/*"]), ("vault", &["vault/list"])]), 4);
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    (w, enclave)
}

/// Its stdout, exit 0 asserted.
fn ok(o: &Output) -> String {
    assert_eq!(code(o), 0, "{}{}", stdout(o), stderr(o));
    stdout(o)
}

/// Exit `want` with `text` on stderr and nothing on stdout.
pub(crate) fn refused(o: &Output, want: i32, text: &str) {
    assert_eq!((code(o), stdout(o)), (want, String::new()), "{}", stderr(o));
    assert!(stderr(o).contains(text), "{text}\n{}", stderr(o));
}

fn puts(w: &World) -> Vec<String> {
    w.aws_calls().into_iter().filter(|c| c.starts_with("ssm put-parameter")).collect()
}

/// `/ai-env/relay/agent-key`'s one entry, as the relay parses it, and its version.
fn entry(w: &World) -> (AgentKeyEntry, u64) {
    let (value, version) = w.param(AGENT_KEY).expect("the key is published");
    (parse_agent_key(&value).unwrap().remove(0), version)
}

/// `token` as the relay judges it now, by the two parameters.
fn judged(w: &World, token: &str) -> Result<VerifiedAgent, AgentFault> {
    let ring = ring_keys(&parse_agent_key(&w.param(AGENT_KEY).unwrap().0).unwrap()).unwrap();
    let revoked = Revoked::new(&parse_revoked(&w.param(AGENT_REVOKED).unwrap().0).unwrap());
    verify(token, Trust::Relay { ring: &ring, revoked: &revoked }, "ai-env-relay", ai_env_cli::wire::time::unix_now()).map_err(|r| r.fault)
}

/// `relay token mint <scopes> --agent <agent> --ttl 8h`: the tokens printed, by their lines' names.
fn mint(w: &World, scopes: &[&str], agent: &str) -> Vec<agent_env::AgentLine> {
    let args: Vec<&str> = ["token", "mint"].into_iter().chain(scopes.iter().copied()).chain(["--agent", agent, "--ttl", "8h"]).collect();
    let out = ok(&w.run(&args, Who::Nobody));
    let lines = agent_env::read(&out);
    assert_eq!((lines.len(), out.lines().count()), (scopes.len(), scopes.len()), "one line a token and nothing else");
    lines
}

/// `relay token list --json`: each row's jti and state.
fn listed(w: &World) -> Vec<(String, String)> {
    let doc: Value = serde_json::from_str(&ok(&w.run(&["token", "list", "--json"], Who::Nobody))).unwrap();
    doc["tokens"].as_array().unwrap().iter().map(|t| (t["jti"].as_str().unwrap().to_string(), t["state"].as_str().unwrap().to_string())).collect()
}

fn detail(row: &Value, key: &str) -> String {
    row["detail"][key].as_str().unwrap_or_default().to_string()
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// `init` makes an active and a standby key, once, with no AWS call; a standby the Secure Enclave lost is made anew, and a lost
/// active one is not while the workers' standby is good.
#[test]
fn init_makes_the_two_keys_and_replaces_a_lost_standby() {
    let w = World::new();
    refused(&w.run(&["token-key", "init"], Who::Nobody), 5, "make agent-signer install");
    let enclave = Enclave::of(&w);
    let out = ok(&w.run(&["token-key", "init"], Who::Nobody));
    let kids = enclave.kids();
    assert_eq!(kids.len(), 2);
    assert!(out.contains(&format!("made the active key {} in this Mac's Secure Enclave", kids[0])) && out.contains(&format!("made the standby key {}", kids[1])), "{out}");
    assert!(out.contains(&format!("{PUBLISH}\n")) && out.contains("relay token-key show --ring > agent-ring.json"), "{out}");
    assert!(w.aws_calls().is_empty() && enclave.asked("sign").is_empty(), "no AWS call, no dialog");
    let dir = w.root().join("keys").join("agent-keys");
    assert_eq!((mode(&dir), mode(&dir.join("index.toml")), mode(&dir.join(&kids[0]).join("key.blob")), mode(&dir.join(&kids[0]).join("meta.toml"))), (0o700, 0o600, 0o600, 0o600));
    assert_eq!(ok(&w.run(&["token-key", "init"], Who::Nobody)), "both keys are there and good; nothing made\n");
    let shown = ok(&w.run(&["token-key", "show"], Who::Nobody));
    assert!(shown.contains(&format!("active   {}  of mac, made ", kids[0])) && shown.contains(&format!("standby  {}", kids[1])) && shown.contains("published  none"), "{shown}");

    enclave.lose(&kids[1]);
    let o = w.run(&["token-key", "init"], Who::Nobody);
    let third = enclave.kids()[1].clone();
    assert!(ok(&o).contains(&format!("made the standby key {third}")) && stderr(&o).contains(&format!("the standby key {} is of no use here (the fake says key_invalid): {third} replaces it", kids[1])), "{}", stderr(&o));
    enclave.lose(&kids[0]);
    refused(&w.run(&["token-key", "init"], Who::Nobody), 1, &format!("and the standby {third} is good, which the workers hold already: ai-env as deployer -- ai-env relay token-key promote"));
    enclave.lose(&third);
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    let made: Vec<(String, String)> = w.audit("agent_keygen").iter().map(|r| (detail(r, "op"), detail(r, "outcome"))).collect();
    assert_eq!(made, vec![("make".to_string(), "made".to_string()); 5]);
    // A directory that others may read is not trusted.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    refused(&w.run(&["token-key", "show"], Who::Nobody), 1, "it is not this user's alone (mode 755)");
}

/// The deployer alone publishes. The entry holds the rules of every scope and those of the restricted grants, and an empty
/// revoked list appears beside it.
#[test]
fn publish_writes_the_key_with_both_sets_of_rules() {
    let w = World::new();
    let enclave = Enclave::of(&w);
    w.config("");
    for who in [Who::Nobody, Who::Ops] {
        refused(&w.run(&["token-key", "publish"], who), 9, "only ai-env-deployer writes them: run ai-env as deployer -- ai-env relay token-key publish");
    }
    refused(&w.run(&["token-key", "publish"], Who::Deployer), 1, "relay token-key publish: bridge.toml has no [agent_scope.NAME] table");
    w.config(&config(&[]));
    refused(&w.run(&["token-key", "publish"], Who::Deployer), 4, "relay token-key publish: this Mac has no signing key: ai-env relay token-key init");
    assert!(puts(&w).is_empty());
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    let kid = enclave.kids()[0].clone();
    let out = ok(&w.run(&["token-key", "publish"], Who::Deployer));
    let (e, version) = entry(&w);
    assert_eq!((e.kid.as_str(), e.iss.as_str(), e.standing.as_str(), version), (kid.as_str(), "mac", ACTIVE, 1));
    assert_eq!((e.allow, e.restricted), (Some(vec!["app-logs/tail".to_string(), "shop-*/query".to_string()]), Some(Vec::new())), "`restricted` is there though it is empty");
    assert!(w.param(AGENT_KEY).unwrap().0.contains("\"restricted\":[]"));
    assert_eq!(w.param(AGENT_REVOKED), Some(("[]".to_string(), 1)));
    assert!(out.contains(&format!("published the key {kid} of mac until {}", &e.not_after[..10])) && out.contains("its tokens may open: app-logs/tail shop-*/query") && out.contains("need the chat's approval too (ai-env relay access) for: none"), "{out}");
    // Again: nothing to write.
    assert!(ok(&w.run(&["token-key", "publish"], Who::Deployer)).contains("nothing written") && puts(&w).is_empty());
    refused(&w.run(&["token-key", "publish", "--not-after", "2020-01-01"], Who::Deployer), 2, "is before today");
    refused(&w.run(&["token-key", "publish", "--not-after", "2031-01-01"], Who::Deployer), 2, "is more than 731 days ahead");
    // A revoked key is not published again.
    w.set_param(AGENT_REVOKED, &render_revoked(&[RevokedEntry { jti: None, exp: None, kid: Some(kid.clone()) }]).unwrap(), 2);
    refused(&w.run(&["token-key", "publish"], Who::Deployer), 1, &format!("key {kid} is revoked ({AGENT_REVOKED} v2)"));
    let outcomes: Vec<String> = w.audit("agent_keygen").iter().skip(2).map(|r| detail(r, "outcome")).collect();
    assert_eq!(outcomes, ["published", "unchanged"]);
}

/// A source that ought to need an approval is never published without it: a restricted grant that the list lacks, and an open
/// grant that reaches a restricted source, are refusals that write nothing.
#[test]
fn publish_refuses_a_restricted_source_that_would_open_without_its_approval() {
    let w = World::new();
    let _enclave = Enclave::of(&w);
    w.config(&config(&["vault"]));
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    for held in [None, Some(grants(&[("logs", &["app-logs/*"])]))] {
        if let Some(value) = held {
            w.set_param(GRANTS, &value, 1);
        }
        refused(&w.run(&["token-key", "publish"], Who::Deployer), 9, &format!("relay token-key publish: [relay].restricted names vault, which {GRANTS} lacks, so nothing says which sources need an approval"));
        assert!(puts(&w).is_empty());
    }
    w.set_param(GRANTS, &grants(&[("logs", &["app-logs/*", "v*/list"]), ("vault", &["vault/list"])]), 2);
    let o = w.run(&["token-key", "publish"], Who::Deployer);
    refused(&o, 9, "grant logs (rule v*/list) reaches sources of the [relay].restricted grant vault (rule vault/list), so an ordinary approval of logs would open them");
    assert!(puts(&w).is_empty() && w.param(AGENT_KEY).is_none() && w.param(AGENT_REVOKED).is_none());
    w.set_param(GRANTS, &grants(&[("logs", &["app-logs/*"]), ("vault", &["vault/list", "vault/get"])]), 3);
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    assert_eq!(entry(&w).0.restricted, Some(vec!["vault/get".to_string(), "vault/list".to_string()]));
}

/// A source that needs the chat's approval today does not lose that by a key published from a config that no longer names
/// its grant (a new Mac's, an edited one): publish and promote refuse it and write nothing, until told so.
#[test]
fn a_key_takes_no_approval_away_unless_told() {
    let (w, _enclave) = published();
    let before = entry(&w);
    w.config(&config(&[]));
    for op in ["publish", "promote"] {
        refused(&w.run(&["token-key", op], Who::Deployer), 9, &format!("relay token-key {op}: vault/list would no longer need the chat's approval ({AGENT_KEY} v1 asks for it"));
        assert!(puts(&w).is_empty() && entry(&w) == before, "{op}");
    }
    refused(&w.run(&["token-key", "publish", "--unrestrict"], Who::Ops), 9, "ai-env as deployer -- ai-env relay token-key publish --unrestrict");
    // Another grant with the same rules, or a wider one, asks for the approval still.
    w.config(&config(&["logs"]));
    w.set_param(GRANTS, &grants(&[("logs", &["vault/*"])]), 5);
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    assert_eq!(entry(&w).0.restricted, Some(vec!["vault/*".to_string()]));
    w.config(&config(&[]));
    refused(&w.run(&["token-key", "publish"], Who::Deployer), 9, "vault/* would no longer need");
    ok(&w.run(&["token-key", "promote", "--unrestrict"], Who::Deployer));
    assert_eq!(entry(&w).0.restricted, Some(Vec::new()));
}

/// One touch signs every token asked for; stdout holds their lines alone, stderr says what they are, and no file on this Mac
/// keeps one.
#[test]
fn mint_prints_verified_tokens_and_keeps_none() {
    let (w, enclave) = published();
    let o = w.run(&["token", "mint", "app-logs", "shop-read", "--agent", "ci-bot", "--ttl", "8h"], Who::Nobody);
    let lines = agent_env::read(&ok(&o));
    assert_eq!(stdout(&o), lines.iter().map(|l| format!("{}\n", agent_env::line(&l.name, &l.token))).collect::<String>());
    assert_eq!(lines.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(), ["APP_LOGS", "SHOP_READ"]);
    let signs = enclave.asked("sign");
    assert_eq!((signs.len(), signs[0]["inputs"].as_array().unwrap().len()), (1, 2), "one dialog");
    assert_eq!(signs[0]["reason"], "sign 2 agent tokens for ci-bot, 8 h: app-logs, shop-read");
    assert!(w.aws_calls().is_empty(), "no AWS call");
    let until = ai_env_cli::wire::time::rfc3339_utc(lines[0].claims.exp);
    let said = ["app-logs", "shop-read"].iter().zip(&lines).map(|(scope, l)| format!("ai-env: AI_ENV_JWT_{}  {scope}  until {until}  jti {}\n", l.name, l.claims.jti)).collect::<String>();
    assert_eq!(stderr(&o), format!("ai-env: 2 agent tokens for ci-bot, until {until}:\nai-env:   app-logs: app-logs/tail\nai-env:   shop-read: shop-*/query\n{said}"), "one agent: no file is named");
    for line in &lines {
        let got = judged(&w, &line.token).expect("the relay takes it");
        assert_eq!((got.claims.sub.as_str(), got.claims.iss.as_str(), got.claims.ttl), ("ci-bot", "mac", 28_800));
        let err = stderr(&o);
        assert!(err.contains(&format!("jti {}", line.claims.jti)) && !err.contains(&line.token), "{err}");
        let signature = line.token.rsplit('.').next().unwrap();
        assert!(w.holding(&line.token).is_empty() && w.holding(signature).is_empty(), "no copy on disk");
    }
    assert!(judged(&w, &lines[0].token).unwrap().names("app-logs", "tail") && !judged(&w, &lines[0].token).unwrap().names("shop-db", "query"));
    let rows = w.audit("agent_token");
    assert_eq!(rows.len(), 2);
    for (row, line) in rows.iter().zip(&lines) {
        assert_eq!((detail(row, "outcome").as_str(), detail(row, "jti"), detail(row, "batch").as_str(), detail(row, "ttl").as_str()), ("minted", line.claims.jti.clone(), "2", "28800"));
    }
    let record = w.bridge().join("state").join("relay-tokens.json");
    assert_eq!(mode(&record), 0o600);
    let mut states = listed(&w);
    states.sort();
    let mut want: Vec<(String, String)> = lines.iter().map(|l| (l.claims.jti.clone(), "live".to_string())).collect();
    want.sort();
    assert_eq!(states, want);
    let text = ok(&w.run(&["token", "list"], Who::Nobody));
    assert!(text.lines().count() == 2 && text.contains("  live     until ") && text.contains("  ci-bot  shop-read  shop-*/query"), "{text}");
}

/// Everything that can be refused is refused before the dialog, and prints nothing.
#[test]
fn mint_refuses_before_the_dialog() {
    let w = World::new();
    let mint = |scopes: &[&str]| -> Output {
        let args: Vec<&str> = ["token", "mint"].into_iter().chain(scopes.iter().copied()).chain(["--agent", "ci-bot", "--ttl", "1h"]).collect();
        w.run(&args, Who::Nobody)
    };
    let enclave = Enclave::of(&w);
    // No default for either flag, no other lifetime.
    for args in [&["token", "mint", "app-logs", "--ttl", "1h"][..], &["token", "mint", "app-logs", "--agent", "a"], &["token", "mint", "--agent", "a", "--ttl", "1h"], &["token", "mint", "app-logs", "--agent", "a", "--ttl", "2h"]] {
        assert_eq!(code(&w.run(args, Who::Nobody)), 2, "{args:?}");
    }
    refused(&w.run(&["token", "mint", "app-logs", "--agent", "Not An Id", "--ttl", "1h"], Who::Nobody), 2, "is not an id");
    refused(&mint(&["app-logs"]), 1, "no [agent_scope.app-logs] in bridge.toml, which has no [agent_scope] table");
    w.config(&format!("{}\n[agent_scope.app_logs]\nurl = [{{ source = \"shop-api\", ops = [\"get\"] }}]\n\n[agent_scope.broken]\ndb = [{{ source = \"Shop DB\", ops = [\"query\"] }}]\n", config(&["vault"])));
    refused(&mint(&["app-logs", "app-logs"]), 2, "app-logs is named twice");
    refused(&mint(&["app-logs", "app_logs"]), 2, "app-logs and app_logs would both be the line AI_ENV_JWT_APP_LOGS");
    refused(&mint(&["broken"]), 1, "[agent_scope.broken]: db[0]");
    refused(&mint(&["other"]), 1, "no [agent_scope.other] in bridge.toml, which has [agent_scope] of ");
    w.config(&config(&["vault"]));
    refused(&mint(&["app-logs"]), 4, "relay token mint: this Mac has no signing key: ai-env relay token-key init");
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    refused(&mint(&["app-logs"]), 1, &format!("the relay does not have the active key {}: {PUBLISH}", enclave.kids()[0]));
    w.set_param(GRANTS, &grants(&[("logs", &["app-logs/*"]), ("vault", &["vault/list"])]), 1);
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    // A scope the published key may not open names the rules it lacks; a narrower one than published is fine.
    w.config(&config(&["vault"]).replace("source = \"shop-*\", ops = [\"query\"]", "source = \"shop-*\", ops = [\"query\", \"explain\"]"));
    refused(&mint(&["app-logs", "shop-read"]), 1, &format!("[agent_scope.shop-read] opens what the published key may not (shop-*/explain): {PUBLISH} adds it"));
    // Other restricted grants than the published ones.
    w.config(&config(&[]));
    refused(&mint(&["app-logs"]), 1, "[relay].restricted changed since the key was published");
    assert!(enclave.asked("sign").is_empty(), "no dialog for any of them");
    w.config(&config(&["vault"]).replace("source = \"shop-*\"", "source = \"shop-db\""));
    ok(&mint(&["shop-read"]));
    // The helper gone.
    fs::remove_file(w.root().join("bin").join("ai-env-agent-signer")).unwrap();
    refused(&mint(&["app-logs"]), 5, "make agent-signer install");
}

/// Several agents and one touch: each has a file of its own, the user's alone, with the lines of its own tokens; stdout holds
/// nothing, stderr no token, and the record and the audit rows name each agent.
#[test]
fn mint_for_several_agents_writes_a_file_for_each() {
    let (w, enclave) = published();
    let dir = w.root().join("out").join("tokens");
    let (path, agents) = (dir.display().to_string(), ["agent-01", "agent-02", "agent-03"]);
    let args = ["token", "mint", "app-logs", "--agent", agents[0], "shop-read", "--agent", agents[1], "--agent", agents[2], "--ttl", "7d", "--out-dir", &path];
    let before = ai_env_cli::wire::time::unix_now();
    let o = w.run(&args, Who::Nobody);
    assert_eq!(ok(&o), "", "nothing on stdout");
    let signs = enclave.asked("sign");
    assert_eq!((signs.len(), signs[0]["inputs"].as_array().unwrap().len()), (1, 6), "one dialog");
    assert_eq!(signs[0]["reason"], "sign 6 agent tokens for agent-01, agent-02, agent-03, 7 days: app-logs, shop-read");
    assert!(w.aws_calls().is_empty(), "no AWS call");
    let mut names: Vec<String> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!((mode(&dir), names), (0o700, agents.map(|a| format!("{a}.env")).to_vec()));
    let mut all = Vec::new();
    for agent in agents {
        let file = dir.join(format!("{agent}.env"));
        let text = fs::read_to_string(&file).unwrap();
        let lines = agent_env::read(&text);
        assert_eq!(text, lines.iter().map(|l| format!("{}\n", agent_env::line(&l.name, &l.token))).collect::<String>(), "the lines alone");
        assert_eq!((mode(&file), lines.iter().map(|l| l.name.as_str()).collect::<Vec<_>>()), (0o600, vec!["APP_LOGS", "SHOP_READ"]));
        assert!(stderr(&o).contains(&format!("ai-env: {}:\nai-env: AI_ENV_JWT_APP_LOGS  app-logs  until ", file.display())), "{}", stderr(&o));
        for (line, (source, op)) in lines.iter().zip([("app-logs", "tail"), ("shop-db", "query")]) {
            let got = judged(&w, &line.token).expect("the relay takes it");
            assert_eq!((got.claims.sub.as_str(), got.claims.ttl, got.claims.exp - got.claims.iat), (agent, 604_800, 604_800));
            assert!(got.claims.iat >= before && got.names(source, op) && got.claims.scope.rules().len() == 1);
            assert!(stderr(&o).contains(&format!("jti {}", line.claims.jti)) && !stderr(&o).contains(&line.token));
            assert_eq!(w.holding(&line.token), std::slice::from_ref(&file), "in its file alone");
        }
        all.extend(lines.iter().map(|l| (l.claims.jti.clone(), agent.to_string())));
    }
    let rows = w.audit("agent_token");
    assert_eq!(rows.iter().map(|r| (detail(r, "jti"), detail(r, "agent"))).collect::<Vec<_>>(), all);
    assert!(rows.iter().all(|r| (detail(r, "outcome").as_str(), detail(r, "batch").as_str(), detail(r, "ttl").as_str()) == ("minted", "6", "604800")));
    let doc: Value = serde_json::from_str(&ok(&w.run(&["token", "list", "--json"], Who::Nobody))).unwrap();
    let mut held: Vec<(String, String)> = doc["tokens"].as_array().unwrap().iter().map(|t| (t["jti"].as_str().unwrap().to_string(), t["agent"].as_str().unwrap().to_string())).collect();
    held.sort();
    all.sort();
    assert_eq!(held, all);
    assert!(!stderr(&o).contains("token revoke"), "no file was there: {}", stderr(&o));

    // Again for one of them: its file is replaced, the others stay. What it held is named, since it is still good.
    let old = |agent: &str| fs::read_to_string(dir.join(format!("{agent}.env"))).unwrap();
    let (first, second) = (old(agents[0]), old(agents[1]));
    let o = w.run(&["token", "mint", "shop-read", "--agent", agents[1], "--ttl", "1h", "--out-dir", &path], Who::Nobody);
    assert_eq!(ok(&o), "");
    let ids = agent_env::read(&second).iter().map(|l| l.claims.jti.clone()).collect::<Vec<_>>().join(" ");
    assert!(ids.len() == 73 && stderr(&o).contains(&format!("ai-env: a token stays valid when its file is replaced; to end the earlier ones now: ai-env relay token revoke {ids}\n")), "{}", stderr(&o));
    let anew = agent_env::read(&old(agents[1]));
    assert!(old(agents[0]) == first && old(agents[1]) != second && anew.len() == 1 && (anew[0].name.as_str(), anew[0].claims.ttl) == ("SHOP_READ", 3_600));
    assert_eq!(enclave.asked("sign")[1]["reason"], "sign 1 agent token for agent-02, 1 h: shop-read");
}

/// What `--agent` and `--out-dir` refuse, they refuse before the dialog: nothing is signed, printed, recorded or written.
#[test]
fn mint_for_several_agents_refuses_before_the_dialog() {
    let (w, enclave) = published();
    let (dir, other) = (w.root().join("tokens"), w.root().join("other"));
    let mint = |agents: &[&str], more: &[&str]| -> Output {
        let args: Vec<&str> = ["token", "mint", "app-logs", "--ttl", "7d"].into_iter().chain(agents.iter().flat_map(|a| ["--agent", a])).chain(more.iter().copied()).collect();
        w.run(&args, Who::Nobody)
    };
    let (path, link) = (dir.display().to_string(), w.root().join("link"));
    let out = ["--out-dir", path.as_str()];
    refused(&mint(&["a", "b"], &[]), 2, "relay token mint: 2 agents need --out-dir DIR, which gets a file for each: DIR/LABEL.env");
    refused(&mint(&["a", "b"], &["--chat", CHAT_SID]), 2, "--chat takes the tokens of one --agent, not of 2");
    refused(&mint(&["a"], &["--chat", CHAT_SID, out[0], out[1]]), 2, "cannot be used with");
    refused(&mint(&["a", "b", "a"], &out), 2, "--agent a is named twice");
    refused(&mint(&["a", "B"], &out), 2, "--agent \"B\" is not an id");
    let many: Vec<String> = (0..33).map(|n| format!("a{n}")).collect();
    refused(&mint(&many.iter().map(String::as_str).collect::<Vec<_>>(), &out), 2, "33 agents with 1 scope each are 33 tokens: at most 32 at once");
    assert!(!dir.exists(), "no folder yet");
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    refused(&mint(&["a", "b"], &out), 1, &format!("relay token mint --out-dir: {path} has the mode 755, and must be open to you alone: chmod 700 it"));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&dir, &link).unwrap();
    refused(&mint(&["a", "b"], &["--out-dir", &format!("{}/", link.display())]), 1, "link is a symlink: name the folder itself");
    fs::write(&other, "kept").unwrap();
    refused(&mint(&["a"], &["--out-dir", &other.display().to_string()]), 1, "other is not a folder");
    std::os::unix::fs::symlink(&other, dir.join("b.env")).unwrap();
    refused(&mint(&["a", "b"], &out), 1, "b.env is a symlink: remove it");
    assert_eq!((fs::read_to_string(&other).unwrap().as_str(), fs::read_dir(&dir).unwrap().count()), ("kept", 1), "nothing written");
    assert!(enclave.asked("sign").is_empty() && listed(&w).is_empty() && w.audit("agent_token").is_empty());
    // The dialog cancelled: no file.
    fs::remove_file(dir.join("b.env")).unwrap();
    enclave.touch(Touch::Cancelled);
    refused(&mint(&["a", "b"], &out), 3, "the fake says cancelled");
    assert_eq!((fs::read_dir(&dir).unwrap().count(), listed(&w).len()), (0, 0));
    assert_eq!(w.audit("agent_token").iter().map(|r| (detail(r, "agent"), detail(r, "outcome"))).collect::<Vec<_>>(), ["a", "b"].map(|a| (a.to_string(), "cancelled".to_string())));
}

/// A file that cannot be written once all is signed: the command says which were written and how to take every token back, those
/// of the files it had replaced by then too.
#[test]
fn mint_names_the_files_it_could_not_write() {
    let (w, enclave) = published();
    let dir = w.root().join("tokens");
    let file = |agent: &str| dir.join(format!("{agent}.env"));
    ok(&w.run(&["token", "mint", "app-logs", "--agent", "a", "--agent", "c", "--ttl", "8h", "--out-dir", &dir.display().to_string()], Who::Nobody));
    let kept = fs::read_to_string(file("c")).unwrap();
    enclave.meanwhile({
        let in_the_way = file("b");
        move || fs::create_dir(in_the_way).unwrap()
    });
    let o = w.run(&["token", "mint", "app-logs", "--agent", "a", "--agent", "b", "--agent", "c", "--ttl", "7d", "--out-dir", &dir.display().to_string()], Who::Nobody);
    refused(&o, 1, &format!("; written: {}; not written: {} {}", file("a").display(), file("b").display(), file("c").display()));
    let mut earlier = w.audit("agent_token").iter().map(|r| detail(r, "jti")).collect::<Vec<_>>();
    let ids = earlier.split_off(2);
    assert!(stderr(&o).contains(&format!("to end the earlier ones now: ai-env relay token revoke {}\n", earlier[0])) && !stderr(&o).contains(&earlier[1]) && fs::read_to_string(file("c")).unwrap() == kept, "{}", stderr(&o));
    assert!(ids.len() == 3 && stderr(&o).contains(&format!("the tokens are signed and recorded; if they are of no use: ai-env relay token revoke {}\n", ids.join(" "))), "{}", stderr(&o));
    let lines = agent_env::read(&fs::read_to_string(file("a")).unwrap());
    assert!(lines.len() == 1 && lines[0].claims.jti == ids[0] && judged(&w, &lines[0].token).is_ok() && !stderr(&o).contains(&lines[0].token));
    let mut left: Vec<String> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    left.sort();
    assert_eq!(left, ["a.env", "b.env", "c.env"], "no temporary file stays");
    let mut held: Vec<String> = listed(&w).into_iter().filter(|(_, state)| state == "live").map(|(jti, _)| jti).collect();
    held.sort();
    let mut want = [earlier, ids].concat();
    want.sort();
    assert_eq!(held, want, "all are recorded");
}

/// A cancelled dialog is exit 3 and a signature of another key exit 1: no token is printed or recorded, and a row says so.
#[test]
fn a_mint_without_a_good_signature_prints_nothing() {
    let (w, enclave) = published();
    let args = ["token", "mint", "app-logs", "--agent", "ci-bot", "--ttl", "1h"];
    enclave.touch(Touch::Cancelled);
    refused(&w.run(&args, Who::Nobody), 3, "relay token mint: the fake says cancelled");
    enclave.touch(Touch::Wrong);
    refused(&w.run(&args, Who::Nobody), 1, "nothing was printed");
    assert!(listed(&w).is_empty());
    assert_eq!(w.audit("agent_token").iter().map(|r| detail(r, "outcome")).collect::<Vec<_>>(), ["cancelled", "failed"]);
}

/// `ask`, a command for a chat, is refused for everything but a chat that runs on a VM of this Mac, or with `parked` one that
/// is quiet there. `on_mac`: what it says to one that runs here. The last ask reaches the fake service, which knows no VM of
/// that id.
fn only_for_a_chat_that_runs(w: &World, ask: &dyn Fn(&str) -> Output, parked: bool, on_mac: &str) {
    use ai_env_cli::bridge::registry::{write, SessionRow, REGISTRY_SCHEMA_V};
    use ai_env_cli::bridge::vm::registry::{write_row, RowStatus, VmRow};
    let project = w.root().join("project");
    fs::create_dir_all(&project).unwrap();
    for args in [&["init", "-q"][..], &["-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "one"]] {
        assert!(std::process::Command::new("git").args(args).current_dir(&project).env("GIT_CONFIG_GLOBAL", "/dev/null").env("GIT_CONFIG_NOSYSTEM", "1").status().unwrap().success());
    }
    w.config(&format!("[workspaces]\nroots = [{:?}]\n\n{}", w.root().display().to_string(), config(&["vault"])));
    let cwd = Some(project.display().to_string());
    let row = |sid: &str, mode: &str, status: &str| SessionRow { v: REGISTRY_SCHEMA_V, session_id: sid.into(), status: status.into(), mode: mode.into(), pid: 1, cwd: cwd.clone(), microvm_id: Some(VM.into()), ..SessionRow::default() };
    refused(&ask("not-a-uuid"), 2, "not a session id");
    refused(&ask(CHAT_SID), 1, &format!("no session {CHAT_SID}"));
    write(&w.paths(), &row(MACS_SID, "local-child", "active")).unwrap();
    refused(&ask(MACS_SID), 9, &format!("runs on this Mac: {on_mac}"));
    write(&w.paths(), &row(CHAT_SID, "remote", "closed")).unwrap();
    refused(&ask(CHAT_SID), 1, "is closed: open the chat first");
    for (status, why) in [("parked", if parked { "has no VM that runs" } else { "is parked: open the chat first" }), ("active", "has no VM that runs")] {
        write(&w.paths(), &row(CHAT_SID, "remote", status)).unwrap();
        refused(&ask(CHAT_SID), 1, why);
    }
    let vm = VmRow { id: VM.into(), status: RowStatus::Running, egress: "vpc".into(), egress_gate: Some("passed".into()), client_token: super::temp_values::random_uuid(), ..VmRow::default() };
    write_row(&w.paths(), &vm).unwrap();
    refused(&ask(CHAT_SID), 8, VM);
}

/// `--chat` asks the chat's VM before it asks for a signature: with no VM there nothing is signed or recorded.
#[test]
fn mint_for_a_chat_needs_one_that_runs() {
    let (w, enclave) = published();
    let mint = |sid: &str| {
        let mut cmd = w.cmd_of(&["relay", "token", "mint", "app-logs", "--agent", "ci-bot", "--ttl", "1h", "--chat", sid], Who::Nobody);
        run(cmd.env("AI_ENV_BRIDGE_LAB_FAKE_API", w.root().join("vms.json")))
    };
    only_for_a_chat_that_runs(&w, &mint, false, "mint without --chat");
    assert!(enclave.asked("sign").is_empty() && listed(&w).is_empty() && w.audit("agent_token").is_empty());
}

/// `ai-env session env` takes the lines on stdin alone, and all of them or none: what is no credential's line is refused by its
/// number before the chat is looked at. No file of this Mac and no line of the command holds a value.
#[test]
fn credentials_for_a_chat_come_on_stdin_and_need_one_that_runs() {
    let w = World::new();
    let [value, other] = super::temp_values::random_words();
    let env = |sid: &str, stdin: std::process::Stdio| {
        let mut cmd = w.cmd_of(&["session", "env", sid], Who::Nobody);
        let out = run(cmd.env("AI_ENV_BRIDGE_LAB_FAKE_API", w.root().join("vms.json")).stdin(stdin));
        assert!(!stderr(&out).contains(&value) && !stderr(&out).contains(&other), "{}", stderr(&out));
        out
    };
    let lines = |text: String| {
        // A file without a name: the text is nowhere once it is read.
        let mut file = tempfile::tempfile().unwrap();
        std::io::Write::write_all(&mut file, text.as_bytes()).unwrap();
        std::io::Seek::rewind(&mut file).unwrap();
        std::process::Stdio::from(file)
    };
    let good = format!("AI_DOCKER_GIT_A=\"example/repo {value}\"\n");
    let (_master, slave) = super::handover::openpty();
    refused(&env(CHAT_SID, slave.into()), 2, &format!("pbpaste | ai-env session env {CHAT_SID}"));
    refused(&env(CHAT_SID, lines(String::new())), 2, "no line on stdin");
    refused(&env(CHAT_SID, lines(format!("{good}\n{other}\n"))), 2, "line 3: no credential");
    refused(&env(CHAT_SID, lines(format!("{good}AI_ENV_JWT_ONE={other}\n"))), 2, "line 2: an agent token goes into a chat's .env as it is minted: ai-env relay token mint");
    only_for_a_chat_that_runs(&w, &|sid| env(sid, lines(good.clone())), true, "put the lines into the .env of its project");
    let mut todo = vec![w.root().to_path_buf()];
    while let Some(dir) = todo.pop() {
        for entry in fs::read_dir(dir).unwrap().flatten() {
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                todo.push(entry.path());
            } else if kind.is_file() {
                assert!(!String::from_utf8_lossy(&fs::read(entry.path()).unwrap_or_default()).contains(&value), "{}", entry.path().display());
            }
        }
    }
}

/// A chat whose project is gone from this Mac is refused before the runtime key is asked for: here there is none.
#[test]
fn a_chat_without_its_project_costs_no_touch() {
    use ai_env_cli::bridge::registry::{write, SessionRow, REGISTRY_SCHEMA_V};
    use ai_env_cli::bridge::vm::registry::{write_row, RowStatus, VmRow};
    let w = World::new();
    w.config(&format!("[workspaces]\nroots = [{:?}]\n\n{}", w.root().display().to_string(), config(&["vault"])));
    let cwd = Some(w.root().join("gone").display().to_string());
    write(&w.paths(), &SessionRow { v: REGISTRY_SCHEMA_V, session_id: CHAT_SID.into(), status: "active".into(), mode: "remote".into(), pid: 1, cwd, microvm_id: Some(VM.into()), ..SessionRow::default() }).unwrap();
    write_row(&w.paths(), &VmRow { id: VM.into(), status: RowStatus::Running, egress: "vpc".into(), egress_gate: Some("passed".into()), client_token: super::temp_values::random_uuid(), ..VmRow::default() }).unwrap();
    let [value] = super::temp_values::random_words();
    let mut lines = tempfile::tempfile().unwrap();
    std::io::Write::write_all(&mut lines, format!("AI_DOCKER_SECRET_A={value}\n").as_bytes()).unwrap();
    std::io::Seek::rewind(&mut lines).unwrap();
    let mut cmd = w.cmd_of(&["session", "env", CHAT_SID], Who::Nobody);
    cmd.env("AI_ENV_BRIDGE_LAB_FAKE_API", w.root().join("vms.json")).env("AI_ENV_BRIDGE_LAB_FAKE_API_UNSEAL", "1");
    refused(&run(cmd.stdin(std::process::Stdio::from(lines))), 1, "gone: No such file");
}

/// `revoke` as ops, by id, by agent and by key: what the relay refuses then, what `list` says, and the list's upkeep.
#[test]
fn revoke_stops_tokens_by_id_by_agent_and_by_key() {
    let (w, enclave) = published();
    let a = mint(&w, &["app-logs", "shop-read"], "ci-bot");
    let b = mint(&w, &["app-logs"], "helper");
    let jti = |l: &agent_env::AgentLine| l.claims.jti.clone();
    for args in [&["token", "revoke"][..], &["token", "revoke", &jti(&a[0]), "--agent", "ci-bot"], &["token", "revoke", "not-a-jti"], &["token", "revoke", "--kid", "short"], &["token", "revoke", "--agent", "A B"]] {
        assert_eq!(code(&w.run(args, Who::Ops)), 2, "{args:?}");
    }
    assert!(w.aws_calls().is_empty());
    let out = ok(&w.run(&["token", "revoke", &jti(&a[0])], Who::Ops));
    assert_eq!(out, format!("revoked {} ({AGENT_REVOKED} v2)\nthe relay refuses it within about 70 s\n", jti(&a[0])));
    assert_eq!(judged(&w, &a[0].token).unwrap_err(), AgentFault::Revoked);
    assert!(judged(&w, &a[1].token).is_ok() && judged(&w, &b[0].token).is_ok());
    assert_eq!(listed(&w).into_iter().filter(|(_, s)| s == "revoked").collect::<Vec<_>>(), [(jti(&a[0]), "revoked".to_string())]);
    assert!(ok(&w.run(&["token", "revoke", &jti(&a[0])], Who::Ops)).contains("revoked already") && puts(&w).is_empty());

    // By agent: every token of it that has not ended, and none of another's.
    ok(&w.run(&["token", "revoke", "--agent", "ci-bot"], Who::Ops));
    assert_eq!(judged(&w, &a[1].token).unwrap_err(), AgentFault::Revoked);
    assert!(judged(&w, &b[0].token).is_ok());
    refused(&w.run(&["token", "revoke", "--agent", "nobody"], Who::Ops), 1, "this Mac minted no token of nobody that has not ended");

    // A token this Mac does not know is taken; an ended one's entry goes with the next write.
    let now = ai_env_cli::wire::time::unix_now();
    let entry_of = |n: u32, exp: u64| RevokedEntry { jti: Some(format!("0199a1b2-0000-7000-8000-{n:012x}")), exp: Some(exp), kid: None };
    w.set_param(AGENT_REVOKED, &render_revoked(&[entry_of(1, now - 3_600)]).unwrap(), 9);
    let o = w.run(&["token", "revoke", &entry_of(2, 0).jti.unwrap()], Who::Ops);
    ok(&o);
    assert!(stderr(&o).contains("this Mac did not mint"), "{}", stderr(&o));
    let held = parse_revoked(&w.param(AGENT_REVOKED).unwrap().0).unwrap();
    assert!(held.len() == 1 && held[0].jti == entry_of(2, 0).jti && held[0].exp.is_some_and(|e| e >= now + 7 * 86_400), "{held:?}");
    // A full list names the key as the way out.
    let full: Vec<RevokedEntry> = (1..=48).map(|n| entry_of(n, now + 9_000)).collect();
    w.set_param(AGENT_REVOKED, &render_revoked(&full).unwrap(), 20);
    refused(&w.run(&["token", "revoke", &jti(&b[0])], Who::Ops), 1, "over its limit of 48; nothing was written: revoke the key instead (--kid=KID");
    w.set_param(AGENT_REVOKED, "[]", 21);

    // By key: every token of it, and it signs no more.
    let kid = enclave.kids()[0].clone();
    let out = ok(&w.run(&["token", "revoke", &format!("--kid={kid}")], Who::Ops));
    assert!(out.contains(&format!("revoked every token of the key {kid} ({AGENT_REVOKED} v22)")) && out.contains("relay token-key promote") && out.contains("show --ring"), "{out}");
    assert_eq!(judged(&w, &b[0].token).unwrap_err(), AgentFault::Revoked);
    assert!(listed(&w).iter().all(|(_, s)| s == "revoked"));
    refused(&w.run(&["token", "mint", "app-logs", "--agent", "x", "--ttl", "1h"], Who::Nobody), 1, "is revoked: ai-env as deployer -- ai-env relay token-key promote");
    let ring = w.run(&["token-key", "show", "--ring"], Who::Nobody);
    assert_eq!(parse_agent_ring(&ok(&ring)).unwrap().iter().map(|e| e.kid.clone()).collect::<Vec<_>>(), [enclave.kids()[1].clone()], "a worker is told of the good key alone");

    let rows: Vec<(String, String, String)> = w.audit("agent_revoke").iter().map(|r| (detail(r, "kind"), detail(r, "outcome"), detail(r, "agent"))).collect();
    let row = |kind: &str, outcome: &str, agent: &str| (kind.to_string(), outcome.to_string(), agent.to_string());
    assert_eq!(rows, [row("jti", "revoked", ""), row("jti", "unchanged", ""), row("jti", "revoked", "ci-bot"), row("jti", "revoked", ""), row("kid", "revoked", "")]);
}

/// A write whose answer is lost may have landed: `unknown` in the audit, and the record does not call the token revoked.
#[test]
fn a_revoke_that_cannot_say_is_audited_as_unknown() {
    let (w, _enclave) = published();
    let a = mint(&w, &["app-logs"], "ci-bot");
    w.answer("ssm.put-parameter.json", "{\"Version\": 9, \"Tier\": \"Standard\"}\n");
    refused(&w.run(&["token", "revoke", &a[0].claims.jti], Who::Ops), 7, &format!("{AGENT_REVOKED} moved from v1 to v9"));
    w.unanswer("ssm.put-parameter.json");
    assert_eq!(detail(&w.audit("agent_revoke")[0], "outcome"), "unknown");
    assert_eq!(listed(&w)[0].1, "live");
}

/// `promote`: the standby signs from then on, the relay refuses the old key's tokens, and a write that failed leaves no key to
/// mint with until `publish`.
#[test]
fn promote_makes_the_standby_the_key_in_use() {
    let (w, enclave) = published();
    let old = mint(&w, &["app-logs"], "ci-bot");
    let kids = enclave.kids();
    let ring = parse_agent_ring(&ok(&w.run(&["token-key", "show", "--ring"], Who::Nobody))).unwrap();
    assert_eq!(ring.iter().map(|e| e.kid.clone()).collect::<Vec<_>>(), kids, "the workers hold both before the rotation");
    refused(&w.run(&["token-key", "promote"], Who::Ops), 9, "ai-env as deployer -- ai-env relay token-key promote");

    w.answer("ssm.put-parameter.json", "not json");
    let o = w.run(&["token-key", "promote"], Who::Deployer);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("the relay may not have it: {PUBLISH}")), "{}", stderr(&o));
    w.unanswer("ssm.put-parameter.json");
    refused(&w.run(&["token", "mint", "app-logs", "--agent", "x", "--ttl", "1h"], Who::Nobody), 1, &format!("the relay does not have the active key {}", kids[1]));
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    assert_eq!(entry(&w).0.kid, kids[1]);
    assert_eq!(judged(&w, &old[0].token).unwrap_err(), AgentFault::UnknownKid);
    assert_eq!(listed(&w)[0].1, "revoked", "the relay has another key");
    let new = mint(&w, &["app-logs"], "ci-bot");
    assert!(judged(&w, &new[0].token).is_ok());
    assert!(!w.root().join("keys").join("agent-keys").join(&kids[0]).exists(), "the old key is gone once its successor is published");
    refused(&w.run(&["token-key", "promote"], Who::Deployer), 4, "this Mac has no standby key: ai-env relay token-key init");
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    let out = ok(&w.run(&["token-key", "promote"], Who::Deployer));
    assert!(out.contains(&format!("the relay refuses every token of the old key {}", kids[1])) && entry(&w).0.kid == enclave.kids()[2], "{out}");
}

/// `relay grant` and `relay access` say what a grant is good for, and no ordinary approval opens a restricted source.
#[test]
fn a_grant_and_an_approval_open_nothing_by_themselves() {
    use ai_env_cli::bridge::registry::{write, SessionRow, REGISTRY_SCHEMA_V};
    let (w, _enclave) = published();
    write(&w.paths(), &SessionRow { v: REGISTRY_SCHEMA_V, session_id: CHAT_SID.into(), status: "active".into(), mode: "remote".into(), pid: 1, access_id: Some(super::temp_values::random_uuid()), relay: Some("minted".into()), ..SessionRow::default() }).unwrap();
    let o = w.run(&["access", CHAT_SID, "--allow", "logs"], Who::Ops);
    ok(&o);
    assert!(stderr(&o).contains("this grant is not in [relay].restricted, so its sources need no approval: an agent token alone opens them (ai-env relay token mint)"), "{}", stderr(&o));
    let o = w.run(&["grant", "logs", "app-logs/*", "*/list"], Who::Deployer);
    assert!(ok(&o).contains("it opens no source by itself: an agent token does"), "{}", stdout(&o));
    assert!(stderr(&o).contains("grant logs (rule */list) reaches sources of the [relay].restricted grant vault (rule vault/list)"), "{}", stderr(&o));
    let held = w.param(ACCESS);
    refused(&w.run(&["access", CHAT_SID, "--allow", "logs"], Who::Ops), 9, "reaches sources of the [relay].restricted grant vault (rule vault/list), so this approval would open them");
    assert_eq!(w.param(ACCESS), held, "nothing written");
    let o = w.run(&["grant", "vault", "vault/get"], Who::Deployer);
    ok(&o);
    assert!(stderr(&o).contains(&format!("vault is in [relay].restricted, and the relay asks for an approval for the rules it had when the key was last published: {PUBLISH}")), "{}", stderr(&o));
}

/// `relay status`: what stops every agent token, or lets a source open without its approval, is `[NO ]`; what a new publish
/// would only bring up to date is `[warn]`.
#[test]
fn status_judges_the_key_the_revoked_list_and_the_relay_that_holds_them() {
    let s = StatusWorld::new();
    let w = &s.w;
    let enclave = Enclave::of(w);
    // The two lists' versions, as the relay names them.
    let [first, second] = ["0123456789abcdef", "1123456789abcdef"];
    let line = |key: &str, revoked: &str| {
        let mut line = status_of(Some(false), true);
        for (k, v) in [("agent_keys_version", json!(key)), ("agent_keys_age_s", json!(12)), ("revoked_version", json!(revoked)), ("revoked_age_s", json!(13))] {
            line[k] = v;
        }
        line
    };
    // Exit 0 and no `[NO ]`, or exit 1 and just this one, which starts with `no`.
    let judged = |want: Option<&str>| {
        let (code, out) = s.status();
        let found: Vec<&str> = out.lines().filter_map(|l| l.strip_prefix("[NO ] ")).collect();
        match want {
            None => assert!(code == 0 && found.is_empty(), "{out}"),
            Some(no) => assert!(code == 1 && found.len() == 1 && found[0].starts_with(no), "{no}\n{out}"),
        }
        out
    };
    // Another Mac's key, and none of this Mac's: fine, and its rules are not this bridge.toml's.
    let out = judged(None);
    assert!(out.contains("[warn] relay: a build that knows no agent tokens") && out.contains(&format!("[ok ] {AGENT_KEY} v1: the key ")) && out.contains(&format!("[ok ] {AGENT_REVOKED} v1: 0 agent token(s), 0 key(s)")), "{out}");
    assert!(out.contains(&format!("[warn] {AGENT_KEY} does not hold the rules of the [agent_scope] tables as they are now, none ({PUBLISH})")), "{out}");

    s.logs(line(first, second), &[], &[]);
    w.config(&config(&[]));
    w.set_param(GRANTS, &grants(&[("logs", &["app-logs/*"]), ("vault", &["vault/list"])]), 2);
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    let kids = enclave.kids();
    judged(Some(&format!("{AGENT_KEY} v1: the key {} of mac is not this Mac's active key {}", entry(w).0.kid, kids[0])));
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    let out = judged(None);
    assert!(out.contains(&format!("[ok ] relay: agent key {first} (12 s old), revoked tokens {second} (13 s old)")), "{out}");
    assert!(out.contains(&format!("[ok ] {AGENT_KEY} v2: the key {} of mac, until ", kids[0])) && out.contains("[-  ]   its tokens may open: app-logs/tail shop-*/query\n[-  ]   and need the chat's approval too for: none\n"), "{out}");
    assert!(!out.contains(&format!("[warn] {AGENT_KEY}")), "{out}");

    // Loaded by the relay: both, or no token is taken.
    s.logs(line(first, ""), &[], &[]);
    judged(Some(&format!("relay: {AGENT_REVOKED} not loaded: it takes no agent token, so no source opens")));
    s.logs(line(first, second), &[], &[]);

    // The entry against bridge.toml: a wider scope is a warning, an end that is near too.
    w.config(&config(&[]).replace("ops = [\"query\"]", "ops = [\"query\", \"explain\"]"));
    assert!(judged(None).contains("[warn] /ai-env/relay/agent-key does not hold the rules of the [agent_scope] tables as they are now, app-logs/tail shop-*/explain shop-*/query"));
    w.config(&config(&[]));
    let (good, version) = w.param(AGENT_KEY).unwrap();
    let with_end = |days: i64| {
        let at = (ai_env_cli::wire::time::unix_now() as i64 + days * 86_400) as u64;
        let e = AgentKeyEntry { not_after: format!("{}T23:59:59Z", &ai_env_cli::wire::time::rfc3339_utc(at)[..10]), ..entry(w).0 };
        w.set_param(AGENT_KEY, &render_agent_key(&[e]).unwrap(), version);
    };
    with_end(20);
    assert!(judged(None).contains(&format!("[warn] {AGENT_KEY}: the key ends ")));
    with_end(-2);
    judged(Some(&format!("{AGENT_KEY} v{version}: the key {} of mac lapsed at ", kids[0])));
    w.set_param(AGENT_KEY, &good, version);

    // Its revocation, and lists that say nothing.
    let by_kid = render_revoked(&[RevokedEntry { jti: None, exp: None, kid: Some(kids[0].clone()) }]).unwrap();
    w.set_param(AGENT_REVOKED, &by_kid, 3);
    judged(Some(&format!("{AGENT_KEY} v{version}: the key {} of mac is revoked", kids[0])));
    refused(&w.run(&["token", "mint", "app-logs", "--agent", "x", "--ttl", "1h"], Who::Nobody), 1, "is revoked");
    w.set_param(AGENT_REVOKED, "[{}]", 4);
    judged(Some(&format!("{AGENT_REVOKED} v4 does not parse (")));
    w.set_param(AGENT_REVOKED, "[]", 5);
    w.set_param(AGENT_KEY, "[]", version);
    judged(Some(&format!("{AGENT_KEY} v{version} holds no key: no agent token opens anything ({PUBLISH})")));
    w.set_param(AGENT_KEY, &good, version);
    judged(None);
}

/// A restricted source that the relay does not know as one is `[NO ]` in `relay status`: the ids changed, a grant's rules did,
/// a grant is gone, or an open grant reaches it.
#[test]
fn status_finds_a_restricted_source_that_the_published_key_leaves_open() {
    let s = StatusWorld::new();
    let w = &s.w;
    let _enclave = Enclave::of(w);
    w.config(&config(&[]));
    let good: &[(&str, &[&str])] = &[("logs", &["app-logs/*"]), ("vault", &["vault/list"])];
    w.set_param(GRANTS, &grants(good), 2);
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    // Every `[relay].restricted` asks for the sole signer too, whose rows are not this test's.
    let rows = || s.status().1.lines().filter_map(|l| l.strip_prefix("[NO ] ")).filter(|l| !l.contains("sole key") && !l.contains("token signer")).map(str::to_string).collect::<Vec<_>>();
    w.config(&config(&["vault"]));
    assert_eq!(rows(), [format!("{AGENT_KEY} asks for an approval for none, but the [relay].restricted grants name vault/list now ({PUBLISH})")]);
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    assert!(rows().is_empty());
    w.set_param(GRANTS, &grants(&[("logs", &["app-logs/*"]), ("vault", &["vault/get", "vault/list"])]), 3);
    assert_eq!(rows(), [format!("{AGENT_KEY} asks for an approval for vault/list, but the [relay].restricted grants name vault/get vault/list now ({PUBLISH})")]);
    w.set_param(GRANTS, &grants(&[("logs", &["app-logs/*"])]), 4);
    assert!(rows().len() == 1 && rows()[0].starts_with("[relay].restricted names vault, which /ai-env/relay/grants lacks"), "{:?}", rows());
    w.set_param(GRANTS, &grants(&[("logs", &["*/list"]), ("vault", &["vault/list"])]), 5);
    assert!(rows().len() == 1 && rows()[0].starts_with("grant logs (rule */list) reaches the sources of the [relay].restricted grant vault (rule vault/list): an ordinary approval of logs opens them to an agent token"), "{:?}", rows());
}

/// `ai-env doctor` says nothing of agent tokens to who has none, then names what `mint` would refuse for and its cure, with no
/// AWS call and no dialog.
#[test]
fn doctor_names_what_keeps_a_mac_from_minting() {
    let w = World::new();
    let rows = || -> Vec<String> { stdout(&run(&mut w.cmd_of(&["doctor"], Who::Nobody))).lines().filter(|l| l.contains("agent tokens: ")).map(str::to_string).collect() };
    let one = |tag: &str, text: &str| {
        let rows = rows();
        assert!(rows.len() == 1 && rows[0].contains(tag) && rows[0].contains(text), "{tag} {text}\n{rows:?}");
    };
    assert!(rows().is_empty());
    w.config(&config(&[]));
    assert!(rows().iter().any(|r| r.contains("[NO ]") && r.contains("make agent-signer install")), "{:?}", rows());
    let enclave = Enclave::of(&w);
    one("[NO ]", "this Mac has no signing key  <- ai-env relay token-key init");
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    let kids = enclave.kids();
    one("[NO ]", &format!("the active key {} was never published  <- {PUBLISH}", kids[0]));
    ok(&w.run(&["token-key", "publish"], Who::Deployer));
    one("[ok ]", &format!("agent tokens: key {} published until ", kids[0]));
    w.config(&config(&["vault"]));
    one("[NO ]", &format!("[relay].restricted changed since the key was published, so the relay asks for other approvals  <- {PUBLISH}"));
    w.config(&config(&[]).replace("ops = [\"tail\"]", "ops = [\"tail\", \"units\"]"));
    one("[!! ]", "the [agent_scope] tables have other rules than the published key");
    w.config(&config(&[]));
    enclave.lose(&kids[1]);
    one("[NO ]", &format!("the standby key {} is of no use here (the fake says key_invalid)  <- ai-env relay token-key init", kids[1]));
    ok(&w.run(&["token-key", "init"], Who::Nobody));
    ok(&w.run(&["token-key", "promote"], Who::Deployer));
    one("[!! ]", "no standby key, so a rotation needs a new file on every worker first  <- ai-env relay token-key init");
    assert!(enclave.asked("sign").is_empty());
}

impl World {
    /// The two lists of agent tokens in force: a key nobody of this Mac signs with, and no token revoked.
    pub(crate) fn agent_lists(&self) {
        self.agent_lists_with(&[]);
    }

    /// The same, the key's entry asking for an approval for `restricted`.
    pub(crate) fn agent_lists_with(&self, restricted: &[&str]) {
        let key = MlDsa65Key::generate().unwrap();
        let entry = AgentKeyEntry { allow: Some(vec!["app-logs/tail".into()]), restricted: Some(restricted.iter().map(|r| (*r).to_string()).collect()), ..key_entry("mac", key.public_key(), "2099-12-31T23:59:59Z", ACTIVE) };
        self.set_param(AGENT_KEY, &render_agent_key(&[entry]).unwrap(), 1);
        self.set_param(AGENT_REVOKED, "[]", 1);
    }
}
