//! `/docker`: the ai-docker servers, read through the relay (`POST /v1/call`). The page only shows: each of the four ops
//! that it asks for reads, and the relay and the server refuse any other one to this token.
//!
//! - Which servers there are, and the right to read them, is one thing: the agent tokens of the name
//!   [`CALL_NAME`](ai_env_messenger::limits::CALL_NAME) in `panel/panel.env` beside the keys, where `ai-env relay token mint
//!   SCOPE… --agent panel --out-dir DIR` writes them. A server is a source `SERVER-docker-admin`, and has a token of its own
//!   that names this source in full and no other. The server sees the token when it answers, and could ask any other one that
//!   the token named; the relay takes no such token here.
//! - All servers are asked at the same time, [`AT_ONCE`] of them, each for at most [`LIMIT`]. Of one server there is one
//!   request at a time, and what it said counts for [`REUSE`]: a second window or a quick reload asks nothing.
//! - A server that does not answer keeps what it said last, with the time of that, and says why there is nothing newer.
use super::model::PageErr;
use crate::bridge::messenger::client::{Client, Failure, Relay, TokenSource};
use crate::bridge::messenger::paths::Folder;
use crate::bridge::registry::read_regular_file;
use crate::store::Keystore;
use crate::wire::redact::Secret;
use ai_env_messenger::limits::CALL_NAME;
use ai_env_messenger::wire::SourceCall;
use ai_env_worker::agent_env::{self, AgentLine, Pick};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// What a server said counts so long.
const REUSE: Duration = Duration::from_secs(10);
/// Servers asked at once: the relay has room for four calls of the panel.
const AT_ONCE: usize = 3;
/// For all that one server is asked, the start of the tunnel to the relay included.
const LIMIT: Duration = Duration::from_secs(25);
/// The end of the name of a server's source.
const SOURCE_END: &str = "-docker-admin";
/// The first op that is asked for; a token that names it names the server.
const OVERVIEW: &str = "admin_overview";

/// `/docker`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Docker {
    /// By name, `docker-2` before `docker-10`.
    pub servers: Vec<Server>,
    /// Why no server is shown, or not all of them, and what to do.
    pub problem: Option<String>,
    /// When the first of the tokens ends, unix seconds.
    pub until: Option<u64>,
    /// The page's clock.
    pub now: u64,
}

/// One server.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Server {
    pub name: String,
    /// What it said last.
    pub seen: Option<Seen>,
    /// When that was, unix seconds.
    pub seen_at: Option<u64>,
    /// Why there is nothing newer.
    pub trouble: Option<String>,
}

/// The answers of a server.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Seen {
    pub overview: Overview,
    pub jobs: Vec<Job>,
    pub containers: Vec<Container>,
    pub storage: Storage,
}

/// `admin_overview`. Here as below, a field that a server does not send is empty, and one that is not known is left out:
/// servers and panel are not updated at the same moment.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Overview {
    pub ai_docker_version: String,
    pub git_sha: String,
    pub docker_engine_version: String,
    pub ram_used_bytes: u64,
    pub ram_total_bytes: u64,
    pub nvme_used_bytes: u64,
    pub nvme_free_bytes: u64,
    pub nvme_total_bytes: u64,
    pub nvme_watermark: String,
    pub containers_running: u32,
    pub load_advisory: Load,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Load {
    pub scheduler_mode: String,
    pub cpu_usage_pct: f64,
    pub load_avg_1m: f64,
    pub vcpu_total: u32,
    pub ram_schedulable_mb: u64,
    pub ram_reserved_mb: u64,
    pub heavy_lane: Lane,
    pub light_lane: Lane,
    pub active_image_builds: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Lane {
    pub used_slots: u32,
    pub effective_max_slots: u32,
    pub total_slots: u32,
    pub queued_jobs: u32,
}

/// One of `admin_jobs_list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Job {
    pub job_id: String,
    /// The agent's chat, as a part of a hash.
    pub session_hash: String,
    pub profile: String,
    pub lane: String,
    pub state: String,
    pub duration_ms: u64,
    pub peak_memory_bytes: u64,
    /// Of a job that waits: when it came.
    pub started_unix_s: u64,
}

impl Job {
    pub fn runs(&self) -> bool {
        self.state == "running"
    }

    pub fn waits(&self) -> bool {
        self.state == "queued"
    }

    /// Unix seconds, of one that neither runs nor waits.
    pub fn ended(&self) -> u64 {
        self.started_unix_s.saturating_add(self.duration_ms / 1_000)
    }
}

/// One of `admin_containers_list`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Container {
    pub name: String,
    pub image: String,
    pub state: String,
    pub job_id: Option<String>,
    pub cpu_pct: f64,
    pub memory_usage_bytes: u64,
    pub memory_limit_bytes: u64,
    pub elapsed_s: u64,
}

/// `admin_storage_stats`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Storage {
    pub images_bytes: u64,
    pub containers_rw_bytes: u64,
    pub volumes_bytes: u64,
    pub buildkit_cache_bytes: u64,
    pub mirrors_bytes: u64,
    pub shared_caches_bytes: u64,
    pub snapshots_bytes: u64,
    pub nvme_free_bytes: u64,
    pub nvme_total_bytes: u64,
}

#[derive(Deserialize)]
struct Jobs {
    jobs: Vec<Job>,
}

#[derive(Deserialize)]
struct Containers {
    containers: Vec<Container>,
}

/// The token of one request.
struct Held(Secret<String>);

impl TokenSource for Held {
    fn token(&self) -> Result<Secret<String>, Failure> {
        Ok(Secret::new(self.0.expose().clone()))
    }
}

/// What is known of one server.
#[derive(Default)]
struct Kept {
    seen: Option<Seen>,
    seen_at: Option<u64>,
    trouble: Option<String>,
    /// When it was asked last.
    asked: Option<Instant>,
}

/// What the page's model keeps from one request to the next.
pub(crate) struct Watch {
    folder: Folder,
    tokens: PathBuf,
    /// The client, and the relay that it is for: its connections stay for the next page.
    client: Mutex<Option<(Relay, Client)>>,
    servers: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<Kept>>>>,
    turns: tokio::sync::Semaphore,
    /// [`REUSE`].
    reuse: Duration,
}

impl Watch {
    pub(crate) fn new(store: &Keystore) -> Watch {
        Watch::at(Folder::of(store), store.root().join("panel"))
    }

    fn at(folder: Folder, tokens: PathBuf) -> Watch {
        Watch { folder, tokens, client: Mutex::default(), servers: Mutex::default(), turns: tokio::sync::Semaphore::new(AT_ONCE), reuse: REUSE }
    }

    /// The page's model at `now` (unix seconds), of all servers or of `only` one.
    pub(crate) async fn page(self: &Arc<Self>, only: Option<String>, now: u64) -> Result<Docker, PageErr> {
        let here = Arc::clone(self);
        let (found, client) = tokio::task::spawn_blocking(move || {
            let mut found = find(&here.tokens, now);
            found.servers.retain(|(name, _)| only.as_ref().is_none_or(|only| only == name));
            let client = if found.servers.is_empty() { None } else { Some(here.client()) };
            (found, client)
        })
        .await
        .map_err(PageErr::failed)?;
        let asked = found.servers.into_iter().map(|(name, token)| {
            let (here, client) = (Arc::clone(self), client.clone());
            tokio::spawn(async move { here.server(client, name, token).await })
        });
        let mut servers = Vec::new();
        for one in asked.collect::<Vec<_>>() {
            servers.push(one.await.map_err(PageErr::failed)?);
        }
        Ok(Docker { servers, problem: found.problem, until: found.until, now })
    }

    fn client(&self) -> Result<Client, Failure> {
        let relay = self.folder.known_relay()?;
        let mut held = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, client)) = held.as_ref().filter(|(of, _)| *of == relay) {
            return Ok(client.clone());
        }
        let none = Arc::new(Held(Secret::new(String::new())));
        let client = Client::new(relay.clone(), none)?;
        *held = Some((relay, client.clone()));
        Ok(client)
    }

    /// One server: what it says now, or said a moment ago.
    async fn server(&self, client: Option<Result<Client, Failure>>, name: String, token: Result<Secret<String>, String>) -> Server {
        let kept = Arc::clone(self.servers.lock().unwrap_or_else(PoisonError::into_inner).entry(name.clone()).or_default());
        let mut kept = kept.lock().await;
        if kept.asked.is_none_or(|at| at.elapsed() >= self.reuse) {
            let client = client.unwrap_or_else(|| Err(Failure::here("the relay is not known")));
            let said = match (client, token) {
                (_, Err(why)) => Err(why),
                (Err(why), _) => Err(why.text),
                (Ok(client), Ok(token)) => {
                    let _turn = self.turns.acquire().await;
                    let asked = tokio::time::timeout(LIMIT, ask(&client.holder(Arc::new(Held(token))), &name)).await;
                    asked.map_or_else(|_| Err("no answer in time".to_string()), |said| said.map_err(|why| why.text))
                }
            };
            match said {
                Ok(seen) => (kept.seen, kept.seen_at, kept.trouble) = (Some(seen), Some(crate::wire::time::unix_now()), None),
                Err(why) => kept.trouble = Some(why),
            }
            kept.asked = Some(Instant::now());
        }
        Server { name, seen: kept.seen.clone(), seen_at: kept.seen_at, trouble: kept.trouble.clone() }
    }
}

/// The four answers of a server, one after the other.
async fn ask(client: &Client, name: &str) -> Result<Seen, Failure> {
    async fn one<T: DeserializeOwned>(client: &Client, name: &str, op: &str, params: serde_json::Value) -> Result<T, Failure> {
        let params = params.as_object().cloned().unwrap_or_default();
        client.call(&SourceCall { source: format!("{name}{SOURCE_END}"), op: op.to_string(), params }).await
    }
    let none = || serde_json::json!({});
    Ok(Seen {
        overview: one(client, name, OVERVIEW, none()).await?,
        jobs: one::<Jobs>(client, name, "admin_jobs_list", serde_json::json!({"include_terminal": true})).await?.jobs,
        containers: one::<Containers>(client, name, "admin_containers_list", none()).await?.containers,
        storage: one(client, name, "admin_storage_stats", none()).await?,
    })
}

/// What the tokens say.
#[derive(Default)]
struct Found {
    /// Each server with the token to ask it with, or why there is none.
    servers: Vec<(String, Result<Secret<String>, String>)>,
    problem: Option<String>,
    until: Option<u64>,
}

/// The servers that the tokens in `dir` name.
fn find(dir: &Path, now: u64) -> Found {
    let file = dir.join(format!("{CALL_NAME}.env"));
    let renew = format!("ai-env relay token mint SCOPE... --agent {CALL_NAME} --ttl 7d --out-dir {}", dir.display());
    let problem = |why: &str| Found { problem: Some(format!("{}: {why}. The owner makes the tokens of this page, one for each server, with: {renew}", file.display())), ..Found::default() };
    let text = match read_regular_file(&file) {
        Ok(Some(text)) => Secret::new(text),
        Ok(None) => return problem("there is no such file"),
        Err(e) => return problem(&e.to_string()),
    };
    let mut lines = agent_env::read(text.expose());
    if lines.is_empty() {
        return problem("there is no agent token in it");
    }
    lines.retain(|l| l.claims.sub == CALL_NAME);
    if lines.is_empty() {
        return problem(&format!("its tokens are another agent's, and the relay takes only those of `{CALL_NAME}` here"));
    }
    let all = lines.len();
    lines.retain(|l| l.claims.scope.one_source().is_some());
    let wide = all - lines.len();
    let mut names: Vec<&str> = lines.iter().filter_map(|l| l.claims.scope.one_source()?.strip_suffix(SOURCE_END)).collect();
    names.sort_unstable_by_key(|name| (name.len(), *name));
    names.dedup();
    if names.is_empty() {
        return problem(&format!("none of its tokens is for one server. Each server has a scope of its own, which names the source SERVER{SOURCE_END} in full and no other"));
    }
    let token = |name: &str| match agent_env::pick(&lines, &format!("{name}{SOURCE_END}"), OVERVIEW, now) {
        Pick::Token(AgentLine { token, .. }) => Ok(Secret::new(token.clone())),
        Pick::Expired(_) => Err(format!("the token of this server has ended. The owner makes a new one with: {renew}")),
        Pick::None => Err(format!("the token of this server does not name {OVERVIEW}")),
    };
    let servers = names.iter().map(|name| ((*name).to_string(), token(name))).collect();
    let problem = (wide > 0).then(|| format!("{}: {wide} of its tokens not used: a token of this page names one source in full (SERVER{SOURCE_END}), and no other.", file.display()));
    Found { servers, problem, until: lines.iter().map(|l| l.claims.exp).min() }
}

#[cfg(test)]
mod tests {
    use super::super::html;
    use super::*;
    use crate::bridge::messenger::stand_in::server::{json, refusal, relays_own, Answer, Asked, Server as StandIn};
    use crate::temp_values::random_alnum;
    use crate::wire::time::unix_now;
    use ai_env_messenger::wire::Code;
    use ai_env_source::scope::{Scope, UrlEntry};
    use ai_env_worker::agent_jwt::{assemble, signing_input, AgentClaims};
    use ai_env_worker::certs::pem;
    use ai_env_worker::tls::relay_provider;
    use serde_json::{json, Value};

    const NOW: u64 = 1_800_000_000;

    /// A token of the right form; its signature is nobody's.
    fn token(sub: &str, sources: &[&str], exp: u64) -> String {
        let url = sources.iter().map(|s| UrlEntry { source: (*s).into(), ops: vec!["admin_*".into()], paths: None }).collect();
        let claims = AgentClaims { iss: "mac".into(), sub: sub.into(), aud: "ai-env-relay".into(), iat: exp - 3_600, exp, ttl: 3_600, jti: uuid::Uuid::now_v7().to_string(), scope: Scope { url, ..Scope::default() } };
        assemble(&signing_input(&random_alnum(43), &claims).unwrap(), &[0; 3_309])
    }

    fn write(dir: &Path, tokens: &[String]) {
        std::fs::create_dir_all(dir).unwrap();
        let text: String = tokens.iter().enumerate().map(|(n, t)| agent_env::line(&format!("DOCKER_{n}"), t) + "\n").collect();
        std::fs::write(dir.join("panel.env"), text).unwrap();
    }

    /// The tokens name the servers. Whatever is wrong with them, the page says it, and how to make good ones.
    #[test]
    fn the_tokens_name_the_servers() {
        let t = tempfile::tempdir().unwrap();
        let dir = t.path().join("panel");
        let says = |found: Found| (found.servers.len(), found.problem.unwrap_or_default());
        assert!(says(find(&dir, NOW)).1.contains("panel.env: there is no such file. The owner makes the tokens of this page, one for each server, with: ai-env relay token mint SCOPE... --agent panel --ttl 7d --out-dir /"));
        let good = NOW + 60;
        for (tokens, why) in [
            (vec!["none".to_string()], "there is no agent token in it"),
            (vec![token("research", &["docker-1-docker-admin"], good)], "another agent's, and the relay takes only those of `panel` here"),
            (vec![token("panel", &["docker-1-docker"], good)], "none of its tokens is for one server"),
            (vec![token("panel", &["*-docker-admin"], good)], "none of its tokens is for one server"),
            (vec![token("panel", &["docker-1-docker-admin", "docker-2-docker-admin"], good)], "none of its tokens is for one server"),
        ] {
            write(&dir, &tokens);
            let (servers, problem) = says(find(&dir, NOW));
            assert!(servers == 0 && problem.contains(why), "{why}: {problem}");
        }
        // Each server is asked with its own token. One that has ended, and one for several servers, asks nobody.
        let of = |server: &str, exp| token("panel", &[&format!("{server}-docker-admin")], exp);
        let (ten, two, ended) = (of("docker-10", good + 60), of("docker-2", good), of("docker-1", NOW));
        let wide = token("panel", &["docker-1-docker-admin", "docker-3-docker-admin"], good);
        write(&dir, &[ten.clone(), ended.clone(), wide, two.clone()]);
        let found = find(&dir, NOW);
        assert_eq!(found.servers.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>(), ["docker-1", "docker-2", "docker-10"]);
        assert!(found.servers[0].1.as_ref().unwrap_err().starts_with("the token of this server has ended"));
        assert_eq!(found.servers[1..].iter().map(|(_, token)| token.as_ref().unwrap().expose()).collect::<Vec<_>>(), [&two, &ten]);
        assert_eq!((found.until, found.problem.is_some_and(|p| p.contains("panel.env: 1 of its tokens not used: a token of this page names one source"))), (Some(NOW), true));
        write(&dir, &[ten, ended, two]);
        assert_eq!(find(&dir, NOW).problem, None);
    }

    /// The answers of a server, with a field that the panel does not know, and names that want to be more than text.
    fn says(op: &str) -> Value {
        match op {
            "admin_overview" => json!({"worker_id": "x", "ai_docker_version": "0.1.0", "git_sha": "0123456789abcdef", "docker_engine_version": "29.0", "ram_used_bytes": 4_u64 << 30, "ram_total_bytes": 8_u64 << 30,
                "nvme_used_bytes": 30_u64 << 30, "nvme_free_bytes": 45_u64 << 30, "nvme_total_bytes": 75_u64 << 30, "nvme_watermark": "normal", "containers_running": 1, "new_field": [1],
                "load_advisory": {"scheduler_mode": "accepting", "cpu_usage_pct": 62.5, "load_avg_1m": 2.5, "vcpu_total": 4, "ram_schedulable_mb": 6_144, "ram_reserved_mb": 5_632, "active_image_builds": 1,
                    "heavy_lane": {"used_slots": 1, "effective_max_slots": 2, "total_slots": 2, "queued_jobs": 3, "estimated_wait_ms": 1}, "light_lane": {"used_slots": 6, "effective_max_slots": 6, "total_slots": 6, "queued_jobs": 0}}}),
            "admin_jobs_list" => json!({"jobs": [
                {"job_id": "job-old", "session_hash": "aaa", "profile": "runner-build", "lane": "heavy", "state": "oom_killed", "duration_ms": 61_000, "peak_memory_bytes": 3_u64 << 30, "started_unix_s": 1_000},
                {"job_id": "job-waits", "session_hash": "bbb", "profile": "runner-build", "lane": "heavy", "state": "queued", "duration_ms": 0, "peak_memory_bytes": 0, "started_unix_s": 1_100},
                {"job_id": "job-last", "session_hash": "aaa", "profile": "runner-small", "lane": "light", "state": "succeeded", "duration_ms": 1_000, "peak_memory_bytes": 5 << 20, "started_unix_s": 1_200},
                {"job_id": "job-runs", "session_hash": "ccc", "profile": "runner-build", "lane": "heavy", "state": "running", "duration_ms": 5_000, "peak_memory_bytes": 1 << 20, "started_unix_s": 1_300}]}),
            "admin_containers_list" => json!({"containers": [{"container_id": "1", "name": "<script>alert(1)</script>", "image": "a\u{202e}b\"><img src=x>", "state": "running", "job_id": "job-runs", "cpu_pct": 140.0, "memory_usage_bytes": 1 << 20, "memory_limit_bytes": 1 << 30, "elapsed_s": 90}]}),
            "admin_storage_stats" => json!({"images_bytes": 10_u64 << 30, "volumes_bytes": 5_u64 << 30, "nvme_free_bytes": 45_u64 << 30, "nvme_total_bytes": 75_u64 << 30}),
            other => panic!("the page asks for {other}"),
        }
    }

    /// A relay with `answer` for each op of each source, `relay.json` for it and the panel's token for each of `servers`.
    async fn world(servers: &[&str], answer: impl Fn(&str, &str) -> Answer + Send + Sync + 'static) -> (tempfile::TempDir, StandIn, Arc<Watch>, Vec<String>) {
        let relay = StandIn::start(relays_own(), relay_provider(), move |_, asked: &Asked| {
            assert_eq!(asked.line, "POST /v1/call");
            let asked = asked.json();
            answer(asked["source"].as_str().unwrap(), asked["op"].as_str().unwrap())
        })
        .await;
        let t = tempfile::tempdir().unwrap();
        let (folder, tokens) = (Folder::at(t.path()), t.path().join("panel"));
        let known = Relay { address: relay.address.ip(), port: relay.address.port(), relay_id: "ai-env-relay".to_string(), authority: pem("CERTIFICATE", &relay.authority) };
        std::fs::write(folder.relay(), serde_json::to_string(&known).unwrap()).unwrap();
        let each: Vec<String> = servers.iter().map(|s| token("panel", &[&format!("{s}{SOURCE_END}")], unix_now() + 3_600)).collect();
        write(&tokens, &each);
        (t, relay, Arc::new(Watch::at(folder, tokens)), each)
    }

    /// Each server is asked for its four answers with the token for this server alone, and the pages show them as text. A
    /// reload a moment later asks nothing.
    #[tokio::test]
    async fn the_pages_show_what_the_servers_say() {
        let (_t, relay, watch, tokens) = world(&["docker-1", "docker-2"], |_, op| json(200, &says(op))).await;
        let d = watch.page(None, unix_now()).await.unwrap();
        assert_eq!((d.servers.len(), d.problem.as_deref(), d.servers[0].trouble.as_deref()), (2, None, None));
        let asked = relay.asked();
        assert_eq!(asked.len(), 8);
        let mut first: Vec<Value> = asked.iter().map(Asked::json).filter(|a| a["source"] == "docker-1-docker-admin").collect();
        assert_eq!(first.remove(1), json!({"source": "docker-1-docker-admin", "op": "admin_jobs_list", "params": {"include_terminal": true}}));
        assert_eq!(first.iter().map(|a| a["op"].as_str().unwrap()).collect::<Vec<_>>(), ["admin_overview", "admin_containers_list", "admin_storage_stats"]);
        assert!(first.iter().all(|a| a["params"] == json!({})), "{first:?}");
        for (server, token) in ["docker-1-docker-admin", "docker-2-docker-admin"].iter().zip(&tokens) {
            let of: Vec<&Asked> = asked.iter().filter(|a| a.json()["source"] == *server).collect();
            assert!(of.len() == 4 && of.iter().all(|a| a.header("authorization") == Some(format!("Bearer {token}").as_str())), "{server}");
        }

        let page = html::docker(&d);
        let in_order = |page: &str, parts: &[&str]| {
            let mut rest = page;
            for part in parts {
                rest = &rest[rest.find(part).unwrap_or_else(|| panic!("no {part:?} in its place: {page}"))..];
            }
        };
        in_order(&page, &["href=\"./docker/docker-1\"", "takes jobs", "62 %", "4.0 GiB of 8.0 GiB", "5.5 GiB of 6.0 GiB", "1 of 2", "0 of 6", "<td>3</td>", "45.0 GiB free of 75.0 GiB", "<td>now</td>", "docker/docker-2"]);
        in_order(&page, &["Jobs now", "job-runs", "running", "5s", "1.0 MiB", "job-waits", "waits ", "Ended last", "job-last", "succeeded", "5.0 MiB", "job-old", "oom killed", "1m01s", "3.0 GiB"]);
        let one = watch.page(Some("docker-2".into()), unix_now()).await.unwrap();
        assert_eq!((one.servers.len(), one.servers[0].name.as_str()), (1, "docker-2"));
        let page = html::docker_server(&one, &one.servers[0]);
        in_order(&page, &["0.1.0 (01234567)", "62 % of 4, load 2.5", "&lt;script&gt;alert(1)&lt;/script&gt;", "&quot;&gt;&lt;img src=x&gt;", "140 %", "1.0 MiB of 1.0 GiB", "1m30s", "Disk, 75.0 GiB", "10.0 GiB", "everything else", "15.0 GiB", "free", "45.0 GiB", "job-last", "job-old"]);
        assert!(!page.contains("<script>alert") && !page.contains("<img") && !page.contains('\u{202e}') && !page.contains("style="), "{page}");
        assert!(watch.page(Some("docker-3".into()), unix_now()).await.unwrap().servers.is_empty());
        assert_eq!((relay.asked().len(), relay.connected() <= 2), (8, true), "nothing new was asked");
        assert!(tokens.iter().all(|token| !serde_json::to_string(&d).unwrap().contains(token) && !html::docker(&d).contains(token)));
    }

    /// A server that is away holds up no other one. It keeps what it said, with its time, until it is there again.
    #[tokio::test]
    async fn a_server_that_is_away_keeps_its_last_values() {
        let away = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let is = Arc::clone(&away);
        let (_t, _relay, watch, _) = world(&["docker-1", "docker-2"], move |source, op| {
            let gone = source.starts_with("docker-2") && is.load(std::sync::atomic::Ordering::SeqCst);
            if gone { refusal(Code::SourceFault, "source offline") } else { json(200, &says(op)) }
        })
        .await;
        let mut watch = Arc::into_inner(watch).unwrap();
        watch.reuse = Duration::ZERO;
        let watch = Arc::new(watch);
        assert!(watch.page(None, unix_now()).await.unwrap().servers.iter().all(|s| s.trouble.is_none()));
        away.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut d = watch.page(None, unix_now()).await.unwrap();
        assert_eq!(d.servers.iter().map(|s| s.trouble.as_deref()).collect::<Vec<_>>(), [None, Some("source offline")]);
        assert_eq!(d.servers[1].seen.as_ref().unwrap().jobs.len(), 4);
        d.servers[1].seen_at = Some(NOW);
        d.now = NOW + 3_700;
        let page = html::docker(&d);
        assert!(page.contains("docker-2: source offline. The values are of 2027-01-15T08:00:00Z.") && page.contains("takes jobs; no answer now") && page.contains("<td>1h01m ago</td>"), "{page}");
        let (here, other) = (html::docker_server(&d, &d.servers[1]), html::docker_server(&d, &d.servers[0]));
        assert!(here.contains("docker-2: source offline.") && !other.contains("docker-2"), "a server's page is about this server");
        away.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(watch.page(None, unix_now()).await.unwrap().servers.iter().all(|s| s.trouble.is_none()));
    }

    /// Without a token, and with one that the relay refuses, the page is there and says why it is empty.
    #[tokio::test]
    async fn an_empty_page_says_why() {
        let (t, relay, watch, _) = world(&["docker-1"], |_, _| refusal(Code::TokenRevoked, "The owner revoked it")).await;
        let d = watch.page(None, unix_now()).await.unwrap();
        let page = html::docker(&d);
        assert!(page.contains("docker-1: The owner revoked it.") && page.contains("<td>no answer</td>") && page.contains("no job runs or waits"), "{page}");
        assert_eq!(relay.asked().len(), 1, "the first refusal is the last request");
        assert!(html::docker_server(&d, &d.servers[0]).contains("docker-1: The owner revoked it."));
        std::fs::remove_file(t.path().join("relay.json")).unwrap();
        let other = Arc::new(Watch::at(Folder::at(t.path()), t.path().join("panel")));
        assert!(html::docker(&other.page(None, unix_now()).await.unwrap()).contains("relay.json: not found: the owner writes it with ai-env messenger tokens"));
        std::fs::remove_file(t.path().join("panel/panel.env")).unwrap();
        let d = other.page(None, unix_now()).await.unwrap();
        assert!(d.servers.is_empty() && html::docker(&d).contains("there is no such file"));
        assert_eq!(relay.asked().len(), 1);
    }
}
