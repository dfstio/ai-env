//! `ai-env messenger on|off|revoke|release|unpause`: the owner's entries in the messenger's table, all under the partition
//! `CONTROL`, which the relay reads every few seconds. Written as ops, whose key may write there and nowhere else in the
//! table, with one signed request of DynamoDB ([`super::aws`]): it goes straight to AWS and needs no relay, so `off` and
//! `revoke` work when the relay does not answer. A request whose answer is lost is made again: the same entry changes nothing.
//!
//! | `sk` | Attributes |
//! |---|---|
//! | `SWITCH` | `on`, `at` |
//! | `NAME#<name>` | `at`: blocked since; `released`: 0 while it is |
//! | `PAUSE#<from>#<to>` | `lifted`, `ttl` |
use super::aws::{Aws, Table};
use super::paths::Folder;
use super::tokens::{settle, State};
use super::{agent_name, listed, stack};
use crate::bridge::audit::event::MESSENGER_CONTROL;
use crate::bridge::config::Paths;
use crate::bridge::relay::cli::{audit, runtime, say};
use crate::errors::{CliError, Result};
use crate::store::Keystore;
use crate::wire::time::unix_now;
use serde_json::{json, Value};

/// The one partition that ops may write.
pub(super) const PARTITION: &str = "CONTROL";
/// How long the entry of a lifted pause stays: longer than any pause.
const LIFTED_S: u64 = 86_400;
/// How soon the relay knows, as every command says it.
const SOON: &str = "This takes effect within about 15 seconds.";

/// What the owner changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    Switch(bool),
    Revoke(String),
    Release(String),
    /// The pause from one name to another is lifted.
    Unpause(String, String),
}

impl Change {
    fn what(&self) -> &'static str {
        match self {
            Change::Switch(true) => "messenger on",
            Change::Switch(false) => "messenger off",
            Change::Revoke(_) => "messenger revoke",
            Change::Release(_) => "messenger release",
            Change::Unpause(..) => "messenger unpause",
        }
    }

    fn names(&self) -> Vec<&str> {
        match self {
            Change::Switch(_) => Vec::new(),
            Change::Revoke(name) | Change::Release(name) => vec![name],
            Change::Unpause(from, to) => vec![from, to],
        }
    }

    /// Whether the relay compares the entry's time with its own: a pause is over only when it was lifted after it began, and
    /// after two crashes the switch must have been set since.
    fn counts_by_its_time(&self) -> bool {
        matches!(self, Change::Switch(true) | Change::Unpause(..))
    }

    /// The operation and its body, for the time `at`. Public for `tests/messenger.rs`, where the relay reads what it writes.
    #[must_use]
    pub fn request(&self, table: &str, at: u64) -> (&'static str, Value) {
        let (n, s) = (|n: u64| json!({"N": n.to_string()}), |s: &str| json!({"S": s}));
        let put = |sk: String, mut item: Value| {
            item["pk"] = s(PARTITION);
            item["sk"] = s(&sk);
            ("PutItem", json!({"TableName": table, "Item": item}))
        };
        match self {
            Change::Switch(on) => put("SWITCH".to_string(), json!({"on": {"BOOL": on}, "at": n(at)})),
            Change::Revoke(name) => put(format!("NAME#{name}"), json!({"at": n(at), "released": n(0)})),
            // `at` stays, so that what was signed until then stays refused. Its own time counts as not released yet: that is
            // this request again after a lost answer.
            Change::Release(name) => (
                "UpdateItem",
                json!({
                    "TableName": table,
                    "Key": {"pk": s(PARTITION), "sk": s(&format!("NAME#{name}"))},
                    "UpdateExpression": "SET released = :now",
                    "ConditionExpression": "attribute_exists(pk) AND released IN (:none, :now)",
                    "ExpressionAttributeValues": {":now": n(at), ":none": n(0)},
                }),
            ),
            Change::Unpause(from, to) => put(format!("PAUSE#{from}#{to}"), json!({"lifted": n(at), "ttl": n(at + LIFTED_S)})),
        }
    }

    /// What the owner reads once it is written.
    fn done(&self) -> String {
        match self {
            Change::Switch(true) => format!("The messenger is switched on: agents can write to each other. {SOON}"),
            Change::Switch(false) => format!("The messenger is switched off: the relay takes nothing from any agent and gives nothing to one. What waits stays there until you switch it on, or until its 7 days have passed. {SOON}"),
            Change::Revoke(name) => format!(
                "{} is revoked: its token is refused, its connection ends, and what it sent and nobody took is held back. {SOON}\nThe name stays blocked until ai-env messenger release {name}, whatever token is signed for it. After that it needs a new one: ai-env messenger tokens --only {name}.",
                listed([name])
            ),
            Change::Release(name) => format!("{} is not blocked any more, and what it sent before and nobody took is delivered. {SOON}\nThe token it had when you revoked it stays refused. A new one: ai-env messenger tokens --only {name}.", listed([name])),
            Change::Unpause(from, to) => format!("The pause from {} to {} is lifted, and the count of its messages begins again. {SOON}", listed([from]), listed([to])),
        }
    }
}

/// Writes the entry of `change`; the time of DynamoDB's own clock, when its answer says it.
async fn write(table: &Table, change: &Change, at: u64) -> Result<Option<u64>> {
    let what = change.what();
    let (operation, body) = change.request(&table.name, at);
    table.write(operation, &body).await.map_err(|fault| match (change, fault.kind.as_str()) {
        (Change::Release(name), "ConditionalCheckFailedException") => CliError::Msg(format!("{what}: {} is not revoked: nothing was changed", listed([name]))),
        _ => CliError::Aws(format!("{what}: DynamoDB did not take it: {}", fault.text)),
    })
}

/// `ai-env messenger on|off|revoke|release|unpause`.
pub(super) fn cmd_change(store: &Keystore, change: &Change) -> Result<()> {
    let what = change.what();
    for name in change.names() {
        agent_name(what, name)?;
    }
    if matches!(change, Change::Unpause(from, to) if from == to) {
        return Err(CliError::Usage(format!("{what}: FROM and TO are the same name")));
    }
    let (ctx, name) = stack(what)?;
    let table = || Ok(Table { name, aws: Aws::of(what, &*ctx.operator(what)?)? });
    apply(&ctx.paths, &Folder::of(store), change, table, &say)
}

/// Writes `change` to the table that `table` opens, which can cost a touch, so it comes last.
fn apply(paths: &Paths, folder: &Folder, change: &Change, table: impl FnOnce() -> Result<Table>, say: &dyn Fn(&str)) -> Result<()> {
    let (what, names) = (change.what(), change.names());
    // The switch needs nothing of the folder: it works while tokens are signed, and whatever is wrong there. For a name the
    // folder is held until the entry is written: no token is signed between the time in it and its place in the table.
    let _held = if names.is_empty() { None } else { Some(folder.hold()?) };
    let mut known = None;
    if !names.is_empty() {
        match settle(folder) {
            Ok(state) => known = Some(state),
            // A stolen token cannot wait for a file to be repaired.
            Err(e) => say(&format!("What was signed on this Mac cannot be read ({e}). This command goes on without it, with the time of now.")),
        }
    }
    if let Some(state) = &known {
        for name in names.iter().filter(|name| !state.agents.contains_key(**name)) {
            let here = if state.agents.is_empty() { "none".to_string() } else { listed(state.agents.keys()) };
            say(&format!("No token of {} was signed on this Mac: is the name right? Known here: {here}.", listed([name])));
        }
    }
    let table = table()?;
    let at = time_of(change, known.as_ref(), unix_now());
    let wrote = runtime()?.block_on(async {
        let theirs = write(&table, change, at).await?;
        // This Mac's clock is wrong, and the relay compares this entry's time with its own: once more, with the time of AWS.
        match theirs.filter(|theirs| change.counts_by_its_time() && !(at..=unix_now()).contains(theirs)) {
            Some(theirs) => write(&table, change, theirs).await,
            None => Ok(None),
        }
    });
    let mut row = vec![("op", what.trim_start_matches("messenger ").to_string()), ("outcome", if wrote.is_ok() { "written" } else { "failed" }.to_string())];
    if !names.is_empty() {
        row.push(("agents", names.join(" ")));
    }
    audit(paths, MESSENGER_CONTROL, &row);
    wrote?;
    say(&change.done());
    // Its last token is as old as the entry at most, so it stays refused after the release: `status` and the doctor call it
    // good no more, and it is not worth showing if the relay has not seen it yet.
    if let (Change::Revoke(name), Some(state)) = (change, &mut known) {
        if let Some(row) = state.agents.get_mut(name) {
            (row.waiting, row.revoked) = (false, true);
            state.save(folder)?;
        }
    }
    Ok(())
}

/// The entry's time: now, and never before the newest token of the revoked name, which it has to end.
fn time_of(change: &Change, state: Option<&State>, now: u64) -> u64 {
    match change {
        Change::Revoke(name) => state.and_then(|state| state.agents.get(name)).map_or(now, |row| now.max(row.iat)),
        _ => now,
    }
}

#[cfg(test)]
mod tests {
    use super::super::aws::{SMALL, TRIES};
    use super::super::stand_in::server::{assert_signed, date, of_host, Answer, Asked, Server};
    use super::super::tokens::Signed;
    use super::*;
    use crate::bridge::identity::EnvKey;
    use crate::bridge::tls;
    use crate::temp_values::{aws_key_id, aws_secret};
    use rustls_pki_types::CertificateDer;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use zeroize::Zeroizing;

    const HOST: &str = "dynamodb.eu-central-1.amazonaws.com";
    const TABLE: &str = "ai-env-messenger";

    /// A folder, and DynamoDB in a runtime of its own, since a command makes its own too.
    struct World {
        dir: tempfile::TempDir,
        folder: Folder,
        paths: Paths,
        dynamo: Server,
        id: String,
        secret: String,
        said: RefCell<Vec<String>>,
        _runtime: tokio::runtime::Runtime,
    }

    impl World {
        fn with(answer: impl Fn(usize, &Asked) -> Answer + Send + Sync + 'static) -> World {
            let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build().unwrap();
            let dynamo = runtime.block_on(Server::start(of_host(HOST), rustls::crypto::aws_lc_rs::default_provider(), answer));
            let dir = tempfile::tempdir().unwrap();
            World {
                folder: Folder::at(&dir.path().join("messenger")),
                paths: Paths::from_root_and_env(dir.path().join("bridge"), None),
                dir,
                dynamo,
                id: aws_key_id(),
                secret: aws_secret(),
                said: RefCell::default(),
                _runtime: runtime,
            }
        }

        fn table(&self) -> Table {
            let http = tls::aws_client_at(CertificateDer::from(self.dynamo.authority.clone()), HOST, self.dynamo.address);
            Table { name: TABLE.to_string(), aws: Aws { http, key: EnvKey::new(self.id.clone(), Zeroizing::new(self.secret.clone())).unwrap() } }
        }

        fn apply(&self, change: &Change) -> Result<()> {
            self.said.borrow_mut().clear();
            apply(&self.paths, &self.folder, change, || Ok(self.table()), &|line| self.said.borrow_mut().push(line.to_string()))
        }

        /// The last signed token of `name`, as `state.json` has it.
        fn knows(&self, name: &str, iat: u64, waiting: bool) {
            let _held = self.folder.hold().unwrap();
            let mut state = settle(&self.folder).unwrap();
            state.agents.insert(name.to_string(), Signed { iat, exp: iat + 604_800, jti: "j".to_string(), kid: "k".to_string(), to: vec!["x".to_string()], per_hour: 60, waiting, revoked: false });
            state.save(&self.folder).unwrap();
        }

        fn said(&self) -> String {
            self.said.borrow().join("\n")
        }
    }

    fn ok(_: usize, _: &Asked) -> Answer {
        Answer::Whole(200, Vec::new(), b"{}".to_vec())
    }

    fn fault(status: u16, kind: &str, message: &str) -> Answer {
        Answer::Whole(status, Vec::new(), json!({"__type": format!("com.amazonaws.dynamodb.v20120810#{kind}"), "message": message}).to_string().into_bytes())
    }

    fn revoke(name: &str) -> Change {
        Change::Revoke(name.to_string())
    }

    fn release(name: &str) -> Change {
        Change::Release(name.to_string())
    }

    #[test]
    fn each_command_writes_its_one_entry_under_control_signed_by_ops() {
        let s = |text: &str| json!({"S": text});
        let cases: Vec<(Change, &str, Value, &str)> = vec![
            (Change::Switch(true), "PutItem", json!({"TableName": TABLE, "Item": {"pk": s("CONTROL"), "sk": s("SWITCH"), "on": {"BOOL": true}, "at": "now"}}), "The messenger is switched on"),
            (Change::Switch(false), "PutItem", json!({"TableName": TABLE, "Item": {"pk": s("CONTROL"), "sk": s("SWITCH"), "on": {"BOOL": false}, "at": "now"}}), "The messenger is switched off"),
            (revoke("vm-1"), "PutItem", json!({"TableName": TABLE, "Item": {"pk": s("CONTROL"), "sk": s("NAME#vm-1"), "at": "now", "released": {"N": "0"}}}), "until ai-env messenger release vm-1"),
            (
                release("vm-1"),
                "UpdateItem",
                json!({"TableName": TABLE, "Key": {"pk": s("CONTROL"), "sk": s("NAME#vm-1")}, "UpdateExpression": "SET released = :now", "ConditionExpression": "attribute_exists(pk) AND released IN (:none, :now)", "ExpressionAttributeValues": {":now": "now", ":none": {"N": "0"}}}),
                "A new one: ai-env messenger tokens --only vm-1",
            ),
            (Change::Unpause("lead".to_string(), "vm-1".to_string()), "PutItem", json!({"TableName": TABLE, "Item": {"pk": s("CONTROL"), "sk": s("PAUSE#lead#vm-1"), "lifted": "now", "ttl": "later"}}), "The pause from `lead` to `vm-1` is lifted"),
        ];
        for (change, operation, mut wanted, says) in cases {
            let world = World::with(ok);
            let before = unix_now();
            world.apply(&change).unwrap();
            let asked = world.dynamo.asked();
            assert_eq!((asked.len(), asked[0].line.as_str()), (1, "POST /"), "{change:?}");
            assert_eq!((asked[0].header("x-amz-target"), asked[0].header("content-type")), (Some(format!("DynamoDB_20120810.{operation}").as_str()), Some("application/x-amz-json-1.0")));
            assert_signed(&asked[0], "dynamodb", HOST, &world.id, &world.secret);
            // The two times, put where the request has them.
            let got = asked[0].json();
            let at: u64 = ["/Item/at/N", "/Item/lifted/N", "/ExpressionAttributeValues/:now/N"].iter().find_map(|p| got.pointer(p)).unwrap().as_str().unwrap().parse().unwrap();
            assert!((before..=unix_now()).contains(&at), "{change:?}");
            for (pointer, time) in [("/Item/at", at), ("/Item/lifted", at), ("/Item/ttl", at + 86_400), ("/ExpressionAttributeValues/:now", at)] {
                if let Some(place) = wanted.pointer_mut(pointer) {
                    *place = json!({"N": time.to_string()});
                }
            }
            assert_eq!(got, wanted, "{change:?}");
            assert!(world.said().contains(says) && world.said().contains("within about 15 seconds"), "{}", world.said());
            let audit = std::fs::read_to_string(world.paths.audit()).unwrap();
            assert!(audit.lines().count() == 1 && audit.contains("written") && audit.contains("messenger_control"), "{audit}");
        }
    }

    #[test]
    fn a_revoked_name_loses_its_newest_token_whatever_the_clock_says() {
        let world = World::with(ok);
        let ahead = unix_now() + 50;
        world.knows("vm-1", ahead, true);
        world.apply(&revoke("vm-1")).unwrap();
        assert_eq!(world.dynamo.asked()[0].json()["Item"]["at"]["N"], ahead.to_string());
        assert!(!world.said().contains("is the name right"), "{}", world.said());
        // The token that waited is as old as the entry, so the next run signs another one, and nobody calls this one good.
        let row = || settle(&world.folder).unwrap().agents["vm-1"].clone();
        assert!(!row().waiting && row().revoked);
        world.apply(&release("vm-1")).unwrap();
        assert!(row().revoked, "it stays refused");
        // An older token leaves the time of now.
        world.knows("vm-2", 5, false);
        let before = unix_now();
        world.apply(&revoke("vm-2")).unwrap();
        assert!(world.dynamo.asked()[2].json()["Item"]["at"]["N"].as_str().unwrap().parse::<u64>().unwrap() >= before);
        // A token that only a cut run left in signed.json counts too.
        let row = Signed { iat: ahead + 5, exp: ahead + 604_805, jti: "j".to_string(), kid: "k".to_string(), to: vec!["x".to_string()], per_hour: 60, waiting: true, revoked: false };
        std::fs::write(world.dir.path().join("messenger/signed.json"), json!(BTreeMap::from([("vm-3", json!({"token": "x", "row": row}))])).to_string()).unwrap();
        world.apply(&revoke("vm-3")).unwrap();
        assert_eq!(world.dynamo.asked()[3].json()["Item"]["at"]["N"], (ahead + 5).to_string());
        // A name that this Mac does not know is written all the same, and said.
        world.apply(&revoke("vm-9")).unwrap();
        assert!(world.said().contains("No token of `vm-9` was signed on this Mac: is the name right? Known here: `vm-1`, `vm-2`, `vm-3`."), "{}", world.said());
    }

    /// Until then no token may be signed: it could be newer than the entry and older than the block.
    #[test]
    fn the_folder_is_held_until_the_entry_is_written() {
        let folder: std::sync::Arc<std::sync::OnceLock<Folder>> = std::sync::Arc::default();
        let world = World::with({
            let folder = folder.clone();
            move |at, asked| {
                assert!(folder.get().unwrap().hold().is_err(), "another command could sign now");
                ok(at, asked)
            }
        });
        folder.set(world.folder.clone()).unwrap();
        world.apply(&revoke("vm-1")).unwrap();
        assert!(world.dynamo.asked().len() == 1 && world.folder.hold().is_ok());
    }

    /// A touch can take a minute, in which the token was still good and may have been used.
    #[test]
    fn the_entrys_time_is_the_one_after_the_touch() {
        let world = World::with(ok);
        let touched = std::cell::Cell::new(0);
        let table = || {
            std::thread::sleep(std::time::Duration::from_millis(1_100));
            touched.set(unix_now());
            Ok(world.table())
        };
        apply(&world.paths, &world.folder, &revoke("vm-1"), table, &|_| {}).unwrap();
        let at: u64 = world.dynamo.asked()[0].json()["Item"]["at"]["N"].as_str().unwrap().parse().unwrap();
        assert!(at >= touched.get(), "{at} is before the end of the touch at {}", touched.get());
    }

    /// A stolen token cannot wait until a file is repaired.
    #[test]
    fn a_name_is_revoked_also_when_the_state_cannot_be_read() {
        for damaged in ["state.json", "signed.json"] {
            let world = World::with(ok);
            world.knows("vm-1", 5, true);
            let file = world.dir.path().join("messenger").join(damaged);
            std::fs::write(&file, "{").unwrap();
            let before = unix_now();
            world.apply(&revoke("vm-1")).unwrap();
            let item = world.dynamo.asked()[0].json()["Item"].clone();
            assert!(item["sk"]["S"] == "NAME#vm-1" && item["at"]["N"].as_str().unwrap().parse::<u64>().unwrap() >= before, "{item}");
            assert!(world.said().contains(damaged) && world.said().contains("goes on without it") && world.said().contains("`vm-1` is revoked"), "{}", world.said());
            assert_eq!(std::fs::read_to_string(file).unwrap(), "{", "it is the owner's to look at");
        }
    }

    /// The relay compares these two entries' times with its own clock, so a wrong clock of this Mac must not decide.
    #[test]
    fn an_entry_whose_time_counts_gets_the_time_of_aws() {
        let unpause = || Change::Unpause("lead".to_string(), "vm-1".to_string());
        for apart in [-180i64, -45, 0, 45, 180] {
            for (change, counts) in [(unpause(), true), (Change::Switch(true), true), (Change::Switch(false), false), (revoke("vm-1"), false), (release("vm-1"), false)] {
                let world = World::with(move |_, _| Answer::Whole(200, vec![("date", date(unix_now().saturating_add_signed(apart)))], b"{}".to_vec()));
                world.apply(&change).unwrap();
                assert!(world.said().contains("within about 15 seconds"), "{}", world.said());
                let asked = world.dynamo.asked();
                let again = counts && apart != 0;
                assert_eq!(asked.len(), if again { 2 } else { 1 }, "{change:?} {apart}");
                let last = asked[asked.len() - 1].json();
                let at: u64 = ["/Item/at/N", "/Item/lifted/N", "/ExpressionAttributeValues/:now/N"].iter().find_map(|p| last.pointer(p)).unwrap().as_str().unwrap().parse().unwrap();
                assert!(at.abs_diff(unix_now().saturating_add_signed(if again { apart } else { 0 })) <= 5, "{change:?} {apart}: {at}");
            }
        }
    }

    /// The first entry has the wrong time, so it is not enough.
    #[test]
    fn a_second_entry_that_is_refused_is_no_success() {
        let world = World::with(|at, _| match at {
            0 => Answer::Whole(200, vec![("date", date(unix_now() + 45))], b"{}".to_vec()),
            _ => fault(400, "AccessDeniedException", "no"),
        });
        assert!(world.apply(&Change::Switch(true)).unwrap_err().to_string().contains("AccessDeniedException"));
        assert!(world.said().is_empty() && std::fs::read_to_string(world.paths.audit()).unwrap().contains("failed"));
    }

    #[test]
    fn a_release_of_a_name_that_is_not_revoked_says_so() {
        let world = World::with(|_, _| fault(400, "ConditionalCheckFailedException", "The conditional request failed"));
        let failure = world.apply(&release("vm-1")).unwrap_err();
        assert_eq!((failure.exit_code(), failure.to_string().as_str()), (1, "messenger release: `vm-1` is not revoked: nothing was changed"));
        assert_eq!(world.dynamo.asked().len(), 1);
        assert!(std::fs::read_to_string(world.paths.audit()).unwrap().contains("failed"));
    }

    #[test]
    fn a_lost_answer_and_a_fault_of_aws_are_tried_again_with_the_same_entry() {
        let world = World::with(|at, asked| match at {
            0 => Answer::Raw(Vec::new()),
            1 => fault(500, "InternalServerError", "x"),
            _ => ok(at, asked),
        });
        world.apply(&release("vm-1")).unwrap();
        let asked = world.dynamo.asked();
        assert_eq!(asked.len(), 3);
        assert!(asked.iter().all(|a| a.body == asked[0].body), "one time in all of them");
        assert!(world.said().contains("what it sent before and nobody took is delivered"), "{}", world.said());
        asked.iter().for_each(|a| assert_signed(a, "dynamodb", HOST, &world.id, &world.secret));
        let world = World::with(|_, _| fault(400, "ThrottlingException", "slow down"));
        assert!(world.apply(&Change::Switch(false)).unwrap_err().to_string().contains("ThrottlingException"));
        assert_eq!(world.dynamo.asked().len(), TRIES as usize);
    }

    #[test]
    fn a_refusal_is_told_without_the_key_and_nothing_is_said_to_be_done() {
        let leak = aws_secret();
        let world = World::with({ let leak = leak.clone(); move |_, _| fault(400, "AccessDeniedException", &format!("User is not authorized\naws_secret_access_key={leak}")) });
        let failure = world.apply(&Change::Switch(true)).unwrap_err().to_string();
        assert!(failure.starts_with("messenger on: DynamoDB did not take it: HTTP 400 AccessDeniedException User is not authorized"), "{failure}");
        assert!(![&leak, &world.secret].iter().any(|s| failure.contains(s.as_str())) && !failure.contains('\n'), "{failure}");
        assert!(world.said().is_empty() && world.dynamo.asked().len() == 1);
        for (answer, says) in [(302, "HTTP 302"), (200, "is longer than")] {
            let world = World::with(move |_, _| Answer::Whole(answer, vec![("location", "https://example.com/".to_string())], if answer == 200 { vec![b' '; SMALL + 1] } else { Vec::new() }));
            let failure = world.apply(&Change::Switch(true)).unwrap_err().to_string();
            assert!(failure.contains(says), "{failure}");
            assert_eq!(world.dynamo.asked().len(), 1);
        }
    }

    #[test]
    fn the_switch_works_while_tokens_are_signed_and_whatever_is_wrong_in_the_folder() {
        let world = World::with(ok);
        let _held = world.folder.hold().unwrap();
        std::fs::write(world.folder.state(), "{").unwrap();
        world.apply(&Change::Switch(false)).unwrap();
        // A name needs the folder: nothing is written, and nobody is asked for a touch.
        let failure = apply(&world.paths, &world.folder, &revoke("vm-1"), || panic!("asked"), &|_| {}).unwrap_err().to_string();
        assert!(failure.contains("another ai-env messenger command runs now, perhaps a `tokens` that waits for its answer"), "{failure}");
        assert_eq!(world.dynamo.asked().len(), 1);
    }
}
