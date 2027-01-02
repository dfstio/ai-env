//! T2.3 — the pump's host-state recorder/replayer, registry and resume seeder,
//! end to end: `ai-env-claude` pipes a session to `tests/fakes/claude-v2.sh`
//! (`AI_ENV_BRIDGE_MODE=local-child|local-scratch`) and these tests read what
//! reached the host's stdout, what each child generation read on its stdin
//! (the fake's log), the census, `audit.jsonl` and `state/sessions/`.
//! Compiled only with `bridge`; nothing here touches the developer's
//! `~/.config/ai-env` or runs the real `claude`.
//!
//! S8 (plans/s8-design-tests.md §2.2): 15 of the 19 run on both links
//! (`on_links!`): `<name>::local` as before, and with the shim feature
//! `<name>::remote`, the wrapper in remote mode against the rig's in-process
//! shim (`tests/common/remote.rs`), the fake as the VM's CLI. The same
//! assertions hold on either link, with the remote link's own rules spelled
//! out where they differ: the seed retry restores the transcript into the VM
//! instead of seeding a scratch dir (S9: a chat begun on the Mac goes up to
//! the tests' S3 first, its view left in its place), the VM's argv carries
//! no debug flag (`[wrapper] strip_debug`) and no `--session-mirror` (S9: a
//! remote chat's transcript is kept in S3), and a signal detaches the CLI at
//! once (L2: its own exit code never comes back). A remote half also checks
//! what only it can show: the census's `mode:remote`, nothing left on the VM.
//! The four local-only tests say why, and name their remote analogue.
mod common;

use ai_env_cli::bridge::registry::{self, SCRATCH_OWNER_FILE};
use common::{
    env_log_field, fake_clear_sid, fake_fixed_sid, is_echo_of, is_init, is_response_to, is_result_for, note_has, pid_alive, resume_miss_frame, uuid, Harness, Link, SESSION_ARGV,
};
use serde_json::value::RawValue;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Upper bound for a frame the fake answers at once. Generous: these tests
/// assert what happens, not how fast (`race.rs` owns the timing contract), and
/// a loaded Mac can start a child process many seconds late.
const T: Duration = common::bounded::MUST_HAPPEN;
/// Upper bound for the wrapper's exit (the contract, 1.5 s after EOF, is `race.rs`'s).
const EXIT: Duration = common::bounded::MUST_HAPPEN;

/// A transcript of three lines for session `sid` (the resume source).
fn transcript_lines(sid: &str) -> Vec<String> {
    vec![
        format!(r#"{{"type":"user","uuid":"{}","sessionId":"{sid}","message":{{"role":"user","content":"earlier"}}}}"#, uuid(0x1001)),
        format!(r#"{{"type":"assistant","uuid":"{}","parentUuid":"{}","sessionId":"{sid}","message":{{"content":[{{"type":"text","text":"reply \"quoted\" 1e21"}}]}}}}"#, uuid(0x1002), uuid(0x1001)),
        format!(r#"{{"type":"summary","summary":"a planted session","leafUuid":"{}"}}"#, uuid(0x1002)),
    ]
}

/// Plant the resume source: `<uuid>.jsonl` (3 lines) and `<uuid>/subagents/agent-a1.jsonl`.
fn plant_source(p: &common::Prepared, sid: &str) -> (std::path::PathBuf, std::path::PathBuf) {
    let lines = transcript_lines(sid);
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let main = p.plant_transcript(sid, &refs);
    let sub = p.plant_project_file(&format!("{sid}/subagents/agent-a1.jsonl"), "{\"type\":\"user\",\"isSidechain\":true,\"message\":{\"role\":\"user\",\"content\":\"sub\"}}\n");
    (main, sub)
}

/// The top-level members of a JSON object line, as raw slices.
fn members(line: &str) -> BTreeMap<String, Box<RawValue>> {
    serde_json::from_str(line).unwrap_or_else(|e| panic!("not a JSON object line ({e}): {line}"))
}

/// `request_id` and the raw `request` object of a control_request line.
fn request_parts(line: &str) -> (String, String) {
    let m = members(line);
    let id: String = serde_json::from_str(m.get("request_id").unwrap_or_else(|| panic!("no request_id: {line}")).get()).expect("string id");
    let request = m.get("request").unwrap_or_else(|| panic!("no request: {line}")).get().to_string();
    (id, request)
}

fn path_str(p: &Path) -> &str {
    p.to_str().expect("utf-8 path")
}

fn toml_str<'a>(row: &'a toml::Value, key: &str) -> &'a str {
    row.get(key).and_then(toml::Value::as_str).unwrap_or_else(|| panic!("registry row has no string {key}: {row:#?}"))
}

fn toml_int(row: &toml::Value, key: &str) -> i64 {
    row.get(key).and_then(toml::Value::as_integer).unwrap_or_else(|| panic!("registry row has no integer {key}: {row:#?}"))
}

fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())).permissions().mode() & 0o777
}

/// Every audit row whose event starts with `resume_seed_`.
fn seed_rows(h: &Harness) -> Vec<Value> {
    h.audit_rows().into_iter().filter(|r| r["event"].as_str().is_some_and(|e| e.starts_with("resume_seed_"))).collect()
}

/// Generation 1's scratch config dir, from the fake's env log (`CLAUDE_CONFIG_DIR=…`):
/// (its path, its name under `state/scratch`).
fn gen1_scratch(h: &Harness) -> (PathBuf, String) {
    let env = h.env_log();
    let line = env.iter().find(|l| l.starts_with("gen 1 ")).unwrap_or_else(|| panic!("the fake logged no environment: {env:#?}"));
    let dir = PathBuf::from(env_log_field(line, "CLAUDE_CONFIG_DIR").unwrap_or_else(|| panic!("{line}")));
    let root = h.bridge().join("state").join("scratch");
    let name = dir.strip_prefix(&root).unwrap_or_else(|_| panic!("the child's CLAUDE_CONFIG_DIR is not under {}: {line}", root.display()));
    let name = name.to_str().expect("utf-8 name").to_string();
    assert!(!name.contains('/'), "one level below state/scratch: {line}");
    (dir, name)
}

/// `mkdir -p` with 0700 for every level created.
fn mkdir_0700(dir: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).unwrap_or_else(|e| panic!("mkdir {}: {e}", dir.display()));
}

/// The argv a child generation gets for the host's session argv plus
/// `extra`: the host's, then one `--session-mirror`; on the remote link
/// without `--debug` and `--debug-to-stderr` (`[wrapper] strip_debug`'s
/// default: the VM's CLI never debugs to Cursor's stderr) and without
/// `--session-mirror` (S9: the transcript is kept in S3, never mirrored).
fn child_argv(link: Link, extra: &[&str]) -> Vec<String> {
    let debug = |a: &&str| link.is_remote() && matches!(*a, "--debug" | "--debug-to-stderr");
    let mirror = (!link.is_remote()).then(|| "--session-mirror".to_string());
    SESSION_ARGV.iter().filter(|a| !debug(a)).chain(extra).map(|a| (*a).to_string()).chain(mirror).collect()
}

/// The registry row's `mode` of a run on `link` in the local mode `local`.
fn row_mode(link: Link, local: &'static str) -> &'static str {
    if link.is_remote() {
        "remote"
    } else {
        local
    }
}

on_links!(
    /// The seed retry: generation 1 misses its `--resume`, generation 2
    /// gets the host state replayed under fresh ids. On the remote link the
    /// retry restores the transcript into the VM (S9: the chat began on the
    /// Mac, so it goes up to the tests' S3 inline, then is pulled into the
    /// VM, the Mac keeping its view) where the local one seeds the scratch
    /// dir: the copy the CLI resumed from is the Mac's, byte for byte, either
    /// way. Generation 1 restores nothing there
    /// (`AI_ENV_BRIDGE_LAB_TRANSCRIPT=skip`, L8), so the VM's copy can only
    /// be the retry's (`transcript:staged`).
    t2_3_resume_miss_respawns_with_replay,
    |link| {
        let p = Harness::prepare();
        let sid = uuid(0x5e55_0001);
        let (planted, planted_sub) = plant_source(&p, &sid);
        // What was planted (on the remote link the view takes the file's place once the chat went up).
        let (planted_bytes, planted_sub_bytes) = (std::fs::read(&planted).unwrap(), std::fs::read(&planted_sub).unwrap());
        let slug = p.slug();
        let marker = p.root.join("resume.marker");
        let resume = format!("--resume={sid}");
        let mut envs = vec![("FAKE_RESUME_FAIL_ONCE", path_str(&marker))];
        if link.is_remote() {
            envs.push(("AI_ENV_BRIDGE_LAB_TRANSCRIPT", "skip"));
        }
        let mut h = p.spawn_on(link, "local-scratch", &[&resume], &envs);

        let init_id = h.send_initialize();
        let perm_id = h.send_control("set_permission_mode", r#"{"mode":"acceptEdits"}"#);
        let flags_id = h.send_control("apply_flag_settings", r#"{"settings":{"model":"claude-x"}}"#);
        let u = h.send_user("resume me");
        h.expect_out(|v| is_result_for(v, &u), T);
        h.expect_out(|v| is_response_to(v, &init_id), T);
        h.expect_out(|v| is_response_to(v, &perm_id), T);
        h.expect_out(|v| is_response_to(v, &flags_id), T);
        if link.is_remote() {
            // The subtree's files follow the spawn (the code-out trigger's first transcript step, given up at the
            // close): the close waits for them, so a turn quicker than that step is no failure.
            let sub = h.vm_projects().join(&slug).join(&sid).join("subagents").join("agent-a1.jsonl");
            let until = std::time::Instant::now() + T;
            while !sub.exists() && std::time::Instant::now() < until {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
        }
        h.close_stdin();
        let (status, took) = h.wait(EXIT);
        let transcript = h.transcript();
        assert_eq!(status.code(), Some(0), "exit after EOF took {took:?}\n{transcript}");

        // What the host saw.
        let host_ids = [init_id.as_str(), perm_id.as_str(), flags_id.as_str()];
        for id in host_ids {
            let n = h.out_matching(|v| is_response_to(v, id)).len();
            assert_eq!(n, 1, "exactly one control_response for {id}\n{transcript}");
        }
        for r in h.out_matching(|v| v["type"] == "control_response") {
            let id = r["response"]["request_id"].as_str().unwrap_or_default().to_string();
            assert!(host_ids.contains(&id.as_str()), "a control_response for an id the host never sent (a fresh replay id leaked): {r}\n{transcript}");
            assert_eq!(r["response"]["subtype"], "success", "{r}");
        }
        assert_eq!(h.out_matching(is_init).len(), 1, "exactly one system/init\n{transcript}");
        let errors = h.out_matching(|v| v["type"] == "result" && v["is_error"] == true);
        assert!(errors.is_empty(), "the held resume-miss result reached the host: {errors:?}\n{transcript}");
        assert!(!h.out_lines().iter().any(|l| l.contains("No conversation found")), "{transcript}");
        assert_eq!(h.out_matching(|v| is_echo_of(v, &u)).len(), 1, "exactly one isReplay echo (gen 1 never echoed)\n{transcript}");
        assert_eq!(h.out_matching(|v| is_result_for(v, &u)).len(), 1, "exactly one result\n{transcript}");

        // What each generation read.
        assert_eq!(h.spawn_count(), 2, "{transcript}");
        let sent = h.sent.clone();
        let gen1 = h.stdin_of(1);
        assert!(gen1.is_empty() || gen1 == [sent[0].clone()], "gen 1 fails before (or right after) reading the initialize: {gen1:#?}");
        let gen2 = h.stdin_of(2);
        assert_eq!(gen2.len(), 4, "gen 2 reads initialize, the two state requests, the user line: {gen2:#?}");
        let mut fresh: Vec<String> = Vec::new();
        for (i, (sub, host_line)) in [("initialize", &sent[0]), ("set_permission_mode", &sent[1]), ("apply_flag_settings", &sent[2])].into_iter().enumerate() {
            let (id, request) = request_parts(&gen2[i]);
            let (host_id, host_request) = request_parts(host_line);
            assert_ne!(id, host_id, "gen 2's {sub} must carry a FRESH request id: {}", gen2[i]);
            assert_eq!(request, host_request, "gen 2's {sub} request object must be the host's, byte for byte");
            let v: Value = serde_json::from_str(&gen2[i]).unwrap();
            assert_eq!((v["type"].as_str(), v["request"]["subtype"].as_str()), (Some("control_request"), Some(sub)), "{}", gen2[i]);
            fresh.push(id);
        }
        fresh.sort();
        fresh.dedup();
        assert_eq!(fresh.len(), 3, "the fresh ids are distinct: {fresh:?}");
        assert!(fresh.iter().all(|f| !host_ids.contains(&f.as_str())));
        assert_eq!(gen2[3], sent[3], "the outstanding user line is re-sent verbatim");
        assert!(h.stdin_log().iter().all(|(g, _)| *g <= 2), "no third generation");

        // Both generations got the host's argv, --resume included, plus one --session-mirror (none on the remote link).
        let want = child_argv(link, &[&resume]);
        let argv = h.argv_log();
        assert_eq!(argv.len(), 2, "{argv:#?}");
        for (g, a) in argv.iter().enumerate() {
            assert_eq!(a, &want, "generation {} argv", g + 1);
        }

        // The seed retry was audited and the copy the retry resumed from is exact.
        let retries = h.audit_events("resume_seed_retry");
        assert_eq!(retries.len(), 1, "{:#?}", h.audit_rows());
        let d = &retries[0]["detail"];
        assert_eq!(d["session_id"], sid.as_str(), "{d}");
        if link.is_remote() {
            assert_eq!(d["source"], "s3", "the retry restores the transcript from S3 into the VM: {d}");
        } else {
            assert_eq!(d["source"], path_str(&h.prepared.mac_projects().join(&slug)), "{d}");
            assert_eq!(d["files"], "2", "the transcript + one subagent file: {d}");
            let total = planted_bytes.len() + planted_sub_bytes.len();
            assert_eq!(d["bytes"], total.to_string().as_str(), "{d}");
        }
        assert!(h.audit_events("resume_seed_miss").is_empty());
        let copy = if link.is_remote() { h.vm_projects().join(&slug) } else { h.scratch_dir(&sid).join("projects").join(&slug) };
        assert_eq!(std::fs::read(copy.join(format!("{sid}.jsonl"))).expect("seeded transcript"), planted_bytes, "byte-equal seed");
        assert_eq!(std::fs::read(copy.join(&sid).join("subagents").join("agent-a1.jsonl")).expect("seeded subagent transcript"), planted_sub_bytes);
        if link.is_remote() {
            // S9: the Mac keeps the chat's view where the transcript was; the original went to origin/ and S3.
            let view = std::fs::read(&planted).unwrap();
            assert!(ai_env_cli::wire::view::is_view_head(&view), "the Mac keeps only the view: {}", String::from_utf8_lossy(&view));
            let origin = h.bridge().join("state").join("transcripts").join(&sid).join("origin").join(format!("{sid}.jsonl"));
            assert_eq!(std::fs::read(&origin).expect("the original in origin/"), planted_bytes);
        }

        // The registry row: closed, one respawn, the state summary, no request body.
        let files = h.registry_files();
        assert_eq!(files.len(), 1, "{files:#?}");
        assert_eq!(files[0].0, format!("{sid}.toml"));
        let text = &files[0].1;
        for body in ["jsonSchema", "hooks", "\"settings\"", "{\"", "resume me"] {
            assert!(!text.contains(body), "the registry row holds request/message bytes ({body}):\n{text}");
        }
        let row = &h.registry_rows()[0];
        assert_eq!(toml_int(row, "respawns"), 1, "{text}");
        assert_eq!(toml_str(row, "status"), "closed", "{text}");
        assert_eq!(toml_int(row, "exit"), 0, "{text}");
        assert_eq!(toml_str(row, "mode"), row_mode(link, "local-scratch"), "{text}");
        let hs = row.get("host_state").unwrap_or_else(|| panic!("no host_state:\n{text}"));
        assert_eq!(toml_str(hs, "model"), "claude-x", "{text}");
        assert_eq!(toml_str(hs, "permission_mode"), "acceptEdits", "{text}");

        // The census end row counts the respawn.
        let end = h.end_row();
        let note = end["note"].as_str().unwrap_or_default();
        assert!(note_has(note, "respawns:1"), "{note}");
        if link.is_remote() {
            assert!(note_has(note, "transcript:staged"), "the retry sent the Mac-begun chat up and restored it: {note}");
        }
        assert_eq!(end["exit"], 0, "{end}");
        h.assert_remote_end(link);
    }
);

on_links!(
    /// Generation 1 answered `initialize` before its miss: generation 2's
    /// answer to the replayed request (under a fresh id) never reaches the host.
    replay_response_swallowed_when_original_answered,
    |link| {
        let p = Harness::prepare();
        let sid = uuid(0x5e55_0002);
        plant_source(&p, &sid);
        let marker = p.root.join("resume.marker");
        let resume = format!("--resume={sid}");
        let mut h = p.spawn_on(link, "local-scratch", &[&resume], &[("FAKE_RESUME_FAIL_ONCE", path_str(&marker)), ("FAKE_RESUME_FAIL_AFTER_ACK", "1")]);
        let init_id = h.send_initialize();
        let u = h.send_user("after the ack");
        h.expect_out(|v| is_result_for(v, &u), T);
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        let transcript = h.transcript();
        assert_eq!(status.code(), Some(0), "{transcript}");
        assert_eq!(h.spawn_count(), 2, "{transcript}");

        let responses = h.out_matching(|v| v["type"] == "control_response");
        assert_eq!(responses.len(), 1, "only generation 1's answer reaches the host: {responses:#?}\n{transcript}");
        assert!(is_response_to(&responses[0], &init_id), "{}", responses[0]);
        // Generation 2 was asked under a fresh id (and the fake answers every request).
        let gen2 = h.stdin_of(2);
        let (fresh, _) = request_parts(gen2.first().unwrap_or_else(|| panic!("gen 2 read nothing\n{transcript}")));
        assert_ne!(fresh, init_id);
        assert!(!h.out_lines().iter().any(|l| l.contains(&fresh)), "gen 2's answer to {fresh} reached the host\n{transcript}");
        assert_eq!(h.out_matching(is_init).len(), 1, "{transcript}");
        assert!(h.out_matching(|v| v["type"] == "result" && v["is_error"] == true).is_empty(), "{transcript}");
        assert_eq!(h.out_matching(|v| is_echo_of(v, &u)).len(), 1, "{transcript}");
        assert_eq!(h.audit_events("resume_seed_retry").len(), 1, "{:#?}", h.audit_rows());
        h.assert_remote_end(link);
    }
);

on_links!(
    /// D16: a respawn re-sends EVERY un-result'ed user line, in send order, after
    /// the replayed initialize and state requests (a queued follow-up is never lost).
    every_outstanding_user_line_is_replayed_in_send_order,
    |link| {
        let p = Harness::prepare();
        let sid = uuid(0x5e55_0008);
        plant_source(&p, &sid);
        let marker = p.root.join("resume.marker");
        let resume = format!("--resume={sid}");
        let mut h = p.spawn_on(link, "local-scratch", &[&resume], &[("FAKE_RESUME_FAIL_ONCE", path_str(&marker))]);
        // All written before generation 1 dies (it fails before reading its stdin).
        let init_id = h.send_initialize();
        let perm_id = h.send_control("set_permission_mode", r#"{"mode":"plan"}"#);
        let u1 = h.send_user("first");
        let u2 = h.send_user("second, queued behind the first");
        h.expect_out(|v| is_result_for(v, &u1), T);
        h.expect_out(|v| is_result_for(v, &u2), T);
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        let transcript = h.transcript();
        assert_eq!(status.code(), Some(0), "{transcript}");
        assert_eq!(h.spawn_count(), 2, "{transcript}");
        assert_eq!(h.audit_events("resume_seed_retry").len(), 1, "{:#?}", h.audit_rows());

        let sent = h.sent.clone();
        let gen1 = h.stdin_of(1);
        assert!(sent.starts_with(&gen1), "gen 1 read at most a prefix of the host's lines: {gen1:#?}");
        let gen2 = h.stdin_of(2);
        assert_eq!(gen2.len(), 4, "gen 2 reads initialize, the state request, both user lines: {gen2:#?}\n{transcript}");
        for (i, (sub, host_line)) in [("initialize", &sent[0]), ("set_permission_mode", &sent[1])].into_iter().enumerate() {
            let (id, request) = request_parts(&gen2[i]);
            let (host_id, host_request) = request_parts(host_line);
            assert_ne!(id, host_id, "gen 2's {sub} carries a fresh request id: {}", gen2[i]);
            assert_eq!(request, host_request, "gen 2's {sub} request object is the host's, byte for byte");
        }
        assert_eq!(gen2[2], sent[2], "user line 1 re-sent verbatim, first");
        assert_eq!(gen2[3], sent[3], "user line 2 re-sent verbatim, second");

        for u in [&u1, &u2] {
            assert_eq!(h.out_matching(|v| is_result_for(v, u)).len(), 1, "one result for {u}\n{transcript}");
            assert_eq!(h.out_matching(|v| is_echo_of(v, u)).len(), 1, "exactly one echo for {u}\n{transcript}");
        }
        for id in [&init_id, &perm_id] {
            assert_eq!(h.out_matching(|v| is_response_to(v, id)).len(), 1, "one control_response for {id}\n{transcript}");
        }
        assert_eq!(h.out_matching(is_init).len(), 1, "{transcript}");
        assert!(h.out_matching(|v| v["type"] == "result" && v["is_error"] == true).is_empty(), "{transcript}");
        h.assert_remote_end(link);
    }
);

on_links!(
    /// The child reports the resume miss AFTER its init reached the host: the
    /// result is forwarded at once (nothing is held once an init was forwarded)
    /// and the child's exit is final.
    exit_after_init_is_not_retried,
    |link| {
        let p = Harness::prepare();
        let sid = uuid(0x5e55_0003);
        // A seed source exists: a (wrong) retry would find something to seed from.
        plant_source(&p, &sid);
        let resume = format!("--resume={sid}");
        let mut h = p.spawn_on(link, "local-scratch", &[&resume], &[("FAKE_MISS_AFTER_INIT", "1")]);
        h.send_initialize();
        let (status, _) = h.wait(EXIT);
        let transcript = h.transcript();
        assert_eq!(status.code(), Some(1), "{transcript}");
        let out = h.out_lines();
        let frame = resume_miss_frame(&sid);
        let at_frame = out.iter().position(|l| *l == frame).unwrap_or_else(|| panic!("the miss result was not forwarded (held after an init?)\n{transcript}"));
        assert_eq!(out.iter().filter(|l| **l == frame).count(), 1, "{transcript}");
        let at_init = out.iter().position(|l| serde_json::from_str::<Value>(l).is_ok_and(|v| is_init(&v))).unwrap_or_else(|| panic!("no init\n{transcript}"));
        assert!(at_init < at_frame, "the init reached the host first\n{transcript}");
        assert_eq!(h.out_matching(is_init).len(), 1, "{transcript}");
        let line = format!("No conversation found with session ID: {sid}");
        assert!(h.err_text().lines().any(|l| l == line), "stderr carries the child's line\n{transcript}");
        assert_eq!(h.spawn_count(), 1, "an exit after init is never retried\n{transcript}");
        assert_eq!(h.argv_log().len(), 1);
        assert!(seed_rows(&h).is_empty(), "no resume_seed_* row: {:#?}", h.audit_rows());
        let note = h.end_note();
        assert!(note_has(&note, "end:child_exit"), "{note}");
        assert!(note_has(&note, "respawns:0"), "{note}");
        h.assert_remote_end(link);
    }
);

on_links!(
    /// A resume miss with no transcript on the Mac to seed (or, on the remote
    /// link, none in S3 or on the Mac to restore) from: the miss is the
    /// host's, and no generation 2 is started for nothing. On the remote link
    /// this Mac knows the chat (its row: begun on a VM, kept in S3), or P0
    /// would refuse it before any spawn (the fork gap: nothing to resume).
    resume_miss_without_source_propagates,
    |link| {
        let p = Harness::prepare();
        let sid = uuid(0x5e55_0004);
        if link.is_remote() {
            let paths = ai_env_cli::bridge::config::Paths::from_root_and_env(p.root.join("bridge"), None);
            let row = registry::SessionRow { session_id: sid.clone(), mode: "remote".into(), transcript_home: Some(ai_env_cli::bridge::s3::manifest::HOME_S3.into()), ..registry::SessionRow::default() };
            registry::write(&paths, &row).expect("the chat's row");
        }
        let marker = p.root.join("resume.marker");
        let resume = format!("--resume={sid}");
        let mut h = p.spawn_on(link, "local-scratch", &[&resume], &[("FAKE_RESUME_FAIL_ONCE", path_str(&marker))]);
        h.send_initialize();
        let (status, _) = h.wait(EXIT);
        let transcript = h.transcript();
        assert_eq!(status.code(), Some(1), "{transcript}");
        let frame = resume_miss_frame(&sid);
        assert_eq!(h.out_lines().iter().filter(|l| **l == frame).count(), 1, "the held error result is forwarded verbatim\n{transcript}");
        let misses = h.audit_events("resume_seed_miss");
        assert_eq!(misses.len(), 1, "{:#?}", h.audit_rows());
        assert_eq!(misses[0]["detail"]["session_id"], sid.as_str(), "{}", misses[0]);
        let reason = if link.is_remote() { "nothing to restore" } else { "no local transcript" };
        assert_eq!(misses[0]["detail"]["reason"], reason, "{}", misses[0]);
        assert!(h.audit_events("resume_seed_retry").is_empty());
        assert_eq!(h.spawn_count(), 1, "{transcript}");
        let line = format!("No conversation found with session ID: {sid}");
        assert!(h.err_text().lines().any(|l| l == line), "{transcript}");
        let note = h.end_note();
        assert!(note_has(&note, "respawns:0"), "a retry that found nothing to seed from is no respawn: {note}");
        h.assert_remote_end(link);
    }
);

on_links!(
    /// A SIGTERM that lands while generation 1 drains after its exit (its stderr
    /// is still held open by a background sleep, so the pump sits in its 200 ms
    /// drain window) cancels the seed retry: the held miss is forwarded and the
    /// child's code is the wrapper's. On the remote link the shim ends a CLI's
    /// group at its exit, so nothing holds the drain open: the SIGTERM lands
    /// between generation 1's miss and its exit instead (the CLI waits there),
    /// once the pump holds the miss. It cancels the retry all the same; the
    /// wrapper detaches at once (L2), so its code is 143, never the CLI's.
    /// Either hold lasts 30 s: a wrapper that waited for its end would run
    /// past `wait_close`'s limit.
    sigterm_while_gen1_drains_cancels_the_retry,
    |link| {
        let p = Harness::prepare();
        let sid = uuid(0x5e55_0009);
        plant_source(&p, &sid);
        let marker = p.root.join("resume.marker");
        let resume = format!("--resume={sid}");
        let hold = if link.is_remote() { "FAKE_MISS_EXIT_DELAY_MS" } else { "FAKE_HOLD_STDERR_MS" };
        let mut h = p.spawn_on(link, "local-scratch", &[&resume], &[("FAKE_RESUME_FAIL_ONCE", path_str(&marker)), (hold, "30000")]);
        h.send_initialize();
        let line = format!("No conversation found with session ID: {sid}");
        h.wait_until("generation 1 reports the miss on stderr", T, |h| h.seen_err.contains(&line));
        if link.is_remote() {
            h.wait_until("the pump holds generation 1's miss", T, |h| h.wrapper_log().contains("resume miss reported by generation 1"));
        } else {
            // Then wait for the pump to reap it (the drain window opens at the exit), and SIGTERM at once.
            let pid = h.fake_pid(1).unwrap_or_else(|| panic!("the fake logged no pid: {:?}", h.env_log()));
            let deadline = Instant::now() + T;
            while pid_alive(pid) {
                assert!(Instant::now() < deadline, "the pump never reaped generation 1\n{}", h.transcript());
                std::thread::sleep(Duration::from_micros(200));
            }
        }
        h.sigterm();
        let (status, took) = h.wait_close(link);
        let transcript = h.transcript();
        eprintln!("sigterm_while_gen1_drains_cancels_the_retry ({link:?}): SIGTERM -> exit {} ms", took.as_millis());
        let code = if link.is_remote() { 143 } else { 1 };
        assert_eq!(status.code(), Some(code), "the child's own code (the remote link's detach: 143)\n{transcript}");
        assert_eq!(h.spawn_count(), 1, "no respawn after the SIGTERM\n{transcript}");
        let frame = resume_miss_frame(&sid);
        assert_eq!(h.out_lines().iter().filter(|l| **l == frame).count(), 1, "the held miss result is forwarded\n{transcript}");
        assert!(h.audit_events("resume_seed_retry").is_empty(), "{:#?}", h.audit_rows());
        assert!(note_has(&h.end_note(), "respawns:0"), "{}", h.end_note());
        h.assert_remote_end(link);
    }
);

/// Local only: a local child never retries (no scratch dir to seed). The
/// remote link always may: `t2_3_resume_miss_respawns_with_replay::remote`.
#[test]
fn resume_miss_in_local_child_propagates_verbatim() {
    let p = Harness::prepare();
    let sid = uuid(0x5e55_0005);
    plant_source(&p, &sid);
    let marker = p.root.join("resume.marker");
    let resume = format!("--resume={sid}");
    let mut h = p.spawn("local-child", &[&resume], &[("FAKE_RESUME_FAIL_ONCE", path_str(&marker))]);
    h.send_initialize();
    let (status, _) = h.wait(EXIT);
    let transcript = h.transcript();
    assert_eq!(status.code(), Some(1), "{transcript}");
    let frame = resume_miss_frame(&sid);
    assert_eq!(h.out_lines(), vec![frame], "the frame is the only stdout line, byte for byte\n{transcript}");
    let line = format!("No conversation found with session ID: {sid}");
    assert!(h.err_text().lines().any(|l| l == line), "{transcript}");
    assert_eq!(h.spawn_count(), 1, "local-child never retries\n{transcript}");
    assert!(h.audit_rows().is_empty(), "{:#?}", h.audit_rows());
    assert!(!h.bridge().join("state").join("scratch").exists(), "local-child has no scratch dir");
}

on_links!(
    /// Host lines written before the child exists (on the remote link: while
    /// the start is pending, the Touch ID and the seed) reach it in order.
    stdin_lines_before_spawn_are_buffered_in_order,
    |link| {
        let mut h = Harness::spawn_on(link, "local-child", &[], &[]);
        // Written before anything was read back: the wrapper may not even have spawned the child yet.
        h.send_initialize();
        let u1 = h.send_user("one");
        let u2 = h.send_user("two");
        h.send(r#"{"type":"keep_alive"}"#);
        h.expect_out(|v| is_result_for(v, &u1), T);
        h.expect_out(|v| is_result_for(v, &u2), T);
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        assert_eq!(status.code(), Some(0), "{}", h.transcript());
        assert_eq!(h.stdin_of(1), h.sent, "the child read every host line, in order, verbatim");
        assert_eq!(h.spawn_count(), 1);
        h.assert_remote_end(link);
    }
);

on_links!(
    /// The child's keep-alives, a non-JSON line and a `\r`-terminated one
    /// reach the host byte for byte.
    keep_alive_and_non_json_pass_verbatim,
    |link| {
        let p = Harness::prepare();
        let lines = [
            r#"{"type":"keep_alive"}"#.to_string(),
            "plain text".to_string(),
            "{\"type\":\"stream_event\",\"event\":{\"type\":\"message_start\"}}\r".to_string(),
            r#"{"type":"command_lifecycle","state":"started","command_uuid":"c"}"#.to_string(),
        ];
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        let file = p.write_file("stdout.ndjson", &text);
        let mut h = p.spawn_on(link, "local-child", &[], &[("FAKE_STDOUT_FILE", path_str(&file))]);
        h.send_initialize();
        h.expect_out(|v| v["type"] == "command_lifecycle", T);
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        assert_eq!(status.code(), Some(0), "{}", h.transcript());
        let out = h.out_lines();
        let at = out.iter().position(|l| serde_json::from_str::<Value>(l).is_ok_and(|v| is_init(&v))).unwrap_or_else(|| panic!("no init\n{}", h.transcript()));
        assert!(out.len() >= at + 5, "{out:#?}");
        assert_eq!(&out[at + 1..at + 5], &lines[..], "forwarded byte for byte, \\r included, right after the init");
        h.assert_remote_end(link);
    }
);

on_links!(
    /// The CLI's `oauth_token_refresh` is answered by the wrapper with a null
    /// token and never reaches the host.
    oauth_token_refresh_is_answered_locally,
    |link| {
        let mut h = Harness::spawn_on(link, "local-child", &[], &[("FAKE_OAUTH_REFRESH", "1")]);
        h.send_initialize();
        h.expect_out(is_init, T);
        let u = h.send_user("after the refresh");
        h.expect_out(|v| is_result_for(v, &u), T);
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        let transcript = h.transcript();
        assert_eq!(status.code(), Some(0), "{transcript}");
        assert!(!h.out_lines().iter().any(|l| l.contains("oauth_token_refresh")), "the refresh request reached the host\n{transcript}");
        let answer = r#"{"type":"control_response","response":{"subtype":"success","request_id":"o1","response":{"accessToken":null}}}"#;
        let log = h.stdin_of(1);
        assert!(log.iter().any(|l| l == answer), "the child never got the local answer: {log:#?}");
        assert!(log.iter().any(|l| l.contains(r#""request_id":"o1""#) && l.contains(r#""accessToken":null"#)));
        let note = h.end_note();
        assert!(note_has(&note, "oauth_refresh_answered:1"), "{note}");
        let rows = h.audit_events("oauth_refresh_answered");
        assert_eq!(rows.len(), 1, "{:#?}", h.audit_rows());
        h.assert_remote_end(link);
    }
);

on_links!(
    /// The session's registry row: written at the first user line, closed
    /// with the exit; on the remote link it also names the VM, the spawn and
    /// the last stdout seq handed to the pump.
    registry_row_is_written_and_closed,
    |link| {
        let mut h = Harness::spawn_on(link, "local-child", &[], &[]);
        let sid = fake_fixed_sid();
        let slug = h.slug();
        h.send_initialize();
        h.expect_out(is_init, T);
        let u = h.send_user("register me");
        h.expect_out(|v| is_result_for(v, &u), T);

        // While the session is open.
        let files = h.registry_files();
        assert_eq!(files.len(), 1, "{files:#?}\n{}", h.transcript());
        assert_eq!(files[0].0, format!("{sid}.toml"));
        let open = &h.registry_rows()[0];
        assert_eq!(toml_str(open, "status"), "active", "{}", files[0].1);
        assert!(open.get("exit").is_none(), "no exit while active: {}", files[0].1);

        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        assert_eq!(status.code(), Some(0), "{}", h.transcript());
        let (name, text) = h.registry_files().into_iter().next().expect("the row is still there");
        assert_eq!(name, format!("{sid}.toml"));
        let row = &h.registry_rows()[0];
        assert_eq!(toml_str(row, "session_id"), sid, "{text}");
        assert_eq!(toml_str(row, "status"), "closed", "{text}");
        assert_eq!(toml_int(row, "exit"), 0, "{text}");
        assert_eq!(toml_str(row, "mode"), row_mode(link, "local-child"), "{text}");
        // The remote mode pipes a session under the roots only.
        assert_eq!(toml_str(row, "route"), if link.is_remote() { "remote" } else { "local:unconfigured" }, "{text}");
        assert_eq!(toml_str(row, "slug"), slug, "{text}");
        assert_eq!(toml_str(row, "transcript_rel"), format!("{slug}/{sid}.jsonl"), "{text}");
        assert_eq!(toml_str(row, "cwd"), path_str(&h.prepared.work()), "{text}");
        assert_eq!(toml_int(row, "respawns"), 0, "{text}");
        assert_eq!(toml_int(row, "pid"), i64::from(h.pid()), "the wrapper's pid: {text}");
        let hash = toml_str(row, "argv_hash");
        assert!(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "argv_hash is 64 lowercase hex: {hash}");
        assert!(!text.contains("register me") && !text.contains("jsonSchema"), "{text}");
        if link.is_remote() {
            assert!(toml_str(row, "microvm_id").starts_with("microvm-"), "{text}");
            assert!(!toml_str(row, "spawn_id").is_empty(), "{text}");
            assert!(toml_int(row, "last_acked_seq") > 0, "{text}");
        }
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = h.bridge().join("state").join("sessions");
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&dir), 0o700, "sessions dir");
            assert_eq!(mode(&dir.join(&name)), 0o600, "registry row");
        }
        h.assert_remote_end(link);
    }
);

on_links!(
    /// Cursor's probes (an `initialize`, no user line) leave no registry row:
    /// only the census's start and end rows, paired.
    probe_without_user_line_gets_no_registry_row,
    |link| {
        let mut h = Harness::spawn_on(link, "local-child", &[], &[]);
        let id = h.send_initialize();
        h.expect_out(|v| is_response_to(v, &id), T);
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        assert_eq!(status.code(), Some(0), "{}", h.transcript());
        assert!(h.registry_files().is_empty(), "{:#?}", h.registry_files());
        let rows = h.census();
        assert_eq!(rows.len(), 2, "a start row and an end row: {rows:#?}");
        assert!(rows[0].get("end").is_none() && rows[1].get("end").is_some(), "{rows:#?}");
        assert_eq!((rows[0]["pid"].clone(), rows[0]["start"].clone()), (rows[1]["pid"].clone(), rows[1]["start"].clone()), "paired on (pid, start)");
        h.assert_remote_end(link);
    }
);

on_links!(
    /// `--no-session-persistence`: no registry row, and the flag reaches the child.
    no_session_persistence_gets_no_registry_row,
    |link| {
        let mut h = Harness::spawn_on(link, "local-child", &["--no-session-persistence"], &[]);
        h.send_initialize();
        h.expect_out(is_init, T);
        let u = h.send_user("ephemeral");
        h.expect_out(|v| is_result_for(v, &u), T);
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        assert_eq!(status.code(), Some(0), "{}", h.transcript());
        assert!(h.registry_files().is_empty(), "{:#?}", h.registry_files());
        let argv = h.argv_log();
        assert_eq!(argv.len(), 1);
        assert!(argv[0].iter().any(|a| a == "--no-session-persistence"), "{argv:#?}");
        assert_eq!(argv[0].iter().any(|a| a == "--session-mirror"), !link.is_remote(), "one --session-mirror, but on the remote link (S9): {argv:#?}");
        h.assert_remote_end(link);
    }
);

on_links!(
    /// D21 with the lab knob `AI_ENV_BRIDGE_LAB_REPLAY_DEADLINE_MS=500`: the
    /// respawned child never answers the replay, so after the deadline the host's
    /// initialize gets an error answer, the timeout is audited, and host input
    /// keeps flowing to generation 2. The deadline runs from generation 2's
    /// spawn, on the remote link from its `Started` (plan §2): the wrapper's
    /// log says when each came.
    #[cfg(debug_assertions)]
    replay_timeout_releases_buffered_lines,
    |link| {
        let p = Harness::prepare();
        let sid = uuid(0x5e55_0006);
        plant_source(&p, &sid);
        let marker = p.root.join("resume.marker");
        let resume = format!("--resume={sid}");
        let mut h = p.spawn_on(
            link,
            "local-scratch",
            &[&resume],
            &[("FAKE_RESUME_FAIL_ONCE", path_str(&marker)), ("FAKE_IGNORE_CONTROL_GEN", "2"), ("AI_ENV_BRIDGE_LAB_REPLAY_DEADLINE_MS", "500")],
        );
        let t = Instant::now();
        let init_id = h.send_initialize();
        let failed = h.expect_out(|v| is_response_to(v, &init_id), T);
        eprintln!("replay_timeout_releases_buffered_lines ({link:?}): initialize -> error answer {} ms (deadline 500 ms after the respawn)", t.elapsed().as_millis());
        // Far below the 15 s default: a pump that ignores the knob fails here.
        let started = if link.is_remote() { "the remote spawn started gen=2" } else { "child spawned gen=2" };
        let (from, to) = (h.logged_at(started), h.logged_at("respawned child did not answer the replay within 500ms"));
        assert!(matches!((from, to), (Some(from), Some(to)) if to - from < 10_000), "generation 2 started at {from:?}, its deadline ended at {to:?}\n{}", h.wrapper_log());
        assert_eq!(failed["response"]["subtype"], "error", "{failed}");
        let err = failed["response"]["error"].as_str().unwrap_or_default();
        assert!(err.contains("respawned child did not answer"), "{failed}");
        let timeouts = h.audit_events("replay_timeout");
        assert_eq!(timeouts.len(), 1, "{:#?}", h.audit_rows());
        // Host input flows: a user line sent now reaches generation 2 and is answered.
        let u = h.send_user("released");
        h.expect_out(|v| is_result_for(v, &u), T);
        let line = h.sent.last().unwrap().clone();
        assert!(h.stdin_of(2).contains(&line), "{:#?}", h.stdin_log());
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        assert_eq!(status.code(), Some(0), "{}", h.transcript());
        assert_eq!(h.out_matching(|v| is_response_to(v, &init_id)).len(), 1, "one (error) answer only\n{}", h.transcript());
        assert_eq!(h.spawn_count(), 2, "{}", h.transcript());
        h.assert_remote_end(link);
    }
);

/// A scratch child never sees the Mac's secure-storage override, its config
/// dir is a fresh name under `state/scratch` marked with the wrapper's pid
/// while the session runs, and an invocation that never registered a session
/// (no user line) leaves no scratch dir behind. Local only (no scratch dir
/// on the remote link): the VM's environment is the allowlist,
/// `remote::env`'s `the_vm_env_is_the_allowlist_plus_the_wrapper_names`.
#[test]
fn scratch_child_env_is_confined() {
    let mut h = Harness::spawn("local-scratch", &[], &[("CLAUDE_SECURESTORAGE_CONFIG_DIR", "/x")]);
    h.send_initialize();
    h.expect_out(is_init, T);
    let env = h.env_log();
    assert_eq!(env.len(), 1, "{env:#?}");
    assert_eq!(env_log_field(&env[0], "SECURESTORAGE"), Some("absent"), "CLAUDE_SECURESTORAGE_CONFIG_DIR must be removed from the child's env: {}", env[0]);
    let (dir, name) = gen1_scratch(&h);
    assert!(registry::is_uuid(&name), "a fresh uuid names the scratch dir: {name}");
    // While the session runs.
    assert_eq!(SCRATCH_OWNER_FILE, ".ai-env-owner");
    let owner = std::fs::read_to_string(dir.join(SCRATCH_OWNER_FILE)).unwrap_or_else(|e| panic!("no owner file in {} while the session runs: {e}", dir.display()));
    assert_eq!(owner.trim(), h.pid().to_string(), "the owner file holds the wrapper's pid");
    assert_eq!(registry::scratch_owner(&dir), Some(h.pid()));
    assert_eq!(mode_of(&dir), 0o700, "{}", dir.display());
    h.close_stdin();
    let (status, _) = h.wait(EXIT);
    let transcript = h.transcript();
    assert_eq!(status.code(), Some(0), "{transcript}");
    assert!(!dir.exists(), "the fresh scratch dir of an unregistered invocation is removed: {}", dir.display());
    assert!(h.scratch_names().is_empty(), "nothing left under state/scratch: {:?}", h.scratch_names());
    assert!(h.registry_files().is_empty(), "{:#?}", h.registry_files());
    assert!(h.err_text().contains("local-scratch without CLAUDE_CODE_OAUTH_TOKEN"), "{transcript}");
}

/// A registered session's fresh-named scratch dir is renamed to the session
/// id at the end (so `session forget` and a later `--resume` find it) and
/// loses its owner mark. Local only: the remote link has no scratch dir.
#[test]
fn scratch_dir_is_renamed_to_the_session_id() {
    let mut h = Harness::spawn("local-scratch", &[], &[]);
    h.send_initialize();
    h.expect_out(is_init, T);
    let u = h.send_user("name my scratch dir");
    h.expect_out(|v| is_result_for(v, &u), T);
    let (fresh, name) = gen1_scratch(&h);
    assert!(registry::is_uuid(&name), "{name}");
    assert_eq!(registry::scratch_owner(&fresh), Some(h.pid()), "the owner file holds the wrapper's pid while the session runs");
    h.close_stdin();
    let (status, _) = h.wait(EXIT);
    let transcript = h.transcript();
    assert_eq!(status.code(), Some(0), "{transcript}");
    let sid = fake_fixed_sid();
    assert_ne!(name, sid);
    assert_eq!(h.scratch_names(), vec![sid.clone()], "exactly <scratch>/<session id>\n{transcript}");
    let dir = h.scratch_dir(&sid);
    assert!(!fresh.exists(), "the fresh name is gone: {}", fresh.display());
    assert_eq!(mode_of(&dir), 0o700, "{}", dir.display());
    assert!(std::fs::symlink_metadata(dir.join(SCRATCH_OWNER_FILE)).is_err(), "no owner file after the session");
    let row = &h.registry_rows()[0];
    assert_eq!(toml_str(row, "session_id"), sid);
    assert_eq!(toml_str(row, "scratch_dir"), path_str(&dir), "the row records the final scratch dir");
    assert_eq!(toml_str(row, "status"), "closed");
}

/// The pre-spawn seed never overwrites a scratch transcript at least as long
/// as the Mac's copy (it may hold entries the Mac copy lacks). Local only:
/// on the remote link (S9) a VM that holds the committed prefix, longer or
/// not, keeps its copy (`tests/workspace.rs`'s
/// `transcript::the_transcript_is_restored_only_when_the_vm_lacks_it`).
#[test]
fn prespawn_seed_never_shrinks_the_scratch_copy() {
    let p = Harness::prepare();
    let sid = uuid(0x5e55_0007);
    let (planted, _) = plant_source(&p, &sid);
    let mac_before = std::fs::read(&planted).unwrap();
    let scratch_dir = p.root.join("bridge").join("state").join("scratch").join(&sid);
    let project = scratch_dir.join("projects").join(p.slug());
    mkdir_0700(&project);
    let mut longer = mac_before.clone();
    longer.extend_from_slice(format!(r#"{{"type":"user","uuid":"{}","sessionId":"{sid}","message":{{"role":"user","content":"only in scratch"}}}}"#, uuid(0x1003)).as_bytes());
    longer.push(b'\n');
    let scratch_file = project.join(format!("{sid}.jsonl"));
    std::fs::write(&scratch_file, &longer).unwrap();
    let resume = format!("--resume={sid}");
    let mut h = p.spawn("local-scratch", &[&resume], &[]);
    h.send_initialize();
    h.expect_out(is_init, T);
    let u = h.send_user("resume from scratch");
    h.expect_out(|v| is_result_for(v, &u), T);
    h.close_stdin();
    let (status, _) = h.wait(EXIT);
    let transcript = h.transcript();
    assert_eq!(status.code(), Some(0), "{transcript}");
    assert_eq!(std::fs::read(&scratch_file).unwrap(), longer, "the longer scratch copy is unchanged");
    assert_eq!(std::fs::read(&planted).unwrap(), mac_before, "the Mac copy is unchanged");
    assert_eq!(h.spawn_count(), 1, "{transcript}");
    assert!(seed_rows(&h).is_empty(), "{:#?}", h.audit_rows());
    assert_eq!(h.scratch_names(), vec![sid.clone()]);
    assert!(std::fs::symlink_metadata(scratch_dir.join(SCRATCH_OWNER_FILE)).is_err(), "no owner file after the session");
}

on_links!(
    /// `/clear`: a later init with a DIFFERENT session id in the same process
    /// closes the current registry row and opens one for the new id.
    clear_starts_a_new_registry_row,
    |link| {
        let mut h = Harness::spawn_on(link, "local-child", &[], &[("FAKE_NEW_SESSION_AFTER", "1")]);
        let (first, second) = (fake_fixed_sid(), fake_clear_sid());
        h.send_initialize();
        h.expect_out(is_init, T);
        let u1 = h.send_user("before /clear");
        h.expect_out(|v| is_result_for(v, &u1), T);
        let u2 = h.send_user("after /clear");
        h.expect_out(|v| is_result_for(v, &u2), T);
        let names: Vec<String> = h.registry_files().into_iter().map(|(n, _)| n).collect();
        assert_eq!(names.len(), 2, "one row per session id while the second one runs: {names:?}\n{}", h.transcript());
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        let transcript = h.transcript();
        assert_eq!(status.code(), Some(0), "{transcript}");
        let inits: Vec<String> = h.out_matching(is_init).iter().map(|v| v["session_id"].as_str().unwrap_or_default().to_string()).collect();
        assert_eq!(inits, vec![first.clone(), second.clone()], "{transcript}");
        let files = h.registry_files();
        let mut want = vec![format!("{first}.toml"), format!("{second}.toml")];
        want.sort();
        assert_eq!(files.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>(), want, "{files:#?}");
        for ((name, text), row) in files.iter().zip(h.registry_rows()) {
            let id = toml_str(&row, "session_id");
            assert_eq!(format!("{id}.toml"), *name, "{text}");
            assert_eq!(toml_str(&row, "status"), "closed", "{text}");
            assert_eq!(toml_str(&row, "transcript_rel"), format!("{}/{id}.jsonl", h.slug()), "{text}");
        }
        let last = h.registry_rows().into_iter().find(|r| toml_str(r, "session_id") == second).expect("the second row");
        assert_eq!(toml_int(&last, "exit"), 0, "the row open at the end gets the exit code");
        h.assert_remote_end(link);
    }
);

/// Every file under a directory, recursively.
fn all_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            match e.file_type() {
                Ok(t) if t.is_dir() => out.extend(all_files(&p)),
                Ok(t) if t.is_file() => out.push(p),
                _ => {}
            }
        }
    }
    out
}

/// The first 8 hex digits of `text`'s sha256: what the fake's token log keeps.
fn sha8(text: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(text.as_bytes()))[..8].to_string()
}

/// What a run on the remote link holds that none of its records may: the
/// setup-token the rig's green world sealed (past its `sk-ant-oat01-`
/// prefix) and the runtime key's secret, each with its name. The rig is the
/// shim feature's; without it a twin that panics, as the harness's helpers.
#[cfg(feature = "shim")]
fn remote_secrets(h: &Harness) -> Vec<(&'static str, String)> {
    let token = h.rig().token();
    vec![("the sealed setup-token", token.strip_prefix("sk-ant-oat01-").unwrap_or(token).to_string()), ("the runtime key", common::green_world::runtime_key_secret())]
}

#[cfg(not(feature = "shim"))]
fn remote_secrets(_h: &Harness) -> Vec<(&'static str, String)> {
    panic!("the remote link needs the shim feature: on_links! builds its remote half only with it");
}

on_links!(
    /// Invariant (1) of the plan (§2.8) for everything S2 writes: the OAuth
    /// token in the child's environment and an API key inside the host's MCP and
    /// flag-settings requests never reach wrapper.log (even at trace level), the
    /// census, audit.jsonl or the registry — the only secret-bearing inputs S2
    /// sees. On the remote link the same holds for every record of the remote
    /// session (its VM and workspace rows, the agent transport's trace at
    /// `AI_ENV_BRIDGE_TRACE=2`, its frames file included), none of which
    /// holds the session's own secrets either (the sealed setup-token, the
    /// runtime key), and Cursor's token never reaches the VM: its CLI runs
    /// on the sealed token, on fd 3, with no `CLAUDE_CODE_OAUTH_TOKEN` in
    /// its environment.
    secrets_never_reach_the_log_census_audit_or_registry,
    |link| {
        let token = common::temp_values::anthropic_token("oat01", 40);
        let api_key = common::temp_values::temp_secret("proj");
        let p = Harness::prepare();
        let token_log = p.root.join("token.log").display().to_string();
        let mut envs = vec![("CLAUDE_CODE_OAUTH_TOKEN", token.as_str()), ("RUST_LOG", "ai_env_cli=trace"), ("FAKE_OAUTH_REFRESH", "1")];
        if link.is_remote() {
            envs.push(("FAKE_TOKEN_LOG", token_log.as_str()));
            // The wrapper's trace (conn.rs): a line per frame in wrapper.log, every frame, masked, in logs/frames-<pid>.jsonl.
            envs.push(("AI_ENV_BRIDGE_TRACE", "2"));
        }
        let mut h = p.spawn_on(link, "local-child", &[], &envs);
        h.send_initialize();
        h.send_control("mcp_set_servers", &format!(r#"{{"servers":{{"x":{{"type":"stdio","command":"c","env":{{"OPENAI_API_KEY":"{api_key}"}}}}}}}}"#));
        h.send_control("apply_flag_settings", &format!(r#"{{"settings":{{"env":{{"SOME_KEY":"{api_key}"}},"model":"claude-x"}}}}"#));
        let u = h.send_user(&format!("the key is {api_key} and the token {token}"));
        h.expect_out(|v| is_result_for(v, &u), T);
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        assert_eq!(status.code(), Some(0), "{}", h.transcript());
        let files = all_files(&h.bridge());
        let names: Vec<String> = files.iter().map(|p| p.display().to_string()).collect();
        for want in ["wrapper.log", "census.jsonl", "audit.jsonl"] {
            assert!(names.iter().any(|n| n.ends_with(want)), "{want} was written: {names:#?}");
        }
        assert!(names.iter().any(|n| n.ends_with(".toml") && n.contains("sessions")), "a registry row was written: {names:#?}");
        if link.is_remote() {
            let traced = files.iter().zip(&names).any(|(f, n)| n.contains("/logs/frames-") && n.ends_with(".jsonl") && std::fs::metadata(f).is_ok_and(|m| m.len() > 0));
            assert!(traced, "the agent transport's frames file was written, not empty: {names:#?}");
        }
        let own = if link.is_remote() { remote_secrets(&h) } else { Vec::new() };
        for f in &files {
            let text = String::from_utf8_lossy(&std::fs::read(f).unwrap()).into_owned();
            assert!(!text.contains(&token), "the OAuth token reached {}", f.display());
            assert!(!text.contains(&api_key), "the API key reached {}", f.display());
            for (what, secret) in &own {
                assert!(!text.contains(secret.as_str()), "{what} reached {}", f.display());
            }
        }
        assert!(h.wrapper_log().contains("TRACE") || h.wrapper_log().contains("DEBUG"), "the log ran at a verbose level");
        if link.is_remote() {
            let logged = std::fs::read_to_string(&token_log).unwrap_or_else(|e| panic!("the VM's CLI logged no token line ({e})\n{}", h.transcript()));
            let line = logged.lines().next().unwrap_or_default();
            assert_eq!((env_log_field(line, "source"), env_log_field(line, "fdvar"), env_log_field(line, "envvar")), (Some("fd"), Some("3"), Some("absent")), "the sealed token on fd 3, nothing in the environment: {line}");
            assert_ne!(env_log_field(line, "sha8"), Some(sha8(&token).as_str()), "Cursor's token reached the VM: {line}");
        }
        h.assert_remote_end(link);
    }
);

on_links!(
    /// S12 (T, plans/s12-contracts.md §T8.2): a named session's CLI announces its name at its start
    /// (`FAKE_TITLE`, the CLI's `session_title_changed`): the host gets the frame byte for byte, before the
    /// init, and the row takes it, `custom`. The host's `generate_session_title` (its `description` the user's
    /// prompt) gets the fake's answer byte for byte, which does not replace the rename, and no file under the
    /// bridge root holds the prompt. On the remote link the chat's view on this Mac also ends with ai-env's own
    /// `custom-title` line naming it (the code-out trigger's title step), so a reload keeps the name (Bug 1).
    a_session_title_reaches_the_row,
    |link| {
        let p = Harness::prepare();
        let mut h = p.spawn_on(link, "local-child", &[], &[("FAKE_TITLE", "Harbour-s12 named"), ("FAKE_AI_TITLE", "Generated name")]);
        h.send_initialize();
        let init = h.expect_out(is_init, T);
        let sid = init["session_id"].as_str().expect("the session id").to_string();
        let gen: u64 = h.env_log().iter().find_map(|l| l.strip_prefix("gen ").and_then(|r| r.strip_suffix(" title startup")).and_then(|g| g.parse().ok())).unwrap_or_else(|| panic!("the fake's startup title: {:?}", h.env_log()));
        let frame = common::fake_title_frame("Harbour-s12 named", 0, gen, &sid);
        let frame_at = h.seen_out.iter().position(|l| *l == frame).unwrap_or_else(|| panic!("the title frame byte for byte\n{}", h.transcript()));
        let init_at = h.seen_out.iter().position(|l| serde_json::from_str::<Value>(l).is_ok_and(|v| is_init(&v))).expect("the init line");
        assert!(frame_at < init_at, "the frame before the init\n{}", h.transcript());
        let u = h.send_user("name the chat");
        h.expect_out(|v| is_result_for(v, &u), T);
        // The remote link: the trigger's first transcript step writes the chat's (placeholder) view, then the title.
        let view = h.prepared.mac_projects().join(h.slug()).join(format!("{sid}.jsonl"));
        let line = ai_env_cli::bridge::title::custom_title_line(&sid, "Harbour-s12 named");
        if link.is_remote() {
            h.wait_until("the view ends with ai-env's line", T, |_| std::fs::read(&view).is_ok_and(|b| b.ends_with(&line)));
        }
        let id = h.send_control("generate_session_title", r#"{"description":"Harbour prompt words","persist":true}"#);
        h.expect_out(|v| is_response_to(v, &id), T);
        let answer = format!(r#"{{"type":"control_response","response":{{"subtype":"success","request_id":"{id}","response":{{"title":"Generated name"}}}}}}"#);
        assert!(h.seen_out.contains(&answer), "the fake's answer byte for byte\n{}", h.transcript());
        // The pump writes the row before the answer reaches the host: the rename still names it then, on either link
        // (on the remote one before the view's title could restore it, P9).
        let rows = h.registry_rows();
        let row = rows.iter().find(|r| r.get("session_id").and_then(toml::Value::as_str) == Some(sid.as_str())).unwrap_or_else(|| panic!("the session's row: {rows:#?}"));
        assert_eq!((toml_str(row, "title"), toml_str(row, "title_source")), ("Harbour-s12 named", "custom"), "the answer left the rename");
        h.close_stdin();
        let (status, _) = h.wait(EXIT);
        assert_eq!(status.code(), Some(0), "{}", h.transcript());
        let rows = h.registry_rows();
        let row = rows.iter().find(|r| r.get("session_id").and_then(toml::Value::as_str) == Some(sid.as_str())).unwrap_or_else(|| panic!("the session's row: {rows:#?}"));
        assert_eq!((toml_str(row, "title"), toml_str(row, "title_source"), toml_str(row, "status")), ("Harbour-s12 named", "custom", "closed"), "the answer did not replace the rename");
        let holding: Vec<PathBuf> = all_files(&h.bridge()).into_iter().filter(|f| String::from_utf8_lossy(&std::fs::read(f).unwrap_or_default()).contains("Harbour prompt words")).collect();
        assert!(holding.is_empty(), "the prompt reached {holding:?}");
        if link.is_remote() {
            let bytes = std::fs::read(&view).unwrap_or_else(|e| panic!("the chat's view {}: {e}", view.display()));
            assert!(bytes.starts_with(ai_env_cli::wire::view::VIEW_MARK_PREFIX.as_bytes()), "a marked view");
            assert!(bytes.ends_with(&line), "the view still ends with ai-env's line: {}", String::from_utf8_lossy(&bytes));
            assert_eq!(ai_env_cli::bridge::view::custom_titles(&bytes), std::slice::from_ref(&line), "one rename line");
        }
        h.assert_remote_end(link);
    }
);

/// The fake's `FAKE_LIFECYCLE=1` against what claude 2.1.358 did with an agent's lines (the lab, 27 and 28 December
/// 2026): the messenger's tests are worth what this fake is. Each test is one of the lab's steps, the frames in the
/// order seen there.
mod lifecycle {
    use super::T;
    use serde_json::{json, Value};
    use std::io::{BufRead as _, Write as _};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::mpsc::{channel, Receiver};

    const OURS: &str = "ai-env-messenger";

    /// The fake alone, no wrapper before it.
    struct Claude {
        child: Child,
        stdin: ChildStdin,
        lines: Receiver<Value>,
        dir: tempfile::TempDir,
    }

    impl Drop for Claude {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// An owner's line and an agent's.
    fn owner(uuid: &str, text: &str) -> Value {
        json!({"type": "user", "uuid": uuid, "session_id": "", "parent_tool_use_id": null, "message": {"role": "user", "content": [{"type": "text", "text": text}]}})
    }

    fn agent(uuid: &str, text: &str) -> Value {
        let mut line = owner(uuid, &json!({"message_from_agent": "lead", "text": text}).to_string());
        line["isSynthetic"] = json!(true);
        line["client_composed"] = json!(true);
        line
    }

    fn ask(id: &str, request: Value) -> Value {
        json!({"type": "control_request", "request_id": id, "request": request})
    }

    fn tool_end() -> Value {
        json!({"type": "fake_tool_end"})
    }

    /// What a frame says, in a few words; none for an answer the test gave itself.
    fn short(v: &Value) -> String {
        let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
        match v["type"].as_str().unwrap_or_default() {
            "command_lifecycle" => format!("{} {}{}", text(&v["state"]), text(&v["command_uuid"]), if v["idle"] == true { " idle" } else { "" }),
            "system" => text(&v["subtype"]),
            "user" if v["isReplay"] == true => format!("echo {}{}", text(&v["uuid"]), if v["isSynthetic"] == true { " synthetic" } else { "" }),
            "user" if v["message"]["content"][0]["type"] == "tool_result" => format!("tool_result{}", if v["message"]["content"][0]["is_error"] == true { " error" } else { "" }),
            "user" => text(&v["message"]["content"][0]["text"]),
            "assistant" if v["message"]["content"][0]["type"] == "tool_use" => format!("tool_use {}", text(&v["message"]["content"][0]["name"])),
            "assistant" => "says".to_string(),
            "result" => {
                assert_eq!(v["user_message_uuids"].as_array().and_then(|a| a.last()), v.get("user_message_uuid"), "{v}");
                let names: Vec<String> = v["user_message_uuids"].as_array().unwrap().iter().map(&text).collect();
                format!("result {} {}[{}]", text(&v["subtype"]), if v["is_error"] == true { "error " } else { "" }, names.join(" "))
            }
            "control_request" if v["request"]["subtype"] == "mcp_message" => format!("asks {} {}", text(&v["request"]["server_name"]), text(&v["request"]["message"]["method"])),
            "control_request" => format!("asks {}", text(&v["request"]["subtype"])),
            "control_response" => format!("answer {} {}", text(&v["response"]["request_id"]), v["response"].get("response").or(v["response"].get("error")).unwrap_or(&Value::Null)),
            other => other.to_string(),
        }
    }

    impl Claude {
        fn start(args: &[&str], envs: &[(&str, &str)]) -> Claude {
            let dir = tempfile::tempdir().unwrap();
            let fake = dir.path().join("claude");
            super::common::program::install_fake(super::common::FAKE_V2, &fake);
            let mut child = Command::new(&fake)
                .args(args)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("HOME", dir.path())
                .env("CLAUDE_CONFIG_DIR", dir.path().join("config"))
                .env("FAKE_LIFECYCLE", "1")
                .envs(envs.iter().copied())
                .current_dir(dir.path())
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let out = std::io::BufReader::new(child.stdout.take().unwrap());
            let (tx, lines) = channel();
            std::thread::spawn(move || {
                for line in out.lines().map_while(Result::ok) {
                    let frame = serde_json::from_str(&line).unwrap_or_else(|e| panic!("not JSON ({e}): {line}"));
                    if tx.send(frame).is_err() {
                        return;
                    }
                }
            });
            Claude { stdin: child.stdin.take().unwrap(), child, lines, dir }
        }

        fn put(&mut self, lines: &[Value]) {
            let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
            self.stdin.write_all(text.as_bytes()).unwrap();
        }

        fn next(&mut self) -> Value {
            self.lines.recv_timeout(T).expect("a frame")
        }

        /// The next frames are these, and nothing between them.
        fn gives(&mut self, want: &[&str]) {
            let got: Vec<String> = want.iter().map(|_| short(&self.next())).collect();
            assert_eq!(got, want);
        }

        /// Nothing more comes: the answer to a last question is the next frame.
        fn silent(&mut self) {
            self.put(&[ask("last", json!({"subtype": "cancel_async_message", "message_uuid": "nobody's"}))]);
            self.gives(&[r#"answer last {"cancelled":false}"#]);
        }
    }

    #[test]
    fn a_line_that_starts_a_turn_is_completed_after_its_result_and_only_the_owners_is_echoed() {
        let mut c = Claude::start(&[], &[]);
        c.put(&[owner("o1", "hello")]);
        c.gives(&["queued o1", "started o1"]);
        let init = c.next();
        assert!(init["subtype"] == "init" && init["capabilities"].as_array().unwrap().contains(&json!("msg_lifecycle_v1")), "{init}");
        c.gives(&["echo o1", "says", "result success [o1]", "completed o1"]);
        c.put(&[agent("a2", "hello")]);
        c.gives(&["queued a2", "started a2", "init", "says", "result success [a2]", "completed a2"]);
        c.silent();
    }

    #[test]
    fn a_line_taken_in_the_middle_is_completed_before_the_result_and_the_result_never_names_an_agents() {
        let mut c = Claude::start(&[], &[]);
        c.put(&[agent("a9", "FAKE-TOOL")]);
        c.gives(&["queued a9", "started a9", "init", "tool_use Bash"]);
        c.put(&[agent("a9b", "more")]);
        c.gives(&["queued a9b"]);
        c.put(&[tool_end()]);
        c.gives(&["tool_result", "echo a9b synthetic", "started a9b", "says", "completed a9b", "result success [a9]", "completed a9"]);

        // The owner's is named, last; so is it beside an agent's.
        c.put(&[agent("a8", "FAKE-TOOL")]);
        c.gives(&["queued a8", "started a8", "init", "tool_use Bash"]);
        c.put(&[owner("o8", "second"), agent("a8b", "third"), tool_end()]);
        c.gives(&["queued o8", "queued a8b", "tool_result", "echo o8", "started o8", "echo a8b synthetic", "started a8b"]);
        c.gives(&["says", "completed o8", "completed a8b", "result success [a8 o8]", "completed a8"]);

        // Taken in the middle, it is completed long before the turn ends.
        c.put(&[owner("o10", "FAKE-TOOL"), agent("a10", "FAKE-TOOL"), tool_end()]);
        c.gives(&["queued o10", "started o10", "init", "echo o10", "tool_use Bash", "queued a10", "tool_result", "echo a10 synthetic", "started a10", "tool_use Bash", "completed a10"]);
        c.silent();
        c.put(&[tool_end()]);
        c.gives(&["tool_result", "says", "result success [o10]", "completed o10"]);
    }

    #[test]
    fn a_stop_ends_the_turn_and_what_waits_starts_at_once_each_alone() {
        let mut c = Claude::start(&[], &[]);
        c.put(&[agent("a13", "FAKE-TOOL"), owner("o13", "third"), agent("a13b", "fourth"), ask("stop3", json!({"subtype": "interrupt"}))]);
        c.gives(&["queued a13", "started a13", "init", "tool_use Bash", "queued o13", "queued a13b", r#"answer stop3 {"still_queued":["o13","a13b"]}"#]);
        c.gives(&["tool_result error", "[Request interrupted by user for tool use]", "result error_during_execution error [a13]", "cancelled a13"]);
        c.gives(&["started o13", "init", "echo o13", "says", "result success [o13]", "completed o13"]);
        c.gives(&["started a13b", "init", "says", "result success [a13b]", "completed a13b"]);

        // With cancel_queued they do not start.
        c.put(&[owner("o7", "FAKE-TOOL"), agent("a7", "x"), ask("stop2", json!({"subtype": "interrupt", "cancel_queued": true}))]);
        c.gives(&["queued o7", "started o7", "init", "echo o7", "tool_use Bash", "queued a7", "cancelled a7", r#"answer stop2 {"cancelled":["a7"],"still_queued":[]}"#]);
        c.gives(&["tool_result error", "[Request interrupted by user for tool use]", "result error_during_execution error [o7]", "cancelled o7 idle"]);
        c.silent();
    }

    #[test]
    fn a_waiting_line_is_taken_back_also_right_before_the_stop_and_its_uuid_is_used_up() {
        let mut c = Claude::start(&[], &[]);
        let cancel = |id: &str, uuid: &str| ask(id, json!({"subtype": "cancel_async_message", "message_uuid": uuid}));
        c.put(&[agent("a14", "FAKE-TOOL"), agent("a14b", "x"), agent("a14c", "y"), cancel("c1", "a14b"), ask("stop4", json!({"subtype": "interrupt"}))]);
        c.gives(&["queued a14", "started a14", "init", "tool_use Bash", "queued a14b", "queued a14c", "cancelled a14b", r#"answer c1 {"cancelled":true,"message_uuid":"a14b"}"#]);
        c.gives(&[r#"answer stop4 {"still_queued":["a14c"]}"#, "tool_result error", "[Request interrupted by user for tool use]", "result error_during_execution error [a14]", "cancelled a14"]);
        c.gives(&["started a14c", "init", "says", "result success [a14c]", "completed a14c"]);
        // Taken, or unknown.
        c.put(&[cancel("c2", "a14c"), cancel("c3", "a14b")]);
        c.gives(&[r#"answer c2 {"cancelled":false}"#, r#"answer c3 {"cancelled":false}"#]);
        // The same uuid again is echoed and never carried out; a fresh one is.
        c.put(&[agent("a14b", "x")]);
        c.gives(&["echo a14b"]);
        c.silent();
        c.put(&[agent("a16", "x")]);
        c.gives(&["queued a16", "started a16", "init", "says", "result success [a16]", "completed a16"]);
    }

    /// Answers the fake's question to a server; the fake sends the answer back.
    fn answers(c: &mut Claude, asked: &Value, result: Value) {
        let id = asked["request_id"].as_str().unwrap();
        let rpc = json!({"jsonrpc": "2.0", "id": asked["request"]["message"]["id"], "result": result});
        c.put(&[json!({"type": "control_response", "response": {"subtype": "success", "request_id": id, "response": {"mcp_response": rpc}}})]);
        assert_eq!(short(&c.next()), format!("answer {id} {}", json!({"mcp_response": rpc})), "every answer comes back");
    }

    #[test]
    fn a_server_of_the_initialize_is_asked_for_its_tools_and_calls_reach_it_in_the_middle_of_a_turn() {
        let mut c = Claude::start(&[], &[]);
        c.put(&[ask("i1", json!({"subtype": "initialize", "sdkMcpServers": ["claude-vscode", OURS]}))]);
        assert_eq!(short(&c.next()), "asks claude-vscode initialize");
        let first = c.next();
        assert_eq!(short(&first), "asks ai-env-messenger initialize");
        assert!(short(&c.next()).starts_with("answer i1 "));
        answers(&mut c, &first, json!({"capabilities": {"tools": {}}}));
        let initialized = c.next();
        assert_eq!(short(&initialized), "asks ai-env-messenger notifications/initialized");
        assert!(initialized["request"]["message"].get("id").is_none(), "a notification");
        c.gives(&["asks ai-env-messenger tools/list"]);
        answers(&mut c, &initialized, json!({}));

        // A call holds the turn until its answer; the sign of life comes meanwhile.
        c.put(&[agent("a2", r#"FAKE-CALL ai-env-messenger/send {"to":"lead","text":"done"}"#)]);
        c.gives(&["queued a2", "started a2", "init", "tool_use mcp__ai-env-messenger__send"]);
        let call = c.next();
        assert_eq!(call["request"]["message"]["params"]["name"], "send");
        assert_eq!(call["request"]["message"]["params"]["arguments"], json!({"to": "lead", "text": "done"}));
        c.put(&[ask("alive", json!({"subtype": "mcp_status"}))]);
        let alive = c.next();
        assert_eq!(alive["response"]["response"]["mcpServers"][1]["name"], OURS, "{alive}");
        assert_eq!(alive["response"]["response"]["mcpServers"][1]["status"], "connected");
        answers(&mut c, &call, json!({"content": [{"type": "text", "text": "stored, number 17"}]}));
        c.gives(&["tool_result", "says", "result success [a2]", "completed a2"]);

        // A call that a Stop ended: its late answer is no other tool's.
        c.put(&[owner("o3", r#"FAKE-CALL ai-env-messenger/inbox {}"#)]);
        c.gives(&["queued o3", "started o3", "init", "echo o3", "tool_use mcp__ai-env-messenger__inbox"]);
        let late = c.next();
        c.put(&[ask("stop", json!({"subtype": "interrupt"}))]);
        c.gives(&[r#"answer stop {"still_queued":[]}"#, "tool_result error", "[Request interrupted by user for tool use]", "result error_during_execution error [o3]", "cancelled o3 idle"]);
        answers(&mut c, &late, json!({"content": []}));
        c.silent();

        c.put(&[ask("odd", json!({"subtype": "no_such_thing"}))]);
        c.gives(&[r#"answer odd "Unsupported control request subtype: no_such_thing""#]);
    }

    #[test]
    fn a_new_list_of_servers_without_ours_takes_its_tools_away_and_with_it_brings_them_back() {
        let sdk = |names: &[&str]| -> Value { names.iter().map(|n| ((*n).to_string(), json!({"type": "sdk", "name": n}))).collect::<serde_json::Map<_, _>>().into() };
        let mut c = Claude::start(&[], &[]);
        c.put(&[ask("i1", json!({"subtype": "initialize", "sdkMcpServers": [OURS]}))]);
        assert_eq!(short(&c.next()), "asks ai-env-messenger initialize");
        c.next();
        c.put(&[ask("s1", json!({"subtype": "mcp_set_servers", "servers": {}}))]);
        c.gives(&[r#"answer s1 {"added":[],"errors":{},"removed":["ai-env-messenger"]}"#]);
        c.put(&[owner("o1", "FAKE-CALL ai-env-messenger/send {}")]);
        c.gives(&["queued o1", "started o1", "init", "echo o1", "tool_use mcp__ai-env-messenger__send", "tool_result error", "says", "result success [o1]", "completed o1"]);
        c.put(&[ask("s2", json!({"subtype": "mcp_set_servers", "servers": sdk(&[OURS])}))]);
        c.gives(&[r#"answer s2 {"added":["ai-env-messenger"],"errors":{},"removed":[]}"#, "asks ai-env-messenger initialize"]);
    }

    #[test]
    fn a_question_holds_the_turn_and_a_turn_can_fail_or_meet_the_limit() {
        let mut c = Claude::start(&[], &[]);
        c.put(&[agent("a5", "FAKE-ASK")]);
        c.gives(&["queued a5", "started a5", "init", "tool_use Write"]);
        let question = c.next();
        assert_eq!(short(&question), "asks can_use_tool");
        c.put(&[agent("a5b", "x")]);
        c.gives(&["queued a5b"]);
        let answer = json!({"type": "control_response", "response": {"subtype": "success", "request_id": question["request_id"], "response": {"behavior": "allow"}}});
        c.put(std::slice::from_ref(&answer));
        assert_eq!(c.next(), answer, "it comes back too");
        c.gives(&["tool_result", "echo a5b synthetic", "started a5b", "says", "completed a5b", "result success [a5]", "completed a5"]);

        c.put(&[agent("a6", "FAKE-FAIL"), agent("a7", "FAKE-LIMIT")]);
        c.gives(&["queued a6", "started a6", "init", "says", "result success error [a6]", "cancelled a6 idle"]);
        c.gives(&["queued a7", "started a7", "init", "says"]);
        let limit = c.next();
        assert_eq!((limit["is_error"].as_bool(), limit["api_error_status"].as_u64(), limit["user_message_uuids"].clone()), (Some(true), Some(429), json!(["a7"])), "{limit}");
        c.gives(&["cancelled a7 idle"]);
    }

    // ---- the hand-over against this claude ----

    use ai_env_cli::bridge::hoststate::{ChildVerdict, HostState, Swallowed};
    use ai_env_cli::bridge::messenger::chat::state::{heard, Do, Facts, HandOver, Heard, Input, Now};
    use ai_env_cli::wire::claude::{classify_child, classify_host};
    use ai_env_messenger::wire::{Delivery, Kind, State};
    use std::collections::BTreeMap;
    use std::time::Duration;

    /// What the pump does with [`HandOver`], and a relay that serves everything at once.
    struct Chat {
        c: Claude,
        /// So much later than the clock says it is for the messages.
        later: Duration,
        host: HostState,
        h: HandOver,
        texts: BTreeMap<u64, &'static str>,
        /// `17 handed`, and the texts that claude was given.
        reports: Vec<String>,
        given: Vec<String>,
        cursor: Vec<String>,
    }

    impl Chat {
        fn start() -> Chat {
            let mut n = 0;
            let fresh = Box::new(move || {
                n += 1;
                format!("own-{n}")
            });
            Chat { c: Claude::start(&[], &[]), later: Duration::ZERO, host: HostState::new(), h: HandOver::new(fresh), texts: BTreeMap::new(), reports: vec![], given: vec![], cursor: vec![] }
        }

        fn write(&mut self, line: &[u8]) {
            self.c.stdin.write_all(&[line, b"\n"].concat()).unwrap();
        }

        fn cursors(&mut self, line: &Value) {
            let line = line.to_string();
            self.host.on_host_frame(&classify_host(line.as_bytes()), line.as_bytes());
            self.write(line.as_bytes());
        }

        fn tell(&mut self, input: Input) {
            let mut inputs = vec![input];
            while let Some(input) = inputs.pop() {
                let facts = Facts { running: true, ready: true, question: !self.host.child_requests().is_empty(), lost: false, closing: false, owner_waits: self.host.owner_waits(), account: Some("a") };
                let now = Now { at: std::time::Instant::now() + self.later, unix: 1_798_000_000 };
                for what in self.h.on(now, facts, input) {
                    match what {
                        Do::Ask { id } => {
                            let line = self.host.own_status(&id);
                            self.write(&line);
                        }
                        Do::Cancel { id, uuid } => {
                            let line = self.host.own_cancel(&id, &uuid);
                            self.write(&line);
                        }
                        Do::Give { uuid, line, again } => {
                            self.host.own_line(&uuid, again);
                            self.given.push(String::from_utf8(line.to_vec()).unwrap());
                            self.write(&line);
                        }
                        Do::Retire { uuid } => assert!(self.host.retire_own(&uuid)),
                        Do::Fetch { number } => inputs.push(Input::Fetched {
                            number,
                            answer: Ok(Delivery { number, from: "lead".into(), to: vec![], kind: Kind::Text, text: self.texts[&number].into(), reply_to: None, files: vec![], stored_at: 1_798_000_000, state: Some(State::Stored), again: false }),
                        }),
                        Do::Report { number, state } => {
                            self.reports.push(format!("{number} {}", json!(state).as_str().unwrap()));
                            inputs.push(Input::Reported { number, state, answer: Ok(state) });
                        }
                        Do::Note(_) => {}
                    }
                }
            }
        }

        fn message(&mut self, number: u64, text: &'static str) {
            self.texts.insert(number, text);
            self.tell(Input::Head { number, from: "lead".into(), again: false });
        }

        /// Frames, each as the pump treats it, until `last` was the newest report.
        fn until_reported(&mut self, last: &str) {
            while self.reports.last().is_none_or(|r| r != last) {
                self.frame();
            }
        }

        fn frame(&mut self) -> Value {
            let v = self.c.next();
            let line = v.to_string();
            let frame = classify_child(line.as_bytes());
            let verdict = self.host.on_child_frame(&frame, line.as_bytes());
            if !matches!(verdict, ChildVerdict::Swallow(_)) {
                self.cursor.push(short(&v));
            }
            let own = verdict == ChildVerdict::Swallow(Swallowed::Own);
            let heard = heard(&frame, line.as_bytes()).filter(|h| own || !matches!(h, Heard::Answer { .. }));
            self.tell(heard.map_or(Input::Look, Input::Heard));
            v
        }

        fn frames_until(&mut self, last: &str) {
            while short(&self.frame()) != last {}
        }
    }

    #[test]
    fn a_message_is_confirmed_by_its_own_turn_or_by_the_turn_it_was_taken_into() {
        let mut chat = Chat::start();
        chat.message(1, "hello");
        chat.until_reported("1 confirmed");
        // Into the owner's turn, whose result does not name it.
        chat.cursors(&owner("o1", "FAKE-TOOL"));
        chat.frames_until("tool_use Bash");
        chat.message(2, "more");
        chat.until_reported("2 handed");
        chat.c.put(&[tool_end()]);
        chat.until_reported("2 confirmed");
        chat.message(3, "FAKE-FAIL");
        chat.until_reported("3 failed");
        chat.message(4, "FAKE-LIMIT");
        chat.until_reported("4 handed");
        chat.frames_until("cancelled own-8 idle");
        assert_eq!(chat.reports, ["1 handed", "1 confirmed", "2 handed", "2 confirmed", "3 handed", "3 failed", "4 handed"], "4 waits for the limit's end");
        assert!(chat.host.outstanding().is_empty(), "nothing keeps the VM awake");
        let ours: Vec<&String> = chat.cursor.iter().filter(|f| f.contains("own-") && !f.starts_with("result ")).collect();
        assert_eq!(ours, [""; 0], "Cursor sees nothing of ours but the results");
        assert!(["queued o1", "started o1", "echo o1", "result success [o1]", "completed o1"].iter().all(|f| chat.cursor.iter().any(|c| c == f)), "and all of its own: {:?}", chat.cursor);
    }

    #[test]
    fn after_a_stop_nothing_of_ours_starts_and_what_was_taken_back_comes_again_later() {
        let mut chat = Chat::start();
        chat.message(1, "FAKE-TOOL");
        chat.frames_until("tool_use Bash");
        chat.message(2, "second");
        chat.frames_until("queued own-4");
        assert_eq!(chat.reports, ["1 handed", "2 handed"]);
        chat.tell(Input::Stop);
        chat.cursors(&ask("stop", json!({"subtype": "interrupt"})));
        chat.frames_until("cancelled own-2 idle");
        assert_eq!(chat.reports, ["1 handed", "2 handed"], "the chat may be closing");
        chat.later = Duration::from_secs(2);
        chat.tell(Input::Look);
        assert_eq!(chat.reports[2..], ["1 failed"]);
        assert!(chat.host.outstanding().is_empty() && chat.given.len() == 2);
        chat.c.silent();
        chat.tell(Input::OwnerWrote);
        chat.cursors(&owner("o1", "hello"));
        chat.until_reported("2 confirmed");
        let again: Vec<bool> = chat.given.iter().map(|g| g.contains("handed over before")).collect();
        assert_eq!(again, [false, false, true]);
    }

    /// The transcript: an entry for each line, whose uuid the chat's next process knows.
    #[test]
    fn a_line_that_the_resumed_transcript_holds_is_only_echoed() {
        let mut c = Claude::start(&[], &[("FAKE_WRITE_TRANSCRIPT", "1"), ("FAKE_SPAWN_COUNT", "count")]);
        c.put(&[owner("o1", "FAKE-TOOL"), agent("a1", "x"), tool_end()]);
        c.gives(&["queued o1", "started o1", "init", "echo o1", "tool_use Bash", "queued a1", "tool_result", "echo a1 synthetic", "started a1", "says", "completed a1", "result success [o1]", "completed o1"]);
        let projects = c.dir.path().join("config/projects");
        let folder = std::fs::read_dir(&projects).unwrap().next().unwrap().unwrap().path();
        let file = std::fs::read_dir(folder).unwrap().next().unwrap().unwrap().path();
        let entries: Vec<Value> = std::fs::read_to_string(&file).unwrap().lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(entries.iter().map(|e| e["type"].as_str().unwrap()).collect::<Vec<_>>(), ["user", "assistant", "user", "user", "assistant"]);
        assert!(entries.windows(2).all(|w| w[1]["parentUuid"] == w[0]["uuid"]), "one chain: {entries:#?}");
        assert_eq!((&entries[0]["uuid"], &entries[3]["uuid"]), (&json!("o1"), &json!("a1")));

        let sid = file.file_stem().unwrap().to_str().unwrap().to_string();
        let mut again = Claude::start(&["--resume", &sid], &[("CLAUDE_CONFIG_DIR", c.dir.path().join("config").to_str().unwrap()), ("FAKE_CWD", entries[0]["cwd"].as_str().unwrap())]);
        again.put(&[agent("a1", "x")]);
        again.gives(&["echo a1"]);
        again.silent();
    }
}
