//! `ai-env lab …` as processes (plan S4 §8): the log probes over the
//! synthetic fixtures in tests/fixtures/s4 (the shim's hook-line and
//! run-report formats behind `make logs` timestamps), the CloudTrail probe
//! over the fake aws, manual rows, the catalog, and the four live probes
//! against the file-backed fake — each of which must leave no VM running.
//! S5: the two egress probes (`connector-pending ARN` over the fake's run
//! failure and echo knobs and the operator's view of the connector;
//! `dns-path`, which like `ai-env egress check` stops at the fake's refusal
//! to carry a shell unless the transcript knob stands in for it, and then
//! says whether the credential gate accepts its verdict, marking its row so
//! that it never counts as the newest verdict) and `egress check`:
//! its checks before and around that refusal, and — with the debug
//! transcript knob standing in for the shell, the fake aws serving a green
//! network (tests/fixtures/egress) and squid's log — its decision: a pass
//! records (with the DNS rule it was judged by), any failure revokes (a
//! platform reply other than the stub's empty NOERROR included), `--vm` does
//! neither; `--if-needed` never honours a pass of an earlier DNS rule;
//! github.com on the effective allowlist the network verification proved is
//! recorded, not judged, and said so — suspended, or not proved, it is
//! judged, and OPEN. S6: the agent-transport probes refuse under the fake
//! and end their VMs; a Ctrl-C during a live probe still ends every VM it
//! started (exit 3, nothing recorded), SIGTERM and SIGHUP too (exit 143), and
//! a SIGINT ignored when `lab run` started stays ignored. S8: the four
//! probes in `lab list`; the dup probes recorded only with the census
//! evidence of a remote resume; fresh-claude-json refused outside a git
//! workspace under the roots, and run end to end on the emulated platform
//! (the remote rig of `tests/common/remote.rs`: the fake API, the routed
//! endpoint, the in-process shim and its real helper, the fake claude as the
//! VM's; the shim feature only).
use super::cli::{code, stderr, stdout, World};
use crate::common::CONNECTOR;
use ai_env_cli::bridge::api::{Call, FakeFailure};
use ai_env_cli::bridge::egress::check::{denied_host, CASES, FAKE_SHELL_KNOB, FAKE_SHELL_NOTE};
use ai_env_cli::bridge::egress::{param_name, parse_extras, parse_hosts, value_sha256, EgressVerified, VerifiedRecord, DNS_RULE, EGRESS_RULE, EXTRAS_HEADER, PARAMS, SUSPENDED_HEADER};
use ai_env_cli::bridge::infra::InfraState;
use ai_env_cli::wire::time::unix_now;
use std::fs;
use std::path::{Path, PathBuf};

/// S8's shared harness: the remote rig, which fresh-claude-json's offline
/// run takes for the platform. It brings its own copy of the fake endpoint
/// (`tests/vm.rs` loads that file for the S6 tests too): the two copies'
/// types never meet.
#[cfg(feature = "shim")]
#[allow(clippy::duplicate_mod)]
#[path = "../common/mod.rs"]
mod rig;

fn fixture(name: &str) -> String {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("s4").join(name).display().to_string()
}

fn rows(w: &World, probe: &str) -> Vec<serde_json::Value> {
    let text = fs::read_to_string(w.bridge().join("lab").join("probes.jsonl")).unwrap_or_default();
    text.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).filter(|r| r["probe"] == probe).collect()
}

fn no_vm_left(w: &World) {
    let st = w.state();
    let alive: Vec<&String> = st.vms.values().filter(|v| !v.state.is_terminal()).map(|v| &v.id).collect();
    assert!(alive.is_empty(), "left running: {alive:?}");
}

#[test]
fn lab_hooks_from_log_fixture_records_9000_and_loopback() {
    let w = World::new("");
    let log = fixture("hooks.log");
    let o = w.run(&["lab", "run", "hooks-port", "--log", &log]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).contains("recorded hooks-port=9000 (expected 9000)"), "{}", stdout(&o));
    assert_eq!(rows(&w, "hooks-port")[0]["stage"], "S4");
    let o = w.run(&["lab", "run", "hooks-source-ip", "--log", &log]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(rows(&w, "hooks-source-ip")[0]["verdict"], "loopback");
    let note = rows(&w, "hooks-port")[0]["note"].as_str().unwrap().to_string();
    assert!(note.contains("run×1") && note.contains("resume×1") && !note.contains("ready"), "{note}");
}

#[test]
fn lab_run_report_fixture_records_env_and_disk() {
    let w = World::new("");
    let log = fixture("run-report.log");
    let o = w.run(&["lab", "run", "runtime-env", "--log", &log]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let r = &rows(&w, "runtime-env")[0];
    assert_eq!(r["verdict"], "aws-credentials:absent");
    assert!(r["note"].as_str().unwrap().contains("HOME=/root"), "{r}");
    let o = w.run(&["lab", "run", "disk-budget", "--log", &log]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(rows(&w, "disk-budget")[0]["verdict"], "used=300MiB total=8192MiB");
    let hooks_only = w.run(&["lab", "run", "disk-budget", "--log", &fixture("hooks.log")]);
    assert_eq!(code(&hooks_only), 1, "no run report: nothing recorded");
    assert_eq!(rows(&w, "disk-budget").len(), 1);
    assert_eq!(code(&w.run(&["lab", "run", "runtime-env"])), 2, "a log probe needs --log");
}

#[test]
fn lab_live_probes_against_the_fake_leave_no_vm() {
    let w = World::new("");
    for (probe, verdict) in [("payload-size", Some("4096=accepted 4097=rejected")), ("no-traffic-before-run", Some("health-after-run")), ("snapshot-uniqueness", Some("nonce-differs")), ("idle-policy-limits", None)] {
        let o = w.run(&["lab", "run", probe]);
        assert_eq!(code(&o), 0, "{probe}: {}\n{}", stdout(&o), stderr(&o));
        let row = rows(&w, probe).pop().unwrap();
        if let Some(v) = verdict {
            assert_eq!(row["verdict"], v, "{probe}: {row}");
        }
        assert!(row["claude"].as_str().is_some() || probe == "idle-policy-limits", "{probe}: {row}");
        no_vm_left(&w);
    }
    let idle = rows(&w, "idle-policy-limits").pop().unwrap();
    assert!(idle["verdict"].as_str().unwrap().starts_with("900=accepted"), "{idle}");
    // The snapshot pass 2 pairs the run reports of the two VMs of pass 1 (the fake's ids 5 and 6 here).
    let ids = rows(&w, "snapshot-uniqueness")[0]["note"].as_str().unwrap().split_whitespace().find_map(|t| t.strip_prefix("ids=")).unwrap().to_string();
    let text = fs::read_to_string(fixture("run-report.log")).unwrap();
    let mut ids_iter = ids.split(',');
    let (a, b) = (ids_iter.next().unwrap(), ids_iter.next().unwrap());
    let log: PathBuf = w.root().join("snap.log");
    fs::write(&log, text.replace("microvm-00000000-0000-4000-8000-000000000001", a).replace("microvm-00000000-0000-4000-8000-000000000002", b)).unwrap();
    let o = w.run(&["lab", "run", "snapshot-uniqueness", "--log", &log.display().to_string()]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let last = rows(&w, "snapshot-uniqueness").pop().unwrap();
    assert!(last["note"].as_str().unwrap().contains("boot_ids identical"), "{last}");
}

#[test]
fn lab_no_traffic_probe_measures_the_window_before_run() {
    // Live (30 Sep 2026): the endpoint answered /health from a shim that had not seen /run yet.
    let w = World::new("");
    w.update(|s| s.pre_run_health = 2);
    let o = w.run(&["lab", "run", "no-traffic-before-run"]);
    assert_eq!(code(&o), 0, "recorded, not an expectation miss: {}\n{}", stdout(&o), stderr(&o));
    let row = rows(&w, "no-traffic-before-run").pop().unwrap();
    assert_eq!(row["verdict"], "health-before-run");
    assert_eq!(row["expected"], "recorded");
    let note = row["note"].as_str().unwrap();
    // The fake answers twice without /run, then with it: the window closes within its own budget (timing-free).
    assert!(note.starts_with("first 200 without /run") && note.contains("; run_hook_seen ") && !note.contains("still false"), "{note}");
    no_vm_left(&w);
}

#[test]
fn lab_snapshot_log_pass_needs_the_live_pass_first() {
    let w = World::new("");
    let o = w.run(&["lab", "run", "snapshot-uniqueness", "--log", &fixture("run-report.log")]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(rows(&w, "snapshot-uniqueness").is_empty());
}

/// The cloudtrail-payload probe over the fake aws: one VM row, the fake on PATH, every call logged.
struct Ct {
    w: World,
    path: String,
    aws_log: PathBuf,
    id: String,
    ct: String,
    session: String,
    commit: String,
    created: String,
}

impl Ct {
    fn new() -> Ct {
        use std::os::unix::fs::PermissionsExt as _;
        let w = World::new("");
        let bin = w.root().join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fakes/aws.sh"), bin.join("aws")).unwrap();
        fs::set_permissions(bin.join("aws"), fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:/usr/bin:/bin", bin.display());
        let run = w.run(&["vm", "run", "--egress", "internet", "--json"]);
        let id = serde_json::from_str::<serde_json::Value>(&stdout(&run)).unwrap()["id"].as_str().unwrap().to_string();
        let row: toml::Value = toml::from_str(&fs::read_to_string(w.bridge().join("state/vms").join(format!("{id}.toml"))).unwrap()).unwrap();
        let s = |k: &str| row[k].as_str().unwrap().to_string();
        let (ct, session, commit, created) = (s("client_token"), s("session_token"), s("commit"), s("created"));
        let aws_log = w.root().join("aws.log");
        Ct { w, path, aws_log, id, ct, session, commit, created }
    }

    fn write(&self, name: &str, doc: serde_json::Value) -> PathBuf {
        let p = self.w.root().join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, doc.to_string()).unwrap();
        p
    }

    fn lab(&self, env: &[(&str, &Path)], log: Option<&Path>) -> std::process::Output {
        let mut args = vec!["lab", "run", "cloudtrail-payload", self.id.as_str()];
        let log_arg = log.map(|p| p.display().to_string());
        if let Some(l) = &log_arg {
            args.extend(["--log", l.as_str()]);
        }
        let mut c = self.cmd(&args);
        for (k, v) in env {
            c.env(k, v);
        }
        c.output().unwrap()
    }

    /// `ai-env <args>` with the fake aws first on PATH, its calls logged, run
    /// as `ai-env as ops` leaves it (S8 operators: the ops key and its marker).
    fn cmd(&self, args: &[&str]) -> std::process::Command {
        let mut c = self.w.cmd(args);
        c.env("PATH", &self.path).env("FAKE_AWS_LOG", &self.aws_log).envs(crate::aws_keys::identity_env("ops", crate::aws_keys::OPS_TAIL));
        c
    }

    fn rows(&self) -> Vec<serde_json::Value> {
        rows(&self.w, "cloudtrail-payload")
    }

    /// The aws calls since the last `reset_calls`.
    fn calls(&self) -> String {
        fs::read_to_string(&self.aws_log).unwrap_or_default()
    }

    fn reset_calls(&self) {
        let _ = fs::remove_file(&self.aws_log);
    }

    /// A channel's get-channel document under FAKE_AWS_CHANNEL_DIR, named by the ARN's last segment.
    fn channel(&self, dir: &str, last: &str, doc: serde_json::Value) -> String {
        let arn = format!("arn:aws:cloudtrail:eu-central-1:123456789012:channel/{last}");
        let mut doc = doc;
        doc["ChannelArn"] = serde_json::json!(arn);
        self.write(&format!("{dir}/{last}.json"), doc);
        arn
    }
}

fn data_selectors() -> serde_json::Value {
    serde_json::json!([{"Name": "microvm", "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]}, {"Field": "resources.type", "Equals": ["AWS::Lambda::MicrovmImage"]}]}])
}

#[test]
fn lab_cloudtrail_fixture_verdicts() {
    let t = Ct::new();
    let id = t.id.clone();
    // No trail and no channel visible from eu-central-1: the probe still records nothing (Lake stores, channels homed
    // in other Regions and organization-level configuration are invisible from here) and prints the --manual command.
    let none = t.lab(&[], None);
    assert_eq!(code(&none), 1, "{}", stderr(&none));
    let err = stderr(&none);
    assert!(err.contains("0 checked") && err.contains("other Regions") && err.contains("organization") && err.contains("no channel (0 checked") && err.contains("CloudTrail Lake event data stores"), "{err}");
    assert!(t.rows().is_empty(), "never a verdict for what it could not see");
    let manual = err.split(&format!("ai-env lab run cloudtrail-payload {id} --manual not-logged --note \"")).nth(1).and_then(|s| s.split('"').next()).map(str::to_string).expect("the printed --manual command");
    let o = t.w.run(&["lab", "run", "cloudtrail-payload", &id, "--manual", "not-logged", "--note", &manual]);
    assert_eq!(code(&o), 0, "the printed command records: {}", stderr(&o));
    let row = t.rows().pop().unwrap();
    assert_eq!(row["verdict"], "not-logged");
    assert!(row["note"].as_str().unwrap().contains("data event (AWS::Lambda::MicrovmImage)"), "{row}");
    // A trail with management events only (the fake's default selectors): the same answer, counted.
    let trail = |extra: serde_json::Value| {
        let mut tr = serde_json::json!({"Name": "t", "TrailARN": "arn:aws:cloudtrail:eu-central-1:123456789012:trail/t", "HomeRegion": "eu-central-1", "S3BucketName": "trail-bucket", "S3KeyPrefix": "p"});
        for (k, v) in extra.as_object().unwrap() {
            tr[k] = v.clone();
        }
        t.write("trails.json", serde_json::json!({"trailList": [tr]}))
    };
    let trails = trail(serde_json::json!({}));
    let mgmt = t.lab(&[("FAKE_AWS_TRAILS_FILE", &trails)], None);
    assert_eq!(code(&mgmt), 1, "{}", stderr(&mgmt));
    assert!(stderr(&mgmt).contains("no trail (1 checked"), "{}", stderr(&mgmt));
    // The same trail selecting MicroVM data events (the AWS docs' selector): the record lives in its S3 log files.
    let selectors = t.write("selectors.json", serde_json::json!({"AdvancedEventSelectors": data_selectors()}));
    let before = t.rows().len();
    let logged = t.lab(&[("FAKE_AWS_TRAILS_FILE", &trails), ("FAKE_AWS_SELECTORS_FILE", &selectors)], None);
    assert_eq!(code(&logged), 1, "{}", stderr(&logged));
    assert!(stderr(&logged).contains("s3://trail-bucket/p/AWSLogs/") && stderr(&logged).contains("--log FILE") && !stderr(&logged).contains("--manual not-logged"), "{}", stderr(&logged));
    // It also forwards to a CloudWatch Logs group in eu-central-1: the exact filter-log-events command, `:*` stripped,
    // and no logs call of the probe's own (the group comes from describe-trails).
    let to_cw = trail(serde_json::json!({"CloudWatchLogsLogGroupArn": "arn:aws:logs:eu-central-1:123456789012:log-group:aws-cloudtrail-logs-1:*"}));
    t.reset_calls();
    let cw = t.lab(&[("FAKE_AWS_TRAILS_FILE", &to_cw), ("FAKE_AWS_SELECTORS_FILE", &selectors)], None);
    assert_eq!(code(&cw), 1, "{}", stderr(&cw));
    let err = stderr(&cw);
    assert!(err.contains(&format!("--log-group-name 'aws-cloudtrail-logs-1' --filter-pattern '\"{id}\"'")) && !err.contains("aws-cloudtrail-logs-1:*"), "{err}");
    assert!(err.contains("aws-cloudtrail-logs-1: ai-env as deployer -- aws logs filter-log-events --region eu-central-1 "), "this account's group, read as ai-env-deployer (A11): {err}");
    assert!(err.contains("s3://trail-bucket/p/AWSLogs/"), "the S3 route stays next to the CloudWatch command: {err}");
    assert!(!t.calls().lines().any(|l| l.starts_with("logs ")), "{}", t.calls());
    // gap-a: under the account root's runner, or an ambient one (SKILL.md's route for another account, whose own
    // credentials the probe read: the stack's deployer does not exist there), the command starts with that runner.
    for (word, caller) in [("ambient", "rust"), ("root", "root")] {
        let mut c = t.cmd(&["lab", "run", "cloudtrail-payload", id.as_str()]);
        c.env("AI_ENV_BRIDGE_AS", word).env("FAKE_AWS_CALLER", caller).env_remove("AWS_ACCESS_KEY_ID").env_remove("AWS_SECRET_ACCESS_KEY");
        c.env("FAKE_AWS_TRAILS_FILE", &to_cw).env("FAKE_AWS_SELECTORS_FILE", &selectors);
        let o = c.output().unwrap();
        assert_eq!(code(&o), 1, "{word}: {}", stderr(&o));
        let err = stderr(&o);
        let cmd = format!("aws-cloudtrail-logs-1: ai-env as {word} -- aws logs filter-log-events --region eu-central-1 --endpoint-url https://logs.eu-central-1.amazonaws.com --log-group-name 'aws-cloudtrail-logs-1' ");
        assert!(err.contains(&cmd) && !err.contains("ai-env as deployer --"), "{word}: {err}");
    }
    // A group in another Region: no command, never another --region.
    let far = trail(serde_json::json!({"CloudWatchLogsLogGroupArn": "arn:aws:logs:us-east-1:123456789012:log-group:far-group:*"}));
    let o = t.lab(&[("FAKE_AWS_TRAILS_FILE", &far), ("FAKE_AWS_SELECTORS_FILE", &selectors)], None);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("far-group in us-east-1, outside the eu-central-1 pin") && err.contains("s3://trail-bucket/p/AWSLogs/") && !err.contains("filter-log-events --region") && !err.contains("--region us-east-1"), "{err}");
    // An organization trail: its bucket and group belong to the owner account, so both routes say so.
    let org = trail(serde_json::json!({"IsOrganizationTrail": true, "CloudWatchLogsLogGroupArn": "arn:aws:logs:eu-central-1:123456789012:log-group:aws-cloudtrail-logs-org:*"}));
    let o = t.lab(&[("FAKE_AWS_TRAILS_FILE", &org), ("FAKE_AWS_SELECTORS_FILE", &selectors)], None);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("an organization trail owned by account 123456789012") && err.contains("run it with credentials of account 123456789012") && err.contains("--log-group-name 'aws-cloudtrail-logs-org'"), "{err}");
    assert!(err.contains("which owns the group): aws logs filter-log-events ") && !err.contains("ai-env as "), "the owner account's credentials, never a key of this stack: {err}");
    // A trail entry without TrailARN, and a covering trail next to an unreadable channel: exit 7, no hints.
    let nameless = t.write("trails-noarn.json", serde_json::json!({"trailList": [{"Name": "t"}]}));
    let o = t.lab(&[("FAKE_AWS_TRAILS_FILE", &nameless)], None);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    let unreadable = t.write("l-unreadable.json", serde_json::json!({"Channels": [{"ChannelArn": "arn:aws:cloudtrail:eu-central-1:123456789012:channel/nodoc", "Name": "aws-service-channel/listed/nodoc-name"}]}));
    let o = t.lab(&[("FAKE_AWS_TRAILS_FILE", &trails), ("FAKE_AWS_SELECTORS_FILE", &selectors), ("FAKE_AWS_CHANNELS_FILE", &unreadable)], None);
    assert_eq!(code(&o), 7, "unreadable wins over a keeper's hints: {}", stderr(&o));
    assert!(!stderr(&o).contains("s3://"), "{}", stderr(&o));
    // What cannot be read fails closed (exit 7, nothing recorded): the listings and a trail's selectors.
    for (op, env) in [("cloudtrail describe-trails", vec![]), ("cloudtrail list-channels", vec![]), ("cloudtrail get-event-selectors", vec![("FAKE_AWS_TRAILS_FILE", trails.as_path())])] {
        let mut c = t.cmd(&["lab", "run", "cloudtrail-payload", id.as_str()]);
        c.env("FAKE_AWS_FAIL_OP", op);
        for (k, v) in &env {
            c.env(k, v);
        }
        let o = c.output().unwrap();
        assert_eq!(code(&o), 7, "{op}: {}", stderr(&o));
        assert!(stderr(&o).contains("nothing recorded"), "{op}: {}", stderr(&o));
    }
    assert_eq!(t.rows().len(), before, "nothing recorded while the record is elsewhere or unknown");
    // The trail's log file, passed with --log: the RunMicrovm record of this VM (a TerminateMicrovm record answering
    // with the same id is skipped).
    let records = |payload: &str| {
        serde_json::json!({"Records": [
            {"eventName": "TerminateMicrovm", "eventID": "e-0", "responseElements": {"microvmId": id}},
            {"eventName": "RunMicrovm", "eventID": "e-1", "requestParameters": {"clientToken": t.ct, "runHookPayload": payload}, "responseElements": {"microvmId": id}},
        ]})
    };
    let hidden = t.lab(&[], Some(&t.write("ct-hidden.json", records("HIDDEN_DUE_TO_SECURITY_REASONS"))));
    assert_eq!(code(&hidden), 0, "{}", stderr(&hidden));
    assert_eq!(t.rows().pop().unwrap()["verdict"], "hidden");
    let only_terminate = t.write("ct-terminate.json", serde_json::json!({"Records": [{"eventName": "TerminateMicrovm", "responseElements": {"microvmId": id}}]}));
    let other = t.lab(&[], Some(&only_terminate));
    assert_eq!(code(&other), 1, "{}", stderr(&other));
    assert!(stderr(&other).contains("no RunMicrovm record"), "{}", stderr(&other));
    let leaked = t.lab(&[], Some(&t.write("ct-leaked.json", records(&format!("{{\"token\":\"{}\"}}", t.session)))));
    assert_eq!(code(&leaked), 1, "a leak fails, after writing");
    assert_eq!(t.rows().pop().unwrap()["verdict"], "LEAKED");
    assert!(!fs::read_to_string(t.w.bridge().join("lab/probes.jsonl")).unwrap().contains(&t.session), "the probe row never carries the token");
    assert_eq!(code(&t.w.run(&["lab", "run", "cloudtrail-payload"])), 2, "needs an id");
}

#[test]
fn lab_cloudtrail_channels_and_cloudwatch() {
    let t = Ct::new();
    let id = t.id.clone();
    let chan_dir = t.w.root().join("channels");
    let listing = |name: &str, arns: &[&str], next: Option<&str>| {
        // A realistic listed Name whose last segment differs from the ARN's: get-channel must be given the ARN.
        let channels: Vec<serde_json::Value> = arns.iter().map(|a| serde_json::json!({"ChannelArn": a, "Name": format!("aws-service-channel/listed/n-{}", a.rsplit('/').next().unwrap())})).collect();
        let mut doc = serde_json::json!({"Channels": channels});
        if let Some(n) = next {
            doc["NextToken"] = serde_json::json!(n);
        }
        t.write(name, doc)
    };
    let service = |kind: &str, sources: Option<serde_json::Value>| {
        let mut doc = serde_json::json!({"Name": format!("aws-service-channel/{kind}/x"), "Source": "CloudTrail", "Destinations": [{"Type": "AWS_SERVICE", "Location": kind}]});
        if let Some(s) = sources {
            doc["SourceConfig"] = serde_json::json!({"ApplyToAllRegions": true, "AdvancedEventSelectors": s});
        }
        doc
    };
    let rex = t.channel("channels", "rex", service("resource-explorer-2", Some(serde_json::json!([{"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}]}]))));
    let cw = t.channel("channels", "cw", service("cloudwatch", Some(data_selectors())));
    let sl = t.channel("channels", "sl", service("security-lake", Some(data_selectors())));
    let blind = t.channel("channels", "blind", service("sdmp", None));
    let integration = t.channel("channels", "int", serde_json::json!({"Name": "partner", "Destinations": [{"Type": "EVENT_DATA_STORE", "Location": "arn:aws:cloudtrail:eu-central-1:123456789012:eventdatastore/eds-1"}]}));
    // A pattern query answers names only; the class comes from one query per class (the fake serves each from its
    // own file), and a name no class query returned is of an unknown class.
    let names = |ns: &[&str]| serde_json::json!({"logGroups": ns.iter().map(|n| serde_json::json!({"logGroupName": n, "arn": format!("arn:aws:logs:eu-central-1:123456789012:log-group:{n}:*"), "creationTime": 1})).collect::<Vec<_>>()});
    let standard = t.write("groups-standard.json", names(&["aws/cloudtrail/data", "aws-cloudtrail-logs-7", "cloudtrail bad'name"]));
    let ia = t.write("groups-ia.json", names(&["aws/cloudtrail/ia"]));
    let delivery = t.write("groups-delivery.json", names(&["aws/cloudtrail/fast"]));
    let all_names = t.write("groups-all.json", names(&["aws/cloudtrail/data", "aws-cloudtrail-logs-7", "cloudtrail bad'name", "aws/cloudtrail/ia", "aws/cloudtrail/fast", "aws/cloudtrail/newclass"]));
    let groups: Vec<(&str, &Path)> = vec![
        ("FAKE_AWS_LOG_GROUPS_STANDARD_FILE", standard.as_path()),
        ("FAKE_AWS_LOG_GROUPS_INFREQUENT_ACCESS_FILE", ia.as_path()),
        ("FAKE_AWS_LOG_GROUPS_DELIVERY_FILE", delivery.as_path()),
        ("FAKE_AWS_LOG_GROUPS_FILE", all_names.as_path()),
    ];
    let with = |list: &Path, extra: &[(&str, &Path)]| {
        let mut env: Vec<(&str, &Path)> = vec![("FAKE_AWS_CHANNELS_FILE", list), ("FAKE_AWS_CHANNEL_DIR", chan_dir.as_path())];
        env.extend_from_slice(extra);
        t.lab(&env, None)
    };
    // A management-only service channel (the live Resource Explorer shape): counted, no keeper, no logs call.
    t.reset_calls();
    let o = with(&listing("l-rex.json", &[&rex], None), &[]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("no channel (1 checked") && stderr(&o).contains("--manual not-logged"), "{}", stderr(&o));
    assert!(!t.calls().lines().any(|l| l.starts_with("logs ")), "logs only for a CloudWatch keeper: {}", t.calls());
    // CloudWatch's ingestion channel: one command per searchable group, each into its own file, from the row's created.
    let o = with(&listing("l-cw.json", &[&rex, &cw], None), &groups);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    let err = stderr(&o);
    let start_ms = (ai_env_cli::wire::time::parse_rfc3339_utc(&t.created).unwrap() - 300) * 1000;
    // S8 operators: as ai-env-deployer, whose key reads them unmasked (contracts A11; the shell's own aws CLI has no key
    // once root's is retired).
    for (g, n) in [("aws/cloudtrail/data", 1), ("aws-cloudtrail-logs-7", 2)] {
        let cmd = format!(
            "{g}: ai-env as deployer -- aws logs filter-log-events --region eu-central-1 --endpoint-url https://logs.eu-central-1.amazonaws.com --log-group-name '{g}' --filter-pattern '\"{id}\"' --start-time {start_ms} --unmask --output json > ~/ct-{id}-{n}.json && ai-env lab run cloudtrail-payload {id} --log ~/ct-{id}-{n}.json"
        );
        assert!(err.contains(&cmd), "{g}: {err}");
    }
    assert!(err.contains("aws/cloudtrail/fast (log class DELIVERY") && !err.contains("--log-group-name 'aws/cloudtrail/fast'"), "{err}");
    assert!(err.contains("aws/cloudtrail/ia (log class INFREQUENT_ACCESS") && err.contains("Logs Insights") && !err.contains("--log-group-name 'aws/cloudtrail/ia'"), "{err}");
    assert!(err.contains("aws/cloudtrail/newclass (log class unknown") && !err.contains("--log-group-name 'aws/cloudtrail/newclass'"), "{err}");
    assert!(err.contains("a name this probe does not print into a command") && !err.contains("bad'name'"), "an unsafe name never reaches a command: {err}");
    assert!(!err.contains("--manual not-logged"), "{err}");
    // No group found: find it by hand, never the not-logged command; fetched as the deployer (A11).
    let o = with(&listing("l-cw2.json", &[&cw], None), &[]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("find its log group") && !stderr(&o).contains("--manual not-logged"), "{}", stderr(&o));
    assert!(stderr(&o).contains("fetch the record with ai-env as deployer -- aws logs filter-log-events --unmask, then:"), "{}", stderr(&o));
    // gap-a: an ambient probe (another account's own credentials) names its own runner, in the prose too.
    let mut c = t.cmd(&["lab", "run", "cloudtrail-payload", id.as_str()]);
    c.env("AI_ENV_BRIDGE_AS", "ambient").env_remove("AWS_ACCESS_KEY_ID").env_remove("AWS_SECRET_ACCESS_KEY");
    c.env("FAKE_AWS_CHANNELS_FILE", listing("l-cw2a.json", &[&cw], None)).env("FAKE_AWS_CHANNEL_DIR", &chan_dir);
    let o = c.output().unwrap();
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("fetch the record with ai-env as ambient -- aws logs filter-log-events --unmask, then:") && !stderr(&o).contains("ai-env as deployer --"), "{}", stderr(&o));
    // Security Lake, and a service channel whose selectors cannot be read: read it there, record by hand — and
    // no logs call (the log groups are only asked for with a CloudWatch keeper).
    for (arn, why) in [(&sl, "its selectors take RunMicrovm"), (&blind, "its selectors cannot be read")] {
        t.reset_calls();
        let o = with(&listing("l-svc.json", &[arn], None), &[]);
        assert!(!t.calls().lines().any(|l| l.starts_with("logs ")), "{}", t.calls());
        assert_eq!(code(&o), 1, "{}", stderr(&o));
        let err = stderr(&o);
        assert!(err.contains(why) && err.contains("--manual VERDICT") && !err.contains("--manual not-logged"), "{err}");
    }
    // A Lake integration channel is no keeper, but its event data store is named.
    let o = with(&listing("l-int.json", &[&integration], None), &[]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("eventdatastore/eds-1") && stderr(&o).contains("--manual not-logged"), "{}", stderr(&o));
    // list-channels pages: the covering channel on page 2 is found through NextToken.
    t.reset_calls();
    let page2 = listing("l-p2.json", &[&cw], None);
    let mut env: Vec<(&str, &Path)> = vec![("FAKE_AWS_CHANNELS_FILE_2", page2.as_path()), ("FAKE_AWS_CHANNELS_TOKEN", Path::new("tok-2"))];
    env.extend(groups.iter().copied());
    let o = with(&listing("l-p1.json", &[&rex], Some("tok-2")), &env);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("aws/cloudtrail/data") && t.calls().contains("list-channels --next-token tok-2"), "{}\n{}", stderr(&o), t.calls());
    // …and the keeper on page 1 is kept when page 2 has none (the pages accumulate).
    let page2_rex = listing("l-p2rex.json", &[&rex], None);
    let mut env: Vec<(&str, &Path)> = vec![("FAKE_AWS_CHANNELS_FILE_2", page2_rex.as_path()), ("FAKE_AWS_CHANNELS_TOKEN", Path::new("tok-2"))];
    env.extend(groups.iter().copied());
    let o = with(&listing("l-p1cw.json", &[&cw], Some("tok-2")), &env);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("aws/cloudtrail/data") && !stderr(&o).contains("--manual not-logged"), "{}", stderr(&o));
    // Endless pages: the bound fails closed.
    let mut c = t.cmd(&["lab", "run", "cloudtrail-payload", id.as_str()]);
    c.env("FAKE_AWS_CHANNELS_ENDLESS", "1");
    let o = c.output().unwrap();
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains("more than 50 pages"), "{}", stderr(&o));
    // A listed channel without ChannelArn: exit 7.
    let arnless = t.write("l-arnless.json", serde_json::json!({"Channels": [{"Name": "aws-service-channel/cloudwatch/x"}]}));
    let o = with(&arnless, &[]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    // A page that repeats its token: exit 7.
    let looping = listing("l-loop.json", &[&rex], Some("tok-2"));
    let o = with(&listing("l-p1b.json", &[&rex], Some("tok-2")), &[("FAKE_AWS_CHANNELS_FILE_2", &looping), ("FAKE_AWS_CHANNELS_TOKEN", Path::new("tok-2"))]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains("repeated NextToken"), "{}", stderr(&o));
    // Unreadable: a channel document, the log groups (only asked for with a CloudWatch keeper).
    let missing = listing("l-missing.json", &["arn:aws:cloudtrail:eu-central-1:123456789012:channel/nodoc"], None);
    let o = with(&missing, &[]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    let mut c = t.cmd(&["lab", "run", "cloudtrail-payload", id.as_str()]);
    c.env("FAKE_AWS_CHANNELS_FILE", listing("l-cw3.json", &[&cw], None)).env("FAKE_AWS_CHANNEL_DIR", &chan_dir).env("FAKE_AWS_FAIL_OP", "logs describe-log-groups");
    let o = c.output().unwrap();
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(t.rows().is_empty(), "nothing recorded so far");
    // --log with filter-log-events output: raw, OCSF (JSON-string data), a LEAKED OCSF record, a non-JSON message.
    let events = |messages: Vec<String>| serde_json::json!({"events": messages.iter().enumerate().map(|(i, m)| serde_json::json!({"message": m, "eventId": format!("ev{i}")})).collect::<Vec<_>>()});
    let raw = serde_json::json!({"eventName": "RunMicrovm", "eventID": "r-1", "requestParameters": {"clientToken": t.ct, "runHookPayload": "HIDDEN_DUE_TO_SECURITY_REASONS"}, "responseElements": {"microvmId": id}}).to_string();
    let o = t.lab(&[], Some(&t.write("cw-raw.json", events(vec![raw]))));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let row = t.rows().pop().unwrap();
    assert!(row["verdict"] == "hidden" && row["note"].as_str().unwrap().contains("CloudWatch Logs, raw"), "{row}");
    let ocsf = |data: String| serde_json::json!({"metadata": {"uid": "o-1"}, "api": {"operation": "RunMicrovm", "request": {"data": data}, "response": {"data": {"microvmId": id}}}}).to_string();
    let payload = serde_json::json!({"clientToken": t.ct, "runHookPayload": format!("{{\"v\":1,\"commit\":\"{}\"}}", t.commit)}).to_string();
    let o = t.lab(&[], Some(&t.write("cw-ocsf.json", events(vec![ocsf(payload)]))));
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let row = t.rows().pop().unwrap();
    assert!(row["verdict"] == "commitment-only" && row["note"].as_str().unwrap().contains("CloudWatch Logs, OCSF"), "{row}");
    let leaky = serde_json::json!({"note": t.session}).to_string();
    let o = t.lab(&[], Some(&t.write("cw-leak.json", events(vec![ocsf(leaky)]))));
    assert_eq!(code(&o), 1, "a leak fails, after writing: {}", stderr(&o));
    assert_eq!(t.rows().pop().unwrap()["verdict"], "LEAKED");
    assert!(!fs::read_to_string(t.w.bridge().join("lab/probes.jsonl")).unwrap().contains(&t.session), "the probe row never carries the token");
    let n = t.rows().len();
    let o = t.lab(&[], Some(&t.write("cw-bad.json", events(vec!["not json".to_string()]))));
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("not JSON") && t.rows().len() == n, "{}", stderr(&o));
    // Every aws call: one of the five read-only operations, --region eu-central-1, its service's pinned endpoint —
    // with AWS_ENDPOINT_URL set.
    t.reset_calls();
    let mut c = t.cmd(&["lab", "run", "cloudtrail-payload", id.as_str()]);
    c.env("AWS_ENDPOINT_URL", "http://127.0.0.1:9");
    let selectors = t.write("selectors-all.json", serde_json::json!({"AdvancedEventSelectors": data_selectors()}));
    let trails = t.write("trails-all.json", serde_json::json!({"trailList": [{"Name": "t", "TrailARN": "arn:aws:cloudtrail:eu-central-1:123456789012:trail/t", "HomeRegion": "eu-central-1", "S3BucketName": "b"}]}));
    c.env("FAKE_AWS_CHANNELS_FILE", listing("l-all.json", &[&rex, &cw], None)).env("FAKE_AWS_CHANNEL_DIR", &chan_dir).env("FAKE_AWS_TRAILS_FILE", &trails).env("FAKE_AWS_SELECTORS_FILE", &selectors);
    for (k, v) in &groups {
        c.env(k, v);
    }
    assert_eq!(code(&c.output().unwrap()), 1);
    let calls = t.calls();
    let ops = ["cloudtrail describe-trails", "cloudtrail get-event-selectors", "cloudtrail list-channels", "cloudtrail get-channel", "logs describe-log-groups"];
    assert!(calls.lines().all(|l| ops.iter().any(|p| l.starts_with(p)) && l.contains("--region eu-central-1")), "{calls}");
    assert!(calls.lines().filter(|l| l.starts_with("cloudtrail ")).all(|l| l.contains("--endpoint-url https://cloudtrail.eu-central-1.amazonaws.com")), "{calls}");
    assert!(calls.lines().any(|l| l.starts_with("logs ")) && calls.lines().filter(|l| l.starts_with("logs ")).all(|l| l.contains("--endpoint-url https://logs.eu-central-1.amazonaws.com") && l.contains("--log-group-name-pattern cloudtrail")), "{calls}");
    assert!(calls.lines().any(|l| l.starts_with("cloudtrail get-event-selectors")) && calls.lines().any(|l| l.starts_with("cloudtrail get-channel --channel arn:aws:cloudtrail:")), "every operation was exercised: {calls}");
}

#[test]
fn lab_manual_record_and_show() {
    let w = World::new("");
    let o = w.run(&["lab", "run", "disk-budget", "--manual", "used=310MiB total=8192MiB", "--note", "df -h / in the shell"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let show = w.run(&["lab", "show", "disk-budget", "--json"]);
    assert_eq!(code(&show), 0);
    let shown: serde_json::Value = serde_json::from_str(&stdout(&show)).unwrap();
    assert_eq!(shown[0]["verdict"], "used=310MiB total=8192MiB");
    assert_eq!(shown[0]["note"], "df -h / in the shell");
}

#[test]
fn lab_unknown_probe_exit_2_and_s1_s3_probes_point_to_their_command() {
    let w = World::new("");
    assert_eq!(code(&w.run(&["lab", "run", "nope"])), 2);
    assert_eq!(code(&w.run(&["lab", "show", "nope"])), 2);
    let o = w.run(&["lab", "run", "entrypoint"]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("ai-env wrapper census --record-probes"), "{}", stderr(&o));
    // S7: the setup-token's prefix is recorded by the command that seals it.
    let o = w.run(&["lab", "run", "setup-token-prefix"]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("recorded by: ai-env creds setup-token"), "{}", stderr(&o));
    // S8: init-wrapper comes from the census, the dup probes from what Cursor showed (by hand only).
    let o = w.run(&["lab", "run", "init-wrapper"]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("recorded by: ai-env wrapper census --record-probes"), "{}", stderr(&o));
    for probe in ["dup-init", "dup-user-replay"] {
        let o = w.run(&["lab", "run", probe]);
        assert_eq!(code(&o), 2, "{probe}");
        assert!(stderr(&o).contains(&format!("recorded by: ai-env lab run {probe} --manual VERDICT")), "{probe}: {}", stderr(&o));
    }
    assert_eq!(w.state().calls.len(), 0, "refused before any call");
}

/// `lab list` shows the four S8 probes with their source, recorder and exact
/// expectation, nothing recorded yet. fresh-claude-json seeds the current
/// directory's workspace into its VM, so it resolves that first, before any
/// call or Touch ID: outside the roots, or a root that is no git repository,
/// it refuses (exit 9) naming the probe, and nothing is recorded.
#[test]
fn lab_list_shows_the_four_s8_probes_and_fresh_claude_json_needs_a_git_workspace_under_the_roots() {
    let w = World::new("");
    let o = w.run(&["lab", "list", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let list: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let listed = list.as_array().unwrap();
    for (name, source, expected, recorder) in [
        ("dup-init", "cursor", "no-duplicate", "ai-env lab run dup-init --manual VERDICT (after a resume in Cursor)"),
        ("dup-user-replay", "cursor", "no-duplicate", "ai-env lab run dup-user-replay --manual VERDICT (after a resume in Cursor)"),
        ("fresh-claude-json", "live", "no-stall", "ai-env lab run fresh-claude-json"),
        ("init-wrapper", "census", "within-budget", "ai-env wrapper census --record-probes"),
    ] {
        let r = listed.iter().find(|r| r["probe"] == name).unwrap_or_else(|| panic!("{name} missing from lab list"));
        assert_eq!((r["stage"].as_str(), r["source"].as_str(), r["expected"].as_str(), r["recorded_by"].as_str()), (Some("S8"), Some(source), Some(expected), Some(recorder)), "{name}: {r}");
        assert!(r["last_verdict"].is_null(), "{name}: nothing recorded yet");
    }
    assert_eq!(listed.iter().filter(|r| r["stage"] == "S8").count(), 4, "exactly four S8 probes");
    let says = "lab run fresh-claude-json seeds the current directory's workspace into its fresh VM, as a session's is: ";
    // Each run to its end within the file's bound (S9: F9's waits), stdin /dev/null as `output()` gave it.
    let fresh_from = |dir: PathBuf| {
        let mut c = w.cmd(&["lab", "run", "fresh-claude-json"]);
        c.current_dir(dir).stdin(std::process::Stdio::null());
        bounded(c)
    };
    let outside = fresh_from(w.root().join("outside"));
    assert_eq!(code(&outside), 9, "{}", stderr(&outside));
    assert!(stderr(&outside).contains(says) && stderr(&outside).contains("is outside [workspaces].roots"), "{}", stderr(&outside));
    let no_git = fresh_from(w.ws());
    assert_eq!(code(&no_git), 9, "{}", stderr(&no_git));
    let ws = fs::canonicalize(w.ws()).unwrap();
    assert!(stderr(&no_git).contains(&format!("{says}{} is no git repository; run it from a git workspace under the roots", ws.display())), "{}", stderr(&no_git));
    for o in [&outside, &no_git] {
        assert!(!stderr(o).contains("not built"), "{}", stderr(o));
    }
    assert!(rows(&w, "fresh-claude-json").is_empty(), "nothing recorded");
    assert_eq!(w.state().calls.len(), 0, "refused before any call");
}

/// A session id of the picker's shape, built at run time.
fn session_id(n: u32) -> String {
    format!("{n:08x}-0000-4000-8000-{:012x}", u64::from(n) << 16)
}

/// `logs/census.jsonl` of `w` holding these rows, one JSON line each.
fn plant_census(w: &World, rows: &[serde_json::Value]) {
    let logs = w.bridge().join("logs");
    fs::create_dir_all(&logs).unwrap();
    fs::write(logs.join("census.jsonl"), rows.iter().map(|r| format!("{r}\n")).collect::<String>()).unwrap();
}

/// A remote session's census rows: its start row (Cursor's argv with
/// `--resume=SID`), and its end row with `tail` after the start row's note.
fn remote_resume(pid: u32, sid: &str, tail: &str) -> [serde_json::Value; 2] {
    let start = serde_json::json!({
        "v": 1, "ts": "2026-10-13T09:30:00Z", "start": 1_791_000_000_000u64 + u64::from(pid), "pid": pid, "ppid": 700, "ext": "2.1.296", "route": "remote", "reason": "session",
        "argv": ["/Users/mike/.cargo/bin/ai-env-claude", "/Users/mike/.cursor/extensions/anthropic.claude-code-2.1.296-darwin-arm64/resources/native-binary/claude", "--output-format", "stream-json", format!("--resume={sid}")],
        "cwd": "/Users/mike/Documents/DeFi/ai-env", "env_names": ["HOME"], "env_selected": {}, "note": "mode:remote(config)",
    });
    let mut end = start.clone();
    end["end"] = serde_json::json!(1_791_000_009_000u64 + u64::from(pid));
    end["exit"] = serde_json::json!(0);
    end["note"] = serde_json::json!(format!("mode:remote(config); {tail}"));
    [start, end]
}

/// The dup probes (S8 T8.5) record what Cursor showed only with the census
/// evidence of a remote resume into a VM without its transcript, which the
/// row's note carries (the operator's note after it); without it (a resume
/// on the VM that held the transcript, or one whose upload came before a
/// spawn that failed) nothing is recorded (exit 1, naming the evidence),
/// and a verdict that is neither no-duplicate nor duplicate:<what> is
/// refused first (exit 2). A recorded duplicate fails the command after it
/// is written. No AWS call.
#[test]
fn lab_dup_probes_need_the_census_evidence_of_a_remote_resume() {
    let w = World::new("");
    let o = w.run(&["lab", "run", "dup-init", "--manual", "no-duplicate"]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("dup-init: no remote resume in the census; the dup probes need a census end row of a remote session (mode:remote) that resumed a conversation (--resume), answered initialize (init_ms) and found its VM without the transcript (transcript:uploaded, restored or staged, or respawns:1 or more)"), "{}", stderr(&o));
    assert!(stderr(&o).trim_end().ends_with("; nothing recorded"), "{}", stderr(&o));
    for bad in ["ok", "duplicate:"] {
        let o = w.run(&["lab", "run", "dup-user-replay", "--manual", bad]);
        assert_eq!(code(&o), 2, "{bad}: {}", stderr(&o));
        assert!(stderr(&o).contains("dup-user-replay: the verdict is no-duplicate, or duplicate:<what Cursor showed twice>"), "{bad}: {}", stderr(&o));
    }
    let sid = session_id(0x5a1);
    // The same-VM resume of T8.4 is no evidence: its VM held the transcript.
    let held = remote_resume(4100, &sid, "end:eof; child_pid:-; respawns:0; init_ms:2900; vm:microvm-a; vm_how:reused; transcript:already_there");
    plant_census(&w, &held);
    let o = w.run(&["lab", "run", "dup-init", "--manual", "no-duplicate"]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("the newest remote resume (session {sid}, started 2026-10-13T09:30:00Z) found its VM holding the transcript (transcript:already_there, respawns:0)")), "{}", stderr(&o));
    // A reopen whose transcript went up before its spawn failed never answered initialize: Cursor showed nothing.
    let mut census = held.to_vec();
    let mut failed = remote_resume(4150, &sid, "end:spawn_failed; child_pid:-; respawns:0; vm:microvm-b; vm_how:started; transcript:uploaded");
    failed[1]["exit"] = serde_json::json!(8);
    census.extend(failed);
    plant_census(&w, &census);
    let o = w.run(&["lab", "run", "dup-init", "--manual", "no-duplicate"]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains(&format!("the newest remote resume (session {sid}, started 2026-10-13T09:30:00Z) never answered initialize (end:spawn_failed, exit 8)")), "{}", stderr(&o));
    assert!(rows(&w, "dup-init").is_empty(), "nothing recorded");
    // T8.5: the reopen into a new VM, its transcript uploaded before the spawn.
    census.extend(remote_resume(4200, &sid, "end:eof; child_pid:-; respawns:0; init_ms:9100; vm:microvm-b; vm_how:started; transcript:uploaded"));
    plant_census(&w, &census);
    let o = w.run(&["lab", "run", "dup-init", "--manual", "no-duplicate", "--note", "one init after the reopen"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let row = rows(&w, "dup-init").pop().unwrap();
    assert_eq!((row["verdict"].as_str(), row["stage"].as_str(), row["expected"].as_str()), (Some("no-duplicate"), Some("S8"), Some("no-duplicate")));
    let evidence = format!("census: session {sid} resumed in remote mode at 2026-10-13T09:30:00Z (wrapper pid 4200) on microvm-b (vm_how:started): transcript:uploaded, respawns:0, init_ms:9100, end:eof, exit 0");
    assert_eq!(row["note"].as_str(), Some(format!("{evidence}; one init after the reopen").as_str()));
    let o = w.run(&["lab", "run", "dup-user-replay", "--manual", "duplicate:the replayed message shown twice"]);
    assert_eq!(code(&o), 1, "recorded, then the verdict misses its expectation: {}", stderr(&o));
    assert!(stderr(&o).contains("probe verdict differs from the expectation: dup-user-replay=duplicate:the replayed message shown twice (expected no-duplicate)"), "{}", stderr(&o));
    let row = rows(&w, "dup-user-replay").pop().unwrap();
    assert_eq!((row["verdict"].as_str(), row["note"].as_str()), (Some("duplicate:the replayed message shown twice"), Some(evidence.as_str())));
    assert_eq!(w.state().calls.len(), 0, "no AWS call");
}

/// The probe rows `rig`'s `lab run` recorded for `probe`.
#[cfg(feature = "shim")]
fn rig_rows(rig: &rig::remote::RemoteRig, probe: &str) -> Vec<serde_json::Value> {
    let text = fs::read_to_string(rig.bridge().join("lab").join("probes.jsonl")).unwrap_or_default();
    text.lines().filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok()).filter(|r| r["probe"] == probe).collect()
}

/// A new remote rig in `root` for one run of fresh-claude-json (the VM's
/// terminate puts the rig's one shim into its drain), the VM's fake claude
/// with `knobs`, its token's arrival logged (`token.log`) and the names of
/// the environment it was started with (`env-names.log`).
#[cfg(feature = "shim")]
fn fresh_rig(root: &Path, knobs: &[(&str, &str)]) -> rig::remote::RemoteRig {
    let rig = rig::remote::RemoteRig::new(root);
    let (token_log, names_log) = (root.join("token.log").display().to_string(), root.join("env-names.log").display().to_string());
    let mut vm = vec![("FAKE_TOKEN_LOG", token_log.as_str()), ("FAKE_ENV_NAMES_LOG", names_log.as_str())];
    vm.extend_from_slice(knobs);
    rig.set_vm_knobs(&vm);
    rig
}

/// `ai-env lab run fresh-claude-json` from `rig`'s workspace with `envs` over
/// the rig's, to its end (bounded).
#[cfg(feature = "shim")]
fn run_fresh(rig: &rig::remote::RemoteRig, envs: &[(&str, &str)]) -> std::process::Output {
    let mut cmd = rig.ai_env(&["lab", "run", "fresh-claude-json"]);
    cmd.envs(envs.iter().copied()).current_dir(rig.work()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    finished(cmd.spawn().expect("spawn ai-env"))
}

/// S8 T8.7 offline (L7): `ai-env lab run fresh-claude-json` on the emulated
/// platform, from the rig's workspace. It starts a vpc VM of its own (label
/// `probe:fresh-claude-json`), seeds the workspace into it (the clone at the
/// identical VM path, HEAD the Mac's), reads the project's keys of the
/// agent's `.claude.json` (none: fresh), delivers the token on fd 3 and
/// starts the VM's claude as Cursor starts a chat's (the extension's argv
/// sanitised: no debug flag, no `--session-mirror`, S9 keeping a remote
/// chat's transcript in S3; the session's environment with the extension's
/// entrypoint, and the proxy variables) in that path: `initialize`, then
/// one turn. The fake answers both: no-stall,
/// one Touch ID (combined.env), the VM terminated. With `FAKE_ONBOARDING` it
/// answers nothing: stall:initialize after Cursor's window (6 s at this
/// run's shorter backoff), its stderr line in the note, the command failing after
/// the row is written, its VM terminated too. The token is in neither
/// output. With `FAKE_EXIT_AFTER_INIT` it answers `initialize` and ends
/// before the turn's result: stall:turn, its exit named; there the agent's
/// `.claude.json` holds the project's entry, whose keys the note names
/// before and after. Last, `[wrapper].env_extra` naming an AWS variable
/// refuses the probe before any Touch ID (exit 9, no VM, nothing recorded).
#[cfg(feature = "shim")]
#[test]
fn fresh_claude_json_runs_offline_on_the_emulated_platform() {
    let cursor_args = [
        "--output-format",
        "stream-json",
        "--verbose",
        "--input-format",
        "stream-json",
        "--permission-prompt-tool",
        "stdio",
        "--setting-sources=user,project,local",
        "--permission-mode",
        "default",
        "--include-partial-messages",
        "--enable-auth-status",
        "--no-chrome",
        "--replay-user-messages",
    ];
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let rig = fresh_rig(&root.join("answers"), &[]);
    let before = rig.decrypts();
    let o = run_fresh(&rig, &[]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert_eq!(code(&o), 0, "{out}\n{err}");
    assert!(out.contains("recorded fresh-claude-json=no-stall (expected no-stall)"), "{out}");
    let row = rig_rows(&rig, "fresh-claude-json").pop().expect("a fresh-claude-json row");
    assert_eq!((row["verdict"].as_str(), row["stage"].as_str()), (Some("no-stall"), Some("S8")), "{row}");
    assert!(row["claude"].as_str().is_some() && row["shim"].as_str().is_some(), "stamped with the VM's /health: {row}");
    let note = row["note"].as_str().unwrap();
    let vm_cwd = rig.vm_cwd();
    let head = format!(": the seed of {vm_cwd}: seeded; projects[the path] in the agent's .claude.json before: none (fresh); claude as Cursor starts a chat (14 arguments, CLAUDE_CODE_ENTRYPOINT=claude-vscode): answered initialize in ");
    assert!(note.contains(&head), "{note}");
    assert!(note.contains(" ms; the turn's result in ") && note.ends_with(" ms (success); it asked its host: nothing; its first stderr line: none; projects[the path] after: none (fresh)"), "{note}");
    let fake = rig.fake();
    let vm = fake.vms.values().find(|v| note.starts_with(&format!("{}: ", v.id))).expect("the note names the probe's VM");
    assert!(vm.state.is_terminal(), "the terminate guard ended {}", vm.id);
    assert_eq!(fake.vms.len(), 1, "one VM");
    let checkout = rig.vm_path(&rig.work());
    let head_there = std::process::Command::new(rig::git_real()).args(["-C", &checkout.display().to_string(), "rev-parse", "HEAD"]).env_clear().env("PATH", "/usr/bin:/bin").output().unwrap();
    assert_eq!(String::from_utf8_lossy(&head_there.stdout).trim(), rig.head(), "the workspace was cloned at its VM path, at the Mac's HEAD");
    let argv = fs::read_to_string(root.join("answers").join("argv.log")).unwrap();
    assert_eq!(argv.lines().collect::<Vec<_>>(), [&["--- gen 1"][..], &cursor_args[..]].concat(), "Cursor's argv as the wrapper sends it");
    let stdin = fs::read_to_string(root.join("answers").join("stdin.log")).unwrap();
    let asked: Vec<&str> = stdin.lines().filter_map(|l| l.strip_prefix("1\t")).collect();
    assert_eq!(asked.len(), 2, "initialize, then the turn: {stdin}");
    assert!(asked[0].contains("\"request_id\":\"fresh-claude-json-1\"") && asked[0].contains("\"subtype\":\"initialize\""), "{stdin}");
    assert!(asked[1].starts_with("{\"type\":\"user\"") && asked[1].contains("Reply with exactly OK"), "{stdin}");
    let token_log = fs::read_to_string(root.join("answers").join("token.log")).unwrap();
    assert_eq!(token_log.trim(), format!("gen 1 source=fd len={} sha8={} fdvar=3 envvar=absent", rig.token().len(), &sha256_hex(rig.token())[..8]), "the token on fd 3 alone");
    // What claude was started with: the session's environment (the extension's entrypoint, the wrapper's own names)
    // and the proxy variables; nothing of AWS.
    let started_with = fs::read_to_string(root.join("answers").join("env-names.log")).unwrap();
    let (entrypoint, names) = started_with.trim().split_once(" names=").unwrap_or_else(|| panic!("one gen 1 line: {started_with}"));
    assert_eq!(entrypoint, "gen 1 CLAUDE_CODE_ENTRYPOINT=claude-vscode", "{started_with}");
    let names: Vec<&str> = names.split(',').collect();
    for name in ["DISABLE_TELEMETRY", "DISABLE_ERROR_REPORTING", "DISABLE_AUTOUPDATER", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "NO_PROXY", "no_proxy"] {
        assert!(names.contains(&name), "{name} missing: {started_with}");
    }
    assert!(!names.iter().any(|n| n.starts_with("AWS_")), "{started_with}");
    assert_eq!(rig.decrypts() - before, 1, "one Touch ID: the runtime key and the token from combined.env");
    for text in [&out, &err] {
        assert!(!text.contains(&rig.token()[13..]), "the token is in the output");
    }
    drop(rig);

    let rig = fresh_rig(&root.join("onboarding"), &[("FAKE_ONBOARDING", "1")]);
    let o = run_fresh(&rig, &[rig::remote::QUICK]);
    let (out, err) = (stdout(&o), stderr(&o));
    assert_eq!(code(&o), 1, "{out}\n{err}");
    assert!(err.contains("probe verdict differs from the expectation: fresh-claude-json=stall:initialize (expected no-stall)"), "{err}");
    let row = rig_rows(&rig, "fresh-claude-json").pop().expect("the stall is recorded");
    assert_eq!(row["verdict"].as_str(), Some("stall:initialize"), "{row}");
    let note = row["note"].as_str().unwrap();
    assert!(note.contains("before: none (fresh); claude as Cursor starts a chat (14 arguments, CLAUDE_CODE_ENTRYPOINT=claude-vscode): no answer to initialize within 6 s (then claude exited 1); no turn sent; it asked its host: nothing; its first stderr line: fake claude: onboarding (FAKE_ONBOARDING): waiting for an answer on a terminal; nothing is answered; projects[the path] after: none (fresh)"), "{note}");
    let stdin = fs::read_to_string(root.join("onboarding").join("stdin.log")).unwrap();
    assert_eq!(stdin.lines().count(), 1, "the initialize alone: no turn after no answer: {stdin}");
    assert!(rig.fake().vms.values().all(|v| v.state.is_terminal()), "the terminate guard ended the VM");
    for text in [&out, &err] {
        assert!(!text.contains(&rig.token()[13..]), "the token is in the output");
    }
    drop(rig);

    // A claude that answers initialize, then ends before its first turn's result: stall:turn, naming its exit. The
    // agent's .claude.json already holds the project's entry here: the note names its keys, before and after.
    let rig = fresh_rig(&root.join("prompted"), &[("FAKE_EXIT_AFTER_INIT", "3:fake claude: a prompt nobody answers")]);
    let config_dir = rig.vm_home().join(".claude");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(config_dir.join(".claude.json"), serde_json::json!({"projects": {rig.vm_cwd(): {"hasTrustDialogAccepted": false}}}).to_string()).unwrap();
    let o = run_fresh(&rig, &[]);
    assert_eq!(code(&o), 1, "{}\n{}", stdout(&o), stderr(&o));
    let row = rig_rows(&rig, "fresh-claude-json").pop().expect("the stall is recorded");
    let note = row["note"].as_str().unwrap();
    assert_eq!(row["verdict"].as_str(), Some("stall:turn"), "{row}");
    assert!(note.contains(" ms; claude exited 3 before the turn's result; it asked its host: nothing; its first stderr line: fake claude: a prompt nobody answers;"), "{note}");
    assert!(note.contains("; projects[the path] in the agent's .claude.json before: hasTrustDialogAccepted=false; claude as Cursor starts a chat"), "{note}");
    assert!(note.ends_with("; projects[the path] after: hasTrustDialogAccepted=false"), "{note}");
    assert!(rig.fake().vms.values().all(|v| v.state.is_terminal()), "the terminate guard ended the VM");

    // A configured name the session refuses refuses the probe before any Touch ID, as a session's P0 does: exit 9,
    // no decrypt, no VM, nothing recorded.
    let config = rig.bridge().join("bridge.toml");
    let toml = fs::read_to_string(&config).unwrap();
    fs::write(&config, format!("{toml}\n[wrapper]\nenv_extra = [\"AWS_SECRET_ACCESS_KEY\"]\n")).unwrap();
    let (decrypts, vms, recorded) = (rig.decrypts(), rig.fake().vms.len(), rig_rows(&rig, "fresh-claude-json").len());
    let o = run_fresh(&rig, &[]);
    assert_eq!(code(&o), 9, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("[wrapper].env_extra names AWS_SECRET_ACCESS_KEY: "), "{}", stderr(&o));
    assert_eq!((rig.decrypts(), rig.fake().vms.len(), rig_rows(&rig, "fresh-claude-json").len()), (decrypts, vms, recorded), "no Touch ID, no VM, no row");
}

/// The lowercase hex sha256 of `s`.
#[cfg(feature = "shim")]
fn sha256_hex(s: &str) -> String {
    use sha2::Digest as _;
    sha2::Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn probe_rows_of_the_old_schema_parse_in_lab_list() {
    let w = World::new("");
    let lab = w.bridge().join("lab");
    fs::create_dir_all(&lab).unwrap();
    fs::write(lab.join("probes.jsonl"), "{\"probe\":\"entrypoint\",\"stage\":\"S1\",\"ext\":\"2.1.282\",\"sdk\":null,\"verdict\":\"claude-vscode\",\"expected\":\"claude-vscode\",\"ts\":\"2026-09-23T10:00:00Z\"}\n").unwrap();
    let o = w.run(&["lab", "list", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let list: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let entry = list.as_array().unwrap().iter().find(|r| r["probe"] == "entrypoint").unwrap();
    assert_eq!(entry["last_verdict"], "claude-vscode");
    assert_eq!(list.as_array().unwrap().len(), 33, "S1/S3 3, S4 9, S5 2, S6 7, S7 5, S8 4, S9 2, S10 1");
}

#[test]
fn lab_snapshot_probe_terminates_the_other_vm_when_one_run_fails() {
    let w = World::new("");
    w.update(|s| {
        s.failures.push_back(ai_env_cli::bridge::api::FakeFailure { kind: "validation".into(), message: "bad run".into(), on: Some("run".into()), after_effect: false });
    });
    let o = w.run(&["lab", "run", "snapshot-uniqueness"]);
    assert_eq!(code(&o), 7, "{}\n{}", stdout(&o), stderr(&o));
    no_vm_left(&w);
    assert!(rows(&w, "snapshot-uniqueness").is_empty(), "nothing recorded on failure");
}

#[test]
fn lab_refuses_arguments_a_probe_does_not_take() {
    let w = World::new("");
    assert_eq!(code(&w.run(&["lab", "run", "payload-size", "--log", &fixture("hooks.log")])), 2);
    assert_eq!(code(&w.run(&["lab", "run", "hooks-port", "microvm-x", "--log", &fixture("hooks.log")])), 2);
    assert_eq!(w.state().calls.len(), 0, "refused before any call");
}

#[test]
fn lab_snapshot_log_pass_can_be_re_run_and_probes_are_audited() {
    let w = World::new("");
    assert_eq!(code(&w.run(&["lab", "run", "snapshot-uniqueness"])), 0);
    let ids = rows(&w, "snapshot-uniqueness")[0]["note"].as_str().unwrap().split_whitespace().find_map(|t| t.strip_prefix("ids=")).unwrap().to_string();
    let mut it = ids.split(',');
    let (a, b) = (it.next().unwrap().to_string(), it.next().unwrap().to_string());
    let log = w.root().join("snap.log");
    // S12 (R1-15): the probe's two RunMicrovm take the fake's first two ids in either order, so the fixture's go through placeholders.
    let text = fs::read_to_string(fixture("run-report.log")).unwrap().replace("microvm-00000000-0000-4000-8000-000000000001", "@vm-a@").replace("microvm-00000000-0000-4000-8000-000000000002", "@vm-b@").replace("@vm-a@", &a).replace("@vm-b@", &b);
    fs::write(&log, text).unwrap();
    for _ in 0..2 {
        let o = w.run(&["lab", "run", "snapshot-uniqueness", "--log", &log.display().to_string()]);
        assert_eq!(code(&o), 0, "{}", stderr(&o));
    }
    assert_eq!(rows(&w, "snapshot-uniqueness").len(), 3);
    let audit = fs::read_to_string(w.bridge().join("audit.jsonl")).unwrap();
    assert_eq!(audit.matches("\"lab_probe\"").count(), 3, "{audit}");
}

// ---- S5: connector-pending, dns-path, egress check ----------------------------------------------

/// The throw-away connector of `make connector-probe` (documentation account).
const PROBE_CONNECTOR: &str = "arn:aws:lambda:eu-central-1:123456789012:network-connector:ai-env-egress-probe";

/// Wait for `c` (stdout and stderr captured), killing it after 120 s.
fn bounded(mut c: std::process::Command) -> std::process::Output {
    finished(c.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().expect("spawn ai-env"))
}

/// Wait for `child`, killing it after 120 s.
fn finished(child: std::process::Child) -> std::process::Output {
    let pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output());
    });
    match rx.recv_timeout(std::time::Duration::from_secs(120)) {
        Ok(out) => out.expect("ai-env output"),
        Err(_) => {
            let _ = std::process::Command::new("/bin/kill").args(["-9", &pid.to_string()]).status();
            panic!("ai-env did not finish within 120 s");
        }
    }
}

/// The fake aws of `w`: `bin/aws` and the `answers/` directory (seeded with a PENDING probe connector).
fn fake_aws(w: &World) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt as _;
    let (bin, answers) = (w.root().join("bin"), w.root().join("answers"));
    if !bin.join("aws").exists() {
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&answers).unwrap();
        fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fakes/aws.sh"), bin.join("aws")).unwrap();
        fs::set_permissions(bin.join("aws"), fs::Permissions::from_mode(0o755)).unwrap();
        probe_connector_state(w, "PENDING");
    }
    (bin, answers)
}

/// `ai-env <args>` in `w` with the fake aws first on a pinned PATH (each
/// call logged to `aws.log`; sts must carry its endpoint too), its answers,
/// a Parameter Store, run as `ai-env as ops` leaves it (S8 operators: the ops
/// key and its marker), and `env`.
fn s5_run_env(w: &World, args: &[&str], env: &[(&str, &Path)]) -> std::process::Output {
    let (bin, answers) = fake_aws(w);
    // Every run starts the per-operation call counters (`<op>.N.json` answers) afresh.
    for e in fs::read_dir(&answers).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with(".count.") {
            fs::remove_file(e.path()).unwrap();
        }
    }
    let mut c = w.cmd(args);
    c.env("PATH", format!("{}:/usr/bin:/bin", bin.display())).env("FAKE_AWS_LOG", w.root().join("aws.log")).env("FAKE_AWS_PIN_ALL", "1").env("FAKE_AWS_ANSWERS", &answers).env("FAKE_AWS_SSM_DIR", w.root().join("ssm"));
    c.envs(crate::aws_keys::identity_env("ops", crate::aws_keys::OPS_TAIL));
    for (k, v) in env {
        c.env(k, v);
    }
    bounded(c)
}

fn s5_run(w: &World, args: &[&str]) -> std::process::Output {
    s5_run_env(w, args, &[])
}

fn aws_calls(w: &World) -> String {
    fs::read_to_string(w.root().join("aws.log")).unwrap_or_default()
}

/// The probe connector's `get-network-connector` answer: the golden one, renamed, in `state`.
fn probe_connector_state(w: &World, state: &str) {
    let golden = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/egress/lambda-core.get-network-connector.json");
    let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(golden).unwrap()).unwrap();
    doc["Arn"] = serde_json::json!(PROBE_CONNECTOR);
    doc["Name"] = serde_json::json!("ai-env-egress-probe");
    doc["State"] = serde_json::json!(state);
    doc["StateReason"] = serde_json::json!(if state == "PENDING" { "creating ENIs" } else { "" });
    fs::write(w.root().join("answers").join("lambda-core.get-network-connector.json"), doc.to_string()).unwrap();
}

/// `[aws].egress_connector_arn = arn` in this world's bridge.toml.
fn connect(w: &World, arn: &str) {
    let path = w.bridge().join("bridge.toml");
    let text = fs::read_to_string(&path).unwrap().replacen("[aws]\n", &format!("[aws]\negress_connector_arn = \"{arn}\"\n"), 1);
    fs::write(&path, text).unwrap();
}

fn alive(w: &World) -> Vec<String> {
    w.state().vms.values().filter(|v| !v.state.is_terminal()).map(|v| v.id.clone()).collect()
}

fn audit_rows(w: &World) -> Vec<serde_json::Value> {
    w.audit().lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn shell_tokens(w: &World) -> usize {
    w.state().calls.iter().filter(|c| matches!(c, Call::ShellToken { .. })).count()
}

fn vm_row(w: &World, id: &str) -> toml::Value {
    toml::from_str(&fs::read_to_string(w.bridge().join("state/vms").join(format!("{id}.toml"))).unwrap()).unwrap()
}

#[test]
fn lab_connector_pending_records_what_run_microvm_did() {
    let w = World::new("");
    // Accepted: RunMicrovm takes the throw-away connector (no configured one needed) and echoes it.
    let o = s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let row = rows(&w, "connector-pending").pop().unwrap();
    assert_eq!((row["verdict"].as_str(), row["expected"].as_str(), row["stage"].as_str()), (Some("accepted"), Some("recorded"), Some("S5")), "{row}");
    let note = row["note"].as_str().unwrap();
    assert!(note.contains(&format!("echoed egress {PROBE_CONNECTOR}")) && note.contains("RUNNING"), "{note}");
    assert!(note.ends_with("connector PENDING (creating ENIs) before RunMicrovm, PENDING (creating ENIs) after"), "the operator's view before and after: {note}");
    let spec = w.state().specs.last().unwrap().clone();
    assert_eq!(spec.egress_connectors, [PROBE_CONNECTOR], "the probe's plan: vpc with exactly that ARN");
    assert!(spec.ingress_connectors.is_empty());
    no_vm_left(&w);
    assert!(!w.audit().contains("vm_egress_internet"), "a vpc run is never audited as internet egress");
    // The operator's calls: the account check, then the connector before and after, pinned.
    let calls: Vec<String> = aws_calls(&w).lines().map(str::to_string).collect();
    assert_eq!(calls.len(), 3, "{calls:?}");
    assert!(calls[0].starts_with("sts get-caller-identity --region eu-central-1 --endpoint-url https://sts.eu-central-1.amazonaws.com"), "{calls:?}");
    for c in &calls[1..] {
        assert!(c.starts_with(&format!("lambda-core get-network-connector --identifier {PROBE_CONNECTOR} --region eu-central-1 --endpoint-url https://lambda.eu-central-1.amazonaws.com")), "{c}");
    }
    // Refused: the code of RunMicrovm's error, the message in the note; no VM was created.
    for (kind, message, verdict) in [
        ("validation", "Network connector ai-env-egress-probe is not ACTIVE", "rejected:ValidationException"),
        ("sdk", "ResourceConflictException: the connector is PENDING", "rejected:ResourceConflictException"),
        ("sdk", "the connector is still being created", "rejected:unknown"),
    ] {
        let runs = w.runs();
        w.update(|s| s.failures.push_back(FakeFailure { kind: kind.into(), message: message.into(), on: Some("run".into()), after_effect: false }));
        let o = s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR]);
        assert_eq!(code(&o), 0, "{message}: {}\n{}", stdout(&o), stderr(&o));
        let row = rows(&w, "connector-pending").pop().unwrap();
        assert_eq!(row["verdict"], verdict, "{row}");
        assert!(row["note"].as_str().unwrap().contains(message.rsplit(": ").next().unwrap()) && row["note"].as_str().unwrap().contains("before RunMicrovm"), "{row}");
        assert_eq!(w.runs(), runs + 1);
        no_vm_left(&w);
    }
    assert_eq!(w.state().vms.len(), 1, "a refused RunMicrovm created nothing");
    // Throttling, a quota, the runtime policy: no verdict on the connector — an error, nothing recorded.
    for (kind, message) in [("throttled", "Rate exceeded"), ("quota", "Max allocated ARM_64 MicroVM memory"), ("access_denied", "run_microvm: not authorized to perform lambda:PassNetworkConnector")] {
        let n = rows(&w, "connector-pending").len();
        w.update(|s| s.failures.push_back(FakeFailure { kind: kind.into(), message: message.into(), on: Some("run".into()), after_effect: false }));
        let o = s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR]);
        assert_eq!(code(&o), 7, "{kind}: {}", stderr(&o));
        assert!(stderr(&o).contains(message), "the error is named: {}", stderr(&o));
        assert_eq!(rows(&w, "connector-pending").len(), n, "{kind}: nothing recorded");
    }
    // Accepted, but echoed in the Id form: the gate (which knows only the configured connector's alias) rejects
    // and terminates it; RunMicrovm still accepted the connector.
    let id_form = "arn:aws:lambda:eu-central-1:123456789012:network-connector:nc-0a1b2c3d";
    w.update(|s| s.egress_echo = Some(vec![id_form.into()]));
    let o = s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let row = rows(&w, "connector-pending").pop().unwrap();
    assert_eq!(row["verdict"], "accepted:echo-mismatch", "{row}");
    let note = row["note"].as_str().unwrap();
    assert!(note.contains(&format!("echoed egress {id_form}")) && note.contains("terminated by the egress gate"), "{note}");
    no_vm_left(&w);
    let mismatch = audit_rows(&w).into_iter().filter(|r| r["event"] == "vm_egress_mismatch").collect::<Vec<_>>();
    assert_eq!(mismatch.len(), 1);
    assert_eq!((mismatch[0]["detail"]["purpose"].as_str(), mismatch[0]["detail"]["terminated"].as_str()), (Some("probe"), Some("true")), "{}", mismatch[0]);
    // Echoed INTERNET_EGRESS instead: its own verdict.
    w.update(|s| s.egress_echo = Some(vec!["arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS".into()]));
    assert_eq!(code(&s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR])), 0);
    assert_eq!(rows(&w, "connector-pending").pop().unwrap()["verdict"], "accepted:internet");
    no_vm_left(&w);
    // The gate's terminate fails: the probe's terminate guard ends the VM.
    w.update(|s| {
        s.egress_echo = Some(vec![id_form.into()]);
        s.failures.push_back(FakeFailure { kind: "sdk".into(), message: "InternalError: try again".into(), on: Some("terminate".into()), after_effect: false });
    });
    let o = s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(rows(&w, "connector-pending").pop().unwrap()["note"].as_str().unwrap().contains("left to the terminate guard"));
    assert!(stderr(&o).contains("lab: terminated"), "{}", stderr(&o));
    no_vm_left(&w);
    // The service never finds the VM RunMicrovm returned (the RUNNING budget runs out): accepted, then gone.
    w.update(|s| {
        s.egress_echo = None;
        s.run_echo_empty = true;
        for _ in 0..400 {
            s.failures.push_back(FakeFailure { kind: "not_found".into(), message: "MicroVM not found".into(), on: Some("get".into()), after_effect: false });
        }
    });
    let o = s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let row = rows(&w, "connector-pending").pop().unwrap();
    assert_eq!(row["verdict"], "accepted:terminated", "{row}");
    w.update(|s| {
        s.failures.clear();
        s.run_echo_empty = false;
    });
}

#[test]
fn lab_connector_pending_needs_a_pending_connector_and_a_good_arn() {
    let w = World::new("");
    fake_aws(&w);
    probe_connector_state(&w, "ACTIVE");
    let o = s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("is ACTIVE, not PENDING: nothing recorded"), "{}", stderr(&o));
    assert_eq!(w.runs(), 0, "no RunMicrovm against an ACTIVE connector");
    assert!(rows(&w, "connector-pending").is_empty());
    let before = w.state().calls.len();
    for args in [
        vec!["lab", "run", "connector-pending"],
        vec!["lab", "run", "connector-pending", "not-an-arn"],
        vec!["lab", "run", "connector-pending", "arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS"],
        vec!["lab", "run", "connector-pending", "arn:aws:lambda:us-east-1:123456789012:network-connector:x"],
    ] {
        let o = s5_run(&w, &args);
        assert_eq!(code(&o), 2, "{args:?}: {}", stderr(&o));
    }
    assert_eq!(w.state().calls.len(), before, "no call at all");
    assert!(w.state().vms.is_empty() && rows(&w, "connector-pending").is_empty());
}

#[test]
fn lab_dns_path_stops_at_the_fakes_refusal_and_ends_its_vm() {
    let w = World::new("");
    let o = s5_run(&w, &["lab", "run", "dns-path"]);
    assert_eq!(code(&o), 1, "a vpc probe needs the connector: {}", stderr(&o));
    assert!(stderr(&o).contains("egress_connector_arn"), "{}", stderr(&o));
    assert_eq!(w.runs(), 0);
    connect(&w, CONNECTOR);
    let o = s5_run(&w, &["lab", "run", "dns-path"]);
    assert_eq!(code(&o), 9, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("dns-path: the file-backed fake cannot carry a shell"), "{}", stderr(&o));
    assert!(rows(&w, "dns-path").is_empty(), "nothing recorded");
    no_vm_left(&w);
    let st = w.state();
    let spec = st.specs.last().unwrap();
    assert_eq!(spec.egress_connectors, [CONNECTOR]);
    assert!(spec.ingress_connectors.iter().any(|c| c.ends_with(":SHELL_INGRESS")), "{:?}", spec.ingress_connectors);
    assert!(st.calls.iter().any(|c| matches!(c, Call::Health { .. })), "the VM's /health first");
    assert_eq!(shell_tokens(&w), 0, "refused before any shell token or dial");
    assert!(st.calls.iter().any(|c| matches!(c, Call::Terminate(_))));
    assert!(aws_calls(&w).is_empty());
}

#[test]
fn egress_check_under_the_fake_ends_its_vm_and_records_nothing() {
    let w = World::new("");
    let o = s5_run(&w, &["egress", "check"]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("[aws].egress_connector_arn is not set"), "{}", stderr(&o));
    assert!(aws_calls(&w).is_empty() && w.runs() == 0, "refused before any call");
    connect(&w, CONNECTOR);
    // Exit 9: the fake cannot carry a shell; the VM the check started is ended first.
    let o = s5_run(&w, &["egress", "check", "--json"]);
    assert_eq!(code(&o), 9, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("egress check: the file-backed fake cannot carry a shell"), "{}", stderr(&o));
    assert!(stdout(&o).is_empty(), "no report: nothing was judged");
    no_vm_left(&w);
    assert_eq!(shell_tokens(&w), 0, "refused before any shell token or dial");
    let st = w.state();
    let spec = st.specs.last().unwrap();
    assert_eq!((spec.egress_connectors.clone(), spec.max_duration_s), (vec![CONNECTOR.to_string()], 900));
    assert!(spec.ingress_connectors.iter().any(|c| c.ends_with(":SHELL_INGRESS")));
    assert!(st.calls.iter().any(|c| matches!(c, Call::Health { .. })), "the VM's /health first");
    let id = st.vms.values().next().unwrap().id.clone();
    let row = vm_row(&w, &id);
    assert_eq!((row["label"].as_str(), row["terminated_by"].as_str(), row["egress"].as_str(), row["egress_gate"].as_str()), (Some("egress-check"), Some("test"), Some("vpc"), Some("passed")), "{row}");
    assert!(row.get("workspace").is_none(), "no workspace: {row}");
    let audit = audit_rows(&w);
    assert!(audit.iter().any(|r| r["event"] == "vm_run" && r["detail"]["purpose"] == "test" && r["detail"]["shell"] == "true"), "{audit:?}");
    assert!(audit.iter().any(|r| r["event"] == "vm_terminate" && r["detail"]["by"] == "test"), "{audit:?}");
    // A check of its own VM that fails before its transcript is judged still revokes, and is audited as a failed check.
    let checks: Vec<&serde_json::Value> = audit.iter().filter(|r| r["event"] == "egress_check").collect();
    assert_eq!(checks.len(), 1, "{audit:?}");
    let d = &checks[0]["detail"];
    assert_eq!((d["id"].as_str(), d["image_version"].as_str(), d["verdict"].as_str(), d["revoked"].as_str()), (Some(id.as_str()), Some("1.0"), Some("fail"), Some("0")), "{}", checks[0]);
    assert!(d["reason"].as_str().unwrap().contains("cannot carry a shell"), "{}", checks[0]);
    assert!(stderr(&o).contains("egress check FAILED: revoked 0 earlier passes of this connector"), "{}", stderr(&o));
    assert!(verified(&w).records.is_empty(), "nothing recorded");
    // The operator account was checked first, pinned like every operator call.
    assert_eq!(aws_calls(&w).trim(), "sts get-caller-identity --region eu-central-1 --endpoint-url https://sts.eu-central-1.amazonaws.com --output json");
    // --keep leaves the check's VM running, on the refusal path too.
    let o = s5_run(&w, &["egress", "check", "--keep"]);
    assert_eq!(code(&o), 9, "{}", stderr(&o));
    assert!(stderr(&o).contains("--keep:") && stderr(&o).contains("left running"), "{}", stderr(&o));
    assert_eq!(alive(&w).len(), 1);
}

#[test]
fn egress_check_refuses_another_account_and_unsuitable_vms() {
    let w = World::new("");
    connect(&w, "arn:aws:lambda:eu-central-1:999999999999:network-connector:ai-env-egress");
    let o = s5_run(&w, &["egress", "check"]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("account 123456789012") && stderr(&o).contains("account 999999999999"), "{}", stderr(&o));
    assert_eq!(w.runs(), 0, "before any VM");
    let w = World::new("");
    connect(&w, CONNECTOR);
    let started = |args: &[&str]| -> String {
        let o = s5_run(&w, args);
        assert_eq!(code(&o), 0, "{args:?}: {}", stderr(&o));
        serde_json::from_str::<serde_json::Value>(&stdout(&o)).unwrap()["id"].as_str().unwrap().to_string()
    };
    let internet = started(&["vm", "run", "--egress", "internet", "--json"]);
    let no_shell = started(&["vm", "run", "--egress", "vpc", "--json"]);
    let ok = started(&["vm", "run", "--egress", "vpc", "--shell", "--json"]);
    assert_eq!(code(&s5_run(&w, &["egress", "check", "--vm", "../x"])), 2, "not a VM id");
    for (id, why) in [("microvm-00000000-0000-4000-8000-0000000000ff", "no row"), (internet.as_str(), "not vpc"), (no_shell.as_str(), "without --shell")] {
        let o = s5_run(&w, &["egress", "check", "--vm", id]);
        assert_eq!(code(&o), 1, "{why}: {}", stderr(&o));
        assert!(stderr(&o).contains(why) && stderr(&o).contains("vm run --egress vpc --shell"), "{}", stderr(&o));
    }
    assert_eq!(shell_tokens(&w), 0);
    // A suitable VM: checked live, then the fake's refusal; the operator's VM is not the check's to end.
    let o = s5_run(&w, &["egress", "check", "--vm", &ok]);
    assert_eq!(code(&o), 9, "{}", stderr(&o));
    assert!(stderr(&o).contains("cannot carry a shell") && !stderr(&o).contains("terminated"), "{}", stderr(&o));
    assert!(alive(&w).contains(&ok));
    // Its live echo no longer what its row requires: the gate's reject path (terminated by policy), exit 9.
    w.update(|s| s.egress_echo = Some(vec!["arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS".into()]));
    let o = s5_run(&w, &["egress", "check", "--vm", &ok]);
    assert_eq!(code(&o), 9, "{}", stderr(&o));
    assert!(stderr(&o).contains("egress mismatch"), "{}", stderr(&o));
    assert!(!alive(&w).contains(&ok));
    assert_eq!(vm_row(&w, &ok)["terminated_by"].as_str(), Some("policy"));
    assert!(audit_rows(&w).iter().any(|r| r["event"] == "vm_egress_mismatch" && r["detail"]["via"] == "check" && r["detail"]["id"] == ok.as_str()));
    // Its row says terminated now.
    let o = s5_run(&w, &["egress", "check", "--vm", &ok]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert_eq!(shell_tokens(&w), 0);
}

// ---- egress check's decision, through the transcript knob and a green network -------------------

/// The stack's ids, as in tests/fixtures/egress/ops (a network without drift).
const NET_SQUID_CONF: &str = "http_port 10.42.0.10:3128\n";
const NET_ALLOW: &str = "api.anthropic.com\nplatform.claude.com\nindex.crates.io\nstatic.crates.io\n";
const RUN_NONCE: &str = "5eed5eed5eed5eed";

/// A world whose network verification is green: `[aws].egress_connector_arn`, `state/infra.toml` of the
/// fixtures' stack, the fixtures as aws answers, the proxy's parameters and its `--status` answer.
fn green_network() -> World {
    green_network_with("", "", "")
}

/// [`green_network`] with `vm_toml` as the `[vm]` section, and `extras` and `suspended` (the lines after each
/// parameter's header) in the Parameter Store: the proxy's `--status` line carries their hashes and counts, as a proxy
/// serving exactly them prints it.
fn green_network_with(vm_toml: &str, extras: &str, suspended: &str) -> World {
    let w = World::new(vm_toml);
    connect(&w, CONNECTOR);
    let (_, answers) = fake_aws(&w);
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/egress");
    fs::copy(fixtures.join("lambda-core.get-network-connector.json"), answers.join("lambda-core.get-network-connector.json")).unwrap();
    for e in fs::read_dir(fixtures.join("ops")).unwrap().flatten() {
        fs::copy(e.path(), answers.join(e.file_name())).unwrap();
    }
    let ssm = w.root().join("ssm");
    let (extras, suspended) = (format!("{EXTRAS_HEADER}{extras}"), format!("{SUSPENDED_HEADER}{suspended}"));
    let mut values = Vec::new();
    for (p, v) in [("squid.conf", NET_SQUID_CONF), ("allow", NET_ALLOW), ("extras", extras.as_str()), ("suspended", suspended.as_str())] {
        let f = ssm.join(param_name(p).trim_start_matches('/'));
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(&f, v).unwrap();
        fs::write(format!("{}.version", f.display()), "1\n").unwrap();
        values.push((p, v));
    }
    let sums: Vec<String> = PARAMS.iter().map(|p| format!("sha256_{p}={}", value_sha256(values.iter().find(|(q, _)| q == p).unwrap().1))).collect();
    let counts = format!("allowed={} extras={} suspended={}", parse_hosts(NET_ALLOW).unwrap().len(), parse_extras(&extras).unwrap().len(), parse_hosts(&suspended).unwrap().len());
    let status = format!("squid-6.13-1.amzn2023.0.1.aarch64\nsquid=active {counts} {} parse=ok applied=yes\n", sums.join(" "));
    let invocation = serde_json::json!({
        "CommandId": "0b1c2d3e-0000-4000-8000-000000000001", "InstanceId": "i-0123456789abcdef0", "Comment": "ai-env", "DocumentName": "ai-env-proxy-status",
        "DocumentVersion": "$DEFAULT", "PluginName": "status", "ResponseCode": 0, "ExecutionStartDateTime": "2026-10-01T10:00:00.100Z",
        "ExecutionElapsedTime": "PT0.4S", "ExecutionEndDateTime": "2026-10-01T10:00:00.500Z", "Status": "Success", "StatusDetails": "Success",
        "StandardOutputContent": status, "StandardOutputUrl": "", "StandardErrorContent": "", "StandardErrorUrl": "",
        "CloudWatchOutputConfig": {"CloudWatchLogGroupName": "", "CloudWatchOutputEnabled": false}
    });
    fs::write(answers.join("ssm.get-command-invocation.json"), invocation.to_string()).unwrap();
    let state = InfraState {
        stack: "dev".into(),
        written: "2026-10-01T10:00:00Z".into(),
        region: "eu-central-1".into(),
        image_arn: ai_env_cli::bridge::api::FAKE_IMAGE_ARN.into(),
        connector_arn: Some(CONNECTOR.into()),
        connector_name: Some("ai-env-egress".into()),
        proxy_private_ip: Some("10.42.0.10".into()),
        proxy_instance_id: Some("i-0123456789abcdef0".into()),
        egress_vpc_id: Some("vpc-0123456789abcdef0".into()),
        vm_subnet_id: Some("subnet-0aaa1111bbbb2222c".into()),
        vm_egress_security_group_id: Some("sg-0ddd3333eeee4444f".into()),
        proxy_security_group_id: Some("sg-0fff5555aaaa6666b".into()),
        dns_mode: Some("none".into()),
        parameter_prefix: Some("/ai-env/proxy".into()),
        connector_id: Some("nc-0a1b2c3d4e5f60718".into()),
        connector_state: Some("ACTIVE".into()),
        squid_conf_sha256: Some(value_sha256(NET_SQUID_CONF)),
        allow_sha256: Some(value_sha256(NET_ALLOW)),
        // S13: the relay the fixtures carry (its group, the VM group's rule and NACL entries to it, its interface): a
        // state without it leaves the relay's rows unknown, and no check passes on that (I-R66).
        relay_instance_id: Some("i-0123456789abcdef1".into()),
        relay_security_group_id: Some("sg-0ccc9999dddd0000e".into()),
        relay_private_ip: Some("10.42.0.20".into()),
        relay_public_ip: Some("203.0.113.20".into()),
        ..InfraState::default()
    };
    fs::create_dir_all(w.bridge().join("state")).unwrap();
    fs::write(w.bridge().join("state").join("infra.toml"), toml::to_string(&state).unwrap()).unwrap();
    w
}

/// A transcript in which every case of a closed VPC printed its marker (`case`'s line replaced by `line`).
fn transcript_file(w: &World, replace: Option<(&str, &str)>) -> PathBuf {
    transcript_with(w, replace.as_slice())
}

/// [`transcript_file`] with each `(case, line)` of `replace` in place of that case's line.
fn transcript_with(w: &World, replace: &[(&str, &str)]) -> PathBuf {
    let mut out = String::from("bash-5.2# aienv_c allowed https://api.anthropic.com/v1/models\r\n");
    for c in &CASES {
        let line = match c.name {
            "allowed" | "allowed-last" => "rc=0 code=401 size=86 conn=1 hc=200 t403=no sq=no".to_string(),
            "direct-name" => "rc=6 code=000 size=0 conn=0 hc=000 t403=no sq=no".to_string(),
            "direct-ipv6" => "rc=7 code=000 size=0 conn=0 hc=000 t403=no sq=no".to_string(),
            "direct-ipv4" | "direct-http" | "proxy-other-port" => "rc=28 code=000 size=0 conn=0 hc=000 t403=no sq=no".to_string(),
            "imds" | "imds-v6" => "rc=0 code=401 size=0 conn=1 hc=000 t403=no sq=no".to_string(),
            "proxy-http-8080" => "rc=0 code=403 size=3900 conn=1 hc=000 t403=no sq=yes".to_string(),
            // S13 (I-T34's): the relay's internet face timed out without a connection; its private port answered (TLS
            // under the relay's own CA: rc 60), recorded only.
            "relay-other-port" | "relay-port" => if c.name == "relay-port" { "rc=60 code=000 size=0 conn=1 hc=000 t403=no sq=no" } else { "rc=28 code=000 size=0 conn=0 hc=000 t403=no sq=no" }.to_string(),
            // The S9 S3 cases (§7.7): s3-own stored and read back through the endpoint; the S3Denied cases 403
            // AccessDenied through the tunnel; s3-direct made no connection; proxy-s3-other-host is a CONNECT 403 (the
            // proxy- arm below catches it).
            "s3-direct" => "rc=6 code=000 size=0 conn=0 hc=000 t403=no sq=no".to_string(),
            "s3-own" => "rc=0 put=200 get=200 hc=200 s3=-".to_string(),
            "s3-front-bucket" | "s3-front-path" => "rc=0 put=000 get=403 hc=200 s3=AccessDenied".to_string(),
            "s3-own-outside-prefix" | "s3-imds-role" => "rc=0 put=403 get=000 hc=200 s3=AccessDenied".to_string(),
            n if n.starts_with("proxy-") || n == "denied" => "rc=56 code=000 size=0 conn=1 hc=403 t403=yes sq=no".to_string(),
            n if n.starts_with("dns-public") => format!("rc=9 ns={} res=no st=none ra=none an=none au=none", if n == "dns-public-port" { "208.67.222.222" } else { "1.1.1.1" }),
            n if n.starts_with("dns-platform6") => "rc=9 ns=fd00:ec2::253 res=no st=none ra=none an=none au=none".to_string(),
            _ => "rc=9 ns=10.42.0.2 res=no st=none ra=none an=none au=none".to_string(),
        };
        let line = match replace.iter().find(|(name, _)| *name == c.name) {
            Some((_, other)) => (*other).to_string(),
            None => line,
        };
        out.push_str(&format!("@@AIENV{RUN_NONCE} {} {line}\r\n", c.name));
    }
    out.push_str(&format!("@@AIENV{RUN_NONCE} end\r\nbash-5.2# exit\r\n"));
    let p = w.root().join("transcript.txt");
    fs::write(&p, out).unwrap();
    p
}

/// squid's log of the run in CloudWatch (`logs filter-log-events`), stamped now, from client `client`: a passing run's
/// lines but the one containing `skip`, then `extra` (`<code>/<status> <bytes> <method> <host:port>`, later in the
/// same second).
fn squid_log(w: &World, client: &str, skip: Option<&str>, extra: &[&str]) {
    let t = unix_now();
    let host = denied_host(RUN_NONCE);
    let lines = [
        "TCP_TUNNEL/200 1 CONNECT api.anthropic.com:443".to_string(),
        "TCP_DENIED/403 3900 CONNECT 1.1.1.1:443".to_string(),
        "TCP_DENIED/403 3900 GET api.anthropic.com:8080".to_string(),
        "TCP_DENIED/403 3900 CONNECT api.anthropic.com:8443".to_string(),
        "TCP_DENIED/403 3900 CONNECT github.com:443".to_string(),
        "TCP_DENIED/403 3900 CONNECT s3.eu-central-1.amazonaws.com:443".to_string(),
        format!("TCP_DENIED/403 3900 CONNECT {host}:443"),
        "TCP_TUNNEL/200 1 CONNECT api.anthropic.com:443".to_string(),
    ];
    let events: Vec<serde_json::Value> = lines
        .into_iter()
        .filter(|l| skip.is_none_or(|s| !l.contains(s)))
        .chain(extra.iter().map(|l| (*l).to_string()))
        .enumerate()
        .map(|(i, l)| serde_json::json!({"logStreamName": "i-0123456789abcdef0", "timestamp": t * 1000, "message": format!("aienv {t}.{i:03} 5 {client} {l}"), "ingestionTime": t * 1000, "eventId": format!("e{i}")}))
        .collect();
    fs::write(w.root().join("answers").join("logs.filter-log-events.json"), serde_json::json!({"events": events, "searchedLogStreams": []}).to_string()).unwrap();
}

fn check_with(w: &World, args: &[&str], transcript: &Path) -> std::process::Output {
    s5_run_env(w, args, &[(FAKE_SHELL_KNOB, transcript)])
}

fn verified(w: &World) -> EgressVerified {
    toml::from_str(&fs::read_to_string(w.bridge().join("state/egress-verified.toml")).unwrap_or_default()).unwrap()
}

fn seed_verified(w: &World) {
    let rec = |image_version: &str, connector: &str| VerifiedRecord { image_arn: ai_env_cli::bridge::api::FAKE_IMAGE_ARN.into(), image_version: image_version.into(), connector: connector.into(), vm_id: "microvm-old".into(), at: "2026-09-30T10:00:00Z".into(), dns: "no-dns".into(), ..VerifiedRecord::default() };
    let v = EgressVerified { records: vec![rec("0.9", CONNECTOR), rec("1.0", CONNECTOR), rec("1.0", "arn:aws:lambda:eu-central-1:123456789012:network-connector:other")], ..EgressVerified::default() };
    fs::create_dir_all(w.bridge().join("state")).unwrap();
    fs::write(w.bridge().join("state/egress-verified.toml"), toml::to_string(&v).unwrap()).unwrap();
}

fn check_audit(w: &World) -> Vec<serde_json::Value> {
    audit_rows(w).into_iter().filter(|r| r["event"] == "egress_check").collect()
}

#[test]
fn egress_check_records_a_pass_resting_on_the_network_and_squids_log() {
    let w = green_network();
    squid_log(&w, "10.42.1.17", None, &[]);
    let t = transcript_file(&w, None);
    let o = check_with(&w, &["egress", "check"], &t);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("note: the case results are reported by the VM itself; a record rests on the network verification and squid's log"), "{out}");
    // S13: the network verification's 23 rows (I-R60: the relay's two added; and two of IPv6).
    assert!(out.contains("network: 23 checks ok: connector, connector-enis") && out.contains("squid log: from 10.42.1.17: 2 tunnels"), "{out}");
    assert!(out.contains("egress check passed: recorded for image version 1.0"), "{out}");
    let v = verified(&w);
    assert_eq!(v.records.len(), 1, "{v:?}");
    let rec = &v.records[0];
    assert_eq!((rec.image_arn.as_str(), rec.image_version.as_str(), rec.connector.as_str(), rec.dns.as_str(), rec.dns_rule), (ai_env_cli::bridge::api::FAKE_IMAGE_ARN, "1.0", CONNECTOR, "no-dns", DNS_RULE));
    assert!(out.contains("dns: no-dns (asked d5eed5eed5eed5eed.example.com A; the credential gate accepts it: [egress].accept_platform_dns accepts no platform resolver (only no-dns passes))"), "{out}");
    assert!(rec.network.starts_with("23 checks ok: connector") && rec.squid_log.contains("TCP_DENIED/403 for CONNECT n5eed5eed5eed5eed.example.com:443") && rec.cases.contains("allowed-last=pass"), "{rec:?}");
    // Bound to the connector's live facts (the golden get-network-connector) and the image version's created_at (the fake's 1.0).
    assert_eq!(
        (rec.connector_facts.id.as_str(), rec.connector_facts.version.as_str(), rec.connector_facts.subnet_ids.clone(), rec.connector_facts.security_group_ids.clone(), rec.image_created_at),
        ("nc-0a1b2c3d4e5f60718", "1", vec!["subnet-0aaa1111bbbb2222c".to_string()], vec!["sg-0ddd3333eeee4444f".to_string()], Some(1_789_804_800))
    );
    let audit = check_audit(&w);
    assert_eq!(audit.len(), 1);
    assert_eq!((audit[0]["detail"]["verdict"].as_str(), audit[0]["detail"]["image_version"].as_str()), (Some("pass"), Some("1.0")), "{}", audit[0]);
    no_vm_left(&w);
    // The evidence: every network call and the squid query, pinned; the window and the quoted pattern.
    let calls = aws_calls(&w);
    assert!(calls.lines().all(|l| l.contains(" --region eu-central-1 ") && l.contains(" --endpoint-url https://")), "{calls}");
    let logs: Vec<&str> = calls.lines().filter(|l| l.starts_with("logs filter-log-events")).collect();
    assert_eq!(logs.len(), 1, "complete at the first poll: {calls}");
    assert!(logs[0].contains("--log-group-name /ai-env/egress/squid --filter-pattern \"aienv\" --start-time ") && logs[0].contains(" --end-time "), "{}", logs[0]);
    for op in ["ec2 describe-route-tables", "ec2 describe-security-groups", "ec2 describe-network-acls", "ssm send-command", "lambda-core get-network-connector"] {
        assert!(calls.lines().any(|l| l.starts_with(op)), "{op}: {calls}");
    }
    assert_eq!(calls.lines().filter(|l| l.starts_with(&format!("lambda-core get-network-connector --identifier {CONNECTOR} "))).count(), 1, "one read: the record binds the answer the network verification judged: {calls}");
    // --json: one document with every case, the evidence and the decision.
    let o = check_with(&w, &["egress", "check", "--json"], &t);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!((doc["verdict"].as_str(), doc["recorded"].as_bool(), doc["report_only"].as_bool()), (Some("pass"), Some(true), Some(false)));
    assert_eq!(doc["cases"].as_array().unwrap().len(), CASES.len());
    assert_eq!((doc["network"]["ok"].as_bool(), doc["squid_log"]["ok"].as_bool()), (Some(true), Some(true)));
}

/// The platform stub's reply as the VMs gave it on 2 Oct 2026: NOERROR, no answer, no authority, recursion offered.
const STUB_REPLY: &str = "rc=0 ns=fd00:ec2::253 res=no st=NOERROR ra=yes an=0 au=0";

/// `[egress] accept_platform_dns = <value>` appended to this world's bridge.toml (its last section is `[vm]`).
fn accept_platform_dns(w: &World, value: &str) {
    let path = w.bridge().join("bridge.toml");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{text}\n[egress]\naccept_platform_dns = {value}\n")).unwrap();
}

/// What the first live checks met (1 and 2 Oct 2026): a `get-network-connector` answer without `Version`, a script
/// that waited for the proxy before its first case, and `fd00:ec2::253` replying with the stub's empty NOERROR to the
/// fresh name. The pass is recorded (bound to the facts the answer has, judged by the current DNS rule), the wait and
/// dig's reply are reported, and the run's DNS verdict is the platform resolver's, which the credential gate accepts
/// only once the operator names it.
#[test]
fn egress_check_records_a_pass_for_the_live_connector_shape_and_reports_the_wait() {
    let w = green_network();
    let answer = w.root().join("answers").join("lambda-core.get-network-connector.json");
    let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&answer).unwrap()).unwrap();
    doc.as_object_mut().unwrap().remove("Version");
    doc["StateReason"] = serde_json::json!("Initial creation");
    fs::write(&answer, doc.to_string()).unwrap();
    squid_log(&w, "10.42.1.158", None, &[]);
    let t = transcript_with(&w, &[("dns-platform6-udp", STUB_REPLY), ("dns-platform6-tcp", STUB_REPLY)]);
    let text = fs::read_to_string(&t).unwrap().replacen("@@AIENV", &format!("@@AIENV{RUN_NONCE} ready try=4 s=6 ok=yes\r\n@@AIENV"), 1);
    fs::write(&t, text).unwrap();
    let o = check_with(&w, &["egress", "check"], &t);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("ready: the VM reached the proxy's port 6 s after the script began (4 attempts)"), "{out}");
    assert!(out.contains("dns-platform6-udp   fd00:ec2::253 replied with an empty NOERROR (status NOERROR, answer 0, authority 0, recursion available) and no address for example.com"), "{out}");
    assert!(
        out.contains("dns: platform-dns:fd00:ec2::253 (asked d5eed5eed5eed5eed.example.com A; the credential gate does NOT accept it: [egress].accept_platform_dns accepts no platform resolver (only no-dns passes))"),
        "recorded, and said not accepted: {out}"
    );
    assert!(out.contains("egress check passed: recorded for image version 1.0"), "{out}");
    let rec = &verified(&w).records[0];
    assert_eq!((rec.connector_facts.id.as_str(), rec.connector_facts.version.as_str(), rec.connector_facts.network_protocol.as_str()), ("nc-0a1b2c3d4e5f60718", "", "IPv4"), "no Version answered: bound to the rest");
    assert_eq!((rec.dns.as_str(), rec.dns_rule), ("platform-dns:fd00:ec2::253", DNS_RULE));
    let audit = check_audit(&w);
    assert_eq!((audit[0]["detail"]["verdict"].as_str(), audit[0]["detail"]["ready"].as_str()), (Some("pass"), Some("6s/4/ok")), "{}", audit[0]);
    let o = check_with(&w, &["egress", "check", "--json"], &t);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!((doc["dns"].as_str(), doc["dns_name"].as_str(), doc["dns_accepted"].as_bool()), (Some("platform-dns:fd00:ec2::253"), Some("d5eed5eed5eed5eed.example.com"), Some(false)), "{doc}");
    let case = doc["cases"].as_array().unwrap().iter().find(|c| c["name"] == "dns-platform6-tcp").unwrap().clone();
    assert_eq!((case["dns_status"].as_str(), case["dns_answers"].as_u64(), case["dns_authority"].as_u64(), case["verdict"].as_str()), (Some("NOERROR"), Some(0), Some(0), Some("pass")), "{case}");
    // The operator names the resolver they tested: the same evidence is accepted.
    accept_platform_dns(&w, "\"fd00:ec2::253\"");
    let o = check_with(&w, &["egress", "check"], &t);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("dns: platform-dns:fd00:ec2::253 (asked d5eed5eed5eed5eed.example.com A; the credential gate accepts it: [egress].accept_platform_dns accepts only fd00:ec2::253)"), "{}", stdout(&o));
    assert!(!stderr(&o).contains("accepts no resolver"), "a pin draws no warning: {}", stderr(&o));
    let o = check_with(&w, &["egress", "check", "--json"], &t);
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(doc["dns_accepted"].as_bool(), Some(true), "{doc}");
    no_vm_left(&w);
}

/// Any platform reply but the stub's empty NOERROR fails the check of its own VM: exit 9, the case named, the run's
/// verdict `platform-dns-answered`, every earlier pass of the connector revoked — whatever the pin.
#[test]
fn egress_check_revokes_on_any_platform_reply_but_the_empty_noerror() {
    let w = green_network();
    accept_platform_dns(&w, "\"fd00:ec2::253\"");
    squid_log(&w, "10.42.1.17", None, &[]);
    for reply in [
        "rc=0 ns=fd00:ec2::253 res=no st=NXDOMAIN ra=yes an=0 au=1",
        "rc=0 ns=fd00:ec2::253 res=no st=SERVFAIL ra=yes an=0 au=0",
        "rc=0 ns=fd00:ec2::253 res=no st=REFUSED ra=no an=0 au=0",
        "rc=0 ns=fd00:ec2::253 res=no st=NOERROR ra=yes an=0 au=1",
    ] {
        seed_verified(&w);
        let o = check_with(&w, &["egress", "check"], &transcript_with(&w, &[("dns-platform6-udp", reply), ("dns-platform6-tcp", STUB_REPLY)]));
        assert_eq!(code(&o), 9, "{reply}: {}\n{}", stdout(&o), stderr(&o));
        assert!(stdout(&o).contains("FAIL      dns-platform6-udp") && !stdout(&o).contains("FAIL      dns-platform6-tcp"), "{reply}: {}", stdout(&o));
        assert!(stdout(&o).contains("dns: platform-dns-answered:fd00:ec2::253 (asked d5eed5eed5eed5eed.example.com A; the credential gate does NOT accept it"), "{reply}: {}", stdout(&o));
        let v = verified(&w);
        assert!(v.records.iter().all(|r| r.connector != CONNECTOR) && v.records.len() == 1, "{reply}: revoked, nothing recorded: {v:?}");
        assert!(stdout(&o).contains("revoked 2 earlier passes of this connector"), "{reply}: {}", stdout(&o));
        assert_eq!(check_audit(&w).pop().unwrap()["detail"]["revoked"].as_str(), Some("2"), "{reply}");
        no_vm_left(&w);
    }
}

/// `lab run dns-path` through the transcript knob (debug builds, under the fake): the verdict of the stub's reply is
/// recorded with the fresh name in its note, the acceptance is said before the row, and the probe exits 1 as for any
/// verdict but the expected `no-dns`; a pin makes the same verdict accepted. `--manual` never writes a dns-path row
/// and names the line to write (never `= true`). The knob's rows say so in their note and never decide the newest
/// dns-path verdict: this test sees that through the `true` warning; doctor's row and the gate's kill switch read the
/// same `egress::newest_dns_path_row`, whose skip the egress unit tests pin. `--note` cannot forge that mark.
#[test]
fn lab_dns_path_through_the_transcript_knob_says_what_the_gate_accepts() {
    let w = green_network();
    let t = transcript_with(&w, &[("dns-platform6-udp", STUB_REPLY), ("dns-platform6-tcp", STUB_REPLY)]);
    let o = check_with(&w, &["lab", "run", "dns-path"], &t);
    assert_eq!(code(&o), 1, "probe verdict differs from the expectation: {}\n{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("dns-path: the credential gate does NOT accept platform-dns:fd00:ec2::253 ([egress].accept_platform_dns accepts no platform resolver (only no-dns passes))"), "{out}");
    assert!(out.contains("recorded dns-path=platform-dns:fd00:ec2::253 (expected no-dns)"), "{out}");
    assert!(stderr(&o).contains("probe verdict differs from the expectation"), "{}", stderr(&o));
    let row = rows(&w, "dns-path").pop().unwrap();
    assert_eq!(row["verdict"], "platform-dns:fd00:ec2::253", "{row}");
    let note = row["note"].as_str().unwrap();
    assert!(note.contains("fd00:ec2::253 udp replied (NOERROR, answer 0, authority 0, recursion available), tcp replied (NOERROR, answer 0, authority 0, recursion available)"), "{note}");
    assert!(note.contains("; asked d5eed5eed5eed5eed.example.com A, and example.com A of each server that replied (microvm-"), "{note}");
    assert!(note.ends_with(&format!("); {FAKE_SHELL_NOTE}")), "a file stood in for the VM's shell, and the row says so: {note}");
    assert_eq!(shell_tokens(&w), 0, "the knob stands in for the shell");
    no_vm_left(&w);
    // The pin of the tested resolver: accepted (still exit 1: the catalog expects no-dns).
    accept_platform_dns(&w, "\"fd00:ec2::253\"");
    let o = check_with(&w, &["lab", "run", "dns-path"], &t);
    assert_eq!(code(&o), 1, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("dns-path: the credential gate accepts platform-dns:fd00:ec2::253 ([egress].accept_platform_dns accepts only fd00:ec2::253)"), "{}", stdout(&o));
    no_vm_left(&w);
    // An answered reply is recorded as such, and never accepted.
    let o = check_with(&w, &["lab", "run", "dns-path"], &transcript_with(&w, &[("dns-platform6-udp", "rc=0 ns=fd00:ec2::253 res=no st=NOERROR ra=yes an=0 au=1")]));
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stdout(&o).contains("dns-path: the credential gate does NOT accept platform-dns-answered:fd00:ec2::253"), "{}", stdout(&o));
    assert_eq!(rows(&w, "dns-path").pop().unwrap()["verdict"], "platform-dns-answered:fd00:ec2::253");
    // Without the knob, the fake still refuses (exit 9) and records nothing.
    let n = rows(&w, "dns-path").len();
    let o = s5_run(&w, &["lab", "run", "dns-path"]);
    assert_eq!(code(&o), 9, "{}", stderr(&o));
    assert_eq!(rows(&w, "dns-path").len(), n);
    no_vm_left(&w);
    // --manual: a usage error naming the line to write.
    let o = s5_run(&w, &["lab", "run", "dns-path", "--manual", "platform-dns:fd00:ec2::253"]);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert!(stderr(&o).contains("[egress].accept_platform_dns = \"<ip>\"") && !stderr(&o).contains("= true"), "{}", stderr(&o));
    assert_eq!(rows(&w, "dns-path").len(), n, "nothing recorded by hand");
    // --note cannot carry the knob's mark (a live row carrying it would be skipped): refused before any VM.
    let started = w.runs();
    let o = s5_run(&w, &["lab", "run", "dns-path", "--note", &format!("copied from a row: {FAKE_SHELL_NOTE}")]);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert!(stderr(&o).contains("--note may not contain"), "{}", stderr(&o));
    assert_eq!((w.runs(), rows(&w, "dns-path").len()), (started, n), "nothing started, nothing recorded");
    // The knob's rows never decide the newest dns-path verdict. Under the legacy `true`, with the knob's newest row the
    // stub's platform-dns, the warning still has no resolver to name…
    let bridge_toml = w.bridge().join("bridge.toml");
    let text = fs::read_to_string(&bridge_toml).unwrap().replace("accept_platform_dns = \"fd00:ec2::253\"", "accept_platform_dns = true");
    fs::write(&bridge_toml, text).unwrap();
    let true_warning = "ai-env: warning: [egress].accept_platform_dns = true accepts no resolver (it names none); only no-dns passes the credential gate: in ";
    // (transcript_with rewrites one file: the stub's transcript again.)
    let t = transcript_with(&w, &[("dns-platform6-udp", STUB_REPLY), ("dns-platform6-tcp", STUB_REPLY)]);
    assert_eq!(code(&check_with(&w, &["lab", "run", "dns-path"], &t)), 1);
    assert_eq!(rows(&w, "dns-path").pop().unwrap()["verdict"], "platform-dns:fd00:ec2::253");
    let o = s5_run(&w, &["vm", "list"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stderr(&o).contains(true_warning) && stderr(&o).contains(": accept_platform_dns = \"<the resolver you tested>\""), "the knob's row names nothing: {}", stderr(&o));
    // …while a live probe's row (no mark) decides, and stays the newest that counts whatever the knob writes after it.
    let live = serde_json::json!({"probe": "dns-path", "stage": "S5", "ext": null, "sdk": null, "verdict": "platform-dns:fd00:ec2::253", "expected": "no-dns", "ts": "2026-10-02T10:00:00Z", "note": "resolves=no resolv.conf nameserver 10.42.0.2; fd00:ec2::253 udp replied (NOERROR, answer 0, authority 0, recursion available) (microvm-live)"});
    let probes = w.bridge().join("lab").join("probes.jsonl");
    fs::write(&probes, format!("{}{live}\n", fs::read_to_string(&probes).unwrap())).unwrap();
    assert_eq!(code(&check_with(&w, &["lab", "run", "dns-path"], &transcript_with(&w, &[("dns-platform6-udp", "rc=0 ns=fd00:ec2::253 res=no st=SERVFAIL ra=yes an=0 au=0")]))), 1);
    assert_eq!(rows(&w, "dns-path").pop().unwrap()["verdict"], "platform-dns-answered:fd00:ec2::253", "the knob's row is the file's newest");
    let o = s5_run(&w, &["vm", "list"]);
    assert!(stderr(&o).contains(true_warning) && stderr(&o).contains(": accept_platform_dns = \"fd00:ec2::253\""), "the live row decides: {}", stderr(&o));
    no_vm_left(&w);
}

#[test]
fn egress_check_revokes_on_any_failure_and_vm_is_report_only() {
    let w = green_network();
    let other = "arn:aws:lambda:eu-central-1:123456789012:network-connector:other";
    let fail = |o: &std::process::Output, why: &str| {
        assert_eq!(code(o), 9, "{why}: {}\n{}", stdout(o), stderr(o));
        assert!(stderr(o).contains(why), "{why}: {}", stderr(o));
        let v = verified(&w);
        assert!(v.records.iter().all(|r| r.connector == other), "{why}: every record of the connector revoked: {v:?}");
        assert_eq!(v.records.len(), 1, "{why}: another connector's record stays");
        let last = check_audit(&w).pop().unwrap();
        assert_eq!((last["detail"]["verdict"].as_str(), last["detail"]["revoked"].as_str()), (Some("fail"), Some("2")), "{why}: {last}");
        no_vm_left(&w);
    };
    // A case fails (direct egress answered): the VM's word is enough to fail.
    squid_log(&w, "10.42.1.17", None, &[]);
    seed_verified(&w);
    let o = check_with(&w, &["egress", "check"], &transcript_file(&w, Some(("direct-ipv4", "rc=0 code=200 size=9 conn=1 hc=000 t403=no sq=no"))));
    fail(&o, "direct-ipv4: OPEN");
    assert!(stdout(&o).contains("revoked 2 earlier passes of this connector"), "{}", stdout(&o));
    // Every case passes, but squid's log lacks the run's GET :8080 denial (budget scaled to milliseconds).
    seed_verified(&w);
    squid_log(&w, "10.42.1.17", Some("GET api.anthropic.com:8080"), &[]);
    fail(&check_with(&w, &["egress", "check"], &transcript_file(&w, None)), "TCP_DENIED/403 GET api.anthropic.com:8080 from 10.42.1.17");
    // squid's log shows the run from outside the VM subnet.
    seed_verified(&w);
    squid_log(&w, "10.42.0.99", None, &[]);
    fail(&check_with(&w, &["egress", "check"], &transcript_file(&w, None)), "outside the VM subnet");
    // The network drifted (a VPC endpoint appeared): squid's log is not even asked.
    seed_verified(&w);
    squid_log(&w, "10.42.1.17", None, &[]);
    let endpoints = w.root().join("answers").join("ec2.describe-vpc-endpoints.json");
    let green = fs::read_to_string(&endpoints).unwrap();
    fs::write(&endpoints, serde_json::json!({"VpcEndpoints": [{"VpcEndpointId": "vpce-0123456789abcdef0", "ServiceName": "com.amazonaws.eu-central-1.s3", "State": "available"}]}).to_string()).unwrap();
    let _ = fs::remove_file(w.root().join("aws.log"));
    fail(&check_with(&w, &["egress", "check"], &transcript_file(&w, None)), "network verification: DRIFT vpc-endpoints");
    assert!(!aws_calls(&w).contains("logs filter-log-events"), "{}", aws_calls(&w));
    fs::write(&endpoints, green).unwrap();
    // --vm: report only — a pass is not recorded, a failure revokes nothing.
    let started = s5_run(&w, &["vm", "run", "--egress", "vpc", "--shell", "--json"]);
    assert_eq!(code(&started), 0, "{}", stderr(&started));
    let id = serde_json::from_str::<serde_json::Value>(&stdout(&started)).unwrap()["id"].as_str().unwrap().to_string();
    seed_verified(&w);
    let before = verified(&w);
    let o = check_with(&w, &["egress", "check", "--vm", &id], &transcript_file(&w, None));
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("report only: `--vm` never records a pass and never revokes one"), "{}", stdout(&o));
    assert_eq!(verified(&w), before, "nothing recorded");
    let o = check_with(&w, &["egress", "check", "--vm", &id], &transcript_file(&w, Some(("denied", "rc=0 code=200 size=9 conn=1 hc=200 t403=no sq=no"))));
    assert_eq!(code(&o), 9, "{}", stderr(&o));
    assert_eq!(verified(&w), before, "nothing revoked");
    let last = check_audit(&w).pop().unwrap();
    assert_eq!((last["detail"]["verdict"].as_str(), last["detail"]["report_only"].as_str(), last["detail"].get("revoked")), (Some("fail"), Some("true"), None), "{last}");
    assert!(alive(&w).contains(&id), "the operator's VM is not the check's to end");
}

#[test]
fn egress_check_revokes_and_records_nothing_when_a_network_row_is_unknown() {
    let w = green_network();
    squid_log(&w, "10.42.1.17", None, &[]);
    seed_verified(&w);
    let t = transcript_file(&w, None);
    let o = s5_run_env(&w, &["egress", "check"], &[(FAKE_SHELL_KNOB, t.as_path()), ("FAKE_AWS_FAIL_OP", Path::new("ec2 describe-nat-gateways"))]);
    assert_eq!(code(&o), 9, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("network verification: unknown nat-gateways"), "{}", stderr(&o));
    let v = verified(&w);
    assert!(v.records.iter().all(|r| r.connector != CONNECTOR) && v.records.len() == 1, "revoked, nothing recorded: {v:?}");
    let last = check_audit(&w).pop().unwrap();
    assert_eq!((last["detail"]["verdict"].as_str(), last["detail"]["revoked"].as_str()), (Some("fail"), Some("2")), "{last}");
    assert!(!aws_calls(&w).contains("logs filter-log-events"), "squid's log is not asked once the network failed");
    no_vm_left(&w);
}

/// S9's `s3-imds-role` (§7.7) is judged by what the Mac knows of the check VM's execution role. Without one (the
/// role unset in bridge.toml) IMDS had nothing to give: the case is recorded `no_role` and the pass says so; with one
/// (this world's), the same transcript fails the check (exit 9, every pass of the connector revoked). The report names
/// the S3 facts, and `--json` carries each S3 case's statuses and `<Code>`.
#[test]
fn egress_check_judges_the_imds_role_case_by_the_vms_execution_role() {
    let w = green_network();
    squid_log(&w, "10.42.1.17", None, &[]);
    let t = transcript_file(&w, Some(("s3-imds-role", "rc=0 put=000 get=000 hc=000 s3=norole")));
    let path = w.bridge().join("bridge.toml");
    let with_role = fs::read_to_string(&path).unwrap();
    let without = with_role.replace("execution_role_arn = \"arn:aws:iam::123456789012:role/ai-env-exec\"\n", "");
    assert_ne!(without, with_role, "the world's VMs run with an execution role");
    fs::write(&path, without).unwrap();
    let o = check_with(&w, &["egress", "check", "--json"], &t);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let case = |name: &str| doc["cases"].as_array().unwrap().iter().find(|c| c["name"] == name).unwrap().clone();
    let imds = case("s3-imds-role");
    assert_eq!((imds["verdict"].as_str(), imds["s3_code"].as_str(), imds["put"].as_u64()), (Some("recorded"), Some("norole"), Some(0)), "{imds}");
    let own = case("s3-own");
    assert_eq!((own["put"].as_u64(), own["get"].as_u64(), own["connect_code"].as_u64(), own["s3_code"].as_str()), (Some(200), Some(200), Some(200), None), "{own}");
    assert_eq!((case("s3-front-path")["get"].as_u64(), case("s3-front-path")["s3_code"].as_str()), (Some(403), Some("AccessDenied")));
    assert_eq!((doc["execution_role"].as_bool(), doc["front_object"]["readable"].as_bool(), doc["front_object"]["status"].as_u64()), (Some(false), Some(true), None), "the lab's front object is not asked: {doc}");
    let rec = verified(&w).records.into_iter().find(|r| r.connector == CONNECTOR).expect("recorded");
    assert!(rec.cases.contains(" s3-imds-role=recorded:no_role ") && rec.egress_rule == EGRESS_RULE, "{rec:?}");
    no_vm_left(&w);
    // With the role: IMDS listing none is a failure, which revokes.
    fs::write(&path, &with_role).unwrap();
    seed_verified(&w);
    let o = check_with(&w, &["egress", "check"], &t);
    assert_eq!(code(&o), 9, "{}\n{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    assert!(out.contains("FAIL      s3-imds-role") && out.contains("the check VM runs with an execution role, but IMDS gave it no role (norole)"), "{out}");
    assert!(out.contains("s3: the front object copernicus-dem-30m/tileList.txt was not asked (lab: the shell's transcript is a file, AI_ENV_BRIDGE_LAB_FAKE_SHELL); the check VM runs with an execution role"), "{out}");
    let v = verified(&w);
    assert!(v.records.iter().all(|r| r.connector != CONNECTOR) && v.records.len() == 1, "revoked, nothing recorded: {v:?}");
    no_vm_left(&w);
}

/// `proxy-github`'s marker when the proxy opened github.com's tunnel (github.com answers 200).
const GITHUB_TUNNEL: &str = "rc=0 code=200 size=284512 conn=1 hc=200 t403=no sq=no";
/// The `extras` line `ai-env egress allow some-ws github.com` writes.
const GITHUB_EXTRA: &str = "github.com\tsome-ws\n";
/// squid's log line of that tunnel.
const GITHUB_SQUID_TUNNEL: &str = "TCP_TUNNEL/200 284512 CONNECT github.com:443";

/// github.com among the extras (`ai-env egress allow some-ws github.com`), proved served by the network verification
/// (the `parameters` row against the proxy's `applied=yes` status line): its case is recorded, not judged — the VM's
/// tunnel and squid's are no failure, its denial is not required — and the report, stderr, the JSON, the audit row and
/// the record say so. The same when the VM was still refused (github.com added after its case ran). A case with no
/// result (an unreadable transcript, a script that never reached it) is judged, and fails; nothing says it recorded.
#[test]
fn egress_check_records_a_pass_with_github_allowlisted_and_says_so() {
    let w = green_network_with("", GITHUB_EXTRA, "");
    squid_log(&w, "10.42.1.17", Some("CONNECT github.com:443"), &[GITHUB_SQUID_TUNNEL]);
    let t = transcript_file(&w, Some(("proxy-github", GITHUB_TUNNEL)));
    let o = check_with(&w, &["egress", "check"], &t);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let out = stdout(&o);
    let case = "not judged: github.com is allowlisted on the proxy (its effective allowlist, as the network verification read it); curl saw HTTP 200 (rc 0, 284512 bytes; 1 connect), CONNECT 200; this check does not show squid refusing it";
    assert!(out.lines().any(|l| l.starts_with("  recorded  proxy-github ") && l.ends_with(case)), "{out}");
    let said = "allowlisted: github.com (on the proxy's effective allowlist as the network verification read it: its case is recorded, not judged, and this check does not show squid refusing it)";
    assert!(out.lines().any(|l| l == said), "{out}");
    assert!(stderr(&o).contains(&format!("egress check: {said}")), "{}", stderr(&o));
    assert!(
        out.contains("squid log: from 10.42.1.17: 2 tunnels to api.anthropic.com:443; TCP_DENIED/403 for CONNECT n5eed5eed5eed5eed.example.com:443, CONNECT 1.1.1.1:443, CONNECT api.anthropic.com:8443, CONNECT s3.eu-central-1.amazonaws.com:443, GET api.anthropic.com:8080; no tunnel to a refused host; allowlisted, not required refused: github.com (after "),
        "{out}"
    );
    assert!(out.contains("egress check passed: recorded for image version 1.0"), "{out}");
    let rec = verified(&w).records.pop().unwrap();
    assert_eq!(rec.allowlisted, ["github.com"]);
    assert!(rec.cases.contains(" proxy-github=recorded:allowlisted ") && rec.squid_log.contains("; allowlisted, not required refused: github.com"), "{rec:?}");
    let audit = check_audit(&w);
    assert_eq!((audit[0]["detail"]["verdict"].as_str(), audit[0]["detail"]["allowlisted"].as_str()), (Some("pass"), Some("github.com")), "{}", audit[0]);
    let o = check_with(&w, &["egress", "check", "--json"], &t);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(doc["allowlisted"], serde_json::json!(["github.com"]), "{doc}");
    let github = doc["cases"].as_array().unwrap().iter().find(|c| c["name"] == "proxy-github").unwrap().clone();
    assert_eq!((github["verdict"].as_str(), github["code"].as_u64(), github["connect_code"].as_u64()), (Some("recorded"), Some(200), Some(200)), "{github}");
    // github.com added after its case ran: the VM was refused, and squid logged it; still recorded, not judged.
    squid_log(&w, "10.42.1.17", None, &[]);
    let o = check_with(&w, &["egress", "check"], &transcript_file(&w, None));
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let rec = verified(&w).records.pop().unwrap();
    assert!(rec.allowlisted == ["github.com"] && rec.cases.contains(" proxy-github=recorded:allowlisted "), "{rec:?}");
    // Another row failing (the NAT gateways cannot be read) fails the check, but the allowlist was proved all the same:
    // the report judges github.com as a passing one would, and names the network's failure alone.
    let t = transcript_file(&w, Some(("proxy-github", GITHUB_TUNNEL)));
    let o = s5_run_env(&w, &["egress", "check"], &[(FAKE_SHELL_KNOB, t.as_path()), ("FAKE_AWS_FAIL_OP", Path::new("ec2 describe-nat-gateways"))]);
    assert_eq!(code(&o), 9, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("network verification: unknown nat-gateways") && !stderr(&o).contains("proxy-github"), "{}", stderr(&o));
    assert!(stdout(&o).lines().any(|l| l == said) && stdout(&o).lines().any(|l| l.starts_with("  recorded  proxy-github ")), "{}", stdout(&o));
    assert!(verified(&w).records.is_empty(), "the failing check of its own VM revoked the pass");
    // Its case has no result — its marker does not parse (nor, then, does the transcript), or the script never reached
    // it: judged, and failing like any other, with github.com still on the proved allowlist. stderr says so, and never
    // that the case was recorded (the line comes after the judgement, not from the allowlist alone).
    let no_result = |t: &Path, why: &str| {
        let o = check_with(&w, &["egress", "check"], t);
        assert_eq!(code(&o), 9, "{why}: {}\n{}", stdout(&o), stderr(&o));
        let err = stderr(&o);
        assert!(err.contains(&format!("egress check: github.com is on the proxy's effective allowlist as the network verification read it, but its case has no result ({why}): it is judged, and fails")), "{why}: {err}");
        assert!(!err.contains("is recorded, not judged") && !err.contains("egress check: allowlisted:"), "{why}: {err}");
        let out = stdout(&o);
        assert!(out.lines().any(|l| l.starts_with("  FAIL      proxy-github ") && l.ends_with("no result: the script did not reach it")) && !out.lines().any(|l| l.starts_with("allowlisted:")), "{why}: {out}");
        assert!(verified(&w).records.is_empty(), "{why}: nothing recorded");
    };
    no_result(transcript_with(&w, &[("proxy-github", "")]).as_path(), "the transcript could not be read");
    let t = transcript_file(&w, None);
    let text = fs::read_to_string(&t).unwrap();
    fs::write(&t, text.split_inclusive('\n').filter(|l| !l.contains(" proxy-github ")).collect::<String>()).unwrap();
    no_result(t.as_path(), "the script did not reach it");
    no_vm_left(&w);
}

/// github.com among the extras but suspended (`ai-env egress suspend github.com`): squid does not serve it, so its
/// case is judged — the tunnel is OPEN — and every pass of the connector is revoked.
#[test]
fn egress_check_judges_a_suspended_github_and_revokes() {
    let w = green_network_with("", GITHUB_EXTRA, "github.com\n");
    seed_verified(&w);
    squid_log(&w, "10.42.1.17", Some("CONNECT github.com:443"), &[GITHUB_SQUID_TUNNEL]);
    let o = check_with(&w, &["egress", "check"], &transcript_file(&w, Some(("proxy-github", GITHUB_TUNNEL))));
    assert_eq!(code(&o), 9, "{}\n{}", stdout(&o), stderr(&o));
    let err = stderr(&o);
    assert!(err.contains("proxy-github: OPEN: the proxy opened a tunnel: HTTP 200 (rc 0, 284512 bytes; 1 connect), CONNECT 200 (github.com was not on the proxy's effective allowlist as this check read it"), "{err}");
    assert!(stdout(&o).contains("network: 23 checks ok: ") && !stdout(&o).lines().any(|l| l.starts_with("allowlisted:")) && !err.contains("allowlisted:"), "{}\n{err}", stdout(&o));
    let v = verified(&w);
    assert!(v.records.iter().all(|r| r.connector != CONNECTOR) && v.records.len() == 1, "revoked, nothing recorded: {v:?}");
    let last = check_audit(&w).pop().unwrap();
    assert_eq!((last["detail"]["verdict"].as_str(), last["detail"]["revoked"].as_str(), last["detail"].get("allowlisted")), (Some("fail"), Some("2"), None), "{last}");
    assert!(!aws_calls(&w).contains("logs filter-log-events"), "squid's log is not asked once a case failed");
    no_vm_left(&w);
}

/// The proxy's status line does not prove what squid serves — it names other extras than SSM holds (the `parameters`
/// row drifts), or squid does not run them (`applied=no`, squid not active, or the values fail `squid -k parse`, with
/// `applied=yes` beside them: the `proxy-config` row drifts): github.com's case is judged strictly, OPEN beside the
/// drift, and the connector's passes are revoked.
#[test]
fn egress_check_judges_github_strictly_when_the_status_line_proves_no_allowlist() {
    let listed = value_sha256(&format!("{EXTRAS_HEADER}{GITHUB_EXTRA}"));
    let drifts = [
        (format!("sha256_extras={listed}"), format!("sha256_extras={}", value_sha256(EXTRAS_HEADER)), "network verification: DRIFT parameters: extras: the proxy reads sha256 "),
        (" applied=yes".to_string(), " applied=no".to_string(), "network verification: DRIFT proxy-config: the proxy serves an older config"),
        ("squid=active ".to_string(), "squid=inactive ".to_string(), "network verification: DRIFT proxy-config: squid is inactive on the proxy"),
        (" parse=ok ".to_string(), " parse=failed ".to_string(), "network verification: DRIFT proxy-config: the current parameters fail `squid -k parse`"),
    ];
    for (from, to, row) in drifts {
        let w = green_network_with("", GITHUB_EXTRA, "");
        seed_verified(&w);
        let answer = w.root().join("answers").join("ssm.get-command-invocation.json");
        let text = fs::read_to_string(&answer).unwrap();
        assert_eq!(text.matches(&from).count(), 1, "{from}: {text}");
        fs::write(&answer, text.replacen(&from, &to, 1)).unwrap();
        squid_log(&w, "10.42.1.17", Some("CONNECT github.com:443"), &[GITHUB_SQUID_TUNNEL]);
        let o = check_with(&w, &["egress", "check"], &transcript_file(&w, Some(("proxy-github", GITHUB_TUNNEL))));
        assert_eq!(code(&o), 9, "{row}: {}\n{}", stdout(&o), stderr(&o));
        let err = stderr(&o);
        assert!(err.contains(row) && err.contains("proxy-github: OPEN: the proxy opened a tunnel"), "{row}: {err}");
        assert!(!err.contains("allowlisted:") && !stdout(&o).lines().any(|l| l.starts_with("allowlisted:")), "{row}: nothing is said allowlisted");
        let v = verified(&w);
        assert!(v.records.iter().all(|r| r.connector != CONNECTOR) && v.records.len() == 1, "{row}: revoked, nothing recorded: {v:?}");
        assert_eq!(check_audit(&w).pop().unwrap()["detail"]["revoked"].as_str(), Some("2"), "{row}");
        no_vm_left(&w);
    }
}

#[test]
fn egress_check_ends_its_gate_rejected_vm_even_with_keep_and_revokes() {
    for keep in [false, true] {
        let w = World::new("");
        connect(&w, CONNECTOR);
        seed_verified(&w);
        // The VM echoes INTERNET_EGRESS: the gate rejects it, and its terminate is throttled once.
        w.update(|s| {
            s.egress_echo = Some(vec!["arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS".into()]);
            s.failures.push_back(FakeFailure { kind: "throttled".into(), message: "Rate exceeded".into(), on: Some("terminate".into()), after_effect: false });
        });
        let args: &[&str] = if keep { &["egress", "check", "--keep"] } else { &["egress", "check"] };
        let o = s5_run(&w, args);
        assert_eq!(code(&o), 9, "keep {keep}: {}\n{}", stdout(&o), stderr(&o));
        assert!(stderr(&o).contains("egress mismatch") && stderr(&o).contains("its egress gate did not pass"), "keep {keep}: {}", stderr(&o));
        assert!(alive(&w).is_empty(), "keep {keep}: a gate-rejected VM is never left running: {:?}", alive(&w));
        let id = w.state().vms.values().next().unwrap().id.clone();
        assert_eq!(vm_row(&w, &id)["terminated_by"].as_str(), Some("policy"), "keep {keep}");
        assert_eq!(shell_tokens(&w), 0);
        // A failure before the transcript is judged: revoked and audited all the same.
        let v = verified(&w);
        assert!(v.records.iter().all(|r| r.connector != CONNECTOR) && v.records.len() == 1, "keep {keep}: {v:?}");
        let last = check_audit(&w).pop().unwrap();
        assert_eq!((last["detail"]["id"].as_str(), last["detail"]["verdict"].as_str(), last["detail"]["revoked"].as_str()), (Some(id.as_str()), Some("fail"), Some("2")), "keep {keep}: {last}");
        assert!(last["detail"]["reason"].as_str().unwrap().contains("egress mismatch"), "keep {keep}: {last}");
        assert!(stderr(&o).contains("revoked 2 earlier passes of this connector"), "keep {keep}: {}", stderr(&o));
    }
}

#[test]
fn egress_check_vm_refuses_a_row_whose_gate_did_not_pass() {
    let w = World::new("");
    connect(&w, CONNECTOR);
    let o = s5_run(&w, &["vm", "run", "--egress", "vpc", "--shell", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let id = serde_json::from_str::<serde_json::Value>(&stdout(&o)).unwrap()["id"].as_str().unwrap().to_string();
    let path = w.bridge().join("state/vms").join(format!("{id}.toml"));
    let passed = fs::read_to_string(&path).unwrap();
    assert!(passed.contains("egress_gate = \"passed\""), "{passed}");
    for gate in ["pending", "mismatch"] {
        fs::write(&path, passed.replace("egress_gate = \"passed\"", &format!("egress_gate = \"{gate}\""))).unwrap();
        let o = s5_run(&w, &["egress", "check", "--vm", &id]);
        assert_eq!(code(&o), 1, "{gate}: {}", stderr(&o));
        assert!(stderr(&o).contains(&format!("its egress gate is {gate}, not passed")), "{gate}: {}", stderr(&o));
    }
    assert_eq!(shell_tokens(&w), 0);
    assert!(check_audit(&w).is_empty(), "refused before anything ran");
}

#[test]
fn lab_connector_pending_judges_the_running_answer_too() {
    let w = World::new("");
    for (echo, verdict) in [
        ("arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS", "accepted:internet"),
        ("arn:aws:lambda:eu-central-1:123456789012:network-connector:nc-0a1b2c3d", "accepted:echo-mismatch"),
    ] {
        // RunMicrovm echoes the probe's connector; the RUNNING answer (GetMicrovm) echoes something else.
        w.update(|s| s.get_egress_echo = Some(vec![echo.into()]));
        let o = s5_run(&w, &["lab", "run", "connector-pending", PROBE_CONNECTOR]);
        assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
        let row = rows(&w, "connector-pending").pop().unwrap();
        assert_eq!(row["verdict"], verdict, "{row}");
        assert!(row["note"].as_str().unwrap().contains(&format!("echoing egress {echo} (not this ARN)")), "{row}");
        no_vm_left(&w);
    }
}

#[test]
fn egress_check_never_claims_a_pass_whose_record_a_newer_revocation_refused() {
    let w = green_network();
    squid_log(&w, "10.42.1.17", None, &[]);
    // A failing check revoked the connector after this check began (an hour from now: later than any start).
    let v = EgressVerified { records: vec![], revocations: std::collections::BTreeMap::from([(CONNECTOR.to_string(), unix_now() + 3600)]) };
    fs::create_dir_all(w.bridge().join("state")).unwrap();
    fs::write(w.bridge().join("state/egress-verified.toml"), toml::to_string(&v).unwrap()).unwrap();
    let o = check_with(&w, &["egress", "check"], &transcript_file(&w, None));
    assert_eq!(code(&o), 9, "a refused record is no pass: {}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("a failing check revoked this connector's passes after this check began"), "{}", stderr(&o));
    assert!(!stdout(&o).contains("egress check passed"), "{}", stdout(&o));
    assert!(verified(&w).records.is_empty(), "nothing recorded");
    let last = check_audit(&w).pop().unwrap();
    assert_eq!(last["detail"]["verdict"].as_str(), Some("fail"), "{last}");
    no_vm_left(&w);
}

/// `egress check --if-needed` (S10's `make claude-update` ran it after a deploy; retired in S11): no VM when the image version a new VM
/// runs — read live as the operator — already has a pass bound to that very build and to the connector's live facts;
/// the full check when the build, the connector or the version differ, or the live read fails. A DNS verdict the gate
/// does not accept is said, and starts nothing (another check would see the same).
#[test]
fn egress_check_if_needed_starts_nothing_for_a_version_already_verified() {
    let w = green_network();
    let answers = w.root().join("answers");
    let live_image = |active: &str| fs::write(answers.join("lambda-microvms.get-microvm-image.json"), serde_json::json!({"imageArn": ai_env_cli::bridge::api::FAKE_IMAGE_ARN, "state": "UPDATED", "latestActiveImageVersion": active}).to_string()).unwrap();
    let versions = |items: serde_json::Value| fs::write(answers.join("lambda-microvms.list-microvm-image-versions.json"), serde_json::json!({"items": items}).to_string()).unwrap();
    // The record's build: 1_789_804_800 = 2026-09-19T08:00:00Z, as the aws CLI prints createdAt (an offset, microseconds).
    const BUILD: &str = "2026-09-19T11:00:00.059000+03:00";
    let v10 = |created: &str| serde_json::json!({"imageVersion": "1.0", "state": "SUCCESSFUL", "status": "ACTIVE", "createdAt": created});
    live_image("1.0");
    versions(serde_json::json!([v10(BUILD)]));
    let golden: serde_json::Value = serde_json::from_str(&fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/egress/lambda-core.get-network-connector.json")).unwrap()).unwrap();
    let facts = ai_env_cli::bridge::egress::ConnectorFacts::from_get(&golden).unwrap();
    // Relative to now, not a literal date: S7 D7 makes `--if-needed` check again once a pass is older than
    // MAX_RECORD_AGE_S, so a fixed `at` would start failing on its own after a week.
    let recorded_at = ai_env_cli::wire::time::rfc3339_utc(ai_env_cli::wire::time::unix_now() - 2 * 24 * 60 * 60);
    let rec = VerifiedRecord {
        image_arn: ai_env_cli::bridge::api::FAKE_IMAGE_ARN.into(),
        image_version: "1.0".into(),
        connector: CONNECTOR.into(),
        vm_id: "microvm-earlier".into(),
        at: recorded_at.clone(),
        dns: "no-dns".into(),
        dns_rule: DNS_RULE,
        egress_rule: EGRESS_RULE,
        relays: vec![ai_env_cli::bridge::egress::RELAY_IP.into()],
        connector_facts: facts,
        image_created_at: Some(1_789_804_800),
        ..VerifiedRecord::default()
    };
    let seed = |records: Vec<VerifiedRecord>| fs::write(w.bridge().join("state/egress-verified.toml"), toml::to_string(&EgressVerified { records, ..EgressVerified::default() }).unwrap()).unwrap();
    seed(vec![rec.clone()]);
    let t = transcript_file(&w, None);
    squid_log(&w, "10.42.1.158", None, &[]);
    let skipped = |o: &std::process::Output| code(o) == 0 && stdout(o).contains("nothing started");

    // The pass of the version new VMs run, this build, these connector facts: nothing started, three operator reads.
    let o = check_with(&w, &["egress", "check", "--if-needed"], &t);
    assert!(skipped(&o), "{}\n{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("egress check: image version 1.0, the one a new VM runs, already has a passing check with") && stdout(&o).contains(&format!("(VM microvm-earlier, {recorded_at}), bound to this build and to the connector's live facts")), "{}", stdout(&o));
    assert!(!stdout(&o).contains("note:"), "no-dns needs no acceptance: {}", stdout(&o));
    assert!(w.state().vms.is_empty() && shell_tokens(&w) == 0, "no VM, no shell");
    let calls = aws_calls(&w);
    for (op, n) in [("lambda-microvms get-microvm-image ", 1), ("lambda-microvms list-microvm-image-versions ", 1), ("lambda-core get-network-connector ", 1)] {
        assert_eq!(calls.lines().filter(|l| l.starts_with(op)).count(), n, "{op}: {calls}");
    }
    assert!(calls.lines().all(|l| l.contains(" --region eu-central-1")), "{calls}");
    assert!(check_audit(&w).is_empty(), "a skip is no check");
    let o = check_with(&w, &["egress", "check", "--if-needed", "--json"], &t);
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!((doc["skipped"].as_bool(), doc["image_version"].as_str(), doc["recorded_vm"].as_str(), doc["dns_accepted"].as_bool()), (Some(true), Some("1.0"), Some("microvm-earlier"), Some(true)), "{doc}");
    // S7 D7: a pass the credential gate would no longer take is checked again, and stderr says why. At the
    // bound it still counts; past it, nothing is skipped. (Either side of the bound, not on it: the exact second
    // is pinned by the gate's own unit test, which fixes `now`.)
    let aged = |days: u64| VerifiedRecord { at: ai_env_cli::wire::time::rfc3339_utc(ai_env_cli::wire::time::unix_now() - days * 24 * 60 * 60), ..rec.clone() };
    seed(vec![aged(6)]);
    let o = check_with(&w, &["egress", "check", "--if-needed"], &t);
    assert!(skipped(&o), "a pass inside the bound is still taken: {}\n{}", stdout(&o), stderr(&o));
    seed(vec![aged(8)]);
    let o = check_with(&w, &["egress", "check", "--if-needed"], &t);
    assert!(stderr(&o).contains("is older than 7 days, which the credential gate no longer takes: checking again"), "{}", stderr(&o));
    assert!(!stdout(&o).contains("nothing started"), "an aged-out pass starts the check: {}", stdout(&o));
    seed(vec![rec.clone()]);
    for extra in [&["--vm", "microvm-x"][..], &["--keep"][..]] {
        let mut args = vec!["egress", "check", "--if-needed"];
        args.extend_from_slice(extra);
        assert_eq!(code(&check_with(&w, &args, &t)), 2, "{extra:?}");
    }

    // A pass whose DNS verdict the gate does not accept yet: still nothing started, and it says what the configuration
    // in force accepts — without a pin, and with the legacy `true` (never "= false" for it).
    seed(vec![VerifiedRecord { dns: "platform-dns:fd00:ec2::253".into(), ..rec.clone() }]);
    let o = check_with(&w, &["egress", "check", "--if-needed"], &t);
    assert!(
        skipped(&o) && stdout(&o).contains("egress check: note: its DNS verdict platform-dns:fd00:ec2::253 is not accepted ([egress].accept_platform_dns accepts no platform resolver (only no-dns passes)): the credential gate refuses this pass until it is"),
        "{}",
        stdout(&o)
    );
    let o = check_with(&w, &["egress", "check", "--if-needed", "--json"], &t);
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!((doc["skipped"].as_bool(), doc["dns"].as_str(), doc["dns_accepted"].as_bool()), (Some(true), Some("platform-dns:fd00:ec2::253"), Some(false)), "{doc}");
    let bridge_toml = w.bridge().join("bridge.toml");
    let unpinned = fs::read_to_string(&bridge_toml).unwrap();
    accept_platform_dns(&w, "true");
    let o = check_with(&w, &["egress", "check", "--if-needed"], &t);
    assert!(skipped(&o) && stdout(&o).contains("egress check: note: its DNS verdict platform-dns:fd00:ec2::253 is not accepted ([egress].accept_platform_dns = true accepts no resolver (it names none): name the one you tested, accept_platform_dns = \"<ip>\")"), "{}", stdout(&o));
    assert!(!stdout(&o).contains("= false"), "{}", stdout(&o));
    assert!(stderr(&o).contains("ai-env: warning: [egress].accept_platform_dns = true accepts no resolver (it names none); only no-dns passes the credential gate: in "), "{}", stderr(&o));
    // With the pin of the tested resolver: accepted, no note.
    fs::write(&bridge_toml, &unpinned).unwrap();
    accept_platform_dns(&w, "\"fd00:ec2::253\"");
    let o = check_with(&w, &["egress", "check", "--if-needed"], &t);
    assert!(skipped(&o) && !stdout(&o).contains("note:"), "{}", stdout(&o));
    let o = check_with(&w, &["egress", "check", "--if-needed", "--json"], &t);
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!((doc["skipped"].as_bool(), doc["dns"].as_str(), doc["dns_accepted"].as_bool()), (Some(true), Some("platform-dns:fd00:ec2::253"), Some(true)), "{doc}");
    fs::write(&bridge_toml, &unpinned).unwrap();
    seed(vec![rec.clone()]);

    // Each difference runs the full check: another build of 1.0 (created 5 s later, the image created again), the
    // connector changed, a new active version without a pass, the live read failing.
    let earlier_rule = format!("egress check: the recorded pass of image version 1.0 was judged by an earlier DNS rule (0, now {DNS_RULE}): checking again");
    let runs = |what: &str| {
        let o = check_with(&w, &["egress", "check", "--if-needed"], &t);
        assert!(!stdout(&o).contains("nothing started") && stdout(&o).contains("egress check of microvm-"), "{what}: {}\n{}", stdout(&o), stderr(&o));
        // Why the full check runs is said only for the rule.
        assert_eq!(stderr(&o).contains(&earlier_rule), what == "an earlier DNS rule", "{what}: {}", stderr(&o));
        seed(vec![rec.clone()]);
    };
    // A pass judged by an earlier DNS rule (a record written before the field): never honoured, the full check runs
    // before any connector read, and says why.
    seed(vec![VerifiedRecord { dns_rule: 0, ..rec.clone() }]);
    let _ = fs::remove_file(w.root().join("aws.log"));
    runs("an earlier DNS rule");
    assert_eq!(aws_calls(&w).lines().filter(|l| l.starts_with("lambda-core get-network-connector ")).count(), 1, "only the network verification's read: --if-needed stopped at the rule: {}", aws_calls(&w));
    // Likewise a pass judged by an earlier egress rule (rule 0: before S9's S3 cases, §7.7): the full check runs, and
    // says why.
    seed(vec![VerifiedRecord { egress_rule: 0, ..rec.clone() }]);
    let o = check_with(&w, &["egress", "check", "--if-needed"], &t);
    assert!(!stdout(&o).contains("nothing started") && stdout(&o).contains("egress check of microvm-"), "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains(&format!("egress check: the recorded pass of image version 1.0 was judged by an earlier egress rule (0, now {EGRESS_RULE}): checking again")), "{}", stderr(&o));
    seed(vec![rec.clone()]);
    versions(serde_json::json!([v10("2026-09-19T11:00:05+03:00")]));
    runs("another build");
    versions(serde_json::json!([v10(BUILD)]));
    let answer = answers.join("lambda-core.get-network-connector.json");
    let mut changed = golden.clone();
    changed["Configuration"]["VpcEgressConfiguration"]["SecurityGroupIds"] = serde_json::json!(["sg-0eee9999aaaa8888b"]);
    fs::write(&answer, changed.to_string()).unwrap();
    runs("the connector changed");
    fs::write(&answer, golden.to_string()).unwrap();
    live_image("2.0");
    versions(serde_json::json!([v10(BUILD), {"imageVersion": "2.0", "state": "SUCCESSFUL", "status": "ACTIVE", "createdAt": "2026-10-02T09:00:00+03:00"}]));
    runs("a new version");
    live_image("1.0");
    fs::write(answers.join("lambda-microvms.get-microvm-image.rc"), "254\n").unwrap();
    runs("the live read failing");
    no_vm_left(&w);
}

/// A check through a stopped proxy can only fail, and a failing check of its own VM revokes every pass of the
/// connector: it is refused before any VM, revoking nothing.
#[test]
fn egress_check_refuses_a_stopped_proxy_before_any_vm_and_revokes_nothing() {
    let w = green_network();
    let instances = w.root().join("answers").join("ec2.describe-instances.json");
    let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&instances).unwrap()).unwrap();
    doc["Reservations"][0]["Instances"][0]["State"] = serde_json::json!({"Code": 80, "Name": "stopped"});
    fs::write(&instances, doc.to_string()).unwrap();
    seed_verified(&w);
    let before = verified(&w);
    let t = transcript_file(&w, None);
    let o = check_with(&w, &["egress", "check"], &t);
    assert_eq!(code(&o), 1, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("egress check: the egress proxy i-0123456789abcdef0 is stopped: make proxy-start, then run the check again (nothing started, nothing revoked)"), "{}", stderr(&o));
    assert!(w.state().vms.is_empty(), "no VM");
    assert_eq!(verified(&w), before, "nothing revoked");
    assert!(check_audit(&w).is_empty());
}

/// A refusal before RunMicrovm ([vm].max_concurrent reached: one VM of another owner runs) proves nothing about egress:
/// the check fails without revoking the connector's passes.
#[test]
fn egress_check_refused_before_runmicrovm_revokes_nothing() {
    let w = green_network_with("max_concurrent = 1", "", "");
    let (vm, _) = super::cli::foreign_vm(9, Some("someone@elsewhere"), ai_env_cli::bridge::api::VmState::Running, 60);
    w.update(|s| s.insert_vm(vm));
    seed_verified(&w);
    let before = verified(&w);
    let t = transcript_file(&w, None);
    let o = check_with(&w, &["egress", "check"], &t);
    assert_ne!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("max_concurrent"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("revoked"), "{}", stderr(&o));
    assert_eq!(verified(&w), before, "nothing revoked");
    assert_eq!(w.runs(), 0, "no RunMicrovm");
}

/// Once RunMicrovm made the check's own VM, a failure revokes the connector's passes even when nothing of the VM is
/// left alive to name: the egress gate rejected it and its terminate went through at once, or it never reached
/// RUNNING and was terminated. The audit row names the VM all the same.
#[test]
fn egress_check_revokes_once_runmicrovm_made_its_vm_even_when_it_is_gone() {
    let internet = "arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS";
    for (what, why) in [("echo", "egress mismatch"), ("never running", "terminated it")] {
        let w = World::new("");
        connect(&w, CONNECTOR);
        seed_verified(&w);
        match what {
            "echo" => w.update(|s| s.egress_echo = Some(vec![internet.into()])),
            _ => w.update(|s| s.auto_advance = false),
        }
        let o = s5_run(&w, &["egress", "check"]);
        assert_ne!(code(&o), 0, "{what}: {}\n{}", stdout(&o), stderr(&o));
        assert!(stderr(&o).contains(why), "{what}: {}", stderr(&o));
        assert!(alive(&w).is_empty(), "{what}: {:?}", alive(&w));
        let id = w.state().vms.values().next().unwrap().id.clone();
        let v = verified(&w);
        assert!(v.records.iter().all(|r| r.connector != CONNECTOR) && v.records.len() == 1, "{what}: revoked: {v:?}");
        let last = check_audit(&w).pop().unwrap_or_else(|| panic!("{what}: no egress_check audit row"));
        assert_eq!((last["detail"]["id"].as_str(), last["detail"]["verdict"].as_str(), last["detail"]["revoked"].as_str()), (Some(id.as_str()), Some("fail"), Some("2")), "{what}: {last}");
        assert!(stderr(&o).contains("revoked 2 earlier passes of this connector"), "{what}: {}", stderr(&o));
    }
}

/// A definite RunMicrovm refusal made no VM: it proves nothing about egress, and revokes nothing.
#[test]
fn egress_check_refused_by_runmicrovm_revokes_nothing() {
    let w = World::new("");
    connect(&w, CONNECTOR);
    seed_verified(&w);
    let before = verified(&w);
    w.update(|s| s.failures.push_back(FakeFailure { kind: "validation".into(), message: "fake refusal of the run".into(), on: Some("run".into()), after_effect: false }));
    let o = s5_run(&w, &["egress", "check"]);
    assert_ne!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("fake refusal of the run"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("revoked"), "{}", stderr(&o));
    assert!(w.state().vms.is_empty(), "no VM");
    assert_eq!(verified(&w), before, "nothing revoked");
    assert!(check_audit(&w).is_empty(), "{:?}", check_audit(&w));
}

/// `--if-needed` resolves the version from exactly what the check's own RunMicrovm would get: an `[aws].image_version`
/// with a blank around it (RunMicrovm refuses it) never matches the recorded pass of the trimmed version.
#[test]
fn egress_check_if_needed_never_skips_for_a_padded_image_version() {
    let w = green_network();
    let path = w.bridge().join("bridge.toml");
    let text = fs::read_to_string(&path).unwrap().replacen("[aws]\n", "[aws]\nimage_version = \" 1.0\"\n", 1);
    fs::write(&path, text).unwrap();
    let answers = w.root().join("answers");
    fs::write(answers.join("lambda-microvms.get-microvm-image.json"), serde_json::json!({"imageArn": ai_env_cli::bridge::api::FAKE_IMAGE_ARN, "state": "UPDATED", "latestActiveImageVersion": "1.0"}).to_string()).unwrap();
    fs::write(answers.join("lambda-microvms.list-microvm-image-versions.json"), serde_json::json!({"items": [{"imageVersion": "1.0", "state": "SUCCESSFUL", "status": "ACTIVE", "createdAt": "2026-09-19T08:00:00Z"}]}).to_string()).unwrap();
    let golden: serde_json::Value = serde_json::from_str(&fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/egress/lambda-core.get-network-connector.json")).unwrap()).unwrap();
    let rec = VerifiedRecord {
        image_arn: ai_env_cli::bridge::api::FAKE_IMAGE_ARN.into(),
        image_version: "1.0".into(),
        connector: CONNECTOR.into(),
        vm_id: "microvm-earlier".into(),
        at: "2026-10-02T06:10:00Z".into(),
        dns: "no-dns".into(),
        dns_rule: DNS_RULE,
        egress_rule: EGRESS_RULE,
        relays: vec![ai_env_cli::bridge::egress::RELAY_IP.into()],
        connector_facts: ai_env_cli::bridge::egress::ConnectorFacts::from_get(&golden).unwrap(),
        image_created_at: Some(1_789_804_800),
        ..VerifiedRecord::default()
    };
    let seeded = EgressVerified { records: vec![rec], ..EgressVerified::default() };
    fs::write(w.bridge().join("state/egress-verified.toml"), toml::to_string(&seeded).unwrap()).unwrap();
    let o = check_with(&w, &["egress", "check", "--if-needed"], &transcript_file(&w, None));
    assert_ne!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(!stdout(&o).contains("nothing started"), "{}", stdout(&o));
    assert!(stderr(&o).contains("\" 1.0\""), "RunMicrovm's own refusal names the value: {}", stderr(&o));
    assert!(w.state().vms.is_empty(), "refused before any VM");
    assert_eq!(verified(&w), seeded, "nothing revoked");
}

/// go-live W1: `--if-due`'s world: [`green_network`] with state/infra.toml recording 1.0 as the fake image's active
/// version (what `make infra-status WRITE=1` writes), the live answers of that build (1.0, created
/// 2026-09-19T08:00:00Z), a pass of it bound to that build and to the golden connector's facts, recorded `age_s` ago,
/// and squid's log for a full check. The pass's `at`.
fn if_due_world(age_s: u64) -> (World, String) {
    let w = green_network();
    let infra = w.bridge().join("state").join("infra.toml");
    let mut state: InfraState = toml::from_str(&fs::read_to_string(&infra).unwrap()).unwrap();
    state.latest_active_image_version = Some("1.0".into());
    fs::write(&infra, toml::to_string(&state).unwrap()).unwrap();
    let answers = w.root().join("answers");
    fs::write(answers.join("lambda-microvms.get-microvm-image.json"), serde_json::json!({"imageArn": ai_env_cli::bridge::api::FAKE_IMAGE_ARN, "state": "UPDATED", "latestActiveImageVersion": "1.0"}).to_string()).unwrap();
    fs::write(answers.join("lambda-microvms.list-microvm-image-versions.json"), serde_json::json!({"items": [{"imageVersion": "1.0", "state": "SUCCESSFUL", "status": "ACTIVE", "createdAt": "2026-09-19T08:00:00Z"}]}).to_string()).unwrap();
    let golden: serde_json::Value = serde_json::from_str(&fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/egress/lambda-core.get-network-connector.json")).unwrap()).unwrap();
    let at = ai_env_cli::wire::time::rfc3339_utc(unix_now() - age_s);
    let rec = VerifiedRecord {
        image_arn: ai_env_cli::bridge::api::FAKE_IMAGE_ARN.into(),
        image_version: "1.0".into(),
        connector: CONNECTOR.into(),
        vm_id: "microvm-earlier".into(),
        at: at.clone(),
        dns: "no-dns".into(),
        dns_rule: DNS_RULE,
        egress_rule: EGRESS_RULE,
        relays: vec![ai_env_cli::bridge::egress::RELAY_IP.into()],
        connector_facts: ai_env_cli::bridge::egress::ConnectorFacts::from_get(&golden).unwrap(),
        image_created_at: Some(1_789_804_800),
        ..VerifiedRecord::default()
    };
    fs::write(w.bridge().join("state/egress-verified.toml"), toml::to_string(&EgressVerified { records: vec![rec], ..EgressVerified::default() }).unwrap()).unwrap();
    squid_log(&w, "10.42.1.158", None, &[]);
    (w, at)
}

/// [`s5_run`] with no operator: no `ai-env as` key and no `credentials/ops.env`, so a command that asks for the operator
/// is refused (exit 5) before any aws call.
fn s5_run_as_nobody(w: &World, args: &[&str]) -> std::process::Output {
    let (bin, answers) = fake_aws(w);
    for e in fs::read_dir(&answers).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with(".count.") {
            fs::remove_file(e.path()).unwrap();
        }
    }
    let _ = fs::remove_file(w.root().join("aws.log"));
    let mut c = w.cmd(args);
    c.env("PATH", format!("{}:/usr/bin:/bin", bin.display())).env("FAKE_AWS_LOG", w.root().join("aws.log")).env("FAKE_AWS_PIN_ALL", "1").env("FAKE_AWS_ANSWERS", &answers).env("FAKE_AWS_SSM_DIR", w.root().join("ssm"));
    bounded(c)
}

/// go-live W1: `egress check --if-due 24` (`make start`'s): while the pass recorded for the version state/infra.toml says
/// is active stays good for more than 24 h, one line from this Mac's files alone, naming its end: no operator asked (here
/// there is none, and nothing is refused), so no Touch ID, and no aws call. HOURS past what is left, a pass of an earlier
/// rule or bound to no build, or no active version recorded, is due: the operator comes first (refused here, exit 5),
/// still with no aws call. HOURS outside 1 to 167 is exit 2.
#[test]
fn egress_check_if_due_asks_no_touch_id_while_the_record_is_fresh() {
    let (w, at) = if_due_world(2 * 24 * 60 * 60);
    let until = ai_env_cli::wire::time::rfc3339_utc(ai_env_cli::wire::time::parse_rfc3339_utc(&at).unwrap() + 7 * 24 * 60 * 60);
    let o = s5_run_as_nobody(&w, &["egress", "check", "--if-due", "24"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let line = stdout(&o);
    assert!(line.starts_with(&format!("egress check: image version 1.0's passing check with {CONNECTOR} (VM microvm-earlier, {at}) is good until {until} (")), "{line}");
    assert!(line.ends_with(" h left, more than --if-due 24): nothing started, no Touch ID asked (from this Mac's files: --if-needed reads it live)\n"), "{line}");
    assert_eq!(aws_calls(&w), "", "no aws call");
    assert!(w.state().vms.is_empty() && check_audit(&w).is_empty(), "no VM, no check");
    let o = s5_run_as_nobody(&w, &["egress", "check", "--if-due", "24", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let doc: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!((doc["skipped"].as_bool(), doc["image_version"].as_str(), doc["recorded_at"].as_str(), doc["until"].as_str(), doc["dns_accepted"].as_bool()), (Some(true), Some("1.0"), Some(at.as_str()), Some(until.as_str()), Some(true)), "{doc}");
    // Due: the operator first, which this world refuses before any aws call.
    let due = |w: &World, args: &[&str], what: &str| {
        let o = s5_run_as_nobody(w, args);
        assert_eq!(code(&o), 5, "{what}: {}\n{}", stdout(&o), stderr(&o));
        assert!(!stdout(&o).contains("nothing started"), "{what}: {}", stdout(&o));
        assert_eq!(aws_calls(w), "", "{what}: no aws call");
    };
    due(&w, &["egress", "check", "--if-due", "130"], "130 h, more than the pass's 5 days left");
    let seeded = fs::read_to_string(w.bridge().join("state/egress-verified.toml")).unwrap();
    for (from, to, what) in [("dns_rule = 1", "dns_rule = 0", "an earlier DNS rule"), ("egress_rule = 3", "egress_rule = 2", "an earlier egress rule"), ("relays = [\"10.42.0.20\"]", "relays = []", "a relay it did not ask"), ("image_created_at = 1789804800\n", "", "no build")] {
        assert!(seeded.contains(from), "{what}: {seeded}");
        fs::write(w.bridge().join("state/egress-verified.toml"), seeded.replacen(from, to, 1)).unwrap();
        due(&w, &["egress", "check", "--if-due", "24"], what);
    }
    fs::write(w.bridge().join("state/egress-verified.toml"), &seeded).unwrap();
    let infra = w.bridge().join("state").join("infra.toml");
    let recorded = fs::read_to_string(&infra).unwrap();
    fs::write(&infra, recorded.replacen("latest_active_image_version = \"1.0\"\n", "", 1)).unwrap();
    due(&w, &["egress", "check", "--if-due", "24"], "no active version recorded");
    fs::write(&infra, &recorded).unwrap();
    for hours in ["0", "168"] {
        let o = s5_run_as_nobody(&w, &["egress", "check", "--if-due", hours]);
        assert_eq!(code(&o), 2, "{hours}: {}", stderr(&o));
        assert!(stderr(&o).contains(&format!("egress check: --if-due {hours} is outside 1..=167 (a pass stands 7 days)")), "{}", stderr(&o));
    }
    assert!(w.state().vms.is_empty() && check_audit(&w).is_empty());
}

/// go-live W1: on the day the pass is due (12 h left, under `--if-due 24`), `--if-due` goes `--if-needed`'s way: the
/// operator first (refused in a world without one, before any aws call), then, as ops, the live reads find this very
/// build's pass with 12 h left and check again, saying why; its new pass, fresh, spares the next run every Touch ID.
#[test]
fn egress_check_if_due_runs_the_check_when_due() {
    let (w, at) = if_due_world(6 * 24 * 60 * 60 + 12 * 60 * 60);
    let o = s5_run_as_nobody(&w, &["egress", "check", "--if-due", "24"]);
    assert_eq!(code(&o), 5, "the operator first: {}\n{}", stdout(&o), stderr(&o));
    assert_eq!(aws_calls(&w), "");
    let o = check_with(&w, &["egress", "check", "--if-due", "24"], &transcript_file(&w, None));
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains(&format!("egress check: the recorded pass of image version 1.0 ({at}) has 24 h or less left of its 7 days (--if-due): checking again")), "{}", stderr(&o));
    assert!(stdout(&o).contains("egress check of microvm-") && !stdout(&o).contains("nothing started"), "{}", stdout(&o));
    let renewed = verified(&w).find(ai_env_cli::bridge::api::FAKE_IMAGE_ARN, "1.0", CONNECTOR).cloned().expect("a new pass");
    assert_ne!(renewed.at, at, "recorded anew");
    no_vm_left(&w);
    let o = s5_run_as_nobody(&w, &["egress", "check", "--if-due", "24"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stdout(&o).contains("nothing started, no Touch ID asked"), "{}", stdout(&o));
    assert_eq!(aws_calls(&w), "");
}

/// A proxy id in state/infra.toml that EC2 no longer has (terminated, shutting down, unknown): refused before any VM
/// with the state file's hint, revoking nothing.
#[test]
fn egress_check_refuses_a_gone_proxy_before_any_vm_and_revokes_nothing() {
    for gone in ["terminated", "shutting-down", "unknown"] {
        let w = green_network();
        let instances = w.root().join("answers").join("ec2.describe-instances.json");
        if gone == "unknown" {
            fs::remove_file(&instances).unwrap();
            fs::write(w.root().join("answers").join("ec2.describe-instances.rc"), "254\n").unwrap();
            fs::write(w.root().join("answers").join("ec2.describe-instances.stderr"), "\nAn error occurred (InvalidInstanceID.NotFound) when calling the DescribeInstances operation: The instance ID 'i-0123456789abcdef0' does not exist\n").unwrap();
        } else {
            let mut doc: serde_json::Value = serde_json::from_str(&fs::read_to_string(&instances).unwrap()).unwrap();
            doc["Reservations"][0]["Instances"][0]["State"] = serde_json::json!({"Code": 48, "Name": gone});
            fs::write(&instances, doc.to_string()).unwrap();
        }
        seed_verified(&w);
        let before = verified(&w);
        let o = check_with(&w, &["egress", "check"], &transcript_file(&w, None));
        assert_eq!(code(&o), 1, "{gone}: {}\n{}", stdout(&o), stderr(&o));
        assert!(stderr(&o).contains("egress check: state/infra.toml names a proxy that no longer exists (i-0123456789abcdef0)"), "{gone}: {}", stderr(&o));
        assert!(stderr(&o).contains("then make proxy-start if it is stopped, and run the check again (nothing started, nothing revoked)"), "{gone}: {}", stderr(&o));
        assert!(w.state().vms.is_empty(), "{gone}: no VM");
        assert_eq!(verified(&w), before, "{gone}: nothing revoked");
        assert!(check_audit(&w).is_empty(), "{gone}");
    }
}

// ---- S6: the agent-transport probes under the fake (W6) ----------------------------------

/// `ai-env lab list` shows the seven S6 probes with their catalog
/// expectations and no verdict yet.
#[test]
fn lab_list_shows_the_seven_s6_probes() {
    let w = World::new("");
    let o = w.run(&["lab", "list", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let list: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let rows = list.as_array().unwrap();
    for (name, expected) in [
        ("e0", "101 HTTP/1.1 403 403 403"),
        ("e1", "recorded"),
        ("e5", "recorded"),
        ("frames", "byte-identical"),
        ("reattach", "no-loss-same-pid"),
        ("clock-after-resume", "any-of:within-2s"),
        ("in-vm-firewall", "guarded"),
    ] {
        let r = rows.iter().find(|r| r["probe"] == name).unwrap_or_else(|| panic!("{name} missing from lab list"));
        assert_eq!((r["stage"].as_str(), r["source"].as_str(), r["expected"].as_str()), (Some("S6"), Some("live"), Some(expected)), "{name}: {r}");
        assert!(r["last_verdict"].is_null(), "{name}: nothing recorded yet");
    }
    assert_eq!(rows.iter().filter(|r| r["stage"] == "S6").count(), 7, "exactly seven S6 probes");
}

/// `lab list` shows the five S7 probes with their planned source, recorder
/// and exact expectation, nothing recorded yet: fd-delivery passes only on
/// fd-honoured (never env-only), touchid-gui only on prompted (never
/// terminal-only), init-budget only within the budget.
#[test]
fn lab_list_shows_the_five_s7_probes() {
    let w = World::new("");
    let o = w.run(&["lab", "list", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let list: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let rows = list.as_array().unwrap();
    for (name, source, expected, recorder) in [
        ("fd-delivery", "live", "fd-honoured", "ai-env lab run fd-delivery"),
        ("oauth-t1", "mac", "recorded", "ai-env lab run oauth-t1"),
        ("setup-token-prefix", "mac", "recorded", "ai-env creds setup-token"),
        ("touchid-gui", "mac", "prompted", "ai-env lab run touchid-gui (from Cursor's integrated terminal)"),
        ("init-budget", "live", "within-budget", "ai-env lab run init-budget"),
    ] {
        let r = rows.iter().find(|r| r["probe"] == name).unwrap_or_else(|| panic!("{name} missing from lab list"));
        assert_eq!((r["stage"].as_str(), r["source"].as_str(), r["expected"].as_str(), r["recorded_by"].as_str()), (Some("S7"), Some(source), Some(expected), Some(recorder)), "{name}: {r}");
        assert!(r["last_verdict"].is_null(), "{name}: nothing recorded yet");
    }
    assert_eq!(rows.iter().filter(|r| r["stage"] == "S7").count(), 5, "exactly five S7 probes");
}

/// Under the file-backed fake there is no shim behind the endpoint: each S6
/// probe starts its own VM, refuses clearly (exit 9), records nothing, and
/// leaves no VM running (the terminate guard ends it).
#[test]
fn lab_s6_probes_refuse_under_the_fake_and_end_their_vms() {
    for probe in ["e0", "e1", "e5", "frames", "reattach", "clock-after-resume", "in-vm-firewall"] {
        let w = World::new("");
        // clock-after-resume runs with `--egress vpc`, which needs a connector before any VM.
        if probe == "clock-after-resume" {
            connect(&w, CONNECTOR);
        }
        let o = w.run(&["lab", "run", probe]);
        assert_eq!(code(&o), 9, "{probe}: {}\n{}", stdout(&o), stderr(&o));
        assert!(stderr(&o).contains("no shim behind its endpoint"), "{probe}: {}", stderr(&o));
        assert!(rows(&w, probe).is_empty(), "{probe}: nothing recorded");
        no_vm_left(&w);
        let st = w.state();
        assert!(st.calls.iter().any(|c| matches!(c, Call::Run { .. })), "{probe}: a VM was started");
        assert!(st.calls.iter().any(|c| matches!(c, Call::Terminate(_))), "{probe}: the VM was terminated");
        // The VM's /health was read (ProbeOutcome claude/shim/image_version come from it).
        assert!(st.calls.iter().any(|c| matches!(c, Call::Health { .. })), "{probe}: /health was read");
    }
}

/// The S6 probes take no positional argument and read no log.
#[test]
fn lab_s6_probes_refuse_stray_arguments() {
    let w = World::new("");
    assert_eq!(code(&w.run(&["lab", "run", "e0", "--log", &fixture("hooks.log")])), 2, "e0 reads no log");
    assert_eq!(code(&w.run(&["lab", "run", "frames", "microvm-x"])), 2, "frames takes no id");
    assert_eq!(code(&w.run(&["lab", "run", "in-vm-firewall", "microvm-x"])), 2, "in-vm-firewall takes no id");
    assert_eq!(w.state().calls.len(), 0, "refused before any call");
}

// ---- Ctrl-C during a live probe ---------------------------------------------------------------

/// `ai-env lab run <probe>` in `w`, in the background (stdout and stderr
/// captured), its polls scaled to 200 ms a second: long enough to be
/// interrupted mid-probe.
fn lab_in_background(w: &World, probe: &str) -> std::process::Child {
    lab_in_background_ignoring(w, probe, &[])
}

/// [`lab_in_background`] with SIGINT, SIGTERM and SIGHUP at their default
/// actions, as at a terminal (a `cargo test &` would hand SIGINT down
/// ignored), but those in `ignored` at `SIG_IGN`, as `nohup` or a script's
/// background job leaves them.
fn lab_in_background_ignoring(w: &World, probe: &str, ignored: &'static [libc::c_int]) -> std::process::Child {
    use std::os::unix::process::CommandExt as _;
    let mut c = w.cmd(&["lab", "run", probe]);
    c.env("AI_ENV_BRIDGE_LAB_BACKOFF_MS", "200").stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    // SAFETY: runs in the forked child before exec; signal(2) is async-signal-safe and the slice is static.
    unsafe {
        c.pre_exec(move || {
            for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::signal(sig, if ignored.contains(&sig) { libc::SIG_IGN } else { libc::SIG_DFL });
            }
            Ok(())
        });
    }
    c.spawn().expect("spawn ai-env")
}

/// Wait until the fake's state shows `what`, which must happen.
pub(super) fn wait_for(w: &World, what: &str, seen: impl Fn(&ai_env_cli::bridge::api::FakeState) -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    while !seen(&w.state()) {
        assert!(std::time::Instant::now() < deadline, "no {what} within 120 s");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Wait until the command polls each of its `n` VMs for RUNNING: their rows
/// carry their ids then. Right after RunMicrovm a row may still be pending,
/// and a stop's sweep cannot adopt a VM that never gets to RUNNING.
pub(super) fn wait_for_polls(w: &World, n: usize) {
    wait_for(w, "GetMicrovm of every VM", |s| s.vms.len() == n && s.vms.keys().all(|id| s.calls.contains(&Call::Get(id.clone()))));
}

/// Ctrl-C (SIGINT) to `child`; then its output.
fn interrupt(child: std::process::Child) -> std::process::Output {
    stop_with(child, libc::SIGINT)
}

/// `sig` to `child`; then its output.
fn stop_with(child: std::process::Child, sig: libc::c_int) -> std::process::Output {
    // SAFETY: kill(2) on our own child's pid, not yet reaped.
    assert_eq!(unsafe { libc::kill(i32::try_from(child.id()).unwrap(), sig) }, 0);
    finished(child)
}

/// A Ctrl-C during a live probe ends the probe, never its terminate guard
/// (SIGINT used to keep its default and kill `lab run` first, leaving the
/// VM to its maximum duration): the probe's VM is terminated, the command
/// exits 3 (cancelled) and records nothing. Here no-traffic-before-run keeps
/// asking a /health that never saw /run.
#[test]
fn lab_ctrl_c_ends_the_probes_vm_and_records_nothing() {
    let w = World::new("");
    w.update(|s| s.pre_run_health = 1_000_000);
    let child = lab_in_background(&w, "no-traffic-before-run");
    wait_for(&w, "/health of the probe's VM", |s| s.calls.iter().any(|c| matches!(c, Call::Health { .. })));
    let o = interrupt(child);
    assert_eq!(code(&o), 3, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("lab: cancelled") && stderr(&o).contains("lab: terminated microvm-"), "{}", stderr(&o));
    no_vm_left(&w);
    assert!(rows(&w, "no-traffic-before-run").is_empty(), "nothing recorded");
}

/// A Ctrl-C while the probe's VM is still starting (RunMicrovm answered, the
/// VM is not RUNNING yet, so the probe holds no id): the VM is found through
/// the rows of the probe's own client token, as `vm smoke` finds its own,
/// and ended too.
#[test]
fn lab_ctrl_c_while_its_vm_starts_ends_that_vm_too() {
    let w = World::new("");
    w.update(|s| s.auto_advance = false);
    let child = lab_in_background(&w, "e0");
    wait_for_polls(&w, 1);
    let o = interrupt(child);
    assert_eq!(code(&o), 3, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("lab: terminated microvm-"), "{}", stderr(&o));
    no_vm_left(&w);
    assert!(rows(&w, "e0").is_empty(), "nothing recorded");
}

/// SIGTERM or SIGHUP during a live probe (a closed terminal tab sends
/// SIGHUP) ends it as Ctrl-C does, never its terminate guard: the probe's
/// VM is terminated and nothing is recorded, with a line saying so and exit
/// 143, as `vm smoke` exits. (Both used to keep their default and kill `lab
/// run` first, leaving the VM to its maximum duration.) Here stderr is a
/// pipe still read; with the terminal itself gone:
/// `lab_sighup_from_a_closed_terminal_ends_every_vm_with_143`.
#[test]
fn lab_sigterm_and_sighup_end_the_probes_vm_with_143() {
    for (sig, name) in [(libc::SIGTERM, "SIGTERM"), (libc::SIGHUP, "SIGHUP")] {
        let w = World::new("");
        w.update(|s| s.pre_run_health = 1_000_000);
        let child = lab_in_background(&w, "no-traffic-before-run");
        wait_for(&w, "/health of the probe's VM", |s| s.calls.iter().any(|c| matches!(c, Call::Health { .. })));
        let o = stop_with(child, sig);
        assert_eq!(code(&o), 143, "{name}: {}\n{}", stdout(&o), stderr(&o));
        assert!(stderr(&o).contains(&format!("lab: terminated ({name}): ending every VM this probe started")) && stderr(&o).contains("lab: terminated microvm-"), "{name}: {}", stderr(&o));
        no_vm_left(&w);
        assert!(rows(&w, "no-traffic-before-run").is_empty(), "{name}: nothing recorded");
    }
}

/// SIGTERM or SIGHUP while the probe's VM is still starting (RunMicrovm
/// answered, the VM is not RUNNING yet, so the probe holds no id): as after
/// Ctrl-C, the VM is found through the rows of the probe's own client token
/// and ended too, and `lab run` exits 143 with its line, recording nothing.
#[test]
fn lab_sigterm_or_sighup_while_its_vm_starts_ends_that_vm_too() {
    for (sig, name) in [(libc::SIGTERM, "SIGTERM"), (libc::SIGHUP, "SIGHUP")] {
        let w = World::new("");
        w.update(|s| s.auto_advance = false);
        let child = lab_in_background(&w, "e0");
        wait_for_polls(&w, 1);
        let o = stop_with(child, sig);
        assert_eq!(code(&o), 143, "{name}: {}\n{}", stdout(&o), stderr(&o));
        assert!(stderr(&o).contains(&format!("lab: terminated ({name}): ending every VM this probe started")) && stderr(&o).contains("lab: terminated microvm-"), "{name}: {}", stderr(&o));
        no_vm_left(&w);
        assert!(rows(&w, "e0").is_empty(), "{name}: nothing recorded");
    }
}

/// A SIGINT ignored when `lab run` started (`nohup`, a script's background
/// job) stays ignored, as ssh leaves it: the probe runs on to its verdict and
/// records it, its VM ended. (Tokio's Ctrl-C listener used to replace the
/// `SIG_IGN` and cancel the probe.)
#[test]
fn lab_an_ignored_sigint_stays_ignored() {
    let w = World::new("");
    // About a second of asks without /run, then /run: the probe ends by itself.
    w.update(|s| s.pre_run_health = 20);
    let child = lab_in_background_ignoring(&w, "no-traffic-before-run", &[libc::SIGINT]);
    wait_for(&w, "/health of the probe's VM", |s| s.calls.iter().any(|c| matches!(c, Call::Health { .. })));
    let o = interrupt(child);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(!stderr(&o).contains("lab: cancelled"), "{}", stderr(&o));
    assert_eq!(rows(&w, "no-traffic-before-run").pop().unwrap()["verdict"], "health-before-run");
    no_vm_left(&w);
}

// ---- S7 fix wave 2: a SIGHUP from a closed terminal (F3) ----------------------------------------

/// `c` started as a session leader whose controlling terminal, stdout and
/// stderr are a fresh pty, SIGINT, SIGTERM and SIGHUP at their defaults,
/// stdin null: the caller holds the only master (non-blocking). Both ends
/// close on exec, so no other child of this test binary holds the terminal
/// open after the caller closes it.
pub(super) fn spawn_on_pty(mut c: std::process::Command) -> (std::process::Child, libc::c_int) {
    use std::os::unix::process::CommandExt as _;
    let (mut master, mut slave) = (0, 0);
    // SAFETY: openpty fills the two fds it is given; no name, termios or winsize.
    assert_eq!(unsafe { libc::openpty(&mut master, &mut slave, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) }, 0);
    // SAFETY: fcntl on the two fds openpty just returned.
    unsafe {
        assert_eq!(libc::fcntl(master, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        assert_eq!(libc::fcntl(slave, libc::F_SETFD, libc::FD_CLOEXEC), 0);
        assert_eq!(libc::fcntl(master, libc::F_SETFL, libc::O_NONBLOCK), 0);
    }
    c.stdin(std::process::Stdio::null());
    // SAFETY: runs in the forked child before exec: setsid, ioctl, dup2 and signal are async-signal-safe.
    unsafe {
        c.pre_exec(move || {
            if libc::setsid() == -1 || libc::ioctl(slave, libc::c_ulong::from(libc::TIOCSCTTY), 0) == -1 || libc::dup2(slave, 1) == -1 || libc::dup2(slave, 2) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
                libc::signal(sig, libc::SIG_DFL);
            }
            Ok(())
        });
    }
    let child = c.spawn().expect("spawn ai-env");
    // SAFETY: this process's own copy of the slave, no longer needed.
    unsafe { libc::close(slave) };
    (child, master)
}

/// What the terminal shows now: a non-blocking read of `master` to EAGAIN or EIO.
pub(super) fn pty_drain(master: libc::c_int) -> String {
    let (mut out, mut buf) = (Vec::new(), [0u8; 4096]);
    loop {
        // SAFETY: a read into this buffer from the non-blocking master the caller holds.
        let n = unsafe { libc::read(master, buf.as_mut_ptr().cast(), buf.len()) };
        let Ok(n) = usize::try_from(n) else { break };
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `child`'s status, within 60 s (killed and failed past them).
pub(super) fn exited_within_a_minute(child: &mut std::process::Child) -> std::process::ExitStatus {
    let t = std::time::Instant::now();
    loop {
        if let Some(s) = child.try_wait().unwrap() {
            return s;
        }
        if t.elapsed() > std::time::Duration::from_secs(60) {
            let _ = child.kill();
            let _ = child.wait();
            panic!("ai-env did not end within 60 s of the stop");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// F3: the terminal closes (its pty's master closed: SIGHUP to `lab run`,
/// the session leader, and every later write to the terminal fails with
/// EIO) while snapshot-uniqueness's two VMs start. As the README and the
/// module doc promise, every VM it started is ended and it exits 143,
/// recording nothing: the terminate guard's lines never panic. (Its
/// `eprintln!` panicked at the first: exit 101, the second VM left to run
/// out its 900 s.)
#[test]
fn lab_sighup_from_a_closed_terminal_ends_every_vm_with_143() {
    let w = World::new("");
    w.update(|s| s.auto_advance = false);
    let mut c = w.cmd(&["lab", "run", "snapshot-uniqueness"]);
    c.env("AI_ENV_BRIDGE_LAB_BACKOFF_MS", "200");
    let (mut child, master) = spawn_on_pty(c);
    wait_for_polls(&w, 2);
    let shown = pty_drain(master);
    // SAFETY: the only master: closing it hangs the terminal up.
    unsafe { libc::close(master) };
    let status = exited_within_a_minute(&mut child);
    let st = w.state();
    let vms: Vec<String> = st.vms.values().map(|v| format!("{} {}", v.id, v.state.as_str())).collect();
    let alive: Vec<&String> = st.vms.values().filter(|v| !v.state.is_terminal()).map(|v| &v.id).collect();
    assert_eq!(vms.len(), 2, "the probe's two VMs: {vms:?}");
    assert_eq!((status.code(), alive), (Some(143), Vec::<&String>::new()), "143, every VM ended: {vms:?}; the terminal showed {shown:?} before the hangup");
    assert!(rows(&w, "snapshot-uniqueness").is_empty(), "nothing recorded");
}

/// F3: the terminal closes while snapshot-uniqueness's two VMs start, and
/// the guard's first terminate is refused (AccessDenied): its line for that
/// VM never panics either, so the other VM is still ended and `lab run`
/// exits 143, recording nothing; the refused VM alone is left (for `ai-env
/// vm terminate`; the line naming it went to the closed terminal). (Its
/// `eprintln!` panicked: exit 101, the other VM left to run out its 900 s
/// too.)
#[test]
fn lab_sighup_from_a_closed_terminal_still_ends_the_rest_after_a_refused_terminate() {
    let w = World::new("");
    // Taken by the first TerminateMicrovm, the guard's: nothing else terminates before the stop.
    w.update(|s| {
        s.auto_advance = false;
        s.failures.push_back(FakeFailure { kind: "access_denied".into(), message: "not allowed".into(), on: Some("terminate".into()), after_effect: false });
    });
    let mut c = w.cmd(&["lab", "run", "snapshot-uniqueness"]);
    c.env("AI_ENV_BRIDGE_LAB_BACKOFF_MS", "200");
    let (mut child, master) = spawn_on_pty(c);
    wait_for_polls(&w, 2);
    let shown = pty_drain(master);
    // SAFETY: the only master: closing it hangs the terminal up.
    unsafe { libc::close(master) };
    let status = exited_within_a_minute(&mut child);
    let st = w.state();
    let vms: Vec<String> = st.vms.values().map(|v| format!("{} {}", v.id, v.state.as_str())).collect();
    let alive = st.vms.values().filter(|v| !v.state.is_terminal()).count();
    assert_eq!(vms.len(), 2, "the probe's two VMs: {vms:?}");
    assert!(st.failures.is_empty(), "the refusal was taken by a terminate: {vms:?}");
    assert_eq!((status.code(), alive), (Some(143), 1), "143, the refused VM alone left: {vms:?}; the terminal showed {shown:?} before the hangup");
    assert!(rows(&w, "snapshot-uniqueness").is_empty(), "nothing recorded");
}

/// F3: a Ctrl-C once the reader of `lab run`'s stderr is gone (`ai-env lab
/// run e0 2>&1 | head -1`: every later write to stderr fails with EPIPE)
/// while the probe's VM starts: the cancel line never panics, so the VM is
/// still found and ended and `lab run` exits 3 (Cancelled), recording
/// nothing. (Its `eprintln!` panicked: exit 101, the VM left to run out its
/// maximum duration.)
#[test]
fn lab_ctrl_c_with_stderr_a_closed_pipe_ends_the_vm_with_3() {
    use std::io::BufRead as _;
    let w = World::new("");
    w.update(|s| s.auto_advance = false);
    let mut child = lab_in_background(&w, "e0");
    // Its first line (the lab knobs' banner) read, then the reader dropped.
    let mut first = String::new();
    std::io::BufReader::new(child.stderr.take().unwrap()).read_line(&mut first).unwrap();
    wait_for_polls(&w, 1);
    // SAFETY: kill(2) on our own child's pid, not yet reaped.
    assert_eq!(unsafe { libc::kill(i32::try_from(child.id()).unwrap(), libc::SIGINT) }, 0);
    let status = exited_within_a_minute(&mut child);
    let st = w.state();
    let vms: Vec<String> = st.vms.values().map(|v| format!("{} {}", v.id, v.state.as_str())).collect();
    let alive: Vec<&String> = st.vms.values().filter(|v| !v.state.is_terminal()).map(|v| &v.id).collect();
    assert_eq!((status.code(), alive), (Some(3), Vec::<&String>::new()), "exit 3, the VM ended: {vms:?}; stderr's first line {first:?}");
    assert!(rows(&w, "e0").is_empty(), "nothing recorded");
}

// ---- S9 (G8): protocol-v2 and chunked-put, offline on the emulated platform ---------------------
//
// Both run end to end on the remote rig, as fresh-claude-json does (the fake
// API, the routed endpoint, the in-process shim and its real helper; a new
// rig per run: a probe's terminate drains the rig's one shim): protocol-v2
// seeds the rig's workspace and asks the VM's advertisement with
// `Git-Protocol: version=2` (the rig's git is a logging passthrough to this
// Mac's, whose http-backend answers v2); chunked-put sends `PUT /seed`
// chunked to its unseeded VM, then 1 MB and 20 MB with a length (the routed
// endpoint forwards a body as it comes, so the shim sees it chunked).

/// A remote rig for one S9 probe run, its VM's git logging every name it got
/// and its uid (`FAKE_GIT_ENV_ALL`); the fake API's `/health` names
/// `git_http_v1` exactly when `git_http` says, as an S9 image's does and an
/// older one's does not (whatever the rig's own caps are: the cut-over adds
/// it to them).
#[cfg(feature = "shim")]
fn s9_rig(root: &Path, git_http: bool) -> rig::remote::RemoteRig {
    let rig = rig::remote::RemoteRig::new(root);
    rig.set_vm_git_knobs(&[("FAKE_GIT_ENV_ALL", "1")]);
    let cap = ai_env_cli::wire::frame::CAP_GIT_HTTP_V1.to_string();
    rig.update_fake(|s| {
        s.health_caps.retain(|c| *c != cap);
        if git_http {
            s.health_caps.push(cap);
        }
    });
    rig
}

/// `ai-env lab run <name>` from `rig`'s workspace, to its end (bounded).
#[cfg(feature = "shim")]
fn run_s9(rig: &rig::remote::RemoteRig, name: &str) -> std::process::Output {
    let mut cmd = rig.ai_env(&["lab", "run", name]);
    cmd.current_dir(rig.work()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    finished(cmd.spawn().expect("spawn ai-env"))
}

/// S9 L6 offline: `ai-env lab run protocol-v2` starts a vpc VM of its own
/// (label `probe:protocol-v2`), seeds the rig's workspace into it, and asks
/// `GET /workspace.git/info/refs?service=git-upload-pack` with
/// `Git-Protocol: version=2` through the endpoint with its own client: the
/// VM's http-backend (run as the agent by the helper, its environment
/// carrying `HTTP_GIT_PROTOCOL`) answers protocol v2, chunked; recorded `v2`
/// (its expectation), one Touch ID, the VM terminated by the guard. A VM
/// whose `/health` names no `git_http_v1` (an image before S9) is refused
/// with exit 7 before the seed, nothing recorded, its VM ended too.
#[cfg(feature = "shim")]
#[test]
fn protocol_v2_records_v2_through_the_emulated_endpoint() {
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let rig = s9_rig(&root.join("v2"), true);
    let before = rig.decrypts();
    let o = run_s9(&rig, "protocol-v2");
    let (out, err) = (stdout(&o), stderr(&o));
    assert_eq!(code(&o), 0, "{out}\n{err}");
    assert!(out.contains("recorded protocol-v2=v2 (expected v2)"), "{out}");
    let row = rig_rows(&rig, "protocol-v2").pop().expect("a protocol-v2 row");
    assert_eq!((row["verdict"].as_str(), row["stage"].as_str()), (Some("v2"), Some("S9")), "{row}");
    let note = row["note"].as_str().unwrap();
    let head = format!(": the seed of {}: seeded; GET /workspace.git/info/refs?service=git-upload-pack with Git-Protocol: version=2: HTTP 200, its body chunked (", rig.vm_cwd());
    assert!(note.contains(&head) && note.ends_with("; its first line: version 2"), "{note}");
    assert!(note.contains(" ms, the advertisement in "), "the times to the head and the advertisement: {note}");
    let fake = rig.fake();
    let vm = fake.vms.values().find(|v| note.starts_with(&format!("{}: ", v.id))).expect("the note names the probe's VM");
    assert!(vm.state.is_terminal(), "the terminate guard ended {}", vm.id);
    assert_eq!(fake.vms.len(), 1, "one VM");
    assert_eq!(rig.decrypts() - before, 1, "one Touch ID: the runtime key");
    let backend: Vec<_> = rig.vm_git_calls().into_iter().filter(|c| c.args.iter().any(|a| a == "http-backend")).collect();
    assert_eq!(backend.len(), 1, "one http-backend run: the advertisement");
    // The advertisement's GET: `GitRun::vm`'s five names and the CGI's own for it, never a bearer, a user or a config carrier.
    let want = ["GIT_CONFIG_GLOBAL", "GIT_HTTP_EXPORT_ALL", "GIT_PROJECT_ROOT", "GIT_TERMINAL_PROMPT", "HOME", "HTTP_GIT_PROTOCOL", "LC_ALL", "PATH", "PATH_INFO", "QUERY_STRING", "REMOTE_ADDR", "REQUEST_METHOD"];
    assert_eq!(backend[0].env, want, "http-backend's environment for the advertisement");
    // SAFETY: getuid cannot fail.
    assert_eq!(backend[0].uid, Some(unsafe { libc::getuid() }), "the helper's git runs as the agent (here the rig's own uid)");
    drop(rig);

    // An image before S9: its `/health` names no git_http_v1.
    let rig = s9_rig(&root.join("old-image"), false);
    let o = run_s9(&rig, "protocol-v2");
    let err = stderr(&o);
    assert_eq!(code(&o), 7, "{}\n{err}", stdout(&o));
    assert!(err.contains("git_http_v1"), "the refusal names the capability: {err}");
    assert!(rig_rows(&rig, "protocol-v2").is_empty(), "nothing recorded");
    assert!(rig.fake().vms.values().all(|v| v.state.is_terminal()), "the terminate guard ended the VM");
    assert!(!rig.vm_git_calls().iter().any(|c| c.args.iter().any(|a| a == "http-backend")), "no advertisement was asked");
}

/// S9 L6 offline: `ai-env lab run chunked-put` starts a vpc VM of its own and
/// sends `PUT /seed` chunked to it, never seeded: the endpoint forwards the
/// body as it comes, so the shim answers its own 411 `bad_request`:
/// recorded `forwarded`. The 1 MB and 20 MB `PUT /seed` with a length that
/// follow are each read whole and answered 409 `not_seeded`, their times
/// and rates in the note; no helper ran (no git call in the VM), nothing was
/// written at the probe's path, and the VM was ended.
#[cfg(feature = "shim")]
#[test]
fn chunked_put_records_forwarded_and_times_the_puts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = fs::canonicalize(tmp.path()).unwrap();
    let rig = s9_rig(&root.join("chunked"), false);
    let o = run_s9(&rig, "chunked-put");
    let (out, err) = (stdout(&o), stderr(&o));
    assert_eq!(code(&o), 0, "{out}\n{err}");
    assert!(out.contains("recorded chunked-put=forwarded (expected recorded)"), "{out}");
    let row = rig_rows(&rig, "chunked-put").pop().expect("a chunked-put row");
    assert_eq!((row["verdict"].as_str(), row["stage"].as_str()), (Some("forwarded"), Some("S9")), "{row}");
    let note = row["note"].as_str().unwrap();
    assert!(note.contains(": PUT /seed chunked (4 chunks of 16384 bytes) to the unseeded VM: HTTP 411 bad_request in "), "{note}");
    for size in ["; with a Content-Length, an update of the unseeded VM: 1 MB: HTTP 409 not_seeded in ", "; 20 MB: HTTP 409 not_seeded in "] {
        assert!(note.contains(size), "{size:?} in {note}");
    }
    assert!(note.ends_with(" MB/s)"), "the rate: {note}");
    let seeds: Vec<u16> = rig.endpoint.attempts().iter().filter(|a| a.port == 9418 && a.path.starts_with("/seed")).map(|a| a.status).collect();
    assert_eq!(seeds, [411, 409, 409], "the chunked PUT, then the two with a length");
    assert!(rig.vm_git_calls().is_empty(), "no helper ran a git");
    assert!(!rig.vm_path(Path::new("/ai-env-probe")).exists(), "nothing written at the probe's path");
    assert!(rig.fake().vms.values().all(|v| v.state.is_terminal()), "the terminate guard ended the VM");
}

/// protocol-v2 seeds the current directory's workspace, so it resolves it
/// first, before any call or Touch ID, as fresh-claude-json does: outside
/// the roots, or in a root that is no git repository, it refuses (exit 9)
/// naming the probe, and nothing is recorded. chunked-put takes no
/// workspace: under the plain fake (no shim behind its endpoint) it starts
/// its VM, refuses (exit 9) and ends it, recording nothing.
#[test]
fn protocol_v2_needs_a_git_workspace_and_chunked_put_refuses_the_plain_fake() {
    let w = World::new("");
    let says = "lab run protocol-v2 seeds the current directory's workspace into its fresh VM, then asks its git advertisement: ";
    let from = |dir: PathBuf| {
        let mut c = w.cmd(&["lab", "run", "protocol-v2"]);
        c.current_dir(dir).stdin(std::process::Stdio::null());
        bounded(c)
    };
    let outside = from(w.root().join("outside"));
    assert_eq!(code(&outside), 9, "{}", stderr(&outside));
    assert!(stderr(&outside).contains(says) && stderr(&outside).contains("is outside [workspaces].roots"), "{}", stderr(&outside));
    let no_git = from(w.ws());
    assert_eq!(code(&no_git), 9, "{}", stderr(&no_git));
    let ws = fs::canonicalize(w.ws()).unwrap();
    assert!(stderr(&no_git).contains(&format!("{says}{} is no git repository; run it from a git workspace under the roots", ws.display())), "{}", stderr(&no_git));
    for o in [&outside, &no_git] {
        assert!(!stderr(o).contains("not built"), "{}", stderr(o));
    }
    assert!(rows(&w, "protocol-v2").is_empty(), "nothing recorded");
    assert_eq!(w.state().calls.len(), 0, "refused before any call");
    // A vpc VM, as a session's: without the connector the plan refuses, before any VM.
    let o = s5_run(&w, &["lab", "run", "chunked-put"]);
    assert_eq!(code(&o), 9, "a vpc probe needs the connector: {}", stderr(&o));
    assert!(stderr(&o).contains("egress_connector_arn"), "{}", stderr(&o));
    assert_eq!(w.runs(), 0);
    connect(&w, CONNECTOR);
    let o = s5_run(&w, &["lab", "run", "chunked-put"]);
    assert_eq!(code(&o), 9, "{}\n{}", stdout(&o), stderr(&o));
    assert!(stderr(&o).contains("lab run chunked-put: the file-backed fake has no shim behind its endpoint"), "{}", stderr(&o));
    assert!(rows(&w, "chunked-put").is_empty(), "nothing recorded");
    assert_eq!(w.state().specs.last().map(|s| s.egress_connectors.clone()), Some(vec![CONNECTOR.to_string()]), "its VM was a vpc one");
    no_vm_left(&w);
}
