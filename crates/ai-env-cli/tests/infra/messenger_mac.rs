//! `ai-env messenger tokens|on|off|revoke|release|unpause|status|log|compare` through the real binary, with the fakes of `relay_mac.rs` and
//! the Secure Enclave's of `relay_agent.rs`: what each command says and refuses before it reaches the network, and `tokens`
//! with a relay that does not answer. What they do with one that does, the unit tests of `bridge::messenger` show, against
//! stand-ins of the relay and of AWS: a command that would reach DynamoDB, CloudWatch or S3 is never run here, so `status`,
//! `log` and `compare` only without a key.
use super::common::*;
use super::relay_agent::{published, refused, Enclave, Touch};
use super::relay_mac::{code, Who, World};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

const AGENTS: &str = "[agent.lead]\nto = [\"vm-1\"]\n\n[agent.vm-1]\nto = [\"lead\"]\n";

/// Each command of the group.
const COMMANDS: [&[&str]; 9] = [&["tokens", "--yes"], &["on"], &["off"], &["revoke", "vm-1"], &["release", "vm-1"], &["unpause", "lead", "vm-1"], &["status"], &["log"], &["compare"]];

fn messenger(w: &World, args: &[&str], who: Who) -> std::process::Output {
    run(&mut w.cmd_of(&[&["messenger"], args].concat(), who))
}

/// The stack of `w` gets a messenger, and the relay without a public address that it needs. No tunnel leads there: this Mac
/// has no key for the bastion.
fn with_a_table(w: &World) {
    let path = w.bridge().join("state").join("infra.toml");
    let text = fs::read_to_string(&path).unwrap();
    fs::write(path, format!("{text}relay_entrances = \"both\"\nrelay_address = \"2001:db8:1:2::20\"\nbastion_ipv4 = \"192.0.2.1\"\nbastion_ipv6 = \"2001:db8::1\"\nbastion_user = \"jump-relay\"\nbastion_port = \"8022\"\nmessenger_table = \"ai-env-messenger\"\n")).unwrap();
}

fn folder(w: &World) -> PathBuf {
    w.root().join("keys").join("messenger")
}

/// A Mac with its keys, the relay's authority, a stack with the messenger and an `agents.toml`. Nothing leads to the
/// relay.
fn ready() -> (World, Enclave) {
    let (w, enclave) = published();
    let o = w.run(&["tls", "init"], Who::Deployer);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    with_a_table(&w);
    fs::create_dir_all(folder(&w)).unwrap();
    fs::write(folder(&w).join("agents.toml"), AGENTS).unwrap();
    (w, enclave)
}

#[test]
fn a_stack_without_the_messenger_is_one_clear_sentence() {
    let w = World::new();
    for args in COMMANDS {
        for who in [Who::Nobody, Who::Ops, Who::Deployer] {
            // `compare` looks first at who runs it.
            if args[0] == "compare" && !matches!(who, Who::Deployer) {
                continue;
            }
            let o = messenger(&w, args, who);
            refused(&o, 1, &format!("messenger {}: this stack has no messenger (", args[0]));
            assert_eq!(stderr(&o).matches("this stack has no messenger").count(), 1);
        }
    }
    assert!(w.aws_calls().is_empty() && !folder(&w).exists());
}

/// Before the table is written, and before any Touch ID: a name that none can have, one name twice, an identity without a
/// key that could sign.
#[test]
fn a_change_that_cannot_be_made_is_refused_before_a_touch() {
    let w = World::new();
    with_a_table(&w);
    for args in [&["revoke", "VM"][..], &["release", "on"], &["unpause", "lead", "../x"], &["unpause", "lead", "lead"]] {
        refused(&messenger(&w, args, Who::Ops), 2, &format!("messenger {}: ", args[0]));
    }
    refused(&messenger(&w, &["off"], Who::Ambient), 9, "messenger off: the ambient aws CLI identity (ai-env as ambient) has no key that ai-env could sign with");
    assert!(w.audit("messenger_control").is_empty());
}

#[test]
fn tokens_say_what_is_missing() {
    let w = World::new();
    with_a_table(&w);
    refused(&messenger(&w, &["tokens"], Who::Nobody), 1, "agents.toml not found: write it first");
    fs::create_dir_all(folder(&w)).unwrap();
    fs::write(folder(&w).join("agents.toml"), "[agent.lead]\nto = [\"lead\"]\n").unwrap();
    refused(&messenger(&w, &["tokens"], Who::Nobody), 1, "agents.toml: [agent.lead]: `to` names the agent itself");
    fs::write(folder(&w).join("agents.toml"), AGENTS).unwrap();
    refused(&messenger(&w, &["tokens"], Who::Nobody), 5, "ai-env relay tls init");
    let o = w.run(&["tls", "init"], Who::Deployer);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    refused(&messenger(&w, &["tokens"], Who::Nobody), 4, "messenger tokens: this Mac has no signing key: ai-env relay token-key init");
}

#[test]
fn a_no_or_a_cancelled_touch_signs_nothing() {
    let (w, enclave) = ready();
    // What the question is about stands where the question does, and not on stdout, which may go to a file.
    let mut child = w.cmd_of(&["messenger", "tokens"], Who::Nobody).env("AI_ENV_PASTE_STDIN", "1").stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(b"no\n").unwrap();
    let o = child.wait_with_output().unwrap();
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    let asked = stderr(&o);
    let at = |text: &str| asked.find(text).unwrap_or_else(|| panic!("{text}: {asked}"));
    assert!(at("new:     `lead` may write to `vm-1` (60 messages an hour to each)") < at("The relay cannot be reached now") && at("The relay cannot be reached now") < at("Sign 2 messenger tokens? Type yes: "));
    assert_eq!(stdout(&o), "Nothing was signed and nothing was changed.\n");
    assert!(enclave.asked("sign").is_empty());
    enclave.touch(Touch::Cancelled);
    let o = messenger(&w, &["tokens", "--yes"], Who::Nobody);
    assert_eq!(code(&o), 3, "{}", stderr(&o));
    assert!(!folder(&w).join("state.json").exists() && fs::read_dir(folder(&w).join("tokens")).unwrap().next().is_none());
}

/// One touch for all; the tokens stay here, private, and the next run wants no second one. No token is in an output, a log
/// or a file but its own, and no command here calls AWS.
#[test]
fn a_relay_that_does_not_answer_costs_one_touch_only() {
    let (w, enclave) = ready();
    let before = w.aws_calls().len();
    let mut said = String::new();
    for _ in 0..2 {
        let o = messenger(&w, &["tokens", "--yes"], Who::Nobody);
        assert_eq!(code(&o), 1, "{}", stderr(&o));
        assert!(stderr(&o).contains("the relay has not seen the token of `lead`, `vm-1` (no way to the relay: "), "{}", stderr(&o));
        said += &(stdout(&o) + &stderr(&o));
    }
    assert!(said.contains("kept:    `lead`, `vm-1`"), "{said}");
    let asked = enclave.asked("sign");
    assert_eq!(asked.len(), 1);
    assert_eq!((asked[0]["reason"].as_str().unwrap(), asked[0]["inputs"].as_array().unwrap().len()), ("sign 2 messenger tokens for 7 days: lead, vm-1", 2));
    assert_eq!(w.aws_calls().len(), before);
    let mode = |p: PathBuf| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!((mode(folder(&w)), mode(folder(&w).join("tokens"))), (0o700, 0o700));
    for name in ["lead", "vm-1"] {
        let path = folder(&w).join("tokens").join(format!("{name}.jwt"));
        let token = fs::read_to_string(&path).unwrap().trim().to_string();
        assert_eq!(w.holding(&token), std::slice::from_ref(&path), "nowhere else");
        assert!(mode(path) == 0o600 && !said.contains(token.rsplit('.').next().unwrap()));
    }
    let relay: serde_json::Value = serde_json::from_str(&fs::read_to_string(folder(&w).join("relay.json")).unwrap()).unwrap();
    assert_eq!((relay["address"].as_str(), relay["port"].as_u64(), relay["relay_id"].as_str()), (Some("127.0.0.1"), Some(28443), Some("ai-env-relay")));
    assert!(relay["authority"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
    let rows = w.audit("messenger_token");
    assert_eq!(rows.iter().map(|r| (r["detail"]["agent"].as_str().unwrap(), r["detail"]["outcome"].as_str().unwrap())).collect::<Vec<_>>(), [("lead", "signed"), ("vm-1", "signed")]);
}

/// What this Mac knows stands, though ops has no key here; as JSON there is no half object.
#[test]
fn status_shows_this_macs_rows_without_aws() {
    let (w, _enclave) = ready();
    let o = messenger(&w, &["tokens", "--yes"], Who::Nobody);
    assert_eq!(code(&o), 1, "no relay answers: {}", stderr(&o));
    fs::write(folder(&w).join("agents.toml"), format!("{AGENTS}\n[agent.vm-2]\nto = [\"lead\"]\n")).unwrap();
    for (who, exit, why) in [(Who::Nobody, 5, "messenger status: no AWS operator identity: "), (Who::Ambient, 9, "messenger status: the ambient aws CLI identity (ai-env as ambient) has no key that ai-env could sign with")] {
        let o = messenger(&w, &["status"], who);
        assert_eq!(code(&o), exit, "{}", stderr(&o));
        assert!(stderr(&o).contains(why), "{}", stderr(&o));
        let rows: Vec<String> = stdout(&o).lines().map(str::to_string).collect();
        assert_eq!(rows.len(), 4, "{rows:?}");
        assert_eq!(rows[0], "[ok ] agents.toml: 3 name(s)");
        assert!(rows[1].starts_with("[ok ] `lead`: its token runs until ") && rows[2].starts_with("[ok ] `vm-1`: its token runs until "), "{rows:?}");
        assert!(rows[3].starts_with("[NO ] `vm-2`: no token on this Mac (") && rows[3].ends_with(": ai-env messenger tokens --only vm-2"), "{rows:?}");
    }
    refused(&messenger(&w, &["status", "--json"], Who::Nobody), 5, "messenger status: no AWS operator identity: ");
}

#[test]
fn log_and_compare_refuse_before_a_touch_what_cannot_work() {
    let w = World::new();
    with_a_table(&w);
    refused(&messenger(&w, &["log", "--name", "VM"], Who::Ops), 2, "messenger log: ");
    for args in [&["log", "--since", "31d"][..], &["log", "--since", "0h"], &["compare", "--since", "5"], &["compare", "--since", "\u{e9}"]] {
        refused(&messenger(&w, args, Who::Ops), 2, "a time such as 30m, 24h or 7d, at most 30d");
    }
    refused(&messenger(&w, &["log"], Who::Ambient), 9, "messenger log: the ambient aws CLI identity (ai-env as ambient) has no key that ai-env could sign with");
    // What happened just now is not compared, so nothing else would be.
    refused(&messenger(&w, &["compare", "--since", "2m"], Who::Deployer), 2, "messenger compare: the last 2 minutes are not compared");
    // The bucket opens to the deployer alone: whoever else asks hears the command, and pastes and touches nothing.
    for who in [Who::Nobody, Who::Ops, Who::Root, Who::Ambient] {
        refused(&messenger(&w, &["compare", "--since", "2d", "--files"], who), 9, "run ai-env as deployer -- ai-env messenger compare --since 2880m --files (");
    }
    assert!(w.aws_calls().iter().all(|call| !call.contains("s3")) && w.audit("messenger_control").is_empty());
}
