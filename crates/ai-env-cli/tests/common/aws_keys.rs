//! S8 operators: the operators' AWS keys and the stack's Pulumi passphrase
//! (A39), made when a test runs, what the fakes read of them ([`fake_env`]),
//! and the environment `ai-env as` leaves
//! (plans/s8-operators-contracts.md §11.1). A fake key id is `AKIAFAKE` and
//! twelve digits, as tests/fakes/aws.sh, aws-state.sh and ai-env.sh print
//! it; its last four characters are its tail, which `FAKE_AWS_KEY_USERS` maps
//! to a user (by default the three tails below). A secret and the passphrase
//! are random, each one value for the whole test process. Declared with
//! `#[path]` by tests/infra.rs, tests/panel.rs and tests/vm.rs, beside
//! `temp_values`.
#![allow(dead_code)]

use super::temp_values::{aws_secret, temp_secret};
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};

/// `ai-env-deployer`'s tail in the fakes.
pub const DEPLOYER_TAIL: &str = "9001";
/// `ai-env-ops`'s tail in the fakes.
pub const OPS_TAIL: &str = "9002";
/// `ai-env-runtime`'s tail in the fakes.
pub const RUNTIME_TAIL: &str = "9003";

/// `AKIAFAKE`, eight zeros and `tail` (four of 0-9 A-Z): the shape tests/fakes/aws.sh prints.
pub fn key_id(tail: &str) -> String {
    assert!(tail.len() == 4 && tail.bytes().all(|b| b.is_ascii_digit() || b.is_ascii_uppercase()), "a tail is four of 0-9 A-Z: {tail:?}");
    format!("AKIAFAKE00000000{tail}")
}

/// The secret access key called `name` (40 random characters): the same one at every call in this test process, another
/// one for another name.
pub fn secret(name: &str) -> String {
    static SECRETS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());
    SECRETS.lock().unwrap().entry(name.to_string()).or_insert_with(aws_secret).clone()
}

/// The secret of the key `ai-env as` (and `run -f` of a sealed key) leaves: [`identity_env`]'s, and what
/// tests/fakes/ai-env.sh exports.
pub fn sealed_secret() -> String {
    secret("sealed")
}

/// The secret of a key the fake aws creates (`iam create-access-key`).
pub fn created_secret() -> String {
    secret("created")
}

/// The JSON `aws iam create-access-key --output json` prints.
pub fn create_access_key_json(user: &str, id: &str, secret: &str) -> String {
    format!(
        "{{\n    \"AccessKey\": {{\n        \"UserName\": \"{user}\",\n        \"AccessKeyId\": \"{id}\",\n        \"Status\": \"Active\",\n        \"SecretAccessKey\": \"{secret}\",\n        \"CreateDate\": \"2026-10-14T10:00:00+00:00\"\n    }}\n}}\n"
    )
}

/// What `ai-env as <role>` leaves: AI_ENV_BRIDGE_AS=<role>:<tail>, AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY.
pub fn identity_env(role: &str, tail: &str) -> Vec<(String, String)> {
    assert!(matches!(role, "deployer" | "ops"), "only ai-env as deployer|ops leaves a key: {role:?}");
    vec![
        ("AI_ENV_BRIDGE_AS".to_string(), format!("{role}:{tail}")),
        ("AWS_ACCESS_KEY_ID".to_string(), key_id(tail)),
        ("AWS_SECRET_ACCESS_KEY".to_string(), sealed_secret()),
    ]
}

/// The fake stack's Pulumi passphrase (A39): what tests/fakes/ai-env.sh's `run -f` of a `FAKE-SEALED-PASSPHRASE` file
/// puts in PULUMI_CONFIG_PASSPHRASE, and the one value tests/fakes/pulumi.sh accepts. Letters, digits and dashes alone:
/// a test passes it on make's command line too.
pub fn passphrase() -> String {
    static PASSPHRASE: OnceLock<String> = OnceLock::new();
    PASSPHRASE.get_or_init(|| temp_secret("passphrase")).clone()
}

/// What the fakes (aws.sh, aws-state.sh, ai-env.sh, pulumi.sh) read of the values above.
pub fn fake_env() -> [(&'static str, String); 3] {
    [("FAKE_AWS_SECRET", created_secret()), ("FAKE_SEALED_SECRET", sealed_secret()), ("FAKE_PULUMI_PASSPHRASE", passphrase())]
}

/// What `ai-env as root|ambient` leaves: the marker only.
pub fn marker_env(word: &str) -> Vec<(String, String)> {
    assert!(matches!(word, "root" | "ambient"), "only ai-env as root|ambient leaves the marker alone: {word:?}");
    vec![("AI_ENV_BRIDGE_AS".to_string(), word.to_string())]
}
