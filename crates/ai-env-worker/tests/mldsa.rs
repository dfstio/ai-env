//! ML-DSA-65's `verify` on C2SP's Wycheproof cases, from the file that `make wycheproof` fetches and names.

use ai_env_worker::mldsa::MlDsa65Public;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Cases {
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    public_key: String,
    tests: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Case {
    tc_id: u32,
    msg: String,
    #[serde(default)]
    ctx: String,
    sig: String,
    result: String,
}

fn bytes(hex: &str) -> Vec<u8> {
    assert!(hex.is_ascii() && hex.len().is_multiple_of(2), "hex");
    (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex")).collect()
}

/// `verify` agrees with every case but two: it takes no context, so a valid signature under one is refused.
#[test]
fn wycheproof_cases() {
    let Some(path) = std::env::var_os("AI_ENV_WYCHEPROOF") else {
        println!("skipped: AI_ENV_WYCHEPROOF names no file (make wycheproof fetches it)");
        return;
    };
    let cases: Cases = serde_json::from_slice(&std::fs::read(path).expect("the cases")).expect("their JSON");
    let (mut accepted, mut refused, mut under_a_context) = (0, 0, Vec::new());
    for group in &cases.test_groups {
        let key = MlDsa65Public::from_raw(&bytes(&group.public_key));
        for case in &group.tests {
            let ok = key.as_ref().is_ok_and(|key| key.verify(&bytes(&case.msg), &bytes(&case.sig)));
            if ok {
                accepted += 1;
            } else {
                refused += 1;
            }
            if ok != (case.result == "valid") {
                assert!(!ok && !case.ctx.is_empty(), "case {}: the file says {}", case.tc_id, case.result);
                under_a_context.push((case.tc_id, bytes(&case.ctx).len()));
            }
        }
    }
    println!("{accepted} signatures accepted, {refused} refused");
    assert_eq!((accepted, refused), (77, 133));
    assert_eq!(under_a_context, [(3, 7), (4, 255)], "case and context length");
}
