//! tools/agent-signer, the Swift program that signs agent tokens with a key in the Mac's Secure Enclave: its source and the
//! Makefile's targets as text, which any machine can check, and the program itself with one Touch ID, which only the owner
//! runs (`make agent-signer-smoke`). Every other test signs with tests/fakes/agent-signer.sh.
#![cfg(feature = "bridge")]

use std::io::Write as _;
use std::process::{Command, Stdio};

use ai_env_worker::agent_jwt::CLAIMS_MAX;
use ai_env_worker::mldsa::MlDsa65Public;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

fn text(path: &str) -> String {
    std::fs::read_to_string(format!("{REPO}/{path}")).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// The helper's code, its comments left out.
fn code() -> String {
    text("tools/agent-signer/main.swift").lines().filter(|l| !l.trim_start().starts_with("//")).collect::<Vec<_>>().join("\n")
}

/// The key signs for a finger alone: never for the login password, never for a touch of some seconds ago, and never at all
/// without one, which the helper tries before every use. It has no way to a file, a network, the environment or a log.
#[test]
fn the_helper_signs_for_a_finger_and_reaches_nothing_else() {
    let code = code();
    for (held, times) in [
        ("nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .biometryAny], &error)", 1),
        ("SecAccessControlCreateWithFlags(", 1),
        ("quiet.interactionNotAllowed = true", 1),
        (r#"context.localizedFallbackTitle = """#, 1),
        ("throw Failure(word: .keyInvalid, detail: \"it signs without a touch\")", 1),
        (".evaluateAccessControl(", 1),
        // One key made, by keygen; two loaded, by the check and by sign.
        ("MLDSA65.PrivateKey(accessControl:", 1),
        ("MLDSA65.PrivateKey(dataRepresentation:", 2),
        ("SecureEnclave.MLDSA65.PrivateKey(", 3),
        ("MLDSA65.PrivateKey(", 3),
    ] {
        assert_eq!(code.matches(held).count(), times, "{held}");
    }
    for banned in [
        ".userPresence", ".devicePasscode", ".biometryCurrentSet", "touchIDAuthenticationAllowableReuseDuration", "evaluatePolicy", "setCredential", "SecItem", "FileManager", "fopen", "URL", "Network",
        "Process", "posix_spawn", "getenv", "environ", "print(", "NSLog", "os_log", "Logger", "UserDefaults", "Pasteboard", "STDERR", "standardError",
    ] {
        assert!(!code.contains(banned), "the helper's code has {banned}");
    }
    let imports: Vec<&str> = code.lines().filter_map(|l| l.strip_prefix("import ")).collect();
    assert_eq!(imports, ["CoreGraphics", "CryptoKit", "CryptoTokenKit", "Darwin", "Foundation", "LocalAuthentication", "Security"]);
}

/// The helper's lengths are the ones the tokens have: a signing input of the largest claims is still one it takes.
#[test]
fn the_helper_takes_what_a_token_needs() {
    let code = code();
    let held = |name: &str| -> usize {
        let line = code.lines().find_map(|l| l.strip_prefix(&format!("let {name} = "))).unwrap_or_else(|| panic!("no {name}"));
        line.replace('_', "").parse().unwrap()
    };
    assert_eq!((held("publicKeyLength"), held("signatureLength"), held("batchMax")), (1952, 3309, 32));
    let header = r#"{"alg":"ML-DSA-65","typ":"ai-env-agent+jwt","kid":""}"#.len() + 43;
    let longest = (header * 4).div_ceil(3) + 1 + (CLAIMS_MAX * 4).div_ceil(3);
    assert!(longest <= held("signingInputMax") && held("signingInputMax") < longest + 100, "{longest}: {}", held("signingInputMax"));
    assert!(held("batchMax") * (held("signingInputMax") + 3) < held("inputMax"), "a full batch fits stdin's limit");
}

/// Neither `build` nor `install` compiles Swift, the check runs nothing, and what `install` copies is what `agent-signer` made.
#[test]
fn the_makefile_builds_the_helper_only_when_asked() {
    let make = text("Makefile");
    let rule = |name: &str| -> String {
        let at = make.find(&format!("\n{name}:")).unwrap_or_else(|| panic!("no {name}:")) + 1;
        make[at..].split("\n\n").next().unwrap().to_string()
    };
    let phony: Vec<&str> = make.lines().skip_while(|l| !l.starts_with(".PHONY:")).take_while(|l| !l.is_empty()).flat_map(str::split_whitespace).collect();
    for name in ["agent-signer", "agent-signer-check", "agent-signer-smoke"] {
        assert!(phony.contains(&name) && rule(name).lines().next().unwrap().contains(" ## "), "{name}");
    }
    assert!(make.contains("\nAGENT_SIGNER := target/agent-signer/ai-env-agent-signer\n"));
    assert!(make.contains("\nSWIFTC        = $(NO_KEY) xcrun --sdk macosx swiftc -swift-version 6 -target arm64-apple-macos26.0\n"));
    let build = rule("agent-signer");
    let steps = ["rm -f $(AGENT_SIGNER)", "$(SWIFTC) -O -o $(AGENT_SIGNER) tools/agent-signer/main.swift", "codesign --force --sign - $(AGENT_SIGNER)"].map(|s| build.find(s).unwrap_or_else(|| panic!("no {s} in {build}")));
    assert!(steps.is_sorted(), "{build}");
    let check = rule("agent-signer-check");
    assert!(check.contains("$(SWIFTC) -typecheck tools/agent-signer/main.swift") && !check.contains("$(AGENT_SIGNER)"), "{check}");
    let smoke = rule("agent-signer-smoke");
    assert!(smoke.starts_with("agent-signer-smoke: agent-signer ##") && smoke.contains("--test agent_signer -- --ignored"), "{smoke}");
    let install = rule("install");
    let copy = ["test ! -f $(AGENT_SIGNER) || ", "/bin/$(notdir $(AGENT_SIGNER))\"", "cp $(AGENT_SIGNER) \"$$h.new\"", "chmod 755 \"$$h.new\"", "mv -f \"$$h.new\" \"$$h\""].map(|s| install.find(s).unwrap_or_else(|| panic!("no {s} in {install}")));
    assert!(copy.is_sorted() && !install.contains("SWIFTC"), "{install}");
    assert!(!rule("build").contains("agent-signer"));
}

/// The real helper, one Touch ID: it makes a key, names it again from its blob, refuses a request that is none, and signs
/// two inputs with one touch; both signatures verify with aws-lc-rs. The key is in no Keychain and goes with this test.
#[test]
#[ignore = "one Touch ID on a Mac with a Secure Enclave: make agent-signer-smoke"]
fn the_real_helper_signs_with_one_touch() {
    let helper = std::env::var("AI_ENV_AGENT_SIGNER").expect("AI_ENV_AGENT_SIGNER names the helper: make agent-signer-smoke");
    let ask = |request: &Value| -> (Option<i32>, Value) {
        let mut child = Command::new(&helper).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("the helper starts");
        child.stdin.take().unwrap().write_all(request.to_string().as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        (out.status.code(), serde_json::from_slice(&out.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout))))
    };
    let (rc, made) = ask(&json!({"v": 1, "op": "keygen"}));
    assert_eq!((rc, &made["ok"]), (Some(0), &json!(true)), "{}", made["message"]);
    let key = MlDsa65Public::from_raw(&B64.decode(made["public_key"].as_str().unwrap()).unwrap()).expect("an ML-DSA-65 key");
    let (rc, named) = ask(&json!({"v": 1, "op": "pubkey", "blob": made["blob"]}));
    assert_eq!((rc, &named["public_key"]), (Some(0), &made["public_key"]), "{}", named["message"]);
    let reason = "sign two test inputs";
    let (rc, refused) = ask(&json!({"v": 1, "op": "sign", "blob": made["blob"], "reason": reason, "inputs": ["not a signing input"]}));
    assert_eq!((rc, &refused["error"]), (Some(2), &json!("bad_input")), "{refused}");
    let inputs = ["one.input", "another.input"];
    eprintln!("one Touch ID now: {reason}");
    let (rc, signed) = ask(&json!({"v": 1, "op": "sign", "blob": made["blob"], "reason": reason, "inputs": inputs}));
    assert_eq!((rc, &signed["ok"]), (Some(0), &json!(true)), "{}", signed["message"]);
    let signatures: Vec<Vec<u8>> = signed["signatures"].as_array().unwrap().iter().map(|s| B64.decode(s.as_str().unwrap()).unwrap()).collect();
    assert_eq!(signatures.len(), 2);
    assert!(key.verify(inputs[0].as_bytes(), &signatures[0]) && key.verify(inputs[1].as_bytes(), &signatures[1]), "both verify");
    assert!(!key.verify(inputs[0].as_bytes(), &signatures[1]), "each its own");
}
