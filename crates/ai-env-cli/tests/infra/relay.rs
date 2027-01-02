//! S13 slice I: the relay instance, its reload unit and the egress changes (plans/s13-contracts.md §I-infra.6.1 and
//! 6.2), offline. infra/scripts/print-policies.ts and infra/relay-spec.ts (with policies.ts and egress-spec.ts, which
//! they import) are compiled once per test run ([`compiled`]) with infra/'s own tsc and check-policies.sh's flags, and
//! run with node; the plan check runs as `make deploy` runs it, through infra/scripts/check-plan.sh (its own compile,
//! into a `PLAN_CHECK_OUT` of the test's). The reload unit, infra/relay/reload.py, runs under the Mac's
//! `/usr/bin/python3 -I` (Q-I4) in a planted §I-infra.3.3 tree (`AI_ENV_RELAY_ROOT`, [`World`]): its aws is
//! tests/fakes/aws.sh (a Parameter Store and a bucket in files), its systemctl, nft and swapon the logging fakes
//! [`SYSTEMCTL`], [`NFT`] and [`SWAPON`]. The rendered user data runs under `/bin/bash` with every system path rewritten
//! into a temporary directory and fakes for what touches the system ([`Bootstrap`]); boot.sh never runs here. The list
//! documents are I-R77's placeholders; every TLS pair is random bytes in PEM blocks, made when a test asks for it
//! (I-R78). Nothing reaches AWS or the network, and every child runs under common's deadline.
use super::common::*;
use ai_env_cli::bridge::egress::VMS_HAVE_IPV6;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
/// The account every printed and planned document is built for (the documentation one).
pub(super) const ACCOUNT: &str = "123456789012";

pub(super) fn infra() -> PathBuf {
    Path::new(REPO).join("infra")
}

/// `cmd` to the end, its output captured, under common's deadline ([`RUN_LIMIT`]); its stdin is the caller's to set.
pub(super) fn bounded(cmd: &mut Command, what: &str) -> Output {
    let child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap_or_else(|e| panic!("{what}: {e}"));
    finish(child, RUN_LIMIT, what)
}

pub(super) fn all(o: &Output) -> String {
    format!("{}{}", stdout(o), stderr(o))
}

pub(super) fn text(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_default()
}

pub(super) fn executable(p: &Path, body: &str) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

// ---- the TypeScript spec and documents (§I-infra.6.1) ----

/// The tsc output of scripts/print-policies.ts, relay-spec.ts and settings.ts, compiled once per test run with check-policies.sh's
/// flags into a directory of this process under cargo's test tmpdir.
pub(super) fn compiled() -> &'static Path {
    static OUT: OnceLock<PathBuf> = OnceLock::new();
    OUT.get_or_init(|| {
        let infra = infra();
        let tsc = infra.join("node_modules/.bin/tsc");
        assert!(tsc.exists(), "{} is missing: make infra-install", tsc.display());
        let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("relay-tsc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let mut cmd = Command::new(&tsc);
        cmd.args(["--strict", "--target", "es2022", "--module", "commonjs", "--moduleResolution", "node", "--types", "node", "--rootDir", ".", "--outDir"])
            .arg(&out)
            .args(["scripts/print-policies.ts", "relay-spec.ts", "settings.ts"])
            .current_dir(&infra)
            .stdin(Stdio::null());
        let o = bounded(&mut cmd, "tsc");
        assert!(o.status.success(), "tsc: {}", all(&o));
        out
    })
}

/// `node -e`: a prelude loads the compiled modules as `spec` (egress-spec), `pol` (policies) and `rs` (relay-spec), and
/// infra/egress-config.json as `cfg`; `body` prints one JSON value on stdout, which is returned.
pub(super) fn node(body: &str, envs: &[(&str, &str)]) -> Value {
    let prelude = format!(
        "const path = require('path'); const fs = require('fs'); const out = {:?}; const infra = {:?};\n\
         const spec = require(path.join(out, 'egress-spec.js')), pol = require(path.join(out, 'policies.js')), rs = require(path.join(out, 'relay-spec.js'));\n\
         const cfg = spec.loadEgressConfig(path.join(infra, 'egress-config.json'));\n",
        compiled().display().to_string(),
        infra().display().to_string()
    );
    let mut cmd = Command::new("node");
    cmd.arg("-e").arg(format!("{prelude}{body}")).envs(envs.iter().copied()).stdin(Stdio::null());
    let o = bounded(&mut cmd, "node");
    assert!(o.status.success(), "node: {}", all(&o));
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("node printed no JSON ({e}): {}", all(&o)))
}

/// print-policies.js for [`ACCOUNT`] and infra/'s parameter files (every stack id the printer's placeholder), `args` added.
pub(super) fn pp(args: &[&str]) -> String {
    let infra = infra();
    let mut cmd = Command::new("node");
    cmd.arg(compiled().join("scripts/print-policies.js"))
        .args(["--account-id", ACCOUNT, "--image-config"])
        .arg(infra.join("image-config.json"))
        .arg("--egress-config")
        .arg(infra.join("egress-config.json"))
        .args(args)
        .stdin(Stdio::null());
    let o = bounded(&mut cmd, "print-policies");
    assert!(o.status.success(), "print-policies {args:?}: {}", all(&o));
    stdout(&o)
}

/// The printed document `name`, parsed.
pub(super) fn document(name: &str) -> Value {
    serde_json::from_str(pp(&["--name", name]).trim()).unwrap()
}

/// `d`'s statement `sid`.
pub(super) fn statement<'a>(d: &'a Value, sid: &str) -> &'a Value {
    d["Statement"].as_array().unwrap().iter().find(|s| s["Sid"] == sid).unwrap_or_else(|| panic!("no statement {sid}: {d}"))
}

/// A policy element (`Action`, `Resource`) as a list: an array, or one string.
pub(super) fn list(v: &Value) -> Vec<String> {
    match v {
        Value::Array(a) => a.iter().map(|x| x.as_str().unwrap().to_string()).collect(),
        Value::String(s) => vec![s.clone()],
        _ => vec![],
    }
}

/// I-T1: the spec of both relays side by side passes; each wider path is refused with its rule's text: the VM group's relay rule widened
/// or moved to 443, the relay's private port open to the internet, port 22, the relay group or the NACL short of a rule,
/// the NACL's relay entry widened, and every relay value of the config that I-R2 or I-R8 refuses.
#[test]
fn the_egress_spec_takes_the_relay_and_refuses_wider_paths() {
    let configs: [(&str, Value, &str); 12] = [
        ("relayIp", json!("10.42.1.20"), "relayIp 10.42.1.20 is not inside proxySubnetCidr 10.42.0.0/24"),
        ("relayIp", json!("10.42.0.2"), "relayIp 10.42.0.2 is reserved by AWS (the first four addresses of the subnet)"),
        ("relayIp", json!("10.42.0.255"), "relayIp 10.42.0.255 is the subnet's broadcast address (reserved by AWS)"),
        ("relayIp", json!("10.42.0.10"), "relayIp and proxyIp must differ (10.42.0.10)"),
        ("relayPort", json!(443), "relayPort 443 must be an unprivileged port (1024–65535) other than proxyPort 3128"),
        ("relayPort", json!(3128), "relayPort 3128 must be an unprivileged port (1024–65535) other than proxyPort 3128"),
        ("relayPort", json!(22), "relayPort 22 must be an unprivileged port (1024–65535) other than proxyPort 3128"),
        (
            "relayParameterPrefix",
            json!("/ai-env/proxy/relay"),
            "relayParameterPrefix /ai-env/proxy/relay must be an absolute /a/b path outside /aws and /ssm, without a trailing /, neither inside parameterPrefix /ai-env/proxy nor containing it (the proxy's role reads /ai-env/proxy/*)",
        ),
        (
            "relayParameterPrefix",
            json!("/ai-env"),
            "relayParameterPrefix /ai-env must be an absolute /a/b path outside /aws and /ssm, without a trailing /, neither inside parameterPrefix /ai-env/proxy nor containing it (the proxy's role reads /ai-env/proxy/*)",
        ),
        ("relayLogGroup", json!("/ai-env/egress/squid"), "relayLogGroup /ai-env/egress/squid must be an absolute /a/b path other than logGroup"),
        ("relayLogRetentionDays", json!(10), "relayLogRetentionDays 10 is not a CloudWatch Logs retention"),
        ("relaySecurityGroupName", json!("ai-env-proxy-x"), "no security group name may prefix another (rule names are <sg name>-…)"),
    ];
    let cases = Value::Array(configs.iter().map(|(k, v, _)| json!([k, v])).collect()).to_string();
    let r = node(
        r#"const allow = spec.readAllowText(path.join(infra, 'proxy'));
const refused = (s) => { try { spec.assertEgressSpec(s, allow); return ''; } catch (e) { return e.message; } };
const way = { entrances: 'both', bastion: { peering: 'pcx-0123456789abcdef0', ipv6: '2001:db8:77::10', ipv4: '198.51.100.7', user: 'jump-relay', port: 8022 } };
const edited = (f) => { const s = spec.egressSpec(cfg, false, way); f(s); return refused(s); };
const relay = (s) => s.securityGroups.relay.rules;
console.log(JSON.stringify({
  spec: refused(spec.egressSpec(cfg, false, way)),
  edits: {
    'the VM relay rule to 10.42.0.0/24': edited((s) => { s.securityGroups.vm.rules[1].peer = { cidr: '10.42.0.0/24' }; }),
    'a VM rule TCP 443 to 10.42.0.20/32': edited((s) => { s.securityGroups.vm.rules[1].port = 443; }),
    'the relay private ingress from 0.0.0.0/0': edited((s) => { relay(s)[1].peer = { cidr: '0.0.0.0/0' }; }),
    'a relay rule on port 22': edited((s) => { relay(s).push({ direction: 'ingress', protocol: 'tcp', port: 22, peer: { cidr: '0.0.0.0/0' }, description: 'ssh' }); }),
    'the relay group without its DNS rules': edited((s) => { s.securityGroups.relay.rules = relay(s).filter((r) => r.port !== 53); }),
    'the NACL without the relay ingress entry': edited((s) => { s.nacl.ingress = s.nacl.ingress.filter((r) => r.ruleNo !== 110); }),
    'the NACL relay egress entry to 10.42.0.0/16': edited((s) => { s.nacl.egress.find((r) => r.ruleNo === 110).cidr = '10.42.0.0/16'; }),
  },
  configs: JSON.parse(process.env.RT_CASES).map(([k, v]) => refused(spec.egressSpec({ ...cfg, [k]: v }, false, way))),
}));"#,
        &[("RT_CASES", &cases)],
    );
    assert_eq!(r["spec"], "", "the spec with the relay passes");
    for (edit, want) in [
        ("the VM relay rule to 10.42.0.0/24", "a rule of the VM security group names one address (/32 or /128)"),
        ("a VM rule TCP 443 to 10.42.0.20/32", "the VM security group allows exactly 3 rules"),
        ("the relay private ingress from 0.0.0.0/0", "the old relay security group allows exactly 7 rules"),
        ("a relay rule on port 22", "no port 22"),
        ("the relay group without its DNS rules", "security group ai-env-relay must have exactly 7 distinct rules, got 3"),
        ("the NACL without the relay ingress entry", "the VM subnet's network ACL must allow exactly 3 ingress rules"),
        ("the NACL relay egress entry to 10.42.0.0/16", "the VM subnet's network ACL must allow exactly 3 egress rules"),
    ] {
        let got = r["edits"][edit].as_str().unwrap();
        assert!(got.contains(want), "{edit}: want {want:?} in {got:?}");
    }
    for ((k, v, want), got) in configs.iter().zip(r["configs"].as_array().unwrap()) {
        let got = got.as_str().unwrap();
        assert!(got.contains(want), "{k} {v}: want {want:?} in {got:?}");
    }
}

/// I-T57 (S13 part B, §Q.14): every group's and rule's description is in EC2's character set, which only the API held
/// before: B1's deploy stopped at the VM group's relay rule, "to the relay's private port" refused for its apostrophe.
/// The spec refuses that text again, a non-ASCII dash and 256 characters, each naming its rule; 255 characters and EC2's
/// whole set pass.
#[test]
fn the_egress_spec_holds_ec2s_description_characters() {
    let r = node(
        r#"const allow = spec.readAllowText(path.join(infra, 'proxy'));
const refused = (s) => { try { spec.assertEgressSpec(s, allow); return ''; } catch (e) { return e.message; } };
const way = { entrances: 'both', bastion: { peering: 'pcx-0123456789abcdef0', ipv6: '2001:db8:77::10', ipv4: '198.51.100.7', user: 'jump-relay', port: 8022 } };
const edited = (f) => { const s = spec.egressSpec(cfg, false, way); f(s); return refused(s); };
const s = spec.egressSpec(cfg, false, way);
const texts = spec.SG_KEYS.flatMap((k) => [s.securityGroups[k].description, ...s.securityGroups[k].rules.map((r) => r.description)]);
console.log(JSON.stringify({
  spec: refused(s), count: texts.length, outside: texts.filter((d) => !spec.EC2_DESCRIPTION.test(d)),
  apostrophe: edited((s) => { s.securityGroups.vm.rules[1].description = "to the relay's private port"; }),
  dash: edited((s) => { s.securityGroups.relay.rules[0].description = 'worker tunnels — the internet face'; }),
  long: edited((s) => { s.securityGroups.proxy.rules[0].description = 'x'.repeat(256); }),
  max: edited((s) => { s.securityGroups.proxy.rules[0].description = 'x'.repeat(255); }),
  set: edited((s) => { s.securityGroups.proxy.rules[0].description = 'a-z A-Z 0-9 ._-:/()#,@[]+=&;{}!$*'; }),
}));"#,
        &[],
    );
    assert_eq!(r["spec"], "", "the spec passes");
    assert_eq!(r["count"], 29, "four groups' descriptions and their twenty-five rules'");
    assert_eq!(r["outside"], json!([]), "every description in EC2's set");
    let set = "is not EC2's (at most 255 of a-z A-Z 0-9, space and ._-:/()#,@[]+=&;{}!$*)";
    for (k, want) in [
        ("apostrophe", "rule ai-env-vm-egress-to-10.42.0.20-32-tcp-7443: description \"to the relay's private port\" "),
        ("dash", "rule ai-env-relay-from-0.0.0.0-0-tcp-443: description \"worker tunnels \u{2014} the internet face\" "),
        ("long", "rule ai-env-proxy-from-ai-env-vm-egress-tcp-3128: description \"xxxx"),
    ] {
        let got = r[k].as_str().unwrap();
        assert!(got.contains(want) && got.contains(set), "{k}: want {want:?} and {set:?} in {got:?}");
    }
    assert_eq!(r["max"], "", "255 characters pass");
    assert_eq!(r["set"], "", "EC2's whole set passes");
}

/// I-T2:the VM subnet's NACL is compared as a set per direction (the provider's order is not the program's): I-R5's
/// entries pass in either order; one entry more, a missing one, rule 140 for 110 and a narrower ephemeral range are refused.
#[test]
fn check_nacl_compares_the_entries_as_a_set() {
    let r = node(
        r#"const way = { entrances: 'both', bastion: { peering: 'pcx-0123456789abcdef0', ipv6: '2001:db8:77::10', ipv4: '198.51.100.7', user: 'jump-relay', port: 8022 } };
const s = spec.egressSpec(cfg, false, way);
const [i, e] = [s.nacl.ingress, s.nacl.egress];
const rev = (xs) => [...xs].reverse();
const c = (ing, eg) => spec.checkNacl(cfg, ing, eg, false, way) ?? '';
const third = { ruleNo: 130, protocol: 'tcp', action: 'allow', cidr: '10.42.0.30/32', fromPort: 1024, toPort: 65535 };
const renumbered = (xs) => xs.map((x) => (x.ruleNo === 110 ? { ...x, ruleNo: 140 } : x));
console.log(JSON.stringify({
  ordered: c(i, e), reversedIn: c(rev(i), e), reversedOut: c(i, rev(e)), reversedBoth: c(rev(i), rev(e)),
  thirdIn: c([...i, third], e), missingIn: c(i.slice(0, 1), e), renumberedIn: c(renumbered(i), e),
  narrowIn: c(i.map((x) => (x.ruleNo === 110 ? { ...x, toPort: 65534 } : x)), e),
  thirdOut: c(i, [...e, { ...third, fromPort: 443, toPort: 443 }]), missingOut: c(i, e.slice(1)), renumberedOut: c(i, renumbered(e)),
}));"#,
        &[],
    );
    let ingress = format!("the VM subnet's network ACL must allow exactly 3 ingress rules, TCP 1024-65535 10.42.0.10/32 (100), TCP 1024-65535 10.42.0.20/32 (110), TCP 1024-65535 {RELAY_FOR_VMS} (120), got ");
    let egress = format!("the VM subnet's network ACL must allow exactly 3 egress rules, TCP 3128 10.42.0.10/32 (100), TCP 7443 10.42.0.20/32 (110), TCP 7443 {RELAY_FOR_VMS} (120), got ");
    for k in ["ordered", "reversedIn", "reversedOut", "reversedBoth"] {
        assert_eq!(r[k], "", "{k}: the same entries in another order pass");
    }
    for (k, want) in [("thirdIn", &ingress), ("missingIn", &ingress), ("renumberedIn", &ingress), ("narrowIn", &ingress), ("thirdOut", &egress), ("missingOut", &egress), ("renumberedOut", &egress)] {
        let got = r[k].as_str().unwrap();
        assert!(got.starts_with(want.as_str()), "{k}: {got}");
    }
}

/// I-T3: the endpoint's, the relay role's and its trust policy's documents for the example account are the pinned ones
/// (I-R40, I-R42, I-R43: the first 8 digits of their hashes), their sizes I-R45's, in Rust
/// (`canonical_policy_sha256`) and in TypeScript alike. The relay role's moved with R-93 and R-147 (it reads `peers` and
/// `access` by name: S13's was `b48ef84b…9cfd`, 1523 characters; R-93's `ef34503c…665f`, 1592) and with the private relay, which has `binary` for
/// `artifact` and no `peers`, as print-policies measures it.
#[test]
fn the_relay_documents_of_policies_ts_are_the_pinned_ones() {
    for (name, pinned, size) in [("s3-endpoint", "1e30d217", 842), ("relay", "48f92017", 1741), ("relay-trust", "131984e3", 146)] {
        let printed = pp(&["--name", name]);
        let doc = printed.trim();
        let sha = ai_env_cli::bridge::infra::canonical_policy_sha256(doc).unwrap();
        assert_eq!(sha[..8], *pinned, "{name}: {doc}");
        assert_eq!(doc.chars().count(), size, "{name}'s size: {doc}");
        let ts = node("console.log(JSON.stringify(pol.canonicalPolicySha256(JSON.parse(process.env.RT_DOC))));", &[("RT_DOC", doc)]);
        assert_eq!(ts, sha, "{name}: TypeScript's own hash");
    }
}

/// The ops policy's size, as `every_document_fits_its_quota_offline` counts it, without and with the messenger: 6 144 is
/// its quota. While the old relay is there it has `peers` too and is larger: plans-test.ts holds those.
const OPS_SIZE: [usize; 2] = [5402, 6017];

/// I-T4: every document the printer lists is within its IAM quota, counted as check-policies.sh counts it (managed and
/// inline 6 144, trust policies and `runtime` 2 048, the endpoints' and the buckets' 20 480), without the messenger and
/// with it: a statement too many fails here, offline, before part B. `ops` at its measured size: what room is left is a
/// decision.
#[test]
fn every_document_fits_its_quota_offline() {
    for (messenger, ops_size) in ["off", "on"].into_iter().zip(OPS_SIZE) {
        let listed = pp(&["--messenger", messenger]);
        for line in listed.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            let (name, kind) = (fields[0], fields[1]);
            let max = if ["s3-endpoint", "transcripts-bucket", "messenger-endpoint", "messenger-bucket"].contains(&name) {
                20_480
            } else if name == "runtime" || kind == "RESOURCE_POLICY" {
                2_048
            } else {
                6_144
            };
            let size = pp(&["--messenger", messenger, "--name", name]).trim().chars().count();
            assert!(size <= max, "{name}: {size} characters, over its {max}");
            if name == "ops" {
                assert_eq!(size, ops_size, "ops: {size} characters of its {max}");
            }
        }
        assert!(listed.contains("\nrelay-trust\tRESOURCE_POLICY\t") && listed.contains("\nrelay\tIDENTITY_POLICY\t"), "{listed}");
        assert_eq!(listed.contains("\nmessenger\tIDENTITY_POLICY\t"), messenger == "on", "{listed}");
    }
}

/// I-T5: ai-env-ops starts and stops the relay instance and reads its seven non-secret parameters (for `ai-env relay
/// status`), writes `access` and `agent-revoked` alone of them with `ssm:PutParameter` alone (`WriteParameters`, whose
/// other two are the proxy's `suspended` and, since microvm61b, the workers' configs), and
/// nothing more of it: never the TLS pair, never a relay parameter by a wildcard, never a command or a session on the
/// relay instance; it reads the relay's log group and lists the account's addresses.
#[test]
fn ops_starts_the_relay_and_reads_its_parameters_but_the_tls_pair() {
    let ops = document("ops");
    let parameter = |p: &str| format!("arn:aws:ssm:eu-central-1:{ACCOUNT}:parameter/ai-env/relay/{p}");
    let relay = statement(&ops, "Instances");
    assert_eq!((relay["Effect"].as_str(), list(&relay["Action"])), (Some("Allow"), vec!["ec2:StartInstances".to_string(), "ec2:StopInstances".to_string()]));
    assert_eq!(list(&relay["Resource"]), ["i-0123456789abcdef0", "i-0123456789abcdef1"].map(|id| format!("arn:aws:ec2:eu-central-1:{ACCOUNT}:instance/{id}")), "the proxy's and the relay's");
    let read = statement(&ops, "ReadRelayParameters");
    assert_eq!(list(&read["Action"]), ["ssm:GetParameters"]);
    assert_eq!(list(&read["Resource"]), ["binary", "workers", "grants", "token-signers", "agent-key", "agent-revoked", "access"].map(parameter));
    let write = statement(&ops, "WriteParameters");
    assert_eq!((write["Effect"].as_str(), list(&write["Action"])), (Some("Allow"), vec!["ssm:PutParameter".to_string()]));
    let elsewhere = ["workers/*/env", "proxy/suspended"].map(|p| format!("arn:aws:ssm:eu-central-1:{ACCOUNT}:parameter/ai-env/{p}"));
    assert_eq!(list(&write["Resource"]), [["access", "agent-revoked"].map(parameter), elsewhere].concat());
    assert_eq!(write.as_object().unwrap().len(), 4, "no condition: {write}");
    let writes_parameters = |s: &&Value| list(&s["Action"]).iter().any(|a| a.starts_with("ssm:") && !a.contains("Get") && !a.contains("Describe") && !a.contains("SendCommand"));
    let writers: Vec<&str> = ops["Statement"].as_array().unwrap().iter().filter(writes_parameters).map(|s| s["Sid"].as_str().unwrap()).collect();
    assert_eq!(writers, ["WriteParameters"], "no other statement writes a parameter");
    for s in ops["Statement"].as_array().unwrap() {
        let sid = s["Sid"].as_str().unwrap_or("(no Sid)");
        let actions = list(&s["Action"]);
        let reaches_instances = actions.iter().any(|a| a == "ssm:SendCommand" || a == "ssm:StartSession");
        for r in list(&s["Resource"]) {
            assert!(!r.contains("/ai-env/relay/tls"), "{sid} names the TLS pair: {r}");
            assert!(!(r.contains(":parameter/ai-env/relay") && r.contains('*')), "{sid} names the relay's parameters by a wildcard: {r}");
            if reaches_instances {
                assert!(!r.contains("i-0123456789abcdef1") && !r.contains("instance/*") && r != "*", "{sid} reaches the relay instance with {actions:?}: {r}");
            }
        }
    }
    let logs = list(&statement(&ops, "ReadLogs")["Resource"]);
    let group = format!("arn:aws:logs:eu-central-1:{ACCOUNT}:log-group:/ai-env/relay");
    assert!(logs.contains(&group) && logs.contains(&format!("{group}:*")), "{logs:?}");
    assert!(list(&statement(&ops, "OpsUnscoped")["Action"]).iter().any(|a| a == "ec2:DescribeAddresses"));
}

/// I-T6: ai-env-deploy-egress lets the deployer build the relay (its address, its parameters, its log group, its
/// instance profile, the SSM agent's policy on its role, its role passed to EC2 only) and change the VM subnet's NACL
/// entries; Q-I12: the relay role's attach right is a statement of its own, the SSM agent's policy alone. `deploy` is
/// byte for byte S12's.
#[test]
fn the_deployer_can_build_the_relay_and_change_the_vm_nacl() {
    let d = document("deploy-egress");
    let iam = |rest: &str| format!("arn:aws:iam::{ACCOUNT}:{rest}");
    let network = list(&statement(&d, "Ec2EgressNetwork")["Action"]);
    for a in ["ec2:AllocateAddress", "ec2:ReleaseAddress", "ec2:AssociateAddress", "ec2:DisassociateAddress", "ec2:CreateNetworkAclEntry", "ec2:DeleteNetworkAclEntry", "ec2:ReplaceNetworkAclEntry"] {
        assert!(network.iter().any(|x| x == a), "Ec2EgressNetwork without {a}");
    }
    let unscoped = list(&statement(&d, "EgressUnscoped")["Action"]);
    for a in ["ec2:DescribeAddresses", "ec2:DescribeAddressesAttribute"] {
        assert!(unscoped.iter().any(|x| x == a), "EgressUnscoped without {a}");
    }
    assert!(list(&statement(&d, "ProxyParameters")["Resource"]).contains(&format!("arn:aws:ssm:eu-central-1:{ACCOUNT}:parameter/ai-env/relay/*")));
    let logs = list(&statement(&d, "EgressLogGroup")["Resource"]);
    let group = format!("arn:aws:logs:eu-central-1:{ACCOUNT}:log-group:/ai-env/relay");
    assert!(logs.contains(&group) && logs.contains(&format!("{group}:*")), "{logs:?}");
    assert!(list(&statement(&d, "ProxyInstanceProfile")["Resource"]).contains(&iam("instance-profile/ai-env-relay")));
    let attach = statement(&d, "AttachRelayManagedPolicy");
    assert_eq!(list(&attach["Resource"]), [iam("role/ai-env-relay")]);
    assert_eq!(list(&attach["Action"]), ["iam:AttachRolePolicy", "iam:DetachRolePolicy"]);
    assert_eq!(attach["Condition"], json!({"ArnEquals": {"iam:PolicyARN": ["arn:aws:iam::aws:policy/AmazonSSMManagedEC2InstanceDefaultPolicy"]}}));
    assert!(!list(&statement(&d, "AttachManagedPolicies")["Resource"]).contains(&iam("role/ai-env-relay")), "the connector operator's policy never on the relay's role");
    let pass = statement(&d, "PassProxyRole");
    assert!(list(&pass["Resource"]).contains(&iam("role/ai-env-relay")));
    assert_eq!(pass["Condition"], json!({"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}));
    let deploy = pp(&["--name", "deploy"]);
    assert_eq!(ai_env_cli::bridge::infra::canonical_policy_sha256(deploy.trim()).unwrap()[..8], *"0a29b2cf", "deploy gains no right");
    assert_eq!(deploy.trim().chars().count(), 5929);
}

/// The stack inventory (egress-spec.ts stackInventory) of infra/'s parameter files in each mode, type → names: `none`,
/// `firewall`, `queryLog` (firewall with the query log).
fn inventories() -> Value {
    node(
        r#"const image = JSON.parse(fs.readFileSync(path.join(infra, 'image-config.json'), 'utf-8'));
const names = { imageName: String(image.imageName), logGroup: String(image.logGroup) };
const inv = (c) => Object.fromEntries(spec.stackInventory(c, names));
console.log(JSON.stringify({ none: inv(cfg), firewall: inv({ ...cfg, dnsMode: 'firewall' }), queryLog: inv({ ...cfg, dnsMode: 'firewall', enableDnsQueryLog: true }) }));"#,
        &[],
    )
}

/// The private relay in the VMs' rules, by the checkout's `vmNetwork`: the spec writes its IPv6 address as `relay-ipv6`.
pub(super) const RELAY_FOR_VMS: &str = if VMS_HAVE_IPV6 { "relay-ipv6/128" } else { "10.42.2.20/32" };

/// What the private relay adds to a finished stack in every mode, without a bastion: its part of the network, its server, and
/// what both relays share (role, profile, log group).
const RELAY_INVENTORY: [(&str, &str); 24] = [
    ("aws:s3/bucketObjectv2:BucketObjectv2", "private-relay-binary"),
    ("aws:s3/bucketObjectv2:BucketObjectv2", "private-relay-boot"),
    ("aws:cloudwatch/logGroup:LogGroup", "relay-log-group"),
    ("aws:iam/role:Role", "ai-env-relay"),
    ("aws:iam/rolePolicy:RolePolicy", "ai-env-relay"),
    ("aws:iam/rolePolicyAttachment:RolePolicyAttachment", "ai-env-relay-ssm"),
    ("aws:iam/instanceProfile:InstanceProfile", "ai-env-relay"),
    ("aws:ec2/egressOnlyInternetGateway:EgressOnlyInternetGateway", "ai-env-egress"),
    ("aws:ec2/subnet:Subnet", "ai-env-egress-relay"),
    ("aws:ec2/routeTable:RouteTable", "ai-env-egress-relay"),
    ("aws:ec2/routeTableAssociation:RouteTableAssociation", "ai-env-egress-relay"),
    ("aws:ec2/securityGroup:SecurityGroup", "ai-env-private-relay"),
    ("aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "ai-env-private-relay-from-ai-env-vm-egress-tcp-7443"),
    ("aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "ai-env-private-relay-from-ipv6-any-icmpv6-2"),
    ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", "ai-env-private-relay-to-ipv6-any-tcp-443"),
    ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", "ai-env-private-relay-to-0.0.0.0-0-tcp-443"),
    ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", "ai-env-private-relay-to-2606-4700-4700--1111-128-udp-53"),
    ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", "ai-env-private-relay-to-2606-4700-4700--1111-128-tcp-53"),
    ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", "ai-env-private-relay-to-2620-fe--fe-128-udp-53"),
    ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", "ai-env-private-relay-to-2620-fe--fe-128-tcp-53"),
    ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", if VMS_HAVE_IPV6 { "ai-env-vm-egress-to-relay-ipv6-tcp-7443" } else { "ai-env-vm-egress-to-10.42.2.20-32-tcp-7443" }),
    ("aws:ec2/instance:Instance", "ai-env-private-relay"),
    ("aws:ssm/parameter:Parameter", "ai-env-relay-binary"),
    ("aws:ec2/subnet:Subnet", "ai-env-egress-vms"),
];

/// I-T7: the inventory of a finished stack holds the private relay's parts and none of the relay before it in every mode, and
/// with the stack counts 98, 103 and 106 (S12: 75, 80, 83). The steps between are plans-test.ts's.
#[test]
fn the_inventory_counts_the_private_relay() {
    let inv = inventories();
    let total = |mode: &str| 1 + inv[mode].as_object().unwrap().values().map(|names| names.as_array().unwrap().len()).sum::<usize>();
    assert_eq!((total("none"), total("firewall"), total("queryLog")), (98, 103, 106));
    for mode in ["none", "firewall", "queryLog"] {
        for (ty, name) in RELAY_INVENTORY {
            assert!(inv[mode][ty].as_array().is_some_and(|names| names.iter().any(|n| n == name)), "{mode}: {ty} {name} missing");
        }
        let old = ["ai-env-relay-artifact", "relay-artifact", "relay-boot"];
        assert!(!inv[mode].as_object().unwrap().values().flat_map(list).any(|n| old.contains(&n.as_str())), "{mode}: a part of the old relay");
        for ty in ["aws:ec2/instance:Instance", "aws:ec2/eip:Eip", "aws:ec2/securityGroup:SecurityGroup"] {
            assert!(!list(&inv[mode][ty]).contains(&"ai-env-relay".to_string()), "{mode}: the old relay's {ty}");
        }
    }
}

/// The first `@[A-Z_]+@` of `text`.
pub(super) fn placeholder_in(text: &str) -> Option<String> {
    text.match_indices('@').find_map(|(i, _)| {
        let rest = &text[i + 1..];
        let n = rest.bytes().take_while(|c| c.is_ascii_uppercase() || *c == b'_').count();
        (n > 0 && rest.as_bytes().get(n) == Some(&b'@')).then(|| text[i..i + n + 2].to_string())
    })
}

/// `dir`'s files copied into `to`, its subdirectories left out.
pub(super) fn copy_dir(dir: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.path().is_file()) {
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

/// `/bin/bash -n` of `script`, written under `dir` as `name`.
pub(super) fn parses(dir: &Path, name: &str, script: &str) {
    std::fs::write(dir.join(name), script).unwrap();
    let mut cmd = Command::new("/bin/bash");
    cmd.arg("-n").arg(dir.join(name)).stdin(Stdio::null());
    let o = bounded(&mut cmd, "bash -n");
    assert!(o.status.success(), "bash -n {name}: {}", all(&o));
}

/// reload.py's list `name` (`NAME = [...]`, one line, JSON-shaped).
fn reload_py_list(name: &str) -> Vec<String> {
    let source = text(&infra().join("relay/reload.py"));
    let line = source.lines().find(|l| l.starts_with(&format!("{name} = ["))).unwrap_or_else(|| panic!("reload.py has no {name}"));
    serde_json::from_str(line.split_once(" = ").unwrap().1).unwrap()
}

/// I-T9: policies.ts's, reload.py's and Rust's parameter lists are the same eight in one order (`access`, R-147,
/// right before `tls`), `tls` alone the secret in each (the one that is neither the binary's nor a list document), and Rust's
/// names of the six lists are the worker SDK's (B-16, R-85, R-143). The old relay has `artifact` and `peers` beside them.
#[test]
fn the_relay_parameter_lists_agree() {
    use ai_env_cli::bridge::egress::{relay_param_name, RELAY_PARAMETERS};
    let ts = node("console.log(JSON.stringify({ params: pol.RELAY_PARAMETERS, tls: pol.RELAY_TLS }));", &[]);
    let rust: Vec<String> = RELAY_PARAMETERS.iter().map(|p| p.to_string()).collect();
    let (py, lists) = (reload_py_list("PARAMETERS"), reload_py_list("LISTS"));
    assert_eq!(rust, ["binary", "workers", "grants", "token-signers", "agent-key", "agent-revoked", "access", "tls"], "bridge::egress::RELAY_PARAMETERS");
    assert!(rust.len() <= 10, "one get-parameters takes ten names");
    assert_eq!(ts["params"], json!(rust), "policies.ts RELAY_PARAMETERS");
    assert_eq!(py, rust, "reload.py PARAMETERS");
    assert_eq!(ts["tls"], "tls", "policies.ts RELAY_TLS");
    use ai_env_worker::{agent_lists, policy};
    let worker = [policy::WORKERS, policy::GRANTS, policy::TOKEN_SIGNERS, agent_lists::AGENT_KEY, agent_lists::AGENT_REVOKED, policy::ACCESS];
    assert_eq!(rust[1..7].iter().map(|p| relay_param_name(p)).collect::<Vec<_>>(), worker);
    assert_eq!(lists, rust[1..7], "reload.py LISTS");
    let secret_py: Vec<&String> = py.iter().filter(|p| *p != "binary" && !lists.contains(p)).collect();
    assert_eq!(secret_py, ["tls"]);
    let secret_rust: Vec<&&str> = RELAY_PARAMETERS.iter().filter(|p| **p != "binary" && !worker.contains(&relay_param_name(p).as_str())).collect();
    assert_eq!(secret_rust, [&"tls"]);
}

/// I-T10: relayArtifactValue writes exactly the four keys in their order and parseRelayArtifactValue takes it back;
/// a key not the sha256's, an uppercase sha256, another bucket prefix, an extra key, a missing one, a version with a
/// space are refused by both.
#[test]
fn the_relay_artifact_value_is_exact() {
    let r = node(
        r#"const sha = '0123456789abcdef'.repeat(4);
const good = { bucket: 'ai-env-artifacts-0000000', key: 'relay/ai-env-relay-0123456789abcdef', sha256: sha, version: '0.12.0' };
const value = (a) => { try { return rs.relayArtifactValue(a); } catch (e) { return 'refused: ' + e.message; } };
const { version, ...noVersion } = good;
const bad = {
  "a key not the sha256's": { ...good, key: 'relay/ai-env-relay-fedcba9876543210' },
  'an uppercase sha256': { ...good, sha256: sha.toUpperCase() },
  'another bucket prefix': { ...good, bucket: 'other-artifacts-0000000' },
  'an extra key': { ...good, extra: 'x' },
  'a missing key': noVersion,
  'a version with a space': { ...good, version: '0.12.0 beta' },
};
console.log(JSON.stringify({
  value: value(good), back: rs.parseRelayArtifactValue(value(good)),
  bad: Object.fromEntries(Object.entries(bad).map(([k, a]) => [k, [value(a), rs.parseRelayArtifactValue(JSON.stringify(a))]])),
}));"#,
        &[],
    );
    let want = format!(
        "{{\"bucket\":\"ai-env-artifacts-0000000\",\"key\":\"relay/ai-env-relay-0123456789abcdef\",\"sha256\":\"{}\",\"version\":\"0.12.0\"}}",
        "0123456789abcdef".repeat(4)
    );
    assert_eq!(r["value"], want.as_str());
    assert_eq!(r["back"], serde_json::from_str::<Value>(&want).unwrap());
    let bad = r["bad"].as_object().unwrap();
    assert_eq!(bad.len(), 6);
    for (what, pair) in bad {
        assert!(pair[0].as_str().is_some_and(|v| v.starts_with("refused: relay artifact: ")), "{what}: relayArtifactValue took it: {pair}");
        assert!(pair[1].is_string(), "{what}: parseRelayArtifactValue took it: {pair}");
    }
}

/// The stack's URN in the synthetic plans.
pub(super) const STACK_URN: &str = "urn:pulumi:dev::ai-env::pulumi:pulumi:Stack::ai-env-dev";
/// How a preview spells a value it does not know yet (check-plan.ts UNKNOWN).
pub(super) const UNKNOWN: &str = "04da6b54-80e4-46f7-96ec-b56ff0331ba9";

pub(super) fn urn(ty: &str, name: &str) -> String {
    format!("urn:pulumi:dev::ai-env::{ty}::{name}")
}

/// A create step of `ty` `name`: its inputs empty (a provider's: its region), a child of the stack under its package's
/// pinned provider.
pub(super) fn create(ty: &str, name: &str) -> Value {
    let u = urn(ty, name);
    let mut state = json!({"urn": u, "type": ty, "custom": true, "parent": STACK_URN, "inputs": {}, "propertyDependencies": {}});
    if ty.starts_with("pulumi:providers:") {
        state["inputs"] = json!({"region": "eu-central-1"});
    } else {
        let (package, provider) = if ty.starts_with("aws-native:") { ("aws-native", "aws-native-eu-central-1") } else { ("aws", "aws-eu-central-1") };
        state["provider"] = json!(format!("{}::{UNKNOWN}", urn(&format!("pulumi:providers:{package}"), provider)));
    }
    json!({"op": "create", "urn": u, "newState": state})
}

/// A `pulumi preview --json` plan's steps creating the whole dnsMode none inventory, then the stack.
fn inventory_plan() -> Vec<Value> {
    let inv = inventories();
    let mut steps: Vec<Value> = vec![];
    for (ty, names) in inv["none"].as_object().unwrap() {
        steps.extend(names.as_array().unwrap().iter().map(|n| create(ty, n.as_str().unwrap())));
    }
    steps.push(json!({"op": "create", "urn": STACK_URN, "newState": {"urn": STACK_URN, "type": "pulumi:pulumi:Stack", "custom": false}}));
    steps
}

/// The new state of `ty` `name`'s step, its inputs and property dependencies replaced.
pub(super) fn set_state(steps: &mut [Value], ty: &str, name: &str, inputs: Value, deps: Value) {
    let u = urn(ty, name);
    let step = steps.iter_mut().find(|s| s["urn"] == u.as_str()).unwrap_or_else(|| panic!("no step {u}"));
    step["newState"]["inputs"] = inputs;
    step["newState"]["propertyDependencies"] = deps;
}

/// I-T13: renderTemplate (moved from egress.ts, LD-I14) renders in one pass (a value holding a token is not rendered
/// again), refuses a missing token, an unknown leftover and values for other tokens with S5's texts, and keeps a kept one.
#[test]
fn render_template_is_one_pass_and_refuses_leftovers() {
    let t = tempfile::tempdir().unwrap();
    for (file, body) in [("one.txt", "x=@A@ y=@B@\n"), ("missing.txt", "x=@A@\n"), ("left.txt", "x=@A@ @C@\n"), ("kept.txt", "x=@A@ @DIR@\n")] {
        std::fs::write(t.path().join(file), body).unwrap();
    }
    let dir = t.path().display().to_string();
    let r = node(
        r#"const dir = process.env.RT_DIR;
const r = (f, tokens, values, keep) => { try { return { ok: spec.renderTemplate(dir, f, tokens, values, keep) }; } catch (e) { return { err: e.message }; } };
console.log(JSON.stringify({
  onePass: r('one.txt', ['A', 'B'], { A: '@B@', B: 'bee' }, ['@B@']),
  missing: r('missing.txt', ['A', 'B'], { A: 'a', B: 'b' }),
  leftover: r('left.txt', ['A'], { A: 'a' }),
  leftoverKeeping: r('left.txt', ['A'], { A: 'a' }, ['@DIR@']),
  otherValues: r('one.txt', ['A', 'B'], { A: 'a', Z: 'z' }),
  kept: r('kept.txt', ['A'], { A: 'a' }, ['@DIR@']),
}));"#,
        &[("RT_DIR", &dir)],
    );
    assert_eq!(r["onePass"], json!({"ok": "x=@B@ y=bee\n"}), "one pass");
    assert_eq!(r["missing"], json!({"err": format!("{dir}/missing.txt: the placeholder(s) @B@ are missing (contract 3)")}));
    assert_eq!(r["leftover"], json!({"err": format!("{dir}/left.txt: unknown placeholder(s) @C@ left after rendering (none is filled later)")}));
    assert_eq!(r["leftoverKeeping"], json!({"err": format!("{dir}/left.txt: unknown placeholder(s) @C@ left after rendering (only @DIR@ is filled on the proxy)")}));
    assert_eq!(r["otherValues"], json!({"err": "egress: render one.txt: values for A, Z, expected A, B"}));
    assert_eq!(r["kept"], json!({"ok": "x=a @DIR@\n"}));
}

/// The tsc output of egress.ts (the guard), image.ts, relay.ts and budget.ts, compiled once per test run beside
/// [`compiled`]'s: its own directory, so only the tests of those pay for the Pulumi SDK's types. relay.ts finds
/// infra/relay beside it, egress.ts infra/proxy.
pub(super) fn compiled_guard() -> &'static Path {
    static OUT: OnceLock<PathBuf> = OnceLock::new();
    OUT.get_or_init(|| {
        let infra = infra();
        let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("relay-guard-tsc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let mut cmd = Command::new(infra.join("node_modules/.bin/tsc"));
        cmd.args(["--strict", "--target", "es2022", "--module", "commonjs", "--moduleResolution", "node", "--types", "node", "--rootDir", ".", "--outDir"])
            .arg(&out)
            .args(["egress.ts", "image.ts", "relay.ts", "budget.ts"])
            .current_dir(&infra)
            .stdin(Stdio::null());
        let o = bounded(&mut cmd, "tsc");
        assert!(o.status.success(), "tsc: {}", all(&o));
        for dir in ["relay", "proxy"] {
            copy_dir(&infra.join(dir), &out.join(dir));
        }
        out
    })
}

/// The egress guard as the engine calls the transform (I-T56, I-T58): `transform`, the spec (`spec`, `pol`, `cfg`,
/// `egress`), the existing resources' ids tracked known and the relay's three unknown (creates a targeted run skips), the
/// VPC without an IPv6 block (such a run leaves it as it was),
/// `tags`, and `run(cases)`, which prints each case's refusal ('' when it passed) as one JSON object.
pub(super) const GUARD_PRELUDE: &str = r#"const path = require('path');
const out = process.env.RT_OUT, infra = process.env.RT_INFRA;
const pulumi = require('@pulumi/pulumi');
let transform;
pulumi.runtime.registerResourceTransform = (t) => { transform = t; };
const spec = require(path.join(out, 'egress-spec.js')), pol = require(path.join(out, 'policies.js'));
const cfg = spec.loadEgressConfig(path.join(infra, 'egress-config.json'));
const egress = spec.egressSpec(cfg);
const guard = require(path.join(out, 'egress.js')).guardEgress(egress, require(path.join(out, 'image.js')).loadImageConfig(path.join(infra, 'image-config.json')),
  spec.readProxyDocuments(path.join(infra, 'proxy', 'documents')));
for (const [k, v] of [['vpc', 'vpc-1'], ['subnet:proxy', 'subnet-p'], ['subnet:vms', 'subnet-v'], ['sg:vm', 'sg-vm'], ['sg:proxy', 'sg-proxy']]) guard.track(k, pulumi.output(v));
for (const k of ['sg:relay', 'relay-instance', 'relay-eip']) guard.track(k, pulumi.output(pulumi.unknown));
for (const k of ['ipv6:subnet', 'ipv6:relay']) guard.track(k, pulumi.output(''));
const tags = { Project: 'ai-env' };
const BOOT_TEXT = '#!/bin/bash\necho a boot script\n';
const BOOT_OBJECT = (bucket) => ({ bucket, key: require(path.join(out, 'relay-spec.js')).relayBootPin(BOOT_TEXT).bootKey, content: BOOT_TEXT, contentType: 'text/x-shellscript', tags });
// `protect` is as the program sets it (that it does: infra/scripts/plans-test.ts).
const kept = spec.protectedResources(cfg);
const run = async (cases) => {
  const r = {};
  for (const [what, type, name, props] of cases) {
    try { await transform({ type, name, custom: true, props, opts: { protect: kept.has(type + '::' + name) } }); r[what] = ''; } catch (e) { r[what] = e.message; }
  }
  console.log(JSON.stringify(r));
  process.exit(0);
};
"#;

/// [`GUARD_PRELUDE`], then `cases` (which ends with `run(…)`), in one node process: each case's refusal by its name.
/// `preview` sets the SDK's dry run (`PULUMI_NODEJS_DRY_RUN`): the transform of a preview, else of an update.
fn guard_results(cases: &str, preview: bool) -> serde_json::Map<String, Value> {
    let infra = infra();
    let mut cmd = Command::new("node");
    cmd.arg("-e")
        .arg(format!("{GUARD_PRELUDE}{cases}"))
        .env("NODE_PATH", infra.join("node_modules"))
        .env("RT_OUT", compiled_guard())
        .env("RT_INFRA", &infra)
        .env("PULUMI_NODEJS_DRY_RUN", if preview { "true" } else { "false" })
        .stdin(Stdio::null());
    let o = bounded(&mut cmd, "node");
    assert!(o.status.success(), "node: {}", all(&o));
    let r: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("node printed no JSON ({e}): {}", all(&o)));
    r.as_object().unwrap().clone()
}

// ---- the reload unit (§I-infra.6.2) ----

/// The bucket the tests' artifact names (the printer's placeholder suffix).
pub(super) const BUCKET: &str = "ai-env-artifacts-0000000";

/// /proc/swaps's first line.
pub(super) const SWAPS_HEADER: &str = "Filename                                Type            Size            Used            Priority\n";

pub(super) fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

// ---- the advisory gate (R-140) ----

/// The cargo `make check-advisories` runs, faked: logs its arguments to `FAKE_CARGO_LOG`; `deny fetch db` exits
/// `FAKE_DENY_FETCH_RC` (default 0), either check exits `FAKE_DENY_CHECK_RC` (default 0); anything else exits 2.
const FAKE_CARGO: &str = r#"#!/bin/sh
printf '%s\n' "$*" >> "$FAKE_CARGO_LOG"
case "$*" in
  "deny fetch db") exit "${FAKE_DENY_FETCH_RC:-0}" ;;
  "deny --workspace check advisories"|"deny --offline --workspace check advisories") echo "advisories ok"; exit "${FAKE_DENY_CHECK_RC:-0}" ;;
esac
echo "fake cargo: unexpected: $*" >&2
exit 2
"#;

/// I-T62 (R-140, §RS.4.3): deny.toml holds `[advisories]` with the RustSec database, `yanked = "deny"` and no ignored
/// advisory, neither an id nor a table, over the graph with every feature, and the licenses that make check-deny
/// allows; the Makefile's check-advisories is §RS.4.3's text, and takes its three branches as they read: the
/// database fetched, the check; not fetched but a copy cached, a note and the check offline; neither, a note and exit 0.
/// A failed check fails the target, and without cargo-deny it is exit 1 naming its install. Its cargo is
/// [`FAKE_CARGO`], its HOME the test's: nothing is fetched.
#[test]
fn the_advisory_gate_reads_deny_toml() {
    let deny: toml::Value = toml::from_str(&text(&Path::new(REPO).join("deny.toml"))).expect("deny.toml is TOML");
    let strings = |v: &toml::Value| v.as_array().map(|a| a.iter().filter_map(toml::Value::as_str).map(str::to_string).collect::<Vec<_>>());
    assert_eq!(strings(&deny["advisories"]["db-urls"]), Some(vec!["https://github.com/rustsec/advisory-db".to_string()]));
    assert_eq!(deny["advisories"]["yanked"].as_str(), Some("deny"));
    assert_eq!(deny["advisories"]["ignore"].as_array().map(Vec::len), Some(0), "no advisory ignored: an ignore in deny.toml changes this number in the same commit");
    assert_eq!(deny["graph"]["all-features"].as_bool(), Some(true));
    assert!(strings(&deny["licenses"]["allow"]).is_some_and(|a| a.iter().any(|l| l == "Apache-2.0")), "the workspace's own license allowed");
    let makefile = text(&Path::new(REPO).join("Makefile"));
    let rule: Vec<&str> = makefile.lines().skip_while(|l| !l.starts_with("check-advisories:")).take_while(|l| !l.is_empty()).collect();
    assert_eq!(
        rule,
        [
            "check-advisories: ## E.2: RustSec advisories over the workspace's lock (cargo deny, deny.toml); an unreachable database falls back to the cached copy, else the check is skipped with a note",
            "\t@command -v cargo-deny >/dev/null || { echo \"cargo install cargo-deny --locked\"; exit 1; }",
            "\t@if cargo deny fetch db >/dev/null 2>&1; then cargo deny --workspace check advisories; \\",
            "\telif ls -d \"$$HOME\"/.cargo/advisory-dbs/advisory-db-* >/dev/null 2>&1; then echo \"check-advisories: the RustSec database could not be fetched: checking against the cached copy\"; cargo deny --offline --workspace check advisories; \\",
            "\telse echo \"check-advisories: skipped: the RustSec database could not be fetched and none is cached\"; fi",
        ],
        "§RS.4.3's recipe"
    );

    let t = tempfile::tempdir().unwrap();
    let bin = t.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    executable(&bin.join("cargo"), FAKE_CARGO);
    executable(&bin.join("cargo-deny"), "#!/bin/sh\nexit 2\n");
    let log = t.path().join("cargo.log");
    let gate = |envs: &[(&str, &str)]| -> (Output, Vec<String>) {
        let before = text(&log).lines().count();
        let mut cmd = Command::new("make");
        isolate(&mut cmd, t.path()).env("PATH", format!("{}:/usr/bin:/bin", bin.display())).env("FAKE_CARGO_LOG", &log).envs(envs.iter().copied());
        cmd.args(["-s", "--no-print-directory", "-C", REPO, "check-advisories"]);
        let o = bounded(&mut cmd, "make check-advisories");
        (o, text(&log).lines().skip(before).map(str::to_string).collect())
    };
    let (o, calls) = gate(&[]);
    assert!(o.status.success() && stdout(&o) == "advisories ok\n", "fetched: {}", all(&o));
    assert_eq!(calls, ["deny fetch db", "deny --workspace check advisories"]);
    let (o, calls) = gate(&[("FAKE_DENY_FETCH_RC", "1")]);
    assert!(o.status.success() && stdout(&o) == "check-advisories: skipped: the RustSec database could not be fetched and none is cached\n", "neither: {}", all(&o));
    assert_eq!(calls, ["deny fetch db"]);
    std::fs::create_dir_all(t.path().join(".cargo/advisory-dbs/advisory-db-0123456789abcdef")).unwrap();
    let (o, calls) = gate(&[("FAKE_DENY_FETCH_RC", "1")]);
    assert!(o.status.success() && stdout(&o) == "check-advisories: the RustSec database could not be fetched: checking against the cached copy\nadvisories ok\n", "cached: {}", all(&o));
    assert_eq!(calls, ["deny fetch db", "deny --offline --workspace check advisories"]);
    for envs in [vec![("FAKE_DENY_CHECK_RC", "1")], vec![("FAKE_DENY_FETCH_RC", "1"), ("FAKE_DENY_CHECK_RC", "1")]] {
        let (o, calls) = gate(&envs);
        assert!(!o.status.success() && calls.len() == 2, "{envs:?}: a failed check fails the target: {}", all(&o));
    }
    std::fs::remove_file(bin.join("cargo-deny")).unwrap();
    let (o, calls) = gate(&[]);
    assert!(!o.status.success() && stdout(&o) == "cargo install cargo-deny --locked\n", "no cargo-deny: {}", all(&o));
    assert!(calls.is_empty(), "{calls:?}");
}

// ---- the crates of the lock files: make update, allow, check-crates and check-deny (C2a) ----

/// The python3, the cargo and the cargo-deny those targets run, faked: each adds its name, its `RUSTUP_TOOLCHAIN` and its
/// arguments to `FAKE_LOG`, one a line. python3 answers the look for 3.11 unlogged (exit `FAKE_TOMLLIB_RC`, default 0),
/// and exits `FAKE_LINT_RC` as deny-lint.py and `FAKE_CRATES_RC` as crates.py (default 0); cargo exits `FAKE_CARGO_RC`
/// (default 0); cargo-deny says that it read a policy, which run-deny.sh wants, and exits `FAKE_DENY_RC` (default 0).
const FAKE_PYTHON: &str = r#"#!/bin/sh
case "$1 $2" in
  "-I -c") exit "${FAKE_TOMLLIB_RC:-0}" ;;
  "--version ") echo "Python 3.9.6"; exit 0 ;;
esac
printf '%s\n' python3 "${RUSTUP_TOOLCHAIN:-none}" "$@" >> "$FAKE_LOG"
case "$2" in
  */deny-lint.py) exit "${FAKE_LINT_RC:-0}" ;;
  */crates.py) exit "${FAKE_CRATES_RC:-0}" ;;
esac
"#;
const FAKE_CARGO_UPDATE: &str = r#"#!/bin/sh
printf '%s\n' cargo "${RUSTUP_TOOLCHAIN:-none}" "$@" >> "$FAKE_LOG"
exit "${FAKE_CARGO_RC:-0}"
"#;
const FAKE_CARGO_DENY: &str = r#"#!/bin/sh
printf '%s\n' cargo-deny "${RUSTUP_TOOLCHAIN:-none}" "$@" >> "$FAKE_LOG"
echo "using config from the fake"
if [ "${FAKE_DENY_RC:-0}" = 0 ]; then echo " advisories ok: 0 errors"; else echo " advisories FAILED: 1 errors"; fi
exit "${FAKE_DENY_RC:-0}"
"#;

/// C2a: the four targets run scripts/ci's scripts over the workspace's lock and the generator's, each beside its policy,
/// with `$(TOOLCHAIN)`'s cargo, and never over templates/worker, which has no lock. `allow` hands over the FRESH,
/// VULNERABLE and REASON of the make command line as they were typed and runs nothing in them; the same names exported,
/// and the names they travel under, count for nothing. check-deny lets cargo ask the index for each lock's crates, set
/// offline or not, before cargo-deny reads it, then lets crates.py hold what is vulnerable against the allowances, and
/// stops at a refusal, the lint's, cargo-deny's or crates.py's, or when cargo could not ask. Without python3 3.11 or
/// cargo-deny a target fails and names the install. The tree is planted; the Makefile is the repo's.
#[test]
fn the_crate_targets_name_both_locks_and_hand_over_the_switches_as_typed() {
    let t = tempfile::tempdir().unwrap();
    let (bin, w, log, ran) = (t.path().join("bin"), t.path().join("w"), t.path().join("calls.log"), t.path().join("ran"));
    std::fs::create_dir_all(&bin).unwrap();
    executable(&bin.join("python3"), FAKE_PYTHON);
    executable(&bin.join("cargo"), FAKE_CARGO_UPDATE);
    executable(&bin.join("cargo-deny"), FAKE_CARGO_DENY);
    for rel in [
        "infra/infra.mk",
        "infra/image-config.json",
        "image/Dockerfile",
        "scripts/ci/run-deny.sh",
        "deny.toml",
        "Cargo.toml",
        "tools/deny.toml",
        "tools/relay-protogen/Cargo.toml",
        "templates/worker/Cargo.toml",
    ] {
        std::fs::create_dir_all(w.join(rel).parent().unwrap()).unwrap();
        std::fs::copy(Path::new(REPO).join(rel), w.join(rel)).unwrap();
    }
    let make = |args: &[&str], envs: &[(&str, &str)]| -> (Output, Vec<String>) {
        let before = text(&log).lines().count();
        let mut cmd = Command::new("make");
        isolate(&mut cmd, t.path()).env("PATH", format!("{}:/usr/bin:/bin", bin.display())).env_remove("RUSTUP_TOOLCHAIN").env_remove("CARGO_DENY");
        cmd.env("FAKE_LOG", &log).envs(envs.iter().copied());
        cmd.args(["-s", "--no-print-directory", "-f", &format!("{REPO}/Makefile"), "-C"]).arg(&w).arg("TOOLCHAIN=9.9.9").args(args);
        let o = bounded(&mut cmd, &format!("make {args:?}"));
        (o, text(&log).lines().skip(before).map(str::to_string).collect())
    };
    let words = |s: &str| s.split(' ').map(str::to_string).collect::<Vec<_>>();
    const ALLOWED: &str = "scripts/ci/allowed-crates.toml";
    const ROOT: &str = "deny.toml:Cargo.toml";
    const TOOLS: &str = "tools/deny.toml:tools/relay-protogen/Cargo.toml";
    let locks = format!("--frozen-pair {TOOLS} {ALLOWED} {ROOT}");

    let typed = |name: &str| format!(r#"{name}: it's "quoted" $HOME $(HOME) $$ 5$ `touch {0}` $(touch {0}) $(shell touch {0}) \ # ;"#, ran.display());
    let allow = |fresh: &str, vulnerable: &str, reason: &str| -> Vec<String> {
        let mut call = words("python3 9.9.9 -I scripts/ci/crates.py allow");
        call.extend([format!("--fresh={fresh}"), format!("--vulnerable={vulnerable}"), format!("--reason={reason}")]);
        call.extend(words(&format!("--edit-policies {locks}")));
        call
    };
    let [fresh, vulnerable, reason] = ["fresh", "vulnerable", "reason"].map(typed);
    let (o, calls) = make(&["allow", &format!("FRESH={fresh}"), &format!("VULNERABLE={vulnerable}"), &format!("REASON={reason}")], &[]);
    assert!(o.status.success(), "allow: {}", all(&o));
    assert_eq!(calls, allow(&fresh, &vulnerable, &reason), "as typed");
    assert!(!ran.exists(), "a switch ran");
    let exported = ["FRESH", "VULNERABLE", "REASON", "ALLOW_FRESH", "ALLOW_VULNERABLE", "ALLOW_REASON"].map(|n| (n, "a-crate@1.2.3"));
    let (o, calls) = make(&["allow"], &exported);
    assert!(o.status.success(), "allow: {}", all(&o));
    assert_eq!(calls, allow("", "", ""), "exported: no switch");

    for (target, call) in [("update", format!("update --edit-policies {locks}")), ("check-crates", format!("check {locks}"))] {
        let (o, calls) = make(&[target], &[]);
        assert!(o.status.success(), "{target}: {}", all(&o));
        assert_eq!(calls, words(&format!("python3 9.9.9 -I scripts/ci/crates.py {call}")), "{target}");
    }

    let deny = |pair: &str| {
        let (policy, manifest) = pair.split_once(':').unwrap();
        format!("cargo 9.9.9 update --config net.offline=false --dry-run --quiet --manifest-path {manifest} cargo-deny 9.9.9 --log-level info --color never --config {policy} --manifest-path {manifest} --all-features --locked check -D advisory-ignore-allowed-dependent-missing -D advisory-withdrawn advisories bans licenses sources")
    };
    let lint = "python3 none -I scripts/ci/deny-lint.py --max-days 30 deny.toml tools/deny.toml".to_string();
    let check = format!("python3 9.9.9 -I scripts/ci/crates.py check --no-age {locks}");
    let (o, calls) = make(&["check-deny"], &[]);
    assert!(o.status.success(), "check-deny: {}", all(&o));
    assert_eq!(calls, words(&[lint.clone(), deny(ROOT), deny(TOOLS), check.clone()].join(" ")));
    for (refuses, until, said) in [
        ("FAKE_LINT_RC", vec![lint.clone()], ""),
        ("FAKE_DENY_RC", vec![lint.clone(), deny(ROOT)], "run-deny: cargo-deny refused Cargo.toml (exit 1)"),
        ("FAKE_CARGO_RC", vec![lint.clone(), deny(ROOT)], "run-deny: cargo could not ask the crates.io index again (exit 1, see above)"),
        ("FAKE_CRATES_RC", vec![lint, deny(ROOT), deny(TOOLS), check], ""),
    ] {
        let (o, calls) = make(&["check-deny"], &[(refuses, "1")]);
        assert!(!o.status.success() && all(&o).contains(said), "{refuses}: {}", all(&o));
        assert_eq!(calls, words(&until.join(" ")), "{refuses}: nothing runs after the refusal");
    }
    assert!(!text(&log).contains("templates/worker"), "{}", text(&log));

    for target in ["update", "allow", "check-crates", "check-deny"] {
        let (o, calls) = make(&[target], &[("FAKE_TOMLLIB_RC", "1")]);
        assert!(!o.status.success() && calls.is_empty(), "{target}: {calls:?} {}", all(&o));
        assert_eq!(stdout(&o), format!("{target}: needs python3 3.11 or newer on PATH (found Python 3.9.6): brew install python3\n"));
    }
    std::fs::remove_file(bin.join("cargo-deny")).unwrap();
    for target in ["update", "check-crates", "check-deny"] {
        let (o, calls) = make(&[target], &[]);
        assert!(!o.status.success() && calls.is_empty(), "{target}: {calls:?} {}", all(&o));
        assert_eq!(stdout(&o), format!("{target}: needs cargo-deny: cargo install cargo-deny --version 0.22.3 --locked\n"));
    }
}

// ---- make wycheproof ----

/// The hash tools and the cargo that `make wycheproof` runs, faked: a hash tool prints `FAKE_SHA256` as the hash of the
/// one file it is asked for, in its own way of asking; cargo adds its `AI_ENV_WYCHEPROOF` and its arguments to
/// `FAKE_LOG`, one a line.
const FAKE_SHA256SUM: &str = "#!/bin/sh\n[ $# = 1 ] && echo \"$FAKE_SHA256  $1\"\n";
const FAKE_SHASUM: &str = "#!/bin/sh\n[ \"$# $1 $2\" = '3 -a 256' ] && echo \"$FAKE_SHA256  $3\"\n";
const FAKE_CARGO_TEST: &str = "#!/bin/sh\nprintf '%s\\n' \"$AI_ENV_WYCHEPROOF\" \"$@\" >> \"$FAKE_LOG\"\n";

/// `make wycheproof` hashes its file with sha256sum or with shasum, whichever the system has, and starts the tests for
/// the pinned hash alone. Only another hash is blamed on the file, never a system with neither tool. The tree is
/// planted, the file in it, so nothing is fetched; the PATH leads to no other hash tool.
#[test]
fn the_wycheproof_file_is_checked_with_the_hash_tool_at_hand() {
    const FILE: &str = "target/wycheproof/mldsa_65_verify_test.json";
    let t = tempfile::tempdir().unwrap();
    let w = t.path().canonicalize().unwrap().join("w");
    for rel in ["infra/infra.mk", "infra/image-config.json", "image/Dockerfile", "Cargo.toml"] {
        std::fs::create_dir_all(w.join(rel).parent().unwrap()).unwrap();
        std::fs::copy(Path::new(REPO).join(rel), w.join(rel)).unwrap();
    }
    std::fs::create_dir_all(w.join(FILE).parent().unwrap()).unwrap();
    std::fs::write(w.join(FILE), "{}").unwrap();
    let makefile = text(&Path::new(REPO).join("Makefile"));
    let pinned = makefile.lines().find_map(|l| l.strip_prefix("WYCHEPROOF_SHA256 := ")).expect("the pinned hash");
    let other = hex::encode(Sha256::digest(b"another file"));
    let tests = format!("{} +9.9.9 test -p ai-env-worker --test mldsa -- --nocapture", w.join(FILE).display());
    let another_file = format!("wycheproof: {FILE} is not the pinned file: delete it and run again\n");
    let cases = [
        ("sha256sum alone", Some(("sha256sum", FAKE_SHA256SUM)), pinned, None),
        ("shasum alone", Some(("shasum", FAKE_SHASUM)), pinned, None),
        ("sha256sum, another file", Some(("sha256sum", FAKE_SHA256SUM)), &other, Some(another_file.as_str())),
        ("shasum, another file", Some(("shasum", FAKE_SHASUM)), &other, Some(another_file.as_str())),
        ("neither", None, pinned, Some("wycheproof: neither sha256sum nor shasum works here\n")),
    ];
    for (i, (what, tool, hash, refused)) in cases.into_iter().enumerate() {
        let (bin, log) = (t.path().join(format!("bin{i}")), t.path().join(format!("calls{i}.log")));
        std::fs::create_dir_all(&bin).unwrap();
        for name in ["sed", "head", "cut"] {
            std::os::unix::fs::symlink(format!("/usr/bin/{name}"), bin.join(name)).unwrap();
        }
        executable(&bin.join("cargo"), FAKE_CARGO_TEST);
        if let Some((name, body)) = tool {
            executable(&bin.join(name), body);
        }
        let mut cmd = Command::new("/usr/bin/make");
        isolate(&mut cmd, t.path()).env("PATH", &bin).env("FAKE_LOG", &log).env("FAKE_SHA256", hash);
        cmd.args(["-s", "--no-print-directory", "-f", &format!("{REPO}/Makefile"), "-C"]).arg(&w).args(["TOOLCHAIN=9.9.9", "wycheproof"]);
        let o = bounded(&mut cmd, &format!("make wycheproof, {what}"));
        assert_eq!((o.status.success(), stdout(&o).as_str()), (refused.is_none(), refused.unwrap_or_default()), "{what}: {}", all(&o));
        let calls = text(&log).lines().collect::<Vec<_>>().join(" ");
        assert_eq!(calls, if refused.is_none() { tests.as_str() } else { "" }, "{what}: the tests get the file, or do not start");
    }
}

// ---- microvm61b: the workers on servers of your own (infra/workers-spec.ts, workers.ts, policies.ts) ----

/// The trust anchor id of the check-plan plans below (the uuid placeholder pattern).
const WORKER_ANCHOR_ID: &str = "0199a1b2-0000-7000-8000-0000000012a3";
const TRUST_ANCHOR: &str = "aws:rolesanywhere/trustAnchor:TrustAnchor";
const WORKERS_PROFILE: &str = "aws:rolesanywhere/profile:Profile";
/// The deploy-dns policy's size (6 144 its quota): microvm61b's five statements took it from 2 173 to 3 848, the
/// messenger's four to 5 231, IPv6's two to 5 700.
const DEPLOY_DNS_SIZE: usize = 5700;

/// A worker role's trust as policies.ts workerTrustPolicy must write it, for the trust anchor `anchor` and the worker `id`.
fn worker_trust(anchor: &str, id: &str) -> Value {
    json!({"Version": "2012-10-17", "Statement": [{
        "Sid": "WorkerCertificate", "Effect": "Allow", "Principal": {"Service": "rolesanywhere.amazonaws.com"},
        "Action": ["sts:AssumeRole", "sts:TagSession", "sts:SetSourceIdentity"],
        "Condition": {"StringEquals": {"aws:PrincipalTag/x509Subject/CN": id, "aws:PrincipalTag/x509Issuer/CN": "ai-env relay CA"}, "ArnEquals": {"aws:SourceArn": anchor}},
    }]})
}

/// A worker role's policy as policies.ts workerRolePolicy must write it, for [`ACCOUNT`], the worker `id` and its networks.
fn worker_policy(id: &str, cidrs: &[&str]) -> Value {
    let parameter = format!("arn:aws:ssm:eu-central-1:{ACCOUNT}:parameter/ai-env/workers/{id}/env");
    let mut statements = vec![
        json!({"Sid": "ReadTheWorkerEnv", "Effect": "Allow", "Action": ["ssm:GetParameter"], "Resource": [parameter]}),
        json!({"Sid": "DecryptTheWorkerEnv", "Effect": "Allow", "Action": ["kms:Decrypt"], "Resource": [format!("arn:aws:kms:eu-central-1:{ACCOUNT}:key/*")],
            "Condition": {"StringEquals": {"kms:EncryptionContext:PARAMETER_ARN": parameter, "kms:ViaService": "ssm.eu-central-1.amazonaws.com"}}}),
        json!({"Sid": "NoOtherDecrypt", "Effect": "Deny", "Action": ["kms:Decrypt"], "Resource": ["*"], "Condition": {"StringNotEquals": {"kms:EncryptionContext:PARAMETER_ARN": parameter}}}),
    ];
    if !cidrs.is_empty() {
        statements.push(json!({"Sid": "OnlyFromTheHost", "Effect": "Deny", "Action": ["ssm:GetParameter"], "Resource": ["*"], "Condition": {"NotIpAddress": {"aws:SourceIp": cidrs}}}));
    }
    json!({"Version": "2012-10-17", "Statement": statements})
}

/// IAM's wildcard match of `pattern` (`*` any run, `?` one character) against `value`, as a Resource or an Action matches.
pub(super) fn iam_match(pattern: &str, value: &str) -> bool {
    let (p, v) = (pattern.as_bytes(), value.as_bytes());
    let mut row = vec![false; v.len() + 1];
    row[0] = true;
    for &c in p {
        let mut next = vec![false; v.len() + 1];
        if c == b'*' {
            let mut seen = false;
            for j in 0..=v.len() {
                seen |= row[j];
                next[j] = seen;
            }
        } else {
            for j in 1..=v.len() {
                next[j] = row[j - 1] && (c == b'?' || c == v[j - 1]);
            }
        }
        row = next;
    }
    row[v.len()]
}

/// A relay CA's certificate as `ai-env relay ca` prints it, made at run time (I-R78: nothing key-shaped in the source),
/// with that CA kept for a leaf under it.
fn relay_ca_pem() -> (String, ai_env_worker::certs::Issued) {
    let ca = ai_env_worker::certs::relay_ca(now()).expect("a relay CA");
    (ai_env_worker::certs::pem("CERTIFICATE", &ca.cert_der), ca)
}

/// microvm61b: print-policies prints a worker's role for its placeholder worker (worker-a from 203.0.113.10/32, the
/// uuid placeholder's anchor id), last: its trust admits Roles Anywhere alone, for that CN under the relay CA through
/// that anchor; its policy reads that worker's config alone, decrypts it through SSM alone, and from its server alone.
/// Without a network the Deny is left out; several networks are kept in their order.
#[test]
fn a_workers_role_reads_its_own_config_alone() {
    let listed = pp(&[]);
    assert!(listed.ends_with("\nworker-trust\tRESOURCE_POLICY\tAWS::IAM::AssumeRolePolicyDocument\nworker\tIDENTITY_POLICY\t-\n"), "{listed}");
    let anchor = format!("arn:aws:rolesanywhere:eu-central-1:{ACCOUNT}:trust-anchor/0199a1b2-0000-7000-8000-0000000000a1");
    assert_eq!(document("worker-trust"), worker_trust(&anchor, "worker-a"));
    assert_eq!(document("worker"), worker_policy("worker-a", &["203.0.113.10/32"]));
    let r = node(
        "const n = { accountId: '123456789012', region: 'eu-central-1' };\n\
         console.log(JSON.stringify({ none: pol.workerRolePolicy(n, 'worker-b', []), two: pol.workerRolePolicy(n, 'worker-b', ['198.51.100.0/24', '2001:db8::/64']) }));",
        &[],
    );
    assert_eq!(r["none"], worker_policy("worker-b", &[]));
    assert_eq!(r["two"], worker_policy("worker-b", &["198.51.100.0/24", "2001:db8::/64"]));
}

/// microvm61b: ai-env-deploy-dns carries the deployer's rights to the workers' IAM Roles Anywhere resources, after its
/// three DNS statements and before the messenger's four (tests/infra/messenger.rs) and IPv6's two (tests/infra/relay_ipv6.rs): the creates, the lists and ListTagsForResource on "*" (AWS gives them no resource type), the
/// rest of the anchor's and the profile's lifecycle and a subject's read on this account's ARNs, PassRole of the workers'
/// roles to Roles Anywhere alone, the deletion of a worker's config, and the creation of Roles Anywhere's service-linked
/// role alone, which the account's first trust anchor makes with the deployer's rights; its description is the
/// bootstrap's. ai-env-ops writes the workers' configs (WriteParameters, PutParameter alone, no condition), and no
/// statement of the deployer's five policies reads one.
#[test]
fn the_deployer_manages_the_workers_trust_and_ops_writes_their_configs_alone() {
    let dns = document("deploy-dns");
    let sids: Vec<&str> = dns["Statement"].as_array().unwrap().iter().map(|s| s["Sid"].as_str().unwrap()).collect();
    assert_eq!(sids, ["DnsFirewall", "DnsFirewallUnscoped", "DnsQueryLogGroup", "WorkerTrustUnscoped", "WorkerTrust", "PassWorkerRoles", "WorkerParameters", "RolesAnywhereServiceLinkedRole",
        "MessengerTable", "MessengerBucket", "MessengerObjects", "MessengerLogGroup", "RelayIpv6", "RelayIpv6Read"]);
    let unscoped = statement(&dns, "WorkerTrustUnscoped");
    assert_eq!(list(&unscoped["Resource"]), ["*"]);
    assert_eq!(
        list(&unscoped["Action"]),
        ["CreateTrustAnchor", "CreateProfile", "ListTrustAnchors", "ListProfiles", "ListSubjects", "ListTagsForResource"].map(|a| format!("rolesanywhere:{a}"))
    );
    let scoped = statement(&dns, "WorkerTrust");
    assert_eq!(list(&scoped["Resource"]), ["trust-anchor", "profile", "subject"].map(|k| format!("arn:aws:rolesanywhere:eu-central-1:{ACCOUNT}:{k}/*")));
    assert_eq!(
        list(&scoped["Action"]),
        [
            "GetTrustAnchor", "UpdateTrustAnchor", "DeleteTrustAnchor", "EnableTrustAnchor", "DisableTrustAnchor", "GetProfile", "UpdateProfile", "DeleteProfile", "EnableProfile",
            "DisableProfile", "TagResource", "UntagResource", "GetSubject", "PutNotificationSettings", "ResetNotificationSettings",
        ]
        .map(|a| format!("rolesanywhere:{a}"))
    );
    assert!(unscoped.get("Condition").is_none() && scoped.get("Condition").is_none(), "{dns}");
    let pass = statement(&dns, "PassWorkerRoles");
    assert_eq!((list(&pass["Action"]), list(&pass["Resource"])), (vec!["iam:PassRole".to_string()], vec![format!("arn:aws:iam::{ACCOUNT}:role/ai-env-worker-*")]));
    assert_eq!(pass["Condition"], json!({"StringEquals": {"iam:PassedToService": "rolesanywhere.amazonaws.com"}}));
    let deletes = statement(&dns, "WorkerParameters");
    let every_config = format!("arn:aws:ssm:eu-central-1:{ACCOUNT}:parameter/ai-env/workers/*/env");
    assert_eq!((list(&deletes["Action"]), list(&deletes["Resource"])), (vec!["ssm:DeleteParameter".to_string()], vec![every_config.clone()]));
    // The account's first CreateTrustAnchor makes Roles Anywhere create AWSServiceRoleForRolesAnywhere with the caller's
    // rights (AWSRolesAnywhereFullAccess' CreateRolesAnywhereServiceLinkedRole): that role alone, for that service alone.
    let linked = statement(&dns, "RolesAnywhereServiceLinkedRole");
    assert_eq!(
        (linked["Effect"].as_str(), list(&linked["Action"]), list(&linked["Resource"])),
        (Some("Allow"), vec!["iam:CreateServiceLinkedRole".to_string()], vec![format!("arn:aws:iam::{ACCOUNT}:role/aws-service-role/rolesanywhere.amazonaws.com/AWSServiceRoleForRolesAnywhere")])
    );
    assert_eq!(linked["Condition"], json!({"StringEquals": {"iam:AWSServiceName": "rolesanywhere.amazonaws.com"}}));
    assert_eq!(pp(&["--name", "deploy-dns"]).trim().chars().count(), DEPLOY_DNS_SIZE);
    let described = node("console.log(JSON.stringify(pol.policyDescription('ai-env-deploy-dns')));", &[]);
    assert_eq!(described, "ai-env deploy/destroy, egress dnsMode firewall (held by ai-env-deployer): DNS Firewall and query logging", "frozen: a new one replaces the policy");
    let ops = document("ops");
    let write = statement(&ops, "WriteParameters");
    assert_eq!((write["Effect"].as_str(), list(&write["Action"])), (Some("Allow"), vec!["ssm:PutParameter".to_string()]));
    assert!(list(&write["Resource"]).contains(&every_config), "{write}");
    assert_eq!(write.as_object().unwrap().len(), 4, "no condition: {write}");
    // No read of a worker's config, nor a list of them, anywhere the deployer or ops holds a right.
    let config = format!("arn:aws:ssm:eu-central-1:{ACCOUNT}:parameter/ai-env/workers/worker-a/env");
    let path = format!("arn:aws:ssm:eu-central-1:{ACCOUNT}:parameter/ai-env/workers");
    let reads = ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParameterHistory", "ssm:GetParametersByPath"];
    for name in ["deploy", "deploy-egress", "deploy-dns", "deployer", "ops"] {
        let d = document(name);
        for s in d["Statement"].as_array().unwrap().iter().filter(|s| s["Effect"] == "Allow") {
            let reading = list(&s["Action"]).iter().any(|a| reads.iter().any(|r| iam_match(a, r)));
            let reaching = list(&s["Resource"]).iter().any(|r| iam_match(r, &config) || iam_match(r, &path));
            assert!(!(reading && reaching), "{name}'s {} reads a worker's config: {s}", s["Sid"]);
        }
    }
    assert!(iam_match("ssm:Get*", "ssm:GetParameter") && iam_match("*", &config) && !iam_match("arn:aws:ssm:*:*:parameter/ai-env/relay/*", &config), "the matcher itself");
}

/// microvm61b: neither of the stack's parameter prefixes reaches the workers' configs, which each worker's own role alone
/// reads: the proxy's role reads `<parameterPrefix>/*` and the deployer both prefixes' parameters, so a prefix that
/// holds `/ai-env/workers`, is it, or lies under it is refused, naming it; one that merely starts with its letters passes.
#[test]
fn the_stacks_parameter_prefixes_never_reach_the_workers_configs() {
    let rule = |k: &str, p: &str| format!("{k} {p} must be neither inside /ai-env/workers nor contain it (the workers' configs, which each worker's own role alone reads)");
    let cases: [(&str, &str, Option<String>); 6] = [
        ("parameterPrefix", "/ai-env", Some(rule("parameterPrefix", "/ai-env"))),
        ("parameterPrefix", "/ai-env/workers", Some(rule("parameterPrefix", "/ai-env/workers"))),
        ("parameterPrefix", "/ai-env/workers/proxy", Some(rule("parameterPrefix", "/ai-env/workers/proxy"))),
        ("relayParameterPrefix", "/ai-env/workers", Some(rule("relayParameterPrefix", "/ai-env/workers"))),
        ("relayParameterPrefix", "/ai-env/workers/worker-a", Some(rule("relayParameterPrefix", "/ai-env/workers/worker-a"))),
        ("parameterPrefix", "/ai-env/workers-proxy", None),
    ];
    let json_cases = Value::Array(cases.iter().map(|(k, v, _)| json!([k, v])).collect()).to_string();
    let r = node(
        r#"const allow = spec.readAllowText(path.join(infra, 'proxy'));
const refused = (s) => { try { spec.assertEgressSpec(s, allow); return ''; } catch (e) { return e.message; } };
console.log(JSON.stringify(JSON.parse(process.env.RT_CASES).map(([k, v]) => refused(spec.egressSpec({ ...cfg, [k]: v })))));"#,
        &[("RT_CASES", &json_cases)],
    );
    for ((k, v, want), got) in cases.iter().zip(r.as_array().unwrap()) {
        let got = got.as_str().unwrap();
        match want {
            Some(want) => assert!(got.contains(want.as_str()), "{k} {v}: want {want:?} in {got:?}"),
            None => assert_eq!(got, "", "{k} {v}: passes"),
        }
    }
}

/// Each of `values` as `ai-env:settings` for the program in `at` (settings.ts readSettings): what the program works with,
/// or the refusal.
pub(super) fn settings_read(values: &[Value], at: &Path) -> Vec<Value> {
    let r = node(
        "const { readSettings } = require(path.join(out, 'settings.js'));\n\
         const read = (v) => { try { return readSettings(v, process.env.RT_AT); } catch (e) { return e.message; } };\n\
         console.log(JSON.stringify(JSON.parse(process.env.RT_VALUES).map(read)));",
        &[("RT_AT", at.to_str().unwrap()), ("RT_VALUES", json!(values).to_string().as_str())],
    );
    r.as_array().unwrap().clone()
}

/// `more` beside a budget, the one setting that every stack has.
pub(super) fn settings_with(more: Value) -> Value {
    let mut s = json!({"budget": {"email": "you@example.com"}});
    s.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
    s
}

/// The stack's settings as a whole (settings.ts): what the smallest ones mean, what every part gives the program, and each
/// wrong kind of value, unknown key and missing part refused with the path of the setting. An email address is not shown. A
/// plan's config holds the structure as its JSON text, by the same rules, and a plan without it is refused.
#[test]
fn the_settings_are_judged_as_a_whole_and_a_refusal_names_the_path() {
    let t = tempfile::tempdir().unwrap();
    let (pem, _ca) = relay_ca_pem();
    std::fs::create_dir(t.path().join("config")).unwrap();
    std::fs::write(t.path().join("config/t.relay-ca.pem"), &pem).unwrap();
    std::fs::write(
        t.path().join("bastion.json"),
        json!({"bastionIpv6": "2001:db8:77::10", "bastionIpv4": "198.51.100.7", "peeringConnectionIds": {"this-stack": "pcx-0123456789abcdef0"}, "subnetIpv6Cidr": "2001:db8:77::/64"}).to_string(),
    )
    .unwrap();
    let all_of_them = json!({
        "budget": {"email": "you@example.com", "limitUsd": 60},
        "messenger": true,
        "workers": [{"id": "worker-a", "networks": ["203.0.113.10/32"]}],
        "relayCaPem": "config/t.relay-ca.pem",
        "relay": {"entrances": "moved", "bastion": {"outputs": "bastion.json", "peer": "this-stack", "user": "tunnel", "port": 443}},
    });
    let none = json!({"workers": [], "relayCaPem": "", "relayCaPemFile": ""});
    let good = [
        (settings_with(json!({})), json!({"budget": {"email": "you@example.com", "limitUsd": "40"}, "messenger": false, "workers": none, "way": {"entrances": "done"}})),
        (
            all_of_them.clone(),
            json!({
                "budget": {"email": "you@example.com", "limitUsd": "60"},
                "messenger": true,
                "workers": {"workers": [{"id": "worker-a", "cidrs": ["203.0.113.10/32"]}], "relayCaPem": pem, "relayCaPemFile": "config/t.relay-ca.pem"},
                "way": {"entrances": "moved", "bastion": {"peering": "pcx-0123456789abcdef0", "ipv6": "2001:db8:77::10", "ipv4": "198.51.100.7", "user": "tunnel", "port": 443}},
            }),
        ),
    ];
    let read = settings_read(&good.clone().map(|(v, _)| v), t.path());
    for (i, (value, want)) in good.iter().enumerate() {
        assert_eq!(&read[i], want, "{value}");
    }
    // `pulumi config set` stores 40.5 as a text.
    let limits = settings_read(&[json!(40.5), json!("40.50"), json!("7")].map(|l| json!({"budget": {"email": "you@example.com", "limitUsd": l}})), t.path());
    assert_eq!(limits.iter().map(|r| r["budget"]["limitUsd"].as_str().unwrap()).collect::<Vec<_>>(), ["40.5", "40.50", "7"]);

    let budget = |email: Value, limit: Value| json!({"budget": {"email": email, "limitUsd": limit}});
    let bad: Vec<(Value, &str)> = vec![
        (json!(null), ": is not a structure of budget, messenger, workers, relayCaPem, relay"),
        (json!([]), ": is not a structure of"),
        (json!("messenger"), ": is not a structure of"),
        (json!({}), ".budget.email: is missing or not an email address"),
        (json!({"budget": null}), ".budget: is not a structure of email, limitUsd"),
        (budget(json!("you at example.com"), json!(40)), ".budget.email: is missing or not an email address"),
        (budget(json!("you@example.com"), json!(0)), ".budget.limitUsd: 0 is not a positive amount in USD"),
        (budget(json!("you@example.com"), json!(-1)), ".budget.limitUsd: -1 is not"),
        (budget(json!("you@example.com"), json!(40.555)), ".budget.limitUsd: 40.555 is not"),
        (budget(json!("you@example.com"), json!("$40")), ".budget.limitUsd: \"$40\" is not"),
        (budget(json!("you@example.com"), json!(null)), ".budget.limitUsd: null is not"),
        (settings_with(json!({"messenger": "on"})), ".messenger: \"on\" is neither true nor false"),
        (settings_with(json!({"messenger": null})), ".messenger: null is neither true nor false"),
        (settings_with(json!({"Messenger": true})), ".Messenger: no such setting: here are budget, messenger, workers, relayCaPem, relay"),
        (settings_with(json!({"workers": {"id": "worker-a"}})), ".workers: is not a list"),
        (settings_with(json!({"workers": ["worker-a:203.0.113.10/32"]})), ".workers[0]: is not a structure of id, networks"),
        (settings_with(json!({"workers": [{"id": "worker-a", "networks": ["203.0.113.10/32"], "cidrs": []}]})), ".workers[0].cidrs: no such setting: here are id, networks"),
        (settings_with(json!({"relayCaPem": 1})), ".relayCaPem: 1 is not a text"),
        (settings_with(json!({"relay": null})), ".relay: is not a structure of entrances, bastion"),
        (settings_with(json!({"relay": {"entrance": "both"}})), ".relay.entrance: no such setting: here are entrances, bastion"),
        (settings_with(json!({"relay": {"entrances": "open"}})), ".relay.entrances: \"open\" is none of public, both, moved, private (without this setting, the change is finished)"),
        (settings_with(json!({"relay": {"entrances": "both"}})), ".relay.bastion: is missing, and ai-env:settings.relay.entrances \"both\" needs it"),
        (settings_with(json!({"relay": {"bastion": {"outputs": "bastion.json"}}})), ".relay.bastion: peer, user, port missing: outputs, peer, user, port come together"),
    ];
    let read = settings_read(&bad.iter().map(|(v, _)| v.clone()).collect::<Vec<_>>(), t.path());
    for (i, (value, want)) in bad.iter().enumerate() {
        let said = read[i].as_str().unwrap_or_else(|| panic!("taken: {value}"));
        assert!(said.starts_with(&format!("ai-env:settings{want}")), "{value}: {said}");
        assert!(!said.contains("example.com"), "{said}");
    }

    let plans = node(
        "const { planSettings, readSettings } = require(path.join(out, 'settings.js'));\n\
         const say = (f) => { try { return f(); } catch (e) { return e.message; } };\n\
         const at = process.env.RT_AT, held = process.env.RT_ALL;\n\
         const plans = [undefined, null, {}, { 'aws:region': 'x' }, { 'ai-env:settings': '[secret]' }, { 'ai-env:settings': '{\"budget\":1}' }].map((c) => say(() => planSettings(c, at)));\n\
         const same = JSON.stringify(planSettings({ 'ai-env:settings': held }, at)) === JSON.stringify(readSettings(JSON.parse(held), at));\n\
         console.log(JSON.stringify({ unset: say(() => readSettings(undefined, at)), plans, same }));",
        &[("RT_AT", t.path().to_str().unwrap()), ("RT_ALL", all_of_them.to_string().as_str())],
    );
    let missing = "ai-env:settings: the plan's config does not have it";
    assert_eq!(
        plans,
        json!({
            "unset": "ai-env:settings: the stack's config does not have it: infra/Pulumi.dev.yaml.example shows what it holds",
            "plans": [missing, missing, missing, missing, "ai-env:settings: the plan's config has it, but not as a structure (is it stored as a secret?)", "ai-env:settings.budget: is not a structure of email, limitUsd"],
            "same": true,
        })
    );
}

/// Pulumi.dev.yaml.example: what it sets is a stack without workers, messenger and bastion; and with its commented settings
/// too it has every setting there is, in a form that the program takes.
#[test]
fn the_example_shows_every_setting() {
    let t = tempfile::tempdir().unwrap();
    std::fs::create_dir(t.path().join("config")).unwrap();
    std::fs::write(t.path().join("config/dev.relay-ca.pem"), relay_ca_pem().0).unwrap();
    std::fs::write(t.path().join("bastion.json"), json!({"bastionIpv6": "2001:db8:77::10", "bastionIpv4": "198.51.100.7", "peeringConnectionIds": {"ai-env": "pcx-0123456789abcdef0"}}).to_string()).unwrap();
    let r = node(
        "const yaml = require('js-yaml'), { readSettings } = require(path.join(out, 'settings.js'));\n\
         const example = fs.readFileSync(path.join(infra, 'Pulumi.dev.yaml.example'), 'utf-8');\n\
         const held = (t) => yaml.load(t).config['ai-env:settings'];\n\
         // A comment in words starts with one blank; a setting that is commented out has none, or those of its place.\n\
         const whole = held(example.replace(/^( {4,})#(?! [^ ])/gm, '$1').replace('/path/to/the/bastion/state/infra.json', 'bastion.json'));\n\
         console.log(JSON.stringify({ set: readSettings(held(example), process.env.RT_AT), keys: [Object.keys(whole), Object.keys(whole.relay)], whole: readSettings(whole, process.env.RT_AT) }));",
        &[("RT_AT", t.path().to_str().unwrap()), ("NODE_PATH", infra().join("node_modules").to_str().unwrap())],
    );
    assert_eq!(r["set"], json!({"budget": {"email": "you@example.com", "limitUsd": "40"}, "messenger": false, "workers": {"workers": [], "relayCaPem": "", "relayCaPemFile": ""}, "way": {"entrances": "done"}}));
    assert_eq!(r["keys"], json!([["budget", "messenger", "workers", "relayCaPem", "relay"], ["bastion", "entrances"]]));
    assert_eq!(r["whole"]["workers"]["workers"], json!([{"id": "worker-a", "cidrs": ["203.0.113.10/32"]}, {"id": "worker-b", "cidrs": ["198.51.100.7/32", "2001:db8::/64"]}]));
    assert_eq!((r["whole"]["way"]["entrances"].as_str(), r["whole"]["way"]["bastion"]["peering"].as_str()), (Some("public"), Some("pcx-0123456789abcdef0")));
}

/// microvm61b: the workers are read as the settings list them (an IPv6 network in RFC 5952's form); each wrong entry is
/// refused naming its place and the rule it breaks, never taken in part: the id's grammar and length, the relay's own
/// certificate's CN `ai-env-relay` as an id (its role would trust the relay's certificate; an id that merely starts with it
/// passes), a worker twice, no network, a network wider than an IPv4 /24 or an IPv6 /64, host bits, no prefix length, a
/// dotted IPv6 tail, a network twice.
#[test]
fn workers_are_read_as_written_and_each_wrong_entry_is_refused() {
    let t = tempfile::tempdir().unwrap();
    std::fs::create_dir(t.path().join("config")).unwrap();
    std::fs::write(t.path().join("config/t.relay-ca.pem"), relay_ca_pem().0).unwrap();
    let workers = |w: Value| settings_with(json!({"workers": w, "relayCaPem": "config/t.relay-ca.pem"}));
    let one = |id: &str, networks: &[&str]| workers(json!([{"id": id, "networks": networks}]));
    let long = "a".repeat(51);
    let id_rule = |id: &str| format!("[0].id: \"{id}\": 1 to 50 of a-z, 0-9, ., _ and -, starting with a letter or a digit (its role ai-env-worker-<id> must fit IAM's 64 characters)");
    let network = |cidr: &str, why: &str| (one("worker-a", &[cidr]), format!("[0].networks[0]: \"{cidr}\" {why}"));
    let nowhere = "[0].networks: no network (its role would read its config from anywhere)";
    let bad: Vec<(Value, String)> = vec![
        (workers(json!([{"networks": ["203.0.113.10/32"]}])), "[0].id: is missing".into()),
        (one("Worker-A", &["203.0.113.10/32"]), id_rule("Worker-A")),
        (one("-a", &["203.0.113.10/32"]), id_rule("-a")),
        (one(&long, &["203.0.113.10/32"]), id_rule(&long)),
        (
            workers(json!([{"id": "worker-a", "networks": ["203.0.113.10/32"]}, {"id": "ai-env-relay", "networks": ["198.51.100.7/32"]}])),
            "[1].id: \"ai-env-relay\" is the CN of the relay's own certificate (its role would trust the relay's certificate, issued by the same CA): give the worker another id".into(),
        ),
        (
            workers(json!([{"id": "worker-a", "networks": ["203.0.113.10/32"]}, {"id": "worker-a", "networks": ["198.51.100.7/32"]}])),
            "[1].id: \"worker-a\" twice: one entry for each worker, with all its networks".into(),
        ),
        (workers(json!([{"id": "worker-a"}])), nowhere.into()),
        (one("worker-a", &[]), nowhere.into()),
        (workers(json!([{"id": "worker-a", "networks": "203.0.113.10/32"}])), "[0].networks: is not a list".into()),
        network("198.51.100.0/23", "is wider than an IPv4 /24"),
        network("0.0.0.0/0", "is wider than an IPv4 /24"),
        network("203.0.113.10/24", "is not an IPv4 network (a.b.c.d/n, no leading zero, its host bits zero)"),
        network("2001:db8::/48", "is wider than an IPv6 /64"),
        network("2001:db8::1/64", "has host bits set (write the network's own address)"),
        network("203.0.113.10", "is not <address>/<prefix length>"),
        network("::ffff:203.0.113.10/128", "is not an IPv6 network (hex groups and one ::, no zone, no dotted IPv4 tail)"),
        (one("worker-a", &["203.0.113.10/32", "203.0.113.10/32"]), "[0].networks[1]: 203.0.113.10/32 twice".into()),
        (one("worker-a", &["2001:db8::/64", "2001:DB8:0::/64"]), "[0].networks[1]: 2001:db8::/64 twice".into()),
    ];
    let good = workers(json!([
        {"id": "worker-a", "networks": ["203.0.113.10/32"]},
        {"id": "worker.b_2", "networks": ["198.51.100.0/24", "2001:DB8:0:0:0:0:0:0/64", "2001:db8::1/128"]},
        {"id": "ai-env-relay-c", "networks": ["203.0.113.11/32"]}
    ]));
    let values: Vec<Value> = [good, workers(json!([]))].into_iter().chain(bad.iter().map(|(v, _)| v.clone())).collect();
    let read = settings_read(&values, t.path());
    assert_eq!(
        read[0]["workers"]["workers"],
        json!([
            {"id": "worker-a", "cidrs": ["203.0.113.10/32"]},
            {"id": "worker.b_2", "cidrs": ["198.51.100.0/24", "2001:db8::/64", "2001:db8::1/128"]},
            {"id": "ai-env-relay-c", "cidrs": ["203.0.113.11/32"]}
        ])
    );
    assert_eq!(read[1]["workers"]["workers"], json!([]), "no entry, no worker");
    for (i, (value, want)) in bad.iter().enumerate() {
        assert_eq!(read[i + 2], format!("ai-env:settings.workers{want}"), "{value}");
    }
}

/// microvm61b: relayCaPem is the relay CA's certificate as `ai-env relay ca` prints it, in infra/config, read with workers
/// alone (none without any, whatever relayCaPem says); every other file is refused naming the setting, the path and why: no
/// relayCaPem, a path outside config/, a missing file, a symlink, two certificates, a key beside it, CRLF line ends, a body
/// that is no certificate, the relay's own leaf (no CA).
#[test]
fn the_anchor_is_the_relay_cas_certificate_alone() {
    let (pem, ca) = relay_ca_pem();
    let leaf = ai_env_worker::certs::pem("CERTIFICATE", &ai_env_worker::certs::relay_leaf(&ca, std::net::Ipv4Addr::new(203, 0, 113, 10), now()).unwrap().cert_der);
    let t = tempfile::tempdir().unwrap();
    std::fs::create_dir(t.path().join("config")).unwrap();
    let file = t.path().join("config/t.relay-ca.pem");
    let spec_of = |settings: &Value, body: Option<&str>| -> Value {
        let _ = std::fs::remove_file(&file);
        if let Some(b) = body {
            std::fs::write(&file, b).unwrap();
        }
        settings_read(std::slice::from_ref(settings), t.path()).remove(0)
    };
    let two = json!([{"id": "worker-a", "networks": ["203.0.113.10/32"]}, {"id": "worker-b", "networks": ["198.51.100.7/32"]}]);
    let workers = settings_with(json!({"workers": two, "relayCaPem": "config/t.relay-ca.pem"}));
    let good = spec_of(&workers, Some(pem.as_str()))["workers"].clone();
    assert_eq!(good["relayCaPem"], pem.as_str());
    assert_eq!((good["relayCaPemFile"].as_str(), good["workers"].as_array().map(Vec::len)), (Some("config/t.relay-ca.pem"), Some(2)));
    let none = json!({"workers": [], "relayCaPem": "", "relayCaPemFile": ""});
    assert_eq!(spec_of(&settings_with(json!({"relayCaPem": "../nowhere.pem"})), None)["workers"], none, "no workers: none, relayCaPem unread");
    assert_eq!(spec_of(&settings_with(json!({"workers": [], "relayCaPem": "config/t.relay-ca.pem"})), None)["workers"], none, "an empty list: none");
    let refused = |v: &Value, want: &str| {
        let text = v.as_str().unwrap_or_else(|| panic!("taken: {v}"));
        assert!(text.starts_with("ai-env:settings.relayCaPem: ") && text.contains(want), "want {want}: {text}");
    };
    refused(&spec_of(&settings_with(json!({"workers": two})), Some(pem.as_str())), "is missing, and there are workers: ai-env relay ca > infra/config/<stack>.relay-ca.pem");
    for path in ["../t.relay-ca.pem", "config/sub/t.relay-ca.pem", "config/t.relay-ca.crt", "t.relay-ca.pem"] {
        refused(&spec_of(&settings_with(json!({"workers": two, "relayCaPem": path})), Some(pem.as_str())), &format!("\"{path}\" is not config/<name>.pem"));
    }
    let workers = &workers;
    refused(&spec_of(workers, None), "not found: ai-env relay ca >");
    let one = "is not exactly one PEM CERTIFICATE";
    refused(&spec_of(workers, Some(format!("{pem}{pem}").as_str())), one);
    refused(&spec_of(workers, Some(format!("{pem}{}", ai_env_worker::certs::pem("PRIVATE KEY", b"not a key")).as_str())), one);
    refused(&spec_of(workers, Some(pem.replace('\n', "\r\n").as_str())), one);
    refused(&spec_of(workers, Some(format!("{pem}\n").as_str())), one);
    refused(&spec_of(workers, Some(ai_env_worker::certs::pem("CERTIFICATE", b"not a certificate").as_str())), "holds no X.509 certificate");
    refused(&spec_of(workers, Some(leaf.as_str())), "is not a CA's certificate (basicConstraints CA:TRUE)");
    // A CA of another name: the relay CA's own certificate, its subject and issuer CN rewritten to another of the same
    // length (it still parses; nothing here checks a signature).
    let renamed: Vec<u8> = {
        let (from, to) = (b"ai-env relay CA", b"ai-env relay XX");
        let mut der = ca.cert_der.clone();
        let hits: Vec<usize> = (0..=der.len() - from.len()).filter(|&i| &der[i..i + from.len()] == from).collect();
        assert_eq!(hits.len(), 2, "the CA's CN as its subject and its issuer");
        for i in hits {
            der[i..i + from.len()].copy_from_slice(to);
        }
        der
    };
    refused(
        &spec_of(workers, Some(ai_env_worker::certs::pem("CERTIFICATE", &renamed).as_str())),
        "is CN=ai-env relay XX's, not CN=ai-env relay CA's (each worker role trusts that issuer's CN alone): ai-env relay ca > infra/config/<stack>.relay-ca.pem",
    );
    // A symlink, even to the right file.
    let elsewhere = t.path().join("relay-ca.pem");
    std::fs::write(&elsewhere, &pem).unwrap();
    std::fs::remove_file(&file).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &file).unwrap();
    refused(&settings_read(std::slice::from_ref(workers), t.path())[0], "is not a regular file (a symlink is not followed)");
}

/// microvm61b: with workers the inventory holds the workers' trust anchor and profile and each worker's role and inline
/// policy: 2 and 2 per worker more in every mode (workerResourceCount); without (the two-argument call), I-T7's counts.
#[test]
fn the_inventory_takes_two_and_two_per_worker() {
    let r = node(
        r#"const image = JSON.parse(fs.readFileSync(path.join(infra, 'image-config.json'), 'utf-8'));
const names = { imageName: String(image.imageName), logGroup: String(image.logGroup) };
const ws = require(path.join(out, 'workers-spec.js'));
const workers = { workers: [{ id: 'worker-a', cidrs: ['203.0.113.10/32'] }, { id: 'worker.b', cidrs: ['198.51.100.0/24'] }] };
const total = (inv) => 1 + [...inv.values()].reduce((n, xs) => n + xs.length, 0);
const inv = spec.stackInventory(cfg, names, workers);
console.log(JSON.stringify({
  totals: [cfg, { ...cfg, dnsMode: 'firewall' }, { ...cfg, dnsMode: 'firewall', enableDnsQueryLog: true }].map((c) => total(spec.stackInventory(c, names, workers))),
  none: [total(spec.stackInventory(cfg, names, { workers: [] })), total(spec.stackInventory(cfg, names))],
  counts: [ws.workerResourceCount(workers), ws.workerResourceCount({ workers: [] })],
  inv: Object.fromEntries(['aws:rolesanywhere/trustAnchor:TrustAnchor', 'aws:rolesanywhere/profile:Profile', 'aws:iam/role:Role', 'aws:iam/rolePolicy:RolePolicy'].map((t) => [t, inv.get(t)])),
  absent: [spec.stackInventory(cfg, names).has('aws:rolesanywhere/trustAnchor:TrustAnchor'), spec.stackInventory(cfg, names).has('aws:rolesanywhere/profile:Profile')],
}));"#,
        &[],
    );
    assert_eq!((r["totals"].clone(), r["none"].clone(), r["counts"].clone()), (json!([104, 109, 112]), json!([98, 98]), json!([6, 0])));
    assert_eq!(r["inv"][TRUST_ANCHOR], json!(["ai-env-workers"]));
    assert_eq!(r["inv"][WORKERS_PROFILE], json!(["ai-env-workers"]));
    for t in ["aws:iam/role:Role", "aws:iam/rolePolicy:RolePolicy"] {
        let names = list(&r["inv"][t]);
        assert!(names.ends_with(&["ai-env-relay".to_string(), "ai-env-worker-worker-a".to_string(), "ai-env-worker-worker.b".to_string()]), "{t}: {names:?}");
    }
    assert_eq!(r["absent"], json!([false, false]));
}

/// [`GUARD_PRELUDE`]'s guard with microvm61b's workers worker-a and worker-b (the anchor's certificate a placeholder text:
/// the guard compares it whole), each role's ARN tracked known (`RT_ROLES=known`: an update's, an existing stack's) or
/// unknown (a create, or one a targeted run skips); `ANCHOR`, `BUNDLE`, `PROFILE` and `ARN` build the inputs, and
/// `run(cases)` is GUARD_PRELUDE's.
const WORKER_GUARD_PRELUDE: &str = r#"const path = require('path');
const out = process.env.RT_OUT, infra = process.env.RT_INFRA;
const pulumi = require('@pulumi/pulumi');
let transform;
pulumi.runtime.registerResourceTransform = (t) => { transform = t; };
const spec = require(path.join(out, 'egress-spec.js'));
const cfg = spec.loadEgressConfig(path.join(infra, 'egress-config.json'));
const PEM = 'the relay CA certificate', OTHER = 'another CA certificate';
const workers = { workers: [{ id: 'worker-a', cidrs: ['203.0.113.10/32'] }, { id: 'worker-b', cidrs: ['198.51.100.0/24'] }], relayCaPem: PEM, relayCaPemFile: 'config/t.relay-ca.pem' };
const guard = require(path.join(out, 'egress.js')).guardEgress(spec.egressSpec(cfg), require(path.join(out, 'image.js')).loadImageConfig(path.join(infra, 'image-config.json')),
  spec.readProxyDocuments(path.join(infra, 'proxy', 'documents')), workers);
const ARN = (id) => 'arn:aws:iam::123456789012:role/ai-env-worker-' + id;
guard.track('account', pulumi.output('123456789012'));
for (const id of ['worker-a', 'worker-b']) guard.track('worker-role:' + id, pulumi.output(process.env.RT_ROLES === 'known' ? ARN(id) : pulumi.unknown));
const tags = { Project: 'ai-env' };
const A = 'aws:rolesanywhere/trustAnchor:TrustAnchor', P = 'aws:rolesanywhere/profile:Profile';
const ANCHOR = (source, more) => ({ name: 'ai-env-workers', enabled: true, source, tags, ...more });
const BUNDLE = (pem) => ({ sourceType: 'CERTIFICATE_BUNDLE', sourceData: { x509CertificateData: pem } });
const PROFILE = (roleArns, more) => ({ name: 'ai-env-workers', enabled: true, durationSeconds: 900, roleArns, tags, ...more });
const run = async (cases) => {
  const r = {};
  for (const [what, type, name, props] of cases) {
    try { await transform({ type, name, custom: true, props, opts: {} }); r[what] = ''; } catch (e) { r[what] = e.message; }
  }
  console.log(JSON.stringify(r));
  process.exit(0);
};
"#;

/// [`WORKER_GUARD_PRELUDE`], then `cases`, as [`guard_results`] runs [`GUARD_PRELUDE`]'s; `roles` is RT_ROLES.
fn worker_guard_results(cases: &str, preview: bool, roles: &str) -> serde_json::Map<String, Value> {
    let infra = infra();
    let mut cmd = Command::new("node");
    cmd.arg("-e")
        .arg(format!("{WORKER_GUARD_PRELUDE}{cases}"))
        .env("NODE_PATH", infra.join("node_modules"))
        .env("RT_OUT", compiled_guard())
        .env("RT_INFRA", &infra)
        .env("RT_ROLES", roles)
        .env("PULUMI_NODEJS_DRY_RUN", if preview { "true" } else { "false" })
        .stdin(Stdio::null());
    let o = bounded(&mut cmd, "node");
    assert!(o.status.success(), "node: {}", all(&o));
    let r: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("node printed no JSON ({e}): {}", all(&o)));
    r.as_object().unwrap().clone()
}

/// microvm61b: the guard holds the workers' trust anchor to the relayCaPem certificate (a bundle, enabled, nothing
/// else set) and their profile to 900 s sessions of exactly the workers' roles in WORKERS' order (each by the ARN the
/// role got: unknown in a preview of a create, and in an update only while that role is a create a targeted run skips);
/// their roles and inline policies pass as every role's, a role of a worker WORKERS does not name is outside the
/// inventory, and so is an anchor in a stack without workers.
#[test]
fn the_guard_holds_the_workers_anchor_and_profile() {
    let refused = |ty: &str, why: &str| format!("egress guard (infra/egress.ts) refused {ty} ai-env-workers: {why}");
    let preview = worker_guard_results(
        r#"const U = pulumi.unknown, UO = pulumi.output(pulumi.unknown);
run([
  ['anchor', A, 'ai-env-workers', ANCHOR(BUNDLE(PEM))],
  ['anchor of another CA', A, 'ai-env-workers', ANCHOR(BUNDLE(OTHER))],
  ['anchor of a private CA', A, 'ai-env-workers', ANCHOR({ sourceType: 'AWS_ACM_PCA', sourceData: { acmPcaArn: 'arn:aws:acm-pca:eu-central-1:123456789012:certificate-authority/x' } })],
  ['anchor disabled', A, 'ai-env-workers', ANCHOR(BUNDLE(PEM), { enabled: false })],
  ['anchor with notifications', A, 'ai-env-workers', ANCHOR(BUNDLE(PEM), { notificationSettings: [{ event: 'CA_CERTIFICATE_EXPIRY', threshold: 1 }] })],
  ['anchor renamed', A, 'ai-env-workers', ANCHOR(BUNDLE(PEM), { name: 'other' })],
  ['profile', P, 'ai-env-workers', PROFILE([U, UO])],
  ['profile of an hour', P, 'ai-env-workers', PROFILE([U, U], { durationSeconds: 3600 })],
  ['profile with another role', P, 'ai-env-workers', PROFILE([U, U, U])],
  ['profile with one role', P, 'ai-env-workers', PROFILE([U])],
  ['profile with a session policy', P, 'ai-env-workers', PROFILE([U, U], { sessionPolicy: '{}' })],
  ['profile with a managed policy', P, 'ai-env-workers', PROFILE([U, U], { managedPolicyArns: ['arn:aws:iam::aws:policy/AdministratorAccess'] })],
  ['profile requiring instance properties', P, 'ai-env-workers', PROFILE([U, U], { requireInstanceProperties: true })],
  ['role', 'aws:iam/role:Role', 'ai-env-worker-worker-a', { name: 'ai-env-worker-worker-a', description: 'd', assumeRolePolicy: UO, tags }],
  ['role policy', 'aws:iam/rolePolicy:RolePolicy', 'ai-env-worker-worker-b', { name: 'ai-env-worker-worker-b', role: U, policy: '{}' }],
  ['a role of no worker', 'aws:iam/role:Role', 'ai-env-worker-worker-c', { name: 'ai-env-worker-worker-c', assumeRolePolicy: '{}', tags }],
]);"#,
        true,
        "unknown",
    );
    for ok in ["anchor", "profile", "role", "role policy"] {
        assert_eq!(preview[ok], "", "{ok}");
    }
    let pem_rule = "source.sourceData.x509CertificateData is not config/t.relay-ca.pem (relayCaPem): the anchor is the relay CA, the issuer of the workers' certificates";
    assert_eq!(preview["anchor of another CA"], refused(TRUST_ANCHOR, pem_rule));
    assert_eq!(
        preview["anchor of a private CA"],
        refused(
            TRUST_ANCHOR,
            &format!("source.sourceData.acmPcaArn is outside the stack spec (the relay CA's certificate alone); source.sourceType must be \"CERTIFICATE_BUNDLE\", got \"AWS_ACM_PCA\"; {pem_rule}")
        )
    );
    assert_eq!(preview["anchor disabled"], refused(TRUST_ANCHOR, "enabled must be true, got false"));
    assert_eq!(preview["anchor with notifications"], refused(TRUST_ANCHOR, "input notificationSettings is outside the stack spec"));
    assert_eq!(preview["anchor renamed"], refused(TRUST_ANCHOR, "name must be \"ai-env-workers\", got \"other\""));
    assert_eq!(preview["profile of an hour"], refused(WORKERS_PROFILE, "durationSeconds must be 900, got 3600"));
    let roles = "roleArns must be exactly the workers' roles (ai-env-worker-worker-a, ai-env-worker-worker-b)";
    assert_eq!(preview["profile with another role"], refused(WORKERS_PROFILE, &format!("{roles}, got [null,null,null]")));
    assert_eq!(preview["profile with one role"], refused(WORKERS_PROFILE, &format!("{roles}, got [null]")));
    for (case, input) in [("profile with a session policy", "sessionPolicy"), ("profile with a managed policy", "managedPolicyArns"), ("profile requiring instance properties", "requireInstanceProperties")] {
        assert_eq!(preview[case], refused(WORKERS_PROFILE, &format!("input {input} is outside the stack spec")), "{case}");
    }
    assert_eq!(
        preview["a role of no worker"],
        "egress guard (infra/egress.ts) refused aws:iam/role:Role ai-env-worker-worker-c: not in the stack inventory (infra/egress-spec.ts stackInventory): aws:iam/role:Role ai-env-worker-worker-c"
    );
    assert_eq!(preview.len(), 16, "{preview:?}");

    // An update: the roles' ARNs known, compared in their order.
    let update = worker_guard_results(
        r#"run([
  ['profile', P, 'ai-env-workers', PROFILE([ARN('worker-a'), ARN('worker-b')])],
  ['profile, the roles swapped', P, 'ai-env-workers', PROFILE([ARN('worker-b'), ARN('worker-a')])],
  ['profile with the relay role', P, 'ai-env-workers', PROFILE([ARN('worker-a'), 'arn:aws:iam::123456789012:role/ai-env-relay'])],
  ['profile, a role undefined', P, 'ai-env-workers', PROFILE([ARN('worker-a'), undefined])],
]);"#,
        false,
        "known",
    );
    let arn = |id: &str| format!("arn:aws:iam::{ACCOUNT}:role/ai-env-worker-{id}");
    assert_eq!(update["profile"], "");
    assert_eq!(
        update["profile, the roles swapped"],
        refused(
            WORKERS_PROFILE,
            &format!(
                "roleArns[0] {} is not the egress worker-role:worker-a ({}); roleArns[1] {} is not the egress worker-role:worker-b ({})",
                arn("worker-b"),
                arn("worker-a"),
                arn("worker-a"),
                arn("worker-b")
            )
        )
    );
    assert_eq!(
        update["profile with the relay role"],
        refused(WORKERS_PROFILE, &format!("roleArns[1] arn:aws:iam::{ACCOUNT}:role/ai-env-relay is not the egress worker-role:worker-b ({})", arn("worker-b")))
    );
    assert_eq!(
        update["profile, a role undefined"],
        refused(WORKERS_PROFILE, "roleArns[1] must reference the egress worker-role:worker-b (unknown in an update while the egress worker-role:worker-b's id is known)")
    );
    // The update of a targeted run that skips the workers' creates (deploy-policies before they exist): every input
    // computed from them undefined, a list's element null.
    let skipped = worker_guard_results(
        r#"run([
  ['profile', P, 'ai-env-workers', PROFILE([undefined, null])],
  ['anchor', A, 'ai-env-workers', ANCHOR(BUNDLE(PEM))],
  ['role', 'aws:iam/role:Role', 'ai-env-worker-worker-b', { name: 'ai-env-worker-worker-b', description: 'd', tags }],
  ['role policy', 'aws:iam/rolePolicy:RolePolicy', 'ai-env-worker-worker-a', { name: 'ai-env-worker-worker-a', policy: '{}' }],
]);"#,
        false,
        "unknown",
    );
    let refused_any: Vec<_> = skipped.iter().filter(|(_, v)| *v != "").collect();
    assert!(refused_any.is_empty() && skipped.len() == 4, "the targeted update's inputs are refused: {refused_any:?}");
    // A stack without workers (GUARD_PRELUDE's guard): no anchor.
    let none = guard_results(
        "run([['anchor', 'aws:rolesanywhere/trustAnchor:TrustAnchor', 'ai-env-workers', { name: 'ai-env-workers', enabled: true, source: { sourceType: 'CERTIFICATE_BUNDLE', sourceData: { x509CertificateData: 'x' } }, tags }]]);",
        true,
    );
    assert_eq!(
        none["anchor"],
        "egress guard (infra/egress.ts) refused aws:rolesanywhere/trustAnchor:TrustAnchor ai-env-workers: not in the stack inventory (infra/egress-spec.ts stackInventory): aws:rolesanywhere/trustAnchor:TrustAnchor ai-env-workers"
    );
}

/// An infra/ of its own in `t`, as the plan check knows one by its egress config: the files that it reads are this
/// checkout's, and config/, where the relay CA's certificate belongs, is the test's.
pub(super) fn infra_in(t: &Path) -> PathBuf {
    let dir = t.join("infra");
    std::fs::create_dir_all(dir.join("config")).unwrap();
    for name in ["egress-config.json", "image-config.json", "proxy"] {
        std::os::unix::fs::symlink(infra().join(name), dir.join(name)).unwrap();
    }
    dir
}

/// `steps` as `pulumi preview --json` prints a plan, with the config that it was made with: `settings`, if the stack has any.
fn plan_file(t: &Path, steps: &[Value], settings: Option<&Value>) -> std::fs::File {
    let file = t.join("plan.json");
    let config = settings.map_or(json!({}), |s| json!({"ai-env:settings": s.to_string()}));
    std::fs::write(&file, json!({"config": config, "steps": steps, "diagnostics": []}).to_string()).unwrap();
    std::fs::File::open(&file).unwrap()
}

/// The plan check, as ops.sh plan-gate runs it, over a plan made with `settings` in `at` ([`infra_in`]): its compile in `out`.
pub(super) fn plan_check_compiling(steps: &[Value], settings: &Value, at: &Path, out: &Path) -> Output {
    let t = tempfile::tempdir().unwrap();
    let mut cmd = Command::new("/bin/bash");
    isolate(&mut cmd, t.path());
    cmd.arg(infra().join("scripts/check-plan.sh"))
        .args(["--mode", "none", "--account-id", ACCOUNT, "--egress-config"])
        .arg(at.join("egress-config.json"))
        .env("PLAN_CHECK_OUT", out)
        .stdin(plan_file(t.path(), steps, Some(settings)));
    bounded(&mut cmd, "check-plan.sh")
}

/// A later plan over [`plan_check_compiling`]'s compile in `out`.
pub(super) fn plan_check_again(steps: &[Value], settings: Option<&Value>, at: &Path, out: &Path) -> Output {
    let t = tempfile::tempdir().unwrap();
    let mut cmd = Command::new("node");
    isolate(&mut cmd, t.path());
    cmd.arg(out.join("scripts/check-plan.js"))
        .arg("--egress-config")
        .arg(at.join("egress-config.json"))
        .arg("--image-config")
        .arg(at.join("image-config.json"))
        .args(["--mode", "none", "--account-id", ACCOUNT])
        .stdin(plan_file(t.path(), steps, settings));
    bounded(&mut cmd, "check-plan.js")
}

/// microvm61b: the plan check reads the workers from the plan's own settings and holds their resources over I-T11's plan (its other inputs empty, refused for
/// their own reasons): a fresh stack's workers (each trust unknown while the anchor is created, each policy compared,
/// the roles' ARNs unknown while they are created) and an existing stack's (every document and ARN compared, the
/// anchor's ARN its id's) print no worker line; each change below prints its own.
#[test]
fn the_plan_check_holds_the_workers_to_their_documents() {
    let (pem, _ca) = relay_ca_pem();
    let (other, _other_ca) = relay_ca_pem();
    let t = tempfile::tempdir().unwrap();
    let at = infra_in(t.path());
    std::fs::write(at.join("config/t.relay-ca.pem"), &pem).unwrap();
    let two = json!([{"id": "worker-a", "networks": ["203.0.113.10/32"]}, {"id": "worker-b", "networks": ["198.51.100.0/24", "2001:db8::/64"]}]);
    let settings = settings_with(json!({"workers": two, "relayCaPem": "config/t.relay-ca.pem"}));
    let no_workers = settings_with(json!({}));

    let (role_ty, policy_ty) = ("aws:iam/role:Role", "aws:iam/rolePolicy:RolePolicy");
    let role = |id: &str| format!("ai-env-worker-{id}");
    let anchor_arn = format!("arn:aws:rolesanywhere:eu-central-1:{ACCOUNT}:trust-anchor/{WORKER_ANCHOR_ID}");
    let role_arn = |id: &str| format!("arn:aws:iam::{ACCOUNT}:role/ai-env-worker-{id}");
    let cidrs = |id: &str| if id == "worker-a" { vec!["203.0.113.10/32"] } else { vec!["198.51.100.0/24", "2001:db8::/64"] };
    let rights = [urn("aws:iam/policy:Policy", "ai-env-deploy-dns"), urn("aws:iam/policy:Policy", "ai-env-ops")];
    let tags = json!({"Project": "ai-env"});
    // The workers' six steps: created (a fresh stack), or kept with their ids in oldState (an existing one).
    let workers = |existing: bool| -> Vec<Value> {
        let step = |ty: &str, name: &str, inputs: Value, deps: Value, depends: Vec<String>, id: &str| {
            let mut s = create(ty, name);
            s["newState"]["inputs"] = inputs;
            s["newState"]["propertyDependencies"] = deps;
            s["newState"]["dependencies"] = json!(depends);
            if existing {
                s["op"] = json!("same");
                s["oldState"] = json!({"urn": s["urn"].clone(), "type": ty, "id": id});
            }
            s
        };
        let mut steps = vec![step(
            TRUST_ANCHOR,
            "ai-env-workers",
            json!({"name": "ai-env-workers", "enabled": true, "source": {"sourceType": "CERTIFICATE_BUNDLE", "sourceData": {"x509CertificateData": pem}}, "tags": tags}),
            json!({}),
            rights.to_vec(),
            WORKER_ANCHOR_ID,
        )];
        for id in ["worker-a", "worker-b"] {
            let trust = if existing { json!(worker_trust(&anchor_arn, id).to_string()) } else { json!(UNKNOWN) };
            steps.push(step(
                role_ty,
                &role(id),
                json!({"name": role(id), "description": "d", "assumeRolePolicy": trust, "tags": tags}),
                json!({"assumeRolePolicy": [urn(TRUST_ANCHOR, "ai-env-workers")]}),
                [rights.to_vec(), vec![urn(TRUST_ANCHOR, "ai-env-workers")]].concat(),
                &role(id),
            ));
            steps.push(step(
                policy_ty,
                &role(id),
                json!({"name": role(id), "role": if existing { json!(role(id)) } else { json!(UNKNOWN) }, "policy": worker_policy(id, &cidrs(id)).to_string()}),
                json!({"role": [urn(role_ty, &role(id))]}),
                vec![urn(role_ty, &role(id))],
                &format!("{}:{}", role(id), role(id)),
            ));
        }
        let arns = if existing { json!([role_arn("worker-a"), role_arn("worker-b")]) } else { json!([UNKNOWN, UNKNOWN]) };
        steps.push(step(
            WORKERS_PROFILE,
            "ai-env-workers",
            json!({"name": "ai-env-workers", "enabled": true, "durationSeconds": 900, "roleArns": arns, "tags": tags}),
            json!({"roleArns": [urn(role_ty, &role("worker-a")), urn(role_ty, &role("worker-b"))]}),
            [rights.to_vec(), vec![urn(role_ty, &role("worker-a")), urn(role_ty, &role("worker-b"))]].concat(),
            "0199a1b2-0000-7000-8000-0000000012b4",
        ));
        steps
    };
    let base = inventory_plan();
    let fresh = [base.clone(), workers(false)].concat();
    let existing = [base.clone(), workers(true)].concat();
    // `steps` with `ty` `name`'s step changed by `f`.
    let edit = |steps: &[Value], ty: &str, name: &str, f: &dyn Fn(&mut Value)| -> Vec<Value> {
        let mut s = steps.to_vec();
        let u = urn(ty, name);
        f(s.iter_mut().find(|x| x["urn"] == u.as_str()).unwrap_or_else(|| panic!("no step {u}")));
        s
    };
    // The workers' lines, and the inventory's own (its pin counts the workers too).
    let worker_lines = |o: &Output| -> Vec<String> {
        let words = ["ai-env-worker", "ai-env:settings", "trust anchor", "workers profile", "not in the stack inventory", "missing from the plan", "resources, expected", "the stack inventory holds"];
        stderr(o).lines().filter(|l| words.iter().any(|w| l.contains(w))).map(str::to_string).collect()
    };
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("out");
    let o = plan_check_compiling(&fresh, &settings, &at, &out);
    assert_eq!(o.status.code(), Some(1), "the plan's other inputs are empty: {}", all(&o));
    assert_eq!(worker_lines(&o), Vec::<String>::new(), "a fresh stack's workers: {}", all(&o));
    let o = plan_check_again(&existing, Some(&settings), &at, &out);
    assert_eq!(worker_lines(&o), Vec::<String>::new(), "an existing stack's workers: {}", all(&o));

    let doc_without = |id: &str, f: &dyn Fn(&mut Value)| {
        let mut d = worker_trust(&anchor_arn, id);
        f(&mut d);
        json!(d.to_string())
    };
    let swapped = format!("aws:rolesanywhere/profile:Profile ai-env-workers: roleArns[0] {} is not {}", role_arn("worker-b"), role_arn("worker-a"));
    let mut cases: Vec<(Vec<&str>, Vec<Value>, Option<&Value>)> = vec![];
    // The trust: without its subject's CN, through any anchor, unknown while the anchor exists, or known while it is
    // created (and so built from no anchor).
    let no_cn = doc_without("worker-a", &|d| {
        d["Statement"][0]["Condition"]["StringEquals"].as_object_mut().unwrap().remove("aws:PrincipalTag/x509Subject/CN");
    });
    cases.push((
        vec!["aws:iam/role:Role ai-env-worker-worker-a: assumeRolePolicy is not policies.ts workerTrustPolicy(); a statement differs"],
        edit(&existing, role_ty, &role("worker-a"), &|s| s["newState"]["inputs"]["assumeRolePolicy"] = no_cn.clone()),
        Some(&settings),
    ));
    let any_anchor = doc_without("worker-b", &|d| d["Statement"][0]["Condition"]["ArnEquals"]["aws:SourceArn"] = json!(format!("arn:aws:rolesanywhere:eu-central-1:{ACCOUNT}:trust-anchor/*")));
    cases.push((
        vec!["aws:iam/role:Role ai-env-worker-worker-b: assumeRolePolicy is not policies.ts workerTrustPolicy(); a statement differs"],
        edit(&existing, role_ty, &role("worker-b"), &|s| s["newState"]["inputs"]["assumeRolePolicy"] = any_anchor.clone()),
        Some(&settings),
    ));
    cases.push((
        vec!["aws:iam/role:Role ai-env-worker-worker-a: assumeRolePolicy is unknown on a same step whose inputs all exist: cannot prove it is workerTrustPolicy()"],
        edit(&existing, role_ty, &role("worker-a"), &|s| s["newState"]["inputs"]["assumeRolePolicy"] = json!(UNKNOWN)),
        Some(&settings),
    ));
    let literal = json!(worker_trust("*", "worker-a").to_string());
    cases.push((
        vec![
            "aws:iam/role:Role ai-env-worker-worker-a: assumeRolePolicy does not depend on aws:rolesanywhere/trustAnchor:TrustAnchor::ai-env-workers",
            "aws:iam/role:Role ai-env-worker-worker-a: assumeRolePolicy is known while the trust anchor's ARN is not (a create step)",
        ],
        edit(&fresh, role_ty, &role("worker-a"), &|s| {
            s["newState"]["inputs"]["assumeRolePolicy"] = literal.clone();
            s["newState"]["propertyDependencies"] = json!({});
        }),
        Some(&settings),
    ));
    // The inline policy: widened to every worker's config, without its address Deny, or on the other worker's role.
    let widened = json!(worker_policy("*", &cidrs("worker-b")).to_string());
    cases.push((
        vec!["aws:iam/rolePolicy:RolePolicy ai-env-worker-worker-b: policy is not policies.ts workerRolePolicy(); a statement differs"],
        edit(&fresh, policy_ty, &role("worker-b"), &|s| s["newState"]["inputs"]["policy"] = widened.clone()),
        Some(&settings),
    ));
    let anywhere = json!(worker_policy("worker-a", &[]).to_string());
    cases.push((
        vec!["aws:iam/rolePolicy:RolePolicy ai-env-worker-worker-a: policy is not policies.ts workerRolePolicy(); missing OnlyFromTheHost"],
        edit(&existing, policy_ty, &role("worker-a"), &|s| s["newState"]["inputs"]["policy"] = anywhere.clone()),
        Some(&settings),
    ));
    cases.push((
        vec!["aws:iam/rolePolicy:RolePolicy ai-env-worker-worker-a: role depends on aws:iam/role:Role::ai-env-worker-worker-b, expected aws:iam/role:Role::ai-env-worker-worker-a"],
        edit(&existing, policy_ty, &role("worker-a"), &|s| {
            s["newState"]["inputs"]["role"] = json!(role("worker-b"));
            s["newState"]["propertyDependencies"] = json!({"role": [urn(role_ty, &role("worker-b"))]});
        }),
        Some(&settings),
    ));
    // The profile: another role beside the workers', the workers' swapped, its list unknown with no role created, by URN
    // another role, an hour, a session policy.
    let relay_arn = format!("arn:aws:iam::{ACCOUNT}:role/ai-env-relay");
    cases.push((
        vec!["aws:rolesanywhere/profile:Profile ai-env-workers: roleArns ", "is not exactly the workers' roles"],
        edit(&existing, WORKERS_PROFILE, "ai-env-workers", &|s| s["newState"]["inputs"]["roleArns"] = json!([role_arn("worker-a"), role_arn("worker-b"), relay_arn])),
        Some(&settings),
    ));
    cases.push((
        vec![swapped.as_str()],
        edit(&existing, WORKERS_PROFILE, "ai-env-workers", &|s| s["newState"]["inputs"]["roleArns"] = json!([role_arn("worker-b"), role_arn("worker-a")])),
        Some(&settings),
    ));
    cases.push((
        vec!["aws:rolesanywhere/profile:Profile ai-env-workers: roleArns is unknown while no worker role is created or replaced"],
        edit(&existing, WORKERS_PROFILE, "ai-env-workers", &|s| s["newState"]["inputs"]["roleArns"] = json!(UNKNOWN)),
        Some(&settings),
    ));
    cases.push((
        vec!["aws:rolesanywhere/profile:Profile ai-env-workers: roleArns depends on aws:iam/role:Role::ai-env-relay, aws:iam/role:Role::ai-env-worker-worker-a, aws:iam/role:Role::ai-env-worker-worker-b, expected"],
        edit(&fresh, WORKERS_PROFILE, "ai-env-workers", &|s| {
            s["newState"]["propertyDependencies"]["roleArns"].as_array_mut().unwrap().push(json!(urn(role_ty, "ai-env-relay")));
        }),
        Some(&settings),
    ));
    cases.push((
        vec!["workers profile durationSeconds: 3600, expected 900"],
        edit(&existing, WORKERS_PROFILE, "ai-env-workers", &|s| s["newState"]["inputs"]["durationSeconds"] = json!(3600)),
        Some(&settings),
    ));
    cases.push((
        vec!["aws:rolesanywhere/profile:Profile ai-env-workers: input sessionPolicy must be unset"],
        edit(&existing, WORKERS_PROFILE, "ai-env-workers", &|s| s["newState"]["inputs"]["sessionPolicy"] = json!("{}")),
        Some(&settings),
    ));
    // The anchor: another CA's certificate, a private CA, disabled, with notification settings, an id not AWS's.
    cases.push((
        vec!["aws:rolesanywhere/trustAnchor:TrustAnchor ai-env-workers: source.sourceData.x509CertificateData is not config/t.relay-ca.pem (relayCaPem), the relay CA's certificate"],
        edit(&existing, TRUST_ANCHOR, "ai-env-workers", &|s| s["newState"]["inputs"]["source"]["sourceData"]["x509CertificateData"] = json!(other)),
        Some(&settings),
    ));
    cases.push((
        vec![
            "workers trust anchor sourceType: \"AWS_ACM_PCA\", expected \"CERTIFICATE_BUNDLE\"",
            "aws:rolesanywhere/trustAnchor:TrustAnchor ai-env-workers: source.sourceData.acmPcaArn must be unset (the relay CA's certificate alone)",
        ],
        edit(&existing, TRUST_ANCHOR, "ai-env-workers", &|s| {
            s["newState"]["inputs"]["source"] = json!({"sourceType": "AWS_ACM_PCA", "sourceData": {"acmPcaArn": "arn:aws:acm-pca:eu-central-1:123456789012:certificate-authority/x"}});
        }),
        Some(&settings),
    ));
    cases.push((vec!["workers trust anchor enabled: false, expected true"], edit(&existing, TRUST_ANCHOR, "ai-env-workers", &|s| s["newState"]["inputs"]["enabled"] = json!(false)), Some(&settings)));
    cases.push((
        vec!["aws:rolesanywhere/trustAnchor:TrustAnchor ai-env-workers: input notificationSettings must be unset"],
        edit(&existing, TRUST_ANCHOR, "ai-env-workers", &|s| s["newState"]["inputs"]["notificationSettings"] = json!([{"event": "CA_CERTIFICATE_EXPIRY", "threshold": 1}])),
        Some(&settings),
    ));
    cases.push((
        vec!["aws:rolesanywhere/trustAnchor:TrustAnchor ai-env-workers: its id \"anchor-1\" is not a trust anchor id"],
        edit(&existing, TRUST_ANCHOR, "ai-env-workers", &|s| s["oldState"]["id"] = json!("anchor-1")),
        Some(&settings),
    ));
    // Their order: created before the policies that let the deployer make them and ops push the configs.
    cases.push((
        vec!["aws:rolesanywhere/trustAnchor:TrustAnchor ai-env-workers: a create step that does not depend on aws:iam/policy:Policy::ai-env-deploy-dns"],
        edit(&fresh, TRUST_ANCHOR, "ai-env-workers", &|s| s["newState"]["dependencies"] = json!([urn("aws:iam/policy:Policy", "ai-env-ops")])),
        Some(&settings),
    ));
    cases.push((
        vec!["aws:rolesanywhere/profile:Profile ai-env-workers: a create step that does not depend on aws:iam/policy:Policy::ai-env-deploy-dns, aws:iam/policy:Policy::ai-env-ops"],
        edit(&fresh, WORKERS_PROFILE, "ai-env-workers", &|s| s["newState"]["dependencies"] = json!([urn(role_ty, &role("worker-a")), urn(role_ty, &role("worker-b"))])),
        Some(&settings),
    ));
    // A worker that the settings do not name; the workers in a plan without settings, with none in them, or with wrong ones.
    let mut third = existing.clone();
    third.push(create(role_ty, &role("worker-c")));
    cases.push((vec!["aws:iam/role:Role: not in the stack inventory: ai-env-worker-worker-c"], third, Some(&settings)));
    cases.push((
        vec![
            "ai-env:settings: the plan's config does not have it",
            "aws:rolesanywhere/trustAnchor:TrustAnchor: not in the stack inventory: ai-env-workers",
            "aws:rolesanywhere/profile:Profile: not in the stack inventory: ai-env-workers",
        ],
        existing.clone(),
        None,
    ));
    cases.push((vec!["aws:iam/role:Role: not in the stack inventory: ai-env-worker-worker-a, ai-env-worker-worker-b"], existing.clone(), Some(&no_workers)));
    let gone = settings_with(json!({"workers": two, "relayCaPem": "config/gone.pem"}));
    cases.push((vec!["ai-env:settings.relayCaPem: ", "gone.pem not found: ai-env relay ca >"], existing.clone(), Some(&gone)));

    for (wants, steps, stack) in &cases {
        let o = plan_check_again(steps, *stack, &at, &out);
        assert_eq!(o.status.code(), Some(1), "{wants:?}: {}", all(&o));
        for want in wants {
            assert!(stderr(&o).contains(want), "want {want}: {}", worker_lines(&o).join("\n"));
        }
    }
}
