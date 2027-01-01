//! The new relay's boot files as the program renders them (infra/relay-spec.ts, with infra/'s own tsc and node), and its
//! scripts run against a server in a folder. macOS only, as the infra tests of ai-env-cli are: the Linux job installs no
//! npm package.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::OnceLock;

use ai_env_relay::config::Config;
use ai_env_relay::messenger::settings::Wanted;
use ai_env_relay::net::Caller;
use serde_json::{json, Value};

const RELAY: &str = "2001:db8:0:2::20";
const BASTION: &str = "2001:db8:0:9::17";
/// The private face, for MicroVMs with IPv6.
pub(super) const PRIVATE: &str = "[2001:db8:0:2::20]:7443";
const VMS: &str = "2001:db8:0:1::/64";
const VMS4: &str = "10.42.1.0/24";
const RESOLVERS: [&str; 2] = ["2001:db8:53::1", "2001:db8:53::2"];
const ACCOUNT: &str = "123456789012";
pub(super) const BUCKET: &str = "ai-env-artifacts-0123456";
pub const REGION: &str = "eu-central-1";
/// Of the server's administrator.
const HOME: &str = "/root";

pub(super) fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").canonicalize().unwrap()
}

pub(super) fn text(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

pub(super) fn executable(p: &Path, body: &str) {
    std::fs::write(p, body).unwrap();
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

pub(super) fn done(cmd: &mut Command, what: &str) -> Output {
    let o = cmd.stdin(Stdio::null()).output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(o.status.success(), "{what}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    o
}

/// relay-spec.ts and what it imports, compiled once for all tests of this program.
fn compiled() -> &'static Path {
    static OUT: OnceLock<PathBuf> = OnceLock::new();
    OUT.get_or_init(|| {
        let infra = repo().join("infra");
        let tsc = infra.join("node_modules/.bin/tsc");
        assert!(tsc.exists(), "{} is missing: make infra-install", tsc.display());
        let out = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("deploy-tsc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        done(
            Command::new(&tsc)
                .args(["--strict", "--target", "es2022", "--module", "commonjs", "--moduleResolution", "node", "--types", "node", "--rootDir", ".", "--outDir"])
                .arg(&out)
                .arg("relay-spec.ts")
                .current_dir(&infra)
                .env_remove("NODE_USE_SYSTEM_CA"),
            "tsc",
        );
        out
    })
}

/// What `body` prints as JSON. It finds the module as `rs`, the settings as `cfg`, infra/relay as `dir`, and `input`.
pub(super) fn node(body: &str, input: &Value) -> Value {
    let prelude = format!(
        "const path = require('path'); const out = {:?}, infra = {:?}, input = JSON.parse(process.env.INPUT);\n\
         const rs = require(path.join(out, 'relay-spec.js')), dir = path.join(infra, 'relay');\n\
         const cfg = {{ ...require(path.join(infra, 'egress-config.json')), relayPrivateIp: '10.42.2.20', relayResolvers6: {} }};\n",
        compiled().display().to_string(),
        repo().join("infra").display().to_string(),
        json!(RESOLVERS)
    );
    let o = done(
        Command::new("node").arg("-e").arg(format!("{prelude}{body}")).env("INPUT", input.to_string()).env("AI_ENV_REPO_ROOT", repo()).env_remove("NODE_USE_SYSTEM_CA"),
        "node",
    );
    serde_json::from_slice(&o.stdout).unwrap()
}

/// The network of a stack: with IPv6 for the MicroVMs or without, with a bastion or without.
pub(super) fn network(ipv6: bool, bastion: bool) -> Value {
    let mut net = json!({ "address6": RELAY, "vmNetwork": if ipv6 { "DualStack" } else { "IPv4" }, "vmCidr": if ipv6 { VMS } else { VMS4 } });
    if bastion {
        net["bastion6"] = json!(BASTION);
    }
    net
}

/// The files for `net`, with the messenger or without, and the user data as `userData`.
pub(super) fn rendered(net: &Value, messenger: bool) -> Value {
    node(
        "const files = rs.renderRelayFiles(cfg, input.region, input.net, dir, undefined, input.account ?? undefined);\n\
         console.log(JSON.stringify({ ...files, userData: rs.renderRelayUserData(input.bucket, files, input.region, cfg.relayResolvers6, dir) }));",
        &json!({ "region": REGION, "net": net, "account": if messenger { json!(ACCOUNT) } else { Value::Null }, "bucket": BUCKET }),
    )
}

/// What the boot script writes at `path` with `cat`.
fn written(boot: &str, path: &str) -> String {
    let head = format!("cat > {path} <<'");
    let at = boot.find(&head).unwrap_or_else(|| panic!("no {head}")) + head.len();
    let (delimiter, rest) = boot[at..].split_once("'\n").unwrap();
    rest[..rest.find(&format!("\n{delimiter}\n")).unwrap() + 1].to_string()
}

/// relay.env, by the boot script's own statement.
fn relay_env(boot: &str) -> Vec<(String, String)> {
    let from = boot.find("printf '%s\\n' 'AI_ENV_RELAY_PUBLIC_ADDR=").unwrap();
    let (statement, _) = boot[from..].split_once(" > /etc/ai-env-relay/relay.env\n").unwrap();
    let o = done(Command::new("/bin/bash").arg("-c").arg(statement), "relay.env");
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), &o.stdout).unwrap();
    Config::read_env_file(file.path()).unwrap()
}

/// The statements of an nftables file: no comment, no blank.
fn statements(nft: &str) -> Vec<&str> {
    nft.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
}

/// For each kind of network: the relay takes its settings without a warning, listens where it should and admits whom it
/// should, and the kernel's list says the same.
#[test]
fn the_rendered_files_fit_each_network() {
    for (ipv6, bastion, messenger) in [(true, true, true), (false, true, true), (true, false, true), (true, true, false), (false, false, false)] {
        let what = format!("ipv6 {ipv6}, bastion {bastion}, messenger {messenger}");
        let files = rendered(&network(ipv6, bastion), messenger);
        let boot = files["boot"].as_str().unwrap();
        let (cfg, warnings) = Config::from_vars(relay_env(boot)).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(warnings.is_empty(), "{what}: {warnings:?}");
        assert_eq!(cfg.public_addr.to_string(), format!("[{RELAY}]:443"), "{what}");
        let private = if ipv6 { PRIVATE.to_string() } else { "10.42.2.20:7443".to_string() };
        assert_eq!(cfg.private_addr.to_string(), private, "{what}");
        let of = |ip: &str| cfg.callers.of(ip.parse::<IpAddr>().unwrap());
        assert_eq!(of(BASTION), bastion.then_some(Caller::Bastion), "{what}");
        assert_eq!(of("2001:db8:0:9::18"), None, "{what}: the bastion's neighbour");
        assert_eq!((of("2001:db8:0:1::5"), of("10.42.1.5")), (ipv6.then_some(Caller::Inside), (!ipv6).then_some(Caller::Inside)), "{what}");
        match &cfg.messenger {
            Wanted::Yes(s) if messenger => {
                assert_eq!(s.addr.to_string(), if ipv6 { format!("[{RELAY}]:8443") } else { "[::]:8443".to_string() }, "{what}: one socket for the bastion and the MicroVMs");
                assert_eq!(s.bucket, format!("ai-env-messenger-{ACCOUNT}"));
            }
            Wanted::No if !messenger => {}
            other => panic!("{what}: {other:?}"),
        }

        let peers = written(boot, "/etc/ai-env-relay/peers.nft");
        assert_eq!(files["peersNft"], json!(peers));
        let elements = if bastion { format!(" elements = {{ {BASTION} }}") } else { String::new() };
        let inside = if ipv6 { format!("ip6 saddr {VMS}") } else { format!("ip saddr {VMS4}") };
        assert_eq!(
            statements(&peers),
            [
                "table inet ai_env_relay_peers",
                "delete table inet ai_env_relay_peers",
                "table inet ai_env_relay_peers {",
                &format!("set bastion {{ type ipv6_addr;{elements} }}"),
                "chain input {",
                "type filter hook input priority filter; policy accept;",
                "iif \"lo\" accept",
                "tcp flags & (syn | ack) != syn accept",
                "tcp dport { 443, 8443 } ip6 saddr @bastion accept",
                &format!("tcp dport {{ 7443, 8443 }} {inside} accept"),
                "tcp dport { 443, 7443, 8443 } counter drop",
                "}",
                "}",
            ],
            "{what}"
        );
        assert_eq!(written(boot, "/etc/ai-env-relay/guard.nft"), super::deploy("guard.nft"), "{what}");
        assert_eq!(written(boot, "/etc/systemd/system/ai-env-relay-guard.service"), super::deploy("ai-env-relay-guard.service"), "{what}: it loads both");
        let unit = written(boot, "/etc/systemd/system/ai-env-relay.service");
        assert_eq!(unit, super::deploy("ai-env-relay.service").replace("@PRIVATE_ADDR@", &private), "{what}");
        assert!(unit.lines().any(|l| l == "MemoryMax=512M") && unit.lines().any(|l| l == "MemorySwapMax=256M"));
    }
}

/// The parts of the boot script that prove a start, ship the proof and speak to AWS over IPv6, and the order of its steps.
#[test]
fn the_boot_script_starts_the_proof_last() {
    let files = rendered(&network(true, true), true);
    let boot = files["boot"].as_str().unwrap();
    let t = tempfile::tempdir().unwrap();
    for (name, body) in [("boot.sh", boot), ("user-data.sh", files["userData"].as_str().unwrap()), ("proof.sh", files["proof"].as_str().unwrap())] {
        std::fs::write(t.path().join(name), body).unwrap();
        done(Command::new("/bin/bash").arg("-n").arg(t.path().join(name)), name);
        assert!(!body.contains("@RESOLVERS@") && !body.contains("gai.conf"), "{name}");
    }
    let proof = text(&repo().join("infra/relay/proof.sh"));
    assert_eq!(written(boot, "/usr/local/sbin/ai-env-relay-proof"), proof);
    // The proof looks for the rule that closes the ports, whatever ports the config names.
    let peers = written(boot, "/etc/ai-env-relay/peers.nft");
    let closed: Vec<&str> = statements(&peers).into_iter().filter_map(|l| l.strip_suffix("drop")).collect();
    assert!(closed.len() == 1 && proof.contains(closed[0]), "proof.sh does not ask for {closed:?}");
    let lines: Vec<&str> = boot.lines().collect();
    let at = |want: &str| lines.iter().position(|l| *l == want).unwrap_or_else(|| panic!("no line {want}"));
    let start = at("systemctl start --no-block ai-env-relay-proof.service");
    let agent = lines.iter().position(|l| l.contains("amazon-cloudwatch-agent-ctl -a fetch-config")).unwrap();
    assert!(agent < start && at("systemctl enable --now ai-env-relay-reload.timer ai-env-relay-patch.timer logrotate.timer") < start);
    assert_eq!(at("systemctl enable ai-env-relay-proof.service") + 1, start, "for each later start, and now");
    assert_eq!(text(&repo().join("infra/relay/boot.sh")).lines().last(), Some(lines[start]), "only the messenger's part comes after it");
    assert!(at("systemctl daemon-reload") < start && at("chmod 0644 /etc/ai-env-relay/guard.nft /etc/ai-env-relay/peers.nft") < start);

    let unit = super::unit(&written(boot, "/etc/systemd/system/ai-env-relay-proof.service"));
    let resolvers = format!("\"RESOLVERS={} {}\"", RESOLVERS[0], RESOLVERS[1]);
    for (section, key, value) in [
        ("Unit", "After", "network-online.target"),
        ("Service", "Type", "oneshot"),
        ("Service", "EnvironmentFile", "/etc/ai-env-relay/reload.env"),
        ("Service", "Environment", &resolvers),
        ("Service", "ExecStart", "/usr/local/sbin/ai-env-relay-proof"),
        ("Service", "TimeoutStartSec", "900"),
        ("Install", "WantedBy", "multi-user.target"),
    ] {
        assert_eq!(super::value(&unit, section, key), [value], "{key}");
    }
    assert!(!unit.iter().any(|(_, k, _)| k == "User"), "root's");

    let cw: Value = serde_json::from_str(&written(boot, "/etc/ai-env-relay/cloudwatch-agent.json")).unwrap();
    assert_eq!(cw["agent"], json!({ "run_as_user": "cwagent", "use_dualstack_endpoint": true }));
    let shipped: BTreeMap<&str, &str> =
        cw["logs"]["logs_collected"]["files"]["collect_list"].as_array().unwrap().iter().map(|f| (f["log_stream_name"].as_str().unwrap(), f["file_path"].as_str().unwrap())).collect();
    assert_eq!(shipped["{instance_id}/proof"], "/var/log/ai-env-relay/proof.log");
    assert_eq!(shipped.len(), 7, "five of the relay's, two of the messenger's: {shipped:?}");
}

/// The relay's subnet has no way to an IPv4 address but the endpoints of S3 and DynamoDB, so nothing here may name another
/// service as it is found under amazonaws.com.
#[test]
fn only_s3_and_dynamodb_keep_their_ipv4_names() {
    let files = rendered(&network(true, true), true);
    let boot = files["boot"].as_str().unwrap();
    let all = [files["userData"].as_str().unwrap(), boot, files["reload"].as_str().unwrap(), files["cwAgent"].as_str().unwrap()].concat();
    let named: Vec<&str> = all.lines().filter(|l| l.contains("amazonaws")).map(str::trim).collect();
    let (region, service) = ("%s", "%s");
    let reload = format!("\"--endpoint-url\", \"https://s3.{region}.amazonaws.com\" % region, download], 120, BINARY_MAX + 1)");
    let of = |start: &str| named.iter().filter(|l| l.starts_with(start)).count();
    assert_eq!((named.len(), named.iter().filter(|l| **l == reload).count()), (4, 1), "{named:#?}");
    assert_eq!((of("until timeout 60 aws s3api get-object "), of("names = {s: \"com.amazonaws.%s.%s\" % (run.region, s) for s in (\"s3\", \"dynamodb\")}"), of("host = \"%s.%s.amazonaws.com\" % (service, run.region)")), (1, 1, 1), "{named:#?}");
    for (what, line) in [("SSM", format!("\"https://ssm.{region}.api.aws\" % region")), ("EC2 and STS", format!("\"https://{service}.{region}.api.aws\" % (service, run.region)"))] {
        assert_eq!(all.matches(&line).count(), 1, "{what}: {line}");
    }
}

/// Every slip that would leave a port open, a caller out or a file cut short stops the render.
#[test]
fn a_render_refuses_what_would_open_or_close_the_wrong_thing() {
    let t = tempfile::tempdir().unwrap();
    let copy = |name: &str, file: &str, from: &str, to: &str| -> (Value, PathBuf) {
        let mut dirs = vec![];
        for (part, source) in [("relay", "infra/relay"), ("deploy", "crates/ai-env-relay/deploy")] {
            let dir = t.path().join(name).join(part);
            std::fs::create_dir_all(&dir).unwrap();
            for e in std::fs::read_dir(repo().join(source)).unwrap().flatten().filter(|e| e.path().is_file()) {
                std::fs::copy(e.path(), dir.join(e.file_name())).unwrap();
            }
            dirs.push(dir);
        }
        let path = dirs.iter().map(|d| d.join(file)).find(|p| p.exists()).unwrap();
        let old = text(&path);
        assert!(old.contains(from), "{name}: {file} has no {from:?}");
        std::fs::write(&path, old.replacen(from, to, 1)).unwrap();
        (json!({ "dir": dirs[0], "deploy": dirs[1], "net": network(true, true) }), path)
    };
    let mut cases: Vec<(String, Value, String)> = vec![];
    for (name, file, line) in [
        ("closed-port", "peers.nft", "tcp dport { 443, @RELAY_PORT@, 8443 } counter drop"),
        ("bastion-rule", "peers.nft", "tcp dport { 443, 8443 } ip6 saddr @bastion accept"),
        ("peers-loaded", "ai-env-relay-guard.service", "ExecStart=/usr/sbin/nft -f /etc/ai-env-relay/peers.nft"),
        ("memory", "ai-env-relay.service", "MemoryMax=512M"),
    ] {
        let (case, path) = copy(name, file, line, "");
        cases.push((name.into(), case, format!("{}: the line \"{}\" is missing", path.display(), line.replace("@RELAY_PORT@", "7443"))));
    }
    for (name, file, token) in [("no-vms", "peers.nft", "VM_NETWORK"), ("no-bastion", "peers.nft", "BASTION"), ("no-peers", "boot.sh", "PEERS_NFT"), ("no-settings", "boot.sh", "MORE_SETTINGS"), ("no-proof", "boot.sh", "PROOF_SH")] {
        let (case, path) = copy(name, file, &format!("@{token}@"), "");
        cases.push((name.into(), case, format!("{}: the placeholder(s) @{token}@ are missing", path.display())));
    }
    for (name, file, line) in [("proof-delimiter", "proof.sh", "# AIENV_RELAY_PROOF_EOF\n"), ("peers-delimiter", "peers.nft", "# AIENV_RELAY_UNIT_EOF\n")] {
        let (case, path) = copy(name, file, "\n", &format!("\n{line}"));
        cases.push((name.into(), case, format!("{} contains {}", path.display(), line.trim_start_matches("# ").trim_end())));
    }
    let here = json!({ "dir": repo().join("infra/relay"), "deploy": repo().join("crates/ai-env-relay/deploy") });
    for (name, key, value) in [
        ("relay-ipv4", "address6", json!("192.0.2.1")),
        ("bastion-network", "bastion6", json!("2001:db8:0:9::/64")),
        ("bastion-ipv4", "bastion6", json!("192.0.2.1")),
        ("bastion-empty", "bastion6", json!("")),
        ("relay-anywhere", "address6", json!("::")),
        ("relay-zone", "address6", json!("fe80::1%eth0")),
        ("relay-link-local", "address6", json!("fe80::1")),
        ("bastion-zone", "bastion6", json!("2001:db8:0:9::17%eth0")),
        ("bastion-mapped", "bastion6", json!("::ffff:192.0.2.1")),
        ("bastion-loopback", "bastion6", json!("::1")),
        ("vms-everybody", "vmCidr", json!("::/0")),
        ("vms-everybody-64", "vmCidr", json!("::/64")),
        ("vms-no-prefix-length", "vmCidr", json!("2001:db8:0:1::/999")),
        ("vms-wider", "vmCidr", json!("2001:db8::/56")),
        ("vms-host", "vmCidr", json!("2001:db8:0:1::5/64")),
        ("vms-smaller", "vmCidr", json!("2001:db8:0:1:5::/64")),
        ("vms-link-local", "vmCidr", json!("fe80::/64")),
        ("vms-other-family", "vmCidr", json!(VMS4)),
        ("vms-no-length", "vmCidr", json!("2001:db8:0:1::")),
        ("vms-list", "vmCidr", json!("2001:db8:0:1::/64, ::/0")),
        ("vms-ipv6-in-the-fallback", "vmNetwork", json!("IPv4")),
    ] {
        let mut case = here.clone();
        case["net"] = network(true, true);
        case["net"][key] = value;
        cases.push((name.into(), case, "the relay's network: ".to_string()));
    }
    // In the fallback nothing but the config's own network.
    for (name, vms) in [("vms4-everybody", "0.0.0.0/0"), ("vms4-wider", "10.42.0.0/16"), ("vms4-other", "10.42.2.0/24"), ("vms4-host", "10.42.1.5/24")] {
        let mut case = here.clone();
        case["net"] = network(false, true);
        case["net"]["vmCidr"] = json!(vms);
        cases.push((name.into(), case, format!("the relay's network: {vms:?} is not the MicroVMs' network {VMS4}")));
    }
    let list: Vec<Value> = cases.iter().map(|(_, case, _)| case.clone()).collect();
    let got = node(
        "console.log(JSON.stringify(input.map((c) => { try { rs.renderRelayFiles(cfg, 'eu-central-1', c.net, c.dir, c.deploy); return ''; } catch (e) { return e.message; } })));",
        &json!(list),
    );
    for ((name, _, want), message) in cases.iter().zip(got.as_array().unwrap()) {
        assert!(message.as_str().unwrap().starts_with(want), "{name}: {message}\nnot {want}");
    }
    let resolvers = node(
        "const pin = rs.relayBootPin('a boot script');\n\
         console.log(JSON.stringify(input.map((r) => { try { rs.renderRelayUserData('ai-env-artifacts-0', pin, 'eu-central-1', r, dir); return ''; } catch (e) { return e.message; } })));",
        &json!([
            RESOLVERS,
            ["192.0.2.1", "192.0.2.2"],
            [RESOLVERS[0]],
            [RESOLVERS[0], RESOLVERS[0]],
            [RESOLVERS[0], "2001:db8::1'; true #"],
            [RESOLVERS[0], "2001:db8::1%eth0"],
            [RESOLVERS[0], "::ffff:192.0.2.1"],
            [RESOLVERS[0], "::"],
            ["::1", RESOLVERS[1]],
            [RESOLVERS[0], "fe80::1"]
        ]),
    );
    let resolvers: Vec<bool> = resolvers.as_array().unwrap().iter().map(|m| m.as_str().unwrap().contains("are not two public IPv6 addresses")).collect();
    assert_eq!(resolvers, [false, true, true, true, true, true, true, true, true, true]);
}

/// The user data in a folder: every path of the system rewritten into `sys/`, and stand-ins for the programs that touch it.
struct FirstBoot {
    t: tempfile::TempDir,
    script: PathBuf,
}

impl FirstBoot {
    /// aws keeps what the name servers' file held when it was called, the first program here that looks up a name; its first
    /// `FAILS` calls fail. The clock is a file that only sleep moves.
    const STAND_INS: [(&'static str, &'static str); 9] = [
        ("dd", "for a in \"$@\"; do case $a in of=*) : > \"${a#of=}\" ;; esac; done\n"),
        ("mkswap", ""),
        ("swapon", ""),
        ("systemctl", "[ \"$1\" != \"${FAIL_VERB:-}\" ] || exit 5\n[ \"$1\" != restart ] || cp \"$W/sys/etc/amazon/ssm/amazon-ssm-agent.json\" \"$W/agent.at-restart\"\n"),
        ("aws", "cp \"$W/sys/etc/resolv.conf\" \"$W/resolv.at-aws\"\n[ \"$(grep -c '^aws ' \"$W/calls\")\" -gt \"${FAILS:-0}\" ] || { echo 'Could not connect to the endpoint URL' >&2; exit 255; }\nfor out in \"$@\"; do :; done\ncat \"$W/object\" > \"$out\"\n"),
        ("sleep", "echo $(($(cat \"$W/clock\") + $1)) > \"$W/clock\"\n"),
        ("date", "cat \"$W/clock\"\n"),
        ("timeout", "shift\nexec \"$@\"\n"),
        ("sha256sum", "exec /usr/bin/python3 -I -c 'import hashlib, sys; print(hashlib.sha256(open(sys.argv[1], \"rb\").read()).hexdigest() + \"  \" + sys.argv[1])' \"$1\"\n"),
    ];

    fn new() -> FirstBoot {
        FirstBoot::with("echo ran >> \"$W/calls\"\n")
    }

    /// The boot object is `object`, never boot.sh.
    fn with(object: &str) -> FirstBoot {
        let t = tempfile::tempdir().unwrap();
        let w = t.path().canonicalize().unwrap();
        for d in ["bin", "sys/root", "sys/etc/amazon/ssm", "sys/run/systemd/resolve"] {
            std::fs::create_dir_all(w.join(d)).unwrap();
        }
        std::fs::write(w.join("object"), object).unwrap();
        let data = node("console.log(JSON.stringify(rs.renderRelayUserData(input.bucket, rs.relayBootPin(input.object), input.region, cfg.relayResolvers6, dir)));", &json!({ "bucket": BUCKET, "object": object, "region": REGION }));
        let mut script = data.as_str().unwrap().to_string();
        for path in ["/etc/", &format!("{HOME}/"), "/swapfile"] {
            script = script.replace(path, &format!("{}{path}", w.join("sys").display()));
        }
        // What is left of the system: the shell, two devices (the stand-in for dd opens neither), and S3's name.
        let mut rest = script.replace(&w.display().to_string(), "").replace(&format!("https://s3.{REGION}.amazonaws.com"), "").replace("s3://", "");
        for known in ["#!/bin/bash", "exec /bin/bash", "/dev/null", "if=/dev/zero", "/sys/etc/", "amazon/ssm/", &format!("/sys{HOME}/"), "/sys/swapfile", "relay/ai-env-relay-boot-", &format!("{BUCKET}/")] {
            rest = rest.replace(known, "");
        }
        assert!(!rest.contains('/'), "a path of the system that this test does not rewrite:\n{rest}");
        std::fs::write(w.join("user-data.sh"), script).unwrap();
        for (name, body) in Self::STAND_INS {
            executable(&w.join("bin").join(name), &format!("#!/bin/sh\necho \"{name} $*\" >> \"$W/calls\"\n{body}"));
        }
        std::fs::write(w.join("clock"), "1700000000\n").unwrap();
        std::fs::write(w.join("sys/etc/fstab"), "").unwrap();
        // As AL2023 has them: a link to systemd-resolved's file, and the agent's template beside the file that is not there.
        std::fs::write(w.join("sys/run/systemd/resolve/resolv.conf"), "nameserver 192.0.2.53\n").unwrap();
        symlink(w.join("sys/run/systemd/resolve/resolv.conf"), w.join("sys/etc/resolv.conf")).unwrap();
        std::fs::write(w.join("sys/etc/amazon/ssm/amazon-ssm-agent.json.template"), r#"{"Profile": {"ShareCreds": true}, "Agent": {"Region": "", "ContainerMode": false}}"#).unwrap();
        FirstBoot { script: w.join("user-data.sh"), t }
    }

    fn w(&self) -> PathBuf {
        self.t.path().canonicalize().unwrap()
    }

    /// One run: whether it ended well, what it said, and the first words of its calls in their order.
    fn run(&self, env: &[(&str, &str)]) -> (bool, String, Vec<String>) {
        let w = self.w();
        let _ = std::fs::remove_file(w.join("calls"));
        let o = Command::new("/bin/bash")
            .arg(&self.script)
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", w.join("bin").display()))
            .env("W", &w)
            .envs(env.iter().copied())
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let sys = w.join("sys").display().to_string();
        let calls = text(&w.join("calls")).lines().map(|l| l.replace(&sys, "").split(' ').take(3).collect::<Vec<_>>().join(" ")).collect();
        (o.status.success(), String::from_utf8(o.stderr).unwrap(), calls)
    }
}

/// The swap, then the name servers, then the SSM agent, then the boot object, which runs.
#[test]
fn the_user_data_sets_the_resolvers_and_the_agent_before_the_boot_object() {
    let b = FirstBoot::new();
    let w = b.w();
    let (ok, err, calls) = b.run(&[]);
    assert!(ok && err.is_empty(), "{err}");
    let boot = ["systemctl mask --now", "systemctl restart amazon-ssm-agent.service", "timeout 60 aws", "aws s3api get-object"];
    let want: Vec<&str> = ["dd if=/dev/zero of=/swapfile.new", "mkswap /swapfile.new", "swapon --show=NAME --noheadings", "swapon /swapfile"].into_iter().chain(boot).collect();
    assert_eq!(calls.iter().filter(|c| !c.starts_with("sha256sum") && !c.starts_with("date") && *c != "ran").collect::<Vec<_>>(), want);
    assert_eq!(calls.last().unwrap(), "ran");
    let resolv = format!("nameserver {}\nnameserver {}\noptions timeout:2 attempts:3\n", RESOLVERS[0], RESOLVERS[1]);
    assert_eq!(text(&w.join("resolv.at-aws")), resolv, "there before the first lookup");
    let file = w.join("sys/etc/resolv.conf");
    assert!(std::fs::symlink_metadata(&file).unwrap().is_file() && text(&file) == resolv, "a file of its own, and no link");
    assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o644);
    assert_eq!(text(&w.join("sys/run/systemd/resolve/resolv.conf")), "nameserver 192.0.2.53\n", "nothing written through the link");
    let agent: Value = serde_json::from_str(&text(&w.join("agent.at-restart"))).unwrap();
    assert_eq!(agent, json!({ "Profile": { "ShareCreds": true }, "Agent": { "Region": REGION, "UseDualStackEndpoint": true, "ContainerMode": false } }), "the template with two settings, there before the restart");

    // Safe to run twice.
    let (ok, err, calls) = b.run(&[]);
    assert!(ok && err.is_empty() && calls.last().unwrap() == "ran", "{err}");
    assert_eq!(text(&file), resolv);
}

/// The relay needs neither the agent nor a systemd-resolved that can be stopped: the boot goes on, and says what is missing.
#[test]
fn a_fault_of_the_agent_or_of_resolved_does_not_stop_the_boot() {
    let b = FirstBoot::new();
    let missing = "ai-env-relay-user-data: the SSM agent was not set up for IPv6: no session can open\n";
    for (env, said) in [(("FAIL_VERB", "restart"), true), (("FAIL_VERB", "mask"), false)] {
        let (ok, err, calls) = b.run(&[env]);
        assert!(ok && calls.last().unwrap() == "ran", "{env:?}: {err}");
        assert_eq!(err.ends_with(missing), said, "{env:?}: {err}");
    }
    std::fs::remove_file(b.w().join("sys/etc/amazon/ssm/amazon-ssm-agent.json.template")).unwrap();
    let (ok, err, calls) = b.run(&[]);
    assert!(ok && calls.last().unwrap() == "ran" && err.ends_with(missing), "{err}");
}

/// The endpoint and the role's keys may need a moment: a fetch is tried again every 10 s, for 5 minutes. What an earlier run
/// left on the disk is not run then, nor an object with another hash than the pinned one. The boot script's own failure is the
/// user data's.
#[test]
fn the_user_data_runs_nothing_but_its_object() {
    let b = FirstBoot::new();
    let slept = |calls: &[String]| calls.iter().filter(|c| *c == "sleep 10").count();
    let (ok, err, calls) = b.run(&[("FAILS", "2")]);
    assert!(ok && calls.last().unwrap() == "ran" && slept(&calls) == 2, "{err}");
    let (ok, err, calls) = b.run(&[("FAILS", "1000")]);
    assert!(!ok && !calls.iter().any(|c| c == "ran") && err.ends_with(" could not be fetched in 5 minutes: nothing run\n"), "{err}");
    assert_eq!(slept(&calls), 30, "5 minutes");
    std::fs::write(b.w().join("object"), "echo wrong >> \"$W/calls\"\n").unwrap();
    let (ok, err, calls) = b.run(&[]);
    assert!(!ok && err.contains(", not the pinned ") && err.ends_with(": nothing run\n") && !calls.iter().any(|c| c == "ran" || c == "wrong"), "{err}");
    let b = FirstBoot::with("echo ran >> \"$W/calls\"; exit 7\n");
    let (ok, _, calls) = b.run(&[]);
    assert!(!ok && calls.last().unwrap() == "ran");
}
