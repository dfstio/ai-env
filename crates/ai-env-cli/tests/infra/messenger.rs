//! The messenger's part of the stack, offline (infra/messenger-spec.ts, messenger.ts, relay/messenger-aws.py and what the
//! other files add with MESSENGER=on): the switch, the IAM documents, the inventory, the relay's boot text, the root unit
//! that makes the encrypted swap, opens the guard and renews the keys, the egress guard and the plan check. The TypeScript
//! is compiled and run as tests/infra/relay.rs does it, whose helpers these tests use; the resources are the ones that
//! relay.ts makes under the Pulumi SDK's mocks. messenger-aws.py runs in a planted tree ([`Server`]) with fakes for every
//! program it calls. Nothing reaches AWS or the network; every key is random and made when a test asks for it.
use super::common::*;
use super::relay::*;
use super::relay_ipv6::{Stack, BASTION, BLOCK, PROGRAM};
use super::temp_values::{aws_secret, echoes, random_alnum, sts_key_id};
use ai_env_cli::bridge::egress::{VMS_HAVE_IPV6, VM_NETWORK};
use ai_env_cli::bridge::infra::Entrances;
use ai_env_relay::messenger::settings::Wanted;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const TABLE: &str = "arn:aws:dynamodb:eu-central-1:123456789012:table/ai-env-messenger";
const FILES: &str = "arn:aws:s3:::ai-env-messenger-123456789012";
const ROLE: &str = "arn:aws:iam::123456789012:role/ai-env-relay-messenger";
/// The S3 endpoint that print-policies names.
const VPC_ENDPOINT: &str = "vpce-0123456789abcdef0";
const GROUP: &str = "arn:aws:logs:eu-central-1:123456789012:log-group:/ai-env/messenger";

/// The printed document `name` of a stack with the messenger.
fn with_messenger(name: &str) -> Value {
    serde_json::from_str(pp(&["--messenger", "on", "--name", name]).trim()).unwrap()
}

/// `on`'s statements that `off` lacks, and none of `off`'s changed.
fn added(name: &str) -> Vec<Value> {
    let (off, on) = (document(name), with_messenger(name));
    let (off, on) = (off["Statement"].as_array().unwrap(), on["Statement"].as_array().unwrap());
    assert!(off.iter().all(|s| on.contains(s)), "{name}: a statement of the stack without the messenger changed");
    on.iter().filter(|s| !off.contains(s)).cloned().collect()
}

// ---- the switch, the documents, the inventory ----

/// One line of the stack's settings turns the messenger on; none, an empty one and `off` leave it out, and a misspelled
/// one is refused rather than read as off.
#[test]
fn one_line_of_the_settings_turns_the_messenger_on() {
    let r = node(
        "const ms = require(path.join(out, 'messenger-spec.js'));\n\
         const read = (env) => { try { return ms.messengerOn(env, 'config/dev.env'); } catch (e) { return e.message; } };\n\
         console.log(JSON.stringify([{}, { MESSENGER: '' }, { MESSENGER: 'off' }, { MESSENGER: 'on' }, { MESSENGER: 'yes' }, { MESSENGER: 'On' }].map(read)));",
        &[],
    );
    assert_eq!(r, json!([false, false, false, true, "config/dev.env: MESSENGER=yes is neither on nor off", "config/dev.env: MESSENGER=On is neither on nor off"]));
    let example = text(&infra().join("config/dev.env.example"));
    assert!(example.lines().any(|l| l == "#MESSENGER=on") && !example.lines().any(|l| l.starts_with("MESSENGER")), "off in the example settings");
}

/// The messenger's role: taken by the relay's role alone; its table and the two folders of its bucket, and no delete, list
/// or scan. The bucket's policy: nothing without TLS, no writer but that role, that role nowhere but at our S3
/// endpoint, no upload over an upload. The DynamoDB
/// endpoint: that role on that table. The S3 endpoint and the relay's role gain what the messenger needs, and lose nothing.
#[test]
fn the_messengers_documents_grant_its_table_and_its_two_folders_alone() {
    let principal = json!({"ArnEquals": {"aws:PrincipalArn": ROLE}});
    assert_eq!(
        with_messenger("messenger-trust")["Statement"],
        json!([{"Sid": "TheRelaysRole", "Effect": "Allow", "Principal": {"AWS": format!("arn:aws:iam::{ACCOUNT}:role/ai-env-relay")}, "Action": ["sts:AssumeRole"]}])
    );
    let table_rights = json!(["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:Query", "dynamodb:UpdateItem"]);
    let file_rights = json!(["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject"]);
    let folders = json!([format!("{FILES}/upload/*"), format!("{FILES}/record/*")]);
    assert_eq!(
        with_messenger("messenger")["Statement"],
        json!([
            {"Sid": "MessengerTable", "Effect": "Allow", "Action": table_rights, "Resource": [TABLE]},
            {"Sid": "MessengerObjects", "Effect": "Allow", "Action": file_rights, "Resource": folders, "Condition": {"StringEquals": {"s3:ResourceAccount": ACCOUNT}}},
        ])
    );
    assert_eq!(
        with_messenger("messenger-bucket")["Statement"],
        json!([
            {"Sid": "DenyWithoutTls", "Effect": "Deny", "Principal": "*", "Action": ["s3:*"], "Resource": [FILES, format!("{FILES}/*")], "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
            {"Sid": "DenyOtherWriters", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject"], "Resource": [format!("{FILES}/*")], "Condition": {"ArnNotEquals": {"aws:PrincipalArn": ROLE}}},
            {"Sid": "DenyTheMessengerElsewhere", "Effect": "Deny", "Principal": "*", "Action": file_rights, "Resource": [format!("{FILES}/*")],
                "Condition": {"ArnEquals": {"aws:PrincipalArn": ROLE}, "StringNotEquals": {"aws:SourceVpce": VPC_ENDPOINT}}},
            {"Sid": "DenyUploadsOverUploads", "Effect": "Deny", "Principal": "*", "Action": ["s3:PutObject"], "Resource": [format!("{FILES}/upload/*")], "Condition": {"Null": {"s3:if-none-match": "true"}}},
        ])
    );
    assert_eq!(
        with_messenger("messenger-endpoint")["Statement"],
        json!([{"Sid": "MessengerTableOfTheMessengerRole", "Effect": "Allow", "Principal": "*", "Action": table_rights, "Resource": [TABLE], "Condition": principal}])
    );
    assert_eq!(
        added("s3-endpoint"),
        [json!({"Sid": "MessengerObjectsOfTheMessengerRole", "Effect": "Allow", "Principal": "*", "Action": file_rights, "Resource": folders,
            "Condition": {"ArnEquals": {"aws:PrincipalArn": ROLE}, "StringEquals": {"s3:ResourceAccount": ACCOUNT}}})]
    );
    assert_eq!(
        added("relay"),
        [
            json!({"Sid": "TakeTheMessengerRole", "Effect": "Allow", "Action": ["sts:AssumeRole"], "Resource": [ROLE]}),
            json!({"Sid": "ReadAwsAddressRanges", "Effect": "Allow", "Action": ["ec2:DescribePrefixLists"], "Resource": ["*"]}),
            json!({"Sid": "WriteMessengerLogs", "Effect": "Allow", "Resource": [GROUP, format!("{GROUP}:*")], "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:DescribeLogStreams"]}),
        ]
    );
    for name in ["relay-trust", "runtime", "deploy", "deploy-egress", "deploy-dns", "deployer", "transcripts-bucket", "proxy", "operator"] {
        assert_eq!(added(name), Vec::<Value>::new(), "{name}: the same with the messenger");
    }
    let listed = pp(&[]);
    assert!(!listed.contains("\nmessenger"), "without the messenger none of its documents: {listed}");
}

/// ai-env-ops reads the messenger's log and table and writes under the partition key CONTROL alone: a request that names
/// another key, or none, is not covered. It gets no right to the files, which the deployer's key reads. The deployer makes
/// and deletes the parts, and writes no record; its rights to them are there without the messenger too, since the deploy
/// that takes the messenger away needs them.
#[test]
fn ops_controls_the_messenger_and_the_deployer_reads_the_files() {
    let ops = with_messenger("ops");
    let read = statement(&ops, "ReadMessenger");
    assert_eq!((list(&read["Resource"]), list(&read["Action"])), (vec![TABLE.to_string()], ["GetItem", "Query", "Scan"].map(|a| format!("dynamodb:{a}")).to_vec()));
    let write = statement(&ops, "ControlMessenger");
    assert_eq!((list(&write["Resource"]), list(&write["Action"])), (vec![TABLE.to_string()], ["PutItem", "UpdateItem"].map(|a| format!("dynamodb:{a}")).to_vec()));
    assert_eq!(write["Condition"], json!({"ForAllValues:StringEquals": {"dynamodb:LeadingKeys": "CONTROL"}, "Null": {"dynamodb:LeadingKeys": "false"}}));
    let logs = list(&statement(&ops, "ReadLogs")["Resource"]);
    assert!(logs.ends_with(&[GROUP.to_string(), format!("{GROUP}:*")]), "{logs:?}");
    let grants = |d: &Value, action: &str, resource: &str| {
        let allows = |s: &&Value| s["Effect"] == "Allow" && list(&s["Action"]).iter().any(|a| iam_match(a, action)) && list(&s["Resource"]).iter().any(|r| iam_match(r, resource));
        d["Statement"].as_array().unwrap().iter().any(|s| allows(&s))
    };
    let record = format!("{FILES}/record/x");
    for (action, resource) in [
        ("s3:GetObject", record.as_str()),
        ("s3:PutObject", &record),
        ("s3:ListBucket", FILES),
        ("dynamodb:DeleteItem", TABLE),
        ("dynamodb:BatchWriteItem", TABLE),
        ("dynamodb:DeleteTable", TABLE),
        ("sts:AssumeRole", ROLE),
    ] {
        assert!(!grants(&ops, action, resource), "ops: {action} on {resource}");
    }
    let without = document("ops").to_string();
    assert!(!without.contains("messenger"), "nothing of it without the messenger: {without}");

    let dns = document("deploy-dns");
    for action in ["dynamodb:CreateTable", "dynamodb:DeleteTable", "dynamodb:UpdateTimeToLive"] {
        assert!(grants(&dns, action, TABLE), "deployer: {action}");
    }
    for (action, resource) in [("s3:CreateBucket", FILES), ("s3:PutLifecycleConfiguration", FILES), ("s3:GetObject", &record), ("s3:DeleteObjectVersion", &record), ("logs:CreateLogGroup", GROUP)] {
        assert!(grants(&dns, action, resource), "deployer: {action}");
    }
    for name in ["deploy", "deploy-egress", "deploy-dns", "deployer"] {
        let d = document(name);
        for (action, resource) in [("s3:PutObject", record.as_str()), ("dynamodb:PutItem", TABLE), ("dynamodb:GetItem", TABLE), ("sts:AssumeRole", ROLE)] {
            assert!(!grants(&d, action, resource), "{name}: {action} on {resource}");
        }
    }
}

/// The messenger opens port 8443 of the private relay to the bastion and to the VMs, and to nobody else; the VMs get the one
/// rule out to it. Nothing else of the network changes but their network ACL's entry for it. With it the stack holds 15
/// resources more, in every mode and at every step; 14 where no bastion is named; without it none of them.
#[test]
fn the_messenger_adds_its_parts_and_three_rules() {
    let r = node(
        r#"const image = JSON.parse(fs.readFileSync(path.join(infra, 'image-config.json'), 'utf-8'));
const names = { imageName: String(image.imageName), logGroup: String(image.logGroup) };
const allow = spec.readAllowText(path.join(infra, 'proxy'));
const way = { entrances: 'done', bastion: JSON.parse(process.env.RT_BASTION) };
const flat = (inv) => [...inv].flatMap(([t, ns]) => ns.map((n) => `${t} ${n}`));
const more = (c, w) => {
  const off = flat(spec.stackInventory(c, names, { workers: [] }, false, w)), on = flat(spec.stackInventory(c, names, { workers: [] }, true, w));
  return { off: off.length + 1, lost: off.filter((x) => !on.includes(x)), more: on.filter((x) => !off.includes(x)).sort() };
};
const off = spec.egressSpec(cfg, false, way), on = spec.egressSpec(cfg, true, way);
const refused = (s) => { try { spec.assertEgressSpec(s, allow); return ''; } catch (e) { return e.message; } };
const added = (a, b) => b.filter((x) => !a.some((y) => JSON.stringify(x) === JSON.stringify(y)));
const rules = Object.fromEntries(Object.keys(on.securityGroups).map((k) => [k, added(off.securityGroups[k].rules, on.securityGroups[k].rules)]));
const entries = { ingress: added(off.nacl.ingress, on.nacl.ingress), egress: added(off.nacl.egress, on.nacl.egress) };
// The spec without what the messenger added to it.
const rest = (s) => {
  const { messenger, ...more } = JSON.parse(JSON.stringify(s));
  for (const k of Object.keys(rules)) more.securityGroups[k].rules = more.securityGroups[k].rules.filter((x) => x.port !== spec.MESSENGER_PORT);
  more.nacl.egress = more.nacl.egress.filter((x) => x.fromPort !== spec.MESSENGER_PORT);
  return JSON.stringify(more);
};
const rule = (direction, peer) => ({ direction, protocol: 'tcp', port: 8443, peer, description: 'x' });
console.log(JSON.stringify({
  finished: more(cfg, way), firewall: more({ ...cfg, dnsMode: 'firewall' }, way), both: more(cfg, { ...way, entrances: 'both' }), alone: more(cfg, { entrances: 'done' }),
  rules, entries, same: rest(on) === rest(off), on: refused(on), off: refused(off),
  port: refused(spec.egressSpec({ ...cfg, relayPort: 8443 }, true, way)),
  undeclared: spec.checkRule(cfg, 'private', rules.private[0], false, way),
  anyone: ['0.0.0.0/0', '::/0'].map((cidr) => spec.checkRule(cfg, 'private', rule('ingress', { cidr }), true, way) ?? ''),
  old: spec.checkRule(cfg, 'vm', rule('egress', { cidr: cfg.relayIp + '/32' }), true, way),
}));"#,
        &[("RT_BASTION", BASTION)],
    );
    let from_the_bastion = "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule ai-env-private-relay-from-bastion-tcp-8443";
    let for_the_vms = format!("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule ai-env-vm-egress-to-{}-tcp-8443", RELAY_FOR_VMS.trim_end_matches("/128").replace('/', "-"));
    let want = [
        "aws:cloudwatch/logGroup:LogGroup messenger-log-group",
        "aws:dynamodb/table:Table ai-env-messenger",
        "aws:ec2/vpcEndpoint:VpcEndpoint ai-env-messenger",
        "aws:iam/role:Role ai-env-relay-messenger",
        "aws:iam/rolePolicy:RolePolicy ai-env-relay-messenger",
        "aws:s3/bucket:Bucket ai-env-messenger",
        "aws:s3/bucketLifecycleConfiguration:BucketLifecycleConfiguration ai-env-messenger",
        "aws:s3/bucketOwnershipControls:BucketOwnershipControls ai-env-messenger",
        "aws:s3/bucketPolicy:BucketPolicy ai-env-messenger",
        "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock ai-env-messenger",
        "aws:s3/bucketServerSideEncryptionConfiguration:BucketServerSideEncryptionConfiguration ai-env-messenger",
        "aws:s3/bucketVersioning:BucketVersioning ai-env-messenger",
        for_the_vms.as_str(),
        "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule ai-env-private-relay-from-ai-env-vm-egress-tcp-8443",
        from_the_bastion,
    ];
    assert_eq!(want.len(), 15);
    for (step, off) in [("finished", 100), ("firewall", 105), ("both", 115)] {
        assert_eq!(r[step], json!({"off": off, "lost": [], "more": want}), "{step}");
    }
    assert_eq!(r["alone"], json!({"off": 98, "lost": [], "more": want.iter().filter(|w| **w != from_the_bastion).collect::<Vec<_>>()}), "a stack without a bastion");

    let bastion: Value = serde_json::from_str(BASTION).unwrap();
    let peers = |group: &str| -> Vec<Value> {
        let rules = r["rules"][group].as_array().unwrap();
        assert!(rules.iter().all(|x| (&x["protocol"], &x["port"]) == (&json!("tcp"), &json!(8443))), "{rules:?}");
        rules.iter().map(|x| json!([x["direction"], x["peer"]])).collect()
    };
    let only_the_bastion = json!(["ingress", {"cidr": format!("{}/128", bastion["ipv6"].as_str().unwrap())}]);
    assert_eq!(peers("private"), [only_the_bastion, json!(["ingress", {"sg": "vm"}])]);
    assert_eq!(peers("vm"), [json!(["egress", {"cidr": RELAY_FOR_VMS}])]);
    assert_eq!(peers("proxy"), Vec::<Value>::new());
    let out = &r["entries"]["egress"];
    assert_eq!((&r["entries"]["ingress"], out.as_array().unwrap().len(), &out[0]["fromPort"], &out[0]["toPort"], &out[0]["cidr"]), (&json!([]), 1, &json!(8443), &json!(8443), &json!(RELAY_FOR_VMS)));
    assert_eq!((&r["same"], &r["on"], &r["off"]), (&json!(true), &json!(""), &json!("")), "nothing but these");
    assert!(r["port"].as_str().unwrap().contains("relayPort 8443 is the messenger's port: the relay's port for the VMs must be another"), "{}", r["port"]);
    assert!(r["undeclared"].as_str().unwrap().contains("the private relay security group allows exactly 9 rules"), "the port without the messenger: {}", r["undeclared"]);
    for refusal in r["anyone"].as_array().unwrap() {
        assert!(refusal.as_str().unwrap().contains("the private relay"), "from anywhere: {refusal}");
    }
    assert!(r["old"].as_str().unwrap().contains("the VM security group allows exactly 3 rules"), "no way from the VMs to the port of another: {}", r["old"]);
}

// ---- the relay's boot text ----

/// The boot files as private-relay.ts renders them for the checkout's `vmNetwork`, without the messenger and with it.
fn boot_files() -> (Value, Value) {
    let r = node(
        "const vmCidr = cfg.vmNetwork === 'IPv4' ? cfg.vmSubnetCidr : '2001:db8:1234:1a01::/64';\n\
         const net = { address6: '2001:db8:1234:1a02::20', bastion6: '2001:db8:77::10', vmNetwork: cfg.vmNetwork, vmCidr };\n\
         console.log(JSON.stringify([undefined, '123456789012'].map((a) => rs.renderRelayFiles(cfg, 'eu-central-1', net, path.join(infra, 'relay'), undefined, a))));",
        &[("AI_ENV_REPO_ROOT", REPO)],
    );
    (r[0].clone(), r[1].clone())
}

/// With the messenger the boot script is the same script with the relay's seven settings, two more logs for the CloudWatch
/// agent and, after its last line, the root unit: whatever fails there, the relay is up already. Without it the script
/// names nothing of the messenger but the runtime directory of the relay's unit.
#[test]
fn the_boot_script_adds_the_messenger_after_the_relay_is_up() {
    let (off, on) = boot_files();
    let (off_boot, on_boot) = (off["boot"].as_str().unwrap(), on["boot"].as_str().unwrap());
    let t = tempfile::tempdir().unwrap();
    parses(t.path(), "boot-with-messenger.sh", on_boot);
    assert_eq!(placeholder_in(on_boot), None);
    assert!(!off_boot.to_lowercase().contains("messenger") && !off_boot.contains("ai-env-relay-aws"), "nothing of it without the messenger");
    for (file, body) in [("relayUnit", "ai-env-relay.service"), ("guardUnit", "ai-env-relay-guard.service"), ("guardNft", "guard.nft"), ("reload", "reload.py")] {
        assert_eq!(off[file], on[file], "{body}: the same with the messenger");
    }

    // The settings, on the one line that writes relay.env. With IPv4 for the VMs its one socket takes both families, since the
    // bastion comes over IPv6.
    let settings = [
        if VMS_HAVE_IPV6 { "AI_ENV_RELAY_MESSENGER_ADDR=[2001:db8:1234:1a02::20]:8443" } else { "AI_ENV_RELAY_MESSENGER_ADDR=[::]:8443" },
        "AI_ENV_RELAY_MESSENGER_REGION=eu-central-1",
        "AI_ENV_RELAY_MESSENGER_TABLE=ai-env-messenger",
        "AI_ENV_RELAY_MESSENGER_BUCKET=ai-env-messenger-123456789012",
        "AI_ENV_RELAY_MESSENGER_AWS_FILE=/run/ai-env-relay-aws/aws.json",
        "AI_ENV_RELAY_MESSENGER_STATE_DIR=/run/ai-env-relay",
        "AI_ENV_RELAY_MESSENGER_LOG=/run/ai-env-relay/messenger.log",
    ];
    let lines: String = settings.iter().map(|s| format!(" \\\n  '{s}'")).collect();
    let env_line = "'AI_ENV_RELAY_REQUEST_LOG=/var/log/ai-env-relay/requests/requests.log' \\\n  'AI_ENV_RELAY_BASTION=2001:db8:77::10'";
    let (off_cw, on_cw) = (off["cwAgent"].as_str().unwrap(), on["cwAgent"].as_str().unwrap());
    let same = off_boot.replacen(&format!("{env_line} >"), &format!("{env_line}{lines} >"), 1).replacen(off_cw, on_cw, 1);
    assert!(on_boot.starts_with(&same), "the relay's own steps are the same, in the same order");
    let more = &on_boot[same.len()..];

    // The relay reads these names and no others, and takes every value beside those of its own two ports.
    assert_eq!(settings.map(|s| s.split_once('=').unwrap().0), ai_env_relay::messenger::settings::NAMES);
    let read = |boot: &str| Wanted::from(|name| Some(boot.split_once(&format!("'{name}="))?.1.split_once('\'')?.0.to_string()));
    assert_eq!(read(off_boot), Wanted::No);
    let Wanted::Yes(taken) = read(on_boot) else { panic!("{:?}", read(on_boot)) };
    assert_eq!((taken.addr.port(), taken.region.as_str(), taken.table.as_str()), (ai_env_messenger::limits::PORT, "eu-central-1", "ai-env-messenger"));

    // The two logs: the messenger's in a group of its own, the root unit's beside the relay's others.
    let files = |cw: &str| -> Vec<Value> { serde_json::from_str::<Value>(cw).unwrap()["logs"]["logs_collected"]["files"]["collect_list"].as_array().unwrap().clone() };
    let (before, after) = (files(off_cw), files(on_cw));
    assert_eq!(after[..before.len()], before);
    assert_eq!(
        after[before.len()..],
        [
            json!({"file_path": "/var/log/ai-env-relay/aws.log", "log_group_name": "/ai-env/relay", "log_stream_name": "{instance_id}/aws", "retention_in_days": -1}),
            json!({"file_path": "/run/ai-env-relay/messenger.log", "log_group_name": "/ai-env/messenger", "log_stream_name": "{instance_id}/messenger", "retention_in_days": -1}),
        ]
    );

    // The root unit: the program whole, its unit, its timer, off the full minute at which the reload runs.
    let program = text(&infra().join("relay/messenger-aws.py"));
    assert!(more.contains(&format!("cat > /usr/local/sbin/ai-env-relay-aws <<'AIENV_RELAY_AWS_EOF'\n{program}AIENV_RELAY_AWS_EOF\n")), "messenger-aws.py whole");
    let rest = more.replace(&program, "");
    for line in [
        "EnvironmentFile=/etc/ai-env-relay/reload.env",
        &format!("Environment=MESSENGER_ROLE_ARN={ROLE}"),
        "ExecStart=/usr/local/sbin/ai-env-relay-aws",
        "Type=oneshot",
        "TimeoutStartSec=600",
        "OnBootSec=20s",
        "OnCalendar=*-*-* *:0/5:30",
        "systemctl enable --now ai-env-relay-aws.timer",
    ] {
        assert!(rest.lines().any(|l| l == line), "no line {line}: {rest}");
    }
    for never in ["restart", "systemctl stop", "ai-env-relay.service", "swapoff", "curl", "wget"] {
        assert!(!rest.contains(never), "{never}: these steps never touch the relay that runs: {rest}");
    }
    // What the relay's unit must have for the messenger's folder in /run.
    for line in ["RuntimeDirectory=ai-env-relay", "RuntimeDirectoryMode=0750", "RuntimeDirectoryPreserve=yes"] {
        assert!(off["relayUnit"].as_str().unwrap().lines().any(|l| l == line), "{line}");
    }
}

/// cryptsetup is installed when the server has none, with three tries, since nothing tries again after the boot. A package
/// that cannot be had is a line in the journal, and the step after it still runs.
#[test]
fn the_boot_script_tries_three_times_to_install_cryptsetup() {
    let (_, on) = boot_files();
    let boot = on["boot"].as_str().unwrap();
    let trap = boot.lines().find(|l| l.starts_with("trap ") && l.contains("the messenger was not set up")).unwrap();
    let step = &boot[boot.rfind("\nsystemctl daemon-reload\n").unwrap()..];
    // What the boot calls after `failures` failed tries, by the names of its programs.
    let run = |here: bool, failures: usize| -> Vec<String> {
        let t = tempfile::tempdir().unwrap();
        let (bin, log) = (t.path().join("bin"), t.path().join("log"));
        std::fs::create_dir(&bin).unwrap();
        for tool in ["dnf", "sleep", "logger", "systemctl"] {
            executable(&bin.join(tool), "#!/bin/sh\necho \"${0##*/} $*\" >> \"$LOG\"\ntest \"${0##*/}\" = dnf || exit 0\ntest \"$(/usr/bin/grep -c '^dnf ' \"$LOG\")\" -gt \"$FAILURES\" || exit 1\n/bin/cp \"$0\" \"${0%/*}/cryptsetup\"\n");
        }
        if here {
            executable(&bin.join("cryptsetup"), "#!/bin/sh\n");
        }
        let mut cmd = Command::new("/bin/bash");
        cmd.arg("-c").arg(format!("set -euo pipefail\n{trap}\n{step}")).env_clear().env("PATH", &bin).env("LOG", &log).env("FAILURES", failures.to_string()).stdin(Stdio::null());
        let o = bounded(&mut cmd, "the boot's last steps");
        assert!(o.status.success(), "{}", all(&o));
        let said = text(&log);
        let mut said: Vec<String> = said.lines().map(str::to_string).collect();
        assert_eq!((said.remove(0), said.pop().unwrap()), ("systemctl daemon-reload".into(), "systemctl enable --now ai-env-relay-aws.timer".into()), "the timer is on whatever happens before");
        said
    };
    let (dnf, never) = ("dnf -y install cryptsetup", "logger -s -t ai-env-relay-user-data cryptsetup could not be installed: the messenger stays off");
    assert_eq!(run(true, 0), Vec::<String>::new());
    assert_eq!(run(false, 0), [dnf]);
    assert_eq!(run(false, 2), [dnf, "sleep 10", dnf, "sleep 20", dnf]);
    assert_eq!(run(false, 3), [dnf, "sleep 10", dnf, "sleep 20", dnf, never]);
}

// ---- messenger-aws.py ----

/// Every program that messenger-aws.py calls, by the name it is called with. The state is the planted tree and `$S`: the
/// loop device, what nft loaded, AWS's answers. `FAKE_FAIL` names the calls that fail (`<program>` or `<program> <first
/// argument>`), each with a last line on stderr.
const TOOLS: &str = r#"#!/bin/sh
me=$(basename "$0")
printf '%s\n' "$me $*" >> "$S/calls.log"
case ",${FAKE_FAIL:-}," in *",$me,"*|*",$me $1,"*|*",$me $1 $2,"*) echo "$me: said no" >&2; exit 1 ;; esac
R=$AI_ENV_RELAY_ROOT
last=; for a in "$@"; do last=$a; done
case "$me" in
  dd) for a in "$@"; do case "$a" in of=*) truncate -s 512m "${a#of=}" ;; esac; done ;;
  losetup)
    case "$1" in
      --find) mkdir -p "$R/sys/block/loop0/loop"; echo "${FAKE_DIO:-1}" > "$R/sys/block/loop0/loop/dio"; echo "$last" > "$S/loop"; echo /dev/loop0 ;;
      --noheadings) test -f "$S/loop" && test "$(cat "$S/loop")" = "$last" && echo /dev/loop0; exit 0 ;;
      --detach) grep -q '^/dev/dm-0 ' "$R/proc/swaps" && exit 1; rm "$S/loop" ;;
    esac ;;
  cryptsetup)
    case "$1" in
      open) mkdir -p "$R/sys/block/dm-0/dm"; echo CRYPT-PLAIN-ai-env-swap > "$R/sys/block/dm-0/dm/uuid" ;;
      close) test -d "$R/sys/block/dm-0" || exit 4; grep -q '^/dev/dm-0 ' "$R/proc/swaps" && exit 5; rm -r "$R/sys/block/dm-0" ;;
    esac ;;
  mkswap) ;;
  swapon) printf '/dev/dm-0 partition 524284 0 -3\n' >> "$R/proc/swaps" ;;
  swapoff) grep -v "^$1 " "$R/proc/swaps" > "$S/swaps"; cat "$S/swaps" > "$R/proc/swaps" ;;
  nft) cp "$2" "$S/nft.loaded" ;;
  getent) cat "$S/hosts.$2" ;;
  aws) cat "$S/aws.$2" ;;
esac
"#;

/// A server as the root unit sees it after the boot: the plain swapfile on, the guard's file, no key.
struct Server {
    t: tempfile::TempDir,
    /// The parts of every key made so far, none of which may reach a log line.
    secrets: Vec<String>,
}

impl Server {
    fn new() -> Server {
        let t = tempfile::tempdir().unwrap();
        for d in ["root/etc/ai-env-relay", "root/proc", "root/sys/block", "root/run", "root/var/log/ai-env-relay", "bin", "state"] {
            std::fs::create_dir_all(t.path().join(d)).unwrap();
        }
        for tool in ["dd", "losetup", "cryptsetup", "mkswap", "swapon", "swapoff", "nft", "getent", "aws"] {
            executable(&t.path().join("bin").join(tool), TOOLS);
        }
        let s = Server { t, secrets: vec![] };
        std::fs::write(s.root("etc/ai-env-relay/guard.nft"), "the closed guard\n").unwrap();
        s.start();
        // Public addresses that everybody knows stand for AWS's: `make guard` refuses any other in this repository.
        s.ranges(&["8.8.0.0/16", "1.1.0.0/16"], &["9.9.0.0/16"]);
        s.state("hosts.s3.eu-central-1.amazonaws.com", "8.8.8.8        STREAM s3.eu-central-1.amazonaws.com\n8.8.8.8        DGRAM\n8.8.8.8        RAW\n1.1.1.1        STREAM\n");
        s.state("hosts.dynamodb.eu-central-1.amazonaws.com", "9.9.9.9        STREAM dynamodb.eu-central-1.amazonaws.com\n");
        s
    }

    fn root(&self, p: &str) -> PathBuf {
        self.t.path().join("root").join(p)
    }

    fn state(&self, file: &str, body: &str) {
        std::fs::write(self.t.path().join("state").join(file), body).unwrap();
    }

    /// The server starts: /run is empty, no device is mapped, and fstab turned the plain swapfile on.
    fn start(&self) {
        for d in ["run", "sys/block"] {
            std::fs::remove_dir_all(self.root(d)).unwrap();
            std::fs::create_dir_all(self.root(d)).unwrap();
        }
        let _ = std::fs::remove_file(self.t.path().join("state/loop"));
        std::fs::write(self.root("proc/swaps"), format!("{SWAPS_HEADER}/swapfile file 524284 0 -2\n")).unwrap();
    }

    /// AWS's prefix lists of the two services.
    fn ranges(&self, s3: &[&str], dynamodb: &[&str]) {
        let entry = |service: &str, cidrs: &[&str]| json!({"PrefixListId": "pl-1", "PrefixListName": format!("com.amazonaws.eu-central-1.{service}"), "Cidrs": cidrs});
        self.state("aws.describe-prefix-lists", &json!({"PrefixLists": [entry("s3", s3), entry("dynamodb", dynamodb)]}).to_string());
    }

    /// The next assume-role answers new keys that end in `minutes`; what aws.json must then hold of them.
    fn keys(&mut self, minutes: u64) -> Value {
        let (id, secret, session) = (sts_key_id(), aws_secret(), random_alnum(300));
        let end = now() + minutes * 60;
        let mut cmd = Command::new("/bin/date");
        let stamp = stdout(&bounded(cmd.args(["-u", "-r", &end.to_string(), "+%Y-%m-%dT%H:%M:%S+00:00"]), "date")).trim().to_string();
        self.state("aws.assume-role", &json!({"Credentials": {"AccessKeyId": id, "SecretAccessKey": secret, "SessionToken": session, "Expiration": stamp}}).to_string());
        self.secrets.extend([id.clone(), secret.clone(), session.clone()]);
        json!({"access_key_id": id, "secret_access_key": secret, "session_token": session, "expires_at": end})
    }

    fn calls(&self) -> Vec<String> {
        text(&self.t.path().join("state/calls.log")).lines().map(str::to_string).collect()
    }

    /// What is on in /proc/swaps.
    fn swaps(&self) -> Vec<String> {
        text(&self.root("proc/swaps")).lines().skip(1).map(|l| l.split(' ').next().unwrap().to_string()).collect()
    }

    fn aws_json(&self) -> Option<Value> {
        let p = self.root("run/ai-env-relay-aws/aws.json");
        p.exists().then(|| serde_json::from_str(&text(&p)).unwrap())
    }

    /// What nft last loaded.
    fn guard(&self) -> String {
        text(&self.t.path().join("state/nft.loaded"))
    }

    /// One run as its unit runs it: (its exit code, its one line, its calls). No part of a key is in the line or the log.
    fn run(&self, envs: &[(&str, &str)]) -> (i32, String, Vec<String>) {
        let _ = std::fs::remove_file(self.t.path().join("state/calls.log"));
        self.state("calls.log", "");
        let mut cmd = Command::new("/usr/bin/python3");
        isolate(&mut cmd, self.t.path());
        cmd.args(["-I", "-B"])
            .arg(infra().join("relay/messenger-aws.py"))
            .env("PATH", format!("{}:/usr/bin:/bin", self.t.path().join("bin").display()))
            .env("REGION", "eu-central-1")
            .env("MESSENGER_ROLE_ARN", ROLE)
            .env("AI_ENV_RELAY_ROOT", self.t.path().join("root"))
            .env("S", self.t.path().join("state"))
            .envs(envs.iter().copied());
        let o = bounded(&mut cmd, "messenger-aws.py");
        let (line, log) = (stderr(&o), text(&self.root("var/log/ai-env-relay/aws.log")));
        assert!(stdout(&o).is_empty() && line.lines().count() == 1 && log.ends_with(&line), "one line a run, in the log too: {line}{log}");
        for secret in &self.secrets {
            assert!(!echoes(&line, secret) && !echoes(&log, secret), "a key in the log");
        }
        (o.status.code().unwrap_or(-1), line.trim_end().to_string(), self.calls())
    }
}

/// The first run after a boot: the encrypted swap goes on before the plain one goes off, the guard opens for the ranges,
/// and the relay gets its file, for its group alone. The next runs make no swap and no keys, and load the guard again: a
/// start of the guard closes it. Keys that end within 45 minutes are replaced. After a reboot the swap is new, on the same
/// file, under a new random key.
#[test]
fn the_root_unit_gives_the_relay_its_keys_only_with_encrypted_swap() {
    let mut s = Server::new();
    let first = s.keys(60);
    let (code, line, calls) = s.run(&[]);
    assert_eq!(code, 0, "{line}");
    assert!(line.starts_with("ai-env-relay-aws: ok swap=encrypted ranges=3 s3=2 dynamodb=1 keys=new until=20"), "{line}");
    let mut want = first.clone();
    want["v"] = json!(1);
    want["s3"] = json!(["8.8.8.8", "1.1.1.1"]);
    want["dynamodb"] = json!(["9.9.9.9"]);
    assert_eq!(s.aws_json(), Some(want.clone()), "the contract's aws.json, each address once");
    let mode = |p: &str| std::fs::metadata(s.root(p)).unwrap().permissions().mode() & 0o7777;
    assert_eq!((mode("run/ai-env-relay-aws"), mode("run/ai-env-relay-aws/aws.json"), mode("var/log/ai-env-relay/aws.log")), (0o750, 0o640, 0o644));
    assert_eq!(s.swaps(), ["/dev/dm-0"], "no other swap");
    let at = |want: &str| calls.iter().position(|c| c.starts_with(want)).unwrap_or_else(|| panic!("no call {want}: {calls:#?}"));
    assert!(at("swapon /dev/mapper/ai-env-swap") < at("swapoff /swapfile"), "LD-R57: never without swap");
    assert!(at("swapoff /swapfile") < at("aws ec2 ") && at("nft -f ") < at("aws sts assume-role "), "no key before the swap is encrypted and the guard is open");
    let open = calls.iter().find(|c| c.starts_with("cryptsetup open")).unwrap();
    assert!(open.contains(" --type plain ") && open.contains(" --key-file /dev/urandom ") && open.ends_with(" /dev/loop0 ai-env-swap"), "a random key that no one holds: {open}");
    let assume = calls.iter().find(|c| c.starts_with("aws sts")).unwrap();
    assert!(assume.contains(&format!("--role-arn {ROLE} --role-session-name relay --duration-seconds 3600 ")) && assume.contains("--endpoint-url https://sts.eu-central-1.api.aws"), "{assume}");
    let guard = s.guard();
    assert!(guard.contains("elements = { 8.8.0.0/16, 1.1.0.0/16, 9.9.0.0/16 }") || guard.contains("elements = { 1.1.0.0/16, 8.8.0.0/16, 9.9.0.0/16 }"), "{guard}");

    // The next run, with other keys at hand: the first ones stay.
    let second = s.keys(60);
    let (code, line, calls) = s.run(&[]);
    assert!(code == 0 && line.contains(" keys=kept "), "{line}");
    assert_eq!(s.aws_json(), Some(want.clone()));
    let programs: Vec<&str> = calls.iter().map(|c| c.split(' ').next().unwrap()).collect();
    assert_eq!(programs, ["aws", "getent", "getent", "nft"], "{calls:#?}");

    // Keys near their end.
    let file = s.root("run/ai-env-relay-aws/aws.json");
    let mut old = want.clone();
    old["expires_at"] = json!(now() + 44 * 60);
    std::fs::write(&file, old.to_string()).unwrap();
    let (code, line, _) = s.run(&[]);
    assert!(code == 0 && line.contains(" keys=new "), "{line}");
    assert_eq!(s.aws_json().unwrap()["access_key_id"], second["access_key_id"]);

    // A reboot.
    s.start();
    s.keys(60);
    let (code, line, calls) = s.run(&[]);
    assert!(code == 0 && line.contains(" keys=new "), "{line}");
    assert_eq!(s.swaps(), ["/dev/dm-0"]);
    assert!(calls.iter().any(|c| c.starts_with("cryptsetup open")) && !calls.iter().any(|c| c.starts_with("dd ")), "a new key, the same file: {calls:#?}");
}

/// Whatever goes wrong with the swap: the relay's file goes, the guard closes, the reason is said, and the plain swap stays
/// on as before the messenger (LD-R57). Nothing is left half made, and the next run tries again.
#[test]
fn without_encrypted_swap_the_messenger_is_off_and_the_plain_swap_stays() {
    let mut s = Server::new();
    s.keys(60);
    let cases: [(&[(&str, &str)], &str); 7] = [
        (&[("FAKE_FAIL", "dd")], "swap: dd: said no"),
        (&[("FAKE_FAIL", "losetup --find")], "swap: losetup: said no"),
        (&[("FAKE_DIO", "0")], "swap: /dev/loop0 has no direct I/O"),
        (&[("FAKE_FAIL", "cryptsetup open")], "swap: cryptsetup: said no"),
        (&[("FAKE_FAIL", "mkswap")], "swap: mkswap: said no"),
        (&[("FAKE_FAIL", "swapon")], "swap: swapon: said no"),
        (&[("FAKE_FAIL", "swapoff")], "swap: swapoff: said no"),
    ];
    for (envs, why) in cases {
        s.start();
        // The last run's file: no swap failure may leave it.
        std::fs::create_dir_all(s.root("run/ai-env-relay-aws")).unwrap();
        std::fs::write(s.root("run/ai-env-relay-aws/aws.json"), "{}").unwrap();
        let (code, line, calls) = s.run(envs);
        assert_eq!((code, line.as_str()), (1, format!("ai-env-relay-aws: FAILED, the messenger is off: {why}").as_str()));
        assert_eq!(s.aws_json(), None, "{why}");
        assert_eq!(s.guard(), "the closed guard\n", "{why}");
        assert!(!calls.iter().any(|c| c.starts_with("aws ")), "{why}: no key is asked for: {calls:#?}");
        assert!(s.swaps().contains(&"/swapfile".to_string()), "{why}: {:?}", s.swaps());
        if !why.contains("swapoff") {
            assert!(!s.t.path().join("state/loop").exists() && !s.root("sys/block/dm-0").exists(), "{why}: nothing left half made");
        }
    }
    // cryptsetup is not there at all.
    s.start();
    std::fs::remove_file(s.t.path().join("bin/cryptsetup")).unwrap();
    let (code, line, _) = s.run(&[]);
    assert_eq!((code, line.as_str()), (1, "ai-env-relay-aws: FAILED, the messenger is off: swap: cannot run cryptsetup: No such file or directory"));
    executable(&s.t.path().join("bin/cryptsetup"), TOOLS);
    // The next run heals it; and plain swap that somebody turned on beside it goes off.
    let (code, line, _) = s.run(&[]);
    assert_eq!(code, 0, "{line}");
    let on = format!("{}/swapfile file 524284 0 -2\n", text(&s.root("proc/swaps")));
    std::fs::write(s.root("proc/swaps"), on).unwrap();
    let (code, line, calls) = s.run(&[]);
    assert!(code == 0 && s.swaps() == ["/dev/dm-0"] && !calls.iter().any(|c| c.starts_with("cryptsetup")), "{line} {calls:#?}");
    // The guard cannot be closed either: said too.
    s.start();
    let (code, line, _) = s.run(&[("FAKE_FAIL", "swapon,nft")]);
    assert_eq!((code, line.as_str()), (1, "ai-env-relay-aws: FAILED, the messenger is off: swap: swapon: said no; guard: nft: said no"));
    assert_eq!(s.aws_json(), None);
}

/// A failure of AWS's side leaves what the last run made: the relay goes on until the keys end, within the hour, and the
/// line says until when. With no earlier keys the messenger is off. Ranges that are empty, not public, not IPv4 or far too
/// wide are never loaded, and an address outside them is not given to the relay.
#[test]
fn a_failure_at_aws_leaves_the_last_keys_until_they_end() {
    let mut s = Server::new();
    s.keys(60);
    let failures: [(&str, &str); 5] = [
        ("aws ec2", "ranges: aws: said no"),
        ("getent", "addresses: getent: said no"),
        ("nft", "guard: nft: said no"),
        ("aws sts", "keys: aws: said no"),
        ("aws ec2 describe-prefix-lists", ""),
    ];
    for (fail, why) in &failures[..4] {
        let (code, line, _) = s.run(&[("FAKE_FAIL", fail)]);
        assert_eq!((code, line.as_str(), s.aws_json()), (1, format!("ai-env-relay-aws: FAILED, the messenger is off: {why}").as_str(), None));
    }
    assert_eq!(s.run(&[]).0, 0);
    let (file, guard) = (s.aws_json(), s.guard());
    for (fail, why) in &failures[..3] {
        let (code, line, _) = s.run(&[("FAKE_FAIL", fail)]);
        assert!(code == 1 && line.starts_with("ai-env-relay-aws: FAILED, the messenger goes on with the last keys until 20") && line.ends_with(why), "{line}");
        assert_eq!((s.aws_json(), s.guard()), (file.clone(), guard.clone()), "{why}: as the last run left it");
    }
    let good: &[&str] = &["9.9.0.0/16"];
    for (s3, dynamodb, why) in [
        (&["8.8.0.0/16"][..], &[][..], "ranges: a list is empty, or holds a network that is not public or too wide"),
        (&["0.0.0.0/0"], good, "ranges: a list is empty, or holds a network that is not public or too wide"),
        (&["52.0.0.0/8"], good, "ranges: a list is empty, or holds a network that is not public or too wide"),
        (&["169.254.169.0/24"], good, "ranges: a list is empty, or holds a network that is not public or too wide"),
        (&["10.42.0.0/24"], good, "ranges: a list is empty, or holds a network that is not public or too wide"),
        (&["8.8.0.0/16 } }"], good, "ranges: the answer is not two lists of IPv4 networks"),
        (&["2600:1fa0::/40"], good, "ranges: the answer is not two lists of IPv4 networks"),
        (&["8.4.0.0/16"], good, "addresses: s3.eu-central-1.amazonaws.com has none in AWS's ranges"),
    ] {
        s.ranges(s3, dynamodb);
        let (code, line, calls) = s.run(&[]);
        assert!(code == 1 && line.ends_with(why), "{s3:?}: {line}");
        assert!(!calls.iter().any(|c| c.starts_with("nft")) && s.guard() == guard && s.aws_json() == file, "{s3:?}: never loaded");
    }
    // One address outside the ranges is left out; the others serve.
    s.ranges(&["8.8.0.0/16"], good);
    assert_eq!(s.run(&[]).0, 0);
    assert_eq!(s.aws_json().unwrap()["s3"], json!(["8.8.8.8"]));
    // A bad environment does nothing at all.
    for envs in [[("REGION", "")], [("REGION", "x; true")], [("MESSENGER_ROLE_ARN", "")]] {
        let mut cmd = Command::new("/usr/bin/python3");
        isolate(&mut cmd, s.t.path());
        cmd.args(["-I", "-B"]).arg(infra().join("relay/messenger-aws.py")).env("REGION", "eu-central-1").env("MESSENGER_ROLE_ARN", ROLE).env("PATH", "/nonexistent").envs(envs);
        let o = bounded(&mut cmd, "messenger-aws.py");
        assert_eq!((o.status.code(), stderr(&o).trim_end()), (Some(2), "ai-env-relay-aws: REGION or MESSENGER_ROLE_ARN missing or malformed"));
    }
}

/// The open guard is guard.nft with its one rule about new connections made into three: none over IPv6, none to another
/// port than 443, none outside the ranges. Every other rule is there word for word, the table is the same and is replaced
/// in one transaction, so there is no moment without a guard; and nothing in it accepts a packet or keeps state.
#[test]
fn the_open_guard_is_the_closed_one_with_one_rule_changed() {
    let mut s = Server::new();
    s.keys(60);
    assert_eq!(s.run(&[]).0, 0);
    let statements = |t: &str| -> Vec<String> { t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect() };
    let closed = statements(&text(&Path::new(REPO).join("crates/ai-env-relay/deploy/guard.nft")));
    let open = statements(&s.guard());
    let syn = "tcp flags & (syn | ack) == syn";
    let rule = format!("meta skuid \"ai-env-relay\" {syn} counter reject with tcp reset");
    let at = closed.iter().position(|l| *l == rule).expect("the rule that refuses every new connection");
    let mut want = closed.clone();
    want.splice(
        at..=at,
        [
            format!("meta skuid \"ai-env-relay\" meta nfproto ipv6 {syn} counter reject with tcp reset"),
            format!("meta skuid \"ai-env-relay\" tcp dport != 443 {syn} counter reject with tcp reset"),
            format!("meta skuid \"ai-env-relay\" {syn} ip daddr != @aws counter reject with tcp reset"),
        ],
    );
    let set = open.iter().position(|l| l.starts_with("set aws { type ipv4_addr; flags interval; elements = { ")).expect("the ranges");
    let mut without_set = open.clone();
    without_set.remove(set);
    assert_eq!(without_set, want);
    assert_eq!(open[..2], ["table inet ai_env_relay_guard", "delete table inet ai_env_relay_guard"], "replaced whole, in one load");
    // Written before it is loaded, beside the closed one, which a start of the guard loads.
    assert_eq!(text(&s.root("etc/ai-env-relay/guard-aws.nft")), s.guard());
    assert_eq!(text(&s.root("etc/ai-env-relay/guard.nft")), "the closed guard\n", "never touched");
}

// ---- the resources, as relay.ts makes them ----

/// The resources of a finished stack with the messenger and a bastion, and the budget, from the program itself in a preview:
/// each one's type, name and inputs (every id a mock gave is the preview's unknown), the resources each input is built from,
/// and its dependencies.
fn program() -> Vec<Value> {
    let with_the_budget = PROGRAM.replace(
        "const settled = ",
        "load('budget.js').createBudget({ email: 'you@example.com', limitUsd: '40' }, 'eu-central-1', tags, providers.aws, true);\nconst settled = ",
    );
    assert_ne!(with_the_budget, PROGRAM);
    Stack::of(&with_the_budget, Entrances::Done, VM_NETWORK).resources
}

/// Whether `r` is one of the messenger's parts.
fn of_the_messenger(r: &Value) -> bool {
    ["ai-env-messenger", "ai-env-relay-messenger", "messenger-log-group"].contains(&r["name"].as_str().unwrap())
}

const INSTANCE: &str = "aws:ec2/instance:Instance";
const BUCKET_POLICY: &str = "aws:s3/bucketPolicy:BucketPolicy";
const ENDPOINT: &str = "aws:ec2/vpcEndpoint:VpcEndpoint";
const DYNAMO: &str = "aws:dynamodb/table:Table";
const LOG_GROUP: &str = "aws:cloudwatch/logGroup:LogGroup";
const BUDGET: &str = "aws:budgets/budget:Budget";
const LIFECYCLE: &str = "aws:s3/bucketLifecycleConfiguration:BucketLifecycleConfiguration";
/// The private relay's server, in which the messenger runs.
const RELAY: &str = "ai-env-private-relay";
const FROM_THE_BASTION: (&str, &str) = ("aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "ai-env-private-relay-from-bastion-tcp-8443");
const FROM_THE_VMS: (&str, &str) = ("aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "ai-env-private-relay-from-ai-env-vm-egress-tcp-8443");

/// What relay.ts makes with the messenger: the twelve parts beside the port's rules, the boot object with the messenger's
/// text, and a relay instance that waits for every part. So a part that cannot be made leaves the running relay alone.
#[test]
fn the_relay_instance_waits_for_every_part_of_the_messenger() {
    let made = program();
    let parts: Vec<&Value> = made.iter().filter(|r| of_the_messenger(r)).collect();
    assert_eq!(parts.len(), 12, "{parts:#?}");
    let find = |ty: &str, name: &str| made.iter().find(|r| r["type"] == ty && r["name"] == name).unwrap_or_else(|| panic!("no {ty} {name}"));
    let relay = find(INSTANCE, RELAY);
    for p in &parts {
        let u = urn(p["type"].as_str().unwrap(), p["name"].as_str().unwrap());
        assert!(list(&relay["dependencies"]).contains(&u), "the relay does not wait for {u}");
    }
    let (_, with) = boot_files();
    assert_eq!(find("aws:s3/bucketObjectv2:BucketObjectv2", "private-relay-boot")["inputs"]["content"], with["boot"]);
    let rights = urn("aws:iam/policy:Policy", "ai-env-deploy-dns");
    for (ty, name) in [(DYNAMO, "ai-env-messenger"), ("aws:s3/bucket:Bucket", "ai-env-messenger"), (LOG_GROUP, "messenger-log-group")] {
        assert!(list(&find(ty, name)["dependencies"]).contains(&rights), "{ty}: after the deployer's rights to it");
    }
    // How long what is kept: the table's ttl, 30 days of log and records, a day for an upload, an old version a day more.
    let table = &find(DYNAMO, "ai-env-messenger")["inputs"];
    assert_eq!((&table["ttl"], &table["billingMode"], &table["deletionProtectionEnabled"]), (&json!({"enabled": true, "attributeName": "ttl"}), &json!("PAY_PER_REQUEST"), &Value::Null));
    assert_eq!(find(LOG_GROUP, "messenger-log-group")["inputs"]["retentionInDays"], 30);
    assert_eq!(find("aws:s3/bucket:Bucket", "ai-env-messenger")["inputs"]["forceDestroy"], true, "make destroy empties it (after ops.sh asked)");
    let rules = &find(LIFECYCLE, "ai-env-messenger")["inputs"]["rules"];
    let expiry: Vec<(&str, &Value, &Value, &Value)> = rules.as_array().unwrap().iter().map(|r| (r["id"].as_str().unwrap(), &r["filter"]["prefix"], &r["expiration"]["days"], &r["noncurrentVersionExpiration"]["noncurrentDays"])).collect();
    let null = &Value::Null;
    assert_eq!(expiry, [("abort-multipart", null, null, null), ("noncurrent-1-day", null, null, &json!(1)), ("uploads-1-day", &json!("upload/"), &json!(1), null), ("records-30-days", &json!("record/"), &json!(30), null)]);
}

/// The egress guard takes every part as the program makes it, and refuses each one changed as below. In a stack without
/// MESSENGER=on every part is outside the inventory.
#[test]
fn the_guard_holds_the_messengers_parts() {
    let parts: Vec<Value> = program().into_iter().filter(of_the_messenger).collect();
    // As an update sees them: the ids are known.
    let parts = Value::Array(parts).to_string().replace(UNKNOWN, "known-id");
    let on = GUARD_PRELUDE.replace("const egress = spec.egressSpec(cfg);", "const egress = spec.egressSpec(cfg, process.env.RT_MESSENGER === 'on');");
    assert_ne!(on, GUARD_PRELUDE);
    let guard = |messenger: &str, cases: &str| -> serde_json::Map<String, Value> {
        let mut cmd = Command::new("node");
        cmd.arg("-e")
            .arg(format!(
                "{on}guard.track('account', pulumi.output('123456789012')); guard.track('messenger', pulumi.output('known-id'));\n\
                 guard.track('rt:proxy', pulumi.output('rtb-proxy'));\n\
                 for (const k of ['vpc', 'rt:relay']) guard.track(k, pulumi.output('known-id'));\n\
                 guard.track('s3-endpoint', pulumi.output('VpcEndpoint/' + spec.NET.s3Endpoint + '/id'));\n\
                 const parts = JSON.parse(process.env.RT_PARTS), part = (type) => parts.find((p) => p.type === type).inputs, edit = (type, f) => {{ const i = JSON.parse(JSON.stringify(part(type))); f(i); return i; }};\n\
                 {cases}"
            ))
            .env("NODE_PATH", infra().join("node_modules"))
            .env("RT_OUT", compiled_guard())
            .env("RT_INFRA", infra())
            .env("RT_PARTS", &parts)
            .env("RT_MESSENGER", messenger)
            .env("PULUMI_NODEJS_DRY_RUN", "true")
            .stdin(Stdio::null());
        let o = bounded(&mut cmd, "node");
        assert!(o.status.success(), "node: {}", all(&o));
        serde_json::from_slice::<Value>(&o.stdout).unwrap_or_else(|e| panic!("node printed no JSON ({e}): {}", all(&o))).as_object().unwrap().clone()
    };
    let whole = "run(parts.map((p) => [p.type + ' ' + p.name, p.type, p.name, p.inputs]));";
    let taken = guard("on", whole);
    assert_eq!(taken.len(), 12);
    for (part, refusal) in &taken {
        assert_eq!(refusal, "", "{part}");
    }
    for (part, refusal) in &guard("off", whole) {
        assert!(refusal.as_str().unwrap().contains(": not in the stack inventory"), "{part}: {refusal}");
    }
    let refused = guard(
        "on",
        r#"const M = 'ai-env-messenger', TB = 'aws:dynamodb/table:Table', BU = 'aws:s3/bucket:Bucket', BP = 'aws:s3/bucketPolicy:BucketPolicy', EP = 'aws:ec2/vpcEndpoint:VpcEndpoint',
  LC = 'aws:s3/bucketLifecycleConfiguration:BucketLifecycleConfiguration', LG = 'aws:cloudwatch/logGroup:LogGroup', IN = 'aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule';
const without = (text, sid) => { const d = JSON.parse(text); d.Statement = d.Statement.filter((s) => s.Sid !== sid); return JSON.stringify(d); };
run([
  ['stream', TB, M, edit(TB, (i) => { i.streamEnabled = true; })],
  ['keys', TB, M, edit(TB, (i) => { i.hashKey = 'id'; })],
  ['no ttl', TB, M, edit(TB, (i) => { i.ttl.enabled = false; })],
  ['bucket of another account', BU, M, edit(BU, (i) => { i.bucket = 'ai-env-messenger-999999999999'; })],
  ['policy without TLS', BP, M, edit(BP, (i) => { i.policy = without(i.policy, 'DenyWithoutTls'); })],
  ['policy with any writer', BP, M, edit(BP, (i) => { i.policy = without(i.policy, 'DenyOtherWriters'); })],
  ['endpoint of S3', EP, M, edit(EP, (i) => { i.serviceName = 'com.amazonaws.eu-central-1.s3'; })],
  ['endpoint on another table', EP, M, edit(EP, (i) => { i.routeTableIds = ['rtb-proxy']; })],
  ['policy for the role anywhere', BP, M, edit(BP, (i) => { i.policy = without(i.policy, 'DenyTheMessengerElsewhere'); })],
  ['endpoint for anyone', EP, M, edit(EP, (i) => { i.policy = JSON.stringify({ Version: '2012-10-17', Statement: [{ Effect: 'Allow', Principal: '*', Action: ['*'], Resource: ['*'] }] }); })],
  ['records for a year', LC, M, edit(LC, (i) => { i.rules[3].expiration.days = 365; })],
  ['the relay log group again', LG, 'messenger-log-group', edit(LG, (i) => { i.name = '/ai-env/relay'; })],
]);"#,
    );
    for (what, want) in [
        ("stream", "input streamEnabled is outside the stack spec"),
        ("keys", "hashKey must be \"pk\""),
        ("no ttl", "ttl must be on for the attribute ttl"),
        ("bucket of another account", "bucket must be ai-env-messenger-123456789012"),
        ("policy without TLS", "policy"),
        ("policy with any writer", "policy"),
        ("policy for the role anywhere", "policy"),
        ("endpoint of S3", "serviceName must be \"com.amazonaws.eu-central-1.dynamodb\""),
        ("endpoint on another table", "routeTableIds"),
        ("endpoint for anyone", "policy"),
        ("records for a year", "rules must be exactly messenger-spec.ts MESSENGER_LIFECYCLE"),
        ("the relay log group again", "name must be \"/ai-env/messenger\""),
    ] {
        let refusal = refused[what].as_str().unwrap();
        assert!(refusal.starts_with("egress guard (infra/egress.ts) refused ") && refusal.contains(want), "{what}: {refusal}");
    }
}

/// The plan check with MESSENGER=on in the stack's settings: the parts as the program makes them print no line, each change
/// below prints its own, and the same plan is refused for a stack without that line.
#[test]
fn the_plan_check_holds_the_messengers_parts() {
    let t = tempfile::tempdir().unwrap();
    let config = t.path().join("infra/config");
    std::fs::create_dir_all(&config).unwrap();
    let (on, off, wrong) = (config.join("on.env"), config.join("off.env"), config.join("wrong.env"));
    let bastion: Value = serde_json::from_str(BASTION).unwrap();
    let of = |k: &str| bastion[k].to_string().trim_matches('"').to_string();
    let settings = format!(
        "BUDGET_EMAIL=you@example.com\nBASTION_PEERING={}\nBASTION_IPV6={}\nBASTION_IPV4={}\nBASTION_USER={}\nBASTION_PORT={}\n",
        of("peering"), of("ipv6"), of("ipv4"), of("user"), of("port")
    );
    std::fs::write(&on, format!("{settings}MESSENGER=on\n")).unwrap();
    std::fs::write(&off, &settings).unwrap();
    std::fs::write(&wrong, format!("{settings}MESSENGER=yes\n")).unwrap();
    let inventory = node(
        "const image = JSON.parse(fs.readFileSync(path.join(infra, 'image-config.json'), 'utf-8'));\n\
         console.log(JSON.stringify([...spec.stackInventory(cfg, { imageName: String(image.imageName), logGroup: String(image.logGroup) }, { workers: [] }, true, { entrances: 'done', bastion: JSON.parse(process.env.RT_BASTION) })]));",
        &[("RT_BASTION", BASTION)],
    );
    let mut base: Vec<Value> = vec![];
    for entry in inventory.as_array().unwrap() {
        base.extend(list(&entry[1]).iter().map(|n| create(entry[0].as_str().unwrap(), n)));
    }
    base.push(json!({"op": "create", "urn": STACK_URN, "newState": {"urn": STACK_URN, "type": "pulumi:pulumi:Stack", "custom": false}}));
    fn step<'a>(steps: &'a mut [Value], ty: &str, name: &str) -> &'a mut Value {
        let u = urn(ty, name);
        &mut steps.iter_mut().find(|s| s["urn"] == u.as_str()).unwrap_or_else(|| panic!("no step {u}"))["newState"]
    }
    // What the provider adds to every input before a real preview prints it: the names of the defaults it filled in.
    fn checked(v: &Value) -> Value {
        match v {
            Value::Object(o) => o.iter().map(|(k, v)| (k.clone(), checked(v))).chain([("__defaults".to_string(), json!([]))]).collect(),
            Value::Array(a) => a.iter().map(checked).collect(),
            _ => v.clone(),
        }
    }
    for r in program().iter().filter(|r| r["type"] != "aws:iam/policy:Policy" && !r["type"].as_str().unwrap().starts_with("pulumi:")) {
        let (ty, name) = (r["type"].as_str().unwrap(), r["name"].as_str().unwrap());
        set_state(&mut base, ty, name, checked(&r["inputs"]), r["deps"].clone());
        step(&mut base, ty, name)["dependencies"] = r["dependencies"].clone();
    }
    // Two parts are there already, so that the plan knows what the program's texts hold of them: the VPC's block and the S3
    // endpoint's id.
    for (ty, name, old) in [("aws:ec2/vpc:Vpc", "ai-env-egress", json!({"outputs": {"ipv6CidrBlock": BLOCK}})), (ENDPOINT, "ai-env-s3", json!({"id": "VpcEndpoint/ai-env-s3/id"}))] {
        let u = urn(ty, name);
        let s = base.iter_mut().find(|s| s["urn"] == u.as_str()).unwrap();
        (s["op"], s["oldState"]) = (json!("same"), old);
    }
    let table = &mut step(&mut base, DYNAMO, "ai-env-messenger")["inputs"];
    (table["tableClass"], table["__defaults"]) = (json!("STANDARD"), json!(["tableClass"]));

    type Edit = Box<dyn Fn(&mut Vec<Value>)>;
    let m = "ai-env-messenger";
    let input = |ty: &'static str, name: &'static str, f: fn(&mut Value)| -> Edit { Box::new(move |s: &mut Vec<Value>| f(&mut step(s, ty, name)["inputs"])) };
    fn drop_statement(policy: &mut Value, sid: &str) {
        let mut d: Value = serde_json::from_str(policy.as_str().unwrap()).unwrap();
        d["Statement"].as_array_mut().unwrap().retain(|s| s["Sid"] != sid);
        *policy = json!(d.to_string());
    }
    let cases: Vec<(&str, Edit)> = vec![
        ("the private relay security group allows exactly 11 rules", input(FROM_THE_BASTION.0, FROM_THE_BASTION.1, |i| (i["fromPort"], i["toPort"]) = (json!(8444), json!(8444)))),
        ("the private relay takes nothing from anywhere but ICMPv6", input(FROM_THE_BASTION.0, FROM_THE_BASTION.1, |i| i["cidrIpv6"] = json!("::/0"))),
        ("ai-env-private-relay-from-ai-env-vm-egress-tcp-8443", input(FROM_THE_VMS.0, FROM_THE_VMS.1, |i| (i["fromPort"], i["toPort"]) = (json!(1), json!(65535)))),
        ("aws:dynamodb/table:Table ai-env-messenger: input deletionProtectionEnabled must be unset", input(DYNAMO, m, |i| i["deletionProtectionEnabled"] = json!(true))),
        ("messenger table: [\"ai-env-messenger\",\"PROVISIONED\",\"pk\",\"sk\"]", input(DYNAMO, m, |i| i["billingMode"] = json!("PROVISIONED"))),
        ("messenger table class: \"STANDARD_INFREQUENT_ACCESS\", expected \"STANDARD\"", input(DYNAMO, m, |i| i["tableClass"] = json!("STANDARD_INFREQUENT_ACCESS"))),
        ("messenger table ttl: [false,\"ttl\"]", input(DYNAMO, m, |i| i["ttl"]["enabled"] = json!(false))),
        ("aws:s3/bucketPolicy:BucketPolicy ai-env-messenger: policy is not policies.ts messengerBucketPolicy()", input(BUCKET_POLICY, m, |i| drop_statement(&mut i["policy"], "DenyWithoutTls"))),
        ("messenger lifecycle rules", input(LIFECYCLE, m, |i| i["rules"][2]["expiration"]["days"] = json!(9))),
        ("messenger public access block", input("aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock", m, |i| i["blockPublicPolicy"] = json!(false))),
        ("messenger versioning status", input("aws:s3/bucketVersioning:BucketVersioning", m, |i| i["versioningConfiguration"]["status"] = json!("Suspended"))),
        ("budget Service values: ", input(BUDGET, "ai-env-monthly", |i| i["costFilters"][0]["values"].as_array_mut().unwrap().truncate(6))),
        ("messenger log group: [\"/ai-env/messenger\",365]", input(LOG_GROUP, "messenger-log-group", |i| i["retentionInDays"] = json!(365))),
        ("DynamoDB endpoint serviceName", input(ENDPOINT, m, |i| i["serviceName"] = json!("com.amazonaws.eu-central-1.s3"))),
        ("aws:iam/role:Role ai-env-relay-messenger: assumeRolePolicy is not policies.ts messengerTrustPolicy()", input("aws:iam/role:Role", "ai-env-relay-messenger", |i| i["assumeRolePolicy"] = json!(i["assumeRolePolicy"].as_str().unwrap().replace("role/ai-env-relay", "root")))),
        ("aws:iam/rolePolicy:RolePolicy ai-env-relay-messenger: policy is not policies.ts messengerRolePolicy()", input("aws:iam/rolePolicy:RolePolicy", "ai-env-relay-messenger", |i| i["policy"] = json!(i["policy"].as_str().unwrap().replace("dynamodb:Query", "dynamodb:DeleteItem")))),
        (
            "aws:ec2/vpcEndpoint:VpcEndpoint ai-env-messenger: routeTableIds depends on aws:ec2/routeTable:RouteTable::ai-env-egress-vms, expected aws:ec2/routeTable:RouteTable::ai-env-egress-relay",
            Box::new(move |s| step(s, ENDPOINT, m)["propertyDependencies"]["routeTableIds"] = json!([urn("aws:ec2/routeTable:RouteTable", "ai-env-egress-vms")])),
        ),
        (
            "aws:ec2/instance:Instance ai-env-private-relay: does not depend on aws:dynamodb/table:Table::ai-env-messenger (without a part of the messenger the relay must stay as it is)",
            Box::new(move |s| step(s, INSTANCE, RELAY)["dependencies"].as_array_mut().unwrap().retain(|u| *u != urn(DYNAMO, m).as_str())),
        ),
        (
            "aws:dynamodb/table:Table ai-env-messenger: a create step that does not depend on aws:iam/policy:Policy::ai-env-deploy-dns (the deployer's rights to it)",
            Box::new(move |s| step(s, DYNAMO, m)["dependencies"] = json!([])),
        ),
        (
            "aws:s3/bucketPolicy:BucketPolicy: missing from the plan: ai-env-messenger",
            Box::new(move |s| s.retain(|x| x["urn"] != urn(BUCKET_POLICY, m).as_str())),
        ),
    ];
    let lines = |o: &std::process::Output| -> Vec<String> {
        let words = ["messenger", "MESSENGER", "DynamoDB", "8443", "- budget ", "not in the stack inventory", "missing from the plan", "resources, expected", "the stack inventory holds"];
        stderr(o).lines().filter(|l| words.iter().any(|w| l.contains(w))).map(str::to_string).collect()
    };
    let compile = t.path().join("out");
    let o = worker_plan_compiling(&base, &on, &compile);
    assert_eq!(o.status.code(), Some(1), "the plan's other inputs are empty: {}", all(&o));
    assert_eq!(lines(&o), Vec::<String>::new(), "{}", all(&o));
    let counted = list(&step(&mut base, BUDGET, "ai-env-monthly")["inputs"]["costFilters"][0]["values"]);
    assert_eq!(counted[6..], ["Amazon DynamoDB", "Amazon Simple Storage Service", "AWS Data Transfer"], "what the messenger costs is counted");
    for (want, edit) in &cases {
        let mut steps = base.clone();
        edit(&mut steps);
        let o = worker_plan_again(&steps, Some(&on), &compile);
        assert!(o.status.code() == Some(1) && stderr(&o).contains(want), "want {want}: {}", lines(&o).join("\n"));
    }
    let o = worker_plan_again(&base, Some(&off), &compile);
    for want in ["aws:dynamodb/table:Table: not in the stack inventory: ai-env-messenger", "not in the stack inventory: ai-env-private-relay-from-ai-env-vm-egress-tcp-8443, ai-env-private-relay-from-bastion-tcp-8443"] {
        assert!(stderr(&o).contains(want), "want {want}: {}", lines(&o).join("\n"));
    }
    let o = worker_plan_again(&base, Some(&wrong), &compile);
    assert!(o.status.code() == Some(1) && stderr(&o).contains("MESSENGER=yes is neither on nor off"), "{}", all(&o));
}
