//! `ai-env egress …` and `ai-env proxy …` as processes (plan S5, W5) over the
//! fake aws CLI (tests/fakes/aws.sh, first on a pinned PATH): every call
//! pinned to eu-central-1 and its endpoint, the operator-account check, the
//! allowlist grammar and the 4 KB cap, drift in `egress status`.
//!
//! Each test gets a [`World`] (its own bridge root) with `[aws]
//! egress_connector_arn` and a `state/infra.toml` of S5 ids (S13: and the
//! relay's, which the fixtures carry too), a temp bin with
//! the fake as `aws` (`PATH=<bin>:/usr/bin:/bin`, `FAKE_AWS_PIN_ALL=1`), a
//! `FAKE_AWS_ANSWERS` directory seeded from tests/fixtures/egress (the golden
//! connector) and tests/fixtures/egress/ops (a stack without drift, in the
//! CLI's answer shapes), and a `FAKE_AWS_SSM_DIR` holding the four proxy
//! parameters (version 1 each). The `get-command-invocation` answers are
//! written per test: the `--status` hashes are computed from the parameters
//! at run time. Every run is bounded and asserts, over `FAKE_AWS_LOG`, that
//! each call carried `--region eu-central-1` and its service's pinned
//! `--endpoint-url`.
use super::cli::{code, stderr, stdout, World};
use crate::common::CONNECTOR;
use crate::temp_values::random_uuid;
use ai_env_cli::bridge::awscli::endpoint;
use ai_env_cli::bridge::config::Paths;
use ai_env_cli::bridge::egress::{param_name, value_sha256, EXTRAS_HEADER, PARAMS, SUSPENDED_HEADER, VMS_HAVE_IPV6};
use ai_env_cli::bridge::infra::InfraState;
use ai_env_cli::bridge::vm::registry::{self, RowStatus, VmRow};
use serde_json::{json, Value};
use std::fs;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

const INSTANCE: &str = "i-0123456789abcdef0";
const VPC: &str = "vpc-0123456789abcdef0";
const VM_SUBNET: &str = "subnet-0aaa1111bbbb2222c";
const VM_SG: &str = "sg-0ddd3333eeee4444f";
const PROXY_SG: &str = "sg-0fff5555aaaa6666b";
/// S13: the old relay as `make infra-status WRITE=1` records it, and the interface holding its address
/// (tests/fixtures/egress/ops/ec2.describe-network-interfaces.2.json, the second interface read of a status run).
const RELAY_INSTANCE: &str = "i-0123456789abcdef1";
const RELAY_SG: &str = "sg-0ccc9999dddd0000e";
const RELAY_ENI: &str = "eni-0bbb00000000000b1";
const RELAY_EIP: &str = "203.0.113.20";
/// What `egress status` reads for the relay's address (I-R60).
const RELAY_ENIS: &str = "ec2 describe-network-interfaces --filters Name=vpc-id,Values=vpc-0123456789abcdef0 Name=addresses.private-ip-address,Values=10.42.0.20 ";
/// The private relay in tests/fixtures/egress/private: its instance, group, interface, addresses and route table, and the
/// bastion's address there.
const PRIVATE_INSTANCE: &str = "i-0123456789abcdef2";
const PRIVATE_SG: &str = "sg-0ccc9999dddd0000f";
const PRIVATE_ENI: &str = "eni-0bbb00000000000b2";
const PRIVATE_IPV6: &str = "2001:db8:1234:1a02::20";
const PRIVATE_RTB: &str = "rtb-0a1b2c3d4e5f60004";
const BASTION_IPV6: &str = "2001:db8:77::10";
const STILL_ALLOWED: &str = "STILL ALLOWED on the proxy; `make proxy-stop` to fail closed";
const STATE_UNKNOWN: &str = "the proxy's state is unknown: `make proxy-stop` to fail closed";
const SQUID_CONF: &str = "http_port 10.42.0.10:3128\n";
const ALLOW: &str = "api.anthropic.com\nplatform.claude.com\nindex.crates.io\nstatic.crates.io\n";
/// What a reload sends (S8 operators): the reload document at its default version, applying (its `--status` is a
/// command of its own); `--if-changed` sends the other mode.
const RELOAD_SCRIPT: &str = "--document-name ai-env-proxy-reload --document-version $DEFAULT ";
/// What a status run sends: the status document (`rpm -q squid`, then `ai-env-proxy-reload --status`), no parameters.
const STATUS_SCRIPT: &str = "--document-name ai-env-proxy-status --document-version $DEFAULT ";
const APPLIED: &str = "ai-env-proxy-reload: applied (reconfigured): allowed=4 extras=0 suspended=0\n";

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("egress")
}

/// Run `c` with a 60 s bound (killed and failed past it), stdout piped.
fn bounded(c: Command) -> Output {
    bounded_with(c, Stdio::piped())
}

/// A stdout whose reader is gone before the child starts (`… | head -0`): every write fails with EPIPE.
fn closed_stdout() -> Stdio {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    Stdio::from(writer)
}

fn bounded_with(mut c: Command, stdout: Stdio) -> Output {
    // The program and its arguments only: the command's environment carries a key (Eg::cmd), never Debug-formatted.
    let what = std::iter::once(c.get_program()).chain(c.get_args()).map(|a| a.to_string_lossy().into_owned()).collect::<Vec<_>>().join(" ");
    let mut child = c.stdin(Stdio::null()).stdout(stdout).stderr(Stdio::piped()).spawn().unwrap_or_else(|e| panic!("{what}: {e}"));
    let (so, mut se) = (child.stdout.take(), child.stderr.take().unwrap());
    let out = std::thread::spawn(move || {
        let mut b = Vec::new();
        if let Some(mut so) = so {
            let _ = so.read_to_end(&mut b);
        }
        b
    });
    let err = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = se.read_to_end(&mut b);
        b
    });
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match child.try_wait().unwrap() {
            Some(status) => return Output { status, stdout: out.join().unwrap(), stderr: err.join().unwrap() },
            None if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                panic!("{what}: no exit within 60 s");
            }
        }
    }
}

/// One operator's world: the bridge root, the fake aws, its answers and Parameter Store.
struct Eg {
    w: World,
    path: String,
    log: PathBuf,
    answers: PathBuf,
    ssm: PathBuf,
}

impl Eg {
    fn new() -> Eg {
        use std::os::unix::fs::PermissionsExt as _;
        let w = World::new("");
        let toml = fs::read_to_string(w.bridge().join("bridge.toml")).unwrap();
        fs::write(w.bridge().join("bridge.toml"), toml.replacen("[aws]\n", &format!("[aws]\negress_connector_arn = \"{CONNECTOR}\"\n"), 1)).unwrap();
        let bin = w.root().join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::copy(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fakes/aws.sh"), bin.join("aws")).unwrap();
        fs::set_permissions(bin.join("aws"), fs::Permissions::from_mode(0o755)).unwrap();
        let answers = w.root().join("answers");
        fs::create_dir_all(&answers).unwrap();
        fs::copy(fixtures().join("lambda-core.get-network-connector.json"), answers.join("lambda-core.get-network-connector.json")).unwrap();
        for e in fs::read_dir(fixtures().join("ops")).unwrap().flatten() {
            fs::copy(e.path(), answers.join(e.file_name())).unwrap();
        }
        let eg = Eg { path: format!("{}:/usr/bin:/bin", bin.display()), log: w.root().join("aws.log"), ssm: w.root().join("ssm"), answers, w };
        for (p, v) in [("squid.conf", SQUID_CONF), ("allow", ALLOW), ("extras", EXTRAS_HEADER), ("suspended", SUSPENDED_HEADER)] {
            eg.set_param(p, v);
        }
        eg.write_state(|_| {});
        eg.reload_answer(0, "", APPLIED);
        eg
    }

    /// `state/infra.toml` as `make infra-status WRITE=1` writes it for the stack, changed by `f`.
    fn write_state(&self, f: impl FnOnce(&mut InfraState)) {
        let mut s = InfraState {
            stack: "dev".into(),
            written: "2026-10-01T10:00:00Z".into(),
            region: "eu-central-1".into(),
            image_arn: ai_env_cli::bridge::api::FAKE_IMAGE_ARN.into(),
            connector_arn: Some(CONNECTOR.into()),
            connector_name: Some("ai-env-egress".into()),
            proxy_private_ip: Some("10.42.0.10".into()),
            proxy_instance_id: Some(INSTANCE.into()),
            egress_vpc_id: Some(VPC.into()),
            vm_subnet_id: Some(VM_SUBNET.into()),
            vm_egress_security_group_id: Some(VM_SG.into()),
            proxy_security_group_id: Some(PROXY_SG.into()),
            dns_mode: Some("none".into()),
            parameter_prefix: Some("/ai-env/proxy".into()),
            connector_id: Some("nc-0a1b2c3d4e5f60718".into()),
            connector_state: Some("ACTIVE".into()),
            squid_conf_sha256: Some(value_sha256(SQUID_CONF)),
            allow_sha256: Some(value_sha256(ALLOW)),
            relay_instance_id: Some(RELAY_INSTANCE.into()),
            relay_security_group_id: Some(RELAY_SG.into()),
            relay_private_ip: Some("10.42.0.20".into()),
            relay_public_ip: Some(RELAY_EIP.into()),
            ..InfraState::default()
        };
        f(&mut s);
        fs::create_dir_all(self.w.bridge().join("state")).unwrap();
        fs::write(self.w.bridge().join("state").join("infra.toml"), toml::to_string(&s).unwrap()).unwrap();
    }

    fn paths(&self) -> Paths {
        Paths::from_root_and_env(self.w.bridge(), None)
    }

    /// `ai-env <args>` against this world's fakes, run as `ai-env as ops`
    /// leaves it (S8 operators §11.2: the ops key and its marker), but for
    /// `egress allow`, which only ai-env-deployer may run (O3): the
    /// deployer's key and marker. A test that needs another identity sets it
    /// after this.
    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = self.w.cmd(args);
        c.env("PATH", &self.path).env("FAKE_AWS_LOG", &self.log).env("FAKE_AWS_ANSWERS", &self.answers).env("FAKE_AWS_SSM_DIR", &self.ssm).env("FAKE_AWS_PIN_ALL", "1");
        use crate::aws_keys::{identity_env, DEPLOYER_TAIL, OPS_TAIL};
        let identity = if args.starts_with(&["egress", "allow"]) { identity_env("deployer", DEPLOYER_TAIL) } else { identity_env("ops", OPS_TAIL) };
        c.envs(identity);
        c
    }

    /// `ai-env <args>`, bounded, from a clean call log and per-op counters;
    /// every call it made must be pinned.
    fn run(&self, args: &[&str]) -> Output {
        self.run_env(args, &[])
    }

    fn run_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        self.reset();
        let mut c = self.cmd(args);
        for (k, v) in env {
            c.env(k, v);
        }
        let o = bounded(c);
        self.assert_pinned();
        o
    }

    /// [`Eg::run`] with stdout closed: a closed pipe must not end the command early.
    fn run_closed(&self, args: &[&str]) -> Output {
        self.reset();
        let o = bounded_with(self.cmd(args), closed_stdout());
        self.assert_pinned();
        o
    }

    fn reset(&self) {
        let _ = fs::remove_file(&self.log);
        for e in fs::read_dir(&self.answers).unwrap().flatten() {
            if e.file_name().to_string_lossy().starts_with(".count.") {
                fs::remove_file(e.path()).unwrap();
            }
        }
    }

    /// The aws calls of the last run, one argv per line.
    fn calls(&self) -> Vec<String> {
        fs::read_to_string(&self.log).unwrap_or_default().lines().map(str::to_string).collect()
    }

    fn ops(&self) -> Vec<String> {
        self.calls().iter().map(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" ")).collect()
    }

    fn has_op(&self, op: &str) -> bool {
        self.ops().iter().any(|o| o == op)
    }

    fn assert_pinned(&self) {
        for l in self.calls() {
            let service = l.split_whitespace().next().unwrap_or("");
            // S9: the transcripts bucket's reads pin S3's endpoint themselves (`egress::ops::S3_URL`).
            let url = if service == "s3api" { Some(ai_env_cli::bridge::egress::ops::S3_URL) } else { endpoint(service) };
            let url = url.unwrap_or_else(|| panic!("an unpinned service: {l}"));
            assert!(l.contains(" --region eu-central-1 ") && l.contains(&format!(" --endpoint-url {url} ")), "not pinned: {l}");
        }
    }

    fn answer(&self, name: &str, doc: &Value) {
        fs::write(self.answers.join(name), serde_json::to_string_pretty(doc).unwrap()).unwrap();
    }

    fn remove_answer(&self, name: &str) {
        let _ = fs::remove_file(self.answers.join(name));
    }

    fn fixture(&self, name: &str) -> Value {
        serde_json::from_str(&fs::read_to_string(fixtures().join("ops").join(name)).unwrap()).unwrap()
    }

    /// The green fixture `name`, changed by `f`, as the answer.
    fn mutate(&self, name: &str, f: impl FnOnce(&mut Value)) {
        let mut doc = self.fixture(name);
        f(&mut doc);
        self.answer(name, &doc);
    }

    fn restore(&self, name: &str) {
        fs::copy(fixtures().join("ops").join(name), self.answers.join(name)).unwrap();
    }

    fn param(&self, p: &str) -> String {
        fs::read_to_string(self.ssm.join(param_name(p).trim_start_matches('/'))).unwrap()
    }

    /// Parameter `p` holds `v`, version 1.
    fn set_param(&self, p: &str, v: &str) {
        let f = self.ssm.join(param_name(p).trim_start_matches('/'));
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(&f, v).unwrap();
        fs::write(format!("{}.version", f.display()), "1\n").unwrap();
    }

    /// The `get-command-invocation` answer `name` (`ssm.get-command-invocation[.N].json`) in the real shape.
    fn invocation_as(&self, name: &str, status: &str, code: i64, out: &str, err: &str) {
        self.answer(
            name,
            &json!({
                "CommandId": "0b1c2d3e-0000-4000-8000-000000000001", "InstanceId": INSTANCE, "Comment": "ai-env", "DocumentName": "AWS-RunShellScript",
                "DocumentVersion": "$DEFAULT", "PluginName": "aws:runShellScript", "ResponseCode": code, "ExecutionStartDateTime": "2026-10-01T10:00:00.100Z",
                "ExecutionElapsedTime": "PT0.4S", "ExecutionEndDateTime": "2026-10-01T10:00:00.500Z", "Status": status, "StatusDetails": status,
                "StandardOutputContent": out, "StandardOutputUrl": "", "StandardErrorContent": err, "StandardErrorUrl": "",
                "CloudWatchOutputConfig": {"CloudWatchLogGroupName": "", "CloudWatchOutputEnabled": false}
            }),
        );
    }

    fn invocation(&self, name: &str, code: i64, out: &str, err: &str) {
        self.invocation_as(name, if code == 0 { "Success" } else { "Failed" }, code, out, err);
    }

    /// Every `get-command-invocation`: the script's exit `code` with this output.
    fn reload_answer(&self, code: i64, out: &str, err: &str) {
        self.invocation("ssm.get-command-invocation.json", code, out, err);
    }

    /// `ai-env-proxy-reload --status` over the parameters as they are now, `with` some replaced (`tail` ends the line).
    fn status_line_with(&self, with: &[(&str, &str)], tail: &str) -> String {
        let sums: Vec<String> = PARAMS
            .iter()
            .map(|p| {
                let v = with.iter().find(|(q, _)| q == p).map_or_else(|| self.param(p), |(_, v)| (*v).to_string());
                format!("sha256_{p}={}", value_sha256(&v))
            })
            .collect();
        format!("squid=active allowed=4 extras=0 suspended=0 {} parse=ok{tail}", sums.join(" "))
    }

    fn status_line(&self, tail: &str) -> String {
        self.status_line_with(&[], tail)
    }

    /// The status command's answer: the rpm line, then the status line.
    fn status_answer(&self, tail: &str) {
        self.reload_answer(0, &format!("squid-6.13-1.amzn2023.0.1.aarch64\n{}\n", self.status_line(tail)), "");
    }

    /// A reload that applies and whose `--status` proves `param` now holds `value`.
    fn reload_proves(&self, param: &str, value: &str) {
        self.reload_answer(0, &format!("{}\n", self.status_line_with(&[(param, value)], " applied=yes")), APPLIED);
    }

    fn audit_rows(&self, event: &str) -> Vec<Value> {
        self.w.audit().lines().filter_map(|l| serde_json::from_str::<Value>(l).ok()).filter(|r| r["event"] == event).collect()
    }

    fn instance_state(&self, name: &str, state: &str) {
        let code = match state {
            "pending" => 0,
            "running" => 16,
            "shutting-down" => 32,
            "terminated" => 48,
            "stopping" => 64,
            _ => 80,
        };
        let mut doc = self.fixture("ec2.describe-instances.json");
        doc["Reservations"][0]["Instances"][0]["State"] = json!({"Code": code, "Name": state});
        self.answer(name, &doc);
    }

    fn proxy(&self, state: &str) {
        self.instance_state("ec2.describe-instances.json", state);
    }

    /// The stack after the S9 deploy and `make infra-status WRITE=1`: the
    /// transcript store recorded in `state/infra.toml` (the bucket, its
    /// account, the gateway endpoint, the proxy's route table, the two
    /// policies' canonical hashes), the endpoint on the proxy table (its
    /// policy in AWS's normalised text), the bucket's five reads green, and
    /// `allow` carrying the bucket's host as the stack renders it.
    fn s9(&self) {
        use ai_env_cli::bridge::infra::canonical_policy_sha256;
        let allow = format!("{ALLOW}{BUCKET_HOST}\n");
        self.set_param("allow", &allow);
        self.write_state(|s| {
            s.account_id = Some("123456789012".into());
            s.allow_sha256 = Some(value_sha256(&allow));
            s.transcripts_bucket = Some(BUCKET.into());
            s.s3_endpoint_id = Some(VPCE.into());
            s.proxy_route_table_id = Some(PROXY_RTB.into());
            s.s3_endpoint_policy_sha256 = Some(canonical_policy_sha256(ENDPOINT_POLICY).unwrap());
            s.transcripts_bucket_policy_sha256 = Some(canonical_policy_sha256(BUCKET_POLICY).unwrap());
        });
        let aws_text = serde_json::to_string_pretty(&serde_json::from_str::<Value>(ENDPOINT_POLICY).unwrap()).unwrap();
        self.answer("ec2.describe-vpc-endpoints.json", &json!({"VpcEndpoints": [{
            "VpcEndpointId": VPCE, "VpcEndpointType": "Gateway", "VpcId": VPC, "ServiceName": "com.amazonaws.eu-central-1.s3", "State": "available",
            "PolicyDocument": aws_text, "RouteTableIds": [PROXY_RTB], "SubnetIds": [], "Groups": [], "PrivateDnsEnabled": false, "OwnerId": "123456789012"
        }]}));
        // AWS writes the endpoint into its table as a route to the service's prefix list.
        self.mutate("ec2.describe-route-tables.json", |d| {
            d["RouteTables"][1]["Routes"].as_array_mut().unwrap().push(json!({"DestinationPrefixListId": "pl-0aaa1111bbbb2222c", "GatewayId": VPCE, "Origin": "CreateRoute", "State": "active"}));
        });
        self.answer("s3api.get-bucket-versioning.json", &json!({"Status": "Enabled"}));
        self.answer("s3api.get-bucket-encryption.json", &json!({"ServerSideEncryptionConfiguration": {"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": false}]}}));
        self.answer("s3api.get-bucket-ownership-controls.json", &json!({"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}));
        self.answer("s3api.get-public-access-block.json", &json!({"PublicAccessBlockConfiguration": {"BlockPublicAcls": true, "IgnorePublicAcls": true, "BlockPublicPolicy": true, "RestrictPublicBuckets": true}}));
        self.answer("s3api.get-bucket-policy.json", &json!({"Policy": BUCKET_POLICY}));
    }

    /// The answers of tests/fixtures/egress/private for VMs with IPv4 alone: their rules and network ACL name the relay's IPv4
    /// address, and neither the connector nor an interface of it has IPv6.
    fn vms_with_ipv4(&self) {
        edit_answer(self, "lambda-core.get-network-connector.json", |d| d["Configuration"]["VpcEgressConfiguration"]["NetworkProtocol"] = json!("IPv4"));
        edit_answer(self, "ec2.describe-network-interfaces.json", |d| d["NetworkInterfaces"].as_array_mut().unwrap().iter_mut().for_each(|i| i["Ipv6Addresses"] = json!([])));
        edit_answer(self, "ec2.describe-security-groups.json", |d| {
            for rule in d["SecurityGroups"][0]["IpPermissionsEgress"].as_array_mut().unwrap().iter_mut().filter(|r| r["Ipv6Ranges"] != json!([])) {
                rule["Ipv6Ranges"] = json!([]);
                rule["IpRanges"] = json!([{"CidrIp": "10.42.2.20/32"}]);
            }
        });
        edit_answer(self, "ec2.describe-network-acls.json", |d| {
            for entry in d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().iter_mut().filter(|e| e["RuleAction"] == "allow" && !e["Ipv6CidrBlock"].is_null()) {
                entry.as_object_mut().unwrap().remove("Ipv6CidrBlock");
                entry["CidrBlock"] = json!("10.42.2.20/32");
            }
        });
    }

    /// The stack of [`Eg::s9`] with both relays, the messenger on the private one and the VMs moved there
    /// (`RELAY_ENTRANCES=moved`): the answers of tests/fixtures/egress/private and what the stack records of them.
    fn moved(&self) {
        use ai_env_cli::bridge::infra::canonical_policy_sha256;
        self.s9();
        for e in fs::read_dir(fixtures().join("private")).unwrap().flatten() {
            fs::copy(e.path(), self.answers.join(e.file_name())).unwrap();
        }
        if !VMS_HAVE_IPV6 {
            self.vms_with_ipv4();
        }
        edit_answer(self, "ec2.describe-vpc-endpoints.json", |d| {
            d["VpcEndpoints"][0]["RouteTableIds"] = json!([PROXY_RTB, PRIVATE_RTB]);
            let mut dynamodb = d["VpcEndpoints"][0].clone();
            dynamodb["VpcEndpointId"] = json!(DYNAMODB_VPCE);
            dynamodb["ServiceName"] = json!("com.amazonaws.eu-central-1.dynamodb");
            dynamodb["PolicyDocument"] = json!(MESSENGER_POLICY);
            dynamodb["RouteTableIds"] = json!([PRIVATE_RTB]);
            d["VpcEndpoints"].as_array_mut().unwrap().push(dynamodb);
        });
        self.edit_state(|s| {
            s.relay_entrances = Some("moved".into());
            s.vpc_id = Some(VPC.into());
            s.vpc_ipv6_block = Some("2001:db8:1234:1a00::/56".into());
            s.relay_address = Some(PRIVATE_IPV6.into());
            s.relay_vm_address = Some(if VMS_HAVE_IPV6 { format!("[{PRIVATE_IPV6}]:7443") } else { "10.42.2.20:7443".into() });
            s.bastion_ipv6 = Some(BASTION_IPV6.into());
            s.relay_instance_id = Some(PRIVATE_INSTANCE.into());
            s.relay_security_group_id = Some(PRIVATE_SG.into());
            s.relay_private_ip = Some("10.42.2.20".into());
            s.relay_old_instance_id = Some(RELAY_INSTANCE.into());
            s.messenger_table = Some("ai-env-messenger".into());
            s.dynamodb_endpoint_id = Some(DYNAMODB_VPCE.into());
            s.dynamodb_endpoint_policy_sha256 = Some(canonical_policy_sha256(MESSENGER_POLICY).unwrap());
        });
    }

    /// `state/infra.toml` as it is, changed by `f`.
    fn edit_state(&self, f: impl FnOnce(&mut InfraState)) {
        let mut s = ai_env_cli::bridge::infra::read_infra_state(&self.paths()).unwrap().unwrap();
        f(&mut s);
        fs::write(self.paths().infra_state(), toml::to_string(&s).unwrap()).unwrap();
    }

    /// The rows of a status run that are not ok, `<status> <check>`, and its text; the exit code goes by them.
    fn not_ok(&self) -> (Vec<String>, String) {
        let o = self.run(&["egress", "status"]);
        let bad: Vec<String> = rows(&o).into_iter().filter(|(s, _)| s != "ok").map(|(s, c)| format!("{s} {c}")).collect();
        let want = if bad.iter().any(|b| b.starts_with("DRIFT")) { 1 } else if bad.is_empty() { 0 } else { 7 };
        assert_eq!(code(&o), want, "{}\n{}", stdout(&o), stderr(&o));
        (bad, stdout(&o))
    }
}

/// The messenger's endpoint for DynamoDB and its policy.
const DYNAMODB_VPCE: &str = "vpce-0123456789abcdef1";
const MESSENGER_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["dynamodb:GetItem","dynamodb:PutItem"],"Resource":["arn:aws:dynamodb:eu-central-1:123456789012:table/ai-env-messenger"]}]}"#;

// ---- S9: the transcript store's endpoint, bucket and allowlist host ----

const BUCKET: &str = "ai-env-transcripts-123456789012";
const BUCKET_HOST: &str = "ai-env-transcripts-123456789012.s3.eu-central-1.amazonaws.com";
const VPCE: &str = "vpce-0123456789abcdef0";
/// The proxy subnet's route table in tests/fixtures/egress/ops; the VM subnet's is `…60003`.
const PROXY_RTB: &str = "rtb-0a1b2c3d4e5f60002";
const VM_RTB: &str = "rtb-0a1b2c3d4e5f60003";
/// plans/s9-contracts.md §7.3 for the example account.
const ENDPOINT_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Sid":"TranscriptsOfTheRuntimeUser","Effect":"Allow","Principal":"*","Action":["s3:GetObject","s3:GetObjectVersion","s3:PutObject"],"Resource":["arn:aws:s3:::ai-env-transcripts-123456789012/v1/*"],"Condition":{"ArnEquals":{"aws:PrincipalArn":"arn:aws:iam::123456789012:user/ai-env-runtime"},"StringEquals":{"s3:ResourceAccount":"123456789012"}}},{"Sid":"Al2023Repos","Effect":"Allow","Principal":"*","Action":["s3:GetObject"],"Resource":["arn:aws:s3:::al2023-repos-eu-central-1-de612dc2/*"]}]}"#;
/// A bucket policy of §7.4's shape (its first statement).
const BUCKET_POLICY: &str = r#"{"Version":"2012-10-17","Statement":[{"Sid":"DenyWithoutTls","Effect":"Deny","Principal":"*","Action":["s3:*"],"Resource":["arn:aws:s3:::ai-env-transcripts-123456789012","arn:aws:s3:::ai-env-transcripts-123456789012/*"],"Condition":{"Bool":{"aws:SecureTransport":"false"}}}]}"#;

/// `stderr` has `line` as one whole line.
fn has_line(o: &Output, line: &str) -> bool {
    stderr(o).lines().any(|l| l == line)
}

/// The rows of a status run, `(status, check)`.
fn rows(o: &Output) -> Vec<(String, String)> {
    stdout(o)
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            Some((it.next()?.to_string(), it.next()?.to_string()))
        })
        .collect()
}

fn row(o: &Output, check: &str) -> String {
    stdout(o).lines().find(|l| l.split_whitespace().nth(1) == Some(check)).unwrap_or_default().to_string()
}

/// I-R60's rows of a stack in dnsMode none without the transcript store.
const GREEN_ROWS: [&str; 23] = [
    "connector",
    "connector-enis",
    "vm-route-table",
    "ipv6-routes",
    "vm-nacl",
    "vm-sg",
    "proxy-sg",
    "relay-sg",
    "default-sg",
    "ipv6-sgs",
    "vpc",
    "vpc-dns",
    "dhcp-options",
    "vpc-endpoints",
    "vpc-peering",
    "nat-gateways",
    "relay-endpoint",
    "proxy-instance",
    "proxy-ssm",
    "squid-rpm",
    "proxy-config",
    "parameters",
    "stack-params",
];

#[test]
fn status_all_green_checks_every_part_and_pins_every_call() {
    let t = Eg::new();
    t.status_answer(" applied=yes");
    let o = t.run(&["egress", "status"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let checks: Vec<String> = rows(&o)
        .iter()
        .map(|(s, c)| {
            assert_eq!(s, "ok", "{}", stdout(&o));
            c.clone()
        })
        .collect();
    assert_eq!(checks, GREEN_ROWS);
    assert!(stdout(&o).contains("10.42.1.17, 10.42.1.18") && stdout(&o).contains("squid-6.13-1"), "{}", stdout(&o));
    assert!(row(&o, "stack-params").contains("squid.conf and allow are what the stack rendered"), "{}", stdout(&o));
    // The operator check first; the managed ENIs asked for; one status command with the rpm and --status lines.
    let calls = t.calls();
    assert_eq!(t.ops()[0], "sts get-caller-identity", "{calls:?}");
    assert!(calls.iter().any(|l| l.starts_with("ec2 describe-network-interfaces --include-managed-resources --filters Name=subnet-id,Values=subnet-0aaa1111bbbb2222c ")), "{calls:?}");
    assert!(calls.iter().any(|l| l.starts_with("ec2 describe-network-acls --filters Name=association.subnet-id,Values=subnet-0aaa1111bbbb2222c ")), "{calls:?}");
    assert!(calls.iter().any(|l| l.starts_with(&format!("lambda-core get-network-connector --identifier {CONNECTOR} "))), "{calls:?}");
    // S13 (I-T40): one read of who holds the relay's address, after the VM subnet's interfaces; the relay's rows.
    let vm_enis = calls.iter().position(|l| l.starts_with("ec2 describe-network-interfaces --include-managed-resources ")).unwrap();
    let relay_enis: Vec<usize> = calls.iter().enumerate().filter(|(_, l)| l.starts_with(RELAY_ENIS)).map(|(i, _)| i).collect();
    assert!(relay_enis.len() == 1 && relay_enis[0] > vm_enis, "{calls:?}");
    assert!(row(&o, "relay-endpoint").contains(&format!("{RELAY_ENI} of {RELAY_INSTANCE}: 10.42.0.20, [{RELAY_SG}], public {RELAY_EIP}, IPv6 none")), "{}", stdout(&o));
    assert!(row(&o, "relay-sg").contains(&format!("{RELAY_SG}: ingress tcp 443 from 0.0.0.0/0, tcp 7443 from {VM_SG}")), "{}", stdout(&o));
    assert!(row(&o, "vm-sg").contains("and tcp 7443 → 10.42.0.20/32 only") && row(&o, "vm-nacl").contains("and tcp 7443 to 10.42.0.20/32"), "{}", stdout(&o));
    let send: Vec<&String> = calls.iter().filter(|l| l.starts_with("ssm send-command")).collect();
    assert_eq!(send.len(), 1, "{calls:?}");
    assert!(send[0].contains(STATUS_SCRIPT) && send[0].contains(" --comment ai-env egress status --timeout-seconds 60 ") && !send[0].contains("--parameters"), "{}", send[0]);
    assert!(calls.iter().any(|l| l.starts_with("ssm get-parameters --names /ai-env/proxy/squid.conf /ai-env/proxy/allow /ai-env/proxy/extras /ai-env/proxy/suspended ")), "{calls:?}");
    assert!(!calls.iter().any(|l| l.contains("put-parameter") || l.contains("start-instances") || l.contains("stop-instances") || l.starts_with("route53resolver")), "status writes nothing; no DNS Firewall in mode none: {calls:?}");
    // --json: one document with every row.
    let o = t.run(&["egress", "status", "--json"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(doc["ok"], true);
    assert_eq!(doc["rows"].as_array().unwrap().len(), GREEN_ROWS.len());
    assert!(doc["rows"].as_array().unwrap().iter().all(|r| r["status"] == "ok"), "{doc}");
}

#[test]
fn status_flags_drift_by_name_and_exits_1() {
    let t = Eg::new();
    t.status_answer(" applied=yes");
    let drift = |o: &Output, check: &str, detail: &str| {
        assert_eq!(code(o), 1, "{check}: {}\n{}", stdout(o), stderr(o));
        assert!(stderr(o).contains(&format!("egress status: drift in {check}")), "{check}: {}", stderr(o));
        let line = row(o, check);
        assert!(line.starts_with("DRIFT") && line.contains(detail), "{check}: {line}\n{}", stdout(o));
    };
    // An extra route in the VM subnet's table.
    t.mutate("ec2.describe-route-tables.json", |d| {
        d["RouteTables"][2]["Routes"].as_array_mut().unwrap().push(json!({"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0123456789abcdef0", "Origin": "CreateRoute", "State": "active"}));
    });
    drift(&t.run(&["egress", "status"]), "vm-route-table", "0.0.0.0/0 → igw-0123456789abcdef0");
    assert_eq!(code(&t.run_closed(&["egress", "status"])), 1, "a closed stdout never hides drift");
    // Route propagation from a virtual private gateway.
    t.mutate("ec2.describe-route-tables.json", |d| d["RouteTables"][2]["PropagatingVgws"] = json!([{"GatewayId": "vgw-0123456789abcdef0"}]));
    drift(&t.run(&["egress", "status"]), "vm-route-table", "virtual private gateway");
    // Its explicit association gone: the subnet falls back to the main table — fine while it is local only, drift once it routes out.
    t.mutate("ec2.describe-route-tables.json", |d| {
        d["RouteTables"].as_array_mut().unwrap().remove(2);
    });
    let o = t.run(&["egress", "status"]);
    assert!(code(&o) == 0 && row(&o, "vm-route-table").starts_with("ok") && row(&o, "vm-route-table").contains("the VPC's main table"), "{}", stdout(&o));
    t.mutate("ec2.describe-route-tables.json", |d| {
        d["RouteTables"].as_array_mut().unwrap().remove(2);
        d["RouteTables"][0]["Routes"].as_array_mut().unwrap().push(json!({"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-0123456789abcdef0"}));
    });
    drift(&t.run(&["egress", "status"]), "vm-route-table", "the VPC's main table");
    t.restore("ec2.describe-route-tables.json");
    // The VM subnet on the VPC's default NACL; an extra allow on its own.
    t.mutate("ec2.describe-network-acls.json", |d| d["NetworkAcls"][0]["IsDefault"] = json!(true));
    drift(&t.run(&["egress", "status"]), "vm-nacl", "default network ACL");
    t.mutate("ec2.describe-network-acls.json", |d| {
        d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().push(json!({"CidrBlock": "0.0.0.0/0", "Egress": true, "PortRange": {"From": 443, "To": 443}, "Protocol": "6", "RuleAction": "allow", "RuleNumber": 110}));
    });
    drift(&t.run(&["egress", "status"]), "vm-nacl", "unexpected egress allow tcp 443 cidr:0.0.0.0/0");
    t.restore("ec2.describe-network-acls.json");
    // A wider CIDR on the VM SG's egress, then an extra rule on the proxy SG.
    t.mutate("ec2.describe-security-groups.json", |d| d["SecurityGroups"][0]["IpPermissionsEgress"][0]["IpRanges"].as_array_mut().unwrap().push(json!({"CidrIp": "0.0.0.0/0"})));
    drift(&t.run(&["egress", "status"]), "vm-sg", "unexpected tcp 3128 cidr:0.0.0.0/0");
    t.mutate("ec2.describe-security-groups.json", |d| {
        d["SecurityGroups"][1]["IpPermissions"].as_array_mut().unwrap().push(json!({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": []}));
    });
    drift(&t.run(&["egress", "status"]), "proxy-sg", "ingress: unexpected tcp 22 cidr:0.0.0.0/0");
    t.restore("ec2.describe-security-groups.json");
    // S13 (I-T41): the relay's private port open to anywhere; the VM group's relay rule widened to the proxy subnet; the
    // relay's address held by another instance; the NACL's relay egress entry gone.
    t.mutate("ec2.describe-security-groups.json", |d| {
        let relay = d["SecurityGroups"].as_array_mut().unwrap().iter_mut().find(|g| g["GroupId"] == RELAY_SG).unwrap();
        relay["IpPermissions"][1]["IpRanges"] = json!([{"CidrIp": "0.0.0.0/0"}]);
    });
    drift(&t.run(&["egress", "status"]), "relay-sg", "ingress: unexpected tcp 7443 cidr:0.0.0.0/0");
    t.mutate("ec2.describe-security-groups.json", |d| d["SecurityGroups"][0]["IpPermissionsEgress"][1]["IpRanges"][0]["CidrIp"] = json!("10.42.0.0/24"));
    drift(&t.run(&["egress", "status"]), "vm-sg", "egress: unexpected tcp 7443 cidr:10.42.0.0/24; missing tcp 7443 cidr:10.42.0.20/32");
    t.restore("ec2.describe-security-groups.json");
    t.mutate("ec2.describe-network-interfaces.2.json", |d| d["NetworkInterfaces"][0]["Attachment"]["InstanceId"] = json!("i-0fedcba9876543210"));
    drift(&t.run(&["egress", "status"]), "relay-endpoint", &format!("{RELAY_ENI} holds 10.42.0.20 for i-0fedcba9876543210, not the relay instance {RELAY_INSTANCE}"));
    t.restore("ec2.describe-network-interfaces.2.json");
    t.mutate("ec2.describe-network-acls.json", |d| d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().retain(|e| !(e["Egress"] == true && e["RuleNumber"] == 110)));
    drift(&t.run(&["egress", "status"]), "vm-nacl", "acl-0123456789abcdef0: missing egress allow tcp 7443 cidr:10.42.0.20/32");
    t.restore("ec2.describe-network-acls.json");
    // DNS support on in dnsMode none; a VPC endpoint; the connector still PENDING; an ACTIVE connector without ENIs.
    t.answer("ec2.describe-vpc-attribute.1.json", &json!({"VpcId": VPC, "EnableDnsSupport": {"Value": true}}));
    drift(&t.run(&["egress", "status"]), "vpc-dns", "enableDnsSupport true");
    t.restore("ec2.describe-vpc-attribute.1.json");
    t.answer("ec2.describe-vpc-endpoints.json", &json!({"VpcEndpoints": [{"VpcEndpointId": "vpce-0123456789abcdef0", "VpcEndpointType": "Gateway", "VpcId": VPC, "ServiceName": "com.amazonaws.eu-central-1.s3", "State": "available"}]}));
    drift(&t.run(&["egress", "status"]), "vpc-endpoints", "vpce-0123456789abcdef0");
    t.restore("ec2.describe-vpc-endpoints.json");
    let mut pending: Value = serde_json::from_str(&fs::read_to_string(fixtures().join("lambda-core.get-network-connector.json")).unwrap()).unwrap();
    pending["State"] = json!("PENDING");
    t.answer("lambda-core.get-network-connector.json", &pending);
    drift(&t.run(&["egress", "status"]), "connector", "State PENDING");
    fs::copy(fixtures().join("lambda-core.get-network-connector.json"), t.answers.join("lambda-core.get-network-connector.json")).unwrap();
    // No connector ENI: skipped while no vpc VM runs (they may exist only then), drift while one does.
    t.answer("ec2.describe-network-interfaces.json", &json!({"NetworkInterfaces": []}));
    let paths = t.paths();
    registry::write_row(&paths, &vm_row(1, "vpc", RowStatus::Running, -10)).unwrap();
    registry::write_row(&paths, &vm_row(2, "internet", RowStatus::Running, 3000)).unwrap();
    let o = t.run(&["egress", "status", "--json"]);
    assert_eq!(code(&o), 0, "an idle stack is never drift: {}", stdout(&o));
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert!(doc["ok"] == true && doc["unknown"] == json!(["connector-enis"]), "{doc}");
    let live = vm_row(3, "vpc", RowStatus::Running, 3000);
    registry::write_row(&paths, &live).unwrap();
    drift(&t.run(&["egress", "status"]), "connector-enis", &format!("the connector is ACTIVE and the vpc VM {} runs", live.id));
    registry::remove_row(&paths, &live).unwrap();
    t.restore("ec2.describe-network-interfaces.json");
    // The state names a proxy the stack replaced.
    t.proxy("terminated");
    drift(&t.run(&["egress", "status"]), "proxy-instance", "names a proxy that no longer exists (i-0123456789abcdef0)");
    t.restore("ec2.describe-instances.json");
    // A parameter changed since the proxy's status line was taken: its hash differs.
    let old = t.status_line(" applied=yes");
    t.set_param("extras", &format!("{EXTRAS_HEADER}github.com\tai-env\n"));
    t.reload_answer(0, &format!("squid-6.13-1.amzn2023.0.1.aarch64\n{old}\n"), "");
    drift(&t.run(&["egress", "status"]), "parameters", "extras: the proxy reads sha256");
    // applied=no: the proxy still serves an older config.
    t.status_answer(" applied=no");
    drift(&t.run(&["egress", "status"]), "proxy-config", "the proxy serves an older config: ai-env egress reload");
    // squid.conf edited outside `make deploy` (the proxy serves it, hashes agree): not what the stack rendered.
    t.set_param("squid.conf", &format!("{SQUID_CONF}http_access allow all\n"));
    t.status_answer(" applied=yes");
    drift(&t.run(&["egress", "status"]), "stack-params", "squid.conf differs from what the stack rendered");
    t.set_param("squid.conf", SQUID_CONF);
    t.status_answer(" applied=yes");
    assert_eq!(code(&t.run(&["egress", "status"])), 0, "green again");
}

/// Before the private relay's network the stack has no IPv6 at all: at each place it is drift, and what was not read is
/// unknown (exit 7), never ok.
#[test]
fn status_flags_any_ipv6_before_the_private_relays_network() {
    let t = Eg::new();
    t.status_answer(" applied=yes");
    let route = json!({"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-0123456789abcdef0", "Origin": "CreateRoute", "State": "active"});
    // One place at a time: the fixture that holds it, the change, the rows that drift.
    type Change<'a> = Box<dyn Fn(&mut Value) + 'a>;
    let places: [(&str, Change<'_>, &[&str]); 9] = [
        ("ec2.describe-vpcs.json", Box::new(|d| d["Vpcs"][0]["Ipv6CidrBlockAssociationSet"] = json!([{"Ipv6CidrBlock": "2001:db8:1234:1a00::/56", "Ipv6CidrBlockState": {"State": "associated"}, "Ipv6Pool": "Amazon"}])), &["vpc"]),
        ("ec2.describe-route-tables.json", Box::new(|d| d["RouteTables"][2]["Routes"].as_array_mut().unwrap().push(route.clone())), &["vm-route-table", "ipv6-routes"]),
        ("ec2.describe-route-tables.json", Box::new(|d| d["RouteTables"][1]["Routes"].as_array_mut().unwrap().push(route.clone())), &["ipv6-routes"]),
        (
            "ec2.describe-network-acls.json",
            Box::new(|d| d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().push(json!({"RuleNumber": 120, "Egress": true, "Protocol": "-1", "RuleAction": "allow", "Ipv6CidrBlock": "::/0"}))),
            &["vm-nacl"],
        ),
        ("ec2.describe-security-groups.json", Box::new(|d| d["SecurityGroups"][1]["IpPermissionsEgress"][0]["Ipv6Ranges"] = json!([{"CidrIpv6": "::/0"}])), &["proxy-sg", "ipv6-sgs"]),
        ("ec2.describe-security-groups.json", Box::new(|d| d["SecurityGroups"][3]["IpPermissions"][0]["Ipv6Ranges"] = json!([{"CidrIpv6": "::/0"}])), &["relay-sg", "ipv6-sgs"]),
        ("ec2.describe-network-interfaces.json", Box::new(|d| d["NetworkInterfaces"][1]["Ipv6Addresses"] = json!([{"Ipv6Address": "2001:db8:1234:1a01::17"}])), &["connector-enis"]),
        ("ec2.describe-network-interfaces.2.json", Box::new(|d| d["NetworkInterfaces"][0]["Ipv6Addresses"] = json!([{"Ipv6Address": "2001:db8:1234:1a00::20"}])), &["relay-endpoint"]),
        ("ec2.describe-instances.json", Box::new(|d| d["Reservations"][0]["Instances"][0]["NetworkInterfaces"][0]["Ipv6Addresses"] = json!([{"Ipv6Address": "2001:db8:1234:1a00::10"}])), &["proxy-instance"]),
    ];
    for (name, change, want) in &places {
        t.mutate(name, change);
        let (bad, text) = t.not_ok();
        assert_eq!(bad, want.iter().map(|r| format!("DRIFT {r}")).collect::<Vec<_>>(), "{name}: {text}");
        t.restore(name);
    }
    // Not read: unknown.
    let o = t.run_env(&["egress", "status"], &[("FAKE_AWS_FAIL_OP", "ec2 describe-vpcs")]);
    assert_eq!(code(&o), 7, "{}\n{}", stdout(&o), stderr(&o));
    for check in ["vm-route-table", "ipv6-routes", "vpc"] {
        assert!(row(&o, check).starts_with("unknown"), "{check}: {}", stdout(&o));
    }
}

/// Both relays side by side: every row of the stack in the stage `moved` is green, the private relay's own rows are
/// there and the old one's beside them; the VMs' network, the bastion's peering and each relay's group and interface drift
/// by name; the record of another stage judges the same answers by that stage's rules.
#[test]
fn status_judges_the_private_relay_beside_the_old_one() {
    // The VMs' network that this ai-env expects, and the other one.
    let (protocols, to_relay) = if VMS_HAVE_IPV6 { (["DualStack", "IPv4"], format!("{PRIVATE_IPV6}/128")) } else { (["IPv4", "DualStack"], "10.42.2.20/32".to_string()) };
    let t = Eg::new();
    t.moved();
    t.status_answer(" applied=yes");
    let o = t.run(&["egress", "status"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let mut want: Vec<&str> = GREEN_ROWS.to_vec();
    for (after, more) in [("vm-route-table", "proxy-routes"), ("ipv6-routes", "relay-routes"), ("relay-sg", "old-relay-sg"), ("vpc-endpoints", "transcripts-bucket"), ("relay-endpoint", "old-relay-endpoint")] {
        want.insert(want.iter().position(|c| *c == after).unwrap() + 1, more);
    }
    assert_eq!(rows(&o).iter().map(|(_, c)| c.as_str()).collect::<Vec<_>>(), want);
    for (check, says) in [
        ("connector", format!("{}, [MicroVm]", protocols[0])),
        ("relay-routes", format!("{PRIVATE_RTB}: ::/0 → eigw-0123456789abcdef0, {BASTION_IPV6}/128 → pcx-0123456789abcdef0")),
        ("vm-sg", format!("tcp 7443 → 10.42.0.20/32 and tcp 7443 → {to_relay} and tcp 8443 → {to_relay} only")),
        ("relay-sg", format!("{PRIVATE_SG}: ingress tcp 443 from {BASTION_IPV6}/128, tcp 7443 from {VM_SG}")),
        ("old-relay-sg", format!("{RELAY_SG}: ingress tcp 443 from 0.0.0.0/0, tcp 7443 from {VM_SG}")),
        ("vpc-peering", "pcx-0123456789abcdef0: active, the bastion's".to_string()),
        ("relay-endpoint", format!("{PRIVATE_ENI} of {PRIVATE_INSTANCE}: 10.42.2.20, [{PRIVATE_SG}], public none, IPv6 {PRIVATE_IPV6}")),
        ("old-relay-endpoint", format!("{RELAY_ENI} of {RELAY_INSTANCE}: 10.42.0.20, [{RELAY_SG}], public {RELAY_EIP}, IPv6 none")),
    ] {
        assert!(row(&o, check).contains(&says), "{check}: {}", row(&o, check));
    }
    // One read of who holds each relay's address, the serving one's first.
    let held: Vec<String> = t.calls().iter().filter_map(|l| l.split_once("Name=addresses.private-ip-address,Values=").map(|(_, r)| r.split(' ').next().unwrap().to_string())).collect();
    assert_eq!(held, ["10.42.2.20", "10.42.0.20"]);
    let drift = |name: &str, f: &dyn Fn(&mut Value), want: &[&str]| {
        let file = if name.starts_with("lambda-core") { format!("{name}.json") } else { format!("ec2.describe-{name}.json") };
        let green = fs::read(t.answers.join(&file)).unwrap();
        edit_answer(&t, &file, f);
        let (bad, text) = t.not_ok();
        assert_eq!(bad, want.iter().map(|r| format!("DRIFT {r}")).collect::<Vec<_>>(), "{name}: {text}");
        fs::write(t.answers.join(&file), green).unwrap();
    };
    drift("lambda-core.get-network-connector", &|d| d["Configuration"]["VpcEgressConfiguration"]["NetworkProtocol"] = json!(protocols[1]), &["connector"]);
    drift("route-tables", &|d| d["RouteTables"][3]["Routes"].as_array_mut().unwrap().push(json!({"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-0123456789abcdef0"})), &["relay-routes"]);
    drift("route-tables", &|d| d["RouteTables"][1]["Routes"].as_array_mut().unwrap().push(json!({"DestinationIpv6CidrBlock": "::/0", "GatewayId": "igw-0123456789abcdef0"})), &["proxy-routes", "ipv6-routes"]);
    drift("network-interfaces.2", &|d| d["NetworkInterfaces"][0]["Association"] = json!({"PublicIp": "198.51.100.9"}), &["relay-endpoint"]);
    drift("network-interfaces.3", &|d| d["NetworkInterfaces"][0]["Attachment"]["InstanceId"] = json!(PRIVATE_INSTANCE), &["old-relay-endpoint"]);
    drift("security-groups", &|d| d["SecurityGroups"][4]["IpPermissions"][0]["Ipv6Ranges"][0]["CidrIpv6"] = json!("::/0"), &["relay-sg"]);
    drift("security-groups", &|d| d["SecurityGroups"][3]["IpPermissions"][1]["IpRanges"] = json!([{"CidrIp": "0.0.0.0/0"}]), &["old-relay-sg"]);
    drift("vpc-peering-connections", &|d| d["VpcPeeringConnections"][0]["Status"]["Code"] = json!("pending-acceptance"), &["vpc-peering"]);
    drift("vpc-endpoints", &|d| d["VpcEndpoints"][1]["RouteTableIds"] = json!([PROXY_RTB, PRIVATE_RTB]), &["vpc-endpoints"]);
    // The same answers by another stage's record: `private` closes the old relay's way in, `done` has no old relay at all.
    t.edit_state(|s| s.relay_entrances = Some("private".into()));
    assert_eq!(t.not_ok().0, ["DRIFT old-relay-sg"]);
    t.edit_state(|s| {
        s.relay_entrances = Some("done".into());
        s.relay_old_instance_id = None;
        s.relay_public_ip = None;
    });
    assert_eq!(t.not_ok().0, ["DRIFT vm-nacl", "DRIFT vm-sg"]);
    // A word this ai-env does not know judges nothing that depends on it, and passes nothing.
    t.edit_state(|s| s.relay_entrances = Some("sealed".into()));
    let (bad, text) = t.not_ok();
    assert!(bad.iter().all(|b| b.starts_with("unknown ")) && ["connector", "ipv6-routes", "vm-nacl", "relay-sg", "relay-endpoint", "vpc-peering"].iter().all(|c| bad.contains(&format!("unknown {c}"))), "{text}");
    assert!(text.contains("relay_entrances \"sealed\" is none of public, both, moved, private, done"), "{text}");
}

/// The network of the private relay made and peered before its server exists (`public`): its group and routes have rows of
/// their own, everything else is as it was.
#[test]
fn status_after_the_network_step_judges_the_empty_place_of_the_private_relay() {
    let t = Eg::new();
    t.moved();
    t.status_answer(" applied=yes");
    t.write_state(|_| {});
    t.s9();
    for name in ["vpcs", "vpc-peering-connections", "route-tables", "security-groups"] {
        fs::copy(fixtures().join("private").join(format!("ec2.describe-{name}.json")), t.answers.join(format!("ec2.describe-{name}.json"))).unwrap();
    }
    for name in ["ec2.describe-network-acls.json", "ec2.describe-network-interfaces.json", "ec2.describe-network-interfaces.2.json"] {
        t.restore(name);
    }
    fs::copy(fixtures().join("lambda-core.get-network-connector.json"), t.answers.join("lambda-core.get-network-connector.json")).unwrap();
    edit_answer(&t, "ec2.describe-vpc-endpoints.json", |d| d["VpcEndpoints"][0]["RouteTableIds"] = json!([PROXY_RTB, PRIVATE_RTB]));
    edit_answer(&t, "ec2.describe-route-tables.json", |d| d["RouteTables"][3]["Routes"].as_array_mut().unwrap().retain(|r| r["GatewayId"] != DYNAMODB_VPCE));
    edit_answer(&t, "ec2.describe-security-groups.json", |d| {
        d["SecurityGroups"][0]["IpPermissionsEgress"].as_array_mut().unwrap().truncate(2);
        d["SecurityGroups"][4]["IpPermissions"].as_array_mut().unwrap().retain(|r| r["FromPort"] != 8443);
    });
    t.edit_state(|s| {
        s.relay_entrances = Some("public".into());
        s.vpc_ipv6_block = Some("2001:db8:1234:1a00::/56".into());
        s.relay_address = Some(PRIVATE_IPV6.into());
        s.bastion_ipv6 = Some(BASTION_IPV6.into());
    });
    let (bad, text) = t.not_ok();
    assert_eq!(bad, Vec::<String>::new(), "{text}");
    let o = t.run(&["egress", "status"]);
    assert!(row(&o, "private-relay-sg").contains(&format!("{PRIVATE_SG}: ingress tcp 443 from {BASTION_IPV6}/128, tcp 7443 from {VM_SG}, icmpv6 type 2;")), "{text}");
    assert!(row(&o, "relay-sg").contains(RELAY_SG) && row(&o, "relay-endpoint").contains(RELAY_ENI) && row(&o, "connector").contains("IPv4") && row(&o, "relay-routes").contains(PRIVATE_RTB), "{text}");
    assert!(row(&o, "old-relay-sg").is_empty() && row(&o, "old-relay-endpoint").is_empty(), "{text}");
}

/// S13 (I-T42): before the relay's deploy (`state/infra.toml` without its keys, the network as S12 left it: no relay
/// group, rule or NACL entries) status keeps S12's expectations and skips the relay's rows, shown unknown with I-R57's
/// text, and reads nothing of the relay's address: exit 0. The S13 network under that state is drift of the VM group's
/// and the NACL's relay rules.
#[test]
fn status_before_the_relay_deploy_keeps_s12s_rules_and_skips_the_relay_rows() {
    let t = Eg::new();
    t.write_state(|s| {
        s.relay_instance_id = None;
        s.relay_security_group_id = None;
        s.relay_private_ip = None;
        s.relay_public_ip = None;
    });
    t.status_answer(" applied=yes");
    t.mutate("ec2.describe-security-groups.json", |d| {
        d["SecurityGroups"].as_array_mut().unwrap().retain(|g| g["GroupId"] != RELAY_SG);
        d["SecurityGroups"][0]["IpPermissionsEgress"].as_array_mut().unwrap().retain(|p| p["FromPort"] != 7443);
    });
    t.mutate("ec2.describe-network-acls.json", |d| d["NetworkAcls"][0]["Entries"].as_array_mut().unwrap().retain(|e| e["RuleNumber"] != 110));
    let o = t.run(&["egress", "status", "--json"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    let rows = doc["rows"].as_array().unwrap();
    assert_eq!(rows.iter().map(|r| r["check"].as_str().unwrap()).collect::<Vec<_>>(), GREEN_ROWS);
    for r in rows {
        if r["check"] == "relay-sg" || r["check"] == "relay-endpoint" {
            assert_eq!(r["status"], "unknown", "{r}");
            assert_eq!(r["detail"], "no relay recorded in state/infra.toml (a stack before S13): not checked", "{r}");
        } else {
            assert_eq!(r["status"], "ok", "{r}");
        }
    }
    assert!(doc["ok"] == true && doc["unknown"] == json!(["relay-sg", "relay-endpoint"]), "{doc}");
    assert!(!t.calls().iter().any(|l| l.contains("addresses.private-ip-address")), "no read of the relay's address: {:?}", t.calls());
    assert!(row(&t.run(&["egress", "status"]), "vm-sg").contains("egress tcp 3128 → 10.42.0.10/32 only"), "S12's text");
    t.restore("ec2.describe-security-groups.json");
    t.restore("ec2.describe-network-acls.json");
    let o = t.run(&["egress", "status"]);
    assert_eq!(code(&o), 1, "{}", stdout(&o));
    assert!(stderr(&o).contains("egress status: drift in vm-nacl, vm-sg\n"), "{}", stderr(&o));
}

#[test]
fn status_skips_a_stopped_proxy_and_never_passes_what_it_could_not_verify() {
    let t = Eg::new();
    t.proxy("stopped");
    let o = t.run(&["egress", "status", "--json"]);
    assert_eq!(code(&o), 0, "a stopped proxy is closed, not drift: {}\n{}", stdout(&o), stderr(&o));
    let doc: Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(doc["ok"], true, "{doc}");
    assert_eq!(doc["unknown"], json!(["proxy-ssm", "squid-rpm", "proxy-config"]), "{doc}");
    assert!(!t.has_op("ssm send-command") && !t.has_op("ssm describe-instance-information"), "{:?}", t.calls());
    // Still starting: nothing about squid can be verified now → exit 7, ok false.
    t.proxy("pending");
    let o = t.run(&["egress", "status", "--json"]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert_eq!(serde_json::from_str::<Value>(&stdout(&o)).unwrap()["ok"], false);
    t.proxy("running");
    // A call that fails is unknown and exit 7 (never a silent pass).
    t.status_answer(" applied=yes");
    let o = t.run_env(&["egress", "status"], &[("FAKE_AWS_FAIL_OP", "ec2 describe-nat-gateways")]);
    assert_eq!(code(&o), 7, "{}\n{}", stdout(&o), stderr(&o));
    assert!(row(&o, "nat-gateways").starts_with("unknown") && stderr(&o).contains("nat-gateways could not be verified"), "{}\n{}", stdout(&o), stderr(&o));
    // --status could not fetch the parameters (exit 2, no line): unknown, exit 7, not drift.
    t.reload_answer(2, "squid-6.13-1.amzn2023.0.1.aarch64\n", "ai-env-proxy-reload: fetch failed; nothing changed\n");
    let o = t.run(&["egress", "status"]);
    assert_eq!(code(&o), 7, "{}", stdout(&o));
    assert!(row(&o, "proxy-config").starts_with("unknown") && row(&o, "proxy-config").contains("printed no status line"), "{}", stdout(&o));
    // A state written before the stack's parameter hashes: the content cannot be verified.
    t.status_answer(" applied=yes");
    t.write_state(|s| s.squid_conf_sha256 = None);
    let o = t.run(&["egress", "status"]);
    assert_eq!(code(&o), 7, "{}", stdout(&o));
    assert!(row(&o, "stack-params").starts_with("unknown") && row(&o, "stack-params").contains("make infra-status WRITE=1"), "{}", stdout(&o));
}

#[test]
fn status_in_firewall_mode_needs_a_closed_dns_firewall() {
    let t = Eg::new();
    t.write_state(|s| s.dns_mode = Some("firewall".into()));
    t.answer("ec2.describe-vpc-attribute.1.json", &json!({"VpcId": VPC, "EnableDnsSupport": {"Value": true}}));
    t.status_answer(" applied=yes");
    let o = t.run(&["egress", "status"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert!(row(&o, "dns-firewall").starts_with("ok") && row(&o, "vpc-dns").contains("dnsMode firewall"), "{}", stdout(&o));
    let calls = t.calls();
    for op in ["list-firewall-rule-group-associations --vpc-id vpc-0123456789abcdef0 ", "get-firewall-config --resource-id vpc-0123456789abcdef0 ", "list-firewall-rules --firewall-rule-group-id rslvr-frg-0123456789abcdef ", "list-firewall-domains --firewall-domain-list-id rslvr-fdl-0123456789abcdef "] {
        assert!(calls.iter().any(|l| l.starts_with(&format!("route53resolver {op}"))), "{op}: {calls:?}");
    }
    let drift = |what: &str| {
        let o = t.run(&["egress", "status"]);
        assert_eq!(code(&o), 1, "{what}: {}", stdout(&o));
        assert!(row(&o, "dns-firewall").starts_with("DRIFT") && row(&o, "dns-firewall").contains(what), "{what}: {}", row(&o, "dns-firewall"));
    };
    t.mutate("route53resolver.get-firewall-config.json", |d| d["FirewallConfig"]["FirewallFailOpen"] = json!("ENABLED"));
    drift("FirewallFailOpen ENABLED");
    t.restore("route53resolver.get-firewall-config.json");
    t.answer("route53resolver.list-firewall-rule-group-associations.json", &json!({"FirewallRuleGroupAssociations": []}));
    drift("no DNS Firewall rule group");
    t.restore("route53resolver.list-firewall-rule-group-associations.json");
    t.mutate("route53resolver.list-firewall-rules.json", |d| d["FirewallRules"][0]["Qtype"] = json!("A"));
    drift("query type A");
    t.mutate("route53resolver.list-firewall-rules.json", |d| {
        let mut allow = d["FirewallRules"][0].clone();
        allow["Action"] = json!("ALLOW");
        allow["Priority"] = json!(50);
        d["FirewallRules"].as_array_mut().unwrap().insert(0, allow);
    });
    drift("holds 2 rules");
    t.restore("route53resolver.list-firewall-rules.json");
    t.answer("route53resolver.list-firewall-domains.json", &json!({"Domains": ["example.com."]}));
    drift("not exactly *");
    t.restore("route53resolver.list-firewall-domains.json");
    // DNS support off in firewall mode is drift of its own row.
    t.restore("ec2.describe-vpc-attribute.1.json");
    let o = t.run(&["egress", "status"]);
    assert!(code(&o) == 1 && row(&o, "vpc-dns").starts_with("DRIFT"), "{}", stdout(&o));
}

#[test]
fn every_command_checks_the_operator_account_before_any_other_call() {
    let t = Eg::new();
    // S8 operators: the operators' keys answer as their users, of another account than the connector's.
    let elsewhere = "9001:ai-env-deployer@999999999999 9002:ai-env-ops@999999999999";
    for args in [
        &["egress", "status"][..],
        &["egress", "allow", "ai-env", "github.com"],
        &["egress", "allow", "ai-env", "github.com", "--remove"],
        &["egress", "suspend", "example.com"],
        &["egress", "suspend", "example.com", "--restore"],
        &["egress", "reload"],
        &["proxy", "stop"],
        &["proxy", "start"],
        &["proxy", "patch"],
    ] {
        let o = t.run_env(args, &[("FAKE_AWS_KEY_USERS", elsewhere)]);
        assert_eq!(code(&o), 1, "{args:?}: {}", stderr(&o));
        assert!(stderr(&o).contains("the operator credentials are of account 999999999999, but") && stderr(&o).contains("is in account 123456789012: run it under ai-env as ops -- with that account's ops key"), "{args:?}: {}", stderr(&o));
        assert_eq!(t.ops(), ["sts get-caller-identity"], "{args:?}");
    }
    assert_eq!(t.param("extras"), EXTRAS_HEADER);
    assert!(t.w.audit().is_empty(), "{}", t.w.audit());
}

/// S8 operators (O3, §4.4): `egress allow`, adding or removing, is refused to
/// ai-env-ops before any unseal or AWS call — under its marker, and with no
/// marker at all (the resolver would unseal credentials/ops.env) — naming the
/// exact command to run as the deployer; suspending stays ops' own.
#[test]
fn allow_is_refused_to_ai_env_ops_before_any_call() {
    let t = Eg::new();
    let ops: Vec<(String, String)> = crate::aws_keys::identity_env("ops", crate::aws_keys::OPS_TAIL);
    let ops: Vec<(&str, &str)> = ops.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let none = [("AI_ENV_BRIDGE_AS", ""), ("AWS_ACCESS_KEY_ID", ""), ("AWS_SECRET_ACCESS_KEY", "")];
    for env in [&ops[..], &none[..]] {
        // The variables' names only: the ops identity's values are a key.
        let names: Vec<&str> = env.iter().map(|(k, _)| *k).collect();
        for (args, line) in [
            (&["egress", "allow", "ai-env", "GitHub.com"][..], "ai-env: egress allow: /ai-env/proxy/extras widens what every vpc VM may reach and only ai-env-deployer writes it: run ai-env as deployer -- ai-env egress allow ai-env github.com (ai-env egress suspend github.com stops serving a host as ai-env-ops)"),
            (&["egress", "allow", "ws-2", "example.com", "--remove"], "ai-env: egress allow --remove: /ai-env/proxy/extras widens what every vpc VM may reach and only ai-env-deployer writes it: run ai-env as deployer -- ai-env egress allow ws-2 example.com --remove (ai-env egress suspend example.com stops serving a host as ai-env-ops)"),
        ] {
            let o = t.run_env(args, env);
            assert_eq!(code(&o), 9, "{args:?} {names:?}: {}", stderr(&o));
            assert!(has_line(&o, line), "{args:?} {names:?}: {}", stderr(&o));
            assert!(t.calls().is_empty(), "{args:?} {names:?}: {:?}", t.calls());
        }
    }
    assert_eq!(t.param("extras"), EXTRAS_HEADER);
    assert!(t.w.audit().is_empty(), "{}", t.w.audit());
    // The deployer may; ops still suspends.
    assert_eq!(code(&t.run(&["egress", "allow", "ai-env", "github.com"])), 0);
    assert_eq!(t.param("extras"), format!("{EXTRAS_HEADER}github.com\tai-env\n"));
    t.reload_proves("suspended", &format!("{SUSPENDED_HEADER}example.com\n"));
    let o = t.run(&["egress", "suspend", "example.com"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

/// S8 operators §4.2: the operator's one sts call comes first and refuses a
/// key that answers as the account root or as another user, a `root` marker
/// whose credentials are not the root's, an `ambient` one whose are (D20),
/// and a key AWS refuses — before any other call, and nothing is written.
#[test]
fn a_root_or_foreign_identity_is_refused_before_any_other_call() {
    let t = Eg::new();
    let root_key = "ai-env: egress status: the operator credentials are the account ROOT's: operator commands never run as root after the bootstrap (ai-env as ops --, ai-env as deployer --)";
    // The ops runner's key is credentials/ops.env's (only ai-env as ops sets an ops: marker): re-sealed, never run
    // again, which would unseal the same key (D23).
    let foreign = "ai-env: egress status: AI_ENV_BRIDGE_AS says ai-env-ops, but its key answers as arn:aws:iam::123456789012:user/rust: re-seal credentials/ops.env, which ai-env as ops unseals, with ai-env as deployer -- make ops-key ROTATE=1";
    let refused = "ai-env: egress status: AWS refused the operator key ...9002 (InvalidClientTokenId): re-seal credentials/ops.env, which ai-env as ops unseals, with ai-env as deployer -- make ops-key ROTATE=1";
    let not_root = "ai-env: egress status: AI_ENV_BRIDGE_AS=root, but the aws CLI's credentials are arn:aws:iam::123456789012:user/rust, not the account root: unset it, or run the command under ai-env as root -- again";
    let ambient_root = "ai-env: egress status: the aws CLI's credentials are the account ROOT under ai-env as ambient: operator commands run as ai-env as ops --, the bootstrap alone as ai-env as root --";
    let root_marker = crate::aws_keys::marker_env("root");
    let ambient_marker = crate::aws_keys::marker_env("ambient");
    let marker = |m: &[(String, String)]| m[0].1.clone();
    let (root_word, ambient_word) = (marker(&root_marker), marker(&ambient_marker));
    for (env, code_want, text) in [
        (vec![("FAKE_AWS_KEY_USERS", "9002:root")], 9, root_key),
        (vec![("FAKE_AWS_KEY_USERS", "9002:rust")], 9, foreign),
        (vec![("FAKE_AWS_KEY_USERS", "9001:ai-env-deployer")], 5, refused),
        // The markers of the aws CLI's own chain: no key in the environment.
        (vec![("AI_ENV_BRIDGE_AS", root_word.as_str()), ("AWS_ACCESS_KEY_ID", ""), ("AWS_SECRET_ACCESS_KEY", ""), ("FAKE_AWS_CALLER", "rust")], 9, not_root),
        (vec![("AI_ENV_BRIDGE_AS", ambient_word.as_str()), ("AWS_ACCESS_KEY_ID", ""), ("AWS_SECRET_ACCESS_KEY", ""), ("FAKE_AWS_CALLER", "root")], 9, ambient_root),
    ] {
        for args in [&["egress", "status"][..], &["proxy", "start"], &["egress", "suspend", "example.com"]] {
            let o = t.run_env(args, &env);
            assert_eq!(code(&o), code_want, "{args:?} {env:?}: {}", stderr(&o));
            let what = args[..2].join(" ");
            assert!(has_line(&o, &text.replace("egress status", &what)), "{args:?} {env:?}: {}", stderr(&o));
            assert_eq!(t.ops(), ["sts get-caller-identity"], "{args:?} {env:?}");
        }
    }
    assert_eq!(t.param("suspended"), SUSPENDED_HEADER, "nothing written");
    // The ambient chain under the marker that declares it: the account check, then the work, written, reloaded and
    // the denial proved by the status document.
    t.reload_proves("suspended", &format!("{SUSPENDED_HEADER}example.com\n"));
    let o = t.run_env(&["egress", "suspend", "example.com"], &[("AI_ENV_BRIDGE_AS", ambient_word.as_str()), ("AWS_ACCESS_KEY_ID", ""), ("AWS_SECRET_ACCESS_KEY", ""), ("FAKE_AWS_CALLER", "agent")]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let sent = ["ssm send-command", "ssm get-command-invocation"];
    assert_eq!(t.ops(), [&["sts get-caller-identity", "ssm get-parameters", "ssm put-parameter", "ec2 describe-instances"][..], &sent, &sent].concat());
    assert_eq!(t.param("suspended"), format!("{SUSPENDED_HEADER}example.com\n"));
}

/// S8 operators §7.4: a `state/infra.toml` that names other proxy documents
/// than the ones this ai-env sends is refused by every command that sends
/// one, `egress check` included (its network verification sends the status
/// document), before the identity and any call (exit 1): under `ai-env as
/// ops` and with no identity at all, where resolving it first would be exit
/// 5 (and `egress allow`'s own refusal exit 9); no VM is started. Absent
/// names pass (a reload right after a deploy), and `proxy stop` sends none.
#[test]
fn a_state_naming_other_proxy_documents_is_refused_before_the_identity() {
    let t = Eg::new();
    t.write_state(|s| {
        s.proxy_reload_document = Some("ai-env-proxy-reload-v2".into());
        s.proxy_patch_document = Some("ai-env-proxy-patch".into());
    });
    let state = t.w.bridge().join("state").join("infra.toml");
    let line = format!(
        "ai-env: {} names the proxy documents ai-env-proxy-reload-v2, -, ai-env-proxy-patch; this ai-env sends ai-env-proxy-reload, ai-env-proxy-status, ai-env-proxy-patch: update ai-env, or make infra-status WRITE=1",
        state.display()
    );
    let none = [("AI_ENV_BRIDGE_AS", ""), ("AWS_ACCESS_KEY_ID", ""), ("AWS_SECRET_ACCESS_KEY", "")];
    for (who, env) in [("ai-env as ops", &[][..]), ("no identity", &none[..])] {
        for args in [&["egress", "status"][..], &["egress", "allow", "ai-env", "github.com"], &["egress", "suspend", "example.com"], &["egress", "reload"], &["proxy", "start"], &["proxy", "patch"], &["egress", "check"]] {
            let o = t.run_env(args, env);
            assert_eq!(code(&o), 1, "{args:?} ({who}): {}", stderr(&o));
            assert!(has_line(&o, &line), "{args:?} ({who}): {}", stderr(&o));
            assert!(t.calls().is_empty(), "{args:?} ({who}): {:?}", t.calls());
        }
    }
    assert_eq!(t.w.runs(), 0, "no VM started");
    // proxy stop sends none: it goes on to the identity (none: refused, exit 5) and its calls.
    let o = t.run(&["proxy", "stop"]);
    assert!(!has_line(&o, &line) && t.ops().first().map(String::as_str) == Some("sts get-caller-identity"), "{}: {:?}", stderr(&o), t.ops());
    let o = t.run_env(&["proxy", "stop"], &none);
    assert_eq!(code(&o), 5, "{}", stderr(&o));
    assert!(stderr(&o).lines().any(|l| l.starts_with("ai-env: proxy stop: no AWS operator identity: ")) && t.calls().is_empty(), "{}: {:?}", stderr(&o), t.calls());
    // The names this ai-env sends pass.
    t.write_state(|s| {
        s.proxy_reload_document = Some("ai-env-proxy-reload".into());
        s.proxy_status_document = Some("ai-env-proxy-status".into());
        s.proxy_patch_document = Some("ai-env-proxy-patch".into());
    });
    t.status_answer(" applied=yes");
    let o = t.run(&["egress", "status"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
}

#[test]
fn missing_state_config_s5_fields_or_another_prefix_exit_1_with_no_call() {
    let t = Eg::new();
    let commands: [&[&str]; 7] = [&["egress", "status"], &["egress", "allow", "ai-env", "github.com"], &["egress", "suspend", "example.com"], &["egress", "reload"], &["proxy", "stop"], &["proxy", "start"], &["proxy", "patch"]];
    let refused = |o: &Output, args: &[&str], what: &str| {
        assert_eq!(code(o), 1, "{args:?}: {}", stderr(o));
        assert!(stderr(o).contains("make infra-status WRITE=1") && stderr(o).contains(what), "{args:?}: {}", stderr(o));
        assert!(t.calls().is_empty(), "{args:?}: {:?}", t.calls());
    };
    fs::remove_file(t.w.bridge().join("state/infra.toml")).unwrap();
    for args in commands {
        refused(&t.run(args), args, "infra.toml not found");
    }
    t.write_state(|s| s.proxy_instance_id = None);
    for args in commands {
        refused(&t.run(args), args, "has no proxy_instance_id");
    }
    t.write_state(|s| s.vm_subnet_id = Some("--subnet-ids".into()));
    refused(&t.run(&["egress", "status"]), &["egress", "status"], "is not a subnet-… id");
    // The parameters this ai-env edits are not the stack's: never touch them.
    t.write_state(|s| s.parameter_prefix = Some("/other/proxy".into()));
    for args in [&["egress", "status"][..], &["egress", "allow", "ai-env", "github.com"], &["egress", "allow", "ai-env", "github.com", "--remove"], &["egress", "suspend", "example.com"], &["egress", "suspend", "example.com", "--restore"]] {
        refused(&t.run(args), args, "parameter_prefix = \"/other/proxy\"");
    }
    t.write_state(|_| {});
    let toml = fs::read_to_string(t.w.bridge().join("bridge.toml")).unwrap();
    fs::write(t.w.bridge().join("bridge.toml"), toml.replace(&format!("egress_connector_arn = \"{CONNECTOR}\"\n"), "")).unwrap();
    for args in commands {
        refused(&t.run(args), args, "[aws].egress_connector_arn is not set");
    }
    fs::write(t.w.bridge().join("bridge.toml"), toml.replace(CONNECTOR, "arn:aws:lambda:eu-central-1:aws:network-connector:aws-network-connector:INTERNET_EGRESS")).unwrap();
    let o = t.run(&["egress", "status"]);
    assert!(code(&o) == 1 && stderr(&o).contains("egress_connector_arn") && t.calls().is_empty(), "a managed connector is refused: {}", stderr(&o));
}

#[test]
fn allow_adds_normalised_hosts_and_says_what_the_other_lists_keep() {
    let t = Eg::new();
    let o = t.run(&["egress", "allow", "ai-env", " GitHub.COM. "]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert_eq!(t.param("extras"), format!("{EXTRAS_HEADER}github.com\tai-env\n"));
    assert!(stdout(&o).contains("allowed github.com for ai-env") && stdout(&o).contains("proxy: reloaded"), "{}", stdout(&o));
    assert_eq!(t.ops(), ["sts get-caller-identity", "ssm get-parameters", "ssm put-parameter", "ec2 describe-instances", "ssm send-command", "ssm get-command-invocation"]);
    let calls = t.calls();
    assert!(calls[1].starts_with("ssm get-parameters --names /ai-env/proxy/allow /ai-env/proxy/extras /ai-env/proxy/suspended "), "{}", calls[1]);
    // The value goes through a file in the private state/ dir, removed afterwards.
    let put = &calls[2];
    let state = fs::canonicalize(t.w.bridge().join("state")).unwrap();
    let file = put.split_whitespace().find_map(|a| a.strip_prefix("file://")).unwrap();
    assert!(fs::canonicalize(Path::new(file).parent().unwrap()).unwrap() == state && put.contains("--name /ai-env/proxy/extras ") && put.contains("--overwrite") && !put.contains("github.com"), "{put}");
    assert!(!fs::read_dir(&state).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with(".param.")), "the temp file is gone");
    use std::os::unix::fs::PermissionsExt as _;
    assert_eq!(fs::metadata(&state).unwrap().permissions().mode() & 0o777, 0o700);
    assert!(calls[4].contains(RELOAD_SCRIPT) && calls[4].contains(r#" --parameters {"mode":["apply"]} "#) && calls[4].contains(&format!("--instance-ids {INSTANCE}")), "{}", calls[4]);
    assert!(!stdout(&o).contains("the proxy denies"), "an add claims nothing about the proxy: {}", stdout(&o));
    let a = t.audit_rows("egress_allow");
    assert_eq!((a[0]["detail"]["slug"].as_str(), a[0]["detail"]["host"].as_str(), a[0]["detail"]["action"].as_str()), (Some("ai-env"), Some("github.com"), Some("add")));
    assert_eq!(t.audit_rows("egress_reload")[0]["detail"]["result"], "applied");
    // A second workspace on the same host; the first removes it: the host stays.
    assert_eq!(code(&t.run(&["egress", "allow", "other-ws", "github.com"])), 0);
    assert_eq!(t.param("extras"), format!("{EXTRAS_HEADER}github.com\tai-env,other-ws\n"));
    t.reload_proves("extras", &format!("{EXTRAS_HEADER}github.com\tother-ws\n"));
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(t.param("extras"), format!("{EXTRAS_HEADER}github.com\tother-ws\n"));
    assert!(stdout(&o).contains("it stays allowed: still listed by other-ws"), "{}", stdout(&o));
    // Unchanged: nothing written, the reload still runs (a rerun after a failed reload completes it).
    let o = t.run(&["egress", "allow", "other-ws", "github.com"]);
    assert!(code(&o) == 0 && stdout(&o).contains("already allowed"), "{}", stdout(&o));
    assert!(!t.has_op("ssm put-parameter") && t.has_op("ssm send-command"), "{:?}", t.ops());
    // The last slug goes: exactly the header the stack created the parameter with, proved by a --status of its own,
    // and only then a word about the proxy.
    t.reload_proves("extras", EXTRAS_HEADER);
    let o = t.run(&["egress", "allow", "other-ws", "github.com", "--remove"]);
    assert!(code(&o) == 0 && stdout(&o).contains("no workspace lists it any more"), "{}\n{}", stdout(&o), stderr(&o));
    assert_eq!(t.param("extras"), EXTRAS_HEADER);
    assert_eq!(t.ops(), ["sts get-caller-identity", "ssm get-parameters", "ssm put-parameter", "ec2 describe-instances", "ssm send-command", "ssm get-command-invocation", "ssm send-command", "ssm get-command-invocation"]);
    let sends: Vec<String> = t.calls().into_iter().filter(|l| l.starts_with("ssm send-command")).collect();
    assert!(sends[0].contains(RELOAD_SCRIPT) && sends[0].contains(r#" --parameters {"mode":["apply"]} "#) && sends[1].contains(STATUS_SCRIPT) && !sends[1].contains("--parameters"), "{sends:?}");
    let out = stdout(&o);
    let (verified, claim) = (out.find("proxy: reloaded and verified").unwrap(), out.find("the proxy denies github.com now").unwrap());
    assert!(verified < claim, "{out}");
    // A host of the base allowlist: removing its extra does not deny it.
    t.reload_answer(0, "", APPLIED);
    let o = t.run(&["egress", "allow", "ai-env", "api.anthropic.com"]);
    assert!(code(&o) == 0 && stdout(&o).contains("in the base allowlist too"), "{}", stdout(&o));
    t.reload_proves("extras", EXTRAS_HEADER);
    let o = t.run(&["egress", "allow", "ai-env", "api.anthropic.com", "--remove"]);
    assert!(code(&o) == 0 && stdout(&o).contains("it stays allowed: in the base allowlist"), "{}\n{}", stdout(&o), stderr(&o));
    // A suspended host: an extra does not allow it.
    t.set_param("suspended", &format!("{SUSPENDED_HEADER}example.com\n"));
    t.reload_answer(0, "", APPLIED);
    let o = t.run(&["egress", "allow", "ai-env", "example.com"]);
    assert!(code(&o) == 0 && stdout(&o).contains("it stays denied: suspended"), "{}", stdout(&o));
    let actions: Vec<String> = t.audit_rows("egress_allow").iter().map(|r| r["detail"]["action"].as_str().unwrap().to_string()).collect();
    assert_eq!(actions, ["add", "add", "remove", "remove", "add", "remove", "add"]);
    assert_eq!(t.audit_rows("egress_reload").len(), 8, "every allow audits its reload");
}

#[test]
fn allow_refuses_what_is_not_an_exact_host_or_a_slug_as_usage_errors() {
    let t = Eg::new();
    for (slug, host) in [("ai-env", "1.2.3.4"), ("ai-env", "*.example.com"), ("ai-env", "example.com:443"), ("ai-env", "https://example.com"), ("ai-env", "a_b.example.com"), ("ai-env", "[::1]"), ("a/b", "example.com"), ("..", "example.com"), ("", "example.com")] {
        let o = t.run(&["egress", "allow", slug, host]);
        assert_eq!(code(&o), 2, "{slug} {host}: {}", stderr(&o));
        assert!(t.calls().is_empty(), "{slug} {host}: {:?}", t.calls());
    }
    for host in ["10.42.0.10", "*.github.com"] {
        assert_eq!(code(&t.run(&["egress", "suspend", host])), 2, "{host}");
    }
    assert_eq!(t.param("extras"), EXTRAS_HEADER);
}

/// S7 D2: the allowlist never carries an AWS service host — a VM reaches IMDS,
/// and the execution role's credentials authenticate there and nowhere else.
/// Exit 9 (policy), before the operator check and any call; `--remove` works,
/// so one listed by hand can be taken off.
#[test]
fn allow_refuses_aws_service_hosts_as_a_policy_refusal() {
    let t = Eg::new();
    let endpoint = format!("{}.lambda-microvm.eu-central-1.on.aws", random_uuid());
    for host in ["sts.amazonaws.com", "lambda.eu-central-1.amazonaws.com", "ec2.cn-north-1.amazonaws.com.cn", "api.aws", &endpoint, " Lambda.EU-Central-1.AmazonAWS.com. "] {
        let o = t.run(&["egress", "allow", "ai-env", host]);
        assert_eq!(code(&o), 9, "{host}: {}", stderr(&o));
        assert!(stderr(&o).contains("is an AWS service host") && stderr(&o).contains("IMDS"), "{host}: {}", stderr(&o));
        assert!(t.calls().is_empty(), "{host}: nothing is called: {:?}", t.calls());
    }
    assert_eq!(t.param("extras"), EXTRAS_HEADER);
    // A host that only looks like one is allowed as usual.
    assert_eq!(code(&t.run(&["egress", "allow", "ai-env", "notamazonaws.com"])), 0);
    // One already listed (by hand, or from an older base allowlist) can still be removed.
    t.set_param("extras", &format!("{EXTRAS_HEADER}sts.amazonaws.com\tai-env\n"));
    t.reload_proves("extras", EXTRAS_HEADER);
    let o = t.run(&["egress", "allow", "ai-env", "sts.amazonaws.com", "--remove"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(t.param("extras"), EXTRAS_HEADER);
}

/// `header`, then `host-NNNN.example.com<tail>` lines up to 4000 bytes or more (≤ 4030).
fn near_cap(header: &str, tail: &str) -> String {
    let mut value = header.to_string();
    let mut n = 0;
    while value.len() < 4000 {
        value.push_str(&format!("host-{n:04}.example.com{tail}\n"));
        n += 1;
    }
    value
}

#[test]
fn the_4k_cap_is_refused_before_any_put_for_extras_and_suspended() {
    let t = Eg::new();
    let long = format!("{}.{}.example.com", "x".repeat(63), "y".repeat(63));
    let value = near_cap(EXTRAS_HEADER, "\tws");
    t.set_param("extras", &value);
    let o = t.run(&["egress", "allow", "ai-env", &long]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("4096") && stderr(&o).contains("nothing was written"), "{}", stderr(&o));
    assert!(!t.has_op("ssm put-parameter") && !t.has_op("ssm send-command"), "{:?}", t.calls());
    assert_eq!(t.param("extras"), value);
    let value = near_cap(SUSPENDED_HEADER, "");
    t.set_param("suspended", &value);
    let o = t.run(&["egress", "suspend", &long]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(stderr(&o).contains("4096") && !t.has_op("ssm put-parameter"), "{}", stderr(&o));
    assert_eq!(t.param("suspended"), value);
    assert!(t.audit_rows("egress_allow").is_empty() && t.audit_rows("egress_suspend").is_empty());
}

#[test]
fn a_list_that_does_not_parse_is_never_overwritten() {
    let t = Eg::new();
    for bad in ["github.com\n", "github.com\tbad/slug\n", "1.2.3.4\tai-env\n"] {
        t.set_param("extras", bad);
        let o = t.run(&["egress", "allow", "ai-env", "example.com"]);
        assert_eq!(code(&o), 1, "{bad:?}: {}", stderr(&o));
        assert!(stderr(&o).contains("does not parse") && stderr(&o).contains("nothing was written"), "{}", stderr(&o));
        assert!(!t.has_op("ssm put-parameter"), "{:?}", t.calls());
        assert_eq!(t.param("extras"), bad);
    }
    t.set_param("extras", EXTRAS_HEADER);
    t.set_param("suspended", "*.example.com\n");
    for args in [&["egress", "suspend", "example.com"][..], &["egress", "allow", "ai-env", "example.com"]] {
        let o = t.run(args);
        assert!(code(&o) == 1 && stderr(&o).contains("/ai-env/proxy/suspended does not parse") && !t.has_op("ssm put-parameter"), "{args:?}: {}", stderr(&o));
    }
    assert_eq!(t.param("suspended"), "*.example.com\n");
}

#[test]
fn a_removal_that_is_not_proved_on_the_proxy_says_still_allowed_and_exits_7() {
    let t = Eg::new();
    let listed = format!("{EXTRAS_HEADER}github.com\tai-env\n");
    t.set_param("extras", &listed);
    t.reload_answer(1, "", "ai-env-proxy-reload: squid -k parse failed (exit 1, 1 error lines, squid.conf lines: 12 )\nai-env-proxy-reload: refused; the running config is unchanged\n");
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(has_line(&o, STILL_ALLOWED), "{}", stderr(&o));
    assert!(stderr(&o).contains("the proxy kept its old config") && stderr(&o).contains("refused; the running config is unchanged"), "{}", stderr(&o));
    assert_eq!(t.param("extras"), EXTRAS_HEADER, "the parameter is written");
    assert_eq!(t.audit_rows("egress_reload")[0]["detail"]["result"], "refused");
    // A rerun with nothing left to remove still reloads, and still says so when that fails.
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED), "{}", stderr(&o));
    // A closed stdout (`| head -0`) ends nothing early: the reload runs, its failure is still exit 7.
    t.set_param("extras", &listed);
    let o = t.run_closed(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED), "{}", stderr(&o));
    assert!(t.has_op("ssm send-command"), "{:?}", t.ops());
    // The reload exits 0 but its --status does not show the new value applied: not proved.
    t.set_param("extras", &listed);
    t.reload_answer(0, &format!("{}\n", t.status_line_with(&[("extras", EXTRAS_HEADER)], " applied=no")), APPLIED);
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("applied=no"), "{}", stderr(&o));
    t.set_param("extras", &listed);
    t.reload_answer(0, &format!("{}\n", t.status_line(" applied=yes")), APPLIED);
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("another extras than the one written"), "{}", stderr(&o));
    t.set_param("extras", &listed);
    t.reload_answer(0, "", APPLIED);
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("no --status line"), "{}", stderr(&o));
    // Another writer between the read and the put: the version jumped. Its newest version (8, from the history)
    // had removed example.org; this overwrite (built on version 1) allows it again — whatever this edit was.
    let both = format!("{EXTRAS_HEADER}example.org\tother-ws\ngithub.com\tai-env\n");
    let history = |v8: &str| json!({"Parameters": [
        {"Name": "/ai-env/proxy/extras", "Type": "String", "Value": both, "Version": 1, "Tier": "Standard", "DataType": "text"},
        {"Name": "/ai-env/proxy/extras", "Type": "String", "Value": v8, "Version": 8, "Tier": "Standard", "DataType": "text"}
    ]});
    t.set_param("extras", &both);
    t.answer("ssm.put-parameter.json", &json!({"Version": 9, "Tier": "Standard"}));
    t.answer("ssm.get-parameter-history.json", &history(&format!("{EXTRAS_HEADER}github.com\tai-env\n")));
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("another writer changed /ai-env/proxy/extras") && stderr(&o).contains("it allowed again example.org"), "{}", stderr(&o));
    assert!(!t.has_op("ssm send-command") && t.calls().iter().any(|l| l.starts_with("ssm get-parameter-history --name /ai-env/proxy/extras --no-with-decryption ")), "{:?}", t.calls());
    let o = t.run(&["egress", "allow", "ai-env", "example.com"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && has_line(&o, "ai-env: example.org: allowed again by this overwrite (the other writer had removed or suspended it)"), "an add that re-allows: {}", stderr(&o));
    assert!(!stderr(&o).contains("example.com: allowed again"), "its own host is not allowed again: {}", stderr(&o));
    // The other writer only added a host: nothing is allowed again by this add (its own host is not "again").
    t.answer("ssm.get-parameter-history.json", &history(&format!("{EXTRAS_HEADER}example.org\tother-ws\ngithub.com\tai-env\nnew.example\tthird\n")));
    let o = t.run(&["egress", "allow", "ai-env", "example.com"]);
    assert!(code(&o) == 7 && !stderr(&o).contains("STILL ALLOWED") && stderr(&o).contains("re-run"), "{}", stderr(&o));
    // The history cannot be read: what came back is unknown, so the line.
    let o = t.run_env(&["egress", "allow", "ai-env", "example.com"], &[("FAKE_AWS_FAIL_OP", "ssm get-parameter-history")]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("is unknown"), "{}", stderr(&o));
    t.remove_answer("ssm.put-parameter.json");
    t.remove_answer("ssm.get-parameter-history.json");
    // A put that fails (a timeout may have landed it): a removal says STILL ALLOWED, an add does not.
    t.set_param("extras", &listed);
    let o = t.run_env(&["egress", "allow", "ai-env", "github.com", "--remove"], &[("FAKE_AWS_FAIL_OP", "ssm put-parameter")]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && !t.has_op("ssm send-command"), "{}", stderr(&o));
    let o = t.run_env(&["egress", "allow", "ai-env", "example.com"], &[("FAKE_AWS_FAIL_OP", "ssm put-parameter")]);
    assert!(code(&o) == 7 && !stderr(&o).contains("STILL ALLOWED"), "{}", stderr(&o));
    // After an add: exit 7 with the reload error, never the removal line.
    t.set_param("extras", EXTRAS_HEADER);
    t.reload_answer(1, "", "ai-env-proxy-reload: refused; the running config is unchanged\n");
    let o = t.run(&["egress", "allow", "ai-env", "example.com"]);
    assert_eq!(code(&o), 7);
    assert!(!stderr(&o).contains("STILL ALLOWED") && !has_line(&o, STATE_UNKNOWN) && stderr(&o).contains("`ai-env egress reload` retries"), "{}", stderr(&o));
    // Exit 3, a timeout, an exit outside the script's: the state line after an add, the removal line after a removal.
    for (status, rc) in [("Failed", 3), ("TimedOut", -1), ("Failed", 5), ("Cancelled", -1)] {
        t.invocation_as("ssm.get-command-invocation.json", status, rc, "", "ai-env-proxy-reload: rollback failed\n");
        let o = t.run(&["egress", "allow", "ai-env", "example.org"]);
        assert!(code(&o) == 7 && has_line(&o, STATE_UNKNOWN) && !stderr(&o).contains("STILL ALLOWED"), "{status} {rc}: {}", stderr(&o));
        let o = t.run(&["egress", "allow", "ai-env", "example.org", "--remove"]);
        assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && !has_line(&o, STATE_UNKNOWN), "{status} {rc}: {}", stderr(&o));
    }
    // SSM cannot run the command at all: the same.
    t.answer("ssm.send-command.rc", &json!(254));
    fs::write(t.answers.join("ssm.send-command.stderr"), "\nAn error occurred (InvalidInstanceId) when calling the SendCommand operation: Instances not in a valid state for account\n").unwrap();
    let o = t.run(&["egress", "allow", "ai-env", "example.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("InvalidInstanceId"), "{}", stderr(&o));
}

#[test]
fn a_stopped_proxy_gets_the_parameter_and_a_note_a_stopping_one_still_serves() {
    let t = Eg::new();
    t.proxy("stopped");
    let o = t.run(&["egress", "allow", "ai-env", "github.com"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).contains("the proxy is stopped: the change applies at its next start"), "{}", stdout(&o));
    assert_eq!(t.param("extras"), format!("{EXTRAS_HEADER}github.com\tai-env\n"));
    assert!(t.has_op("ssm put-parameter") && !t.has_op("ssm send-command"), "{:?}", t.ops());
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 0 && stdout(&o).contains("applies at its next start"), "a stopped proxy serves nothing: {}", stderr(&o));
    let o = t.run(&["egress", "reload"]);
    assert!(code(&o) == 0 && stdout(&o).contains("it reads its parameters when it starts"), "{}", stdout(&o));
    assert_eq!(t.audit_rows("egress_reload").last().unwrap()["detail"]["result"], "proxy-stopped");
    // Stopping: fine for an add, but it still serves the old lists, so a removal or a suspension is not done.
    t.proxy("stopping");
    let o = t.run(&["egress", "allow", "ai-env", "github.com"]);
    assert!(code(&o) == 0 && stdout(&o).contains("the proxy is stopping"), "{}", stdout(&o));
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("is stopping"), "{}", stderr(&o));
    let o = t.run(&["egress", "suspend", "example.com"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("is stopping"), "{}", stderr(&o));
    // Still starting: not reloaded either.
    t.proxy("pending");
    t.set_param("extras", &format!("{EXTRAS_HEADER}github.com\tai-env\n"));
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("is pending"), "{}", stderr(&o));
}

#[test]
fn a_removal_whose_put_jumped_a_version_says_still_allowed_even_when_nothing_was_reallowed() {
    let t = Eg::new();
    let listed = format!("{EXTRAS_HEADER}github.com\tai-env\n");
    t.set_param("extras", &listed);
    t.answer("ssm.put-parameter.json", &json!({"Version": 9, "Tier": "Standard"}));
    t.answer(
        "ssm.get-parameter-history.json",
        &json!({"Parameters": [
            {"Name": "/ai-env/proxy/extras", "Type": "String", "Value": listed, "Version": 1, "Tier": "Standard", "DataType": "text"},
            {"Name": "/ai-env/proxy/extras", "Type": "String", "Value": listed, "Version": 8, "Tier": "Standard", "DataType": "text"}
        ]}),
    );
    let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(has_line(&o, STILL_ALLOWED) && stderr(&o).contains("another writer changed"), "{}", stderr(&o));
}

#[test]
fn a_proxy_the_stack_replaced_means_a_stale_state_file() {
    let t = Eg::new();
    let gone = "state/infra.toml names a proxy that no longer exists (i-0123456789abcdef0): run `make infra-status WRITE=1` (the stack's current proxy may still serve the old list)";
    let not_found = || {
        t.remove_answer("ec2.describe-instances.json");
        t.answer("ec2.describe-instances.rc", &json!(254));
        fs::write(t.answers.join("ec2.describe-instances.stderr"), "\nAn error occurred (InvalidInstanceID.NotFound) when calling the DescribeInstances operation: The instance ID 'i-0123456789abcdef0' does not exist\n").unwrap();
    };
    for (state, setup) in [("terminated", None), ("shutting-down", None), ("not found", Some(&not_found))] {
        match setup {
            Some(f) => f(),
            None => t.proxy(state),
        }
        // A removal: the parameter is written, nothing is claimed about the proxy, and it may still serve the host.
        t.set_param("extras", &format!("{EXTRAS_HEADER}github.com\tai-env\n"));
        let o = t.run(&["egress", "allow", "ai-env", "github.com", "--remove"]);
        assert_eq!(code(&o), 7, "{state}: {}", stderr(&o));
        assert!(has_line(&o, STILL_ALLOWED) && stderr(&o).contains(gone) && !stdout(&o).contains("the proxy denies") && !stderr(&o).contains("make deploy"), "{state}: {}\n{}", stdout(&o), stderr(&o));
        assert_eq!(t.param("extras"), EXTRAS_HEADER);
        let o = t.run(&["egress", "reload"]);
        assert!(code(&o) == 7 && stderr(&o).contains(gone), "{state}: {}", stderr(&o));
        assert_eq!(t.audit_rows("egress_reload").last().unwrap()["detail"]["result"], "proxy-gone");
        // The proxy commands refuse before they act (exit 1: the state file is stale).
        for args in [&["proxy", "stop", "--yes"][..], &["proxy", "start"], &["proxy", "patch"]] {
            let o = t.run(args);
            assert!(code(&o) == 1 && stderr(&o).contains(gone), "{state} {args:?}: {}", stderr(&o));
            assert!(!t.has_op("ec2 stop-instances") && !t.has_op("ec2 start-instances") && !t.has_op("ssm send-command"), "{state} {args:?}: {:?}", t.ops());
        }
        let o = t.run(&["egress", "status"]);
        assert!(code(&o) == 1 && row(&o, "proxy-instance").starts_with("DRIFT") && row(&o, "proxy-instance").contains("no longer exists"), "{state}: {}", stdout(&o));
        for f in ["ec2.describe-instances.rc", "ec2.describe-instances.stderr"] {
            t.remove_answer(f);
        }
        t.restore("ec2.describe-instances.json");
    }
}

#[test]
fn suspend_and_restore() {
    let t = Eg::new();
    t.reload_proves("suspended", &format!("{SUSPENDED_HEADER}example.com\n"));
    let o = t.run(&["egress", "suspend", "Example.COM"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(t.param("suspended"), format!("{SUSPENDED_HEADER}example.com\n"));
    assert!(stdout(&o).contains("suspended example.com"), "{}", stdout(&o));
    t.reload_proves("suspended", &format!("{SUSPENDED_HEADER}api.anthropic.com\nexample.com\n"));
    assert_eq!(code(&t.run(&["egress", "suspend", "api.anthropic.com"])), 0);
    assert_eq!(t.param("suspended"), format!("{SUSPENDED_HEADER}api.anthropic.com\nexample.com\n"));
    t.reload_answer(0, "", APPLIED);
    let o = t.run(&["egress", "suspend", "api.anthropic.com", "--restore"]);
    assert!(code(&o) == 0 && stdout(&o).contains("restored api.anthropic.com: an allowlist lists it"), "{}", stdout(&o));
    let o = t.run(&["egress", "suspend", "example.com", "--restore"]);
    assert!(code(&o) == 0 && stdout(&o).contains("restored example.com; it is in no allowlist") && !stdout(&o).contains("the proxy"), "{}", stdout(&o));
    assert_eq!(t.param("suspended"), SUSPENDED_HEADER);
    let actions: Vec<(String, String)> = t.audit_rows("egress_suspend").iter().map(|r| (r["detail"]["host"].as_str().unwrap().to_string(), r["detail"]["action"].as_str().unwrap().to_string())).collect();
    assert_eq!(actions, [("example.com".into(), "suspend".into()), ("api.anthropic.com".into(), "suspend".into()), ("api.anthropic.com".into(), "restore".into()), ("example.com".into(), "restore".into())]);
    assert_eq!(t.audit_rows("egress_reload").len(), 4);
    // A failed reload after a suspension: the host is still served.
    t.reload_answer(2, "", "ai-env-proxy-reload: fetch failed; nothing changed\n");
    let o = t.run(&["egress", "suspend", "example.com"]);
    assert!(code(&o) == 7 && has_line(&o, STILL_ALLOWED) && stderr(&o).contains("could not fetch its parameters"), "{}", stderr(&o));
    // After a restore: exit 7, the host stays suspended (closed), no removal line.
    let o = t.run(&["egress", "suspend", "example.com", "--restore"]);
    assert!(code(&o) == 7 && !stderr(&o).contains("STILL ALLOWED"), "{}", stderr(&o));
}

#[test]
fn reload_maps_the_script_exit_and_audits_the_result() {
    let t = Eg::new();
    let o = t.run(&["egress", "reload"]);
    assert!(code(&o) == 0 && stdout(&o).contains(&format!("proxy {INSTANCE}: applied")), "{}\n{}", stdout(&o), stderr(&o));
    let send = t.calls().into_iter().find(|l| l.starts_with("ssm send-command")).unwrap();
    assert!(send.contains(RELOAD_SCRIPT) && send.contains(r#" --parameters {"mode":["apply"]} "#) && send.contains("--timeout-seconds 60 "), "{send}");
    t.reload_answer(0, "", "ai-env-proxy-reload: parameters unchanged since the last apply; nothing to do\n");
    let o = t.run(&["egress", "reload", "--if-changed"]);
    assert!(code(&o) == 0 && stdout(&o).contains("unchanged since the last apply"), "{}", stdout(&o));
    let send = t.calls().into_iter().find(|l| l.starts_with("ssm send-command")).unwrap();
    assert!(send.contains(RELOAD_SCRIPT) && send.contains(r#" --parameters {"mode":["if-changed"]} "#), "{send}");
    t.reload_answer(1, "", "ai-env-proxy-reload: refused; the running config is unchanged\n");
    let o = t.run(&["egress", "reload"]);
    assert!(code(&o) == 7 && stderr(&o).contains("the proxy kept its old config") && !has_line(&o, STATE_UNKNOWN), "{}", stderr(&o));
    t.reload_answer(2, "", "ai-env-proxy-reload: fetch failed; nothing changed\n");
    let o = t.run(&["egress", "reload"]);
    assert!(code(&o) == 7 && stderr(&o).contains("could not fetch its parameters") && !has_line(&o, STATE_UNKNOWN), "{}", stderr(&o));
    t.reload_answer(3, "", "ai-env-proxy-reload: install failed, rollback failed\n");
    let o = t.run(&["egress", "reload"]);
    assert!(code(&o) == 7 && has_line(&o, STATE_UNKNOWN), "{}", stderr(&o));
    // Applied only on Success and exit 0: a timeout is unknown.
    t.invocation_as("ssm.get-command-invocation.json", "TimedOut", 0, "", "");
    let o = t.run(&["egress", "reload"]);
    assert!(code(&o) == 7 && has_line(&o, STATE_UNKNOWN) && stderr(&o).contains("TimedOut"), "{}", stderr(&o));
    let results: Vec<String> = t.audit_rows("egress_reload").iter().map(|r| r["detail"]["result"].as_str().unwrap().to_string()).collect();
    assert_eq!(results, ["applied", "unchanged", "refused", "fetch-failed", "state-unknown", "state-unknown"]);
    // The command keeps being polled while it runs (pending, then in progress, then done).
    t.reload_answer(0, "", APPLIED);
    t.answer("ssm.get-command-invocation.1.json", &json!({"CommandId": "0b1c2d3e-0000-4000-8000-000000000001", "InstanceId": INSTANCE, "Status": "Pending", "StatusDetails": "Pending", "ResponseCode": -1}));
    t.answer("ssm.get-command-invocation.2.json", &json!({"CommandId": "0b1c2d3e-0000-4000-8000-000000000001", "InstanceId": INSTANCE, "Status": "InProgress", "StatusDetails": "InProgress", "ResponseCode": -1}));
    let o = t.run(&["egress", "reload"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(t.ops().iter().filter(|op| *op == "ssm get-command-invocation").count(), 3);
}

#[test]
fn env_prints_the_proxy_environment_without_any_call() {
    let t = Eg::new();
    let o = t.run(&["egress", "env"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let url = "http://10.42.0.10:3128";
    // S13 (I-T43): the relay's address is reached directly, never through squid.
    assert_eq!(stdout(&o), format!("https_proxy={url}\nHTTPS_PROXY={url}\nhttp_proxy={url}\nHTTP_PROXY={url}\nno_proxy=localhost,127.0.0.1,::1,10.42.0.20,10.42.2.20,ai-env-relay\nNO_PROXY=localhost,127.0.0.1,::1,10.42.0.20,10.42.2.20,ai-env-relay\n"));
    let o = t.run(&["egress", "env", "--shell"]);
    assert_eq!(stdout(&o).lines().next(), Some(format!("export https_proxy='{url}'").as_str()));
    assert_eq!(stdout(&o).lines().last(), Some("export NO_PROXY='localhost,127.0.0.1,::1,10.42.0.20,10.42.2.20,ai-env-relay'"));
    assert!(t.calls().is_empty(), "{:?}", t.calls());
    // [aws].proxy_private_ip wins; without it the state's; without state the stack's constant.
    let toml = fs::read_to_string(t.w.bridge().join("bridge.toml")).unwrap();
    fs::write(t.w.bridge().join("bridge.toml"), toml.replacen("[aws]\n", "[aws]\nproxy_private_ip = \"10.42.0.99\"\n", 1)).unwrap();
    assert!(stdout(&t.run(&["egress", "env"])).starts_with("https_proxy=http://10.42.0.99:3128\n"));
    fs::write(t.w.bridge().join("bridge.toml"), &toml).unwrap();
    t.write_state(|s| s.proxy_private_ip = Some("10.42.0.11".into()));
    assert!(stdout(&t.run(&["egress", "env"])).starts_with("https_proxy=http://10.42.0.11:3128\n"));
    fs::remove_file(t.w.bridge().join("state/infra.toml")).unwrap();
    assert!(stdout(&t.run(&["egress", "env"])).starts_with("https_proxy=http://10.42.0.10:3128\n"));
    fs::write(t.w.bridge().join("bridge.toml"), toml.replacen("[aws]\n", "[aws]\nproxy_private_ip = \"8.8.8.8\"\n", 1)).unwrap();
    let o = t.run(&["egress", "env"]);
    assert!(code(&o) == 1 && stderr(&o).contains("proxy_private_ip"), "{}", stderr(&o));
    // `[egress].accept_platform_dns` is the credential gate's: env (like allow, suspend, status) never reads it, so an
    // invalid pin refuses nothing here (`ai-env vm`, `lab` and `egress check` refuse it).
    fs::write(t.w.bridge().join("bridge.toml"), format!("{toml}\n[egress]\naccept_platform_dns = \"8.8.8.8\"\n")).unwrap();
    let o = t.run(&["egress", "env"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stdout(&o).starts_with("https_proxy=http://10.42.0.10:3128\n") && !stderr(&o).contains("accept_platform_dns"), "{}", stderr(&o));
}

fn vm_row(n: u64, egress: &str, status: RowStatus, wall_in: i64) -> VmRow {
    let now = ai_env_cli::wire::time::unix_now();
    VmRow {
        status,
        id: format!("microvm-22222222-0000-4000-8000-{n:012x}"),
        client_token: format!("33333333-0000-4000-8000-{n:012x}"),
        image_arn: ai_env_cli::bridge::api::FAKE_IMAGE_ARN.into(),
        image_version: "1.0".into(),
        owner: "test@host".into(),
        created: "2026-10-01T10:00:00.000Z".into(),
        started_at: Some(now - 60),
        wall_deadline: Some(now.saturating_add_signed(wall_in)),
        max_duration_s: 3600,
        egress: egress.into(),
        ..VmRow::default()
    }
}

#[test]
fn proxy_stop_refuses_while_any_row_may_run_a_vpc_vm_then_waits_for_stopped() {
    let t = Eg::new();
    let paths = t.paths();
    t.instance_state("ec2.describe-instances.1.json", "running");
    t.instance_state("ec2.describe-instances.2.json", "stopping");
    t.instance_state("ec2.describe-instances.3.json", "stopped");
    // Not counted: an internet VM, a terminated vpc row.
    registry::write_row(&paths, &vm_row(1, "internet", RowStatus::Running, 3000)).unwrap();
    registry::write_row(&paths, &vm_row(2, "vpc", RowStatus::Terminated, 3000)).unwrap();
    let o = t.run(&["proxy", "stop"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(t.ops(), ["sts get-caller-identity", "ec2 describe-instances", "ec2 stop-instances", "ec2 describe-instances", "ec2 describe-instances"]);
    assert!(stdout(&o).contains(&format!("proxy {INSTANCE}: stopped")), "{}", stdout(&o));
    // Counted, each refused before any aws call and named: running, past its wall (the registry may lag), suspended, pending, unreadable.
    let past = vm_row(3, "vpc", RowStatus::Running, -10);
    let suspended = vm_row(4, "vpc", RowStatus::Suspended, 3000);
    let pending = VmRow { id: String::new(), status: RowStatus::Pending, wall_deadline: None, started_at: None, ..vm_row(5, "vpc", RowStatus::Pending, 0) };
    let running = vm_row(6, "vpc", RowStatus::Running, 3000);
    let mut names = Vec::new();
    for r in [&past, &suspended, &running] {
        registry::write_row(&paths, r).unwrap();
        names.push(r.id.clone());
    }
    registry::write_pending(&paths, &pending).unwrap();
    names.push(pending.stem());
    fs::write(paths.vms().join("microvm-22222222-0000-4000-8000-000000000007.toml"), "status = [not toml").unwrap();
    names.push("microvm-22222222-0000-4000-8000-000000000007 (unreadable)".into());
    let o = t.run(&["proxy", "stop"]);
    assert_eq!(code(&o), 9, "{}", stderr(&o));
    for n in &names {
        assert!(stderr(&o).contains(n.as_str()), "{n}: {}", stderr(&o));
    }
    assert!(stderr(&o).contains("5 row(s)") && stderr(&o).contains("--yes") && !stderr(&o).contains("000000000001") && !stderr(&o).contains("000000000002"), "{}", stderr(&o));
    assert!(t.calls().is_empty(), "{:?}", t.calls());
    let o = t.run(&["proxy", "stop", "--yes"]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(t.calls()[2].starts_with(&format!("ec2 stop-instances --instance-ids {INSTANCE} ")), "{:?}", t.calls());
    let audit = t.audit_rows("proxy_stop");
    assert_eq!((audit.len(), audit[1]["detail"]["vpc_vms"].as_str()), (2, Some("5")));
    // It never gets to stopped: bounded, exit 7.
    for n in 1..=3 {
        t.remove_answer(&format!("ec2.describe-instances.{n}.json"));
    }
    t.proxy("stopping");
    let o = t.run(&["proxy", "stop", "--yes"]);
    assert!(code(&o) == 7 && stderr(&o).contains("is not stopped after"), "{}", stderr(&o));
    assert_eq!(t.ops().iter().filter(|op| *op == "ec2 describe-instances").count(), 61, "the live check, then bounded");
}

#[test]
fn proxy_start_waits_for_running_then_ssm_then_squid_serving() {
    let t = Eg::new();
    t.instance_state("ec2.describe-instances.1.json", "stopped");
    t.instance_state("ec2.describe-instances.2.json", "pending");
    t.instance_state("ec2.describe-instances.3.json", "running");
    t.answer("ssm.describe-instance-information.1.json", &json!({"InstanceInformationList": []}));
    // Right after the start SSM refuses the command once; then squid is active with an older config; then it serves.
    t.answer("ssm.send-command.1.rc", &json!(254));
    fs::write(t.answers.join("ssm.send-command.1.stderr"), "\nAn error occurred (InvalidInstanceId) when calling the SendCommand operation: Instances not in a valid state for account\n").unwrap();
    t.invocation("ssm.get-command-invocation.1.json", 0, &format!("{}\n", t.status_line(" applied=no")), "");
    t.status_answer(" applied=yes");
    let o = t.run(&["proxy", "start"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert_eq!(
        t.ops(),
        [
            "sts get-caller-identity",
            "ec2 describe-instances",
            "ec2 start-instances",
            "ec2 describe-instances",
            "ec2 describe-instances",
            "ssm describe-instance-information",
            "ssm describe-instance-information",
            "ssm send-command",
            "ssm send-command",
            "ssm get-command-invocation",
            "ssm send-command",
            "ssm get-command-invocation"
        ]
    );
    assert!(t.calls().iter().filter(|l| l.starts_with("ssm send-command")).all(|l| l.contains(STATUS_SCRIPT) && !l.contains("--parameters")), "{:?}", t.calls());
    assert!(stdout(&o).contains("running, SSM Online") && stdout(&o).contains("applied=yes"), "{}", stdout(&o));
    assert_eq!(t.audit_rows("proxy_start").len(), 1);
    // squid never serves (a refused boot reload keeps it stopped): bounded, exit 7.
    for f in ["ec2.describe-instances.1.json", "ec2.describe-instances.2.json", "ec2.describe-instances.3.json", "ssm.describe-instance-information.1.json", "ssm.get-command-invocation.1.json", "ssm.send-command.1.rc", "ssm.send-command.1.stderr"] {
        t.remove_answer(f);
    }
    t.reload_answer(0, &format!("{}\n", t.status_line(" applied=no").replace("squid=active", "squid=inactive")), "");
    let o = t.run(&["proxy", "start"]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains("does not serve the current parameters") && stderr(&o).contains("fail closed"), "{}", stderr(&o));
    assert_eq!(t.ops().iter().filter(|op| *op == "ssm send-command").count(), 36, "bounded");
}

#[test]
fn proxy_patch_upgrades_then_restarts_squid_and_proves_it_serves() {
    let t = Eg::new();
    let before = "before: system-release-2023.6.20241010-0.amzn2023.noarch squid-6.10-1.amzn2023.0.1.aarch64";
    let after = "after: system-release-2023.9.20251001-0.amzn2023.noarch squid-6.13-1.amzn2023.0.1.aarch64";
    t.invocation("ssm.get-command-invocation.1.json", 0, &format!("{before}\nLast metadata expiration check: 0:01:02 ago.\nDependencies resolved.\nComplete!\n{after}\n"), "");
    t.status_answer(" applied=yes");
    let o = t.run(&["proxy", "patch"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    assert_eq!(t.ops(), ["sts get-caller-identity", "ec2 describe-instances", "ssm send-command", "ssm get-command-invocation", "ssm send-command", "ssm get-command-invocation"]);
    let sends: Vec<String> = t.calls().into_iter().filter(|l| l.starts_with("ssm send-command")).collect();
    // The patch document: the newest release's security updates (the AMI's locked release alone has none), the
    // release and squid before and after, then the restart (its runCommand, held to `cli::PATCH_SCRIPT` by a unit test).
    // The patch document, no parameters (its runCommand is `cli::PATCH_SCRIPT`).
    assert!(sends[0].contains("--document-name ai-env-proxy-patch --document-version $DEFAULT ") && sends[0].contains(" --comment ai-env proxy patch ") && !sends[0].contains("--parameters"), "{}", sends[0]);
    assert!(sends[1].contains(STATUS_SCRIPT), "{}", sends[1]);
    let out = stdout(&o);
    assert!(out.contains("before: system-release-2023.6.20241010") && out.contains("after:  system-release-2023.9.20251001") && !out.contains("unchanged") && out.contains("squid=active"), "{out}");
    assert_eq!(t.audit_rows("proxy_patch")[0]["detail"]["result"], "ok");
    // Nothing newer: said so.
    t.invocation("ssm.get-command-invocation.1.json", 0, &format!("{before}\nNothing to do.\nComplete!\n{}\n", before.replace("before:", "after:")), "");
    let o = t.run(&["proxy", "patch"]);
    assert!(code(&o) == 0 && stdout(&o).contains("(the release and squid unchanged)"), "{}", stdout(&o));
    // SSM cut the output before the after line (the document before S10): squid's package from the status run.
    t.invocation("ssm.get-command-invocation.1.json", 0, &format!("{before}\nComplete!\n"), "");
    let o = t.run(&["proxy", "patch"]);
    assert!(code(&o) == 0 && stdout(&o).contains("after:  squid-6.13-1.amzn2023.0.1.aarch64 (from the status run; SSM cut the patch's output)") && stdout(&o).contains("squid=active"), "{}", stdout(&o));
    t.invocation("ssm.get-command-invocation.1.json", 0, &format!("{before}\nComplete!\n{after}\n"), "");
    // After the restart squid runs, but not the current parameters: not done.
    t.status_answer(" applied=no");
    let o = t.run(&["proxy", "patch"]);
    assert!(code(&o) == 7 && stderr(&o).contains("does not serve the current parameters"), "{}", stderr(&o));
    // A failed upgrade: exit 7, audited.
    t.invocation("ssm.get-command-invocation.1.json", 1, "", "Error: Failed to download metadata for repo 'amazonlinux'\n");
    let o = t.run(&["proxy", "patch"]);
    assert!(code(&o) == 7 && stderr(&o).contains("Failed to download metadata"), "{}", stderr(&o));
    assert_eq!(t.audit_rows("proxy_patch")[4]["detail"]["result"], "Failed exit 1");
    // A stopped proxy is not patched.
    t.proxy("stopped");
    let o = t.run(&["proxy", "patch"]);
    assert!(code(&o) == 7 && stderr(&o).contains("`ai-env proxy start` first"), "{}", stderr(&o));
    assert!(!t.has_op("ssm send-command"));
}

/// S8 operators: whatever runs on the proxy is one of the stack's three SSM Command documents, sent by name at
/// `$DEFAULT` with the delivery timeout, the reload with exactly one of its two modes and the others with no parameter:
/// never `AWS-RunShellScript`, never a script or an execution timeout of the CLI's own. The fake aws refuses anything
/// else as IAM and SSM would (its transitional pass for `AWS-RunShellScript` is gone), and an AccessDenied answer to
/// a send names who may send the documents. `egress allow` runs as `ai-env as deployer` leaves it: only
/// ai-env-deployer writes `/ai-env/proxy/extras` (contracts §4.4), whatever identity the harness gives the others.
#[test]
fn every_proxy_command_sends_a_fixed_document_never_a_shell_script() {
    let t = Eg::new();
    let deployer = crate::aws_keys::identity_env("deployer", crate::aws_keys::DEPLOYER_TAIL);
    let deployer: Vec<(&str, &str)> = deployer.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let mut sends: Vec<String> = Vec::new();
    let mut run = |args: &[&str], env: &[(&str, &str)]| {
        let o = t.run_env(args, env);
        assert_eq!(code(&o), 0, "{args:?}: {}\n{}", stdout(&o), stderr(&o));
        sends.extend(t.calls().into_iter().filter(|l| l.starts_with("ssm send-command")));
    };
    t.status_answer(" applied=yes");
    run(&["egress", "status"], &[]);
    t.reload_answer(0, "", APPLIED);
    run(&["egress", "reload"], &[]);
    run(&["egress", "reload", "--if-changed"], &[]);
    run(&["egress", "allow", "ai-env", "github.com"], &deployer);
    t.reload_proves("extras", EXTRAS_HEADER);
    run(&["egress", "allow", "ai-env", "github.com", "--remove"], &deployer);
    t.reload_proves("suspended", &format!("{SUSPENDED_HEADER}example.com\n"));
    run(&["egress", "suspend", "example.com"], &[]);
    t.reload_proves("suspended", SUSPENDED_HEADER);
    run(&["egress", "suspend", "example.com", "--restore"], &[]);
    t.invocation("ssm.get-command-invocation.1.json", 0, "before: a\nafter: b\n", "");
    t.status_answer(" applied=yes");
    run(&["proxy", "patch"], &[]);
    t.remove_answer("ssm.get-command-invocation.1.json");
    t.instance_state("ec2.describe-instances.1.json", "stopped");
    t.instance_state("ec2.describe-instances.2.json", "running");
    run(&["proxy", "start"], &[]);
    for f in ["ec2.describe-instances.1.json", "ec2.describe-instances.2.json"] {
        t.remove_answer(f);
    }
    let mut seen = std::collections::BTreeSet::new();
    for s in &sends {
        assert!(!s.contains("AWS-RunShellScript") && !s.contains("commands") && !s.contains("executionTimeout"), "{s}");
        assert!(s.contains(&format!("--instance-ids {INSTANCE} ")) && s.contains(" --document-version $DEFAULT ") && s.contains(" --timeout-seconds 60 "), "{s}");
        let doc = s.split_whitespace().skip_while(|w| *w != "--document-name").nth(1).unwrap_or_else(|| panic!("{s}"));
        let params: Vec<&str> = s.split(" --parameters ").skip(1).map(|p| p.split_whitespace().next().unwrap()).collect();
        match doc {
            "ai-env-proxy-reload" => assert!(params == [r#"{"mode":["apply"]}"#] || params == [r#"{"mode":["if-changed"]}"#], "{s}"),
            "ai-env-proxy-status" | "ai-env-proxy-patch" => assert!(params.is_empty(), "{s}"),
            other => panic!("another document: {other}: {s}"),
        }
        seen.insert(format!("{doc} {}", params.first().copied().unwrap_or("-")));
    }
    assert_eq!(
        seen.into_iter().collect::<Vec<_>>(),
        ["ai-env-proxy-patch -", r#"ai-env-proxy-reload {"mode":["apply"]}"#, r#"ai-env-proxy-reload {"mode":["if-changed"]}"#, "ai-env-proxy-status -"],
        "every document and both modes were sent"
    );

    // The fake refuses what ai-env never sends: another document (as IAM: AccessDenied), the reload without its
    // parameter or with a script, a version other than $DEFAULT.
    let ssm = ["ssm", "send-command", "--instance-ids", INSTANCE, "--region", "eu-central-1", "--endpoint-url", "https://ssm.eu-central-1.amazonaws.com", "--timeout-seconds", "60"];
    let fake = |extra: &[&str]| {
        let out = Command::new(t.w.root().join("bin").join("aws")).args(ssm).args(extra).env_clear().env("PATH", "/usr/bin:/bin").output().unwrap();
        (out.status.code(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    for (extra, why) in [
        (&["--document-name", "AWS-RunShellScript", "--parameters", "commands=true"][..], "(AccessDeniedException)"),
        (&["--document-name", "ai-env-proxy-reload", "--document-version", "$DEFAULT"], "(InvalidParameters)"),
        (&["--document-name", "ai-env-proxy-reload", "--document-version", "$DEFAULT", "--parameters", "commands=true"], "(InvalidParameters)"),
        (&["--document-name", "ai-env-proxy-status", "--document-version", "$DEFAULT", "--parameters", r#"{"mode":["apply"]}"#], "(InvalidParameters)"),
        (&["--document-name", "ai-env-proxy-patch", "--document-version", "1"], "(InvalidDocumentVersion)"),
    ] {
        let (rc, err) = fake(extra);
        assert!(rc == Some(254) && err.contains(why), "{extra:?}: {rc:?} {err}");
    }
    assert!(fake(&["--document-name", "AWS-RunShellScript", "--parameters", "commands=true"]).1.contains("document/AWS-RunShellScript because no identity-based policy allows the ssm:SendCommand action"));

    // An AccessDenied answer to the send: the error names who may send the proxy documents.
    t.answer("ssm.send-command.rc", &json!(254));
    fs::write(t.answers.join("ssm.send-command.stderr"), "\nAn error occurred (AccessDeniedException) when calling the SendCommand operation: User: arn:aws:iam::123456789012:user/ai-env-runtime is not authorized to perform: ssm:SendCommand on resource: arn:aws:ssm:eu-central-1:123456789012:document/ai-env-proxy-reload\n").unwrap();
    let o = t.run(&["egress", "reload"]);
    assert_eq!(code(&o), 7, "{}", stderr(&o));
    assert!(stderr(&o).contains("AccessDeniedException") && stderr(&o).contains(" (only ai-env-ops and ai-env-deployer may send the proxy documents: run it under ai-env as ops --)"), "{}", stderr(&o));
}

/// An answer of the fake as it stands, changed by `f`.
fn edit_answer(t: &Eg, name: &str, f: impl FnOnce(&mut Value)) {
    let mut doc: Value = serde_json::from_str(&fs::read_to_string(t.answers.join(name)).unwrap()).unwrap();
    f(&mut doc);
    t.answer(name, &doc);
}

/// S9: once `state/infra.toml` records the transcript store, `egress status`
/// expects its S3 gateway endpoint — the very endpoint S8's rule calls
/// drift is ok on the proxy's route table, its policy the stack's (in AWS's
/// normalised text) — and checks the bucket in a row of its own right after
/// it, through five bucket reads, each pinned to S3's endpoint and naming
/// the bucket's owner (never an object read). The endpoint on the VM table,
/// with a widened policy or beside a second endpoint drifts; so does a
/// bucket whose versioning was suspended.
#[test]
fn status_with_the_transcript_store_expects_its_endpoint_and_bucket() {
    let t = Eg::new();
    t.s9();
    t.status_answer(" applied=yes");
    let o = t.run(&["egress", "status"]);
    assert_eq!(code(&o), 0, "{}\n{}", stdout(&o), stderr(&o));
    let checks: Vec<String> = rows(&o)
        .iter()
        .map(|(s, c)| {
            assert_eq!(s, "ok", "{}", stdout(&o));
            c.clone()
        })
        .collect();
    let mut want: Vec<&str> = GREEN_ROWS.to_vec();
    want.insert(want.iter().position(|c| *c == "vpc-endpoints").unwrap() + 1, "transcripts-bucket");
    want.insert(want.iter().position(|c| *c == "vm-route-table").unwrap() + 1, "proxy-routes");
    assert_eq!(checks, want);
    assert!(row(&o, "proxy-routes").contains(&format!("{PROXY_RTB}: 0.0.0.0/0 to the internet gateway and the S3 endpoint's prefix list")), "{}", stdout(&o));
    assert!(row(&o, "vpc-endpoints").contains(&format!("{VPCE}: the one S3 gateway endpoint, on {PROXY_RTB} only, its policy the stack's")), "{}", stdout(&o));
    assert!(row(&o, "transcripts-bucket").contains(&format!("{BUCKET}: versioned, SSE-S3, owner-enforced, public access blocked, its policy the stack's")), "{}", stdout(&o));
    assert!(row(&o, "parameters").starts_with("ok"), "the bucket's host in allow is the one exemption: {}", stdout(&o));
    let calls = t.calls();
    for op in ["get-bucket-versioning", "get-bucket-encryption", "get-bucket-ownership-controls", "get-public-access-block", "get-bucket-policy"] {
        assert!(calls.iter().any(|l| l.starts_with(&format!("s3api {op} --bucket {BUCKET} --expected-bucket-owner 123456789012 "))), "{op}: {calls:?}");
    }
    assert!(!calls.iter().any(|l| l.contains("object")), "bucket reads only: {calls:?}");
    let drift = |check: &str, detail: &str| {
        let o = t.run(&["egress", "status"]);
        assert_eq!(code(&o), 1, "{check}: {}\n{}", stdout(&o), stderr(&o));
        let line = row(&o, check);
        assert!(line.starts_with("DRIFT") && line.contains(detail), "{check}: {line}");
    };
    edit_answer(&t, "ec2.describe-vpc-endpoints.json", |d| d["VpcEndpoints"][0]["RouteTableIds"] = json!([VM_RTB]));
    drift("vpc-endpoints", &format!("not exactly [{PROXY_RTB}] (the VM table never)"));
    edit_answer(&t, "ec2.describe-vpc-endpoints.json", |d| {
        d["VpcEndpoints"][0]["RouteTableIds"] = json!([PROXY_RTB]);
        d["VpcEndpoints"][0]["PolicyDocument"] = json!(ENDPOINT_POLICY.replace("ai-env-transcripts-123456789012/v1/*", "*"));
    });
    drift("vpc-endpoints", "policy is not the stack's");
    edit_answer(&t, "ec2.describe-vpc-endpoints.json", |d| {
        d["VpcEndpoints"][0]["PolicyDocument"] = json!(ENDPOINT_POLICY);
        let mut second = d["VpcEndpoints"][0].clone();
        second["VpcEndpointId"] = json!("vpce-0fedcba9876543210");
        d["VpcEndpoints"].as_array_mut().unwrap().push(second);
    });
    drift("vpc-endpoints", "vpce-0fedcba9876543210");
    t.remove_answer("ec2.describe-vpc-endpoints.json");
    t.restore("ec2.describe-vpc-endpoints.json");
    drift("vpc-endpoints", &format!("the S3 gateway endpoint {VPCE} does not exist"));
    t.s9();
    t.answer("s3api.get-bucket-versioning.json", &json!({"Status": "Suspended"}));
    drift("transcripts-bucket", "versioning \"Suspended\"");
}

/// The messenger (MESSENGER=on) on the private relay: before `make infra-status WRITE=1` records its table and its
/// endpoint the same answers are drift in every row that has its port or its endpoint, and so is a stack that lost one.
#[test]
fn status_with_the_messenger_expects_its_port_and_its_endpoint() {
    let t = Eg::new();
    t.moved();
    t.status_answer(" applied=yes");
    let recorded = ai_env_cli::bridge::infra::read_infra_state(&t.paths()).unwrap().unwrap();
    t.edit_state(|s| (s.messenger_table, s.dynamodb_endpoint_id, s.dynamodb_endpoint_policy_sha256) = (None, None, None));
    let (bad, text) = t.not_ok();
    // The VMs' rule for its port has an IPv6 range only where the VMs have IPv6.
    let ipv6: &[&str] = if VMS_HAVE_IPV6 { &["DRIFT ipv6-sgs"] } else { &[] };
    assert_eq!(bad, [&["DRIFT relay-routes", "DRIFT vm-nacl", "DRIFT vm-sg", "DRIFT relay-sg"], ipv6, &["DRIFT vpc-endpoints"]].concat(), "the record does not know the messenger yet: {text}");
    t.edit_state(|s| *s = recorded);
    let (bad, text) = t.not_ok();
    assert_eq!(bad, Vec::<String>::new(), "{text}");
    assert!(text.contains(&format!("tcp 8443 from {BASTION_IPV6}/128, tcp 8443 from {VM_SG}")) && text.contains(&format!("{DYNAMODB_VPCE}: the one DynamoDB gateway endpoint, on {PRIVATE_RTB} only")), "{text}");
    let endpoints = fs::read(t.answers.join("ec2.describe-vpc-endpoints.json")).unwrap();
    let groups = fs::read(t.answers.join("ec2.describe-security-groups.json")).unwrap();
    edit_answer(&t, "ec2.describe-security-groups.json", |d| d["SecurityGroups"][4]["IpPermissions"].as_array_mut().unwrap().retain(|r| r["FromPort"] != 8443));
    assert_eq!(t.not_ok().0, ["DRIFT relay-sg"], "the port is gone");
    fs::write(t.answers.join("ec2.describe-security-groups.json"), groups).unwrap();
    edit_answer(&t, "ec2.describe-vpc-endpoints.json", |d| drop(d["VpcEndpoints"].as_array_mut().unwrap().pop()));
    assert_eq!(t.not_ok().0, ["DRIFT vpc-endpoints"], "the endpoint is gone");
    fs::write(t.answers.join("ec2.describe-vpc-endpoints.json"), endpoints).unwrap();
    // A partial record: the rows that depend on it are unknown.
    t.edit_state(|s| s.dynamodb_endpoint_policy_sha256 = None);
    let (bad, text) = t.not_ok();
    assert_eq!(bad, ["unknown relay-routes", "unknown relay-sg", "unknown vpc-endpoints"], "{text}");
}

/// S7 D2 with S9's one exception (`judge_parameters`): exactly the recorded
/// transcripts bucket's host may be in `allow`. `sts.amazonaws.com` beside
/// it, the bucket's host in `extras`, and the bucket's host while no bucket
/// is recorded each drift, with S7 D2's text and fix.
#[test]
fn parameters_exempt_only_the_recorded_buckets_host() {
    let t = Eg::new();
    t.s9();
    let param_row = |t: &Eg| {
        t.status_answer(" applied=yes");
        row(&t.run(&["egress", "status"]), "parameters")
    };
    assert!(param_row(&t).starts_with("ok"), "the recorded bucket's host");
    t.set_param("allow", &format!("{ALLOW}{BUCKET_HOST}\nsts.amazonaws.com\n"));
    let line = param_row(&t);
    assert!(line.starts_with("DRIFT") && line.contains("allow: AWS service host(s) sts.amazonaws.com, where a VM's own IMDS credentials work (remove the line from infra/proxy/allow.txt and redeploy)") && !line.contains(BUCKET_HOST), "{line}");
    t.set_param("allow", &format!("{ALLOW}{BUCKET_HOST}\n"));
    t.set_param("extras", &format!("{EXTRAS_HEADER}{BUCKET_HOST}\tai-env\n"));
    let line = param_row(&t);
    assert!(line.starts_with("DRIFT") && line.contains(&format!("extras: AWS service host(s) {BUCKET_HOST}, where a VM's own IMDS credentials work (ai-env egress allow <slug> <host> --remove)")), "{line}");
    t.set_param("extras", EXTRAS_HEADER);
    // No bucket recorded (a state written before the S9 deploy): the host is an AWS host like any other.
    t.write_state(|s| s.allow_sha256 = Some(value_sha256(&format!("{ALLOW}{BUCKET_HOST}\n"))));
    let line = param_row(&t);
    assert!(line.starts_with("DRIFT") && line.contains(&format!("allow: AWS service host(s) {BUCKET_HOST}")), "{line}");
}
