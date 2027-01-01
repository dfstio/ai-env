//! The network that the stack makes and the network that this Mac's programs expect, held against each other offline, for each
//! step between the relay with a public address and the one without (infra/entrances.ts), with and without IPv6 for the VMs:
//! the addresses made of the VPC's block, every rule, route and network ACL entry, the two relays and the bastion's
//! connection. The resources are the ones createEgress and createRelay make under the Pulumi SDK's mocks ([`Stack`]), after
//! the program's own guard and asserts, whose refusals infra/scripts/plans-test.ts tests. The TypeScript is compiled and run
//! as tests/infra/relay.rs does it, whose helpers these tests use. Nothing reaches AWS or the network.
use super::common::*;
use super::relay::*;
use ai_env_cli::bridge::egress::Ipv6Plan;
use ai_env_cli::bridge::infra::Entrances;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::path::Path;
use std::process::{Command, Stdio};

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
/// The block of the fixtures' VPC (tests/fixtures/egress/private).
pub(super) const BLOCK: &str = "2001:db8:1234:1a00::/56";
/// A stack's bastion, as those fixtures have it.
pub(super) const BASTION: &str = r#"{"peering":"pcx-0123456789abcdef0","ipv6":"2001:db8:77::10","ipv4":"198.51.100.7","user":"jump-relay","port":8022}"#;

/// A resource: its type and its Pulumi name.
type Place = (&'static str, &'static str);
const VPC: Place = ("aws:ec2/vpc:Vpc", "ai-env-egress");
const VM_NACL: Place = ("aws:ec2/networkAcl:NetworkAcl", "ai-env-egress-vms");
const OLD_RELAY: Place = ("aws:ec2/instance:Instance", "ai-env-relay");
const PRIVATE_RELAY: Place = ("aws:ec2/instance:Instance", "ai-env-private-relay");
const CONNECTOR: Place = ("aws-native:lambda:NetworkConnector", "ai-env-egress");
const ACCEPTER: Place = ("aws:ec2/vpcPeeringConnectionAccepter:VpcPeeringConnectionAccepter", "ai-env-bastion");

/// Both sides make the same networks and the same address of the VPC's block, in the text AWS and Rust write (RFC 5952), and
/// both refuse anything but a whole /56.
#[test]
fn both_sides_make_the_same_addresses_of_the_vpcs_block() {
    let cases = [
        (BLOCK, "2001:db8:1234:1a01::/64", "2001:db8:1234:1a02::/64", "2001:db8:1234:1a02::20"),
        ("2001:db8:1234::/56", "2001:db8:1234:1::/64", "2001:db8:1234:2::/64", "2001:db8:1234:2::20"),
        ("2001:db8:0:ff00::/56", "2001:db8:0:ff01::/64", "2001:db8:0:ff02::/64", "2001:db8:0:ff02::20"),
        ("2001:db8::/56", "2001:db8:0:1::/64", "2001:db8:0:2::/64", "2001:db8:0:2::20"),
    ];
    let wrong = [
        "", "2001:db8:1234:5600::", "2001:db8:1234:5600::/64", "2001:db8:1234::/48", "2001:db8:1234:5601::/56", "2001:db8:1234:5600::1/56", "2001:db8:1234:5600::/56/56", "2001:db8:1234:5600::/056",
        "192.0.2.0/56", "x/56",
    ];
    let blocks: Vec<&str> = cases.iter().map(|c| c.0).chain(wrong).collect();
    let got = node(
        "const of = (b) => { try { return spec.ipv6Plan(b); } catch (e) { return e.message; } };\nconsole.log(JSON.stringify(JSON.parse(process.env.RT_BLOCKS).map(of)));",
        &[("RT_BLOCKS", &json!(blocks).to_string())],
    );
    let got = got.as_array().unwrap();
    for ((block, vms, relay, address), got) in cases.iter().zip(got) {
        assert_eq!(*got, json!({"vms": vms, "relay": relay, "address": address}), "{block}");
        let here = Ipv6Plan::of(block).unwrap_or_else(|| panic!("{block} is a /56"));
        assert_eq!([format!("{}/64", here.vms), format!("{}/64", here.relay), here.address.to_string()], [vms, relay, address].map(|t| t.to_string()), "{block}");
    }
    for (block, got) in wrong.iter().zip(&got[cases.len()..]) {
        assert_eq!(*got, json!(format!("the VPC's IPv6 block {} is not an IPv6 /56", json!(block))));
        assert_eq!(Ipv6Plan::of(block), None, "{block}");
    }
}

/// After it: the egress side and the relays, under the SDK's mocks in a preview, for the way `RT_WAY` (entrances.ts RelayWay)
/// and the VMs' network `RT_VM_NETWORK`; the messenger from the private relay's server on. Prints the resources (each id a
/// mock gave turned into the preview's unknown) and the relay's address for the VMs.
pub(super) const PROGRAM: &str = r#"const path = require('path');
const out = process.env.RT_OUT, infra = process.env.RT_INFRA, UNKNOWN = process.env.RT_UNKNOWN;
const pulumi = require('@pulumi/pulumi');
let transform;
pulumi.runtime.registerResourceTransform = (t) => { transform = t; };
const seen = new Map(), requests = new Map();
const key = (type, name) => type + '::' + name;
pulumi.runtime.setMocks({
  newResource: (a) => {
    seen.set(key(a.type, a.name), a.inputs);
    // What only the state has: the VPC's block, and the value that the frozen parameter of the old relay keeps.
    const kept = JSON.stringify({ bucket: process.env.RT_BUCKET, key: 'relay/ai-env-relay-' + 'e'.repeat(16), sha256: 'e'.repeat(64), version: '0.12.0' });
    const more = a.type === 'aws:ec2/vpc:Vpc' ? { ipv6CidrBlock: process.env.RT_BLOCK } : a.type === 'aws:ssm/parameter:Parameter' && a.inputs.name.endsWith('/artifact') ? { insecureValue: kept } : {};
    return { id: a.type.split(':').pop() + '/' + a.name + '/id', state: { arn: 'arn:aws:iam::123456789012:role/' + a.name, bucket: process.env.RT_BUCKET, ...a.inputs, ...more } };
  },
  call: (a) => (a.token.includes('getParameter') ? { insecureValue: 'ami-1', name: a.inputs.name } : a.inputs),
}, 'ai-env', 'dev', true);
const monitor = pulumi.runtime.getMonitor(), register = monitor.registerResource.bind(monitor);
monitor.registerResource = (req, cb) => {
  const deps = {}; req.getPropertydependenciesMap().forEach((v, k) => { if (v.getUrnsList().length) deps[k] = v.getUrnsList(); });
  requests.set(key(req.getType(), req.getName()), { deps, dependencies: req.getDependenciesList() });
  return register(req, cb);
};
const aws = require('@pulumi/aws'), native = require('@pulumi/aws-native');
const load = (file) => require(path.join(out, file)), spec = load('egress-spec.js');
const way = JSON.parse(process.env.RT_WAY), messenger = way.entrances !== 'public';
const cfg = { ...spec.loadEgressConfig(path.join(infra, 'egress-config.json')), vmNetwork: process.env.RT_VM_NETWORK }, egress = spec.egressSpec(cfg, messenger, way);
spec.assertEgressSpec(egress, spec.readAllowText(path.join(infra, 'proxy')));
const docs = spec.readProxyDocuments(path.join(infra, 'proxy', 'documents'));
const guard = load('egress.js').guardEgress(egress, load('image.js').loadImageConfig(path.join(infra, 'image-config.json')), docs);
const providers = { aws: new aws.Provider('aws-eu-central-1', { region: 'eu-central-1' }), native: new native.Provider('aws-native-eu-central-1', { region: 'eu-central-1' }) };
const opts = { provider: providers.aws }, tags = { Project: 'ai-env' }, accountId = pulumi.output('123456789012');
guard.track('account', accountId);
const bucket = new aws.s3.Bucket('ai-env-artifacts', {}, opts);
const artifacts = { bucket, publicAccess: new aws.s3.BucketPublicAccessBlock('ai-env-artifacts', { bucket: bucket.id }, opts) };
const names = pulumi.output({ accountId: '123456789012', region: 'eu-central-1', bucket: process.env.RT_BUCKET, imageName: 'i', logGroup: '/i', egress: spec.stackEgressNames(cfg, way), transcriptsBucket: 't', messenger });
const relayJson = { binary: 'b', binaryPath: 'b', uploadPath: path.join(infra, 'package.json'), sha256: 'f'.repeat(64), key: 'relay/ai-env-relay-' + 'f'.repeat(16), version: '0.12.0' };
const deployDnsPolicy = load('iam.js').createDeployDnsPolicy(names, tags, providers.aws);
const net = load('egress.js').createEgress(egress, guard, names, accountId, docs, deployDnsPolicy, tags, providers);
load('relay.js').createRelay(egress, guard, names, net, artifacts, egress.parts.server ? relayJson : undefined, tags, providers, messenger ? { accountId, deployDnsPolicy } : undefined);
const settled = () => new Promise((resolve) => setTimeout(resolve, 300));
(async () => {
  for (let n = -1; n !== seen.size; await settled()) n = seen.size;
  const plain = (v) => v === undefined ? undefined : JSON.parse(JSON.stringify(v, (k, x) => (pulumi.isUnknown?.(x) || (typeof x === 'string' && x.endsWith('/id')) ? UNKNOWN : x)));
  const resources = [...seen].map(([k, inputs]) => { const at = k.lastIndexOf('::'); return { type: k.slice(0, at), name: k.slice(at + 2), inputs: plain(inputs), ...requests.get(k) }; });
  // The VMs' address is an output of index.ts, which this is not.
  const vms = messenger ? spec.relayVmAddress(cfg, way, spec.ipv6Plan(process.env.RT_BLOCK).address) : null;
  process.stdout.write(JSON.stringify({ resources, vms }) + '\n', () => process.exit(0));
})();
"#;

/// One run of [`PROGRAM`].
pub(super) struct Stack {
    pub(super) resources: Vec<Value>,
    vms: Value,
}

impl Stack {
    fn new(e: Entrances, network: &str) -> Stack {
        Stack::of(PROGRAM, e, network)
    }

    /// `program`: [`PROGRAM`], or that with more in it.
    pub(super) fn of(program: &str, e: Entrances, network: &str) -> Stack {
        let mut cmd = Command::new("node");
        cmd.arg("-e")
            .arg(program)
            .env("NODE_PATH", infra().join("node_modules"))
            .env("RT_OUT", compiled_guard())
            .env("RT_INFRA", infra())
            .env("RT_BUCKET", BUCKET)
            .env("RT_UNKNOWN", UNKNOWN)
            .env("RT_BLOCK", BLOCK)
            .env("RT_WAY", format!(r#"{{"entrances":"{}","bastion":{BASTION}}}"#, e.word()))
            .env("RT_VM_NETWORK", network)
            .env("AI_ENV_REPO_ROOT", REPO)
            .stdin(Stdio::null());
        let o = bounded(&mut cmd, "egress.ts and relay.ts under mocks");
        let mut r: Value = serde_json::from_str(stdout(&o).lines().next().unwrap_or_default()).unwrap_or_else(|e| panic!("no JSON ({e}): {}", all(&o)));
        Stack { resources: std::mem::take(r["resources"].as_array_mut().unwrap()), vms: r["vms"].take() }
    }

    fn of_type<'a>(&'a self, ty: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
        self.resources.iter().filter(move |r| r["type"] == ty)
    }

    fn inputs(&self, (ty, name): Place) -> Option<&Value> {
        self.of_type(ty).find(|r| r["name"] == name).map(|r| &r["inputs"])
    }
}

/// `ec2 describe-<what>` of a stack with both relays, the messenger, the bastion and IPv6 for the VMs, as `ai-env egress
/// status` judges it without drift (bridge/egress/cli.rs, which makes the other steps' answers from these).
fn described(what: &str) -> Value {
    let fixture = Path::new(REPO).join(format!("crates/ai-env-cli/tests/fixtures/egress/private/{what}.json"));
    serde_json::from_str(&text(&fixture)).unwrap_or_else(|e| panic!("{}: {e}", fixture.display()))
}

fn part(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or_default().to_string()
}

fn each(v: &Value) -> Vec<Value> {
    v.as_array().cloned().unwrap_or_default()
}

/// The names of the resources that input `key` of `r` refers to.
fn refers(r: &Value, key: &str) -> Vec<String> {
    list(&r["deps"][key]).iter().filter_map(|urn| urn.rsplit("::").next().map(str::to_string)).collect()
}

/// `lines` of the stack with both relays, as step `e` has them: without the public way in, the old relay or the private one's
/// server, and in the fallback with its IPv4 address in the VMs' rules.
fn at(lines: &BTreeSet<String>, e: Entrances, network: &str) -> BTreeSet<String> {
    const TO_THE_RELAY: &str = "2001:db8:1234:1a02::20/128";
    let gone = |l: &str| {
        (!e.has_private() && (l.contains(TO_THE_RELAY) || l.contains(" 8443-8443 ")))
            || (e.closed() && l == "ai-env-relay in tcp 443-443 0.0.0.0/0")
            || (!e.has_old() && (l.starts_with("ai-env-relay ") || l.contains("10.42.0.20/32")))
    };
    lines.iter().filter(|l| !gone(l)).map(|l| if network == "IPv4" { l.replace(TO_THE_RELAY, "10.42.2.20/32") } else { l.clone() }).collect()
}

/// What AWS holds of the program's network is what `ai-env egress status` expects, at every step and for both kinds of VMs:
/// every rule of the groups, every route but AWS's own `local` ones and the endpoints', every entry of the VMs' network ACL
/// but AWS's own denies, both relays' addresses, the connector's protocol and the bastion's connection. The relay that the
/// program gives the VMs is the one that `make infra-status` takes for that step.
#[test]
fn egress_status_expects_the_network_that_the_program_makes() {
    let groups = each(&described("ec2.describe-security-groups")["SecurityGroups"]);
    let group = |id: &str| part(groups.iter().find(|g| g["GroupId"] == id).unwrap(), "GroupName");
    let mut rules = BTreeSet::new();
    for g in &groups {
        for (way, perms) in [("in", &g["IpPermissions"]), ("out", &g["IpPermissionsEgress"])] {
            for r in each(perms) {
                for (peers, key) in [("IpRanges", "CidrIp"), ("Ipv6Ranges", "CidrIpv6"), ("UserIdGroupPairs", "GroupId")] {
                    for peer in each(&r[peers]).iter().map(|p| if key == "GroupId" { group(&part(p, key)) } else { part(p, key) }) {
                        rules.insert(format!("{} {way} {} {}-{} {peer}", part(g, "GroupName"), part(&r, "IpProtocol"), r["FromPort"], r["ToPort"]));
                    }
                }
            }
        }
    }
    let to = |r: &Value, v4: &str, v6: &str| part(r, v4) + &part(r, v6);
    let mut routes = BTreeSet::new();
    for table in each(&described("ec2.describe-route-tables")["RouteTables"]) {
        for r in each(&table["Routes"]).iter().filter(|r| r["GatewayId"] != "local" && r["DestinationPrefixListId"].is_null()) {
            let target = [part(r, "GatewayId"), part(r, "EgressOnlyInternetGatewayId"), part(r, "VpcPeeringConnectionId")].concat();
            routes.insert(format!("{} {} {}", part(&table["Tags"][0], "Value"), to(r, "DestinationCidrBlock", "DestinationIpv6CidrBlock"), target.split('-').next().unwrap()));
        }
    }
    let entries: BTreeSet<String> = each(&described("ec2.describe-network-acls")["NetworkAcls"][0]["Entries"])
        .iter()
        .filter(|e| !(e["RuleAction"] == "deny" && (e["RuleNumber"] == 32767 || e["RuleNumber"] == 32768)))
        .map(|e| {
            let protocol = if e["Protocol"] == "6" { "tcp".to_string() } else { part(e, "Protocol") };
            format!("out={} {} {} {protocol} {} {}-{} ", e["Egress"], e["RuleNumber"], part(e, "RuleAction"), to(e, "CidrBlock", "Ipv6CidrBlock"), e["PortRange"]["From"], e["PortRange"]["To"])
        })
        .collect();
    let vpc = described("ec2.describe-vpcs")["Vpcs"][0].clone();
    assert_eq!(vpc["Ipv6CidrBlockAssociationSet"][0]["Ipv6CidrBlock"], BLOCK);
    let interface = |n: &str| described(&format!("ec2.describe-network-interfaces.{n}"))["NetworkInterfaces"][0].clone();
    let (private, old) = (interface("2"), interface("3"));
    let peering = described("ec2.describe-vpc-peering-connections")["VpcPeeringConnections"][0]["VpcPeeringConnectionId"].clone();
    let protocol = described("lambda-core.get-network-connector")["Configuration"]["VpcEgressConfiguration"]["NetworkProtocol"].clone();
    let address: Ipv6Addr = Ipv6Plan::of(BLOCK).unwrap().address;

    for (e, network) in Entrances::ALL.map(|e| (e, "DualStack")).into_iter().chain([(Entrances::Public, "IPv4"), (Entrances::Moved, "IPv4"), (Entrances::Done, "IPv4")]) {
        let step = format!("{} {network}", e.word());
        let stack = Stack::new(e, network);
        let mut made = BTreeSet::new();
        for (way, ty) in [("in", "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule"), ("out", "aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule")] {
            for r in stack.of_type(ty) {
                let i = &r["inputs"];
                let peer = [part(i, "cidrIpv4"), part(i, "cidrIpv6"), refers(r, "referencedSecurityGroupId").concat()].concat();
                made.insert(format!("{} {way} {} {}-{} {peer}", refers(r, "securityGroupId").concat(), part(i, "ipProtocol"), i["fromPort"], i["toPort"]));
            }
        }
        assert_eq!(made, at(&rules, e, network), "{step}: the groups' rules");

        let mut made = BTreeSet::new();
        for table in stack.of_type("aws:ec2/routeTable:RouteTable") {
            for r in each(&table["inputs"]["routes"]) {
                let target = [("gatewayId", "igw"), ("egressOnlyGatewayId", "eigw"), ("vpcPeeringConnectionId", "pcx")].into_iter().filter(|(key, _)| !r[key].is_null()).map(|(_, kind)| kind).collect::<Vec<_>>().join("+");
                made.insert(format!("{} {} {target}", part(table, "name"), to(&r, "cidrBlock", "ipv6CidrBlock")));
            }
        }
        assert_eq!(made, routes, "{step}: the routes");

        let acl = stack.inputs(VM_NACL).unwrap();
        let made: BTreeSet<String> = [("ingress", false), ("egress", true)]
            .into_iter()
            .flat_map(|(way, out)| each(&acl[way]).into_iter().map(move |r| (out, r)))
            .map(|(out, r)| format!("out={out} {} {} {} {} {}-{} ", r["ruleNo"], part(&r, "action"), part(&r, "protocol"), to(&r, "cidrBlock", "ipv6CidrBlock"), r["fromPort"], r["toPort"]))
            .collect();
        assert_eq!(made, at(&entries, e, network), "{step}: the VMs' network ACL");

        assert_eq!(stack.inputs(VPC).unwrap()["cidrBlock"], vpc["CidrBlock"], "{step}");
        let relay = stack.inputs(PRIVATE_RELAY);
        assert_eq!(relay.is_some(), e.has_private(), "{step}: the private relay's server");
        if let Some(relay) = relay {
            assert_eq!((&relay["privateIp"], &relay["ipv6Addresses"], &relay["associatePublicIpAddress"]), (&private["PrivateIpAddress"], &json!([private["Ipv6Addresses"][0]["Ipv6Address"]]), &json!(false)), "{step}");
            assert_eq!(relay["ipv6Addresses"], json!([address.to_string()]), "{step}");
        }
        let before = stack.inputs(OLD_RELAY);
        assert_eq!(before.is_some(), e.has_old(), "{step}: the old relay's server");
        if let Some(before) = before {
            assert_eq!((&before["privateIp"], &before["ipv6Addresses"]), (&old["PrivateIpAddress"], &Value::Null), "{step}");
        }
        assert_eq!(stack.inputs(ACCEPTER).unwrap()["vpcPeeringConnectionId"], peering, "{step}");
        let dual = e.has_private() && network == "DualStack";
        assert_eq!(stack.inputs(CONNECTOR).unwrap()["configuration"]["vpcEgressConfiguration"]["networkProtocol"], if dual { protocol.clone() } else { json!("IPv4") }, "{step}: the connector");
        let endpoints: BTreeSet<(String, Vec<String>)> = stack.of_type("aws:ec2/vpcEndpoint:VpcEndpoint").map(|r| (part(&r["inputs"], "serviceName"), refers(r, "routeTableIds"))).collect();
        let relays = "ai-env-egress-relay".to_string();
        let mut want = BTreeSet::from([("com.amazonaws.eu-central-1.s3".to_string(), vec!["ai-env-egress-proxy".to_string(), relays.clone()])]);
        want.extend(e.has_private().then(|| ("com.amazonaws.eu-central-1.dynamodb".to_string(), vec![relays])));
        assert_eq!(endpoints, want, "{step}: the endpoints' route tables");
        let vms = e.has_private().then(|| e.vm_address(Some(address), network == "DualStack").unwrap().to_string());
        assert_eq!(stack.vms, json!(vms), "{step}: the relay of the VMs");
    }
}

/// `ai-env egress status` runs as ai-env-ops, and a row whose call that role may not make is never ok: each call that the
/// answers of a stack without drift are of (`<service>.<operation>.json`) is an action of the role's policy.
#[test]
fn the_ops_role_may_make_every_call_of_egress_status() {
    let ops = document("ops");
    let allowed: BTreeSet<String> = ops["Statement"].as_array().unwrap().iter().filter(|s| s["Effect"] == "Allow").flat_map(|s| list(&s["Action"])).collect();
    let answers = ["ops", "private"].map(|dir| Path::new(REPO).join("crates/ai-env-cli/tests/fixtures/egress").join(dir));
    let names: Vec<String> = answers.iter().flat_map(|dir| std::fs::read_dir(dir).unwrap()).map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert!(names.len() > 25, "{names:?}");
    for name in names {
        let mut parts = name.split('.');
        // The CLI has the MicroVMs' part of Lambda under a name of its own, IAM has not.
        let (service, operation) = (parts.next().unwrap().replace("lambda-core", "lambda"), parts.next().unwrap());
        let action: String = operation.split('-').map(|word| word[..1].to_uppercase() + &word[1..]).collect();
        assert!(allowed.contains(&format!("{service}:{action}")), "ai-env-ops may not make the call {service} {operation}");
    }
}

/// Nothing leaves the relay's user over IPv6: the closed guard refuses its every SYN in the `inet` table, of both families,
/// and no rule before it lets one through; the messenger's guard has a rule of its own for IPv6 (tests/infra/messenger.rs
/// the_open_guard_is_the_closed_one_with_one_rule_changed).
#[test]
fn the_guard_of_the_relays_user_refuses_every_ipv6_connection() {
    let guard = text(&Path::new(REPO).join("crates/ai-env-relay/deploy/guard.nft"));
    let rules: Vec<&str> = guard.lines().map(str::trim).filter(|l| !l.starts_with('#') && l.contains("meta skuid")).collect();
    let syn = rules.iter().position(|r| *r == "meta skuid \"ai-env-relay\" tcp flags & (syn | ack) == syn counter reject with tcp reset").expect("the rule of every new connection, of no family alone");
    for rule in &rules[..syn] {
        assert!(!["accept", "return", "jump", "goto"].iter().any(|v| rule.split_whitespace().any(|w| w == *v)), "{rule}");
    }
    assert!(guard.lines().any(|l| l.trim_start().starts_with("table inet ai_env_relay_guard")), "a table of both families");
}
