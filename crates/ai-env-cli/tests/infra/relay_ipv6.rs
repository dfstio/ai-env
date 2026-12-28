//! The relay's IPv6 in the stack, offline: the VPC's block and the two parts made from it (infra/relay-spec.ts relayIpv6),
//! the public ports' second rules, the deployer's rights, and that IPv6 is refused everywhere else by the spec, the egress
//! guard and the plan check. The resources are the ones createEgress and createRelay make under the Pulumi SDK's mocks
//! ([`Stack`]), judged by the guard itself and by check-plan.ts. The TypeScript is compiled and run as tests/infra/relay.rs
//! does it, whose helpers these tests use (the lists of reload.py are tested there). The same resources are held against the
//! answers of AWS that `ai-env egress status` calls a stack without drift. Nothing reaches AWS or the network.
use super::common::*;
use super::relay::*;
use ai_env_cli::bridge::egress::{MESSENGER_PORT, RELAY_IPV6_HOST};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
/// The block the tests' VPC has, and what is made of it.
const BLOCK: &str = "2001:db8:1234:5600::/56";
const SUBNET: &str = "2001:db8:1234:5600::/64";
const ADDRESS: &str = "2001:db8:1234:5600::20";

/// A resource: its type and its Pulumi name.
type Place = (&'static str, &'static str);
/// One wrong way ([`wrong_ways`]).
type Way = (&'static str, Place, Value, &'static str, &'static str);

const VPC: Place = ("aws:ec2/vpc:Vpc", "ai-env-egress");
const PROXY_SUBNET: Place = ("aws:ec2/subnet:Subnet", "ai-env-egress-proxy");
const VM_SUBNET: Place = ("aws:ec2/subnet:Subnet", "ai-env-egress-vms");
const PROXY_TABLE: Place = ("aws:ec2/routeTable:RouteTable", "ai-env-egress-proxy");
const VM_TABLE: Place = ("aws:ec2/routeTable:RouteTable", "ai-env-egress-vms");
const VM_NACL: Place = ("aws:ec2/networkAcl:NetworkAcl", "ai-env-egress-vms");
const VM_RULE: Place = ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", "ai-env-vm-egress-to-10.42.0.20-32-tcp-7443");
const PROXY_RULE: Place = ("aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "ai-env-proxy-from-ai-env-vm-egress-tcp-3128");
const RELAY_OUT: Place = ("aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule", "ai-env-relay-to-0.0.0.0-0-tcp-443");
const RELAY_IN: Place = ("aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "ai-env-relay-from-ipv6-any-tcp-443");
const RELAY_PRIVATE: Place = ("aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule", "ai-env-relay-from-ai-env-vm-egress-tcp-7443");
const PROXY: Place = ("aws:ec2/instance:Instance", "ai-env-egress-proxy");
const RELAY: Place = ("aws:ec2/instance:Instance", "ai-env-relay");
const CONNECTOR: Place = ("aws-native:lambda:NetworkConnector", "ai-env-egress");
const RIGHTS: Place = ("aws:iam/policy:Policy", "ai-env-deploy-dns");

/// The proxy subnet's network is the block's first /64 and the relay's address its host 0x20, in the text AWS and Rust
/// write (RFC 5952), also of a block whose fourth group is zero, whose text ends in the same `::`. Anything but a whole
/// /56 is refused.
#[test]
fn the_relays_address_is_made_from_the_vpcs_block() {
    let cases = [
        (BLOCK, SUBNET, ADDRESS),
        ("2001:db8:1234::/56", "2001:db8:1234::/64", "2001:db8:1234::20"),
        ("2001:db8:0:ff00::/56", "2001:db8:0:ff00::/64", "2001:db8:0:ff00::20"),
        ("2001:db8:0:100::/56", "2001:db8:0:100::/64", "2001:db8:0:100::20"),
        ("2001:db8::/56", "2001:db8::/64", "2001:db8::20"),
    ];
    let wrong = [
        "", "2001:db8:1234:5600::", "2001:db8:1234:5600::/64", "2001:db8:1234::/48", "2001:db8:1234:5601::/56", "2001:db8:1234:5600::1/56", "2001:db8:1234:5600::/56/56", "2001:db8:1234:5600::/056",
        "192.0.2.0/56", "x/56",
    ];
    let of = |blocks: Vec<&str>| {
        node(
            "const of = (b) => { try { return rs.relayIpv6(b); } catch (e) { return e.message; } };\nconsole.log(JSON.stringify(JSON.parse(process.env.RT_BLOCKS).map(of)));",
            &[("RT_BLOCKS", &json!(blocks).to_string())],
        )
    };
    let got = of(cases.iter().map(|c| c.0).collect());
    for ((block, subnet, address), got) in cases.iter().zip(got.as_array().unwrap()) {
        assert_eq!(*got, json!({"subnet": subnet, "address": address}), "{block}");
        assert_eq!(address.parse::<Ipv6Addr>().unwrap().to_string(), *address, "Rust writes the same text");
        assert_eq!(subnet.strip_suffix("/64").unwrap().parse::<Ipv6Addr>().unwrap().segments()[..4], address.parse::<Ipv6Addr>().unwrap().segments()[..4]);
    }
    for (block, got) in wrong.iter().zip(of(wrong.to_vec()).as_array().unwrap()) {
        assert_eq!(*got, json!(format!("the VPC's IPv6 block {} is not an IPv6 /56", json!(block))));
    }
}

/// The spec opens the relay's public ports, 443 and with the messenger 8443, to `::/0` beside `0.0.0.0/0`, and gives the
/// proxy subnet its `::/0` route. It takes no other IPv6: no rule out of the relay, none of the VMs' or the proxy's group,
/// no way to the relay's private port, no narrower network, no route or NACL entry of the VMs. The IPv4 rules are the ones
/// the stack had, in the same order.
#[test]
fn the_spec_opens_the_public_ports_over_ipv6_and_nothing_else() {
    let r = node(
        r#"const allow = spec.readAllowText(path.join(infra, 'proxy'));
const refused = (s) => { try { spec.assertEgressSpec(s, allow); return ''; } catch (e) { return e.message; } };
const edited = (f, messenger = false) => { const s = spec.egressSpec(cfg, messenger); f(s); return refused(s); };
const six = (r) => r.peer.cidr !== undefined && r.peer.cidr.includes(':');
const rule = (direction, port, cidr, protocol = 'tcp') => ({ direction, protocol, port, peer: { cidr }, description: 'x' });
const rules = (s, k) => s.securityGroups[k].rules;
const of = (messenger) => { const s = spec.egressSpec(cfg, messenger); return { spec: refused(s), six: spec.SG_KEYS.flatMap((k) => rules(s, k).filter(six).map((r) => spec.ruleName(s, k, r))),
  four: rules(s, 'relay').filter((r) => !six(r)).map((r) => spec.ruleName(s, 'relay', r)) }; };
console.log(JSON.stringify({
  off: of(false), on: of(true), routes: Object.fromEntries(['proxy', 'vms'].map((t) => [t, spec.egressSpec(cfg).routeTables[t].routes.map((r) => r.cidr)])),
  edits: {
    'a VM rule out': edited((s) => { rules(s, 'vm')[1] = rule('egress', 443, '::/0'); }),
    'one more VM rule': edited((s) => { rules(s, 'vm').push(rule('egress', 443, '::/0')); }),
    'a proxy rule in': edited((s) => { rules(s, 'proxy').push(rule('ingress', 3128, '::/0')); }),
    'a proxy rule out': edited((s) => { rules(s, 'proxy').push(rule('egress', 443, '::/0')); }),
    'a relay rule out': edited((s) => { rules(s, 'relay').push(rule('egress', 443, '::/0')); }),
    'a relay name lookup': edited((s) => { rules(s, 'relay').push(rule('egress', 53, '::/0', 'udp')); }),
    'the private port': edited((s) => { rules(s, 'relay').push(rule('ingress', 7443, '::/0')); }),
    'port 22': edited((s) => { rules(s, 'relay').push(rule('ingress', 22, '::/0')); }),
    'the messenger port without it': edited((s) => { rules(s, 'relay').push(rule('ingress', 8443, '::/0')); }),
    'a narrower network': edited((s) => { rules(s, 'relay').find(six).peer = { cidr: '2001:db8::/32' }; }),
    'the IPv6 rule gone': edited((s) => { s.securityGroups.relay.rules = rules(s, 'relay').filter((r) => !six(r)); }),
    'a VM route': edited((s) => { s.routeTables.vms.routes = [{ cidr: '::/0', target: 'igw' }]; }),
    'the proxy route gone': edited((s) => { s.routeTables.proxy.routes.pop(); }),
    'a VM NACL entry': edited((s) => { s.nacl.ingress[0].cidr = '::/0'; }),
  },
}));"#,
        &[],
    );
    assert_eq!((&r["off"]["spec"], &r["on"]["spec"]), (&json!(""), &json!("")));
    assert_eq!(r["off"]["six"], json!([RELAY_IN.1]));
    assert_eq!(r["on"]["six"], json!([RELAY_IN.1, "ai-env-relay-from-ipv6-any-tcp-8443"]));
    let four = ["from-0.0.0.0-0-tcp-443", "from-ai-env-vm-egress-tcp-7443", "to-0.0.0.0-0-tcp-443", "to-1.1.1.1-32-udp-53", "to-1.1.1.1-32-tcp-53", "to-9.9.9.9-32-udp-53", "to-9.9.9.9-32-tcp-53"];
    let mut four: Vec<String> = four.iter().map(|n| format!("ai-env-relay-{n}")).collect();
    assert_eq!(r["off"]["four"], json!(four), "the IPv4 rules, as they were");
    four.push("ai-env-relay-from-0.0.0.0-0-tcp-8443".to_string());
    assert_eq!(r["on"]["four"], json!(four));
    assert_eq!(r["routes"], json!({"proxy": ["0.0.0.0/0", "::/0"], "vms": []}));
    let (vm, proxy, relay) = ("the VM security group allows exactly two rules", "the proxy security group allows only", "the relay security group allows only TCP 443 from 0.0.0.0/0 and ::/0, TCP 7443 from the VM security group");
    for (edit, want) in [
        ("a VM rule out", vm),
        ("one more VM rule", vm),
        ("a proxy rule in", proxy),
        ("a proxy rule out", proxy),
        ("a relay rule out", relay),
        ("a relay name lookup", relay),
        ("the private port", relay),
        ("port 22", "no port 22"),
        ("the messenger port without it", relay),
        ("a narrower network", "tcp 443 2001:db8::/32: not an IPv4 CIDR"),
        ("the IPv6 rule gone", "the relay security group must have exactly 8 distinct rules"),
        ("a VM route", "the VM route table must have no route (only the implicit local one), got ::/0 -> igw"),
        ("the proxy route gone", "the proxy route table must have exactly two routes, 0.0.0.0/0 and ::/0 -> the internet gateway"),
        ("a VM NACL entry", "the VM subnet's network ACL must allow exactly two ingress rules"),
    ] {
        let got = r["edits"][edit].as_str().unwrap();
        assert!(got.contains(want), "{edit}: want {want:?} in {got:?}");
    }
}

/// The deployer may give the VPC and a subnet an IPv6 block and take it away, in this account and region: the calls the AWS
/// provider makes for `assignGeneratedIpv6CidrBlock` and `ipv6CidrBlock`. The relay's address goes with RunInstances, so
/// there is no right to give a network interface an address, and none for the other three policies or for ai-env-ops.
#[test]
fn the_deployer_may_give_the_vpc_and_its_subnet_an_ipv6_block_and_no_more() {
    let dns = document("deploy-dns");
    let actions = ["AssociateVpcCidrBlock", "DisassociateVpcCidrBlock", "AssociateSubnetCidrBlock", "DisassociateSubnetCidrBlock"].map(|a| format!("ec2:{a}"));
    assert_eq!(*statement(&dns, "RelayIpv6"), json!({"Sid": "RelayIpv6", "Effect": "Allow", "Resource": [format!("arn:aws:ec2:eu-central-1:{ACCOUNT}:*")], "Action": actions}));
    for name in ["deploy", "deploy-egress", "deploy-dns", "deployer", "ops", "relay", "proxy", "operator", "runtime"] {
        for s in document(name)["Statement"].as_array().unwrap().iter().filter(|s| s["Effect"] == "Allow" && s["Sid"] != "RelayIpv6") {
            let six = list(&s["Action"]).into_iter().find(|a| a.contains("CidrBlock") || a.contains("Ipv6"));
            assert_eq!(six, None, "{name}'s {}", s["Sid"]);
        }
    }
}

/// After it: the egress side and the relay with the messenger, under the SDK's mocks in a preview, the VPC's block
/// `RT_BLOCK` (the preview's unknown, or empty: no block). The egress guard is the program's own; the resources it saw are
/// put to it as the engine does, and after them each of `RT_CASES`: a resource of the program with some inputs changed
/// (null: left out). Prints the resources (each id a mock gave turned into the preview's unknown), and the refusals.
const PROGRAM: &str = r#"const path = require('path');
const out = process.env.RT_OUT, infra = process.env.RT_INFRA, UNKNOWN = process.env.RT_UNKNOWN;
const pulumi = require('@pulumi/pulumi');
let transform;
pulumi.runtime.registerResourceTransform = (t) => { transform = t; };
const seen = new Map(), requests = new Map();
const key = (type, name) => type + '::' + name;
pulumi.runtime.setMocks({
  newResource: (a) => {
    seen.set(key(a.type, a.name), a.inputs);
    const more = a.type === 'aws:ec2/vpc:Vpc' ? { ipv6CidrBlock: process.env.RT_BLOCK } : {};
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
const cfg = spec.loadEgressConfig(path.join(infra, 'egress-config.json')), egress = spec.egressSpec(cfg, true);
const docs = spec.readProxyDocuments(path.join(infra, 'proxy', 'documents'));
const guard = load('egress.js').guardEgress(egress, load('image.js').loadImageConfig(path.join(infra, 'image-config.json')), docs);
const providers = { aws: new aws.Provider('aws-eu-central-1', { region: 'eu-central-1' }), native: new native.Provider('aws-native-eu-central-1', { region: 'eu-central-1' }) };
const opts = { provider: providers.aws }, tags = { Project: 'ai-env' }, accountId = pulumi.output('123456789012');
guard.track('account', accountId);
const bucket = new aws.s3.Bucket('ai-env-artifacts', {}, opts);
const artifacts = { bucket, publicAccess: new aws.s3.BucketPublicAccessBlock('ai-env-artifacts', { bucket: bucket.id }, opts) };
const names = pulumi.output({ accountId: '123456789012', region: 'eu-central-1', bucket: process.env.RT_BUCKET, imageName: 'i', logGroup: '/i', egress: spec.egressNames(cfg), transcriptsBucket: 't', messenger: true });
const relayJson = { binary: 'b', binaryPath: 'b', uploadPath: path.join(infra, 'package.json'), sha256: 'f'.repeat(64), key: 'relay/ai-env-relay-' + 'f'.repeat(16), version: '0.12.0' };
const deployDnsPolicy = load('iam.js').createDeployDnsPolicy(names, tags, providers.aws);
const net = load('egress.js').createEgress(egress, guard, names, accountId, docs, deployDnsPolicy, tags, providers);
load('relay.js').createRelay(egress, guard, names, net, artifacts, relayJson, tags, providers, { accountId, deployDnsPolicy });
const settled = () => new Promise((resolve) => setTimeout(resolve, 300));
const judge = async (type, name, props) => { try { await transform({ type, name, custom: true, props, opts: {} }); return ''; } catch (e) { return e.message; } };
(async () => {
  for (let n = -1; n !== seen.size; await settled()) n = seen.size;
  const plain = (v) => v === undefined ? undefined : JSON.parse(JSON.stringify(v, (k, x) => (pulumi.isUnknown?.(x) || (typeof x === 'string' && x.endsWith('/id')) ? UNKNOWN : x)));
  const resources = [...seen].map(([k, inputs]) => { const at = k.lastIndexOf('::'); return { type: k.slice(0, at), name: k.slice(at + 2), inputs: plain(inputs), ...requests.get(k) }; });
  const taken = {}, refused = {};
  for (const [k, inputs] of seen) if (/^aws(-native)?:(ec2\/|vpc\/|lambda:)/.test(k)) { const at = k.lastIndexOf('::'); taken[k] = await judge(k.slice(0, at), k.slice(at + 2), inputs); }
  for (const [what, type, name, change] of JSON.parse(process.env.RT_CASES)) {
    const props = { ...seen.get(key(type, name)), ...change };
    for (const k of Object.keys(change)) if (change[k] === null) delete props[k];
    refused[what] = await judge(type, name, props);
  }
  // More than a pipe holds: gone only when it is written.
  process.stdout.write(JSON.stringify({ resources, taken, refused }) + '\n', () => process.exit(0));
})();
"#;

/// One run of [`PROGRAM`].
struct Stack {
    resources: Vec<Value>,
    taken: Value,
    refused: Value,
}

impl Stack {
    fn new(block: &str, cases: &Value) -> Stack {
        let mut cmd = Command::new("node");
        cmd.arg("-e")
            .arg(PROGRAM)
            .env("NODE_PATH", infra().join("node_modules"))
            .env("RT_OUT", compiled_guard())
            .env("RT_INFRA", infra())
            .env("RT_BUCKET", BUCKET)
            .env("RT_UNKNOWN", UNKNOWN)
            .env("RT_BLOCK", block)
            .env("RT_CASES", cases.to_string())
            .env("AI_ENV_REPO_ROOT", REPO)
            .stdin(Stdio::null());
        let o = bounded(&mut cmd, "egress.ts and relay.ts under mocks");
        let mut r: Value = serde_json::from_str(stdout(&o).lines().next().unwrap_or_default()).unwrap_or_else(|e| panic!("no JSON ({e}): {}", all(&o)));
        Stack { resources: std::mem::take(r["resources"].as_array_mut().unwrap()), taken: r["taken"].take(), refused: r["refused"].take() }
    }

    fn inputs(&self, (ty, name): Place) -> &Value {
        &self.resources.iter().find(|r| r["type"] == ty && r["name"] == name).unwrap_or_else(|| panic!("no {ty} {name}"))["inputs"]
    }
}

/// Each way IPv6 could reach another place of the network, or the relay's part be another than the block's: the resource,
/// what changes in its inputs (null: left out), what the guard says and what the plan check says. The block is known.
fn wrong_ways() -> Vec<Way> {
    let any = json!([{"ipv6CidrBlock": "::/0", "gatewayId": "igw"}]);
    let entry = json!({"ruleNo": 100, "protocol": "tcp", "action": "allow", "ipv6CidrBlock": "::/0", "fromPort": 1024, "toPort": 65535});
    let both = "exactly one peer";
    vec![
        (
            "no block", VPC, json!({"assignGeneratedIpv6CidrBlock": null}),
            "assignGeneratedIpv6CidrBlock must be true", "VPC assignGeneratedIpv6CidrBlock: undefined, expected true",
        ),
        ("another block", VPC, json!({"ipv6CidrBlock": BLOCK}), "input ipv6CidrBlock is outside the stack spec", "input ipv6CidrBlock must be unset"),
        (
            "another /64", PROXY_SUBNET, json!({"ipv6CidrBlock": "2001:db8:1234:5601::/64"}),
            "ipv6CidrBlock 2001:db8:1234:5601::/64 is not the egress ipv6:subnet", "ipv6CidrBlock \"2001:db8:1234:5601::/64\" is not 2001:db8:1234:5600::/64",
        ),
        (
            "no /64", PROXY_SUBNET, json!({"ipv6CidrBlock": null}),
            "ipv6CidrBlock must reference the egress ipv6:subnet", "ipv6CidrBlock undefined is not 2001:db8:1234:5600::/64",
        ),
        (
            "an address for each instance", PROXY_SUBNET, json!({"assignIpv6AddressOnCreation": true}),
            "input assignIpv6AddressOnCreation is outside the stack spec", "input assignIpv6AddressOnCreation must be unset",
        ),
        (
            "the VMs' subnet", VM_SUBNET, json!({"ipv6CidrBlock": SUBNET}),
            "input ipv6CidrBlock is outside the stack spec", "Subnet ai-env-egress-vms: input ipv6CidrBlock must be unset",
        ),
        (
            "the VMs' addresses", VM_SUBNET, json!({"assignIpv6AddressOnCreation": true}),
            "input assignIpv6AddressOnCreation is outside the stack spec", "Subnet ai-env-egress-vms: input assignIpv6AddressOnCreation must be unset",
        ),
        (
            "the VMs' route", VM_TABLE, json!({"routes": any}),
            "the VM route table must have no route", "the VM route table must have no route (only the implicit local one), got ::/0 -> igw",
        ),
        (
            "the proxy subnet's IPv6 route alone", PROXY_TABLE, json!({"routes": any}),
            "the proxy route table must have exactly two routes", "the proxy route table must have exactly two routes",
        ),
        (
            "a narrower route", PROXY_TABLE, json!({"routes": [{"cidrBlock": "0.0.0.0/0", "gatewayId": "igw"}, {"ipv6CidrBlock": "2001:db8::/32", "gatewayId": "igw"}]}),
            "only an IPv4 CIDR or ::/0 to the internet gateway", "only an IPv4 CIDR or ::/0 to the internet gateway",
        ),
        ("the VMs' NACL", VM_NACL, json!({"ingress": [entry]}), "ingress rule 100: ipv6CidrBlock outside the egress spec", "ingress rule 100 has ipv6CidrBlock"),
        (
            "the VMs' group", VM_RULE, json!({"cidrIpv4": null, "cidrIpv6": "::/0"}),
            "the VM security group allows exactly two rules", "the VM security group allows exactly two rules",
        ),
        (
            "the proxy's group", PROXY_RULE, json!({"referencedSecurityGroupId": null, "cidrIpv6": "::/0"}),
            "the proxy security group allows only", "the proxy security group allows only",
        ),
        ("out of the relay", RELAY_OUT, json!({"cidrIpv4": null, "cidrIpv6": "::/0"}), "the relay security group allows only", "the relay security group allows only"),
        ("out of the relay beside IPv4", RELAY_OUT, json!({"cidrIpv6": "::/0"}), both, both),
        (
            "out of the relay, written as IPv4", RELAY_OUT, json!({"cidrIpv4": "::/0"}),
            "cidrIpv6 takes ::/0 alone and cidrIpv4 no IPv6, got \"::/0\"", "cidrIpv6 takes ::/0 alone and cidrIpv4 no IPv6, got \"::/0\"",
        ),
        (
            "the relay's private port", RELAY_PRIVATE, json!({"referencedSecurityGroupId": null, "cidrIpv6": "::/0"}),
            "the relay security group allows only", "the relay security group allows only",
        ),
        (
            "a narrower network", RELAY_IN, json!({"cidrIpv6": "2001:db8::/32"}),
            "cidrIpv6 takes ::/0 alone and cidrIpv4 no IPv6, got \"2001:db8::/32\"", "cidrIpv6 takes ::/0 alone and cidrIpv4 no IPv6, got \"2001:db8::/32\"",
        ),
        (
            "the proxy's address", PROXY, json!({"ipv6Addresses": [ADDRESS]}),
            "input ipv6Addresses is outside the stack spec", "Instance ai-env-egress-proxy: input ipv6Addresses must be unset",
        ),
        (
            "some address of the proxy", PROXY, json!({"ipv6AddressCount": 1}),
            "input ipv6AddressCount is outside the stack spec", "Instance ai-env-egress-proxy: input ipv6AddressCount must be unset",
        ),
        (
            "some address of the relay", RELAY, json!({"ipv6AddressCount": 1}),
            "input ipv6AddressCount is outside the stack spec", "Instance ai-env-relay: input ipv6AddressCount must be unset",
        ),
        (
            "another address of the relay", RELAY, json!({"ipv6Addresses": ["2001:db8:1234:5600::21"]}),
            "ipv6Addresses 2001:db8:1234:5600::21 is not the egress ipv6:relay", "ipv6Addresses \"2001:db8:1234:5600::21\" is not 2001:db8:1234:5600::20",
        ),
        (
            "a second address of the relay", RELAY, json!({"ipv6Addresses": [ADDRESS, "2001:db8:1234:5600::21"]}),
            "ipv6Addresses must reference the egress ipv6:relay", "ipv6Addresses [\"2001:db8:1234:5600::20\",\"2001:db8:1234:5600::21\"] is not 2001:db8:1234:5600::20",
        ),
        (
            "the VMs' connector", CONNECTOR, json!({"configuration": {"vpcEgressConfiguration": {"networkProtocol": "DualStack"}}}),
            "networkProtocol must be IPv4, got \"DualStack\"", "connector networkProtocol: \"DualStack\", expected \"IPv4\"",
        ),
        (
            "no address of the relay", RELAY, json!({"ipv6Addresses": null}),
            "ipv6Addresses must reference the egress ipv6:relay", "ipv6Addresses undefined is not 2001:db8:1234:5600::20",
        ),
    ]
}

/// createEgress and createRelay give the proxy subnet and the relay their parts of the VPC's block, and nothing else in the
/// network an IPv6 input but the public ports' two rules and the proxy subnet's route. Their own guard takes all of it with
/// the block known, unknown (a preview that gives the VPC its block) and absent (a targeted run that leaves the VPC as it
/// was, which leaves the subnet and the relay as they were too), and refuses each of [`wrong_ways`].
#[test]
fn only_the_relay_gets_ipv6_and_the_guard_refuses_it_anywhere_else() {
    let ways = wrong_ways();
    let cases = Value::Array(ways.iter().map(|(what, (ty, name), change, _, _)| json!([what, ty, name, change])).collect());
    let six = |s: &Stack| -> Vec<(String, String)> {
        let network = s.resources.iter().filter(|r| ["aws:ec2/", "aws:vpc/", "aws-native:"].iter().any(|p| r["type"].as_str().unwrap().starts_with(p)));
        let mut found = vec![];
        for r in network {
            for (k, v) in r["inputs"].as_object().unwrap() {
                let k = if k == "routes" { v.to_string() } else { k.clone() };
                if k.to_lowercase().contains("ipv6") {
                    found.push((r["name"].as_str().unwrap().to_string(), if k.starts_with('[') { "routes".to_string() } else { k }));
                }
            }
        }
        found.sort();
        found
    };
    let named = |list: &[(&str, &str)]| -> Vec<(String, String)> { list.iter().map(|(n, k)| (n.to_string(), k.to_string())).collect() };

    let known = Stack::new(BLOCK, &cases);
    assert_eq!(known.inputs(VPC)["assignGeneratedIpv6CidrBlock"], true);
    assert_eq!(known.inputs(PROXY_SUBNET)["ipv6CidrBlock"], SUBNET);
    assert_eq!(known.inputs(RELAY)["ipv6Addresses"], json!([ADDRESS]));
    assert_eq!(known.inputs(PROXY_TABLE)["routes"], json!([{"cidrBlock": "0.0.0.0/0", "gatewayId": UNKNOWN}, {"ipv6CidrBlock": "::/0", "gatewayId": UNKNOWN}]));
    let always = [
        ("ai-env-egress", "assignGeneratedIpv6CidrBlock"),
        ("ai-env-egress-proxy", "ipv6CidrBlock"),
        ("ai-env-egress-proxy", "routes"),
        ("ai-env-relay", "ipv6Addresses"),
        ("ai-env-relay-from-ipv6-any-tcp-443", "cidrIpv6"),
        ("ai-env-relay-from-ipv6-any-tcp-8443", "cidrIpv6"),
    ];
    assert_eq!(six(&known), named(&always), "every IPv6 input of the network");
    let rights = urn(RIGHTS.0, RIGHTS.1);
    let vpc = known.resources.iter().find(|r| r["type"] == VPC.0).unwrap();
    assert!(list(&vpc["dependencies"]).contains(&rights), "the VPC waits for the deployer's right to its block: {vpc}");

    let unknown = Stack::new(UNKNOWN, &json!([]));
    assert_eq!((&unknown.inputs(PROXY_SUBNET)["ipv6CidrBlock"], six(&unknown)), (&json!(UNKNOWN), named(&always)));
    let absent = Stack::new("", &json!([["an address without a block", RELAY.0, RELAY.1, {"ipv6Addresses": [ADDRESS]}], ["a network without a block", PROXY_SUBNET.0, PROXY_SUBNET.1, {"ipv6CidrBlock": SUBNET}]]));
    let left: Vec<(&str, &str)> = always.iter().copied().filter(|(n, k)| *n != "ai-env-relay" && *k != "ipv6CidrBlock").collect();
    assert_eq!(six(&absent), named(&left));
    for (what, stack) in [("known", &known), ("unknown", &unknown), ("absent", &absent)] {
        let taken = stack.taken.as_object().unwrap();
        assert!(taken.len() > 30, "{what}: {}", taken.len());
        let refused: Vec<_> = taken.iter().filter(|(_, said)| *said != "").collect();
        assert!(refused.is_empty(), "the block {what}: {refused:?}");
    }
    for (what, (ty, name), _, want, _) in &ways {
        let said = known.refused[what].as_str().unwrap();
        assert!(said.starts_with(&format!("egress guard (infra/egress.ts) refused {ty} {name}: ")) && said.contains(want), "{what}: want {want:?} in {said:?}");
    }
    for (what, key) in [("an address without a block", "ipv6Addresses"), ("a network without a block", "ipv6CidrBlock")] {
        let said = absent.refused[what].as_str().unwrap();
        assert!(said.contains(&format!("{key} ")), "{what}: {said:?}");
    }
}

/// `ec2 describe-<what>` of a stack without drift, as `ai-env egress status` judges it (tests/vm/egress_cli.rs
/// `status_all_green_checks_every_part_and_pins_every_call`).
fn described(what: &str) -> Value {
    let fixture = Path::new(REPO).join(format!("crates/ai-env-cli/tests/fixtures/egress/ops/ec2.describe-{what}.json"));
    serde_json::from_str(&text(&fixture)).unwrap()
}

/// What AWS holds of the program's network is what `ai-env egress status` expects, IPv4 and IPv6: every rule of the three
/// groups, every route but AWS's own `local` ones, every entry of the VMs' network ACL but AWS's own default denies, and the
/// relay's one IPv6 address in the VPC's block. The answers are of a stack without the messenger, whose port the program
/// opens with it to both families and which `egress status` then expects by the same number.
#[test]
fn egress_status_expects_the_network_that_the_program_makes() {
    let part = |v: &Value, k: &str| v[k].as_str().unwrap_or_default().to_string();
    let each = |v: &Value| v.as_array().cloned().unwrap_or_default();
    let vpc = described("vpcs")["Vpcs"][0].clone();
    let block = part(&vpc["Ipv6CidrBlockAssociationSet"][0], "Ipv6CidrBlock");
    let stack = Stack::new(&block, &json!([]));
    let of_type = |ty: &str| -> Vec<&Value> { stack.resources.iter().filter(|r| r["type"] == ty).collect() };
    // The name of the one resource that input `key` of `r` refers to.
    let refers = |r: &Value, key: &str| list(&r["deps"][key]).first().and_then(|urn| urn.rsplit("::").next().map(str::to_string)).unwrap_or_default();

    let groups = each(&described("security-groups")["SecurityGroups"]);
    let group = |id: &str| part(groups.iter().find(|g| g["GroupId"] == id).unwrap(), "GroupName");
    let mut expected = BTreeSet::new();
    for g in &groups {
        for (way, rules) in [("in", &g["IpPermissions"]), ("out", &g["IpPermissionsEgress"])] {
            for r in each(rules) {
                let peers = [("IpRanges", "CidrIp"), ("Ipv6Ranges", "CidrIpv6"), ("UserIdGroupPairs", "GroupId")];
                for (peers, key) in peers.map(|(list, key)| (each(&r[list]), key)) {
                    for peer in peers.iter().map(|p| if key == "GroupId" { group(&part(p, key)) } else { part(p, key) }) {
                        expected.insert(format!("{} {way} {} {}-{} {peer}", part(g, "GroupName"), part(&r, "IpProtocol"), r["FromPort"], r["ToPort"]));
                    }
                }
            }
        }
    }
    for anyone in ["0.0.0.0/0", "::/0"] {
        assert!(expected.insert(format!("ai-env-relay in tcp {MESSENGER_PORT}-{MESSENGER_PORT} {anyone}")), "the messenger's, not of these answers");
    }
    let mut made = BTreeSet::new();
    for (way, ty) in [("in", "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule"), ("out", "aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule")] {
        for r in of_type(ty) {
            let i = &r["inputs"];
            let peer = [part(i, "cidrIpv4"), part(i, "cidrIpv6"), refers(r, "referencedSecurityGroupId")].concat();
            made.insert(format!("{} {way} {} {}-{} {peer}", refers(r, "securityGroupId"), part(i, "ipProtocol"), i["fromPort"], i["toPort"]));
        }
    }
    assert_eq!(made, expected, "the groups' rules");

    let to = |r: &Value, v4: &str, v6: &str| part(r, v4) + &part(r, v6);
    let mut expected = BTreeSet::new();
    for table in each(&described("route-tables")["RouteTables"]) {
        for r in each(&table["Routes"]).iter().filter(|r| r["GatewayId"] != "local") {
            assert!(part(r, "GatewayId").starts_with("igw-"), "{r}");
            expected.insert(format!("{} {}", table["Tags"][0]["Value"], to(r, "DestinationCidrBlock", "DestinationIpv6CidrBlock")));
        }
    }
    let made: BTreeSet<String> = of_type(PROXY_TABLE.0).iter().flat_map(|t| each(&t["inputs"]["routes"]).iter().map(|r| format!("{} {}", t["name"], to(r, "cidrBlock", "ipv6CidrBlock"))).collect::<Vec<_>>()).collect();
    assert_eq!(made, expected, "the routes");

    let entries = each(&described("network-acls")["NetworkAcls"][0]["Entries"]);
    let expected: BTreeSet<String> = entries
        .iter()
        .filter(|e| !(e["RuleAction"] == "deny" && (e["RuleNumber"] == 32767 || e["RuleNumber"] == 32768)))
        .map(|e| {
            let protocol = if e["Protocol"] == "6" { "tcp".to_string() } else { part(e, "Protocol") };
            format!("out={} {} {} {protocol} {} {}-{}", e["Egress"], e["RuleNumber"], part(e, "RuleAction"), to(e, "CidrBlock", "Ipv6CidrBlock"), e["PortRange"]["From"], e["PortRange"]["To"])
        })
        .collect();
    let acl = stack.inputs(VM_NACL);
    let made: BTreeSet<String> = [("ingress", false), ("egress", true)]
        .into_iter()
        .flat_map(|(way, out)| each(&acl[way]).into_iter().map(move |r| (out, r)))
        .map(|(out, r)| format!("out={out} {} {} {} {} {}-{}", r["ruleNo"], part(&r, "action"), part(&r, "protocol"), to(&r, "cidrBlock", "ipv6CidrBlock"), r["fromPort"], r["toPort"]))
        .collect();
    assert_eq!(made, expected, "the VMs' network ACL");

    assert_eq!(stack.inputs(VPC)["cidrBlock"], vpc["CidrBlock"]);
    let interface = described("network-interfaces.2")["NetworkInterfaces"][0].clone();
    assert_eq!(*stack.inputs(RELAY)["ipv6Addresses"].as_array().unwrap(), [interface["Ipv6Addresses"][0]["Ipv6Address"].clone()], "the relay's address");
    let first: Ipv6Addr = block.strip_suffix("/56").unwrap().parse().unwrap();
    let mut address = first.segments();
    address[7] = RELAY_IPV6_HOST;
    assert_eq!(stack.inputs(RELAY)["ipv6Addresses"][0], Ipv6Addr::from(address).to_string(), "in the block's first /64, the host part of both sides");
    assert_eq!(stack.inputs(PROXY_SUBNET)["ipv6CidrBlock"], format!("{first}/64"));
}

/// `ai-env egress status` runs as ai-env-ops, and a row whose call that role may not make is never ok: each call that the
/// answers of a stack without drift are of (`<service>.<operation>.json`) is an action of the role's policy.
#[test]
fn the_ops_role_may_make_every_call_of_egress_status() {
    let ops = document("ops");
    let allowed: BTreeSet<String> = ops["Statement"].as_array().unwrap().iter().filter(|s| s["Effect"] == "Allow").flat_map(|s| list(&s["Action"])).collect();
    let answers = Path::new(REPO).join("crates/ai-env-cli/tests/fixtures/egress/ops");
    let names: Vec<String> = std::fs::read_dir(answers).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    assert!(names.len() > 15, "{names:?}");
    for name in names {
        let mut parts = name.split('.');
        let (service, operation) = (parts.next().unwrap(), parts.next().unwrap());
        let action: String = operation.split('-').map(|word| word[..1].to_uppercase() + &word[1..]).collect();
        assert!(allowed.contains(&format!("{service}:{action}")), "ai-env-ops may not make the call {service} {operation}");
    }
}

/// The plan of the whole inventory with the messenger, the inputs of what [`PROGRAM`] makes as it makes them.
fn plan_of(stack: &Stack) -> Vec<Value> {
    let inventory = node(
        "const image = JSON.parse(fs.readFileSync(path.join(infra, 'image-config.json'), 'utf-8'));\n\
         console.log(JSON.stringify([...spec.stackInventory(cfg, { imageName: String(image.imageName), logGroup: String(image.logGroup) }, { workers: [] }, true)]));",
        &[],
    );
    let mut steps: Vec<Value> = vec![];
    for entry in inventory.as_array().unwrap() {
        steps.extend(list(&entry[1]).iter().map(|n| create(entry[0].as_str().unwrap(), n)));
    }
    steps.push(json!({"op": "create", "urn": STACK_URN, "newState": {"urn": STACK_URN, "type": "pulumi:pulumi:Stack", "custom": false}}));
    for r in stack.resources.iter().filter(|r| !r["type"].as_str().unwrap().starts_with("pulumi:")) {
        let (ty, name) = (r["type"].as_str().unwrap(), r["name"].as_str().unwrap());
        set_state(&mut steps, ty, name, r["inputs"].clone(), r["deps"].clone());
        step_of(&mut steps, (ty, name))["newState"]["dependencies"] = r["dependencies"].clone();
    }
    steps
}

fn step_of<'a>(steps: &'a mut [Value], (ty, name): (&str, &str)) -> &'a mut Value {
    let u = urn(ty, name);
    steps.iter_mut().find(|s| s["urn"] == u.as_str()).unwrap_or_else(|| panic!("no step {u}"))
}

/// The plan check takes the program's plan in each of its shapes: a new VPC, the VPC that gets its block (both with the
/// block unknown), and the plans after it, in which the VPC's old state names the block and both parts are compared by
/// value. It refuses each of [`wrong_ways`]; a part unknown while the VPC stays as it is, or built from another resource;
/// a VPC made or changed before the deployer's right to its block is there; and an old state whose block is no /56.
#[test]
fn the_plan_check_proves_where_the_relays_address_comes_from() {
    let t = tempfile::tempdir().unwrap();
    let config = t.path().join("infra/config");
    std::fs::create_dir_all(&config).unwrap();
    let env: PathBuf = config.join("on.env");
    std::fs::write(&env, "BUDGET_EMAIL=you@example.com\nMESSENGER=on\n").unwrap();
    let compile = t.path().join("out");
    // What the check says of the network's resources: the program makes all of them, so nothing.
    let of_the_network = |o: &std::process::Output| -> Vec<String> {
        let words = ["aws:ec2/", "aws:vpc/", "connector", "VPC", "subnet ", "route table ", "network ACL ", "relay instance", "IPv6", "ipv6", "resources, expected", "the stack inventory holds", "missing from the plan"];
        // The policies and the transcripts bucket, which name parts of the network, are not of this program.
        let not_made = ["aws:iam/", "- policy ai-env-", "ai-env-transcripts"];
        stderr(o).lines().filter(|l| words.iter().any(|w| l.contains(w)) && !not_made.iter().any(|w| l.contains(w))).map(str::to_string).collect()
    };
    let existing = |steps: &mut [Value], op: &str, block: &str| {
        let vpc = step_of(steps, VPC);
        (vpc["op"], vpc["oldState"]) = (json!(op), json!({"urn": vpc["urn"], "type": VPC.0, "outputs": {"ipv6CidrBlock": block}}));
    };

    // The deploy that makes the VPC, or gives it its block.
    let fresh = plan_of(&Stack::new(UNKNOWN, &json!([])));
    let o = worker_plan_compiling(&fresh, &env, &compile);
    assert_eq!((o.status.code(), of_the_network(&o)), (Some(1), vec![]), "the plan's other inputs are empty: {}", all(&o));
    let mut first = fresh.clone();
    existing(&mut first, "update", "");
    let o = worker_plan_again(&first, Some(&env), &compile);
    assert_eq!(of_the_network(&o), Vec::<String>::new(), "{}", all(&o));
    // Every deploy after it, whether or not something else of the VPC changes.
    let settled = plan_of(&Stack::new(BLOCK, &json!([])));
    for op in ["same", "update"] {
        let mut steps = settled.clone();
        existing(&mut steps, op, BLOCK);
        let o = worker_plan_again(&steps, Some(&env), &compile);
        assert_eq!(of_the_network(&o), Vec::<String>::new(), "{op}: {}", all(&o));
    }

    let said = |steps: &[Value], want: &str, what: &str| {
        let o = worker_plan_again(steps, Some(&env), &compile);
        assert!(o.status.code() == Some(1) && of_the_network(&o).iter().any(|l| l.contains(want)), "{what}: want {want:?} in {:#?}", of_the_network(&o));
    };
    for (what, resource, change, _, want) in wrong_ways() {
        let mut steps = settled.clone();
        existing(&mut steps, "same", BLOCK);
        let inputs = step_of(&mut steps, resource)["newState"]["inputs"].as_object_mut().unwrap();
        for (k, v) in change.as_object().unwrap() {
            if v.is_null() {
                inputs.remove(k);
            } else {
                inputs.insert(k.clone(), v.clone());
            }
        }
        said(&steps, want, what);
    }
    // A part that no value proves, or that comes from elsewhere.
    for (resource, key, unknown) in [(PROXY_SUBNET, "ipv6CidrBlock", json!(UNKNOWN)), (RELAY, "ipv6Addresses", json!(UNKNOWN))] {
        let mut steps = settled.clone();
        existing(&mut steps, "same", BLOCK);
        step_of(&mut steps, resource)["newState"]["inputs"][key] = unknown;
        said(&steps, &format!("{key} is unknown while the VPC is neither created, replaced nor updated: cannot prove it is of its IPv6 block"), key);
        let mut steps = fresh.clone();
        step_of(&mut steps, resource)["newState"]["propertyDependencies"][key] = json!([urn(VM_SUBNET.0, VM_SUBNET.1)]);
        said(&steps, &format!("{key} depends on aws:ec2/subnet:Subnet::ai-env-egress-vms, expected aws:ec2/vpc:Vpc::ai-env-egress"), key);
        let mut steps = fresh.clone();
        step_of(&mut steps, resource)["newState"]["inputs"][key] = settled.iter().find(|s| s["urn"] == urn(resource.0, resource.1).as_str()).unwrap()["newState"]["inputs"][key].clone();
        said(&steps, "is not of the VPC's IPv6 block, which the plan does not know", key);
    }
    for op in ["create", "update"] {
        let mut steps = if op == "create" { fresh.clone() } else { first.clone() };
        step_of(&mut steps, VPC)["newState"]["dependencies"] = json!([]);
        said(&steps, &format!("aws:ec2/vpc:Vpc ai-env-egress: a {op} step that does not depend on ai-env-deploy-dns"), op);
    }
    let mut steps = settled.clone();
    existing(&mut steps, "same", "2001:db8:1234:5600::/64");
    said(&steps, "the VPC's IPv6 block \"2001:db8:1234:5600::/64\" is not an IPv6 /56", "an old state of another size");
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
