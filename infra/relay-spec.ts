// The relay instance's boot and artifact as data (S13, plans/s13-contracts.md §I-infra.3.2, §I-infra.4.5;
// plans/relay-security-contracts.md LD-R56, LD-R57): two scripts of infra/relay/*, the small user data
// (renderRelayUserData), which makes the swap and then fetches and runs the boot object, and the boot script
// (renderRelayFiles), with the relay's own unit, its guard and the list of its callers taken from
// crates/ai-env-relay/deploy (R's files, LD-I17: slice I checks only what its layout, the plan's IMDS block and the closed
// ports rest on: RELAY_REQUIRED_LINES, and no GUARD_WEAKENING word in the guard), and the value of the `binary` parameter,
// which pins the binary its reload unit installs (relayArtifactValue; reload.py checks the same rules on the instance).
//
// This relay has no public address: its callers come through the bastion's network and the MicroVMs' subnet, and it reaches
// everything it needs itself over IPv6, but for S3 and DynamoDB, whose free endpoints have IPv4 addresses only. So every other
// AWS name in these files is one of those under `api.aws`, or a setting that makes a program use them.
//
// Why Pulumi-free: the program renders both from it, check-plan.ts checks the binary's parameter and the boot object with
// it, and the offline tests (crates/ai-env-relay/tests/deploy.rs) compile it alone with tsc in seconds. Nothing in either script is a
// secret: every parameter value reaches the instance through the reload unit, never user data (a user data change
// replaces the instance, and the user data pins the boot object's key and SHA-256, so a change to boot.sh or to what it
// embeds replaces it too). reload.py reaches the boot script gzipped from the committed reload.py.gz (LD-I19: compressed
// at render time, its bytes would follow Node's bundled zlib and replace the relay after a Node upgrade; the boot has no
// size limit now, and dropping the .gz is later work, LD-R56), which must decompress to reload.py byte for byte, so the
// reviewed text is what runs.
import * as crypto from "crypto";
import * as fs from "fs";
import { isIPv6 } from "net";
import * as path from "path";
import * as zlib from "zlib";
import { EgressConfig, MESSENGER_PORT, embedded, renderTemplate } from "./egress-spec";
import { MESSENGER_LOG, messengerSettings } from "./messenger-spec";
import { BUCKET_PREFIX, MESSENGER_LOG_GROUP, MESSENGER_ROLE_NAME, RELAY_KEY_PREFIX, messengerBucketName } from "./policies";

/**
 * infra/relay: the relay's user-data.sh and boot.sh, reload.py (and its .gz), proof.sh and cloudwatch-agent.json, and for the
 * messenger boot-messenger.sh and messenger-aws.py. No boot script carries a comment (R-96: user-data.sh's bytes count
 * against EC2's 16 384), so their steps and their reasons are here, in their order. All are safe to run twice (I-R26).
 *
 * user-data.sh, the user data (LD-R56: the first script fetches and runs the second, whose hash it pins):
 * - the 512 MiB swapfile first, on for good and in /etc/fstab, and nothing removes it (LD-R57). dnf and the aws CLI would
 *   be OOM-killed beside the relay without it, and the relay's memory rests on it for good, not only the setup: at the
 *   unit's MemoryMax=512M the kernel moves the relay's pages to swap and OOM-kills only when none is left (the unit
 *   allows it 256 MiB, MemorySwapMax; the rest stays for dnf and the agents), so whatever comes on top of the worst case
 *   that is counted, about 455 MiB, is a slowdown and not a restart. The root volume is encrypted (LD-I18), so swapped pages
 *   are too. The reload turns it on again if it is ever off (`why=swap` if it stays off), unless the messenger's
 *   encrypted swap of the same size is on in its place (messenger-aws.py below);
 * - the resolvers, before the first program that looks up a name: /etc/resolv.conf as a plain file with the two of the
 *   config, by their IPv6 addresses. The VPC's DHCP options name the two by IPv4 addresses, which this subnet has no way to,
 *   and systemd-resolved, which would ask those, is stopped for good. A file needs no rule of which server wins, and stays.
 *   No /etc/gai.conf: the relay before this one put IPv4 first, and here that would be the address without a way;
 * - the SSM agent, before the boot object, so that somebody can look at a boot that fails: its settings from the package's
 *   template, with the names that have IPv6 addresses (Agent.UseDualStackEndpoint). Not fatal: the relay needs no agent, and
 *   the proof says that it is missing;
 * - the boot object, `aws s3api get-object` in reload.py's form, retried for about 5 minutes (the endpoint and the
 *   instance role's first credentials), each try cut at 60 s. S3's name with an IPv4 address: that way is the free endpoint;
 * - its SHA-256 against the one rendered in: only the deployer can write the object, and a replaced one runs nothing. A
 *   failed fetch or another hash stops here, its reason on stderr, with nothing fetched run;
 * - /bin/bash runs the file, under the umask and environment cloud-init gave this script, so boot.sh's files get the
 *   modes they always had.
 *
 * boot.sh, the boot object, in its order (I-R26, R-95, R-96):
 * - the relay's user before anything that names it: its guard resolves the name when it loads;
 * - the directories: the relay reads live/ and writes requests/ alone, so no root write goes where it can plant a
 *   symlink; relay.log made 0644 root before any unit starts, since systemd's append: and logrotate's copytruncate keep
 *   an existing file's mode and the unit's UMask=0077 would make it 0600 (the CloudWatch agent reads it as cwagent);
 *   made only when missing, since install unlinks the file it replaces: a second run would leave the running relay
 *   writing to a deleted file (I-R26: safe to run twice);
 * - reload.env and relay.env, 0644. The faces listen on the relay's one IPv6 address (RelayNet says when not), and the relay
 *   learns whom to admit: the bastion's one address, left out as long as there is no bastion, and the MicroVMs' network;
 * - net.ipv6.bindv6only = 0, for now and for each start: Linux's default, by which a socket at [::] takes IPv4 callers too. With
 *   `vmNetwork` IPv4 the messenger's socket is one of these, for the bastion and the MicroVMs. With 1 the latter would find the
 *   port closed, and nothing would say so. Not fatal: a kernel without IPv6 has no such setting;
 * - the reload unit (reload.py gzipped, LD-I19; pipefail makes a bad decode fatal) and the weekly patch;
 * - the proof, with its unit (proof.sh below);
 * - R's unit and guard as they are, and beside the guard the list of who may open a connection to the relay's ports
 *   (peers.nft), written here once. The guard's unit loads both, so before the relay starts. No command changes the list and no
 *   entry of it ends: another bastion is another server; the reload's and the patch's units and timers; logrotate every 5 minutes, so a log
 *   past its `size 20M` waits at most 5 minutes for its rotation (R-95, F23), and on time by its own drop-in: AL2023's
 *   logrotate.timer carries AccuracySec=1h and later packages RandomizedDelaySec=1h, either of which would stretch it;
 * - the packages (nftables: the guard's nft; dnf-plugins-core: needs-restarting), from the
 *   AL2023 repositories alone;
 * - the logrotate file: the request log rotates as the relay's user, whose directory it is; both stanzas nodateext,
 *   since AL2023's logrotate.conf sets dateext, under which a log rotates once a day at most (the next rotation finds
 *   its dated name taken and skips, and `size 20M` bounds nothing until midnight);
 * - the units enabled: the reload unit starts the relay once tls.pem exists, and its Requires= starts the guard first;
 * - then, so nothing in it stops the relay: cwagent joins the relay's group (requests.log is 0640
 *   ai-env-relay:ai-env-relay), then the CloudWatch agent's config and start, as cwagent, never root (R-96, F21);
 *   none of it fatal (I-R26 step 10). The agent's unit holds that group itself, by a drop-in written with the other
 *   units (SupplementaryGroups=ai-env-relay): the agent's start sets cwagent's groups on one thread alone
 *   (unix.Setgroups) and then execs from whichever thread it runs on, so cwagent's membership alone left the agent, now
 *   and then, without the group: it shipped the 0644 logs and never read requests.log (agent issue 1140; the first
 *   deploy's agent, 8 Nov). With the drop-in every thread holds it, whichever one execs. It sends to the names with IPv6
 *   addresses (use_dualstack_endpoint);
 * - last the proof, enabled for each later start and started now, in the background.
 *
 * proof.sh, root's, after each start: nobody may run a command on this server, so it proves by itself what needs a shell. It
 * asks for five things until each is good, for 10 minutes at most: `resolvers` (the file is this one, and SSM's name is found),
 * `lists` (the reload's last line is `ok`, of this start and at most 2 minutes old, with the TLS pair and the parameter's binary;
 * so the way to SSM and the right to its keys are good), `kernel` (both nftables lists are loaded), `packages` (dnf's
 * repositories answer) and `ssm` (the agent holds a connection over IPv6, by which sessions come). One line for each into
 * proof.log, which goes to the log group as the others do, and `end` after them.
 *
 * The messenger (MESSENGER=on) adds to this, and nothing of it can stop the relay:
 * - its settings in relay.env, written with the others since the relay may start right after. A setting the relay does not
 *   know or cannot use leaves the messenger off;
 * - two entries in the CloudWatch agent's file: the messenger's own log, which the relay writes in /run, in a log group of
 *   its own, and the root unit's log (aws.log) beside the relay's other logs;
 * - boot-messenger.sh, after the last line of boot.sh, so also after the start of the proof: messenger-aws.py with its unit and its timer. The relay serves by
 *   then. A step that fails ends the script, with a line in the journal. cryptsetup is on AL2023's standard image; the
 *   package of that name brings it if it is not, with three tries as for the packages of boot.sh, since nothing tries
 *   again later. A failed install is no reason to stop: the unit says what is missing.
 *
 * messenger-aws.py, root's, 20 s after each start and every 5 minutes at the 30th second (the reload runs at the full
 * minute). A second swapfile goes on through dm-crypt with a random key of this start, then the first goes off. So from
 * the start until its first run the plain swap is on, as it must be (dnf, the reload), and the messenger is off: the
 * folder with its keys is in /run, which a start empties. It writes aws.json, with the keys of the messenger's role and the
 * addresses of S3 and DynamoDB, only while all swap in use is encrypted. If the encrypted swap cannot be made, the plain
 * one stays on, the relay serves as before, and aws.log says why the messenger is off. It also opens the guard for port 443
 * of AWS's ranges for the two services. guard.nft itself allows no connection, so a start of the guard closes it again.
 */
export const RELAY_DIR = path.join(__dirname, "relay");

/** R's deploy files: `<$AI_ENV_REPO_ROOT, default the parent of infra/>/crates/ai-env-relay/deploy` (as loadImageJson resolves). */
export function relayDeployDir(): string {
    const root = path.resolve(process.env.AI_ENV_REPO_ROOT || path.join(__dirname, ".."));
    return path.join(root, "crates", "ai-env-relay", "deploy");
}

/** Every token each template must carry (renderTemplate: a missing one means a value never reaches the instance). */
export const RELAY_TOKENS: Readonly<Record<"user-data.sh" | "boot.sh" | "boot-messenger.sh" | "cloudwatch-agent.json" | "ai-env-relay.service" | "peers.nft", readonly string[]>> = {
    "user-data.sh": ["REGION", "BUCKET", "BOOT_KEY", "BOOT_HASH", "RESOLVERS"],
    "boot.sh": ["PARAM_PREFIX", "REGION", "PUBLIC_ADDR", "PRIVATE_ADDR", "VM_CIDR", "MORE_SETTINGS", "RESOLVERS", "RELOAD_PY_GZ", "PROOF_SH", "CW_AGENT_JSON", "RELAY_UNIT", "GUARD_UNIT", "GUARD_NFT", "PEERS_NFT"],
    "boot-messenger.sh": ["MESSENGER_AWS_PY", "MESSENGER_ROLE_ARN"],
    "cloudwatch-agent.json": ["LOG_GROUP"],
    // R's files, in relayDeployDir().
    "ai-env-relay.service": ["PRIVATE_ADDR"],
    "peers.nft": ["BASTION", "RELAY_PORT", "VM_NETWORK"],
};

/**
 * The whole lines (compared trimmed) each of R's files must hold: I's layout (the paths of §I-infra.3.3, the reload
 * unit's SIGHUP) and the plan's IMDS block (the unit's cgroup filter, the guard's owner match, and its two stateless
 * rules: the relay's user sends no SYN without ACK and no packet but TCP, so it opens no connection, LD-I2) rest on
 * them (I-R27), the closed ports (the guard's unit loads peers.nft too, and what is no caller's ends at its last line), and the
 * relay security plan's socket blocks (R-95, F29: the unit keeps AF_UNIX for sd_notify, and
 * through it reaches no system bus socket and no systemd-resolved socket, whose varlink ResolveHostname answers any
 * local user and sends the names to the VPC's resolvers as systemd-resolve, past the guard's owner match), and its
 * memory (config.rs counts the worst case against MemoryMax) with its swap allowance (LD-R57). Every other line
 * (the watchdog, the rest of the hardening, the limits) is R's to set and to test.
 */
export const RELAY_REQUIRED_LINES: Readonly<Record<"ai-env-relay.service" | "ai-env-relay-guard.service" | "guard.nft" | "peers.nft", readonly string[]>> = {
    "ai-env-relay.service": [
        "Requires=ai-env-relay-guard.service", "ConditionPathExists=/var/lib/ai-env-relay/live/tls.pem", "Type=notify", "ExecStart=/usr/local/libexec/ai-env-relay/current",
        "ExecReload=/bin/kill -HUP $MAINPID", "EnvironmentFile=/etc/ai-env-relay/relay.env", "User=ai-env-relay", "Group=ai-env-relay", "NoNewPrivileges=yes",
        "ProtectSystem=strict", "IPAddressDeny=169.254.0.0/16 fd00:ec2::/32", "InaccessiblePaths=/run/dbus", "InaccessiblePaths=-/run/systemd/resolve",
        "MemoryMax=512M", "MemorySwapMax=256M", "LogsDirectory=ai-env-relay/requests", "RuntimeDirectory=ai-env-relay", "RuntimeDirectoryMode=0750", "RuntimeDirectoryPreserve=yes",
        "StandardOutput=append:/var/log/ai-env-relay/relay.log", "StandardError=append:/var/log/ai-env-relay/relay.log", "WantedBy=multi-user.target",
    ],
    "ai-env-relay-guard.service": ["ExecStart=/usr/sbin/nft -f /etc/ai-env-relay/guard.nft", "ExecStart=/usr/sbin/nft -f /etc/ai-env-relay/peers.nft", "RequiredBy=ai-env-relay.service"],
    "guard.nft": [
        "meta skuid \"ai-env-relay\" ip daddr 169.254.0.0/16 counter reject", "meta skuid \"ai-env-relay\" ip6 daddr fd00:ec2::/32 counter reject",
        "meta skuid \"ai-env-relay\" tcp flags & (syn | ack) == syn counter reject with tcp reset", "meta skuid \"ai-env-relay\" meta l4proto != tcp counter reject",
    ],
    "peers.nft": [
        "type filter hook input priority filter; policy accept;", "tcp flags & (syn | ack) != syn accept", "tcp dport { 443, 8443 } ip6 saddr @bastion accept",
        "tcp dport { 443, @RELAY_PORT@, 8443 } counter drop",
    ],
};

/**
 * The words guard.nft may not hold outside its comments and its chain's `policy accept` (I-R25): a verdict that lets a
 * packet past the rules after it (accept, return, jump, goto, queue: one before the rules voids them), or conntrack
 * (ct, notrack: the guard is stateless, §Q.8 F4). The likely slips, refused at every render; R's deploy test 2 pins
 * every statement of the guard.
 */
const GUARD_WEAKENING = /\b(accept|return|jump|goto|queue|ct|notrack)\b/;

/** What the boot files need of the network that the program makes. */
export interface RelayNet {
    /** The relay's one IPv6 address, on which its faces listen. */
    address6: string;
    /** The bastion's one IPv6 address, from which the workers and the Mac come. None: nobody does yet. */
    bastion6?: string;
    /** How the MicroVMs reach the relay. `IPv4`: at `cfg.relayPrivateIp`, should their network have no IPv6. */
    vmNetwork: "DualStack" | "IPv4";
    /** The VM subnet's IPv6 /64, or its IPv4 network with `IPv4`: who may come to the private face. */
    vmCidr: string;
}

/** The keys of the config that the new relay adds. Stand-in until egress-spec.ts has them: then this is EgressConfig. */
export type RelayConfig = EgressConfig & { relayPrivateIp: string; relayResolvers6: readonly string[] };

/** The boot object's text, what its key and the user data pin of it, and what it embeds, each as the instance will hold it. */
export interface RelayFiles {
    boot: string;
    bootSha256: string;
    bootKey: string;
    reload: string;
    cwAgent: string;
    relayUnit: string;
    guardUnit: string;
    guardNft: string;
    peersNft: string;
    proof: string;
}

/** EC2's limit on raw user data. */
const USER_DATA_MAX_BYTES = 16 * 1024;
/** A placeholder of any template (renderTemplate's form). */
const PLACEHOLDER = /@[A-Z_]+@/;

/**
 * The relay's boot script, its pin and the files it embeds, from infra/relay (`dir`), R's deploy files (`deployDir`) and
 * the config; throws on: a leftover placeholder (none is kept); a CloudWatch file that is not JSON; a reload.py.gz that
 * does not decompress to reload.py byte for byte; a file of R's missing, carrying a placeholder it should not, or
 * without one of its RELAY_REQUIRED_LINES as a whole line; a GUARD_WEAKENING word in guard.nft; a heredoc delimiter of
 * boot.sh in a file it embeds as text (the heredoc would end early; base64 cannot hold one); an address in `net` that is not one
 * public IPv6 address, and a network of the MicroVMs that is not one /64, or in the fallback not the config's: a wider one would
 * let others in, and one that nft or the relay cannot read would keep the relay down. The boot object's size has
 * no limit (LD-R56): only the user data is held to EC2's (renderRelayUserData). With `messengerAccount`, the account's id,
 * the relay has the messenger. Without it the texts name nothing of it but three things that are always there: the runtime
 * directory in the relay's unit, the encrypted swap that reload.py knows, and its port in peers.nft.
 */
export function renderRelayFiles(cfg: RelayConfig, region: string, net: RelayNet, dir = RELAY_DIR, deployDir = relayDeployDir(), messengerAccount?: string): RelayFiles {
    const read = (d: string, file: string): string => {
        const p = path.join(d, file);
        if (!fs.existsSync(p)) throw new Error(`${p} not found (the relay's ${d === dir ? "boot files, infra/relay" : "unit, guard and callers, crates/ai-env-relay/deploy"})`);
        return fs.readFileSync(p, "utf-8");
    };
    const noPlaceholder = (d: string, file: string, text: string) => {
        const hit = PLACEHOLDER.exec(text);
        if (hit) throw new Error(`${path.join(d, file)}: holds the placeholder ${hit[0]}, which nothing fills`);
    };

    const { address6, bastion6, vmNetwork, vmCidr } = net;
    if (!isPublicIPv6(address6) || (bastion6 !== undefined && !isPublicIPv6(bastion6))) throw new Error(`the relay's network: ${JSON.stringify(address6)} or ${JSON.stringify(bastion6)} is not a public IPv6 address`);
    // A /64 in its short form: up to four groups, then nothing but zeros.
    const isVms = vmNetwork === "IPv4" ? vmCidr === cfg.vmSubnetCidr : /^([0-9a-f]{1,4}:){1,4}:\/64$/.test(vmCidr) && isPublicIPv6(vmCidr.slice(0, -"/64".length));
    if (!isVms) throw new Error(`the relay's network: ${JSON.stringify(vmCidr)} is not the MicroVMs' ${vmNetwork === "IPv4" ? `network ${cfg.vmSubnetCidr}` : "IPv6 /64"}`);
    const privateAddr = vmNetwork === "IPv4" ? `${cfg.relayPrivateIp}:${cfg.relayPort}` : `[${address6}]:${cfg.relayPort}`;

    let cwAgent = renderTemplate(dir, "cloudwatch-agent.json", RELAY_TOKENS["cloudwatch-agent.json"], { LOG_GROUP: cfg.relayLogGroup });
    try {
        const config = JSON.parse(cwAgent);
        if (messengerAccount !== undefined) {
            const entry = (file: string, group: string, stream: string) => ({ file_path: file, log_group_name: group, log_stream_name: `{instance_id}/${stream}`, retention_in_days: -1 });
            config.logs.logs_collected.files.collect_list.push(
                entry("/var/log/ai-env-relay/aws.log", cfg.relayLogGroup, "aws"), entry(MESSENGER_LOG, MESSENGER_LOG_GROUP, "messenger"));
            cwAgent = `${JSON.stringify(config, null, 2)}\n`;
        }
    } catch (e) {
        throw new Error(`${path.join(dir, "cloudwatch-agent.json")}: not JSON after rendering: ${(e as Error).message}`);
    }

    const reload = read(dir, "reload.py");
    noPlaceholder(dir, "reload.py", reload);
    const gz = fs.readFileSync(path.join(dir, "reload.py.gz"));
    let unzipped: Buffer | undefined;
    try {
        unzipped = zlib.gunzipSync(gz);
    } catch {
        unzipped = undefined;
    }
    if (unzipped === undefined || !unzipped.equals(Buffer.from(reload, "utf-8"))) {
        throw new Error(`${path.join(dir, "reload.py.gz")} is not reload.py compressed: run make relay-reload-gz`);
    }

    const proof = read(dir, "proof.sh");
    noPlaceholder(dir, "proof.sh", proof);

    read(deployDir, "ai-env-relay.service");
    const relayUnit = renderTemplate(deployDir, "ai-env-relay.service", RELAY_TOKENS["ai-env-relay.service"], { PRIVATE_ADDR: privateAddr });
    const guardUnit = read(deployDir, "ai-env-relay-guard.service");
    noPlaceholder(deployDir, "ai-env-relay-guard.service", guardUnit);
    const guardNft = read(deployDir, "guard.nft");
    noPlaceholder(deployDir, "guard.nft", guardNft);
    read(deployDir, "peers.nft");
    const peersNft = renderTemplate(deployDir, "peers.nft", RELAY_TOKENS["peers.nft"], {
        BASTION: bastion6 === undefined ? "" : ` elements = { ${bastion6} }`, RELAY_PORT: String(cfg.relayPort), VM_NETWORK: `${vmNetwork === "IPv4" ? "ip" : "ip6"} saddr ${vmCidr}`,
    });
    const r: Record<keyof typeof RELAY_REQUIRED_LINES, string> = { "ai-env-relay.service": relayUnit, "ai-env-relay-guard.service": guardUnit, "guard.nft": guardNft, "peers.nft": peersNft };
    for (const [file, text] of Object.entries(r) as [keyof typeof RELAY_REQUIRED_LINES, string][]) {
        const lines = new Set(text.split("\n").map((l) => l.trim()));
        for (const line of RELAY_REQUIRED_LINES[file]) {
            const want = line.replace("@RELAY_PORT@", String(cfg.relayPort));
            if (!lines.has(want)) throw new Error(`${path.join(deployDir, file)}: the line "${want}" is missing: slice I's layout, the plan's IMDS block or the closed ports rest on it (plans/s13-contracts.md §I-infra.4.5)`);
        }
    }
    for (const line of guardNft.split("\n")) {
        const hit = GUARD_WEAKENING.exec(line.replace(/#.*/, "").replace(/\bpolicy\s+accept\b/, ""));
        if (hit) throw new Error(`${path.join(deployDir, "guard.nft")}: the line "${line.trim()}" holds "${hit[1]}": the guard takes no verdict but its chain's policy (one before the rules lets the relay's user past them) and no conntrack (§Q.8 F4) (plans/s13-contracts.md §I-infra.4.5)`);
    }

    const messengerAws = read(dir, "messenger-aws.py");
    noPlaceholder(dir, "messenger-aws.py", messengerAws);

    const template = read(dir, "boot.sh") + read(dir, "boot-messenger.sh");
    const delimiters = [...template.matchAll(/<<-?[ \t]*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/g)].map((m) => m[2]);
    for (const [d, file, body] of [[dir, "cloudwatch-agent.json", cwAgent], [dir, "messenger-aws.py", messengerAws], [dir, "proof.sh", proof], [deployDir, "ai-env-relay.service", relayUnit],
        [deployDir, "ai-env-relay-guard.service", guardUnit], [deployDir, "guard.nft", guardNft], [deployDir, "peers.nft", peersNft]]) {
        const hit = delimiters.find((x) => body.includes(x));
        if (hit !== undefined) throw new Error(`${path.join(d, file)} contains ${hit}, a heredoc delimiter of boot.sh: the embedded copy would end early`);
    }
    const base64 = gz.toString("base64").replace(/(.{76})/g, "$1\n").replace(/\n$/, "");
    // The messenger's one socket: with IPv4 for the MicroVMs it takes both families, since the bastion comes over IPv6.
    const settings: Record<string, string> = {
        ...(bastion6 === undefined ? {} : { AI_ENV_RELAY_BASTION: bastion6 }),
        ...(messengerAccount === undefined ? {} : { ...messengerSettings(messengerBucketName(messengerAccount)), AI_ENV_RELAY_MESSENGER_ADDR: `[${vmNetwork === "IPv4" ? "::" : address6}]:${MESSENGER_PORT}` }),
    };
    let boot = renderTemplate(dir, "boot.sh", RELAY_TOKENS["boot.sh"], {
        PARAM_PREFIX: cfg.relayParameterPrefix, REGION: region, PUBLIC_ADDR: `[${address6}]:443`, PRIVATE_ADDR: privateAddr, VM_CIDR: vmCidr, RESOLVERS: resolverList(cfg.relayResolvers6).join(" "),
        RELOAD_PY_GZ: base64, PROOF_SH: embedded(proof), CW_AGENT_JSON: embedded(cwAgent), RELAY_UNIT: embedded(relayUnit), GUARD_UNIT: embedded(guardUnit), GUARD_NFT: embedded(guardNft), PEERS_NFT: embedded(peersNft),
        MORE_SETTINGS: Object.entries(settings).map(([k, v]) => ` \\\n  '${k}=${v}'`).join(""),
    });
    if (messengerAccount !== undefined) {
        boot += renderTemplate(dir, "boot-messenger.sh", RELAY_TOKENS["boot-messenger.sh"], {
            MESSENGER_AWS_PY: embedded(messengerAws), MESSENGER_ROLE_ARN: `arn:aws:iam::${messengerAccount}:role/${MESSENGER_ROLE_NAME}`,
        });
    }
    return { boot, ...relayBootPin(boot), reload, cwAgent, relayUnit, guardUnit, guardNft, peersNft, proof };
}

/**
 * One public address (2000::/3). isIPv6 alone takes `::`, which is every address, a loopback or link-local one with its zone, and
 * an IPv4 one in its mapped form.
 */
function isPublicIPv6(ip: string): boolean {
    return isIPv6(ip) && /^[23][0-9a-f]{3}:[0-9a-f:]+$/.test(ip);
}

/** The relay's name servers, `cfg.relayResolvers6`: exactly two public IPv6 addresses, or this throws. */
function resolverList(resolvers: readonly string[]): readonly string[] {
    if (resolvers.length !== 2 || resolvers[0] === resolvers[1] || !resolvers.every(isPublicIPv6)) throw new Error(`the relay's resolvers ${JSON.stringify(resolvers)} are not two public IPv6 addresses`);
    return resolvers;
}

/**
 * The relay's user data, from infra/relay/user-data.sh (`dir`), for the artifacts bucket `bucket` (an Output of the
 * program, so this is apart from renderRelayFiles) and the name servers `cfg.relayResolvers6`, which it needs before the boot
 * object: throws on a bucket that is not the artifacts bucket's shape, a key that is not RELAY_BOOT_KEY_RE or not that
 * SHA-256's, name servers that are not two public IPv6 addresses, a leftover placeholder, and user data over EC2's 16 384 bytes.
 */
export function renderRelayUserData(bucket: string, files: Pick<RelayFiles, "bootKey" | "bootSha256">, region: string, resolvers: readonly string[], dir = RELAY_DIR): string {
    if (!ARTIFACT_BUCKET_RE.test(bucket)) throw new Error(`relay user data: bucket ${JSON.stringify(bucket)} is not ${BUCKET_PREFIX}-<suffix>`);
    const { bootKey, bootSha256 } = files;
    if (!/^[0-9a-f]{64}$/.test(bootSha256)) throw new Error(`relay user data: the boot object's sha256 ${JSON.stringify(bootSha256)} is not 64 lowercase hex digits`);
    if (!RELAY_BOOT_KEY_RE.test(bootKey) || !bootKey.endsWith(`-${bootSha256.slice(0, 16)}`)) throw new Error(`relay user data: the boot object's key ${JSON.stringify(bootKey)} is not ${RELAY_BOOT_KEY_PREFIX}${bootSha256.slice(0, 16)}`);
    const userData = renderTemplate(dir, "user-data.sh", RELAY_TOKENS["user-data.sh"], {
        REGION: region, BUCKET: bucket, BOOT_KEY: bootKey, BOOT_HASH: bootSha256, RESOLVERS: resolverList(resolvers).map((ip) => `'nameserver ${ip}'`).join(" "),
    });
    const bytes = Buffer.byteLength(userData, "utf-8");
    if (bytes > USER_DATA_MAX_BYTES) throw new Error(`${path.join(dir, "user-data.sh")}: rendered ${bytes} bytes, over EC2's ${USER_DATA_MAX_BYTES}-byte user data limit`);
    return userData;
}

// ---- the boot object ----

/** The boot object's key prefix: under RELAY_KEY_PREFIX, so the relay role's ReadRelayArtifact and the S3 endpoint's RelayArtifactOfTheRelayRole already cover it (LD-R56). */
const RELAY_BOOT_KEY_PREFIX = `${RELAY_KEY_PREFIX}boot-`;
/** The boot object's key in the artifacts bucket: the first 16 hex digits of its text's SHA-256 (LD-R56). RELAY_KEY_RE, the binary's, does not take it. */
export const RELAY_BOOT_KEY_RE = /^relay\/ai-env-relay-boot-[0-9a-f]{16}$/;

/** What the user data pins of a boot object of the text `boot`: the SHA-256 of its UTF-8 bytes (S3 stores `content` as such), and the key made from it. */
export function relayBootPin(boot: string): Pick<RelayFiles, "bootSha256" | "bootKey"> {
    const bootSha256 = crypto.createHash("sha256").update(boot, "utf-8").digest("hex");
    return { bootSha256, bootKey: `${RELAY_BOOT_KEY_PREFIX}${bootSha256.slice(0, 16)}` };
}

// ---- the binary's parameter ----

/** The relay binary's key in the artifacts bucket (`make relay-artifact`: the first 16 hex digits of its SHA-256). */
export const RELAY_KEY_RE = /^relay\/ai-env-relay-[0-9a-f]{16}$/;

/** What the parameter `<relayParameterPrefix>/binary` pins, as `artifact` does for the relay before this one: the object, its SHA-256 and the workspace version. */
export interface RelayArtifact {
    bucket: string;
    key: string;
    sha256: string;
    version: string;
}

const ARTIFACT_KEYS = ["bucket", "key", "sha256", "version"] as const;
const ARTIFACT_BUCKET_RE = new RegExp(`^${BUCKET_PREFIX}-[a-z0-9-]{1,46}$`);
const VERSION_RE = /^[0-9A-Za-z.+-]{1,32}$/;

/** Why `a` is not an artifact value (reload.py's rules, I-R31), or undefined. */
function artifactProblem(a: Record<string, unknown>): string | undefined {
    const keys = Object.keys(a);
    if (JSON.stringify(keys.slice().sort()) !== JSON.stringify([...ARTIFACT_KEYS].sort())) return `the artifact value holds ${keys.join(", ") || "no key"}, not exactly ${ARTIFACT_KEYS.join(", ")}`;
    const { bucket, key, sha256, version } = a;
    if (typeof bucket !== "string" || !ARTIFACT_BUCKET_RE.test(bucket)) return `bucket ${JSON.stringify(bucket)} is not ${BUCKET_PREFIX}-<suffix>`;
    if (typeof key !== "string" || !RELAY_KEY_RE.test(key)) return `key ${JSON.stringify(key)} is not ${RELAY_KEY_PREFIX}<sha256[:16]>`;
    if (typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) return `sha256 ${JSON.stringify(sha256)} is not 64 lowercase hex digits`;
    if (key !== `${RELAY_KEY_PREFIX}${sha256.slice(0, 16)}`) return `key ${key} does not end in the sha256's first 16 hex digits (${sha256.slice(0, 16)})`;
    if (typeof version !== "string" || !VERSION_RE.test(version)) return `version ${JSON.stringify(version)} is not 1 to 32 of 0-9 A-Z a-z . + -`;
    return undefined;
}

/** The parameter's value: JSON of exactly bucket, key, sha256, version, in that order; throws why not. */
export function relayArtifactValue(a: RelayArtifact): string {
    const problem = artifactProblem({ ...a });
    if (problem !== undefined) throw new Error(`relay artifact: ${problem}`);
    return JSON.stringify({ bucket: a.bucket, key: a.key, sha256: a.sha256, version: a.version });
}

/** The value parsed and checked as relayArtifactValue checks it; a string is the reason it is not one. */
export function parseRelayArtifactValue(text: string): RelayArtifact | string {
    let v: unknown;
    try {
        v = JSON.parse(text);
    } catch (e) {
        return `not JSON (${(e as Error).message})`;
    }
    if (v === null || typeof v !== "object" || Array.isArray(v)) return "not a JSON object";
    const problem = artifactProblem(v as Record<string, unknown>);
    if (problem !== undefined) return problem;
    const a = v as RelayArtifact;
    return { bucket: a.bucket, key: a.key, sha256: a.sha256, version: a.version };
}
