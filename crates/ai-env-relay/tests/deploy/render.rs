//! The boot files as a whole: what is in them, in which order, and which slip in one of their parts stops the render. The parts
//! that differ from network to network are in `boot.rs`, whose tools these tests use.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{json, Value};

use super::boot::{done, network, node, rendered, repo, text, BUCKET, PRIVATE, REGION};

/// The lines between `base64 -d <<'AIENV_RELAY_RELOAD_EOF' …` and its delimiter (reload.py.gz in base64, in which any
/// word may occur), and the rest of the boot script.
fn split_reload_block(boot: &str) -> (Vec<String>, String) {
    let (mut block, mut rest, mut inside) = (vec![], String::new(), false);
    for line in boot.lines() {
        if inside && line != "AIENV_RELAY_RELOAD_EOF" {
            block.push(line.to_string());
            continue;
        }
        inside = line.starts_with("base64 -d <<'AIENV_RELAY_RELOAD_EOF'");
        rest.push_str(line);
        rest.push('\n');
    }
    (block, rest)
}

/// The first `@[A-Z_]+@` of `text`.
fn placeholder_in(text: &str) -> Option<String> {
    text.match_indices('@').find_map(|(i, _)| {
        let rest = &text[i + 1..];
        let n = rest.bytes().take_while(|c| c.is_ascii_uppercase() || *c == b'_').count();
        (n > 0 && rest.as_bytes().get(n) == Some(&b'@')).then(|| text[i..i + n + 2].to_string())
    })
}

/// `bytes` gunzipped (`/usr/bin/gzip -dc`).
fn gunzip(bytes: &[u8]) -> Vec<u8> {
    let t = tempfile::tempdir().unwrap();
    std::fs::write(t.path().join("x.gz"), bytes).unwrap();
    done(Command::new("/usr/bin/gzip").arg("-dc").arg(t.path().join("x.gz")), "gzip -dc").stdout
}

/// `dir`'s files copied into `to`, its subdirectories left out.
fn copy_dir(dir: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(dir).unwrap().flatten().filter(|e| e.path().is_file()) {
        std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

/// `file` without its lines containing `what`.
fn drop_lines(file: &Path, what: &str) {
    let kept: String = text(file).lines().filter(|l| !l.contains(what)).map(|l| format!("{l}\n")).collect();
    std::fs::write(file, kept).unwrap();
}

fn append(file: &Path, more: &str) {
    std::fs::write(file, format!("{}{more}", text(file))).unwrap();
}

/// `/bin/bash -n` of `script`, written under `dir` as `name`.
fn parses(dir: &Path, name: &str, script: &str) {
    std::fs::write(dir.join(name), script).unwrap();
    done(Command::new("/bin/bash").arg("-n").arg(dir.join(name)), name);
}

/// The user data fits EC2's limit, leaves no placeholder, parses, and is the bootstrap alone: the swapfile first, kept in
/// /etc/fstab, the name servers and the SSM agent, then the one fetch of the boot object in reload.py's form, its SHA-256
/// against the pin, and /bin/bash on the file. The boot script leaves no placeholder, parses, and carries reload.py (gzipped,
/// base64), the CloudWatch file, the proof and the deploy files byte for byte, every line that slice I rests on, relay.env's
/// lines (the example less AI_ENV_RELAY_ID), the timers, the relay's user, the packages and the units enabled. Neither holds
/// an update, a fetch tool or port 22. Logrotate runs every 5 minutes (its drop-in over the package's timer) with `size 20M`
/// and `nodateext` in both stanzas (AL2023's logrotate.conf sets dateext, and a dated name rotates a log once a day at most).
/// The CloudWatch agent is `cwagent`, which joins the relay's group after the packages and before the agent starts, never
/// fatal, and its unit has that group by its own drop-in (its start sets the groups of one thread alone, agent issue 1140).
/// Copies are refused, each with the text that names the file: user data over the limit, a stale .gz, a placeholder too many
/// or too few, a file or a required line missing, a rule ahead of the guard's holding a verdict or conntrack, a heredoc
/// delimiter in a file that is embedded. The same words in a comment are no statement, and a reload.py past EC2's limit is no
/// fault (the controls). The bucket, key and hash that the user data takes go into a shell script: each has to be of its shape.
#[test]
fn the_relay_files_render_small_whole_and_hardened() {
    let deploy = repo().join("crates/ai-env-relay/deploy");
    let relay_dir = repo().join("infra/relay");
    let r = rendered(&network(true, true), false);
    let required = node("console.log(JSON.stringify(rs.RELAY_REQUIRED_LINES));", &Value::Null);
    let (ud, boot) = (r["userData"].as_str().unwrap(), r["boot"].as_str().unwrap());
    let (key, sha) = (r["bootKey"].as_str().unwrap(), r["bootSha256"].as_str().unwrap());
    let t = tempfile::tempdir().unwrap();

    // The user data's own checks.
    assert!(ud.len() <= 16_384, "{} bytes", ud.len());
    assert_eq!(placeholder_in(ud), None);
    parses(t.path(), "user-data.sh", ud);
    let ud_lines: Vec<&str> = ud.lines().collect();
    let ud_at = |want: &str| ud_lines.iter().position(|l| *l == want).unwrap_or_else(|| panic!("no line {want}:\n{ud}"));
    let fetch = format!("until timeout 60 aws s3api get-object --bucket '{BUCKET}' --key '{key}' --region '{REGION}' --endpoint-url 'https://s3.{REGION}.amazonaws.com' \"$boot\" > /dev/null; do");
    let swap = [
        "if [ ! -f /swapfile ]; then",
        "  dd if=/dev/zero of=/swapfile.new bs=1M count=512 status=none",
        "  chmod 0600 /swapfile.new",
        "  mkswap /swapfile.new > /dev/null",
        "  mv /swapfile.new /swapfile",
        "fi",
        "swapon --show=NAME --noheadings | grep -qx /swapfile || swapon /swapfile",
        "grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap defaults 0 0' >> /etc/fstab",
    ];
    assert_eq!(ud_lines[3..3 + swap.len()], swap, "LD-R57: the swap first, and for good: on, and in /etc/fstab");
    assert!(ud_at(swap[7]) < ud_at(&fetch), "the swap steps come before the fetch (the aws CLI is OOM-killed without it)");
    let agent = ud_lines.iter().position(|l| l.contains("systemctl restart amazon-ssm-agent.service")).unwrap();
    assert!(ud_at(swap[7]) < ud_at("mv -f /etc/resolv.conf.new /etc/resolv.conf") && ud_at("mv -f /etc/resolv.conf.new /etc/resolv.conf") < agent && agent < ud_at(&fetch), "the name servers, the agent, then the fetch");
    assert_eq!(ud.matches("aws s3api get-object").count(), 1, "the bootstrap's one fetch");
    assert_eq!(ud.matches(sha).count(), 2, "the pin, and the refusal naming it: {ud}");
    let pin = ud_at(&format!("if [ \"$got\" != '{sha}' ]; then"));
    assert!(ud_at(&fetch) < ud_at("got=$(sha256sum \"$boot\" | cut -d' ' -f1)") && ud_at("got=$(sha256sum \"$boot\" | cut -d' ' -f1)") < pin, "fetched, then hashed, then compared");
    assert_eq!(ud_lines.last(), Some(&"exec /bin/bash \"$boot\""), "/bin/bash on the file, the last step");
    for gone in ["useradd", "dnf", "swapoff", "umask"] {
        assert!(!ud.contains(gone), "{gone} in the user data: boot.sh's, and no umask of its own to pass on to it");
    }

    // The boot script's.
    assert_eq!(placeholder_in(boot), None);
    parses(t.path(), "boot.sh", boot);
    assert!(boot.starts_with("#!/bin/bash\nset -euo pipefail\n"), "I-R26");
    let (block, rest) = split_reload_block(boot);
    assert!(!block.is_empty() && block.iter().all(|l| l.len() <= 76), "base64 in lines of 76: {block:?}");
    use base64::Engine as _;
    let gz = base64::engine::general_purpose::STANDARD.decode(block.concat()).unwrap();
    assert_eq!(gunzip(&gz), std::fs::read(relay_dir.join("reload.py")).unwrap(), "the embedded reload unit is reload.py");
    let unit = text(&deploy.join("ai-env-relay.service")).replace("@PRIVATE_ADDR@", PRIVATE);
    let cw = text(&relay_dir.join("cloudwatch-agent.json")).replace("@LOG_GROUP@", "/ai-env/relay");
    for (delimiter, file) in [
        ("AIENV_RELAY_UNIT_EOF", unit),
        ("AIENV_RELAY_UNIT_EOF", text(&deploy.join("ai-env-relay-guard.service"))),
        ("AIENV_RELAY_UNIT_EOF", text(&deploy.join("guard.nft"))),
        ("AIENV_RELAY_UNIT_EOF", r["peersNft"].as_str().unwrap().to_string()),
        ("AIENV_RELAY_PROOF_EOF", text(&relay_dir.join("proof.sh"))),
        ("AIENV_RELAY_CW_EOF", cw),
    ] {
        assert!(file.ends_with('\n') && boot.contains(&format!("<<'{delimiter}'\n{file}{delimiter}\n")), "not embedded byte for byte:\n{file}");
    }
    for (file, lines) in required.as_object().unwrap() {
        for want in lines.as_array().unwrap() {
            let want = want.as_str().unwrap().replace("@RELAY_PORT@", "7443");
            assert!(boot.lines().any(|l| l.trim() == want), "{file}'s line {want} is not a line of the boot script");
        }
    }
    // In the fallback one socket for both families rests on Linux's default, set before anything starts the relay; a kernel without IPv6 is no error.
    let v6only = "printf 'net.ipv6.bindv6only = 0\\n' > /etc/sysctl.d/90-ai-env-relay.conf\nsysctl -q -p /etc/sysctl.d/90-ai-env-relay.conf || true\n";
    let set = boot.find(v6only).unwrap_or_else(|| panic!("no lines {v6only}"));
    assert!(set < boot.find("systemctl enable --now ").unwrap(), "before the reload's timer, which starts the relay");
    let example = text(&deploy.join("relay.env.example"));
    let example: Vec<&str> = example.lines().filter(|l| l.starts_with("AI_ENV_RELAY_")).collect();
    let written: Vec<&str> = rest.split('\'').filter(|w| w.starts_with("AI_ENV_RELAY_")).collect();
    assert_eq!(written.len(), 6, "{written:?}");
    for w in &written {
        assert!(example.contains(w), "relay.env's {w} is not a line of R's relay.env.example");
    }
    let unwritten: Vec<&str> = example.iter().filter(|l| !written.contains(l)).map(|l| l.split('=').next().unwrap()).collect();
    assert_eq!(unwritten, ["AI_ENV_RELAY_ID"], "R's example names nothing else");
    for line in [
        "OnBootSec=15s",
        "OnCalendar=*-*-* *:*:00",
        "AccuracySec=1s",
        "Type=oneshot",
        "EnvironmentFile=/etc/ai-env-relay/reload.env",
        "ExecStart=/usr/local/sbin/ai-env-relay-reload",
        "TimeoutStartSec=300",
        "Nice=5",
        "Wants=network-online.target",
        "After=network-online.target",
        "WantedBy=timers.target",
        "OnCalendar=Sun *-*-* 03:30:00 UTC",
        "RandomizedDelaySec=1800",
        "Persistent=true",
        "ExecStart=/usr/local/sbin/ai-env-relay-patch",
        "TimeoutStartSec=1800",
        "systemctl enable ai-env-relay-guard.service ai-env-relay.service",
        "systemctl enable --now ai-env-relay-reload.timer ai-env-relay-patch.timer logrotate.timer",
    ] {
        assert!(boot.lines().any(|l| l == line), "no line {line}");
    }
    for want in ["useradd --system", "dnf -y install amazon-cloudwatch-agent logrotate nftables dnf-plugins-core"] {
        assert!(boot.contains(want), "{want}");
    }
    assert!(!rest.contains("/swapfile") && !rest.contains("swapoff"), "the swap is the user data's, and nothing removes it");
    assert!(!rest.contains("aws s3"), "aws s3api get-object is the bootstrap's one fetch (the binary's is reload.py's)");

    // Both: the hex of the pin and the key is not text of the script ("22" may well be in it).
    let bootstrap = ud.replace(sha, "SHA256").replace(key, "KEY");
    for never in ["dnf update", "curl", "wget", "ssh", "22"] {
        assert!(!bootstrap.contains(never), "{never} in the user data");
        assert!(!rest.contains(never), "{never} in the boot script (outside reload.py's base64)");
    }

    // R-95 and R-96, the relay security plan's one user-data change; LD-R57.
    let required = required["ai-env-relay.service"].as_array().unwrap();
    for block in ["InaccessiblePaths=/run/dbus", "InaccessiblePaths=-/run/systemd/resolve", "MemoryMax=512M", "MemorySwapMax=256M"] {
        assert!(required.iter().any(|l| l == block), "lines slice I rests on (F29's socket blocks, LD-R57's swap): {block} is not in {required:?}");
    }
    let lines: Vec<&str> = boot.lines().collect();
    let at = |want: &str| lines.iter().position(|l| *l == want).unwrap_or_else(|| panic!("no line {want}"));
    let drop_in = at("cat > /etc/systemd/system/logrotate.timer.d/ai-env.conf <<'AIENV_RELAY_UNIT_EOF'");
    assert_eq!(
        lines[drop_in + 1..drop_in + 7],
        ["[Timer]", "OnCalendar=", "OnCalendar=*:0/5", "AccuracySec=1min", "RandomizedDelaySec=0", "AIENV_RELAY_UNIT_EOF"],
        "logrotate every 5 minutes (F23), whatever accuracy or delay the package's timer carries"
    );
    for head in ["/var/log/ai-env-relay/*.log {", "/var/log/ai-env-relay/requests/*.log {"] {
        let stanza = at(head);
        let directives: Vec<&str> = lines[stanza + 1..].iter().map(|l| l.trim()).take_while(|l| *l != "}").collect();
        for want in ["size 20M", "nodateext"] {
            assert!(directives.contains(&want), "{head} {want}: a log past 20 MB rotates at any run, however many a day: {directives:?}");
        }
        for never in ["hourly", "daily", "weekly", "monthly", "yearly", "maxsize", "dateext", "dateformat"] {
            assert!(!directives.iter().any(|d| d.starts_with(never)), "{head} {never}: size alone, with no interval and no date in the name, rotates at every run past 20M: {directives:?}");
        }
    }
    assert!(!boot.contains("OnCalendar=hourly") && !boot.contains("maxsize"), "no hourly timer, no maxsize anywhere");
    let cw: Value = serde_json::from_str(r["cwAgent"].as_str().unwrap()).unwrap();
    assert_eq!(cw["agent"]["run_as_user"], "cwagent", "the CloudWatch agent never runs as root (F21)");
    let ctl = lines.iter().position(|l| l.starts_with("/opt/aws/amazon-cloudwatch-agent/bin/amazon-cloudwatch-agent-ctl ")).expect("the agent's start");
    let usermod = at("usermod -aG ai-env-relay cwagent || logger -s -t ai-env-relay-user-data 'cwagent could not join ai-env-relay: requests.log is not shipped' || true");
    assert!(
        at("rpm -q amazon-cloudwatch-agent logrotate nftables dnf-plugins-core > /dev/null") < usermod && usermod < ctl,
        "cwagent joins the relay's group after the packages, before the agent starts, never fatal (I-R26 step 10)"
    );
    let groups = at("cat > /etc/systemd/system/amazon-cloudwatch-agent.service.d/ai-env.conf <<'AIENV_RELAY_UNIT_EOF'");
    assert_eq!(
        lines[groups + 1..groups + 4],
        ["[Service]", "SupplementaryGroups=ai-env-relay", "AIENV_RELAY_UNIT_EOF"],
        "the agent holds the relay's group on every thread: its start sets cwagent's groups on one thread alone and execs from any (agent issue 1140)"
    );
    assert!(groups < at("systemctl daemon-reload") && groups < ctl, "the drop-in is in place before the agent's start reloads and starts it");
    let relay_log = at("[ -e /var/log/ai-env-relay/relay.log ] || install -m 0644 -o root -g root /dev/null /var/log/ai-env-relay/relay.log");
    let dirs = at("install -d -m 0755 -o root -g root /etc/ai-env-relay /usr/local/libexec/ai-env-relay /var/log/ai-env-relay /etc/systemd/system/logrotate.timer.d /etc/systemd/system/amazon-cloudwatch-agent.service.d");
    assert!(
        dirs < relay_log && relay_log < at("systemctl enable ai-env-relay-guard.service ai-env-relay.service"),
        "relay.log 0644 root before the units start, made only when missing (install unlinks the file it replaces: safe to run twice)"
    );
    for (file, want) in [("user-data.sh", vec!["#!/bin/bash"]), ("boot.sh", vec!["#!/bin/bash", "#!/bin/bash"])] {
        let template = text(&relay_dir.join(file));
        let comments: Vec<&str> = template.lines().filter(|l| l.trim_start().starts_with('#')).collect();
        assert_eq!(comments, want, "{file} carries no comment: their steps are relay-spec.ts's: its shebang, and in boot.sh the patch script's");
    }

    // The refusals, each on a copy of infra/relay and R's deploy/ with one change.
    let case = |name: &str| -> (PathBuf, PathBuf) {
        let (dir, deploy_dir) = (t.path().join(name).join("relay"), t.path().join(name).join("deploy"));
        copy_dir(&relay_dir, &dir);
        copy_dir(&deploy, &deploy_dir);
        (dir, deploy_dir)
    };
    let mut cases: Vec<(&str, PathBuf, PathBuf, String)> = vec![];
    // The user data past the limit: 17 KiB of comment.
    let (dir, d) = case("padded");
    append(&dir.join("user-data.sh"), &format!("# {}\n", "pad ".repeat(17 * 256)));
    cases.push(("padded", dir.clone(), d, format!("{}/user-data.sh: rendered ", dir.display())));
    // reload.py padded past the limit with 24 KiB of random hex, its .gz regenerated (incompressible enough):
    // the boot object's size has no limit (LD-R56).
    let (dir, d) = case("padded-reload");
    let mut noise = [0u8; 12 * 1024];
    aws_lc_rs::rand::fill(&mut noise).unwrap();
    let pad: String = noise.chunks(32).map(|line| format!("# {}\n", hex::encode(line))).collect();
    append(&dir.join("reload.py"), &pad);
    let o = done(Command::new("/usr/bin/gzip").args(["-9", "-n", "-c"]).arg(dir.join("reload.py")), "gzip");
    std::fs::write(dir.join("reload.py.gz"), &o.stdout).unwrap();
    cases.push(("padded-reload", dir, d, String::new()));
    let (dir, d) = case("stale-gz");
    append(&dir.join("reload.py"), "# changed\n");
    cases.push(("stale-gz", dir.clone(), d, format!("{}/reload.py.gz is not reload.py compressed: run make relay-reload-gz", dir.display())));
    let (dir, d) = case("placeholder");
    append(&dir.join("reload.py"), "# @X@\n");
    cases.push(("placeholder", dir.clone(), d, format!("{}/reload.py: holds the placeholder @X@, which nothing fills", dir.display())));
    for (name, file) in [("placeholder-in-boot", "boot.sh"), ("placeholder-in-user-data", "user-data.sh")] {
        let (dir, d) = case(name);
        append(&dir.join(file), "true @X@\n");
        cases.push((name, dir.clone(), d, format!("{}/{file}: unknown placeholder(s) @X@ left after rendering (none is filled later)", dir.display())));
    }
    for (name, file, token) in [("no-reload-token", "boot.sh", "RELOAD_PY_GZ"), ("no-unit-token", "boot.sh", "RELAY_UNIT"), ("no-pin-token", "user-data.sh", "BOOT_HASH"), ("no-key-token", "user-data.sh", "BOOT_KEY")] {
        let (dir, d) = case(name);
        std::fs::write(dir.join(file), text(&dir.join(file)).replace(&format!("@{token}@"), "x")).unwrap();
        cases.push((name, dir.clone(), d, format!("{}/{file}: the placeholder(s) @{token}@ are missing (contract 3)", dir.display())));
    }
    let (dir, d) = case("no-boot-sh");
    std::fs::remove_file(dir.join("boot.sh")).unwrap();
    cases.push(("no-boot-sh", dir.clone(), d, format!("{}/boot.sh not found (the relay's boot files, infra/relay)", dir.display())));
    let missing = |d: &Path, file: &str, line: &str| format!("{}/{file}: the line \"{line}\" is missing: slice I's layout, the plan's IMDS block or the closed ports rest on it (plans/s13-contracts.md §I-infra.4.5)", d.display());
    let (dir, d) = case("no-ip-address-deny");
    drop_lines(&d.join("ai-env-relay.service"), "IPAddressDeny=");
    cases.push(("no-ip-address-deny", dir, d.clone(), missing(&d, "ai-env-relay.service", "IPAddressDeny=169.254.0.0/16 fd00:ec2::/32")));
    let (dir, d) = case("no-user");
    drop_lines(&d.join("ai-env-relay.service"), "User=ai-env-relay");
    cases.push(("no-user", dir, d.clone(), missing(&d, "ai-env-relay.service", "User=ai-env-relay")));
    let (dir, d) = case("no-dbus-block");
    drop_lines(&d.join("ai-env-relay.service"), "InaccessiblePaths=/run/dbus");
    cases.push(("no-dbus-block", dir, d.clone(), missing(&d, "ai-env-relay.service", "InaccessiblePaths=/run/dbus")));
    let (dir, d) = case("no-resolve-block");
    drop_lines(&d.join("ai-env-relay.service"), "/run/systemd/resolve");
    cases.push(("no-resolve-block", dir, d.clone(), missing(&d, "ai-env-relay.service", "InaccessiblePaths=-/run/systemd/resolve")));
    // LD-R57: the swap is a stated requirement.
    let (dir, d) = case("no-swap-allowance");
    drop_lines(&d.join("ai-env-relay.service"), "MemorySwapMax=");
    cases.push(("no-swap-allowance", dir, d.clone(), missing(&d, "ai-env-relay.service", "MemorySwapMax=256M")));
    let (dir, d) = case("no-ipv4-guard");
    drop_lines(&d.join("guard.nft"), "ip daddr 169.254.0.0/16");
    cases.push(("no-ipv4-guard", dir, d.clone(), missing(&d, "guard.nft", "meta skuid \"ai-env-relay\" ip daddr 169.254.0.0/16 counter reject")));
    // §Q.8 F4's two stateless rules: the relay's user sends no SYN without ACK and no packet but TCP.
    let (dir, d) = case("no-syn-guard");
    drop_lines(&d.join("guard.nft"), "tcp flags");
    cases.push(("no-syn-guard", dir, d.clone(), missing(&d, "guard.nft", "meta skuid \"ai-env-relay\" tcp flags & (syn | ack) == syn counter reject with tcp reset")));
    let (dir, d) = case("no-non-tcp-guard");
    drop_lines(&d.join("guard.nft"), "l4proto");
    cases.push(("no-non-tcp-guard", dir, d.clone(), missing(&d, "guard.nft", "meta skuid \"ai-env-relay\" meta l4proto != tcp counter reject")));
    // Nothing may decide before the guard's rules or load conntrack: each word in a rule put first in the chain (the
    // review's `accept` to IMDS; §Q.8 F4's old `ct state new` rule).
    let weakened = |d: &Path, rule: &str, word: &str| format!("{}/guard.nft: the line \"{rule}\" holds \"{word}\": the guard takes no verdict but its chain's policy (one before the rules lets the relay's user past them) and no conntrack (§Q.8 F4) (plans/s13-contracts.md §I-infra.4.5)", d.display());
    for (name, word, rule) in [
        ("accept-first", "accept", "ip daddr 169.254.169.254 accept"),
        ("return-first", "return", "meta skuid \"ai-env-relay\" return"),
        ("jump-first", "jump", "meta skuid \"ai-env-relay\" jump allowed"),
        ("goto-first", "goto", "meta skuid \"ai-env-relay\" goto allowed"),
        ("queue-first", "queue", "meta skuid \"ai-env-relay\" queue flags bypass"),
        ("ct-state-new", "ct", "meta skuid \"ai-env-relay\" ct state new counter reject"),
        ("notrack-first", "notrack", "meta skuid \"ai-env-relay\" notrack"),
    ] {
        let (dir, d) = case(name);
        let (nft, hook) = (text(&d.join("guard.nft")), "policy accept;\n");
        assert!(nft.contains(hook), "{name}: R's guard.nft has no {hook:?}");
        std::fs::write(d.join("guard.nft"), nft.replacen(hook, &format!("{hook}        {rule}\n"), 1)).unwrap();
        cases.push((name, dir, d.clone(), weakened(&d, rule, word)));
    }
    // The control: the same words in a comment are accepted.
    let (dir, d) = case("words-in-a-comment");
    let nft = text(&d.join("guard.nft"));
    let first = nft.lines().find(|l| l.starts_with("# ")).expect("a comment line in R's guard.nft").to_string();
    std::fs::write(d.join("guard.nft"), nft.replacen(&first, "# accept, return, jump, goto, queue, ct, notrack", 1)).unwrap();
    cases.push(("words-in-a-comment", dir, d, String::new()));
    let (dir, d) = case("delimiter");
    append(&d.join("ai-env-relay.service"), "# AIENV_RELAY_UNIT_EOF\n");
    cases.push(("delimiter", dir, d.clone(), format!("{}/ai-env-relay.service contains AIENV_RELAY_UNIT_EOF, a heredoc delimiter of boot.sh: the embedded copy would end early", d.display())));
    let (dir, d) = case("no-guard-nft");
    std::fs::remove_file(d.join("guard.nft")).unwrap();
    cases.push(("no-guard-nft", dir, d.clone(), format!("{}/guard.nft not found (the relay's unit, guard and callers, crates/ai-env-relay/deploy)", d.display())));
    let list: Vec<Value> = cases.iter().map(|(name, dir, d, _)| json!([name, dir, d])).collect();
    let got = node(
        r#"const refusals = {};
for (const [name, dir, deploy] of input.cases) {
  try { rs.renderRelayUserData(input.bucket, rs.renderRelayFiles(cfg, 'eu-central-1', input.net, dir, deploy), 'eu-central-1', cfg.relayResolvers6, dir); refusals[name] = ''; } catch (e) { refusals[name] = e.message; }
}
console.log(JSON.stringify(refusals));"#,
        &json!({ "cases": list, "bucket": BUCKET, "net": network(true, true) }),
    );
    for (name, _, _, want) in &cases {
        let message = got[name].as_str().unwrap();
        if *name == "padded" {
            assert!(message.starts_with(want) && message.ends_with("bytes, over EC2's 16384-byte user data limit"), "{name}: {message}");
        } else {
            assert_eq!(message, want, "{name}");
        }
    }

    // What goes into the shell script is of its shape.
    let shapes = node(
        r#"const good = rs.relayBootPin('a boot script');
const refused = (bucket, pin) => { try { return rs.renderRelayUserData(bucket, pin, 'eu-central-1', cfg.relayResolvers6, dir) && ''; } catch (e) { return e.message; } };
console.log(JSON.stringify({
  good: refused(input, good),
  quote: refused("ai-env-artifacts-0'; true #", good),
  other: refused('other-bucket', good),
  key: refused(input, { ...good, bootKey: rs.relayBootPin('another text').bootKey }),
  binary: refused(input, { ...good, bootKey: 'relay/ai-env-relay-' + good.bootSha256.slice(0, 16) }),
  sha: refused(input, { ...good, bootSha256: good.bootSha256.toUpperCase() }),
}));"#,
        &json!(BUCKET),
    );
    assert_eq!(shapes["good"], "");
    for (k, want) in [
        ("quote", "relay user data: bucket \"ai-env-artifacts-0'; true #\" is not ai-env-artifacts-<suffix>"),
        ("other", "relay user data: bucket \"other-bucket\" is not ai-env-artifacts-<suffix>"),
        ("key", "relay user data: the boot object's key "),
        ("binary", "relay user data: the boot object's key "),
        ("sha", "relay user data: the boot object's sha256 "),
    ] {
        assert!(shapes[k].as_str().unwrap().starts_with(want), "{k}: {}", shapes[k]);
    }
}
