//! infra/relay/proof.sh with stand-ins for all that it asks: a server in a folder (`AI_ENV_RELAY_ROOT`), whose programs print
//! what the test planted and end as it says. Its clock is a file that only `sleep` moves, so no case depends on how fast this
//! computer is, and ten minutes are over after 60 calls of it.

use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BOOT: &str = "0d4f1a2b";
const BINARY: &str = "0123456789abcdef";
const NOW: u64 = 1_700_000_000;
const ITEMS: [&str; 5] = ["resolvers", "lists", "kernel", "packages", "ssm"];

/// Every program: its call into `calls`, what `<name>.out` holds, the exit code in `<name>.code`. The first
/// `<name>.fails` calls end with 1 and print nothing. A proof that never ends is stopped at the 400th call: a good one that waits
/// for ten minutes makes about 200.
const STAND_IN: &str = r#"#!/bin/sh
name=${0##*/} fails=0 code=0 n=0 root=$W/root
echo "$name $*" >> "$W/calls"
if [ -f "$W/n" ]; then read -r n < "$W/n"; fi
echo $((n + 1)) > "$W/n"
if [ "$n" -ge 400 ]; then read -r proof < "$W/pid"; kill -9 "$proof"; fi
if [ "$name" = sleep ]; then read -r up idle < "$root/proc/uptime"; echo "$((${up%.*} + $1)).${up#*.} $idle" > "$root/proc/uptime"; fi
if [ -f "$W/$name.fails" ]; then read -r fails < "$W/$name.fails"; fi
if [ "$fails" -gt 0 ]; then echo $((fails - 1)) > "$W/$name.fails"; exit 1; fi
if [ "$name" = nft ]; then exec cat "$W/nft.$4"; fi
if [ -f "$W/$name.out" ]; then cat "$W/$name.out"; fi
if [ -f "$W/$name.code" ]; then read -r code < "$W/$name.code"; fi
exit "$code"
"#;

struct Server {
    t: tempfile::TempDir,
}

impl Server {
    /// A server that has everything.
    fn new() -> Server {
        let s = Server { t: tempfile::tempdir().unwrap() };
        std::fs::create_dir_all(s.w().join("bin")).unwrap();
        for name in ["getent", "nft", "dnf", "ss", "date", "sleep"] {
            s.program(name, STAND_IN);
        }
        // `timeout -k 5 N program ...`.
        s.program("timeout", "#!/bin/sh\necho \"timeout $3\" >> \"$W/calls\"\nshift 3\nexec \"$@\"\n");
        s.put("root/proc/sys/kernel/random/boot_id", &format!("{BOOT}-0000-4000-8000-{:012}\n", 0));
        s.put("root/proc/uptime", "300.25 290.11\n");
        s.put("root/etc/resolv.conf", "nameserver 2001:db8:53::1\nnameserver 2001:db8:53::2\noptions timeout:2 attempts:3\n");
        s.put("getent.out", "2001:db8:aaaa::1 STREAM ssm.eu-central-1.api.aws\n2001:db8:aaaa::1 DGRAM\n");
        s.put("date.out", &format!("{NOW}\n"));
        s.reload(&s.line());
        std::fs::create_dir_all(s.w().join("root/usr/local/libexec/ai-env-relay")).unwrap();
        s.current(BINARY);
        for (table, file) in [("ai_env_relay_guard", "guard.nft"), ("ai_env_relay_peers", "peers.nft")] {
            s.put(&format!("nft.{table}"), &listed(file));
        }
        s.put("dnf.code", "100\n");
        s.put("ss.out", &format!("{}{}", connection("[2001:db8:0:2::20]:443", "[2001:db8:0:9::17]:50100", "ai-env-relay"), connection("[2001:db8:0:2::20]:40112", "[2001:db8:aaaa::2]:443", "ssm-agent-worke")));
        s
    }

    fn w(&self) -> PathBuf {
        self.t.path().to_path_buf()
    }

    fn put(&self, file: &str, text: &str) {
        let path = self.w().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn program(&self, name: &str, text: &str) {
        let path = self.w().join("bin").join(name);
        std::fs::write(&path, text).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    }

    /// The reload's line of a good run one minute ago.
    fn line(&self) -> String {
        format!("ai-env-relay-reload: ok fetched={} changed=none absent=none artifact={BINARY} tls=present relay=active", NOW - 60)
    }

    /// `line` as the last one of the reload's log.
    fn reload(&self, line: &str) {
        self.put("root/var/log/ai-env-relay/reload.log", &format!("ai-env-relay-reload: FAILED fetched=none changed=none absent=none artifact=none tls=absent relay=unknown why=get-parameters: exit 255\n{line}\n"));
    }

    fn current(&self, sha16: &str) {
        let link = self.w().join("root/usr/local/libexec/ai-env-relay/current");
        let _ = std::fs::remove_file(&link);
        symlink(format!("ai-env-relay-{sha16}"), link).unwrap();
    }

    /// `from` replaced by `to` in what nft shows of the table.
    fn nft(&self, table: &str, from: &str, to: &str) {
        let file = format!("nft.{table}");
        let text = std::fs::read_to_string(self.w().join(&file)).unwrap();
        assert!(text.contains(from), "{from}: {text}");
        self.put(&file, &text.replace(from, to));
    }

    fn calls(&self, start: &str) -> usize {
        std::fs::read_to_string(self.w().join("calls")).unwrap().lines().filter(|l| l.starts_with(start)).count()
    }

    /// One run that asks each item once: the exit code, and its lines without their beginning.
    fn once(&self) -> (i32, Vec<String>) {
        self.proof(Some(0))
    }

    /// One run that gives up after `for_s` seconds, or when it would on the server.
    fn proof(&self, for_s: Option<u32>) -> (i32, Vec<String>) {
        let log = self.w().join("root/var/log/ai-env-relay/proof.log");
        let _ = std::fs::remove_file(&log);
        let run = Command::new("/bin/bash")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../infra/relay/proof.sh"))
            .env_clear()
            .env("PATH", format!("{}:/usr/bin:/bin", self.w().join("bin").display()))
            .env("W", self.w())
            .env("AI_ENV_RELAY_ROOT", self.w().join("root"))
            .envs(for_s.map(|s| ("AI_ENV_RELAY_FOR_S", s.to_string())))
            .env("PARAM_PREFIX", "/ai-env/relay")
            .env("REGION", "eu-central-1")
            .env("RESOLVERS", "2001:db8:53::1 2001:db8:53::2")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        self.put("pid", &format!("{}\n", run.id()));
        let o = run.wait_with_output().unwrap();
        let code = o.status.code().unwrap_or_else(|| panic!("it asks without end: {}", String::from_utf8_lossy(&o.stderr)));
        let (log, err) = (std::fs::read_to_string(&log).unwrap(), String::from_utf8(o.stderr).unwrap());
        assert_eq!(log, err, "the journal has the same lines, and no program's fault beside them");
        let head = format!("ai-env-relay-proof: boot={BOOT} ");
        (code, log.lines().map(|l| l.strip_prefix(&head).unwrap_or_else(|| panic!("{l}")).to_string()).collect())
    }
}

/// One of the kernel's two lists of deploy/ as `nft list table` shows it once it is loaded: every rule with its count.
fn listed(file: &str) -> String {
    let text = super::deploy(file);
    let table = &text[text.rfind("table inet").unwrap()..];
    let rule = table.replace("@RELAY_PORT@", "7443").replace("@VM_NETWORK@", "ip6 saddr 2001:db8:0:1::/64").replace("@BASTION@", " elements = { 2001:db8:0:9::17 }");
    rule.replace(" counter ", " counter packets 0 bytes 0 ").replace("\"ai-env-relay\"", "991")
}

/// A line of `ss -H -t -n -p -6 state established`.
fn connection(from: &str, to: &str, program: &str) -> String {
    format!("0      0      {from}   {to}  users:((\"{program}\",pid=2201,fd=12))\n")
}

#[test]
fn the_proof_names_each_item_once_and_ends() {
    let s = Server::new();
    let mut want: Vec<String> = ITEMS.map(|i| format!("{i}=ok")).to_vec();
    want.push("end".to_string());
    assert_eq!(s.once(), (0, want.clone()));
    assert_eq!(s.calls("dnf -q --refresh check-update"), 1);
    assert_eq!(s.calls("getent ahostsv6 ssm.eu-central-1.api.aws"), 1, "the name that the reload asks");
    s.put("dnf.code", "0\n");
    assert_eq!(s.once(), (0, want), "no updates");
}

/// It asks for what is missing until it is there, and never again for what is.
#[test]
fn the_proof_waits_for_an_item_and_asks_for_no_good_one_again() {
    let s = Server::new();
    s.put("getent.fails", "2\n");
    let (code, lines) = s.proof(None);
    assert_eq!((code, lines), (0, ["lists=ok", "kernel=ok", "packages=ok", "ssm=ok", "resolvers=ok", "end"].map(String::from).to_vec()));
    assert_eq!((s.calls("getent"), s.calls("sleep 10"), s.calls("dnf")), (3, 2, 1));
}

/// What never comes good is asked for every 10 seconds, for 10 minutes, and then named. The clock is the server's own, which no one
/// sets: the date stands still here.
#[test]
fn the_proof_gives_up_after_ten_minutes() {
    let s = Server::new();
    s.put("dnf.code", "1\n");
    let (code, lines) = s.proof(None);
    assert_eq!((code, lines), (1, ["resolvers=ok", "lists=ok", "kernel=ok", "ssm=ok", "packages=FAILED dnf check-update ended with 1", "end"].map(String::from).to_vec()));
    assert_eq!((s.calls("sleep"), s.calls("sleep 10"), s.calls("dnf"), s.calls("getent")), (60, 60, 61, 1));
}

/// A server whose clock cannot be read is no reason to ask for ever: one round, and no good line for the reload.
#[test]
fn the_proof_without_a_clock_asks_once() {
    let s = Server::new();
    s.put("root/proc/uptime", "");
    let (code, lines) = s.proof(None);
    assert_eq!((code, lines.last().map(String::as_str), s.calls("sleep")), (1, Some("end"), 0), "{lines:?}");
    assert!(lines.contains(&"lists=FAILED the reload has not run since the start".to_string()), "{lines:?}");
}

/// Each fault on a server that has all the rest: one line `FAILED` with its reason, after the good ones and before `end`.
#[test]
fn the_proof_says_what_is_missing() {
    type Break = fn(&Server);
    let cases: [(&str, &str, Break); 24] = [
        ("resolvers", "resolv.conf names other servers", |s| s.put("root/etc/resolv.conf", "nameserver 127.0.0.53\n")),
        ("resolvers", "resolv.conf names other servers", |s| s.put("root/etc/resolv.conf", "nameserver 2001:db8:53::1\n")),
        ("resolvers", "ssm.eu-central-1.api.aws has no IPv6 address", |s| s.put("getent.fails", "1\n")),
        ("resolvers", "ssm.eu-central-1.api.aws has no IPv6 address", |s| s.put("getent.out", "::ffff:192.0.2.7 STREAM ssm.eu-central-1.api.aws\n")),
        ("lists", "the reload has written no line", |s| std::fs::remove_file(s.w().join("root/var/log/ai-env-relay/reload.log")).unwrap()),
        ("lists", "the reload's last line is not ok", |s| s.reload(&s.line().replace(": ok ", ": FAILED "))),
        ("lists", "the reload's last line is older than 2 minutes", |s| s.reload(&s.line().replace(&(NOW - 60).to_string(), &(NOW - 121).to_string()))),
        ("lists", "the reload's last line is older than 2 minutes", |s| s.reload(&s.line().replace(&(NOW - 60).to_string(), "none"))),
        ("lists", "the reload has not run since the start", |s| s.put("root/proc/uptime", "59.99 50.00\n")),
        ("lists", "the TLS pair is not there", |s| s.reload(&s.line().replace("tls=present", "tls=absent"))),
        ("lists", "the installed binary is not the one of the parameter", |s| s.current("fedcba9876543210")),
        ("lists", "the installed binary is not the one of the parameter", |s| s.reload(&s.line().replace(BINARY, "none"))),
        ("kernel", "guard.nft is not loaded", |s| std::fs::remove_file(s.w().join("nft.ai_env_relay_guard")).unwrap()),
        ("kernel", "peers.nft is not loaded", |s| std::fs::remove_file(s.w().join("nft.ai_env_relay_peers")).unwrap()),
        ("kernel", "peers.nft is not loaded", |s| s.put("nft.ai_env_relay_peers", "table inet ai_env_relay_peers {\n}\n")),
        // A table of that name that closes nothing: a port left out, a rule that lets in, a chain that no packet comes to.
        ("kernel", "peers.nft is not loaded", |s| s.nft("ai_env_relay_peers", "{ 443, 7443, 8443 }", "7443")),
        ("kernel", "peers.nft is not loaded", |s| s.nft("ai_env_relay_peers", "{ 443, 7443, 8443 }", "{ 443, 7443 }")),
        ("kernel", "peers.nft is not loaded", |s| s.nft("ai_env_relay_peers", "0 drop", "0 accept")),
        ("kernel", "peers.nft is not loaded", |s| s.nft("ai_env_relay_peers", "type filter hook input priority filter; policy accept;", "")),
        ("kernel", "guard.nft is not loaded", |s| s.nft("ai_env_relay_guard", "type filter hook output priority filter; policy accept;", "")),
        ("packages", "dnf check-update ended with 1", |s| s.put("dnf.code", "1\n")),
        ("ssm", "the SSM agent has no IPv6 connection", |s| s.put("ss.out", "")),
        ("ssm", "the SSM agent has no IPv6 connection", |s| s.put("ss.out", &connection("[2001:db8:0:2::20]:40112", "[2001:db8:aaaa::2]:443", "aws"))),
        ("ssm", "the SSM agent has no IPv6 connection", |s| s.put("ss.out", &connection("[::ffff:10.42.2.20]:40112", "[::ffff:192.0.2.7]:443", "ssm-agent-worke"))),
    ];
    std::thread::scope(|all| {
        for (item, reason, fault) in cases {
            all.spawn(move || {
                let s = Server::new();
                fault(&s);
                let mut want: Vec<String> = ITEMS.iter().filter(|i| **i != item).map(|i| format!("{i}=ok")).collect();
                want.extend([format!("{item}=FAILED {reason}"), "end".to_string()]);
                assert_eq!(s.once(), (1, want), "{item}: {reason}");
            });
        }
    });
}

/// Its programs have limits of their own, so that its unit's 900 s are enough for the last round, which may begin just before
/// 600: nothing is longer than these limits, and `end` is written.
#[test]
fn the_proof_ends_within_its_units_time() {
    let s = Server::new();
    s.once();
    let limits: Vec<u32> = std::fs::read_to_string(s.w().join("calls")).unwrap().lines().filter_map(|l| l.strip_prefix("timeout ")).map(|n| n.parse().unwrap()).collect();
    assert_eq!(limits.len(), 5, "getent, nft twice, dnf, ss: {limits:?}");
    // 5 for each: a program that does not end when it is asked to.
    let round: u32 = limits.iter().map(|l| l + 5).sum();
    assert!(600 + 10 + round < 900, "{round}");
}
