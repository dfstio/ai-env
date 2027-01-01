//! A stand-in for ssh, for the tests of the tunnel: a script that starts this test program again, whose one test
//! [`act`]s as the plan in the test's folder says. `tests/infra/way.rs` has it too.

#[cfg(test)]
pub(crate) mod ssh {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::PermissionsExt as _;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    /// One that does what its folder's `plan` says.
    pub(crate) struct FakeSsh(PathBuf);

    impl FakeSsh {
        /// In the folder `dir`, which it makes; `test` is the test of this program that calls [`act`].
        pub(crate) fn new(dir: &Path, test: &str) -> FakeSsh {
            std::fs::create_dir_all(dir).unwrap();
            let fake = FakeSsh(dir.to_path_buf());
            let me = std::env::current_exe().unwrap();
            std::fs::write(fake.program(), format!("#!/bin/sh\nFAKE_SSH='{}' FAKE_SSH_ARGS=\"$*\" exec '{}' --exact '{test}' --nocapture\n", dir.display(), me.display())).unwrap();
            std::fs::set_permissions(fake.program(), std::fs::Permissions::from_mode(0o755)).unwrap();
            fake
        }

        pub(crate) fn program(&self) -> PathBuf {
            self.0.join("ssh")
        }

        /// What each start does from now on, by the place that it is told, as `192.0.2.1:8022`; elsewhere nothing answers.
        ///
        /// - `open`: it makes its sockets; what comes there hears the port of the relay that the socket is for, then itself;
        /// - `no relay`: the same, but every connection ends without a word;
        /// - `refused`, `silent`: the bastion refuses the key, or does not answer;
        /// - `hang`: it neither ends nor comes up;
        /// - anything else is what it says before it ends.
        pub(crate) fn plan(&self, plan: &[(&str, &str)]) {
            let new = self.0.join("plan.new");
            std::fs::write(&new, plan.iter().map(|(at, what)| format!("{at} {what}\n")).collect::<String>()).unwrap();
            std::fs::rename(new, self.0.join("plan")).unwrap();
        }

        /// The one that stands now ends, as when the bastion goes.
        pub(crate) fn end(&self) {
            std::fs::write(self.0.join(format!("end.{}", self.starts().len())), "").unwrap();
        }

        /// Where it was started for, in order.
        pub(crate) fn starts(&self) -> Vec<String> {
            std::fs::read_to_string(self.0.join("starts")).unwrap_or_default().lines().map(str::to_string).collect()
        }
    }

    /// For the one test that is the stand-in: does nothing in a run of the tests, and as ssh it never comes back.
    pub(crate) fn act() {
        let Some(dir) = std::env::var_os("FAKE_SSH").map(PathBuf::from) else { return };
        let args = std::env::var("FAKE_SSH_ARGS").unwrap();
        let args: Vec<&str> = args.split(' ').collect();
        let after = |name: &str| args.windows(2).filter(|two| two[0] == name).map(|two| two[1].to_string()).collect::<Vec<_>>();
        let (host, port) = (*args.last().unwrap(), after("-p")[0].clone());
        let at = std::net::SocketAddr::new(host.parse().unwrap(), port.parse().unwrap()).to_string();
        std::fs::File::options().create(true).append(true).open(dir.join("starts")).unwrap().write_all(format!("{at}\n").as_bytes()).unwrap();
        let starts = std::fs::read_to_string(dir.join("starts")).unwrap().lines().count();
        let plan = std::fs::read_to_string(dir.join("plan")).unwrap_or_default();
        let what = plan.lines().find_map(|line| line.split_once(' ').filter(|(place, _)| *place == at)).map_or("silent", |(_, what)| what).to_string();
        match what.as_str() {
            "silent" => ended(&format!("ssh: connect to host {host} port {port}: Operation timed out")),
            "refused" => ended(&format!("jump-relay@{host}: Permission denied (publickey).")),
            "hang" => {}
            "open" | "no relay" => {
                for forward in after("-L") {
                    let (socket, there) = forward.split_once(':').unwrap();
                    let (port, listener) = (there.rsplit_once(':').unwrap().1.to_string(), UnixListener::bind(socket).unwrap());
                    let open = what == "open";
                    std::thread::spawn(move || {
                        for stream in listener.incoming().flatten() {
                            let port = port.clone();
                            std::thread::spawn(move || relay(stream, open.then_some(port)));
                        }
                    });
                }
            }
            says => ended(says),
        }
        // SAFETY: getppid(2) cannot fail and touches no memory.
        let parent = || unsafe { libc::getppid() };
        let (mine, began) = (parent(), Instant::now());
        while parent() == mine && began.elapsed() < Duration::from_secs(300) {
            if dir.join(format!("end.{starts}")).exists() {
                ended(&format!("Connection to {host} closed by remote host."));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        std::process::exit(1);
    }

    fn ended(said: &str) -> ! {
        let _ = writeln!(std::io::stderr(), "{said}");
        std::process::exit(255)
    }

    fn relay(mut stream: UnixStream, port: Option<String>) {
        let mut piece = [0u8; 4096];
        if let Some(port) = &port {
            let _ = stream.write_all(format!("relay {port}\n").as_bytes());
        }
        while let Ok(n @ 1..) = stream.read(&mut piece) {
            if port.is_none() || stream.write_all(&piece[..n]).is_err() {
                return;
            }
        }
    }
}
