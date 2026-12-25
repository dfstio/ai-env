# Worker secrets from AWS SSM: the server half

A worker's secrets (a token, a database URL) live in one SSM SecureString per worker, `/ai-env/workers/<worker-id>/env`,
which the Mac writes with `ai-env worker push` (ai-env's README, "Workers on your own servers"). No file on the server
holds them: at each start of the worker's unit, `fetch-worker-env` fetches the parameter and execs the worker with its
names in the environment.

- It is the unit's `ExecStart`: it runs as the worker's user inside the unit's sandbox, and the worker it execs is the
  unit's main process.
- Its AWS identity is the worker's relay client certificate and key (CN = the worker id, issued under the relay CA, which
  is the IAM Roles Anywhere trust anchor). `aws_signing_helper credential-process` turns them into 15-minute
  credentials, which come back on a pipe and stay in memory.
- It makes one SigV4 `GetParameter` call over verified TLS, checks the reply, prints one line and execs the worker. Only
  paths and ARNs go in an argv; it writes no file, and no line it prints holds a value, a credential or a token.

It needs python3 3.9 or later (its standard library alone), `aws_signing_helper` 1.8, and systemd.

## The files

| File | On the server |
|---|---|
| `fetch-worker-env` | `/usr/local/lib/ai-env/fetch-worker-env`, root 0755 |
| `worker-a.conf.example` | `/etc/ai-env/workers/<worker-id>.conf`, root 0644, one per worker |
| `worker-secrets.conf` | `/etc/systemd/system/<worker-unit>@.service.d/worker-secrets.conf`, root 0644 |
| `test_fetch_worker_env.py` | none: `make test-templates` runs it |

The drop-in is for a template unit `<worker-unit>@.service` whose instance is the worker id, with the worker's files in
`/opt/ai-env/<worker-id>/`. For this template's own `ai-env-worker.service`, write the worker id in place of `%i`, the
binary's path and arguments in place of `/opt/ai-env/%i/<worker-binary> run`, and the binary's file name in place of
`SyslogIdentifier=`'s `<worker-binary>`.

## Install it, once per server (as root)

1. **aws_signing_helper.** AWS's IAM Roles Anywhere User Guide, page "Get temporary security credentials from IAM Roles
   Anywhere", lists each release's download link and SHA-256 per platform. Take a 1.8.x release for the server's CPU and
   Linux, check it against the SHA-256 published there, and install it root 0755:

   ```sh
   curl --proto '=https' -fsSL -o aws_signing_helper '<the link>'
   printf '%s  aws_signing_helper\n' '<its SHA-256>' | sha256sum -c -
   install -o root -g root -m 0755 aws_signing_helper /usr/local/bin/aws_signing_helper
   /usr/local/bin/aws_signing_helper version
   ```

2. **The fetcher**, root 0755: `install -D -o root -g root -m 0755 fetch-worker-env /usr/local/lib/ai-env/fetch-worker-env`.
3. **The config**, root 0644, one per worker: `/etc/ai-env/workers/<worker-id>.conf`, as `worker-a.conf.example`
   shows. `ai-env worker server-config <worker-id>` on the Mac prints its REGION, TRUST_ANCHOR_ARN, PROFILE_ARN, ROLE_ARN
   and PARAMETER lines. The AI_ENV_RELAY and AI_ENV_RELAY_SERVER_NAME lines it prints as well are the worker's own,
   for the worker's config, not this one. The server adds CERT and KEY (the worker's relay client certificate and key),
   HELPER, HELPER_SHA256 (`sha256sum /usr/local/bin/aws_signing_helper`), ALLOW (the names the parameter may set) and
   REQUIRE (those it must). The fetcher refuses a config or a directory that root does not own or that its group or
   others may write, a key it does not know (an AI_ENV_RELAY line among them), and a malformed ARN.

   ```sh
   install -d -o root -g root -m 0755 /etc/ai-env/workers
   install -o root -g root -m 0644 worker-a.conf /etc/ai-env/workers/worker-a.conf
   ```

4. **The drop-in**, root 0644, with the worker's binary in place of `<worker-binary>` (twice), then
   `systemctl daemon-reload`. The unit's `ExecStart` becomes the fetcher wrapping the worker, and two more lines come
   with it: `SyslogIdentifier=` keeps the worker's name on its journal lines, now that python3 is the binary the unit
   starts, and `LimitCORE=0` keeps the fetched values, which live in the worker's memory, out of any core dump on
   disk. Nothing else in the unit changes.
5. **The self-test** below, before the unit's next restart.

## The self-test

Run the fetcher as the worker's user under the unit's sandbox, with each hardening line of the unit as one more `-p`.
`--whoami` prints the session's ARN, `arn:aws:sts::<account>:assumed-role/<role>/<serial>`, the session's name being
the certificate's serial in hex. `--check` prints the line the unit's journal will show. A system call that
`@system-service` lacks kills the run with SIGSYS instead: this is what proves the sandbox and the fetch compatible on
the server's own systemd.

```sh
for mode in --whoami --check; do
  systemd-run --wait --pipe --collect --quiet -p User=<worker-user> -p Group=<worker-user> \
    -p NoNewPrivileges=yes -p ProtectSystem=strict -p ProtectHome=yes -p PrivateTmp=yes -p PrivateDevices=yes \
    -p ProtectKernelTunables=yes -p ProtectKernelModules=yes -p ProtectControlGroups=yes -p RestrictNamespaces=yes \
    -p LockPersonality=yes -p MemoryDenyWriteExecute=yes -p SystemCallFilter=@system-service \
    -p 'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX' -p CapabilityBoundingSet= -p UMask=0077 \
    /usr/bin/python3 -I -B /usr/local/lib/ai-env/fetch-worker-env <worker-id> "$mode"
done
```

With two workers on one server, each identity must be denied the other's parameter: the same line with
`--deny-check /ai-env/workers/<other-worker-id>/env` prints `denied … (AccessDeniedException), as it must be`, and any
other answer exits 1.

The fetcher names a fixed reason for a failure of `aws_signing_helper`, never its message. To read the message, run the
helper by hand as the worker's user with the config's values, its credentials thrown away:
`runuser -u <worker-user> -- /usr/local/bin/aws_signing_helper credential-process --certificate … --private-key … --trust-anchor-arn … --profile-arn … --role-arn … --region … >/dev/null`.

## What the journal shows

`journalctl -u '<worker-unit>@<worker-id>'`:

- At each start, `fetch-worker-env: fetched /ai-env/workers/<worker-id>/env v<N> fp <16 hex> (<k> names)`, then the
  worker's own lines. `v<N>` is SSM's version, which each push raises. The fp is the first 16 hex of SHA-256 of the
  canonical text (each `NAME=value` line with its newline, in the stored order): the fp `ai-env worker push` printed.
- Within 30 days of the certificate's end, one more line: `fetch-worker-env: warning: CERT … ends in N day(s) …`.
- After a failed fetch, one line naming the reason and its fix (a variable's name and a rule, or an AWS error's code;
  never a value), then systemd's lines for the exit and the restart.

## Failures and retries

| Kind | Such as | Then |
|---|---|---|
| Transient | the network, 5xx, throttling, clock skew, AccessDenied while IAM settles after a deploy, an expired session | retried 1, 2, 4 … 16 s apart for at most 90 s in all, then exit 1 |
| Permanent | an expired or not yet valid certificate, ParameterNotFound, bad content, a type other than SecureString, a bad config, a helper whose SHA-256 differs | under `--exec`, exit 1 after a 300 s pause, so the restarts stay slow; the other modes exit at once |

The unit's `Restart=always` (`RestartSec=10`) then starts it again: a server's boot, an AWS outage and a deploy heal
with no one present, about once every 100 s while a fault is transient and once every 310 s while it is permanent. A
deploy's probe passes `--pause 0` (before `--exec`), so a red probe fails at once, even one whose command line is
refused. These times hold for a unit of `Type=simple`, as the template's is, or `Type=exec`. Under `Type=notify` the
fetch counts against `TimeoutStartSec=` (90 s by default), which would cut both short: give such a unit 150 s or more.

## Rotation, rollback and revocation

- **Rotation** is a push, then a restart: `ai-env worker push <worker-id>` on the Mac, then
  `systemctl restart '<worker-unit>@<worker-id>'`, which fetches again; the journal shows the new version and fp. A
  running worker keeps the environment it started with until that restart.
- **Rollback**: `ai-env worker push <worker-id> --prev` pushes the previous sealed config, then the same restart.
- **Revocation.** No CRL is imported, so Roles Anywhere accepts a certificate it trusts until the certificate ends. To
  cut a server off, change the worker role's trust or disable the profile (the deployer). The role reads its parameter
  only from the server's egress address. Deleting or overwriting the parameter stops the next fetch, but a running
  worker keeps its environment until it restarts: after a leak, rotate the secrets themselves at their source (a new
  token, a new password), then push.

## The modes

`python3 -I -B fetch-worker-env [--config PATH] <worker-id> MODE` reads `/etc/ai-env/workers/<worker-id>.conf`, or the
config `--config` names (the tests' way; no environment variable moves it).

| MODE | What it does |
|---|---|
| `--exec -- CMD [ARG...]` | Fetch, merge the names into the environment (a name the unit already sets is refused), print the line on stderr, exec CMD (an absolute path). `--pause SECONDS` before `--exec` sets the pause of a permanent failure or a refused command line (300 by default). |
| `--check` | Fetch and check, print the line on stdout, exec nothing. |
| `--whoami` | STS GetCallerIdentity with the session: its ARN on stdout. |
| `--deny-check PARAMETER` | GetParameter of another worker's parameter must answer AccessDenied: anything else exits 1. |
| `--leak-check SINCE --unit UNIT [--public NAME,...]` | As root: fetch, then read `journalctl -u UNIT --since SINCE -o cat` through a pipe and print two counts, the lines holding `eyJ` and the lines holding a fetched value of 8 characters or more, or the password of a URL among them, as written or percent-decoded (`--public` leaves out the names that hold no secret, URL and all). Exit 1 unless both are 0, and when the journal holds no line. |

Exit 0 is success, 1 a failure, 2 a usage error.

## Tests

`make test-templates`, also part of `make test`, runs `test_fetch_worker_env.py`:
`python3 -I -B -m unittest discover -s templates/worker/secrets -p 'test_*.py'`. The standard library alone, no network
and no AWS: the HTTPS tests serve on 127.0.0.1, under a throwaway CA that `openssl` makes when it is on the PATH (they
skip without it). Keep `-B`: a `__pycache__` beside the fetcher would make the template's own test refuse the
template.
