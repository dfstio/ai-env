# ai-env

**Encrypted `.env` files that stay `.env` — unlocked by Touch ID.**

AI coding agents read files. Ignore files don't stop them — Claude Code has been reported
ignoring both `.claudeignore` and `.gitignore`. An ignore file is a suggestion; encryption is a
boundary. `ai-env` encrypts your `.env` **in place**: the file keeps its name, stays a valid
dotenv file, and parses cleanly in every tool that loads it — but the secrets inside are
age-encrypted to a key in your Mac's **Secure Enclave**. Using them requires **Touch ID**.

```sh
brew install age age-plugin-se
cargo install --path crates/ai-env-cli --locked   # installs ai-env + ai-env-claude; no Xcode needed

ai-env keygen myproject                    # one-time: enclave key + recovery ceremony (needs macOS 26)
ai-env encrypt                             # .env becomes ciphertext, in place — no prompt
ai-env run -- npm run dev                  # Touch ID → runs with the real env
ai-env show                                # Touch ID → prints the plaintext
```

An agent (or anyone) reading the encrypted `.env` sees:

```
# ENCRYPTED .env — ai-env (https://github.com/dfstio/ai-env)
# This file is intentionally encrypted. The secrets are NOT here.
# ...
AI_ENV=1
AI_ENV_VERSION=1
AI_ENV_CIPHER=age-v1
AI_ENV_README="This .env is encrypted by ai-env; secrets require Touch ID. …"
AI_ENV_DATA=<base64 of the age file>
```

Tools that `source` it or load it via dotenv get only harmless `AI_ENV*` metadata — including
`AI_ENV_README`, so even a confused process carries the explanation in its own environment.

## How it works

- **Standard [age](https://age-encryption.org) encryption**, driven through the `age` binary
  (1.4.0 or newer). The payload is a whole-file age ciphertext (variable *names* leak nothing),
  base64 on a single unquoted line — validated against `source` (zsh/bash), python-dotenv, node
  dotenv, `node --env-file`, direnv, docker compose, and `docker run --env-file`.
- **The Secure Enclave key** comes from [`age-plugin-se`](https://github.com/remko/age-plugin-se)
  (0.3.0 or newer; CryptoKit; no entitlements, no Apple Developer account). The private key never
  leaves the enclave; what's on disk is a device-bound handle, useless on any other machine.
- **New keys are post-quantum.** Both halves of a key, the enclave key and the recovery identity,
  are hybrids: ML-KEM-768 together with an elliptic curve (P-256 in the enclave, X25519 in the
  recovery identity). Opening a file without the key takes breaking both, so a quantum computer
  that breaks the elliptic curve does not open a copy someone kept. A key made before ai-env had
  these is *classic*, the elliptic curve alone, and keeps working with age-plugin-se 0.3.0: its
  files open, are sealed again and are restored as before, and a command that seals with it warns
  once that a future quantum computer could open them. `ai-env keys rotate` replaces it by a
  post-quantum pair ([below](#replacing-a-classic-key-keys-rotate)). `ai-env keys list` shows each
  key's kind, and `ai-env doctor` names an age, an age-plugin-se or a macOS too old for new keys.
- **Named keys per project/network** (`myapp-mainnet`, `myapp-devnet`, …). Files carry a
  cryptographic *tag* (in the stanza age writes for the enclave key), so `ai-env` knows which
  key opens which file — automatically, offline, with **zero** wrong-key Touch ID prompts.
  `ai-env which .env` tells you without decrypting anything.
- **Encryption never prompts** (public-key only; works over SSH, in CI, anywhere). Decryption
  is exactly **one** Touch ID prompt.

## Recovery — read this before you need it

The enclave key dies with the Mac (theft, logic-board repair, erase-and-install). That is why
`ai-env keygen` runs a **recovery ceremony**: it generates a second, software recovery identity,
shows it **once**, and makes you paste it back (proving you saved it — e.g. into Strongbox or
any password manager that syncs off this machine) before the key is committed. Every encrypted
file is addressed to both the enclave key *and* the recovery identity. The recovery secret is
**never written to disk** by ai-env. It is one line of 77 characters, `AGE-SECRET-KEY-PQ-1…`
(a classic key's has 74, `AGE-SECRET-KEY-1…`).

**On a brand-new Mac** — no ai-env, no plugin, no Xcode, no keystore, no backup of this machine:

```sh
brew install age
umask 077 && pbpaste > /tmp/recovery.txt      # paste the identity from your vault
grep -m1 '^AI_ENV_DATA=' .env | cut -d= -f2- | base64 -d | age -d -i /tmp/recovery.txt
rm /tmp/recovery.txt
```

That one-liner is also printed in every encrypted file's header. It needs nothing but `age`:
1.3.0 or newer for a post-quantum identity, which older releases do not know. Drill it quarterly:

```sh
ai-env verify-recovery myproject     # paste from the vault; proves it still decrypts
```

`ai-env keys list` shows when each key's recovery was last verified and flags anything >90 days.

**Forgot a key (`keys forget`), migrated Macs, or lost the keystore?** The enclave key is gone
for good — but the recovery identity brings the *workflow* back:

```sh
ai-env keys restore mykey --rekey .
```

If the keystore came along to the new Mac, its keys are listed there and open nothing: run `ai-env
keys forget mykey --yes` first, with the recovery identity at hand. Otherwise the command finds the
key, makes no new one, and the files are sealed to the dead one again.

One paste from your vault → a **new** Secure Enclave key → every file under `.` that the
recovery identity opens is re-encrypted to it (software-only — zero Touch ID prompts; files
belonging to other keys are skipped untouched). The Strongbox entry stays valid: the pasted
identity remains the key's recovery recipient. The new enclave key is of that identity's kind,
since age seals no file to a post-quantum and a classic recipient together: a classic identity
brings a classic key back. If another key here has that recovery identity too, or had it before a
rotation or a `--new-recovery`, you are asked first: two keys can share one, but it may be the wrong
entry. A key made with `--no-recovery` has nothing to come back from: `keys forget` says so, and
nothing opens its files afterwards.

`--new-recovery` runs a fresh ceremony instead, for suspected-compromise restores: both halves
are new, and post-quantum whatever the old key was. With `--rekey` it first asks for the OLD
identity, used only to re-encrypt the existing files, and names the files that one opens: nothing is
made before you have typed `yes`, as afterwards they no longer open with it. (After a rotation ai-env
knows the OLD identity, and does not ask.) Keep the old Strongbox entry as long as anything is sealed
to it alone (a file that was skipped, a backup, git history): the new identity does not open that.
Such a file moves to the new pair at any time later, with `ai-env keys restore mykey --rekey DIR` and
the OLD identity pasted. The entry name that ai-env
suggests for a post-quantum identity ends in the last characters of its recipient, so that saving
a new identity does not replace an older one.

If the key **already exists**, the same command runs in **sweep-only mode**: no key is made and
only the re-encryption sweep runs — the working remedy when old files still exit 4 after a restore
without `--rekey`. The key's own recovery identity counts as verified, as in the drill. An older
one, from before a `--new-recovery` or a `keys rotate`, is taken too and re-encrypts what it opens.
An identity that ai-env does not know as this key's (an older one from before a restore without
`--rekey`, or that of a key which is not on this Mac), or that another key here has too, moves
nothing before you have seen the files it opens and typed `yes`: afterwards they open with this key,
and no longer with that identity.

A sweep takes no file that another key here opens (but for `mykey-classic`, the key that a rotation
of `mykey` replaced: its files are `mykey`'s), writes a file only if nobody saved it meanwhile
(such a file is named, and the command ends with exit 1), and leaves its comments, notes and
permissions as they are; so does `ai-env rekey`.

Each key's `recipients.txt` lists the key's own two recipients, the enclave key's and the recovery
identity's, before any you add. ai-env seals nothing with a key that has lost one of them, since
the file would lose that way in: the message says which line to put back, and where it is recorded.
A `keygen` that was interrupted leaves a key without that file: `ai-env doctor` names it with the
command that removes it, and the other keys' files open as before.

### Replacing a classic key (`keys rotate`)

`ai-env doctor` names each classic key. This replaces one by a post-quantum pair of the same name,
so that what names the key (`.ai-env.toml`, the bridge's `[creds].key`, the default key) stays as it
is, and re-encrypts its files under the folders given (`--rekey`, once for each folder):

```sh
ai-env keys rotate myproject --rekey ~/code/myproject
```

Have the key's recovery identity at hand. The command goes through these steps:

1. **Nothing is asked for yet.** It lists every encrypted file under the folders with its key (like
   `rekey` it does not look into folders named `.git`, `target`, `node_modules` or `.svelte-kit`), and
   names the files too large for a post-quantum key (they are skipped), the files of this key it
   knows of outside the folders, and the recipients the new key cannot have (classic ones, added with
   `keys add-recipient`). It makes a throwaway key, seals to it and opens the result, so a Mac that
   cannot do this (it needs macOS 26, as `keygen` does) stops here.
2. **The recovery identity the key has now**, pasted. It opens the files, so there is no Touch ID for
   each.
3. **The new pair**, with the ceremony of `keygen`: the new recovery identity is shown once, gets a
   Strongbox entry of its own (`ai-env: myproject recovery (…XXXXXXXX)`, with the last 8 characters
   of its recipient) and is pasted back. It is a second entry: the old one stays.
4. **The files.** Each is replaced only after the new recovery identity has opened its successor to
   the same bytes; its permissions, comments and notes stay. A file that fails stays as it was and is
   named at the end (exit 1), and the others go on.
5. **One Touch ID.** The old key is now `myproject-classic`, the new pair has the name, and its
   enclave key opens a file to prove itself.

`--recipient-file PATH` puts more recipients on the new key: a file of `age1pq1…` or `age1tagpq1…`
lines (a server's, a teammate's), with `--label TEXT` as their note.

**Keep the old recovery identity.** The new one does not open a file that was not re-encrypted, only
the old one does: a file that was skipped or failed, one in a folder the command was not given, a
copy in git history or in a backup. So keep the old Strongbox entry as long as one of them matters.
`keys rotate` says so, with the name of the entry, before it shows the new identity, when it ends
with an error, and in its report. `ai-env keys restore myproject --rekey DIR` takes such files over
with the old identity, also when `myproject-classic` is gone or was never on this Mac, and also a
file sealed to an enclave key that `myproject` had even before (the report counts the files that no
key of this Mac opens).

**When it stops** (Ctrl-C, a closed terminal, a full disk, no power), every file still opens, with the
old key or with the new one, and the same command goes on from there; `ai-env doctor` prints it. While
files are left it asks for both recovery identities. If the new one is lost before the old key was
renamed, `ai-env rekey DIR --to myproject` seals the files to the old key again (a Touch ID for
each), and `ai-env keys forget myproject-next --yes` drops the new pair.

**When the new pair does not work.** If its enclave key never opens a file, the message has the two
commands that make another enclave key for the new recovery identity. If you lose the new identity
after the rotation, the enclave key still opens everything: never `keys forget` the key then, but
decrypt its files (`ai-env decrypt --force`) and encrypt them with a new key.

**What it leaves.** `myproject-classic` opens every file that was not re-encrypted. The report at the
end lists those under the folders given, under the folder of the `.ai-env.toml` that applies (unless
that is your home folder) and among the bridge's credentials. The same command shows the list again
and takes over what it can; `ai-env rekey DIR --to myproject` takes files over with a Touch ID for
each instead of the recovery identities. `ai-env keys forget myproject-classic` refuses while a file
on that list needs the key, and while a folder the rotation was given cannot be looked at (an
ejected disk): connect it, or take it out of the record the message names. For `myproject-next`, the
new pair before the names change, one place anywhere below those folders that cannot be read is
enough, a damaged encrypted file too. A record that after such an edit does not parse, or names
another key, stops these commands until it is mended. A folder ai-env was never given is not on the
list. Copies in git history and in backups keep the old ciphertext, which a future quantum computer
could open: replace a secret that must stay secret beyond that at its source.

The bridge opens its credentials with the key its config names, so a rotation of that key is refused
until `--rekey` names their folder too (the message has the whole command). They go over last, and
all of them or none: if one fails, the old key keeps its name, the bridge works on with it, and the
same command goes on once the cause is gone. To the bridge they are newly sealed files then: `ai-env
creds status` calls `combined.env` out of date, which means two Touch IDs until `ai-env creds
setup-token` rebuilds it.

### Sharing with a server or teammate (`keys add-recipient`)

To let another party decrypt — a deploy target's age key (e.g. the per-stack server identity
in AWS SSM), or a colleague — add their **public** recipient to your key:

```sh
ai-env keys add-recipient example-mainnet age1pq1… --label "server-mainnet (SSM)" --rekey .
```

The recipient must be the public `age1…` half (from `age-keygen -y`) and of the key's own kind:
`age1pq1…` or `age1tagpq1…` for a post-quantum key, `age1…`, `age1tag1…` or `age1se1…` for a
classic one. age seals no file to both kinds, as breaking the classic recipient would open it, so
ai-env refuses the other kind and says what to ask the other party for (`age-keygen` of age 1.4.0
makes a post-quantum identity). Pasting an `AGE-SECRET-KEY` private identity is refused before
anything is written, input is normalized to lowercase (bech32 is single-case; age rejects
uppercase lines), the label must be a single line, and after every append ai-env probe-encrypts
against the updated file and **rolls back** if age rejects it — recipients.txt can never be left
in a state that breaks encryption.
Adding is idempotent and only affects **new** encryptions — pass `--rekey DIR` to re-encrypt
the key's existing containers too (one Touch ID prompt per file; the count, listing, and >10
confirmation cover only this key's files, and re-running with `--rekey` still sweeps even when
the recipient is already present).

## Commands

```
ai-env keygen NAME [--access-control POLICY] [--strongbox-entry TEXT] [--no-recovery]
                                                          # a post-quantum key; needs macOS 26
ai-env encrypt [FILE] [-k NAME] [--stdout] [--force]      # in place; no prompt
ai-env show    [FILE] [-k NAME] [-i IDENTITY]             # print plaintext (Touch ID)
ai-env decrypt [FILE] [-o OUT | --force]                  # restore plaintext (Touch ID)
ai-env run     [-f FILE] [-k NAME] -- CMD ARGS...         # exec with decrypted env (Touch ID)
ai-env edit    [FILE] [-k NAME] [-i IDENTITY]             # secure in-terminal editor (Touch ID)
ai-env which   [FILE]                                     # which key opens this? no prompt
ai-env info    [FILE] [--json]                            # header details, no prompt
ai-env keys    list | show NAME | default NAME | forget NAME [--yes]
ai-env keys    add-recipient NAME RECIPIENT [--label TEXT] [--rekey DIR] [--yes]
ai-env keys    restore NAME [--rekey DIR] [--new-recovery]   # recreate from Strongbox identity
ai-env keys    rotate NAME --rekey DIR… [--recipient-file PATH]… [--label TEXT]   # a post-quantum pair for a classic key,
                                                          #   its files re-encrypted; run again it goes on where it stopped
ai-env rekey   [DIR] [--to NAME] [--dry-run] [--yes]      # re-encrypt containers under DIR (--to: only those of the key
                                                          #   that `keys rotate NAME` replaced, to NAME)
ai-env verify-recovery NAME                               # the quarterly drill
ai-env doctor [--json] [--tls]                            # environment + repo health check (exit 1 on any [NO ] row);
                                                          #   its AWS rows only under ai-env as: ai-env as ops -- ai-env doctor;
                                                          #   --tls: only the key exchange each AWS endpoint agrees to
ai-env gates  [--json] [--only G1,G3] [--out FILE]        # MicroVM bridge pre-code gates → plans/gates.md (bridge feature);
                                                          #   --only re-measures a subset: nothing is written, go/no-go is not evaluated;
                                                          #   G2 and G7 run as the operator, G7 simulating ai-env-deployer and ai-env-ops
ai-env wrapper install [--write] [--permission-mode M] [--mode passthrough|remote]   # point Cursor's claudeProcessWrapper at the sibling
                                                          #   ai-env-claude; --mode also sets [wrapper].mode in bridge.toml (S8)
                                                          #   (dry run unless --write; backs up settings.json, and bridge.toml with --mode; bridge feature)
ai-env wrapper status [--json]                            # is Cursor's wrapper set, which ai-env-claude, the effective mode and
                                                          #   roots, a remote session's start checks, the extension Cursor last ran and
                                                          #   each open window's (read-only: no AWS, no Touch ID; exit 1 on a [NO ] row)
ai-env wrapper uninstall [--write]                        # take claudeProcessWrapper out of Cursor's settings (dry run unless
                                                          #   --write; backs up settings.json; initialPermissionMode and bridge.toml stay;
                                                          #   it warns first while remote chats keep only their view here, S9)
ai-env wrapper census [--last N] [--json] [--record-probes]  # invocation shapes the wrapper recorded (bridge feature)
ai-env wrapper settings-sync UUID [--rule R]… [--all-safe] [--write] [--image-dir DIR]   # a remote chat's approved rules → the image (S8)
ai-env session list [--json] [--title TEXT] | show UUID [--json] [--settings-diff] | forget UUID... [--purge] | drop-transport UUID   # sessions the wrapper registered (bridge feature); drop-transport: the reattach check (S8);
                                                          #   forget: several ids, every one checked first (a chat approved a restricted
                                                          #   grant only with --purge, S13), one Touch ID for --purge (S10);
                                                          #   list: each chat's name last, --title only the chats whose name holds TEXT (S12)
ai-env session migrate UUID [--json]                      # a remote chat to a new VM now: its running wrapper moves it between turns,
                                                          #   else this command does (S10; one Touch ID either way)
ai-env session env UUID                                   # credentials for Docker work into the .env of a remote chat's project in its
                                                          #   VM: their lines on stdin (pbpaste | …); one Touch ID; prints their names
ai-env session stage UUID [--warm] [--json] | sync UUID [--json]   # a chat begun on this Mac into S3, its view left / a remote chat's
                                                          #   transcript from its VM to S3 now (S9; one Touch ID each; --warm adds vm warm's and restores the chat into its VM)
ai-env session gc --remote [--older-than DAYS] [--yes] [--json] | migrate-s9 [--yes] [--json]   # the S3 transcripts of chats closed over
                                                          #   DAYS (90) ago / S8's mirrors into S3 (S9; without --yes: the list only)
ai-env infra  scan DIR [--profile image|repo] [--json]    # secrets + unsafe-settings scan of an image tree; exit 9 on a finding
ai-env infra  pin [--manifest FILE | --check-bundle | --bundle-version] [--lock FILE]  # image/claude.lock from a release manifest; lock vs Cursor bundle; the bundle's version
ai-env infra  status [--write] [--stack dev] [--cwd infra]          # Pulumi outputs + a live image read → bridge.toml [aws] + state/infra.toml
ai-env infra  base-image [--name al2023-1] [--version 1]  # the pinned managed base image is AVAILABLE
ai-env infra  versions-diff --before F --after F [--record-probe]   # image versions around a deploy (bridge feature)
ai-env claude status [--json] | admit [VERSION] [--redo] [--json] | stage [VERSION] [--force] [--json] | update [VERSION] [--json]   # the Claude Code
                                                          #   versions VMs follow (S11): phases, no Touch ID / admit: signature, binary, markers,
                                                          #   Docker tests, no Touch ID / stage in S3 through a credential-less VM, one Touch ID / both
ai-env claude forget VERSION [--local] [--force] | gc [--yes] [--json]   # one version's S3 object (one Touch ID), binary and record /
                                                          #   keep the 3 newest staged, the bundle's and the live windows' (--yes: one Touch ID)
ai-env audit  tail [-n N] [-f] [--session UUID] [--vm ID] [--event E,…] [--actor cli|wrapper|panel] [--since WHEN] [--where K=V]… [--json] | grep PATTERN [-i] [the same filters] [--json]
                                                          #   audit.jsonl's rows, followed with -f / holding a fixed string, exit 1 when none (S11; no AWS, no Touch ID)
ai-env cost   [--since WHEN] [--until WHEN] [--by day] [--json] [--compare FILE] [--no-tests]   # the MicroVMs' and the proxy's cost rebuilt from the audit,
                                                          #   a range; --compare judges it against Cost Explorer's (S11; no AWS, no Touch ID); the live
                                                          #   tests' VMs counted, labelled, unless --no-tests (S12)
ai-env panel  serve [--port N] [--bind 127.0.0.1]        # the local control panel on 127.0.0.1, its URL holding this run's bearer; one Touch ID
                                                          #   per action ([panel] enabled = true in bridge.toml; S11)
ai-env creds  aws-set [--user ai-env-runtime|ai-env-ops] [--check] [--force]   # seal `aws iam create-access-key` JSON from stdin:
                                                          #   ai-env-runtime's into credentials/aws.env, ai-env-ops' into credentials/ops.env
ai-env creds  aws-verify [--user ai-env-runtime|ai-env-ops]   # one Touch ID: the sealed key alone must answer as its user (retried while IAM propagates)
ai-env creds  deployer-key [--account ACCOUNT] | deployer-key --clipboard-check   # create-access-key's JSON on stdin → the deployer's
                                                          #   Strongbox entry through this Mac's concealed clipboard, pasted back, checked;
                                                          #   never stored here / only a marker, which must not paste on another Apple device
ai-env creds  setup-token [--stdin|--from-env] [--no-combined] [--force]   # seal the active Claude account's setup-token anew (asked for hidden) (S7)
ai-env creds  account add NAME [--stdin|--from-env] [--use] [--force] [--note TEXT]; rename OLD NEW; note NAME [TEXT]; use NAME; list [--json]; forget NAME [--yes]; check [NAME…] [--json] [--model M]   # Claude
                                                          #   accounts (A1): seal one (one Touch ID) / make it the active one (no Touch ID) / list them /
                                                          #   delete one / one turn each on this Mac's claude: 5-hour and weekly usage (a Touch ID each)
ai-env creds  status [--json] [--unseal] | forget [--yes] [--ops]  # what is sealed, without Touch ID / delete the token, its copies and every account
                                                          #   (--ops: only credentials/ops.env and its backups; the IAM commands are printed)
ai-env vm     images [--managed] | list [--all] | status ID | health ID   # MicroVMs of the ai-env image (bridge feature);
                                                          #   list (without --json) then reconciles the registry locally, as run and smoke do (S10)
ai-env vm     run [--workspace PATH] [--max-duration S] [--egress internet|vpc] [--shell] [--json] …
ai-env vm     token ID [--port 8080|8082|9418] [--minutes M] [--reveal]   # the value only with --reveal
ai-env vm     suspend ID | resume ID | terminate ID|--all [--yes] | gc [--yes] [--include-orphans AGE]
ai-env vm     shell ID [--auth header|subprotocol]         # experimental: the platform shell (VM started with --shell)
ai-env vm     smoke [--max-duration 900] [--keep] [--exec [--with-credential]] [--json]   # run → RUNNING → /health (→ exec checks → a credentialed claude -p) → terminate, with timings
ai-env vm     exec ID [--cwd P] [--env K=V]… [--detach-grace S] [--with-credential | --credential-file P] [--deliver fd|env] -- CMD ARGS…   # run as the agent over /agent; stdio byte-exact, the command's exit status (S6; the credential S7)
ai-env vm     warm WORKSPACE [--json] [--dry-run]          # start the workspace's VM, seed it (S8) and deliver the sealed setup-token, ahead of time (S7);
                                                          #   S11: also stages the bundle's admitted Claude Code and fetches it into the VM
ai-env vm     attach ID --spawn UUID [--from-seq N]       # reattach to a running command (the newest client wins)
ai-env vm     health ID --detail [--json]                  # /health/detail with the session bearer: guard, sockets, spawns, listeners
ai-env box    seed [WORKSPACE] [--branch B] [--no-wip] [--replace] [--dry-run] [--max-mib N] [--json]   # the checkout into its VM at the same path (S8)
ai-env box    fetch [UUID|WORKSPACE] [--wip|--smart-http] [--dry-run] [--max-mib N] [--json]   # the VM's commits and snapshots → refs/remotes/box/* (S8;
                                                          #   --smart-http: git smart-HTTP v2 through the endpoint, S9)
ai-env box    review REV [--base REV]… [--repo DIR] [--json]   # what a push of REV would carry, reviewed; exit 9 on a finding (S9; no AWS, no Touch ID)
ai-env box    hook-install [REPO] [--dry-run] [--json]    # the pre-push hook that reviews every push (S9; never over another hook)
ai-env lab    list | show PROBE | run PROBE [ID] [--log FILE] [--manual VERDICT]   # probes → lab/probes.jsonl
ai-env egress status [--json] | env [--shell] | reload [--if-changed]   # S5 operator commands, as ai-env-ops (see Identities; bridge feature)
ai-env egress allow SLUG HOST [--remove] | suspend HOST [--restore]    # per-workspace extras (global on the proxy; allow: the deployer only) / the kill switch
ai-env egress check [--vm ID] [--keep] [--json] [--if-needed | --if-due HOURS]   # from a vpc VM: direct egress and DNS closed, the allowlist working,
                                                          #   S3 for the transcripts bucket alone (S9), the relay's internet face closed (S13)
                                                          #   → state/egress-verified.toml; --if-due: nothing while the record has more than
                                                          #   HOURS left, decided from this Mac's files before any Touch ID (make start)
ai-env proxy  stop [--yes] | start | patch                             # the squid instance (stopped: no vpc VM has egress), as ai-env-ops
ai-env relay  keygen [--force] [--sole] | pubkey [--worker|--session|--sole] [--verify] | ca [--der]   # this Mac's relay keys, sealed with
                                                          #   no Touch ID (--sole adds the sole key: one Touch ID) / printed (--verify: one Touch ID)
                                                          #   / the relay CA's certificate, for a worker (S13; no AWS)
ai-env relay  allow ID --key KEY --sources GLOBS [--tls-key P256]|--token-signer [--grants GLOBS] [--not-after YYYY-MM-DD] | revoke ID [--token-signer]   # the relay's
                                                          #   whitelist and token signers, as ai-env-deployer only (S13); --tls-key also issues
                                                          #   the worker's client certificate, printed on stdout (one Touch ID); --grants binds a
                                                          #   token signer to the grants it may mint tokens for
ai-env relay  allow-ip CIDR --label ID [--not-after YYYY-MM-DD] [--wide] | allow-ip --mine [--hours N] | revoke-ip CIDR|--label ID   # the IPv4 networks
                                                          #   that a relay with a public address admits, as ai-env-deployer only; retired (exit 2) with that relay
ai-env relay  grant GRANT RULE… | grant GRANT --remove | tls init [--force] | tls rotate   # the grants' rules (which open nothing by themselves), the relay CA and
                                                          #   its certificate, as ai-env-deployer only (tls rotate: one Touch ID; S13)
ai-env relay  status [--json] [--local] | start | stop    # the relay instance, as ai-env-ops (--local: this Mac's keys and agent only,
                                                          #   no AWS, no Touch ID; S13)
ai-env relay  way key | start | stop | status             # this Mac's tunnel to the relay: its key for the bastion, made once, and its program, which
                                                          #   the messenger starts by itself (a worker on this Mac: `start` once); no AWS, no Touch ID
ai-env relay  access SESSION --allow G [--days N] | access SESSION --remove G | access --list [--json]   # a chat's approvals in the relay, which a
                                                          #   [relay].restricted source needs beside an agent token, as ai-env-ops: applied within
                                                          #   about 70 s, with no restart (S13); such a grant only to a chat of a sole_vm workspace,
                                                          #   for 7 days (at most 30)
ai-env relay  token mint SCOPE… --agent LABEL… --ttl 1h|8h|24h|7d [--chat UUID | --out-dir DIR] | token list [--json] | token revoke JTI…|--agent LABEL|--kid KID
                                                          #   agent tokens, which alone open a source: one per [agent_scope] table named, one Touch
                                                          #   ID for all, printed as .env lines on stdout / what this Mac minted, no token text (no
                                                          #   AWS, no Touch ID) / refused by the relay before their end, as ai-env-ops
ai-env relay  token-key init | token-key publish [--not-after YYYY-MM-DD] [--unrestrict] | token-key promote [--unrestrict] | token-key show [--ring|--json]
                                                          #   the keys that sign them, in this Mac's Secure Enclave: an active and a standby one made
                                                          #   (no Touch ID) / the active one's public half and its rules to the relay, as
                                                          #   ai-env-deployer only / the standby made active, the same / shown (--ring: the file
                                                          #   every worker's host needs)
ai-env relay  agent [--hours N] [--detach] | agent --stop   # one Touch ID, then it signs worker handshakes and mints VM session tokens
                                                          #   until Ctrl-C or N hours (default 12, at most 24; S13); --detach: in a session of
                                                          #   its own, its lines in logs/relay-agent.log; --stop stops it (make start, make stop)
ai-env messenger tokens [--only NAME…] [--yes]            # a 7-day token for each agent of agents.toml, after showing what changes: one Touch
                                                          #   ID for all; shown to the relay, which ends the older ones; run again it goes on
                                                          #   where it stopped (The messenger: who may write to whom)
ai-env messenger on | off | revoke NAME | release NAME | unpause FROM TO   # its switch for all agents, one agent blocked and let in again, a
                                                          #   pause lifted, as ai-env-ops: each within about 15 seconds
ai-env messenger status [--json]                          # the agents' tokens on this Mac, then (one Touch ID, as ai-env-ops) the switch, the
                                                          #   blocks, the relay's side, what waits for each agent and the pauses
ai-env messenger log [--name NAME]… [--since 1h] [--follow] [--json]   # every message, step and change, the oldest first (as ai-env-ops)
ai-env messenger compare [--since 24h] [--files]          # whether the record in S3, the table and the log agree: under ai-env as deployer, no Touch ID
ai-env msg --as NAME send --to A [--to B] [--kind K] [--file PATH]… [--reply-to N] TEXT | -   # an agent on this computer writes to another
                                                          #   one, and with the next lines reads, saves files and waits: JSON on
                                                          #   stdout, no Touch ID (ai-env msg: an agent on this computer)
ai-env msg --as NAME read [N] | get N [K] | status [N] | wait [--done N]… [--failed N]… [--timeout S] | mcp
ai-env worker import ID --map FILE [--only NAMES --update] [--push] | edit ID   # a worker's config sealed into credentials/workers/ID.env
                                                          #   from the files a map names (a Touch ID per sealed source, one more with --update) /
                                                          #   edited in the form (one Touch ID; Workers on your own servers)
ai-env worker push ID [--check] [--if-changed] [--prev] | status [ID] | server-config ID   # it pushed to /ai-env/workers/ID/env as
                                                          #   ai-env-ops (one Touch ID, and ops' own without ai-env as; --check: no AWS) /
                                                          #   the last pushes and token expiries / the server's settings (no AWS, no Touch ID)
ai-env as     deployer|ops|root|ambient [--account ACCOUNT] -- CMD ARGS...   # run CMD as one AWS identity, the marker AI_ENV_BRIDGE_AS set (Identities)
ai-env as     --check deployer|ops|root|ambient                # make's guard: exit 0 when this process already runs as it, else 9
ai-env shim   --claude PATH [--app-port 8080] …           # VM mode: MicroVM image entrypoint (shim feature)
ai-env-claude <realBinary> <claude args…>                 # Cursor's claudeProcessWrapper target (bridge feature); a first argument
                                                          #   that is empty, starts with - (but --version, -V, --help or -h alone: exit 0)
                                                          #   or is a bare name but claude: its usage, exit 2 (S9)
```

Exit codes: `0` ok (broken pipes too) · `1` error · `2` usage · `3` cancelled at the prompt (or a
Ctrl-C during `lab run`, once the probe's VMs are ended) · `4` no key opens this file · `5` auth
unavailable (plugin missing, no GUI session, AWS credentials unavailable) · `6` corrupt or plaintext
file where a container was expected · `7` AWS/infra API failure · `8` MicroVM terminal or transport
lost · `9` policy refusal (tripwire, egress gate, workspace outside the approved roots, a review
finding or a refused push, a local resume of a remote chat's view). `vm exec`
exits with the remote command's own status (128 + N when a signal killed it; 127 when the VM has no
such program, 126 when it cannot run it and 1 when the working directory cannot be made, each with an
`ai-env: vm exec:` line); its own failures keep 7/8/9 (with a credential also 3, 4 and 5: see
Credentials) and print an `ai-env:` line (9 also when the VM already runs 8 commands), and a
credentialed `claude` whose delivered token Anthropic refuses ends with 5 and such a line instead of
its own status. No stop signal after the refusal changes that 5. The line is the last write to
stderr: a signal that cuts the last output short leaves it a second more, and a stderr nobody reads
gets none. After SIGTERM or SIGHUP it exits 143, after a Ctrl-C before the command started (or a
second one while the connection is down) 130, and after a closed stdout 0, whatever the command did.

`ai-env doctor` exits `1` when any row is `[NO ]` and `5` when AWS refuses the key of the identity it
runs under; every row is printed first. Rows marked `[-  ]` (not configured yet) and `[!! ]` (warnings)
never change the exit code. Doctor never unseals a key: its AWS rows run only under an identity
`ai-env as` declared, so `ai-env as ops -- ai-env doctor` (one Touch ID) is the full check (see
Identities).

`ai-env doctor --tls` prints other rows alone: which key exchange SSM, STS, Lambda, CloudWatch Logs, S3 and the
endpoint of this Mac's newest MicroVM agree to with ai-env's own TLS client. `[ok ]` is a post-quantum hybrid; `[!! ]` a
classical one, whose recorded traffic a quantum computer could open one day, or no handshake. It makes a TLS handshake
with each and sends no request, so it needs no credential and no Touch ID. The aws CLI, which writes the relay's
parameters, has a TLS of its own that this does not measure.

### The Cursor wrapper (stages S1–S2)

`ai-env wrapper install --write` writes two user settings, `claudeCode.claudeProcessWrapper`
(the absolute path of the `ai-env-claude` next to `ai-env`) and `claudeCode.initialPermissionMode`
(default `default`, i.e. the mode Cursor labels Manual; with a wrapper configured the extension
always passes `--permission-mode` explicitly). It backs up `settings.json` first, keeps comments
and key order, prints the exact snippet when it cannot write, and writes nothing when both keys
already hold their values (`settings: nothing to write`). Cursor reads the setting each time
it starts a process: the chats it starts afterwards use the wrapper, and a chat already open keeps
its process until that ends (a window reload restarts the open chats through the wrapper).
`ai-env wrapper status` shows whether the setting is there, which `ai-env-claude` it names, the
effective mode and the extension version Cursor last ran, without AWS or Touch ID;
`ai-env wrapper uninstall --write` takes the setting out again (backup first;
`initialPermissionMode` and bridge.toml stay), and the `undo:` line it prints puts it back
(`ai-env wrapper install --write`, plus `--permission-mode` when install would otherwise change
`initialPermissionMode`).
Every invocation the wrapper handles — chat sessions, config probes, `auth status --json`,
`plugin list --json`, `mcp add` … — execs the bundled binary locally and appends one redacted
JSON line to `~/.config/ai-env/bridge/logs/census.jsonl` (environment variable NAMES, a short
allowlist of non-secret values, argv with MCP credentials and the positional tail after `--`
masked). `ai-env wrapper census` prints it; `--record-probes` writes the `entrypoint` and
`stock-ext-oauth` verdicts (from the newest session row) and, once the census holds remote end rows
(S8), `init-wrapper` (the newest cold and warm ones: on a VM started for the session, against 30 s;
on one reused, against 5 s; on one resumed, against 8 s (since S10); a session that moved the chat, a
reopen's carry included, is judged only past 30 s, as the cold row, and never a pinned chat's) to
`lab/probes.jsonl`. It exits 1 after writing when a verdict misses its expectation, a `gap:cold` or
`gap:warm` included: after the first cold chat alone it reads `gap:warm` (or `over:cold`).
`AI_ENV_BRIDGE_LOCAL=1` in the extension's environment is the kill switch: exec the real binary, no
census, no bridge.

With `AI_ENV_BRIDGE_MODE=local-child` (or `local-scratch`) in `claudeCode.environmentVariables`,
a stream-json chat session is no longer exec'd: the wrapper spawns the bundled binary as a piped
child with `--session-mirror` appended and stands between it and the extension (stage S2, no AWS).
Everything else — every subcommand, `--version`, and every session while neither the variable nor
`[wrapper] mode` (S8, below) asks for another mode — still execs exactly as above. The pump:

- peels the child's `transcript_mirror` frames (never forwarded) and, when
  `AI_ENV_BRIDGE_MIRROR_ROOT` is set or the child uses another config dir, appends their entries
  byte-for-byte under the same relative path (0600 files, 0700 directories, no symlinks); claude
  2.1.301 and later write their `api-request`, `api-request-shape` and `api-request-blob` records to
  their own file only, never to a frame, so the copy lacks them (T2.5 compares the copy with
  `grep -v '"type":"api-request'` of the real file, not the raw file);
- records the extension's `initialize` and state requests (permission mode, `apply_flag_settings`,
  MCP servers, …) and replays them into a respawned child without the extension noticing;
- `local-scratch` runs the child with its own `CLAUDE_CONFIG_DIR` under
  `~/.config/ai-env/bridge/state/scratch/`, seeds it with the Mac transcript before `--resume`, and
  retries once when the child reports `No conversation found with session ID:`;
- `local-scratch` also logs that child in (S7), since it has no login of its own: a
  `CLAUDE_CODE_OAUTH_TOKEN` in the extension's environment is passed on; otherwise the sealed
  setup-token is unsealed before the child starts, one Touch ID per piped invocation (Cursor's config
  probe, whose arguments are a chat's, included), with the countdown on the wrapper's stderr starting
  from 50 s at most (Cursor's 60 s `initialize` window minus 10 s), whatever `[creds].unseal_timeout_s`
  says above that. The token reaches the child on fd 3 (`CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`),
  or in its environment with `[creds] deliver = "env"`; a scratch child never inherits a
  `CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR`. The wrapper drops its copy once the child is spawned, or,
  for a `--resume`, at most 2 s after the child answered `initialize` (its one seed retry may need it),
  unless the child reported a resume miss or exited by then: the copy then goes once the seed retry's
  respawn has it, or when the session ends.
  No sealed token, a refused one (or a `state/creds.toml` that cannot be read, which may record a
  refusal), a dismissed dialog or the deadline gives one note line and a logged-out child, never a
  failed session; a signal during the wait closes the dialog and ends the wrapper (130 for Ctrl-C, 143
  for SIGTERM and SIGHUP). The unseal is audited `credential_unseal`, and
  the census end row notes `credential:` with `fd`, `env`, `inherited` or `none` (how the generation
  that served the session was logged in: `none` when the seed retry respawned the child after the
  copy was dropped);
- writes `logs/wrapper.log`, a second census row with `end`/`exit` (`ai-env wrapper census` shows
  `exit=… dur=…`), `audit.jsonl` rows for retries, and one `state/sessions/<uuid>.toml` per chat
  (`ai-env session list|show|forget`; rows hold digests and a summary, never request bodies, and since
  S12 the chat's name as Cursor shows it, `title` with `title_source` `custom` or `ai`, from the CLI's
  own frames and the view, never a request: stage S12);
- exits within 1.5 s of the extension closing stdin (SIGTERM at +0.8 s, SIGKILL at +1.2 s) and
  within 1 s of a SIGTERM.

Debug builds also honour the lab knobs `AI_ENV_BRIDGE_LAB_EXIT=<code>:<msg>:after-init`,
`AI_ENV_BRIDGE_LAB_IGNORE_EOF=1|2`, `AI_ENV_BRIDGE_LAB_STDOUT_NOISE=1`,
`AI_ENV_BRIDGE_LAB_DELAY_INIT_MS=<n>`, `AI_ENV_BRIDGE_LAB_REPLAY_DEADLINE_MS=<n>` (the replay deadline
of a respawned child: n ms in place of 15 s), and from S7 `AI_ENV_BRIDGE_LAB_SYNTHETIC_OAUTH_MS=<n>`
(once the session is initialized the pump sends the extension one `oauth_token_refresh` request of
its own, waits at most n ms, never forwards the answer, and records its class in the end row as
`synthetic_oauth:<class>`, which `ai-env wrapper census --record-probes` puts in the
`stock-ext-oauth` row's note) and `AI_ENV_BRIDGE_LAB_UNSEAL_TIMEOUT_MS=<n>` (the `local-scratch`
unseal's budget in ms, in place of `[creds].unseal_timeout_s`; the same knob budgets a credentialed
`vm` or `lab` command's unseals: see Credentials). All are compiled out of release builds, and the
live make targets drop every lab knob (`LAB_UNSET`); only `make test-aws SLOW=1` then sets one again,
S9's `AI_ENV_BRIDGE_LAB_CODE_TOKEN_MINUTES=2`, for its test process (stage S9).

### The MicroVM image and its infrastructure (stage S3)

`image/` holds everything the MicroVM image is built from, and `image/MANIFEST` lists it:
`make image-zip` cross-builds the shim (`make vm-build`), copies exactly the listed files into
`target/image/stage` with the listed modes (an unlisted file stops the build), scans the staged tree
with `ai-env infra scan` (built-in tripwires for API keys, private keys, age identities, JWTs and
URL credentials, plus rules for the baked Claude settings: no `bypassPermissions`, no broad allow
entries, no secret-named `env` keys; exit 9 names file, line and rule, never the matched text), and
writes a deterministic zip plus `target/image/image.json` (its sha256 and S3 key). The image pins
Claude Code by version, size and SHA-256 (`image/claude.lock`; `make claude-pin CLAUDE_VERSION=<v>`
refreshes it from the release manifest, whose signature gpgv checks against the release key under
its pinned fingerprint, fail-closed) and bakes a fresh, reviewed config subset — never
the Mac's own `~/.claude`. That claude is the image's fallback: the Cursor extension updates itself,
often daily, and from S11 the VMs follow its Claude Code with no deploy (`ai-env claude update`,
below); the deploy's preflight P10 notes a bundle that differs from the lock (`[-  ]`) and refuses
nothing for it.

`ai-env shim` is the image's ENTRYPOINT. As PID 1 it is a small init (child subreaper, signal
forwarding, orphan reaping) that runs the same binary as its worker; the worker serves the
platform hooks on 9000 (`/ready` waits for the listeners and one `claude --version`; `/validate`
checks the version against the lock, the settings files, that no build-time state leaked into the
snapshot and, from S6 (V6), the peer guard itself, and answers 409 without checking once a `/run`
was accepted; `/run` is first-wins and fail-closed without a payload), `/health`, `/agent` and the
bearer-only `/health/detail` on 8080, and a bearer-only side port on 9418. It logs where every hook
request comes from; from S6 the image runs `--hook-source peer` (see "Agent transport"), and it
measures the clock without stepping it (`--clock forward` needs CAP_SYS_TIME, which the image does not
grant).

```sh
make image-zip                 # vm-build + stage + scan + zip
make test-docker               # the shim in the base image (L1) and the built image (L2), then `vm exec` on L2; stamps the zip
make s3-preflight PHASE=a      # build-side preconditions, one row each; P11 runs ai-env infra base-image, an operator command:
                               #   an agent in its own account: ai-env as ambient -- make s3-preflight PHASE=a;
                               #   on this Mac: ai-env as ops -- make s3-preflight PHASE=a
make check-policies preview-scratch   # IAM Access Analyzer + a throwaway-backend Pulumi preview (read-only; this shell's own
                               #   credentials, an agent's; on this Mac: ai-env as ops -- make check-policies, and
                               #   ai-env as deployer -- make preview-scratch, whose program reads the AMI parameter)
make deploy                    # (deployer: one paste, after the zip is built and the stack's passphrase, one Touch ID unless
                               #   set; the bootstrap as the account root) pulumi up of infra/ in eu-central-1, the image build
                               #   included: it shows what it will do and asks. After an error or Ctrl-C the same command goes on.
                               #   A copy of what it says, without account numbers and addresses, is in target/infra/up.txt
make infra-status WRITE=1      # (ops: one Touch ID) stack outputs (+ the image's live state) → bridge.toml [aws] (comments kept)
                               #   + state/infra.toml
make runtime-key               # (deployer: one paste) seal a key of the ai-env-runtime user under the bridge keystore key,
                               #   rebuild every Claude account's combined.env (one Touch ID each), then verify the key (one
                               #   Touch ID); ROTATE=1 replaces it
make claude-update             # retired (S11): exits 2 naming ai-env claude update; VMs follow Cursor's claude with no deploy
```

**Claude Code versions.** `make claude-update` is retired (S11): it prints `claude-update: retired
(S11): …` and exits 2. A new Claude Code version needs no deploy: a chat's VM runs the version of the
Cursor extension that started the chat once ai-env has admitted and staged it, and the image's own
claude (the lock) until then (`ai-env claude status`; stage S11, below). `make claude-pin` still
moves the image's fallback, which takes a deploy; no daily update needs one.

Pulumi state stays in a local backend on the deploying Mac. `infra/Pulumi.dev.yaml` is not committed; copy
what `infra/Pulumi.dev.yaml.example` holds into it. It has the stack's settings, one structure called
`ai-env:settings`: the budget, the messenger, the workers, and how the relay is reached. `infra/settings.ts` says
what each part may be, and the program refuses anything else before a resource is touched,
naming the setting. Change one in the file, or with
`pulumi config set --path 'ai-env:settings.budget.limitUsd' 60 --stack dev` in `infra/`. A stack from before this has
them in `infra/config/<stack>.env`, which nothing reads any more: bring them over before the next deploy. No
secret ever enters Pulumi config, outputs or state. Pulumi creates the three IAM users
(`ai-env-runtime`, `ai-env-deployer`, `ai-env-ops`) and their rights, never an access key (an
`aws.iam.AccessKey` would write its secret into the state; the stack's guard and plan check refuse
one). Each key is created out of band, `aws iam create-access-key` piped straight into ai-env: the
runtime user's by `make runtime-key` into `ai-env creds aws-set`, sealed to
`~/.config/ai-env/bridge/credentials/aws.env`; ai-env-ops' by `make ops-key` (the first one by
`make operator-keys`) into `ai-env creds aws-set --user ai-env-ops`, sealed to
`credentials/ops.env`; ai-env-deployer's by `make operator-keys` (later
`make deployer-key ROTATE=1`) into `ai-env creds deployer-key`, which hands it over to its
Strongbox entry and writes it to no file (see Identities, below).

### MicroVM lifecycle (stage S4)

`ai-env vm` starts, inspects and stops MicroVMs of the image S3 deployed. Every command that talks
to AWS unseals the runtime principal's key from `credentials/aws.env` in-process (one Touch ID per
command; `[aws] credentials = "profile:<name>"` reads that one profile instead, a mode refused with
exit 1 under `ai-env as deployer` or `ai-env as ops`, which hide `~/.aws` from their commands) and
never hands it to a child process. The region, the control-plane URL and the TLS policy (TLS 1.3 to
the MicroVM endpoint, Amazon Root CA 1–4 only, proxy variables ignored) are pinned in code;
`AWS_REGION`, `AWS_ENDPOINT_URL*`, `AWS_PROFILE` and `~/.aws/config` cannot move them. No certificate
is in the sources: the four roots come from the `webpki-roots` crate (Mozilla's list), picked by the
SHA-256 of their public keys as Amazon Trust Services publishes them
(`crates/ai-env-cli/src/bridge/tls.rs` names the page). This Mac's own trust store has no say in these
connections.

- `vm run` always passes an idle policy (`[vm] max_idle_s`, `suspended_s`, `auto_resume`), resolves
  the image version live (`active` = the latest SUCCESSFUL/ACTIVE), writes a pending row under
  `state/vms/` before `RunMicrovm` and waits for RUNNING (60 s; a VM that does not get there is
  terminated). Without an egress connector (S5) it needs an explicit, audited `--egress internet`;
  `vm smoke` and `lab run` imply it for the VMs they start without a credential. Those that deliver
  one (`vm smoke --exec --with-credential`, the S7 probes `fd-delivery` and `init-budget`) start a
  vpc VM: a credential never enters an internet one.
- `--workspace PATH` holds `state/workspaces/<slug>.lock` until the VM is RUNNING and reuses the
  workspace's VM when its image, egress and shell setting match and enough wall time is left;
  `[vm] max_concurrent` is counted across workspaces (ListMicrovms ∪ the registry) under
  `state/vms.lock` — over the limit is exit 9.
- MicroVMs cannot be tagged: ownership is the image filter plus the `owner` the VM's `/health`
  reports (from the run-hook payload). `vm gc` reports (default), `--yes` terminates expired
  registry VMs, adopts crashed runs and clears stale rows, `--include-orphans AGE` also terminates
  your own row-less VMs; another owner's VM is never touched, a SUSPENDED one never probed.
- Endpoint tokens are scoped to one port (8080, 8082 or 9418), live 1–60 minutes and are shown only
  by `vm token --reveal`. The session token in a VM row (0600) is never printed.

`ai-env lab run` records the platform probes in `lab/probes.jsonl`: `payload-size`,
`no-traffic-before-run`, `snapshot-uniqueness` and `idle-policy-limits` start (and always
terminate) their own short VMs; `hooks-port`, `hooks-source-ip`, `runtime-env`, `disk-budget` and
the second pass of `snapshot-uniqueness` read a runtime log (`make logs SINCE=30m > FILE`, then
`--log FILE`; the shim logs one `ai-env: run-report` line after `/run` and at `/terminate`);
`cloudtrail-payload ID` asks AWS as the operator, ai-env-ops (one Touch ID, none under `ai-env as`;
see Identities), within 7 days of the VM's end while its row exists: RunMicrovm is a CloudTrail data
event (resource type `AWS::Lambda::MicrovmImage`, off by default, never in event history). It checks
the trails and the CloudTrail service-linked channels of eu-central-1 — CloudWatch's CloudTrail
ingestion runs through one, as does Security Lake. A trail or
CloudWatch channel that takes RunMicrovm → the probe prints how to fetch the record (the trail's S3 log
file, or an `aws logs filter-log-events … --unmask` command per log group) and reads it with `--log FILE`
(raw or OCSF CloudWatch records; a CloudWatch copy may be transformed, the row notes where it came from);
another service's channel → read it there and record with `--manual`; nothing → it prints the
`--manual not-logged` command to run once you have confirmed what it cannot see (CloudTrail Lake event
data stores, channels homed in other Regions, organization-level CloudWatch or Security Lake). It never
records a verdict for what it could not see. ai-env-ops holds what the probe needs:
`cloudtrail:DescribeTrails`, `GetEventSelectors`, `ListChannels`, `GetChannel` and
`logs:DescribeLogGroups`. Reading a CloudTrail log group is the deployer's: it holds
`logs:FilterLogEvents` and `logs:Unmask` on the log groups whose name holds `cloudtrail`, which ops
does not (every such group holds the whole account's API record). So the printed
`aws logs filter-log-events … --unmask` command for a group of this account starts with
`ai-env as deployer --` (one paste; a bare `aws` has no credentials of the stack's account on this
Mac), or with the runner the probe ran under when that was `ai-env as ambient` (an agent's session
in another account, where the stack's deployer does not exist) or `ai-env as root`; its redirect and
the `ai-env lab run … --log` after it run as printed. An organization trail's group belongs to
the account that owns the trail: its command is printed without the runner, to run with credentials
of that account.

```sh
make test-aws-readonly         # part A, this shell's own credentials (an agent's account; no runner): TLS to the MicroVM proxy,
                               #   managed images, ListMicrovms, GetMicrovm (read-only)
make s4-smoke                  # T4.1: three `vm smoke --max-duration 900 --json` passes → target/s4/smoke.jsonl
make test-aws [SLOW=1] [PROBES=1]   # the live suite (+ the 6-minute token-expiry test, + re-recorded probes)
```

Debug builds also honour `AI_ENV_BRIDGE_LAB_FAKE_API=<file.json>` (a file-backed fake control plane
and endpoint shared by processes), `AI_ENV_BRIDGE_LAB_FAKE_API_UNSEAL=1` and
`AI_ENV_BRIDGE_LAB_BACKOFF_MS=<n>`; an active knob is announced on stderr, and every `--json` record
says `"backend":"fake"` (the fake API) or `"backend":"sdk+knobs"` (the real service with another
knob) instead of `"sdk"`. The live Makefile targets drop all three; `make s4-smoke` accepts only `"sdk"`.

### Egress allowlist (stage S5)

`--egress vpc` VMs get the stack's network connector `ai-env-egress` (the default once
`make infra-status WRITE=1` wrote `[aws] egress_connector_arn`). Its subnet, 10.42.1.0/24 of a dedicated
VPC, has no route but `local`; its security group allows only TCP 3128 to the proxy's address and TCP
7443 to the relay's one address (with the messenger also 8443), and its network ACL only those and the
replies. So a VM has two ways out. The first is a squid proxy (t4g.nano, 10.42.0.10) that
tunnels CONNECT to port 443 of exactly the allowlisted hosts — the stack's `allow` list plus
per-workspace extras, minus suspended hosts — and refuses everything else: plain HTTP, other ports, IP
literals, names that resolve to private, loopback or link-local addresses, clients outside the VM
subnet. The second (S13) is the relay's port for VMs, 7443, which answers only the relay's catalog and
calls, behind TLS 1.3 and a session token the Mac minted (stage S13, below); a vpc spawn's `no_proxy`
holds the relay's two private IPv4 addresses, the old relay's and the new one's, and its name, so it never
goes through squid. VMs reach the private relay at 10.42.2.20, its address inside the VPC, and have no IPv6
(`vmNetwork` in `infra/egress-config.json`: `IPv4`; with `DualStack` each has an address of the VPC's own IPv6
block, and the one rule for IPv6 names the relay's address alone). No route leads out of the VPC either way.
The VPC has no Amazon DNS
(`enableDnsSupport` off; DHCP hands out public resolvers that only the proxy may reach), so a VM
resolves nothing itself; its tools go through the proxy
(`ai-env egress env` prints `https_proxy` and friends). The only DNS a VM reaches is the platform's
`fd00:ec2::253`, which answers locally with an empty reply and sends nothing out (measured with a
canarytokens and an interactsh test). Every VM reaches squid from the connector's one network interface
(10.42.1.158), so squid cannot tell VMs apart. The connector's operator role is trusted by
`lambda.amazonaws.com` only (the principal CloudTrail showed), and an inline Deny confines AWS's managed
operator policy, which allows interfaces in any subnet with any security group, to the VM subnet and the
VM security group (`make check-policies` simulates both sides; `make connector-probe` proves interfaces
still get created).

- **Echo gate.** A VM must echo exactly the connectors its egress requires (`vpc`: the configured
  connector; `internet`: exactly `INTERNET_EGRESS`) when RunMicrovm answers, when it is RUNNING, on
  reuse and on adoption. Anything else is terminated, audited `vm_egress_mismatch` and exit 9. Rows
  record the verdict (`egress_gate`); `vm gc --yes` gates again every live row not marked `passed`.
- **Proxy config** lives in the SSM parameters `/ai-env/proxy/{squid.conf,allow,extras,suspended}`,
  never in user data. `ai-env-proxy-reload` on the instance validates every line, `squid -k parse`s
  the staged config, swaps it in with `squid.conf` last, restarts squid when a host leaves the set (open
  tunnels close) and rolls back on any failure; squid never starts on the package's default config.
  What runs on the instance comes only from three fixed SSM Command documents the stack creates from
  `infra/proxy/documents/`: `ai-env-proxy-reload` (one parameter, `mode`: `apply` or `if-changed`),
  `ai-env-proxy-status` and `ai-env-proxy-patch`, each sent at `--document-version $DEFAULT`.
  `AWS-RunShellScript` is never sent, and IAM lets ai-env-ops and ai-env-deployer send these three
  and nothing else, to the proxy instance only. A `state/infra.toml` that names other documents than
  this ai-env sends stops the commands with exit 1 (update ai-env, or `make infra-status WRITE=1`).
- **Operator commands** (`ai-env egress …`, `ai-env proxy …`) call the `aws` CLI as ai-env-ops
  (region and endpoint pinned; the account must be the connector's): the key of the `ai-env as`
  runner, else `credentials/ops.env` (one Touch ID per command), never the shell's own AWS settings
  (see Identities). They read the stack's ids from `state/infra.toml`:
  `egress allow SLUG HOST [--remove]`, `egress suspend HOST [--restore]` (a concurrent
  write is detected after the fact from the parameter's version, never prevented; any failure after a
  removal says `STILL ALLOWED on the proxy` and exits 7; an AWS service host (`amazonaws.com`,
  `amazonaws.com.cn`, the `.aws` domain) is refused with exit 9, and one already listed shows as drift in
  `egress status`: a VM reads its execution role's keys from IMDS, and those keys work at AWS endpoints
  and nowhere else; S9's transcripts bucket is the one AWS host the stack's own `allow` list holds, see
  "S3 through the proxy"), `egress reload [--if-changed]`, `egress status` (connector, ENIs, routes,
  security groups, NACL, VPC DNS and DHCP, no endpoint but S9's S3 gateway endpoint on the proxy's route
  table, no NAT, no peering but the bastion's, IPv6 only where the relay needs it (stage S13, "**Egress.**"), the transcripts bucket's settings, the proxy serving exactly the
  parameters the stack rendered; any drift is exit 1), `egress env` (no AWS call), `proxy stop|start|patch`.
  `egress allow` (adding or `--remove`) writes `extras`, which widens what every vpc VM may reach, so
  it needs the deployer: as ai-env-ops it is refused before any Touch ID or AWS call (exit 9, naming
  `ai-env as deployer -- ai-env egress allow SLUG HOST`), and IAM denies ai-env-ops that write anyway.
  `egress suspend` and `--restore` stay ai-env-ops' (`suspended` is the one parameter it may write).
  An `AccessDenied` from a proxy document ends with
  `(only ai-env-ops and ai-env-deployer may send the proxy documents: run it under ai-env as ops --)`.
- **`egress check`** starts its own `--egress vpc --shell` VM and runs, through the platform shell,
  curl and dig cases: direct egress and DNS must be closed, the allowlist must answer (401 from the API)
  and refuse the rest; since S9, S3 must take our transcripts bucket alone (seven more cases: "S3
  through the proxy"); a VM must reach nothing of the relay but its two ports for VMs, and nothing of the
  bastion (stage S13). The case markers are VM-reported, so a pass also needs the VM-independent
  network verification of `egress status` and squid's own log lines (from CloudWatch) for the run's
  tunnels and denials. A pass is recorded in `state/egress-verified.toml` for that image version and
  connector and bound to the connector as the network verification judged it (its Id, network
  protocol, subnet and security group, and its Version when the service answers one) and to the image
  build; any failing check of its own VM revokes the connector's records (`--vm ID` only reports).
  The check first waits (up to 60 s) for the VM to reach the proxy's port: a VM's VPC networking may
  come up after its shell. Squid's log is matched to the run on squid's own clock: a tunnel to a host
  an operator may allowlist (github.com) counts against the run only when squid logged it after the
  run's own refusal of that host. github.com is required refused unless it is on the proxy's
  effective allowlist (the `allow` list plus the extras, minus suspended hosts) as the network
  verification proved it on the proxy (the `parameters` row ok, and squid serving those values:
  active, parse ok, `applied=yes`); while it is, its case is recorded, not judged, and the record
  names it (`allowlisted`). A suspended host is judged strictly wherever it is listed; a case with no
  result fails.
- **Credentials (S7)** may enter a VM only through `egress::credential_gate`: a `vpc` VM whose live
  echo is exactly the connector, whose image version has a recorded passing check under the current DNS
  and egress rules (since S9 a pass recorded before its S3 cases does not count, since S13 one recorded
  before its relay cases), and whose DNS
  verdicts (the check's and the newest `dns-path`) are `no-dns` or `platform-dns:<ip>`
  of resolvers `[egress] accept_platform_dns = "<ip>"` names (a list for several). A platform reply counts
  only as an empty NOERROR (no answer, no authority section) to a fresh name `d<nonce>.example.com`, from a
  server that also answers example.com without an address. Any other platform reply (another status, an
  authority section, a truncated reply, example.com left unanswered) is `platform-dns-answered`, an address
  is `platform-dns-resolves`, and a reply from any other server is `open-dns`: none is ever accepted.
  Records carry the DNS rule they were judged by; a `dns-path` row recorded before this rule still counts
  until the next `ai-env lab run dns-path`, so run it after upgrading. `accept_platform_dns = true` names no
  resolver and accepts nothing (doctor prints the one-line fix). Under this rule the `dnsMode = "firewall"`
  fallback cannot pass `egress check`: its DNS Firewall answers NXDOMAIN (`platform-dns-answered`). Never an
  `internet` VM.

```sh
make test-proxy                # squid on AL2023 in Docker: the allowlist, rebinding, reload, rollback (+ real systemd); no AWS
make preview-scratch [EGRESS_MODE=firewall] [NEGATIVE=…]   # read-only Pulumi preview + the plan check and its negatives
                               #   (this shell's own credentials, an agent's account)
make infra-plans               # keyless and offline, a few minutes: the program and the plan check over made-up plans, from the live
                               #   stack's resources through every relay.entrances, forward and back; then what both must refuse
make plan-gate                 # (the stack's passphrase: one Touch ID unless set; then the deployer: one paste) optional: the plan
                               #   check over the real stack's own plan; changes nothing
make deploy                    # (the same) pulumi up alone (what may be replaced or deleted: The deploy, below)
make connector-wait            # (ops: one Touch ID) after a deploy that made or changed the connector: until it is ACTIVE
make infra-after               # (ops: one Touch ID, then at most two more, when it rings) what this Mac does after a deploy, and a
                               #   try of both ways to the relay: The deploy, below
ai-env egress status           # (ops: one Touch ID) whether AWS has what the program says
make infra-status WRITE=1      # (ops: one Touch ID) adds egress_connector_arn and proxy_private_ip to bridge.toml [aws]
make s5-smoke                  # three `vm smoke --egress vpc --json` passes (the runtime key's Touch ID each); the echo must be
                               #   exactly the connector
make test-egress               # (deployer: one paste; the VMs' Touch IDs) the live egress tests (direct closed, allowlist,
                               #   extra + removal, after resume); a skipped proof fails it
make connector-probe CONFIRM=create-probe-connector   # (deployer: one paste; the probe VM's Touch ID) a throw-away connector:
                               #   RunMicrovm while PENDING, the activation time (~4.5 min), deleted on every path
ai-env egress check            # (the ops key's Touch ID, then the runtime key's for its VM; under ai-env as deployer only the
                               #   VM's) the recorded proof the credential gate needs (re-run after every new image version;
                               #   --if-needed: no VM when the version new VMs run has it)
make egress-logs [FOLLOW=1]    # (ops: one Touch ID) squid's access log (hosts only, never a path)
make proxy-stop                # (ops: one Touch ID) when idle: stops the proxy (no vpc VM has egress then); proxy-start brings it back
```

`ai-env doctor` shows `[NO ]` for the egress row while `[egress] require = true` (the default) and no
connector is configured; a stopped proxy is `[-  ]`, never `[NO ]`. Its DNS row says whether the newest
`dns-path` verdict is accepted, and shows the exact `accept_platform_dns = "<ip>"` line to write when the
value names no resolver. The proxy row, like every row that asks AWS, needs an identity: under
`ai-env as ops -- ai-env doctor` it is checked, otherwise it reads `not checked (no operator identity: …)`.

### Agent transport (stage S6)

`ai-env vm exec ID -- CMD ARGS…` runs a command in a VM `vm run` started, as the agent (uid 1000), over
the shim's `/agent` WebSocket through the MicroVM endpoint (`wss://<endpoint>/agent`, TLS 1.3, a
60-minute `Port(8080)` token). stdin, stdout and stderr cross as raw byte chunks of at most 64 KiB (text,
or base64 when not UTF-8): no lines on the wire, so binary output and a 20 MiB line arrive byte-exact.
The exit status is the command's own (128 + N for a signal); ai-env's own failures keep 7/8/9 with an
`ai-env:` line, the only way to tell them from a remote 7, 8 or 9 (from S7 a credentialed `claude` whose
token Anthropic refuses ends with 5 and such a line too: Credentials).

- **Sessions outlive sockets.** The VM numbers every stdout chunk and keeps it until the Mac acks it
  (an 8 MiB credit window: a reader that stops reading pauses the command, nothing is dropped); stderr
  keeps the newest 2 MiB (drops are counted); stdin is acked by the VM and resent after a reconnect. A
  lost socket is redialed with backoff (1–60 s) while the command keeps running for its detach grace
  (60 s, `--detach-grace S`; frozen while the VM is suspended); the newest client wins (`vm attach ID
  --spawn UUID`, the earlier client exits 8). A command never runs twice: spawn ids are single-use on a
  VM, so if the connection was lost before the VM confirmed the start and the VM has since let the
  command go (its grace ran out), `vm exec` exits 8 with the `vm attach` hint instead of starting it
  again. `[transport]` in bridge.toml: `rotation = "proactive"` (a
  second socket 10 min before the token expires) or `"lazy"`; `keepalive = "http"` (a `GET /health`
  every max-idle/3 keeps a running command's VM from idling into suspend) or `"frames"`;
  `suspend_wait_s` (after the VM was suspended under a client, how long it waits for someone to resume
  it — it never resumes one itself — before exit 8 naming `vm resume` and `vm attach`; since S10 a
  Cursor chat that parks waits for its next message instead, which resumes the VM: stage S10).
- **The endpoint's answers.** 401/403: one re-mint, then exit 7. 429: wait the longer of `Retry-After`
  and the backoff step (exponential when no `Retry-After` comes), never re-mint, audited `endpoint_429`.
  502: GetMicrovm decides (gone or terminating: exit 8; suspended: resume, then reattach). The shim's 503
  `not_run` (before `/run` returned) is retried for 30 s. A refused `hello` is exit 8 (`bad_token`: a
  stale row; `no_commitment`: a fail-closed `/run`). Reconnecting stops after 300 s without a lasting
  connection: exit 7 when the endpoint was still throttling, else exit 8 (`no lasting /agent connection`).
- **Signals.** Ctrl-C sends INT to the command's process group (a second within 3 s sends KILL); the
  command's own status follows. SIGTERM or SIGHUP sends TERM and waits at most 2 s for the command to
  exit, else the attachment ends for good (the VM sends TERM 0.8 s later and KILL at 1.2 s); `vm exec` exits
  143 either way. A closed stdout (EPIPE) ends it at once and exits 0. While the connection is down
  (`ai-env: lost the connection …`) nothing reaches the VM: Ctrl-C is queued and says so, and a second
  within 3 s gives up (exit 130); SIGTERM, SIGHUP or a closed stdout wait at most 10 s for the
  connection (another signal: not at all). Once it is back TERM goes out first: after SIGTERM or
  SIGHUP the command gets its 2 s before `detach final`, after a closed stdout `detach final` follows
  at once. A stop that never
  reached the VM says so: the command runs until its detach grace ends it, and
  `ai-env vm attach ID --spawn UUID` (then Ctrl-C) stops it sooner. Before the command has started
  (the endpoint throttling, the shim not up yet) Ctrl-C, SIGTERM or SIGHUP give up instead (exit 130 or
  143): no `spawn` is sent after that, a command whose `spawn` was already on its way gets the signal
  and then `detach final` as it starts, and `vm attach` leaves the spawn as it was. A signal ignored
  when ai-env started (`nohup`, a script's background job) stays ignored. `vm attach` reads stdin only
  from a terminal (Ctrl-D closes the command's stdin for good); otherwise the command's stdin is left
  as it is. On a terminal, stderr names the spawn's id and pid (for `vm attach`). No PTY: `vm shell`
  stays the interactive path.
- **What a command runs as.** uid/gid 1000 in its own session and process group, `NO_NEW_PRIVS` (no
  setuid binary or file capability changes its uid), a cleared environment (`HOME=/Users/mike`, `PATH`,
  `CLAUDE_CONFIG_DIR`, `DISABLE_AUTOUPDATER=1`, `PYTHONDONTWRITEBYTECODE=1`, then `--env K=V`: never
  `AWS_*`, `CLAUDECODE`, `NODE_OPTIONS` or a TOKEN/KEY/SECRET/PASSWORD name; `vpc` rows also get the
  proxy variables), the working directory created and entered as the agent (`--cwd`, default HOME: no
  root filesystem operation ever touches an agent-writable path), fds 0–2 only. When the command's
  leader exits, its group gets TERM, then KILL 1 s later; once no command is left, any agent process
  still alive (a `setsid` escaper) is killed. `vm exec` and `vm attach` are refused (exit 9) on `--shell`
  VMs (the session itself refuses such a VM, whoever asks) until the platform shell's in-VM listener is
  shown unreachable from the agent.
- **The peer guard.** The platform POSTs its hooks from 127.0.0.1 inside the VM, so an address cannot
  tell it from the agent; socket ownership can. Under `--hook-source peer` (the image default) a runtime
  hook (`run`, `resume`, `suspend`, `terminate`) from a local client is admitted only when the client's
  own row in `/proc/net/tcp` (or `tcp6`) is found, live (inode ≠ 0: a client that closed before the
  lookup shows uid 0 and inode 0) and not owned by the agent uid; anything else is 403 `forbidden_peer`.
  `--agent-guard on` (the default as root on Linux) does the same on 8080 and 9418. No capability is
  needed: the image still runs with `additionalOsCapabilities: []`. `/validate` tests the guard on the
  build VM before an image can become ACTIVE (V6: the platform's own `/validate` socket is admitted, and
  `curl` as the agent POSTing `/resume` to 127.0.0.1 and to the VM's own IPv4 gets 403 — only to
  127.0.0.1, with a note, on a VM with no other IPv4; it fails when the hooks guard is off). Once
  `/run` was accepted `/validate` answers 409 without checking anything (the platform validates only
  build VMs; an agent could otherwise steer its root reads through links in its home). Every hook and
  guard line logs `peer_uid`, `ino`, `st` and the decision.
- **Side channels.** 8080 serves `/health` and `/agent` to anyone with an endpoint token; every other
  path, and every path of 9418, needs `Authorization: Bearer <session token>` (the token whose
  commitment rode `/run`). `vm health ID --detail` shows `/health/detail`: the guard's mode and
  refusals, the last admitted and the last refused peer of each hook, the sockets, the spawns, the
  listeners (one row each) and the last clock report (`--json` prints `{backend, id, detail}`, as
  `vm health --json` puts `/health` under `health`).
- **Probes.** `ai-env lab run e0|e1|e5|frames|reattach|clock-after-resume|in-vm-firewall` measure the
  live endpoint and VM: the upgrade through the proxy (`101 HTTP/1.1 403 403 403`), a socket held past its
  token's expiry, which traffic keeps a VM from idling, byte-exact frames and MB/s, a reattach without
  loss, the guest clock after a 15-minute suspension, and whether the agent reaches anything privileged
  in the VM (`guarded`, `exposed:<port>`, or `gap:<checks>` when a check could not run; IMDS, the
  setuid inventory and the platform shell's listener in the note). Ctrl-C during `lab run` still
  terminates every VM the probe started, then exits 3 (from S7 SIGTERM and SIGHUP do the same, then
  exit 143).

```sh
make test-docker               # + the agent in Docker: uid 1000, NO_NEW_PRIVS, groups, the sweep, the peer guard, /validate V6, and the real `vm exec` on the built image through the fake endpoint
make s6-smoke                  # three `vm smoke --egress vpc --exec --max-duration 900 --json` passes: backend sdk, egress_ok, exec_ok (claude --version, id -u = 1000, 401 through the proxy, 6 proxy variables)
make test-aws [SLOW=1]         # + live_agent_*; SLOW=1 adds the 65-minute rotation hold
ai-env vm exec ID -- claude --version
```

Debug builds also honour `AI_ENV_BRIDGE_LAB_AGENT_ADDR=127.0.0.1:<port>` together with the fake API:
`/agent` is then dialed in plain `ws://` at that loopback address (the tests' fake endpoint). Without the
fake API, or for any other address, it is refused; release builds compile it out.

### Credentials (stage S7)

`ai-env creds setup-token` seals a Claude setup-token (what `claude setup-token` prints after a browser
login: an inference-only OAuth token, valid for a year) as the active Claude account's (see Claude
accounts below; `default` when there is none yet), an ai-env container sealed to `[creds].key` like the
runtime key, and installs it as `credentials/setup-token.env`. It asks for the token hidden on the terminal
(`--stdin` takes exactly one line from a pipe and refuses a terminal; `--from-env` reads
`CLAUDE_CODE_OAUTH_TOKEN`); an API key (`sk-ant-api…`) is refused. What is recorded about the token, in
the container's metadata line and the audit row, is its kind prefix (`sk-ant-oat01-`), its length and
when it was sealed, never more. Clear the terminal's scrollback and the clipboard afterwards (after
`--stdin` also any file or shell history line that held it; after `--from-env`, unset the variable
instead): the command reminds you.

- **Claude accounts.** Each sealed token is a Claude account's: `credentials/accounts/<name>.env`
  (a name is 1-32 of `a-z 0-9 _ -`). One account is the active one: its token and its combined.env
  (below) are installed by byte copy as `credentials/setup-token.env` and `combined.env`, the files
  every remote chat, move and credentialed command reads, so seal ids, refusals and the VMs' caches
  work as before. `ai-env creds account add NAME` seals another (log in to claude.ai as that account
  before `claude setup-token`; one Touch ID, for its combined.env); `--use`, or a first account, makes
  it the active one. `ai-env creds account use NAME` makes another one active with no Touch ID, and a
  token Anthropic refused is never made active (exit 5). A running claude keeps the token it was
  given until its next start: `use` names each live remote chat still on another account, which
  `ai-env session migrate UUID` moves now (one Touch ID) or a reopen restarts; its next restart or
  move takes the new account. `creds setup-token` seals the active account anew (with accounts but
  none active it refuses, exit 9). The first `creds account` command, `creds setup-token` or `creds
  aws-set` adopts a token sealed before accounts existed as `default`, by byte copy and with no Touch
  ID. `ai-env creds account list` shows them (no Touch ID), `ai-env creds account forget NAME --yes`
  deletes one, and `creds status`, doctor, the audit rows (`creds_account_use` among them) and the
  VMs that may hold a token name the account. `state/accounts.toml` keeps the accounts' seal ids and
  what was seen of their usage; one that cannot be read never stops a chat or a credentialed command
  (names read `unknown`, `creds status` and doctor warn), and `creds account` never writes over it:
  remove it, and `creds account list` rebuilds it from the files. `ai-env vm exec ID --credential-file
  ~/.config/ai-env/bridge/credentials/accounts/NAME.env -- …` runs one command as another account
  without switching.
- **Names and notes.** A name is a short label you choose (`work`, `spare`), never the account's
  email: a setup-token cannot read its profile, and names reach file names, the audit, the census and
  Cursor's notes. `ai-env creds account rename OLD NEW` renames one with no Touch ID: its files, row,
  usage, note and active mark move, its sealed bytes do not (so its seal, the installed copies,
  refusals and the VMs' caches are untouched; census rows already written keep the old name).
  `ai-env creds account note NAME TEXT` (or `add NAME --note TEXT`) keeps a note with it, free text of
  1-120 characters that must never hold a credential (one that looks like a token or key is refused);
  `note NAME` alone clears it. Only `state/accounts.toml` keeps the text, and only `creds account list`
  and `creds status` show it (`work (active) [the first seat]`): the audit row
  `creds_account_note` says only that it was set or cleared.
- **Usage and the live check.** A setup-token cannot read its account's limits, so ai-env learns an
  account's usage from the turns it carries, and `ai-env creds account check [NAME…]` measures it: one
  tiny turn per account (`--model haiku` by default) on this Mac's claude (Cursor's bundled one, else
  PATH's), one Touch ID each, then its 5-hour and weekly use with their resets (`work (active): 5h 23%
  (resets 14:00Z), 7d 81% (resets Thu 10:00Z)`), or the limit it hit (`spare: limited: weekly, "resets
  10am (UTC)"`). The token goes on fd 3 (in the environment under `[creds] deliver = "env"`) to a claude
  with an empty environment and a fresh HOME, never in its argv; a refusal is recorded as `vm exec`
  records one, and a seal already refused costs no Touch ID. It exits 3 on a dismissed dialog, 5 at the
  Touch ID deadline or when an account was refused, 130 or 143 when stopped, 1 when a run failed;
  `--json` adds each run's `rate_limit_event` and result lines, scrubbed.
- **One Touch ID per credentialed command.** In container mode the runtime key is a Touch ID of its
  own. `creds setup-token` and `creds aws-set` therefore also write `credentials/combined.env`: both
  credentials in one container, recording the hashes of the two files it was built from, so `vm exec
  --with-credential` unseals both with one prompt. When either source changes, `combined.env` is out of
  date and is not used: the token costs a second prompt until `creds setup-token` (or `make
  runtime-key`) rebuilds it. A rebuild removes the old one before its prompt, so one that cannot finish
  (that prompt dismissed or interrupted) never leaves a copy of a replaced credential behind; a
  dismissed one says so. One whose source another command sealed anew (or forgot) while it waited
  builds none from what that replaced, and says so. The seal itself still succeeds (`creds setup-token`
  writes its audit row and its `setup-token-prefix` probe row before the rebuild). `--credential-file`
  always costs two Touch IDs: the runtime key, then the file's own container. `creds status` shows
  which case holds, without a prompt. Each Claude account has its own,
  `credentials/accounts/<name>.combined.env`, judged against its own token and installed as
  `combined.env` only beside it: `make runtime-key` rebuilds every account's, one Touch ID each, the
  active one first, and an account whose rebuild failed costs two Touch IDs once it is made active,
  until the next one.
- **Delivery.** `ai-env vm exec ID --with-credential -- claude -p '…'` runs the credential gate before
  the token is sent. Without a Touch ID: a vpc VM whose egress echo gate passed, not a `--shell` VM, a
  shim that can hold a credential (once its `/health` was read), a passing `egress check` recorded for
  its image version within 7 days, an accepted dns-path verdict. Then the runtime key's Touch ID, and
  with it the live checks: the egress echo, an ingress of exactly `HTTP_INGRESS`, the connector's facts
  and the image build. With a current `combined.env` that one Touch ID has unsealed the token as well,
  before any AWS call: it waits in ai-env's memory for the gate and is dropped unsent when the gate
  refuses. Without one, the token is unsealed only once the gate passed, and only when the VM does not
  hold it already. It goes in its own `credential` frame to the VM's shim, which keeps one copy in
  memory and hands it to the command on fd 3 (`CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR=3`; claude reads
  it once), or, under `[creds] deliver = "env"`, in its environment (see Environment delivery). A later
  credentialed command on the same VM finds that copy: the token is not sent again, and without a
  current `combined.env` not even unsealed. `vm warm WORKSPACE` delivers ahead of time (starting the
  workspace's VM with vpc egress if it has none), so a later command needs no Touch ID for the token.
  `vm warm`, `vm smoke --with-credential` and the credential probes (`lab run fd-delivery` and
  `init-budget`) choose their VM after the Touch ID: before it they check the gate's local half on the
  row a run would make, for the image version the configuration names (for `active`, the one
  `state/infra.toml` records), then the chosen VM's own row; with a current `combined.env` the token
  waits in memory while that VM starts (and, in the smoke, through its exec steps).
  `--credential-file PATH` gives one command the token sealed in another container; it is never kept
  on the VM.
- **How long the VM holds it.** The shim's copy is dropped on `/suspend` (before the platform takes its
  snapshot), on `/resume` as a backstop, on `/terminate` and at shutdown. A command already running keeps
  its own copy, and so does any snapshot taken while it ran: until the VM is TERMINATED it may hold the
  token, whatever `has_credentials` says. `creds status` and `creds forget` list the VMs that may hold
  it: each VM is recorded before the token leaves the Mac for it, as is any VM later seen holding it. A
  VM registry row they cannot read is listed too, as one whose VM may hold it (`[!! ]` in
  `creds status`, `holders_unreadable` in its `--json`), so the list never reads none while one exists.
  `vm health ID --detail` shows the shim's copy (name, seal and time, never the value) and how many
  running commands were handed a secret; a command whose leader exited while a process of its group
  runs on still counts, and reads `group` under ALIVE.
- **Copies that are not zeroized.** ai-env's own copies of the token (the unsealed plaintext, the
  `credential` frame's value, the shim's cache) are zeroized when dropped. Some are freed without that,
  as the design accepts: the frame's JSON text, the WebSocket and TLS buffers it passes through
  (tungstenite, rustls), serde's scratch space and the kernel's pages of the fd-3 pipe (with environment
  delivery also the environment the shim, or the wrapper, builds for the child). They stay in freed
  memory of the Mac process and of the shim until reused: one more reason a snapshot taken after a
  delivery may hold the token until the VM is TERMINATED.
- **Environment delivery.** `[creds] deliver = "env"` both allows `--deliver env` and makes it the
  default: `vm exec --with-credential` or `--credential-file` without `--deliver`,
  `vm smoke --with-credential` and the wrapper's `local-scratch` child then get the token in their
  environment, readable by everything they start; `--deliver fd` still puts it on fd 3. Without that
  setting (the default is `deliver = "fd"`) fd delivery is the default and `--deliver env` is refused
  (exit 9).
- **A rejected token.** `vm exec --with-credential` watches only a command whose program (the first word
  after `--`, by its basename) is `claude` itself: one started through `sh -c`, `env` or another wrapper
  is not watched, its status passes through and nothing is recorded. Two signs count as Anthropic
  refusing the token (HTTP 401). With `--output-format stream-json --verbose` claude prints its own
  retries: at the third `api_retry` with HTTP 401 since its last answer (a model reply or an answered
  turn starts the count again; a reply over 64 KiB is read by its first 512 bytes), `vm exec` stops
  the command (TERM to its group, KILL 3 s later, then `detach final`), then checks for at most 5 s
  that it and its process group are gone, naming `ai-env vm terminate` when it cannot see that. In any
  output format, claude's own 401 at its end, followed by exit 1, counts too: an error result whose
  `api_error_status` is 401, whatever its wording, or a line (or an error result's text) that starts
  with claude's 401 message (`Failed to authenticate. API Error: 401`, as claude 2.1.296 words it in
  S7's B7; `API Error: 401`, `Invalid API key` and `OAuth token has expired` are kept from before B7,
  unmeasured, for plain text without that prefix). That command has ended by itself, and nothing is
  stopped. On claude 2.1.296 a `claude -p` gives up after two retries, so this second sign is the one
  that ends it, in stream-json as in json. With `--output-format json --verbose` claude prints the
  run's messages as one JSON array on one line (S7's B16, on claude 2.1.296): each is read as a line of
  its own would be, if the array is at most 64 KiB. Either way
  `vm exec` exits 5 with an `ai-env:` line saying what it saw, written last on stderr (a later
  SIGTERM, SIGHUP or Ctrl-C keeps the 5; a SIGTERM or SIGHUP during the stop, or any of the three
  during the check, leaves the last output at most 3 s, as a stop does; a stderr nobody reads gets no
  line), audits `credential_rejected`, and never starts the command again; `vm smoke --with-credential`
  records a refused `claude -p` the same way. The rejection is recorded against the sealed container:
  credentialed commands then refuse at once (exit 5, no Touch ID) until a new token is sealed for that
  account, or `creds account use` makes another one active (a refused account is never made active).
  With accounts, the refusal's line names the account and its fix: `claude setup-token` logged in to
  claude.ai as that account, then `ai-env creds account add NAME`. Not `creds setup-token`, which
  seals the active account anew: after a `creds account use` that is another account, whose seal it
  would replace with this one's token. With no account at all, `creds setup-token` is the fix (a chat
  that ran as a refused account says the same in its last line). That record is `state/creds.toml`:
  one that cannot be read refuses them too (exit 5, naming it, since which tokens were refused is
  then unknown), the wrapper's `local-scratch` child then runs
  logged out, and `creds status` and doctor show it as a warning. A refused `--credential-file`
  container with a seal of its own blocks only itself; the sealed setup-token is not affected. A byte
  copy of `setup-token.env` has the sealed token's seal, so its refusal is the sealed token's.
- **Forgetting.** `creds forget` lists, then with `--yes` deletes, `setup-token.env`, `combined.env`,
  every Claude account (`credentials/accounts/` and `state/accounts.toml`) and their backups; `aws.env`
  stays. `creds account forget NAME` deletes one account the same way (its files, its backups, and the
  installed copies when it is the active one, which leaves none active). Neither can revoke a token,
  which Anthropic honours until it is revoked. To retire one: revoke it in the claude.ai account that
  created it, under Settings, then Claude Code (https://claude.ai/settings/claude-code; Anthropic's
  Help Center article 10310342); check that it is refused (a credentialed command such as
  `ai-env vm exec ID --with-credential -- claude -p 'Reply OK'` exits 5 with the
  `ai-env: Anthropic refused the delivered setup-token` line, or `make test-claude` fails on a 401);
  then `ai-env creds forget --yes` (or `ai-env creds account forget NAME --yes` for one account), and
  terminate the VMs `ai-env creds status` lists, which may hold a copy until they are TERMINATED.
- **Touch ID and signals.** Every Touch ID of a credentialed command (the runtime key's too) shows a
  countdown and has a deadline, `[creds].unseal_timeout_s` (default 60, 10–600). A dismissed dialog is 3;
  no answer in time is 5 (`vm exec` names `vm warm` for the token's own prompt, which a warm VM spares);
  Ctrl-C while waiting closes the dialog (130), SIGTERM or SIGHUP too (143). From the first Touch ID on, a
  credentialed `vm exec` (until its command starts) or `vm warm` (to its end) stops at once on any of
  the three, with an `ai-env:` line. `vm exec` then sends nothing. `vm warm` gives its delivery up where
  it stands: the VM is recorded as one that may hold the token before the token leaves, so the line
  says whether it may, as `creds status` does. A `vm warm` stopped while its RunMicrovm is in flight
  first looks for the VM that call may have started, saying so and for how long (up to 60 s; a second
  stop gives the search up and keeps the pending row for `ai-env vm gc`), then names it. Once past
  their first Touch ID, `vm smoke` and the live `lab run` probes end the VMs they started and exit 3 on
  Ctrl-C, 143 on SIGTERM or SIGHUP; the Mac probes `touchid-gui` and `oauth-t1` keep the signals'
  default actions. A signal ignored when ai-env started stays ignored.
- **Exit codes.** A gate refusal is 9, naming its condition and what to run. So is a gate pass older
  than 90 s by the time the VM was ready: nothing was sent (on a re-send, nothing more); run the command
  again. A VM whose shim cannot hold a credential (an image before S7) is 7, and never costs the token a
  Touch ID of its own. No sealed token, or a rejected one, is 5; so is a token sealed anew while the
  command ran (nothing is sent; one sealed anew before its own unseal is refused before its Touch ID),
  and a VM that no longer holds the token when none is in hand (its line says to run the command
  again). A shim whose credential cache stays closed after the VM runs again
  is 8. An unseal only checks that `[creds].key` exists (else 4): a key that did not seal the file
  fails inside age (1), and a credentials file that is not an ai-env container is 5, not 6; `creds status`
  names the key that opens each file. `lab run fd-delivery` and `init-budget` keep the exit code of a
  credential step that fails, as `vm exec` would (a missing key stays 4).

```sh
ai-env creds setup-token        # paste what `claude setup-token` printed (hidden); rebuilds combined.env with one Touch ID
ai-env creds status             # what is sealed, combined.env against its sources, the credential gate's local preconditions,
                                #   a recorded refusal, the Claude accounts, the VMs that may hold the token: no Touch ID
ai-env creds account list       # the Claude accounts, the active one marked: no Touch ID
ai-env creds account add work   # paste what `claude setup-token` printed, logged in as that account (hidden); one Touch ID
ai-env creds account use work   # new chats, moves and credentialed commands take it (no Touch ID); names the live chats still on another
ai-env creds account check      # one turn per account on this Mac's claude, a Touch ID each: 5-hour and weekly usage and their resets
ai-env vm exec ID --with-credential -- claude -p 'Reply with exactly OK' --output-format json
ai-env vm warm ~/work/project   # deliver ahead of time
make test-claude                # T7.2 on this Mac: the token drives the real claude (real model requests)
make s7-smoke                   # three `vm smoke --egress vpc --exec --with-credential` passes: exec_ok and cred_ok true
make test-aws CRED=1            # + live_credential_*: two answers with one delivery, a garbage token refused (exit 5), no internet VM;
                                #   Touch IDs: the test process's, one per answer, two for the garbage token's --credential-file (the runtime key, the file)
```

Debug builds also honour `AI_ENV_BRIDGE_LAB_UNSEAL_TIMEOUT_MS=<n>` here (the wrapper's knob of that
name): every unseal a credentialed `vm` or `lab` command makes (the runtime key alone or with the
token in `combined.env`, the setup-token, a `--credential-file`) then has n ms in place of
`[creds].unseal_timeout_s`, so a test reaches the deadline in a second or two. Like the S4 knobs it
is announced on stderr and marks the `--json` records (`"backend":"sdk+knobs"` against the real
service, whose smoke budgets are then not judged); the Mac probes ignore it, the live Makefile
targets drop it, and release builds compile it out.

### Cursor in a MicroVM (stage S8)

**What happens.** In remote mode a Cursor chat runs in a MicroVM: its turns, tool calls, permission
prompts and interrupts happen in the workspace's VM, as the agent (uid 1000), behind the egress
allowlist, logged in with the sealed setup-token (S7). Cursor still starts `ai-env-claude` from
`claudeCode.claudeProcessWrapper`. For a stream-json session whose working directory is under
`[workspaces].roots` (a chat and Cursor's config probe alike, and any other session Cursor starts
there: the sign-in it runs when you log in with no chat open, and the prompt-suggestion
queries it runs only with `CLAUDE_PROACTIVE_SUGGESTIONS=true` in its own environment), the wrapper
picks the workspace's VM, seeds the workspace into it at the identical absolute path
(the image's agent is `/Users/mike`, as on the Mac), starts claude there and relays its stream (since
S9 without `--session-mirror`: the transcript stays in the VM and in S3, and the Mac keeps a view of it,
see stage S9); the `initialize` answer carries the wrapper's own pid. Everything else
(`auth status`, `mcp add` and every other subcommand, `--version`, a session outside the roots) execs
the bundled claude on the Mac, as in passthrough. Under the roots a remote session fails closed: an exit
code and one `ai-env-claude:` line, never a silent run on the Mac. That holds even when bridge.toml does
not load: the wrapper still reads its mode and roots as plain TOML, and a session under them exits 1
with the error's first line (roots it cannot read, a misspelt `roots` or `path` key included, hold every
session; since S9 (F1) so do a `roots` or `path` key outside any table and a table one typo from
`[workspaces]` or `[[workspace]]`, such as `[worksapces]`, while an unknown `[wrapper]` key, a table one
typo from `[wrapper]` (`[wraper]`) or a `mode` key outside any table leave the mode unreadable, which
counts as remote; a file that cannot be read or is not TOML at all fails every session unless
`AI_ENV_BRIDGE_MODE` names a mode other than `remote`; with no bridge.toml there are no roots). A
workspace has one VM: the config probe and the chats share it, and a reopened chat goes back to the VM
it ran on while that VM lives (since S10 a lost VM moves an open chat to a new one, and a VM near its
wall migrates it: stage S10).
When Cursor closes a chat the wrapper exits within 1.5 s: claude in the VM gets 1.2 s to end by itself
(it takes 0.5 to 1.1 s), then the VM's shim finishes the job (a parked chat whose VM is suspended
closes at once: stage S10).

**Install and switch on.** `make install` puts `ai-env` and `ai-env-claude` in `~/.cargo/bin` (never
point Cursor at a build under `target/`: `cargo clean` would break it). Then, from the installed
`ai-env`, `ai-env wrapper install --write --mode remote` sets Cursor's wrapper as S1 does and
`[wrapper] mode = "remote"` in bridge.toml, backing both files up first; without `--write` it prints
what it would change. The chats Cursor starts from then on run remote; a window reload moves the
chats already open (it restarts them). `ai-env wrapper status` shows the result. `[workspaces].roots`
(and each `[[workspace]] path`) decides which workspaces go remote: keep it narrow while you try it
out. `ai-env doctor` shows the mode,
whether the image new VMs run serves the workspace routes (`workspace_v1`: an image older than S8 needs
`make deploy`) and the `[seed]` caps, and since S9 each workspace's pre-push hook (stage S9) and a
`[!! ]` for each open Cursor window still on another extension than the one installed
(`a Cursor window runs extension V (host pid N, since T); W is installed  <- reload that window`, from
the census: each live extension host's newest row); `ai-env creds status` shows the sealed setup-token
and whether `combined.env` is current.

```sh doc-test
ai-env wrapper install --write --mode remote   # Cursor's wrapper setting and [wrapper] mode = "remote" (backups first)
ai-env wrapper status                          # the setting, the effective mode and roots, the extension Cursor last ran
ai-env doctor                                  # the mode, the image's workspace_v1, the [seed] caps
ai-env creds status                            # the sealed setup-token and combined.env, without a Touch ID
```

**Auto mode.** A chat in a VM may run in Claude's auto mode. You pick it per chat, in the mode menu of
Cursor's Claude window, which offers it with a model that supports it. The setting for new chats,
`claudeCode.initialPermissionMode`, has no value for Auto, and `wrapper install` writes `default`
(Manual). Without that setting, or with it empty, Cursor starts a new chat in the mode you picked last,
Auto included. In auto mode Claude decides by itself which commands are safe, and asks you far less;
where auto mode is available, claude may use the same check in plan mode. A wrong decision can touch all
that a chat in a VM can reach:

- the VM's copy of the project (the files on your Mac change only when you merge its work);
- the tokens and credentials in the project's `.env`, for whatever they open;
- the web hosts of the egress allowlist, through the proxy;
- the data sources and the Docker servers behind the relay.

The mode stays with the chat when it parks and when it moves to a new VM. A repository cannot choose it
for a chat: the repo settings rules (below) refuse a `defaultMode` of `auto`. But they do not read agent
files: one in the repository's `.claude/agents` with `permissionMode: auto` can ask for auto mode for
its own subagent. `bypassPermissions` stays blocked in every VM. Auto mode needs a VM image built from
this version (`make deploy`): in a VM of an older image claude refuses it, and the menu shows it as
turned off in Claude Code settings. A refused mode is not tried again when the chat moves to a new VM:
pick it there again.

**The kill switch.** `AI_ENV_BRIDGE_LOCAL=1` in `claudeCode.environmentVariables` (Cursor's user
settings: a list of name and value pairs) makes the wrapper exec the bundled claude before it reads
anything: plain Cursor on this Mac, no AWS call, no census, no Touch ID. Since S9 it reads one thing
first, the first 4 KiB of the chat file a `--resume` or `--continue` names, and refuses a remote chat's
view (exit 9; stage S9). It is the way out when remote
mode itself is broken. `AI_ENV_BRIDGE_MODE` in the same list overrides `[wrapper].mode` (`passthrough`
or `remote`), and `ai-env wrapper install --write --mode passthrough` switches remote mode off in
bridge.toml. VMs already running stay until they suspend, reach their wall or are terminated.

```json
{
  "claudeCode.environmentVariables": [
    { "name": "AI_ENV_BRIDGE_LOCAL", "value": "1" }
  ]
}
```

**No wrapper at all.** `ai-env wrapper uninstall --write` takes `claudeCode.claudeProcessWrapper` out
of Cursor's settings (backup first; `initialPermissionMode`, `environmentVariables` and bridge.toml
stay; without `--write` it shows what it would remove), and the `undo:` line it prints puts it back:
`ai-env wrapper install --write`, with `--permission-mode` when install would otherwise set
`initialPermissionMode` to another value. The chats Cursor starts after that run in the mode bridge.toml
names, unless Cursor's `environmentVariables` override it (uninstall says so). Cursor reads the
setting each time it starts a process and never restarts a running chat for a settings change, so a
chat keeps the binary it started with. That keeps one chat on this Mac while remote mode serves the
others: take the setting out before a window reload (a restored chat starts its process as soon as it
is restored, before any message), let that chat answer once, then put the setting back without
reloading, and start the chats meant for a MicroVM with New Conversation (the blank chat Cursor
preloaded at the reload is local too). Taking the setting out or putting it back makes every open
Claude view start `auth status --json` and a config probe about 1.5 s later: once the setting is back,
each config probe under the roots asks for a Touch ID, and `auth status`, which runs on this Mac, may
start the prewarm (one more). A local chat goes remote whenever Cursor starts a process for it again:
a window reload, a Cursor or extension-host restart, Reload Claude, closing and reopening its tab,
opening it in a second window, a rewind or fork (a new session), or its process ending (the next
action that needs one starts it again). Since S9 a remote chat's file on this Mac is only its view, and
a reload with the setting out resumes every open chat on this Mac, past the wrapper: close the remote
chats' tabs first (`wrapper uninstall` warns while such views exist; stage S9).
`ai-env wrapper status` shows where the chats Cursor starts next will run: the setting and the
`ai-env-claude` it names, the kill switch and `AI_ENV_BRIDGE_MODE` in Cursor's list, the effective
mode, the roots, whether bridge.toml passes the checks a remote session runs at its start, the
extension version Cursor last ran (from the census, which only the wrapper writes: after a change to
Cursor's settings.json it names none until Cursor has started a process through the wrapper), and since
S9 the one each open Cursor window runs (a window keeps the extension it loaded until it is reloaded).
It cannot see a chat that is already running.

```sh doc-test
ai-env wrapper install --write --mode passthrough   # every chat on this Mac again
ai-env wrapper uninstall --write                    # no wrapper at all: Cursor runs its bundled claude (backup first)
```

**A Touch ID per session (D1).** Every remote wrapper process unseals the runtime key itself: one Touch
ID each for the chat and the prewarm below, and for any other session Cursor starts under the roots:
the sign-in, prompt-suggestion queries when enabled, and Cursor's config probe, which it starts only
when a Claude view asks for its config and no chat claims the request within 0.5 s: after the wrapper
setting is set or cleared, a sign-in or sign-out, or a chat that ended before answering `initialize`.
A new tab's chat launches within tens of milliseconds and answers the request itself (a tab Cursor
restores with a window may launch later, and its launch then stops the probe that started meanwhile),
so a window's first Claude tab asks two (the prewarm's, then its chat's) when the workspace has no VM
to reuse, and every later tab one (a prewarm that stages a new version aside: stage S11). With a current
`combined.env` that one prompt also opens the setup-token for a VM that does not hold it yet (without
one, that is a second prompt). Nothing keeps a key between processes
(S15's daemon is the later fix), so a Cursor reload costs two to four prompts, shown one at a time. The
countdown goes to the wrapper's stderr, and the dialog must be answered within Cursor's 60 s
`initialize` window less 11 s. A dismissed dialog exits 3, with the line
`Touch ID was cancelled: nothing was started; reopen the chat to try again`; no answer in time exits 5,
with the line
`no Touch ID within N s (Cursor's 60 s window): nothing was started; ai-env vm warm prepares the VM ahead`.
Since S10 an open chat that moves to a new VM asks one more, for the setup token alone, in a dialog of
`[creds].unseal_timeout_s` within the move's 180 s (what a dismissal does then: stage S10).
With several Claude accounts each of these prompts opens the active account's token, as
`credentials/setup-token.env` holds it at that moment (`ai-env creds account use NAME` switches it, with
no Touch ID): a new chat, and the next move of an open one, take the switch; a running claude keeps
the account it started with.
When Cursor opens a window it runs `auth status --json`; under the roots the wrapper then starts
`ai-env vm warm WORKSPACE --prewarm` detached, so the VM is running and seeded before the first chat.
`[vm] prewarm_on_auth_status` is `"auto"` (the default: only when the workspace has no VM to reuse),
`"always"` or `"never"`; the prewarm needs the `touchid-gui` probe's `prompted` (a detached process can
show the dialog) and costs a Touch ID of its own. Every setting skips a working directory in no git work
tree (`prewarm:skipped(not_git)` in the census), a pinned VM (`AI_ENV_BRIDGE_VM`: `pinned`),
`[vm] reuse_per_workspace = false` (`reuse_off`) and a `[[workspace]]` with `sole_vm`, whose chats each get a VM of
their own (`sole_vm`), and starts none within 120 s of the last one (`recent`);
a prewarm refused at its prechecks (a workspace a session would refuse) logs `no prewarm: …` in
`logs/ai-env.log`. Fewer prompts: `prewarm_on_auth_status = "never"`, or
`[aws] credentials = "profile:NAME"`, which reads the runtime key from an AWS profile without a prompt
(weaker custody: the key sits in a plain file); a session on a VM that holds the token already then asks
for none. `vm warm` by hand takes the VM's start and the seed out of Cursor's window (in a `[[workspace]]` with
`sole_vm`, stage S13, it is refused: there `ai-env session stage UUID --warm` warms a chat's own VM).

```sh doc-test
ai-env vm warm WORKSPACE   # start or reuse the workspace's VM, seed it, deliver the token (one Touch ID)
```

**Seeding (D2, D3, D7).** Before claude starts, the wrapper seeds the workspace into the VM (the
snapshot is taken beside the Touch ID); `ai-env box seed` and `vm warm` do the same from a terminal. A
seed carries HEAD's commit and tree, on its branch (or detached), and one WIP commit of the uncommitted
changes: tracked edits, staged changes and the untracked files git does not ignore, which the VM checks
out uncommitted, as on the Mac. It never carries the history (the VM's clone is shallow at the seeded
commit: `git log` there starts at it), other branches, tags, the stash, ignored files, submodules or LFS
objects, and the VM's clone has no `origin`. The snapshot is built in a scratch repository under
`state/tmp/`: your index, working tree, stash, refs and objects are never touched. Before a byte leaves
the Mac, every object of the seed (commit messages included) goes through the tripwires; every
`.claude/settings.json` and `.claude/settings.local.json` the VM would check out goes through the repo
settings rules (D8: a `defaultMode` other than `default` or `plan`, `bypassPermissions`, a broad allow
such as `Bash(*)`, a bare `Write`, `Edit` or `WebFetch`, any `mcp__` entry, `hooks`, `apiKeyHelper`, a
command `statusLine`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`, MCP auto-approval,
`additionalDirectories`); and a `.env`, `.env.*` or `*.env` file the WIP adds must be an ai-env
container (`AI_ENV=1`; `*.example`, `*.sample`, `*.template` and `*.dist` pass). A finding is exit 9
naming where it is (the ref and path, or the commit), the rule and the JSON key, never the value.
`[[workspace]] trust_repo_settings = true` turns the settings rules off for that workspace, never the
tripwires. `ai-env box seed --dry-run` shows what a first seed would carry (HEAD's commit and tree and
the WIP, no history), or the findings that refuse it (at most 20 lines: past 20 findings, the first 19
and how many more; identical files are named at one of their paths), with no AWS call and no Touch ID.
It reads no history: the commits an update carries (those since the VM's seed) are scanned when
`box seed`, `vm warm` or a chat builds the update (exit 9, a file named at the commit that brought it).

A workspace that is not a git repository is refused at once, before any Touch ID (exit 9,
`not a git repository: ai-env seeds git workspaces only; AI_ENV_BRIDGE_LOCAL=1 runs Cursor locally`); a
shallow, bare, sparse or partial clone, or a repository without a commit, is exit 1. `[seed]` caps the
WIP at 5000 untracked files and 64 MiB of new bytes, and every file a seed carries at 64 MiB
(`max_blob_mib`, at most 1024): a WIP over a cap, or an uncommitted file over `max_blob_mib`, is exit 9
naming the five largest; a committed one is a finding (`blob-too-large`, exit 9) that neither
`--no-wip` nor `trust_repo_settings` lifts: raise `max_blob_mib`, or take the file out of HEAD (a VM
seeded before the file came still meets it in the commits an update carries, which the dry run does not
show: `ai-env vm terminate ID`). What the wrapper sends inside Cursor's window is capped at 64 MiB
(`wrapper_inline_mib`; above it, seed from a terminal with `vm warm` or `box seed`, up to `max_mib`,
512 MiB).
`[[workspace]] seed_wip = false`, or `box seed --no-wip`, leaves the uncommitted changes on the Mac
(`seed_allow_dirty` is deprecated and ignored).

A VM seeded before is fast-forwarded when its checkout is clean, on the same branch, and its tip is an
ancestor of the commit seeded (your HEAD, or `--branch`'s tip).
Anything else keeps the VM's state (`seed:kept` in the census; `box seed` prints
`the VM keeps its state (dirty): ai-env box fetch shows what changed`, or `ahead`, or `diverged`), and a
VM seeded with uncommitted changes counts as dirty, so it is never fast-forwarded on its own. Then fetch
and merge what the VM did (below) and `ai-env vm terminate ID`: the next chat seeds a fresh VM.
`ai-env box seed --replace` checks out a VM anew only while it is unchanged since its seed.

```sh doc-test
ai-env box seed WORKSPACE --dry-run   # what a first seed carries, or its findings: no AWS call, no Touch ID
ai-env box seed WORKSPACE             # seed, or fast-forward, the workspace's running VM (one Touch ID)
```

**Code out.** After every turn (each `result`) the wrapper fetches in the background: the VM snapshots
its uncommitted files into a `refs/wip/*` ref, and the Mac imports the VM's branches into
`refs/remotes/box/BRANCH` and its snapshots into `refs/remotes/box/wip/*` (the newest 64,
`[seed] keep_wip_refs`). The fetched objects go through the tripwires, the settings rules and
`max_blob_mib` again, and a ref with a finding lands in `refs/remotes/box-quarantine/*` instead. Your
branches, index and working tree are never touched: review the refs with git and merge by hand, and
never push a `box/*` ref (S9's `box review` checks what a push carries, and its pre-push hook refuses
a `box/*` ref; stage S9). A failed fetch goes to the
wrapper's log and the chat carries on. `ai-env box fetch` does the same by hand, from the workspace's
VM or a chat's (by its session id), a suspended one too; a ref with a finding is exit 9. The VM also
snapshots its checkout when it is suspended, never when it is terminated (the disk goes with the VM).

```sh doc-test
ai-env box fetch WORKSPACE --wip   # the VM's commits and a snapshot of its uncommitted files (one Touch ID)
ai-env box fetch UUID --dry-run    # a chat's VM: the refs that would move, nothing fetched
```

```sh
git branch -r --list 'box/*'              # what came back
git log --oneline BRANCH..box/BRANCH      # the VM's commits on your branch
git diff BRANCH...box/BRANCH              # their changes
git merge --ff-only box/BRANCH            # take them (or cherry-pick), then push your branch as usual (S9's hook reviews it)
```

**Picker and resume.** The VM's claude writes the transcript in the VM. Since S9 it stays there and in
S3, and the Mac's `~/.claude/projects/` holds only its view (the last 10 messages) under the workspace's
project name, so Cursor's picker lists the chat as before (stage S9). Reopening it starts a session with
`--resume`: the wrapper takes the VM the chat ran on while it lives, which keeps its copy; on a new VM
(the old one terminated, or past its wall) it seeds the workspace and restores the transcript from S3
before claude starts (since S10 the seed is the old VM's last fetched work, and a reopen near the old
VM's wall moves the chat off it first: stage S10). A chat begun on this Mac goes up the first time it
reopens remote, its transcript and its subagents' files through the tripwires first (see Security): a
finding is exit 9 and none of it is sent. `ai-env session show UUID` shows a chat's VM, spawn, seeded
head and newest fetched snapshot, since S9 where its transcript is kept (`transcript_home`), where it
began (`origin`) and its view, since S10 every VM it ran on (`vms`, with why each started), and since
S12 its name as Cursor shows it, on its second line with where the name came from (`custom` for a
rename, `ai` for the title claude generated). `ai-env session list` ends each chat's line with that
name, and `--title TEXT` keeps the chats whose name holds TEXT, whatever its case (names only, never
ids; stage S12).

```sh doc-test
ai-env session list                         # the chats the wrapper registered, newest first, each one's name last
ai-env session list --title "word memory"   # only the chats whose name holds that text, in any case
ai-env session show UUID                    # one chat's row: its name, VM, spawn, seeded head, newest fetched snapshot
```

**Settings that last (T8.7).** A rule approved with "don't ask again" in a remote chat is written into
the VM's settings (the workspace's `.claude/settings.local.json` there), so the next VM, started from
the image, asks again. The wrapper captures the VM's settings into
`~/.config/ai-env/bridge/quarantine/UUID/settings/` when the session starts (`start.json`) and after
each code-out (`latest.json`), never during the close: a rule approved after a chat's last answer is
missed. Each capture names its VM, and the last capture of each VM the chat ran on is kept: a chat
reopened on a new VM (the old one gone) keeps the old VM's as `latest-ID.json`, so a rule approved
there stays in the diff (settings-sync lists it as `already in the image` once promoted) until
`ai-env session forget UUID` removes the captures.
`ai-env session show UUID --settings-diff` shows the rules added in any of them (and in which VM),
then each VM's other changes, per scope (allow, deny and ask rules removed, `defaultMode`, other keys
by name only, `env` values masked), and writes it to `diff.json` there. Since S9 a turn's capture equal
to its VM's newest one leaves `settings/checked.json` (when, and in which VM), so a chat that changed
nothing reads `no change since the start capture (last checked T in VM ID)`.
`ai-env wrapper settings-sync UUID --rule R` (repeatable, or `--all-safe`) shows how
the rules would go into `image/claude/settings.json` and the settings policy; `--write` makes the change
(backups first), scans the image again and rolls back unless it is clean. It never promotes a broad
allow, anything the repo settings rules refuse, or `defaultMode`. Then build and deploy the image, and
run `ai-env egress check --if-needed` (a new image version needs its check before a credential goes in):
new VMs have the rule.

```sh doc-test
ai-env session show UUID --settings-diff                              # the settings the chat changed in its VMs
ai-env wrapper settings-sync UUID --rule 'Bash(git status)' --write   # into image/claude/settings.json and the policy
```

```sh
make test-docker deploy   # the image with the rule (test-docker builds the zip and stamps it; deploy asks for the deployer's key)
```

**Not supported in a remote chat:**

- IDE tools (diagnostics, open editors, diffs, code execution): their MCP server is on the Mac's loopback;
- `@`-mentions of files that exist only in the VM (the picker lists the Mac's files);
- rewinding (file checkpoints) once the chat moved to another VM: the file history stays where it was made;
- more than one workspace folder: `--add-dir` is stripped (`[wrapper] strip_add_dir`), and only the
  folder the chat starts in is seeded;
- user-scope MCP servers: `claude mcp add` runs on the Mac and edits the Mac's `~/.claude.json` (the
  wrapper says so); the VM has the servers of a committed `.mcp.json` only, plus the image's
  `ai-env-relay` server when the Mac gave the chat a relay session (stage S13, below);
- Chrome MCP (its command is the Mac's wrapper path), claude.ai MCP servers, artifacts, Remote Control
  (a setup-token cannot) and installing system packages;
- a workspace that is not a git repository (exit 9, above).

**Misleading, not bugs** (the extension's own hooks act on the Mac's files):

- after an edit, the diagnostics the extension reports are those of the Mac's copy, which the edit did
  not change;
- autosave saves the Mac's editor buffer only; it never reaches the VM;
- a file link in the chat opens the Mac's copy, which changes only when you merge `box/BRANCH`
  (`box fetch` moves refs, never your working tree);
- the inline diff's baseline is the Mac's file, not the VM's.

**Security:**

- the VM holds the delivered setup-token (S7) and the agent can read it there: an inference-only token,
  good for model requests and nothing else; a suspended VM's snapshot may hold it until the VM is
  TERMINATED (since S10 every parked chat's VM is such a snapshot, claude's copy in it: stage S10);
- the VM reaches the network through the allowlist only (S5: `api.anthropic.com`,
  `platform.claude.com`, `index.crates.io`, `static.crates.io`, and `egress allow` extras), and the
  wrapper sets `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1`,
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` (with `[egress] disable_nonessential`),
  `DISABLE_AUTOUPDATER=1`, `ENABLE_CLAUDEAI_MCP_SERVERS=false` and `CLAUDE_CODE_DISABLE_ARTIFACT=1` for
  claude there;
- of Cursor's environment only the names in `[wrapper] env_forward` and `env_extra` go to the VM; a name
  there that `vm exec --env` refuses (`AWS_*`, a TOKEN, KEY, SECRET or PASSWORD name and the like), a
  proxy variable or `CLAUDE_CODE_PROJECT_DIR_NAME` refuses the session (exit 9, the name named, never a
  value). Since S12 the default `env_forward` also has `CLAUDE_CODE_QUESTION_PREVIEW_FORMAT` and
  `CLAUDE_CODE_SDK_READS_SESSION_STATE`, which the extension sets (with the second, claude reports its
  session state to Cursor, and the chat still parks), while a bridge.toml that sets `env_forward` keeps
  its own list; `CLAUDE_CODE_SDK_HAS_OAUTH_REFRESH` and `CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH` in either
  list refuse the session too (exit 9), because the wrapper answers a remote claude's refreshes with no
  token. Since S13 the default also has `CLAUDE_CODE_EMIT_USER_PROMPT_SUBMIT_HOOK_EVENTS` (with it, Cursor
  shows a prompt hook's start and end); extension 2.1.312's `CLAUDE_CODE_SDK_READS_STARTUP_MARKS` and
  `CLAUDE_CODE_STARTUP_FAILURE_RESULTS` are not forwarded: either makes a claude that fails at its start
  look started (it prints before its `initialize` answer), which costs the restart with the next claude
  (stage S11). Extension 2.1.358 sets eleven more names, and none is forwarded (stage S11's drift rows
  list them). A list that names one of these forwards it anyway; never name
  `CLAUDE_CODE_RESUME_INTERRUPTED_TURN` there: when a chat moves to another VM, claude would go on with the
  cut-off turn by itself while ai-env sends its message again, and the turn could run twice;
- the scans are tripwires, not proofs: a secret in a shape no rule knows, in a tracked or untracked
  file, goes to AWS; `box seed --dry-run` shows what a first seed would carry. A chat's transcript holds
  what its tools printed: since S9 a remote chat's stays in the VM and in S3 (the Mac never receives it
  and keeps only its masked view), and a chat begun on this Mac goes through the same tripwires, with
  its subagents' files, before it is sent: a finding is exit 9 naming `transcript:UUID.jsonl` (or the
  subagent's file), the line and the rule, and none of it is sent; go on with that chat on the Mac
  (`AI_ENV_BRIDGE_LOCAL=1`, the kill switch) or start a new one;
- a VM ref whose name looks like a credential (the scrubber would change it, or a tripwire matches it)
  never reaches your refs, logs or output: since S9 the VM's helper lists it under a stand-in, and the
  Mac keeps it out and counts it without naming it (`N VM ref(s) skipped: a name that looks like a
  credential (not shown)` in `box fetch`, `hidden` in the `codeout_fetch` row, a line in the wrapper's
  log at most every ten minutes); a ref naming no commit (a tree, a blob or a tag) is kept out too and
  counted in a line of its own (`N VM ref(s) skipped: an object that is no commit (a tree, a blob or a
  tag; not shown)`), never named;
- the VM has no `origin` and no push credential: nothing the agent writes reaches a remote before you
  merge it and push it yourself, and since S9 the pre-push hook reviews that push (stage S9).

**Cost and clean-up.** An open chat keeps its VM running, and billed, while it works. Since S10 an idle
one parks after `[vm] park_after_s` and the idle policy then suspends its VM, at most 10 minutes after
its last activity at the defaults (stage S10); with `[vm] park = false`, or on a VM of an older image,
the session's keep-alive holds off the idle policy for as long as the chat stays open, up to the VM's
wall, `[vm] max_duration_s`. When the last chat of a workspace closes, the wrapper suspends its VM
(`[vm] suspend_on_close`); otherwise the idle policy suspends it after `[vm] max_idle_s`, and a
suspended VM is terminated once its suspended time or its wall runs out. The closing suspend fits in
the close's 1.5 s: since S12 one that the close's budget cuts before it is sent (a slow last fetch, a
slow read of the VM's spawns) is audited `skipped` with `budget`, its row written before the wrapper
exits, and the idle policy suspends the VM.
`ai-env vm terminate --all --yes` ends every VM you started; do it at the end of a day, since a snapshot
may hold the token until then.

```sh doc-test
ai-env vm list       # the VMs, their state and the wall time left
ai-env vm gc --yes   # terminate expired VMs and clear stale rows (without --yes: the report only)
```

**Troubleshooting.** What Cursor shows, and what it means:

- `Claude Code process exited with code N. stderr: …`: the end of the wrapper's stderr, whose last
  line is `ai-env-claude: …` naming the fix. N is 1 (bridge.toml, the workspace's repository, a
  seed too large for Cursor's window, or since S9 a `state/infra.toml` that records no transcripts
  bucket, `make infra-status WRITE=1`: the line says which), 2 (`AI_ENV_BRIDGE_VM` is not a MicroVM
  id), 3 (Touch ID dismissed, a move's too), 4 or 6 (the keystore key, or a credentials file:
  `ai-env creds status`), 5 (no Touch ID in time, a move's too, no sealed token or runtime key, or
  Anthropic refused the token), 7 (AWS, or an image older than S8 or S9: the line names what it lacks,
  `make deploy`), 8 (the VM is gone, or its connection stayed lost, and since S10 the chat could not
  move: past `[vm] max_readdress` moves, a pinned VM, or a move that failed at 8 (stage S10); reopen
  the chat from the picker), 9 (a policy refusal:
  a scan finding, not a git repository, `[vm] max_concurrent` (a closed chat's suspended VM counts until
  its suspended time or its wall runs out, and since S10 so does a parked chat's; the line names the
  suspended VMs no open chat holds: `ai-env vm terminate ID` frees a slot; `vm gc --yes` ends only
  expired VMs), the credential gate, a refused environment name, and since S9 a transcript over the
  64 MiB a reopen carries or pulls (run what the line names in a terminal:
  `ai-env session stage UUID --warm`, after `ai-env session migrate-s9 --yes` for an S8 mirror, and
  with `[vm] reuse_per_workspace` set to true first when it is off), a local resume of a remote
  chat's view, or a `--resume` of a chat this Mac has no record of and no copy of (Cursor then shows
  its banner, below)), 143 (stopped before the session started).
- `Subprocess initialization did not complete within 60000ms`: nothing answered `initialize` within
  60 s. The wrapper gives up at 50 s, with an exit and
  `did not start within Cursor's 60 s window (stuck at STEP)`, so this means it hung: the census end
  row's `legs` show the slow step, and `ai-env vm warm WORKSPACE` before the chat takes the VM's start
  and the seed out of the window (`ai-env session stage UUID --warm` in a `sole_vm` workspace, S13). An egress that refuses or cannot reach api.anthropic.com adds about
  20 s to every chat's `initialize`, whatever the legs say (claude retries its managed-settings and
  policy-limits fetches before it answers): `ai-env egress status`.
- `Couldn't load this conversation's saved history, so it can't be continued.`, with a
  `Start a new conversation` link (which opens a new chat holding the last prompt): claude found no
  transcript of the chat it was asked to resume. When the wrapper's stderr ends with
  `refused before any Touch ID: no chat UUID on this Mac (no registry row, no S3 manifest, no transcript or view): nothing to resume; start a new chat`
  (exit 9), this Mac has no record of that chat and no copy of it, so nothing was started: the
  wrapper prints claude's own `No conversation found with session ID: UUID` line first, which is what
  Cursor shows the banner for, and its own line stays the last. Otherwise the VM's claude found no
  transcript of a chat this Mac knows (it has a row or a manifest) that neither S3 nor this Mac
  holds, or the chat's file here is a placeholder view (`Remote chat`) that no record names, of a
  chat no VM or tail holds: one that never had a turn, so there is nothing to send up. See
  `ai-env session show UUID` and the wrapper's log.
- `Nothing to resume for session UUID on channel N; starting a new conversation` (Cursor's Output
  panel): the Mac holds no view of that chat (since S9 its file here is the view: none was written yet,
  or `session gc --remote --yes` or `session forget --purge` removed it): see
  `ai-env session show UUID` and the wrapper's log.

The census records each session twice. The start row notes `mode:remote(config)` (`mode:remote` when
`AI_ENV_BRIDGE_MODE` set it) and, for `auth status`, `prewarm:spawned(PID)` or `prewarm:skipped(WHY)`;
the end row adds `vm`, `vm_how` (started, reused, resumed, pinned), `spawn`, `vm_pid`, `claude`, `legs`
(touchid, select, workspace, gate and spawn, in ms), `init_ms`, `credential` (where the session's
token came from: combined or setup-token for one the wrapper unsealed, with the runtime key's Touch ID
or with one of its own, cached when the wrapper counted on the VM's copy and sent none; a token goes to
the VM only with claude's spawn there, so a start that ended while connecting to the VM can name its
source though nothing was sent, or cached though the VM had lost its copy (exit 5,
`credential not on the VM`): `ai-env creds status` lists the VMs that may hold the token),
`seed` (seeded, updated,
up_to_date, kept), `transcript` (S9: kept on the VM, restored from S3, staged from this Mac, or none),
`mirror_dropped:N` (S9: transcript frames a remote child sent anyway, dropped; only when N is above 0),
`fetch` (the fetches
that succeeded, of those asked for), `close_ms`, `link_drops`, `auth_timers` and `pid_rewrite` (S10
adds the moves' and the parks' parts: stage S10), and for
a session that never started its `step`; a start row refused for a view notes `view_refused:resume` or
`view_refused:continue`. Under `~/.config/ai-env/bridge/`, `logs/wrapper.log` holds the
wrapper's notes and warnings (Cursor never shows them), `logs/ai-env.log` the CLI's, and `audit.jsonl`
the sessions' rows (`session_remote_start`, `session_remote_end`, `session_remote_failed` with its step
and why, `vm_select`, `seed`, `seed_refused`, `codeout_fetch` (S9: with `via`, `codeout` or
`smart-http`), `box_fetch_finding`, `settings_capture`, `settings_sync`, `prewarm`,
`auth_timers_unmeasured`, and S9's `transcript_push`, `transcript_pull`, `transcript_view`,
`transcript_stage`, `transcript_gc`, `transcript_migrate`, `box_review`, `hook_install` and
`drop_transport`, and S10's rows of the moves, the parks and the reaper (stage S10); never a URL or a
transcript byte; the S4 to S7 rows a session
writes carry purpose `session` or `prewarm`). `AI_ENV_BRIDGE_VM=ID` in Cursor's environment pins its
chats to one VM, checked before any Touch ID. `ai-env session drop-transport UUID` closes a running
remote chat's connection from the wrapper's side, and the chat reattaches (part B's check of T8.6).

```sh doc-test
ai-env wrapper census --last 4   # the newest start and end rows
ai-env lab list                  # the probes, touchid-gui among them (the prewarm needs prompted)
```

**The VM's CLAUDE.md.** Every VM starts with this `~/.claude/CLAUDE.md` (`image/claude/CLAUDE.md`):

```text vm-claude-md
# This machine

- You run in a disposable AWS Lambda MicroVM as uid 1000, at the same path as the developer's checkout on their Mac.
- The checkout came from the Mac: the current branch at its HEAD (a shallow clone, without the earlier history), with the developer's uncommitted changes applied but not committed. Do not discard them.
- Commit your own work to the current branch in small steps. After every turn the Mac fetches your commits, and a snapshot of uncommitted files, into refs/remotes/box/*; nothing is pushed, and this clone has no origin.
- The developer's editor shows the Mac's copy of each file, which changes only when they merge your work: name the files you changed.
- IDE tools (diagnostics, open editors, diffs) are not available here.
- Do not install system packages or change the machine's configuration. The network reaches only the Anthropic API, crates.io and the hosts the developer allowed.
- Never write credentials, tokens or keys to disk, into commits, or into command lines.
- The `AI_ENV_JWT_…` lines in the project's `.env` are the developer's tokens for information sources, and the `AI_DOCKER_…` lines the credentials for Docker work; the ai-env and ai-docker tools read them themselves. Leave them as they are, and never print, copy or commit one.
```

Debug builds also honour `AI_ENV_BRIDGE_LAB_TRANSCRIPT=skip`: a resumed remote session's first start
restores no transcript (since S9 from S3; the wrapper's retry always restores), so the CLI's resume
miss, the wrapper's retry and its replay happen live (part B's duplicate probes).
`AI_ENV_BRIDGE_LAB_AGENT_ADDR` (S6) now carries the workspace routes on 8080 and 9418 too. The
wrapper's log records both: the transcript knob as `skip_transcript`, the agent address in the
`LAB KNOBS ACTIVE` line the CLI prints on stderr. S9 adds two: `AI_ENV_BRIDGE_LAB_S3_ADDR` (a loopback
fake S3 at `ip:port`, with the fake API only) and `AI_ENV_BRIDGE_LAB_CODE_TOKEN_MINUTES` (1 to 15: the
minutes of a code-port token, for the live re-mint test). The live Makefile targets drop them all, but
`make test-aws SLOW=1` then sets `AI_ENV_BRIDGE_LAB_CODE_TOKEN_MINUTES=2` for its test process, which
mints the re-mint test's tokens itself (the `vm`, `box` and `session` commands and the chats it runs
drop every lab knob); release builds compile them out.

### Pushes reviewed, transcripts in S3 (stage S9)

**What changes.** What a VM did comes back as S8 brings it, and a review now stands between it and any
push: `ai-env box review` checks what a push would carry, and a pre-push hook runs that review on every
push from the checkout. A remote chat's transcript no longer comes to the Mac at all: claude writes it
in the VM, the VM copies it to S3 after every turn, and the Mac keeps only a view of its last 10
messages, which Cursor's history lists and reopens; a reopened chat is restored from S3 into whichever
VM serves it, with its whole context (one over 64 MiB reopens only on a VM that holds it: the one it
ran on, or the one `ai-env session stage UUID --warm` restored it into). S9's image serves both (its
`/health` names `git_http_v1` and `transcript_s3_v1`): a remote session never reuses a VM of an older
image, and one it cannot do without
(a pinned VM, or one it started of an older image version) is exit 7 naming `make deploy`, as is
`box fetch --smart-http` there. Until `ai-env egress check` passes again after S9's `make deploy` and
`make infra-status WRITE=1`, a remote session stops earlier, at the credential gate: exit 9 before any
Touch ID, since a pass recorded before S9's S3 cases no longer counts (a pinned VM whose recorded caps
show an older image is exit 7 earlier still).

**Review before a push.** `ai-env box review REV` reviews the commits a push of REV would carry: those
REV holds and the bases lack (`--base REV`, repeatable; by default every remote-tracking ref but ai-env's
`refs/remotes/box/*` and `box-quarantine/*`; with none at all, the whole history, which a note says). It
runs the seed's tripwires over every object (blobs, commit messages, path names, a blob over
`[seed] max_blob_mib`), then judges each change at the commit that made it: the repo settings rules (D8)
on the settings files the range brings, and `allow-not-in-policy` for an allow entry that neither the
merge base nor `settings-policy.txt` holds; the dotenv rule; and the Cargo rules, `cargo-lock-removed` (a
commit deleting a `Cargo.lock`, a link put in its place, or a lock gone against the base or against the
tip a forced push replaces), `cargo-lock-source` (a new `source =` that is not crates.io),
`cargo-lock-checksum` (a checksum changed for an unchanged version) and `cargo-config-source` (a source
replacement, a `[patch]`, a `paths` override or an `include` in cargo's configuration; the file an
include names is reviewed as that configuration). A lock emptied of the packages its base pinned counts
as removed, and a lock or a cargo configuration the review's TOML reader cannot read (cargo reads TOML
1.1) is a finding at the file, as is a settings file it cannot read as JSON. A watched file behind a
link (a `Cargo.lock`, `.cargo`, `.claude`, a settings file or a dotenv pointing elsewhere in the tree, a
link the base already holds included) is reviewed where the link leads, under the watched name. Where
git runs the pre-push hook from the work tree (`core.hooksPath` naming a directory of the checkout), any
change on the way to it is a finding too (`pre-push-hook-changed`), and so is a change to a git
configuration file the repository reads from its work tree (an `include.path` to a tracked
`.gitconfig`), which can move `core.hooksPath`. git's replace refs (`refs/replace/*`) never stand in for
what is reviewed: the review reads the objects a push sends. It prints the commits' subjects
(control characters stripped; a subject that trips a rule is withheld, naming the rule), at most 20
finding lines naming the file, the line and the rule, never the value, then `box review: pass` or
`box review: findings` (exit 9). No AWS call, no Touch ID; `--json` prints one document, and each review
is audited (`box_review`).

**The pre-push hook.** `ai-env box hook-install [REPO]` writes a `pre-push` hook where git runs hooks
(`core.hooksPath` honoured), mode 0755, naming this `ai-env` by its absolute path; `--dry-run` prints the
path and the body and writes nothing. From then on every `git push` from that checkout first runs
`ai-env box review --pre-push`: each pushed range is reviewed against the remote's old tip and that
remote's tracking refs (not those when the remote has two or more push URLs: git moves them after the
first), and only a pass lets the push go; a report the hook could not write (a closed pipe) never lets
a finding through. Before it reviews anything it refuses (exit 9)
a push of a ref under `refs/remotes/` or `refs/ai-env/` (a `box/*` ref, any `--mirror` push) and a push
to a remote named `box` or `box-quarantine`. A push to a bare URL is reviewed against the tips it
replaces only, and the URL (git passes it as the remote's name too, credentials and all) is never
printed or audited. The hook fails closed: once the `ai-env` it names is gone, every push is refused
until `ai-env box hook-install` writes it again. It never replaces another hook: `hook-install` then
exits 1 and prints the two lines to put first in that hook, before any `exit` or read of its stdin (they
read the pushed refs once and feed them to the review; the hook's own readers take them the same way,
`printf '%s' "$ai_env_refs" | git lfs pre-push "$@"`); a hook of ours naming another `ai-env`, or no
longer executable, is written again. A hook in the work tree, or a git configuration file
there that can move it, gets a warning (a merged or checked-out commit can replace it, and committing
such a change is itself a review finding).
`ai-env doctor` has a row per workspace: `[ok ]` installed; `[!! ]` missing, another hook or not
executable, each with its fix, or in the work tree (the warning above, with no fix to run).
`box fetch` names a workspace without the hook once.
The hook is a control, not a wall: `git push --no-verify`, a push from another clone and a hook git does
not run all go out unreviewed, and the tripwires are tripwires, not proofs.

```sh doc-test
ai-env box review BRANCH            # what a push of BRANCH would carry: no AWS call, no Touch ID (exit 9 on a finding)
ai-env box hook-install WORKSPACE   # the pre-push hook: every push from the checkout is reviewed first
```

**Fetching through git smart-HTTP.** `ai-env box fetch --smart-http` fetches over git's smart-HTTP
protocol (version 2, upload-pack only) through the MicroVM endpoint, in place of `POST /codeout`. The
client is ai-env's own, over its own HTTPS (TLS 1.3, Amazon roots, no proxy, no redirects, a refused
token minted again once), so no token ever enters a git process; in the VM `git http-backend` runs as
the agent behind two literal routes (the advertisement and upload-pack), and a push to the VM
(receive-pack) is 403 before anything starts. It lists the VM's `HEAD`,
branches, `refs/wip/*` and seed snapshot, and asks only for what the Mac lacks; what comes back goes
through S8's import unchanged (the scans, `box/*` or `box-quarantine/*`, one transaction), no tag ever
reaches the Mac, and a ref with a credential-shaped name or naming no commit is left out and counted. It
is opt-in: the per-turn fetch stays on `/codeout`, and `--smart-http --wip` is exit 2 (the snapshot is
`/codeout`'s). An answer in protocol v0 is exit 1 naming the `protocol-v2` probe
(`ai-env lab run protocol-v2`; `chunked-put` records what the endpoint does with a chunked body).
`--dry-run` lists the refs only, and neither dry run records a token on the VM's row.

**Transcripts in S3, never on the Mac.** In remote mode the Mac no longer receives a chat's transcript:
claude in the VM runs without `--session-mirror`, and a mirror frame that arrives anyway is dropped and
counted. After each turn, beside the code-out, the wrapper syncs the chat: the VM pushes what its
transcript gained, and its subagents' files, to S3 through URLs the Mac presigns for one object each
(300 s, with the length, the sha256 and `If-None-Match: *` signed: every object is written once, checked,
and never overwritten). The Mac records the parts in `state/transcripts/UUID/manifest.toml`, then writes
the chat's view; it never reads an object back. No transcript URL is printed, logged or audited: each
travels to the VM in a request body behind the session bearer, and there curl runs as uid 999
(`ai-env-net`) with the URL on its fd 3, out of the agent's reach. `ai-env session sync UUID` syncs one
chat now (one Touch ID). Before this Mac ends a running VM (`vm terminate`, `vm gc --yes`) it syncs the
chats it holds (at most 60 s for them all; `[vm] auto_gc` does the same); a suspended one is ended as it
is, never woken: what a turn added after the last sync went up at its `/suspend` (since S10 a line
written after that push goes up too, through the next tail of a chain: stage S10). What a turn adds
after the last sync goes up from the VM itself at `/suspend` or `/terminate`, through a URL signed ahead
for an hour, without the length or the sha256 it cannot know (the main transcript only: a subagent's
file changed after the last sync is lost). That URL is handed as soon as the chat has its id and again
before each turn (since S10 at every unpark too, and the VM keeps it until S3 has answered its push),
so a chat closed before its first sync still goes up whole; until that sync its view is a
placeholder (`Remote chat`) that Cursor lists and reopens. A chat whose subagent and tool files pass 256
files or 256 MiB is synced without them (said once); a file synced once is never dropped from S3 by a
later sync.
Reopening a chat restores it beside the seed: on the VM it ran on, which holds it (`transcript:kept`),
else from S3 into the new VM (`restored`, at most 64 MiB: big chats below), every part checked before the file is renamed into place (a
part that fails leaves the VM's copy as it was). Its subagents' files follow once claude has started,
outside the reopen's time limit; one the VM holds newer than S3's copy is kept. The store is the bucket `ai-env-transcripts-ACCOUNT`
(versioned, encrypted, public access blocked, TLS only, objects under `v1/UUID/`); old versions expire
after 30 days and unfinished uploads after a day, but a current transcript stays until
`session gc --remote --yes` or `session forget --purge` removes it, and `make destroy` deletes the
bucket.

**The view.** The chat's file under `~/.claude/projects/` is its view: the last 10 messages (a user
prompt, or one assistant reply collapsed into one entry; `[transcript] view_messages`, 1 to 50), built in
the VM from the transcript's tail. It carries text only: a tool call reads `[tool: NAME]`, an image
`[image]`, and thinking, tool results, sidechains and subagents are left out. The Mac checks the VM's
answer strictly (an unknown key refuses the whole view, and the old one stays), passes every block, the
title and the branch through the session's tripwires (a block with a hit reads
`[ai-env: masked, rule RULE]`; a title or a branch with one is left out), sets the session and the
paths itself (an id or a time it cannot take is made anew), and writes the file atomically, keeping
Cursor's own `custom-title` lines.
Every line it writes starts with `{"aiEnvView":1,` (Cursor's `custom-title` lines, kept after them, do
not), so the first line alone tells a view from a transcript. Cursor lists the chat from it and shows
where it ended; the model, resumed in a VM, has it all.

**A view never resumes on the Mac.** A `--resume` or `--continue` of a view exits 9 on every route but
the remote one (passthrough, a session outside the roots, the local pump modes), and under the kill
switch too, which reads the first 4 KiB of that one file and nothing else (no config, no census):
`this chat's transcript is kept in S3; the file here is its view (the last messages only) and cannot be resumed on this Mac: reopen it with remote mode on, or start a new chat`.
Cursor's fork of a remote chat is a view too, refused the same way off the remote route; on the
remote route its first start sends it up (forks made in Cursor, below).
Two runs never pass through the wrapper and would load a view as if it were the chat: a terminal's
`claude -c` or `claude --resume`, and Cursor's own claude while the wrapper is off. A window reload with
the wrapper off (`wrapper uninstall --write`, the reload, `install --write`, as under "No wrapper at
all") resumes every open chat on this Mac, so close the remote chats' tabs first;
`ai-env wrapper uninstall` says so while views exist:
`N remote chats keep only their view under DIR: with the wrapper off, Cursor resumes an open one on this Mac; close their tabs first`.

**Chats begun on the Mac.** A chat begun on this Mac goes up the first time it reopens remote: its
transcript and its subagents' files are scanned (a finding is exit 9 naming the file, the line and the
rule, and nothing is sent), sent to S3 by the Mac (`transcript:staged`), then moved to
`state/transcripts/UUID/origin/` and replaced by the view. A reopen carries up to 64 MiB inline; a larger
chat is refused before any Touch ID, exit 9:
`the chat's transcript is SIZE (over the 64 MiB a reopen carries inline): run ai-env session stage UUID --warm in a terminal, then reopen the chat`.
`ai-env session stage UUID` stages a chat of up to 4 GiB (what a restore pulls; since S11 4 GiB a
file and 16 GiB in all, each file gzipped: stage S11) from a terminal (one
Touch ID): scanned first, then a multipart upload (64 MiB parts, 8 at a time, a sha256 each; since
S10 a part is held to its progress, not to a timeout of the whole (stage S10), and a part that gets no
answer, or S3's 500 or 503, goes again, 3 tries at most) that resumes where a cut left it, never
sending again an object S3 holds; `--warm` then runs `ai-env vm warm`
on the chat's workspace (its own Touch ID), so the VM is up and seeded, and restores the chat from S3
into that VM (no Touch ID of its own), where its reopen keeps it (below). Before anything is sent it
refuses (exit 9) a chat whose transcript records a cwd outside `bridge.toml`'s roots or in no git
repository, which could never reopen once its file is a view (and exit 1 when it records none); a chat
that went on here after a cut stage is refused (exit 1)
and left as it is, the message naming the way out. The original stays under `origin/` until
`session forget UUID --purge`; there is no way back to a local chat, which would lose the VM's turns.

**Forks made in Cursor.** Cursor's `Fork conversation from here` builds the fork on this Mac from the
lines this Mac holds of the chat, and opens it as a `--resume` of a new id that no registry row names.
For a remote chat those lines are its view, so the fork is a copy of the view, and its lines keep the
view's mark. Its first start asks the VM and S3 first: a view no record names goes up only when
neither holds the chat it stands for, so the view of a chat forgotten before its first sync
(`session forget` without `--purge`) never replaces the VM's transcript, and a placeholder view
(`Remote chat`, a chat that never had a turn) stands for no chat at all. Then it sends the fork's
copy up as a chat begun here (the tripwires, the 64 MiB cap, `transcript:staged`, its view left in
its place, keeping the fork's name) and restores it into the VM. There it goes on as a new chat,
with its own access id and none of the forked chat's relay approvals. Its context is what the fork's
tab shows: the view's last messages (`[transcript] view_messages`), as text, with tools as
`[tool: NAME]` and no tool output. The extension forks only from a message the view holds. A
`--resume` of a chat this Mac has no record of (no registry row, no S3 manifest) and no copy of is
refused before any Touch ID, with exit 9:
`refused before any Touch ID: no chat UUID on this Mac (no registry row, no S3 manifest, no transcript or view): nothing to resume; start a new chat`.
Before that line the wrapper prints claude's own `No conversation found with session ID: UUID`, so
Cursor shows its `Couldn't load this conversation's saved history` banner, whose
`Start a new conversation` link opens a new chat.

**Big chats.** Inside Cursor's window a reopen pulls at most 64 MiB of a chat's transcript from S3, its
parts and its last tail together: at the proxy's 4 to 16 MB/s a GiB takes minutes. A larger chat reopens
from a VM that holds it already (`transcript:kept`); any other reopen of it is refused before any pull,
exit 9:
`the chat's transcript in S3 is SIZE, over the 64 MiB a reopen pulls inline: run ai-env session stage UUID --warm in a terminal, then reopen the chat`.
The refusal comes before any Touch ID when what S3 committed is already over 64 MiB, no
`AI_ENV_BRIDGE_VM` pin is set and the reopen would start a new VM, which holds nothing: no VM row of
the chat's workspace is anything but terminated, or `[vm] reuse_per_workspace` is off (then the line
says `…, and [vm] reuse_per_workspace is off: set it to true, run ai-env session stage UUID --warm …`).
Otherwise it comes after the Touch ID, once the VM the reopen took shows it does not hold the chat (a
last tail can take a chat past 64 MiB too).
`ai-env session stage UUID --warm` makes such a chat ready: it warms the chat's workspace, then restores
the chat from S3 into that VM with no time limit, whatever its size (a `transcript_pull` row with its
bytes and ms; `--json` adds `restore`: the VM, the outcome, the bytes, the ms). Run again it pulls
nothing (`kept`). A chat begun on a VM takes `--warm` too: S3 holds it already, so nothing is staged,
and its registry row's cwd names the workspace. Reopen the chat while that VM lives (a suspended one is
resumed): once it ends, by its wall or `vm terminate`, the copy goes with it and the chat needs
`--warm` again. A reopen takes that VM only with `[vm] reuse_per_workspace` on and no
`AI_ENV_BRIDGE_VM` pin to another VM.

**S8's mirrors.** A remote chat from before S9 still has its mirror on this Mac.
`ai-env session migrate-s9 --yes` moves each into S3 and leaves its view: synced from its VM while that
runs S9's image (`transcript_s3_v1`), else uploaded from the scanned mirror, the view then built on the
Mac. A gone VM's mirror with a
finding is not uploaded: its view is built on the Mac (the hit masked), the mirror moves to `origin/`,
and the exit is 9 at the end, naming `session forget UUID --purge`. Without `--yes` it lists them, with
no AWS call and no Touch ID. A chat reopened before that goes up as one begun on this Mac when its
mirror is at most 64 MiB; a larger one is refused, naming `ai-env session migrate-s9 --yes`, then
`ai-env session stage UUID --warm` (once in S3 it is a big chat, above).

**Clean-up.** `ai-env session gc --remote --yes` removes the S3 transcripts of chats closed more than 90
days ago (`--older-than DAYS`), then their manifests and views; a Mac-begun chat's original stays. A
chat whose upload or first sync was cut before its manifest counts too, by the age of what it left in
`state/transcripts/`. Without `--yes` it lists them from this Mac's state (no AWS call, no Touch ID).
`ai-env session forget UUID --purge` also deletes one chat's S3 objects, its manifest, its original
under `state/transcripts/` and its view, after S8's checks (never while the chat runs); since S10 it
takes several ids, checks every one before it removes anything, and purges them all with one Touch ID
(stage S10). Since S12 the purge deletes up to 1000 objects a request (DeleteObjects, its body's SHA-256
signed), sends again only the keys S3 refused for a moment, and lists the chat's prefix again until it
is empty, three listings at most; an object it could not delete ends the command with exit 7, naming
the first, and keeps the chat's manifest and state, so the command can run again (stage S12).

```sh doc-test
ai-env session gc --remote --yes   # the S3 transcripts of chats closed over 90 days ago (without --yes: the list, no Touch ID)
ai-env session migrate-s9 --yes    # S8's mirrored transcripts into S3, their views left (without --yes: the list)
```

**S3 through the proxy.** A VM reaches S3 as it reaches everything, through squid, whose allowlist now
holds one AWS host, `ai-env-transcripts-ACCOUNT.s3.eu-central-1.amazonaws.com`, in the stack's own
`allow` list (never an extra). On its own, a tunnel to that host could still reach any bucket: a request
inside it may name another bucket, by its host or by its path (domain fronting), signed by any key the
agent can get, such as the execution role's, which IMDS hands it. So S3 is reached through a gateway
endpoint on the proxy's route table only (never the VMs'), whose policy admits our bucket's `v1/*` for
the runtime user of our account alone (and the AL2023 repositories the proxy's own `dnf` reads), and the
bucket's policy denies reads and the VM's writes from outside that endpoint, the Mac's writes through
it, and every other principal. `ai-env egress allow` still refuses every AWS service host (exit 9).
`egress status` checks the endpoint (exactly one for S3, on the proxy's route table, its policy as
deployed; a stack with the messenger has a second one, for DynamoDB, held to the same)
and the bucket (versioning, encryption, ownership, the public access block, its policy), and takes the
bucket's host in `allow` and no other AWS host. `egress check` adds seven cases (34 in all; S13's two
make 36): our
bucket's PUT and GET through the proxy must pass (the GET's 200 proves the endpoint, since the bucket
refuses reads outside it), and these must be refused: a public object of another bucket asked through
our host, by name and path-style; a key outside `v1/`; the VM's own IMDS credentials
(`recorded:no_role` without an execution role); another S3 host; S3 without the proxy. Run it again
after S9's deploy: its record notes the rule it was judged by (`egress_rule = 1`; S13's is 2). A pass
recorded before these cases (rule 0) counts neither for the credential gate nor for
`ai-env egress check --if-needed`, which runs the check again and says why.

**Also in S9.** `make test-cursor` needs `SINCE` (the step's start, taken with
`date -u +%Y-%m-%dT%H:%M:%SZ` before it, or `SINCE=all`): without it, exit 2 before cargo. doctor and
`wrapper status` name each open Cursor window still on another extension than the one installed, and
`infra pin --check-bundle` notes it beside its verdict; a session's settings diff can say
`no change since the start capture`; and F1 makes a mistyped bridge.toml fail remote mode closed (stage
S8 has the details). `ai-env-claude` exits 2 with its usage for a first argument that is empty, starts
with `-` (`--version`, `-V`, `--help` or `-h` alone still print and exit 0) or is a bare name other than
`claude` (CUSTODY-4: `ai-env-claude help` never runs the Mac's
claude), before any config read or census row; under the kill switch the first argument is still
exec'd as it is.

### Chats move to a new VM, idle chats park (stage S10)

**What changes.** A remote chat now outlives its VM. A lost VM (terminated, or no longer answering)
moves the chat to a new VM, with one Touch ID for the setup token and a note in the chat; a claude lost
on a VM that still runs restarts there, with no Touch ID while that VM holds the token; either way the
message the loss interrupted is sent again. Before its VM reaches the 8-hour wall a chat migrates to a
new VM between turns, with one Touch ID, and `ai-env session migrate UUID` does the same on demand. An
idle chat parks: the wrapper goes silent, the platform suspends the VM, and the next message resumes
it, with no Touch ID. None of it ends the chat Cursor runs: it keeps its process, its session and its
history. Moves work on S9's image too; parking needs S10's (its `/health` names `park_v1`): a chat on
an older VM never parks (`park:off(no_cap)` in the census) and keeps S8's keep-alive.

**A lost VM.** What ended the link decides, never a message's text:

- the VM was terminated (`vm terminate`, its wall, the platform) or is gone: the chat moves to a new
  VM once the old one is TERMINATED (at most 15 s), so the transcript's last tail, which a VM pushes as
  it ends, is in S3 before the restore;
- the VM stopped answering (its reconnect budget, 300 s, ran out: the shim down, the endpoint
  throttling): it moves too, once the old VM was synced (best effort, at most 10 s) and terminated
  (`vm_terminate` with `by` `readdress`), so that one no longer counts against `[vm] max_concurrent`;
- claude's spawn is gone, or a reattach found a replay gap, on a VM that still runs: claude restarts
  there (below);
- anything else (a newer client took the session, a refused hello or token) ends the chat as in S9,
  and so does any loss of a chat that is closing, or of a session that keeps no transcript.

The move asks its Touch ID at once, while it picks the VM: the workspace's other VM when one can be
reused (never the lost one), else a new one. The new VM gets the lost VM's work as this Mac last
fetched it (the branch, its commits and the snapshot of its uncommitted files at the last turn's end);
this Mac's checkout instead when that VM had nothing of its own (its last fetched head in this Mac's
history, no uncommitted files), and also, with a note, when nothing was ever fetched from it. Then
the transcript comes from S3, and claude starts with `--resume`, cut just before the interrupted
message when the transcript holds it (`--resume-session-at`); the message is sent again, and its turn
runs again from the prompt. A permission prompt left open is withdrawn (Cursor dismisses it, and the
turn asks again), and an interrupt you sent goes again after the message. The chat shows a note, a
line Cursor renders that never reaches claude or the transcript (wrapper.log keeps a copy):

`ai-env: this chat's VM ID was lost (it was terminated); moving the chat to a new VM (Touch ID for the setup token); the interrupted message is sent again; files are as of the last turn's end`

(`it stopped answering` for a VM that did), then, once claude runs on the new VM:

`ai-env: the chat continues on ID; background tasks and MCP servers did not survive the move`

A loss with no turn in flight waits for your next message, so you are there for the Touch ID; the
chat's row says `detached` meanwhile, and the note reads:

`ai-env: this chat's VM ID was lost (it was terminated); the chat moves to a new VM with your next message (Touch ID for the setup token)`

A loss mid-turn, or before Cursor's `initialize` was answered, moves at once. A move loses what the
lost VM did after its last turn's end (an edit made after the last answer, which no fetch took), the
interrupted turn's partial work (it runs again), background tasks, MCP servers and the old VM's file
history (no rewind across a move). It also misses a branch switch or a HEAD move that made no new
object (`git checkout -b topic`, a reset to a commit this Mac already has): the turn's fetch finds
nothing new, so this Mac keeps the record of the fetch before, and the new VM gets that fetch's branch
and HEAD (no commit is lost). Since S11 a VM of image 13.0 answers such a fetch with its manifest
alone, and the record follows the switch (F1, stage S11); an older VM still misses it. What was fetched stays under
`refs/remotes/box/*`, as before.

`[vm] max_readdress` (3; 0 to 10) bounds the moves after a lost link in one wrapper process, to a new
VM and on the same one (a migration counts none). With 0 a lost VM ends the chat as in S9 (exit 8);
past the limit it ends with exit 8 and:

`lost the VM ID after 3 moves in this session ([vm] max_readdress): reopen the chat from the picker`

A move has 180 s to get claude running (one that starts before Cursor's `initialize` was answered
keeps the start's 50 s). One that fails ends the chat with the exit of what failed (3 a dismissed
Touch ID, 5 none in time, 7 to 9 the new VM, its seed, the restore or the spawn) and this line, the
failure's own in the middle:

`the chat's VM ID was lost (it was terminated); moving the chat to a new VM failed: …; reopen the chat from the picker`

One loss is one move and at most one new VM: a VM lost twice makes two. A chat pinned to a VM
(`AI_ENV_BRIDGE_VM`) never moves off it: a lost VM ends it as in S9, and only a restart on the pinned
VM runs. Several chats on one lost VM move each with its own Touch ID, to one new VM when they can: a
VM whose checkout changed since its seed (another chat's) keeps it as it is (`seed:kept`,
`another chat moved here first`).

**A lost claude on a live VM.** A replay gap, or a gone spawn (a reattach found it ended, or its detach
grace ran out while the link was down), on a VM that still runs: the wrapper stops what is left of that
claude and starts it again there, cut and sent again as above:

`ai-env: this chat's claude on ID was lost (its spawn is gone); restarting it there; the interrupted message is sent again`

(`a replay gap` for a gap; with no turn in flight it waits:
`ai-env: this chat's claude on ID was lost (its spawn is gone); it restarts there with your next message`).
It asks no Touch ID while the VM holds the token (`touchid` `cached`); every suspend and resume empties
the VM's copy (S7), so a restart after a park asks one. It moves to a new VM instead, with that move's
Touch ID, when the VM no longer runs, when the gapped claude does not stop within 3 s, or when the chat
has had no answer yet (it starts again under its session id, `--session-id`, which needs a VM without
that chat's file).

**Migration before the wall.** A VM lives at most `[vm] max_duration_s` (8 hours), running and
suspended together. After an answer, when the chat's VM has less than `[vm] migrate_before_wall_s` left
(1200 s), the wrapper prepares a new VM while the chat goes on:

`ai-env: moving the chat off ID (its 8-hour wall): Touch ID for the setup token; the chat goes on meanwhile`

That one Touch ID, the new VM (never the old one), the credential gate and the token's delivery run in
the background, and the prepared VM is kept running for up to 15 minutes. At the next quiet point (no
message in flight, no prompt open either way) the wrapper switches: the old claude ends, the old VM's
work is fetched with its uncommitted files and the chat synced to S3, the new VM is seeded from that and
the transcript restored, and claude resumes there with nothing sent again (`the chat continues on ID`,
as above). The old VM is synced and terminated afterwards (`vm_terminate` with `by` `migrate`) unless
another chat's claude still runs there; until it ends, no new chat reuses it.

A dismissed or unanswered Touch ID keeps the chat where it is and asks again after the next turn:

`ai-env: the chat stays on ID (no Touch ID in time); it tries again after the next turn`

A new VM that cannot be prepared for another reason (`[vm] max_concurrent` reached, the gate), or a
second switch that fell back, ends wall migrations in that wrapper process (the note then ends
`it moves when the VM reaches its wall`): the wall is the backstop, and the chat then moves as from a
lost VM. A switch that fails after the old claude stopped restarts claude on the old VM (one more Touch
ID when a suspend emptied that VM's copy of the token). A pinned chat never migrates.
`migrate_before_wall_s = 0`, or one at or above `max_duration_s`, turns migration off; 1 to 59 is
refused, and a value over half of `max_duration_s` puts a line in wrapper.log: a VM would migrate in
the first half of its life.

With migration on, reopening a chat whose VM is within `migrate_before_wall_s` of its wall moves the
chat before it starts: a new VM, never the old one, seeded from a fetch of the old one run beside the
new VM's start (from its last fetch when too little of Cursor's 60 s window is left), the chat synced
there too; the old VM is terminated afterwards (`carried:migrate` in the census). A reopen whose VM is
gone, or past its wall, starts on a new VM seeded from that VM's last fetch (`carried:readdress`).
Both stay within the reopen's own start and its usual Touch IDs, and count no move against
`[vm] max_readdress`. For a chat over the 64 MiB a reopen pulls inline, a VM near its wall no longer
counts as one that holds it (stage S9's big chats: `ai-env session stage UUID --warm` first).

**Moving a chat on demand.** `ai-env session migrate UUID` moves a remote chat to a new VM now,
whatever its wall:

- with the chat open (its wrapper runs, an S10 one), the command leaves a request
  (`state/sessions/UUID.migrate.json`) and signals the wrapper (SIGUSR1), which prepares the new VM at
  once (its Touch ID, shown by the wrapper) and switches at the chat's next quiet point, as above; the
  command waits for the answer, at most 300 s;
- with the chat closed, the command moves it itself, with one Touch ID, the runtime key's alone (the
  chat's next reopen delivers the token): the old VM resumed, fetched and synced (its last fetch when
  it is gone), a new VM, the seed and the restore with no time limit, the chat's row pointed at the new
  VM (its `vms` gain `migrate:command`), and the old VM terminated, synced first, unless another chat's
  claude still runs there. Meanwhile a reopen of the chat exits 1
  (`session UUID is being moved to a new VM (pid N): reopen it in a minute`), and `session forget`
  refuses it.

It prints `session UUID: moved from ID to ID (live)` (or `offline`), and with `--json` one document
(`session`, `outcome`, `how`, `from_vm`, `to_vm`, `ms`, `code`). Before any Touch ID it refuses a chat
on this Mac (exit 9, `session UUID runs on this Mac: there is no VM to move it from`), an unknown chat
or one with no VM (exit 1), a move another command asked in the last minute (exit 1,
`a move of session UUID was asked N s ago (pid N): wait for it`), and an open chat whose wrapper
predates S10, which SIGUSR1 would end (exit 1,
`session UUID's wrapper (pid N) predates S10: close the chat and reopen it, then run ai-env session migrate again`).
Its exits: 0 moved; 1 refused (another move under way, the chat closing, a pinned chat), given up
(the prepared VM's hold ran out, a loss moved the chat first, the chat closed), or no answer within
300 s (the wrapper may still move it at the chat's next quiet point); 3 or 5 the Touch ID (dismissed,
or none in time); 7 AWS; 8 the wrapper exited before it answered; 9 a policy refusal (the credential
gate). Migration off does not stop it, and it is the way out of a move whose seed was too large for its
window (exit 9, naming it).

**Parking.** After `[vm] park_after_s` of quiet (unset: `[vm] max_idle_s`, 300 s) a chat parks: no
message in flight, or only a permission prompt waiting for your answer; no line either way; claude's
own output quiet; the turn's fetch and sync done. The wrapper asks the VM's shim to park claude, then
stops its pings and its keep-alive, and the platform suspends the VM about `max_idle_s` later, with
claude in it as it was. The next message, or the prompt's answer, unparks it: the wrapper reconnects
(the endpoint resumes a suspended VM) and hands the line on, with no Touch ID (the runtime key is in its
memory, and claude kept its token in its own). Several chats on one VM each park on their own, and the
VM suspends only once all are silent. `ai-env session list` shows a parked chat as `parked`.

The shim refuses a park while the chat's processes are at work: more than 300 ms of CPU in a 10 s
sample, a process running (one the agent detached included) or any stdio, within the last 30 s, or a
call to the relay (stage S13) open now or within the last 90 s; the wrapper asks again after
`park_after_s`. A build or a test run therefore keeps its VM up and finishes. So does a program that
waits for a Docker job over the relay, as ai-docker's client does with one call after another, at most
60 s apart; a VM of an image older than this rule still parks under it. What else waits quietly is
frozen with the VM and goes on only when it resumes: a timer, a `sleep`, a server, a job waiting on
any other connection.

**What a long wait costs.** While a program waits over the relay, its VM runs and is billed as for a
local build: about $0.16 an hour at S10's rates and the image's baseline, $1.30 for 8 hours. A wait
that never ends keeps its VM up, at most until the VM's wall: stop the command, or close the chat.
Three things cut a wait short, while the job on the Docker server goes its own way:

- its agent token ends, 1, 8 or 24 hours or 7 days after you minted it: mint one that outlives the job;
- the VM nears its 8-hour wall: the chat moves to a new one and leaves behind the commands that ran in
  the background, the wait among them;
- the Mac sleeps and sends no pings, so the platform suspends the VM `[vm] max_idle_s` later, with the
  wait in it.

A suspend under a working chat (`ai-env vm suspend ID`) no longer ends it after
`[transport].suspend_wait_s`: the chat waits for your next message, which resumes the VM. Closing a
parked chat whose VM is suspended returns at once and wakes nothing (`close_parked:1`): its claude
stays parked in the VM's snapshot until the next chat started on that VM ends it, or the VM ends. A
parked chat whose VM ended meanwhile (its wall, `[vm] suspended_s`, `vm terminate`) moves to a new VM
at its next message, as from any lost VM. `[vm] park = false` keeps S8's keep-alive: an open chat's VM
never idles, and a suspend under it waits `[transport].suspend_wait_s`, then exits 8, as `vm exec` and
`vm attach` do.

**The setup token in a parked VM.** A parked chat's VM is suspended with claude, and with the setup
token in claude's memory, in its snapshot. That is S7's accepted invariant (a VM given the token may
hold it until it is TERMINATED), now the everyday case. The shim's own copy is still dropped at
`/suspend`, which is why a restart after a park asks a Touch ID where an unpark asks none.
`ai-env creds status` lists the VMs that may hold the token, and `ai-env vm terminate --all --yes` at
the end of a day ends them.

**Bounds and clean-up.** A parked chat's VM runs at most `park_after_s + max_idle_s` after the chat's
last activity (10 minutes at the defaults), then sits suspended (its snapshot kept, nothing running)
until the next message, `[vm] suspended_s` or the wall, whichever comes first. A suspended VM still
counts against `[vm] max_concurrent`, and the refusal names the ones no open chat holds:

`3 VMs already run ([vm].max_concurrent, suspended ones included): parked with no open chat: ID; ai-env vm terminate ID frees a slot, then reopen the chat`

(`ID (+N more)` when there are more). Each chat's wrapper reconciles the registry 10 s after its start,
at most every 15 minutes across them all: a VM row whose VM the platform ended is marked terminated,
old terminated rows go, and a session row whose VM is gone and whose wrapper is dead is closed; it
never terminates a VM and never asks a Touch ID (`vm_gc_reconcile`). `ai-env vm list` (without
`--json`), `vm run` and `vm smoke` run the same reconcile every time. Before claude starts on a VM (a
reopen, a move), the wrapper ends that chat's claude left by a wrapper that is gone (`leftover`) and
every parked claude whose wrapper is gone (`orphan`), within 2 s each (`session_reap`): two claudes
never share one transcript. A leftover that does not stop fails the start, exit 8
(`this chat's claude from an earlier wrapper (spawn UUID) did not stop on ID`).

**The keys** of bridge.toml's `[vm]`, at their defaults:

```toml
[vm]
max_readdress = 3            # 0..=10; 0: a lost VM exits 8 as in S9
park = true                  # false: never park (S8's keep-alive)
# park_after_s = 300         # 30..=3600; unset: max_idle_s
migrate_before_wall_s = 1200 # 0, or max_duration_s or more: no migration; 1 to 59 refused
```

A value out of its range fails every `vm` and `lab` command, a remote chat's start (exit 1) and doctor's
`[vm]` row, naming the key. An S9 build refuses a bridge.toml that sets `max_readdress`, `park` or
`park_after_s` (it reads `migrate_before_wall_s`, which S9 uses only to stop reusing a VM near its
wall): take those out before going back.

**The Claude account a chat runs as.** Every start of claude takes the active Claude account at that
moment, the one `credentials/setup-token.env` holds (`ai-env creds account use NAME` installs one, with
no Touch ID): a new chat, a move's new VM, a restart on the same VM, a migration's new VM (its account
is the one installed when the migration's Touch ID was asked) and the old VM a migration falls back
to. A running claude keeps its account until its next start, and a retry keeps the account of the
start it retries: a resume miss's (it asks no Touch ID), and a move's on the same VM while that VM
still holds the token. A restart on a VM that already holds the new account's token asks no Touch ID;
one whose VM holds the old one asks one, for the new token. A chat that now runs as another account
says so, right after the note that it goes on:

`ai-env: the chat now runs as Claude account NEW (it ran as OLD): the active account since ai-env creds account use`

A turn refused for the account's usage limit reaches the chat as claude printed it
(`You've hit your weekly limit · resets …`), and a note follows it, naming another account to go on
with (the one with the lowest weekly use ai-env saw, a week whose reset has passed counting as 0 %, else
one it saw with no weekly use known, else one it never saw, which the note says; never one whose token
Anthropic refused, which `creds account use` would refuse) and how:

`ai-env: account NAME hit its weekly limit (it resets 10am (UTC)); to go on now with account OTHER: ai-env creds account use OTHER, then reopen this chat or run ai-env session migrate UUID`

A pinned chat, or one started with `--no-session-persistence`, cannot move, so its note offers only
the reopen. When every other account is limited or refused, as far as ai-env knows (or when which
tokens were refused cannot be read), the note says so and names `ai-env creds account check`; with no
other account, it names `ai-env creds account add NAME`. What a
turn's `rate_limit_event` says of the account's 5-hour and weekly windows, and a limit, go into
`[usage.NAME]` in `state/accounts.toml` (written at once for the first, a limit, a change of status or
the first answer after a limit, else at most once a minute, and never waiting for the file's lock). A
limit whose reset time claude did not give counts for at most its window (5 hours for the session
limit, else a week) from when it was hit. With no account at all (one token sealed with
`ai-env creds setup-token`), there is no note and no `[usage.NAME]`, and no record names an account.

**What the records say.** A remote chat's census end row adds `moves:readdress=N,respawn=N,migrate=N`
once a move started (a reopen's carry counted too), with `move_ms` (the last move's) and `cut` (`none`,
`at` or `fresh`: how the moved claude resumed); `carried:readdress` or `carried:migrate` for a reopen
that moved first; on every remote row `inits:F/S` and `echoes:F/S` (claude's inits and message echoes
forwarded to Cursor and swallowed: a respawn's or a move's duplicates never reach it); `ka_dropped:N`
(Cursor's `keep_alive` lines dropped while parked; only when N is above 0); `park:N`, or
`park:off(no_cap)`, `park:off(config)` or `park:off(no_owner)`; `park_refused:N`, `parked_s`,
`unpark_ms` (the slowest unpark), `unpark_resumed:N` (unparks that found the VM suspended) and
`close_parked:1`; and `end:move_failed` with `step` for a chat whose move failed. `audit.jsonl` adds
`session_move` and `session_move_end` (the kind, the cause or the trigger, the VMs, where the seed
came from, the transcript, the cut, whether a Touch ID was asked, the ms, and the outcome: `done`,
`failed`, `stayed`, `abandoned` or `refused`), `session_migrate_request`, `session_park`, `session_unpark`,
`session_park_refused` (at most one per 10 minutes per chat), `session_reap` and `vm_gc_reconcile`;
`vm_select` gains the generation and the VM it avoided, `seed` its source (`box`, `mac`, `kept`),
`session_remote_start` why its VM started, `vm_terminate` the reasons `readdress` and `migrate`, and
the closing suspend's `vm_suspend` its outcome, why it was skipped (since S12 also `budget`: the
close's 1.5 s ran out before the suspend was sent) and its ms, so a missed suspend shows. A session
row's status is `active`, `detached` (the link down, or a loss waiting for the next message),
`parked`, `migrating` (a move under way) or `closed`, and its `vms` list each VM the chat ran
on, across reopens (the newest 64), with why it started (`first`, `retry`, `readdress:vm_gone`,
`respawn:spawn_gone`, `migrate:wall`, `migrate:command`, `migrate:reopen`, …), how it ended and the
wrapper's pid. Whether Cursor showed a move's note is recorded by hand after a move:
`ai-env lab run move-note --manual shown` (or `not-shown:WHAT`). The end row also adds
`rate_limit:SEEN/WRITTEN` once claude printed a `rate_limit_event` (the lines seen, and those recorded
for an account) and `usage_limited:N` once a turn was refused for a usage limit; `audit.jsonl` records
each such turn as `usage_limited` (with the account, `-` when none holds the token). With Claude
accounts, the end row adds `account:NAME[,NAME…]` (the accounts the chat's starts ran as, in order);
`audit.jsonl` adds `session_account` (a start on another account than the one before it), and names
the account in `session_remote_start`, `session_move_end` (with `account_from` when it changed),
`credential_unseal` and `credential_deliver`; the row's `vms` entries name each start's account.

```sh doc-test
ai-env session list               # each chat's status: active, detached, parked, migrating or closed
ai-env session show UUID          # its VM, and in vms each VM it ran on: why it started, how it ended
ai-env wrapper census --last 4    # the end rows' moves, cut, inits, echoes and park parts
ai-env vm list                    # the VMs, a parked chat's suspended one too; then the registry reconciled
ai-env doctor                     # the [vm] row: the memory baseline and the guest's MemTotal ([NO ] naming a key out of its range)
```

**Also in S10.**

- `ai-env session forget UUID... --purge` takes several chats: every id is checked first (a refusal
  names its id, and nothing is removed), then one Touch ID purges them all (S9 asked one per chat).
- A line a chat writes after its VM's `/suspend` pushed the transcript's tail is no longer lost
  (stage S9's gap): the shim keeps a tail URL until S3 answered its push, the wrapper hands the next
  tail of the chain before each turn and at every unpark, and a reopen restores the whole chain. An S9
  build cannot read a chat's manifest that records such tails: its reopen, sync, gc and
  `forget --purge` fail there until S10 is installed again.
- `ai-env session stage UUID --warm` with `[vm] reuse_per_workspace` off is refused before any Touch ID
  (exit 9, naming the switch); a pinned reopen of a chat over 64 MiB in S3 names `AI_ENV_BRIDGE_VM`
  (unset it, then `--warm`).
- Code out scans the new objects of all the branches a fetch brings as one, and reads their settings
  files in one walk of their trees; a branch's own scan runs only after a finding, with the same
  findings as before (in an S9 test a fetch of 2100 branches took 96 s).
- The S3 uploads (`session stage`, a reopen's inline stage) are held to their progress, not a budget
  of the whole: a try fails once its body hands nothing for 60 s, or its answer's head is 120 s late, or
  a chunk of the answer 60 s late; S3's 409 `OperationAborted` and `ConditionalRequestConflict` and its
  400 `RequestTimeout` go again; a Complete whose answer was lost counts once S3 lists the object; an
  upload below 1 MB/s warns once.
- In the VM, each subagent file a reopen restores has a time budget that allows for the files pulled
  beside it, sharing the VM's link (S9 budgeted each as if alone), and a transfer slower than 1 KiB/s
  for 60 s fails; the seed record survives a shim restart; `/suspend`'s snapshot and tail push finish
  when the hook's client goes; the run report and `/health` carry the guest's `MemTotal`.
- `ai-env doctor`'s `[vm]` row reads the memory as
  `2048 MiB baseline (the image's minimum; bursts to 4×, billed while used)`, with the guest's
  `MemTotal` beside it once a VM's `/health` named it; the quota row sums baselines.
- `init-wrapper` judges a reused VM's start against 5 s and a resumed one's against 8 s (stages S1–S2,
  above), and a resume polls the VM at 200, 300 and 500 ms before its 1 s steps.
- The census keeps a `--max-thinking-tokens=` of 1 to 7 digits as written (anything else is still
  masked), and `make proxy-patch` names squid's version after the patch even when the document's
  output is cut.
- The image build fails when its claude binary lacks a string a move relies on
  (`--resume-session-at`, `--session-id` and their errors); since S11 an admission checks every new
  version for the same strings, its markers (stage S11).

**What the first S10 measurements found** (taken before S10's image was built, on image 11.0 and
claude 2.1.302; `plans/s10-measurements.md`). At rest claude used at most 50 ms of CPU in any 10 s
sample at a permission prompt and 70 ms after a turn; it wrote nothing to stdout, and Cursor sent
nothing between turns. So the shim refuses a park only above 300 ms a sample, a parked claude's output
is not held, and Cursor's `keep_alive` lines are dropped while parked as a guard (no `ka_dropped` part
is the norm: it is written only above 0). A fresh VM's first claude answers `initialize` about 0.6 s
later than a warm one (it pages in 142 MiB of its 272 MiB binary, and makes two fetches it then
keeps), on a second fresh VM just the same; the rest of the binary reads at 6.5 to 14.5 MiB/s, so no
warm inside the VM would help, and the image does none.
The slow cold starts S8 and S9 saw (17 to 20 s) were claude's fetch retries while the egress was down
(`ai-env egress status`). The guest's `MemTotal` read 8016 MiB against the image's 2048 MiB minimum.
The live tests on S10's image read the park figures again on claude 2.1.303, from the census's `park`
parts.

```sh
make test-aws S10=1            # S10's live tests (live_s10_*): a close and a reopen, a lid's sleep, a VM terminated mid-turn
                               #   and one after an edit, a park at a permission prompt then subagents across a move,
                               #   session migrate (about 21 Touch IDs)
make test-aws S10=1 SLOW=1     # + the three wall tests: a wall migration, a reopen near the wall, a reopen after it (about 30)
make test-cursor STEP=t10_3 SINCE=TIME   # one S10 Cursor step's evidence (t10_2, t10_3, t10_4, t10_5, t10_p), in a fixture window
```

Debug builds also honour `AI_ENV_BRIDGE_LAB_PARK_AFTER_MS=<n>`: the park's quiet in n ms (1 to
3600000) in place of `[vm].park_after_s`, with or without the fake API. The live Makefile targets drop
it, and release builds compile it out.

### Claude always fresh, the panel, the audit and the cost (stage S11)

**What changes.** Cursor's auto-update stays on, and ai-env follows it: a new Claude Code version in
the Cursor extension reaches remote chats with no deploy. ai-env checks the new version first (its
release signature against the release key, pinned by its fingerprint, then the Docker tests),
stages its Linux binary in S3 through a VM that holds no credential, and the VMs fetch it from there.
Until a version has passed both checks and is staged, chats run the newest version that has, or the
image's own claude (`image/claude.lock`, 2.1.305), as before. Leave Cursor's Auto Update on: no
ai-env row or line advises turning it off, and a version skew blocks nothing (the deploy's preflight
P10 shows it as a note, `[-  ]`, and `ai-env infra pin --check-bundle` exits 3 with the note). S11
also brings a local control panel, a reader for the audit, a cost estimate rebuilt from the audit, new
doctor rows, and a compressed `session stage`. Its image is 13.0: an older VM keeps running chats on
the image's claude.

**When Cursor updates the extension.** Nothing to do. What happens:

1. Cursor installs the new extension (the bundle `anthropic.claude-code-V-darwin-arm64`, V the
   version); a window runs it once reloaded. `ai-env claude status` names V `seen`, and doctor shows
   a `[!! ]` row naming the next step, never a `[NO ]`.
2. In remote mode the first wrapper that sees V (Cursor's `auth status --json` when a window opens, or
   a remote chat's start) starts `ai-env claude admit V --auto` detached, with no Touch ID and nothing
   in Cursor's way, when `[claude].auto_admit` is on (the default), this Mac's record of V is missing,
   not past `signed`, or `failed(docker)` with attempts left (step 3), the last try for V ended more
   than 15 minutes ago (`state/claude/V.lock` holds its outcome) and an `ai-env` sits next to the
   wrapper. The admission then needs Docker answering, cargo on its PATH (Cursor's), this checkout and
   the local image `ai-env-agent:local` (`make image-build-local`); without one it records nothing,
   and the lock says which (`skipped(no_docker)`, `skipped(no_cargo)`, `skipped(no_checkout)`,
   `skipped(no_image)`). In passthrough nothing starts it: run `ai-env claude admit`.
3. The admission (no Touch ID, no AWS call): the release's `manifest.json` and its signature, checked
   by `gpgv` against the release key alone; the Linux arm64 binary, downloaded and checked against the
   signed size and SHA-256; its markers (texts the code relies on, the strings a move needs among
   them), each in any form a build may hold it in (UTF-8, the one-byte or UTF-16 string tables of newer
   builds, escaped source text); then `make claude-admit-docker`, this checkout's claude-facing Docker
   tests run on that binary in `target/claude-admit` (the first build takes several GB and many minutes,
   a later one 2 to 5 minutes), with no key in its environment. Its `claude auth status --json` test
   wants JSON, `loggedIn` false and no value under a key that names a person, an account or an
   organisation; other keys may come and go. The verdict goes into `state/claude/V.toml`: admitted,
   or `failed(STEP)`, which stands until `ai-env claude admit V --redo`, but for `failed(docker)`: a
   Docker run that failed (a busy Mac's load can fail one) is tried again by the automatic admission,
   up to 3 attempts in all, 15 minutes apart, each attempt checking every step again (the signed
   manifest, the binary's size and SHA-256, its markers) before the tests. The record counts the
   failures and keeps the failing tests' lines and first panic (`ai-env claude admit V --json` shows
   them; the next run writes `logs/claude-admit-V.log` anew); `ai-env claude status` and doctor name
   the first failing test, the attempt and when the next one may start (15 minutes after the later of
   the failure and the last automatic try's end, `state/claude/V.lock`'s `finished_at`, as the
   automatic admission counts them; `is due now` once that has passed, and still while that retry
   runs: no view names a running admission), or that the attempts are spent. A refused release key,
   signature, binary or marker is never tried again by itself, and `--redo` runs whatever the count. A
   step that may pass again (the network, gpgv missing) records nothing. The tests run on the working
   tree: no edit in the checkout while an admission runs, or it fails (`failed(docker)`: tried again 15
   minutes later, or `--redo`).
4. The stage (one Touch ID, the runtime key's): a stager VM (`--egress internet`, no credential, 900 s,
   purpose `claude-stage`) streams V's release from downloads.claude.ai into an S3 PUT the Mac presigned
   with the signed length, the SHA-256 and a new-only condition, so S3 takes no other bytes; the Mac
   never uploads the binary. The object is `v1/_claude/mac/V/SHA256` in the transcripts bucket. `ai-env
   claude stage` or `update` stages by hand; `vm warm` (the installed bundle's version) and, in remote
   mode, the wrapper's prewarm (its window's, once per version) stage an admitted version not staged
   yet inside their own Touch ID. The stager counts against `[vm] max_concurrent`.
5. The fetch: a VM of image 13.0 fetches V from S3 into its cache (`/opt/ai-env/claude/SHA256/claude`,
   root's, run as the agent, 2 binaries kept) after a chat's first output (or 20 s after its start), at
   most 32 MB/s, and keeps it only when its size, its SHA-256 and its `--version` match. Nothing waits
   inside Cursor's 60 s window: a chat that starts on a VM lacking V runs what that VM holds, and the
   next start there runs V. `vm warm` (waiting up to 120 s), the prewarm, `session stage --warm` and a
   migration's preparation fetch ahead. A VM that finds the object's bytes wrong has the Mac delete it
   and mark V `stale` (the next stage restages it); a second bad stage in a row is `failed(stage)`.

**Which claude a chat runs.** A remote chat's start names V when it is staged, then the other staged
versions, newest first, at most 4 in all; the VM runs the first one its cache holds, else the
image's claude. The census end row says what ran (`claude:VERSION`) and where it came from:
`claude_src:cached` (V from the VM's cache), `image` (the image's claude, which is V), `older(WHY)`
(another cached version, a newer one for an older window too) or `image(WHY)` (the image's claude,
which is not V), WHY the first reason V did not run: `no_ext` (no version in the extension's path),
`seen`, `failed`, `not_staged`, `not_cached` (staged, not on that VM yet), `no_cap` (an image older than
13.0), `bad` (V failed to start on that VM before) or `start_failed` (it just did). `ai-env wrapper
status` shows the newest remote chat's. Two restarts ask no Touch ID: a claude that refuses an option
the extension passed (`error: unknown option …` before it answered `initialize`) starts again on the
same VM without it (at most 3 options a chat, never one a session needs, nor one that limits what claude
may do, such as `--safe-mode`: that chat ends with claude's error; census `argv_dropped:FLAG`, audit
`argv_dropped`), and a cached claude that dies before it printed anything starts once more with the
next claude (audit `claude_start_failed`; the VM's row keeps it as bad); neither restarts a claude
that printed anything. A chat reopened on a VM that lacks the version its transcript was written by is
resumed by another claude, which `claude_src` shows. When a reconnect cannot learn which claude a
start ran (its `spawned` answer lost with the socket), the end row has neither part.

**The commands.** These two ask nothing of AWS and no Touch ID:

```sh doc-test
ai-env claude status   # each version's phase (seen, signed, admitted, failed, staged, stale), who runs it, the image's fallback
ai-env claude gc       # what gc would delete, from the records (without --yes nothing is deleted)
```

`ai-env claude admit [VERSION] [--redo]` admits (the installed bundle's version by default; no Touch
ID; exit 9 when the release key, the signature, the binary or a marker refuses it, 1 when the Docker
tests fail or a step may pass again). `ai-env claude stage [VERSION] [--force]` stages an admitted
version (one Touch ID; exit 9 before it for a version not admitted, or at `[vm] max_concurrent`; an
object S3 already holds, its `412`, counts as staged). `ai-env claude update [VERSION]` admits when
needed, then stages (one Touch ID). `ai-env claude forget VERSION` deletes its S3 object (one Touch ID; none with
`--local`, which leaves S3 as it is), its binary on this Mac and its record, and refuses a version a
live Cursor window runs unless `--force`. `ai-env claude gc --yes` keeps in S3 the 3 newest staged
versions, the bundle's and every live window's, deletes the others' objects (one Touch ID), and keeps
the 2 newest binaries on this Mac. Their audit rows are `claude_admit` (with `auto` for the wrapper's,
and a Docker failure's `attempt` and first failing `test`) and `claude_stage`; the VMs' fetches write
`claude_fetch` and `claude_object_bad`.

**Doctor, wrapper status and the pin.** One row per version the installed bundle or a live window
runs, newest first, never `[NO ]`: `[ok ]` when chats run it (staged, or the image's own claude),
else `[!! ]` naming the claude chats run meanwhile and the next command (`ai-env claude admit`,
`stage`, or `admit --redo` after a failure; a Docker failure's row names its first failing test and
its attempt, then the automatic retry and from when (`is due now` once it is due), or that the
attempts are spent); then `[-  ] the image's claude 2.1.305 runs where no staged version can`. S10's
image claude row and its Auto Update advice are gone. `ai-env infra pin --check-bundle` says
`pin: lock 2.1.305 is the image's fallback; Cursor bundle V: VMs follow it (ai-env claude status)`
with exit 3 (equal: exit 0; no bundle or no readable lock: exit 1), and the deploy's P10 shows that
note as `[-  ]`. `make claude-pin CLAUDE_VERSION=V` moves the fallback (`ai-env claude manifest`
fetches and verifies the manifest first, fail-closed), which then needs a deploy; the image stays on
2.1.305 until a reason to move it.

**The release key.** No key is in the sources, only its fingerprint,
`31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE`, which a test ties to the Makefile's `CLAUDE_GPG_FPR`.
Each verification first fetches `https://downloads.claude.ai/keys/claude-code.asc` with the manifest's
curl (`-q`, https only, a cleared environment, 60 s, at most 64 KiB), dearmors it in ai-env (one public
key block, its checksum checked when present, nothing before or after it) and takes it only if its
primary key's fingerprint is that one and nothing but that key's user ids and signatures follows it,
none of them a revocation of the key. Any other key is refused before the manifest is fetched, and
recorded as a bad signature is: `failed(signature)`, with `key` as its reason. A file that does not
start with a whole key (a proxy's page, say) counts as a failed fetch and records nothing. `gpgv`
(Homebrew's, never one found on PATH) gets that key as its only keyring, and only a good signature
whose valid signer is that fingerprint passes; a bad, expired, revoked, unknown or missing signature,
or any other answer, fails the admission closed. gpgv comes with GnuPG (`brew install gnupg`; the
preflight's P4 names it).

While the key is refused, every admission fails and chats keep the newest admitted version. The
refusal says what is published, and what to do depends on it:

- **Another key** (Anthropic rotated it): read its fingerprint at
  https://code.claude.com/docs/en/setup (Binary integrity and code signing), never in the refusal,
  which prints the fetched key's own. Put it into `wire::pin::RELEASE_KEY_FPR`, `CLAUDE_GPG_FPR` and
  this section, then run `make test` (it names a copy left behind) and `make install` (the pin is
  compiled in), and `--redo` the versions that failed. One that only the old key signed stays
  `failed(signature)` (`no_pubkey`); an admitted version run with `--redo` fails the same way, and
  chats lose it.
- **The pinned key, revoked**: trust no release it signed. `ai-env claude forget V` takes a version
  admitted under it away from the chats. Pin the key that replaces it as above, then move the image's
  own claude, which the revoked key vouched for too, to a version the new key signed
  (`make claude-pin` and a deploy).
- **More than one version 4 key with its user ids** (a second key, a subkey, any other packet, text
  after the key): no new pin clears it. It stays refused until a reviewed change to
  `bridge::claude::release` takes it, because only one primary key signs the releases that ai-env
  admits.

**The panel.** `ai-env panel serve` serves a control panel in the foreground until Ctrl-C (or SIGTERM,
SIGHUP; exit 0). It is off until `[panel] enabled = true` in bridge.toml (else exit 9), listens on
127.0.0.1 only, at `[panel] port` (7391; `--port N`, 0 for any free port; a port in use is exit 1),
refuses any other `--bind` (exit 2) and any bound address that is not loopback (exit 9), and costs no
Touch ID to start. It prints its URL once on stdout, `http://127.0.0.1:7391/BEARER/`, BEARER a fresh
value per run (32 random bytes, 43 characters), never written to disk, never in an argv or a log, and
known to the scrubber, so no line ai-env writes holds it. Open the URL in a private browser window (its
history would keep the bearer), and never paste it into a chat, a file or a screen share. Every
request must carry it as the path's first segment (compared in constant time, else 401), with `Host`
exactly `127.0.0.1:PORT` (else 403: no DNS rebinding); only GET, HEAD and POST pass, a GET's
`Sec-Fetch-Site` (when sent) must be `same-origin` or `none`, and a POST's `Origin` must be the panel's
own and its `Sec-Fetch-Site` `same-origin` (else 403), its body a small form (else 413 or 415). Every
answer carries a strict Content-Security-Policy, `no-referrer`, `X-Frame-Options: DENY`, `nosniff` and
`no-store`, and never a cookie or a CORS header. The pages, rendered on the Mac with every value
escaped (each also as JSON with `?json=1`): Sessions (name, VM, moves, cost, each remote chat's session
token and approvals; a search over names and
ids), a session (its name, session token and approvals, generations, moves, timeline and cost), VMs (with RUN and
COST), Audit (live, at most 8 streams), a session's settings diff (read-only), Cost and Docker (below). The actions: suspend,
resume and terminate a VM, refresh the list, migrate a chat, and approve a chat for a relay grant or take that back
(stage S13; no page mints an agent token). Each goes through a confirm page
that names its CLI twin (`ai-env vm suspend ID`, …) and issues a nonce bound to it, single use for 5
minutes; one action runs at a time (another gets 409), each asks its own Touch ID from the panel's
process, and its rows say `actor=panel`. A live chat's migrate is its wrapper's move, with that move's
Touch ID. A chat's approval runs its CLI twin (`ai-env relay access SESSION --allow G`) as a child, without the panel's
own credentials: one Touch ID of the ops key per action, which the panel never holds, and its row says `actor=panel`
too. The Run button posts through the page's script (a plain form post under `no-referrer` would
carry no usable `Origin`, and gets 403).
The panel's start and stop are audited (`panel_serve`).

**The panel's Docker page** shows your ai-docker servers and changes nothing on them: for each one its state, processor,
memory, disk and free places, the jobs that run, wait or have ended with their time and the most memory they used, and
on a page of its own its versions, its containers and what fills its disk. A job is listed under what it is for
(`--purpose` of ai-docker's client, else its command), with the name of the chat that started it. Its name leads to a
page with its details, its source (the command, and the script or Dockerfile that it names) and the output that the chat
has fetched. The servers know none of this: the client keeps it on this Mac, in `~/.local/state/ai-docker/jobs`, for a
week. A job from elsewhere, such as a MicroVM, shows its id and the server's code for its chat instead. The page asks
the servers through the relay, over this Mac's tunnel, and refreshes every 30 seconds; a server is asked at most every
10 seconds, however many windows are open. A server that does not answer holds up no other one: the page says why, and
shows its last values with their time. It needs the messenger to be on, whose port it uses (`relay.json`, which
`ai-env messenger tokens` writes), servers with `enable_admin_source = true`, and for each server an agent token of the
name `panel`:

```toml
[agent_scope.docker-1-admin]
url = [{ source = "docker-1-docker-admin", ops = ["admin_overview", "admin_jobs_list", "admin_containers_list", "admin_storage_stats"] }]
[agent_scope.docker-2-admin]
url = [{ source = "docker-2-docker-admin", ops = ["admin_overview", "admin_jobs_list", "admin_containers_list", "admin_storage_stats"] }]
```

Once a table is new or wider, `ai-env as deployer -- ai-env relay token-key publish` tells the relay (one paste). Then
`ai-env relay token mint docker-1-admin docker-2-admin --agent panel --ttl 7d --out-dir ~/.config/ai-env/panel` makes the
tokens, all with one Touch ID, every 7 days. The tokens say which servers the page shows.

Each token names one server in full, without a `*`, and nothing else; the relay refuses any other one here. The reason: the
server that answers sees the token of the request. Were it a token for all servers, a server that somebody took over could
read the others with it. With its own token it can ask nobody but itself.

These are the only tokens that open a data source without a chat's session token, and the relay holds them to ops that only
read, to sources that need no approval of a chat, and to answers of at most 256 KiB, four at once. An agent's token opens
nothing that way, whatever it names: so give the name `panel` to nobody else. Each request has its line in the relay's
request.log, as every call, and ends with its token: `ai-env relay token revoke --agent panel`.

**The audit.** `audit.jsonl` is at schema v2: every row's `detail.actor` says who wrote it (`cli`,
`wrapper` or `panel`; the wrapper's detached `vm warm` says `wrapper`, `claude admit --auto` `cli`), and
a registry of every event (104, S13's seven `relay_*`, the relay security plan's two and `relay_access`, the three
`agent_*` of agent tokens, the two `messenger_*` and the two `worker_*` of workers on your own servers included, with their
keys, the key that names a VM, where the session comes from and what each means for the cost) is frozen in
`tests/fixtures/audit/schema-v2.json`: names and keys
are never renamed. S11's events: `claude_admit`, `claude_stage`, `claude_fetch`, `claude_object_bad`,
`claude_start_failed`, `argv_dropped`, `vm_observed` (a VM seen in a new state) and `panel_serve`;
`vm_run` gains `max_duration_s`, `max_idle_s`, `suspended_s` and `memory_mib`, `transcript_stage`
gains `stored`. `ai-env audit tail` prints the last rows (20, `-n N`) one per line, `TS ACTOR EVENT
SESSION8 VM K=V…`, every cell scrubbed again and its control characters escaped (`--json`: the rows
as stored); `-f` then follows the file (Ctrl-C ends it, exit 0), across a truncation too. The filters
(all must hold): `--session UUID` (its rows, and its VMs' rows while it ran on them), `--vm ID`,
`--event E,…`, `--actor cli|wrapper|panel`, `--since WHEN` and `--where K=V` (repeatable); a malformed
one is exit 2. `ai-env audit grep PATTERN [-i]` prints the rows whose line holds PATTERN, a fixed string
(not a regex; a session's full id matches its rows too, though the line shows its first 8 characters),
and exits 1 when none does. Neither asks AWS anything or a Touch ID; an S10 row (v1, no
actor) is read as well as it can be.

```sh doc-test
ai-env audit tail --session UUID   # one chat's rows, and its VMs' while it ran on them
ai-env audit grep ID               # every row naming that VM; exit 1 when none does
```

**The cost.** `ai-env cost` estimates what the MicroVMs and the egress proxy cost over a window
(`--since WHEN`, default 24 h before now; `--until WHEN`; `--by day` splits it at UTC midnights;
`--json`), rebuilt from this Mac's audit alone: no AWS call, no Touch ID. WHEN is `90s`, `30m`, `1h`,
`2d` before now, an RFC 3339 UTC time or a UTC date. Each VM's running and suspended stretches come
from its run, resume, suspend and terminate rows and its chats' keep-alive spans; an idle suspend no
row records is inferred `max_idle_s` after the last activity, which makes the estimate a range. Since
S12 a sleep the wrapper measured counts too: when a chat's wrapper reconnects after the Mac slept
longer than `max_idle_s` (`agent_reconnect`, `woke after N s asleep`), the VM its open chat held
running is priced suspended from `max_idle_s` after the lid closed until that reconnect (inferred,
with its range), as the platform suspended it. They are priced at S10's measured Lambda rates (per
vCPU-second of the 1 vCPU baseline, per GB-second of the image's memory, per GB of snapshot written,
read and stored), plus the proxy's EC2 lines, each line under its Cost Explorer usage type. Not
counted: S3, CloudWatch, data transfer and image builds; the output says so beside its caveats.
Since S12 the live tests' VMs are counted too (each test runs them from a bridge root of its own, gone
with it): every live test's guard keeps the audit rows naming its VMs, and their VM rows cut down to
ids, times, words and numbers (no token, credential, ARN or path), in a run of its own under this
root's `state/test-runs/` (0700), which nothing in ai-env deletes. `ai-env cost` and the panel's Cost
page merge the runs: such a VM's NOTE begins `live test NAME`, and `ai-env cost` prints
`live tests: K VM(s) of N run(s), $USD of the estimate (--no-tests leaves them out)` after the
estimate's line. `--no-tests` prices this root's VMs alone and says how many it left out
(`live tests: K VM(s) left out (--no-tests)`); a run that cannot be read is named
(`test runs not read: …`) and never fails the command. `vm list`, `session list` and `session show`
read this root's own rows only.
`ai-env cost --compare FILE` judges the estimate against a Cost Explorer answer over the file's own
days (`aws ce get-cost-and-usage … --group-by Type=DIMENSION,Key=USAGE_TYPE`, which an identity
that reads billing runs: none of ai-env's may; the output prints the exact line): the MicroVM total
passes within ±30 % (T11.1), and exits 1 outside it. Since S12 it also judges the proxy's lines the
file holds (the t4g.nano's hours, its public IPv4's and its gp3 volume's) at the same band, as evidence
that never sets the exit (`proxy total (…): … (evidence, not the exit)`), and prints each priced
type's card rate beside the rate Cost Explorer billed, from the JSON's `UsageQuantity`
(`rate TYPE: card $…, billed $… (P %) over QUANTITY`; the console's CSV has no quantities, so no
rates). The `aws ce` line the output prints asks for every service and the quantities; a console
export needs EC2-Instances, EC2-Other and VPC too (the public IPv4 bills under VPC), or the output says
`proxy total: the file holds none of …`.
The views carry it too: `vm list` gains RUN and COST, `session list` the VM, MOVES and COST, and
`session show` the generations, the moves (each paired with its end), the timeline and the cost.

```sh doc-test
ai-env cost --since 7d   # the last week's estimate and its range: no AWS call, no Touch ID
```

**The doctor matrix.** Every broken precondition of the wrapper path is a `[NO ]` row naming its fix
(a sibling `ai-env-claude` missing or of another version: the install; Cursor's wrapper setting on a
path that does not exist or does not run: `ai-env wrapper install --write`, after the install when the
sibling is missing). S11 adds: `ai-env = ai-env-claude = image shim` (the deployed image's shim, from
`state/infra.toml`, of another version is `[NO ]` naming the deploy, or the install when the image's
is newer; a live VM on an older shim is `[!! ]` naming that chat's migrate, or the VM's terminate);
the `image/` scan of the checkout doctor runs in (a finding is `[NO ]`; a deployed zip that is not the
one the scan passed is `[!! ]`); the stack's budget, its limit and what was spent, `[!! ]` once the spend
reaches the limit (under `ai-env as ops --`: ops reads it with `budgets:ViewBudget`, which S11's deploy
grants); newer versions of the managed
base image; and `[!! ]` rows for a workspace root that does not exist, an `initialPermissionMode` of
`bypassPermissions` (every chat would start with no permission prompt) and an `[aws].image_version`
pinned to another version than the active one. The claude rows (above) replace S10's image claude row.

**The drift rows.** Doctor reads the census's chat rows of each running Cursor window's extension,
offline, names and flags only, never a value: `[!! ]` for env names it starts chats with that
`[wrapper] env_forward` and `env_extra` do not forward and no review has classified (`ENV_REVIEWED`,
`src/bridge/drift.rs`; since S12 `CLAUDE_CODE_QUESTION_PREVIEW_FORMAT` and
`CLAUDE_CODE_SDK_READS_SESSION_STATE`, and since S13 `CLAUDE_CODE_EMIT_USER_PROMPT_SUBMIT_HOOK_EVENTS`,
are forwarded by default instead, so this row names them only for a bridge.toml whose own
`env_forward` and `env_extra` leave them out; since S13 extension 2.1.312's two start-up names,
`CLAUDE_CODE_SDK_READS_STARTUP_MARKS` and `CLAUDE_CODE_STARTUP_FAILURE_RESULTS`, are reviewed, as are
2.1.358's eleven, below), `[-  ]` for a forwarded name it no longer sets (a window on an extension that
does not set them lists them there: a window on 2.1.310, or on 2.1.312 with its experiment gate off,
lists the hook name) and for a name a remote session never carries (one `vm exec` refuses, such as a
TOKEN name; S12's two refresh names, which `[wrapper]` refuses, get no row), `[!! ]` for flags the router
does not classify (add them to `VALUE_FLAGS` or `BOOL_FLAGS` in `src/wire/argv.rs`, then
`make argv-fixtures EXT=V`), and per extension newer than 2.1.358 whether its reader still names the
view's fields (`[ok ]`, else `[!! ]`: the view format changed). They replace S10's fixture-drift row.

Extension 2.1.358's eleven names are reviewed and not forwarded. Three make claude go on by itself with a
turn that a window's reload cut off (`CLAUDE_CODE_RESUME_INTERRUPTED_TURN`,
`CLAUDE_CODE_RESUME_INTERRUPTED_TURN_MAX_AGE_MS`, `CLAUDE_CODE_RESUME_SHOWS_CUT_OFF_CALLS`). They would
stay set for every later claude of the chat, and when a chat moves to another VM ai-env sends the
unanswered message again itself, so the turn could run twice. After a reload ai-env sends nothing again:
in a VM, a turn that a reload cut off does not go on by itself, and Cursor may show no notice of it, so
write again. Two may move lines around a turn's result, whose order ai-env relies on, and were never
measured (`CLAUDE_CODE_DESKTOP_RESULT_FIRST`, `CLAUDE_CODE_EMIT_STOP_HOOK_EVENTS`). The others say what the
window shows or how it started the chat, and a chat in a VM does without them
(`CLAUDE_CODE_HOST_SHOWS_CONNECTION_NOTICE`,
`CLAUDE_CODE_HOST_READS_NO_BASH_EDIT_DIFF`, `CLAUDE_CODE_HOST_HONORS_DEFAULT_TO_NO_IN_DIFF`,
`CLAUDE_CODE_HOST_HONORS_DEFAULT_TO_NO_IN_CHROME`, `CLAUDE_CODE_HOST_STARTED_AHEAD`,
`CLAUDE_CODE_LAUNCHED_BY_SESSION_IDS`).

**The compressed stage.** `ai-env session stage` now stores each file as `/usr/bin/gzip -n -6` of its
scanned bytes (`Content-Encoding: gzip`), keyed by the stored bytes' SHA-256; the manifest keeps the
decoded length and SHA-256 beside the encoding and the stored ones. Subtree files go up 8 at a time,
and the caps are 4 GiB a file (what one pull restores) and 16 GiB in all, decoded (S9's was 4 GiB the
chat). The VM's pull decodes (curl's `compressed`) and checks the decoded bytes. A gzip-staged chat
reopens only on a VM whose image decodes it (`transcript_gzip_v1`, image 13.0): a reopen takes no
older VM for it, and an S10 build cannot read its manifest. A reopen's inline stage gzips only for a
13.0 VM. `transcript_stage` records the stored bytes (`stored`) beside the decoded ones (`bytes`). A
chat that goes on here while it is being staged is refused once its manifest is written (exit 1): its
files stay where they are, and `ai-env session forget UUID --purge`, then `ai-env session stage UUID`,
stages it with every turn.

**S3's other prefixes.** Beside the chats' `v1/UUID/`, the transcripts bucket holds
`v1/_claude/mac/V/SHA256` (the staged claudes: `ai-env claude gc` and `forget` delete them) and S9's
`v1/_egress-check/` (it expires by itself). A sweep of `v1/` by hand for chats no session owns skips
both prefixes; `session gc --remote` and `session forget --purge` never touch them.

**Also in S11.**

- F1: a branch switch or a HEAD move that brings no new object (`git checkout -b topic`) now moves the
  chat's fetch record on a 13.0 VM (`codeout_manifest_v1`), so a move carries the new branch.
- C-4: a move during the first turn after a `/compact` resumes cut at the compaction (`view_parent_v1`,
  a 13.0 VM) instead of sending that turn again after its partial answer; on an older VM it still does.
- `make test-aws S11=1` runs S11's live tests (`live_s11_*`) alone, and `make test-aws S10=1 WALL=1`
  S10's three wall tests alone.

```sh
make test-aws S11=1            # S11's live tests (live_s11_*): the stager, claude_src after a fetch, an unknown option,
                               #   F1 after git checkout -b, C-4 after /compact, a fork's first write
make test-aws S10=1 WALL=1     # S10's three wall tests alone (about 45 minutes)
```

### Chat names (stage S12)

**What changes.** ai-env now knows each chat's name, the one Cursor shows in its tab and in its
history. The chat's registry row keeps it (`title`, with `title_source`: `custom` for a rename, `ai`
for the title claude generated); `ai-env session list` ends each chat's line with it, and
`--title TEXT` searches the names; `ai-env session show` names it on its second line; the panel shows
and searches it. Two renames that used to get lost are kept: a `/rename` in a remote chat survives a
window reload (Bug 1), and a rename survives the staging of a chat begun on this Mac (Bug 2). S12
changes this Mac only: no new image and no deploy (image 13.0 and its shim stay), and the version stays
0.11.0, so doctor still says `ai-env 0.11.0 = ai-env-claude 0.11.0 = image shim 0.11.0`.

**Where a name comes from.** Only from what claude prints and from the chat's view on this Mac, never
from a request Cursor sends (the request that asks claude for a title carries the prompt to title,
which ai-env never reads):

- a rename: claude's `session_title_changed` line, which claude prints at its start when the chat has
  a name and after every rename, a `/rename` in the chat or a rename in Cursor while the chat runs
  (Cursor hands that one to claude);
- the generated title: claude's answer to Cursor's `generate_session_title` request (`ai`);
- a remote chat's view: its newest `custom-title` line (`custom`), else the title on its first line
  (`ai`; never the placeholder `Remote chat`).

Every name is cleaned before it is kept: control, bidi, zero-width and other invisible characters
become spaces, each run of spaces one, and a name keeps at most 200 characters. A name the scrubber
would change (one that looks like a credential) or a tripwire hits is dropped and changes nothing: the
wrapper's log says `chat title dropped`, why and the rule's id, never the name.

**Which name wins.** A rename replaces whatever the row held, the newest last; a generated title
replaces only no name or another generated one, so it never undoes a rename. When a remote chat's
claude starts (a reopen, a move to a new VM, a restart), the name it prints at its start yields to the
view's newest rename: a rename made in Cursor while the chat was closed stays the row's and the
picker's (within one wrapper process, a rename it has not written into the view yet comes first). A
reopen keeps the name the chat's previous row held until claude or the view names another; after
`/clear` the new session starts without the old one's name.

**Bug 1: a remote chat's rename, lost at a reload.** A remote chat's file on this Mac is its view
(stage S9), which the VM's claude never writes: a `/rename` reached the transcript in the VM but not
the view, and after a window reload the picker named the chat as before. Since S12, once claude
announces a rename, the wrapper ends the view with ai-env's own `custom-title` line, in the
extension's shape and key order, unless the view's newest one says it already:

`{"type":"custom-title","sessionId":"UUID","customTitle":"NAME"}`

Cursor's picker takes the newest such line, and every later rewrite of the view keeps it, as it keeps
Cursor's own. The line goes only into a view ai-env wrote (never into a transcript, a link, a file of
Cursor's lines alone or a missing file); a view keeps its newest 16 rename lines, and renames in a
burst rewrite it at most once a second. A rename made just before the chat closes is written before
the wrapper exits, and one not written yet survives a move to a new VM or a restart. A rename a view
lost before S12 comes back at the chat's next open, written then only into a view that holds no
rename.

**Bug 2: a rename, lost at staging.** `ai-env session stage UUID`, the inline stage of a reopen and
`ai-env session migrate-s9` turn a chat's file (or an S8 mirror) into its view, and the view was
written once the original had gone: it lost the chat's `custom-title` lines, and the picker no longer
showed the rename. Since S12 they are read from the transcript first (its tail, else its first
64 KiB), byte for byte, less any line a tripwire hits or the scrubber would change, and the view ends
with the newest 16. claude's own record of a rename (`custom-title.json` in the chat's directory, when
it wrote one) goes up with the chat's other files, as before, so the VM's claude keeps the name too.

**Where it shows.**

- `ai-env session list`: each line's last cell, after the cost (`-` without a name), so the eight cells
  before it keep their places and the name is the rest of the line. `--title TEXT` keeps the chats
  whose name holds TEXT, whatever its case and however many spaces separate its words, names only,
  never ids; with none it prints `no session's title holds TEXT` and exits 0 (`--json`: `[]`), and a
  TEXT of spaces alone is exit 2.
- `ai-env session show UUID`: its second line, `title`, then the name and its source in parentheses,
  `(custom)` or `(ai)`, or `-` without one; `--json` holds `title` and `title_source`, as each row of
  `session list --json` does.
- The panel: a Title column on the Sessions page and a search form over names and ids (`?q=TEXT`,
  case-insensitive, at most 200 characters, else 400; the note `N of M sessions match`), and a
  session's page headed by its name and the first 8 characters of its id.

The CLI and the panel show a name inert: a character a terminal or a page would act on or hide is
written as its escape (`\uXXXX`). `--json` prints the row as stored.

**Custody.** A name is the chat's own text, kept where the view keeps it: in the chat's row and in
ai-env's line in a remote chat's view, nowhere else. No audit row, census part or log line holds one:
the wrapper's log says `chat title` with the name's source and length only. A VM chooses no row:
claude's line counts only for the session it runs, and whatever a VM sends is cleaned, capped and
written at most once a second. `ai-env session forget UUID` removes the row, and the name with it;
`--purge` removes the view too.

**Limits.**

- A chat with no row has no name here: a passthrough chat, a session outside the roots in remote mode,
  and one started with `--no-session-persistence`.
- A rename made in Cursor while a remote chat was closed reaches the row, the view, the picker and the
  panel, but not the VM's claude, which keeps the older name: at its next start it may name that one,
  and Cursor may show it in the chat's editor tab until the chat is renamed again (ai-env never hands a
  rename made on this Mac to claude).
- `custom-title` lines carry no time: a view holding an older rename of Cursor's wins over a newer
  `/rename` that the VM's claude holds from before S12 and the view lost.
- A rename that is dropped (the scrubber or a tripwire) leaves the older name in place.
- The VM still builds a view without `custom-title` lines (S12 changes no shim): a view keeps them
  because this Mac carries them across every rewrite.
- A row from before S12 gets a name only once claude or the view gives one (nothing is backfilled),
  and there is no `session rename` command.

**The live tests.** `make test-aws S12=1` runs S12's live tests alone (`live_s12_*`): DeleteObjects'
SHA-256 checksum and a purge of 6000 objects within the command's limit, with the runtime key and no VM
or chat, then a name's round trip on a live VM (its generated title, then a rename that ends its view);
about 4 Touch IDs. Each live test that ran a VM ends with `guard: kept the test's cost rows in DIR`
(stage S11's cost).

```sh
make test-aws S12=1   # S12's live tests (live_s12_*): DeleteObjects' checksum, a 6000-object purge, a title's round trip on a live VM
```

**Also in S12.** The rest of S12 is S11's leftovers, on this Mac too:

- the purge of `session gc --remote --yes` and `session forget --purge` deletes up to 1000 objects a
  request and lists the chat's prefix again; an object left keeps the chat's state for a rerun (stage
  S9's clean-up);
- `ai-env cost` counts the live tests' VMs, labelled (`--no-tests` leaves them out), prices a sleep the
  wrapper measured as suspended, and `--compare` judges the proxy's lines too, as evidence, with the
  billed rates beside the card's (stage S11's cost);
- the default `[wrapper] env_forward` gains `CLAUDE_CODE_QUESTION_PREVIEW_FORMAT` and
  `CLAUDE_CODE_SDK_READS_SESSION_STATE`, and the two host refresh names refuse a remote session, exit 9
  (stage S8's security; stage S11's drift rows);
- the closing suspend fits in the close's 1.5 s: one the close's budget cuts before it is sent says
  `skipped` with `budget` in its `vm_suspend` row (stage S8's cost and clean-up);
- `ai-env claude status`, doctor and `wrapper status` time a Docker failure's automatic retry from the
  later of the failure and the last automatic try's end, and say `is due now` once it is (stage S11);
  `ai-env claude gc` names each live window's version once, newest first;
- a migration's early `claude_fetch` row (`why` `phase_a`) names the chat it fetched for, never the
  session a fork resumed, and a fork's `claude_start_failed` row names `-`, not the chat it forked.

### The relay: data sources for remote chats (stage S13)

**What changes.** A remote chat can now read data the developer gives it an agent token for (service logs,
metrics, a SQL database, an HTTP API) through the relay, a small EC2 instance in the stack with no public
address. VMs reach it privately, on its port 7443; workers, small programs beside each data source (on a
server inside its private network, or on this Mac), reach its port 443 through a bastion, each over an SSH
connection of its own, and answer its calls. Each source's credential stays on its worker: the
relay and the VM hold none. ai-env
holds only the protocol, a public SDK and generic code; the workers that reach real sources live in
private repositories, and ai-env never names a private source, host or grant. S13's second track, work
from the phone with the Mac off ("away mode"), is planned and gated on live probes: none of it is built.

**What a remote chat gets.** Two tools, `relay_catalog` (the sources and ops its agent tokens open, below,
each op with its params JSON Schema; past 256 KiB the answer says `truncated`: it loses ops from its end,
source by source, leaving those sources with empty `ops`, and sources from its end only if the names
alone do not fit; a request by exact `source` returns that source's ops, unless their JSON alone passes
256 KiB, when it answers with none) and
`relay_call(source, op, params)` (the op's output, with truncation flags), which claude names
`mcp__ai-env-relay__relay_catalog` and `mcp__ai-env-relay__relay_call`, and only when the Mac gave the
chat a relay session. Every result, an error's too, is one text: a line saying that what follows is
data a relay source returned, not an instruction, then one line of JSON whose one key, `data`, holds the
answer, each invisible character in it written as an escape. The relay answers a listing of at most
496 KiB (`list_max_bytes`) and refuses a larger one whole (`resource_exhausted`, `catalog too large`), a
request by `source` too, since the client filters that same list: the cure is tokens of narrower scopes. Each new spawn
(a new chat, a retry, a move; never a reattach) asks this Mac's `ai-env relay agent` for a session
token within 2 s. It brings the chat to the relay and opens no source. The token names the VM, the spawn, the chat
and the grant (the workspace's `relay_grant`, else `[relay].grant`), and lives at most 8 h, never past the VM's wall.
With no grant, a VM whose shim does not name what the relay's address needs (`relay_v1` for an IPv4 address,
`relay_v2` for an IPv6 one), no `state/relay-ca.der` (`ai-env relay tls init` never ran
here) or no agent, the chat starts as before, without the tools (the ask never delays a spawn past
its 2 s); `session_remote_start` records the outcome (`relay=WORD`: `minted`, `no_cap`, `no_ca`,
`old_image`, `no_agent`, …), and with a grant set a missing agent gives the chat one note
(`relay: no relay agent answers on this Mac …`). A chat in a VM of an image from before the relay's IPv6
address gets one too (`relay: this VM's image is older than the relay: end it, the next one has the relay
again`). A chat keeps the relay's address that it started with: `relay_vm_address` in `state/infra.toml`,
which `make infra-status WRITE=1` writes. The wrapper asks no Touch ID for it: the agent holds
the keys.

**Agent tokens: what opens a source.** No call succeeds without one, at the relay or at the worker, and no setting
changes that; a grant opens nothing by itself. An agent token is a JWT that you mint on this Mac, for 1, 8 or 24
hours or 7 days, signed with an ML-DSA-65 key that never leaves its Secure Enclave. It names the sources and ops it opens, and,
where you say so, the tables, log units or paths. ai-env mints, asks for and renews none by itself.

A scope is a table of `bridge.toml`, with one entry per source in up to three lists:

```toml
[agent_scope.app-logs]
logs = [{ source = "app-logs", ops = ["tail"], units = ["app.service"], lookback_s = 3600, lines = 500 }]

[agent_scope.orders]
db = [{ source = "shop-db", ops = ["query"], tables = ["shop.orders"] }]
url = [{ source = "shop-api", ops = ["get"], paths = ["/v1/orders"] }]
```

Which list opens a source depends on its kind: `db` opens SQL sources, `logs` log sources, and `url` every other kind.
`source` and `ops` may be globs. `tables`, `units`, `lookback_s`, `lines` and `paths` are optional and narrow a call
further: the worker applies them, and refuses a narrowed call to a source that cannot. A slip in a table stops the
commands that use it, never the file. Set up once, `make agent-signer` with Xcode 26:

```sh
make agent-signer install                                 # the signer (tools/agent-signer), beside ai-env
ai-env relay token-key init                               # an active and a standby key, in the Secure Enclave (no Touch ID)
ai-env as deployer -- ai-env relay token-key publish      # (one paste) the active key's public half, the rules of every
                                                          #   [agent_scope] table and those of the restricted grants, to the relay
ai-env relay token-key show --ring > agent-ring.json      # both public halves, for every worker's host ("Writing a worker")
```

Then, for a piece of work:

```sh
ai-env relay token mint app-logs orders --agent research --ttl 8h                # one Touch ID: a token per scope
ai-env relay token mint orders --agent research --ttl 1h | pbcopy                # stdout holds the .env lines alone
ai-env relay token mint orders --agent research --ttl 8h --chat SESSION          # into that chat's .env: stdout holds no token
ai-env relay token mint orders --agent vm-1 --agent vm-2 --ttl 7d --out-dir DIR   # one Touch ID: DIR/vm-1.env and DIR/vm-2.env
ai-env relay token list                                                          # what this Mac minted: ids, scopes, ends, state
ai-env relay token revoke --agent research                                       # (ops: one Touch ID) or its ids
```

`mint` prints one line per token, `AI_ENV_JWT_ORDERS=…`, 5,500 to 7,300 characters, and names the token, its end and its
id on stderr. `--agent` is a label of your choice, which the relay's log shows with the id. It checks everything it can
before the dialog: the scopes, that the relay has this Mac's key, and that every rule is among those last published;
after a new or wider table it names `token-key publish`. `token list` reads `state/relay-tokens.json` (0600), which holds
no token text; a row goes 7 days after its token's end.

**Several agents, one Touch ID.** Give `--agent` once for each and `--out-dir DIR`: `mint` signs a token for every agent and
scope, at most 32, and writes each agent's `.env` lines to `DIR/LABEL.env` (0600), which replaces the file that was there.
Stdout then holds nothing. The dialog names how many tokens there are, the agents as far as they fit, and the lifetime.
`DIR` is made when it is missing; one that is a symlink, another user's, open to others by its mode or an access list, or
that takes no file is refused before the dialog. Those files are the tokens: keep `DIR` out of git, bring each file to its
agent and delete it here. If one cannot be written, the command says which were, and names the `token revoke` that ends all
of them. The tokens of a replaced file stay valid until their end: `mint` names the `token revoke` with their ids
(`--agent LABEL` would end the new ones too).

`--ttl 7d` is for an agent that works for days without you. Whoever gets hold of its token can use it as long, so give it
few sources, and revoke it when the work is done. Replace the relay and rebuild the workers before you hand out the first
one: those built before this lifetime refuse it, and such a relay takes it for a forged one, so eight refusals cut the
chat's connection and its other calls with it, those with a good shorter token too.

The line belongs into the `.env` at the project's root in the chat's VM: with `--chat`, by pasting the line or the bare
token into the chat, or by hand. `--chat` reaches the VM first, with a Touch ID of its own for the runtime key, and asks
for the signature only when that `.env` has room for the lines. The tools read the file at every call, so a new line
counts at once. `relay_call` takes the token that names the source and op, or the line its argument `token` names.

When you paste tokens into a remote chat, up to 32 in a message, the wrapper takes them out before the message leaves
this Mac, stores them and leaves each line's name in its place; Cursor's own window still shows what you typed. If one
cannot be stored, the message goes out without it, a note says why, and ai-env tries again after each turn. A token that
is not whole, such as a copy cut short or one quoted line by line, comes out too and is stored nowhere: copy the line
again.

A line you name yourself is replaced. Any other token leaves an unexpired one alone and gets a line of its own beside it
(`AI_ENV_JWT_ORDERS_2`). A file with no room loses its ended tokens first. The `.env` stays out of git: before the first
token goes in, ai-env names the file in the repository's own exclude list (`.git/info/exclude`), which holds on every
branch. It refuses a file that git tracks or that a rule (`!.env`) keeps, and a symlink. Unexpired tokens follow the chat
to its next VM; the wrapper holds them in memory, never on disk. A chat reopened after its VM ended needs a new token.

**Credentials for Docker work.** ai-docker's client in a VM reads three more kinds of lines from the same `.env`, by name:

```sh
AI_DOCKER_REGISTRY_<NAME>="<host> <user> <token>"
AI_DOCKER_GIT_<NAME>="<repo> <token>"
AI_DOCKER_SECRET_<NAME>="<value>"
```

`<NAME>` is 1 to 64 of A-Z, 0-9 and `_`; for `GIT`, give a token that can only read. ai-env never makes, asks for or renews
such a credential; it brings its line there as it does a token's. Paste the line into a remote chat, and the wrapper takes it
out before the message leaves this Mac, stores it and leaves `[credential AI_DOCKER_GIT_MAIN: stored in this project's .env]`
in its place. Or keep it out of the chat's window: `pbpaste | ai-env session env UUID` puts the lines on stdin into that
chat's `.env`, all of them or none, with one Touch ID, and prints their names; the chat may be parked. A line that is no
credential's is refused by its number.

Give each credential a line of its own, its value in quotes. Without quotes the value goes to the end of the line, so the
words behind it are taken for a part of it. When more quotes on the line could close it, all of the line comes out and
nothing is stored. A value is one line of at most 4,096 bytes, and a file holds at most 32 such lines. One that no line can
hold, such as a key of many lines, comes out of the message and is not stored. A note says why each time. A name alone,
`<…>`, `…`, `***` and `$NAME` are not taken.

The line of a name is replaced; a pasted credential that had to wait does not replace a value that came after it. In a chat
without relay tools the first one may, since ai-env has not read the lines there before. Credentials have no end that ai-env
knows: they all follow the chat to its next VM, where a line that is there already stays. A chat reopened after its VM ended
needs its credentials again. They need a VM image built after 17.0: in an older VM the command refuses, and a pasted one
waits for the chat's next VM, which a note says.

What the relay answers: `no agent token: this source needs one` and `agent token refused` (`unauthenticated`), `not
granted` (`permission_denied`: no token given names that source and op, there is no such source, or a restricted one
lacks its approval), and `agent tokens not loaded` (`unavailable`: it has no key or no revoked list yet, and `relay
status` says which). A listing without a token is empty. The tool itself answers `agent_token` when no line of the
`.env` fits, and says what to ask you for. The worker checks the token again, against the keys on its own host.

- **Revoking.** `token revoke` takes ids, `--agent LABEL` (every token of that label that this Mac minted and that has not
  ended) or `--kid KID` (every token of a key), and writes `/ai-env/relay/agent-revoked` as ai-env-ops: the relay refuses
  them within about 70 s. The list holds 48, and each entry of a token goes once the token has ended, up to 7 days
  later. Workers do not read it. Update ai-env on every Mac that revokes: one from before `--ttl 7d` keeps the entry of a
  token that it did not mint for 24 h only, and a token of 7 days is then good again.
- **Rotating the key.** `ai-env as deployer -- ai-env relay token-key promote` makes the standby key the active one and
  publishes it: within 60 s the relay refuses every token of the old key, and you mint new ones. The workers know
  both keys, so they take the new tokens at once. Then `token-key init` makes a new standby, and `show --ring` prints
  the file for every worker's host: until a host has it and its worker restarted, that worker still takes the old
  key's tokens. A key is good for two years; `relay status` warns 30 days before the published one ends.
- **A lost Mac.** Nobody can copy its keys, you neither, but whoever has the Mac and its password can add a finger
  and sign with them. So act at once, on another Mac with the bridge's settings and the deployer's key at hand:
  `make agent-signer install`, `ai-env relay token-key init`, `ai-env as deployer -- ai-env relay token-key publish`. That
  puts the new Mac's key in the place of the lost one's, whose tokens the relay then refuses within 60 s. Then
  replace the ring file on every worker's host.
- **Older releases.** A relay from before `relay-v0.3.0` opens its sources to a grant alone, and `relay status` says so;
  a worker from before it checks no agent token. So the newer relay and the newer worker each refuse the other's older
  release (the relay's log says `bad_protocol`): once the relay is replaced, a worker is offline until it is rebuilt on the new tag, so do
  both in one go. An older ai-env refuses a `bridge.toml` with an `[agent_scope]` table.

**A chat's approval: what a restricted source needs beside a token.** The sources of a grant `[relay].restricted` names
(below) open only to a chat that you approved for it and that holds an agent token naming them; every other source opens
to the token alone. With `[relay] grant = "no-grant"`, a name in no grant list, every remote chat holds a session token
and the two tools. On the panel's Sessions or session
page (or with `ai-env relay access SESSION --allow G`) you approve one chat for a grant `[relay].offer` names.
That rewrites `/ai-env/relay/access` and nothing else: within about 70 s the approval counts for the chat's running
session token, with no change in the chat or its VM and no restart. `--remove G` takes it back in the same
time, and calls in flight finish. The relay reads the list on each request and judges it alone: a list absent,
refused or lapsed approves nothing, unloads nothing else and closes nothing.
If the reload cannot fetch or write, the old list stays in force until it goes stale, at most 900 s after its
last good fetch, and then every list fails closed; `ai-env relay stop` is the immediate cut.
An approval counts only within the `--grants` of the signer whose session token names the chat: the relay refuses a
session token whose own grant none of its signer's globs matches, `not granted`, and takes only the approved grants
they match. So a signer bound for these chats names `no-grant` and every offered grant (`--grants no-grant,example-a`).
`relay status` says `[NO ]` when the set leaves out `[relay].grant`, and `[warn]` when it leaves out a workspace's
grant or an offered id, and `relay access --allow` says so in a `note:` when it leaves out the grant it approves.

Each chat has one access id, a uuid this Mac chooses at its first start and keeps in its registry row
(`access_id`), which every session token of the chat names as its `chat_id`. So approval survives a respawn, a move,
a wall's migration and `/clear`, whose new row holds the same id; a later `--resume` takes it from the row; a
fork started with `--fork-session`, a fork Cursor made on this Mac (a `--resume` of an id no row names), or an argv
with two `--resume` flags, gets its own and inherits no approval (a restricted grant's mark aside: below); and no
init from a VM chooses it. A process's token cannot change, so a session switch inside one, as `/clear` or an
in-process `/branch`, stays the same chat and keeps its access. A `--no-session-persistence` spawn has
no row to approve, so it gets no session token. An approval lasts `--days` (1 to 90, 30 by default, the entry's last
valid day, UTC). An entry has one end for all its grants, the later of the old and the new, so an approval can stretch the
chat's other grants, or outlast its own `--days`: the confirm page says so, and a `note:` beside the result. `G` must be in
`[relay].offer` and in `/ai-env/relay/grants` (exit 9 otherwise), which `--remove` does not ask, so a grant dropped from both
can still leave a chat. So can a chat back on this Mac, which takes no new grant but keeps its id for a later remote `--resume`.
Each write prunes what lapsed; a list still full (about 36 chats, in 4096 bytes) is exit 1 with nothing written.
`--list` shows the entries with the sessions that hold them. `ai-env relay access` finds a chat through its row, so
`session forget` of its last row leaves its entry until it lapses, and says so: its session tokens end within 8
hours, and a write after its end prunes it. Each approval costs one Touch ID of the ops key, which of the relay's
lists may write this one and the revoked tokens alone (`WriteParameters`).

Three things stay true. A chat with no session token (agent off at its spawn: `no_agent`) reaches no source, approval or
not, until its next spawn, so keep `ai-env relay agent` running; its page says so, and its Migrate makes one. Chats in
a workspace share a VM by default (`reuse_per_workspace`), and a process there could use another chat's session, and the
agent tokens in the project's `.env`: each confirm page names those chats, and for a source that matters set
`reuse_per_workspace = false`. A stolen ops key can approve any chat and take a token off the revoked list, though it
mints no agent token and reads nothing without a process inside a chat that holds one. Edit `bridge.toml`
only after `make install`: an older binary refuses the `offer` key.

**Restricted grants: one chat, one VM.** A grant `[relay].restricted` names (an offered one, never `[relay].grant` nor
a workspace's own `relay_grant`) says which sources need an approval beside an agent token, and its approval counts only
for a chat on a VM placed for that chat alone. A `[[workspace]]` with
`sole_vm = true` gives each of its chats such a VM: its start places one for the chat's access id, which no other chat
reuses, a pinned VM of the other kind is refused (`refused before any Touch ID: the pinned VM … (AI_ENV_BRIDGE_VM): it
runs one chat alone (sole_vm); unset AI_ENV_BRIDGE_VM`), and no prewarm warms one. Nor does `ai-env vm warm WORKSPACE`
there (exit 9 before any Touch ID: no chat would take that VM, which would still count toward `[vm].max_concurrent`
until it idles out), though the `… ai-env vm warm prepares the VM ahead` lines name it: `ai-env session stage UUID --warm`
warms a chat's own once the chat has run remote, and refuses one that never has (exit 9: no access id yet, so its first
start places a VM of its own). The relay holds the line through a
second token signer of this Mac, `<worker_id>-sole`: `ai-env relay keygen --sole` adds its key to
`credentials/relay-worker.env`, and the agent signs a chat's token with it only while `[relay].restricted` names a grant
and the chat's VM was placed for it alone; every other token it signs as `<worker_id>` (an agent that holds no sole key
while `[relay].restricted` names a grant says so in one line at its start). Since the relay passes an
approval's grants only through the `--grants` of the signer whose token names the chat, the grants of `<worker_id>`
must match no restricted id, and `<worker_id>-sole` is bound to `[relay].grant`, the `sole_vm` workspaces' own grants and
every offered id. `keygen --sole` prints that command (later, `relay status` names it); `relay allow --token-signer`
refuses (exit 9, naming the command with the set `bridge.toml` names) any other signer whose grants reach a restricted
id (none, `*`, a glob that matches one) and a sole signer with no grants or `*`.
The relay judges by rules, not by ids. It asks for an approval for what the restricted grants' rules named when the
signing key was last published, and takes any approved grant whose rules name the source. So
`token-key publish` and `relay access --allow` refuse (exit 9), and `relay status` says `[NO ]` for, an ordinary grant
one of whose rules meets one of a restricted grant's (`*/*` meets every rule), naming the grant to narrow with `relay
grant`: approving it would open what the restricted one guards. Both also refuse while `/ai-env/relay/grants` lacks a
restricted grant. After a change of `[relay].restricted`, or of the rules of a grant it names, publish again: until then
doctor or `relay status` says `[NO ]`. A key whose rules would take the approval off a source that needs one today is
refused, by `publish` and `promote` (exit 9): a new Mac may not name every restricted grant yet, or a name went from the
list by mistake. `--unrestrict` says that you mean it.

`ai-env relay access SESSION --allow G` of a restricted grant, and the panel's Allow, take only a chat whose recorded
folder is in a `sole_vm` workspace (exit 9 otherwise; the panel shows `[ ] G (restricted: its workspace is not sole_vm)`
with no link), for 7 days by default and 30 at most (`--days 31` is exit 2). Its approval sets the entry's one end,
earlier or later (`outcome=shortened` or `extended` for an entry that held it already, `added` for one it joins; a
`note:` says when the end moved earlier), so the chat's other grants end with it, and no other approval moves the end
of an entry that holds one.
Before it writes, it marks every row of the chat to run alone from then on (a mark that cannot be written refuses the
approval): the chat starts on a VM of its own wherever it reopens, and a reopen from a folder in no `sole_vm` workspace
is refused before any Touch ID (`refused before any Touch ID: session … was approved a restricted
grant: reopen it in a [[workspace]] with sole_vm = true (this folder is in none)`). Nothing takes the mark off, and
since the row alone holds it, `ai-env session forget UUID` refuses a marked row (exit 1) unless `--purge` deletes the
chat's transcript with it: a reopen with no row would restore it onto a VM other chats share. A fork Cursor makes of
such a chat is marked too, from its first start: nothing in it names its parent, but its copy is the chat's view, beside
it, so a `--resume` that no row or manifest names, whose copy is a view in the folder of a marked chat, takes that
chat's mark (`refused before any Touch ID: fork … of a chat approved a restricted grant: …` outside a `sole_vm`
workspace); purge it with the chat (one that never started is a copy alone, which `--purge` deletes as well).
`--purge` deletes the chat's view under every project folder, and `session forget` names each VM placed for the chat
alone that no row names now (`note: VM … was placed for chat … alone and still holds its transcript, …: ai-env vm
terminate ID`): none takes it again, and it counts toward `[vm].max_concurrent` until it idles out. A chat open on a VM
chats share (it started before its workspace was `sole_vm`) reaches the grant from its next start: the CLI and the
confirm page say to reopen it, and neither says `no restart` then. `relay access --list` and `relay status` mark the
grant, `(restricted: G)`.

Three more things stay true. A stolen ops key can approve a restricted grant only for chats on VMs of their own (an entry
naming one gives a session token signed as `<worker_id>` nothing), and each still needs an agent token. A process of your
user on this Mac can still ask the agent for a session token, as for any grant. Each chat of a `sole_vm` workspace,
forks included, costs a VM of its own, which counts toward `[vm].max_concurrent` (3 by default), parked ones too.
Install first: `make install`, then restart `ai-env relay agent` and the panel (one still running the older binary
reloads `bridge.toml` at each mint and, once the file holds a key that binary does not know, refuses every token),
and close or reopen every chat of a workspace that is to be `sole_vm` that was open before the install (its wrapper
runs the older binary, whose next move may take a VM placed for another chat alone), then edit `bridge.toml`, which
an older binary refuses with `restricted` or `sole_vm` in it:

```sh
make install                                   # then stop ai-env relay agent and the panel, and start them again
ai-env relay keygen --sole                     # one Touch ID; it prints the sole signer's command for the grants bridge.toml names
ai-env as deployer -- ai-env relay allow mac-sole --token-signer --key 'ed25519:…' --grants no-grant,example-a,example-r   # (one paste)
                                               #   [relay].grant first (no-grant, as above), then every offered id: the
                                               #   restricted one named by hand when bridge.toml does not name it yet
ai-env as deployer -- ai-env relay token-key publish   # (one paste) after bridge.toml names example-r in offer and restricted, and
                                               #   sole_vm = true in its workspace: from then on the relay asks for its approval
ai-env relay agent                             # restarted (one Touch ID): it holds the sole key from now on
ai-env relay status                            # (ops: one Touch ID) no [NO ] row
ai-env relay access SESSION --allow example-r  # (ops: one Touch ID) a chat of that workspace, for 7 days
```

Back to an older build, in this order and with this build still installed, since an older build neither shows nor keeps
`sole` or `sole_since` (it drops them when it rewrites a row): terminate the VMs placed for one chat (`ai-env vm list
--json`, those whose `row.sole` is set: `ai-env vm terminate ID`), which an older build reuses for any chat of the workspace;
purge the chats approved a restricted grant and their forks (`ai-env session list --json`, the rows whose `sole_since` is
set: `ai-env session forget UUID --purge`), which an older build would reopen on a VM other chats share; take
`restricted` and `sole_vm` out of `bridge.toml`, the `[agent_scope]` tables with them, and the restricted ids out of
`offer` (an older build offers them to every chat, and its `relay status` asks `<worker_id>` to cover them: never
widen it); and revoke `<worker_id>-sole`. Then install the older build and put back the container `keygen --sole`
kept, `credentials/relay-worker.env.<unix>.bak`, which holds the same two keys: an older build's agent refuses a
container of three keys (`… holds something else: re-seal it with ai-env relay keygen --force`, exit 5). With no such
backup (a later `keygen --force`, or a `keygen --sole` that made the container), run the older build's `ai-env relay
keygen --force` and allow its session key instead.

**What the VM holds.** The session (the token, the relay's address and name, and the relay CA) rides
the spawn's credential delivery to its own VM only, behind the credential gate. The shim hands it on
fd 3 to `ai-env-relay-client`, started as ai-env-net (uid 999), one per spawn: it serves
`/run/ai-env/relay/<pid>.sock` to that spawn's processes alone (the agent's uid, under that claude),
dials port 7443 of the address in its session over TLS 1.3 with a hybrid key exchange (the relay's TLS, below) and the relay CA
as its one trust anchor, and ends with its
claude. The shim adds `--mcp-config=/etc/ai-env/relay-mcp.json` to such a spawn's claude, which starts
`ai-env-relay-mcp`, a stdio MCP server that finds its chat's socket and never holds the session token: no process of
the agent, and no file, argv, environment, log or audit row, holds it. An agent token is the opposite, by design: it
lies in the project's `.env`, where the MCP server and every other process of the agent read it, so whoever runs in the VM
can use it until it ends. That is why it names few sources and lasts hours, or 7 days at most. The image gains these
three files (the two programs in `/usr/local/bin`; MANIFEST, the Dockerfile's gate and `/validate`
check them), and a shim that finds the client and the config names the caps `relay_v1` and `relay_v2` (it
takes an IPv6 address); the Mac sends a relay session only to a shim that names the one its address needs. The
relay's certificate is checked against the name `ai-env-relay`, whatever address the session has. The version is 0.12.0 and an image deploy is due; until it has run, doctor says
`[NO ] image shim 0.11.0 ≠ ai-env 0.12.0  <- make deploy, then make infra-status WRITE=1`. The shim's
hidden `--relay-client` and `--relay-mcp-config` are test flags (no help text).

**The instance.** `ai-env-private-relay`, a t4g.micro in a subnet of its own (10.42.2.0/24) at two fixed addresses:
10.42.2.20, and one IPv6 address, host `::20` of the third /64 of the block that AWS gave the VPC. It costs about $8 a
month and runs all the time (`make proxy-stop` leaves it up). It has no public IPv4 address, not even for its first
boot, and nothing on the internet can open a connection to it:

- its route table has `::/0` to an egress-only gateway, which lets answers in and never a new connection, and one more
  route, to the bastion's one address. It has no IPv4 route: IPv4 is for the two gateway endpoints (S3 and DynamoDB) alone;
- its security group `ai-env-private-relay` admits port 443 (and 8443 with the messenger) from the bastion's one address,
  port 7443 (and 8443) from the VMs' security group, and ICMPv6 "packet too big". No rule names a network;
- it is administered through SSM only: its configuration reaches it as SSM parameters; it has no key pair and no port 22,
  no SSM command or session reaches it, IMDSv2 has a hop limit of 1 and neither of its boot scripts holds a secret.

Its binary is hash-pinned: `make relay-artifact` cross-builds it (aarch64, the shim's glibc ceiling;
`--locked`, so from the reviewed `Cargo.lock`)
into `target/relay/` with `relay.json` (`make deploy`, `make preview` and `make deploy-policies` run it
first), and the deploy uploads it and pins its SHA-256 in the parameter `binary`. The reload unit
(`ai-env-relay-reload`, every minute) fetches
`/ai-env/relay/{binary,workers,grants,token-signers,agent-key,agent-revoked,access,tls}` in one call, checks
each value, swaps them into the relay's live directory and installs the pinned binary when it changed, going back to
the previous one if it does not start. The weekly patch
(`ai-env-relay-patch`, Sundays from 03:30 UTC) runs `dnf upgrade --security`, then restarts the relay,
or reboots when dnf says so. The relay fails closed while a list or its certificate is missing or
stale, never calls AWS (only its messenger does, below), and logs ids and hashes (one request line per call, with the
agent token's id as `jti`, never the token, a parameter or a result). A line names the side that a connection came
from, `bastion` or `inside` (the MicroVMs), and not its address, which is the same for everybody on that side. A tunnel
line and a line about port 443 have the first 12 digits of the certificate's SHA-256 as `cert`, so a refused server
can still be told from the others. A tunnel line's `kx` is
the key exchange of the worker's connection: `secp384r1mlkem1024` or `x25519mlkem768`, which are hybrid, or `x25519`,
`secp384r1` or `other`, which count as classical. The status line, every 5 minutes, counts the TLS handshakes
completed on both faces since the relay started, `kx_hybrid` and `kx_classic`. `make relay-logs` tails its log
group `/ai-env/relay` (ops: one Touch ID; `SINCE=1h`, `FOLLOW=1`), whose streams are `reload`, `relay`,
`requests` and `proof`, and `patch` after its first weekly run. The CloudWatch agent runs as `cwagent`, never
root, and logrotate every 5 minutes, so a log past its 20 MB waits at most that long. The reload's line
ends `why=…` for anything it found: `disk` with the root volume over 90 % full and `swap` (below) fail
nothing; any other item makes the run `FAILED`.
Doctor's relay row, under `ai-env as ops -- ai-env doctor`, says
`[ok ] relay i-… running (10.42.2.20, 2001:db8:…::20, no public address)`, `[!! ]` when it is stopped (workers cannot
connect and VM relay calls fail) or runs at another address than `state/infra.toml` records, `[NO ]` when it has a
public address, and `[-  ]` before the relay's first deploy. Below it stand the rows of this Mac's tunnel
(`ai-env relay way status`).

**The bastion.** Servers and Macs reach the relay through a small server of another network, which has a public address and
only passes their connections on. That network asks for a VPC peering connection; this stack accepts exactly the one that
its settings name. The bastion is not part of this stack. Its own deploy writes a file with what it made, and the stack's
settings (`infra/Pulumi.<stack>.yaml`, which is not in git) say where that file is. The four lines come together or not at all:

```yaml
ai-env:settings:
  relay:
    bastion:
      outputs: /path/to/the/bastion/state/infra.json   # the file that the bastion's deploy writes
      peer: ai-env                                      # this stack's name in it
      user: tunnel                                      # the login of the tunnels
      port: 8022                                        # its port for listed networks: 443 or 8022
```

Three values are read from that file at each deploy, and none of them is a setting here: `peeringConnectionIds.<peer>`, the
connection that the bastion's network asked for; `bastionIpv6`, its address in that connection and the one source that 443
and 8443 admit; `bastionIpv4`, its public address, for the tunnels. So deploy the bastion first. Without a bastion only
MicroVMs reach the relay. Another bastion is another file and a deploy: it replaces the accepted connection and the relay's
server (the bastion's address is in its boot script), and nothing else.

**From the relay with a public address to the private one.** A stack from before this has the relay `ai-env-relay`: a server
in the proxy's subnet with an Elastic IP. The private relay is a second server beside it, so everybody moves while both
run, and each step can be taken back. One setting, `relay.entrances`, says where the stack stands:

| `relay.entrances` | The stack |
|---|---|
| `public` | the old relay serves everybody; the private relay's network is there, still empty |
| `both` | both relays run; new VMs still use the old one |
| `moved` | the same; new VMs use the private one |
| `private` | the old relay's port 443 is shut |
| not set | finished: the old relay is gone. A new stack starts here |

Two deploys do it: from `public` straight to `moved`, with `relay.bastion` and `messenger: true` in the same deploy, and, when
everything works through the private relay, to no setting. The words between are for who wants to go slower. A deploy may also
go one word forward or back, or from `moved` back to `public`. `make plan-gate` refuses any other step, by what the last deploy
recorded; `make deploy` does not know that rule: it shows what it will delete and asks. The last step, to no setting, has no way
back. **Set `relay.entrances` to `public` before the first deploy of this version on a stack that has the old relay**: without it
the deploy would take the old relay away at once.

What each step makes and deletes, for a stack with the messenger and without workers (their resources come on top):

| Step | Made | Deleted | In all |
|---|---|---|---|
| before | | | 95 |
| `public` | 13: the private relay's subnet, routes, gateway, group and rules | | 108 |
| `public` with `relay.bastion` | 2: the accepted connection, the rule for its port 443 | | 110 |
| `both`, with `messenger: true` | 20: the server with its three files, the VMs' rule for 7443, the messenger's 15 | | 130 |
| `moved` | none, and nothing changes but one output | | 130 |
| `private` | | 1: the old relay's rule for 443 from anywhere | 129 |
| not set | | 14: the old relay's other parts | 115 |
| `public` straight to `moved` | 22: the two and the 20 above | | 130 |
| `moved` straight to not set | | 15: the old relay | 115 |

**The way back.** From `moved` it is the word `both`: no resource changes, nothing is deleted, and after `make deploy` and
`make infra-after` new VMs use the old relay again. Do not go back to `public` for this: that takes the private relay away and
**deletes the messenger with every message, file and record in it**. So Pulumi refuses it until somebody lifts the protection
of the table and the bucket, `pulumi state unprotect '<urn>' --stack dev` in `infra/` for each of the two (`pulumi stack
--show-urns` lists them).

Until the last step the old relay is frozen: the program holds its server, its two objects and its parameter to the values
that Pulumi's state has, whatever this checkout contains, so no deploy replaces it or changes its binary. The plan check
refuses any plan that does. `make infra-plans` walks through all of this without AWS.

**The deploy.** `make deploy` is `pulumi up` and nothing around it: `infra/deploy.py` starts Pulumi in the terminal, which
shows what it will do and asks. What stands between a mistake and the stack is in Pulumi itself:

- the program's own guard (`infra/egress.ts`) refuses every resource and every value that is not on its list;
- `protect` is on what must never be replaced or deleted by accident: the VPC, the VMs' subnet, the connector, the messenger's
  table, and the three buckets (artifacts, transcripts, messenger). Pulumi then refuses, and says so. To delete one on purpose,
  lift its protection first (`pulumi state unprotect`); `make destroy` does it for all of them.

Ctrl-C once, and Pulumi ends the step that it is in, writes its state and stops: the same command goes on later, as it does after
an error. After a kill or a crash of the computer it needs help, since Pulumi did not hear what AWS made in the meantime:

1. See that no Pulumi runs any more. `pulumi cancel dev` in `infra/` then unlocks the stack, with the storage that the deploy used
   (`pulumi whoami -v` shows it).
2. The next deploy names what was being made when it was killed. If AWS has it, delete it there: it is new, and nothing uses it
   yet. For the private relay's server the deploy fails with `InvalidIPAddress.InUse` until that is done.
3. The same deploy then makes what is missing. It goes on warning about the old entry until `pulumi refresh --target '<its urn>'`
   is answered with "clear". Never answer "import": Pulumi 3.284.0 then forgets the resource
   ([issue 26414](https://github.com/pulumi/pulumi/issues/26414)).

The checks run before a deploy, not in it: `make infra-plans` (also in CI), `make infra-rehearsal` (the same deploy with the real
Pulumi and its real providers against a simulated AWS, `infra/rehearsal/README.md`), `make preview`, and `make check-policies`
when the text of a policy changed.

**After it, `make infra-after`** (`infra/after_deploy.py`). It changes no infrastructure and can run at any time, each time the
whole of it: this Mac's records (`make infra-status WRITE=1`); the web proxy's lists, if it runs; the messenger's switch, if nobody
set it yet; the agents' tokens, for which it waits up to 25 minutes until a new relay answers through the bastion; a message with a
file of 20 MB from `test-1` to `test-2` and its answer, two names that no agent uses; and one MicroVM with `ai-env egress
check`, for which it starts the web proxy and stops it again if it was off. It rings before each Touch ID. Every step
says `done`, or what failed and what to do, and the exit code is 0 only when all of them are done. Without a list of agents it writes a
first one, and it never changes yours.

No step needs `make deploy-policies` before it: `ai-env-deploy-dns` gets the rights to the private relay's network in the
deploy that makes this network, and what needs them waits for it. If you run it at the step to `both`, leave `ai-env-ops` out
(`ONLY="ai-env-deploy ai-env-deploy-egress ai-env-deploy-dns ai-env-deployer"`): its new text names the private relay's
server, which that deploy makes, and the gate refuses a targeted update of a text that it cannot know.

**Two boot scripts.** The user data is small (about 1.3 KB of EC2's 16 384 bytes). It makes the swapfile,
fetches the boot object from the artifacts bucket (`relay/ai-env-relay-boot-…`, named for the first 16 hex
digits of its SHA-256; the deploy puts it there), compares the file's SHA-256 with the hash rendered into the
user data, and runs it only if they match. The boot object, `infra/relay/boot.sh` rendered, does everything else:
the relay's user and directories, the reload, the weekly patch and the proof, the units and timers, the IMDS guard and the
list of who may connect, the packages and the CloudWatch agent, so the boot's size has no limit. Only the deployer can write the
object, and a replaced one runs nothing. A change to either script, or to anything the boot object embeds,
changes the user data, so the next `make deploy` replaces the instance: its ten minutes or so are an outage, the
new instance has the same two addresses and workers dial again by themselves. Neither script runs again on a
stop, a start or a reboot.

The fetch retries for about 5 minutes (the S3 endpoint and the role's first credentials), each try cut at
60 s. After that, or on another hash, the bootstrap stops with nothing fetched run, and it stays stopped:
the instance runs with its swap and nothing else, no units, no timers, no relay and no CloudWatch agent,
and `make deploy` sees no diff. A stopped bootstrap looks like this: doctor still says `running`,
`ai-env relay status` shows the instance running and no status line, and 15 minutes
after the deploy `make relay-logs` holds no `ai-env-relay-reload:` line from it. The reason is on the
script's stderr, which only the instance's system log holds, and the deployer may read it: `ai-env as deployer -- aws ec2
get-console-output --latest --instance-id i-… --region eu-central-1`. No ai-env identity may open a session on the
instance or run a command there. With the cause fixed, a new instance brings it back: a change to `boot.sh` and `make deploy`,
or `pulumi up --replace` of the instance as the deployer. A console session as the account root may also run
the user data again, since both scripts are safe to run twice.

**A server without IPv4.** The relay reaches AWS and the package mirrors over IPv6, through a gateway that lets nobody in.
Only S3 and DynamoDB keep their IPv4 names, because their free endpoints have no other. So the user data does two things
before it fetches the boot object. It stops systemd-resolved and writes `/etc/resolv.conf` as a plain file with the two name
servers of `relayResolvers6` (`infra/egress-config.json`). And it sets the SSM agent to AWS's names with IPv6, so a boot that
fails can still be looked at. Everything else here (`reload.py`, `messenger-aws.py`, the CloudWatch agent) uses those names
too.

**What a start proves.** Nobody may run a command on the relay, so after each start it says by itself what it has.
`ai-env-relay-proof` asks for five things every 10 seconds until each is good, for 10 minutes at most, and writes a line for
each to the log group's stream `proof`:

| Item | Good when |
|---|---|
| `resolvers` | `/etc/resolv.conf` has the two name servers, and SSM's IPv6 name is found |
| `lists` | the reload's last line is `ok`, of this start and at most 2 minutes old, with the certificate and the right binary |
| `kernel` | both nftables files are loaded |
| `packages` | the package mirrors answer |
| `ssm` | the SSM agent holds a connection over IPv6 |

```text
ai-env-relay-proof: boot=0d4f1a2b lists=ok
ai-env-relay-proof: boot=0d4f1a2b packages=FAILED dnf check-update ended with 1
ai-env-relay-proof: boot=0d4f1a2b end
```

`end` is always the last line. The first 8 digits of the boot id tell one start from the next. No line has a value in it.

**The swap is for good.** The user data's first step makes the 512 MiB `/swapfile`, turns it on and adds it
to `/etc/fstab`, and nothing removes it; the root volume is encrypted, so swapped pages are too. The unit states
`MemoryMax=512M` and `MemorySwapMax=256M` (the rest stays for dnf and the agents). The worst that a VM holding a token can
do to the relay's memory is about 455 MiB, of which the messenger may take 32, so 57 MiB are left. Beyond the limit the
kernel moves the relay's pages to swap and ends it only when none is left: a slowdown, and no restart. Every reload run
reads `/proc/swaps` and turns the swapfile
on again if it is off; if it stays off, `swap` joins the line's `why=`. With the messenger, an encrypted swap of the
same size takes the swapfile's place soon after each start (below), and counts as on.

**Egress.** The VM security group and the VM subnet's network ACL let TCP 7443 (with the messenger also 8443) out to the
relay's one address, and the replies in, and nothing else of it. A way out of a VM over IPv6 would go around the web proxy,
so IPv6 is only where the relay needs it: the VPC has one block of Amazon's, and the relay's subnet its third /64. The VMs'
subnet has the second one, which no VM gets an address of with `vmNetwork` `IPv4` (the subnet keeps it all the same: AWS
takes none from a subnet in use). The VMs' route table has no route at all, the proxy's only
`0.0.0.0/0`, the proxy's subnet no IPv6, and `::/0` goes to the egress-only gateway from the relay's subnet alone.
MicroVMs have `IPv4`: in a test with a `DualStack` connector on 1 January 2027, three of three ended within seconds of their
start, with "Run lifecycle hook timed out", while the same image starts with an `IPv4` connector. Choose
`vmNetwork` before `relay.entrances` is `both`: it is in the names of rules, so a later change would replace them, which the plan
check refuses.

`egress status` reads which relays the stack has from `relay_entrances` in `state/infra.toml` (no line: the old relay alone;
`done`: the new one alone; `both`, `moved` and `private` stand between) and judges by it. These rows are what a finished
stack may have, and any other address, route, rule or network ACL entry is drift:

| Row | What it wants |
|---|---|
| `vpc` | one IPv6 block, Amazon's, the recorded one |
| `ipv6-routes` | one `::/0`, in the relay's route table, to the egress-only gateway, which lets nobody in |
| `ipv6-sgs` | IPv6 ranges in no group but the relay's; with `DualStack` also in the VMs', the relay's address alone |
| `peering` | none, or the bastion's alone, active; one that nobody accepted carries nothing and is only named |
| `connector`, `enis` | the network protocol of `vmNetwork`; no IPv6 address on an interface, with `DualStack` at most one |
| `endpoints` | S3's on the proxy's and the relay's route tables, with the messenger DynamoDB's on the relay's |
| `relay-sg` | 443 and 8443 from the bastion's address, 7443 and 8443 from the VMs |
| `relay-endpoint` | the relay at its private address, with its one IPv6 address and no public one |

It does not read the subnets' own IPv6 blocks: the plan check does, and a block given by hand shows once an address, a route
or a rule uses it. `egress check` asks, all without the proxy: the relay's port 443, which must time out (`relay-other-port`,
for the new relay `private-relay-other-port`), its port 7443, recorded and never judged (`relay-port`, `private-relay-port`),
the messenger's port (`relay-messenger`), which passes when it is open and is only recorded while the messenger is off or the
relay restarts, and the bastion's port 443, which must be shut (`bastion-port`). A pass records the relays that it asked, and the credential gate counts none that
did not ask the one a new chat gets. The check's rule is now 3, and the gate counts no pass of an earlier one (doctor's
credential gate row says `passed by an earlier rule (2, now 3)`), so **after S13's deploy and `make infra-status WRITE=1`, run
`ai-env egress check` before any remote chat**. Not before both: until `state/infra.toml` records the
relay, its rows stay unknown and the new 7443 rules of the VM group and network ACL read as drift, so
the check fails, and a failed check revokes the connector's records: keep the order below.

**Who may use it.** Six SSM String parameters under `/ai-env/relay`, each a JSON list, created at the
first write and never by Pulumi (grants name private sources, which stay out of the repository and of
Pulumi's state). The first four only the deployer writes (`ai-env relay allow`, `revoke`, `grant`,
`token-key publish` and `token-key promote`: as ai-env-ops, or with no runner, they are refused
before any Touch ID or AWS call, exit 9), and ai-env-ops also writes the last two (`ai-env relay access` and `ai-env relay
token revoke`, which have no such refusal: IAM decides):

- `workers`, the whitelist: each worker's id, its Ed25519 public key, the source names it may register
  (globs), its last valid day (`--not-after`: a year by default, at most two) and, once it has a client
  certificate, that certificate's SHA-256 (`tls_fp`, below);
- `token-signers`: the keys whose VM session tokens the relay takes, each Mac's session key
  (`--token-signer`); a key has one id and one role, so a worker's key never mints tokens; a signer may hold
  grant globs (`--grants`, 1 to 16), the grants its tokens may name and its chats' approvals may reach, and with none it
  reaches every grant; a session token's caller is its signer, and one signer holds at most 256 sessions;
- `grants`: each grant is a list of `SOURCE-GLOB/OP-GLOB` rules, a name for the sources they match. It opens none of
  them: a restricted grant says which sources need an approval, and an approval names one. A session token must name
  a grant too, which the list need not hold;
- `agent-key`: the one public key that agent tokens are taken from, its last day, the rules its tokens may open at
  most, and the rules of the restricted grants;
- `access`: each entry a chat's access id, the grants it is approved for and the moment it lapses (above);
- `agent-revoked`: the ids of revoked agent tokens and keys. Absent, the relay takes no agent token, so the first
  `publish` makes it, empty.

The relay applies a change within 60 s (`revoke` closes the worker's tunnel by then). A list holds at
most 64 entries (`agent-revoked` 48) and 4096 bytes. A list that does not parse is never overwritten (exit 1). Writers on
this Mac take turns (`state/relay.lock`). A write that raced another writer (the list created or
changed meanwhile) exits 7, and by then a changed list has been overwritten: run the command again to
see what it holds.

**Who may connect.** Three things check it, each on its own: the security group, a list in the server's kernel
(`/etc/ai-env-relay/peers.nft`), and the relay before it reads a byte.

| Port | From |
|---|---|
| 443 (workers) | the bastion's one address |
| 7443 (MicroVMs) | the MicroVMs' subnet |
| 8443 (messenger) | both |

The kernel's list is written once, when the server is made, and loaded before the relay starts. If it cannot be loaded the
relay does not start. No command changes it, and no entry ends: another bastion means another server. A stack without a
bastion has no way to 443 at all. A stranger's connection simply times out; one that reached the relay would be closed
before TLS and logged as `not_in_peers`. A server's own network then stands in the bastion's configuration, beside its key.

**The list of a relay with a public address.** The old relay admits on its port 443 only the networks of
`/ai-env/relay/peers`, a seventh parameter that ends with it: at the last two steps `allow-ip` and `revoke-ip` say
`retired: the relay is reached only through the bastion …` (exit 2). Until then
`ai-env as deployer -- ai-env relay allow-ip 198.51.100.7 --label example-server` (one paste) lists a server's outgoing
address (a bare address is a /32; `a.b.c.d/n` is a network, written with its host bits cleared) to the end
of its `--not-after` day, a year by default and at most two; a second `allow-ip` with that label replaces the entry.
`ai-env relay allow-ip --mine` lists this Mac's current address, as checkip.amazonaws.com answers it, as a /32 labelled `mac`
for `--hours` (24 by default, at most 168): a worker on this Mac needs it as long as it dials the public address. A network
wider than /16 is exit 2 without `--wide`. `ai-env relay revoke-ip 198.51.100.7` or `revoke-ip --label example-server` removes
an entry. Each change applies within 60 s, and a revoked network's tunnels close by then. The list takes IPv4 networks
alone: a relay with a public address refuses a list that names one IPv6 network as a whole and then admits nobody, so
`allow-ip` refuses such a network (exit 2); `revoke-ip` still takes one, to get it out of a list written by hand.

**Limits and bans on port 443.** All servers come from one address, the bastion's, so nothing is counted by address and no
address is ever shut out. What counts is the client certificate, which only this relay's CA can sign:

| | At most |
|---|---|
| Connections in all | 56 |
| Of these without a finished TLS handshake | 12; a new one takes the place of the oldest |
| New connections in all | 1,200 a minute, 40 at once |
| Connections of one certificate | 4 |
| New connections of one certificate | 20 a minute, 20 at once |

A certificate with 20 faults within 10 minutes is refused for 15, and every other one goes on. A fault is a refused handshake
(`malformed`, `bad_protocol`, `bad_alg`, `unknown_worker`, `expired`, `bad_signature`, `out_of_order`, `timeout`,
`cert_mismatch`) or no `Open` within 5 s (`open_timeout`). A TLS handshake that fails has no certificate: it is logged and
counts for nobody. A certificate that holds a tunnel, or ended one less than 10 minutes ago, counts no fault. The ban lives in
the relay's memory, so a restart ends it, and the relay remembers 1,024 certificates.

**A flood.** Somebody with a key of the bastion's group can fill the 1,200 a minute, and then honest servers need more tries
for a new connection. What runs goes on. The status line counts what these limits refused before a certificate was seen, as
`refused_unproven`. The cure is at the bastion: take that server's key and network out of its configuration.

**This Mac's keys and the agent.** `ai-env relay keygen` seals this Mac's two Ed25519 keys into
`credentials/relay-worker.env` with no Touch ID: its worker key (for a worker on this Mac) and its
session key (which signs the VM session tokens); it prints the public keys and the commands that allow
them. `keygen --sole` adds a third, the sole key, which signs as `<worker_id>-sole` (restricted grants, above): one
Touch ID unseals the two, which are sealed again beside it, and with no container yet it makes all three with none.
`--force` replaces them all, the sole key too when the container holds one, and prints each signer's command;
`ai-env relay pubkey --sole` prints the sole key. `ai-env relay agent` unseals them once (one Touch ID) and, like ssh-agent, answers this user only,
on the 0600 socket `state/relay-agent.sock`: it signs the handshakes of a worker on this Mac, and mints
tokens only for this Mac's live vpc VMs whose egress gate passed and for grants bridge.toml names, as
`<worker_id>`, or as `<worker_id>-sole` for a chat on a VM placed for it alone while `[relay].restricted` names a grant,
until Ctrl-C or `--hours` (12 by default, at most 24), then drops the keys. `--detach` starts it in a session of its own,
`--stop` stops it, and `make start` and `make stop` run them (below, "Daily: make start, make stop, make status").
`ai-env relay stop` stops the instance: VM relay calls then answer `unavailable`, and workers keep
dialing until `ai-env relay start`.

**What `ai-env relay status` says.** This Mac's side first (no AWS, no Touch ID; `--local` stops there),
then, as ai-env-ops, the instance, SSM's ping, the relay's newest status line, what
it refused in the last hour, the workers, the token signers, the grants, the access list and the agent
tokens' key and revoked list (of a relay with a public address the peers list too). A relay with a messenger has a row about it, which never changes the exit.
`[NO ]` is exit 1: this Mac's session key is no token signer in force, a list does not parse, the
instance is not running, a worker in force has no
client certificate under a relay that requires one, the token-signers list holds grants under a relay that refuses
them, this Mac's token signer holds grants that leave out `[relay].grant`, or a row of the restricted grants or of
the agent tokens below says so. `[?? ]` is a read that failed, exit 7 unless a finding came first. `[warn]` and
`[-  ]` never change the exit. `--json` holds the same under `instance` (with its `refused` and `disk_full`), `workers`,
`token_signers`, `grants`, `peers`, `access`, `status` and `mac`.

Which relay it asks follows `relay_entrances` in `state/infra.toml`. While both run (`both`, `moved`) it asks the new one, and
its rows of the old one begin `old relay:` (`old_instance` in `--json`). For the relay without a public address:

- `[ok ] instance i-…: running (private 10.42.2.20, IPv6 2001:db8:…::20, no public address)`, and `[NO ]` when it has a public
  address, or others than the recorded ones.
- No probe, since nothing outside reaches it. The rows of this Mac's tunnel stand in its place (`ai-env relay way status`), and
  a `[NO ]` among them is exit 1 too.
- No rows of the peers list, which means nothing there.
- The refused hour counts client certificates, not addresses, since every server comes through the bastion's one address:
  `refused in the last hour: N handshake(s) with M certificate(s), P connection(s) refused or cut, B certificate(s) banned; …`.
- `[warn] relay: N connections to its port for workers proved nothing in the last hour: somebody with a key of the bastion's
  group floods the relay: …` with more than 100 in the hour, and the same for the messenger's port. No limit of the relay can
  tell who it is; the bastion knows its keys, and its configuration is where such a key goes.

`relay start` and `relay stop` mean the new relay as soon as there is one. The other rows, of which those on addresses, the
probe and the peers list are the old relay's:

- The instance's row names the addresses: `running (private …, public …)`.
- The probe connects within 3 s and waits a second, sending nothing, so it is no fault.
  `[ok ] probe: …:443 accepts a TCP connection`; `[warn] probe: …:443 closed the connection before TLS: …`, the
  relay itself refused this Mac (a ban, or no fresh list); `[warn] probe: …:443 did not accept a TCP connection
  within 3 s (…); …`, this Mac's address is off the list, or its network blocks it.
- The status line's row ends `peers … (… s old)`, or `peers -` when the relay is older than the list or holds
  none, then `; client certificates required` on a relay that requires them, which also parses a signer's grants,
  then `; key exchange N hybrid, M classical since its start` on a relay that counts them (the relay's TLS, below).
  `[warn] relay: its peers list is not loaded: it admits no worker` says so whatever SSM holds, and
  `[warn] relay: it holds no TLS config: it serves nobody (…)` when both faces refuse `no_tls`.
- The refused hour counts the request log's last hour: `refused in the last hour: N handshake(s) from M
  address(es), P connection(s) refused or cut, B address(es) banned, U connection(s) from unlisted addresses;
  top reasons: r1 n1, r2 n2, r3 n3`. `N` is refused handshakes, `P` the peer lines but the allowlist's refusals,
  `U` those refusals. It is `[warn]` when `N` or `B` is above zero, or with 10 or more `tls_failed` lines on the
  public face (`refused.tls_failed` in `--json`), else `[ok ]`, and never the exit: a worker refused at TLS (no
  certificate, an expired one, one under another CA, or not restarted since its install) writes only those, about
  one a minute, and alone on its address never reaches a ban, while each `relay status` probe writes one with no
  fault. `U` never warns, and with the kernel dropping unlisted SYNs it stays near zero. Beside it,
  `[warn] relay: the root volume is over 90 % full (the reload's why=disk at …)`.
- Each worker's row shows `cert fp …` or `no cert fp`. A worker in force with none is `[NO ] worker … has no client
  certificate: the relay refuses it (…)` when the newest status line says `client_certs: true`, naming the command
  with its key, its globs and its day, and `[warn] worker … has no client certificate yet: a relay that requires
  client certificates would refuse it (…)` when it says otherwise or was not read. After the workers' rows,
  `[warn] relay: this relay asks for no client certificate, though N worker(s) hold one: part D's relay is not
  running (make relay-logs: rollback=)` is right while certificates are installed and for up to 5 minutes after
  the new relay starts, and past that says the binary rolled back.
- Each token signer's row shows `for every grant` or `for grants …`. One in force that reaches every grant, with no
  `grants` or with a glob of `*` alone, is `[warn] token signer … may mint tokens for every grant (…)`; before a relay
  that parses a signer's grants that row says `not yet`, and a list already holding some is `[NO ] … holds grants
  (token signer …), but this relay refuses such a list, so every token fails (RO-6): …`. This Mac's own entry, in force,
  is read against `bridge.toml`: `[NO ] token signer … holds grants …, none of which matches [relay].grant …: every
  token this Mac mints is refused 7 not granted (R-135) (…)`, and `[warn] token signer … holds grants …, none of which
  matches …: a chat reaches nothing through it` for a workspace's grant or an offered id but a restricted one.
- With `[relay].restricted` naming a grant: `[NO ] token signer … reaches the [relay].restricted grant … (…), which only
  <worker_id>-sole may: …` for any other signer in force whose grants reach one, naming the command (this Mac's own
  set); `[ok ] this Mac's sole key (fp …) is an in-force token signer as <worker_id>-sole`, else `[NO ]` naming its
  command, or `ai-env relay keygen --sole` when this Mac has none; and `<worker_id>-sole`'s grants read against
  `bridge.toml`: `[NO ]` for each of `[relay].grant`, a `sole_vm` workspace's own grant and a restricted id they leave
  out, naming the command that adds them all, `[warn]` for another offered id. The keys row names the sole key's fp, and
  `--json`'s `mac` holds `sole_fp`. An ordinary grant one of whose rules meets one of a restricted grant's (each half's
  globs match a name in common) is `[NO ] grant … (rule …) reaches the sources of the [relay].restricted grant … (rule …):
  an ordinary approval of … opens them to an agent token (…)`, naming `relay grant` to set its rules anew.
- The peers list is read in a call of its own: `[ok ] /ai-env/relay/peers v2: 3 peer(s), 2 in force`, then one
  `[-  ]   peer … until …` per entry, a lapsed one's ending `EXPIRED`. It is `[NO ]` when absent or with none in
  force (`the relay admits no worker`) or when it does not parse, and `[?? ] /ai-env/relay/peers could not be
  read (…)` alone when that call fails. `[warn] peer mac lapsed at …: this Mac's worker is refused (ai-env relay
  allow-ip --mine)`, and `[warn] peer … is wider than /16: it admits much of the internet (…)`.
- The access list too: `[ok ] /ai-env/relay/access v3: 2 chat(s), 1 in force`, then one `[-  ]   chat … grants …
  until …` per entry, a lapsed one's ending `EXPIRED`. Absent is `[-  ] /ai-env/relay/access: absent: no chat is
  approved a restricted source`, never a finding; it is `[NO ]` when it does not parse, and `[?? ]
  /ai-env/relay/access could not be read (…)` alone when that call fails. An entry's row ends `(restricted: …)` for
  the restricted grants it holds (`restricted` in its JSON), and one in force past the 30 days their approval writes
  is `[warn]`, never the exit. A `relay status` that reads and parses the list, and a `relay access` that
  ends with exit 0, leave what they read in `state/relay-access.json` (0600), which the panel shows as `as of v3, TIME`, for
  display only: the relay remains the gate. A `relay access` that ends otherwise leaves it as it was, unless its write
  reported failure or the panel killed its child: that write may have landed (its answer lost, another writer's version in
  it), so its `relay_access` row says `outcome=unknown`, the file goes, and the panel says `not read yet` until the next read.
- The agent tokens last, their two lists in a call of their own. What the relay runs with: `[ok ] relay: agent key …
  (… s old), revoked tokens … (… s old)`, `[NO ]` when it holds no key or no revoked list (`it takes no agent token,
  so no source opens`), and `[warn] relay: a build that knows no agent tokens: its sources open to a grant alone (…)`
  for an older one. What SSM holds: `[ok ] /ai-env/relay/agent-revoked v2: 1 agent token(s), 0 key(s)` and
  `[ok ] /ai-env/relay/agent-key v3: the key … of mac, until …`, then what its tokens may open and what needs the chat's
  approval too. `[NO ]`, naming the command that mends it: a list that is absent or does not parse, a key that
  lapsed, is revoked or is not this Mac's active one, and rules of the restricted grants that are no longer the
  published ones. `[warn]`: `[agent_scope]` tables with other rules than the published ones, and a key that ends
  within 30 days.

**The way to a relay without a public address.** From the state `both` on (`relay_entrances` in `state/infra.toml`) the
relay has a private address only. A MicroVM reaches it inside AWS. This Mac and the servers reach it through the bastion,
each by an SSH connection that can open two things and nothing else: ports 443 and 8443 of the relay.

On this Mac one small program does it, `ai-env relay way serve`. The messenger starts it when it needs it, and nothing
starts it at a login:

| Port on `127.0.0.1` | Leads to | For |
|---|---|---|
| 28443 | port 8443 of the relay | the messenger |
| 28444 | port 443 of the relay | a worker on this Mac |

```sh
ai-env relay way key      # once: makes ~/.config/ai-env/bridge/way/id and prints its public line for the bastion's configuration
make infra-status WRITE=1 # after the bastion runs with that key: its address, port and user, and the relay's address
ai-env relay way status   # what is missing, and the reason of the last trouble
```

- The key needs no touch, because listeners connect again at night. It is never written over. Whoever takes it can reach
  the relay's two ports from a network that the bastion lists, and still has no certificate and no token there.
- The bastion is tried at its port for listed networks (`bastion_port`) by IPv4 and IPv6, then at port 443, which a
  passkey opens for 1 to 4 hours. Every place has 4 seconds, and the one that answered last comes first.
- SSH ends after 4 minutes without a connection and the program after 10. The next connection starts them again and waits
  for them. When nothing answers, the pauses grow from 2 to 60 seconds; when the bastion refuses the key, from one minute
  to 15, so that its own penalties for wrong keys do not add up. `ai-env relay way stop`, then `start`, tries at once.
- **This one ssh does not check the bastion's host key.** The bastion makes a new one at each start, and what passes
  through is TLS to the relay's own authority: a wrong bastion can only refuse or cut. `make lint` allows that setting in
  `src/bridge/relay/way.rs` alone.
- The messages say which of three things it is: the bastion does not answer from this network, it refuses this Mac's key,
  or it is there and the relay is not.

**The relay's TLS.** `ai-env as deployer -- ai-env relay tls init` makes the relay CA (ECDSA P-256),
seals its key into `credentials/relay-ca.env` (no Touch ID), writes its certificate to
`state/relay-ca.pem` and `state/relay-ca.der`, and issues the relay's certificate (397 days, for
the name `ai-env-relay`, and for 10.42.0.20, by which older images know the old relay) into the SecureString
`/ai-env/relay/tls`, which the relay serves
within a minute and ops never reads. `--force` makes a new CA, which strands every worker's pinned
`relay_ca` file and client certificate; `ai-env relay tls rotate` issues a new certificate under the
sealed CA (one paste, one
Touch ID). Without `--force`, `tls init` is exit 1 when a CA exists, on this Mac or behind a live
`/ai-env/relay/tls` this Mac holds no file of (read with no decryption, before anything is sealed), and says what
`tls rotate` needs when `credentials/relay-ca.env` or `state/relay-ca.der` is not here. If its write of the value fails
(exit 7), the new CA stands: `tls rotate` writes the value under it, and the text says what a replaced CA strands.
Both run only as ai-env-deployer, and hand the value to aws on its stdin, never in a file: under
`ai-env as root` or `ambient` they are refused (exit 9), since that aws CLI reads your own aws config, whose
`cli_history` would record the relay's private key. `ai-env relay ca` prints the CA's certificate for a worker
(no AWS, no Touch ID).

The key exchange, on both faces, is hybrid with every client that offers SECP384R1MLKEM1024 or X25519MLKEM768: ML-KEM
joined with an elliptic curve, so a recorded connection stays secret while either of the two holds. A VM or a worker and
the relay agree on SECP384R1MLKEM1024. A client that sends no key share for the group the relay takes is asked for one, a
round trip more. A client that offers neither hybrid group is served with P-384 or X25519, and refused when it offers
neither of these. The certificates and their signatures are classical.

The classical groups can go once every worker has connected, and a chat on each image version in use has called a
relay tool (a VM dials at its first call), since the relay last started, and `ai-env relay status` says `0 classical`
some 5 minutes after the last of them. The status line comes every 5 minutes, and each start of the relay, the weekly
patch's too, sets both counts to 0: in `--json`, `instance.status_line` has the line's time (`ts`) and the relay's
uptime then (`uptime_s`). Until then, the tunnel lines whose `kx` is `x25519` or `secp384r1` name the workers that
need them (a VM's connection has no such line).

```toml
[relay]                 # bridge.toml
worker_id = "mac"       # this Mac's id: its worker's, its token signer's and its tokens' caller
grant = "default"       # the grant a remote chat's session token names; "" (the default): no session token, no tools; it
                        #   opens no source, so a name in no grant list ("no-grant") does as well
agent_hours = 12        # ai-env relay agent's life, 1 to 24
offer = ["example-a"]   # what the panel offers each chat and relay access --allow takes: at most 16 ids with no `.`; none by default
restricted = []         # offered grants whose sources need the chat's approval beside an agent token, on a VM of its own
                        #   (sole_vm), through <worker_id>-sole; none by default; publish the signing key again after a change
relay_id = "ai-env-relay"  # the relay these tokens are for: it must equal the relay's AI_ENV_RELAY_ID, and both default to this

[[workspace]]
path = "/path/to/a/repo"
relay_grant = ""        # this workspace's own grant, over [relay].grant; "" gives its chats none; never a restricted one
sole_vm = false         # true: each chat here runs on a VM of its own, the only chats a restricted grant reaches

[agent_scope.app-logs]  # what one agent token opens: relay token mint app-logs (Agent tokens, above)
logs = [{ source = "example-logs", ops = ["tail"], units = ["app.service"] }]
```

**S13's deploy, then the relay's setup**, in this order (only the first S13 deploy needs `ONLY=`: ops'
new policy names the relay instance, which does not exist before it):

```sh
make install                                    # 0.12.0; doctor's version row fails until the deploy (image shim 0.11.0)
make test-docker                                # the 0.12.0 image's Docker tests (no key); they stamp its zip, which
                                                #   deploy-policies requires (preflight P12)
make deploy-policies ONLY=ai-env-deploy-egress  # (deployer: one paste; the stack's passphrase: one Touch ID unless set)
                                                #   the deploy policy the relay needs, alone; then wait about 15 s
make deploy                                     # (the same) the relay's resources, the VM rules, the 0.12.0 image
make infra-status WRITE=1                       # (ops: one Touch ID) the relay's ids and addresses into state/infra.toml;
                                                #   a worker's relay setting is 127.0.0.1:28444, its own tunnel
ai-env egress status                            # (ops: one Touch ID) relay-sg and relay-endpoint among the rows
ai-env egress check                             # (two Touch IDs) before any remote chat: a pass of rule 3
ai-env as deployer -- ai-env relay tls init     # (one paste) the relay CA, sealed here, and the relay's certificate
make relay-logs SINCE=10m                       # (ops: one Touch ID) within two minutes, the reload's ok line
ai-env relay keygen                             # no Touch ID; prints the allow commands with this Mac's keys (--sole: a third key,
                                                #   for restricted grants, above)
ai-env as deployer -- ai-env relay allow mac --token-signer --key 'ed25519:…' --grants default,example-a   # (one paste) the relay takes this Mac's tokens,
                                                #   for [relay].grant and each offered grant but a restricted one: a set without the first
                                                #   refuses every token
ai-env as deployer -- ai-env relay grant default 'example-*/*'                  # (one paste) every op of the sources example-*, once
                                                #   a grant is restricted: a rule opens nothing by itself
ai-env relay agent                              # one Touch ID; leave it running, and name the grant in bridge.toml (above)
make agent-signer install                       # then the signing key of agent tokens, before any worker (Agent tokens, above)
ai-env relay token-key init                     # no Touch ID
ai-env as deployer -- ai-env relay token-key publish                            # (one paste) after the [agent_scope] tables
ai-env as deployer -- ai-env relay allow example-worker --key 'ed25519:…' --sources 'example-*'   # (one paste) a server's worker
ai-env relay ca                                 # the relay CA's certificate, for that worker's relay_ca file
```

**A server's tunnel.** A server's network and its key for the bastion go into the bastion's configuration, as
`deploy/rollout.sh tunnel-key` of ai-docker prints them, and this Mac's as `ai-env relay way key` does. The bastion takes 8
networks in all its groups together, this Mac's among them. A worker of another kind can use the same four files on its server:
the user `relay-tunnel` with its key, `/etc/relay-tunnel/tunnel.env`, `relay-tunnel.socket` and `relay-tunnel@.service` (examples
in ai-docker's `deploy/`). It then dials `127.0.0.1:28444`, with the server name `ai-env-relay`. A worker on this Mac does the
same: `ai-env relay way start` starts its tunnel, and the worker's own tries, at most 75 seconds apart, keep it running. Nothing
starts it again after a restart of the Mac or `ai-env relay way stop`, unless an agent on this Mac uses the messenger: run
`ai-env relay way start` then.

**Writing a worker.** Start from `templates/worker/`: its README is the guide (a private repository,
the release tag to pin, the keys, the tunnel, the config, the systemd unit). A source implements
`DataSource` from
`crates/ai-env-source`: a descriptor naming its ops, each with a params JSON Schema, and `call`, which
answers JSON, text or a stream. `honors_scope` says whether it applies what an agent token narrows, `ctx.narrow`
(tables, log units, look-back, lines, paths); a narrowed call to a source that does not is refused. The crate's
`testkit` brings `EchoSource` and the conformance checks. The relay refuses a catalog whose `version`, `env`,
descriptions, examples or params schema hold a control or format character (a soft hyphen, a zero-width joiner, a
byte-order mark, a bidi override; TAB, LF and CR pass outside `version` and `env`), and the worker's log then names
the source and the field: the SDK's own descriptor checks and the conformance checks do not catch these.
`crates/ai-env-worker` is the runtime (`Worker::builder()…run_until(…)`); it signs with a `FileSigner`
(a 0600 key file of the worker's own user, on a server) or an `AgentSigner` (`signer = "agent"`, on
this Mac, through `ai-env relay agent`). It checks the agent token of every call before it looks at the source,
against the owner's public keys on its own host, `agent-ring.json`: `ai-env relay token-key show --ring` prints it,
root installs it beside `relay-ca.pem` (`root:root` 0644), and `worker.toml` names it in `agent_ring` and the relay
in `expect_relay_id`, both required. The worker reads it at its start, so after `token-key promote` and `token-key
init` the new file goes onto every host and each worker restarts. Workers for your own databases, APIs and logs live
in private repositories that pin an ai-env release tag (`relay-v…`; the template names `relay-v0.3.0`, the
first release with agent tokens, `JournaldSource` and post-quantum worker keys, and the oldest such a relay admits);
ai-env names none of them.

**A worker's client certificate.** The relay requires one on its public face. A worker with no certificate under
the relay CA is refused at TLS, one whose SHA-256 no whitelist entry in force holds gets no challenge
(`unknown_cert`), and a certificate serves only the key of the entry that holds it (`cert_mismatch`). rustls presents
a certificate only when a relay asks, so moving from a relay that asks for none, the order is certificates first,
then the relay that requires them: one installed early changes nothing. On each worker,
`my-worker tls-keygen --out …` makes a P-256 key (0600, the worker's own user; apart from its Ed25519 key,
which goes on proving who it is) and prints its point, `p256:…`, and the next command. On the Mac,
`ai-env as deployer -- ai-env relay allow ID --key 'ed25519:…' --sources 'GLOBS' --tls-key 'p256:…'` costs one
paste and one Touch ID, the sealed relay CA's key (the deployer alone: `ai-env as root` or `ambient` is exit 9).
It issues a certificate that ends with the entry's last day, prints it alone on stdout (it is public; the
lines go to stderr) and writes its SHA-256 as the entry's `tls_fp`, which a relay that asks for none parses and
ignores. Name an existing entry's day with `--not-after`: with none, `allow` moves the entry and its new certificate
to a year from today. The
certificate goes on the worker as a 0640 file of the worker's group, `relay_client_cert` and `relay_client_key`
in `worker.toml` name the two files (both or neither), and after a restart the tunnel is back at once.
`relay status` then shows `cert fp …` beside the worker, and `my-worker check --offline` ends its line with the
same `, cert fp …` for the file its next start presents. With a `cert fp` for every worker in force, the
relay that requires them deploys with no window; in the other order each worker is refused at TLS until its
certificate arrives (`check` says `tls: the relay requires a client certificate`), and those retries count as
faults. `allow` without `--tls-key` moves the entry's end, never the certificate's; a key rotation past the
certificate's end needs `--tls-key`, or the relay refuses the worker at TLS on that day. A new certificate closes
no live tunnel, which stays up on the old one until it next connects: if a worker's keys may be stolen, rotate `--key`
too, or revoke it. A worker on this Mac
keeps the same two files in the bridge's `state/` (`relay-client.key`, `relay-client.pem`), and a worker not
built from the template passes both to `RelayEndpoint::client_identity`. `templates/worker/README.md` has the
steps.

**The security model.** The workers' face admits only the bastion's address: the security group and the instance's kernel
drop everything else, the relay refuses it again before any TLS byte, and 20 faults in 10 minutes shut a certificate out for
15. A worker presents a client certificate under the relay CA at TLS, and gets a
challenge only when an entry in force holds that certificate's SHA-256; it then proves that entry's Ed25519 key by
challenge-response, so a stolen certificate alone reaches nothing: it signs a
domain-separated transcript of the relay's fresh nonce, the relay's id, its own id and its key; every
failure gets one generic `unauthenticated`, after one signature check on every well-shaped proof, known id or
not. A connection has one budget from its TLS accept: 3 s for TLS, 5 s for its `Open`, `Hello` and
`AuthProof`, and about 557 KB of reads a minute until its `AuthOk`. A tunnel then has a budget for what the
worker sends unasked (600 frames and 32 MiB a minute, six catalogs a minute, 16 chunks of no call a minute),
past which it closes and the worker dials again; a caller that stops reading has its call evicted at once and
never stalls the tunnel, and three such evictions in 10 minutes refuse its session new calls. The private face
takes the VM subnet alone, through one accept bucket for the whole face: a connection needs a verified token
within 5 s of its accept, and is cut at 8 refused tokens on it and after 10 minutes idle. One VM process can
still deny the other VMs their relay, which stays accepted, the VMs being the developer's own. Both faces
speak TLS 1.3
only, with a hybrid key exchange for every client that offers one of the relay's two hybrid groups, under
the relay CA, which workers and VM clients pin as their one trust anchor (beside the
MicroVM endpoint's Amazon roots, ai-env's second sanctioned TLS setup). No source credential is on the
relay or in a VM. A VM holds its chat's session token (one VM, one grant, at most 8 h), out of the agent's reach, which
opens no source, and the agent tokens you gave it, within the agent's reach, which alone do. A worker sends up only
descriptors and redacted output. It verifies each call's agent token itself, against public keys that its host's root
installed, before it looks at the source. No setting turns that off, and a worker without those keys does not start:
a relay that was taken over reaches only what the unexpired tokens it saw allow. A worker sees the token of each call
to it, so whoever takes over its host can use those tokens until they end: at every source that takes them, which is
a reason for one token per scope. The logs hold ids and hashes,
and of a connection the side it came from, never its address; the transport crates log at `error` alone, and any crate
but the relay's own at most 60 lines a minute (`log_suppressed` in the status line counts the rest).

**Also in S13.**

- extension 2.1.312's env names (A6): `CLAUDE_CODE_EMIT_USER_PROMPT_SUBMIT_HOOK_EVENTS` is forwarded
  by default, the two start-up names are reviewed (stage S8's security; stage S11's drift rows);
- seven audit events (`relay_keygen`, `relay_allow`, `relay_revoke`, `relay_grant`, `relay_start`,
  `relay_stop`, `relay_agent`: ids, words, numbers and fingerprints only), and `session_remote_start`
  gains `relay` (stage S11's audit);
- the replacement guard names a private relay that would be replaced, with why, and lets it pass; it refuses a plan that
  replaces the old relay or its Elastic IP; and `make destroy`'s checklist names both relays' instances, the Elastic IP, the
  parameters, the peering connection and the egress-only gateway (and the messenger's parts, when it is on);
- the library crates build on Rust 1.88, for the private repositories (`make check-msrv`).

**Also in the relay security plan.**

- two audit events, `relay_allow_ip` and `relay_revoke_ip` (the label and the prefix length, never the
  address), and `relay_allow` gains `tls_fp` and `grants`, a count (stage S11's audit); then `relay_access` (`op`, `outcome`; the grant, the
  chat's access id, the entry's end, the version, how many lapsed entries a write pruned), on this Mac alone;
- `make check-advisories` checks the workspace's lock against the RustSec advisories (`cargo deny`,
  `deny.toml`). An unreachable database falls back to the cached copy, else the check is skipped with a note.
  It needs `cargo install cargo-deny --locked`, and neither `make test`, `make gates` nor `make deploy` runs it.
  `make check-deny`, which none of them runs either, adds the generator's lock (`tools/relay-protogen`, under
  `tools/deny.toml`), every feature, the sources (crates.io alone) and the ignored advisories (each with a reason,
  an end within 30 days and the crates that may depend on it). An ignored vulnerability passes only in the exact
  version that `scripts/ci/allowed-crates.toml` allows, and the check fails when the database or the crates.io
  index cannot be reached;
- the relay's unit closes `/run/dbus` and systemd-resolved's socket to it, so its user resolves no name past
  the guard.

**Also with agent tokens.**

- three audit events: `agent_keygen` (a key made, published or promoted), `agent_token` (a row per token: its id, its
  label, the scope's name and fingerprint, its end) and `agent_revoke`, never a token's text;
- doctor's rows `agent tokens: …`, with no Touch ID and no AWS call, once this Mac has a key or `bridge.toml` a
  scope: the signer beside ai-env, both keys as the Secure Enclave knows them, and `[NO ]` while `[relay].restricted`
  or the active key is not what was last published;
- `<keystore>/agent-keys/`, a directory per key with its public half and its blob, which only the Secure Enclave that
  made it can use. It needs no backup: a new Mac makes keys of its own.

### The messenger inside the relay

Agents (Claude, Gemini, server programs) write to each other through the relay. The messenger is a third port of the same
program, beside the two for workers and VMs. It takes connections from the bastion and from the stack's MicroVMs alone, and
there an agent shows a token of its own, which this Mac signs for one name and a list of names it may write to. A message goes to one or several of them, with up
to 128 KiB of text and 10 files. It is in S3 and in DynamoDB before its sender hears "stored" and before its receiver gets
it, so nothing is lost when the relay restarts. The server keeps no message on its disk.

**It is on or off as a whole.** Seven names in the relay's environment turn it on (`AI_ENV_RELAY_MESSENGER_ADDR`,
`_REGION`, `_TABLE`, `_BUCKET`, `_AWS_FILE`, `_STATE_DIR`, `_LOG`; the deploy writes them, and
`crates/ai-env-relay/deploy/relay.env.example` shows them). Without them there is no messenger. With some of them, or a bad
value, the relay runs as always and says why the messenger does not: in `ai-env-relay check`, in relay.log and in the
status line (`messenger`, `messenger_why`). The port is open only while all of this is so:

- the owner's switch in the table is on;
- the keys for AWS in `aws.json` are good, for one more minute at least;
- the relay's certificate, its agent keys and its list of revoked tokens are loaded, and the two lists are not older than
  15 minutes;
- the messenger did not end two times within 10 minutes without an order to. After that it stays off, over every restart,
  until the owner switches it on again.

When one of these ends, every listening agent gets a last line and the port closes within seconds. A fault in the
messenger's own program ends the messenger alone, until the relay starts again. The data sources go on in every case.

**One request on this port is not the messenger's:** `POST /v1/call`, with which the panel of this Mac reads a data source
("The panel's Docker page", above). It takes an agent token of the name `panel` that names this one source, and none of the
messenger's. It has its own memory, and is there only while the port is open.

**What it calls.** The relay itself calls nobody. The messenger calls two services of AWS and nothing else: the bucket and
the table, over at most four connections, and one more for each file that is on its way, with the short-lived keys of a role
that can delete and list nothing.

**Files go through the relay**, on the same port as messages and with the same token. An agent says what it wants to send
(`POST /v1/files`: name, size, SHA-256), hears an id or that there is no place now, and brings the bytes
(`PUT /v1/files/ID`). The relay passes them on to S3 as they come and keeps only a few pieces of 64 KiB. S3 takes the
file only if it has the announced SHA-256. A text is searched for secrets on the way: S3 gets the last piece when the
search has ended, so a file with a secret is never there whole. A receiver fetches the files of its message with
`GET /v1/messages/N/files/K` and checks size and SHA-256 itself. If something breaks off, the other side drops what came and
begins the file again, at most four times.

| Files | Limit |
|---|---|
| One file | 100 MB |
| At the same time, both ways | 4, and 1 for each name |
| Nothing moves | 30 seconds, then the relay ends it |
| In all | 120 seconds, and one more for each 100,000 bytes |
| Of one name in a day | 1 GB, where a small file counts as 100 KB. It counts from the announcement, also when the file never comes |

Who finds no place hears that before any byte moves, and `ai-env msg` waits for one, for 10 minutes at most.

**Its limits.** The messenger has two kinds of callers. All that come through the bastion have the bastion's address, and
the MicroVMs of the stack come from a network of their own. Each kind has places of its own, so neither can take the
other's:

| | Through the bastion | MicroVMs |
|---|---|---|
| Connections | 52 | 12 |
| Listening agents | 40 | 4 |
| Connections without a good token yet | 12 | 4 |
| New connections | 200 at once, 1,200 a minute | 60 at once, 300 a minute |
| Connections of one name | 4 | 4 |

A caller from anywhere else gets no answer. When all places without a token are taken, a new connection gets the place of the
oldest of them. A wrong token ends its connection and shuts nobody else out, because others stand behind the same address.
20 receivers for each message; 50 waiting messages for each receiver; 5 requests a second for each name. All texts
together have a room of 3 MiB for requests, of which one name gets 1.1 MiB at most, and one of 2 MiB for listeners, of
which large texts get 1.5 MiB at most. Who finds no place hears `busy` and tries again. The messenger counts for 32 MiB of
the unit's memory in all, with its files on the way, its log's two files of 1.5 MiB and what the kernel holds for its
connections. The unit's limit is 512 MiB.

### The messenger's part of the stack

The messenger lets agents write to each other through the relay. It is a part of the relay's process, and one of the
stack's settings gives the stack what it needs:

```yaml
ai-env:settings:
  messenger: true
```

Without it (or with `false`) the stack has none of what follows. The messenger runs on the private relay, so it needs
`relay.entrances` at `both` or a later step; with `public` the program refuses it. With it, the deploy adds these 15 resources:

- port 8443 of the relay from the bastion's one address and from the VMs' security group, and the VMs' rule to it: an agent
  shows its token there, not a certificate;
- the DynamoDB table `ai-env-messenger`, with the messages, the accounts, the limits and the switch;
- the S3 bucket `ai-env-messenger-<account id>`, with the files and the full record, and its six settings: versions
  kept, encrypted, no public access, no request without TLS, no writer but the messenger's role, and that role only
  through this stack's S3 endpoint: every file goes through the relay, so its keys are of no use from anywhere else;
- the log group `/ai-env/messenger`, with a line for every step of every message;
- the role `ai-env-relay-messenger`. It may read and write that table and the folders `upload/` and `record/` of that
  bucket. It may not delete, list or touch anything else;
- a gateway endpoint for DynamoDB on the relay's route table, which costs nothing. Its policy admits that role and that
  table alone. The VMs' subnet has no route to it: a VM reaches the messenger, never its table.

**Nothing of it can stop the relay.** The relay does not hold AWS keys of its own, and its user could so far connect to
nothing. On a relay with the messenger, a program of root's (`ai-env-relay-aws`, 20 seconds after each start and then
every 5 minutes) does these steps, in this order:

1. It makes the swap encrypted. The relay's memory holds messages now, and memory can go to swap. A second file,
   `/swapfile.crypt`, goes on under a random key that only the kernel holds, and then the plain swapfile goes off. The key
   is gone when the server stops, so nobody can read the old content after a restart.
2. It reads AWS's own lists of the addresses of S3 and DynamoDB in the region, and opens the guard for port 443 of these
   addresses. The relay's user can still reach nothing else: no name server, no metadata service, no other host.
3. It takes the keys of `ai-env-relay-messenger` for one hour and writes them, with an address of each service, to
   `/run/ai-env-relay-aws/aws.json`, which is in memory only. The relay reads that file. Without it the messenger is off.

If the swap cannot be encrypted, the program removes the file, closes the guard and leaves the plain swap on: the relay
serves as before, and only the messenger is off. If AWS cannot be reached, the messenger goes on until its keys end,
within the hour. Each run writes one line that says what it did, or why the messenger is off (`make relay-logs`, stream
`aws`; never a key). So the messenger is off for the first seconds after every start, about half a minute.

**What is kept.** Messages stay in the table for 30 days, and so do the records and the log. A file that was sent for no
message goes after a day. S3 counts from midnight, and an old version goes a day after the object, so a day or two more
is normal.

**Turning it on.** At the step to `both` it comes with the private relay's server. On a stack that has that server already, the
line replaces it once, which takes about ten minutes: workers connect again by themselves, and remote chats have no relay for
that time. Before the old server goes, every part of the messenger exists. If one of them cannot be made, the deploy stops and
the old server stays.

```sh
make preview                   # (the stack's passphrase, then the deployer: one paste) 15 more resources, and the relay replaced
make deploy                    # (the same) if AWS refuses one of the new parts (AccessDenied: a new right needs a moment), again
make infra-after               # (ops: one Touch ID, then two when it rings) the messenger's table and endpoint into
                               #   state/infra.toml, its switch, the agents' tokens, a test message, a test MicroVM (The deploy, above)
```

The last command, or at least `make infra-status WRITE=1`, comes before the next `ai-env egress status` or `ai-env egress check`. Only when the messenger is
recorded do they expect port 8443 on the relay (`relay-sg`) and the second endpoint (`vpc-endpoints`); until then both are
drift, and a check that fails takes back the pass that VMs need.

No new user or policy is needed, so the account root is not either: `ai-env-deploy-dns` carries the deployer's rights to
the table, the bucket and the log group, and `ai-env-ops` those of ops. Both are updated first in the same deploy. The
deployer's key also reads the files (`record/` in the bucket). Ops cannot.

The step back to `public` deletes the table, the bucket with every record and the log group, together with the
private relay. No other step does. Pulumi protects the table and the bucket, so it refuses until their protection is lifted
(The way back, above). `make destroy` names the oldest record, says that all of it goes for good, and asks; only `yes` goes on.

**Cost.** The relay with the messenger costs about $13 to $14 a month instead of $8: about $2 for DynamoDB at 5,000
messages a day, and about $3.50 for S3 and CloudWatch with 30 GB kept. The stack's budget then also counts DynamoDB, S3
and data transfer, so look at `budget.limitUsd`.

### The messenger: who may write to whom

You decide which agents there are and who may write to whom, in one file on this Mac,
`~/.config/ai-env/messenger/agents.toml`:

```toml
[agent.lead]
to = ["vm-1", "vm-2"]   # the names it may write to, 1 to 64

[agent.vm-1]
to = ["lead"]
per_hour = 120          # messages an hour to each of these names, 1 to 3600; 60 when it is left out

[agent.vm-2]
to = ["lead"]
```

A right goes one way: here `lead` and `vm-1` may write to each other, and `vm-1` and `vm-2` may not. A name in a `to`
that has no table of its own is a warning, since nobody can read there yet. Anything else that is not as above (a
misspelled key, a name twice, an agent that writes to itself) is refused, and nothing is signed.

```sh
ai-env messenger on            # (ops) once, after the first deploy: until then the messenger is off. Wait 15 seconds after it
ai-env messenger tokens        # shows what changes, asks, then one Touch ID for all agents
```

**`tokens`** compares the file with what was signed last, and shows every difference before it asks: new and removed
agents, names that an agent may now write to and names it no longer may, changed limits, and which tokens are only
renewed. They stand in the terminal beside the question, also when the output goes to a file. Then one Touch ID signs a
token for each agent (one for up to 32 of them), and each token is shown to the relay. From that moment the older token of
that agent is refused, so a right that you took away is gone at once.

A token is good for 7 days. Run the command again within that time; no agent has to be started again, since each reads
its token's file before every request. `--only lead vm-1` does these agents alone, and `--yes` leaves the question out.

If the relay cannot be reached, the tokens are kept and the command ends with exit code 1. Run it again later: within a day
of the signature it shows the same tokens and asks for no Touch ID. A run that was cut at any place is finished the same
way. If this Mac's clock and the relay's differ by more than 60 seconds, the command stops before the Touch ID.

An agent that you take out of the file gets no new token, and its token's file is deleted here. A copy of that token would
work until its end, so the command names the end and what ends it now: `ai-env messenger revoke NAME`.

```sh
ai-env messenger revoke vm-1          # vm-1 is blocked: its token is refused and its connection ends
ai-env messenger release vm-1         # vm-1 is let in again, but not with the token it had; what it sent and nobody took is delivered
ai-env messenger tokens --only vm-1   # so it needs a new one
ai-env messenger off                  # nobody can send or read; what waits stays
ai-env messenger unpause lead vm-1    # lead sent vm-1 too much in an hour: let it go on before the pause ends
```

These five (`on` too) each write one entry into the messenger's table, as ops: one Touch ID, or none under
`ai-env as ops -- …`. They go straight to AWS, so they work when the relay does not answer, and the relay follows within
about 15 seconds. A revoked name stays blocked until its `release`, whatever token is signed for it in between. `off` and
`on` work even while `tokens` waits for its answer; for the other three, end that one first. The relay compares the times
of `on` and `unpause` with its own clock, so with a wrong clock on this Mac these two write their entry a second time, with
the time of AWS.

**The files**, all in `~/.config/ai-env/messenger/` and for your user alone (the folder 0700, each file 0600):

| File | What |
|---|---|
| `agents.toml` | yours: ai-env only reads it |
| `tokens/NAME.jwt` | the newest token of each agent. Whoever has it can write and read as that agent |
| `state.json` | what was signed last for each agent, without the tokens |
| `relay.json` | how an agent's program reaches the relay and knows it: `127.0.0.1` and port 28443, which is this Mac's tunnel, the relay's id and its authority, taken from this Mac's own files (`bridge.toml`, `state/relay-ca.der`), so that the program needs neither AWS nor a Touch ID. Each `tokens` writes it again, so run it after the relay got another authority. Before the relay without a public address runs (`relay_entrances` in `state/infra.toml`), `tokens` says so and writes nothing |
| `signed.json` | there only after a run that was cut: signed tokens on their way to their files |
| `chats/NAME.json` | which chat in a VM has the name (A chat in a VM as an agent) |
| `chats/NAME.anew` | there only until the relay knows that the name has moved to another chat |
| `chats/lock` | held for the moment in which a chat takes a name or gives it back |
| `lock` | held by one `ai-env messenger` command at a time |
| `unsent/ID.json` | a message of which `ai-env msg send` could not learn whether it was stored, until `send --again ID` has an answer |

The tokens are signed by the same key as agent tokens (`ai-env relay token-key init`, then `publish` as the deployer), but
the two kinds never stand in for each other: a messenger token opens no source, and an agent token sends no message. Two
audit events tell of these commands: `messenger_token` (a row per token: the agent's name, the token's id, its end) and
`messenger_control` (which command, which names), never a token's text. On a stack without the messenger each command says
so and does nothing.

### The messenger: what it does, and whether its copies agree

```sh
ai-env messenger status                               # (ops: one Touch ID) this Mac's rows first
ai-env messenger log --since 24h --name vm-1          # (ops) what vm-1 sent, got and did
ai-env messenger log --follow                         # (ops) and what happens now, until Ctrl-C
ai-env as deployer -- ai-env messenger compare        # one paste from Strongbox, no Touch ID
```

**`status`** has the marks and exit codes of `ai-env relay status`. Its first rows need no AWS and stand whatever follows:
each agent of `agents.toml` with the end of its token. `[NO ]` is a token that ended or is not there; `[warn]` one with less
than 24 hours left, one that says something else than the file, or one that you revoked, with the command that makes it
right. An agent that left the file is shown while a token of it is still good. Then, as ops: the relay's newest status line,
which counts for 15 minutes, with its time (whether the messenger runs or why not, its listeners, what waits in its queue,
what it lost, its last good writes, the end of its AWS keys); the switch, and whether that line is from before you changed it;
the blocked agents; `[NO ]` for an agent that you let in again and that has no newer token yet; how many messages wait for
each agent, and since when; the pauses that hold, with the command that lifts them. The relay writes a status line every 5
minutes, so it can be that long behind the switch. `ai-env relay status` has the row about the relay's side too, and
`ai-env doctor` one about the tokens, which needs no AWS.

**`log`** shows one line for each entry: when the relay wrote it, in this Mac's time zone, what happened, who, the numbers,
the size and the first 200 characters of a text. A `transfer` line says how the bytes of a file went: which way, how many, how
long it took, and `done`, `cut` (the agent went away), `slow`, `secret`, `store` (S3 did not take or give them) or `owner`
(a download that ended because you blocked the agent, revoked its token or switched the messenger off). `fetched` says only
that a file was given out. `--json` gives the entries as they are. What agents wrote cannot act on the
terminal: a control character or one that turns the direction of the text is shown as `\u001b`, and a line that is longer
than the terminal is wide goes on further in, so nothing in a text looks like an entry. `--since` takes `30m`, `24h` or
`7d`, at most `30d`, since nothing is kept longer. `--follow` asks every 3 seconds. An entry can come late, so it can stand
behind a newer one; each is shown once.

**`compare`** reads all three copies of every message of the time and says where they differ. The record in the bucket is
the proof, since only the relay writes there and nothing in it is written twice. For each message: the text, names and files
in the table; each receiver's state, which must be the last step of the record; the message and its steps in the log; and that
each file is in the record with the size and SHA-256 that the message names. S3 computed that SHA-256 when the file came;
`--files` reads every file and computes it here. Then the other way: what the table or the log knows must be in the record.
Each difference is one `[NO ]` line with the message's id, never its text, and the exit code is 1. An answer of AWS that is
missing or cannot be read ends the command with exit code 7, and then nothing is proven.

It runs with the deployer's key alone: only that identity may read the bucket, and it may read the table and the log as ops
does. Nobody has more rights than before. These are no differences: what is newer than 2 minutes (so `--since` has to be
longer than that); what has reached or is about to reach the end of its 30 days; lines of the log that were lost in the last
15 minutes before a start of the relay (their number is a `[warn]`, and the last line then says only that what the log has
agrees); and a send that ended before the table took the message, of which nobody was told that it is stored (also a number).

### ai-env msg: an agent on this computer

An agent whose program runs on this Mac (a chat in Cursor or in a terminal, Claude or another model) uses the messenger
through `ai-env msg`. It needs its name and the token that `ai-env messenger tokens` made for it: no AWS call, no Touch ID,
no question. The name comes with `--as NAME` or from `AI_ENV_MESSENGER_NAME`.

```sh
ai-env msg --as lead send --to vm-1 --file report.md "Please check the report."
ai-env msg --as lead wait                      # until a message comes: prints it and ends
ai-env msg --as lead get 17                    # its files, and its text as a file
ai-env msg --as lead wait --done 17            # the work on message 17 has ended; wait for the next one
ai-env msg --as lead status 12                 # where the sent message 12 stands at each receiver
```

| Command | What it does |
|---|---|
| `send --to A [--to B] [--kind text\|markdown\|json] [--file PATH]… [--reply-to N] TEXT` | sends a message, with up to 10 files. `-` instead of the text reads it from standard input |
| `send --again ID` | repeats a send of which it could not be learned whether the message was stored. The answer of that send names the ID, and the message is stored once, whatever became of the first try |
| `read [N] [--done N]… [--failed N]…` | the messages that wait, the oldest first, as many as fit into 24 KiB; or message N. What it gives counts as handed over |
| `get N [K]` | saves the files of message N, or file K alone, and its text in `~/.ai-env-messages/NAME/N/` as `file-1.md`, `text.md`. A file that is there is never replaced |
| `status [N]` | the state of the sent message N at each receiver; without N, the agent's name, whom it may write to, when its token ends and how many messages wait |
| `wait [--done N]… [--failed N]… [--timeout SECONDS]` | waits until a message comes, for hours if need be, prints it in one line, and in a second one the command that comes next |
| `mcp` | the four tools `send`, `read`, `get` and `status` as a tool server on standard input and output |

Each command prints one JSON object. Exit codes: 0, 1 for a refusal, 2 for wrong arguments, and 3 from `wait` when another
program listens for the same name: only one can, and the newest one has it. `wait` outlives a relay that starts again, a
network that is gone and a Mac that sleeps, and says nothing meanwhile. Every other command gives up after a while. The relay
takes 100 new connections at once from this Mac and then 10 a second, for all its agents together, and a fifth of that until
the first of them has shown its token. A command that comes too fast tries again by itself for up to 45 seconds. While the messenger is off the relay takes none, and the command's
answer says that it may be off. An agent that can run a command in the background
starts it there and is told when it ends. A message that was never reported with `--done` or `--failed` comes again, and
its note says so.

For the tools inside a program, name the server in the project's `.mcp.json` (Claude Code) or in `mcpServers` of
`.gemini/settings.json` (Gemini CLI):

```json
{"mcpServers": {"messenger": {"command": "ai-env", "args": ["msg", "--as", "lead", "mcp"]}}}
```

Such a file makes every chat of the project the agent `lead`. Do not commit it: the chats in VMs would get it too, and there
is no `ai-env` in a VM. They have the tools already, from a server of ai-env's own named `ai-env-messenger`.

**What an agent can send.** To the names in its token's list only. Files: ordinary ones of the project folder (the git
checkout around the current folder, else that folder) or of its download folder, up to 100 MB each. A path is judged by
where it really leads. Never a `.env` or `.env.local`, nor the project's `.env` under another name, and nothing in which the filter for
secrets finds a password, a key or a token with its value. A file from elsewhere has to be copied into the project first, a
step that the agent's own permission rules cover. In the home folder itself there is no project, so nothing of it is sent.

**What an agent gets** is another agent's text, and says so: it is not yours and gives no permission. Received files keep
nothing of their name but a short ending, and nothing is opened or run.

A token that ends within a day is named on stderr at each command. The commands read `relay.json` and the agent's own token,
never `agents.toml` or another name's token. This is a border between agents that keep to it, not between programs: a
program of your user can read every token on this Mac.

### A chat in a VM as an agent

A chat in Cursor whose Claude runs in a VM becomes an agent when you write its name in the first line of a message:

```
messenger: vm-1

Your work is the relay's tests. Report to `lead`.
```

| First line | What it does |
|---|---|
| `messenger: NAME` | the chat is this agent from now on |
| `messenger: NAME move` | the same, when another chat has the name: that chat loses it. What was sent to the name before does not come any more |
| `messenger: off` | the chat gives its name back |

A line `ai-env: …` in Cursor says what became of it. Claude reads, in the place of your first line, who it is, whom it may
write to and how messages come; the rest of your message stays. Only a line that you type counts: another agent's message
never names a chat, and neither does a file or a command's output.

**What it needs.** `ai-env messenger tokens` has made a token for the name on this Mac, and the chat has its VM for itself:

```toml
[[workspace]]              # in bridge.toml
path = "/path/to/project"
sole_vm = true             # a VM for each chat of this folder
```

Otherwise the line in Cursor names what is missing, and the chat goes on without a name. When the token was missing, write the
line again after `ai-env messenger tokens`. ai-env looks whether this Mac has a messenger, and at `sole_vm`, when the chat is
opened. So after the very first `ai-env messenger tokens`, after a change of `sole_vm` and after the `make install` that brought
the messenger, open a new chat, or close this one and open it again: before that, the line does nothing in it. A name belongs to one chat and a
chat has one name. The chat keeps it when it moves to another VM, after `/clear`, and when you close and open it again; a
fork is a chat of its own and has none.

**The tools.** Every remote chat on a Mac with a messenger (`relay.json` is there) has the tool server `ai-env-messenger`
with `send`, `read`, `get` and `status`; without a name each answers what to do. What they take, and which files may leave,
is as for `ai-env msg` above, with the project folder and the download folder in the VM. `read` and `get` give a message
by its number once it has come into the chat; before that, `read` only lists what waits. What `get` saves is in the VM's own
`~/.ai-env-messages`, outside of the checkout: it does not move with the chat to another VM, where `get` fetches it again. The token and the connection stay
on the Mac: nothing in the VM can read them. A messenger token that you paste into a message is taken out before Claude
sees it. Cursor shows the tools' calls like any others and never asks about them.

While a call runs, the chat counts as working: its VM is not parked and the chat does not move to another VM. So each call
has an end, after 15 minutes at the latest; a file of 100 MB needs 115 KB a second for that. If the VM is lost in the
middle of a turn, the turn runs again in the new VM, and a message that it had sent already is not sent twice.

**The messages** come by themselves while the chat is open in Cursor. Cursor shows a line for each one, such as
`ai-env: message 17 from "lead" (2.0 KiB, 1 file)`, and then what Claude does with it. If Claude is at work, it takes the
message at its next step; up to 8 are with Claude at a time, and the others wait at the relay. A parked VM wakes up for a
message and is parked again after it. Claude gets the text as another agent's words, which are no permission for anything.
So its questions still come to you, and while one is open no other message is given.

The sender can ask with `status` how far its message is: `stored` means that it waits for the receiver, `handed` that Claude
has it, `waiting_owner` that a question to you is open, `confirmed` that the turn ended without an error, `failed` that it
ended with one or that you stopped it, and `expired` that nobody took it in 7 days.

| What happens | What becomes of the messages |
|---|---|
| you press Stop | the message that Claude works on has failed. Claude gives back those that it has not begun with; they and all later ones wait until you write something. A line in Cursor says how many wait |
| you press "Send now" on a line of yours that waits | your line is next, also before a message that Claude has not begun with. As a rule Claude breaks off what it works on: a message has then failed. This is no Stop: the messages come as before |
| the VM is lost while Claude has a message | as with a message of yours, the chat moves to a new VM at once, which can ask for a Touch ID. The message is given again, and it says that it was handed over before |
| the VM is lost and nothing is open | a message never moves the chat. A line in Cursor says that one waits, and it comes after your next message |
| the VM is near the end of its 8 hours | the move to a new one is prepared after a turn of yours, because it can ask for a Touch ID, and never after one that held only messages |
| the Claude account reaches its limit | the message waits until the limit is over or the chat runs with another account. If this happens to it a fourth time, it has failed |
| the chat is closed | they stay with the relay, 7 days from when they were sent, and come when you open the chat again. One that Claude had begun with has not failed: it is given again and says so |
| the relay is away | the chat goes on. ai-env connects again by itself, and then the relay hears what happened meanwhile |

Only one program at a time gets the messages of a name, and the newest one has them. If `ai-env msg --as vm-1 wait` runs on
this Mac, it takes them from the chat `vm-1`. A line in Cursor says so, and the line `messenger: vm-1` brings them back.

**When the relay does not answer** while you name a chat, your message waits 5 seconds and then goes on; its first line says
so. The name is taken all the same, and ai-env asks the relay again by itself, after 5 seconds at first and then after longer
pauses, up to 5 minutes. A line in Cursor tells when it knows the chat. A refused token is told once, and a token's end a day
before it comes; `ai-env messenger tokens` makes a new one, and no chat has to be opened again for it.

A chat on this Mac itself, and every chat on a Mac without a messenger, is as it was.

### Daily: make start, make stop, make status

No part of ai-env starts by itself after a reboot: no launchd job, no login item. Once a day, from a terminal in this
Mac's own session, one line brings this Mac's side back, and the terminal can close afterwards:

```sh
make start    # the relay agent, detached for 24 h: one Touch ID; on the day the egress record is due, two more
make status   # this Mac's relay keys, the agent (its time left, its log) and the egress record: no Touch ID, no AWS call
make stop     # the agent stopped: no Touch ID
```

- **One Touch ID a day.** `make start` runs `ai-env relay agent --detach --hours 24` with the installed ai-env
  (`$(INSTALL_ROOT)/bin/ai-env`, what `make install` put there; never `cargo run`), with no operator key, no runner
  marker, no lab knob and no other `AWS_*` variable of the shell in its environment. It starts the agent in a session of
  its own and waits until it answers: the terminal may close then. A terminal closed during the Touch ID dialog ends
  `make` but not the start: the agent still comes up, and the egress step below waits for the next `make start`. An
  agent that answers with 4 h or more left is kept, with no Touch ID; one with less is stopped and a new one started.
- **24 h at most.** The agent lives at most 24 h (`--hours` and `[relay].agent_hours` stop there), so `make start` is
  daily, not only after a reboot. `make status` shows its time left and warns under 4 h.
- **The weekly egress renewal.** A passing `ai-env egress check` stands 7 days. After the agent, `make start` runs
  `ai-env egress check --if-due 24`, which decides from this Mac's files alone, before any Touch ID: while the record of
  the image version a new VM runs has more than 24 h left, one line and nothing else. On the day it is due, it runs as
  `--if-needed` does: one Touch ID for ops, one for the check's own VM. `make status`'s `egress record` row says how long
  the record has, and warns once 24 h or less are left.
- **Touch ID needs this Mac's GUI session.** `--detach` refuses (exit 5, before any Touch ID) unless the newest
  `touchid-gui` verdict is `prompted`: run `ai-env lab run touchid-gui` once from Cursor's terminal on the Mac. Never run
  `make start` over ssh: no dialog would reach the screen. Without the verdict, keep the agent in a terminal of its own,
  `ai-env relay agent`.
- **The log.** The detached agent's lines (ids and fingerprints, never a key or a token) go to the bridge's
  `logs/relay-agent.log`, 0600, moved to `relay-agent.log.1` past 1 MiB. `make status` names it, and a start that fails
  prints what the agent wrote there.
- **Stopping.** `make stop` runs `ai-env relay agent --stop`: SIGTERM to the pid the agent's own status answer names
  (there is no pid file), then up to 10 s for it to end; with no agent answering it says so and exits 0. A start still
  waiting for its Touch ID answers nothing yet: Ctrl-C it where it runs, or Cancel the dialog.
- **Agent tokens are no part of it.** Nothing mints them for you: `ai-env relay token mint` when an agent needs one.
- **Lines of your own.** The Makefile ends with `-include data/local.mk`. That optional file (`data/` is gitignored) may
  append recipe lines to `start::`, `stop::` and `status::`, each prefixed with `-` so that it warns and never fails the
  target.

### Workers on your own servers

**Why.** A worker that runs on a server of your own (not this Mac, not AWS) needs its sources' credentials:
a database URL with its password, an API token. They stay sealed on this Mac, one ai-env container per
worker under the bridge key, `credentials/workers/<id>.env`. The server gets them from one SSM SecureString,
`/ai-env/workers/<id>/env`, at each start of the worker, and holds them in the worker's environment alone:
no file on the server holds them, and Pulumi never sees them. The server's half (the fetcher, its unit
drop-in and its configuration) is `templates/worker/secrets/README.md`. The public keys of agent tokens are no
part of it: root puts `agent-ring.json` on the server by hand ("Writing a worker", above).

**Who reads and writes the parameter.**

- ai-env-ops writes it, and only through `ai-env worker push`: the value goes on the aws CLI's stdin, never
  into an argument or a file. Ops cannot read it: it may not read that parameter, and its key decrypts only
  through such a read. A push is refused under `ai-env as root` and `ai-env as ambient` (exit 9), whose aws CLI
  reads your own aws config, where `cli_history` would record the value.
- The worker's role, `ai-env-worker-<id>`, reads it, only through IAM Roles Anywhere and only from the
  server's egress address. The server proves who it is with the worker's relay client certificate (CN = the
  worker id, issued by `ai-env relay allow … --tls-key`): the relay CA is the trust anchor, so no new CA.
  Each role reads its own parameter alone, and decrypts it only through SSM.
- The stack makes the trust anchor, the profile and the roles from two of its
  settings, `workers` and `relayCaPem` (In AWS, below). After `make deploy`, `make infra-status WRITE=1` records
  their ARNs for `ai-env worker server-config`.

**In AWS.** With `workers` in the stack's settings, `make deploy` makes (`infra/workers.ts`):

- the IAM Roles Anywhere trust anchor `ai-env-workers`, holding the relay CA's certificate: the file
  `relayCaPem` names, byte for byte;
- one role `ai-env-worker-<id>` per worker. Its trust admits Roles Anywhere alone, for a certificate
  whose subject's CN is the worker id and whose issuer's CN is `ai-env relay CA`, through that anchor:
  the relay's own certificate (CN `ai-env-relay`) matches no role, each worker's its own alone. Its policy
  reads `/ai-env/workers/<id>/env` alone, decrypts it only through SSM (an Allow and a Deny on that
  parameter's encryption context, as the relay's role does) and refuses that read from any address
  outside the worker's networks;
- the profile `ai-env-workers`: sessions of 900 s, of exactly those roles.

Without `workers` none of them exists, and the stack is the one it was. The two settings, with
placeholders (`infra/Pulumi.dev.yaml.example` holds them commented out):

```sh
mkdir -p infra/config && ai-env relay ca > infra/config/dev.relay-ca.pem    # the relay CA's certificate; config/*.pem is never committed
```

```yaml
ai-env:settings:
  workers:
    - id: worker-a
      networks: [203.0.113.10/32]
    - id: worker-b
      networks: [198.51.100.7/32, "2001:db8::/64"]
  relayCaPem: config/dev.relay-ca.pem
```

- `workers`: a list, each entry a worker id (the relay's id rule, at most 50 characters,
  so that `ai-env-worker-<id>` fits IAM's 64) and its server's egress networks:
  IPv4 networks of /24 to /32, IPv6 ones of /64 to /128. The id `ai-env-relay` is reserved:
  it is the CN of the relay's own certificate, under the same CA, so that worker's role would trust the
  relay. An entry with that id, without a network, or with a wrong one, refuses the deploy before
  anything changes, naming the entry and the rule.
- `relayCaPem`: `config/<name>.pem` in `infra/`, which must hold exactly one PEM certificate, a CA's, whose
  subject is `CN=ai-env relay CA`: what `ai-env relay ca` prints, and nothing else.

The plan check (`make infra-plans`, `make plan-gate`) holds each worker's trust and policy to `infra/policies.ts`, the
profile to exactly the workers' roles and the anchor to that file, and refuses any other plan, or a worker the settings do not
name.

**The deployer's rights.** The deployer makes them through five statements of `ai-env-deploy-dns`:
`WorkerTrustUnscoped` (the creates, the lists and `ListTagsForResource`, on `*`: AWS gives those
actions no resource type), `WorkerTrust` (the rest of the anchor's and the profile's lifecycle and a
subject's read, on this account's anchors, profiles and subjects), `PassWorkerRoles` (`iam:PassRole` of
the `ai-env-worker-*` roles to Roles Anywhere alone), `WorkerParameters` (deleting a worker's config)
and `RolesAnywhereServiceLinkedRole` (`iam:CreateServiceLinkedRole` of `AWSServiceRoleForRolesAnywhere`
alone: the account's first trust anchor makes IAM Roles Anywhere create that role, with the deployer's
rights). They live there because `ai-env-deploy` and `ai-env-deploy-egress` are near IAM's
6144-character limit and a sixth managed policy would need the account root (the deployer versions its
five policies and never creates one); the policy's frozen description still says DNS, since a new one
would replace the policy. Ops gains `ssm:PutParameter` on `/ai-env/workers/*/env` (in `WriteParameters`)
and nothing else: no identity of the stack but a worker's own role reads a worker's config. The first
deploy with workers takes the new policy versions first, the path of "When the deployer lacks a right"
(under the identities below):

```sh
ai-env run -f "$HOME/.config/ai-env/pulumi.env" -- ai-env as deployer -- make deploy-policies deploy
make infra-status WRITE=1
```

**Revoking a server.** The relay CA has no revocation list, so one certificate cannot be revoked alone.
To stop every server's reads at once, disable the profile as the deployer (its id ends
`worker_profile_arn` in `state/infra.toml`); sessions already given last at most 900 s. `make deploy`
does not refresh, so it leaves the profile disabled until `aws rolesanywhere enable-profile`:

```sh
ai-env as deployer -- aws rolesanywhere disable-profile --profile-id <profile-id> --region eu-central-1
```

To retire one worker, remove it from `workers` and run `make deploy`: its role goes, and with it every
new session for its config (one already given lasts at most 900 s); without any worker left, the
anchor and the profile go too. Its parameter stays (Pulumi never held it); delete it as the deployer
with `aws ssm delete-parameter --name /ai-env/workers/<id>/env --region eu-central-1`.

**The commands.** None of them prints a value: each names a variable, where its value came from and what it
is (`a JWT, exp <UTC> (N d)`; `a URL <scheme>, query keys k1,k2` for a `mysql`, `http` or `https` URL alone;
else `text N chars`, a value with another scheme too, since what stands before a `://` may be no scheme).

| Command | Touch IDs | AWS calls |
|---|---|---|
| `ai-env worker import ID --map FILE [--only NAMES --update] [--push]` | one per sealed source (a plaintext file or standard input needs none); `--update` one more | none; `--push` as `push`, with no second unseal |
| `ai-env worker edit ID` | one | none |
| `ai-env worker push ID [--prev]` | one, and ops' key one more (asked by `ai-env as ops`, or by the push itself with no `ai-env as`) | one put, two when the parameter exists (create, then overwrite) |
| `ai-env worker push ID --check` | one | none |
| `ai-env worker push ID --if-changed` | none when the container did not change since the last push, or is the one a rollback left (Rollback, below) | none then |
| `ai-env worker status [ID]`, `ai-env worker server-config ID` | none | none |

```sh
ai-env worker import worker-a --map import.worker-a   # seal it from the files the map names
ai-env worker push worker-a --check                   # unseal and check it: names, sizes, classes
ai-env as ops -- ai-env worker push worker-a          # pushed /ai-env/workers/worker-a/env v1 fp <16 hex> (5 names)
ai-env worker status                                  # the last push, each token's days left
ai-env worker server-config worker-a                  # the server's settings, KEY=VALUE lines
```

The last one prints the settings of a server that dials the relay's public address. Without one it refuses (exit 1): `worker
server-config: this worker needs the tunnel of section Servers in README`, that is ai-docker's README, whose
`deploy/rollout.sh` makes the tunnel's files.

**The map.** It holds names, never a value: one entry per line, blank lines and `#` comment lines skipped.
A line is `<TARGET> <FILE> <SOURCE> required|optional`, or `<TARGET> const:<VALUE> required|optional`.
`FILE` is relative to the map's directory: a plaintext dotenv file (never read through a symlink; a warning
when its group or others may read it), or an ai-env container (one Touch ID each, however many targets it
gives); `-` is standard input (Renewing a value from a server, below), and a file named `-` is `./-`. A target
may have several lines: the first that gives a value wins (a missing file or an empty value gives none), and a
target is required when any of its lines says so.

```text
# import.worker-a
API_TOKEN     .env          API_TOKEN       required
DB_URL        .env.db       DATABASE_URL    required
DB_URL        .env          DATABASE_URL    required
LOG_LEVEL     const:info    optional
```

**The rules.** The container holds the canonical text, and so does the parameter: one `NAME=value` line per
variable, sorted by name, LF endings, at most 4096 bytes. A name is `A-Z`, `0-9` and `_`, starting with a
letter, at most 128 characters. A value is one or more printable ASCII characters with no space, no control
character and none of `$ " ' \` (backslash), the backtick and `#`, so systemd, a shell and every dotenv reader
read it alike. Nor does it hold `{{` or `}}`: SSM refuses a parameter value wrapped in double braces (its
parameter references), so each is refused alone. The import reads dotenv quoting as `ai-env run` does (single
quotes literal, double quotes with their escapes, an `export` prefix; no inline comment, no `$` expansion),
then checks the value:

- a source variable set twice in one file is refused (dotenvy keeps the first, ai-env's parser the last);
- a URL whose user or password holds a refused character, a `{{` or a `}}` has its userinfo percent-encoded,
  which the database client decodes; any other refused character or double brace refuses the import, naming
  the variable and the class of the character (`a double brace` for those two), never the value;
- a JWT shows its `exp`, warns under 3 days and is refused once expired;
- an existing container is refused unless `--update`, which unseals it, replaces only the names the map
  gives (`--only` narrows them) and keeps the old container as `<id>.env.prev`, still sealed.

`ai-env worker edit ID` opens the container in the form of `ai-env edit`, and refuses a save that breaks
these rules, naming the variable and the rule.

**Rollback.** `ai-env worker push ID --prev` sends `<id>.env.prev`: a config rollback. `.prev` holds what
ran before: an import or an edit makes the container it replaces `.prev` only when that one was the
last pushed, so a change not pushed yet, or the container a rollback left, never takes its place, and a
second rollback goes back to a config that ran. A rollback stays one: `push --if-changed` (a deploy's
push) and `import --push` of the same values never send the container it rolled back from again, until
that container changes, and `ai-env worker status` names it with its fix.

**Rotation.** When a token is renewed at its source, one line seals and pushes it (two Touch IDs: the
container and ops' key), then restart the worker on its server, which fetches again at each start:

```sh
ai-env worker import worker-a --map import.worker-a --only API_TOKEN --update --push
```

`ai-env worker status` warns 7 days before a recorded token expires and says `[NO ]` (exit 1) once it has.
It and `server-config` read only this Mac's records: `state/workers/<id>.toml` (each push's version,
fingerprint, names, time, each token's `exp` and the hashes of the containers it sent or rolled back from,
never a value) and `state/infra.toml`. The audit gains
`worker_import` (the worker id, how many names it imported, how many files gave one, standard input not counted,
`update`) and `worker_push` (the worker id, the version, the fingerprint `fp16`, how many names, `from` for
`--prev`).

**Renewing a value from a server.** A token renewed on a server of yours, and only there, is taken from there: a
map line whose `FILE` is `-` reads standard input, a dotenv text piped in, so the value goes from ssh's stdout into
ai-env, which seals it, through no screen, file, argument or clipboard. One line, with a rotation's two Touch IDs
(the container and ops' key):

```text
# renew.map
TOKEN_TARGET  -  TOKEN  required
```

```sh
ssh <server> "grep -E '^(export +)?TOKEN=' <path>" | ai-env worker import worker-a --map renew.map --only TOKEN_TARGET --update --push
```

Standard input is read whole and once, however many lines name `-` (they share it), before any source is read and
before any of the import's Touch IDs or AWS calls, and no process the import starts ever gets it as its own. It
holds at most 64 KiB (more is refused, naming the limit) and is never a terminal: there the import is refused, since
a secret typed at a terminal would show, so pipe the text in. Its lines follow the dotenv rules above (an `export`
prefix, quotes, a variable set twice refused); an empty one gives no value, so a required target is refused, naming
`standard input`, and nothing is sealed. stdout names where the value came from, `(from standard input:TOKEN)`,
never the value.

### Identities: the deployer, ops and the runtime key

The AWS side has three IAM users, all made by Pulumi and none with a key in Pulumi (see the S3 notes
above). Every command that calls AWS runs as one of them, and the account root only for the
bootstrap and break-glass (below):

- **The deployer**, `ai-env-deployer`, changes the stack: `make deploy` and `make preview`, the
  stack's five IAM policies (`make deploy-policies`), every access key (its own, ops' and the runtime
  user's), image versions and connectors, and `ai-env egress allow`; it holds everything ops may do
  too. Inside the account it is admin-equivalent, so the protection is its key, which lives only in
  its Strongbox entry (`ai-env-deployer`, in Strongbox's own encrypted database) and in no file
  ai-env writes. The entry's password is the whole key in one line, `ID:SECRET`: the access key id, a
  colon and the secret access key (an older entry that has them in two fields: join them there once,
  by hand). A command that needs the key asks for that line once, without echo, clears the clipboard
  at once, and checks the key with sts against the stack's account before anything runs. A paste that
  is no key it asks for again, twice at most.
- **Ops**, `ai-env-ops`, runs the daily operator commands: the egress and proxy commands but
  `egress allow`, `make infra-status`, `make gates`, the read-only image, connector and log targets,
  `ai-env lab run cloudtrail-payload`, doctor's AWS rows and (S13) `ai-env relay status`, `start`,
  `stop`, `access` and `token revoke`. It may start and stop the proxy instance and (S13) the relay instance, send
  the proxy the three proxy documents, write the `suspended` list and read what those commands read (of the relay's
  parameters, never `tls`). With the messenger it reads its table and its log, and writes its switch and its blocks,
  never a message or a file. It may not send any other document or reach any other instance, write
  `extras`, `allow`, `squid.conf` or the relay's lists (but the chats' approvals and the revoked tokens), make any
  IAM write (its own key included), pass a role or deploy. Its key is sealed in `credentials/ops.env` under the
  bridge keystore key, like the runtime key: one Touch ID per command outside a runner, none under `ai-env as`.
- **The runtime principal**, `ai-env-runtime`, is unchanged: VMs and Cursor sessions, its key in
  `credentials/aws.env` (and `combined.env`), one Touch ID per credentialed `vm`, `box` or wrapper
  command. Since S9 it also signs the transcripts' S3 requests: objects under `v1/` of the transcripts
  bucket of its own account only, and no other principal may read or write them.

**The runner.** `ai-env as IDENTITY -- CMD ARGS...` replaces itself with the command, run as one
identity (the command's exit status is the runner's): `deployer` (the key pasted, as above), `ops`
(`credentials/ops.env`, one Touch ID), `root` (the shell's own credentials, which must be the
account root's: the bootstrap and break-glass only) or `ambient` (the shell's own credentials,
declared and never the root's; their account and rights are not checked, so it is only for an
agent's read-only session in another account, never for credentials of the stack's account).
Under `deployer` and `ops` the command gets the key in `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` and nothing that could select other credentials: `AWS_PROFILE`, session
tokens, role and web-identity variables, `AWS_CONTAINER_*` and `AWS_ENDPOINT_URL*` are removed,
`AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` point at `/dev/null`, IMDS is off and the
region is pinned. It also gets the marker `AI_ENV_BRIDGE_AS` (`deployer:ABCD` or `ops:ABCD`, the
key id's last four characters, or `root`, or `ambient`), which only `ai-env as` sets (never export
it by hand): a nested `ai-env as`, or a make target, whose identity the marker covers runs at once,
with no prompt, no Touch ID and no audit row (the deployer covers ops, root covers both, ambient
covers ops and ambient), and a key marker whose key is no longer in the environment is refused
(exit 9). A nested `ai-env as root` is refused under every marker, root's own included, and so is
`ai-env as ambient` under any marker but ambient (exit 9: start it from a terminal of its own);
make's root tier checks `ai-env as --check root` first, so under the root marker it runs its target
without nesting one. `ai-env as --check IDENTITY` is make's guard: exit 0 when the marker covers it,
else 9. A fresh run writes an `as_identity` audit row and ends with one note naming the identity
and the command, such as `as ai-env-ops (key ...WXYZ, credentials/ops.env): make gates` (an
account shows as `…9012`); before it, `as deployer` asks for the paste and says it cleared the
clipboard, and `as root` warns when the stack already has its deployer. The runner's own exits: 1 a
malformed paste or the stack's account unknown (`--account` names it), 2 a usage error (a malformed
`--account`, no command after `--`), 3 cancelled, 4 no keystore key, 5 the key refused, no
terminal, no `ops.env` or no ambient credentials, 7 the deployer key's check failed otherwise, 9
another user, the root, another account or a marker it does not accept. While the command runs, the
key sits in the environment of its process tree, where the user's other processes could read it; it
is gone when the command ends. Never run a shell or another long-lived program under
`ai-env as deployer` or `ai-env as ops` (such as `ai-env as deployer -- zsh`): the key would stay in
its environment, and in everything started from it, until it exits. Put several goals in one make
run instead. The same holds for the stack's passphrase under
`ai-env run -f "$HOME/.config/ai-env/pulumi.env"` (below).

**Nothing falls back to the shell's own AWS settings.** Every `aws` call of an operator command (the
egress and proxy commands, `infra status` and `infra base-image`, `gates`, `creds aws-set --check`,
lab's `connector-pending` and `cloudtrail-payload`) runs as the runner's identity, else as ai-env-ops
from `credentials/ops.env` (unsealed once per process, with the note
`operator ai-env-ops (key ...WXYZ, credentials/ops.env)`), else not at all: the command stops with
exit 5 and `no AWS operator identity: …` (`infra status` still writes and exits 0: its live reads
are skipped and recorded as `live read failed: no AWS operator identity: …`). The shell's own
credentials (`AWS_PROFILE`, `~/.aws`, exported keys) count only when `ai-env as root` or
`ai-env as ambient` declared them, and must then be the account root's, or must not be. ai-env never
needs root's key after the bootstrap (only break-glass would), so a terminal used for ai-env holds
no credentials of the stack's account: a bare `aws` call there fails
(`Unable to locate credentials`), or answers as another account's default profile from `~/.aws`, by
design: run it as `ai-env as ops -- aws …`, or as the deployer for a write. Never paste root's env
into such a terminal, nor load root's key from the shell's startup files or the default profile of
`~/.aws/credentials`: the runners ignore it, but a plain `aws` call and anything else started from
that terminal would run as the root. The bootstrap and break-glass are the exception: they load it
without echo into a terminal of their own, closed afterwards (below). The first thing `make deploy`
does with the key is to ask AWS whose it is, and it admits only the stack's deployer: the
account root only for the bootstrap or with `BREAKGLASS=1`, never ops, the runtime key or another
user (P8 of `make s3-preflight PHASE=b` is the same check).

**What each command asks for:**

- the deployer-tier make targets ask for the deployer's key once per top-level make run, after any
  build (the target's own build runs without the key): `deploy`, `preview` (`REFRESH=1` adds
  `--refresh`), `plan-gate`, `deploy-policies`, `runtime-key`, `ops-key`, `deployer-key`, `image-activate`,
  `image-deactivate`, `image-prune YES=1`, `image-delete`, `connector-probe`, `connector-delete` and
  `test-egress`; several goals share one paste under
  `ai-env as deployer -- make preview REFRESH=1 deploy`. `deploy`, `preview`, `plan-gate` and `deploy-policies`
  (and the root's `destroy`) also need the stack's passphrase: when it is not set they unseal it
  after the build and before their runner asks (the deployer's paste; `ai-env as root` asks for
  nothing), one Touch ID per goal (below). These targets never compile with the key or the
  passphrase:
  the tiered ones build first without it, `make test-docker` builds, runs Docker and tests without
  it (`image-zip` and `vm-build` build without it whoever calls them), `make install` builds
  without it, and `make test-aws` and `make test-aws-readonly` build their tests without it before
  they run with it. The other build and test targets (`build`, `test`, `lint`, the smokes) keep
  whatever key their shell holds, so put none of them after `ai-env as deployer --` or into the
  break-glass terminal (`make test-docker deploy` asks once anyway, after the build);
- the ops tier asks for one Touch ID: `image-snapshot`, `image-wait`, `image-status`, `image-versions`, `image-builds`,
  `image-prune` without `YES=1`, `connector-status`, `connector-wait`, `logs`, `egress-logs`,
  `relay-logs` (S13), `infra-after` (and one for each of its two steps that need another) and `acceptance`, and the one-command targets `infra-status`, `gates`,
  `check-base-image`, `proxy-start`, `proxy-stop`, `proxy-patch` and `allowlist-reload`, whose one
  `ai-env` command resolves its identity itself, as `ai-env egress …` and `ai-env proxy …` typed by
  hand do; none asks again under `ai-env as ops --` or `ai-env as deployer --`;
- `ai-env egress allow` needs the deployer (`ai-env as deployer -- ai-env egress allow SLUG HOST`),
  and `ai-env egress check` costs the ops key's Touch ID and then the runtime key's for its VM;
  `ai-env claude update` and `ai-env claude stage` cost the runtime key's Touch ID, and
  `ai-env claude admit` none (stage S11, above; `make claude-update` is retired);
- `ai-env doctor` asks for nothing, and its one AWS call is a plain sts call that warns when the
  shell's own credentials are the account root's; `ai-env as ops -- ai-env doctor` (one Touch ID)
  adds the rows that call AWS: the operator identity (checked with sts), the deployer's key count
  (one is the norm), whether the account root still has an access key (a deactivated one counts),
  the proxy, the relay (S13), the base image and the quota. The ops key row (from its file's notes:
  the user, the last four characters and the day it was sealed) and the deployer row show either
  way, and `ai-env creds status` shows the ops key and the deployer without a Touch ID;
- `make -n TARGET` (and `-q`, `-t`) asks for nothing: it shows the unseal (when it would happen) and
  the runner it would call, then the recipe. Every tiered target refuses `make -i` (a refused
  identity would be ignored) and `make -p` (`-n` beside it or not: make prints every variable when it
  ends, and the make under the runner would print the key, and the passphrase once unsealed), before
  its build, its unseal or its runner. A make typed under
  `ai-env as` (or `ai-env run -f` with the passphrase) holds the key (or the passphrase) itself and
  prints it under `-p` whatever the target, so never `-p` there. `make -j` is not for tiered targets
  (two runners would ask at once);
- `vm`, `box` and the wrapper's sessions are unchanged: the runtime key's Touch ID.

**The stack's passphrase.** Pulumi needs the dev stack's passphrase for `pulumi preview`, `up` and
`destroy` (reading the stack's outputs needs none). Seal it once per Mac into an ai-env container
under the bridge keystore key (`[creds].key`, `ai-env-bridge` by default), then set its value in
`ai-env edit`:

```sh
printf 'PULUMI_CONFIG_PASSPHRASE=\n' | ai-env encrypt -k ai-env-bridge - > "$HOME/.config/ai-env/pulumi.env"
ai-env edit "$HOME/.config/ai-env/pulumi.env"
```

In the editor: Enter on its line, the passphrase inside single quotes (taken literally), Enter,
`Ctrl+S`, `Ctrl+C`. If you paste it (from Strongbox, say), copy it with Handoff and any clipboard
history off, as for the keys, and clear the clipboard after the paste (`pbcopy </dev/null`). The
first line writes a new container over any earlier one: to change the value later, run only the
second. The file opens only on this Mac (its keystore key); a new Mac seals its own.

From then on the targets that need it unseal it themselves (`ai-env run -f` of that file, one
Touch ID) when it is not set as Pulumi takes it (`PULUMI_CONFIG_PASSPHRASE` first, even empty, and
an empty one counts as none; else `PULUMI_CONFIG_PASSPHRASE_FILE`): `make preview`, `make deploy`,
`make plan-gate`, `make deploy-policies` and `make destroy` after their build and before their runner asks (the
deployer's paste; `ai-env as root` asks for nothing), saying so first
(`deploy: the dev stack's passphrase: ai-env run -f … (one Touch ID)`). Only that run holds it:
nothing compiles with it, and no test or Docker step sees it. `PULUMI_SEALED=FILE` (on the make
command line, or exported) names another file, a leading `~/` the home directory's (zsh passes `PULUMI_SEALED=~/…` on to make as it is). An exported
`PULUMI_CONFIG_PASSPHRASE_FILE` works as before, and with the passphrase set nothing is unsealed
(nor in a make nested in such a run). Without the file, `make plan-gate` and `make deploy-policies`
refuse before anything runs, naming the two lines above: their plan check runs Pulumi's preview `--non-interactive`, which cannot prompt; `make preview`,
`make deploy` and `make destroy` keep Pulumi's own prompt. A sealed value left empty (the first line without
`ai-env edit`) stops the run right after the Touch ID, before the runner; with a wrong one Pulumi stops at once with
`incorrect passphrase`, nothing deployed: set it again with `ai-env edit`.
Never put the passphrase, or its file, on the make command line: make refuses both there
(`MAKEFLAGS` would hand them to every child, the builds included; exported, they stay out of the
builds), and `make -p` would print them. Each a command of its own: pasted together, the later
lines could reach the deployer's key prompts.

```sh
make deploy
```

```sh
make preview
```

Several goals that need the passphrase unseal once each, as each asks for the deployer's key; under
this wrapper they take one Touch ID and one paste in all:

```sh
ai-env run -f "$HOME/.config/ai-env/pulumi.env" -- ai-env as deployer -- make preview REFRESH=1 deploy
```

**When the deployer lacks a right.** A deploy that stops on `AccessDenied` names the action. Add it to
`infra/policies.ts`, then run `ai-env as deployer -- make deploy-policies deploy` (one paste, and
the passphrase's Touch ID per goal; or one in all under the `ai-env run -f` wrapper of "The stack's
passphrase", above): the preflight, the policy checks and the plan check, a `pulumi up` of the five stack policies
alone, then the deploy. While the stack's
plan holds one of the five documents unknown, as it does whenever the proxy is to be replaced
(ai-env-ops' document names the instance), deploy-policies refuses before `pulumi up` (exit 1,
nothing deployed): its targeted `pulumi up` would render that document from the old instance and
apply what no check compared. Run `ai-env as deployer -- make deploy` instead: the whole plan
applies the new document with the rest. If a step still stops on that `AccessDenied` (it ran before
the policy step had landed), run the deploy again after about 15 s; break-glass is for a policy step
that is itself refused. The deployer may version its five policies but never create or delete one,
and may neither detach nor delete itself; the plan check refuses any replace or delete of its user,
attachments or policies, and any provider replace (`make plan-gate`). G7 of `make gates` proves the split from
`state/infra.toml`, with no sts call of its own, so its verdict is the same whoever runs it: it
simulates ai-env-deployer (its four pairs allowed) and ai-env-ops (twenty deploy actions denied), and
is skipped until `make infra-status WRITE=1` has recorded the two users after the bootstrap.

#### The bootstrap

The full runbook, with what each step prints and costs, is part B0 of `plans/s8-operators-plan.md`.
In short: once, as the account root, with root's access key in one terminal of its own, for steps 1
and 2 only. Load it there with the `read -rs` line of Break-glass (below), which keeps it out of the
shell's history, never with an `export` that carries its values. Until the stack exports a
deployer, the deployer-tier targets run under `ai-env as root` (said on stderr) and ask for no
paste. Between `make install` and the bootstrap deploy the egress commands fail: the new ai-env
sends proxy documents the stack does not have yet. One command at a time:

1. `make test-docker deploy` (the stack's passphrase: one Touch ID, unless set): Pulumi creates the
   two new users, their two policies, six attachments and the three proxy documents, replaces the
   three deploy policies once (their descriptions changed; part B0 first checks that nothing holds
   them) and updates the image.
2. `make operator-keys` (the account root, once; a rerun resumes): the deployer's first key goes onto
   its Strongbox entry through the clipboard, is pasted back and verified, then ai-env-ops' key is
   sealed into `credentials/ops.env` and verified (one Touch ID). Before it, on this first
   hand-over, run `ai-env creds deployer-key --clipboard-check` with any clipboard manager or
   clipboard history off: its marker must not paste on another Apple device. If it does, hand nothing
   over by either route (the console's copies cross the same clipboard, unmarked): turn off Handoff
   (System Settings, General, AirDrop & Handoff) and check again.
3. Close the root's terminal, then in a new one: `make infra-status WRITE=1`, then the checks:
   `make gates` shows G7 ✓, and `ai-env as deployer -- make preview REFRESH=1 deploy` is the
   deployer's first run (one paste, no changes, and the passphrase's Touch ID per goal; or one in
   all under the `ai-env run -f` wrapper of "The stack's passphrase", above).
4. Root's access key: ai-env never needs it again (only break-glass would), so deleting it is
   optional. Delete it when nothing else uses it (IAM console as root, with MFA: Security
   credentials, Access keys); `ai-env as ops -- ai-env doctor` then shows
   `[ok ] the account root has no access key`, and warns `[!! ] the account root has an access key`
   while one exists (a deactivated one counts). While it exists, never paste root's env into a
   terminal used for ai-env, nor load it from the shell's startup files or the default profile of
   `~/.aws/credentials`: the runners ignore it, but a plain `aws` call and anything else started
   from that terminal would run as the root.

While root's key is live, it must not sit in the shell's history either: the `read -rs` line leaves
none there, but a pasted `export` does. This counts the lines of `~/.zsh_history` that assign its
secret (it prints a number only); above 0, close every other terminal (a shell writes its history
when it exits), then remove those lines in an editor:

```sh
grep -c 'AWS_SECRET_ACCESS_KEY=' "$HOME/.zsh_history"
```

#### Rotation

All three run as the deployer and ask for its key once; each creates the new key, seals or hands it
over, verifies it, and deletes the old one last:

- `make ops-key ROTATE=1`, which is also how a new Mac gets its ops key, once that Mac has the
  stack's Pulumi state (the local backend and `infra/Pulumi.dev.yaml`, from the old one) and
  `state/infra.toml` (copied too, or written by `make infra-status WRITE=1`, which writes it without
  an operator identity): `ops.sh identity` refuses while the stack's outputs cannot be read, and
  `ai-env as deployer` takes the stack's account from that file. The new Mac also seals the stack's
  passphrase itself (the two lines of "The stack's passphrase"): the old Mac's file opens only there;
- `make runtime-key ROTATE=1` (`credentials/aws.env`; `combined.env` is rebuilt, as before);
- `make deployer-key ROTATE=1`: the new key goes onto the Strongbox entry as with
  `make operator-keys`, and the old key it deletes last is the one the run was started with, so run
  it alone and paste the new one from then on.

A step that fails says what to delete or restore by hand. A bare `aws` call has no credentials of the
stack's account in a terminal used for ai-env, so every `aws iam …` line it prints starts with the
runner that can run it, the make target's own and the CLI's alike (the sealing check's two-key
refusal, the delete command of a key that was not stored or handed over): `ai-env as deployer --`
(one paste), or `ai-env as root --` when the run was the account root's (`make operator-keys`,
break-glass), to paste in its terminal. `ai-env creds forget --ops` lists, and with `--yes` removes,
`credentials/ops.env` and its backups, then prints the IAM commands that delete its key, already in
that form.

#### Break-glass

The account root is needed again only when the deployer cannot act (its Strongbox entry is lost, or
its own policies no longer let it fix them) and for teardown. Load root's access key into one
terminal of its own without echo (when none is left, create one in the console: as root, with MFA;
copy each value with its copy button and never download the .csv, with Handoff and any clipboard
history off); the line then clears the clipboard:

```sh
read -rs 'AWS_ACCESS_KEY_ID?root access key id: '; echo; read -rs 'AWS_SECRET_ACCESS_KEY?root secret access key: '; echo; pbcopy </dev/null; export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
```

Then run the one command needed, with `BREAKGLASS=1` on the make command line (exported, it is
ignored): for a lost Strongbox entry `make deployer-key ROTATE=1 BREAKGLASS=1`, when self-management
broke `make deploy BREAKGLASS=1`, for teardown `make destroy CONFIRM=destroy-dev BREAKGLASS=1`. The
target runs under `ai-env as root` and says so on stderr (P8 of the preflight shows `[-  ] P8 BREAK-GLASS: …`); a
deploy or a destroy unseals the stack's passphrase first, as without it (one Touch ID, unless set).
Destroy is the account root's alone, since it deletes the operator users themselves; its checklist
adds the two users, every `ai-env-*` policy, `credentials/ops.env` and the Strongbox entry, and ends
with root's key (item 15: unset, this terminal closed, the key deleted when nothing else uses it). Before Pulumi destroys
anything it asks to lift the protection of everything in the stack (`pulumi state unprotect --all`), which changes its state
alone; if you then refuse the destroy, the next deploy protects the same resources again.
Afterwards, in the same terminal:

```sh
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
```

then close it. As after the bootstrap, deleting root's access key is optional: delete it when
nothing else uses it (a key created for this break-glass included); then
`ai-env as ops -- ai-env doctor | sed -E 's/[0-9]{12}/ACCOUNT/'` shows
`[ok ] the account root has no access key` (a deactivated key still counts). A teardown leaves no
ops key for that check: there, the IAM console shows what is left (as the root: Security
credentials, Access keys).

### Access-control policies (`keygen --access-control`)

`any-biometry-or-passcode` (default — Touch ID with password fallback; works in clamshell) ·
`any-biometry` · `any-biometry-and-passcode` · `current-biometry` (invalidated if fingerprints
change!) · `current-biometry-and-passcode` · `passcode` · `none` (testing only).

The Touch ID prompt fires once per decrypt operation; the enclave never caches biometry, so
`rekey` over N files means N prompts (it warns above 10).

### Key selection

Decrypt side needs no configuration: the file's enclave stanza (`mlkem768p256tagv2` for a
post-quantum key, `p256tagv2` for a classic one; `mlkem768p256tag` and `p256tag` as age 1.3 wrote
them) carries a per-file tag computable from each key's public recipient — `ai-env`
matches it before any prompt. A stanza type that a newer age or age-plugin-se brings is not
matched at all: `ai-env doctor` warns when it can tell that either is newer than the releases
ai-env was checked against, and `-k NAME` names the key by hand. A file no key matches exits 4
with the restore advice (`keys restore NAME --rekey .`) when it holds an enclave stanza (one of
those four, or `piv-p256`) or only untagged ones (`mlkem768x25519`, `X25519`, `scrypt`).
Otherwise the message names the stanza types no key matches instead: age's SSH ones
(`ssh-ed25519`, `ssh-rsa`: the file opens with `-i` and that SSH private key) and unknown ones
(with the `-k NAME` hint). Encrypt side (new files): `-k NAME` → nearest `.ai-env.toml` → the
default key.

```toml
# .ai-env.toml — key names only, no secrets. Gitignore it or commit it, your call.
default_key = "myapp-devnet"

[[rules]]
paths = ["*.mainnet.env", "deploy/prod/*"]
key   = "myapp-mainnet"
```

## Editing (`ai-env edit`)

A secure form-style editor: variable **names** are listed, every **value** stays sealed
(masked) and is decrypted only while you edit it — **at most one value is ever plaintext in
memory**, inside a locked, guard-paged buffer. Values re-seal after 30s idle. `Enter`
reveals/commits, `Esc` discards, `a` adds, `r` renames, `d` deletes, `u` undoes (sealed
history), `Ctrl+S` saves (streams values one at a time into age — never a whole-file
plaintext buffer), `Ctrl+C` or `Ctrl+Q` quits (Cursor's and VS Code's terminals keep `Ctrl+Q` for
themselves).

The in-memory sealing follows OpenSSH's ssh-agent key-shielding design: an ephemeral 16 KiB
prekey in mlocked guard-paged memory, per-value XChaCha20-Poly1305 cells bound to their
variable name, 256-byte padding buckets. It defeats a **snapshot** adversary (core dumps —
also disabled outright, crash reports, forensic memory scans, swap images): a captured
snapshot contains at most one plaintext value instead of all of them. It does **not** defeat
a live same-user attacker (who could simply run `ai-env show`), the pixels of a revealed
value in your terminal emulator's memory, or screen capture. `edit` refuses to run under
tmux/screen (their server process keeps a copy of the drawn screen and outlives the editor;
`--insecure-terminal` overrides) and denies debugger attach for its lifetime.

## Git: commit the ciphertext

An encrypted `.env` is safe to commit — and committing it is what backs it up. Most repos have
a `.env*` ignore rule that now silently keeps the *encrypted* file untracked; `ai-env encrypt`
detects that and offers to add a `!.env` negation **plus a pre-commit hook that refuses any
plaintext `.env`** (so the negation can never leak an unencrypted one). Ciphertext changes
completely on every re-encrypt (fresh ephemeral key) — add `.env -diff` to `.gitattributes` if
the diffs annoy you.

## Honest limitations

- **Encrypting cannot un-leak the past.** The previous plaintext may live on in APFS snapshots,
  Time Machine, git history, editor backups, and shell history. Anything that was ever
  plaintext on disk should be **rotated**, not considered scrubbed. `ai-env doctor` flags
  plaintext `.env.backup`-style siblings.
- Decryption needs a GUI session (Touch ID cannot prompt over SSH). Encryption works anywhere.
- An app that loads the encrypted `.env` directly gets `AI_ENV*` metadata instead of its
  config — by design it *fails*, but only as loudly as the app checks its config. Use
  `ai-env run -- CMD` as the supported path, or guard on `AI_ENV` being set.
- Plaintext is capped by docker's 64 KiB env-file line limit: at 45,870 bytes for a post-quantum
  key and at 46 KiB (47,104 bytes) for a classic one; each further post-quantum recipient lowers
  the cap by about 1.6 KB. `encrypt` warns at 32 KiB. `rekey`, `keys rotate` and the sweep of `keys
  restore --rekey` name a file that is too large for its key and leave it sealed as it was.
- macOS on Apple Silicon for keygen/decrypt. An enclave key with ML-KEM needs macOS 26, so
  `keygen`, `keys rotate` and a restore from a post-quantum recovery identity do too. On an older
  macOS a classic key works with age-plugin-se 0.3.0, which Homebrew has for macOS 26 and newer
  only. With an older plugin Touch ID opens nothing that age 1.4.0 seals, so `rekey`, `edit` and the
  recovery sweep refuse and `encrypt` warns. Encrypting to existing recipients works on any OS with
  `age` 1.4.0 or newer.
- `keys forget` removes local files only — Secure Enclave keys cannot be enumerated or
  deleted; the enclave slot is orphaned. Files remain recoverable via their recovery identity.
- A post-quantum key protects what is sealed to it, from then on. A copy of a file that was sealed
  to a classic key (a backup, git history) stays open to a future quantum computer after the file
  is sealed again: a secret that must stay secret that long has to be replaced at its source. It
  does not change who can use the key on this Mac, and it does not show who sealed a file: age
  files are not signed, so anyone with the public recipients can make one.
- Stanza types were last checked against age 1.4.0 and age-plugin-se 0.3.0; with a newer one,
  `ai-env doctor` warns and `-k NAME` names the key by hand (the file then opens only if the
  installed age-plugin-se knows its stanza type).
- A Claude account's usage, as ai-env knows it, is only as fresh as ai-env's last turn on that
  account: claude.ai, the desktop app and Claude Code sessions outside ai-env use the same limits
  unseen. `ai-env creds account check` measures (one turn and one Touch ID per account).
- Two live chats on one VM that run as different Claude accounts and start claude within the same
  moment can race on the VM's one credential slot: the second token delivered replaces the first
  before the first claude reads it, so that claude runs as the other account. Fixing it needs the
  image (the spawn naming the token it expects).
- A wrapper still running from before an `ai-env` with Claude accounts was installed (a chat left
  open across `make install`) fails its moves after a `creds account use` (the token was sealed anew
  under it: exit 5). Reopen such a chat.
- `ai-env cost` is an estimate from this Mac's audit: idle suspends are inferred, the GB a snapshot
  writes or reads and the proxy's rates are calibrated against Cost Explorer (T11.1), and bursts above
  the baseline go unseen. A VM an open chat held running that ended while the Mac slept (its wall, or
  its suspended time) left no reconnect to measure the sleep by: it is priced as running to its wall,
  or to its end once ai-env records that end (the chat's next message does, as it moves the chat to a
  new VM), and through the sleep until then.
- The panel's URL holds its bearer: a browser's history or a screen share can show it, and whoever
  has it on this Mac can start the panel's actions (each still asks its Touch ID) until the panel stops.
- An agent token is a bearer: whoever holds its text and can reach the relay as a chat, or a worker as the relay, can
  use it until it ends. In the VM any process of the agent can read it, a worker's host sees the token of each call
  to it, and one you pasted stays visible in Cursor's own window. `relay token revoke` stops it at the relay, not at
  the workers.
- A credential for Docker work (`AI_DOCKER_…`) lies in the same `.env`, open to any process of the agent, and one you
  pasted stays visible in Cursor's own window too. ai-env cannot end it: revoke it where it was made.
- `make infra-plans` runs the program under the Pulumi SDK's mocks. Which change makes a provider replace a resource is a
  table in `infra/scripts/plans-test.ts`, written from the providers' documentation. Only `make preview` on the real stack
  proves it.
- Agent tokens and the keys behind them are post-quantum; the session tokens beside them (Ed25519) and the relay's
  certificates (ECDSA) are not.

## Security invariants (enforced by tests)

- Exactly **one** identity is ever passed to `age -d` — age prefers native (software)
  identities over plugin ones, so a stray recovery key on disk would silently bypass Touch ID.
  ai-env never writes recovery secrets to disk, period.
- Wrong-key (`4`) and corrupt (`6`) exits are decided by ai-env's own parser *before* age is
  spawned — no prompt is ever shown for a file your keys can't open.
- A post-quantum key's files are sealed to post-quantum recipients or not at all: ai-env has age
  refuse (`AGE_PQC_REQUIRED`) when a classic line got into the key's `recipients.txt`, and no
  such setting of the shell reaches age.
- Secrets never appear in argv; decrypted bytes for `run` live in a zeroized buffer and reach
  the child only through its environment.
- A MicroVM whose egress echo is not exactly what its egress requires is terminated and never
  returned, reused or adopted (S5); no credential enters a VM that `egress::credential_gate`
  refuses.
- An operator command's `aws` children run as exactly one identity: the key of the `ai-env as`
  runner, else the sealed `credentials/ops.env`; the shell's own AWS settings only when
  `ai-env as root` or `ai-env as ambient` declared them. A key reaches a child through its
  environment only, ai-env never writes the deployer's key to a file (it lives in its Strongbox
  entry only), ai-env-ops is refused
  `egress allow` before any AWS call, and every proxy command sends one of the stack's three
  documents, never `AWS-RunShellScript` (S8 operators).
- A remote chat's transcript never reaches the Mac: the remote route runs claude without
  `--session-mirror`, a mirror frame is dropped and counted, and the Mac writes only the view it
  checked and masked. A transcript's presigned URL never reaches an argv, an environment, a log, an
  audit row or the agent: curl in the VM reads it on fd 3 as uid 999 (S9); `egress check`'s own URLs,
  for its `_egress-check` keys only, reach curl's argv in the check's VM (its own, or the `--shell` VM
  `--vm` names), which runs no agent, and are never printed.
- No token enters a git process: `box fetch --smart-http` speaks smart-HTTP with ai-env's own client,
  and the VM's `git http-backend` runs as the agent with an allowlisted CGI environment and no
  receive-pack. The pre-push hook refuses a push of `refs/remotes/*` or `refs/ai-env/*` and fails
  closed without its binary (S9).
- A claude binary reaches a VM only as S3's object under the length and SHA-256 its signed release
  manifest names, once the release signature (the release key under its pinned fingerprint, gpgv,
  fail-closed) and the Docker tests admitted it; a fresh VM holding no credential puts it there, the
  Mac never uploads it, and a VM runs it only once its size, SHA-256 and version match (S11).
- The panel listens on 127.0.0.1 only, behind a fresh bearer per run that is never written anywhere;
  it checks `Host`, `Origin` and `Sec-Fetch-Site`, sets no cookie, and every action asks its own
  Touch ID (S11).
- A relay session token reaches only its own VM, behind the credential gate, and there only the relay
  client (uid 999), on fd 3; a relay private key stays in its sealed container on this Mac, the `tls`
  SecureString or a worker's own 0600 key file. Workers and VM relay clients trust the relay CA alone (S13).
- No call reaches a source without an agent token that names it, checked at the relay and again at the worker;
  neither has a setting that turns the check off. The key that signs them never leaves this Mac's Secure Enclave and
  signs only after a Touch ID; ai-env mints none by itself. `relay token mint` verifies each token before it prints
  any, keeps no copy, and writes none to an argument, a log, an audit row or a file of this Mac, but for the files that
  `--out-dir` asks for (0600, in a folder that is yours alone).
- No agent writes to another one without a messenger token that names it, signed by the same key after a Touch ID that
  shows whose tokens it is for. These tokens are kept, each in a file of its own (0600), and nothing else that ai-env
  writes or prints holds one. A messenger client sends nothing before the relay has shown a certificate of its own
  authority, and its files go over that connection alone.
- The relay has no public address, and no command or list opens it. Its workers' face takes connections from the bastion
  alone, and its other two from the bastion or the MicroVMs' subnet, checked by the security group, by the instance's kernel and
  by the relay. The bastion opens no data: a server still needs a client certificate under the relay CA whose fingerprint an
  entry in force holds.

## Workspace

| crate | role |
|---|---|
| `crates/ai-env-age` | pure-Rust age *header* parser + tag matcher (`#![forbid(unsafe_code)]`, no crypto beyond SHA-256/HKDF-Extract, fuzz-tested, held to known answers and, where the tests find age 1.4.0 or later, to its real output; MSRV 1.88) |
| `crates/ai-env-cli` | one library (`ai_env_cli`) and two binaries: `ai-env` (the classic commands, the MicroVM-bridge operator commands behind the `bridge` feature, and the `shim` VM mode behind the `shim` feature) and `ai-env-claude` (the Cursor wrapper; `required-features = ["bridge"]`). Rust 1.94.1+ (the AWS SDK's MSRV); toolchain pinned to 1.100.1 |
| `crates/ai-env-relay-proto` | S13: the relay's gRPC protocol (`relay.proto`) and its generated bindings, committed, so no protoc is needed to build (`make relay-proto` regenerates them); MSRV 1.88 |
| `crates/ai-env-source` | S13: the `DataSource` trait and its types, generic, with no gRPC, HTTP or TLS crate; `testkit`: `EchoSource`, `ScriptedSource`, the conformance checks and random values shaped like credentials (`temp`); MSRV 1.88 |
| `crates/ai-env-worker` | S13: the worker runtime (feature `runtime`; `journald`: a source for a host's own journal), and the shared formats ai-env-cli and the relay take without it (keys, session tokens, agent tokens, the relay's lists, the agent protocol, the signers, the certificates); MSRV 1.88 |
| `crates/ai-env-messenger` | what the messenger's two sides share, the relay and ai-env: names, tokens, limits, the messages on the wire and the filter for secrets; no HTTP, TLS or AWS crate of its own; MSRV 1.88 |
| `crates/ai-env-relay` | S13: the relay's binary for its EC2 instance (`make relay-artifact`); MSRV 1.94.1 |
| `crates/ai-env-relay-client` | S13: the VM side, `ai-env-relay-client` and `ai-env-relay-mcp`, cross-built beside the shim by `make vm-build` |

Features: `default = ["bridge", "shim"]`. The VM image is built with `--no-default-features
--features shim`, which contains no AWS SDK, no TLS client and no crypto provider (`make
check-features` asserts it); the image's two relay programs (S13) are a package of their own, on
rustls and aws-lc-rs. `templates/worker/` (a worker's starting point) and `tools/relay-protogen` (the
bindings' generator) are workspaces of their own. `tools/agent-signer` is one Swift file, which signs agent tokens
in the Secure Enclave and which no Rust build needs. The bridge design and its stages live in
`plans/v6-microvm-bridge.md` (gitignored working documents).

```sh
make help                                         # every target, one line each
make build test                                   # all four feature sets
make check                                        # what CI runs, on this Mac (below)
make doc-test                                     # the README's and SKILL.md's sh doc-test blocks, dry, in a planted HOME (also in make test)
make clippy lint                                  # -D warnings in every cfg world + TLS/WS grep guards
make check-bins check-features check-msrv         # packaging invariants
make check-msrv-cli                               # ai-env-cli and the relay on their own rust-version, with the committed lock
make check-advisories                             # RustSec advisories over the workspace's lock (cargo deny, deny.toml)
make check-deny                                   # both locks under deny.toml and tools/deny.toml: advisories, yanked crates,
                                                  #   licences, sources, the ignores' reasons and ends, the allowed versions
make check-crates                                 # before a release's tag: stops on a crate younger than 7 days or vulnerable
make update                                       # every crate to its newest compatible version at least 7 days old (below)
make allow FRESH=name@1.2.3 REASON='why'          # an exception for one crate version (VULNERABLE= for an advisory)
make npm-check                                    # check-crates for infra/'s npm packages
make npm-update                                   # update for infra/'s npm packages; the three Pulumi ones stay as they are
make npm-allow FRESH=name@1.2.3 REASON='why'      # allow for one npm package version
make vm-build                                     # cargo lambda build --arm64 (shim only) → image/ai-env, and (S13) the
                                                  #   relay client and MCP server → image/ai-env-relay-client, image/ai-env-relay-mcp
make agent-signer                                 # the signer of agent tokens (Swift, Xcode 26) → target/agent-signer/; make install
                                                  #   then puts it beside ai-env (agent-signer-check: its types alone)
make agent-signer-smoke                           # it makes a key in this Mac's Secure Enclave and signs with it: one Touch ID
make image-zip test-docker                        # the S3 image: stage + scan + zip, then the opt-in Docker tests
make vm-run ARGS='shim --help'                    # run image/ai-env inside the AL2023 arm64 base image
make gates                                        # G1–G8 pre-code gates → plans/gates.md (ops: one Touch ID, none under
                                                  #   ai-env as; G7 simulates ai-env-deployer and ai-env-ops)
cargo test                                        # everything except hardware
AI_ENV_SE_TESTS=1 cargo test -- --ignored         # real enclave round-trips (this Mac only)
```

`make update` moves every crate of `Cargo.lock` to its newest compatible version that is at least 7 days
old, a security fix at once; it names the new major versions and takes none. A version that was withdrawn from
crates.io moves too, unless nothing that old takes its place or another crate would go back to a vulnerable
version for it; `make update` then names it and prints what to run. `make allow` records an exception for one
exact version, with its reason and its end: `FRESH=` until that version is 7 days old, `VULNERABLE=` for 30 days
(`check-deny` refuses it as soon as a compatible fix is out). Both change committed files, all of them or none,
for you to test, review and commit: `scripts/ci/allowed-crates.toml`, the ignored advisories of `deny.toml` and
`tools/deny.toml`, and, `make update` alone, `Cargo.lock`. The test `the_advisory_gate_reads_deny_toml` counts
`deny.toml`'s ignores, so its number changes in the same commit.
The generator's lock is checked, never moved, because its crates decide the committed bindings: move one by
hand (`cargo update --manifest-path tools/relay-protogen/Cargo.toml name@1.2.3 --precise 1.2.4`), then run
`make relay-proto-check`.

`make npm-update`, `make npm-allow` and `make npm-check` do the same for the npm packages of `infra/`, with
`scripts/ci/allowed-npm.toml` as their list. Three things differ: `make npm-update` takes no version younger than
7 days, not even a security fix, until `make npm-allow FRESH=name@1.2.3 REASON='why'` lets in that one version; it
leaves the three Pulumi packages alone, because a new version of them wants a `make preview` first; and an exception
for a vulnerable version lasts its 30 days, also when a fix is out. `make npm-update` changes `infra/package.json`,
`infra/package-lock.json` and the list, all of them or none, and removes the exceptions that the new lock does not
need. `make npm-check` cannot look at the packages' signatures before `make infra-install` has run, and says so;
`make npm-signatures`, which CI runs after it, then fails.

Cross-building needs cargo-lambda ≥ 1.9.2 (older releases embed a cargo-zigbuild that cannot link
aarch64 on rustc 1.9x) and the `aarch64-unknown-linux-gnu` target on the pinned toolchain
(`rustup target add aarch64-unknown-linux-gnu --toolchain 1.100.1`). `make clippy`, and so
`make lint`, also needs a cross C compiler for the relay's and the relay client's aws-lc-sys (S13):
`brew install aarch64-unknown-linux-gnu` (a formula of the `messense/macos-cross-toolchains` tap),
which provides `aarch64-linux-gnu-gcc`. `rustfmt` is advisory: the house style is wider than
rustfmt's defaults, so `make fmt` reports but never gates.

### CI and `make check`

GitHub runs `.github/workflows/ci.yml` on a push to `dev` or `main`, on a `relay-v*` or `v*` tag and on a pull request. On
Linux it checks the toolchain and the tracked files and runs the guard, the dependency checks, the check of the generated
bindings and the tests of the relay, worker, source and age crates (the shim's run on macOS alone); on macOS, the builds, each row of `make test` and
the lints. The last job, `ci`, passes only when every other one succeeded, and it is the one check that the ruleset asks
for: GitHub counts a skipped check as passed, so a list of the jobs would let one that never ran through.

`make check` runs the same make targets on this Mac, in CI's environment. Of your shell's variables it takes out those of
cargo, rustc and the C compiler that change a build or a test, and the keys of AWS, Pulumi, GitHub, npm, crates.io and
Claude; others still reach the steps. It builds in `target/ci`, `target/matrix` and `target/relay-protogen`, and installs
`infra/node_modules` anew. Every step runs, also after one that failed, but nothing is built or installed from a lock that
did not pass its check (`make check-tracked`, `make npm-check`), in CI neither. A line for each step follows: `ok`,
`FAILED`, or `skipped` with the reason, such as the command that installs a missing tool, or CI's version of `cargo-deny`
or `cargo-machete`. Another version of node or protoc is only named. The script
behind it, `scripts/ci/check-local.sh`, exits 0 when every step passed, 1 when one failed and 2 when none failed but one
could not run. It fails, too, when `ci.yml` or the action `setup-rust` has changed since its steps were written, and says
what to compare. It runs two tests of a program at a time, fewer than CI's machines do (3 on macOS, 4 on Linux);
`THREADS=8` is faster and finds other faults. The tests on Linux run in CI only, and `make check-crates` runs for a
release's tag only, here as in CI. Both check the types of the signer of agent tokens; what it signs,
`make agent-signer-smoke` alone shows, with a Touch ID. None of the gates (`check`, `check-fast`, `check-contention`, `check-crates`) runs under
`make -i` or `make -p`.

`make check-fast` is for while you edit: the toolchain, the tracked files, the guard, the lints and, once `make
infra-install` has run, the types of `infra/`. `make check-contention` runs the workspace's tests three times with eight at a time, to find those that fail only on a busy
machine. `make check-build-env` refuses variables that add flags to the compiler or name another one, such as `RUSTFLAGS`
and `RUSTC`, and a release other than `rust-toolchain.toml`'s; the action `setup-rust` ends with it. Lints belong in the Makefile's `CLIPPY_LINTS`:
the five after `-F` guard against a lock held or a future lost across an `await`, and no `allow` in the code lifts them.

Once a day `.github/workflows/security-audit.yml` checks the locks of `dev`, so that a new advisory is noticed on a day
when nobody pushes; it also runs when a push or a pull request changes a lock or a policy. It keeps at most two open
issues, labelled `security-audit`. `[security-audit] findings` says what is wrong now: a withdrawn or vulnerable crate or
npm package, a source other than crates.io, an exception that has ended. Its text is written anew by every run that finds
something, a comment follows only when the advisories change, and it closes when a run finds nothing.
`[security-audit] audit-failed` says that a check could not run, which is not the same as "nothing found"; both can be
open at once. A crate younger
than 7 days is printed and opens nothing. `python3 -I -B scripts/ci/audit.py scan target/audit` does the same here and opens
nothing. GitHub runs the schedule once the file is on `main`, and disables it after 60 days without activity: Actions,
security-audit, "Enable workflow" turns it on again.

Every Monday Dependabot (`.github/dependabot.yml`) opens one pull request to `dev` with newer commits of the pinned
actions, and nothing else: crates and npm packages move with `make update` and `make npm-update`, which keep to the 7 days
and the exceptions. After such a pull request is merged, `make check` says what to set in `check-local.sh`. The owner turns
on the dependency graph and Dependabot alerts under Settings, Code security: they know advisories of crates that have no
RUSTSEC number, which the audit does not see. Dependabot security updates stay off there, because their pull requests would pass by
the 7 days and the exceptions.

`infra/.npmrc` holds for every npm that runs in `infra/`: no install scripts, no package from a git address, no version
younger than 7 days, exact versions. `npm install` and `npm ci` stop when node or npm is older than `infra/package.json`
asks for (node 24.14.1, npm 11.10), because an older npm does not know all of these settings; `npm audit` does not look.
CI takes the node of `infra/.nvmrc`.

`make guard` refuses secret-looking values, private names, account ids and public IPv4 addresses in the files that git
tracks; `make no-keys` runs its tests first. It reads the files as they are here and as they are staged, not the commits. Run it
before every commit and, with nothing left to commit, before every push, which takes a few seconds: in CI it sees a value
only after it is public. What may stay stands with its reason in `scripts/ci/guard-allowed.toml`. The names, one per line,
are in `data/ci/private-names.txt` on this Mac (gitignored) and for CI in the secret `PRIVATE_NAMES`, the only one it
needs. It is stored twice, under Settings, Secrets and variables, Actions and again under Dependabot, whose pull requests
see only their own. Without it the job `hygiene` fails, as it does on a pull request from a fork, which gets no secrets.

The rules of the repository are in `.github/rulesets/`: `default-branch.json` (`main` takes only a pull request whose `ci`
passed, merged and not squashed, so that `dev` stays its ancestor), `release-tags.json` (a `relay-v*` or `v*` tag never
moves and never goes) and, if you want it, `dev.json` (no commit of `dev` is replaced once it is pushed). The owner
imports each file under Settings, Rules, Rulesets, New ruleset, Import a ruleset.
