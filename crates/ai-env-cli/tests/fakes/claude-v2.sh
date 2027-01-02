#!/bin/sh
# Fake `claude` v2 for the S2 pump tests (hoststate, mirror, race), the S7
# local-scratch tests in wrapper.rs (FAKE_TOKEN_LOG) and S8's remote link
# (tests/common/remote.rs). POSIX sh
# + sed; runs under macOS /bin/sh (bash 3.2 in sh mode). Hard-linked into a
# tempdir by tests/common/mod.rs and spawned by ai-env-claude as the piped
# child. It speaks just enough of the stream-json protocol: every
# control_request gets a success control_response with its request_id;
# `initialize` is answered with {"pid":<pid>} and followed (once per process)
# by a system/init frame; a user line gets its isReplay echo (when it has a
# uuid), one assistant frame (S10: a tool_use one before it, with its
# tool_result, when the turn runs a tool) and one result frame. `--version`
# alone prints `2.1.305 (Claude Code)` (AUTH_TIMERS' claude, what the shim's
# probe reads) and exits before anything is logged or counted. v1 (claude.sh)
# stays for the exec tests.
#
# The init right after `initialize` is a convenience the tests start from,
# not the real CLI's shape: 2.1.x emits system/init once per turn, with the
# user line, never at engine start, so a config probe (initialize, a few
# control requests, EOF) gets none (plans/s2-measurements.md).
# FAKE_INIT_AT_TURN=1 is that shape. Each fresh CLI also gets a session id
# of its own: so does each process here after the first on a FAKE_SPAWN_COUNT
# counter (two chats on one remote rig are two sessions; the first keeps the
# fixed id, tests/common/mod.rs's fake_fixed_sid).
#
# On the remote link the shim's spawn of `claude` is this file hard-linked
# as `vm-claude`, run with the environment the shim builds (HOME, PATH,
# CLAUDE_CONFIG_DIR and the allowlisted names; nothing of the test's), so a
# file `<this path>.knobs` beside the link the shim ran, when present, is
# sourced first: the test's knobs as single-quoted export lines.
#
# Every knob is optional:
#   ARGV_LOG                  append "--- gen <n>", then one argument per line
#   FAKE_STDIN_LOG            append "<gen><TAB><line>" for every stdin line
#   FAKE_ENV_LOG              append "gen <n> CLAUDE_CONFIG_DIR=<v|unset> SECURESTORAGE=<present|absent> pid=<pid>"
#   FAKE_SPAWN_COUNT          counter file: this process's generation = previous + 1
#   FAKE_SESSION_ID           the session id (default: with --resume a fork's own id (S10,
#                             --fork-session below) or else the --resume value, else a fixed uuid
#                             for generation 1 and, for a later one, an id of its own: the
#                             uuid of 3054 + 65536 * <gen>, as tests/common/mod.rs's uuid())
#   FAKE_RESUME_FAIL_ONCE     marker path: with --resume and no marker, create it and fail
#                             like the CLI's resume miss (stderr line + error result, exit 1)
#                             before reading stdin
#   FAKE_RESUME_FAIL_AFTER_ACK=1  the same miss, but only after answering initialize
#   FAKE_MISS_DELAY_MS        ms: that after-ack miss waits this long first (S7: a miss
#                             later than the wrapper's grace for one)
#   FAKE_MISS_EXIT_DELAY_MS   ms: a resume miss waits this long between its result line and
#                             its exit (S7: a child still exiting when the wrapper's grace ends)
#   FAKE_DEDUP_RESUMED=1      a user line whose uuid the resumed transcript holds (FAKE_RESUME_NEEDS_FILE's
#                             file) gets its isReplay echo and no turn, as claude 2.1.305 skips a
#                             duplicate (part B, 22 Oct): a move must resend a line under a fresh uuid
#   FAKE_MISS_WAITS_FOR_EOF=1 a miss (resume or cut) then reads its stdin to the end before its
#                             exit 1, as claude 2.1.305 does after an error result (part B, 22 Oct):
#                             the wrapper must end it, never wait for it
#   FAKE_MISS_AFTER_INIT=1    the same miss (stderr line + error result, exit 1) right
#                             after the init frame: the host has seen the init
#   FAKE_INIT_AT_TURN=1       the init frame comes with every user turn instead of once after
#                             initialize, as the real CLI's system/init does: the first turn's
#                             with everything that follows it below, each later one alone
#                             (uuid init-<gen>-<turn>; a FAKE_NEW_SESSION_AFTER turn's is its
#                             new session's); no turn, no init
#   FAKE_IGNORE_CONTROL_GEN   in that generation control requests are logged, never answered
#   FAKE_EXIT_AFTER_INIT      <code>:<msg>: right after the init frame, msg on stderr, exit code
#   FAKE_STDOUT_FILE          cat'ed to stdout right after the init frame
#   FAKE_STREAM_LINES         n: emit {"type":"stream_event","n":<i>} for i=1..n after the init frame
#   FAKE_STREAM_PAD           bytes: each stream_event line also carries "pad":"xxx…" of that length
#   FAKE_STREAM_BG=1          the stream_event lines are written by a background subshell
#                             while the main loop keeps reading stdin; the main loop's own next
#                             frame, and the exit at EOF, wait for its end
#   FAKE_EXIT_AFTER_STREAM=1  exit (FAKE_EXIT, default 0) right after the stream_event
#                             lines, without waiting for stdin EOF
#   FAKE_OAUTH_REFRESH=1      after the init frame, one oauth_token_refresh control_request (id o1)
#   FAKE_NEW_SESSION_AFTER    n: after n user turns the session id changes to a second fixed
#                             uuid (`/clear`): the next turn starts with a new init frame
#   FAKE_IGNORE_EOF=1         at stdin EOF: sleep 30 instead of exiting
#   FAKE_IGNORE_TERM=1        trap '' TERM (inherited by the sleep above)
#   FAKE_TERM_LOG             on TERM: append "TERM" to this file, then exit 143
#   FAKE_TERM_STDERR          on TERM: print this line on stderr, then exit 143
#   FAKE_HOLD_STDERR_MS       ms: a background sleep keeps the fake's stderr open that long
#                             (it outlives the fake: its reader sees no EOF at the exit)
#   FAKE_EXIT                 exit code at stdin EOF (default 0)
#   FAKE_STDERR               printed once to stderr at start
#   FAKE_TOKEN_LOG            S7: append "gen <n> source=<fd|env|none|fd-unreadable|fd-invalid>
#                             len=<n> sha8=<first 8 hex of its sha256|-> fdvar=<n|unset|invalid>
#                             envvar=<present|absent>": the token as the CLI would take it
#                             (CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR's fd, read at start,
#                             else CLAUDE_CODE_OAUTH_TOKEN), described, never written anywhere
# S8 (the remote session's knobs; the config dir below is CLAUDE_CONFIG_DIR, else
# $HOME/.claude, and <slug> is the reported cwd's with every character outside
# [A-Za-z0-9] a `-`, as the picker's, not NFC-normalised nor shortened past 200):
#   FAKE_CWD                  the cwd the init frames, the slug and the transcript entries
#                             report (default: the real one). On the remote link the
#                             workspace's VM path, which the shim's fs_root prefixes
#   FAKE_CONFIG_DIR           the config dir the transcript_mirror frames name (default: the
#                             real one). On the remote link the VM path of the agent's
#                             (the Mac's ~/.claude), which the rig keeps elsewhere
#   FAKE_RESUME_NEEDS_FILE=1  with --resume: unless <config dir>/projects/<slug>/<the
#                             --resume uuid>.jsonl exists, the CLI's resume miss (as
#                             FAKE_RESUME_FAIL_ONCE's, after initialize with
#                             FAKE_RESUME_FAIL_AFTER_ACK=1); FAKE_ENV_LOG gets
#                             "gen <n> resumed lines=<lines in that file|missing>"
#   FAKE_WRITE_TRANSCRIPT=1   each turn appends a user and an assistant entry to its own
#                             transcript, <config dir>/projects/<slug>/<session id>.jsonl, as
#                             the CLI does; with --session-mirror one transcript_mirror frame
#                             per turn carries the same two entries (filePath under
#                             FAKE_CONFIG_DIR), so the Mac's mirror can be compared with that
#                             file byte for byte, but the api-request lines below, which no
#                             mirror frame carries (S9: compare with `common::mirrored` of it)
#   FAKE_API_REQUEST          1 (the default, as 2.1.302 writes): with FAKE_WRITE_TRANSCRIPT=1
#                             each turn's user entry is followed, in the file only, by
#                             {"type":"api-request","requestId":"req_fake_<turn>_<gen>",
#                             "sessionId":"<sid>","timestamp":"2026-10-17T00:00:00.000Z"} and
#                             {"type":"api-request-blob","requestId":"req_fake_<turn>_<gen>",
#                             "blob":"ZmFrZQ=="}; 0: none (2.1.296 and earlier)
#   FAKE_EDIT                 <rel>:<text>: each turn writes <text> and a newline over <rel>
#                             under the real cwd (parents created) and leaves it uncommitted
#   FAKE_COMMIT               <msg>: each turn, after FAKE_EDIT, commits in the real cwd
#                             (`git add -A`, then `git commit --allow-empty -m <msg>` as
#                             claude-agent, no hooks, no signing): with FAKE_EDIT the edit is
#                             in the commit
#   FAKE_WIP_EDIT             <rel>:<text>: as FAKE_EDIT, but after FAKE_COMMIT: the turn's
#                             result finds it uncommitted beside the turn's commit (the
#                             per-result code-out's box/* and box/wip/* from one turn)
#   FAKE_WRITE_SETTINGS       [local:|user:|both:]<json>: each turn writes <json> as the cwd's
#                             .claude/settings.local.json (local, the default: what "don't ask
#                             again" writes) and/or <config dir>/settings.json (user)
#   FAKE_RATE_LIMIT_EVENT=1   each turn, between its assistant frame and its result, prints
#                             {"type":"rate_limit_event","rate_limit_info":{"status":"allowed"}}
#                             (tests/fixtures/claude/valid-stream-json-2.1.296.jsonl's line)
# A1 (several Claude accounts: the usage a turn reports, plan section 7):
#   FAKE_RATE_LIMIT_INFO      <json>: each turn prints, where FAKE_RATE_LIMIT_EVENT prints its line
#                             (and in its place: this one wins),
#                             {"type":"rate_limit_event","rate_limit_info":<json>,"uuid":<uuid>,
#                             "session_id":<sid>}, <json> verbatim
#   FAKE_USAGE_LIMIT          1 (every turn) or turn:<n> (that turn of each process): after its echo
#                             the turn is refused for the account's usage limit: the event below when
#                             set, then one result line of the shape of
#                             tests/fixtures/claude/usage-limit-result-2.1.305.json (claude 2.1.305's,
#                             its keys in that file's order), with this session's id, the user line's
#                             uuid as user_message_uuid(s) and a uuid of its own; no assistant frame,
#                             none of the turn's effects (FAKE_EDIT, the transcript, …)
#   FAKE_USAGE_LIMIT_TEXT     that result's text (default the fixture's: You've hit your weekly limit
#                             · resets 10am (UTC))
#   FAKE_USAGE_LIMIT_PARAMS   <json>: that result also carries "api_error_params":{"rate_limit_info":
#                             <json>} (after api_error_origin, as the keys sort)
#   FAKE_USAGE_LIMIT_EVENT    <json>: a refused turn first prints {"type":"rate_limit_event",
#                             "rate_limit_info":<json>,"uuid":<uuid>,"session_id":<sid>} (its status
#                             rejected, say)
#   FAKE_FINAL_MIRROR_MS      ms: that long after stdin EOF, one last transcript_mirror frame
#                             (a summary entry, also appended to the transcript with
#                             FAKE_WRITE_TRANSCRIPT=1)
#   FAKE_EXIT_DELAY_MS        ms: the wait between stdin EOF and the exit (counted from EOF,
#                             FAKE_FINAL_MIRROR_MS's wait included): the CLI's own 0.5 to 1.1 s
#   FAKE_ONBOARDING=1         an onboarding-like stall: one stderr line, then every stdin line
#                             is logged and nothing is ever answered (no control response, no
#                             init, no turn); exit 1 at stdin EOF
#   FAKE_ENV_NAMES_LOG        append "gen <n> CLAUDE_CODE_ENTRYPOINT=<v|unset> names=<every name
#                             of the environment, sorted, comma-separated>": what the CLI was
#                             started with (fresh-claude-json's spawn), no other value
#   FAKE_VERSION              the version `--version` prints (default 2.1.305): another claude
#                             than AUTH_TIMERS measured (S8: the shim's probe names it)
#   FAKE_ENV_DUMP             append "--- gen <n>", then every exported variable the process
#                             started with as NAME=value, sorted, but the knobs file's names
#                             and the shell's own (PWD, SHLVL, OLDPWD, _): what a remote
#                             spawn's environment holds in the VM (S8)
# S10 (the continuity engine's and the parking's tests, plans/s10-contracts.md §8.4;
# tests/continuity/rig.rs checks them):
#   FAKE_ASK                  <tool>[:<cmd>]: turn FAKE_ASK_TURN asks for its tool: after the
#                             echo, an assistant tool_use frame (that tool, input
#                             {"command":<cmd>}, or {} with no cmd), then the control_request
#                             can_use_tool (request_id perm-<gen>-<turn>; tool_name, input,
#                             tool_use_id, permission_suggestions []); the turn is held: every
#                             line is logged, control requests are answered (an interrupt
#                             withdraws the request, control_cancel_request, and ends the turn
#                             with an error result), user lines are queued and run after the
#                             turn, asking nothing; stdin EOF while holding exits. The host's
#                             control_response to that id releases it: allowed, the
#                             tool_result (FAKE_ASK_RESULT), then the reply, the turn's effects
#                             and the result; denied or answered with an error, an error
#                             tool_result, the reply and the result, and none of FAKE_EDIT,
#                             FAKE_WRITE_SETTINGS, FAKE_COMMIT, FAKE_WIP_EDIT or FAKE_SUBAGENTS
#                             (the tool never ran)
#   FAKE_ASK_TURN             n: the turn FAKE_ASK asks in (default 1; each process counts its own)
#   FAKE_ASK_RESULT           the tool_result text after an allow (default ok)
#   FAKE_PERMISSION_LOG       append "gen <g> turn <t> perm-<g>-<t> allow|deny|error" per answer
#   FAKE_SUBAGENTS            n: each turn writes n subagent transcripts in the session's subtree,
#                             <config dir>/projects/<slug>/<session id>/subagents/agent-<g>-<t>-<k>.jsonl
#                             (k = 1..n), two sidechain lines each (isSidechain true, agentId
#                             <g>-<t>-<k>), as a tool's effect
#   FAKE_SUBTREE_LOG=1        at each turn's start, FAKE_ENV_LOG gets "gen <g> turn <t>
#                             subagents=<n>": the files that subagents directory holds then
#                             (what a restore put there)
#   FAKE_TURN_MS              ms: each turn runs a long tool: an assistant tool_use frame (Bash),
#                             the mark below, a wait that long (a trapped TERM ends it:
#                             FAKE_TERM_LOG, FAKE_TERM_STDERR), its tool_result, then the reply
#                             and the result (in FAKE_ASK's turn, once allowed)
#   FAKE_TURN_MARK            the long tool's mark: "gen <g> turn <t>" appended as its wait starts
# S10: every assistant frame carries "parent_tool_use_id":null and the uuid its transcript
# entry gets (written or not, FAKE_WRITE_TRANSCRIPT): a turn's reply
# <turn, %08x>-0000-4000-a000-<gen, %012x>, a tool's tool_use the same with b000; the tool's
# result is a user frame (c000). With FAKE_WRITE_TRANSCRIPT, one the transcript it writes into
# already holds (a process of the same generation wrote it: another rig's, or one with no
# FAKE_SPAWN_COUNT) is <turn, %08x>-0000-4000-a000-<k, %04x><gen, %08x> with the first free k,
# as the CLI's uuids never repeat. A turn with a tool writes its user entry and the tool_use as
# the tool starts, its tool_result and its reply at its end; a turn without one, both entries
# at its end.
# S10: two flags of the CLI, in either form (`--flag value`, `--flag=value`; ARGV_LOG logs
# them as given):
#   --resume-session-at       <uuid>: FAKE_ENV_LOG gets "gen <n> cut at=<uuid> found|missing"
#                             (a message of the --resume transcript, or not); found, this
#                             process's entries chain from it; missing with
#                             FAKE_RESUME_NEEDS_FILE=1, the CLI's cut miss: "No message found
#                             with message.uuid of: <uuid>" on stderr and as an error result,
#                             exit 1, where a resume miss comes (before stdin is read, or
#                             after initialize with FAKE_RESUME_FAIL_AFTER_ACK=1)
#   --session-id              <sid>: the session id (over FAKE_SESSION_ID, and over --resume
#                             with --fork-session); FAKE_ENV_LOG gets "gen <n> session-id=<sid>";
#                             then, as the CLI refuses it, beside --resume (-r) or --continue
#                             (-c) without --fork-session, "Error: --session-id can only be used
#                             with --continue or --resume if --fork-session is also specified."
#                             on stderr, exit 1; with <config dir>/projects/<slug>/<sid>.jsonl
#                             there, "Error: Session ID <sid> is already in use." on stderr,
#                             exit 1; both before stdin is read and before a resume or cut miss
#                             (nothing on stdout)
#   --fork-session            beside --resume <X>: a session of its own that starts from X's
#                             history: without --session-id (or FAKE_SESSION_ID) its id is
#                             <gen, %08x>-0000-4000-f000-<gen, %012x>; FAKE_ENV_LOG gets
#                             "gen <n> forked from=<X>"; its first transcript write
#                             (FAKE_WRITE_TRANSCRIPT) first copies X's user and assistant lines
#                             into its own transcript (with --session-mirror one mirror frame of
#                             them); X's file is left as it is. The copy is this fake's model:
#                             part B records what the CLI writes
# S10: a resumed session's entries continue its chain, as the CLI's do (a second resume then
# keeps the history): the first one's parent is the cut (--resume-session-at, found), else the
# --resume transcript's last user or assistant entry that is no sidechain's (none there: null).
# The shim answers park and unpark (S10), never the fake.
# S11 (part A: the claude a VM runs, its start-up respawns; plans/s11-contracts-A.md §9.1):
#   FAKE_REJECT_OPTION        <flag>[ <flag>]: after the argv is logged and the generation counted,
#                             the first argument (in argv order, --x or --x=...) that is a listed
#                             flag gets "error: unknown option '<flag>'" on stderr and exit 1,
#                             before stdin is read, as the CLI refuses an option it lacks;
#                             FAKE_ENV_LOG gets "gen <n> rejected=<flag>"
#   FAKE_DIE_BEFORE_INIT=1    at the same point: "fake claude: died before init" on stderr, exit 1;
#                             FAKE_ENV_LOG gets "gen <n> died_before_init"
#   FAKE_KNOBS_FILE           an embedded default only (a staged copy's, tests/common/curl.rs'
#                             fake_claude_bytes): this file is sourced in place of <this path>.knobs
#   FAKE_VERSION_PINNED       an embedded default only: --version prints "<v> (Claude Code)" whatever
#                             FAKE_VERSION says
# S11 (part C: the cut after a compaction; plans/s11-contracts-C.md §C.2.5):
#   FAKE_COMPACT_BEFORE_TURN  n: with FAKE_WRITE_TRANSCRIPT=1, at the start of this process's turn n
#                             (each process counts its own turns, as FAKE_ASK_TURN), before the
#                             turn's user entry is written, two entries are appended to the
#                             session's transcript as claude 2.1.302 writes a compaction: a
#                             compact_boundary (parentUuid null, logicalParentUuid the last entry
#                             written or null; uuid kind 7000) and its summary (isCompactSummary,
#                             parentUuid the boundary; uuid kind 6000); the turn's user entry then
#                             chains to the summary; with --session-mirror one transcript_mirror
#                             frame carries the two; FAKE_ENV_LOG gets "gen <g> turn <t> compacted
#                             summary=<summary>". Without FAKE_WRITE_TRANSCRIPT=1 it does nothing
# S12 (T, chat names; plans/s12-contracts.md §3.11). Each value is a JSON string's body, printed
# verbatim (its escapes reach the pump as the CLI prints them):
#   FAKE_TITLE                <json>: once, right after this process answers initialize and before
#                             its init frame, in either init mode (a process that misses after the
#                             answer exits first and sends none), the CLI's startup frame of a named
#                             session: {"type":"system","subtype":"session_title_changed","title":
#                             "<json>","uuid":"<turn 0, %08x>-0000-4000-5000-<gen, %012x>",
#                             "session_id":"<sid>"}; FAKE_ENV_LOG gets "gen <g> title startup"
#   FAKE_RENAME_AT_TURN       <n>:<json>: in this process's turn n (each process counts its own), after
#                             the dedup and usage-limit returns and before the turn's compaction, tool
#                             and reply, the CLI's /rename: with FAKE_WRITE_TRANSCRIPT=1
#                             {"type":"custom-title","customTitle":"<json>","sessionId":"<sid>"}
#                             appended to the transcript (no mirror frame), then the frame above with
#                             the turn's number; FAKE_ENV_LOG gets "gen <g> turn <t> renamed"
#   FAKE_AI_TITLE             <json>: a generate_session_title request is answered {"title":"<json>"}
#                             (without the knob, {} as every request), whatever the session's name (the
#                             CLI answers its rename first: a test that needs that sets the name), and
#                             with FAKE_WRITE_TRANSCRIPT=1 {"type":"ai-title","aiTitle":"<json>",
#                             "sessionId":"<sid>"} appended to the transcript first; FAKE_ENV_LOG gets
#                             "gen <g> ai_title"
# S12 (R2: the extension's session state; plans/s12-contracts.md §7):
#   CLAUDE_CODE_SDK_READS_SESSION_STATE  1 (the real CLI's variable, not a knob: the extension sets
#                             it and the wrapper forwards it): the CLI's state frames,
#                             {"type":"system","subtype":"session_state_changed","state":<s>,
#                             "sdk_host_only":true,"uuid":<uuid>,"session_id":<sid>} (uuid kind 3000):
#                             running after a turn's echo (none for a FAKE_DEDUP_RESUMED duplicate),
#                             requires_action before FAKE_ASK's can_use_tool and running once it is
#                             answered, idle after every result (answered, interrupted, usage-limited);
#                             none for a miss, an EOF while a prompt is held, or FAKE_ONBOARDING
# S13 (A6: extension 2.1.312's names; plans/s13-contracts.md §B-away-a6.4). Real CLI variables, as the CLI obeys them:
#   CLAUDE_CODE_EMIT_USER_PROMPT_SUBMIT_HOOK_EVENTS  1 (the extension sets it, the wrapper forwards it), with
#                             FAKE_PROMPT_HOOK: right after a turn's `running` state frame (where it would be without
#                             CLAUDE_CODE_SDK_READS_SESSION_STATE), the turn's UserPromptSubmit hook:
#                             {"type":"system","subtype":"hook_started","hook_id":<h>,"hook_name":<name>,
#                             "hook_event":"UserPromptSubmit","uuid":<u>,"session_id":<sid>}, then
#                             {"type":"system","subtype":"hook_response","hook_id":<h>,"hook_name":<name>,
#                             "hook_event":"UserPromptSubmit","output":"","stdout":"","stderr":"","exit_code":0,
#                             "outcome":"success","uuid":<u>,"session_id":<sid>}; <h> is kind 2200, the two uuids
#                             kinds 2000 and 2100, each <turn, %08x>-0000-4000-<kind>-<gen, %012x>; none for a
#                             duplicate (FAKE_DEDUP_RESUMED)
#   FAKE_PROMPT_HOOK          <json>: the hook's name (a JSON string's body), the fake's stand-in for a configured
#                             UserPromptSubmit hook: the frames above need both it and the variable
#   CLAUDE_CODE_SDK_READS_STARTUP_MARKS  1 (the wrapper never forwards it by default):
#                             {"type":"keep_alive","startup_mark":"action_handler_start"} once the options are parsed
#                             (after FAKE_REJECT_OPTION's refusal, before FAKE_DIE_BEFORE_INIT's death: a claude that
#                             dies before its init prints it first), and {"type":"keep_alive","startup_mark":
#                             "stdin_listen_started"} right before stdin is read; both before the initialize answer
# S14 (T2: Remote Control, Track B's fixture; plans/s14-plan.md, Phase P). claude 2.1.314's shapes, as its shipped
# code writes them (P1.3 records the frames of a real one); every id below is a placeholder:
#   FAKE_RC                   ok or refused: how a `remote_control` control request is answered (without the knob,
#                             or with another value, with the {} every request gets). ok: one with "enabled":true
#                             gets success {"session_url":"https://example.invalid/code/session_0199a1b2",
#                             "connect_url":"https://example.invalid/code?environment=env_0199a1b2",
#                             "environment_id":"env_0199a1b2","bridge_epoch":1,"bridge_session_id":<the request's
#                             reattach_session_id, else cse_0199a1b2-0000-7000-8000-000000000001>}, then the frame
#                             {"type":"system","subtype":"bridge_state","state":"connected","bridge_epoch":1};
#                             refused: {"type":"control_response","response":{"subtype":"error","request_id":<id>,
#                             "error":"Remote Control initialization failed"}}, no frame. Under either, one with
#                             "enabled":false gets success {}, as the CLI answers a disable
#   FAKE_RC_PHONE=1           with FAKE_RC=ok, after each bridge_state frame a turn the phone sent: its user frame as
#                             --replay-user-messages echoes one (content "phone turn", isReplay, uuid
#                             <n, %08x>-0000-4000-1000-<gen, %012x>, n this process's count of phone turns), an
#                             assistant text frame ("phone reply", uuid kind 1100) and its result; then a
#                             can_use_tool control_request to the host (request_id phone-perm-<gen>-<n>, tool Bash,
#                             input {"command":"ls"}, tool_use_id toolu_phone_<gen>_<n>) and, 100 ms later, the CLI's
#                             control_cancel_request for it: the phone answered first. Nothing else: no state, hook
#                             or init frame, no transcript entry, no turn counted, nothing read meanwhile
#   FAKE_ANALYTICS_DISABLED=1 the initialize answer carries "analytics_disabled":true after its pid (without the knob,
#                             none: {"pid":<pid>} alone, as ever)
# M3 (the messenger; what claude 2.1.358 did in the lab, 27 and 28 December 2026):
#   FAKE_LIFECYCLE=1          lines wait, are taken, and end as the real CLI's do; the knobs above that act in a turn
#                             (FAKE_ASK, FAKE_TURN_MS, FAKE_EDIT and the like) then do nothing but these:
#                             FAKE_USAGE_LIMIT and its texts, FAKE_WRITE_TRANSCRIPT (one entry a message, no api-request
#                             lines), FAKE_PERMISSION_LOG, and the prompt hook's and the state frame's variables.
#                             FAKE_INIT_AT_TURN=1's init, with "mcp_servers" and "capabilities" (msg_lifecycle_v1).
#                             What a turn does, the texts of its lines say, one word a line, in the order they came:
#                               FAKE-TOOL   a tool that runs until stdin has {"type":"fake_tool_end"}
#                               FAKE-ASK    a tool that asks (can_use_tool, perm-<gen>-<turn>-<step>), ended by the answer
#                               FAKE-CALL <server>/<tool> <arguments, a JSON object with no braces and no quotes in
#                                           its texts>: a tool of an sdk server, ended by its answer (mcp_message)
#                               FAKE-FAIL   the turn ends with an error of the service
#                               FAKE-LIMIT  the turn ends at the account's limit (FAKE_USAGE_LIMIT's result)
#                             and with none of these it answers at once. While a tool runs, stdin is read: a request is
#                             answered, a line waits; all that wait are taken when the tool ends.
#                             - command_lifecycle frames for each user line with a uuid: queued when read; started when
#                               taken; completed after the turn's result for the line that began it, before the result
#                               for one taken in the middle; cancelled after Stop, after an error of the
#                               service or the account's limit, and for a line taken back
#                             - an owner's line is echoed when taken, an agent's (isSynthetic) only in the middle of a
#                               turn; the result names the line that began the turn and the owner's taken in the middle,
#                               never an agent's
#                             - a uuid that this process or the resumed transcript had is only echoed
#                             - interrupt: {"still_queued":[<uuids>]}, the turn's result error_during_execution, and what
#                               still waits starts at once, a turn each; with "cancel_queued":true they are cancelled;
#                               with "send_now":true it ends a turn only when the line of its message_uuid waits.
#                               NOT as the real CLI: that one takes the owner's lines that stand in its input at the start
#                               into one turn, which a later interrupt ends as a whole, and answers "delivering" to a
#                               "send_now" there; here each line has a turn of its own from the first one on
#                             - cancel_async_message, mcp_status and mcp_set_servers as the CLI answers them, an unknown
#                               subtype with an error, and every control_response read comes back on stdout
#                               (FAKE_SILENT_STATUS=1: mcp_status gets no answer); a resumed chat lists no server
#                               before its first turn
#                             - the exit code is 1 when the input ends right after an interrupt that ended a turn
#                             - each server of initialize's sdkMcpServers is asked initialize (before the answer),
#                               notifications/initialized and tools/list; again, all of them, when mcp_set_servers adds one

# The remote link's knobs (see above), before anything reads one. S11: a
# staged copy's embedded FAKE_KNOBS_FILE names the file in place of
# <this path>.knobs.
knobs_file=""
if [ -n "${FAKE_KNOBS_FILE:-}" ]; then
  knobs_file=$FAKE_KNOBS_FILE
else
  case $0 in
    */*) knobs_file="$0.knobs" ;;
  esac
fi
if [ -n "$knobs_file" ] && [ -f "$knobs_file" ]; then
  . "$knobs_file"
fi

if [ "$#" -eq 1 ] && [ "$1" = "--version" ]; then
  printf '%s (Claude Code)\n' "${FAKE_VERSION_PINNED:-${FAKE_VERSION:-2.1.305}}"
  exit 0
fi

sleeper=""
streamer=""
on_term() {
  if [ -n "${FAKE_TERM_STDERR:-}" ]; then
    printf '%s\n' "$FAKE_TERM_STDERR" >&2
  fi
  if [ -n "${FAKE_TERM_LOG:-}" ]; then
    printf 'TERM\n' >> "$FAKE_TERM_LOG"
  fi
  if [ -n "$sleeper" ]; then
    kill "$sleeper" 2>/dev/null
  fi
  exit 143
}
term_trapped=0
if [ "${FAKE_IGNORE_TERM:-0}" = "1" ]; then
  trap '' TERM
elif [ -n "${FAKE_TERM_LOG:-}" ] || [ -n "${FAKE_TERM_STDERR:-}" ]; then
  trap on_term TERM
  term_trapped=1
fi

gen=1
if [ -n "${FAKE_SPAWN_COUNT:-}" ]; then
  prev=0
  if [ -f "$FAKE_SPAWN_COUNT" ]; then
    IFS= read -r prev < "$FAKE_SPAWN_COUNT" || true
  fi
  gen=$(( ${prev:-0} + 1 ))
  printf '%s\n' "$gen" > "$FAKE_SPAWN_COUNT"
fi

resume=""
cut_at=""
session_flag=""
continued=0
fork_session=0
expect=""
session_mirror=0
if [ -n "${ARGV_LOG:-}" ]; then
  printf -- '--- gen %s\n' "$gen" >> "$ARGV_LOG"
fi
for a in "$@"; do
  if [ -n "${ARGV_LOG:-}" ]; then
    printf '%s\n' "$a" >> "$ARGV_LOG"
  fi
  # The value of the flag before it (S10: --resume-session-at and --session-id take one too).
  case "$expect" in
    resume) resume=$a ;;
    cut) cut_at=$a ;;
    session) session_flag=$a ;;
  esac
  expect=""
  case "$a" in
    --resume=*) resume=${a#--resume=} ;;
    --resume|-r) expect=resume ;;
    --continue|-c) continued=1 ;;
    --fork-session) fork_session=1 ;;
    --resume-session-at=*) cut_at=${a#--resume-session-at=} ;;
    --resume-session-at) expect=cut ;;
    --session-id=*) session_flag=${a#--session-id=} ;;
    --session-id) expect=session ;;
    --session-mirror) session_mirror=1 ;;
  esac
done

# S11: an option this claude lacks (FAKE_REJECT_OPTION), as the CLI refuses
# one, and a claude that dies before its init (FAKE_DIE_BEFORE_INIT): both
# before stdin is read.
if [ -n "${FAKE_REJECT_OPTION:-}" ]; then
  for a in "$@"; do
    rejected=${a%%=*}
    case "$rejected" in
      --?*) ;;
      *) continue ;;
    esac
    for listed in $FAKE_REJECT_OPTION; do
      if [ "$listed" = "$rejected" ]; then
        if [ -n "${FAKE_ENV_LOG:-}" ]; then
          printf 'gen %s rejected=%s\n' "$gen" "$rejected" >> "$FAKE_ENV_LOG"
        fi
        printf "error: unknown option '%s'\n" "$rejected" >&2
        exit 1
      fi
    done
  done
fi
# S13 (A6): the CLI's start-up mark $1 (claude 2.1.312's preAction writer), with
# CLAUDE_CODE_SDK_READS_STARTUP_MARKS=1 only. Nothing without the variable.
startup_mark() {
  if [ "${CLAUDE_CODE_SDK_READS_STARTUP_MARKS:-}" != "1" ]; then
    return
  fi
  printf '{"type":"keep_alive","startup_mark":"%s"}\n' "$1"
}
startup_mark action_handler_start
if [ "${FAKE_DIE_BEFORE_INIT:-0}" = "1" ]; then
  if [ -n "${FAKE_ENV_LOG:-}" ]; then
    printf 'gen %s died_before_init\n' "$gen" >> "$FAKE_ENV_LOG"
  fi
  printf 'fake claude: died before init\n' >&2
  exit 1
fi

if [ -n "${FAKE_ENV_DUMP:-}" ]; then
  knob_names=""
  if [ -n "$knobs_file" ] && [ -f "$knobs_file" ]; then
    knob_names=$(sed -n 's/^export \([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$knobs_file")
  fi
  printf -- '--- gen %s\n' "$gen" >> "$FAKE_ENV_DUMP"
  env | LC_ALL=C sort | while IFS= read -r kv; do
    name=${kv%%=*}
    case "$name" in
      PWD|SHLVL|OLDPWD|_) continue ;;
    esac
    knob=0
    for k in $knob_names; do
      if [ "$k" = "$name" ]; then knob=1; fi
    done
    if [ "$knob" = "0" ]; then
      printf '%s\n' "$kv" >> "$FAKE_ENV_DUMP"
    fi
  done
fi

if [ -n "${FAKE_ENV_LOG:-}" ]; then
  if [ -n "${CLAUDE_CONFIG_DIR+x}" ]; then ccd=$CLAUDE_CONFIG_DIR; else ccd=unset; fi
  if [ -n "${CLAUDE_SECURESTORAGE_CONFIG_DIR+x}" ]; then ss=present; else ss=absent; fi
  printf 'gen %s CLAUDE_CONFIG_DIR=%s SECURESTORAGE=%s pid=%s\n' "$gen" "$ccd" "$ss" "$$" >> "$FAKE_ENV_LOG"
fi
if [ -n "${FAKE_ENV_NAMES_LOG:-}" ]; then
  if [ -n "${CLAUDE_CODE_ENTRYPOINT+x}" ]; then ep=$CLAUDE_CODE_ENTRYPOINT; else ep=unset; fi
  names=$(env | sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' | LC_ALL=C sort | tr '\n' ',')
  printf 'gen %s CLAUDE_CODE_ENTRYPOINT=%s names=%s\n' "$gen" "$ep" "${names%,}" >> "$FAKE_ENV_NAMES_LOG"
fi

# The token, as the CLI would take it: the descriptor first, else the variable.
# Only its source, length and a hash prefix are logged; the shell variable is
# cleared right after, and the value only ever travels through a pipe to shasum.
if [ -n "${FAKE_TOKEN_LOG:-}" ]; then
  tok=""
  src=none
  fdvar=unset
  if [ -n "${CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR+x}" ]; then
    case "$CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR" in
      ''|*[!0-9]*) src=fd-invalid; fdvar=invalid ;;
      *)
        fdvar=$CLAUDE_CODE_OAUTH_TOKEN_FILE_DESCRIPTOR
        if tok=$(eval "cat <&$fdvar" 2>/dev/null); then src=fd; else src=fd-unreadable; tok=""; fi
        ;;
    esac
  elif [ -n "${CLAUDE_CODE_OAUTH_TOKEN:-}" ]; then
    tok=$CLAUDE_CODE_OAUTH_TOKEN
    src=env
  fi
  if [ -n "${CLAUDE_CODE_OAUTH_TOKEN+x}" ]; then envvar=present; else envvar=absent; fi
  sha8=-
  if [ -n "$tok" ]; then
    sha8=$(printf '%s' "$tok" | shasum -a 256 2>/dev/null | cut -c1-8)
    if [ -z "$sha8" ]; then sha8=-; fi
  fi
  printf 'gen %s source=%s len=%s sha8=%s fdvar=%s envvar=%s\n' "$gen" "$src" "${#tok}" "$sha8" "$fdvar" "$envvar" >> "$FAKE_TOKEN_LOG"
  tok=""
fi

if [ -n "${FAKE_STDERR:-}" ]; then
  printf '%s\n' "$FAKE_STDERR" >&2
fi

if [ -n "${FAKE_HOLD_STDERR_MS:-}" ]; then
  hold=$FAKE_HOLD_STDERR_MS
  # Only stderr is inherited: stdin and stdout of the sleep are /dev/null.
  sleep "$((hold / 1000)).$(printf '%03d' $((hold % 1000)))" </dev/null >/dev/null &
fi

# Fixed ids, built here so no uuid literal lives in the file.
fixed_sid=$(printf '%08x-0000-4000-8000-%012x' 3054 3054)
other_sid=$(printf '%08x-0000-4000-8000-%012x' 57005 57005)
clear_sid=$(printf '%08x-0000-4000-8000-%012x' 49642 49642)
if [ -n "$session_flag" ]; then
  # S10: --session-id names the session.
  sid=$session_flag
elif [ -n "${FAKE_SESSION_ID:-}" ]; then
  sid=$FAKE_SESSION_ID
elif [ -n "$resume" ] && [ "$fork_session" = "1" ]; then
  # S10: a fork of the resumed session, under an id of its own.
  sid=$(printf '%08x-0000-4000-f000-%012x' "$gen" "$gen")
elif [ -n "$resume" ]; then
  sid=$resume
elif [ "$gen" -gt 1 ]; then
  # A later process on the counter: a fresh CLI's id of its own.
  own=$((3054 + 65536 * gen))
  sid=$(printf '%08x-0000-4000-8000-%012x' "$own" "$own")
else
  sid=$fixed_sid
fi

# The cwd the frames report and its slug; the config dir the transcript lives
# in, and the one the mirror frames name.
cwd=${FAKE_CWD:-$(pwd)}
slug=$(printf '%s\n' "$cwd" | LC_ALL=en_US.UTF-8 sed 's/[^ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789]/-/g')
config_dir=${CLAUDE_CONFIG_DIR:-$HOME/.claude}
shown_config_dir=${FAKE_CONFIG_DIR:-$config_dir}

# S10: --session-id starts a session under that id, which the CLI refuses
# beside a resume or a continue that forks nothing, and once that session's
# transcript exists: before anything else is checked, so a refused argv
# never reaches a resume or cut miss (nothing on stdout).
if [ -n "$session_flag" ]; then
  if [ -n "${FAKE_ENV_LOG:-}" ]; then
    printf 'gen %s session-id=%s\n' "$gen" "$session_flag" >> "$FAKE_ENV_LOG"
  fi
  if { [ -n "$resume" ] || [ "$continued" = "1" ]; } && [ "$fork_session" != "1" ]; then
    printf 'Error: --session-id can only be used with --continue or --resume if --fork-session is also specified.\n' >&2
    exit 1
  fi
  if [ -f "$config_dir/projects/$slug/$session_flag.jsonl" ]; then
    printf 'Error: Session ID %s is already in use.\n' "$session_flag" >&2
    exit 1
  fi
fi

# S10: a fork of the --resume session (--fork-session): X, whose history its
# transcript starts from (fork_history, at its first write).
forked_from=""
if [ -n "$resume" ] && [ "$fork_session" = "1" ]; then
  forked_from=$resume
  if [ -n "${FAKE_ENV_LOG:-}" ]; then
    printf 'gen %s forked from=%s\n' "$gen" "$forked_from" >> "$FAKE_ENV_LOG"
  fi
fi

# Wait `$1` ms in a background sleep, so a trapped TERM interrupts the wait.
sleep_ms() {
  sleep "$(($1 / 1000)).$(printf '%03d' $(($1 % 1000)))" </dev/null >/dev/null 2>&1 &
  sleeper=$!
  wait "$sleeper"
  sleeper=""
}

pad=""
if [ -n "${FAKE_STREAM_PAD:-}" ]; then
  pad=$(printf "%${FAKE_STREAM_PAD}s" '' | tr ' ' x)
fi

# The CLI's print-path failure in stream-json mode, $1 its text: the stderr
# line, then one error_during_execution result on stdout carrying it, then
# exit 1. The resume miss, and (S10) the cut miss.
print_miss() {
  printf '%s\n' "$1" >&2
  printf '{"type":"result","subtype":"error_during_execution","duration_ms":0,"duration_api_ms":0,"is_error":true,"num_turns":0,"stop_reason":null,"session_id":"%s","total_cost_usd":0,"usage":{},"modelUsage":{},"permission_denials":[],"uuid":"x","errors":["%s"],"result_index":0}\n' "$other_sid" "$1"
  if [ -n "${FAKE_MISS_EXIT_DELAY_MS:-}" ]; then
    sleep "$((FAKE_MISS_EXIT_DELAY_MS / 1000)).$(printf '%03d' $((FAKE_MISS_EXIT_DELAY_MS % 1000)))"
  fi
  if [ -n "${FAKE_MISS_WAITS_FOR_EOF:-}" ]; then
    cat >/dev/null
  fi
  exit 1
}
resume_miss() {
  print_miss "No conversation found with session ID: $resume"
}
# S10: --resume-session-at named no message of the transcript.
cut_miss() {
  print_miss "No message found with message.uuid of: $cut_at"
}

# The miss that comes after initialize is answered (FAKE_RESUME_FAIL_AFTER_ACK): its function, none when empty.
fail_after_ack=""
if [ -n "${FAKE_RESUME_FAIL_ONCE:-}" ] && [ -n "$resume" ] && [ ! -e "$FAKE_RESUME_FAIL_ONCE" ]; then
  : > "$FAKE_RESUME_FAIL_ONCE"
  if [ "${FAKE_RESUME_FAIL_AFTER_ACK:-0}" = "1" ]; then
    fail_after_ack=resume_miss
  else
    resume_miss
  fi
fi

# A resume finds its transcript on this disk, or misses (the remote link's
# upload before the spawn is what puts it there).
if [ "${FAKE_RESUME_NEEDS_FILE:-0}" = "1" ] && [ -n "$resume" ]; then
  resumed="$config_dir/projects/$slug/$resume.jsonl"
  if [ -f "$resumed" ]; then
    lines=$(wc -l < "$resumed" | tr -d ' ')
  else
    lines=missing
  fi
  if [ -n "${FAKE_ENV_LOG:-}" ]; then
    printf 'gen %s resumed lines=%s\n' "$gen" "$lines" >> "$FAKE_ENV_LOG"
  fi
  if [ "$lines" = "missing" ]; then
    if [ "${FAKE_RESUME_FAIL_AFTER_ACK:-0}" = "1" ]; then
      fail_after_ack=resume_miss
    else
      resume_miss
    fi
  fi
fi

# S10: the cut (--resume-session-at), a message of the --resume transcript or
# not. Found, this process's entries chain from it, as the CLI's do from the
# message it resumed at; missing, the cut miss where the transcript must be
# on this disk, at the resume miss's moment.
cut_parent=""
if [ -n "$cut_at" ]; then
  cut_found=missing
  if [ -n "$resume" ] && grep -qF "\"uuid\":\"$cut_at\"" "$config_dir/projects/$slug/$resume.jsonl" 2>/dev/null; then
    cut_found=found
    cut_parent=$cut_at
  fi
  if [ -n "${FAKE_ENV_LOG:-}" ]; then
    printf 'gen %s cut at=%s %s\n' "$gen" "$cut_at" "$cut_found" >> "$FAKE_ENV_LOG"
  fi
  if [ "$cut_found" = "missing" ] && [ "${FAKE_RESUME_NEEDS_FILE:-0}" = "1" ] && [ -n "$resume" ] && [ -z "$fail_after_ack" ]; then
    if [ "${FAKE_RESUME_FAIL_AFTER_ACK:-0}" = "1" ]; then
      fail_after_ack=cut_miss
    else
      cut_miss
    fi
  fi
fi

stream() {
  i=1
  while [ "$i" -le "$FAKE_STREAM_LINES" ]; do
    if [ -n "$pad" ]; then
      printf '{"type":"stream_event","n":%s,"pad":"%s"}\n' "$i" "$pad"
    else
      printf '{"type":"stream_event","n":%s}\n' "$i"
    fi
    i=$((i + 1))
  done
}

# Wait for the background stream's end. The main loop calls it before it writes to stdout itself: a pipe keeps a line
# whole only up to PIPE_BUF bytes (512 on macOS), so with two writers a longer line can land inside another's.
end_stream() {
  if [ -n "$streamer" ]; then
    wait "$streamer"
    streamer=""
  fi
}

init_done=0
# M3: what FAKE_LIFECYCLE=1 adds to an init frame.
init_more=""
# S12 (T): the CLI's session_title_changed for $1 (a JSON string's body), its uuid of kind 5000 at this turn.
title_done=0
title_frame() {
  printf '{"type":"system","subtype":"session_title_changed","title":"%s","uuid":"%s","session_id":"%s"}\n' "$1" "$(printf '%08x-0000-4000-5000-%012x' "$turns" "$gen")" "$sid"
}
emit_init() {
  if [ "$init_done" = "1" ]; then
    return
  fi
  init_done=1
  printf '{"type":"system","subtype":"init","session_id":"%s","cwd":"%s","uuid":"init-%s"%s}\n' "$sid" "$cwd" "$gen" "$init_more"
  if [ "${FAKE_MISS_AFTER_INIT:-0}" = "1" ]; then
    resume_miss
  fi
  if [ -n "${FAKE_EXIT_AFTER_INIT:-}" ]; then
    printf '%s\n' "${FAKE_EXIT_AFTER_INIT#*:}" >&2
    exit "${FAKE_EXIT_AFTER_INIT%%:*}"
  fi
  if [ -n "${FAKE_STDOUT_FILE:-}" ]; then
    cat "$FAKE_STDOUT_FILE"
  fi
  if [ -n "${FAKE_STREAM_LINES:-}" ]; then
    if [ "${FAKE_STREAM_BG:-0}" = "1" ]; then
      stream &
      streamer=$!
    else
      stream
    fi
    if [ "${FAKE_EXIT_AFTER_STREAM:-0}" = "1" ]; then
      end_stream
      exit "${FAKE_EXIT:-0}"
    fi
  fi
  if [ "${FAKE_OAUTH_REFRESH:-0}" = "1" ]; then
    printf '%s\n' '{"type":"control_request","request_id":"o1","request":{"subtype":"oauth_token_refresh"}}'
  fi
}

on_control_request() {
  if [ -n "${FAKE_IGNORE_CONTROL_GEN:-}" ] && [ "$FAKE_IGNORE_CONTROL_GEN" = "$gen" ]; then
    return
  fi
  end_stream
  id=$(printf '%s\n' "$1" | sed -E 's/.*"request_id":"([^"]*)".*/\1/')
  case "$1" in
    *'"subtype":"initialize"'*)
      # S14 (T2): FAKE_ANALYTICS_DISABLED, the CLI's analytics_disabled after the pid.
      analytics=""
      if [ "${FAKE_ANALYTICS_DISABLED:-0}" = "1" ]; then
        analytics=',"analytics_disabled":true'
      fi
      printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{"pid":%s%s}}}\n' "$id" "$$" "$analytics"
      if [ -n "$fail_after_ack" ]; then
        if [ -n "${FAKE_MISS_DELAY_MS:-}" ]; then
          sleep "$((FAKE_MISS_DELAY_MS / 1000)).$(printf '%03d' $((FAKE_MISS_DELAY_MS % 1000)))"
        fi
        "$fail_after_ack"
      fi
      if [ -n "${FAKE_TITLE:-}" ] && [ "$title_done" = "0" ]; then
        title_done=1
        title_frame "$FAKE_TITLE"
        if [ -n "${FAKE_ENV_LOG:-}" ]; then
          printf 'gen %s title startup\n' "$gen" >> "$FAKE_ENV_LOG"
        fi
      fi
      if [ "${FAKE_INIT_AT_TURN:-0}" != "1" ]; then
        emit_init
      fi
      ;;
    *'"subtype":"generate_session_title"'*)
      if [ -n "${FAKE_AI_TITLE:-}" ]; then
        if [ "${FAKE_WRITE_TRANSCRIPT:-0}" = "1" ]; then
          file=$(transcript)
          mkdir -p "${file%/*}"
          fork_history "$file"
          printf '{"type":"ai-title","aiTitle":"%s","sessionId":"%s"}\n' "$FAKE_AI_TITLE" "$sid" >> "$file"
        fi
        printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{"title":"%s"}}}\n' "$id" "$FAKE_AI_TITLE"
        if [ -n "${FAKE_ENV_LOG:-}" ]; then
          printf 'gen %s ai_title\n' "$gen" >> "$FAKE_ENV_LOG"
        fi
      else
        printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{}}}\n' "$id"
      fi
      ;;
    *'"subtype":"remote_control"'*)
      case "${FAKE_RC:-}" in
        ok|refused) remote_control "$1" ;;
        *) printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{}}}\n' "$id" ;;
      esac
      ;;
    *)
      printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{}}}\n' "$id"
      ;;
  esac
}

# S14 (T2): FAKE_RC, the CLI's answer to the remote_control request $1 (its
# request_id is $id): an enable connected (ok) or refused, a disable {}; with
# FAKE_RC_PHONE=1 the phone's turn after a connected enable.
remote_control() {
  case "$1" in
    *'"enabled":true'*) ;;
    *)
      printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{}}}\n' "$id"
      return
      ;;
  esac
  if [ "$FAKE_RC" = "refused" ]; then
    printf '{"type":"control_response","response":{"subtype":"error","request_id":"%s","error":"Remote Control initialization failed"}}\n' "$id"
    return
  fi
  bridge=$(printf '%s\n' "$1" | sed -n -E 's/.*"reattach_session_id":"([^"]*)".*/\1/p')
  if [ -z "$bridge" ]; then
    bridge=$(printf 'cse_%s-0000-7000-8000-%012x' 0199a1b2 1)
  fi
  printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":{"session_url":"https://example.invalid/code/session_0199a1b2","connect_url":"https://example.invalid/code?environment=env_0199a1b2","environment_id":"env_0199a1b2","bridge_epoch":1,"bridge_session_id":"%s"}}}\n' "$id" "$bridge"
  printf '%s\n' '{"type":"system","subtype":"bridge_state","state":"connected","bridge_epoch":1}'
  if [ "${FAKE_RC_PHONE:-0}" = "1" ]; then
    phone_turn
  fi
}

# S14 (T2): FAKE_RC_PHONE, a turn the phone sent over the bridge (its echo,
# the reply, the result), then a prompt of the CLI's mirrored to the host
# that the phone answered first: the can_use_tool request and, shortly
# after, its withdrawal.
phones=0
phone_turn() {
  phones=$((phones + 1))
  pu=$(printf '%08x-0000-4000-1000-%012x' "$phones" "$gen")
  pa=$(printf '%08x-0000-4000-1100-%012x' "$phones" "$gen")
  pp="phone-perm-$gen-$phones"
  printf '{"type":"user","message":{"role":"user","content":"phone turn"},"session_id":"%s","parent_tool_use_id":null,"uuid":"%s","isReplay":true}\n' "$sid" "$pu"
  printf '{"type":"assistant","message":{"content":[{"type":"text","text":"phone reply"}]},"parent_tool_use_id":null,"session_id":"%s","uuid":"%s"}\n' "$sid" "$pa"
  printf '{"type":"result","subtype":"success","is_error":false,"num_turns":1,"session_id":"%s","user_message_uuid":"%s","user_message_uuids":["%s"]}\n' "$sid" "$pu" "$pu"
  printf '{"type":"control_request","request_id":"%s","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"ls"},"tool_use_id":"toolu_phone_%s_%s","permission_suggestions":[]}}\n' "$pp" "$gen" "$phones"
  sleep_ms 100
  printf '{"type":"control_cancel_request","request_id":"%s"}\n' "$pp"
}

# The transcript file of the current session, and the path a mirror frame names for it.
transcript() {
  printf '%s/projects/%s/%s.jsonl' "$config_dir" "$slug" "$sid"
}
shown_transcript() {
  printf '%s/projects/%s/%s.jsonl' "$shown_config_dir" "$slug" "$sid"
}

# The user and assistant lines of transcript $1 that are no sidechain's
# (none when it is missing): what a resume continues, and what a fork copies.
chain_lines() {
  grep -E '"type":"(user|assistant)"' "$1" 2>/dev/null | grep -v '"isSidechain":true'
}

# FAKE_WRITE_TRANSCRIPT: a turn's entries appended to the transcript as the
# CLI appends them, and with --session-mirror the frame that carries each
# write's. A turn with no tool writes its user entry and its reply at its
# end; one with a tool (S10) its user entry and the tool_use as the tool
# starts, its tool_result and its reply at its end. The first parent: a cut
# found (--resume-session-at), else (S10) the --resume transcript's last
# user or assistant entry, as the CLI continues the resumed chain; none, null.
last_entry=$cut_parent
if [ -z "$last_entry" ] && [ -n "$resume" ]; then
  last_entry=$(chain_lines "$config_dir/projects/$slug/$resume.jsonl" | sed -n -E 's/.*"uuid":"([^"]*)".*/\1/p' | tail -n 1)
fi

# S10: a fork's first write (--fork-session, its transcript not there yet):
# the --resume transcript's user and assistant lines start the fork's own,
# with --session-mirror in one frame of their own. This fake's model of the
# CLI's copy (part B records it); X's file is left as it is.
fork_history() {
  if [ -z "$forked_from" ] || [ -e "$1" ]; then
    return
  fi
  copied=$(chain_lines "$config_dir/projects/$slug/$forked_from.jsonl")
  if [ -z "$copied" ]; then
    return
  fi
  printf '%s\n' "$copied" > "$1"
  if [ "$session_mirror" = "1" ]; then
    joined=$(printf '%s\n' "$copied" | tr '\n' ',')
    printf '{"type":"transcript_mirror","filePath":"%s","entries":[%s]}\n' "$(shown_transcript)" "${joined%,}"
  fi
}

# Append entries $1 and $2 to the transcript, with FAKE_API_REQUEST the
# api-request lines between them when $1 is the turn's user entry ($3 1),
# and send their mirror frame.
write_entries() {
  file=$(transcript)
  mkdir -p "${file%/*}"
  fork_history "$file"
  if [ "$3" = "1" ] && [ "${FAKE_API_REQUEST:-1}" = "1" ]; then
    rq="req_fake_${turns}_${gen}"
    rr=$(printf '{"type":"api-request","requestId":"%s","sessionId":"%s","timestamp":"2026-10-17T00:00:00.000Z"}' "$rq" "$sid")
    rb=$(printf '{"type":"api-request-blob","requestId":"%s","blob":"ZmFrZQ=="}' "$rq")
    printf '%s\n%s\n%s\n%s\n' "$1" "$rr" "$rb" "$2" >> "$file"
  else
    printf '%s\n%s\n' "$1" "$2" >> "$file"
  fi
  if [ "$session_mirror" = "1" ]; then
    printf '{"type":"transcript_mirror","filePath":"%s","entries":[%s,%s]}\n' "$(shown_transcript)" "$1" "$2"
  fi
}

# This turn's user entry, chained to the last entry written.
user_entry() {
  if [ -n "$last_entry" ]; then
    parent="\"$last_entry\""
  else
    parent=null
  fi
  printf '{"parentUuid":%s,"isSidechain":false,"type":"user","message":{"role":"user","content":"turn %s"},"uuid":"%s","sessionId":"%s","cwd":"%s"}' "$parent" "$turns" "$uu" "$sid" "$cwd"
}

# S10: a tool turn's first write, as the tool starts: its user entry and the tool_use.
write_tool_start() {
  ue=$(user_entry)
  be=$(printf '{"parentUuid":"%s","isSidechain":false,"type":"assistant","message":{"role":"assistant","content":[%s]},"uuid":"%s","sessionId":"%s","cwd":"%s"}' "$uu" "$tool_block" "$bu" "$sid" "$cwd")
  last_entry=$bu
  write_entries "$ue" "$be" 1
}

# The turn's end: its tool_result and its reply after a tool, else its user entry and its reply.
write_transcript() {
  if [ -n "$tool" ]; then
    te=$(printf '{"parentUuid":"%s","isSidechain":false,"type":"user","message":{"role":"user","content":[%s]},"uuid":"%s","sessionId":"%s","cwd":"%s"}' "$bu" "$result_block" "$cu" "$sid" "$cwd")
    ae=$(printf '{"parentUuid":"%s","isSidechain":false,"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"ok"}]},"uuid":"%s","sessionId":"%s","cwd":"%s"}' "$cu" "$au" "$sid" "$cwd")
    last_entry=$au
    write_entries "$te" "$ae" 0
  else
    ue=$(user_entry)
    ae=$(printf '{"parentUuid":"%s","isSidechain":false,"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"ok"}]},"uuid":"%s","sessionId":"%s","cwd":"%s"}' "$uu" "$au" "$sid" "$cwd")
    last_entry=$au
    write_entries "$ue" "$ae" 1
  fi
}

# FAKE_FINAL_MIRROR_MS: the last mirror frame, after stdin EOF.
final_mirror() {
  if [ -n "$last_entry" ]; then
    leaf="\"$last_entry\""
  else
    leaf=null
  fi
  fe=$(printf '{"type":"summary","summary":"fake final entry","leafUuid":%s}' "$leaf")
  if [ "${FAKE_WRITE_TRANSCRIPT:-0}" = "1" ]; then
    file=$(transcript)
    mkdir -p "${file%/*}"
    fork_history "$file"
    printf '%s\n' "$fe" >> "$file"
  fi
  printf '{"type":"transcript_mirror","filePath":"%s","entries":[%s]}\n' "$(shown_transcript)" "$fe"
}

# S10: FAKE_SUBAGENTS, this turn's subagent transcripts in the session's subtree.
write_subagents() {
  subdir="$config_dir/projects/$slug/$sid/subagents"
  mkdir -p "$subdir"
  k=1
  while [ "$k" -le "$FAKE_SUBAGENTS" ]; do
    agent="$gen-$turns-$k"
    su=$(printf '%08x-%04x-4000-d000-%012x' "$turns" "$k" "$gen")
    sa=$(printf '%08x-%04x-4000-e000-%012x' "$turns" "$k" "$gen")
    {
      printf '{"parentUuid":null,"isSidechain":true,"type":"user","message":{"role":"user","content":"subagent %s"},"uuid":"%s","sessionId":"%s","agentId":"%s","cwd":"%s"}\n' "$agent" "$su" "$sid" "$agent" "$cwd"
      printf '{"parentUuid":"%s","isSidechain":true,"type":"assistant","message":{"role":"assistant","content":[{"type":"text","text":"ok"}]},"uuid":"%s","sessionId":"%s","agentId":"%s","cwd":"%s"}\n' "$su" "$sa" "$sid" "$agent" "$cwd"
    } > "$subdir/agent-$agent.jsonl"
    k=$((k + 1))
  done
}

# S10: FAKE_SUBTREE_LOG, the files the session's subagents directory holds as the turn starts.
log_subtree() {
  subs=0
  for f in "$config_dir/projects/$slug/$sid/subagents"/*; do
    if [ -f "$f" ]; then
      subs=$((subs + 1))
    fi
  done
  if [ -n "${FAKE_ENV_LOG:-}" ]; then
    printf 'gen %s turn %s subagents=%s\n' "$gen" "$turns" "$subs" >> "$FAKE_ENV_LOG"
  fi
}

# What a turn does besides its frames, before its result (the per-result
# code-out finds it there): FAKE_EDIT, FAKE_WRITE_SETTINGS, FAKE_COMMIT,
# FAKE_WIP_EDIT and (S10) FAKE_SUBAGENTS, the tool's effects, which a denied
# FAKE_ASK never has; then the transcript, the rate limit line. Nothing of
# git's reaches stdout.
turn_effects() {
  if [ "$outcome" = "allow" ]; then
    if [ -n "${FAKE_EDIT:-}" ]; then
      rel=${FAKE_EDIT%%:*}
      case "$rel" in
        */*) mkdir -p "${rel%/*}" ;;
      esac
      printf '%s\n' "${FAKE_EDIT#*:}" > "$rel"
    fi
    if [ -n "${FAKE_WRITE_SETTINGS:-}" ]; then
      case "$FAKE_WRITE_SETTINGS" in
        local:*) where=local; json=${FAKE_WRITE_SETTINGS#local:} ;;
        user:*) where=user; json=${FAKE_WRITE_SETTINGS#user:} ;;
        both:*) where=both; json=${FAKE_WRITE_SETTINGS#both:} ;;
        *) where=local; json=$FAKE_WRITE_SETTINGS ;;
      esac
      if [ "$where" != "user" ]; then
        mkdir -p .claude
        printf '%s\n' "$json" > .claude/settings.local.json
      fi
      if [ "$where" != "local" ]; then
        mkdir -p "$config_dir"
        printf '%s\n' "$json" > "$config_dir/settings.json"
      fi
    fi
    if [ -n "${FAKE_COMMIT:-}" ]; then
      if ! { git add -A && git -c user.name=claude-agent -c user.email=claude-agent@ai-env.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null commit -q --allow-empty -m "$FAKE_COMMIT"; } >/dev/null 2>&1; then
        printf 'fake claude: FAKE_COMMIT: git commit failed in %s\n' "$(pwd)" >&2
      fi
    fi
    if [ -n "${FAKE_WIP_EDIT:-}" ]; then
      rel=${FAKE_WIP_EDIT%%:*}
      case "$rel" in
        */*) mkdir -p "${rel%/*}" ;;
      esac
      printf '%s\n' "${FAKE_WIP_EDIT#*:}" > "$rel"
    fi
    if [ -n "${FAKE_SUBAGENTS:-}" ]; then
      write_subagents
    fi
  fi
  if [ "${FAKE_WRITE_TRANSCRIPT:-0}" = "1" ]; then
    write_transcript
  fi
  if [ -n "${FAKE_RATE_LIMIT_INFO:-}" ]; then
    rate_limit_event "$FAKE_RATE_LIMIT_INFO"
  elif [ "${FAKE_RATE_LIMIT_EVENT:-0}" = "1" ]; then
    printf '%s\n' '{"type":"rate_limit_event","rate_limit_info":{"status":"allowed"}}'
  fi
}

# A1: a rate_limit_event line carrying $1 (a rate_limit_info object) verbatim, with an id of the turn's.
rate_limit_event() {
  printf '{"type":"rate_limit_event","rate_limit_info":%s,"uuid":"%s","session_id":"%s"}\n' "$1" "$(printf '%08x-0000-4000-9100-%012x' "$turns" "$gen")" "$sid"
}

# S12 (R2): the CLI's session state frame, as claude 2.1.310 emits it with
# CLAUDE_CODE_SDK_READS_SESSION_STATE=1 (the extension sets it, the wrapper
# forwards it): $1 the state (running, requires_action, idle). Nothing
# without the variable. Its uuid's kind is 3000 (T's title frames take
# 5000), its first part this process's count of state frames.
states=0
state_frame() {
  if [ "${CLAUDE_CODE_SDK_READS_SESSION_STATE:-}" != "1" ]; then
    return
  fi
  states=$((states + 1))
  printf '{"type":"system","subtype":"session_state_changed","state":"%s","sdk_host_only":true,"uuid":"%s","session_id":"%s"}\n' "$1" "$(printf '%08x-0000-4000-3000-%012x' "$states" "$gen")" "$sid"
}

# S13 (A6): this turn's UserPromptSubmit hook, as claude 2.1.312 reports it with
# CLAUDE_CODE_EMIT_USER_PROMPT_SUBMIT_HOOK_EVENTS=1 when a hook is configured
# (FAKE_PROMPT_HOOK, its name): hook_started, then hook_response (success, no
# output). Nothing without both.
prompt_hook_frames() {
  if [ "${CLAUDE_CODE_EMIT_USER_PROMPT_SUBMIT_HOOK_EVENTS:-}" != "1" ] || [ -z "${FAKE_PROMPT_HOOK:-}" ]; then
    return
  fi
  hook_id=$(printf '%08x-0000-4000-2200-%012x' "$turns" "$gen")
  printf '{"type":"system","subtype":"hook_started","hook_id":"%s","hook_name":"%s","hook_event":"UserPromptSubmit","uuid":"%s","session_id":"%s"}\n' "$hook_id" "$FAKE_PROMPT_HOOK" "$(printf '%08x-0000-4000-2000-%012x' "$turns" "$gen")" "$sid"
  printf '{"type":"system","subtype":"hook_response","hook_id":"%s","hook_name":"%s","hook_event":"UserPromptSubmit","output":"","stdout":"","stderr":"","exit_code":0,"outcome":"success","uuid":"%s","session_id":"%s"}\n' "$hook_id" "$FAKE_PROMPT_HOOK" "$(printf '%08x-0000-4000-2100-%012x' "$turns" "$gen")" "$sid"
}

# A1: FAKE_USAGE_LIMIT, whether this turn is refused for the account's usage limit.
usage_limited_turn() {
  case "${FAKE_USAGE_LIMIT:-}" in
    1) return 0 ;;
    turn:*) [ "$turns" -eq "${FAKE_USAGE_LIMIT#turn:}" ] ;;
    *) return 1 ;;
  esac
}

# A1: the refused turn (FAKE_USAGE_LIMIT): FAKE_USAGE_LIMIT_EVENT's event, then the result of
# tests/fixtures/claude/usage-limit-result-2.1.305.json's shape, its ids this turn's: $1 its last line's, $2 all of them.
usage_limit() {
  if [ -n "${FAKE_USAGE_LIMIT_EVENT:-}" ]; then
    rate_limit_event "$FAKE_USAGE_LIMIT_EVENT"
  fi
  limit_text="You've hit your weekly limit · resets 10am (UTC)"
  if [ -n "${FAKE_USAGE_LIMIT_TEXT:-}" ]; then
    limit_text=$FAKE_USAGE_LIMIT_TEXT
  fi
  params=""
  if [ -n "${FAKE_USAGE_LIMIT_PARAMS:-}" ]; then
    params=",\"api_error_params\":{\"rate_limit_info\":$FAKE_USAGE_LIMIT_PARAMS}"
  fi
  printf '{"api_error":"usage_limit_reached","api_error_origin":"first_party"%s,"api_error_status":429,"duration_api_ms":0,"duration_ms":1361,"fast_mode_disabled_reason":"unknown","fast_mode_state":"off","is_error":true,"modelUsage":{},"num_turns":1,"permission_denials":[],"queued_turn_count":0,"result":"%s","result_index":0,"safety_stops":0,"session_id":"%s","stop_reason":"stop_sequence","subagent_stats":{"by_type":{},"completed":0,"failed":0,"killed":{"parent":0,"system":0,"user":0},"max_depth":0,"refused":{"budget":0,"concurrency_limit":0,"depth_limit":0},"requested":{"background":0,"foreground":0,"unset":0},"spawned":0,"spawned_by_subagents":0,"started_in_background":0},"subtype":"success","terminal_reason":"api_error","total_cost_usd":0,"type":"result","usage":{"cache_creation":{"ephemeral_1h_input_tokens":0,"ephemeral_5m_input_tokens":0},"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"fallback_credit":null,"inference_geo":"","input_tokens":0,"iterations":[],"output_tokens":0,"output_tokens_details":{"thinking_tokens":0},"server_tool_use":{"web_fetch_requests":0,"web_search_requests":0},"service_tier":"standard","speed":"standard"},"user_message_uuid":"%s","user_message_uuids":["%s"],"uuid":"%s"}\n' "$params" "$(json_text "$limit_text")" "$sid" "$1" "$2" "$au"
}

# Every stdin line to FAKE_STDIN_LOG, as "<gen><TAB><line>".
log_stdin() {
  if [ -n "${FAKE_STDIN_LOG:-}" ]; then
    printf '%s\t%s\n' "$gen" "$1" >> "$FAKE_STDIN_LOG"
  fi
}

# $1 as the text of a JSON string: backslashes and double quotes escaped (the
# tests' texts hold no control character).
json_text() {
  printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g'
}

# S10: FAKE_ASK, the turn's tool asked for (perm-<gen>-<turn>), then the turn
# held until the host answers it (outcome allow, deny or error, logged),
# interrupts it (interrupt) or ends stdin (eof). Every line read is logged,
# control requests are answered, user lines queued for after the turn.
ask_permission() {
  perm="perm-$gen-$turns"
  state_frame requires_action
  printf '{"type":"control_request","request_id":"%s","request":{"subtype":"can_use_tool","tool_name":"%s","input":%s,"tool_use_id":"%s","permission_suggestions":[]}}\n' "$perm" "$tool_name" "$tool_input" "$tid"
  outcome=""
  while [ -z "$outcome" ]; do
    held=""
    if ! IFS= read -r held && [ -z "$held" ]; then
      outcome=eof
      return
    fi
    log_stdin "$held"
    case "$held" in
      *'"type":"control_response"'*)
        case "$held" in
          *"\"request_id\":\"$perm\""*)
            case "$held" in
              *'"subtype":"error"'*) outcome=error ;;
              *'"behavior":"allow"'*) outcome=allow ;;
              *'"behavior":"deny"'*) outcome=deny ;;
              *) outcome=error ;;
            esac
            if [ -n "${FAKE_PERMISSION_LOG:-}" ]; then
              printf 'gen %s turn %s %s %s\n' "$gen" "$turns" "$perm" "$outcome" >> "$FAKE_PERMISSION_LOG"
            fi
            ;;
        esac
        ;;
      *'"type":"control_request"'*)
        on_control_request "$held"
        case "$held" in
          *'"subtype":"interrupt"'*) outcome=interrupt ;;
        esac
        ;;
      *'"type":"user"'*) queued="$queued$held$nl" ;;
    esac
  done
}

# S10: the turn's tool: its tool_use frame (with FAKE_WRITE_TRANSCRIPT the
# turn's first entries), FAKE_ASK's prompt, then, allowed, FAKE_TURN_MS's
# run and the tool's result; denied or answered with an error, an error
# result; interrupted or at stdin's end, none.
run_tool() {
  tid="toolu_fake_${gen}_${turns}"
  tool_block=$(printf '{"type":"tool_use","id":"%s","name":"%s","input":%s}' "$tid" "$tool_name" "$tool_input")
  printf '{"type":"assistant","message":{"content":[%s]},"parent_tool_use_id":null,"session_id":"%s","uuid":"%s"}\n' "$tool_block" "$sid" "$bu"
  if [ "${FAKE_WRITE_TRANSCRIPT:-0}" = "1" ]; then
    write_tool_start
  fi
  if [ "$asked" = "1" ]; then
    ask_permission
    case "$outcome" in
      allow|deny|error) state_frame running ;;
    esac
  fi
  case "$outcome" in
    allow)
      if [ -n "${FAKE_TURN_MS:-}" ]; then
        if [ -n "${FAKE_TURN_MARK:-}" ]; then
          printf 'gen %s turn %s\n' "$gen" "$turns" >> "$FAKE_TURN_MARK"
        fi
        sleep_ms "$FAKE_TURN_MS"
      fi
      text=ok
      if [ "$asked" = "1" ]; then
        text=${FAKE_ASK_RESULT:-ok}
      fi
      result_block=$(printf '{"tool_use_id":"%s","type":"tool_result","content":"%s"}' "$tid" "$(json_text "$text")")
      ;;
    deny|error)
      result_block=$(printf '{"tool_use_id":"%s","type":"tool_result","content":"not allowed: %s","is_error":true}' "$tid" "$outcome")
      ;;
    *)
      return
      ;;
  esac
  printf '{"type":"user","message":{"role":"user","content":[%s]},"parent_tool_use_id":null,"session_id":"%s","uuid":"%s"}\n' "$result_block" "$sid" "$cu"
}

# Whether a transcript this process writes into holds an entry with uuid $1:
# the session's own, and a fork's --resume one, whose lines it copies.
holds_uuid() {
  if grep -qF "\"uuid\":\"$1\"" "$(transcript)" 2>/dev/null; then
    return 0
  fi
  [ -n "$forked_from" ] && grep -qF "\"uuid\":\"$1\"" "$config_dir/projects/$slug/$forked_from.jsonl" 2>/dev/null
}

# S10: this turn's uuid of kind $1 (9000, a000, b000, c000):
# <turn, %08x>-0000-4000-<$1>-<k, %04x><gen, %08x>, k 0 (the header's
# <gen, %012x>), else, with FAKE_WRITE_TRANSCRIPT, the first k whose uuid
# that transcript does not hold yet. The CLI's uuids never repeat; this
# fake's would where a process of the same generation (another rig's, or
# one with no FAKE_SPAWN_COUNT) writes into a chat an earlier one wrote,
# and two entries of one uuid in a continued chain leave it no leaf.
own_uuid() {
  uuid_k=0
  while :; do
    uuid_try=$(printf '%08x-0000-4000-%s-%04x%08x' "$turns" "$1" "$uuid_k" "$gen")
    if [ "${FAKE_WRITE_TRANSCRIPT:-0}" != "1" ] || ! holds_uuid "$uuid_try"; then
      printf '%s' "$uuid_try"
      return
    fi
    uuid_k=$((uuid_k + 1))
  done
}

# S11: FAKE_COMPACT_BEFORE_TURN, a compaction at the start of this turn: its
# boundary and its summary appended (with --session-mirror in one frame), the
# turn's user entry then chained to the summary.
compact_before_turn() {
  bnd=$(own_uuid 7000)
  sum=$(own_uuid 6000)
  if [ -n "$last_entry" ]; then
    logical="\"$last_entry\""
  else
    logical=null
  fi
  be=$(printf '{"parentUuid":null,"logicalParentUuid":%s,"isSidechain":false,"type":"system","subtype":"compact_boundary","content":"Conversation compacted","isMeta":false,"uuid":"%s","sessionId":"%s","cwd":"%s","compactMetadata":{"trigger":"manual","preTokens":1000}}' "$logical" "$bnd" "$sid" "$cwd")
  se=$(printf '{"parentUuid":"%s","isSidechain":false,"type":"user","isCompactSummary":true,"isVisibleInTranscriptOnly":true,"message":{"role":"user","content":"This session is being continued from a previous conversation."},"uuid":"%s","sessionId":"%s","cwd":"%s"}' "$bnd" "$sum" "$sid" "$cwd")
  write_entries "$be" "$se" 0
  last_entry=$sum
  if [ -n "${FAKE_ENV_LOG:-}" ]; then
    printf 'gen %s turn %s compacted summary=%s\n' "$gen" "$turns" "$sum" >> "$FAKE_ENV_LOG"
  fi
}

turns=0
# S10: whether a turn may ask (FAKE_ASK): not one a held turn queued.
asking=1
# S10: the user lines a held turn queued, each ended by a newline.
queued=""
nl='
'
# S10: how the last turn's tool fared: allow (a turn with no tool too), deny, error, interrupt or eof.
outcome=allow
on_user() {
  end_stream
  clearing=0
  if [ -n "${FAKE_NEW_SESSION_AFTER:-}" ] && [ "$((turns + 1))" -eq $((FAKE_NEW_SESSION_AFTER + 1)) ]; then
    clearing=1
  fi
  if [ "${FAKE_INIT_AT_TURN:-0}" = "1" ]; then
    if [ "$init_done" = "0" ]; then
      emit_init
    elif [ "$clearing" = "0" ]; then
      # Every later turn's own init, the session's id again (a `/clear` turn's is the new session's, below).
      printf '{"type":"system","subtype":"init","session_id":"%s","cwd":"%s","uuid":"init-%s-%s"}\n' "$sid" "$cwd" "$gen" "$((turns + 1))"
    fi
  fi
  turns=$((turns + 1))
  if [ "$clearing" = "1" ]; then
    sid=$clear_sid
    printf '{"type":"system","subtype":"init","session_id":"%s","cwd":"%s","uuid":"init-%s-clear"}\n' "$sid" "$cwd" "$gen"
  fi
  u=$(printf '%s\n' "$1" | sed -n -E 's/.*"uuid":"([^"]*)".*/\1/p')
  # The turn's ids: its user entry's (the line's uuid, else one of its own),
  # its reply's and (S10) a tool's tool_use and tool_result.
  uu=$u
  if [ -z "$uu" ]; then
    uu=$(own_uuid 9000)
  fi
  au=$(own_uuid a000)
  bu=$(own_uuid b000)
  cu=$(own_uuid c000)
  if [ "${FAKE_SUBTREE_LOG:-0}" = "1" ]; then
    log_subtree
  fi
  if [ -n "$u" ]; then
    printf '{"type":"user","message":{"role":"user","content":"echo"},"session_id":"%s","parent_tool_use_id":null,"uuid":"%s","isReplay":true}\n' "$sid" "$u"
  fi
  # Part B: a duplicate of a line the resumed session holds runs no turn (claude's skipDuplicate).
  if [ "${FAKE_DEDUP_RESUMED:-0}" = "1" ] && [ -n "$u" ] && [ -n "${resumed:-}" ] && [ -f "$resumed" ] && grep -q "\"uuid\":\"$u\"" "$resumed"; then
    return
  fi
  state_frame running
  prompt_hook_frames
  # A1: a turn refused for the account's usage limit ends here: no reply, no effects.
  if usage_limited_turn; then
    outcome=allow
    usage_limit "$u" "$u"
    state_frame idle
    return
  fi
  # S12 (T): the CLI's /rename in this turn (FAKE_RENAME_AT_TURN).
  if [ -n "${FAKE_RENAME_AT_TURN:-}" ] && [ "$turns" -eq "${FAKE_RENAME_AT_TURN%%:*}" ]; then
    rename_to=${FAKE_RENAME_AT_TURN#*:}
    if [ "${FAKE_WRITE_TRANSCRIPT:-0}" = "1" ]; then
      file=$(transcript)
      mkdir -p "${file%/*}"
      fork_history "$file"
      printf '{"type":"custom-title","customTitle":"%s","sessionId":"%s"}\n' "$rename_to" "$sid" >> "$file"
    fi
    title_frame "$rename_to"
    if [ -n "${FAKE_ENV_LOG:-}" ]; then
      printf 'gen %s turn %s renamed\n' "$gen" "$turns" >> "$FAKE_ENV_LOG"
    fi
  fi
  # S11: a compaction before this turn's user entry (FAKE_COMPACT_BEFORE_TURN).
  if [ -n "${FAKE_COMPACT_BEFORE_TURN:-}" ] && [ "${FAKE_WRITE_TRANSCRIPT:-0}" = "1" ] && [ "$turns" -eq "$FAKE_COMPACT_BEFORE_TURN" ]; then
    compact_before_turn
  fi
  # S10: the turn's tool, FAKE_ASK's in its turn, else FAKE_TURN_MS's long Bash run.
  tool=""
  asked=0
  outcome=allow
  if [ -n "${FAKE_ASK:-}" ] && [ "$asking" = "1" ] && [ "$turns" -eq "${FAKE_ASK_TURN:-1}" ]; then
    asked=1
    tool_name=$(json_text "${FAKE_ASK%%:*}")
    case "$FAKE_ASK" in
      *:*) tool_input=$(printf '{"command":"%s"}' "$(json_text "${FAKE_ASK#*:}")") ;;
      *) tool_input='{}' ;;
    esac
    tool=$tool_name
  elif [ -n "${FAKE_TURN_MS:-}" ]; then
    tool_name=Bash
    tool_input='{"command":"sleep"}'
    tool=$tool_name
  fi
  if [ -n "$tool" ]; then
    run_tool
    case "$outcome" in
      eof)
        return
        ;;
      interrupt)
        # The CLI withdraws its prompt, then ends the turn.
        printf '{"type":"control_cancel_request","request_id":"%s"}\n' "$perm"
        if [ -n "$u" ]; then
          printf '{"type":"result","subtype":"error_during_execution","is_error":true,"num_turns":1,"session_id":"%s","user_message_uuid":"%s","user_message_uuids":["%s"],"errors":["interrupted"]}\n' "$sid" "$u" "$u"
        else
          printf '{"type":"result","subtype":"error_during_execution","is_error":true,"num_turns":1,"session_id":"%s","errors":["interrupted"]}\n' "$sid"
        fi
        state_frame idle
        return
        ;;
    esac
  fi
  printf '{"type":"assistant","message":{"content":[{"type":"text","text":"ok"}]},"parent_tool_use_id":null,"session_id":"%s","uuid":"%s"}\n' "$sid" "$au"
  turn_effects
  if [ -n "$u" ]; then
    printf '{"type":"result","subtype":"success","is_error":false,"num_turns":1,"session_id":"%s","user_message_uuid":"%s","user_message_uuids":["%s"]}\n' "$sid" "$u" "$u"
  else
    printf '{"type":"result","subtype":"success","is_error":false,"num_turns":1,"session_id":"%s"}\n' "$sid"
  fi
  state_frame idle
}

# S10: the user lines a held turn queued, each a turn of its own after it, asking nothing.
run_queued() {
  while [ -n "$queued" ]; do
    next=${queued%%"$nl"*}
    queued=${queued#*"$nl"}
    asking=0
    on_user "$next"
    asking=1
  done
}

# M3: FAKE_LIFECYCLE=1, the CLI's life of a line (the header). One stdin line at a time, so that a turn whose tool runs
# still answers what comes.
# life_open: what the running turn waits for (tool, ask, call), run while it moves on, empty between turns.
life_open=""
# 1 from a turn that an interrupt ended to the next one.
life_stopped=0
# The uuids that this process had, and the count of the frames and entries that need a uuid of their own.
life_had=" "
life_n=0
# The sdk servers connected, and the requests to one that wait for an answer (<request id>/<what>/<server>).
life_servers=""
life_waiting=""

life_uuid() {
  printf '%08x-0000-4000-8100-%012x' "$life_n" "$$"
}

uuid_of() {
  printf '%s\n' "$1" | sed -n -E 's/.*"uuid":"([^"]*)".*/\1/p'
}

# A command_lifecycle frame: $1 the line's uuid (none: no frame), $2 its state, $3 what else it says.
life_says() {
  if [ -n "$1" ]; then
    life_n=$((life_n + 1))
    printf '{"type":"command_lifecycle","command_uuid":"%s","state":"%s"%s,"uuid":"%s","session_id":"%s"}\n' "$1" "$2" "${3:-}" "$(life_uuid)" "$sid"
  fi
}

# Line $1 as the CLI sends it back.
life_echo() {
  back=$(printf '%s\n' "$1" | sed -e "s/\"session_id\":\"[^\"]*\"/\"session_id\":\"$sid\"/" -e 's/"client_composed":true,//')
  printf '%s,"isReplay":true}\n' "${back%\}}"
}

# With FAKE_WRITE_TRANSCRIPT=1 an entry of type $1, uuid $2 and content $3, chained to the last one, and its mirror frame.
life_entry() {
  if [ "${FAKE_WRITE_TRANSCRIPT:-0}" != "1" ]; then
    return
  fi
  if [ -n "$last_entry" ]; then parent="\"$last_entry\""; else parent=null; fi
  entry=$(printf '{"parentUuid":%s,"isSidechain":false,"type":"%s","message":{"role":"%s","content":%s},"uuid":"%s","sessionId":"%s","cwd":"%s"}' "$parent" "$1" "$1" "$3" "$2" "$sid" "$cwd")
  last_entry=$2
  file=$(transcript)
  mkdir -p "${file%/*}"
  fork_history "$file"
  printf '%s\n' "$entry" >> "$file"
  if [ "$session_mirror" = "1" ]; then
    printf '{"type":"transcript_mirror","filePath":"%s","entries":[%s]}\n' "$(shown_transcript)" "$entry"
  fi
}

# A message of the turn, type $1 and content $2: its frame, its entry.
life_message() {
  life_n=$((life_n + 1))
  life_own=$(life_uuid)
  printf '{"type":"%s","message":{"role":"%s","content":%s},"parent_tool_use_id":null,"session_id":"%s","uuid":"%s"}\n' "$1" "$1" "$2" "$sid" "$life_own"
  life_entry "$1" "$life_own" "$2"
}

# What the model says, $1; the lines taken since it last spoke are completed then.
life_assistant() {
  life_message assistant "$1"
  for taken in $life_taken; do
    life_says "$taken" completed
  done
  life_taken=""
}

# A request to sdk server $1: method $2, the rest of the JSON-RPC message $3; what the answer is for, $4.
life_ask_server() {
  life_n=$((life_n + 1))
  life_waiting="$life_waiting mcp-$gen-$life_n/$4/$1"
  printf '{"type":"control_request","request_id":"mcp-%s-%s","request":{"subtype":"mcp_message","server_name":"%s","message":{"method":"%s","jsonrpc":"2.0"%s}}}\n' "$gen" "$life_n" "$1" "$2" "$3"
}

life_connect() {
  for server in $life_servers; do
    life_ask_server "$server" initialize ',"id":0,"params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"claude-code","version":"2.1.358"}}' initialized
  done
}

life_init() {
  names=""
  for server in $life_servers; do
    names="$names,{\"name\":\"$server\",\"status\":\"connected\",\"source\":\"sdk\"}"
  done
  init_more=",\"mcp_servers\":[${names#,}],\"capabilities\":[\"interrupt_receipt_v1\",\"interrupt_cancel_queued_v1\",\"interrupt_send_now_v1\",\"interrupt_requeue_taken_v1\",\"msg_lifecycle_v1\"]"
  if [ "$init_done" = "0" ]; then
    emit_init
  else
    printf '{"type":"system","subtype":"init","session_id":"%s","cwd":"%s","uuid":"init-%s-%s"%s}\n' "$sid" "$cwd" "$gen" "$turns" "$init_more"
  fi
}

# Whether this process, or the transcript it resumed, had a line with uuid $1.
life_knows() {
  case "$life_had" in
    *" $1 "*) return 0 ;;
  esac
  [ -n "$resume" ] && grep -qF "\"uuid\":\"$1\"" "$config_dir/projects/$slug/$resume.jsonl" 2>/dev/null
}

life_user() {
  u=$(uuid_of "$1")
  if [ -n "$u" ]; then
    if life_knows "$u"; then
      life_echo "$(printf '%s\n' "$1" | sed 's/"isSynthetic":true,//')"
      return
    fi
    life_had="$life_had$u "
  fi
  queued="$queued$1$nl"
  life_says "$u" queued
  life_next
}

# The lines that wait, each a turn of its own, until one stays open.
life_next() {
  while [ -z "$life_open" ] && [ -n "$queued" ]; do
    next=${queued%%"$nl"*}
    queued=${queued#*"$nl"}
    life_turn "$next"
  done
}

life_turn() {
  turns=$((turns + 1))
  life_open=run
  life_stopped=0
  life_step=0
  life_taken=""
  au=$(own_uuid a000)
  # The line that began the turn, and whom its result names: the last one, all of them.
  life_first=$(uuid_of "$1")
  life_last=$life_first
  life_names=$life_first
  life_says "$life_first" started
  life_init
  case "$1" in
    *'"isSynthetic":true'*) ;;
    *) life_echo "$1" ;;
  esac
  life_entry user "${life_first:-$(own_uuid 9000)}" "\"turn $turns\""
  state_frame running
  prompt_hook_frames
  life_todo="$1$nl"
  if usage_limited_turn; then
    life_end limit
  else
    life_go
  fi
}

# What the lines of the turn still ask for, up to a tool that waits or to the turn's end.
life_go() {
  while [ -n "$life_todo" ]; do
    text=${life_todo%%"$nl"*}
    life_todo=${life_todo#*"$nl"}
    case "$text" in
      *FAKE-FAIL*) life_end fail; return ;;
      *FAKE-LIMIT*) life_end limit; return ;;
      *FAKE-TOOL*) life_tool Bash '{"command":"sleep"}'; life_open=tool; return ;;
      *FAKE-ASK*)
        life_tool Write '{"file_path":"note.md"}'
        perm="perm-$gen-$turns-$life_step"
        life_open=ask
        state_frame requires_action
        printf '{"type":"control_request","request_id":"%s","request":{"subtype":"can_use_tool","tool_name":"Write","input":{"file_path":"note.md"},"tool_use_id":"%s","permission_suggestions":[]}}\n' "$perm" "$tid"
        return
        ;;
      *FAKE-CALL*)
        # The text is a JSON string, an agent's one in another: no backslash is left in the arguments.
        call=$(printf '%s\n' "$text" | sed -n -E 's/.*FAKE-CALL ([^ /]+)\/([^ ]+) (\{[^}]*\}).*/\1 \2 \3/p' | tr -d '\\')
        server=${call%% *}
        call=${call#* }
        arguments=${call#* }
        call=${call%% *}
        life_tool "mcp__${server}__$call" "$arguments"
        case " $life_servers " in
          *" $server "*)
            life_open=call
            life_call="mcp-$gen-$((life_n + 1))"
            life_ask_server "$server" tools/call ",\"id\":$((life_n + 2)),\"params\":{\"name\":\"$call\",\"arguments\":$arguments,\"_meta\":{\"claudecode/toolUseId\":\"$tid\"}}" call
            return
            ;;
          *) life_tool_end '"No such tool available"' ',"is_error":true' ;;
        esac
        ;;
    esac
  done
  life_end ok
}

# The model uses tool $1 with input $2.
life_tool() {
  life_step=$((life_step + 1))
  tid="toolu_fake_${gen}_${turns}_$life_step"
  life_assistant "$(printf '[{"type":"tool_use","id":"%s","name":"%s","input":%s}]' "$tid" "$1" "$2")"
}

# The tool's result, content $1 and what else it says $2; then the turn takes every line that waits.
life_tool_end() {
  life_message user "$(printf '[{"tool_use_id":"%s","type":"tool_result","content":%s%s}]' "$tid" "$1" "$2")"
  life_open=run
  while [ -n "$queued" ]; do
    next=${queued%%"$nl"*}
    queued=${queued#*"$nl"}
    life_todo="$life_todo$next$nl"
    u=$(uuid_of "$next")
    life_echo "$next"
    life_says "$u" started
    if [ -n "$u" ]; then
      life_entry user "$u" "\"in turn $turns\""
      life_taken="$life_taken $u"
      case "$next" in
        *'"isSynthetic":true'*) ;;
        *)
          life_last=$u
          life_names="${life_names:+$life_names\",\"}$u"
          ;;
      esac
    fi
  done
}

# The turn's end, $1: ok, fail, limit or stopped.
life_end() {
  names=""
  if [ -n "$life_names" ]; then
    names=$(printf ',"user_message_uuid":"%s","user_message_uuids":["%s"]' "$life_last" "$life_names")
  fi
  state=completed
  more=""
  if [ "$1" != "ok" ]; then
    state=cancelled
    if [ -z "$queued" ]; then
      more=',"idle":true'
    fi
  fi
  case "$1" in
    ok)
      life_assistant '[{"type":"text","text":"ok"}]'
      printf '{"type":"result","subtype":"success","is_error":false,"num_turns":1,"result":"ok","terminal_reason":"completed","session_id":"%s","uuid":"%s"%s}\n' "$sid" "$au" "$names"
      ;;
    fail)
      life_assistant '[{"type":"text","text":"API Error: 500"}]'
      printf '{"type":"result","subtype":"success","is_error":true,"num_turns":1,"result":"API Error: 500","terminal_reason":"api_error","session_id":"%s","uuid":"%s"%s}\n' "$sid" "$au" "$names"
      ;;
    limit)
      life_assistant '[{"type":"text","text":"limit"}]'
      usage_limit "$life_last" "$life_names"
      ;;
    stopped)
      life_stopped=1
      printf '{"type":"result","subtype":"error_during_execution","is_error":true,"num_turns":1,"terminal_reason":"aborted_tools","session_id":"%s","uuid":"%s"%s,"errors":["interrupted"]}\n' "$sid" "$au" "$names"
      ;;
  esac
  life_open=""
  life_says "$life_first" "$state" "$more"
  if [ -z "$queued" ]; then
    state_frame idle
  fi
}

# The waiting line with uuid $1 is taken back; fails when none waits.
life_unqueue() {
  found=1
  kept=""
  while [ -n "$queued" ]; do
    next=${queued%%"$nl"*}
    queued=${queued#*"$nl"}
    if [ "$(uuid_of "$next")" = "$1" ]; then
      found=0
    else
      kept="$kept$next$nl"
    fi
  done
  queued=$kept
  return "$found"
}

life_interrupt() {
  uuids=$(printf '%s' "$queued" | sed -n -E 's/.*"uuid":"([^"]*)".*/"\1"/p' | tr '\n' ',')
  uuids=${uuids%,}
  case "$1" in
    *'"cancel_queued":true'*)
      for u in $(printf '%s' "$uuids" | tr -d '"' | tr ',' ' '); do
        life_says "$u" cancelled
      done
      queued=""
      life_ok "{\"still_queued\":[],\"cancelled\":[$uuids]}"
      ;;
    *'"send_now":true'*)
      u=$(printf '%s\n' "$1" | sed -E 's/.*"message_uuid":"([^"]*)".*/\1/')
      case "$uuids" in
        *"\"$u\""*) life_ok "{\"send_now\":\"stopped\",\"still_queued\":[$uuids]}" ;;
        *)
          life_ok "{\"send_now\":\"nothing_waiting\",\"still_queued\":[$uuids]}"
          return
          ;;
      esac
      ;;
    *) life_ok "{\"still_queued\":[$uuids]}" ;;
  esac
  if [ -z "$life_open" ]; then
    return
  fi
  if [ "$life_open" = "ask" ]; then
    printf '{"type":"control_cancel_request","request_id":"%s"}\n' "$perm"
  fi
  life_message user "$(printf '[{"tool_use_id":"%s","type":"tool_result","content":"The tool use was rejected","is_error":true}]' "$tid")"
  life_message user '[{"type":"text","text":"[Request interrupted by user for tool use]"}]'
  life_end stopped
  life_next
}

# The answer $1 to the request whose id is $id.
life_ok() {
  printf '{"type":"control_response","response":{"subtype":"success","request_id":"%s","response":%s}}\n' "$id" "$1"
}

life_request() {
  id=$(printf '%s\n' "$1" | sed -E 's/.*"request_id":"([^"]*)".*/\1/')
  subtype=$(printf '%s\n' "$1" | grep -oE '"subtype":"[^"]*"' | sed -n '1s/"subtype":"\(.*\)"/\1/p')
  case "$subtype" in
    initialize)
      life_servers=$(printf '%s\n' "$1" | sed -n 's/.*"sdkMcpServers":\[\([^]]*\)\].*/\1/p' | tr -d '"' | tr ',' ' ')
      life_connect
      on_control_request "$1"
      ;;
    interrupt) life_interrupt "$1" ;;
    cancel_async_message)
      u=$(printf '%s\n' "$1" | sed -E 's/.*"message_uuid":"([^"]*)".*/\1/')
      if life_unqueue "$u"; then
        life_says "$u" cancelled
        life_ok "{\"cancelled\":true,\"message_uuid\":\"$u\"}"
      else
        life_ok '{"cancelled":false}'
      fi
      ;;
    mcp_status)
      if [ "${FAKE_SILENT_STATUS:-0}" = "1" ]; then
        return
      fi
      if [ -n "$resume" ] && [ "$turns" = "0" ]; then
        life_ok '{"mcpServers":[]}'
        return
      fi
      names=""
      for server in $life_servers; do
        names="$names,{\"name\":\"$server\",\"status\":\"connected\",\"transport\":\"sdk\",\"scope\":\"dynamic\",\"source\":\"sdk\",\"tools\":[]}"
      done
      life_ok "{\"mcpServers\":[${names#,}]}"
      ;;
    mcp_set_servers)
      names=$(printf '%s\n' "$1" | grep -oE '"[^"]*":\{[^{}]*"type":"sdk"[^{}]*\}' | sed 's/^"\([^"]*\)".*/\1/' | tr '\n' ' ')
      added=""
      for server in $names; do
        case " $life_servers " in *" $server "*) ;; *) added="$added,\"$server\"" ;; esac
      done
      removed=""
      for server in $life_servers; do
        case " $names " in *" $server "*) ;; *) removed="$removed,\"$server\"" ;; esac
      done
      life_servers=$names
      life_ok "{\"added\":[${added#,}],\"removed\":[${removed#,}],\"errors\":{}}"
      if [ -n "$added" ]; then
        life_connect
      fi
      ;;
    set_permission_mode|set_model|set_max_thinking_tokens|apply_flag_settings|get_settings|get_context_usage|generate_session_title|remote_control|rewind_files|mcp_reconnect|mcp_toggle|stop_task)
      on_control_request "$1"
      ;;
    *) printf '{"type":"control_response","response":{"subtype":"error","request_id":"%s","error":"Unsupported control request subtype: %s"}}\n' "$id" "$subtype" ;;
  esac
}

# An answer to a request of ours.
life_answer() {
  printf '%s\n' "$1"
  id=$(printf '%s\n' "$1" | sed -E 's/.*"request_id":"([^"]*)".*/\1/')
  if [ "$life_open" = "ask" ] && [ "$id" = "$perm" ]; then
    case "$1" in
      *'"behavior":"allow"'*) outcome=allow ;;
      *'"behavior":"deny"'*) outcome=deny ;;
      *) outcome=error ;;
    esac
    if [ -n "${FAKE_PERMISSION_LOG:-}" ]; then
      printf 'gen %s turn %s %s %s\n' "$gen" "$turns" "$perm" "$outcome" >> "$FAKE_PERMISSION_LOG"
    fi
    state_frame running
    if [ "$outcome" = "allow" ]; then
      life_tool_end '"ok"' ""
    else
      life_tool_end "\"not allowed: $outcome\"" ',"is_error":true'
    fi
    life_go
    life_next
    return
  fi
  still=""
  for waits in $life_waiting; do
    case "$waits" in
      "$id/"*) asked=${waits#*/} ;;
      *) still="$still $waits" ;;
    esac
  done
  if [ "$still" = "$life_waiting" ]; then
    return
  fi
  life_waiting=$still
  case "$asked" in
    initialized/*)
      life_ask_server "${asked#*/}" notifications/initialized "" none
      life_ask_server "${asked#*/}" tools/list ',"id":1' none
      ;;
    call/*)
      # A tool that a Stop ended is not waited for.
      if [ "$life_open" = "call" ] && [ "$id" = "$life_call" ]; then
        content=$(printf '%s\n' "$1" | sed -n -E 's/.*"content":(\[.*\]).*/\1/p')
        case "$1" in
          *'"isError":true'*|*'"error":'*) life_tool_end "${content:-\"error\"}" ',"is_error":true' ;;
          *) life_tool_end "${content:-\"\"}" "" ;;
        esac
        life_go
        life_next
      fi
      ;;
  esac
}

life_line() {
  case "$1" in
    *'"type":"control_request"'*) life_request "$1" ;;
    *'"type":"control_response"'*) life_answer "$1" ;;
    *'"type":"user"'*) life_user "$1" ;;
    *'"type":"fake_tool_end"'*)
      if [ "$life_open" = "tool" ]; then
        life_tool_end '"ok"' ""
        life_go
        life_next
      fi
      ;;
  esac
}
if [ "${FAKE_LIFECYCLE:-0}" = "1" ]; then
  FAKE_INIT_AT_TURN=1
fi

if [ "${FAKE_ONBOARDING:-0}" = "1" ]; then
  printf 'fake claude: onboarding (FAKE_ONBOARDING): waiting for an answer on a terminal; nothing is answered\n' >&2
  while IFS= read -r line || [ -n "$line" ]; do
    if [ -n "${FAKE_STDIN_LOG:-}" ]; then
      printf '%s\t%s\n' "$gen" "$line" >> "$FAKE_STDIN_LOG"
    fi
    line=""
  done
  exit 1
fi

startup_mark stdin_listen_started
while IFS= read -r line || [ -n "$line" ]; do
  log_stdin "$line"
  if [ "${FAKE_LIFECYCLE:-0}" = "1" ]; then
    life_line "$line"
    line=""
    continue
  fi
  case "$line" in
    *'"type":"control_request"'*) on_control_request "$line" ;;
    *'"type":"user"'*)
      on_user "$line"
      if [ "$outcome" != "eof" ]; then
        run_queued
      fi
      ;;
    *) : ;;
  esac
  line=""
done

end_stream
# After stdin EOF: the last mirror frame, then the rest of the exit's delay.
waited=0
if [ -n "${FAKE_FINAL_MIRROR_MS:-}" ]; then
  sleep_ms "$FAKE_FINAL_MIRROR_MS"
  waited=$FAKE_FINAL_MIRROR_MS
  final_mirror
fi
if [ -n "${FAKE_EXIT_DELAY_MS:-}" ] && [ "$FAKE_EXIT_DELAY_MS" -gt "$waited" ]; then
  sleep_ms $((FAKE_EXIT_DELAY_MS - waited))
fi
if [ "${FAKE_IGNORE_EOF:-0}" = "1" ]; then
  if [ "$term_trapped" = "0" ]; then
    # An ignored TERM stays ignored across exec; an untrapped TERM kills the sleep.
    exec sleep 30
  fi
  # A trapped TERM must reach this shell: the trap runs as soon as `wait` is interrupted.
  sleep 30 </dev/null >/dev/null 2>&1 &
  sleeper=$!
  wait "$sleeper"
fi
exit "${FAKE_EXIT:-$life_stopped}"
