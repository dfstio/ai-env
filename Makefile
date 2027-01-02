# ai-env — build/test driver for the classic tool and the MicroVM bridge.
# `make help` lists targets from `## comments`.
.PHONY: help build check-bins check test test-workspace test-worker-shared test-none test-shim test-bridge test-templates test-aws test-aws-readonly test-claude s4-smoke s5-smoke s6-smoke s7-smoke s8-smoke test-cursor doc-test test-egress test-egress-run test-proxy test-relay-memory perf-wrapper install vm-build vm-run check-features check-deps check-msrv coverage fmt fmt-diff clippy lint lint-negative gates acceptance acceptance-run clean \
        claude-pin claude-admit-docker image-stage-scan image-zip image-build-local image-run-local test-docker check-base-image s3-preflight argv-fixtures \
        relay-proto relay-proto-check agent-signer agent-signer-check agent-signer-smoke wycheproof check-advisories update allow check-crates check-deny check-msrv-cli start stop status \
        check-fast check-contention check-build-env check-tracked no-keys
.DEFAULT_GOAL := help

SHELL        := /bin/bash
# The switches that delete, rotate, write, pick a version, skip a gate, widen a live run or pick an identity (YES, KEEP,
# VERSION, ROTATE, WRITE, CONFIRM, RECORD_PROBE, FOLLOW, EXPECT_BUILD_FAILURE, SLOW, PROBES, SYSTEMD, CRED, S3, S10,
# S11, S12, WALL, CHAT, REFRESH, BREAKGLASS) count only when given on the make command line (`make image-prune YES=1`; a sub-make
# inherits them, one under `ai-env as` too): the same name exported in the environment is ignored. $(call cmdline,NAME)
# is the value, or empty.
cmdline       = $(if $(filter command line,$(origin $(1))),$($(1)))
# So do FRESH, VULNERABLE and REASON, the switches of an allowance, taken with $(call typed,NAME): the value as it was
# typed, no $ in it expanded. $(call cmdline,REASON) on a := line would run a $(shell ...) in it, whichever target is
# asked for. So would an export, because make expands what it exports: these are not exported, from here on, before the
# first $(shell) below (make 4.4 exports to that one too).
typed         = $(if $(filter command line,$(origin $(1))),$(value $(1)))
unexport FRESH VULNERABLE REASON
# The single-letter switches of this make run: MAKEFLAGS' first word and its -x words, as GNU make 3.81 and 4.x write
# them (a variable assignment, a long option, and an option with an argument (-j -l -O -I) hold none). acceptance, and
# every tiered target and its X-run (NOT_UNDER_I_OR_P, infra/infra.mk), refuse -i and -p on them; TIER leaves its
# runner out in a dry run (-n, -q, -t: MAKE_DRY).
MAKE_SWITCHES = $(foreach w,$(firstword $(MAKEFLAGS)),$(if $(or $(findstring =,$(w)),$(filter --% -j% -l% -O% -I%,$(w))),,$(w))) $(filter-out --% -j% -l% -O% -I%,$(filter -%,$(MAKEFLAGS)))
MAKE_DRY      = $(strip $(findstring n,$(MAKE_SWITCHES))$(findstring q,$(MAKE_SWITCHES))$(findstring t,$(MAKE_SWITCHES)))
STACK        ?= dev
TOOLCHAIN    ?= 1.100.1
# ai-env-age declares rust-version = "1.88"; keep in sync with crates/ai-env-age/Cargo.toml.
MSRV_OLD     ?= 1.88
PKG          := ai-env-cli
# S13 (plans/s13-contracts.md §P): the relay crates. RELAY_LIBS are what private repos depend on (they build on
# MSRV_OLD); RELAY_PINNED trust the pinned relay CA alone.
RELAY_LIBS   := ai-env-relay-proto ai-env-source ai-env-worker
RELAY_CRATES := $(RELAY_LIBS) ai-env-messenger ai-env-relay
RELAY_PINNED := ai-env-worker ai-env-relay-client
# S13: the relay's VM side (crates/ai-env-relay-client), cross-built beside the shim into image/.
RELAY_PKG    := ai-env-relay-client
VM_BINS      := ai-env ai-env-relay-client ai-env-relay-mcp
# The workspace's version ([workspace.package]): every bin's, and the image's three. Silent where no Cargo.toml is
# (the tests' planted trees run this Makefile with -f from a directory of their own).
WS_VERSION   := $(shell sed -n '/^\[workspace\.package\]/,/^\[/s/^version = "\([^"]*\)".*/\1/p' Cargo.toml 2>/dev/null)
TARGET       ?= aarch64-unknown-linux-gnu
# AL2023 ships glibc 2.34; cargo-lambda's arm64 build targets an older glibc (2.30 observed).
GLIBC_MAX    ?= 2.34
# cargo-lambda below this embeds a cargo-zigbuild that cannot link aarch64 on rustc >= 1.9x.
CARGO_LAMBDA_MIN ?= 1.9.2
# The cargo-lambda binary to use. Empty (the default): vm-build picks the first one on PATH
# or in ~/.cargo/bin that meets CARGO_LAMBDA_MIN (a Homebrew 1.9.1 earlier on PATH is skipped).
CARGO_LAMBDA ?=
LLVM_BIN     ?= /opt/homebrew/opt/llvm/bin
# The image's base container: the FROM line of image/Dockerfile is the single source (digest-pinned).
BASE_IMAGE   := $(shell sed -n 's/^FROM[[:space:]]*//p' image/Dockerfile | head -1)
CARGO        := cargo +$(TOOLCHAIN)
# A make started under `cargo run` (S11: `ai-env claude admit` run through $(AI_ENV), `cargo run` by default, starts make
# claude-admit-docker) inherits
# CARGO, the path cargo gives its children, and make exports a variable that came from the environment with this
# file's value: every recipe would get CARGO=`cargo +1.100.1`, which cargo-lambda runs as a program for its `cargo
# metadata` (cargo_metadata reads CARGO first), and none is called that (vm-build: "failed to start `cargo metadata`:
# No such file or directory", logs/test34.txt). Recipes use $(CARGO); their children find cargo on PATH.
unexport CARGO
# The Claude app sets this in the shells it starts. Node then reads macOS's keychain in a second thread and waits for it at
# its exit, now and then without end, and npm ci has no limit of its own. CI does not set it.
unexport NODE_USE_SYSTEM_CA
# Where `make install` puts the two bins (cargo install --root); same default as cargo's own.
INSTALL_ROOT ?= $(or $(CARGO_INSTALL_ROOT),$(CARGO_HOME),$(HOME)/.cargo)
# Only these files may touch the TLS/WS dialing API (grep guard in `lint`).
TLS_ALLOW    ?= src/bridge/(tls|transport)\.rs
# S3: the one region (the MicroVM API answers 403 elsewhere); never taken from the environment.
override REGION := eu-central-1
# The operator CLI the image and infra targets call (default features, built on demand). Honoured only from the make
# command line: a shell that sourced or dotenv-loaded an encrypted .env carries AI_ENV=1 (its marker line), and
# recipes never see the variable.
ifneq ($(origin AI_ENV),command line)
AI_ENV       := $(CARGO) run -q -p $(PKG) --bin ai-env --
endif
unexport AI_ENV
# The aws CLI pages its output through less on a terminal (measured 1 Oct 2026: `make image-status` stopped in the
# pager); no recipe wants that.
export AWS_PAGER :=
# Image sources (tests point IMAGE_DIR at a planted copy) and build outputs.
IMAGE_DIR    ?= image
IMAGE_OUT    ?= target/image
IMAGE_JSON   := $(IMAGE_OUT)/image.json
# The one image parameter file (D19) the Pulumi program reads: the image name and the managed base image come from
# it (never the environment); a value it does not yield is empty, and the targets using it fail loudly.
IMAGE_CONFIG := infra/image-config.json
IMAGE_NAME   := $(shell sed -n 's/.*"imageName": *"\([^"]*\)".*/\1/p' $(IMAGE_CONFIG))
BASE_NAME    := $(shell sed -n 's/.*"baseImage":.*"name": *"\([^"]*\)".*/\1/p' $(IMAGE_CONFIG))
BASE_VERSION := $(shell sed -n 's/.*"baseImage":.*"version": *"\([^"]*\)".*/\1/p' $(IMAGE_CONFIG))
BASE_CHECK    = test -n "$(BASE_NAME)" -a -n "$(BASE_VERSION)"
BASE_MISSING := baseImage.name or baseImage.version missing from $(IMAGE_CONFIG)
# $(MAKE) inside a long shell line makes GNU make run that line even under -n; an
# indirect reference keeps `make -n s3-preflight` (and `make -n deploy`) a dry parse.
SUBMAKE       = $(MAKE)
STAGE        := $(IMAGE_OUT)/stage
IMAGE_ZIP    := $(IMAGE_OUT)/image.zip
# `make test-docker` writes the zip's sha256 here; P12 of s3-preflight refuses any other zip.
DOCKER_STAMP := $(IMAGE_OUT)/test-docker.ok
LOCAL_IMAGE  ?= ai-env-agent:local
# s3-preflight P3: free disk inside the Docker VM (KiB) for the image build (the ~240 MB claude download, the layers,
# the build cache).
DOCKER_FREE_MIN_KB ?= 4194304
# The Claude Code release key's primary fingerprint (S11): wire::pin::RELEASE_KEY_FPR's value (a test ties the two). The
# binary checks its compiled RELEASE_KEY_FPR, never this variable: overriding it changes nothing. No key is in the
# repository (H2): claude-pin and ai-env claude admit fetch it for every verification from
# https://downloads.claude.ai/keys/claude-code.asc (bridge::claude::release), take it only when its primary key's
# fingerprint is RELEASE_KEY_FPR and no subkey comes with it, and verify every release manifest with gpgv against that
# key alone, fail-closed.
CLAUDE_GPG_FPR ?= 31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE
CLAUDE_RELEASES := https://downloads.claude.ai/claude-code-releases

help: ## Show this help
	@grep -h -E '^[a-zA-Z0-9_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-16s\033[0m %s\n", $$1, $$2}'

build: ## Build ai-env (+ ai-env-claude) in all four feature sets: default, none, shim, bridge
	$(CARGO) build -p $(PKG)
	$(CARGO) build -p $(PKG) --no-default-features
	$(CARGO) build -p $(PKG) --no-default-features --features shim
	$(CARGO) build -p $(PKG) --no-default-features --features bridge
	$(CARGO) build -p $(RELAY_PKG)
	@d=$${CARGO_TARGET_DIR:-target}; test -x "$$d/debug/ai-env" && test -x "$$d/debug/ai-env-claude" && echo "build: ok (both bins)"

check-bins: ## T0.1/T0.1b: shim-only and no-feature builds yield ai-env only; explicit --bin ai-env-claude is refused without bridge
	CARGO_TARGET_DIR=target/matrix/shim $(CARGO) build -p $(PKG) --no-default-features --features shim
	@test -x target/matrix/shim/debug/ai-env && test ! -e target/matrix/shim/debug/ai-env-claude
	CARGO_TARGET_DIR=target/matrix/none $(CARGO) build -p $(PKG) --no-default-features
	@test -x target/matrix/none/debug/ai-env && test ! -e target/matrix/none/debug/ai-env-claude
	@target/matrix/none/debug/ai-env vm --help >/dev/null 2>&1;   test $$? -eq 2 || { echo "expected exit 2 for 'vm' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env shim --help >/dev/null 2>&1; test $$? -eq 2 || { echo "expected exit 2 for 'shim' without shim"; exit 1; }
	@target/matrix/none/debug/ai-env wrapper --help >/dev/null 2>&1; test $$? -eq 2 || { echo "expected exit 2 for 'wrapper' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env session --help >/dev/null 2>&1; test $$? -eq 2 || { echo "expected exit 2 for 'session' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env infra --help >/dev/null 2>&1; test $$? -eq 2 || { echo "expected exit 2 for 'infra' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env creds --help >/dev/null 2>&1; test $$? -eq 2 || { echo "expected exit 2 for 'creds' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env lab --help >/dev/null 2>&1;   test $$? -eq 2 || { echo "expected exit 2 for 'lab' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env egress --help >/dev/null 2>&1; test $$? -eq 2 || { echo "expected exit 2 for 'egress' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env proxy --help >/dev/null 2>&1;  test $$? -eq 2 || { echo "expected exit 2 for 'proxy' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env box --help >/dev/null 2>&1;    test $$? -eq 2 || { echo "expected exit 2 for 'box' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env worker --help >/dev/null 2>&1; test $$? -eq 2 || { echo "expected exit 2 for 'worker' without bridge"; exit 1; }
	@target/matrix/none/debug/ai-env shim-io --help >/dev/null 2>&1; test $$? -eq 2 || { echo "expected exit 2 for 'shim-io' without shim"; exit 1; }
	@target/matrix/shim/debug/ai-env box --help >/dev/null 2>&1;    test $$? -eq 2 || { echo "expected exit 2 for 'box' in the shim-only build"; exit 1; }
	@out=$$($(CARGO) build -p $(PKG) --bin ai-env-claude --no-default-features --features shim 2>&1); rc=$$?; \
	  test $$rc -ne 0 || { echo "ai-env-claude built without bridge"; exit 1; }; \
	  grep -qF 'target `ai-env-claude` in package `ai-env-cli` requires the features: `bridge`' <<<"$$out" || { echo "$$out"; exit 1; }
	CARGO_TARGET_DIR=target/matrix/relay $(CARGO) build -p $(RELAY_PKG)
	@test -x target/matrix/relay/debug/ai-env-relay-client && test -x target/matrix/relay/debug/ai-env-relay-mcp && test ! -e target/matrix/relay/debug/ai-env || { echo "check-bins: the relay package builds ai-env-relay-client and ai-env-relay-mcp, and no ai-env"; exit 1; }
	@for b in ai-env-relay-client ai-env-relay-mcp; do v=$$(target/matrix/relay/debug/$$b --version); test "$$v" = "$$b $(WS_VERSION)" || { echo "check-bins: $$b --version printed $$v"; exit 1; }; done
	@echo "check-bins: ok"

# S11: the integration tests hold more descriptors than macOS's default soft limit (256: `launchctl limit maxfiles`);
# each test line raises its shell's soft limit to 10240 when it is lower (never lowers it, never fails the line).
TEST_NOFILE = n=$$(ulimit -n); { [ "$$n" = unlimited ] || [ "$$n" -ge 10240 ]; } || ulimit -n 10240 2>/dev/null || true;

# C1: ai-env-age's real-output checks (crates/ai-env-age/tests/vectors.rs). Its archived real age files stay in the
# gitignored data/testdata/ai-env-age, never in git. Where that archive exists, the workspace run needs the real age
# and age-keygen (1.4.0 or newer: AI_ENV_AGE_REQUIRED=1, layer 2) and reads the archive (AI_ENV_AGE_FIXTURES, layer 3);
# elsewhere both layers print a skip line. AGE_FIXTURES=DIR names another archive, AGE_FIXTURES= neither.
AGE_FIXTURES ?= $(patsubst %/manifest.txt,%,$(wildcard $(CURDIR)/data/testdata/ai-env-age/manifest.txt))
AGE_REAL      = $(if $(AGE_FIXTURES),AI_ENV_AGE_REQUIRED=1 AI_ENV_AGE_FIXTURES='$(AGE_FIXTURES)')

# The rows of make test, each a target of its own: CI gives each its own job (.github/workflows/ci.yml, mac-test's matrix:
# a row added here is added there). They share one target directory, where each row's build replaces the binaries that
# another row's tests start, so make runs one target at a time, under -j too. --no-fail-fast: one run names every test
# that fails, not only those of the first program with one.
TEST_ROWS    := test-workspace test-worker-shared test-none test-shim test-bridge
.NOTPARALLEL:

test: test-templates test-scripts $(TEST_ROWS) ## Unit + integration tests in all four feature sets; S11: the audit is strict (AI_ENV_AUDIT_STRICT=1: an unregistered event or key fails its write); S13: the worker's shared half alone too; and the python3 unittests first

WORKSPACE_TESTS = $(TEST_NOFILE) AI_ENV_AUDIT_STRICT=1 $(AGE_REAL) $(CARGO) test --workspace --no-fail-fast
test-workspace: ## make test's row 1: the whole workspace, default features (both ends)
	$(WORKSPACE_TESTS)

test-worker-shared: ## make test's row 2: the worker's shared half alone, without its runtime
	$(TEST_NOFILE) AI_ENV_AUDIT_STRICT=1 $(CARGO) test -p ai-env-worker --no-default-features --lib

test-none: ## make test's row 3: ai-env-cli without features
	$(TEST_NOFILE) AI_ENV_AUDIT_STRICT=1 $(CARGO) test -p $(PKG) --no-default-features --no-fail-fast

test-shim: ## make test's row 4: ai-env-cli with the shim feature alone
	$(TEST_NOFILE) AI_ENV_AUDIT_STRICT=1 $(CARGO) test -p $(PKG) --no-default-features --features shim --no-fail-fast

test-bridge: ## make test's row 5: ai-env-cli with the bridge feature alone
	$(TEST_NOFILE) AI_ENV_AUDIT_STRICT=1 $(CARGO) test -p $(PKG) --no-default-features --features bridge --no-fail-fast

# The worker template's server fetcher (templates/worker/secrets): its unittests, python3's standard library alone, with
# no network and no AWS (HTTPS replaced or served on 127.0.0.1, the owner check and exec replaced, a fake
# aws_signing_helper). -B keeps __pycache__ out of the template, whose own test (crates/ai-env-worker/tests/template.rs)
# reads every file of it as text.
test-templates: ## The worker template's secrets fetcher (templates/worker/secrets/fetch-worker-env): its python3 unittests, no network, no AWS; also part of make test
	python3 -I -B -m unittest discover -s templates/worker/secrets -p 'test_*.py'

# A gate stops under make -i, which would ignore its failed step and exit 0, and under -p, as acceptance does. It has no
# prerequisites: make would run those first.
GATE  = $(if $(findstring i,$(MAKE_SWITCHES)),$(error $(1): not under make -i (a failed step would be ignored): run make $(1) without it))$(call NOT_UNDER_P,$(1))

# The shell's variables that no build and no test of the gates may see: the keys of AWS, Pulumi and crates.io, and the
# lab's switches. check-fast runs none of our code, so it takes the keys of a runner out alone (NO_KEY).
UNKEY = unset $(filter-out env -u,$(DAILY_ENV)) PULUMI_ACCESS_TOKEN CARGO_REGISTRY_TOKEN

check: ## CI's jobs (.github/workflows/ci.yml) on this Mac, in CI's environment, in target/ci, target/matrix and target/relay-protogen, with infra/node_modules installed anew: every step runs, then a line for each (ok, FAILED, or skipped with the reason); two tests of a program at a time, or THREADS=N; the Linux tests run in CI only
	@$(call GATE,check)
	@THREADS='$(call cmdline,THREADS)' $(DAILY_ENV) sh scripts/ci/check-local.sh

check-fast: ## While you edit: the toolchain, the tracked files, no-keys, clippy and lint, the types of infra/ when its packages are installed, and the exceptions of the cargo-deny policies. Not all of CI: make check is
	@$(call GATE,check-fast)
	@$(NO_KEY) $(MAKE) --no-print-directory check-build-env check-tracked no-keys lint
	@if test -x $(INFRA)/node_modules/.bin/tsc; then cd $(INFRA) && $(NO_KEY) ./node_modules/.bin/tsc --noEmit; \
	  else echo "check-fast: the types of $(INFRA)/ not checked: make infra-install"; fi
	python3 -I -B scripts/ci/deny-lint.py --max-days 30 deny.toml tools/deny.toml
	@echo "check-fast: ok; make check runs the rest of CI, but for the tests on Linux"

check-contention: ## make test-workspace 3 times (ROUNDS=N) with 8 tests of a program at a time (THREADS=N): finds the tests that fail only when the machine is busy
	@$(call GATE,check-contention)
	@rounds='$(or $(call cmdline,ROUNDS),3)'; case "$$rounds" in *[!0-9]*|0*) echo 'check-contention: ROUNDS is a number of 1 or more'; exit 1;; esac; \
	  $(UNKEY); export RUST_TEST_THREADS='$(or $(call cmdline,THREADS),8)'; for round in $$(seq "$$rounds"); do echo "== round $$round of $$rounds"; \
	  $(WORKSPACE_TESTS) || exit 1; done

check-build-env: ## rustc, cargo and TOOLCHAIN are the release of rust-toolchain.toml, and no variable adds flags to the compiler, names another one or puts a program in front of it
	@channel=$$(sed -n 's/^channel = "\(.*\)"$$/\1/p' rust-toolchain.toml); \
	  test '$(TOOLCHAIN)' = "$$channel" || { echo "check-build-env: TOOLCHAIN is $(TOOLCHAIN), and rust-toolchain.toml says $$channel"; exit 1; }; \
	  sh scripts/ci/check-build-env.sh "$$channel"

check-tracked: ## Git tracks no file that .gitignore names, and cargo takes both locks as they are
	@ignored=$$(git ls-files --cached --ignored --exclude-standard) || exit 1; \
	  test -z "$$ignored" || { printf 'check-tracked: git tracks files that .gitignore names:\n%s\n' "$$ignored"; exit 1; }
	@for manifest in Cargo.toml tools/relay-protogen/Cargo.toml; do $(CARGO) metadata --locked --format-version 1 --manifest-path "$$manifest" > /dev/null || exit 1; done
	@echo "check-tracked: ok"

# Live targets never run against a fake: every lab knob of the developer's shell is dropped (S5:
# AI_ENV_BRIDGE_LAB_FAKE_SHELL, the scripted shell of `ai-env egress check` under the fake backend; S7: the
# wrapper's synthetic oauth_token_refresh, and the unseal budget of its local-scratch and of every credentialed
# vm and lab command; S8: the remote session's transcript knob, a resume that uploads no transcript, and S2's pump
# knobs, which S8's live wrapper runs meet: s8-smoke, test-aws CRED=1, acceptance; S9: the fake S3's address and the
# code token's minutes; S10: the park's quiet; S11: the release's curl, gpgv and make of `ai-env claude admit`, and the
# S11 views' clock, last). tests/infra/image.rs holds the list to every AI_ENV_BRIDGE_LAB_* name the code and
# infra/scripts read. test-aws SLOW=1 then sets the code token's minutes again, for its test process: the re-mint
# test mints its tokens in that process, and the vm, box and session commands and the chats it runs drop every
# lab knob.
LAB_KNOBS    := AI_ENV_BRIDGE_LAB_FAKE_API AI_ENV_BRIDGE_LAB_FAKE_API_UNSEAL AI_ENV_BRIDGE_LAB_BACKOFF_MS AI_ENV_BRIDGE_LAB_FAKE_SHELL \
                AI_ENV_BRIDGE_LAB_AGENT_ADDR AI_ENV_BRIDGE_LAB_SYNTHETIC_OAUTH_MS AI_ENV_BRIDGE_LAB_UNSEAL_TIMEOUT_MS AI_ENV_BRIDGE_LAB_TRANSCRIPT AI_ENV_BRIDGE_LAB_EXIT \
                AI_ENV_BRIDGE_LAB_IGNORE_EOF AI_ENV_BRIDGE_LAB_STDOUT_NOISE AI_ENV_BRIDGE_LAB_DELAY_INIT_MS AI_ENV_BRIDGE_LAB_REPLAY_DEADLINE_MS AI_ENV_BRIDGE_LAB_OSASCRIPT \
                AI_ENV_BRIDGE_LAB_S3_ADDR AI_ENV_BRIDGE_LAB_CODE_TOKEN_MINUTES AI_ENV_BRIDGE_LAB_PARK_AFTER_MS \
                AI_ENV_BRIDGE_LAB_RELEASE_CURL AI_ENV_BRIDGE_LAB_GPGV AI_ENV_BRIDGE_LAB_ADMIT_MAKE AI_ENV_BRIDGE_LAB_NOW AI_ENV_BRIDGE_LAB_CHECKIP AI_ENV_BRIDGE_LAB_WAY
LAB_UNSET    := env $(addprefix -u ,$(LAB_KNOBS))

# S10 (F12): `make test-aws S3=1 CHAT=dev` runs the S3 store's gib test alone (live_s3_gib_round_trip_timing) on a
# synthetic chat of the development chat's shape, AI_ENV_S3_CHAT=$(S3_CHAT_DEV): `main=<MiB>,subtree=<MiB>,files=<n>`,
# set at part B's P0 from that chat's file names and sizes only, never its content (the development chat itself is
# never staged, migrated, parked or reopened remote). Another CHAT, CHAT=dev without S3=1, and an empty or malformed
# S3_CHAT_DEV stop before the tests run: TEST_AWS_CHAT, the line after the keyless compile (D2: test-aws's first).
# S3_CHAT_DEV is this line's value or the command line's, never the environment's (:=): a stale export never picks the
# shape of a 1.5-hour live run.
S3_CHAT_DEV  :=
TEST_AWS_CHAT = chat='$(call cmdline,CHAT)'; shape='$(S3_CHAT_DEV)'; case "$$chat" in dev) ;; \
  *) echo "test-aws: CHAT=$$chat names no chat shape: make test-aws S3=1 CHAT=dev runs the gib test alone on the development chat's shape (S3_CHAT_DEV)"; exit 2 ;; esac; \
  test '$(call cmdline,S3)' = 1 || { echo "test-aws: CHAT=dev needs S3=1: make test-aws S3=1 CHAT=dev"; exit 2; }; \
  test -n "$$shape" || { echo "test-aws: S3_CHAT_DEV is empty: set it at part B's P0 to main=<MiB>,subtree=<MiB>,files=<n>, from the development chat's file names and sizes only (never its content), in this Makefile or on the command line"; exit 2; }; \
  printf '%s\n' "$$shape" | grep -Eqx 'main=[0-9]+,subtree=[0-9]+,files=[0-9]+' || { echo "test-aws: S3_CHAT_DEV=$$shape is not main=<MiB>,subtree=<MiB>,files=<n>"; exit 2; }
# S11 (C.5.4): `make test-aws S10=1 WALL=1` runs S10's three wall tests alone (AI_ENV_AWS_SLOW=1, no code token minutes);
# WALL other than 1, or WALL=1 without S10=1, stops after the keyless compile and before the tests (exit 2).
TEST_AWS_WALL = test '$(call cmdline,WALL)' = 1 || { echo "test-aws: WALL=$(call cmdline,WALL) is not 1: make test-aws S10=1 WALL=1 runs S10's three wall tests alone"; exit 2; }; \
  test '$(call cmdline,S10)' = 1 || { echo "test-aws: WALL=1 needs S10=1: make test-aws S10=1 WALL=1 runs S10's three wall tests alone"; exit 2; }

# --nocapture: the live tests are measurements (statuses, x-aws-proxy-error, timings) printed to stderr, which
# cargo hides for passing tests; one thread keeps each test's lines together. test-aws may run under a runner (its
# help: the suspension's Touch IDs are then the runner's), and test-aws-readonly as ai-env as ops: their tests are
# built first without any key in their environment (D18: a dependency's build script or proc macro never sees it), as
# test-egress's are, and so is the probes' operator CLI; the run then finds them built and keeps the key. S10: S10=1
# runs the live_s10_* tests alone (AI_ENV_S10_TESTS=1); with SLOW=1 it sets AI_ENV_AWS_SLOW=1 alone, for its three
# wall tests: the code token's minutes are S9's re-mint test's, which S10=1 leaves out. S10=1 WALL=1 runs those three
# alone, by their full names. S11: S11=1 runs the live_s11_* tests alone (AI_ENV_S11_TESTS=1), parts A's and C's under
# one filter, and sets no code token minutes (with SLOW=1 only the slow switch).
# S12: S12=1 runs the live_s12_* tests alone (AI_ENV_S12_TESTS=1), every part's under one filter, and sets no code token
# minutes (with SLOW=1 only the slow switch).
test-aws: ## Live AWS/TLS tests (#[ignore]d; AI_ENV_AWS_TESTS=1; needs credentials; region is pinned in code), measurements shown. SLOW=1 adds the 6-minute token-expiry test and the S6 65-minute rotation hold (live_agent_rotation); PROBES=1 re-records the live S4 probes; CRED=1 adds the S7 credential tests (live_credential_*: the setup-token delivered and answering OK, a garbage token refused with exit 5, no credential into an internet VM; Touch IDs: the test process's one, then one per credentialed command with a current combined.env, two for the garbage token's --credential-file: the runtime key, then the file) and S8's live wrapper tests (live_wrapper_*: chats of the real ai-env-claude in remote mode on target/s8 fixtures under [workspaces].roots, one Touch ID per chat and per vm or box command, and one per test for its chats' S3 objects, purged at its end by one session forget --purge of them all: 13 beside the test process's one (the planted secret's test has nothing to purge), 14 when the planted secret's dialog is answered before the seed's refusal closes it; SLOW=1 adds the API host's suspension test, four more: its chat, its purge, and the ops key's for the suspension and for its restore (one per egress suspend; two in all when the run is under ai-env as ops or as deployer); live_wrapper_smoke is skipped: make s8-smoke runs it). S9: the smart-HTTP tests run in the plain form (live_box_fetch_smart_http_matches_codeout, live_smart_http_wrong_port_token_403_twice, live_review_loop_and_tag_leak, live_vm_has_no_push_path: vpc VMs of fixtures under target/s8, one Touch ID per ai-env command); SLOW=1 adds the code token's re-mint after its expiry (live_smart_http_remints_after_expiry: SLOW=1 also sets AI_ENV_BRIDGE_LAB_CODE_TOKEN_MINUTES=2 for the test process, whose own MintingTokens mint its 9418 tokens: the vm, box and session commands and the chats it runs drop every lab knob); S3=1 runs the S3 store's live tests alone (live_s3_*: chats in remote mode after S9's cut-over, the setup-token sealed, each test's chats' objects purged from S3 at its end with one Touch ID more, one session forget --purge of them all; the 1 GiB round trip takes tens of minutes); S3=1 CHAT=dev runs that round trip alone (live_s3_gib_round_trip_timing, about 1.5 h) on a synthetic chat of the development chat's shape, AI_ENV_S3_CHAT=S3_CHAT_DEV (main=<MiB>,subtree=<MiB>,files=<n>, set at part B's P0 from the development chat's file names and sizes only, never its content); another CHAT, or one without S3=1 or a well-formed S3_CHAT_DEV, stops before the tests run. S10=1 runs S10's live tests alone (live_s10_*, AI_ENV_S10_TESTS=1: chats of the real ai-env-claude in remote mode on target/s8 fixtures, the setup-token sealed: a close and a reopen with the wrapper stopped as a closed lid, a VM terminated mid-turn and after an edit, a park at a permission prompt, then subagents and a move, and a live chat moved by session migrate; one Touch ID per chat and per vm or session command, one more per move to a new VM, and one per test for its chats' S3 objects: about 21 in all, the test process's own included); with SLOW=1 the three wall tests too (a wall migration between turns, a reopen near the wall, a reopen after it with the platform's wall recorded; about 45 minutes and 9 Touch IDs more, 3 each, about 30 in all: the others run too), AI_ENV_AWS_SLOW=1 alone. S11=1 runs S11's live tests alone (live_s11_*, AI_ENV_S11_TESTS=1: chats of the real ai-env-claude in remote mode on target/s8 fixtures, the setup-token sealed; part C's three about 14 Touch IDs, the test process's one included, and part A's unknown option, stager and claude_src tests theirs); S12=1 runs S12's live tests alone (live_s12_*, AI_ENV_S12_TESTS=1: part P's DeleteObjects probe and a 6000-object purge with the runtime key, no VM and no chat, 2 Touch IDs with the test process's one; part T's title round trip on a live VM, 2 more: its chat and its purge); S10=1 WALL=1 runs S10's three wall tests alone (AI_ENV_AWS_SLOW=1; about 10 Touch IDs and 45 minutes); WALL=1 without S10=1 stops before the tests run
	$(NO_KEY) $(LAB_UNSET) $(CARGO) test -p $(PKG) --features bridge --test aws --no-run
	@$(if $(call cmdline,CHAT),$(TEST_AWS_CHAT))
	@$(if $(call cmdline,WALL),$(TEST_AWS_WALL))
	$(LAB_UNSET) AI_ENV_AWS_TESTS=1 $(if $(filter 1,$(call cmdline,SLOW) $(call cmdline,WALL)),AI_ENV_AWS_SLOW=1$(if $(filter 1,$(call cmdline,S10) $(call cmdline,S11) $(call cmdline,S12)),, AI_ENV_BRIDGE_LAB_CODE_TOKEN_MINUTES=2)) $(if $(filter 1,$(call cmdline,S3)),AI_ENV_S3_TESTS=1 $(if $(filter dev,$(call cmdline,CHAT)),AI_ENV_S3_CHAT='$(S3_CHAT_DEV)' ))$(if $(filter 1,$(call cmdline,S10)),AI_ENV_S10_TESTS=1 )$(if $(filter 1,$(call cmdline,S11)),AI_ENV_S11_TESTS=1 )$(if $(filter 1,$(call cmdline,S12)),AI_ENV_S12_TESTS=1 )$(if $(filter 1,$(call cmdline,CRED)),AI_ENV_CREDENTIAL_TESTS=1) $(CARGO) test -p $(PKG) --features bridge --test aws -- --ignored --test-threads=1 --nocapture$(if $(filter 1,$(call cmdline,CRED)), --skip live_wrapper_smoke)$(if $(filter 1,$(call cmdline,S3)), $(if $(filter dev,$(call cmdline,CHAT)),live_s3_gib_round_trip_timing,live_s3_))$(if $(filter 1,$(call cmdline,S10)), $(if $(filter 1,$(call cmdline,WALL)),live_s10_wall_migration live_s10_reopen_near_wall live_s10_reopen_after_wall,live_s10_))$(if $(filter 1,$(call cmdline,S11)), live_s11_)$(if $(filter 1,$(call cmdline,S12)), live_s12_)
	@$(if $(filter 1,$(call cmdline,PROBES)),$(AI_ENV_BUILD) || exit $$?; rc=0; for p in payload-size no-traffic-before-run snapshot-uniqueness idle-policy-limits; do \
	  $(LAB_UNSET) $(AI_ENV) lab run $$p || { echo "test-aws: probe $$p did not record its expected verdict"; rc=1; }; done; exit $$rc,true)

test-claude: ## T7.2 (live, this Mac): the sealed setup-token drives the real claude: a stream-json session with a tool call, --resume, the Remote Control refusal, --bare not logged in (AI_ENV_CLAUDE_TESTS=1; one Touch ID; real model requests)
	$(LAB_UNSET) AI_ENV_CLAUDE_TESTS=1 $(CARGO) test -p $(PKG) --features bridge --test claude_live -- --ignored --test-threads=1 --nocapture

# S8. s8-smoke is T8.2's gate, tests/aws.rs live_wrapper_smoke: it prints "s8-smoke: pass N ok" per pass and
# "s8-smoke: 3/3 ok (PATH)" itself, and appends each pass's record (exit, close_ms, initialize_ms, turn_ms and the
# census end row's vm, vm_how, init_ms, legs, seed, fetch and credential) to target/s8/smoke.jsonl once the pass's
# turn answered and its close passed (exit 0 within 1.5 s, end:eof, pid_rewrite:ok), then judges its fetch and seed:
# a pass that fails before that leaves no record.
# test-cursor checks one Cursor step's evidence (tests/cursor_live.rs): STEP, SINCE and WORKSPACE count only on the
# make command line (SINCE is egress-logs' window too, 1h by default), and a missing or unknown STEP, or a missing or
# empty SINCE (S9: evidence of an earlier step never passes for this one; SINCE=all reads every row), stops before
# cargo. doc-test runs tests/readme.rs, the README's and SKILL.md's doc-test, which make test runs too.
s8-smoke: ## T8.2 gate: tests/aws.rs live_wrapper_smoke, three passes, each a chat of the real ai-env-claude in remote mode on the fixture target/s8/live-wrapper-smoke (made anew; [workspaces].roots must hold target/s8): the seed, one turn, its code-out fetched before the close, exit 0 within 1.5 s; one Touch ID each, plus the test process's own (its runtime key) and one for the three chats' S3 objects, purged at its end by one session forget --purge of them all: 5 in all; the test's VM terminated at its end; each pass's record appended to target/s8/smoke.jsonl once its close passed
	$(LAB_UNSET) AI_ENV_AWS_TESTS=1 AI_ENV_CREDENTIAL_TESTS=1 $(CARGO) test -p $(PKG) --features bridge --test aws -- --ignored --exact live_wrapper_smoke --nocapture --test-threads=1

test-cursor: ## S8 part B: one Cursor step's evidence (tests/cursor_live.rs; no VM, no Touch ID, no AWS: the census, the registry, the audit, the lab rows, the git refs): STEP=t8_3|t8_4|t8_5|t8_6|t8_7|t9_s3|t10_2|t10_3|t10_4|t10_5|t10_p|t11_3|t11_fresh (S9: the S3 store's chats; S10, in a target/s8 fixture window, never the development chat: t10_2 a close, a reopen and a lid's sleep, t10_3 a VM terminated mid-turn, t10_4 a wall migration or a reopen that moved first, t10_5 a park at a permission prompt, subagents and a move, t10_p the placeholder's picker reopen; S11, in a target/s8 fixture window: t11_3 the panel's suspend, resume and live migrate of the chat, actor=panel, the move's request the panel's nonce, the CLI's twins with the same keys, t11_fresh a chat on the window's own claude from the VM's cache, claude_src:cached, its claude: the row's ext), SINCE=TIME (required, RFC 3339 UTC: only rows from then on, the step's start taken with date -u +%Y-%m-%dT%H:%M:%SZ before the step; SINCE=all reads every row) and WORKSPACE=PATH (optional: the chats' workspace; default this checkout)
	@step='$(call cmdline,STEP)'; case "$$step" in t8_3|t8_4|t8_5|t8_6|t8_7) ;; \
	  t9_s3) ;; \
	  t10_2|t10_3|t10_4|t10_5|t10_p) ;; \
	  t11_3|t11_fresh) ;; \
	  '') echo "test-cursor: STEP is missing: make test-cursor STEP=t8_3 (or t8_4, t8_5, t8_6, t8_7) after that step in Cursor, or STEP=t9_s3 after S9's, or STEP=t10_2 (or t10_3, t10_4, t10_5, t10_p) after S10's, or STEP=t11_3 (or t11_fresh) after S11's"; exit 2 ;; \
	  *) echo "test-cursor: STEP=$$step names no step: one of t8_3, t8_4, t8_5, t8_6, t8_7, t9_s3, t10_2, t10_3, t10_4, t10_5, t10_p, t11_3, t11_fresh"; exit 2 ;; esac
	@test -n '$(call cmdline,SINCE)' || { echo "test-cursor: SINCE is missing: take the step's start (date -u +%Y-%m-%dT%H:%M:%SZ) before the step in Cursor, or pass SINCE=all to read every row"; exit 2; }
	$(LAB_UNSET) AI_ENV_CURSOR_TESTS=1 AI_ENV_CURSOR_STEP=$(call cmdline,STEP) $(if $(call cmdline,SINCE),AI_ENV_CURSOR_SINCE='$(call cmdline,SINCE)' )$(if $(call cmdline,WORKSPACE),AI_ENV_CURSOR_WORKSPACE='$(call cmdline,WORKSPACE)' )$(CARGO) test -p $(PKG) --features bridge --test cursor_live -- --ignored --nocapture --test-threads=1

# S9 (M7): the argv fixtures re-captured from the census (tests/route.rs capture_argv_fixtures_from_the_census, gated):
# for each fixture the newest census row of extension EXT whose argv has the fixture's shape; only argv and
# ext_version are rewritten, route, reason, session and sanitised stay hand-owned (the KAT stays a real check). EXT
# counts only on the command line; a missing, empty or malformed one stops before cargo. Reads the census, no AWS.
argv-fixtures: ## S9 (M7): rewrite argv and ext_version of tests/fixtures/argv/*.json from the census rows of extension EXT (EXT=N.N.N, required, such as 2.1.302: each fixture takes the newest row of its shape at that version; route, reason, session and sanitised stay hand-owned), printing the fixtures found, kept (wire::argv::KEPT_FIXTURES: shapes the extension makes no more, left as they are) and missing (a row of S9's census, its thinking budget masked, counts for none) (part B: B7, after the Cursor checklist)
	@ext='$(call cmdline,EXT)'; case "$$ext" in '') echo "argv-fixtures: EXT is missing: make argv-fixtures EXT=2.1.302 (the extension version whose census rows to take)"; exit 2 ;; esac; \
	  printf '%s\n' "$$ext" | grep -Eqx '[0-9]+\.[0-9]+\.[0-9]+' || { echo "argv-fixtures: EXT=$$ext is not N.N.N (such as 2.1.302)"; exit 2; }
	$(LAB_UNSET) AI_ENV_ARGV_CAPTURE=1 AI_ENV_ARGV_EXT='$(call cmdline,EXT)' $(CARGO) test -p $(PKG) --features bridge --test route -- --ignored --exact capture_argv_fixtures_from_the_census --nocapture --test-threads=1

doc-test: ## The README's and SKILL.md's sh doc-test blocks in their dry forms (tests/readme.rs; also part of make test)
	$(CARGO) test -p $(PKG) --features bridge --test readme

test-aws-readonly: ## Part A live checks, read-only (this identity, eu-central-1): TLS to the MicroVM proxy, managed images, ListMicrovms, GetMicrovm of an unknown id
	$(NO_KEY) $(LAB_UNSET) $(CARGO) test -p $(PKG) --features bridge --test aws --no-run
	$(LAB_UNSET) AI_ENV_AWS_TESTS=1 $(CARGO) test -p $(PKG) --features bridge --test aws -- --ignored readonly_ --test-threads=1 --nocapture

s4-smoke: ## T4.1 gate: three `ai-env vm smoke --max-duration 900 --json` passes (live, one Touch ID each); records appended to target/s4/smoke.jsonl
	@mkdir -p target/s4
	@for i in 1 2 3; do \
	  out=$$($(LAB_UNSET) $(AI_ENV) vm smoke --max-duration 900 --json) || { echo "$$out"; echo "s4-smoke: pass $$i failed"; exit 1; }; \
	  printf '%s\n' "$$out" >> target/s4/smoke.jsonl; \
	  grep -q '"backend":"sdk"' <<<"$$out" || { echo "$$out"; echo "s4-smoke: pass $$i did not use the SDK backend"; exit 1; }; \
	  echo "s4-smoke: pass $$i ok"; \
	done; echo "s4-smoke: 3/3 ok (target/s4/smoke.jsonl)"

s5-smoke: ## T5.1 gate: three `ai-env vm smoke --egress vpc --max-duration 900 --json` passes (live, one Touch ID each; backend sdk and egress_ok true: the VM echoed exactly the connector); records appended to target/s5/smoke.jsonl
	@mkdir -p target/s5
	@for i in 1 2 3; do \
	  out=$$($(LAB_UNSET) $(AI_ENV) vm smoke --egress vpc --max-duration 900 --json) || { echo "$$out"; echo "s5-smoke: pass $$i failed"; exit 1; }; \
	  printf '%s\n' "$$out" >> target/s5/smoke.jsonl; \
	  grep -q '"backend":"sdk"' <<<"$$out" || { echo "$$out"; echo "s5-smoke: pass $$i did not use the SDK backend"; exit 1; }; \
	  grep -q '"egress_ok":true' <<<"$$out" || { echo "$$out"; echo "s5-smoke: pass $$i: egress_ok is not true (the VM did not echo exactly the connector)"; exit 1; }; \
	  echo "s5-smoke: pass $$i ok"; \
	done; echo "s5-smoke: 3/3 ok (target/s5/smoke.jsonl)"

s6-smoke: ## T6.7 gate: three `ai-env vm smoke --egress vpc --exec --max-duration 900 --json` passes (live, one Touch ID each; backend sdk, egress_ok and exec_ok true: claude --version is the image's pin, id -u is 1000, 401 through the proxy, 6 proxy variables); records appended to target/s6/smoke.jsonl
	@mkdir -p target/s6
	@for i in 1 2 3; do \
	  out=$$($(LAB_UNSET) $(AI_ENV) vm smoke --egress vpc --exec --max-duration 900 --json) || { echo "$$out"; echo "s6-smoke: pass $$i failed"; exit 1; }; \
	  printf '%s\n' "$$out" >> target/s6/smoke.jsonl; \
	  grep -q '"backend":"sdk"' <<<"$$out" || { echo "$$out"; echo "s6-smoke: pass $$i did not use the SDK backend"; exit 1; }; \
	  grep -q '"egress_ok":true' <<<"$$out" || { echo "$$out"; echo "s6-smoke: pass $$i: egress_ok is not true (the VM did not echo exactly the connector)"; exit 1; }; \
	  grep -q '"exec_ok":true' <<<"$$out" || { echo "$$out"; echo "s6-smoke: pass $$i: exec_ok is not true (claude --version, id -u, the proxy or its variables: see exec_* above)"; exit 1; }; \
	  echo "s6-smoke: pass $$i ok"; \
	done; echo "s6-smoke: 3/3 ok (target/s6/smoke.jsonl)"

s7-smoke: ## T7.4 gate: three `ai-env vm smoke --egress vpc --exec --with-credential --max-duration 900 --json` passes (live; one Touch ID each with a current combined.env): backend sdk, egress_ok, exec_ok and cred_ok true (claude -p 'Reply OK' answered OK through the endpoint and the proxy with the delivered setup-token); records appended to target/s7/smoke.jsonl
	@mkdir -p target/s7
	@for i in 1 2 3; do \
	  out=$$($(LAB_UNSET) $(AI_ENV) vm smoke --egress vpc --exec --with-credential --max-duration 900 --json) || { echo "$$out"; echo "s7-smoke: pass $$i failed"; exit 1; }; \
	  printf '%s\n' "$$out" >> target/s7/smoke.jsonl; \
	  grep -q '"backend":"sdk"' <<<"$$out" || { echo "$$out"; echo "s7-smoke: pass $$i did not use the SDK backend"; exit 1; }; \
	  grep -q '"egress_ok":true' <<<"$$out" || { echo "$$out"; echo "s7-smoke: pass $$i: egress_ok is not true (the VM did not echo exactly the connector)"; exit 1; }; \
	  grep -q '"exec_ok":true' <<<"$$out" || { echo "$$out"; echo "s7-smoke: pass $$i: exec_ok is not true (see exec_problems)"; exit 1; }; \
	  grep -q '"cred_ok":true' <<<"$$out" || { echo "$$out"; echo "s7-smoke: pass $$i: cred_ok is not true (the credentialed claude -p did not answer OK)"; exit 1; }; \
	  echo "s7-smoke: pass $$i ok"; \
	done; echo "s7-smoke: 3/3 ok (target/s7/smoke.jsonl)"

# The live tests may allow github.com for workspace ai-env-test (live_egress_extra_and_removal): on every exit of the
# recipe (success, failure, Ctrl-C) the entry is removed again, a no-op when it is absent, so a killed test never leaves
# github.com allowed for every vpc VM. INT, TERM and HUP are trapped too: bash 3.2 kills itself without running the
# EXIT trap when its foreground child dies of an untrapped SIGINT. A removal that fails fails the target. S8 operators:
# egress allow writes the extras parameter, which only ai-env-deployer may, so the tests run under the deployer's key
# (infra/infra.mk's TIER); the tests and the binary they run are compiled first, outside the runner, without any key
# in their environment (D18: a dependency's build script never sees it), and the run under it finds them built.
# test-egress-run checks the same builds again, still without the key (a no-op after the wrapper's), so one typed by
# hand under a runner compiles nothing with the key either, the removal's operator CLI included.
test-egress: ## (deployer: asks once for its key, from Strongbox; the VMs' Touch IDs) S5 T5.2-T5.4: the live egress tests (#[ignore]d; AI_ENV_AWS_TESTS=1 AI_ENV_EGRESS_TESTS=1; a vpc VM, the proxy, Touch ID), measurements shown; every exit removes the test's github.com entry; a test that skips its proof fails the target
	$(NO_KEY) $(LAB_UNSET) $(CARGO) test -p $(PKG) --features bridge --test aws --no-run
	@$(call NOT_UNDER_I_OR_P,test-egress)
	@$(call TIER,deployer,test-egress) $(MAKE) --no-print-directory test-egress-run

test-egress-run:
	@$(IDENTITY) deployer test-egress
	@$(call NOT_UNDER_I_OR_P,test-egress)
	$(NO_KEY) $(LAB_UNSET) $(CARGO) test -p $(PKG) --features bridge --test aws --no-run
	@$(AI_ENV_BUILD)
	@log=$$(mktemp "$${TMPDIR:-/tmp}/ai-env-test-egress.XXXXXX") || exit 1; \
	  trap 'rm -f "$$log"; echo "test-egress: removing the test allowlist entry (ai-env egress allow ai-env-test github.com --remove)"; $(LAB_UNSET) $(AI_ENV) egress allow ai-env-test github.com --remove || { echo "test-egress: the removal FAILED: github.com may still be allowed for every vpc VM: run ai-env as deployer -- ai-env egress allow ai-env-test github.com --remove"; exit 1; }' EXIT; \
	  trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP; \
	  set -o pipefail; \
	  $(LAB_UNSET) AI_ENV_AWS_TESTS=1 AI_ENV_EGRESS_TESTS=1 $(CARGO) test -p $(PKG) --features bridge --test aws -- --ignored live_egress_ --test-threads=1 --nocapture 2>&1 | tee "$$log" || exit $$?; \
	  if grep -q 'skipped:' "$$log"; then echo "test-egress: a live egress test skipped its proof (its skipped: line above), so this is not a pass"; exit 1; fi

# The systemd case boots the proxy's user-data under a real systemd as PID 1 in a privileged container (Docker Desktop
# allows it); SYSTEMD=0 on the command line leaves it out.
test-proxy: ## S5: the proxy host in Docker (squid of AL2023 pinned by digest, the reload script, user-data; AI_ENV_PROXY_TESTS=1); SYSTEMD=0 skips the privileged systemd boot
	AI_ENV_PROXY_TESTS=1 $(if $(filter 0,$(call cmdline,SYSTEMD)),,AI_ENV_PROXY_SYSTEMD=1 )$(CARGO) test -p $(PKG) --features bridge --test proxy_docker -- --include-ignored --test-threads=1

# The files of its second test have BYTES each, 1 GB without it: 100 MB show the same, since nothing of a file stays.
test-relay-memory: ## What the messenger takes of the relay's memory at most (#[ignore]d: minutes): all its connections with the largest texts, and four files at once; against stand-ins, no AWS. BYTES=100000000 makes the files smaller
	$(if $(call cmdline,BYTES),AI_ENV_TEST_TRANSFER_BYTES='$(call cmdline,BYTES)' )$(CARGO) test --release -p ai-env-relay --test messenger_memory -- --ignored --nocapture --test-threads=1

# PREWARM=1 on the command line adds T8.6's offline half (S8): auth status in remote mode with the prewarm spawning a
# stand-in sibling, against the same world with the prewarm off and against a bare exec of the fake (10 ms each).
perf-wrapper: ## T1.2 overhead: ai-env-claude (release) vs a bare exec of the fake, 100 interleaved runs, median delta <= 10 ms; PREWARM=1 also the prewarm's on auth status (T8.6)
	AI_ENV_PERF_TESTS=1 $(CARGO) test --release -p $(PKG) --features bridge --test wrapper -- --ignored overhead --nocapture --test-threads=1
	$(if $(filter 1,$(call cmdline,PREWARM)),AI_ENV_PERF_TESTS=1 $(CARGO) test --release -p $(PKG) --features bridge --test prewarm -- --ignored overhead --nocapture --test-threads=1)

# The build never sees an operator key (D18): part B0 runs make install in the account root's terminal, its key there.
install: ## cargo install both bins (ai-env + ai-env-claude) into $(INSTALL_ROOT)/bin with the committed Cargo.lock; asserts one version; the signer of agent tokens beside them, once make agent-signer built it
	$(NO_KEY) $(CARGO) install --path crates/$(PKG) --locked --root "$(INSTALL_ROOT)"
	@a=$$("$(INSTALL_ROOT)/bin/ai-env" --version); b=$$("$(INSTALL_ROOT)/bin/ai-env-claude" --version); echo "$$a / $$b"; \
	  test "$${a##* }" = "$${b##* }" || { echo "install: version skew between the two bins"; exit 1; }
	@case ":$$PATH:" in *":$(INSTALL_ROOT)/bin:"*) ;; *) echo "note: $(INSTALL_ROOT)/bin is not on PATH";; esac
	@test ! -f $(AGENT_SIGNER) || { h="$(INSTALL_ROOT)/bin/$(notdir $(AGENT_SIGNER))"; cp $(AGENT_SIGNER) "$$h.new" && chmod 755 "$$h.new" && mv -f "$$h.new" "$$h" && echo "installed $$h"; }

# Daily (go-live W1): `make start` once a day, `make stop`, `make status`, all through the INSTALLED ai-env (what `make
# install` put there), never $(AI_ENV), which is `cargo run` of this tree and honours the lab knobs of a debug build.
# Their children see no operator key, marker or passphrase ($(NO_KEY)), no lab knob ($(LAB_UNSET)) and no other AWS_*
# name of this shell (DAILY_AWS_UNSET: AWS_PROFILE, AWS_CONFIG_FILE, ...): the agent's Touch ID and the egress check's ops
# Touch ID are their own. Double-colon rules, so data/local.mk (below) can append its own lines to each. start runs the
# relay agent detached for 24 h (an agent with 4 h or more left is kept; Touch ID needs this Mac's GUI session, so never
# over ssh), then the egress check when its record is due within 24 h (ops, then the check's own VM). AI_ENV_BIN, another
# binary, counts only from the make command line, as AI_ENV does: one exported in the shell (a test's, a debug build's)
# never replaces the installed one.
ifneq ($(origin AI_ENV_BIN),command line)
override AI_ENV_BIN := $(INSTALL_ROOT)/bin/ai-env
endif
unexport AI_ENV_BIN
DAILY_AWS_UNSET  = $(addprefix -u ,$(sort $(filter AWS_%,$(.VARIABLES))))
DAILY_ENV        = $(NO_KEY) $(LAB_UNSET) env $(DAILY_AWS_UNSET)
DAILY_BIN        = test -x '$(AI_ENV_BIN)' || { echo "$(1): no ai-env at $(AI_ENV_BIN): make install puts it there (or AI_ENV_BIN=<path> on the command line)" >&2; exit 1; }

start:: ## Daily: the relay agent, detached for 24 h (1 Touch ID; one with 4 h or more left is kept), then the egress check when its record is due within 24 h (2 more Touch IDs that day); the installed ai-env, from this Mac's GUI session
	@$(call DAILY_BIN,start)
	@$(DAILY_ENV) '$(AI_ENV_BIN)' relay agent --detach --hours 24
	@$(DAILY_ENV) '$(AI_ENV_BIN)' egress check --if-due 24

stop:: ## Stop the detached relay agent (no Touch ID); the installed ai-env
	@$(call DAILY_BIN,stop)
	@$(DAILY_ENV) '$(AI_ENV_BIN)' relay agent --stop

status:: ## This Mac's relay keys, agent (time left, log) and egress record (no Touch ID, no AWS call); the installed ai-env
	@$(call DAILY_BIN,status)
	@$(DAILY_ENV) '$(AI_ENV_BIN)' relay status --local

# --lambda-dir: cargo-lambda otherwise writes under the cargo target directory (CARGO_TARGET_DIR when set), and the cp
# below would take a stale bootstrap; the old one is removed first, so a build that writes nothing fails at the cp.
# The cross-build runs without any operator key or marker (D18), whoever calls it.
vm-build: ## Cross-build the VM binaries with cargo-lambda (--arm64): the shim (shim feature only) -> image/ai-env, S13's relay client and MCP server -> image/ai-env-relay-client, image/ai-env-relay-mcp; each an aarch64 ELF with glibc <= $(GLIBC_MAX); no getentropy in the shim
	@set -eu; cl="$(CARGO_LAMBDA)"; \
	  ver() { "$$1" lambda --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1; }; \
	  ok() { v=$$(ver "$$1"); test -n "$$v" && test "$$(printf '%s\n%s\n' "$(CARGO_LAMBDA_MIN)" "$$v" | sort -t. -k1,1n -k2,2n -k3,3n | head -1)" = "$(CARGO_LAMBDA_MIN)"; }; \
	  if [ -z "$$cl" ]; then \
	    for c in $$(which -a cargo-lambda 2>/dev/null) "$$HOME/.cargo/bin/cargo-lambda"; do if [ -x "$$c" ] && ok "$$c"; then cl="$$c"; break; fi; done; \
	    test -n "$$cl" || { echo "vm-build: no cargo-lambda >= $(CARGO_LAMBDA_MIN) on PATH or in ~/.cargo/bin; found:"; \
	      for c in $$(which -a cargo-lambda 2>/dev/null) "$$HOME/.cargo/bin/cargo-lambda"; do test -x "$$c" && echo "  $$c $$(ver "$$c")"; done; \
	      echo "  cargo install cargo-lambda --locked --version $(CARGO_LAMBDA_MIN)   (or: make vm-build CARGO_LAMBDA=/path/to/cargo-lambda)"; exit 1; }; \
	  else ok "$$cl" || { echo "vm-build: $$cl $$(ver "$$cl") < $(CARGO_LAMBDA_MIN): arm64 link fails on rustc 1.9x"; exit 1; }; fi; \
	  echo "vm-build: using $$cl $$(ver "$$cl")"; \
	  rustup +$(TOOLCHAIN) target list --installed | grep -qx '$(TARGET)' || { echo "missing target: rustup target add $(TARGET) --toolchain $(TOOLCHAIN)"; exit 1; }; \
	  test -x $(LLVM_BIN)/llvm-nm -a -x $(LLVM_BIN)/llvm-objdump || { echo "vm-build: $(LLVM_BIN)/llvm-nm or llvm-objdump missing (brew install llvm, or set LLVM_BIN)"; exit 1; }; \
	  rm -f $(foreach b,$(VM_BINS),target/lambda/$(b)/bootstrap); \
	  ulimit -n 10240; $(NO_KEY) RUSTUP_TOOLCHAIN=$(TOOLCHAIN) "$$cl" lambda build --release --arm64 --lambda-dir target/lambda -p $(PKG) --bin ai-env --no-default-features --features shim; \
	  for b in ai-env-relay-client ai-env-relay-mcp; do \
	    $(NO_KEY) RUSTUP_TOOLCHAIN=$(TOOLCHAIN) "$$cl" lambda build --release --arm64 --lambda-dir target/lambda -p $(RELAY_PKG) --bin "$$b"; \
	  done
	mkdir -p image
	@for b in $(VM_BINS); do cp "target/lambda/$$b/bootstrap" "image/$$b" || exit 1; \
	  file "image/$$b" | grep -q 'ELF 64-bit.*aarch64' || { file "image/$$b"; echo "vm-build: image/$$b is not an aarch64 ELF"; exit 1; }; \
	  max=$$($(LLVM_BIN)/llvm-objdump -T "image/$$b" | grep -o 'GLIBC_2\.[0-9]*' | sort -u -t. -k2,2n | tail -1); \
	  echo "vm-build: image/$$b max glibc symbol version $$max"; \
	  test "$${max#GLIBC_2.}" -le $(subst 2.,,$(GLIBC_MAX)) || { echo "vm-build: image/$$b exceeds the glibc ceiling ($$max > GLIBC_$(GLIBC_MAX))"; exit 1; }; done
	@n=$$($(LLVM_BIN)/llvm-nm -D image/ai-env | grep -cE ' getentropy(@|$$)' || true); \
	  echo "vm-build: getentropy references $$n"; \
	  test "$$n" -eq 0 || { echo "vm-build: $$n getentropy reference(s) — a glibc 2.25 symbol"; exit 1; }
	@ls -l $(addprefix image/,$(VM_BINS))

vm-run: ## Run the cross-built shim binary inside the AL2023 arm64 base image (docker) with ARGS, e.g. ARGS='--version'
	docker run --rm --platform linux/arm64 --entrypoint /b/ai-env -v "$(CURDIR)/image:/b:ro" $(BASE_IMAGE) $(ARGS)

check-features: ## T0.2b: no AWS/TLS crates in the shim graph; tungstenite/hyper/axum once; no ring on the Mac side; S13: no gRPC or relay crate in the shim graph, tonic only in the relay crates; the relay client on rustls and aws-lc-rs with none of the Mac's stacks
	$(CARGO) tree -p $(PKG) -e normal --no-default-features --features shim --target $(TARGET) --prefix none >/dev/null
	@out=$$($(CARGO) tree -p $(PKG) -e normal --no-default-features --features shim --target $(TARGET) --prefix none | sort -u | grep -E '^(aws-|rustls|reqwest|hyper-rustls|aws-lc|ring |webpki-roots|security-framework|tonic|prost|h2 |tokio-rustls|ai-env-relay)'); \
	  test -z "$$out" || { echo "forbidden crates in the shim graph:"; echo "$$out"; exit 1; }
	@out=$$($(CARGO) tree -p $(PKG) -e normal -d --depth 0 | grep -E '^(tokio-tungstenite|tungstenite|hyper|axum) '); \
	  test -z "$$out" || { echo "duplicate crates:"; echo "$$out"; exit 1; }
	@out=$$($(CARGO) tree -p $(PKG) -e normal --prefix none | sort -u | grep -E '^ring '); \
	  test -z "$$out" || { echo "ring in the Mac graph (aws-lc-rs must be the only provider):"; echo "$$out"; exit 1; }
	@out=$$($(CARGO) tree -p $(PKG) -e normal,features -i tonic --prefix none 2>/dev/null | grep -E 'tonic feature "(tls-|_tls-any|transport|default|channel|server|router)'); \
	  test -z "$$out" || { echo "S13: tonic beyond codegen in ai-env-cli's graph (the Mac holds the protocol's types, never a gRPC transport):"; echo "$$out"; exit 1; }
	@! $(CARGO) tree -p $(PKG) -e features -i ai-env-worker -e no-dev --prefix none 2>/dev/null | grep -q 'ai-env-worker feature "runtime"' || { echo "S13: ai-env-cli enables ai-env-worker/runtime (the Mac takes the shared formats only)"; exit 1; }
	@out=$$($(CARGO) tree -p ai-env-source -e normal --features testkit --prefix none | sort -u | grep -E '^(tonic|prost|h2 |hyper|tower|axum|rustls|tokio-rustls|aws-|ring |webpki-roots|reqwest|async-trait)'); \
	  test -z "$$out" || { echo "S13: ai-env-source holds a gRPC, HTTP, TLS or AWS crate:"; echo "$$out"; exit 1; }
	@out=$$($(CARGO) tree -p ai-env-relay-proto -e normal --prefix none | sort -u | grep -E '^(h2 |hyper|tower |axum|rustls|tokio-rustls|aws-|ring |webpki-roots|socket2)'); \
	  test -z "$$out" || { echo "S13: ai-env-relay-proto holds a transport crate (codegen only):"; echo "$$out"; exit 1; }
	@for p in $(RELAY_PINNED); do for t in "" "--target $(TARGET)"; do out=$$($(CARGO) tree -p $$p -e normal $$t --prefix none | sort -u | grep -E '^(ring |webpki-roots|rustls-native-certs|security-framework|openssl|aws-config|aws-sdk-|aws-smithy-)'); \
	  test -z "$$out" || { echo "S13: $$p must trust the pinned relay CA alone (no public root store, no ring, no AWS SDK) $$t:"; echo "$$out"; exit 1; }; done; done
	@for p in $(RELAY_CRATES); do out=$$($(CARGO) tree -p $$p -e normal,features -i tonic --prefix none 2>/dev/null | grep -E 'tonic feature "(tls-|_tls-any|transport|default)'); \
	  test -z "$$out" || { echo "S13: $$p enables a tonic TLS, transport or default feature (TLS is the custom rustls config):"; echo "$$out"; exit 1; }; done
	@for p in ai-env-worker ai-env-relay; do out=$$($(CARGO) tree -p $$p -e normal -d --depth 0 | grep -E '^(tonic|prost|h2|hyper|axum|rustls|tokio-rustls) '); \
	  test -z "$$out" || { echo "S13: duplicate crates in $$p:"; echo "$$out"; exit 1; }; done
	@for t in "" "--target $(TARGET)"; do out=$$($(CARGO) tree -p ai-env-relay -e normal $$t --prefix none | sort -u | grep -E '^ring '); \
	  test -z "$$out" || { echo "S13: ring in the relay's graph (aws-lc-rs is the only provider) $$t:"; echo "$$out"; exit 1; }; done
	@out=$$($(CARGO) tree -p ai-env-relay -e normal,features --target $(TARGET) -i rustls --prefix none 2>/dev/null | grep -E 'rustls feature "tls12"'); \
	  test -z "$$out" || { echo "S13: rustls tls12 in the relay's graph (its faces are TLS 1.3 only, R-3):"; echo "$$out"; exit 1; }
	@out=$$($(CARGO) tree -p $(RELAY_PKG) -e normal --target $(TARGET) --prefix none | sort -u | grep -E '^(aws-config|aws-sdk-|aws-smithy-|reqwest |hyper-rustls |ring |webpki-roots |rustls-native-certs |openssl|native-tls |security-framework|tokio-tungstenite |tungstenite |axum |ai-env-cli )'); \
	  test -z "$$out" || { echo "forbidden crates in the relay client graph:"; echo "$$out"; exit 1; }
	@out=$$($(CARGO) tree -p $(RELAY_PKG) -e normal --target $(TARGET) --prefix none | sort -u); \
	  for c in rustls aws-lc-rs tonic tokio-rustls ai-env-relay-proto; do grep -qE "^$$c v" <<<"$$out" || { echo "the relay client graph lacks $$c"; exit 1; }; done
	@out=$$($(CARGO) tree -p $(RELAY_PKG) -e normal --target $(TARGET) -d --depth 0 | grep -E '^(hyper|h2|rustls|tokio|tonic|prost|tokio-rustls|aws-lc-rs) '); \
	  test -z "$$out" || { echo "duplicate crates in the relay client graph:"; echo "$$out"; exit 1; }
	@echo "check-features: ok"

check-deps: ## Unused-dependency scan (cargo machete) of ai-env-cli and the relay crates; stage pins declared ahead of their code are allowlisted in each Cargo.toml
	@command -v cargo-machete >/dev/null || { echo "cargo install cargo-machete --locked"; exit 1; }
	cargo machete crates/$(PKG) $(addprefix crates/,$(RELAY_CRATES))
	cargo machete crates/$(RELAY_PKG)

check-advisories: ## E.2: RustSec advisories over the workspace's lock (cargo deny, deny.toml); an unreachable database falls back to the cached copy, else the check is skipped with a note
	@command -v cargo-deny >/dev/null || { echo "cargo install cargo-deny --locked"; exit 1; }
	@if cargo deny fetch db >/dev/null 2>&1; then cargo deny --workspace check advisories; \
	elif ls -d "$$HOME"/.cargo/advisory-dbs/advisory-db-* >/dev/null 2>&1; then echo "check-advisories: the RustSec database could not be fetched: checking against the cached copy"; cargo deny --offline --workspace check advisories; \
	else echo "check-advisories: skipped: the RustSec database could not be fetched and none is cached"; fi

# The crates of the two lock files, through scripts/ci/crates.py (its --help holds the rules), whose `cargo update` is
# $(TOOLCHAIN)'s: the age filter needs cargo 1.100. Each lock goes with its cargo-deny policy: the workspace's, which
# update moves, and the generator's, which is only checked, because its crates decide the committed relay bindings
# (relay-proto-check). Never templates/worker: it ships no lock, and crates.py would take the workspace's for it.
CRATES_ALLOWED := scripts/ci/allowed-crates.toml
CRATES_ROOT    := deny.toml:Cargo.toml
CRATES_TOOLS   := tools/deny.toml:tools/relay-protogen/Cargo.toml
CRATES_ARGS    := --frozen-pair $(CRATES_TOOLS) $(CRATES_ALLOWED) $(CRATES_ROOT)
CRATES_PY       = RUSTUP_TOOLCHAIN=$(TOOLCHAIN) python3 -I scripts/ci/crates.py
DENY_CHECK     := --all-features --locked check -D advisory-ignore-allowed-dependent-missing -D advisory-withdrawn advisories bans licenses sources
NEED_PYTHON     = python3 -I -c 'import tomllib' 2>/dev/null || { v=$$(python3 --version 2>/dev/null); echo "$(1): needs python3 3.11 or newer on PATH (found $${v:-none}): brew install python3"; exit 1; }
NEED_CARGO_DENY = command -v "$${CARGO_DENY:-cargo-deny}" >/dev/null || { echo "$(1): needs cargo-deny: cargo install cargo-deny --version 0.22.3 --locked"; exit 1; }

update: ## Move every crate of the workspace to its newest compatible version that is at least 7 days old, a security fix at once; the generator's lock is checked, never moved. Changes Cargo.lock, scripts/ci/allowed-crates.toml and the ignores of the two deny.toml, all or none: test, review, commit
	@$(call NEED_PYTHON,update)
	@$(call NEED_CARGO_DENY,update)
	$(CRATES_PY) update --edit-policies $(CRATES_ARGS)

# The switches reach crates.py through the environment, under other names (above: their own are not exported), so a
# quote, a $ or a backquote in a REASON stays text.
allow: export ALLOW_FRESH      := $(call typed,FRESH)
allow: export ALLOW_VULNERABLE := $(call typed,VULNERABLE)
allow: export ALLOW_REASON     := $(call typed,REASON)
allow: ## Record an exception for one exact crate version: FRESH=name@1.2.3 (until it is 7 days old) or VULNERABLE=name@1.2.3 (30 days, its advisory ignored in the policy as long), with REASON='why'. Changes scripts/ci/allowed-crates.toml and the policies; without a switch it prints what is allowed
	@$(call NEED_PYTHON,allow)
	@$(CRATES_PY) allow --fresh="$$ALLOW_FRESH" --vulnerable="$$ALLOW_VULNERABLE" --reason="$$ALLOW_REASON" --edit-policies $(CRATES_ARGS)

check-crates: ## The check before a release's tag: stops on every crate of the two locks that is younger than 7 days or vulnerable, unless scripts/ci/allowed-crates.toml allows it (reads crates.io and the RustSec database)
	@$(call GATE,check-crates)
	@$(call NEED_PYTHON,check-crates)
	@$(call NEED_CARGO_DENY,check-crates)
	$(CRATES_PY) check $(CRATES_ARGS)

check-deny: ## The dependency policies: deny.toml and tools/deny.toml agree, each ignore with a reason and an end within 30 days (deny-lint.py); cargo-deny passes on the two locks with every feature (advisories, yanked crates, licences, sources other than crates.io); an ignored vulnerability passes only in the exact version that scripts/ci/allowed-crates.toml allows; prints what that file allows
	@$(call NEED_PYTHON,check-deny)
	@$(call NEED_CARGO_DENY,check-deny)
	python3 -I scripts/ci/deny-lint.py --max-days 30 deny.toml tools/deny.toml
	RUSTUP_TOOLCHAIN=$(TOOLCHAIN) sh scripts/ci/run-deny.sh $(subst :, ,$(CRATES_ROOT)) $(DENY_CHECK)
	RUSTUP_TOOLCHAIN=$(TOOLCHAIN) sh scripts/ci/run-deny.sh $(subst :, ,$(CRATES_TOOLS)) $(DENY_CHECK)
	$(CRATES_PY) check --no-age $(CRATES_ARGS)

check-msrv: ## T0.2: ai-env-age builds on $(MSRV_OLD); ai-env-cli refuses (requires rustc 1.94.1); everything builds on $(TOOLCHAIN); S13: the relay's library crates and the relay client build on $(MSRV_OLD) too
	@rustup run $(MSRV_OLD) rustc --version >/dev/null 2>&1 || { echo "toolchain $(MSRV_OLD) not installed: rustup toolchain install $(MSRV_OLD)"; exit 1; }
	cargo +$(MSRV_OLD) build -p ai-env-age
	cargo +$(MSRV_OLD) build $(addprefix -p ,$(RELAY_LIBS))
	cargo +$(MSRV_OLD) build -p ai-env-worker --no-default-features
	cargo +$(MSRV_OLD) build -p ai-env-worker --features journald
	cargo +$(MSRV_OLD) build -p ai-env-source --features testkit
	cargo +$(MSRV_OLD) build -p ai-env-messenger
	cargo +$(MSRV_OLD) build -p $(RELAY_PKG)
	@out=$$(cargo +$(MSRV_OLD) build -p $(PKG) 2>&1); rc=$$?; \
	  test $$rc -ne 0 || { echo "ai-env-cli unexpectedly builds on $(MSRV_OLD)"; exit 1; }; \
	  grep -q 'ai-env-cli@$(WS_VERSION) requires rustc 1.94.1' <<<"$$out" || { echo "$$out"; echo "expected the MSRV refusal"; exit 1; }; \
	  echo "check-msrv: ai-env-cli correctly refused on $(MSRV_OLD)"
	$(CARGO) build --workspace --all-targets
	@head -3 Cargo.lock | grep -q '^version = 4$$' || { echo "Cargo.lock version changed; cargo $(MSRV_OLD) may not read it"; exit 1; }

check-msrv-cli: ## ai-env-cli and ai-env-relay each check on the rust-version that their Cargo.toml declares, with the committed lock
	@for p in $(PKG) ai-env-relay; do \
	  v=$$(sed -n 's/^rust-version = "\([^"]*\)".*/\1/p' crates/$$p/Cargo.toml); test -n "$$v" || { echo "check-msrv-cli: no rust-version in crates/$$p/Cargo.toml"; exit 1; }; \
	  rustup run "$$v" rustc --version >/dev/null 2>&1 || { echo "toolchain $$v not installed: rustup toolchain install $$v"; exit 1; }; \
	  echo "cargo +$$v check -p $$p --locked"; cargo "+$$v" check -p $$p --locked || exit 1; \
	done

relay-proto: ## S13: regenerate crates/ai-env-relay-proto/src/gen from relay.proto (needs protoc on PATH); review the diff before committing
	@command -v protoc >/dev/null || { echo "relay-proto: protoc not on PATH"; exit 1; }
	CARGO_TARGET_DIR=target/relay-protogen $(CARGO) run --locked --manifest-path tools/relay-protogen/Cargo.toml

relay-proto-check: ## S13: the committed relay bindings are exactly what relay.proto generates (needs protoc); phase 4 and every proto amendment
	@command -v protoc >/dev/null || { echo "relay-proto-check: protoc not on PATH"; exit 1; }
	@rm -rf target/relay-proto-check
	CARGO_TARGET_DIR=target/relay-protogen $(CARGO) run --locked --manifest-path tools/relay-protogen/Cargo.toml -- target/relay-proto-check
	@cmp -s crates/ai-env-relay-proto/src/gen/descriptor.bin target/relay-proto-check/descriptor.bin && cmp -s crates/ai-env-relay-proto/src/gen/ai_env.relay.v1.rs target/relay-proto-check/ai_env.relay.v1.rs || { echo "relay-proto-check: the committed bindings differ from relay.proto's (make relay-proto, review, commit)"; exit 1; }
	@echo "relay-proto-check: ok"

# C2SP's cases for ML-DSA-65's verify, pinned by commit and by content.
WYCHEPROOF_COMMIT := 20b256949ea8f21a11375619b1825027ca0668bd
WYCHEPROOF_SHA256 := 1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034
WYCHEPROOF_FILE   := target/wycheproof/mldsa_65_verify_test.json
wycheproof: ## ai-env-worker's ML-DSA-65 verify on C2SP's Wycheproof cases: one public file from GitHub, fetched once at a pinned commit, its SHA-256 checked on every run
	@test -f $(WYCHEPROOF_FILE) || { mkdir -p $(dir $(WYCHEPROOF_FILE)) \
	  && curl -fsSL --proto '=https' --max-time 60 -o $(WYCHEPROOF_FILE).tmp https://raw.githubusercontent.com/C2SP/wycheproof/$(WYCHEPROOF_COMMIT)/testvectors_v1/$(notdir $(WYCHEPROOF_FILE)) \
	  && mv $(WYCHEPROOF_FILE).tmp $(WYCHEPROOF_FILE); } || { echo "wycheproof: the cases could not be fetched"; exit 1; }
	@got=$$( (sha256sum $(WYCHEPROOF_FILE) 2>/dev/null || shasum -a 256 $(WYCHEPROOF_FILE)) | cut -d' ' -f1); \
	  test -n "$$got" || { echo "wycheproof: neither sha256sum nor shasum works here"; exit 1; }; \
	  test "$$got" = $(WYCHEPROOF_SHA256) || { echo "wycheproof: $(WYCHEPROOF_FILE) is not the pinned file: delete it and run again"; exit 1; }
	AI_ENV_WYCHEPROOF="$(CURDIR)/$(WYCHEPROOF_FILE)" $(CARGO) test -p ai-env-worker --test mldsa -- --nocapture

# The Swift helper that signs agent tokens with a key in this Mac's Secure Enclave, which `ai-env relay token` and
# `relay token-key` run beside themselves. Of these targets the smoke alone runs it: it makes a key and asks one Touch ID.
AGENT_SIGNER := target/agent-signer/ai-env-agent-signer
SWIFTC        = $(NO_KEY) xcrun --sdk macosx swiftc -swift-version 6 -target arm64-apple-macos26.0
# ML-DSA-65 in the Secure Enclave is in the SDK of macOS 26 and later.
SWIFT_SDK     = v=$$($(NO_KEY) xcrun --sdk macosx --show-sdk-version 2>/dev/null); test "$${v%%.*}" -ge 26 2>/dev/null || { echo "$@: the macOS SDK here is $${v:-none}: it needs 26 or newer (Xcode 26, chosen with xcode-select -s)"; exit 2; }
agent-signer: ## Build the signer of agent tokens (tools/agent-signer, Swift, needs Xcode 26); make install then puts it beside ai-env
	@$(SWIFT_SDK)
	@rm -f $(AGENT_SIGNER)
	@mkdir -p $(dir $(AGENT_SIGNER))
	$(SWIFTC) -O -o $(AGENT_SIGNER) tools/agent-signer/main.swift
	@codesign --force --sign - $(AGENT_SIGNER) || { rm -f $(AGENT_SIGNER); echo "agent-signer: codesign failed, so nothing was built"; exit 1; }

agent-signer-check: ## Type-check tools/agent-signer; builds and runs nothing
	@$(SWIFT_SDK)
	$(SWIFTC) -typecheck tools/agent-signer/main.swift

agent-signer-smoke: agent-signer ## One Touch ID: the built signer makes a key in this Mac's Secure Enclave and signs two inputs with it, and the signatures verify
	AI_ENV_AGENT_SIGNER="$(CURDIR)/$(AGENT_SIGNER)" $(NO_KEY) $(CARGO) test -p $(PKG) --features bridge --test agent_signer -- --ignored --nocapture

# What it refuses, and what to do instead: python3 -I scripts/ci/guard.py --explain. What may stay: guard-allowed.toml there.
.PHONY: guard test-scripts
no-keys: ## The guard's own tests, then make guard
	python3 -I -B -m unittest discover -s scripts/ci -p test_guard.py
	python3 -I -B scripts/ci/guard.py

guard: ## No secret-looking value, private name, unpinned action or second Rust version in the files that git tracks or would add (scripts/ci/guard.py; the names are in AI_ENV_PRIVATE_NAMES or the gitignored data/ci/private-names.txt)
	python3 -I -B scripts/ci/guard.py

test-scripts: ## The python3 unittests of scripts/ci and infra (test_*.py), no network
	python3 -I -B -m unittest discover -s scripts/ci -p 'test_*.py'
	python3 -I -B -m unittest discover -s infra -p 'test_*.py'

coverage: ## Line coverage of src/wire (S0 exit criterion: >= 90 % per file); needs cargo-llvm-cov
	@command -v cargo-llvm-cov >/dev/null || { echo "cargo install cargo-llvm-cov --locked && rustup component add llvm-tools-preview --toolchain $(TOOLCHAIN)"; exit 1; }
	$(CARGO) llvm-cov -p $(PKG) --features bridge,shim --summary-only --ignore-filename-regex 'src/(bridge|shim|cli|edit|bin|[^/]+\.rs$$)'

fmt: ## ADVISORY rustfmt check (house style is wider than rustfmt; see rustfmt.toml) — never a gate
	@if $(CARGO) fmt --all -- --check >/dev/null 2>&1; then echo "fmt: clean"; else echo "fmt: advisory diffs present ('make fmt-diff' to view); not a gate"; fi

fmt-diff: ## Show the advisory rustfmt diff
	-$(CARGO) fmt --all -- --check

# Forbidden (-F) on top of the warnings: no `allow` in the code can lift these. A lock guard held across an .await stops the
# runtime's threads one by one, and a future that is dropped unread never runs. Never --all-features here: the feature
# lint-negative is made to fail (below).
CLIPPY_LINTS := -D warnings -F clippy::await_holding_invalid_type -F clippy::await_holding_lock -F clippy::await_holding_refcell_ref -F clippy::let_underscore_future -F unused_must_use

clippy: ## clippy -D warnings in every cfg world (bridge+shim, shim-only, shim-only --target $(TARGET), bridge-only, no-feature) + ai-env-age; S13: the relay crates (the worker's shared half alone too, the relay for $(TARGET) too) + the relay client (host and $(TARGET))
	$(CARGO) clippy -p $(PKG) --all-targets --features bridge,shim -- $(CLIPPY_LINTS)
	$(CARGO) clippy -p $(PKG) --all-targets --no-default-features --features shim -- $(CLIPPY_LINTS)
	@rustup +$(TOOLCHAIN) target list --installed | grep -qx '$(TARGET)' || { echo "missing target: rustup target add $(TARGET) --toolchain $(TOOLCHAIN)"; exit 1; }
	$(CARGO) clippy -p $(PKG) --lib --bins --no-default-features --features shim --target $(TARGET) -- $(CLIPPY_LINTS)
	$(CARGO) clippy -p $(PKG) --all-targets --no-default-features --features bridge -- $(CLIPPY_LINTS)
	$(CARGO) clippy -p $(PKG) --all-targets --no-default-features -- $(CLIPPY_LINTS)
	$(CARGO) clippy -p ai-env-age --all-targets -- $(CLIPPY_LINTS)
	$(CARGO) clippy $(addprefix -p ,$(RELAY_CRATES)) --all-targets -- $(CLIPPY_LINTS)
	$(CARGO) clippy -p ai-env-worker --lib --no-default-features -- $(CLIPPY_LINTS)
	$(CARGO) clippy -p ai-env-source --lib -- $(CLIPPY_LINTS)
	@command -v aarch64-linux-gnu-gcc >/dev/null || { echo "clippy: the relay's and the relay client's aws-lc-sys need a cross C compiler for $(TARGET): brew install aarch64-unknown-linux-gnu (it provides aarch64-linux-gnu-gcc)"; exit 1; }
	$(CARGO) clippy -p ai-env-relay --lib --bins --target $(TARGET) -- $(CLIPPY_LINTS)
	$(CARGO) clippy -p $(RELAY_PKG) --all-targets -- $(CLIPPY_LINTS)
	$(CARGO) clippy -p $(RELAY_PKG) --lib --bins --target $(TARGET) -- $(CLIPPY_LINTS)

lint: clippy lint-negative ## clippy + grep guards clippy cannot express (Connector::Plain; no raw `ai-env:` line on the remote path, which speaks through bridge::voice; TLS/WS dialing — every client_async form — confined to $(TLS_ALLOW); a listener only in src/shim, src/bridge/panel and src/bridge/relay/way.rs; every tests/*.rs declared); S13: a Unix listener only in src/bridge/relay/agent.rs; the relay's map-owning modules never await; Peered built only in its tls.rs; every relay test declared; the relay client's TLS config in its tls.rs, its dialing in its dial.rs, its listener in its serve.rs, no TCP listener and no dangerous TLS; an ssh that does not check the host key only in src/bridge/relay/way.rs
	@bad=$$(grep -rn 'Connector::Plain' crates/$(PKG)/src || true); test -z "$$bad" || { echo "$$bad"; echo "lint: Connector::Plain is forbidden"; exit 1; }
	@bad=$$(grep -nE '(eprintln!|eprint!|say|writeln!|write!)\(.*"ai-env: ' crates/$(PKG)/src/bridge/vm/run.rs crates/$(PKG)/src/bridge/vm/lock.rs crates/$(PKG)/src/bridge/agent/credential.rs crates/$(PKG)/src/bridge/creds.rs crates/$(PKG)/src/bridge/remote/*.rs || true); test -z "$$bad" || { echo "$$bad"; echo "lint: the remote path speaks through bridge::voice (no raw ai-env: line in vm/run.rs, vm/lock.rs, agent/credential.rs, creds.rs, remote/)"; exit 1; }
	@bad=$$(grep -rlE 'connect_async|client_async|Connector::Rustls|use_preconfigured_tls|ClientConfig::builder|reqwest::(get|Client(Builder)?::(new|builder|default))\(|use reqwest::[^;]*(Client|get)|aws_smithy_http_client' crates/$(PKG)/src | grep -vE '$(TLS_ALLOW)' || true); \
	  test -z "$$bad" || { echo "$$bad"; echo "lint: TLS/WS/SDK-HTTP dialing must live in $(TLS_ALLOW)"; exit 1; }
	@bad=$$(for f in $$(grep -rlE 'TcpListener::bind|axum::serve' crates/$(PKG)/src | grep -vE '^crates/$(PKG)/src/(shim/|bridge/panel/|bridge/relay/way\.rs$$)'); do \
	  awk -v f="$$f" '/^#\[cfg\((all\()?test/{t=1} t&&/^}/{t=0;next} !t&&/TcpListener::bind|axum::serve/{print f":"FNR": "$$0}' "$$f"; done); \
	  test -z "$$bad" || { echo "$$bad"; echo "lint: a listener (TcpListener::bind, axum::serve) lives only in src/shim, src/bridge/panel and src/bridge/relay/way.rs (test modules aside)"; exit 1; }
	@for f in crates/$(PKG)/tests/*.rs; do n=$$(basename "$$f" .rs); \
	  grep -qE "^name *= *\"$$n\"" crates/$(PKG)/Cargo.toml || { echo "lint: $$f has no [[test]] name = \"$$n\" entry (autotests = false: it would silently never run)"; exit 1; }; done
	@bad=$$(for f in $$(grep -rl 'UnixListener::bind' crates/$(PKG)/src | grep -vE '^crates/$(PKG)/src/bridge/relay/agent\.rs$$'); do \
	  awk -v f="$$f" '/^#\[cfg\((all\()?test/{t=1} t&&/^}/{t=0;next} !t&&/UnixListener::bind/{print f":"FNR": "$$0}' "$$f"; done); \
	  test -z "$$bad" || { echo "$$bad"; echo "lint: a Unix listener lives only in src/bridge/relay/agent.rs (test modules aside)"; exit 1; }
	@bad=$$(grep -nE '(^|[^A-Za-z0-9_])async([^A-Za-z0-9_]|$$)|\.await' crates/ai-env-relay/src/registry.rs crates/ai-env-relay/src/calls.rs crates/ai-env-relay/src/limits.rs || true); \
	  test -z "$$bad" || { echo "$$bad"; echo "lint: the relay's map-owning modules (registry, calls, limits) hold no async and no .await (R-75)"; exit 1; }
	@bad=$$(grep -rn 'Peered::new(' crates/ai-env-relay/src | grep -v '^crates/ai-env-relay/src/tls\.rs:' || true); \
	  test -z "$$bad" || { echo "$$bad"; echo "lint: production builds a Peered only in crates/ai-env-relay/src/tls.rs (R-76)"; exit 1; }
	@for f in crates/ai-env-relay/tests/*.rs; do test -e "$$f" || continue; n=$$(basename "$$f" .rs); \
	  grep -qE "^name *= *\"$$n\"" crates/ai-env-relay/Cargo.toml || { echo "lint: $$f has no [[test]] name = \"$$n\" entry (autotests = false: it would silently never run)"; exit 1; }; done
	@bad=$$(grep -rlE 'ClientConfig::builder|builder_with_provider' crates/$(RELAY_PKG)/src | grep -vE 'src/tls\.rs$$' || true); test -z "$$bad" || { echo "$$bad"; echo "lint: the relay client's TLS config is built in src/tls.rs alone"; exit 1; }
	@bad=$$(grep -rlE 'TcpStream::connect|connect_with_connector' crates/$(RELAY_PKG)/src | grep -vE 'src/dial\.rs$$' || true); test -z "$$bad" || { echo "$$bad"; echo "lint: the relay client dials in src/dial.rs alone"; exit 1; }
	@bad=$$(grep -rlE 'UnixListener::(bind|from_)|UnixSocket::new_stream|(\.|::)listen\(' crates/$(RELAY_PKG)/src | grep -vE 'src/serve\.rs$$' || true); test -z "$$bad" || { echo "$$bad"; echo "lint: the relay client listens in src/serve.rs alone"; exit 1; }
	@bad=$$(grep -rnE 'TcpListener|\.dangerous\(' crates/$(RELAY_PKG)/src || true); test -z "$$bad" || { echo "$$bad"; echo "lint: the relay client opens no TCP listener and no dangerous TLS"; exit 1; }
	@bad=$$(grep -rniE --exclude-dir=target --exclude-dir=node_modules 'StrictHostKeyChecking[ =",]*(no|off|accept-new)' crates image infra scripts templates tools skills README.md | grep -v '^crates/$(PKG)/src/bridge/relay/way\.rs:' || true); \
	  test -z "$$bad" || { echo "$$bad"; echo "lint: an ssh that does not check the host key stands only in src/bridge/relay/way.rs, for the bastion of state/infra.toml (its ssh_args says why)"; exit 1; }
	@echo "lint: ok"

lint-negative: ## T0.5: clippy must REJECT examples/tls_lint_negative.rs with one diagnostic per clippy.toml disallowed-methods entry (proves every path still resolves); S13: and the relay's dashmap example with one per dashmap await-holding entry
	@out=$$($(CARGO) clippy -p $(PKG) --example tls_lint_negative --features lint-negative -- -D warnings 2>&1); rc=$$?; \
	  test $$rc -ne 0 || { echo "$$out"; echo "lint-negative: clippy accepted the disallowed methods — clippy.toml paths are stale"; exit 1; }; \
	  paths=$$(sed -n '/^disallowed-methods/,/^\]/p' clippy.toml | grep -oE 'path *= *"[^"]+"' | sed -E 's/.*"([^"]+)"/\1/'); \
	  n=0; for p in $$paths; do n=$$((n+1)); \
	    grep -qF 'use of a disallowed method `'"$$p"'`' <<<"$$out" || { echo "$$out"; echo "lint-negative: no disallowed-method diagnostic for $$p (stale path in clippy.toml or missing call in the example)"; exit 1; }; done; \
	  test "$$n" -ge 7 || { echo "lint-negative: only $$n disallowed-methods entries parsed from clippy.toml"; exit 1; }; \
	  got=$$(grep -c 'use of a disallowed method' <<<"$$out"); \
	  test "$$got" -eq "$$n" || { echo "$$out"; echo "lint-negative: $$got diagnostics for $$n clippy.toml entries (the example must call each exactly once)"; exit 1; }; \
	  echo "lint-negative: ok (clippy rejected all $$n disallowed methods by full path)"
	@out=$$($(CARGO) clippy -p ai-env-relay --example dashmap_lint_negative --features lint-negative -- -D warnings 2>&1); rc=$$?; \
	  test $$rc -ne 0 || { echo "$$out"; echo "lint-negative: clippy accepted dashmap guards held across .await (R-74: clippy.toml paths are stale)"; exit 1; }; \
	  n=$$(sed -n '/^await-holding-invalid-types/,/^\]/p' clippy.toml | grep -c 'path *= *"dashmap::'); \
	  got=$$(grep -c 'holding a disallowed type across an await point' <<<"$$out"); \
	  { test "$$n" -eq 14 && test "$$got" -eq "$$n"; } || { echo "$$out"; echo "lint-negative: $$got diagnostics for $$n dashmap entries (R-74: fourteen, one each)"; exit 1; }; \
	  echo "lint-negative: ok (clippy rejected all $$n dashmap guards held across .await)"

# ---- S3 image: pin, stage, scan, zip, local build, Docker tests ---------------------

# Fails closed (S11): `ai-env claude manifest` fetches the release key (H2: taken only under wire::pin::RELEASE_KEY_FPR,
# CLAUDE_GPG_FPR's value; a test ties them), the version's manifest.json and its signature (curl with a cleared
# environment) and writes them only when gpgv verifies the signature against that release key alone (GOODSIG and a
# VALIDSIG whose last field, the primary key's fingerprint, is RELEASE_KEY_FPR); no gpg branch, no unverified pin.
# `infra pin --expect-version` refuses a manifest of another version. VMs follow the Cursor bundle's claude with no
# deploy (ai-env claude status): the lock is the image's fallback.
claude-pin: ## Pin Claude Code CLAUDE_VERSION=<v> into image/claude.lock, the image's fallback claude, from its release manifest (gpgv against the release key under wire::pin::RELEASE_KEY_FPR, fail-closed)
	@test -n "$(CLAUDE_VERSION)" || { echo "usage: make claude-pin CLAUDE_VERSION=<version>   (ai-env infra pin --bundle-version prints the installed Cursor bundle; VMs follow it with no deploy: ai-env claude status)"; exit 2; }
	@set -euo pipefail; d="$(IMAGE_OUT)/claude-pin/$(CLAUDE_VERSION)"; mkdir -p "$$d"; rm -f "$$d/manifest.json" "$$d/manifest.json.sig"; \
	  $(AI_ENV) claude manifest $(CLAUDE_VERSION) --out "$$d"; \
	  $(AI_ENV) infra pin --manifest "$$d/manifest.json" --lock "$(IMAGE_DIR)/claude.lock" --expect-version "$(CLAUDE_VERSION)"

# S11 (D2): the claude-facing Docker L2 tests on a claude under test, bind-mounted read-only over the local image's
# /usr/local/bin/claude (tests/docker_exec.rs and tests/shim_docker.rs: claude_under_test, expected_claude). ai-env
# claude admit runs it on a version's Linux build. No AWS, no Touch ID, no key (NO_KEY); its own target dir
# (target/claude-admit: LD-12), never target/debug's matrix.
claude-admit-docker: ## (no AWS, no Touch ID) S11: the claude-facing Docker L2 tests on CLAUDE_BIN, the Linux build of CLAUDE_VERSION (its SHA-256 CLAUDE_SHA256), bind-mounted over the local image's claude: ai-env claude admit runs it
	@test -n "$(CLAUDE_BIN)" && test -n "$(CLAUDE_VERSION)" && test -n "$(CLAUDE_SHA256)" || { echo "usage: make claude-admit-docker CLAUDE_BIN=<absolute path> CLAUDE_VERSION=<version> CLAUDE_SHA256=<sha256>   (ai-env claude admit runs it)"; exit 2; }
	@docker image inspect $(LOCAL_IMAGE) >/dev/null 2>&1 || { echo "claude-admit-docker: $(LOCAL_IMAGE) is missing: make image-build-local"; exit 2; }
	$(NO_KEY) CARGO_TARGET_DIR='$(CURDIR)/target/claude-admit' AI_ENV_DOCKER_TESTS=1 AI_ENV_DOCKER_BASE='$(BASE_IMAGE)' AI_ENV_DOCKER_IMAGE='$(LOCAL_IMAGE)' AI_ENV_DOCKER_SHIM='$(CURDIR)/image/ai-env' \
	  AI_ENV_CLAUDE_UNDER_TEST='$(CLAUDE_BIN)' AI_ENV_CLAUDE_UNDER_TEST_VERSION='$(CLAUDE_VERSION)' AI_ENV_CLAUDE_UNDER_TEST_SHA256='$(CLAUDE_SHA256)' \
	  $(CARGO) test -p $(PKG) --features bridge --test docker_exec --test shim_docker -- --ignored --exact --test-threads=1 --show-output l2_wrapper_remote_session_initializes_the_pinned_claude l2_claude_auth_status_json_is_logged_out_with_no_network l2_claude_version_matches_the_lock
	@$(NO_KEY) CARGO_TARGET_DIR='$(CURDIR)/target/claude-admit' AI_ENV_DOCKER_TESTS=1 AI_ENV_DOCKER_BASE='$(BASE_IMAGE)' AI_ENV_DOCKER_IMAGE='$(LOCAL_IMAGE)' AI_ENV_DOCKER_SHIM='$(CURDIR)/image/ai-env' \
	  AI_ENV_CLAUDE_UNDER_TEST='$(CLAUDE_BIN)' AI_ENV_CLAUDE_UNDER_TEST_VERSION='$(CLAUDE_VERSION)' AI_ENV_CLAUDE_UNDER_TEST_SHA256='$(CLAUDE_SHA256)' \
	  $(CARGO) test -p $(PKG) --features bridge --test shim_docker -- --ignored --exact --test-threads=1 l2_the_pinned_claude_starts_the_relay_mcp_server \
	  || echo "claude-admit-docker: [warn] l2_the_pinned_claude_starts_the_relay_mcp_server failed: this claude may not start the relay's MCP server (recorded, not refused)"

# The tree is staged into $(STAGE).tmp and becomes $(STAGE) only after a clean scan: any failure leaves no $(STAGE)
# (image-build-local refuses) and removes the unscanned copy. A symlink anywhere under $(IMAGE_DIR) stops it before
# anything is copied: a linked directory would pull files from outside under their MANIFEST names (find runs from
# inside the directory, so IMAGE_DIR itself may be a link).
image-stage-scan: ## Stage $(IMAGE_DIR) per its MANIFEST (unlisted files and symlinks stop the build), scan it (exit 9 on any finding), then publish it as $(STAGE)
	@set -euo pipefail; src="$(IMAGE_DIR)"; final="$(STAGE)"; stage="$(STAGE).tmp"; listed="$$stage.listed"; \
	  rm -rf "$$final" "$$stage" "$$listed"; trap 'rm -rf "$$stage" "$$listed"' EXIT; \
	  test -f "$$src/MANIFEST" || { echo "image-stage-scan: $$src/MANIFEST missing"; exit 1; }; \
	  links=$$(cd "$$src" && find . -mindepth 1 -type l | sed 's|^\./||' | LC_ALL=C sort); \
	  test -z "$$links" || { echo "image-stage-scan: symlinks in $$src (copy the files in instead):"; echo "$$links" | sed 's/^/  /'; exit 1; }; \
	  mkdir -p "$$stage"; : > "$$listed"; \
	  while read -r kind path mode rest; do \
	    case "$$kind" in ''|\#*) continue;; esac; \
	    case "$$path" in ''|/*|*..*) echo "image-stage-scan: unsafe path '$$path' in MANIFEST"; exit 1;; esac; \
	    case "$$mode" in 0[0-7][0-7][0-7]) ;; *) echo "image-stage-scan: bad mode '$$mode' for $$path"; exit 1;; esac; \
	    echo "$$path" >> "$$listed"; \
	    if [ "$$kind" = dir ]; then mkdir -p "$$stage/$$path"; chmod "$$mode" "$$stage/$$path"; \
	    elif [ "$$kind" = file ]; then \
	      if [ ! -f "$$src/$$path" ] || [ -L "$$src/$$path" ]; then echo "image-stage-scan: $$src/$$path is missing or not a regular file"; case " $(VM_BINS) " in *" $$path "*) echo "  run: make vm-build";; esac; exit 1; fi; \
	      mkdir -p "$$stage/$$(dirname "$$path")"; cp "$$src/$$path" "$$stage/$$path"; chmod "$$mode" "$$stage/$$path"; \
	    else echo "image-stage-scan: unknown kind '$$kind' in MANIFEST"; exit 1; fi; \
	  done < "$$src/MANIFEST"; \
	  extra=$$( (cd "$$src" && find . -mindepth 1 ! -type d ! -name .DS_Store ! -path ./MANIFEST) | sed 's|^\./||' | LC_ALL=C sort | { grep -vxF -f "$$listed" || test $$? -eq 1; }) || { echo "image-stage-scan: cannot compare $$src with its MANIFEST"; exit 1; }; \
	  rm -f "$$listed"; \
	  test -z "$$extra" || { echo "image-stage-scan: not in $$src/MANIFEST (add it after review, or remove it):"; echo "$$extra" | sed 's/^/  /'; exit 1; }; \
	  echo "image-stage-scan: staged $$src into $$stage"; \
	  $(AI_ENV) infra scan "$$stage" --profile image; \
	  mv "$$stage" "$$final"; echo "image-stage-scan: scanned clean, published as $$final"

# The image's build needs no AWS: its sub-makes and the CLI's version read (a cargo run) never see an operator key or
# the runner's marker (D18), whoever calls it (deploy's wrapper, test-docker, a make typed under a runner).
image-zip: ## vm-build, stage + scan, then a deterministic $(IMAGE_ZIP) and $(IMAGE_JSON) (sha256, S3 key, versions)
	$(NO_KEY) $(MAKE) vm-build
	$(NO_KEY) $(MAKE) image-stage-scan
	@set -euo pipefail; stage="$(STAGE)"; mkdir -p "$(IMAGE_OUT)"; \
	  zip_abs="$$(cd "$(IMAGE_OUT)" && pwd)/$$(basename "$(IMAGE_ZIP)")"; rm -f "$$zip_abs"; \
	  find "$$stage" -exec env TZ=UTC touch -h -t 198001010000 {} +; \
	  (cd "$$stage" && find . -mindepth 1 | sed 's|^\./||' | LC_ALL=C sort | TZ=UTC zip -X -q "$$zip_abs" -@); \
	  sha=$$(shasum -a 256 "$$zip_abs" | cut -d' ' -f1); \
	  claude=$$(sed -n 's/^CLAUDE_VERSION=//p' "$$stage/claude.lock"); \
	  shim=$$($(NO_KEY) $(AI_ENV) --version | awk '{print $$NF}'); \
	  printf '{"zip":"%s","sha256":"%s","key":"ai-env/image-%s.zip","claudeVersion":"%s","shimVersion":"%s"}\n' "$(IMAGE_ZIP)" "$$sha" "$${sha:0:16}" "$$claude" "$$shim" > "$(IMAGE_JSON)"; \
	  ls -l "$$zip_abs"; cat "$(IMAGE_JSON)"

# The build context is a fresh copy with current mtimes: the stage carries the zip's fixed 1980 mtimes, and
# BuildKit's context sync skips a file whose size and mtime are unchanged, so a same-length edit (a new
# claude.lock) would silently reuse the previous content. Layer caching stays content-based.
image-build-local: ## docker build the staged context (as the platform would) into $(LOCAL_IMAGE); downloads the pinned claude
	@test -f "$(STAGE)/Dockerfile" || { echo "image-build-local: run make image-zip first"; exit 1; }
	@set -e; ctx="$(IMAGE_OUT)/docker-context"; rm -rf "$$ctx"; cp -R "$(STAGE)" "$$ctx"; find "$$ctx" -exec touch {} +
	docker build --platform linux/arm64 -t $(LOCAL_IMAGE) "$(IMAGE_OUT)/docker-context"
	@docker image inspect -f 'image-build-local: $(LOCAL_IMAGE) {{.Size}} bytes' $(LOCAL_IMAGE)

image-run-local: ## Run $(LOCAL_IMAGE) with its ports on 127.0.0.1:18080 (app), :19000 (hooks), :19418 (code)
	docker run --rm -it --platform linux/arm64 --name ai-env-agent-local -p 127.0.0.1:18080:8080 -p 127.0.0.1:19000:9000 -p 127.0.0.1:19418:9418 $(LOCAL_IMAGE)

# test-docker needs no AWS: its every step runs without an operator key or the runner's marker (D18), also as the first
# goal of `ai-env as deployer -- make test-docker deploy` or in the root's terminal (B0.3), so neither its builds nor
# Docker nor its tests ever see one.
test-docker: ## T3.1: image-zip + image-build-local, then the opt-in Docker tests (L1 base image + shim, L2 local image, and S6 T6.7: the real `vm exec` on L2 through the fake endpoint); stamps the zip for deploy
	$(NO_KEY) $(MAKE) image-zip
	$(NO_KEY) $(MAKE) image-build-local
	$(NO_KEY) AI_ENV_DOCKER_TESTS=1 AI_ENV_DOCKER_BASE='$(BASE_IMAGE)' AI_ENV_DOCKER_IMAGE='$(LOCAL_IMAGE)' AI_ENV_DOCKER_SHIM='$(CURDIR)/image/ai-env' \
	  $(CARGO) test -p $(PKG) --no-default-features --features shim --test shim_docker -- --ignored --test-threads=1
	$(NO_KEY) AI_ENV_DOCKER_TESTS=1 AI_ENV_DOCKER_BASE='$(BASE_IMAGE)' AI_ENV_DOCKER_IMAGE='$(LOCAL_IMAGE)' AI_ENV_DOCKER_SHIM='$(CURDIR)/image/ai-env' \
	  $(CARGO) test -p $(PKG) --test docker_exec -- --ignored --test-threads=1
	@sha=$$(shasum -a 256 "$(IMAGE_ZIP)" | cut -d' ' -f1); echo "$$sha" > "$(DOCKER_STAMP)"; echo "test-docker: ok, stamped $$sha"

check-base-image: ## (ops: one Touch ID, none under ai-env as) T3.5: the pinned managed base image (baseImage in $(IMAGE_CONFIG)) is AVAILABLE
	@$(BASE_CHECK) || { echo "check-base-image: $(BASE_MISSING)"; exit 1; }
	@$(AI_ENV_BUILD)
	$(AI_ENV) infra base-image --name $(BASE_NAME) --version $(BASE_VERSION)

# P13-P16 (S5, read-only, both phases): the aws CLI's lambda-core (connector-wait and the probe use it), VPC Block
# Public Access off, or the egress VPC (tag Project=ai-env, its CIDR) excluded with allow-egress or allow-bidirectional
# (the proxy reaches the internet through its IGW, which ingress-only blocks as well: only NAT gateway and egress-only
# IGW traffic leaves), room for the egress VPC under the VPC quota, and whether the service-linked role the
# connector's first create makes exists (recorded only). Under
# pipefail no row pipes a tool into `grep -q`: grep stops at the first match and the writer's SIGPIPE would fail it.
# P8 (S8 operators): PHASE=b admits only the stack's deployer, or the account root for the bootstrap or with BREAKGLASS=1
# on the command line (ops.sh identity deployer: its one line is the row; a break-glass row is [-  ], loud but no
# refusal); PHASE=a only says who this shell's own credentials are (the agent's, in its own account). The operator CLI
# P9-P11 run is built first, without any key (D18: the preflight runs under ai-env as, deploy-policies' or typed).
s3-preflight: ## S3/S5 preconditions P1-P16 (PHASE=a: build + read-only checks; PHASE=b: also the deploy ones, P8 the deploy identity: make deploy-policies runs it as the deployer; alone: ai-env as deployer -- make s3-preflight PHASE=b); one row each, exit 1 on any [NO ]
	@$(AI_ENV_BUILD)
	@set -uo pipefail; phase="$(or $(PHASE),a)"; bad=0; \
	  row() { printf '%s %s\n' "$$1" "$$2"; [ "$$1" = "[NO ]" ] && bad=1; true; }; \
	  if out=$$($(SUBMAKE) -s --no-print-directory vm-build-pick 2>&1); then row "[ok ]" "P1 cargo-lambda: $$out"; else row "[NO ]" "P1 cargo-lambda: $$out"; fi; \
	  if targets=$$(rustup +$(TOOLCHAIN) target list --installed) && grep -qx '$(TARGET)' <<<"$$targets" && test -x $(LLVM_BIN)/llvm-nm; then row "[ok ]" "P2 $(TARGET) target, llvm tools"; else row "[NO ]" "P2 rustup target add $(TARGET) --toolchain $(TOOLCHAIN); brew install llvm"; fi; \
	  if v=$$(docker version --format '{{.Server.Version}} {{.Server.Arch}}' 2>/dev/null); then \
	    case "$${v##* }" in \
	    arm64|aarch64) \
	      free=$$(docker run --rm --network none --platform linux/arm64 --entrypoint df $(BASE_IMAGE) -Pk / 2>/dev/null | awk 'NR == 2 { print $$4 }'); \
	      case "$$free" in \
	      ''|*[!0-9]*) row "[NO ]" "P3 docker $$v: cannot measure the free disk inside the Docker VM (docker run $(BASE_IMAGE) df -Pk /)";; \
	      *) if [ "$$free" -ge $(DOCKER_FREE_MIN_KB) ]; then row "[ok ]" "P3 docker $$v, $$((free / 1024)) MiB free in the Docker VM"; \
	         else row "[NO ]" "P3 docker $$v: $$((free / 1024)) MiB free in the Docker VM, need $$(($(DOCKER_FREE_MIN_KB) / 1024)) (docker system prune)"; fi;; \
	      esac;; \
	    *) row "[NO ]" "P3 docker $$v: the server is not arm64 (the image build would be emulated)";; \
	    esac; \
	  else row "[NO ]" "P3 docker is not running"; fi; \
	  if node -e 'const {node, npm} = require("./infra/package.json").engines; const parts = (v) => v.replace(">=", "").split(".").map(Number); const ok = (has, least) => { const a = parts(has), b = parts(least), i = b.findIndex((x, j) => x !== a[j]); return i < 0 || a[i] > b[i]; }; process.exit(ok(process.versions.node, node) && ok(process.argv[1], npm) ? 0 : 1)' "$$(npm --version 2>/dev/null)" 2>/dev/null && command -v npm >/dev/null && command -v zip >/dev/null; then row "[ok ]" "P4 node $$(node --version), npm, zip$$(test -f /opt/homebrew/bin/gpgv || test -f /usr/local/bin/gpgv && echo ', gpgv' || echo ' (no gpgv: make claude-pin and ai-env claude admit fail closed: brew install gnupg)')"; else row "[NO ]" "P4 node >= 24.14.1, npm >= 11.10 (infra/package.json) and zip are required"; fi; \
	  claude=$$(sed -n 's/^CLAUDE_VERSION=//p' image/claude.lock); \
	  for u in "$(CLAUDE_RELEASES)/$$claude/manifest.json" https://public.ecr.aws/v2/ https://cdn.amazonlinux.com/al2023/core/mirrors/latest/aarch64/mirror.list; do \
	    code=$$(curl -sS -o /dev/null -w '%{http_code}' --max-time 10 "$$u" 2>/dev/null || echo 000); \
	    case "$$code" in 2*|3*|401) row "[ok ]" "P5 reachable ($$code) $$u";; *) row "[NO ]" "P5 unreachable ($$code) $$u";; esac; done; \
	  if [ "$$phase" = b ]; then \
	    if stacks=$$(cd infra && pulumi stack ls --json 2>/dev/null) && grep -q '"name": *"$(STACK)"' <<<"$$stacks"; then row "[ok ]" "P6 pulumi stack $(STACK) ($$(pulumi whoami -v 2>/dev/null | sed -n 's/^Backend URL: *//p'))"; else row "[NO ]" "P6 pulumi stack $(STACK) missing: cd infra && pulumi stack init $(STACK)"; fi; fi; \
	  if pulumi plugin ls --json 2>/dev/null | node -e 'const p=JSON.parse(require("fs").readFileSync(0,"utf8"));const has=(n,v)=>p.some(x=>x.name===n&&x.kind==="resource"&&x.version===v);process.exit(has("aws","7.10.0")&&has("aws-native","1.79.0")?0:1)'; then row "[ok ]" "P7 pulumi plugins aws 7.10.0, aws-native 1.79.0"; else row "[NO ]" "P7 pulumi plugin install resource aws 7.10.0; pulumi plugin install resource aws-native 1.79.0"; fi; \
	  if [ "$$phase" = b ]; then \
	    if out=$$($(IDENTITY) deployer 2>&1); then case "$$out" in BREAK-GLASS:*) row "[-  ]" "P8 $$out";; *) row "[ok ]" "P8 deploy identity $$out";; esac; \
	    else row "[NO ]" "P8 deploy identity $$out"; fi; \
	  elif arn=$$(aws sts get-caller-identity --region $(REGION) --query Arn --output text 2>/dev/null); then row "[ok ]" "P8 identity $${arn##*:} (PHASE=a reads only; PHASE=b admits only the stack's deployer)"; \
	  else row "[NO ]" "P8 no AWS credentials (PHASE=a: this shell's own, the agent's; on this Mac: ai-env as ops -- make s3-preflight)"; fi; \
	  if [ "$$phase" = b ]; then \
	    if out=$$($(AI_ENV) creds aws-set --check 2>&1); then row "[ok ]" "P9 runtime-key preconditions"; else row "[-  ]" "P9 runtime-key preconditions not met yet (needed by make runtime-key, not by deploy)"; fi; fi; \
	  if out=$$($(AI_ENV) infra pin --check-bundle --lock image/claude.lock 2>&1); then row "[ok ]" "P10 $$(echo "$$out" | tail -1)"; \
	  else rc=$$?; if [ $$rc -eq 3 ]; then row "[-  ]" "P10 $$(echo "$$out" | tail -1)"; else row "[NO ]" "P10 $$(echo "$$out" | tail -1)"; fi; fi; \
	  if ! $(BASE_CHECK); then row "[NO ]" "P11 $(BASE_MISSING)"; \
	  elif out=$$($(AI_ENV) infra base-image --name $(BASE_NAME) --version $(BASE_VERSION) 2>&1); then row "[ok ]" "P11 $$(echo "$$out" | tail -1)"; else row "[NO ]" "P11 $$(echo "$$out" | tail -1)"; fi; \
	  if [ "$$phase" = b ]; then \
	    zsha=$$(test -f "$(IMAGE_ZIP)" && shasum -a 256 "$(IMAGE_ZIP)" | cut -d' ' -f1); \
	    if [ "$(call cmdline,EXPECT_BUILD_FAILURE)" = 1 ]; then row "[-  ]" "P12 NOT CHECKED: EXPECT_BUILD_FAILURE=1 on the command line (the T3.4 negative): this zip goes on whether or not make test-docker passed for it"; \
	    elif [ -n "$$zsha" ] && [ "$$(cat "$(DOCKER_STAMP)" 2>/dev/null)" = "$$zsha" ]; then row "[ok ]" "P12 make test-docker passed for this zip"; else row "[NO ]" "P12 make test-docker has not passed for the current $(IMAGE_ZIP)"; fi; fi; \
	  if out=$$(aws lambda-core list-network-connectors --region $(REGION) --endpoint-url $(LAMBDA_CORE_URL) --output json 2>&1); then row "[ok ]" "P13 aws lambda-core list-network-connectors answers"; \
	  else case "$$out" in \
	    *"Invalid choice"*) row "[NO ]" "P13 this aws CLI has no lambda-core service (botocore lambda-core/2026-04-30): update it";; \
	    *) row "[NO ]" "P13 aws lambda-core list-network-connectors failed: $$(grep -m1 -i error <<<"$$out" | cut -c1-160)";; \
	  esac; fi; \
	  if m=$$(aws ec2 describe-vpc-block-public-access-options --region $(REGION) --endpoint-url $(EC2_URL) --query VpcBlockPublicAccessOptions.InternetGatewayBlockMode --output text 2>/dev/null); then \
	    if [ "$$m" = off ]; then row "[ok ]" "P14 VPC Block Public Access off"; \
	    elif ! vpcs=$$(aws ec2 describe-vpcs --filters Name=tag:Project,Values=ai-env --region $(REGION) --endpoint-url $(EC2_URL) --query 'Vpcs[].[VpcId,CidrBlock]' --output text 2>/dev/null) \
	      || ! ex=$$(aws ec2 describe-vpc-block-public-access-exclusions --region $(REGION) --endpoint-url $(EC2_URL) --query 'VpcBlockPublicAccessExclusions[].[ResourceArn,InternetGatewayExclusionMode,State]' --output text 2>/dev/null); then \
	      row "[NO ]" "P14 VPC Block Public Access is $$m, and its exclusions or the egress VPC cannot be read (ec2 describe-vpc-block-public-access-exclusions, describe-vpcs)"; \
	    else evpc=$$(awk -v c="$(EGRESS_VPC_CIDR)" 'c != "" && $$2 == c { v = $$1 } END { print v }' <<<"$$vpcs"); \
	      if [ -n "$$evpc" ] && awk -v s=":vpc/$$evpc" 'length($$1) >= length(s) && substr($$1, length($$1) - length(s) + 1) == s && ($$2 == "allow-egress" || $$2 == "allow-bidirectional") && ($$3 == "create-complete" || $$3 == "update-complete") { f = 1 } END { exit !f }' <<<"$$ex"; then \
	        row "[ok ]" "P14 VPC Block Public Access is $$m, and the egress VPC $$evpc is excluded (allow-egress or allow-bidirectional)"; \
	      else row "[NO ]" "P14 VPC Block Public Access is $$m: it blocks the proxy's internet gateway (ingress-only lets only NAT gateway and egress-only IGW traffic out): turn it off, or exclude the egress VPC$${evpc:+ $$evpc} (allow-egress; it must exist first)"; fi; \
	    fi; \
	  else row "[NO ]" "P14 cannot read the VPC Block Public Access options (ec2 describe-vpc-block-public-access-options)"; fi; \
	  if vpcs=$$(aws ec2 describe-vpcs --region $(REGION) --endpoint-url $(EC2_URL) --query 'Vpcs[].[VpcId,CidrBlock]' --output text 2>/dev/null); then \
	    n=$$(grep -c . <<<"$$vpcs"); \
	    q=$$(aws service-quotas get-service-quota --service-code vpc --quota-code L-F678F1CE --region $(REGION) --query Quota.Value --output text 2>/dev/null); q=$${q%%.*}; qn=""; \
	    case "$$q" in ''|*[!0-9]*) q=5; qn=" (quota L-F678F1CE unreadable: the default 5)";; esac; \
	    if awk -v c="$(EGRESS_VPC_CIDR)" 'c != "" && $$2 == c { f = 1 } END { exit !f }' <<<"$$vpcs"; then row "[ok ]" "P15 $$n of $$q VPCs$$qn, one of them $(EGRESS_VPC_CIDR) (the egress VPC exists)"; \
	    elif [ "$$n" -lt "$$q" ]; then row "[ok ]" "P15 $$n of $$q VPCs$$qn: room for the egress VPC"; \
	    else row "[NO ]" "P15 $$n of $$q VPCs$$qn: the egress VPC needs one more (delete an unused VPC, or raise quota L-F678F1CE)"; fi; \
	  else row "[NO ]" "P15 cannot count the VPCs (ec2 describe-vpcs)"; fi; \
	  if out=$$(aws iam get-role --role-name AWSServiceRoleForLambda --region $(REGION) --query Role.Arn --output text 2>&1); then row "[ok ]" "P16 AWSServiceRoleForLambda present"; \
	  elif grep -q NoSuchEntity <<<"$$out"; then row "[ok ]" "P16 AWSServiceRoleForLambda absent: the connector's first create makes it (the deploy policy allows iam:CreateServiceLinkedRole for lambda.amazonaws.com)"; \
	  else row "[-  ]" "P16 AWSServiceRoleForLambda not determined (iam get-role: $$(tail -1 <<<"$$out" | cut -c1-120))"; fi; \
	  exit $$bad

# Internal: print the cargo-lambda vm-build would use (s3-preflight P1).
vm-build-pick:
	@cl="$(CARGO_LAMBDA)"; ver() { "$$1" lambda --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1; }; \
	  ok() { v=$$(ver "$$1"); test -n "$$v" && test "$$(printf '%s\n%s\n' "$(CARGO_LAMBDA_MIN)" "$$v" | sort -t. -k1,1n -k2,2n -k3,3n | head -1)" = "$(CARGO_LAMBDA_MIN)"; }; \
	  if [ -z "$$cl" ]; then for c in $$(which -a cargo-lambda 2>/dev/null) "$$HOME/.cargo/bin/cargo-lambda"; do if [ -x "$$c" ] && ok "$$c"; then cl="$$c"; break; fi; done; fi; \
	  if [ -n "$$cl" ] && ok "$$cl"; then echo "$$cl $$(ver "$$cl")"; else echo "none >= $(CARGO_LAMBDA_MIN) (cargo install cargo-lambda --locked --version $(CARGO_LAMBDA_MIN))"; exit 1; fi

# gates runs the tree's ai-env (cargo run, whatever AI_ENV says), built first without any key (D18: under ai-env as
# ops, the run's compile would otherwise see the key).
gates: ## (ops: one Touch ID, none under ai-env as; G7 simulates the deployer) Run the G1–G8 pre-code gates via `ai-env gates` (writes plans/gates.md); GATES_ARGS='--only G1,G3' re-measures a subset without writing
	@$(NO_KEY) $(CARGO) build -q -p $(PKG) --bin ai-env
	$(CARGO) run -q -p $(PKG) --bin ai-env -- gates $(GATES_ARGS)

# S8 acceptance (plans/v6-microvm-bridge.md §6, the S8 subset), live on this Mac: the pair `make install` put in
# ACCEPT_BIN (a relative one is taken from this directory), as Cursor runs it, against this Mac's bridge root. Each
# step is one recipe line of acceptance-run, so each negative is its own one-liner: its shell drops the lab knobs and
# the wrapper's own switches (the kill switch, the mode, the VM pin, the mirror root), works in a directory of its own
# under ACCEPT_DIR, removes it on every exit (ACCEPT_DIR too once empty, target/s8 too when the run made it) and stops
# the target with one "acceptance: STEP: ..." line. The fixture repositories are built at run time with no user
# or system git config (no hook, no signing), the tripwire's key id random. S8 operators: the steps run as ai-env-ops
# (infra/infra.mk's TIER: credentials/ops.env's one Touch ID first, so doctor's AWS rows run); then the two Touch IDs
# of the runtime key come last (vm smoke, vm list). Under make -i a failed step would be ignored, the next ones would
# run (the Touch IDs among them) and the last line would say ok, and under make -p acceptance-run's make, the runner's,
# would print the ops key in its data base: the wrapper's first line is a $(error) that make expands before its runner
# or any step runs, -i or not (on MAKE_SWITCHES; under -k a failed line still ends the recipe), with infra.mk's -p
# refusal after it. The VM's own negatives (a 9418 token used against 8080, curl without the proxy from a VM shell,
# ai-env vm list inside the VM) are part B's.
ACCEPT_BIN   ?= $(INSTALL_ROOT)/bin
ACCEPT_DIR   := target/s8/acceptance
# A Cursor session's stream-json argv (the stand-in claude only records it).
ACCEPT_ARGV  := --output-format stream-json --verbose --input-format stream-json --permission-prompt-tool stdio --permission-mode default
# One step's shell, $(1) its name: `a` its directory, `ai` and `wrap` the pair (absolute: the steps change directory),
# `bridge` the bridge root; on exit it also removes ACCEPT_DIR once empty, and target/s8 once empty when make found it
# absent (make expands every line of the recipe before the first runs); `fail` says why and exits 1; `repo DIR`
# commits what DIR holds; `standin DIR` writes DIR/claude, which records its pid and argv in DIR/ran and exits 0
# (\043 is the shebang's first character).
ACCEPT_SH     = set -uo pipefail; unset $(LAB_KNOBS) AI_ENV_BRIDGE_LOCAL AI_ENV_BRIDGE_MODE AI_ENV_BRIDGE_VM AI_ENV_BRIDGE_MIRROR_ROOT; \
                a="$(CURDIR)/$(ACCEPT_DIR)/$(1)"; ai="$(if $(filter /%,$(ACCEPT_BIN)),,$(CURDIR)/)$(ACCEPT_BIN)/ai-env"; wrap="$(if $(filter /%,$(ACCEPT_BIN)),,$(CURDIR)/)$(ACCEPT_BIN)/ai-env-claude"; bridge="$(BRIDGE_DIR_SH)"; \
                rm -rf "$$a"; mkdir -p "$$a" || exit 1; \
                trap 'rm -rf "$$a"; rmdir "$(CURDIR)/$(ACCEPT_DIR)" $(if $(wildcard $(dir $(ACCEPT_DIR))),,"$(CURDIR)/$(dir $(ACCEPT_DIR))") 2>/dev/null; true' EXIT; trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP; \
                fail() { echo "acceptance: $(1): $$*"; exit 1; }; \
                git_() { env GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -c user.name=ai-env-acceptance -c user.email=acceptance@ai-env.invalid "$$@"; }; \
                repo() { git_ init -q -b main "$$1" && git_ -C "$$1" add -A && git_ -C "$$1" commit -q -m fixture; }; \
                standin() { printf '\043!/bin/sh\necho "$$$$ $$*" > "%s/ran"\nexit 0\n' "$$1" > "$$1/claude" && chmod 755 "$$1/claude"; };

acceptance: ## (ops: one Touch ID first, then the smoke's two) S8 acceptance, live (v6 §6, the S8 subset; part B, after make install: the installed pair, or ACCEPT_BIN=DIR): [workspaces].roots must hold target/s8, checked first; doctor exits 0 in eu-central-1 (its AWS rows as ai-env-ops), ai-env and ai-env-claude are one version, creds status; then the negatives, each its own line: (a) a remote-mode session outside the roots execs the stand-in claude (census route local, reason outside_roots), (b) an AKIA-shaped value in a tracked file and (c) a committed bypassPermissions each make box seed --dry-run exit 9 naming it, (d) no egress connector: the remote wrapper refuses at the precheck, exit 9 (no Touch ID, no unseal row; it asks for vpc egress whatever [egress].require says), and on its line (h) [egress].require = true: vm run without --egress exits 9 from its plan, before any Touch ID or AWS call (a scratch bridge.toml in the step's directory names no connector, and an image of the example account), (e) AI_ENV_BRIDGE_LOCAL=1 execs the stand-in with no census row, (f) AWS_REGION=eu-west-3 leaves eu-central-1, (g) ai-env alone: doctor [NO ] exit 1, wrapper install exit 5; last vm smoke --max-duration 900, then vm list holds none of its VM: the runtime key's two Touch IDs, nothing between the ops key's and them needs one; a VM's own negatives (a 9418 token on 8080, curl without the proxy, ai-env vm list in the VM) are part B's; target/s8/acceptance removed on every exit (target/s8 too when the run made it); refused under make -i or -p
	@$(if $(findstring i,$(MAKE_SWITCHES)),$(error acceptance: not under make -i (a failed step would be ignored: the next ones would run and the last line say ok): run make acceptance without it))$(call NOT_UNDER_P,acceptance)
	@$(call TIER,ops,acceptance) $(MAKE) --no-print-directory acceptance-run

acceptance-run:
	@$(if $(findstring i,$(MAKE_SWITCHES)),$(error acceptance: not under make -i (a failed step would be ignored: the next ones would run and the last line say ok): run make acceptance without it))$(call NOT_UNDER_P,acceptance)
	@$(call ACCEPT_SH,roots) test -x "$$ai" && test -x "$$wrap" || fail "no ai-env and ai-env-claude in $(ACCEPT_BIN): make install first (or ACCEPT_BIN=DIR)"; \
	  printf 'acceptance fixture\n' > "$$a/README.md"; repo "$$a" > /dev/null || fail "git could not make the fixture repository $$a"; \
	  out=$$("$$ai" box seed "$$a" --dry-run 2>&1); rc=$$?; \
	  if [ $$rc -ne 0 ]; then cfg="$${AI_ENV_BRIDGE_CONFIG:-$$bridge/bridge.toml}"; printf '%s\n' "$$out"; \
	    fail "box seed --dry-run of a clean fixture exited $$rc: [workspaces].roots of $$cfg must hold target/s8 (part B, P0); its roots: $$(awk '/^[[:space:]]*roots[[:space:]]*=/ { p = 1 } p { printf "%s ", $$0 } p && /]/ { exit }' "$$cfg" 2>/dev/null)"; fi; \
	  echo "acceptance: roots: ok (box seed --dry-run plans a fixture under $(ACCEPT_DIR): no AWS call, no Touch ID)"
	@$(call ACCEPT_SH,doctor) out=$$("$$ai" doctor 2>&1); rc=$$?; printf '%s\n' "$$out"; \
	  test $$rc -eq 0 || fail "ai-env doctor exited $$rc (its rows above)"; \
	  grep -qF 'region eu-central-1 (pinned in code)' <<<"$$out" || fail "doctor shows no effective region eu-central-1"; \
	  echo "acceptance: doctor: ok (exit 0, region eu-central-1)"
	@$(call ACCEPT_SH,version) v1=$$("$$ai" --version) && v2=$$("$$wrap" --version) || fail "--version failed"; \
	  test "$${v1##* }" = "$${v2##* }" || fail "version skew: $$v1, $$v2 (make install)"; \
	  echo "acceptance: version: ok ($$v1, $$v2)"
	@$(call ACCEPT_SH,creds) out=$$("$$ai" creds status 2>&1); rc=$$?; printf '%s\n' "$$out"; \
	  test $$rc -eq 0 || fail "ai-env creds status exited $$rc"; \
	  grep -qF 'setup-token.env: sealed' <<<"$$out" || fail "no sealed setup-token (ai-env creds setup-token)"; \
	  ! grep -qF '[NO ]' <<<"$$out" || fail "a [NO ] row above"; \
	  echo "acceptance: creds: ok (the setup-token sealed; no Touch ID)"
	@$(call ACCEPT_SH,outside-roots) standin "$$a" || fail "cannot write the stand-in claude"; \
	  (cd / && exec env AI_ENV_BRIDGE_MODE=remote "$$wrap" "$$a/claude" $(ACCEPT_ARGV)) < /dev/null > "$$a/out" 2>&1 & pid=$$!; wait $$pid; rc=$$?; \
	  test $$rc -eq 0 || fail "ai-env-claude exited $$rc: $$(cat "$$a/out")"; \
	  test "$$(cat "$$a/ran" 2>/dev/null)" = "$$pid $(ACCEPT_ARGV)" || fail "the stand-in claude did not run in place of ai-env-claude (pid $$pid) with the session's argv"; \
	  rows=$$("$$ai" wrapper census --json) || fail "ai-env wrapper census failed"; row=$$(grep -F "\"pid\":$$pid," <<<"$$rows" | tail -1); \
	  grep -qF '"route":"local"' <<<"$$row" && grep -qF '"reason":"outside_roots"' <<<"$$row" || fail "the census row of pid $$pid is not route local, reason outside_roots: $${row:-none}"; \
	  echo "acceptance: outside-roots: ok (a remote-mode session from / exec'd the stand-in claude; census route local, reason outside_roots)"
	@$(call ACCEPT_SH,planted-key) key=AKIA$$(openssl rand -hex 8 | tr 0-9a-f A-P); printf 'aws_access_key_id = %s\n' "$$key" > "$$a/deploy.conf"; \
	  repo "$$a" > /dev/null || fail "git could not make the fixture repository $$a"; \
	  out=$$("$$ai" box seed "$$a" --dry-run 2>&1); rc=$$?; \
	  ! grep -qF "$${key#AKIA}" <<<"$$out" || fail "box seed --dry-run shows the planted value"; \
	  test $$rc -eq 9 || fail "box seed --dry-run exited $$rc, not 9: $$out"; \
	  grep -qF 'HEAD:deploy.conf' <<<"$$out" && grep -qF 'rule aws-access-key-id' <<<"$$out" || fail "the refusal names neither HEAD:deploy.conf nor its rule: $$out"; \
	  echo "acceptance: planted-key: ok (exit 9 naming HEAD:deploy.conf and its rule, never the value)"
	@$(call ACCEPT_SH,bypass-settings) mkdir -p "$$a/.claude"; printf '{"permissions": {"defaultMode": "bypassPermissions"}}\n' > "$$a/.claude/settings.json"; \
	  repo "$$a" > /dev/null || fail "git could not make the fixture repository $$a"; \
	  out=$$("$$ai" box seed "$$a" --dry-run 2>&1); rc=$$?; \
	  test $$rc -eq 9 || fail "box seed --dry-run exited $$rc, not 9: $$out"; \
	  grep -qF 'HEAD:.claude/settings.json' <<<"$$out" && grep -qF 'key permissions.defaultMode' <<<"$$out" || fail "the refusal names neither HEAD:.claude/settings.json nor its key permissions.defaultMode: $$out"; \
	  echo "acceptance: bypass-settings: ok (exit 9 naming the key permissions.defaultMode)"
	@$(call ACCEPT_SH,egress-required) cfg="$${AI_ENV_BRIDGE_CONFIG:-$$bridge/bridge.toml}"; test -f "$$cfg" || fail "no bridge.toml at $$cfg"; \
	  sed -E '/^[[:space:]]*["'\'']?(egress_connector_arn|require)["'\'']?[[:space:]]*=/d' "$$cfg" > "$$a/bridge.toml" || fail "cannot copy $$cfg"; \
	  body=$$(sed 's/#.*//' "$$a/bridge.toml"); ! grep -qE 'egress_connector_arn|(^|[^A-Za-z0-9_])require[[:space:]]*=' <<<"$$body" || fail "the copy of $$cfg still names egress_connector_arn or require (a form this copy does not edit): nothing was run"; \
	  mkdir -p "$$a/repo"; printf 'acceptance fixture\n' > "$$a/repo/README.md"; repo "$$a/repo" > /dev/null || fail "git could not make the fixture repository $$a/repo"; \
	  standin "$$a" || fail "cannot write the stand-in claude"; seen=$$(wc -l 2>/dev/null < "$$bridge/audit.jsonl" || echo 0); \
	  (cd "$$a/repo" && exec env AI_ENV_BRIDGE_CONFIG="$$a/bridge.toml" AI_ENV_BRIDGE_MODE=remote "$$wrap" "$$a/claude" $(ACCEPT_ARGV)) < /dev/null > "$$a/out" 2>&1 & pid=$$!; wait $$pid; rc=$$?; \
	  test $$rc -eq 9 && grep -qF 'egress connector required' "$$a/out" || fail "ai-env-claude exited $$rc, not 9 naming the egress connector: $$(cat "$$a/out")"; \
	  test ! -e "$$a/ran" || fail "the stand-in claude ran: a session under the roots in remote mode runs no Mac binary"; \
	  unseals=$$(tail -n +$$((seen + 1)) "$$bridge/audit.jsonl" 2>/dev/null | grep -F '"event":"credential_unseal"' | grep -cF "\"pid\":$$pid," || true); \
	  test "$${unseals:-0}" = 0 || fail "$$unseals credential_unseal audit row(s) of pid $$pid: a credential was unsealed"; \
	  rows=$$("$$ai" wrapper census --json) || fail "ai-env wrapper census failed"; row=$$(grep -F "\"pid\":$$pid," <<<"$$rows" | grep -F '"end":' | tail -1); \
	  grep -qF 'step:precheck' <<<"$$row" && ! grep -qF 'touchid=' <<<"$$row" || fail "the census end row of pid $$pid shows no refusal at the precheck before any Touch ID: $${row:-none}"; \
	  printf '[aws]\nimage_arn = "arn:aws:lambda:eu-central-1:%012d:microvm-image:ai-env-acceptance"\n\n[egress]\nrequire = true\n' "$$((RANDOM * 32768 + RANDOM))" > "$$a/require.toml" || fail "cannot write $$a/require.toml"; \
	  (exec env AI_ENV_BRIDGE_CONFIG="$$a/require.toml" "$$ai" vm run) < /dev/null > "$$a/run.out" 2>&1 & pid=$$!; wait $$pid; rc=$$?; \
	  test $$rc -eq 9 && grep -qF 'egress connector required' "$$a/run.out" || fail "(h) ai-env vm run without --egress under [egress].require = true exited $$rc, not 9 naming the egress connector: $$(cat "$$a/run.out")"; \
	  vmrows=$$(tail -n +$$((seen + 1)) "$$bridge/audit.jsonl" 2>/dev/null | grep -F "\"pid\":$$pid," | grep -cF '"event":"vm_' || true); \
	  test "$${vmrows:-0}" = 0 || fail "(h) $$vmrows vm audit row(s) of pid $$pid: vm run went past its plan"; \
	  echo "acceptance: egress-required: ok (no egress connector: the remote wrapper refused at the precheck: exit 9, no Touch ID, no credential_unseal row; (h) [egress].require = true: vm run without --egress refused by its plan, exit 9 before any Touch ID or AWS call)"
	@$(call ACCEPT_SH,kill-switch) mkdir -p "$$a/repo"; printf 'acceptance fixture\n' > "$$a/repo/README.md"; repo "$$a/repo" > /dev/null || fail "git could not make the fixture repository $$a/repo"; \
	  standin "$$a" || fail "cannot write the stand-in claude"; \
	  (cd "$$a/repo" && exec env AI_ENV_BRIDGE_LOCAL=1 AI_ENV_BRIDGE_MODE=remote "$$wrap" "$$a/claude" $(ACCEPT_ARGV)) < /dev/null > "$$a/out" 2>&1 & pid=$$!; wait $$pid; rc=$$?; \
	  test $$rc -eq 0 && test ! -s "$$a/out" || fail "ai-env-claude exited $$rc saying: $$(cat "$$a/out")"; \
	  test "$$(cat "$$a/ran" 2>/dev/null)" = "$$pid $(ACCEPT_ARGV)" || fail "the stand-in claude did not run in place of ai-env-claude (pid $$pid) with the session's argv"; \
	  rows=$$("$$ai" wrapper census --json) || fail "ai-env wrapper census failed"; hit=$$(grep -F "\"pid\":$$pid," <<<"$$rows" | grep -F "\"cwd\":\"$$a/repo\""); \
	  test -z "$$hit" || fail "a census row of pid $$pid: the kill switch records nothing: $$hit"; \
	  echo "acceptance: kill-switch: ok (AI_ENV_BRIDGE_LOCAL=1 under the roots in remote mode: the plain exec, no census row, no config read, no AWS call)"
	@$(call ACCEPT_SH,region) out=$$(AWS_REGION=eu-west-3 "$$ai" doctor 2>&1); rc=$$?; \
	  test $$rc -eq 0 || { printf '%s\n' "$$out"; fail "doctor with AWS_REGION=eu-west-3 exited $$rc"; }; \
	  grep -qF 'region eu-central-1 (pinned in code)  <- env AWS_REGION=eu-west-3 ignored (region pinned to eu-central-1)' <<<"$$out" || { printf '%s\n' "$$out"; fail "doctor with AWS_REGION=eu-west-3 does not say the variable is ignored for eu-central-1"; }; \
	  echo "acceptance: region: ok (AWS_REGION=eu-west-3 ignored, eu-central-1 pinned)"
	@$(call ACCEPT_SH,lone-ai-env) cp "$$ai" "$$a/ai-env" || fail "cannot copy $$ai"; \
	  p=; IFS=:; for d in $$PATH; do if [ -n "$$d" ] && [ ! -e "$$d/ai-env-claude" ]; then p="$${p:+$$p:}$$d"; fi; done; unset IFS; \
	  out=$$(PATH="$$p" "$$a/ai-env" doctor 2>&1); rc=$$?; \
	  test $$rc -eq 1 && grep -qF '[NO ] ai-env-claude missing' <<<"$$out" || { printf '%s\n' "$$out"; fail "doctor of ai-env alone exited $$rc (1 with [NO ] ai-env-claude missing wanted)"; }; \
	  out=$$(PATH="$$p" "$$a/ai-env" wrapper install 2>&1); rc=$$?; \
	  test $$rc -eq 5 || fail "wrapper install of ai-env alone exited $$rc, not 5: $$out"; \
	  echo "acceptance: lone-ai-env: ok (ai-env without ai-env-claude: doctor [NO ] exit 1, wrapper install exit 5)"
	@$(call ACCEPT_SH,smoke) echo "acceptance: smoke: ai-env vm smoke --max-duration 900, then vm list: answer their two Touch IDs"; \
	  rec=$$("$$ai" vm smoke --max-duration 900 --json); rc=$$?; printf '%s\n' "$$rec"; \
	  test $$rc -eq 0 || fail "ai-env vm smoke exited $$rc"; \
	  grep -qF '"backend":"sdk"' <<<"$$rec" || fail "the smoke did not use the SDK backend"; \
	  id=$$(sed -n 's/.*"id":"\([^"]*\)".*/\1/p' <<<"$$rec" | head -1); test -n "$$id" || fail "the smoke's record names no VM"; \
	  list=$$("$$ai" vm list --json); rc=$$?; test $$rc -eq 0 || fail "ai-env vm list exited $$rc"; \
	  ! grep -qF "\"$$id\"" <<<"$$list" || fail "vm list still holds $$id"; \
	  echo "acceptance: smoke: ok ($$id: PENDING, RUNNING, /health 200, TERMINATED; vm list holds none of it)"
	@echo "acceptance: ok: doctor, versions, creds, the negatives (a) to (h), the smoke; $(ACCEPT_DIR) removed"

clean: ## Remove build artifacts (keeps image/ sources)
	cargo clean
	rm -f image/ai-env

# ---- S3 infra (Pulumi program, deploy, image lifecycle): infra/infra.mk ----
include infra/infra.mk

# An optional private file (data/ is gitignored): it may append recipe lines to start::, stop:: and status:: (each
# such line prefixed with -, so it can warn but never fail the target), and add targets of its own. Last, so it sees
# every variable above.
-include data/local.mk
