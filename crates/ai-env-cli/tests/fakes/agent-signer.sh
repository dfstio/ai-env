#!/bin/sh
# Stands in for ai-env-agent-signer (tools/agent-signer): no key, no Secure Enclave, no dialog. A test copies it beside
# its ai-env under the helper's name and answers from a thread (tests/infra/relay_agent.rs), which holds ML-DSA-65 keys
# made at run time. A run leaves its stdin as FAKE_AGENT_SIGNER_DIR/<pid>.ask, waits for <pid>.answer, prints it and exits
# with the status in <pid>.code, which is written first.
dir=${FAKE_AGENT_SIGNER_DIR:?}
[ $# -eq 0 ] || exit 2
cat > "$dir/$$.new" && mv "$dir/$$.new" "$dir/$$.ask" || exit 1
tries=0
while [ ! -f "$dir/$$.answer" ]; do
  tries=$((tries + 1))
  [ "$tries" -lt 3000 ] || exit 1
  sleep 0.02
done
cat "$dir/$$.answer"
exit "$(cat "$dir/$$.code")"
