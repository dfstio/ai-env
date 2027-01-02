#!/bin/bash
# ai-env-relay-proof, root's, once after each start of the server: what this start has. No role may run a command here, so the
# server says it by itself. It asks for each item every 10 seconds until it is good, for 10 minutes at most, and writes one line
# for it, never a value: `ai-env-relay-proof: boot=<the first 8 digits of the boot id> <item>=ok`, or `=FAILED <reason>`. The
# line `end` is the last one. Exit 0 all good, 1 not. AI_ENV_RELAY_FOR_S, for the tests, only with AI_ENV_RELAY_ROOT (a prefix of
# every path).
set -uo pipefail
R=${AI_ENV_RELAY_ROOT:-}
every=10 long=600
[ -z "$R" ] || long=${AI_ENV_RELAY_FOR_S:-$long}
boot=$(cut -c1-8 "$R/proc/sys/kernel/random/boot_id")
say() { echo "ai-env-relay-proof: boot=$boot $1" | tee -a "$R/var/log/ai-env-relay/proof.log" >&2; }
# Seconds since the start of the server: a clock that nobody sets, unlike the date.
up() {
  local s=
  read -r s _ < "$R/proc/uptime"
  echo "${s%.*}"
}

# Each item: 0 when it is good, else why not.
resolvers() {
  local host=ssm.$REGION.api.aws found
  [ "$(sed -n 's/^nameserver //p' "$R/etc/resolv.conf" | sort)" = "$(printf '%s\n' $RESOLVERS | sort)" ] || { echo 'resolv.conf names other servers'; return 1; }
  found=$(timeout -k 5 20 getent ahostsv6 "$host")
  # An IPv4 address comes as ::ffff:a.b.c.d.
  grep -v '^::ffff:' <<< "$found" | grep '^[0-9a-f]*:' > /dev/null || { echo "$host has no IPv6 address"; return 1; }
}

lists() {
  local line at age bin
  line=$(tail -n 1 "$R/var/log/ai-env-relay/reload.log" 2> /dev/null)
  [ -n "$line" ] || { echo 'the reload has written no line'; return 1; }
  [[ $line == 'ai-env-relay-reload: ok '* ]] || { echo "the reload's last line is not ok"; return 1; }
  at=$(sed -n 's/.* fetched=\([0-9][0-9]*\) .*/\1/p' <<< "$line")
  age=$(($(date +%s) - ${at:-0}))
  [ "$age" -le 120 ] || { echo "the reload's last line is older than 2 minutes"; return 1; }
  # A server that comes back at once still has the line of its last start.
  [ "$age" -le "$(up)" ] || { echo 'the reload has not run since the start'; return 1; }
  [[ $line == *' tls=present '* ]] || { echo 'the TLS pair is not there'; return 1; }
  bin=$(sed -n 's/.* artifact=\([0-9a-f]\{16\}\) .*/\1/p' <<< "$line")
  [ "$(readlink "$R/usr/local/libexec/ai-env-relay/current")" = "ai-env-relay-${bin:-none}" ] || { echo 'the installed binary is not the one of the parameter'; return 1; }
}

kernel() {
  local text
  text=$(timeout -k 5 20 nft list table inet ai_env_relay_guard 2> /dev/null)
  [[ $text == *'hook output '*skuid*reject* ]] || { echo 'guard.nft is not loaded'; return 1; }
  text=$(timeout -k 5 20 nft list table inet ai_env_relay_peers 2> /dev/null)
  # The rule that closes all three ports, as nft writes it, with its count of packets, in a chain that sees what comes in.
  [[ $text == *'hook input '*'tcp dport { 443, 7443, 8443 } counter '*drop* ]] || { echo 'peers.nft is not loaded'; return 1; }
}

packages() {
  local code
  timeout -k 5 120 dnf -q --refresh check-update > /dev/null 2>&1
  code=$?
  # 100: there are updates, so the repositories answered.
  [ "$code" = 0 ] || [ "$code" = 100 ] || { echo "dnf check-update ended with $code"; return 1; }
}

ssm() {
  local open
  open=$(timeout -k 5 20 ss -H -t -n -p -6 state established 2> /dev/null)
  # The names of the agent's two programs, as the kernel cuts them.
  grep -v '\[::ffff:' <<< "$open" | grep -E '\]:443 .*"(amazon-ssm-agen|ssm-agent-worke)' > /dev/null || { echo 'the SSM agent has no IPv6 connection'; return 1; }
}

left='resolvers lists kernel packages ssm' end=$(($(up) + long))
while :; do
  still='' why=''
  for item in $left; do
    if reason=$("$item" 2> /dev/null); then
      say "$item=ok"
    else
      still="$still $item" why="$why$item=FAILED $reason"$'\n'
    fi
  done
  left=$still
  # A clock that cannot be read ends it too.
  [ -n "$left" ] && [ "$(up)" -lt "$end" ] 2> /dev/null || break
  sleep "$every"
done
while read -r line; do [ -z "$line" ] || say "$line"; done <<< "$why"
say end
[ -z "$left" ]
