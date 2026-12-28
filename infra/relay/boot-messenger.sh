
trap 'logger -s -t ai-env-relay-user-data "the messenger was not set up (line $LINENO): the relay serves without it"' ERR
cat > /usr/local/sbin/ai-env-relay-aws <<'AIENV_RELAY_AWS_EOF'
@MESSENGER_AWS_PY@
AIENV_RELAY_AWS_EOF
chmod 0755 /usr/local/sbin/ai-env-relay-aws
cat > /etc/systemd/system/ai-env-relay-aws.service <<'AIENV_RELAY_UNIT_EOF'
[Unit]
Description=ai-env relay: the messenger's swap, addresses and keys
Wants=network-online.target
After=network-online.target ai-env-relay-guard.service

[Service]
Type=oneshot
EnvironmentFile=/etc/ai-env-relay/reload.env
Environment=MESSENGER_ROLE_ARN=@MESSENGER_ROLE_ARN@
ExecStart=/usr/local/sbin/ai-env-relay-aws
TimeoutStartSec=600
Nice=5
AIENV_RELAY_UNIT_EOF
cat > /etc/systemd/system/ai-env-relay-aws.timer <<'AIENV_RELAY_UNIT_EOF'
[Unit]
Description=ai-env relay: the messenger's swap, addresses and keys, every 5 minutes

[Timer]
OnBootSec=20s
OnCalendar=*-*-* *:0/5:30
AccuracySec=1s

[Install]
WantedBy=timers.target
AIENV_RELAY_UNIT_EOF
systemctl daemon-reload
for try in 1 2 3; do
  command -v cryptsetup > /dev/null || dnf -y install cryptsetup && break
  [ "$try" = 3 ] || sleep $((try * 10))
done
command -v cryptsetup > /dev/null || logger -s -t ai-env-relay-user-data 'cryptsetup could not be installed: the messenger stays off' || true
systemctl enable --now ai-env-relay-aws.timer
