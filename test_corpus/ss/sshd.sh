#!/bin/sh
# A real OpenSSH server on port 22 of an ss-* lab target (ssh_config). Host keys are made now, nobody can log
# in. Arguments: extra sshd options, one "Keyword=value" each.
set -eu
mkdir -p /tmp/ss /run/sshd /var/empty
chmod 700 /tmp/ss
for t in ed25519 rsa; do ssh-keygen -q -t "$t" -N '' -f "/tmp/ss/$t"; done
{
  echo "Port 22"
  echo "HostKey /tmp/ss/ed25519"
  echo "HostKey /tmp/ss/rsa"
  echo "PidFile none"
  echo "PasswordAuthentication no"
  echo "AllowUsers nobody-may-log-in"
  echo "MaxStartups 200"
  for o in "$@"; do echo "$o" | sed 's/=/ /'; done
} > /tmp/ss/sshd_config
sshd=$(command -v sshd.pam || command -v sshd)
"$sshd" -t -f /tmp/ss/sshd_config
exec "$sshd" -D -e -f /tmp/ss/sshd_config
