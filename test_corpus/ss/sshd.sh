#!/bin/sh
# A real OpenSSH server on port 22 of an ss-* lab target (ssh_config). Host keys are made now, nobody can log
# in. Arguments: extra sshd options, one "Keyword=value" each. RSA_BITS: the RSA host key's size (default 3072).
set -eu
mkdir -p /tmp/ss /run/sshd /var/empty
chmod 700 /tmp/ss
ssh-keygen -q -t ed25519 -N '' -f /tmp/ss/ed25519
ssh-keygen -q -t rsa -b "${RSA_BITS:-3072}" -N '' -f /tmp/ss/rsa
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
