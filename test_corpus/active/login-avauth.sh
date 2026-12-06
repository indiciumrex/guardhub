#!/bin/sh
# Lab-only setup for Gate M (ADR-0008 §9): sign in to one of the lab's auth sites as its single
# consented lab account (avlab/avlab.py AUTH_USER / AUTH_PASS) and write the session file its
# manifest names — account A's authenticated cookie and marker, plus the account's own
# credentials for the POST lane (active_auth). Lab setup POSTs, never the scanner's.
set -eu
OUT=${1:?usage: login-avauth.sh OUT_JSON BASE_URL}
B=${2:?usage: login-avauth.sh OUT_JSON BASE_URL}
USER="gh7user@auth.lab.test"
PASS="auth-lab-pass"
MARKER="gh7-home-secret-QZ9"

i=0
until curl -sf -o /dev/null "$B/"; do i=$((i+1)); [ $i -lt 60 ] || { echo "$B never answered" >&2; exit 1; }; sleep 2; done

# 1. an anonymous GET to obtain a pre-login session cookie
pre=$(curl -s -o /dev/null -D - "$B/" | sed -n 's/^[Ss]et-[Cc]ookie: sid=\([0-9a-f]*\).*/\1/p' | head -1)
[ -n "$pre" ] || { echo "$B issued no pre-login session" >&2; exit 1; }

# 2. log in carrying that cookie; capture any rotated cookie (safe sites rotate, av-auth does not)
hdrs=$(curl -s -o /dev/null -D - -b "sid=$pre" --data-urlencode "user=$USER" --data-urlencode "password=$PASS" "$B/login")
rot=$(printf '%s' "$hdrs" | sed -n 's/^[Ss]et-[Cc]ookie: sid=\([0-9a-f]*\).*/\1/p' | head -1)
sid=${rot:-$pre}

# 3. prove the session is authenticated (the home marker shows)
curl -s -b "sid=$sid" "$B/home" | grep -q "$MARKER" || { echo "$B login as $USER failed" >&2; exit 1; }

printf '{"a":{"name":"A","cookie":"sid=%s","marker":"%s"},"creds":{"username":"%s","password":"%s"}}\n' \
  "$sid" "$MARKER" "$USER" "$PASS" > "$OUT"
echo "$B auth session ready"
