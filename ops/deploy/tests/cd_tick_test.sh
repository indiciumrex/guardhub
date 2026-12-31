#!/usr/bin/env bash
# cd.sh tick: which main run it acts on. Runs anywhere (CI: the contracts job); touches only a
# temporary directory. cmd_tick and older_than_serving are taken verbatim from cd.sh; the GitHub
# API, the serving version and the deploy itself are stubs.
#
#   bash ops/deploy/tests/cd_tick_test.sh
#
# History:  A - B - C (serving) - D        and a side branch  B - X  (not on main's line)
#   newest run = A or B (older than serving)   -> ignored: no deploy, no halt, logged once
#   newest run = C (serving)                   -> nothing
#   newest run = D (descends from serving)     -> cmd_deploy D
#   newest run = X (does not descend)          -> cmd_deploy X (whose no-downgrade check halts)
#   newest run = an unknown sha                -> cmd_deploy (decides after fetching)
#   newest run = D but red                     -> no deploy
set -Eeuo pipefail
export GIT_TERMINAL_PROMPT=0 # the unknown-sha case tries a fetch that must fail fast, offline:
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=url.file:///nonexistent-gh/.insteadOf GIT_CONFIG_VALUE_0=https://github.com/
CDSH="$(cd "$(dirname "$0")/.." && pwd)/cd.sh"
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT
fail=0

git init -q "$T/src"
c() { git -C "$T/src" -c user.name=t -c user.email=t@t commit -q --allow-empty -m "$1" && git -C "$T/src" rev-parse HEAD; }
A=$(c A); B=$(c B); C=$(c C); D=$(c D)
git -C "$T/src" checkout -q -b side "$B"; X=$(c X)
git clone -q --bare "$T/src" "$T/repo.git"

ROOT=$T; GITDIR=$T/repo.git; CDS=$T/cd; REPO=invalid/none; mkdir -p "$CDS"
source <(sed -n '/^older_than_serving() {/,/^}/p; /^cmd_tick() {/,/^}/p' "$CDSH")
declare -F older_than_serving cmd_tick >/dev/null || { echo "functions not found in cd.sh" >&2; exit 1; }
current_version() { echo "${C::12}"; }
log() { echo "LOG $*" >>"$T/out"; }
cmd_deploy() { echo "DEPLOY $1" >>"$T/out"; }
newest_main_run() { echo "$PICK"; }
command -v flock >/dev/null || flock() { :; } # Git Bash has none; CI (ubuntu) uses the real one

tick() { # tick <sha> <conclusion> -> what the tick did, on one line
  : >"$T/out"
  PICK="$1 $2"
  (cmd_tick) 2>/dev/null || true
  tr '\n' ' ' <"$T/out"
}
want() { # want <name> <got> <pattern>
  if [[ $2 =~ $3 ]]; then echo "ok   $1"; else echo "FAIL $1: got '$2', want /$3/"; fail=1; fi
}

want "older run A ignored"       "$(tick "$A" success)" "^LOG newest main run $A is older than the serving ${C::12}: ignored $"
want "older run A logged once"   "$(tick "$A" success)" "^$"
want "older run B ignored"       "$(tick "$B" success)" "ignored $"
want "serving run: nothing"      "$(tick "$C" success)" "^$"
want "newer run D deployed"      "$(tick "$D" success)" "^DEPLOY $D $"
want "side commit X to deploy"   "$(tick "$X" success)" "^DEPLOY $X $"
want "unknown sha to deploy"     "$(tick 0123456789abcdef0123456789abcdef01234567 success)" "^DEPLOY 0123456789abcdef0123456789abcdef01234567 $"
want "red run not deployed"      "$(tick "$D" failure)" "^LOG newest main run $D is failure: not deploying $"
touch "$CDS/halt"
want "halted: nothing"           "$(tick "$D" success)" "^$"
exit $fail
