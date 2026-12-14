#!/usr/bin/env bash
# GuardHub production control, run ON the server (shared host, see ops/runbooks/production.md).
#
#   guardhub-ctl.sh activate <version>   ZERO-DOWNTIME blue/green: pre-deploy backup -> expand-only
#                                        migration -> start <version> in the idle colour -> health
#                                        gate -> switch nginx (graceful reload) -> stop the old colour.
#                                        If the new colour is unhealthy, nothing is switched.
#   guardhub-ctl.sh rollback             start the previous colour, health gate, switch back
#   guardhub-ctl.sh backup               pg_dump + manifest (14-day retention), then off-site copy
#   guardhub-ctl.sh predeploy-backup     what activate/rollback run first: local dump (mandatory),
#                                        off-site copy in the background (best-effort, never blocks)
#   guardhub-ctl.sh restore-drill [--offsite | dump]  restore newest local (or off-site) backup into
#                                        a throwaway, network-isolated Postgres and PROVE it: counts,
#                                        schema, RLS, audit trigger, decryption with the keyring
#   guardhub-ctl.sh status
#   guardhub-ctl.sh exec <service> <cmd...>   run a command in the ACTIVE colour's container
#
# Layout: data layer (postgres, redis, sentry-relay) = compose project "guardhub"; app layer =
# "guardhub-blue" / "guardhub-green" on 127.0.0.1:18701 / 18702, joined to the data networks
# (ops/deploy/compose.color.yml). nginx proxies to the upstream in shared/nginx-upstream.conf.
# Migrations must be EXPAND-ONLY (the old colour keeps serving while the new one migrates).
# Everything is scoped to /opt/guardhub and the "guardhub*" compose projects. Nothing here
# touches other projects' containers, networks, volumes or the host's databases.
set -Eeuo pipefail
umask 077

ROOT=${GUARDHUB_ROOT:-/opt/guardhub}
export GUARDHUB_ROOT=$ROOT # docker-compose.prod.yml mounts the DB init script from here
# Rehearsal hooks (ops/deploy/tests/bluegreen_rehearsal.sh). Defaults = production behaviour.
NGINX_TEST_CMD=${NGINX_TEST_CMD:-nginx -t}
NGINX_RELOAD_CMD=${NGINX_RELOAD_CMD:-systemctl reload nginx}
UPSTREAM_HOST=${UPSTREAM_HOST:-127.0.0.1}
ENV_FILE=$ROOT/shared/.env
BACKUPS=$ROOT/backups
RETENTION_DAYS=14
HEALTH_TIMEOUT=240
DRILL=${GUARDHUB_DRILL_NAME:-guardhub-restore-drill} # throwaway container AND its internal network
DB_CONTAINER=${GUARDHUB_DB_CONTAINER:-guardhub-postgres-1}
OFFSITE=$(dirname "$(readlink -f "$0")")/offsite.sh
OFFSITE_TMP= # set while an off-site snapshot is unpacked for a drill; removed by drill_cleanup
OFFSITE_LOCK_WAIT=${OFFSITE_LOCK_WAIT:-3600}       # seconds to wait for another push to finish
OFFSITE_PUSH_TIMEOUT=${OFFSITE_PUSH_TIMEOUT:-1800} # a hung storage endpoint can't pin a push forever

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

[[ -f $ENV_FILE ]] || die "missing $ENV_FILE"
envval() { grep -E "^$1=" "$ENV_FILE" | tail -1 | cut -d= -f2-; }

STATE=$ROOT/state
UPSTREAM_CONF=$ROOT/shared/nginx-upstream.conf
declare -A PORT=([blue]=18701 [green]=18702)

release_dir() { echo "$ROOT/releases/$1"; }
current_version() { [[ -L $ROOT/current ]] && basename "$(readlink -f "$ROOT/current")" || true; }
previous_version() { [[ -L $ROOT/previous ]] && basename "$(readlink -f "$ROOT/previous")" || true; }
active_color() { cat "$STATE/active_color" 2>/dev/null || true; }
color_version() { cat "$STATE/$1.version" 2>/dev/null || true; }
other_color() { if [[ $1 == blue ]]; then echo green; else echo blue; fi; }

compose_data() { # compose_data <version> args...   (long-lived project "guardhub")
  local v=$1; shift
  local dir; dir=$(release_dir "$v"); [[ -d $dir ]] || die "no release $v"
  GUARDHUB_VERSION=$v docker compose --project-name guardhub --project-directory "$dir" \
    --env-file "$ENV_FILE" -f "$dir/docker-compose.yml" -f "$dir/docker-compose.prod.yml" "$@"
}

compose_color() { # compose_color <version> <blue|green> args...
  local v=$1 c=$2; shift 2
  local dir; dir=$(release_dir "$v"); [[ -d $dir ]] || die "no release $v"
  GUARDHUB_VERSION=$v WEB_PORT=${PORT[$c]} docker compose --project-name "guardhub-$c" \
    --project-directory "$dir" --env-file "$ENV_FILE" -f "$dir/docker-compose.yml" \
    -f "$dir/docker-compose.prod.yml" -f "$dir/ops/deploy/compose.color.yml" "$@"
}

# the services of a release, split into the long-lived data layer and the per-colour app layer
data_services() { compose_data "$1" config --services | grep -xE 'postgres|redis|sentry-relay' | tr '\n' ' '; }
app_services() {
  compose_data "$1" config --services | grep -vxE 'postgres|redis|sentry-relay|migrate|demo-target|mailpit' | tr '\n' ' '
}

health_on_port() {
  curl -fsS --max-time 5 "http://127.0.0.1:$1/api/v1/health" 2>/dev/null | grep -q '"status":"ok"'
}
public_health() { # through nginx, exactly like a visitor (without leaving the host)
  if [[ -n ${PUBLIC_HEALTH_URL:-} ]]; then
    curl -fsS --max-time 5 "$PUBLIC_HEALTH_URL" 2>/dev/null | grep -q '"status":"ok"'
    return
  fi
  local host; host=$(envval PUBLIC_BASE_URL | sed -E 's#^https?://##; s#/.*$##')
  curl -fsS --max-time 5 --resolve "$host:443:127.0.0.1" "https://$host/api/v1/health" 2>/dev/null |
    grep -q '"status":"ok"'
}
health_ok() { local c; c=$(active_color); [[ -n $c ]] && health_on_port "${PORT[$c]}"; }

wait_port_healthy() {
  local deadline=$((SECONDS + HEALTH_TIMEOUT))
  until health_on_port "$1"; do
    ((SECONDS < deadline)) || return 1
    sleep 3
  done
}

# Point nginx at 127.0.0.1:<port>. `nginx -t` first; a graceful reload lets in-flight requests
# finish on the old upstream, so the switch drops nothing.
switch_upstream() {
  local port=$1 tmp=$UPSTREAM_CONF.new
  # max_fails=0: with a single server, one failed request must never take the site out of
  # rotation for fail_timeout (nginx's default would). No upstream keepalive: a reused idle
  # connection that Node.js closes at the same moment surfaces as a 502 (seen in rehearsal).
  printf 'upstream guardhub_web {\n    server %s:%s max_fails=0;\n}\n' "$UPSTREAM_HOST" "$port" >"$tmp"
  chmod 644 "$tmp"
  if [[ -f $UPSTREAM_CONF ]]; then cp -p "$UPSTREAM_CONF" "$UPSTREAM_CONF.bak"; fi
  mv -f "$tmp" "$UPSTREAM_CONF"
  if ! $NGINX_TEST_CMD >/dev/null 2>&1; then
    if [[ -f $UPSTREAM_CONF.bak ]]; then mv -f "$UPSTREAM_CONF.bak" "$UPSTREAM_CONF"; fi
    die "nginx -t failed after the upstream change; restored the previous upstream"
  fi
  $NGINX_RELOAD_CMD
  local i; for i in $(seq 1 10); do public_health && return 0; sleep 1; done
  die "public health check failed after switching nginx to port $port"
}

check_images() {
  local img; for img in api scanner web; do
    docker image inspect "guardhub-$img:$1" >/dev/null 2>&1 || die "image guardhub-$img:$1 not loaded"
  done
}

db_is_up() { docker ps --format '{{.Names}}' | grep -qx "$DB_CONTAINER"; }

cmd_backup() {
  db_is_up || { log "no database running yet, nothing to back up"; return 0; }
  mkdir -p "$BACKUPS"; chmod 700 "$BACKUPS"
  local ts file user db
  ts=$(date -u +%Y%m%dT%H%M%SZ); file=$BACKUPS/guardhub-$ts.dump
  user=$(envval POSTGRES_USER); db=$(envval POSTGRES_DB)
  local counts_sql="SELECT string_agg(t || '=' || n, ' ' ORDER BY t) FROM (
      SELECT 'users' t, count(*) n FROM users UNION ALL SELECT 'projects', count(*) FROM projects
      UNION ALL SELECT 'scans', count(*) FROM scans UNION ALL SELECT 'findings', count(*) FROM findings
      UNION ALL SELECT 'evidence', count(*) FROM evidence UNION ALL SELECT 'modules', count(*) FROM modules
      UNION ALL SELECT 'audit_logs', count(*) FROM audit_logs) c;"
  local before after attempt
  for attempt in 1 2 3; do
    before=$(docker exec "$DB_CONTAINER" psql -U "$user" -d "$db" -Atc "$counts_sql")
    docker exec "$DB_CONTAINER" pg_dump -U "$user" -d "$db" -Fc --no-owner >"$file.tmp"
    after=$(docker exec "$DB_CONTAINER" psql -U "$user" -d "$db" -Atc "$counts_sql")
    [[ $before == "$after" ]] && break
    log "writes during dump (attempt $attempt), retrying for an exact manifest"
  done
  [[ $before == "$after" ]] || die "could not get a quiet window for an exact manifest"
  mv "$file.tmp" "$file"
  {
    echo "counts=$after"
    echo "alembic=$(docker exec "$DB_CONTAINER" psql -U "$user" -d "$db" -Atc 'SELECT version_num FROM alembic_version')"
    echo "release=$(current_version)"
    echo "sha256=$(sha256sum "$file" | cut -d' ' -f1)"
  } >"$file.manifest"
  find "$BACKUPS" -name 'guardhub-*.dump*' -mtime +"$RETENTION_DAYS" -delete
  log "backup written: $file ($(du -h "$file" | cut -f1))"
  echo "$file"
}

# Every off-site push (nightly cron, manual `backup`, the async pre-deploy copy) goes through one
# lock: `push` ends with `forget --prune`, which needs the restic repository exclusively.
offsite_push_locked() { # offsite_push_locked <dump>
  mkdir -p "$STATE"
  if command -v flock >/dev/null 2>&1; then
    flock -w "$OFFSITE_LOCK_WAIT" "$STATE/offsite.lock" \
      timeout -k 30 "$OFFSITE_PUSH_TIMEOUT" bash "$OFFSITE" push "$1" "$1.manifest"
  else
    timeout -k 30 "$OFFSITE_PUSH_TIMEOUT" bash "$OFFSITE" push "$1" "$1.manifest"
  fi
}

cmd_backup_with_offsite() { # the `backup` command: local dump first, then the encrypted off-site copy
  local file; file=$(cmd_backup)
  [[ -n $file ]] || return 0
  if bash "$OFFSITE" configured; then
    offsite_push_locked "$file" || die "offsite: push FAILED (local backup kept: $file)"
  else
    log "offsite: not configured (no RESTIC_REPOSITORY in $ENV_FILE): local backup only"
  fi
  echo "$file"
}

# Pre-deploy backup = the LOCAL dump (mandatory: activate/rollback die without it) + an off-site
# copy that is best-effort and asynchronous: a storage outage never blocks or slows a deploy.
# The outcome lands in $STATE/offsite-predeploy.status (shown by `status`); a missed copy is also
# covered by the nightly backup, which pushes the newest dump again.
predeploy_backup() {
  local file; file=$(cmd_backup) || die "pre-deploy backup FAILED; nothing was changed"
  [[ -n $file ]] || return 0
  if ! bash "$OFFSITE" configured; then
    log "pre-deploy backup: $file (off-site not configured: local only)"
    return 0
  fi
  mkdir -p "$STATE"
  printf 'queued %s %s\n' "$(date -u +%FT%TZ)" "$(basename "$file")" >"$STATE/offsite-predeploy.status"
  local self; self=$(readlink -f "$0")
  if command -v setsid >/dev/null 2>&1; then
    setsid -f bash "$self" _offsite-push-bg "$file" </dev/null >>"$STATE/offsite-predeploy.log" 2>&1
  else
    nohup bash "$self" _offsite-push-bg "$file" </dev/null >>"$STATE/offsite-predeploy.log" 2>&1 &
    disown || true
  fi
  log "pre-deploy backup: $file (off-site copy started in the background, see \`status\`)"
}

cmd_offsite_push_bg() { # internal: the detached half of predeploy_backup
  local file=${1:?dump} name; name=$(basename "$1")
  printf 'running %s %s\n' "$(date -u +%FT%TZ)" "$name" >"$STATE/offsite-predeploy.status"
  if offsite_push_locked "$file"; then
    printf 'ok %s %s\n' "$(date -u +%FT%TZ)" "$name" >"$STATE/offsite-predeploy.status"
  else
    printf 'FAILED %s %s (local copy kept; nightly backup retries)\n' "$(date -u +%FT%TZ)" "$name" \
      >"$STATE/offsite-predeploy.status"
    log "pre-deploy off-site copy of $name FAILED (local copy kept)"
    return 1
  fi
}

drill_cleanup() { # globals only: also runs from the EXIT trap, after locals are gone
  docker rm -f "$DRILL" >/dev/null 2>&1 || true
  docker network rm "$DRILL" >/dev/null 2>&1 || true
  if [[ ${1:-} != --pre && -n $OFFSITE_TMP ]]; then rm -rf "$OFFSITE_TMP"; fi
}

cmd_restore_drill() {
  local dump
  if [[ ${1:-} == --offsite ]]; then # e.g. the server was lost: prove the off-site copy alone
    mkdir -p "$BACKUPS"; chmod 700 "$BACKUPS"
    OFFSITE_TMP=$(mktemp -d "$BACKUPS/.offsite-drill.XXXXXX")
    trap drill_cleanup EXIT
    dump=$(bash "$OFFSITE" restore-latest "$OFFSITE_TMP") || die "could not fetch + verify the latest off-site backup"
    log "offsite: fetched $(basename "$dump"), sha256 matches the manifest stored with it"
  else
    dump=${1:-$(ls -1t "$BACKUPS"/guardhub-*.dump 2>/dev/null | head -1)}
  fi
  [[ -f $dump && -f $dump.manifest ]] || die "no backup (with manifest) to restore"
  local expected_counts expected_alembic expected_sha
  expected_counts=$(grep '^counts=' "$dump.manifest" | cut -d= -f2-)
  expected_alembic=$(grep '^alembic=' "$dump.manifest" | cut -d= -f2-)
  expected_sha=$(grep '^sha256=' "$dump.manifest" | cut -d= -f2-)
  [[ $(sha256sum "$dump" | cut -d' ' -f1) == "$expected_sha" ]] || die "checksum mismatch: $dump"

  local name=$DRILL net=$DRILL pw
  pw=$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9')
  drill_cleanup --pre # leftovers of an interrupted drill (keeps a just-fetched off-site dump)
  trap drill_cleanup EXIT
  # internal network: no internet, not reachable from the host, nothing published
  docker network create --internal "$net" >/dev/null
  docker run -d --name "$name" --network "$net" --memory 512m --cpus 0.5 \
    -e POSTGRES_USER=drill -e POSTGRES_PASSWORD="$pw" -e POSTGRES_DB=restored \
    postgres:16-alpine >/dev/null
  local i; for i in $(seq 1 60); do docker exec "$name" pg_isready -U drill -d restored >/dev/null 2>&1 && break; sleep 1; done
  sleep 2
  docker exec "$name" psql -U drill -d restored -qc "CREATE ROLE $(envval GUARDHUB_APP_DB_USER) NOLOGIN" >/dev/null
  docker exec -i "$name" pg_restore -U drill -d restored --no-owner --exit-on-error <"$dump"
  log "restored $(basename "$dump") into an isolated throwaway database"

  local q="docker exec $name psql -U drill -d restored -Atc"
  local counts alembic rls trig
  counts=$($q "SELECT string_agg(t || '=' || n, ' ' ORDER BY t) FROM (
      SELECT 'users' t, count(*) n FROM users UNION ALL SELECT 'projects', count(*) FROM projects
      UNION ALL SELECT 'scans', count(*) FROM scans UNION ALL SELECT 'findings', count(*) FROM findings
      UNION ALL SELECT 'evidence', count(*) FROM evidence UNION ALL SELECT 'modules', count(*) FROM modules
      UNION ALL SELECT 'audit_logs', count(*) FROM audit_logs) c;")
  alembic=$($q "SELECT version_num FROM alembic_version")
  rls=$($q "SELECT count(*) FROM pg_class WHERE relkind='r' AND relrowsecurity AND relnamespace='public'::regnamespace")
  trig=$($q "SELECT count(*) FROM pg_trigger WHERE NOT tgisinternal AND tgrelid='audit_logs'::regclass")

  local ok=1
  [[ $counts == "$expected_counts" ]] || { log "row counts differ: got [$counts] want [$expected_counts]"; ok=0; }
  [[ $alembic == "$expected_alembic" ]] || { log "schema version $alembic != $expected_alembic"; ok=0; }
  ((rls >= 8)) || { log "row-level security missing on restored tables ($rls)"; ok=0; }
  ((trig >= 1)) || { log "append-only audit trigger missing"; ok=0; }

  # The data must be USABLE, not just present: decrypt every encrypted column with the keyring
  # (DATA_ENCRYPTION_KEY, then DATA_ENCRYPTION_KEYS_PREVIOUS), exactly like the app does.
  # Secrets go in as `-e NAME` from this process's environment: never on a command line (ps).
  local v; v=$(current_version)
  local decrypted
  decrypted=$(DSN="postgresql://drill:$pw@$name:5432/restored" \
    DATA_ENCRYPTION_KEY="$(envval DATA_ENCRYPTION_KEY)" \
    DATA_ENCRYPTION_KEYS_PREVIOUS="$(envval DATA_ENCRYPTION_KEYS_PREVIOUS)" \
    docker run --rm -i --network "$net" --read-only --cap-drop ALL --memory 256m \
    -e DSN -e DATA_ENCRYPTION_KEY -e DATA_ENCRYPTION_KEYS_PREVIOUS \
    "guardhub-api:$v" python - <<'PY'
import asyncio, os
import asyncpg
from guardhub_api.common.crypto import Keyring

# keep in sync with guardhub_api/ops/rotate_encryption_key.py ENCRYPTED_COLUMNS
COLUMNS = [("totp", "users", "id", "totp_secret"), ("evidence", "evidence", "id", "redacted_payload"),
           ("slack", "notification_settings", "user_id", "slack_webhook_enc"),
           ("billing", "billing_profiles", "user_id", "details_enc")]

async def main() -> None:
    ring = Keyring.from_b64(os.environ["DATA_ENCRYPTION_KEY"], os.environ.get("DATA_ENCRYPTION_KEYS_PREVIOUS", ""))
    db = await asyncpg.connect(os.environ["DSN"])
    parts, under_previous = [], 0
    for label, table, key, col in COLUMNS:
        if not await db.fetchval("SELECT to_regclass($1) IS NOT NULL", f"public.{table}"):
            continue
        rows = await db.fetch(f"SELECT {key}::text AS k, {col} AS v FROM {table} WHERE {col} IS NOT NULL")
        for r in rows:  # raises (non-zero exit) if ANY value can't be decrypted
            under_previous += ring.decrypt_with_index(r["v"], r["k"].encode())[1] > 0
        parts.append(f"{label}={len(rows)}")
    print(" ".join(parts) + f" under_previous_key={under_previous}")

asyncio.run(main())
PY
  ) || { log "encrypted data could NOT be decrypted with the production keyring"; ok=0; }

  if ((ok)); then
    log "RESTORE DRILL PASSED: $counts | schema $alembic | RLS tables $rls | audit trigger ok | decrypted $decrypted"
  else
    die "RESTORE DRILL FAILED"
  fi
}

legacy_running() { docker ps --format '{{.Names}}' | grep -qx guardhub-web-1; }

cmd_activate() {
  local v=${1:?version}
  check_images "$v"
  local cur_v cur_c new_c legacy=0 serving
  cur_v=$(current_version); cur_c=$(active_color)
  if [[ -z $cur_c ]]; then
    if legacy_running; then legacy=1; fi
    new_c=blue
  else
    new_c=$(other_color "$cur_c")
  fi
  serving=${cur_c:-none}; if ((legacy)); then serving=legacy; fi
  log "activating $v in $new_c (serving now: ${cur_v:-none} in $serving)"
  predeploy_backup
  mkdir -p "$STATE"
  # stable copy of the DB init script (see docker-compose.prod.yml): no DB restart per release
  install -D -m 755 "$(release_dir "$v")/ops/docker/postgres/10-app-role.sh" "$ROOT/shared/postgres-init/10-app-role.sh"
  local data apps
  data=$(data_services "$v"); apps=$(app_services "$v")
  # shellcheck disable=SC2086 # word splitting of the service lists is intended
  compose_data "$v" up -d --no-build $data
  log "migrating schema (expand-only: the serving colour is unaffected)"
  compose_color "$v" "$new_c" run --rm --no-deps -T migrate || die "migration failed; nothing was switched"
  # shellcheck disable=SC2086
  if ! compose_color "$v" "$new_c" up -d --no-build --no-deps --remove-orphans $apps ||
    ! wait_port_healthy "${PORT[$new_c]}"; then
    compose_color "$v" "$new_c" ps >&2 || true
    compose_color "$v" "$new_c" down >&2 || true
    die "$v did not become healthy in $new_c; nothing was switched, ${cur_v:-nothing} keeps serving"
  fi
  switch_upstream "${PORT[$new_c]}"
  if ((legacy)); then
    log "retiring the pre-blue/green app containers (data layer untouched)"
    compose_data "$cur_v" rm -sf api api-worker scanner web >&2
  elif [[ -n $cur_c ]]; then
    compose_color "$(color_version "$cur_c")" "$cur_c" stop >&2
  fi
  echo "$new_c" >"$STATE/active_color"
  echo "$v" >"$STATE/$new_c.version"
  if [[ -n $cur_v && $cur_v != "$v" ]]; then ln -sfn "$(release_dir "$cur_v")" "$ROOT/previous"; fi
  ln -sfn "$(release_dir "$v")" "$ROOT/current"
  log "ACTIVE: $v in $new_c (healthy, serving)"
}

cmd_rollback() {
  local cur_c prev_c cur_v prev_v
  cur_c=$(active_color); [[ -n $cur_c ]] || die "no active colour recorded"
  prev_c=$(other_color "$cur_c"); cur_v=$(color_version "$cur_c"); prev_v=$(color_version "$prev_c")
  [[ -n $prev_v ]] || die "no previous release recorded in $prev_c"
  predeploy_backup
  log "rolling back $cur_v ($cur_c) -> $prev_v ($prev_c); schema is left as is (expand-only)"
  local apps; apps=$(app_services "$prev_v")
  # shellcheck disable=SC2086
  compose_color "$prev_v" "$prev_c" up -d --no-build --no-deps $apps
  wait_port_healthy "${PORT[$prev_c]}" || die "previous release $prev_v is not healthy; $cur_v keeps serving"
  switch_upstream "${PORT[$prev_c]}"
  compose_color "$cur_v" "$cur_c" stop >&2
  echo "$prev_c" >"$STATE/active_color"
  ln -sfn "$(release_dir "$cur_v")" "$ROOT/previous"
  ln -sfn "$(release_dir "$prev_v")" "$ROOT/current"
  log "ROLLED BACK: $prev_v serving from $prev_c; $cur_v kept (stopped) in $cur_c"
}

cmd_status() {
  local c; c=$(active_color)
  echo "active=${c:-none} current=$(current_version) previous=$(previous_version)"
  echo "blue=$(color_version blue) green=$(color_version green)"
  echo "upstream: $(grep -oE 'server [^;]+' "$UPSTREAM_CONF" 2>/dev/null || echo none)"
  docker ps -a --format '{{.Names}}\t{{.Status}}' | { grep -E '^guardhub-' || true; } | sort
  if health_ok; then echo "active colour health: ok"; else echo "active colour health: NOT ok"; fi
  if public_health; then echo "public health: ok"; else echo "public health: NOT ok"; fi
  bash "$OFFSITE" status || echo "offsite: status unavailable"
  echo "offsite pre-deploy copy: $(cat "$STATE/offsite-predeploy.status" 2>/dev/null || echo none)"
}

cmd_exec() { # exec <service> <cmd...> in the active colour
  local svc=${1:?service}; shift
  local c; c=$(active_color); [[ -n $c ]] || die "no active colour"
  docker exec -i "guardhub-$c-$svc-1" "$@"
}

case ${1:-} in
  activate) cmd_activate "${2:-}" ;;
  rollback) cmd_rollback ;;
  backup) cmd_backup_with_offsite ;;
  predeploy-backup) predeploy_backup ;;
  restore-drill) cmd_restore_drill "${2:-}" ;; # "--offsite" or a dump path
  status) cmd_status ;;
  exec) shift; cmd_exec "$@" ;;
  _offsite-push-bg) cmd_offsite_push_bg "${2:-}" ;; # internal (predeploy_backup)
  *) sed -n '2,26p' "$0"; exit 2 ;;
esac
