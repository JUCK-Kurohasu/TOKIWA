#!/usr/bin/env bash
# Start the Compose stacks with an already built image and check what unit tests cannot (audits #105 #109 #110):
#
#   1. deploy/compose.yaml (SQLite): the server becomes healthy and gets only its allowlisted variables — a value set
#      only in .env arrives, while POSTGRES_PASSWORD and the Gate's token from the same .env do not. The database
#      file is mode 600 (#111).
#   2. deploy/compose.yaml --profile postgres: the hardened (read-only) postgres starts, the server connects as the
#      separate application role, which is not a superuser and owns the tables.
#   3. lab/compose.yaml --profile agent: server, gate, victim and the hardened nginx start and answer.
#
#   scripts/compose-smoke.sh tokiwa:ci
#
# Needs Docker Engine 26+ (volume subpath in the lab) and Compose v2. On failure, prints `ps` and the logs.
set -euo pipefail

IMAGE="${1:?usage: compose-smoke.sh <image>}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
PROJECT=""
COMPOSE=()

fail() {
	echo "FAIL: $*" >&2
	exit 1
}

dump() {
	if [ "${#COMPOSE[@]}" -gt 0 ]; then
		"${COMPOSE[@]}" ps -a || true
		"${COMPOSE[@]}" logs --no-color --tail 200 || true
	fi
}

cleanup() {
	local rc=$?
	if [ "$rc" -ne 0 ]; then
		echo "--- compose state after failure (project ${PROJECT}) ---" >&2
		dump >&2
	fi
	if [ "${#COMPOSE[@]}" -gt 0 ]; then
		"${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
	fi
	rm -rf "$WORK"
	exit "$rc"
}
trap cleanup EXIT

# wait_healthy <service> [seconds]: the service's container reports healthy (fails early if it exited).
wait_healthy() {
	local service="$1" limit="${2:-180}" cid status
	for _ in $(seq 1 "$limit"); do
		cid="$("${COMPOSE[@]}" ps -q "$service" || true)"
		if [ -n "$cid" ]; then
			status="$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}' "$cid")"
			case "$status" in
			healthy) return 0 ;;
			exited | dead | unhealthy) fail "$service is $status" ;;
			esac
		fi
		sleep 1
	done
	fail "$service did not become healthy within ${limit}s"
}

# wait_http <url> [seconds]: GET returns 2xx/3xx.
wait_http() {
	local url="$1" limit="${2:-90}"
	for _ in $(seq 1 "$limit"); do
		if curl -fsS -o /dev/null "$url"; then
			return 0
		fi
		sleep 1
	done
	fail "$url did not answer within ${limit}s"
}

use_project() {
	PROJECT="$1"
	shift
	COMPOSE=(docker compose -p "$PROJECT" "$@")
}

stop_project() {
	"${COMPOSE[@]}" down -v --remove-orphans >/dev/null
	COMPOSE=()
}

in_server() {
	"${COMPOSE[@]}" exec -T tokiwa "$@"
}

# ----------------------------------------------------------------------------------------------- 1. deploy, SQLite
echo "== deploy/compose.yaml (SQLite)"
cat >"$WORK/sqlite.env" <<'ENV'
TOKIWA_SERVER__BASE_URL=http://smoke.invalid:8788
TOKIWA_LOG_LEVEL=INFO
POSTGRES_PASSWORD=superuser-secret-not-for-the-server
TOKIWA_GATE__INGEST_TOKEN=tkw_gate_token_not_for_the_server
COMPOSE_PROJECT_NAME=ignored-by-smoke
TOKIWA_MEM_LIMIT=1g
ENV
use_project tokiwa-smoke-sqlite -f "$ROOT/deploy/compose.yaml" --env-file "$WORK/sqlite.env"
TOKIWA_IMAGE="$IMAGE" TOKIWA_PORT=18788 "${COMPOSE[@]}" up -d --no-build tokiwa
wait_healthy tokiwa
wait_http http://127.0.0.1:18788/api/v1/health
[ "$(in_server printenv TOKIWA_SERVER__BASE_URL)" = "http://smoke.invalid:8788" ] ||
	fail "a setting from .env did not reach the server"
for name in POSTGRES_PASSWORD TOKIWA_GATE__INGEST_TOKEN COMPOSE_PROJECT_NAME; do
	if in_server printenv "$name" >/dev/null; then
		fail "$name from .env reached the server (audit #110)"
	fi
done
# Every TOKIWA_* default of the image survives the allowlist. A value-less `environment` key whose variable is not
# in .env removes the image's value: that put the DB and keys under /data/data and dropped the UI and the bundled
# Sigma rules (regression of #110). Compared with the image itself, so a new ENV line is covered too.
defaults="$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$IMAGE" | grep '^TOKIWA_' || true)"
[ -n "$defaults" ] || fail "no TOKIWA_* ENV in $IMAGE"
while IFS='=' read -r name value; do
	[ "$(in_server printenv "$name" || true)" = "$value" ] || fail "the image default $name=$value was lost"
done <<<"$defaults"
curl -fsS http://127.0.0.1:18788/ | grep -qi '<!doctype html' || fail "the UI is not served at /"
# Opt-in resource limit from .env (#207): applied to the container, and it is not a server setting.
[ "$(docker inspect -f '{{.HostConfig.Memory}}' "$("${COMPOSE[@]}" ps -q tokiwa)")" = "1073741824" ] ||
	fail "TOKIWA_MEM_LIMIT=1g was not applied"
in_server tokiwa db status >/dev/null || fail "tokiwa db status: schema not current"
# The database is readable by its owner only (audit #111: it was 0644 while secret.key was 0600).
for f in /data/tokiwa.db /data/secret.key; do
	mode="$(in_server stat -c %a "$f")"
	[ "$mode" = "600" ] || fail "$f has mode $mode (expected 600)"
done
# The documented upgrade procedure (docs/deploy.md §6): stop, migrate in a one-off container, start again.
"${COMPOSE[@]}" stop tokiwa >/dev/null
TOKIWA_IMAGE="$IMAGE" "${COMPOSE[@]}" run --rm --no-deps tokiwa db upgrade | grep -q "now at" ||
	fail "tokiwa db upgrade in a one-off container"
TOKIWA_IMAGE="$IMAGE" TOKIWA_PORT=18788 "${COMPOSE[@]}" up -d --no-build tokiwa
wait_healthy tokiwa
# The documented .env check (a mode-600 file, read with the caller's uid).
printf 'TOKIWA_SERVER__BASE_URL=http://x\nTOKIWA_LLM_PROVIDER=mock\n' >"$WORK/check.env"
chmod 600 "$WORK/check.env"
set +e
out="$(docker run --rm --user "$(id -u):$(id -g)" -v "$WORK/check.env:/tmp/.env:ro" "$IMAGE" config check-env /tmp/.env 2>&1)"
rc=$?
set -e
if [ "$rc" != "1" ] || ! grep -q "TOKIWA_LLM_PROVIDER" <<<"$out"; then
	fail "config check-env did not report the typo (rc=$rc): $out"
fi
echo "ok: allowlisted environment, image defaults kept, UI served, healthy, schema current, DB mode 600, db upgrade and check-env run in the image"
stop_project

# --------------------------------------------------------------------------------------------- 2. deploy, postgres
echo "== deploy/compose.yaml --profile postgres"
cat >"$WORK/pg.env" <<'ENV'
COMPOSE_PROFILES=postgres
POSTGRES_USER=tokiwa
POSTGRES_PASSWORD=0123456789abcdef0123456789abcdef
TOKIWA_DB_APP_PASSWORD=fedcba9876543210fedcba9876543210
TOKIWA_DATABASE__URL=postgresql+asyncpg://tokiwa_app:${TOKIWA_DB_APP_PASSWORD}@postgres:5432/tokiwa
ENV
use_project tokiwa-smoke-pg -f "$ROOT/deploy/compose.yaml" --env-file "$WORK/pg.env"
TOKIWA_IMAGE="$IMAGE" TOKIWA_PORT=18789 "${COMPOSE[@]}" up -d --no-build postgres tokiwa
wait_healthy postgres
wait_healthy tokiwa
wait_http http://127.0.0.1:18789/api/v1/health
psql_tokiwa() {
	"${COMPOSE[@]}" exec -T postgres psql -U tokiwa -d tokiwa -Atc "$1"
}
[ "$(psql_tokiwa "SELECT rolsuper FROM pg_roles WHERE rolname = 'tokiwa_app'")" = "f" ] ||
	fail "tokiwa_app is missing or a superuser"
tables="$(psql_tokiwa "SELECT count(*) FROM pg_tables WHERE schemaname = 'public'")"
foreign="$(psql_tokiwa "SELECT count(*) FROM pg_tables WHERE schemaname = 'public' AND tableowner <> 'tokiwa_app'")"
[ "$tables" -gt 10 ] || fail "the server created only $tables tables"
[ "$foreign" = "0" ] || fail "$foreign tables are not owned by tokiwa_app"
[ -n "$(psql_tokiwa "SELECT version_num FROM alembic_version")" ] || fail "schema not stamped"
[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$("${COMPOSE[@]}" ps -q postgres)")" = "true" ] ||
	fail "postgres root filesystem is writable"
[ "$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}' "$("${COMPOSE[@]}" ps -q tokiwa)")" = "0 0" ] ||
	fail "the server has a resource limit although none was set (#207: opt-in)"
if in_server printenv POSTGRES_PASSWORD >/dev/null; then
	fail "POSTGRES_PASSWORD reached the server"
fi
echo "ok: read-only postgres, server uses tokiwa_app (not superuser, owns ${tables} tables)"
stop_project

# --------------------------------------------------------------------------------------------- 3. lab with agent
echo "== lab/compose.yaml --profile agent"
docker tag "$IMAGE" tokiwa:lab
use_project tokiwa-smoke-lab -f "$ROOT/lab/compose.yaml" --profile agent
"${COMPOSE[@]}" build victim
"${COMPOSE[@]}" up -d --no-build
wait_healthy tokiwa
wait_http http://127.0.0.1:8788/api/v1/health
wait_http http://127.0.0.1:8080/ 120 # gate -> victim
wait_http http://127.0.0.1:8081/ 60  # hardened nginx -> victim
for service in nginx victim gate agent; do
	cid="$("${COMPOSE[@]}" ps -q "$service")"
	[ -n "$cid" ] || fail "$service has no container"
	state="$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$cid")"
	[ "$state" = "running 0" ] || fail "$service is '$state' (expected running, no restarts)"
done
[ "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$("${COMPOSE[@]}" ps -q nginx)")" = "true" ] ||
	fail "nginx root filesystem is writable"
echo "ok: lab server, gate, victim, read-only nginx and agent running"
stop_project

echo "compose smoke: all stacks passed"
