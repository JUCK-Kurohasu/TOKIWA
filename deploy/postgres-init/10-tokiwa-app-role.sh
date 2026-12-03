#!/bin/sh
# Least-privilege database role for the TOKIWA server (audit #110).
#
# Run once by the official postgres image when it initialises an empty data volume (/docker-entrypoint-initdb.d).
# POSTGRES_USER stays the superuser (for backups and maintenance); the server connects as TOKIWA_DB_APP_USER, which
# owns the database (so it can create and migrate its tables) but is not a superuser and cannot create roles or
# databases. Without TOKIWA_DB_APP_PASSWORD nothing happens and the server keeps using POSTGRES_USER.
# Existing volumes are not touched: docs/deploy.md has the SQL to run by hand.
#
# Written to work both executed and sourced by the entrypoint: no `exit`, no `set -e`.

app_password="${TOKIWA_DB_APP_PASSWORD:-}"
if [ -z "$app_password" ] && [ -n "${TOKIWA_DB_APP_PASSWORD_FILE:-}" ]; then
	app_password="$(cat "$TOKIWA_DB_APP_PASSWORD_FILE")"
fi
app_user="${TOKIWA_DB_APP_USER:-tokiwa_app}"

if [ -z "$app_password" ]; then
	echo "tokiwa: TOKIWA_DB_APP_PASSWORD is not set; no separate application role (the server uses ${POSTGRES_USER})"
else
	psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
		-v app_user="$app_user" -v app_password="$app_password" <<'SQL'
CREATE ROLE :"app_user" LOGIN PASSWORD :'app_password' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION;
SELECT format('ALTER DATABASE %I OWNER TO %I', current_database(), :'app_user') \gexec
SQL
	echo "tokiwa: created role ${app_user} (owner of ${POSTGRES_DB}, not a superuser)"
fi
unset app_password app_user
