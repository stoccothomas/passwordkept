#!/bin/bash
# Passwordkept - password manager
# Original project by Thomas Stocco
# SPDX-License-Identifier: GPL-3.0-or-later (with additional terms, see LICENSE-ADDITIONAL-TERMS.md)
#
# Upgrade of a real server with its data: PostgreSQL 17 in Docker, filled by the published image of the previous
# version (PREVIOUS, by default 0.3.12-test), then opened by the server built from this checkout, which must add
# what is new to the database and keep everything. Needs Docker. Exit code 0 when everything passed.
set -euo pipefail
cd "$(dirname "$0")/.."
PREVIOUS="${PREVIOUS:-0.3.12-test}"
NET=pk-upgrade-$$; DB=pk-upgrade-db-$$; OLD=pk-upgrade-old-$$; ADMIN=upgrade-admin-token; PGPW=upgrade-db-password
T=$(mktemp -d)
cleanup() { [ -n "${NEW:-}" ] && kill "$NEW" 2>/dev/null; docker rm -fv "$OLD" "$DB" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1; docker image prune -f >/dev/null 2>&1; rm -rf "$T"; }
trap cleanup EXIT

docker network create "$NET" >/dev/null
docker run -d --name "$DB" --network "$NET" -p 127.0.0.1:55432:5432 -e POSTGRES_DB=passwordkept -e POSTGRES_USER=passwordkept \
  -e POSTGRES_PASSWORD=$PGPW postgres:17 >/dev/null
for i in $(seq 60); do docker exec "$DB" pg_isready -U passwordkept >/dev/null 2>&1 && break; sleep 1; done
sleep 2

echo "== previous version $PREVIOUS"
docker run -d --name "$OLD" --network "$NET" -p 127.0.0.1:18080:8080 -e PK_ADMIN_TOKEN=$ADMIN -e PK_PUBLIC_URL=http://localhost:18080 \
  -e PK_DATABASE=postgres -e "PK_CONNECTION_STRING=Host=$DB;Database=passwordkept;Username=passwordkept;Password=$PGPW" \
  "ghcr.io/stoccothomas/passwordkept-server:$PREVIOUS" >/dev/null
for i in $(seq 60); do curl -fs http://localhost:18080/alive >/dev/null && break; sleep 1; done
PK_UPGRADE_URL=http://localhost:18080 PK_UPGRADE_ADMIN=$ADMIN PK_UPGRADE_PHASE=seed \
  dotnet test tests/Vault.ServerTests --filter "FullyQualifiedName~UpgradeTests" --nologo -v q
docker rm -fv "$OLD" >/dev/null

echo "== this version on the same database"
dotnet build src/Vault.Server -v q --nologo >/dev/null
env PK_DATA="$T/data" PK_ADMIN_TOKEN=$ADMIN PK_PUBLIC_URL=http://localhost:18081 ASPNETCORE_URLS=http://localhost:18081 \
  PK_DATABASE=postgres "PK_CONNECTION_STRING=Host=localhost;Port=55432;Database=passwordkept;Username=passwordkept;Password=$PGPW" \
  dotnet src/Vault.Server/bin/Debug/net10.0/Vault.Server.dll > "$T/server.log" 2>&1 &
NEW=$!
for i in $(seq 60); do curl -fs http://localhost:18081/alive >/dev/null && break; sleep 1; done
grep -E "Database: (table|column|index)" "$T/server.log" || true
PK_UPGRADE_URL=http://localhost:18081 PK_UPGRADE_ADMIN=$ADMIN PK_UPGRADE_PHASE=check \
  dotnet test tests/Vault.ServerTests --filter "FullyQualifiedName~UpgradeTests" --nologo -v q
# The columns of 0.3.13 are added only when starting from an older version.
[[ "$PREVIOUS" > "0.3.13" ]] || grep -q "column OrgUsers.ResetPasswordKey added\|column \"OrgUsers\".\"ResetPasswordKey\" added\|Database: column OrgUsers.ResetPasswordKey added" "$T/server.log" \
  || { echo "FAIL: the new columns were not added"; exit 1; }
echo "ALL OK"
