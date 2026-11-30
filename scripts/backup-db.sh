#!/usr/bin/env sh
set -eu
umask 077
mkdir -p backups
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out="backups/lingobloom-${stamp}.sql.gz"
docker compose --env-file .env -f docker-compose.prod.yml exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip -c > "$out"
echo "Database backup written to $out"
echo "Copy this file to encrypted off-host storage and periodically test restoration."
