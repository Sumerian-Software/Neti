#!/usr/bin/env bash
# Creates the secret files docker-compose.yml reads from secrets/. Existing files are kept.
set -euo pipefail

dir="$(cd "$(dirname "$0")/.." && pwd)/secrets"
umask 077
mkdir -p "$dir"
chmod 700 "$dir"

write() {
    local name="$1" value="$2"
    if [[ -e "$dir/$name" ]]; then
        echo "kept    secrets/$name"
        return
    fi
    printf '%s' "$value" > "$dir/$name"
    chmod 600 "$dir/$name"
    echo "created secrets/$name"
}

if [[ -e "$dir/postgres_password" ]]; then
    password="$(cat "$dir/postgres_password")"
else
    password="$(openssl rand -hex 24)"
fi
write postgres_password "$password"
write ConnectionStrings__Postgres "Host=postgres;Database=neti;Username=neti;Password=$password"
write Neti__Secrets__Keys__0__Key "$(openssl rand -base64 32)"
