#!/usr/bin/env bash
# Regenerates Wolverine handler code into src/Neti.Host/Internal/Generated. Rerun after adding or changing handlers.
set -euo pipefail

host="$(cd "$(dirname "$0")/../src/Neti.Host" && pwd)"
cd "$host"

backup="$(mktemp -d)"
[[ -d Internal/Generated ]] && mv Internal/Generated "$backup/"
restore() { rm -rf Internal/Generated; [[ -d "$backup/Generated" ]] && mv "$backup/Generated" Internal/; }
trap restore ERR

Neti__Auth__Issuer=http://localhost \
ConnectionStrings__Postgres="Host=localhost;Database=neti-codegen" \
ConnectionStrings__Redis= \
  dotnet run -c Release -- codegen write

rm -rf "$backup"
