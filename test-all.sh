#!/bin/bash
# Every test: core (KeePass compatibility, KeePassXC where installed), the app end to end, the server,
# and the server against the official Bitwarden CLI where bw is installed.
set -e
cd "$(dirname "$0")"
dotnet test tests/Vault.Tests
dotnet test tests/Vault.ServerTests
dotnet run --project tests/Vault.AppSmoke -- "${1:-$(mktemp -d)}"
if command -v bw >/dev/null; then ./tests/bw-compat.sh; else echo "bw not installed: Bitwarden CLI compatibility skipped"; fi
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then ./tests/pg-upgrade.sh; else echo "Docker not running: PostgreSQL upgrade test skipped"; fi
