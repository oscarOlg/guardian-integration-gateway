#!/usr/bin/env sh
# Creates the local AES-256 key for the audit log (git-ignored).
# Production: use a secrets manager (Vault, AWS Secrets Manager, ...) instead.
set -eu
cd "$(dirname "$0")/.."
KEY_FILE=secrets/audit_key.txt
if [ -s "$KEY_FILE" ]; then
  echo "$KEY_FILE already exists; keeping it (old audit records need it to decrypt)."
  exit 0
fi
mkdir -p secrets
openssl rand -base64 32 > "$KEY_FILE"
# Readable by the container's unprivileged user (uid 1000) through the bind mount.
chmod 644 "$KEY_FILE"
echo "Created $KEY_FILE"
