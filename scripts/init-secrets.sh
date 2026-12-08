#!/usr/bin/env sh
# Creates the local AES-256 key for the audit log (git-ignored).
# Production: use a secrets manager (Vault, AWS Secrets Manager, ...) instead.
#
# The key decrypts every original message, so the file is mode 600 (owner
# only). The container's app user is uid 1000 and Compose mounts the file with
# its host owner and mode, so it must be owned by uid 1000:
# - Linux, run as uid 1000 (the usual first desktop user): nothing to do.
# - Linux, any other user: run this script with sudo; it chowns the file to 1000.
# - Docker Desktop (macOS/Windows): file sharing maps ownership, nothing to do.
set -eu
cd "$(dirname "$0")/.."
KEY_FILE=secrets/audit_key.txt
APP_UID=1000

if [ -s "$KEY_FILE" ]; then
  echo "$KEY_FILE already exists; keeping it (old audit records need it to decrypt)."
else
  mkdir -p secrets
  # umask so the key is never readable by others, even for a moment.
  (umask 077 && openssl rand -base64 32 > "$KEY_FILE")
  echo "Created $KEY_FILE"
fi
chmod 600 "$KEY_FILE"

if [ "$(id -u)" = 0 ]; then
  chown "$APP_UID:$APP_UID" "$KEY_FILE"
elif [ "$(id -u)" != "$APP_UID" ] && [ "$(uname -s)" = Linux ]; then
  echo "Warning: the container user (uid $APP_UID) cannot read $KEY_FILE." >&2
  echo "Run: sudo chown $APP_UID:$APP_UID $KEY_FILE" >&2
fi
