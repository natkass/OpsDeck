#!/bin/sh
# OpsDeck container entrypoint: prepare SSH material and inventory, then exec.
set -eu

HOME="${HOME:-/home/opsdeck}"
APP_DIR="${OPSDECK_APP_DIR:-/app}"
HOST_SSH_DIR="${OPSDECK_HOST_SSH_DIR:-/host-ssh}"
export HOME

# The host ~/.ssh mount is read-only. Copy it into the writable tmpfs at
# $HOME/.ssh so ssh can update known_hosts while the host directory (and its
# config file) stays untouched.
mkdir -p "$HOME/.ssh"
chmod 700 "$HOME/.ssh"
if [ -d "$HOST_SSH_DIR" ]; then
  # -R (not -a): do not try to preserve host ownership inside the container.
  cp -R "$HOST_SSH_DIR/." "$HOME/.ssh/" 2>/dev/null || true
fi
# Enforce the directory mode again in case cp copied the source mode.
chmod 700 "$HOME/.ssh"

# Private keys must not be group/world readable; public keys are fine.
find "$HOME/.ssh" -type f \
  ! -name '*.pub' ! -name 'known_hosts' ! -name 'known_hosts.old' ! -name 'config' \
  -exec chmod 600 {} + 2>/dev/null || true
find "$HOME/.ssh" -type f -name '*.pub' -exec chmod 644 {} + 2>/dev/null || true
[ -f "$HOME/.ssh/known_hosts" ] || : > "$HOME/.ssh/known_hosts"
chmod 600 "$HOME/.ssh/known_hosts" 2>/dev/null || true

# The inventory directory must be bind-mounted; it stores servers.yaml,
# the auth database and settings. Never bake it into the image.
if [ ! -f "$APP_DIR/inventory/servers.yaml" ]; then
  echo "opsdeck: $APP_DIR/inventory/servers.yaml not found. Mount the inventory directory at $APP_DIR/inventory." >&2
  exit 1
fi
if [ ! -w "$APP_DIR/inventory" ]; then
  echo "opsdeck: $APP_DIR/inventory is not writable by uid $(id -u). Match the bind-mount owner or build with your UID/GID." >&2
  exit 1
fi

# Regenerate inventory/ssh_config from servers.yaml. This never touches
# ~/.ssh/config.
python3 "$APP_DIR/generate_config.py"

exec "$@"
