#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

make check
make build
make install-user

# One graphical polkit authorization for the whole privileged section:
# system install, config preservation/update and helper restart.
pkexec sh -c '
set -eu
root=$1
update_config=$2
cd "$root"
make install-system
if [ ! -f /etc/syszen.conf ]; then
  install -Dm644 config/syszen.conf.example /etc/syszen.conf
elif cmp -s config/syszen.conf.example /etc/syszen.conf; then
  echo "/etc/syszen.conf is already up to date"
elif [ "$update_config" = "1" ]; then
  backup="/etc/syszen.conf.bak.$(date +%Y%m%d%H%M%S)"
  cp -a /etc/syszen.conf "$backup"
  install -Dm644 config/syszen.conf.example /etc/syszen.conf
  echo "Updated /etc/syszen.conf; previous config saved to $backup"
else
  echo "Preserving existing /etc/syszen.conf (new example: /etc/syszen.conf.example)"
  echo "Run SYSZEN_UPDATE_CONFIG=1 make deploy-my-pc to replace it with a timestamped backup"
fi
# Stop the socket-activated service before restarting its socket. Restarting
# both units in one command can fail with "Socket service already active".
systemctl stop syszen-helper.service
systemctl restart syszen-helper.socket
systemctl start syszen-helper.service
systemctl is-active --quiet syszen-helper.socket
systemctl is-active --quiet syszen-helper.service
' sh "$PWD" "${SYSZEN_UPDATE_CONFIG:-0}"

systemctl --user restart syszen.service
systemctl --user is-active --quiet syszen.service
sleep 2
expected_version=$(awk -F'"' '/^version = / {print $2; exit}' Cargo.toml)
actual_version=$("$HOME/.local/bin/syszen" --version)
case "$actual_version" in
  *"syszen $expected_version"*) ;;
  *) echo "Unexpected installed version: $actual_version" >&2; exit 1 ;;
esac
"$HOME/.local/bin/syszen" doctor
"$HOME/.local/bin/syszen" status | grep -E '^(Daemon:|Helper:|Telemetry:)'
