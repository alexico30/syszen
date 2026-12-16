#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

make check
make build
make install-user
sudo make install-system

if [[ ! -f /etc/syszen.conf ]]; then
  sudo install -Dm644 config/syszen.conf.example /etc/syszen.conf
elif sudo cmp -s config/syszen.conf.example /etc/syszen.conf; then
  echo "/etc/syszen.conf is already up to date"
elif [[ "${SYSZEN_UPDATE_CONFIG:-0}" == "1" ]]; then
  backup="/etc/syszen.conf.bak.$(date +%Y%m%d%H%M%S)"
  sudo cp -a /etc/syszen.conf "$backup"
  sudo install -Dm644 config/syszen.conf.example /etc/syszen.conf
  echo "Updated /etc/syszen.conf; previous config saved to $backup"
else
  echo "Preserving existing /etc/syszen.conf (new example: /etc/syszen.conf.example)"
  echo "Run SYSZEN_UPDATE_CONFIG=1 make deploy-my-pc to replace it with a timestamped backup"
fi

# Stop the socket-activated service before restarting its socket. Restarting
# both units in one command can fail with "Socket service already active".
sudo systemctl stop syszen-helper.service
sudo systemctl restart syszen-helper.socket
sudo systemctl start syszen-helper.service
sudo systemctl is-active --quiet syszen-helper.socket
sudo systemctl is-active --quiet syszen-helper.service
systemctl --user restart syszen.service
systemctl --user is-active --quiet syszen.service
sleep 1
"$HOME/.local/bin/syszen" doctor
