#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
make test
make build
make install-user
sudo make install-system
sudo install -Dm644 config/syszen.conf.example /etc/syszen.conf
sudo systemctl restart syszen-helper.socket syszen-helper.service
systemctl --user restart syszen.service
sleep 1
syszen doctor
