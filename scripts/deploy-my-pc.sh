#!/usr/bin/env bash
set -euo pipefail

uid=$(id -u)
if [[ "$uid" != 1000 ]]; then
  echo "deploy-my-pc requires the desktop user with UID 1000 (current UID: $uid). Run it as that user, without sudo." >&2
  exit 1
fi

cd "$(dirname "$0")/.."
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"

syszen_version() {
  local output name version
  if ! output=$("$1" --version); then
    echo "Cannot read syszen version from $1" >&2
    return 1
  fi
  read -r name version _ <<< "$output"
  if [[ "$name" != syszen || ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.+-]+)?$ ]]; then
    echo "Unexpected version output from $1: $output" >&2
    return 1
  fi
  printf '%s\n' "$version"
}

user_bin="$HOME/.local/bin/syszen"
if [[ -f Cargo.toml ]]; then
  expected_version=$(awk -F'"' '/^version = / {print $2; exit}' Cargo.toml)
  if [[ -z "$expected_version" ]]; then
    echo "Cannot read syszen version from Cargo.toml" >&2
    exit 1
  fi
  make check
  make install-user
else
  if [[ ! -x ./syszen || ! -f ./syszen ]]; then
    echo "Missing executable ./syszen. Re-extract the my-pc release archive." >&2
    exit 1
  fi
  expected_version=$(syszen_version ./syszen)
  install -Dm755 ./syszen "$user_bin"
  install -Dm644 systemd/syszen.service "$HOME/.config/systemd/user/syszen.service"
fi
actual_version=$(syszen_version "$user_bin")
if [[ "$actual_version" != "$expected_version" ]]; then
  echo "Unexpected installed version: $actual_version (expected $expected_version)" >&2
  exit 1
fi

# One graphical polkit authorization for the whole privileged section:
# system install, persistent MemoryLow drop-ins, runtime MemoryLow budget,
# config preservation/update and helper restart.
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
# Persistent drop-ins cover reboot; set-property applies the same shared
# budget to the already running hierarchy without restarting the session.
# Ancestor values do not add up: memory_recursiveprot distributes the
# 12 GiB ceiling to leaf Game/Protected memory.low values.
systemctl set-property --runtime user.slice MemoryLow=12G
systemctl set-property --runtime user-1000.slice MemoryLow=12G
systemctl set-property --runtime user@1000.service MemoryLow=12G
for unit in user.slice user-1000.slice user@1000.service; do
  value=$(systemctl show "$unit" --property=MemoryLow --value)
  if [ "$value" != "12884901888" ]; then
    echo "MemoryLow readback failed for $unit: $value" >&2
    exit 1
  fi
done
for path in /sys/fs/cgroup/user.slice/memory.low /sys/fs/cgroup/user.slice/user-1000.slice/memory.low /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/memory.low; do
  value=$(cat "$path")
  if [ "$value" != "12884901888" ]; then
    echo "memory.low readback failed for $path: $value" >&2
    exit 1
  fi
done
echo "MemoryLow=12G persistent drop-ins installed; system runtime budget verified"
# RULE explicit-file-mode: the hardware helper socket is now 0660 in the
# syszen-hw group (was 0666). Add the deploying user so the gaming boost keeps
# working after this update; otherwise it is silently refused with EPERM.
# pkexec clears SUDO_USER, so the caller passes the real user as $3; falling
# back to id -un inside pkexec would add root instead.
target_user=$3
if [ -n "$target_user" ] && [ "$target_user" != root ]; then
  if ! id -nG "$target_user" | tr " " "\n" | grep -qx syszen-hw; then
    usermod -aG syszen-hw "$target_user"
    echo "Added $target_user to syszen-hw; re-login required for the hardware boost to work"
  fi
else
  echo "WARN: deploy user unknown inside pkexec; add it manually: sudo usermod -aG syszen-hw <user>" >&2
fi
# Stop the socket-activated service before restarting its socket. Restarting
# both units in one command can fail with "Socket service already active".
systemctl enable syszen-helper.socket
systemctl stop syszen-helper.service
systemctl restart syszen-helper.socket
systemctl start syszen-helper.service
systemctl is-active --quiet syszen-helper.socket
systemctl is-active --quiet syszen-helper.service
' sh "$PWD" "${SYSZEN_UPDATE_CONFIG:-0}" "$(id -un)"

systemctl --user daemon-reload
systemctl --user set-property --runtime app.slice MemoryLow=12G
value=$(systemctl --user show app.slice --property=MemoryLow --value)
if [ "$value" != "12884901888" ]; then
  echo "MemoryLow readback failed for app.slice: $value" >&2
  exit 1
fi
value=$(cat /sys/fs/cgroup/user.slice/user-1000.slice/user@1000.service/app.slice/memory.low)
if [ "$value" != "12884901888" ]; then
  echo "memory.low readback failed for app.slice: $value" >&2
  exit 1
fi
echo "MemoryLow=12G app.slice runtime budget verified"
systemctl --user enable syszen.service
systemctl --user restart syszen.service
systemctl --user is-active --quiet syszen.service
sleep 2
"$user_bin" doctor
"$user_bin" status | grep -E '^(Daemon:|Helper:|Telemetry:)'
