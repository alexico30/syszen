# syszen — `my-pc` branch (Workstation Overlay)

Персональная ветка поверх `main` для конкретной конфигурации:
- **CPU:** AMD Ryzen 7 7800X3D (`-C target-cpu=znver4` в `.cargo/config.toml`, 96 MiB 3D V-Cache)
- **GPU:** AMD Radeon RX 6700 (`gpu_profile = 1` -> `3D_FULL_SCREEN`, динамический backoff >= 83°C)
- **OS:** Arch / CachyOS (`sched_ext` `scx_lavd`, `MGLRU`, `systemd-oomd` cooperation)
- **ZRAM:** `/dev/zram0` в гибридном режиме `lzo-rle zstd(level=3)` (быстрый swap-out + фоновая перепаковка в `zstd`)

## Деплой одной командой

```bash
make deploy-my-pc
```

Команда прогонит тесты, соберёт релиз под `znver4`, установит бинарники и systemd-юниты, обновит `/etc/syszen.conf`, перезапустит оба сервиса и сразу запустит `syszen doctor`.

## Автодополнение команд (по желанию)

```bash
# Fish
syszen completions fish > ~/.config/fish/completions/syszen.fish
# Zsh
syszen completions zsh > ~/.zfunc/_syszen
# Bash
syszen completions bash > ~/.local/share/bash-completion/completions/syszen
```

Все общие фичи и исправления развиваются в `main` и подтягиваются сюда через `git merge main`.
