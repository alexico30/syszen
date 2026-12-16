# syszen — `my-pc` branch (Workstation Overlay)

Персональная ветка поверх `main` для конкретной конфигурации:
- **CPU:** AMD Ryzen 7 7800X3D (`-C target-cpu=znver4` в `.cargo/config.toml`)
- **GPU:** AMD Radeon RX 6700 (`gpu_profile = 1` -> `3D_FULL_SCREEN`)
- **OS:** Arch / CachyOS (`sched_ext` `scx_lavd`, `MGLRU`, `systemd`)
- **ZRAM:** `/dev/zram0` в гибридном режиме `lzo-rle zstd(level=3)`

## Быстрое обновление системы из этой ветки

```bash
make test
make install-user
sudo make install-system
sudo systemctl restart syszen-helper.socket syszen-helper.service
systemctl --user restart syszen.service
```

Все общие исправления делаются в `main` и подтягиваются сюда через `git merge main`.
