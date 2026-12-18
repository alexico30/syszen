# syszen — `my-pc` branch (Workstation Overlay)

Персональная ветка поверх `main` для конкретной конфигурации:
- **CPU:** AMD Ryzen 7 7800X3D (`-C target-cpu=znver4` в `.cargo/config.toml`, 96 MiB 3D V-Cache, SMT/IRQ `cpuset` steering)
- **GPU:** AMD Radeon RX 6700 (`gpu_profile = 1` -> `3D_FULL_SCREEN`, Thermal TTL horizon + динамический backoff >= 83°C)
- **OS:** Arch / CachyOS (`sched_ext` `scx_lavd`, `MGLRU`, `systemd-oomd` cooperation)
- **ZRAM:** `/dev/zram0` в гибридном режиме `lzo-rle zstd(level=3)` (быстрый swap-out + фоновая перепаковка в `zstd`)

## Деплой одной командой

```bash
make deploy-my-pc
make install-applet   # опционально: апплет Cinnamon на панель
```

Команда прогонит `make check`, соберёт релиз под `znver4`, установит бинарники и systemd-юниты, перезапустит оба сервиса и сразу запустит `syszen doctor`. Системная часть выполняется одной графической авторизацией `pkexec`/polkit, без `sudo`. Существующий `/etc/syszen.conf` сохраняется; новый пример кладётся рядом как `/etc/syszen.conf.example`. Чтобы заменить конфиг overlay-версией с timestamped backup, запусти `SYSZEN_UPDATE_CONFIG=1 make deploy-my-pc`.

`packaging/arch/PKGBUILD` собирает текущий checkout в Arch-стандартные пути (`/usr/bin`, `/usr/lib/systemd/...`), но из-за `znver4` пакет остаётся host-specific и не предназначен для распространения как generic `x86_64`.

## Диагностика, Stutter DNA и Web Cockpit

- **`syszen watch`** — live TUI-монитор со sparkline-графиками PSI/Stutter, полосой **Stutter DNA** и топ-процессами.
- **`syszen why [--json]`** — короткий разбор последнего фриза из **Freeze Black Box** и карточка последнего микро-эксперимента без лишнего цикла опроса.
- **`syszen explain [live|last|policy|<query>]`** — каузальный разбор статтеров по 7 осям (`cpu_runqueue_contention`, `direct_reclaim_stall`, `swap_thrash_refault`, `vram_gtt_spill`, `io_wait_contention`, `irq_dpc_latency`, `thermal_limit`), проверка Diff-in-Diff результата (`improved` / откат) и таблица **Policy Memory** (`policy`).
- **`syszen ui --port=7878`** — защищённый локальный Web Cockpit (`127.0.0.1` + `#token=` из OS CSPRNG + строгий CSP, SSE-поток + `?mini=1` HUD).
- **`syszen export-html report.html`** — автономный offline Flight Recorder HTML без внешних зависимостей.
- **`syszen bench`** — A/B/B/A бенчмарк задержек wakeup под фоновой нагрузкой.

## Профиль v1.2.1 (`my-pc`)

В `config/syszen.conf.example` по умолчанию активен `aggressiveness = aggressive` с автошкалой порогов памяти (`0 = auto`), а также включены `enable_thp_tuning` (THP defrag -> `defer+madvise` в играх с откатом), `enable_ready_room` (ограниченный прогрев shader-кэшей при старте игры) и `enable_janitor` (безопасная фоновая ревизия кэшей вне Gaming mode). Для точечной маркировки фоновых scope доступен `deferrable_whitelist`.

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
