<img src="assets/zen.jpg" width="100%" alt="Ryzen 7 7800X3D">

[← syszen](README.md) · [Релизы](https://github.com/alexico30/syszen/releases) · [Issues](https://github.com/alexico30/syszen/issues)

# syszen для ПК автора

Этот вариант рассчитан на Ryzen 7 7800X3D, Radeon RX 6700 и пользователя с UID 1000. Он устанавливает защиту памяти `MemoryLow=12G`. Для других ПК используйте [обычную версию Linux](https://github.com/alexico30/syszen/tree/main).

## Установка и обновление

Распакуйте архив `my-pc`, откройте в нём терминал и выполните команду без `sudo`. Подтвердите установку в появившемся окне.

```bash
make deploy-my-pc
```

Если программа добавила вас в группу `syszen-hw`, выйдите из сеанса и войдите снова. Проверьте запуск одной командой.

```bash
syszen check
```

**OK** — работает. **WARN** — есть ограничения. **FAIL** — проверка не прошла. Подробности покажет `syszen doctor`.

<details>
<summary>Что меняется при установке</summary>

Из исходников команда выполнит `make check` и соберёт релиз под `znver4`. Из архива она установит готовый `./syszen` без Cargo и исходников. В обоих случаях пользовательский юнит запускает `~/.local/bin/syszen`, а `make install-system` устанавливает отдельную системную копию (по умолчанию `/usr/local/bin/syszen`) и системные компоненты. Скрипт сверяет версию пользовательской копии с `Cargo.toml` или с бинарником из архива.

Для системной части достаточно одной графической авторизации `pkexec`/polkit. Деплой включает автозапуск `syszen-helper.socket` и пользовательского `syszen.service`, запускает их в текущей сессии и выполняет `syszen doctor`. Если скрипт добавил пользователя в `syszen-hw`, выйди из графической сессии и войди снова, чтобы демон получил доступ к сокету аппаратного помощника. Активный Network Guard в v1.3.0 по умолчанию выключен.

Существующий `/etc/syszen.conf` сохраняется, а новый пример устанавливается рядом как `/etc/syszen.conf.example`. Чтобы заменить конфиг и сохранить резервную копию с отметкой времени, запусти `SYSZEN_UPDATE_CONFIG=1 make deploy-my-pc`.

Overlay также устанавливает persistent drop-in `60-syszen-memory-low.conf` с `MemoryLow=12G` для `user.slice`, `user-1000.slice`, `user@1000.service` и `app.slice`: при деплое через Makefile системные drop-in попадают в `/etc/systemd/system/*.d`, в Arch-пакете — в `/usr/lib/systemd/system/*.d`, а `app.slice` — в `/usr/lib/systemd/user/app.slice.d`. Deploy дополнительно применяет тот же бюджет runtime через `systemctl set-property --runtime` и проверяет readback `MemoryLow=12884901888` и cgroup `memory.low` всех предков. Новый бюджет применяется в текущей сессии. Значения предков не суммируются: это общий потолок, который `memory_recursiveprot` распределяет между leaf Game/Protected `memory.low`; 12 GiB на машине с 14,7 GiB RAM оставляют более 2 GiB вне пользовательского поддерева. Если файл с тем же именем уже существует и отличается, установка останавливается и не затирает чужой drop-in; существующий `50-oomd.conf` не трогается. `make uninstall-system` удаляет только побайтно совпадающие syszen drop-in, после чего нужно проверить runtime `MemoryLow` после daemon-reload или перезагрузки.

Под `scx_lavd` пропорциональные `cpu.weight`/`cpu.idle`/uclamp не считаются доказанными дозами и не записываются как таковые: живые измерения показали, что они, nice, `SCHED_IDLE` и `cpu.max` не меняли долю CPU или квоту в проверенных сценариях, а `cpuset`, freeze и `io.max` действовали. Поэтому CPU-виновник stutter временно сужается через `cpuset`, а без iocost IO-доза идёт через ограниченные `io.max` caps и `io.latency` target вместо неэффективного `io.weight`.

`packaging/arch/PKGBUILD` собирает текущий checkout в Arch-стандартные пути (`/usr/bin`, `/usr/lib/systemd/...`), включая MemoryLow drop-in через `make install-system`, но из-за `znver4` пакет остаётся host-specific и не предназначен для распространения как generic `x86_64`.

</details>

## Диагностика, Stutter DNA и Web Cockpit

- **`syszen watch`** — live TUI-монитор со sparkline-графиками PSI/Stutter, полосой **Stutter DNA** и топ-процессами.
- **`syszen why [--json]`** — короткий разбор последнего фриза из **Freeze Black Box** и карточка последнего микро-эксперимента без лишнего цикла опроса.
- **`syszen explain [live|last|policy|<query>]`** — каузальный разбор статтеров по 7 осям (`cpu_runqueue_contention`, `direct_reclaim_stall`, `swap_thrash_refault`, `vram_gtt_spill`, `io_wait_contention`, `irq_dpc_latency`, `thermal_limit`), проверка Diff-in-Diff результата (`improved` / откат) и таблица **Policy Memory** (`policy`).
- **`syszen ui --port=7878`** — защищённый локальный Web Cockpit (`127.0.0.1` + `#token=` из OS CSPRNG + строгий CSP, SSE-поток + `?mini=1` HUD).
- **`syszen export-html report.html`** — автономный offline Flight Recorder HTML без внешних зависимостей.
- **`syszen bench`** — A/B/B/A nice/yield probe задержек wakeup под фоновой нагрузкой; под `scx_lavd` он не доказывает изоляцию, потому что планировщик может игнорировать nice/yield, а реальную политику несут `cpuset`, freeze, memory и `io.max`/`io.latency`.

## Профиль v1.3.0 (`my-pc`)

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
