<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="syszen logo" src="assets/logo-dark.svg" width="380">
  </picture>
</p>

<p align="center">
  <strong>Автономный каузальный оптимизатор задержек и памяти на чистом Rust (<code>std</code>, 0 сторонних крейтов)</strong>
</p>

<p align="center">
  <a href="https://github.com/alexico30/syszen/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/alexico30/syszen/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/alexico30/syszen/releases"><img alt="Version: v1.2.0" src="https://img.shields.io/badge/release-v1.2.0-34d399?style=flat-square"></a>
  <img alt="Language: Rust pure std" src="https://img.shields.io/badge/Rust-pure%20std%20(0%20crates)-0284c7?style=flat-square">
  <img alt="Daemon RSS" src="https://img.shields.io/badge/daemon%20RSS-~4%20MiB-38bdf8?style=flat-square">
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-Linux%20%7C%20Windows-64748b?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-a78bfa?style=flat-square">
</p>

---

**syszen** работает в фоне, почти не расходует ОЗУ (~4 МиБ RSS для демона и ~2.5 МиБ для по требованию запускаемого `syszen-helper`) и в реальном времени адаптирует систему под сценарий: в простое бережно охлаждает и сжимает неактивный фон без фризов, при компиляции отдаёт приоритет сборке, а при запуске игры мгновенно переводит ресурсы на кадры и так же чисто откатывает все изменения после выхода.

<p align="center">
  <img alt="syszen closed-loop causal architecture" src="assets/architecture.svg" width="880">
</p>

---

## Чем `syszen` отличается от обычных оптимизаторов

Большинство «ускорителей» либо висят тяжёлым Electron-окном, либо дёргают вредные рубильники вроде `drop_caches` и `swapoff`, провоцируя микрофризы. **`syszen`** устроен как замкнутая система управления на штатных механизмах ядра:

| Возможность | Как это работает в `syszen` |
| --- | --- |
| **Stutter DNA (7 осей)** | Читает `schedstat` (`run_delay`), PSI (`/proc/pressure/*`), `vmstat`, DRM `fdinfo` и температуру, раскладывая любой фриз на 7 точных причин: `cpu_runqueue`, `direct_reclaim`, `swap_thrash`, `vram_gtt`, `io_wait`, `irq_dpc`, `thermal`. |
| **Diff-in-Diff + Policy Memory** | Проверяет эффект каждого действия относительно контрольного канала (`psi_irq`). Ведёт каузальную память по приложениям (`profiles.tsv`) с полураспадом 21 день, статистической усадкой (LCB/UCB), карантином вредных мер и 3-уровневой эскалацией дозы. |
| **Freeze Black Box + `syszen why`** | Использует уже существующее кольцо из 60 точек в памяти: показывает цель, пик фриза, его возраст и вероятную причину без нового цикла, постоянного хранилища или лишних записей на диск. |
| **Micro-experiments** | Каждое обратимое действие только по отдельному фоновому scope становится проверяемой карточкой: гипотеза, действие, stall до/после, reward, качество оценки и автоматический rollback при ухудшении. |
| **Resource Arbiter + Culprit Strike** | Ограничения cgroup имеют владельцев (`Role`, `Phase`, `Stutter`, `Thermal`, `Freeze`, `Deferrable`, `DynamicMemory`): снятие одного overlay не стирает чужие, внешние изменения systemd/GameMode/администратора не перезаписываются, а виновный scope выбирается по дельтам счётчиков именно для доминирующей причины фриза и никогда не совпадает с foreground. |
| **I/O Latency Shield + Deferrable Governor** | При устойчивом I/O-давлении фоновые deferrable scope ступенчато получают `io.latency`, `io.max`, веса и, на верхнем уровне, ограниченную заморозку с duty-cycle и staggered resume. Существующие caps никогда не ослабляются; `deferrable_whitelist` применяется только когда весь scope deferrable. |
| **Anon PSS Attribution + THP Guard** | `smaps_rollup` разделяет `Pss_Anon`, `Pss_File` и `Pss_Shmem`: бюджет `MADV_COLD/PAGEOUT` ограничен реальной анонимной памятью, file-heavy scope уходит в cgroup reclaim, а THP defrag в игре мягко переводится из `always/defer` в `defer+madvise` с восстановлением и без вмешательства в явную политику администратора. |
| **Daemon Overhead Budget** | Демон измеряет собственный tick/CPU/RSS, коалесцирует записи runtime JSON по hash и heartbeat, спит в `epoll` до ближайшего реального дедлайна и при устойчивой перегрузке плавно откладывает вспомогательную работу, не задерживая I/O governor. |
| **Ready Room + Janitor** | При входе в игру shader-кэши прогреваются по бюджету доступной памяти и свежести файлов с cooldown от флаппинга режима; безопасная чистка кэшей не конкурирует с игрой за I/O, агрегирует статистику и фиксирует результат в `last_action`. |
| **WorkloadPhase State Machine** | Различает реальный геймплей, `Loading`, `ShaderCompile` и `MenuIdle` — автоматически останавливает агрессивное вытеснение на экранах загрузки, чтобы не замедлять подгрузку ассетов. |
| **Predictive PSI + Refault PD** | Упреждает рост давления памяти по тренду PSI и мгновенно тормозит при всплеске `workingset_refault_anon > 100 pages/s`. |
| **Core/SMT & IRQ `cpuset` Steering** | Строит топологию ядер (`SMT` / `L3` / гибридные `P+E`) + читает дельты `/proc/interrupts`, мягко уводя фоновые скоупы с горячих ядер игры/IRQ и строго откатывая `cpuset.cpus` по RAII (не затирая чужие лимиты). |
| **Thermal Horizon Governor** | Вычисляет прогноз времени до троттлинга (`TTL <= 60s / 30s / 15s`) и плавно приглушает перегрев заранее, не дожидаясь жёсткого срыва частот на `83°C`. |
| **Zero-Crate Cockpit & Flight Recorder** | Локальный веб-кокпит (`syszen ui`) на `127.0.0.1` с SSE-потоком, компактным Mini-HUD (`?mini=1`), защитой от DNS-rebinding, экспортом оффлайн HTML-отчёта (`export-html`) и панель-апплетом для Cinnamon. |

---

## Две изолированные роли (Linux)

1. **`syszen`** (пользовательский демон, TUI, Cockpit и CLI)
   - Спит в `epoll` с нулевой нагрузкой на CPU, просыпаясь только по таймеру, событиям `POLLPRI` **PSI** и `inotify` на `app.slice`.
   - Управляет пользовательским поддеревом **cgroup v2** (`cpu.weight`, `io.weight`, `cpuset.cpus`, `cpu.uclamp`, `memory.low`, `memory.high`, мягкая приостановка фоновых индексеров в играх) с **RAII-откатом**.
   - Публикует телеметрию в `$XDG_RUNTIME_DIR/syszen-{state,stutter,telemetry}.json` и пишет журнал переходов `incidents.jsonl`.

2. **`syszen-helper`** (привилегированный системный помощник)
   - Поднимается **по требованию** через `systemd` socket activation (`/run/syszen-helper.sock`, `SOCK_SEQPACKET`).
   - Проверяет вызывающего через `SO_PEERCRED`, `pidfd` (`SCM_RIGHTS`) и `starttime` процесса, пропускает `VmLck > 0` процессы.
   - Изолирован systemd-песочницей и выполняет только разрешённые действия (`process_madvise`, перепаковку `zram0` `lzo-rle -> zstd`, `/dev/cpu_dma_latency`, `amdgpu` power profile, `vm.watermark_scale_factor`) с мгновенным откатом по таймауту, выходу или `SIGINT`/`SIGTERM`.

---

## Пример вывода в терминале

```text
◈ syszen 1.2.0 — pure-std causal governor
Daemon: running mode=desktop dwell=412s tick=15000ms age=120ms (live) profiles=23
Advised: cold=128.4 MiB pageout=42.0 MiB 5m_net=+38.5 MiB refault_health=good (0.012/GiB, factor=1.10x)
Helper: connected=true hw_boost=false ok=12 err=0 watermark=10 dma_lat=-1us profile=0:BOOTUP_DEFAULT
Telemetry: risk=8/100 (clean) | phase=desktop | FrameTime: unavailable (MangoHud log inactive) | PolicyMemory: 4 cells (2 trusted, 0 suppressed)
Governors: pred_psi=0.0ms/s refault_halt=false thermal_tier=0 bg_cpuset=auto
Mem: 22.8/31.2 GiB avail [####----------] 27% cached 5.2 GiB
```

---

## Ветки репозитория

| Ветка | Назначение и целевая платформа |
| --- | --- |
| **`main`** | **Универсальный Linux (любой дистрибутив с `systemd` + cgroup v2).** Портативная сборка `x86_64`, авто-масштабирование порогов под любой объём ОЗУ (`0 = auto`), мульти-вендорные сенсоры CPU/GPU. |
| **`my-pc`** | **Боевая конфигурация автора** под Ryzen 7 7800X3D (`-C target-cpu=znver4`), RX 6700 (`gpu_profile = 1`), CachyOS (`sched_ext`) и гибридный ZRAM. См. [README.my-pc.md](https://github.com/alexico30/syszen/blob/my-pc/README.my-pc.md). |
| **`windows`** | **Нативный порт под Windows 10/11** на чистом Rust + Win32 FFI (`EmptyWorkingSet`, `EcoQoS`, `SetPriorityClass`, `timeBeginPeriod` + High-Res Waitable Timer, Web Cockpit и Task Scheduler инсталлятор). См. [README.windows.md](https://github.com/alexico30/syszen/blob/windows/README.windows.md). |

---

## Быстрая установка (Linux)

### Требования
- Linux с **cgroup v2**, **PSI** (`/proc/pressure/memory`, `/proc/pressure/io`) и `systemd`.
- Rust toolchain (`rustc` + `cargo` — без интернета и загрузки крейтов!).
- Опционально подхватываются автоматически: **ZRAM** (`lzo-rle` / `zstd`), **MGLRU**, **sched_ext**, **AMDGPU**, **MangoHud**.

### Сборка и запуск

```bash
# 1. Полная проверка тестов и релизная сборка
make test
make build
# Опционально под процессор текущей машины:
# OPT_NATIVE=1 make build

# 2. Установка пользовательского демона и системного helper'а
make install-user
sudo make install-system

# 3. (Опционально) Апплет для панели Cinnamon
make install-applet

# 4. Включение фоновой автоработы
sudo systemctl enable --now syszen-helper.socket
systemctl --user enable --now syszen.service
```

Проверка здоровья и запуск веб-кокпита:
```bash
syszen doctor
syszen status
syszen ui --port=7878
```

Удаление (конфигурация и накопленный `profiles.tsv` сохраняются):
```bash
systemctl --user disable --now syszen.service
sudo systemctl disable --now syszen-helper.socket
make uninstall-user
make uninstall-applet
sudo make uninstall-system
```

---

## Все команды CLI

| Команда | Описание |
| --- | --- |
| `syszen status [--json]` | Мгновенный срез состояния демона, PSI, ОЗУ, ZRAM, GPU, NVMe и топ процессов |
| `syszen watch` | Живой терминальный TUI со спарклайнами и Stutter DNA (`r`/`w`/`c`/`q`) |
| `syszen ui [--port=7878]` | Локальный Web Cockpit (`127.0.0.1`, SSE-поток, `#token=`, Mini-HUD `?mini=1`) |
| `syszen export-html <file>` | Автономный HTML Flight Recorder (работает оффлайн в любом браузере) |
| `syszen bench [--json]` | Воспроизводимый ABBA-бенчмарк задержек планировщика (`p50`/`p99`, MAD effect size) |
| `syszen doctor [--json]` | Аудит ядра, сокета, ZRAM, PSI, топологии и инвариантов конфига (`OK`/`WARN`/`SKIP`/`FAIL`) |
| `syszen latency [--json]` | 5 000 замеров точности `clock_nanosleep` (1 мс) + дельта IRQ PSI |
| `syszen history [--json]` | Хронология инцидентов PSI, переходов режимов и фаз нагрузки |
| `syszen explain [last\|live\|policy\|<ts>]` | Причинный разбор инцидента, текущего состояния или таблицы Policy Memory |
| `syszen config <check\|show\|init>` | Проверка инвариантов, эффективные пороги и создание `~/.config/syszen/config` |
| `syszen completions <bash\|zsh\|fish>` | Генерация автодополнения команд для оболочки |
| `syszen report` | Обезличенный Markdown-отчёт для GitHub Issues |
| `syszen clean [--dry-run\|--apply]` | Безопасная ревизия/очистка `/tmp`, миниатюр и кэшей (по умолчанию dry-run) |
| `syszen --version` | Версия сборки |

---

## Конфигурация и горячая перезагрузка

Создать готовый конфиг с комментариями:
```bash
syszen config init
```
Проверить инварианты и применить без перезапуска демона (при ошибке демон отвергнет новый конфиг и останется на рабочей конфигурации):
```bash
syszen config check
systemctl --user reload syszen.service
```

Подробнее об архитектуре замкнутого контура: [docs/NEXT_LEVEL_ARCHITECTURE.md](docs/NEXT_LEVEL_ARCHITECTURE.md).  
История релизов: [CHANGELOG.md](CHANGELOG.md) · Правила участия: [CONTRIBUTING.md](CONTRIBUTING.md) · Безопасность: [SECURITY.md](SECURITY.md).
