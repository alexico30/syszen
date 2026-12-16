<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
    <img alt="syszen logo" src="assets/logo-dark.svg" width="360">
  </picture>
</p>

<p align="center">
  <strong>Автономный системный оптимизатор и диагностический комбайн на чистом Rust (`std`, 0 сторонних крейтов)</strong>
</p>

<p align="center">
  <img alt="Language: Rust std" src="https://img.shields.io/badge/Rust-pure%20std%20(0%20crates)-0284c7?style=flat-square">
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-34d399?style=flat-square">
  <img alt="Memory Footprint" src="https://img.shields.io/badge/RAM%20Footprint-~1%20MiB-38bdf8?style=flat-square">
  <img alt="Platforms" src="https://img.shields.io/badge/Platforms-Linux%20%7C%20Windows-64748b?style=flat-square">
</p>

---

**syszen** работает в фоне, почти не расходует память (~1 МиБ RSS) и сам адаптирует систему под сценарий: в простое бережно сжимает неактивный фон без фризов, при компиляции отдаёт приоритет сборке, а при запуске игры мгновенно включает игровой режим и так же чисто откатывает всё после выхода.

---

## Зачем он нужен и как работает

Обычные «ускорители» либо висят тяжёлым интерфейсом, либо делают вредные вещи вроде `drop_caches` и `swapoff`, после которых система только тормозит. **syszen** работает по-человечески — через штатные механизмы ядра Linux и две разделённые роли:

1. **`syszen`** (пользовательский демон + CLI)
   - Спит в `epoll` с нулевой нагрузкой на CPU, просыпаясь только по таймеру, событиям **PSI** (`/proc/pressure/{memory,io}`) и `inotify` при появлении новых cgroup-скоупов (запуск игры детектируется практически мгновенно).
   - Управляет лимитами **cgroup v2** (`cpu.weight`, `io.weight`, `cpu.uclamp.min`/`max`, `memory.low`, `memory.high`, заморозкой фоновых индексеров в играх) с **RAII-откатом** всех параметров при выходе.
   - Постепенно охлаждает и вытесняет действительно неактивный фон (`MADV_COLD` -> динамический `memory.high` -> `MADV_PAGEOUT` в ZRAM), опираясь на `workingset_refault_anon` — если приложение сразу начинает запрашивать страницы обратно, демон автоматически сбавляет агрессивность.
   - Учится на ваших приложениях (`profiles.tsv`) и запоминает реальный рабочий объём ОЗУ игр, чтобы не отдавать их память под своп.
   - Публикует живой снимок телеметрии в `$XDG_RUNTIME_DIR/syszen-state.json` и ведёт журнал инцидентов/переходов `incidents.jsonl`.

2. **`syszen-helper`** (привилегированный системный помощник)
   - Запускается **по запросу через systemd socket activation** (`/run/syszen-helper.sock`, `SOCK_SEQPACKET`, ~0.5 МиБ RSS).
   - Проверяет UID вызывающего (`SO_PEERCRED`), `pidfd` (`SCM_RIGHTS`) и время старта процесса (`starttime`), а `VmLck > 0` процессы пропускает.
   - Изолирован systemd-песочницей (`systemd-analyze security`: ~`2.1 OK`) и выполняет только точечные системные вызовы: `process_madvise`, `zram0/compact`, фоновую перепаковку `zram0` (`lzo-rle -> zstd`), а в игровом режиме — RAII-ускорение (`/dev/cpu_dma_latency`, `amdgpu` power profile при включении в конфиге, `amd-pstate-epp`, `vm.watermark_scale_factor`) с мгновенным откатом при выходе, обрыве связи или таймауте heartbeat.

---

## Ветки репозитория

Репозиторий разделён на три понятные ветки под разные задачи:

| Ветка | Для кого и для чего |
| --- | --- |
| **`main`** | **Универсальный Linux (любой ПК и дистрибутив с `systemd` + cgroup v2).** Портативная сборка без привязки к конкретному CPU, авто-масштабирование порогов под любой объём ОЗУ (`0 = auto`), мягкий `doctor` с `OK` / `WARN` / `SKIP` / `FAIL`. |
| **`my-pc`** | **Личная конфигурация автора** под Ryzen 7 7800X3D (`-C target-cpu=znver4`), RX 6700 (`gpu_profile = 1`), CachyOS (`sched_ext`) и гибридный ZRAM. Хороший пример тюнинга под конкретное железо. |
| **`windows`** | **Нативный порт под Windows 10/11** на чистом Rust + Win32 FFI (`EmptyWorkingSet`, `EcoQoS` для фона, `SetPriorityClass`, `timeBeginPeriod` + `High Resolution Waitable Timer` с RAII-откатом). |

---

## Требования (Linux)

- Linux с **cgroup v2**, **PSI** (`/proc/pressure/memory`, `/proc/pressure/io`) и `systemd`.
- Rust toolchain (`rustc` + `cargo`, без интернета и без загрузки сторонних крейтов!).
- Опционально (подхватываются автоматически, если есть): **ZRAM** (в т.ч. `lzo-rle` + `zstd` recompression), **MGLRU**, **sched_ext**, **AMDGPU** (`pp_power_profile_mode`).

---

## Быстрая установка и запуск

```bash
# 1. Тесты и релизная сборка
make test
make build
# (если хотите скомпилировать с оптимизациями ровно под ваш процессор:)
# OPT_NATIVE=1 make build

# 2. Установка пользовательского демона и системного helper'а
make install-user
sudo make install-system

# 3. Включение фоновой автоработы
sudo systemctl enable --now syszen-helper.socket
systemctl --user enable --now syszen.service
```

Проверка здоровья после запуска:
```bash
syszen doctor
syszen status
```

Удаление (конфиг и накопленная история при этом сохраняются):
```bash
systemctl --user disable --now syszen.service
sudo systemctl disable --now syszen-helper.socket
make uninstall-user
sudo make uninstall-system
```

---

## Все команды CLI

- `syszen status [--json]` — живое состояние демона, PSI, памяти, ZRAM, GPU, NVMe, активных cgroup-лимитов и топ процессов с `PSS`/`SwapPss`.
- `syszen watch` — плавный терминальный монитор в реальном времени (`r` PSS/RSS, `w` запись MB/s, `c` пробуждения/s, `q` выход).
- `syszen doctor [--json]` — комплексная проверка ядра, демона, сокета, ZRAM, PSI, дисков и инвариантов конфига (`[OK]`, `[WARN]`, `[SKIP]`, `[FAIL]`).
- `syszen latency [--json]` — 5 000 замеров точности сна `clock_nanosleep` на 1 мс (перцентили `p50`/`p95`/`p99`/`p99.9`/`max`) + дельта IRQ PSI.
- `syszen history [--json]` — хронология PSI-инцидентов и переключений режимов.
- `syszen explain [last|<ts>|<фрагмент>]` — подробный разбор конкретного события из `incidents.jsonl`.
- `syszen config <check|show|init>` — проверка инвариантов, просмотр эффективных порогов под ваш объём ОЗУ и создание `~/.config/syszen/config`.
- `syszen completions <bash|zsh|fish>` — генерация автодополнения команд для вашей оболочки.
- `syszen report` — обезличенный Markdown-отчёт о системе и здоровье `syszen` для GitHub Issues.
- `syszen clean [--dry-run|--apply]` — безопасный аудит/очистка пользовательского мусора (`/tmp`, миниатюры, старые логи/кэши; по умолчанию только просмотр).
- `syszen --version` — версия программы.

---

## Конфигурация и горячая перезагрузка

Создать готовый конфиг с комментариями:
```bash
syszen config init
```
Проверить, что в настройках нет противоречий (и применить без перезапуска демона):
```bash
syszen config check
systemctl --user reload syszen.service
```
Если после правки конфиг окажется некорректным, `syszen` отклонит перезагрузку и **останется работать на предыдущей валидной конфигурации**.

---

## Совет для гибридного ZRAM (по желанию)

На свежих ядрах (с поддержкой `zram` recompression) можно в `/etc/systemd/zram-generator.conf` задать быструю первичную компрессию `lzo-rle` и вторичную `zstd`:
```ini
[zram0]
compression-algorithm = lzo-rle zstd(level=3)
zram-size = ram / 2
swap-priority = 100
```
В этом случае при резкой нехватке ОЗУ вытеснение идёт с минимальной задержкой через `lzo-rle`, а когда система простаивает, `syszen` незаметно переупаковывает холодные страницы в `zstd`, освобождая ещё больше памяти.
