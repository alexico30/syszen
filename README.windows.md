# syszen — `windows` branch (Windows 10/11 Port)

Нативный порт **syszen** под **Windows 10 / 11 (`x86_64`)** на чистом Rust (`std` + прямой Win32 FFI в `kernel32`, `psapi`, `powrprof`, `winmm`, `user32`, `advapi32`) без сторонних крейтов.

## Сборка на Windows

Требуется только стандартный Rust (`x86_64-pc-windows-msvc` или `gnu`):

```powershell
cargo test --all-targets --locked
cargo build --release --locked
# или сборка + упаковка релизного ZIP-архива в 1 команду:
.\packaging\windows\build-release.ps1
```

Бинарник появится в `target\release\syszen.exe` (при использовании `build-release.ps1` готовый архив с SHA-256 появится в `dist\syszen-v1.0.0-windows-x86_64.zip`). Скрипт релиза сначала проверяет `cargo fmt`/`clippy`, очищает staging-папку в `dist` и кладёт в архив `syszen.conf.example`.

## Автозапуск в 1 команду (без прав администратора)

```powershell
.\packaging\windows\install-task.ps1
# удалить задачу автозапуска:
.\packaging\windows\uninstall-task.ps1
```

Задача запускается для текущего пользователя с небольшой задержкой после входа (по умолчанию 15 с, меняется через `-DelaySeconds`), не плодит дубли (`MultipleInstances=IgnoreNew`) и перезапускается при сбое.

## Возможности на Windows

- `syszen.exe status [--json]` — ОЗУ с прогресс-баром, commit, CPU%, питание (AC/Battery), схема электропитания, активные окна и топ процессов.
- `syszen.exe watch` — полноэкранный flicker-free TUI со sparkline-графиками, **Stutter DNA** и сортировкой (`w` Working Set, `p` Private, `c` CPU ms, `q` выход).
- `syszen.exe doctor [--json]` — цветная проверка API памяти, инвариантов конфига, активной схемы питания, `CREATE_WAITABLE_TIMER_HIGH_RESOLUTION`, прав.
- `syszen.exe latency [--json]` — замер точности таймера `1 мс` (`QueryPerformanceCounter` + High Resolution Waitable Timer).
- `syszen.exe explain [live|last|<match>]` — разбор причин статтеров (**Stutter DNA**), проверка отката и сводка за сессию.
- `syszen.exe ui [--port=7878]` — локальный Web Cockpit (`127.0.0.1` + `#token=` из `BCryptGenRandom` + строгий CSP).
- `syszen.exe export-html <out.html>` — автономный offline Flight Recorder HTML.
- `syszen.exe bench [--json]` — воспроизводимый A/B/B/A бенчмарк задержек таймера под фоновой нагрузкой.
- `syszen.exe completions powershell` — автодополнение команд для PowerShell.
- `syszen.exe report` — обезличенный Markdown-отчёт для GitHub Issues.
- `syszen.exe clean [--dry-run|--apply]` — безопасная проверка/очистка `%LOCALAPPDATA%\Temp`, `CrashDumps`, `WER` (по умолчанию только просмотр, симлинки и системные папки не трогает).
- `syszen.exe daemon --foreground` — фоновая оптимизация и closed-loop Stutter DNA с RAII-откатом (`Ctrl+C` возвращает приоритеты, схему питания и `timeEndPeriod(1)`), поддержкой `enable_battery_guard` для ноутбуков, `game_whitelist` и `protect_whitelist` в конфиге. Для обнаружения игр и верификации статтеров daemon просыпается не реже чем раз в 5 с, а runtime JSON и профили пишет с троттлингом по `active_poll_ms`/`idle_poll_ms`.
